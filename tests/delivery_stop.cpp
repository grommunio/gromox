// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of Gromox.
/*
 * Termination of gromox-delivery while messages are being delivered: the queue
 * loop with a stand-in for the hooks, and the retry queue with a stand-in for
 * the mailbox store. Both groups run in a process of their own, because the
 * code under test keeps global state.
 */
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <memory>
#include <poll.h>
#include <span>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>
#include <libHX/string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/wait.h>
#include <gromox/config_file.hpp>
#include <gromox/defs.h>
#include <gromox/exmdb_client.hpp>
#include <gromox/exmdb_rpc.hpp>
#include <gromox/hook_common.h>
#include <gromox/mail_func.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/oxcmail.hpp>
#include <gromox/ruleproc.hpp>
#include <gromox/util.hpp>
#include "../mda/delivery_app/delivery.hpp"
#include "../mda/exmdb_local/exmdb_local.hpp"

using namespace gromox;
using namespace std::string_literals;
namespace fs = std::filesystem;
DECLARE_HOOK_API(exmdb_local, extern);

/* Normally in mda/delivery_app/main.cpp */
std::shared_ptr<config_file> g_config_file;
std::string g_outgoing_smtp_url;

static unsigned int g_fail;
static dlfuncs g_funcs;
static fs::path g_dir;
static std::atomic<unsigned int> g_begun, g_interrupted, g_queued, g_noticed;

static void check(bool ok, const char *what)
{
	if (ok)
		return;
	fprintf(stderr, "%s\n", what);
	++g_fail;
}

static bool wait_for(unsigned int begun)
{
	for (unsigned int i = 0; i < 500; ++i) {
		if (g_begun >= begun)
			return true;
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
	}
	return false;
}

/* Like the exchange with the mailbox store, this ends early upon a signal. */
static bool slow_exchange()
{
	++g_begun;
	if (poll(nullptr, 0, 700) == 0)
		return true;
	++g_interrupted;
	return false;
}

/* The hook for local delivery */
static hook_result local_hook(MESSAGE_CONTEXT *ctx)
{
	if (ctx->ctrl.rcpt == std::vector{"notice@example.org"s}) {
		++g_noticed;
		return hook_result::stop;
	}
	if (!slow_exchange())
		return hook_result::proc_error;
	/* like a bounce or an automatic reply */
	auto notice = g_funcs.hook.get_ctx();
	if (notice != nullptr) {
		notice->ctrl.rcpt.emplace_back("notice@example.org");
		++g_queued;
		g_funcs.hook.enqueue_ctx(notice);
	}
	return hook_result::stop;
}

static bool HOOK_test(enum plugin_op op, const struct dlfuncs &data)
{
	if (op != PLUGIN_INIT)
		return true;
	g_funcs = data;
	return data.hook.register_local(local_hook);
}

static constexpr generic_module g_modules[] = {{"test", HOOK_test}};
static constexpr char g_mail[] = "From: o@example.org\r\nTo: a@example.org\r\nSubject: t\r\n\r\nx\r\n";

/* Put a message into the queue like gromox-delivery-queue does. */
static void post(int queue, int id)
{
	std::string mail = g_mail;
	size_t len = mail.size();
	uint32_t nums[] = {static_cast<uint32_t>(id), BOUND_IN, 0};
	std::string s(reinterpret_cast<const char *>(&len), sizeof(len));
	s += mail;
	s.append(reinterpret_cast<const char *>(nums), sizeof(nums));
	s += "o@example.org"s + '\0' + "a@example.org" + '\0' + '\0';
	std::ofstream(g_dir / "mess" / std::to_string(id), std::ios::binary) << s;
	struct { long type; int id; } msg{MESSAGE_MESS, id};
	if (msgsnd(queue, &msg, sizeof(msg.id), 0) != 0)
		perror("msgsnd");
}

static void t_queue()
{
	/* Messages in progress are finished, the others stay in the queue. */
	static constexpr unsigned int threads = 5, total = 40;
	fs::create_directory(g_dir / "mess");
	fs::create_directory(g_dir / "save");
	message_dequeue_init(g_dir.c_str(), 4U << 20);
	transporter_init(g_dir.c_str(), g_modules, threads, threads, 8, false);
	if (message_dequeue_run() != 0 || transporter_run() != 0)
		return check(false, "queue: not started");
	auto queue = msgget(ftok((g_dir / "token.ipc").c_str(), 1), 0);
	if (queue < 0)
		return check(false, "queue: no message queue");
	for (unsigned int i = 1; i <= total; ++i)
		post(queue, i);
	check(wait_for(threads), "queue: messages not processed");
	transporter_stop();
	message_dequeue_stop();
	check(g_interrupted == 0, "queue: a message in progress was interrupted");
	check(g_begun < total, "queue: new messages were begun");
	check(g_noticed == g_queued, "queue: a notification was lost");
	check(fs::is_empty(g_dir / "save"), "queue: a message was moved to save");
	check(std::distance(fs::directory_iterator(g_dir / "mess"), {}) == total - g_begun, "queue: a message is missing or was left behind");
}

/* The mailbox store */
errno_t mysql_adaptor_meta(const char *user, unsigned int, sql_meta_result &out)
{
	out.username = user;
	out.maildir = "/nonexistent";
	return 0;
}

namespace gromox {

BOOL exmdb_client_remote::get_named_propids(const char *, BOOL,
    std::span<const property_name> names, PROPID_ARRAY *ids)
{
	ids->clear();
	for (size_t i = 0; i < names.size(); ++i)
		ids->emplace_back(0x8000 + i);
	return TRUE;
}

BOOL exmdb_client_remote::imapfile_write(const char *, const std::string &,
    const std::string &, const std::string &)
{
	return TRUE;
}

BOOL exmdb_client_remote::deliver_message(const char *, const char *,
    const char *, cpid_t, uint32_t, const message_content *, const char *,
    uint64_t *folder_id, uint64_t *message_id, uint32_t *result)
{
	if (!slow_exchange())
		return false;
	*folder_id = *message_id = 1;
	*result = static_cast<uint32_t>(deliver_message_result::result_ok);
	return TRUE;
}

BOOL exmdb_client_remote::read_message(const char *, const char *, cpid_t,
    eid_t, message_content **)
{
	return false;
}

ec_error_t exmdb_local_rules_execute(const char *, const char *, const char *,
    eid_t, eid_t, unsigned int)
{
	return ecSuccess;
}

}

static void t_retry()
{
	/* The same for a message in the retry queue. */
	auto a = [](const char *, unsigned int *, unsigned int *, enum display_type *) -> bool { return false; };
	auto b = [](const char *, unsigned int *, unsigned int *) -> bool { return false; };
	auto c = [](unsigned int, std::string &) -> ec_error_t { return ecNotFound; };
	oxcmail_init_library("x500", a, b, c);
	static MESSAGE_CONTEXT ctx, work;
	exmdb_local::get_host_ID = []() -> const char * { return "test"; };
	exmdb_local::get_context = []() { return &work; };
	ctx.eml = g_mail;
	gx_strlcpy(ctx.ctrl.from, "o@example.org", std::size(ctx.ctrl.from));
	if (!ctx.mail.refonly_parse(ctx.eml.c_str(), ctx.eml.size()))
		return check(false, "retry: message not parsed");
	cache_queue_init(g_dir.string(), 1, 30);
	if (cache_queue_run() != 0)
		return check(false, "retry: queue not started");
	check(cache_queue_put(&ctx, "a@example.org", time(nullptr)) >= 0, "retry: message not queued");
	check(wait_for(1), "retry: message not processed");
	cache_queue_stop();
	check(g_interrupted == 0, "retry: the message in progress was interrupted");
	check(fs::is_empty(g_dir), "retry: the delivered message is still in the queue");
}

int main()
{
	unsigned int failed = 0;
	for (auto func : {t_queue, t_retry}) {
		char dir[] = "/tmp/gxdelivery.XXXXXX";
		if (mkdtemp(dir) == nullptr) {
			perror("mkdtemp");
			return EXIT_FAILURE;
		}
		g_dir = dir;
		auto pid = fork();
		if (pid == 0) {
			struct sigaction sa{};
			sa.sa_handler = [](int) {};
			sigaction(SIGALRM, &sa, nullptr);
			func();
			fflush(nullptr);
			_exit(g_fail == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
		}
		int status = 0;
		if (pid < 0 || waitpid(pid, &status, 0) != pid || status != 0)
			++failed;
		auto key = ftok((g_dir / "token.ipc").c_str(), 1);
		auto queue = key != -1 ? msgget(key, 0) : -1;
		if (queue >= 0)
			msgctl(queue, IPC_RMID, nullptr);
		std::error_code ec;
		fs::remove_all(g_dir, ec);
	}
	return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
