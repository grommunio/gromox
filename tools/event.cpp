// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cerrno>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <poll.h>
#include <pthread.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>
#include <libHX/defs.h>
#include <libHX/io.h>
#include <libHX/option.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <gromox/algorithm.hpp>
#include <gromox/atomic.hpp>
#include <gromox/config_file.hpp>
#include <gromox/generic_connection.hpp>
#include <gromox/list_file.hpp>
#include <gromox/listener_ctx.hpp>
#include <gromox/paths.h>
#include <gromox/process.hpp>
#include <gromox/util.hpp>

#define SELECT_INTERVAL			24*60*60

#define HOST_INTERVAL			20*60

#define SCAN_INTERVAL			10*60

#define FIFO_AVERAGE_LENGTH		128

#define MAX_CMD_LENGTH			64*1024

#define HASH_CAPABILITY			10000

using namespace gromox;

namespace {

struct FIFO {
	FIFO() = default;
	FIFO(size_t ms) : max_size(ms) {}
	BOOL enqueue(std::string &&);
	std::optional<std::string> pop_front();
	void dequeue();
	void clear() { mlist.clear(); }

	std::deque<std::string> mlist;
	size_t max_size = 0;
};

struct qsock : public generic_connection {
	ssize_t sk_write(const std::string_view &);
};

struct ENQUEUE_NODE : public qsock {
	int offset = 0;
	char res_id[272]{};
	char buffer[MAX_CMD_LENGTH]{};
	char line[MAX_CMD_LENGTH]{};
};

struct DEQUEUE_NODE : public qsock {
	char res_id[272]{};
	FIFO fifo{};
	std::mutex lock, cond_mutex;
	std::condition_variable waken_cond;
};

struct HOST_NODE {
	char res_id[272]{};
	time_t last_time = 0;
	std::unordered_map<std::string, time_t> hash;
	std::vector<std::shared_ptr<DEQUEUE_NODE>> list;
};

}

static constexpr unsigned int POLLIN_SET =
	POLLRDNORM | POLLRDBAND | POLLIN | POLLHUP | POLLERR | POLLNVAL;
static gromox::atomic_bool g_notify_stop;
static unsigned int g_threads_num;
static std::vector<std::string> g_acl_list;
static std::list<ENQUEUE_NODE> g_enqueue_list, g_enqueue_list1;
static std::vector<std::shared_ptr<DEQUEUE_NODE>> g_dequeue_list1;
static std::list<HOST_NODE> g_host_list;
static std::mutex g_enqueue_lock /*(g_enqueue_list0/1)*/;
static std::mutex g_dequeue_lock /*(g_dequeue_list0/1)*/;
static std::mutex g_host_lock /*(g_host_list)*/;
static std::condition_variable g_enqueue_waken_cond, g_dequeue_waken_cond;
static const char *opt_config_file;
static unsigned int opt_show_version;

static constexpr HXoption g_options_table[] = {
	{nullptr, 'c', HXTYPE_STRING, {}, {}, {}, 0, "Config file to read", "FILE"},
	{"version", 0, HXTYPE_NONE, &opt_show_version, nullptr, nullptr, 0, "Output version information and exit"},
	HXOPT_AUTOHELP,
	HXOPT_TABLEEND,
};

static constexpr cfg_directive event_cfg_defaults[] = {
	{"config_file_path", PKGSYSCONFDIR "/event:" PKGSYSCONFDIR},
	{"event_hosts_allow", ""}, /* default set added later during startup */
	{"event_listen", "unix:" PKGRUNDIR "/event.sock"},
	{"event_log_file", "-"},
	{"event_log_level", "4" /* LV_NOTICE */},
	{"event_threads_num", "50", CFG_SIZE, "1", "1000"},
	{"running_identity", RUNNING_IDENTITY},
	CFG_TABLE_END,
};

static int ev_acceptwork(generic_connection &&);
static void *ev_enqwork(void *);
static void *ev_deqwork(void *);
static void *ev_scanwork(void *);
static BOOL read_response(int sockd);

static BOOL read_mark(ENQUEUE_NODE *penqueue);

static void term_handler(int signo);

/* Returns TRUE on success, or FALSE if the FIFO is full. */
BOOL FIFO::enqueue(std::string &&line) try
{
	if (mlist.size() >= max_size)
		return false;
	mlist.emplace_back(std::move(line));
	return TRUE;
} catch (const std::bad_alloc &) {
	return false;
}

/**
 * Returns a pointer to the data at the front of the specified FIFO, or nullptr
 * if the FIFO is empty.
 */
std::optional<std::string> FIFO::pop_front()
{
	std::optional<std::string> ret;
	if (!mlist.empty()) {
		ret.emplace(std::move(mlist.front()));
		mlist.pop_front();
	}
	return ret;
}

ssize_t qsock::sk_write(const std::string_view &sv)
{
	auto ret = HXio_fullwrite(sockd, sv.data(), sv.size());
	if (ret < 0) {
		close(sockd);
		sockd = -1;
	}
	return ret;
}

static int parse_binds(listener_ctx &ctx, const config_file &cfg,
    const char *newkey, const char *oldkey, const char *oldportkey,
    unsigned int mark)
{
	auto line = cfg.get_value(newkey);
	if (line != nullptr)
		return ctx.add_bunch(line, cfg.get_value("running_identity"), mark);
	auto host = cfg.get_value(oldkey);
	if (host == nullptr)
		return 0;
	mlog(LV_NOTICE, "%s:%s is deprecated in favor of %s:%s",
		cfg.m_filename.c_str(), oldkey,
		cfg.m_filename.c_str(), newkey);
	auto ps = cfg.get_value(oldportkey);
	uint16_t port = 6666;
	if (ps != nullptr) {
		mlog(LV_NOTICE, "%s:%s is deprecated in favor of %s:%s",
			cfg.m_filename.c_str(), oldportkey,
			cfg.m_filename.c_str(), newkey);
		port = strtoul(ps, nullptr, 0);
	}
	if (port != 0 &&
	    ctx.add_inet(host, port, mark) != 0)
		return -1;
	return 0;
}

int main(int argc, char **argv)
{
	HXopt6_auto_result argp;

	setvbuf(stdout, nullptr, _IOLBF, 0);
	if (HX_getopt6(g_options_table, argc, argv, &argp,
	    HXOPT_USAGEONERR | HXOPT_ITER_OPTS) != HXOPT_ERR_SUCCESS)
		return EXIT_FAILURE;
	for (int i = 0; i < argp.nopts; ++i)
		if (argp.desc[i]->sh == 'c')
			opt_config_file = argp.oarg[i];

	startup_banner("gromox-event");
	if (opt_show_version)
		return EXIT_SUCCESS;
	struct sigaction sact{};
	sigemptyset(&sact.sa_mask);
	sact.sa_handler = SIG_IGN;
	sact.sa_flags   = SA_RESTART;
	sigaction(SIGPIPE, &sact, nullptr);
	auto pconfig = config_file_prg(opt_config_file, "event.cfg",
	               event_cfg_defaults);
	if (opt_config_file != nullptr && pconfig == nullptr)
		printf("[system]: config_file_init %s: %s\n", opt_config_file, strerror(errno));
	if (pconfig == nullptr)
		/* e.g. permission denied */
		return EXIT_FAILURE;

	mlog_init("gromox-event", pconfig->get_value("event_log_file"),
		pconfig->get_ll("event_log_level"),
		pconfig->get_value("running_identity"));
	auto listen_ip = pconfig->get_value("event_listen_ip");
	uint16_t listen_port = pconfig->get_ll("event_listen_port");

	g_threads_num = pconfig->get_ll("event_threads_num");
	printf("[system]: threads number is 2*%d\n", g_threads_num);

	listener_ctx listener;
	gx_set_umask();
	if (parse_binds(listener, *pconfig, "event_listen",
	    "event_listen_ip", "event_listen_port", 0) != 0)
		return EXIT_FAILURE;
	if (listen_port != 0 && listen_ip != nullptr &&
	    listener.add_inet(listen_ip, listen_port) != 0)
		return EXIT_FAILURE;
	listener.m_thread_name = "accept";
	if (switch_user_exec(*pconfig, argv) != 0)
		return EXIT_FAILURE;
	
	g_threads_num ++;
	g_dequeue_list1.reserve(g_threads_num);
	
	std::vector<pthread_t> tidlist;
	tidlist.reserve(g_threads_num * 2);
	auto cl_4 = HX::make_scope_exit([&]() {
		g_enqueue_waken_cond.notify_all();
		g_dequeue_waken_cond.notify_all();
		for (auto tid : tidlist) {
			pthread_kill(tid, SIGALRM);
			pthread_join(tid, nullptr);
		}
	});
	for (unsigned int i = 0; i < g_threads_num; ++i) {
		pthread_t tid;
		auto ret = pthread_create4(&tid, nullptr, ev_enqwork, nullptr);
		if (ret != 0) {
			g_notify_stop = true;
			printf("[system]: failed to create enqueue pool thread: %s\n", strerror(ret));
			return EXIT_FAILURE;
		}
		char buf[32];
		snprintf(buf, sizeof(buf), "enqueue/%u", i);
		pthread_setname_np(tid, buf);
		tidlist.emplace_back(tid);

		ret = pthread_create4(&tid, nullptr, ev_deqwork, nullptr);
		if (ret != 0) {
			g_notify_stop = true;
			printf("[system]: failed to create dequeue pool thread: %s\n", strerror(ret));
			return EXIT_FAILURE;
		}
		snprintf(buf, sizeof(buf), "dequeue/%u", i);
		pthread_setname_np(tid, buf);
		tidlist.emplace_back(tid);
	}

	auto hosts_allow = pconfig->get_value("event_hosts_allow");
	if (hosts_allow != nullptr)
		g_acl_list = gx_split(hosts_allow, ' ');
	std::erase(g_acl_list, "");
	sort_unique(g_acl_list);
	if (g_acl_list.size() == 0) {
		mlog(LV_NOTICE, "system: defaulting to implicit access ACL containing {\"unix:\"}.");
		g_acl_list = {"unix:"};
	}

	pthread_t scan_thr{};
	auto ret = pthread_create4(&scan_thr, nullptr, ev_scanwork, nullptr);
	if (ret != 0) {
		printf("[system]: failed to create scanning thread: %s\n", strerror(ret));
		g_notify_stop = true;
		return EXIT_FAILURE;
	}
	auto cl_6 = HX::make_scope_exit([&]() {
		pthread_kill(scan_thr, SIGALRM); /* kick sleep() */
		pthread_join(scan_thr, nullptr);
	});
	auto err = listener.watch_start(g_notify_stop, ev_acceptwork);
	if (err != 0) {
		mlog(LV_ERR, "listener.thread_start: %s", strerror(err));
		return EXIT_FAILURE;
	}
	setup_signal_defaults();
	sact.sa_handler = term_handler;
	sact.sa_flags   = SA_RESETHAND;
	sigaction(SIGINT, &sact, nullptr);
	sigaction(SIGTERM, &sact, nullptr);
	printf("[system]: EVENT is now running\n");
	while (!g_notify_stop)
		sleep(1);
	return EXIT_SUCCESS;
}

static void *ev_scanwork(void *param)
{
	pthread_setname_np(pthread_self(), "scan");
	int i = 0;
	
	while (!g_notify_stop) {
		if (i < SCAN_INTERVAL) {
			sleep(1);
			i ++;
			continue;
		}
		i = 0;
		std::unique_lock hl_hold(g_host_lock);
		auto cur_time = time(nullptr);
		auto ptail = g_host_list.size() > 0 ? &g_host_list.back() : nullptr;
		while (g_host_list.size() > 0) {
			std::list<HOST_NODE> tmp_list;
			auto phost = &g_host_list.front();
			tmp_list.splice(tmp_list.end(), g_host_list, g_host_list.begin());
			if (phost->list.size() == 0 &&
				cur_time - phost->last_time > HOST_INTERVAL) {
			} else {
				for (auto it = phost->hash.begin(); it != phost->hash.end(); ) {
					if (cur_time - it->second > SELECT_INTERVAL)
						it = phost->hash.erase(it);
					else
						++it;
				}
				g_host_list.splice(g_host_list.end(), tmp_list);
			}
			if (phost == ptail)
				break;
		}
	}
	return NULL;
}

static int ev_acceptwork(generic_connection &&conn)
{
	enum { EW_OK, EW_ACL, EW_MAXCONN, EW_NOMEM };
	ENQUEUE_NODE *penqueue = nullptr;

	auto ret = [&]() {
		if (!ct_contains(g_acl_list, conn.client_addr))
			return EW_ACL;

		std::unique_lock eq_hold(g_enqueue_lock);
		if (g_enqueue_list.size() + 1 + g_enqueue_list1.size() >= g_threads_num)
			return EW_MAXCONN;

		try {
			g_enqueue_list1.emplace_back();
			penqueue = &g_enqueue_list1.back();
		} catch (const std::bad_alloc &) {
			return EW_NOMEM;
		}

		static_cast<generic_connection &>(*penqueue) = std::move(conn);
		return EW_OK;
	}();
	switch (ret) {
	case EW_ACL: {
		static constexpr char msg[] = "FALSE Access denied\r\n";
		if (HXio_fullwrite(conn.sockd, msg, strlen(msg)) < 0)
			/* ignore */;
		return 0;
	}
	case EW_MAXCONN: {
		static constexpr char msg[] = "FALSE Maximum number of connections reached!\r\n";
		if (HXio_fullwrite(conn.sockd, msg, strlen(msg)) < 0)
			/* ignore */;
		return 0;
	}
	case EW_NOMEM: {
		static constexpr char msg[] = "FALSE Not enough memory\r\n";
		if (HXio_fullwrite(conn.sockd, msg, strlen(msg)) < 0)
			/* ignore */;
		return 0;
	}
	case EW_OK:
		if (HXio_fullwrite(penqueue->sockd, "OK\r\n", 4) < 0)
			penqueue->reset();
		g_enqueue_waken_cond.notify_one();
		return 0;
	default:
		return -1;
	}
}

using eq_iter_t = std::list<ENQUEUE_NODE>::iterator;

static void q_id(eq_iter_t eq_node)
{
	auto penqueue = &*eq_node;
	gx_strlcpy(penqueue->res_id, &penqueue->line[3], std::size(penqueue->res_id));
	penqueue->sk_write("TRUE\r\n");
}

static int q_listen2(ENQUEUE_NODE *penqueue, std::shared_ptr<DEQUEUE_NODE> pdequeue)
{
	std::unique_lock hl_hold(g_host_lock);
	auto host_it = ct_find_if(g_host_list, [&](const HOST_NODE &h) {
	               	return strcmp(h.res_id, penqueue->line + 7) == 0;
	               });
	HOST_NODE *phost = nullptr;

	if (host_it == g_host_list.end()) {
		try {
			g_host_list.emplace_back();
			phost = &g_host_list.back();
		} catch (const std::bad_alloc &) {
			hl_hold.unlock();
			penqueue->sk_write("FALSE\r\n");
			return 0;
		}
		gx_strlcpy(phost->res_id, &penqueue->line[7], std::size(phost->res_id));
	} else {
		phost = &*host_it;
	}
	phost->last_time = time(nullptr);
	try {
		phost->list.emplace_back(pdequeue);
	} catch (const std::bad_alloc &) {
		pdequeue->sk_write("FALSE\r\n");
		return 0;
	}
	try {
		std::lock_guard dq_hold(g_dequeue_lock);
		g_dequeue_list1.emplace_back(pdequeue);
	} catch (const std::bad_alloc &) {
		phost->list.pop_back();
		pdequeue->sk_write("FALSE\r\n");
		return 0;
	}
	pdequeue->sockd = penqueue->sockd;
	penqueue->sockd = -1;
	return 1;
}

static int q_listen(eq_iter_t eq_node)
{
	auto penqueue = &*eq_node;
	std::shared_ptr<DEQUEUE_NODE> pdequeue;
	try {
		pdequeue = std::make_shared<DEQUEUE_NODE>();
	} catch (const std::bad_alloc &) {
		penqueue->sk_write("FALSE\r\n");
		return 0;
	}
	gx_strlcpy(pdequeue->res_id, &penqueue->line[7], std::size(pdequeue->res_id));
	pdequeue->fifo = FIFO(FIFO_AVERAGE_LENGTH);
	if (q_listen2(penqueue, pdequeue) == 0)
		return 0;
	pdequeue->sk_write("TRUE\r\n");
	g_dequeue_waken_cond.notify_one();

	std::unique_lock eq_hold(g_enqueue_lock);
	g_enqueue_list.erase(eq_node);
	return 2;
}

static void q_select(eq_iter_t eq_node) try
{
	auto penqueue = &*eq_node;
	auto pspace = strchr(penqueue->line + 7, ' ');
	auto temp_len = pspace - (penqueue->line + 7);
	if (NULL == pspace ||  temp_len > 127 || strlen(pspace + 1) > 63) {
		penqueue->sk_write("FALSE\r\n");
		return;
	}
	auto temp_string = std::string(&penqueue->line[7], temp_len) + ":";
	HX_strlower(temp_string.data());
	temp_string += &pspace[1];

	bool b_result = false;
	{
		std::unique_lock hl_hold(g_host_lock);
		for (auto &hnode : g_host_list) {
			auto phost = &hnode;
			if (strcmp(penqueue->res_id, phost->res_id) != 0)
				continue;
			time_t cur_time = time(nullptr);
			auto time_it = phost->hash.find(temp_string);
			if (time_it != phost->hash.end())
				time_it->second = cur_time;
			else
				phost->hash.emplace(std::move(temp_string), cur_time);
			b_result = true;
			break;
		}
	}
	penqueue->sk_write(b_result ? "TRUE\r\n" : "FALSE\r\n");
} catch (const std::bad_alloc &) {
	eq_node->sk_write("FALSE\r\n");
}

static void q_unselect(eq_iter_t eq_node) try
{
	auto penqueue = &*eq_node;
	auto pspace = strchr(penqueue->line + 9, ' ');
	auto temp_len = pspace - (penqueue->line + 9);
	if (NULL == pspace ||  temp_len > 127 || strlen(pspace + 1) > 63) {
		penqueue->sk_write("FALSE\r\n");
		return;
	}
	auto temp_string = std::string(&penqueue->line[9], temp_len) + ":";
	HX_strlower(temp_string.data());
	temp_string += &pspace[1];

	{
		std::unique_lock hl_hold(g_host_lock);
		auto phost = ct_find_if(g_host_list, [&](const HOST_NODE &h) {
		             	return strcmp(penqueue->res_id, h.res_id) == 0;
		             });
		if (phost != g_host_list.end())
			phost->hash.erase(temp_string);
	}
	penqueue->sk_write("TRUE\r\n");
} catch (const std::bad_alloc &) {
	eq_node->sk_write("FALSE\r\n");
}

static int q_quit(eq_iter_t eq_node)
{
	auto penqueue = &*eq_node;
	penqueue->sk_write("BYE\r\n");
	std::unique_lock eq_hold(g_enqueue_lock);
	g_enqueue_list.erase(eq_node);
	return 2;
}

static void q_ping(eq_iter_t eq_node)
{
	auto penqueue = &*eq_node;
	penqueue->sk_write("TRUE\r\n");
}

static void q_else(eq_iter_t eq_node)
{
	auto penqueue = &*eq_node;
	auto pspace = strchr(penqueue->line, ' ');
	if (NULL == pspace) {
		penqueue->sk_write("FALSE\r\n");
		return;
	}
	auto pspace1 = strchr(pspace + 1, ' ');
	if (NULL == pspace1) {
		penqueue->sk_write("FALSE\r\n");
		return;
	}
	auto pspace2 = strchr(pspace1 + 1, ' ');
	if (pspace2 == nullptr)
		pspace2 = penqueue->line + strlen(penqueue->line);
	if (pspace1 - pspace > 128 || pspace2 - pspace1 > 64) {
		penqueue->sk_write("FALSE\r\n");
		return;
	}
	auto temp_len = pspace1 - (pspace + 1);
	char temp_string[256];
	memcpy(temp_string, pspace + 1, temp_len);
	temp_string[temp_len++] = ':';
	temp_string[temp_len] = '\0';
	HX_strlower(temp_string);
	memcpy(temp_string + temp_len, pspace1 + 1, pspace2 - pspace1 - 1);
	temp_string[temp_len + (pspace2 - pspace1 - 1)] = '\0';

	{
		std::unique_lock hl_hold(g_host_lock);
		for (auto &hnode : g_host_list) {
			auto phost = &hnode;
			if (0 == strcmp(penqueue->res_id, phost->res_id) ||
			    phost->hash.find(temp_string) == phost->hash.cend())
				continue;
			if (phost->list.empty())
				continue;
			auto pdequeue = phost->list.front();
			phost->list.erase(phost->list.begin());
			bool b_result = false;
			{
				std::unique_lock dl_hold(pdequeue->lock);
				b_result = pdequeue->fifo.enqueue(penqueue->line);
			}
			if (b_result)
				pdequeue->waken_cond.notify_one();
			phost->list.emplace_back(std::move(pdequeue));
		}
	}
	penqueue->sk_write("TRUE\r\n");
}

enum { X_STOP, X_LOOP };

static int ev_enqwork_1()
{
	decltype(g_enqueue_list1)::iterator eq_node{};
	ENQUEUE_NODE *penqueue = nullptr;

	{
	std::unique_lock eq_hold(g_enqueue_lock);
	g_enqueue_waken_cond.wait(eq_hold, []() STATIC_IN_CXX23 {
		return g_notify_stop || g_enqueue_list1.size() > 0;
	});
	if (g_notify_stop)
		return X_STOP;
	if (g_enqueue_list1.size() == 0)
		return X_LOOP;
	eq_node  = g_enqueue_list1.begin();
	penqueue = &*eq_node;
	g_enqueue_list.splice(g_enqueue_list.end(), g_enqueue_list1, eq_node);
	}

	while (true) {
		if (!read_mark(penqueue)) {
			std::unique_lock eq_hold(g_enqueue_lock);
			g_enqueue_list.erase(eq_node);
			return X_LOOP;
		}
		if (strncasecmp(penqueue->line, "ID ", 3) == 0) {
			q_id(eq_node);
		} else if (strncasecmp(penqueue->line, "LISTEN ", 7) == 0) {
			auto ret = q_listen(eq_node);
			if (ret == 2)
				return X_LOOP;
		} else if (strncasecmp(penqueue->line, "SELECT ", 7) == 0) {
			q_select(eq_node);
		} else if (strncasecmp(penqueue->line, "UNSELECT ", 9) == 0) {
			q_unselect(eq_node);
		} else if (strcasecmp(penqueue->line, "QUIT") == 0) {
			auto ret = q_quit(eq_node);
			if (ret == 2)
				return X_LOOP;
		} else if (strcasecmp(penqueue->line, "PING") == 0) {
			q_ping(eq_node);
		} else {
			q_else(eq_node);
		}
	}
}

static void *ev_enqwork(void *)
{
	while (ev_enqwork_1() != X_STOP)
		;
	return nullptr;
}

static int ev_deqwork_1()
{
	std::shared_ptr<DEQUEUE_NODE> pdequeue;
	{
	std::unique_lock dq_hold(g_dequeue_lock);
	g_dequeue_waken_cond.wait(dq_hold, []() STATIC_IN_CXX23 {
		return g_notify_stop || g_dequeue_list1.size() > 0;
	});
	if (g_notify_stop)
		return X_STOP;
	if (g_dequeue_list1.size() == 0)
		return X_LOOP;
	pdequeue = g_dequeue_list1.front();
	g_dequeue_list1.erase(g_dequeue_list1.begin());
	}
	
	auto last_time = time(nullptr);
	decltype(g_host_list)::iterator phost;
	{
		std::unique_lock hl_hold(g_host_lock);
		phost = ct_find_if(g_host_list, [&](const HOST_NODE &h) {
		        	return strcmp(h.res_id, pdequeue->res_id) == 0;
		        });
		if (phost == g_host_list.end())
			return X_LOOP;
	}
	
	while (!g_notify_stop) {
		{
		std::unique_lock pdc_hold(pdequeue->cond_mutex);
		pdequeue->waken_cond.wait_for(pdc_hold, std::chrono::seconds(1));
		}
		if (g_notify_stop)
			return X_STOP;
		auto buff = [&]() {
			std::unique_lock fifo_hold(pdequeue->lock);
			return pdequeue->fifo.pop_front();
		}();
		auto cur_time = time(nullptr);
		
		if (!buff.has_value()) {
			if (cur_time - last_time >= SOCKET_TIMEOUT - 3) {
				if (pdequeue->sk_write("PING\r\n") != 6 ||
				    !read_response(pdequeue->sockd)) {
					std::unique_lock hl_hold(g_host_lock);
					erase_first(phost->list, pdequeue);
					return X_LOOP;
				}
				last_time = cur_time;
				std::unique_lock hl_hold(g_host_lock);
				phost->last_time = cur_time;
			}
			continue;
		}
		
		*buff += "\r\n";
		auto wrret = pdequeue->sk_write(*buff);
		if (wrret < 0 || static_cast<size_t>(wrret) != buff->size() ||
		    !read_response(pdequeue->sockd)) {
			std::unique_lock hl_hold(g_host_lock);
			erase_first(phost->list, pdequeue);
			return X_LOOP;
		}
		
		last_time = cur_time;
		std::unique_lock hl_hold(g_host_lock);
		phost->last_time = cur_time;
	}	
	return X_STOP;
}

static void *ev_deqwork(void *)
{
	while (ev_deqwork_1() != X_STOP)
		;
	return nullptr;
}

static BOOL read_response(int sockd)
{
	int offset;
	int read_len;
	char buff[1024];

	offset = 0;
	while (true) {
		struct pollfd pfd = {sockd};
		pfd.events = POLLIN_SET;
		if (poll(&pfd, 1, SOCKET_TIMEOUT * 1000) <= 0)
			return FALSE;
		read_len = read(sockd, buff + offset, 1024 - offset);
		if (read_len <= 0)
			return FALSE;
		offset += read_len;
		if (offset == 6)
			return strncasecmp(buff, "TRUE\r\n", 6) == 0 ? TRUE : false;
		if (offset > 6)
			return FALSE;
	}
}

static BOOL read_mark(ENQUEUE_NODE *penqueue)
{
	int i, read_len;

	while (true) {
		struct pollfd pfd = {penqueue->sockd};
		pfd.events = POLLIN_SET;
		if (poll(&pfd, 1, SOCKET_TIMEOUT * 1000) <= 0)
			return FALSE;
		read_len = read(penqueue->sockd, penqueue->buffer +
		penqueue->offset, MAX_CMD_LENGTH - penqueue->offset);
		if (read_len <= 0)
			return FALSE;
		penqueue->offset += read_len;
		for (i=0; i<penqueue->offset-1; i++) {
			if ('\r' == penqueue->buffer[i] &&
				'\n' == penqueue->buffer[i + 1]) {
				memcpy(penqueue->line, penqueue->buffer, i);
				penqueue->line[i] = '\0';
				penqueue->offset -= i + 2;
				memmove(penqueue->buffer, penqueue->buffer + i + 2,
					penqueue->offset);
				return TRUE;
			}
		}
		if (penqueue->offset == MAX_CMD_LENGTH)
			return FALSE;
	}
}

static void term_handler(int signo)
{
	g_notify_stop = true;
}
