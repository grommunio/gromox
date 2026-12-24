// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
/*
 * imap parser is a module, which first read data from socket, parses the imap
 * commands and then does the corresponding action.
 */
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <climits>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <span>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>
#include <libHX/io.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <openssl/err.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <gromox/algorithm.hpp>
#include <gromox/atomic.hpp>
#include <gromox/clock.hpp>
#include <gromox/cryptoutil.hpp>
#include <gromox/defs.h>
#include <gromox/exmdb_client.hpp>
#include <gromox/fileio.h>
#include <gromox/mail_func.hpp>
#include <gromox/midb_agent.hpp>
#include <gromox/process.hpp>
#include <gromox/safeint.hpp>
#include <gromox/threads_pool.hpp>
#include <gromox/util.hpp>
#include <gromox/xarray2.hpp>
#include "imap.hpp"
#if (defined(LIBRESSL_VERSION_NUMBER) && LIBRESSL_VERSION_NUMBER < 0x2090000fL) || \
    (defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER < 0x1010000fL)
#	define OLD_SSL 1
#endif
#define SLEEP_BEFORE_CLOSE true

using namespace std::string_literals;
using namespace gromox;

static void *imps_thrwork(void *);
static void *imps_scanwork(void *);
static void imap_parser_event_proc(char *event);
static void imap_parser_event_touch(const char *user, const char *folder);
static void imap_parser_event_flag(const char *username, const char *folder, uint32_t uid);
static int imap_parser_dispatch_cmd(std::span<std::string> argv, imap_context &);
static int imap_parser_wrdat_retrieve(imap_context &);

unsigned int g_imapcmd_debug;
int g_max_auth_times, g_block_auth_fail;
bool g_support_tls, g_force_tls, g_expunge_on_delete;
static size_t g_context_num;
static time_duration g_timeout, g_autologout_time;
static pthread_t g_thr_id;
static pthread_t g_scan_id;
static gromox::atomic_bool g_parser_stop;
static std::unique_ptr<imap_context[]> g_context_list;
static std::vector<SCHEDULE_CONTEXT *> g_context_list2;
static std::unordered_map<std::string, std::vector<imap_context *>> g_select_hash; /* username=>context */
static std::mutex g_hash_lock, g_list_lock;
static std::vector<imap_context *> g_sleeping_list;

/**
 * Zero @z bytes at @p like safe_memset, but hand the whole pages of the range
 * back to the kernel instead of writing to them: anonymous private memory
 * reads back as zeroes after MADV_DONTNEED, and an idle or unused context no
 * longer keeps its command and read buffers resident.
 */
static void imap_scrub_buffer(void *p, size_t z)
{
	static const uintptr_t pgsz = sysconf(_SC_PAGESIZE);
	auto beg = reinterpret_cast<uintptr_t>(p), end = beg + z;
	auto abeg = (beg + pgsz - 1) & ~(pgsz - 1);
	auto aend = end & ~(pgsz - 1);
	if (aend <= abeg || madvise(reinterpret_cast<void *>(abeg),
	    aend - abeg, MADV_DONTNEED) != 0) {
		safe_memset(p, 0, z);
		return;
	}
	safe_memset(p, 0, abeg - beg);
	safe_memset(reinterpret_cast<void *>(aend), 0, end - aend);
}
static std::string g_certificate_path, g_private_key_path, g_certificate_passwd;
static SSL_CTX *g_ssl_ctx;
static std::unique_ptr<std::mutex[]> g_ssl_mutex_buf;

/*
 * Every so often, look at all IMAP sessions to see if, maybe, some stores
 * should to be pinged.
 */
static time_duration SCAN_INTERVAL = std::chrono::minutes{1};
/*
 * All the IMAP sessions that have been in SELECT state for this many
 * seconds will trigger a store ping and rebroadcast of select state.
 */
static time_duration SELECT_INTERVAL = std::chrono::minutes{10};

void imap_parser_init(int context_num,
    time_duration timeout, time_duration autologout_time, int max_auth_times,
    int block_auth_fail, bool support_tls, bool force_tls,
	const char *certificate_path, const char *cb_passwd, const char *key_path)
{
	g_context_num           = context_num;
	g_timeout               = timeout;
	g_autologout_time       = autologout_time;
	g_max_auth_times        = max_auth_times;
	g_block_auth_fail       = block_auth_fail;
	g_support_tls       = support_tls;
	g_ssl_mutex_buf = nullptr;
	g_parser_stop = true;
	if (!support_tls)
		return;
	g_force_tls = force_tls;
	g_certificate_path = znul(certificate_path);
	g_certificate_passwd = znul(cb_passwd);
	g_private_key_path = znul(key_path);
}

#ifdef OLD_SSL
static void imap_parser_ssl_locking(int mode,
	int n, const char *file, int line)
{
	if (mode & CRYPTO_LOCK)
		g_ssl_mutex_buf[n].lock();
	else
		g_ssl_mutex_buf[n].unlock();
}

static void imap_parser_ssl_id(CRYPTO_THREADID* id)
{
	CRYPTO_THREADID_set_numeric(id, static_cast<uintptr_t>(pthread_self()));
}
#endif

/*
 *    @return
 *         0    success
 *        <>0    fail
 */
int imap_parser_run()
{
	if (g_support_tls) {
		SSL_library_init();
		OpenSSL_add_all_algorithms();
		SSL_load_error_strings();
		g_ssl_ctx = SSL_CTX_new(SSLv23_server_method());
		if (g_ssl_ctx == nullptr) {
			mlog(LV_ERR, "imap_parser: failed to init TLS context");
			return -1;
		}
		if (g_certificate_passwd.size() > 0)
			SSL_CTX_set_default_passwd_cb_userdata(g_ssl_ctx, deconst(g_certificate_passwd.c_str()));
		auto sloglevel = reinterpret_cast<void *>(static_cast<uintptr_t>(LV_ERR));
		for (const auto &file : gx_split(g_certificate_path, ':')) {
			if (SSL_CTX_use_certificate_chain_file(g_ssl_ctx,
			    file.c_str()) <= 0) {
				mlog(LV_ERR, "imap_parser: failed to use certificate file \"%s\":", file.c_str());
				ERR_print_errors_cb(ssllog, sloglevel);
				return -2;
			}
		}
		for (const auto &file : gx_split(g_private_key_path, ':')) {
			if (SSL_CTX_use_PrivateKey_file(g_ssl_ctx,
			    file.c_str(), SSL_FILETYPE_PEM) <= 0) {
				mlog(LV_ERR, "imap_parser: failed to use private key file \"%s\":", file.c_str());
				ERR_print_errors_cb(ssllog, sloglevel);
				return -3;
			}
		}

		if (1 != SSL_CTX_check_private_key(g_ssl_ctx)) {
			mlog(LV_ERR, "imap_parser: private key does not match certificate:");
			ERR_print_errors_cb(ssllog, sloglevel);
			return -4;
		}
		auto mp = g_config_file->get_value("tls_min_proto");
		if (mp != nullptr && tls_set_min_proto(g_ssl_ctx, mp) != 0) {
			mlog(LV_ERR, "imap_parser: tls_min_proto value \"%s\" not accepted", mp);
			return -4;
		}
		tls_set_renego(g_ssl_ctx);
		/* free the record buffers of idle connections */
		SSL_CTX_set_mode(g_ssl_ctx, SSL_MODE_RELEASE_BUFFERS);
		try {
			g_ssl_mutex_buf = std::make_unique<std::mutex[]>(CRYPTO_num_locks());
		} catch (const std::bad_alloc &) {
			mlog(LV_ERR, "imap_parser: failed to allocate TLS locking buffer");
			return -5;
		}
#ifdef OLD_SSL
		CRYPTO_THREADID_set_callback(imap_parser_ssl_id);
		CRYPTO_set_locking_callback(imap_parser_ssl_locking);
#endif
	}
	try {
		g_context_list = std::make_unique<imap_context[]>(g_context_num);
		g_context_list2.resize(g_context_num);
		for (size_t i = 0; i < g_context_num; ++i) {
			g_context_list[i].context_id = i;
			g_context_list2[i] = &g_context_list[i];
		}
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "imap_parser: failed to allocate IMAP contexts");
        return -10;
    }

	g_parser_stop = false;
	auto ret = pthread_create4(&g_thr_id, nullptr, imps_thrwork, nullptr);
	if (ret != 0) {
		mlog(LV_ERR, "imap_parser: failed to create sleeping list scanning thread: %s", strerror(ret));
		g_parser_stop = true;
		return -11;
	}
	ret = pthread_create4(&g_scan_id, nullptr, imps_scanwork, nullptr);
	if (ret != 0) {
		mlog(LV_ERR, "Failed to create select hash scanning thread: %s", strerror(ret));
		g_parser_stop = true;
		if (!pthread_equal(g_thr_id, {})) {
			pthread_kill(g_thr_id, SIGALRM);
			pthread_join(g_thr_id, nullptr);
		}
		return -12;
	}
	pthread_setname_np(g_scan_id, "parser/scan");
	system_services_install_event_stub(imap_parser_event_proc);
    return 0;
}

void imap_parser_stop()
{
	system_services_install_event_stub(nullptr);
	if (!g_parser_stop) {
		g_parser_stop = true;
		if (!pthread_equal(g_thr_id, {}))
			pthread_kill(g_thr_id, SIGALRM);
		if (!pthread_equal(g_scan_id, {}))
			pthread_kill(g_scan_id, SIGALRM);
		if (!pthread_equal(g_thr_id, {}))
			pthread_join(g_thr_id, nullptr);
		if (!pthread_equal(g_scan_id, {}))
			pthread_join(g_scan_id, nullptr);
	}

	g_context_list2.clear();
	g_context_list.reset();
	g_select_hash.clear();
	if (g_support_tls && g_ssl_ctx != nullptr) {
		SSL_CTX_free(g_ssl_ctx);
		g_ssl_ctx =nullptr;
	}
	if (g_support_tls && g_ssl_mutex_buf != nullptr) {
		CRYPTO_set_id_callback(nullptr);
		CRYPTO_set_locking_callback(nullptr);
		g_ssl_mutex_buf.reset();
	}
	g_sleeping_list.clear();
    g_context_num		= 0;
	g_autologout_time   = std::chrono::seconds(0);
	g_timeout           = std::chrono::seconds(INT32_MAX);
	g_block_auth_fail   = 0;
}

int imap_parser_get_context_socket(const schedule_context *ctx)
{
	return static_cast<const imap_context *>(ctx)->connection.sockd;
}

time_point imap_parser_get_context_timestamp(const schedule_context *ctx)
{
	return static_cast<const imap_context *>(ctx)->connection.last_timestamp;
}

int imap_parser_threads_event_proc(int action)
{
    return 0;
}

static tproc_status ps_end_processing(imap_context *, const char * = nullptr, ssize_t = 0);

static tproc_status ps_stat_autologout(imap_context &ctx)
{
	auto pcontext = &ctx;
	imap_parser_log_info(pcontext, LV_DEBUG, "auto logout");
	/* IMAP_CODE_2160004: BYE Disconnected by autologout */
	size_t string_length = 0;
	auto imap_reply_str = resource_get_imap_code(1604, 1, &string_length);
	return ps_end_processing(pcontext, imap_reply_str, string_length);
}

static tproc_status ps_stat_disconnected(imap_context &ctx)
{
	auto pcontext = &ctx;
	imap_parser_log_info(pcontext, LV_DEBUG, "connection lost");
	return ps_end_processing(pcontext);
}

static tproc_status ps_stat_stls(imap_context &ctx)
{
	auto pcontext = &ctx;
	if (pcontext->connection.ssl == nullptr) {
		pcontext->connection.ssl = SSL_new(g_ssl_ctx);
		if (pcontext->connection.ssl == nullptr) {
			/* IMAP_CODE_2180014: BAD internal error: failed to init SSL object */
			size_t string_length = 0;
			auto imap_reply_str = resource_get_imap_code(1814, 1, &string_length);
			if (HXio_fullwrite(pcontext->connection.sockd,
			    imap_reply_str, string_length) < 0)
				/* ignore */;
			imap_parser_log_info(pcontext, LV_WARN, "out of memory for TLS object");
			pcontext->connection.reset(SLEEP_BEFORE_CLOSE);
			ctx.clear();
			return tproc_status::close;
		}
		SSL_set_fd(pcontext->connection.ssl, pcontext->connection.sockd);
	}

	if (SSL_accept(pcontext->connection.ssl) != -1) {
		pcontext->sched_stat = isched_stat::rdcmd;
		if (pcontext->connection.mark == M_TLS_CONN) {
			auto buf = "* OK [CAPABILITY " + capability_list(pcontext) +
			           "] Service ready\r\n";
			SSL_write(pcontext->connection.ssl, buf.c_str(), buf.size());
		}
		return tproc_status::cont;
	}
	auto ssl_errno = SSL_get_error(pcontext->connection.ssl, -1);
	if (SSL_ERROR_WANT_READ == ssl_errno ||
	    SSL_ERROR_WANT_WRITE == ssl_errno) {
		auto current_time = tp_now();
		if (current_time - pcontext->connection.last_timestamp < g_timeout)
			return tproc_status::polling_rdonly;
		/* IMAP_CODE_2180011: BAD timeout */
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1811, 1, &string_length);
		if (HXio_fullwrite(pcontext->connection.sockd, "* ", 2) < 0 ||
		    HXio_fullwrite(pcontext->connection.sockd, imap_reply_str, string_length) < 0)
			/* ignore */;
		imap_parser_log_info(pcontext, LV_DEBUG, "timeout");
		pcontext->connection.reset(SLEEP_BEFORE_CLOSE);
	} else {
		unsigned long e;
		char buf[256];
		while ((e = ERR_get_error()) != 0) {
			ERR_error_string_n(e, buf, std::size(buf));
			mlog(LV_DEBUG, "SSL_accept [%s]: %s",
				pcontext->connection.client_addr, buf);
		}
		pcontext->connection.reset();
		pcontext->connection.reset();
	}
	ctx.clear();
	return tproc_status::close;
}

static tproc_status ps_stat_notifying(imap_context &ctx)
{
	auto pcontext = &ctx;
	imap_parser_echo_modify(pcontext, nullptr);
	std::unique_lock ll_hold(g_list_lock);
	g_sleeping_list.emplace_back(pcontext);
	pcontext->sched_stat = isched_stat::idling;
	return tproc_status::sleeping;
}

/**
 * Read something from the network and add it to read_buffer. Other functions
 * will trim the read buffer and make room again if(!) and when there is a
 * newline. As a result, ps_stat_rdcmd may be unable to append the network data
 * into read_context and if so, terminates the request.
 */
static tproc_status ps_stat_rdcmd(imap_context &ctx)
{
	auto pcontext = &ctx;
	ssize_t read_len;
	if (pcontext->connection.ssl != nullptr)
		read_len = SSL_read(pcontext->connection.ssl, pcontext->read_buffer +
		           pcontext->read_offset, 64*1024 - pcontext->read_offset);
	else
		read_len = read(pcontext->connection.sockd, pcontext->read_buffer +
		           pcontext->read_offset, 64*1024 - pcontext->read_offset);
	auto current_time = tp_now();
	if (0 == read_len) {
		imap_parser_log_info(pcontext, LV_DEBUG, "connection lost");
		return ps_end_processing(pcontext);
	} else if (read_len < 0) {
		if (EAGAIN != errno) {
			imap_parser_log_info(pcontext, LV_DEBUG, "connection lost");
			return ps_end_processing(pcontext);
		}
		/* check if context is timed out */
		if (current_time - pcontext->connection.last_timestamp < g_timeout)
			return tproc_status::polling_rdonly;
		if (pcontext->is_authed()) {
			std::unique_lock ll_hold(g_list_lock);
			g_sleeping_list.emplace_back(pcontext);
			return tproc_status::sleeping;
		}
		/* IMAP_CODE_2180011: BAD timeout */
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1811, 1, &string_length);
		return ps_end_processing(pcontext, imap_reply_str, string_length);
	}

	pcontext->connection.last_timestamp = current_time;
	pcontext->read_offset += read_len;
	return pcontext->sched_stat == isched_stat::appended ||
	       pcontext->sched_stat == isched_stat::idling ?
	       tproc_status::cmd_processing : tproc_status::literal_checking;
}

static tproc_status ps_literal_checking(imap_context &ctx)
{
	auto pcontext = &ctx;
	if (ctx.literal_ptr == nullptr)
		return tproc_status::literal_processing;
	if (&ctx.read_buffer[ctx.read_offset] - ctx.literal_ptr < ctx.literal_len)
		return tproc_status::cont;
	auto temp_len = &ctx.literal_ptr[ctx.literal_len] - ctx.read_buffer;
	if (temp_len <= 0 || temp_len >= 64 * 1024 ||
	    pcontext->command_len + temp_len >= 64 * 1024) {
		/* IMAP_CODE_2180017: BAD literal size too large */
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1817, 1, &string_length);
		return ps_end_processing(pcontext, imap_reply_str, string_length);
	}
	memcpy(&ctx.command_buffer[ctx.command_len], ctx.read_buffer, temp_len);
	pcontext->command_len += temp_len;
	pcontext->read_offset -= temp_len;
	if (ctx.read_offset > 0 && ctx.read_offset < 64 * 1024)
		memmove(ctx.read_buffer, &ctx.literal_ptr[ctx.literal_len], ctx.read_offset);
	else
		pcontext->read_offset = 0;
	pcontext->literal_ptr = nullptr;
	pcontext->literal_len = 0;
	return tproc_status::literal_processing;
}

/**
 * This function analyzes ctx.read_buffer (and always does so from the start).
 *
 * If ctx.read_buffer does not contain a "complete command" (in the sense of
 * RFC 9051 §2.1.1), for example because a newline is missing or because a
 * literal is incomplete, the function returns early, so that e.g.
 * ps_stat_rdcmd() can append more bytes to read_buffer.
 *
 * The loop looks for, and validates, "{octet}" substrings. It is possible
 * there is more than one literal in read_buffer.
 */
static tproc_status ps_literal_processing(imap_context &ctx)
{
	auto pcontext = &ctx;
	auto tail = &ctx.read_buffer[ctx.read_offset];
	for (ssize_t i = 0; i < pcontext->read_offset - 1; ++i) {
		auto openbr = &ctx.read_buffer[i];
		if (*openbr != '{' /* } */)
			continue;
		auto endbr = static_cast<char *>(memchr(&openbr[1], /* { */ '}', tail - &openbr[1]));
		if (endbr == nullptr)
			break;
		auto nl_len = newline_size(&endbr[1], tail - &endbr[1]);
		if (nl_len == 0)
			continue;
		if (endbr - openbr <= 1 || endbr - openbr > 16) {
			/* IMAP_CODE_2180017: BAD literal size too large */
			size_t string_length = 0;
			auto imap_reply_str = resource_get_imap_code(1817, 1, &string_length);
			return ps_end_processing(pcontext, imap_reply_str, string_length);
		}

		ctx.literal_ptr = &endbr[1]; /* skip over brace */
		char *end = nullptr;
		pcontext->literal_len = strtoul(&openbr[1], &end, 10);
		pcontext->synchronizing_literal = true;
		if (*end == '+') {
			pcontext->synchronizing_literal = false;
			++end;
		}
		if (end != endbr) {
			size_t len = 0;
			auto msg = resource_get_imap_code(1817, 1, &len);
			return ps_end_processing(pcontext, msg, len);
		}
		/* refuse a non-numeric or out-of-range literal length */
		if (openbr[1] < '0' || openbr[1] > '9' || pcontext->literal_len < 0) {
			size_t len = 0;
			auto msg = resource_get_imap_code(1817, 1, &len);
			return ps_end_processing(pcontext, msg, len);
		}
		auto temp_len = 64 * 1024 - (&ctx.literal_ptr[nl_len] - ctx.read_buffer) -
		           pcontext->command_len - nl_len;
		if (temp_len <= 0 || temp_len >= 64 * 1024) {
			imap_parser_log_info(pcontext, LV_WARN, "error in command buffer length");
			/* IMAP_CODE_2180017: BAD literal size too large */
			size_t string_length = 0;
			auto imap_reply_str = resource_get_imap_code(1817, 1, &string_length);
			return ps_end_processing(pcontext, imap_reply_str, string_length);
		}
		if (std::cmp_less(pcontext->literal_len, temp_len)) {
			pcontext->read_offset -= nl_len;
			auto chunk_len = tail - ctx.literal_ptr;
			if (chunk_len > 0 && chunk_len < 64 * 1024)
				/*
				 * Remove the newline between "{n}" and the
				 * literal data, we don't need it for
				 * processing.
				 */
				memmove(ctx.literal_ptr, &ctx.literal_ptr[nl_len], chunk_len);

			/* IMAP_CODE_2160003: + ready for additional command text */
			size_t string_length = 0;
			if (!pcontext->synchronizing_literal)
				return tproc_status::literal_checking;
			auto imap_reply_str = resource_get_imap_code(1603, 1, &string_length);
			pcontext->connection.write(imap_reply_str, string_length);
			return tproc_status::literal_checking;
		}
		memcpy(&ctx.command_buffer[ctx.command_len],
		       pcontext->read_buffer, i);
		pcontext->command_len += i;
		std::vector<std::string> argv;
		/*
		 * Choice of keep_nil here: In a client command, the atom "NIL"
		 * is always a literal (e.g. a mailbox name, search string or
		 * flag keyword), never the IMAP null. The latter only appears
		 * in server responses.
		 */
		auto argc = parse_imap_args(pcontext->command_buffer,
		            pcontext->command_len, argv, true);
		if (argc >= 3 && strcasecmp(argv[1].c_str(), "APPEND") == 0) {
			/* Special handling for APPEND with potentially huge literals */
			switch (icp_long_append_begin(argv, ctx)) {
			case DISPATCH_CONTINUE: {
				ctx.current_len = &ctx.read_buffer[ctx.read_offset] - &ctx.literal_ptr[nl_len];
				if (pcontext->current_len < 0) {
					imap_parser_log_info(pcontext, LV_WARN, "error in read buffer length");
					/* IMAP_CODE_2180017: BAD literal size too large */
					size_t string_length = 0;
					auto imap_reply_str = resource_get_imap_code(1817, 1, &string_length);
					return ps_end_processing(pcontext, imap_reply_str, string_length);
				}
				if (pcontext->stream.write(&ctx.literal_ptr[nl_len], ctx.current_len) != STREAM_WRITE_OK) {
					size_t sl = 0;
					auto str = resource_get_imap_code(1922, 1, &sl);
					return ps_end_processing(pcontext, str, sl);
				}
				pcontext->sched_stat = isched_stat::appending;
				pcontext->read_offset = 0;
				pcontext->command_len = 0;
				if (!pcontext->synchronizing_literal)
					return tproc_status::cont;
				/* IMAP_CODE_2160003 + Ready for additional command text */
				size_t string_length = 0;
				auto imap_reply_str = resource_get_imap_code(1603, 1, &string_length);
				pcontext->connection.write(imap_reply_str, string_length);
				return tproc_status::cont;
			}
			case DISPATCH_SHOULD_CLOSE:
				return ps_end_processing(pcontext);
			case DISPATCH_BREAK:
				ctx.read_offset -= &ctx.literal_ptr[nl_len] - ctx.read_buffer;
				if (pcontext->read_offset > 0 && pcontext->read_offset < 64 * 1024)
					memmove(ctx.read_buffer, &ctx.literal_ptr[nl_len], ctx.read_offset);
				else
					pcontext->read_offset = 0;
				pcontext->literal_ptr = nullptr;
				pcontext->literal_len = 0;
				pcontext->command_len = 0;
				return tproc_status::literal_processing;
			}
		}

		/* IMAP_CODE_2180017: BAD literal size too large */
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1817, 1, &string_length);
		pcontext->connection.write("* ", 2);
		pcontext->connection.write(imap_reply_str, string_length);
		ctx.read_offset -= &ctx.literal_ptr[nl_len] - ctx.read_buffer;
		if (pcontext->read_offset > 0 && pcontext->read_offset < 64  *1024)
			memmove(ctx.read_buffer, &ctx.literal_ptr[nl_len], ctx.read_offset);
		else
			pcontext->read_offset = 0;
		pcontext->literal_ptr = nullptr;
		pcontext->literal_len = 0;
		pcontext->command_len = 0;
		return tproc_status::literal_processing;
	}
	return tproc_status::cmd_processing;
}

/**
 * Returns a pair consisting of:
 * - the position of the newline (unspecified value if not found),
 * - number of bytes representing the newline (0 if none found)
 */
static std::pair<uint32_t, uint8_t> nl_detect(const char *base, uint32_t size)
{
	auto ptr = static_cast<const char *>(memchr(base, '\n', size));
	if (ptr == nullptr)
		return {0, 0};
	size_t pos = ptr - base;
	if (pos >= size)
		return {0, 0};
	if (pos == 0 || base[pos-1] != '\r')
		return {pos, 1};
	return {pos - 1, 2};
}

/**
 * This function tries to mark off a whole line (i.e. find the newline). If
 * none is there yet, ps_cmd_processing will soon be invoked again, with a
 * read_buffer that has been _appended_ to – so we will see the same leading
 * string in pcontext->read_buffer.
 *
 * The maximum line length is sizeof(read_buffer), i.e. 64K.
 * The octet counts for synchronizing literals "{256}" must fit in there.
 */
static tproc_status ps_cmd_processing(imap_context &ctx)
{
	auto pcontext = &ctx;
	while (true) {
		auto [i, nl_len] = nl_detect(ctx.read_buffer, ctx.read_offset);
		if (nl_len == 0)
			break;
		if (ctx.command_len + i >= std::size(ctx.command_buffer)) {
			imap_parser_log_info(pcontext, LV_WARN, "error in command buffer length");
			/* IMAP_CODE_2180017: BAD literal size too large */
			size_t string_length = 0;
			auto imap_reply_str = resource_get_imap_code(1817, 1, &string_length);
			return ps_end_processing(pcontext, imap_reply_str, string_length);
		}

		/* Copy line to Command Buffer */
		memcpy(pcontext->command_buffer + pcontext->command_len,
		       pcontext->read_buffer, i);
		pcontext->command_len += i;
		pcontext->command_buffer[pcontext->command_len] = '\0';

		/* Pop front off read_buffer for the sake of the next iteration. */
		pcontext->read_offset -= i + nl_len;
		if (pcontext->read_offset > 0 && pcontext->read_offset < 64 * 1024)
			/*
			 * i=65535,nl_len=2 is impossible, but cov-scan does
			 * not know that and complains about memmove.
			 */
			memmove(pcontext->read_buffer, &pcontext->read_buffer[i+nl_len],
			        pcontext->read_offset);
		else
			pcontext->read_offset = 0;

		if (ctx.proto_stat == iproto_stat::xoauth2 ||
		    ctx.proto_stat == iproto_stat::xoauth2_error) {
			auto ret = icp_xoauth2_response(ctx.command_buffer, ctx);
			ctx.command_len = 0;
			imap_scrub_buffer(ctx.command_buffer, std::size(ctx.command_buffer));
			imap_scrub_buffer(ctx.read_buffer + ctx.read_offset,
			                  std::size(ctx.read_buffer) - ctx.read_offset);
			if (ret == DISPATCH_SHOULD_CLOSE)
				return ps_end_processing(&ctx);
			return tproc_status::literal_processing;
		}
		if (iproto_stat::username == pcontext->proto_stat) {
			icp_username(pcontext->command_buffer, ctx);
			pcontext->command_len = 0;
			return tproc_status::literal_processing;
		} else if (iproto_stat::password == pcontext->proto_stat) {
			if (icp_password(pcontext->command_buffer, ctx) == DISPATCH_SHOULD_CLOSE)
				return ps_end_processing(pcontext);
			pcontext->command_len = 0;
			imap_scrub_buffer(pcontext->command_buffer, std::size(pcontext->command_buffer));
			return tproc_status::literal_processing;
		}

		std::vector<std::string> argv;
		/* "NIL" is a literal atom in commands, not the null. Keep NIL. */
		auto argc = parse_imap_args(pcontext->command_buffer,
			    pcontext->command_len, argv, true);

		if (pcontext->sched_stat == isched_stat::appended) {
			if (argc > 0) {
				/* Clears pcontext->mid; is this wanted here? */
				ctx.wrdat_content = nullptr;
				ctx.wrdat_backing.reset();
				size_t string_length = 0;
				auto imap_reply_str = resource_get_imap_code(1800, 1, &string_length);
				pcontext->connection.write(pcontext->tag_string, strlen(pcontext->tag_string));
				pcontext->connection.write(" ", 1);
				pcontext->connection.write(imap_reply_str, string_length);
			} else {
				icp_long_append_end(argv, ctx);
			}
			pcontext->sched_stat = isched_stat::rdcmd;
			pcontext->literal_ptr = nullptr;
			pcontext->literal_len = 0;
			pcontext->command_len = 0;
			return tproc_status::literal_processing;
		}

		if (pcontext->sched_stat == isched_stat::idling) {
			size_t string_length = 0;
			const char *imap_reply_str = nullptr;
			if (argc != 1 || strcasecmp(argv[0].c_str(), "DONE") != 0) {
				/* IMAP_CODE_2180018: BAD expected DONE */
				imap_reply_str = resource_get_imap_code(1818, 1,
				                 &string_length);
			} else {
				pcontext->sched_stat = isched_stat::rdcmd;
				/* IMAP_CODE_2170027: OK IDLE completed */
				imap_reply_str = resource_get_imap_code(1727, 1,
				                 &string_length);
			}
			pcontext->connection.write(pcontext->tag_string, strlen(pcontext->tag_string));
			pcontext->connection.write(" ", 1);
			pcontext->connection.write(imap_reply_str, string_length);
			pcontext->command_len = 0;
			return tproc_status::literal_processing;
		}

		if (argc < 2) {
			size_t string_length = 0;
			auto imap_reply_str = resource_get_imap_code(1800, 1, &string_length);
			if (argc <= 0) {
				/*
				 * Argument parsing failed and cleared argv. Recover
				 * the tag from the raw line so the client still gets
				 * a tagged BAD it can match (RFC 3501 7.1.3) rather
				 * than an untagged one that leaves it waiting.
				 */
				size_t taglen = strcspn(pcontext->command_buffer, " ");
				if (taglen > 0) {
					pcontext->connection.write(pcontext->command_buffer, taglen);
					pcontext->connection.write(" ", 1);
				} else {
					pcontext->connection.write("* ", 2);
				}
				pcontext->connection.write(imap_reply_str, string_length);
			} else {
				pcontext->connection.write(argv[0].c_str(), argv[0].size());
				pcontext->connection.write(" ", 1);
				pcontext->connection.write(imap_reply_str, string_length);
			}
			pcontext->command_len = 0;
			return tproc_status::literal_checking;
		}

		auto disp = imap_parser_dispatch_cmd(argv, ctx);
		/* do not keep the handled command line in the buffer */
		imap_scrub_buffer(pcontext->command_buffer, std::size(pcontext->command_buffer));
		switch (disp) {
		case DISPATCH_CONTINUE:
			pcontext->command_len = 0;
			return tproc_status::literal_processing;
		case DISPATCH_BREAK:
			pcontext->command_len = 0;
			return tproc_status::context_processing;
		case DISPATCH_SHOULD_CLOSE:
			return ps_end_processing(pcontext);
		}
	}

	if (64 * 1024 == pcontext->read_offset) {
		pcontext->read_offset = 0;
		pcontext->literal_ptr = nullptr;
		pcontext->literal_len = 0;
		pcontext->command_len = 0;
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1800, 1, &string_length);
		pcontext->connection.write(imap_reply_str, string_length);
	}

	if (pcontext->sched_stat != isched_stat::idling)
		return tproc_status::cont;
	std::unique_lock ll_hold(g_list_lock);
	g_sleeping_list.emplace_back(pcontext);
	return tproc_status::sleeping;
}

static tproc_status ps_stat_appending(imap_context &ctx)
{
	auto pcontext = &ctx;
	unsigned int len = STREAM_BLOCK_SIZE;
	auto pbuff = static_cast<char *>(pcontext->stream.get_write_buf(&len));
	if (pbuff == nullptr) {
		imap_parser_log_info(pcontext, LV_WARN, "out of memory");
		/* IMAP_CODE_2180009: BAD internal error: fail to get stream buffer */
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1809, 1, &string_length);
		return ps_end_processing(pcontext, imap_reply_str, string_length);
	}
	ssize_t read_len;
	if (pcontext->connection.ssl != nullptr)
		read_len = SSL_read(pcontext->connection.ssl, pbuff, len);
	else
		read_len = read(pcontext->connection.sockd, pbuff, len);
	auto current_time = tp_now();
	if (0 == read_len) {
		imap_parser_log_info(pcontext, LV_DEBUG, "connection lost");
		return ps_end_processing(pcontext);
	} else if (read_len < 0) {
		if (EAGAIN != errno) {
			imap_parser_log_info(pcontext, LV_DEBUG, "connection lost");
			return ps_end_processing(pcontext);
		}
		/* check if context is timed out */
		if (current_time - pcontext->connection.last_timestamp < g_timeout)
			return tproc_status::polling_rdonly;
		/* IMAP_CODE_2180011: BAD timeout */
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1811, 1, &string_length);
		return ps_end_processing(pcontext, imap_reply_str, string_length);
	}
	pcontext->connection.last_timestamp = current_time;

	int8_t clamped = 0;
	const auto total_len = safe_add_s(pcontext->current_len, read_len, &clamped);
	if (clamped != 0 || pcontext->literal_len < 0) {
		imap_parser_log_info(pcontext, LV_WARN, "APPEND literal length overflow");
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1817, 1, &string_length);
		return ps_end_processing(pcontext, imap_reply_str, string_length);
	}

	if (static_cast<uint32_t>(pcontext->literal_len) <= total_len) {
		ssize_t temp_len = total_len - pcontext->literal_len;
		memcpy(pcontext->read_buffer, pbuff + read_len - temp_len, temp_len);
		pcontext->read_offset = temp_len;
		pcontext->stream.fwd_write_ptr(read_len - temp_len);
		pcontext->current_len = pcontext->literal_len;
		pcontext->sched_stat = isched_stat::appended;
	} else {
		pcontext->stream.fwd_write_ptr(read_len);
		pcontext->current_len = total_len;
	}
	if (ctx.literal_len == ctx.current_len)
		ctx.append_stream = std::move(ctx.stream);
	if (pcontext->sched_stat != isched_stat::appended)
		return tproc_status::cont;
	pcontext->literal_ptr = nullptr;
	pcontext->literal_len = 0;
	return tproc_status::cmd_processing;
}

static tproc_status ps_stat_wrdat(imap_context &ctx)
{
	auto pcontext = &ctx;
	if (pcontext->write_length == 0)
		imap_parser_wrdat_retrieve(ctx);
	auto written_len = pcontext->connection.write(&pcontext->write_buff[pcontext->write_offset],
	                   pcontext->write_length - pcontext->write_offset);
	auto current_time = tp_now();
	if (0 == written_len) {
		imap_parser_log_info(pcontext, LV_DEBUG, "connection lost");
		return ps_end_processing(pcontext);
	} else if (written_len < 0) {
		if (EAGAIN != errno) {
			imap_parser_log_info(pcontext, LV_DEBUG, "connection lost");
			return ps_end_processing(pcontext);
		}
		/* check if context is timed out */
		if (current_time - pcontext->connection.last_timestamp < g_timeout)
			return tproc_status::polling_wronly;
		imap_parser_log_info(pcontext, LV_DEBUG, "timeout");
		/* IMAP_CODE_2180011: BAD timeout */
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1811, 1, &string_length);
		return ps_end_processing(pcontext, imap_reply_str, string_length);
	}
	pcontext->connection.last_timestamp = current_time;
	pcontext->write_offset += written_len;
	if (pcontext->write_offset < pcontext->write_length)
		return tproc_status::cont;

	if (ctx.wrdat_content == nullptr) {
		pcontext->write_offset = 0;
		pcontext->write_length = 0;
		switch (imap_parser_wrdat_retrieve(ctx)) {
		case IMAP_RETRIEVE_TERM:
			pcontext->stream.clear();
			if (0 == pcontext->write_length) {
				pcontext->sched_stat = isched_stat::rdcmd;
				return tproc_status::literal_checking;
			}
			break;
		case IMAP_RETRIEVE_OK:
			break;
		case IMAP_RETRIEVE_ERROR:
			/* IMAP_CODE_2180008: internal error, fail to retrieve from stream object */
			size_t string_length = 0;
			auto imap_reply_str = resource_get_imap_code(1808, 1, &string_length);
			return ps_end_processing(pcontext, imap_reply_str, string_length);
		}
		return tproc_status::cont;
	}
	auto len = pcontext->literal_len - pcontext->current_len;
	if (len > 64 * 1024)
		len = 64 * 1024;
	memcpy(ctx.write_buff, &ctx.wrdat_content->operator[](ctx.wrdat_offset), len);
	ctx.wrdat_offset += len;
	pcontext->current_len += len;
	pcontext->write_length = len;
	pcontext->write_offset = 0;
	if (pcontext->literal_len != pcontext->current_len)
		return tproc_status::cont;
	ctx.wrdat_content = nullptr;
	ctx.wrdat_backing.reset();
	pcontext->literal_len = 0;
	pcontext->current_len = 0;
	if (imap_parser_wrdat_retrieve(ctx) != IMAP_RETRIEVE_ERROR)
		return tproc_status::cont;
	/* IMAP_CODE_2180008: internal error, fail to retrieve from stream object */
	size_t string_length = 0;
	auto imap_reply_str = resource_get_imap_code(1808, 1, &string_length);
	return ps_end_processing(pcontext, imap_reply_str, string_length);
}

static tproc_status ps_stat_wrlst(imap_context &ctx)
{
	auto pcontext = &ctx;
	if (0 == pcontext->write_length) {
		unsigned int temp_len = MAX_LINE_LENGTH;
		pcontext->write_buff = static_cast<char *>(pcontext->stream.get_read_buf(&temp_len));
		pcontext->write_length = temp_len;
	}
	auto written_len = pcontext->connection.write(&pcontext->write_buff[pcontext->write_offset],
	                   pcontext->write_length - pcontext->write_offset);
	auto current_time = tp_now();
	if (0 == written_len) {
		imap_parser_log_info(pcontext, LV_DEBUG, "connection lost");
		return ps_end_processing(pcontext);
	} else if (written_len < 0) {
		if (EAGAIN != errno) {
			imap_parser_log_info(pcontext, LV_DEBUG, "connection lost");
			return ps_end_processing(pcontext);
		}
		/* check if context is timed out */
		if (current_time - pcontext->connection.last_timestamp < g_timeout)
			return tproc_status::polling_wronly;
		imap_parser_log_info(pcontext, LV_DEBUG, "time out");
		/* IMAP_CODE_2180011: BAD timeout */
		size_t string_length = 0;
		auto imap_reply_str = resource_get_imap_code(1811, 1, &string_length);
		return ps_end_processing(pcontext, imap_reply_str, string_length);
	}
	pcontext->connection.last_timestamp = current_time;
	pcontext->write_offset += written_len;

	if (pcontext->write_offset < pcontext->write_length)
		return tproc_status::cont;
	pcontext->write_offset = 0;
	unsigned int temp_len = MAX_LINE_LENGTH;
	pcontext->write_buff = static_cast<char *>(pcontext->stream.get_read_buf(&temp_len));
	pcontext->write_length = temp_len;
	if (pcontext->write_buff != nullptr)
		return tproc_status::cont;
	pcontext->stream.clear();
	pcontext->write_length = 0;
	pcontext->write_offset = 0;
	if (ctx.fstream.active) {
		/* Streamed FETCH: emit the next batch and keep draining. */
		auto ret = icp_fetch_stream_continue(ctx);
		if (ret == 0)
			return tproc_status::cont;
		icp_dval(ctx.fstream.tag.c_str(), ctx, ret);
		ctx.fstream.reset();
		pcontext->stream.clear();
	}
	pcontext->sched_stat = isched_stat::rdcmd;
	return tproc_status::literal_checking;
}

tproc_status imap_parser_process(schedule_context *vctx)
{
	auto &ctx = *static_cast<imap_context *>(vctx);
	auto ret = tproc_status::context_processing;
	while (ret >= tproc_status::app_specific_codes) {
		if (ret == tproc_status::cmd_processing)
			ret = ps_cmd_processing(ctx);
		else if (ret == tproc_status::literal_checking)
			ret = ps_literal_checking(ctx);
		else if (ret == tproc_status::literal_processing)
			ret = ps_literal_processing(ctx);
		else if (ctx.sched_stat == isched_stat::autologout)
			ret = ps_stat_autologout(ctx);
		else if (ctx.sched_stat == isched_stat::disconnected)
			ret = ps_stat_disconnected(ctx);
		else if (ctx.sched_stat == isched_stat::stls)
			ret = ps_stat_stls(ctx);
		else if (ctx.sched_stat == isched_stat::notifying)
			ret = ps_stat_notifying(ctx);
		else if (ctx.sched_stat == isched_stat::rdcmd ||
		    ctx.sched_stat == isched_stat::appended ||
		    ctx.sched_stat == isched_stat::idling)
			ret = ps_stat_rdcmd(ctx);
		else if (ctx.sched_stat == isched_stat::appending)
			ret = ps_stat_appending(ctx);
		else if (ctx.sched_stat == isched_stat::wrdat)
			ret = ps_stat_wrdat(ctx);
		else if (ctx.sched_stat == isched_stat::wrlst)
			ret = ps_stat_wrlst(ctx);
		else
			ret = ps_end_processing(&ctx);

		if (ctx.sched_stat != isched_stat::wrdat)
			ctx.io_actor.clear();
	}
	return ret;
}

static tproc_status ps_end_processing(imap_context *pcontext,
    const char *imap_reply_str, ssize_t string_length)
{
	auto &ctx = *pcontext;
	if (imap_reply_str != nullptr) {
		pcontext->connection.write("* ", 2);
		pcontext->connection.write(imap_reply_str, string_length);
	}
	pcontext->connection.reset(SLEEP_BEFORE_CLOSE);
	if (iproto_stat::select == pcontext->proto_stat) {
		imap_parser_remove_select(pcontext);
		pcontext->proto_stat = iproto_stat::auth;
		pcontext->selected_folder[0] = '\0';
	}
	ctx.wrdat_content = nullptr;
	ctx.wrdat_backing.reset();
	ctx.clear();
	return tproc_status::close;
}

static void wrdat_bin(imap_context &ctx, char *last_line)
{
	/*
	 * FETCH BINARY (RFC 3516): "file|coff|clen|enc|poff|plen". The raw
	 * bytes are cut from the eml and CTE-decoded here, one marker at a
	 * time, so no decoded blob outlives its own literal8 ("~{n}"). The
	 * <poff.plen> partial applies to the decoded content.
	 */
	char *fld[6]{};
	fld[0] = last_line + 7;
	unsigned int nfld = 1;
	for (auto p = fld[0]; *p != '\0' && nfld < 6; ++p) {
		if (*p != '|')
			continue;
		*p = '\0';
		fld[nfld++] = p + 1;
	}
	ctx.wrdat_content = nullptr;
	ctx.wrdat_backing.reset();

	bool ok = false;
	std::string dec;
	if (nfld == 6) try {
		size_t coff = strtoul(fld[1], nullptr, 0);
		size_t clen = strtoul(fld[2], nullptr, 0);
		size_t poff = strtoul(fld[4], nullptr, 0);
		auto plen = strtol(fld[5], nullptr, 0);
		auto eml_path = ctx.maildir + "/eml/"s + fld[0];
		auto raw = ctx.io_actor.get_substr(eml_path, coff, clen);

		if (!raw.has_value()) {
			std::string content;
			imrpc_build_env();
			auto cl_0 = HX::make_scope_exit(imrpc_free_env);
			if (exmdb_client->imapfile_read(ctx.maildir,
			    "eml", fld[0], &content)) {
				ctx.io_actor.place(eml_path, std::move(content), true);
				raw = ctx.io_actor.get_substr(eml_path, coff, clen);
			}
		}
		if (raw.has_value())
			ok = imap_binary_decode(*fld[3], *raw, dec);
		if (ok) {
			if (poff >= dec.size())
				dec.clear();
			else if (plen >= 0 && static_cast<size_t>(plen) < dec.size() - poff)
				dec = dec.substr(poff, plen);
			else if (poff > 0)
				dec = dec.substr(poff);
		}
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "E-1470: ENOMEM");
		ok = false;
	}

	if (!ok) {
		strcpy(&ctx.write_buff[ctx.write_length], "NIL");
		ctx.write_length += 3;
		return;
	}

	ctx.wrdat_backing.emplace(std::move(dec));
	ctx.wrdat_content = &*ctx.wrdat_backing;
	ctx.wrdat_offset = 0;
	ctx.literal_len = ctx.wrdat_content->size();
	ctx.current_len = 0;
	ctx.write_length += sprintf(&ctx.write_buff[ctx.write_length], "~{%u}\r\n", ctx.literal_len);
	int len = MAX_LINE_LENGTH - ctx.write_length;
	if (len > ctx.literal_len)
		len = ctx.literal_len;
	memcpy(&ctx.write_buff[ctx.write_length], ctx.wrdat_content->data(), len);
	ctx.wrdat_offset += len;
	ctx.current_len += len;
	ctx.write_length += len;
	if (ctx.literal_len == len) {
		ctx.wrdat_content = nullptr;
		ctx.wrdat_backing.reset();
		ctx.literal_len = 0;
		ctx.current_len = 0;
	}
}

static int imap_parser_wrdat_retrieve(imap_context &ctx)
{
	auto pcontext = &ctx;
	int len;
	int line_length;
	char *last_line;
	char *ptr, *ptr1;

	while (true) {
		line_length = MAX_LINE_LENGTH - pcontext->write_length;
		if (line_length < 64)
			return IMAP_RETRIEVE_OK;
		/* make room for CRLF */
		line_length -= 2;
		auto copy_result = pcontext->stream.copyline(pcontext->write_buff +
		              pcontext->write_length, reinterpret_cast<unsigned int *>(&line_length));
		switch (copy_result) {
		default:
			continue;
		case scopy_result::end:
			return IMAP_RETRIEVE_TERM;
		case scopy_result::term:
			return IMAP_RETRIEVE_ERROR;
		case scopy_result::part:
			/*
			 * copyline may have cut the line at any byte, including
			 * inside (or before) a <<{file}…/<<{rfc822}… marker. The
			 * ok-branch below only recognizes a marker when the full
			 * `<<{` prefix is present at a known position, so any
			 * truncation — be it `<`, `<<`, `<<{f`, or within the
			 * filename/length — would leak the raw marker onto the
			 * wire. Whenever there is already buffered content to
			 * flush, rewind the stream and hand that content to the
			 * caller; the next retrieve call starts from an empty
			 * buffer large enough to hold the full line.
			 */
			if (pcontext->write_length > 0) {
				pcontext->stream.rewind_read_ptr(line_length);
				return IMAP_RETRIEVE_OK;
			}
			pcontext->write_length += line_length;
			return IMAP_RETRIEVE_OK;
		case scopy_result::ok:
			break;
		}
		last_line = pcontext->write_buff + pcontext->write_length;
		auto heredoc = strstr(last_line, "<<{");
		if (heredoc != nullptr) {
			auto ind = heredoc - last_line;
			line_length -= ind;
			last_line += ind;
			pcontext->write_length += ind;
		}
		if (line_length > 8 && 0 == strncmp(last_line, "<<{file}", 8)) {
			last_line[line_length] = '\0';
			if ((ptr = strchr(last_line + 8, '|')) == nullptr ||
			    (ptr1 = strchr(ptr + 1, '|')) == nullptr) {
				strcpy(&pcontext->write_buff[pcontext->write_length], "NIL");
				pcontext->write_length += 3;
			} else {
				*ptr = '\0';
				*ptr1 = '\0';
				ctx.wrdat_content = nullptr;
				ctx.wrdat_backing.reset();
				try {
					auto eml_path = ctx.maildir + "/eml/"s + (last_line + 8);
					ctx.wrdat_content = ctx.io_actor.get_full(eml_path);
					if (ctx.wrdat_content == nullptr) {
						ctx.wrdat_backing.emplace();
						imrpc_build_env();
						auto cl_0 = HX::make_scope_exit(imrpc_free_env);
						if (exmdb_client->imapfile_read(ctx.maildir, "eml",
						    &last_line[8], &*ctx.wrdat_backing))
							ctx.wrdat_content = &*ctx.wrdat_backing;
					}
				} catch (const std::bad_alloc &) {
					mlog(LV_ERR, "E-1466: ENOMEM");
				}
				if (ctx.wrdat_content == nullptr) {
					strcpy(&pcontext->write_buff[pcontext->write_length], "NIL");
					pcontext->write_length += 3;
				} else {
					ctx.wrdat_offset = strtoul(&ptr[1], nullptr, 0);
					if (ctx.wrdat_offset > ctx.wrdat_content->size()) {
						mlog(LV_ERR, "E-1758");
						ctx.wrdat_content = nullptr;
						ctx.wrdat_backing.reset();
						return IMAP_RETRIEVE_ERROR;
					}
					ctx.literal_len = std::min(static_cast<size_t>(strtoul(&ptr1[1], nullptr, 0)),
					                  ctx.wrdat_content->size() - ctx.wrdat_offset);
					pcontext->current_len = 0;
					pcontext->write_length += sprintf(&pcontext->write_buff[pcontext->write_length], "{%u}\r\n", pcontext->literal_len);
					len = MAX_LINE_LENGTH - pcontext->write_length;
					if (len > pcontext->literal_len)
						len = pcontext->literal_len;
					memcpy(&ctx.write_buff[ctx.write_length], &ctx.wrdat_content->operator[](ctx.wrdat_offset), len);
					ctx.wrdat_offset += len;
					pcontext->current_len += len;
					pcontext->write_length += len;
					if (pcontext->literal_len == len) {
						ctx.wrdat_content = nullptr;
						ctx.wrdat_backing.reset();
						pcontext->literal_len = 0;
						pcontext->current_len = 0;
					}
				}
			}
		} else if (line_length > 10 && 0 == strncmp(last_line, "<<{rfc822}", 10)) {
			last_line[line_length] = '\0';
			if ((ptr = strchr(last_line + 10, '|')) == nullptr ||
			    (ptr1 = strchr(ptr + 1, '|')) == nullptr) {
				strcpy(&pcontext->write_buff[pcontext->write_length], "NIL");
				pcontext->write_length += 3;
			} else {
				*ptr = '\0';
				*ptr1 = '\0';
				ctx.wrdat_content = nullptr;
				ctx.wrdat_backing.reset();
				try {
					auto eml_path = pcontext->maildir + "/tmp/imap.rfc822/"s + (last_line + 10);
					ctx.wrdat_content = ctx.io_actor.get_full(eml_path);
				} catch (const std::bad_alloc &) {
					mlog(LV_ERR, "E-1467: ENOMEM");
				}
				if (ctx.wrdat_content == nullptr) {
					strcpy(&pcontext->write_buff[pcontext->write_length], "NIL");
					pcontext->write_length += 3;
				} else {
					ctx.wrdat_offset = strtoul(&ptr[1], nullptr, 0);
					if (ctx.wrdat_offset > ctx.wrdat_content->size()) {
						mlog(LV_ERR, "E-1757");
						ctx.wrdat_content = nullptr;
						ctx.wrdat_backing.reset();
						return IMAP_RETRIEVE_ERROR;
					}
					ctx.literal_len = std::min(static_cast<size_t>(strtoul(&ptr1[1], nullptr, 0)),
					                  ctx.wrdat_content->size() - ctx.wrdat_offset);
					pcontext->current_len = 0;
					ctx.write_length += sprintf(&ctx.write_buff[ctx.write_length], "{%u}\r\n", ctx.literal_len);
					len = MAX_LINE_LENGTH - pcontext->write_length;
					if (len > pcontext->literal_len)
						len = pcontext->literal_len;
					memcpy(&ctx.write_buff[ctx.write_length], &ctx.wrdat_content->operator[](ctx.wrdat_offset), len);
					ctx.wrdat_offset += len;
					pcontext->current_len += len;
					pcontext->write_length += len;
					if (pcontext->literal_len == len) {
						ctx.wrdat_content = nullptr;
						ctx.wrdat_backing.reset();
						pcontext->literal_len = 0;
						pcontext->current_len = 0;
					}
				}
			}
		} else if (line_length > 7 && 0 == strncmp(last_line, "<<{bin}", 7)) {
			last_line[line_length] = '\0';
			wrdat_bin(ctx, last_line);
		} else {
			pcontext->write_length += line_length;
			strcpy(&pcontext->write_buff[pcontext->write_length], "\r\n");
			pcontext->write_length += 2;
		}
	}
}

static std::vector<imap_context *> *sh_query(const char *x)
{
	auto i = g_select_hash.find(x);
	return i == g_select_hash.end() ? nullptr : &i->second;
}

static bool bcast_touch2(const imap_context &current,
    const std::string &folder, const char *user_lo)
{
	std::unique_lock hl_hold(g_hash_lock);
	auto list = sh_query(user_lo);
	if (list == nullptr)
		return false;
	for (auto other : *list)
		if (&current != other &&
		    folder == other->selected_folder)
			other->async_change_mask |= REPORT_NEWMAIL;
	return true;
}

/*
 * The event bus does not loopback messages to the same connection id (PID),
 * so, generally, anything that needs to be conveyed to imapd sibling threads
 * we have to do via shared memory. Fair enough.
 *
 * But there is a caveat: exmdb actions loop do back as notifications to midb,
 * which in turn goes back imapd, like so:
 *
 * - imapd issues M-DELE command to midb
 * - midb issues delete_message EXRPC to exmdb
 * - exmdb notifies midb due to a mailbox-wide subscription midb asked for
 * - midb issues MESSAGE-EXPUNGED on the event bus
 * - imapd receives MESSAGE-EXPUNGED event
 *
 * imap:APPEND commands actually behaves similar, leading to a
 * FOLDER-TOUCH event coming back.
 *
 * Notifications arrive asynchronously though, and thus with a fair chance to
 * be "late", such that the EXPUNGE command would respond with fewer EXPUNGE
 * responses than the number of messages to delete.
 */

void imap_parser_bcast_touch(const imap_context *current, const char *username,
    const std::string &folder)
{
	char buff[1024];

	gx_strlcpy(buff, username, std::size(buff));
	HX_strlower(buff);
	if (!bcast_touch2(*current, folder, buff))
		return;
	snprintf(buff, 1024, "FOLDER-TOUCH %s %s", username, folder.c_str());
	system_services_broadcast_event(buff);
}

static void imap_parser_event_touch(const char *username, const char *folder)
{
	char temp_string[UADDR_SIZE];

	gx_strlcpy(temp_string, username, std::size(temp_string));
	HX_strlower(temp_string);
	std::unique_lock hl_hold(g_hash_lock);
	auto plist = sh_query(temp_string);
	if (plist == nullptr)
		return;
	for (auto other : *plist)
		if (folder == other->selected_folder)
			other->async_change_mask |= REPORT_NEWMAIL;
}

static void bcast_flags2(const imap_context &current, uint32_t uid,
    bcastfl is_flag, const char *user_lo)
{
	std::unique_lock hl_hold(g_hash_lock);
	auto plist = sh_query(user_lo);
	if (plist == nullptr)
		return;
	for (auto other : *plist) {
		if (&current == other && is_flag == bcastfl::include_self)
			continue;
		if (current.selected_folder != other->selected_folder)
			continue;
		other->f_flags.emplace(uid);
		other->async_change_mask |= REPORT_FLAGS;
	}
}

void imap_parser_bcast_flags(const imap_context &current, uint32_t uid,
    bcastfl is_flag) try
{
	char buff[1024];

	gx_strlcpy(buff, current.username, std::size(buff));
	HX_strlower(buff);
	bcast_flags2(current, uid, is_flag, buff);
	auto buf = "MESSAGE-UFLAG "s + current.username + " " +
	           current.selected_folder + " " + std::to_string(uid);
	system_services_broadcast_event(buf.c_str());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1468: ENOMEM");
}

static void imap_parser_event_flag(const char *username, const char *folder,
    uint32_t uid) try
{
	char temp_string[UADDR_SIZE];
	gx_strlcpy(temp_string, username, std::size(temp_string));
	HX_strlower(temp_string);
	std::unique_lock hl_hold(g_hash_lock);
	auto plist = sh_query(temp_string);
	if (plist == nullptr)
		return;
	for (auto other : *plist) {
		if (folder != other->selected_folder)
			continue;
		other->f_flags.emplace(uid);
		other->async_change_mask |= REPORT_FLAGS;
	}
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1087: ENOMEM");
}

static void bcast_expunge2(const char *user_lo,
    const std::vector<MITEM *> &exp_list, const std::string &folder)
{
	std::unique_lock hl_hold(g_hash_lock);
	auto ctx_list = sh_query(user_lo);
	if (ctx_list == nullptr)
		return;
	for (auto &other : *ctx_list) {
		if (folder != other->selected_folder)
			continue;
		for (auto p : exp_list)
			other->f_expunged_uids.emplace_back(p->uid);
		other->async_change_mask |= REPORT_EXPUNGE;
	}
}

void imap_parser_bcast_expunge(const imap_context &current,
    const std::vector<MITEM *> &exp_list, const std::string &folder) try
{
	char user_lo[UADDR_SIZE];
	gx_strlcpy(user_lo, current.username, std::size(user_lo));
	HX_strlower(user_lo);

	/* Distribute expunges via shared memory as mentioned earlier. */
	bcast_expunge2(user_lo, exp_list, folder);
	/* Bcast to other bus listeners (IOW, pop3) */
	auto cmd = "MESSAGE-EXPUNGE "s + user_lo + " " + folder + " ";
	auto csize = cmd.size();
	for (auto p : exp_list) {
		cmd.resize(csize);
		cmd += std::to_string(p->uid);
		system_services_broadcast_event(cmd.c_str());
	}
} catch (const std::bad_alloc &) {
}

void imap_parser_event_expunge(const char *user, const char *folder, unsigned int uid)
{
	/* This function is only called for events generated by non-imapd.. which is midb & pop3 */
	char user_lo[UADDR_SIZE];
	gx_strlcpy(user_lo, user, std::size(user_lo));
	HX_strlower(user_lo);

	std::unique_lock hl_hold(g_hash_lock);
	auto ctx_list = sh_query(user_lo);
	if (ctx_list == nullptr)
		return;
	for (auto other : *ctx_list) {
		if (folder != other->selected_folder)
			continue;
		other->f_expunged_uids.emplace_back(uid);
		other->async_change_mask |= REPORT_EXPUNGE;
	}
}

static void imap_parser_echo_expunges(imap_context &ctx, STREAM *stream,
    const std::vector<unsigned int> &exp_list) try
{
	std::vector<unsigned int> seqid_list;
	for (auto uid : exp_list) {
		auto item = ctx.contents.get_itemx(uid);
		if (item == nullptr)
			continue;
		seqid_list.emplace_back(item->id);
	}
	sort_unique(seqid_list);
	size_t elem = seqid_list.size();
	/* Use a higher-to-lower approach (cf. RFC 3501 §7.4.1) */
	while (elem-- > 0) {
		char buf[80];
		auto len = gx_snprintf(buf, std::size(buf), "* %u EXPUNGE\r\n", seqid_list[elem]);
		if (stream == nullptr)
			ctx.connection.write(buf, len);
		else if (stream->write(buf, len) != STREAM_WRITE_OK)
			break;
	}
} catch (const std::bad_alloc &) {
}

void imap_parser_echo_modify(imap_context *pcontext, STREAM *pstream,
    echomod se_flag)
{
	auto &ctx = *pcontext;
	int err;
	bool b_first;
	char buff[1024];
	decltype(pcontext->f_flags) f_flags;
	decltype(pcontext->f_expunged_uids) f_expunged;

	{
	std::unique_lock hl_hold(g_hash_lock);
	/*
	 * Test the mask under the lock. The event thread raises these bits
	 * while holding g_hash_lock (imap_parser_bcast_flags / event_expunge),
	 * so an unlocked pre-check could observe 0 and return in the window
	 * after the change was queued but before the bit became visible to
	 * this thread, dropping the notification for this command cycle.
	 */
	if (pcontext->async_change_mask == 0)
		return;
	/*
	 * RFC 3501 §7.4.1: an EXPUNGE response MUST NOT be sent while responding
	 * to FETCH/STORE/SEARCH. Leave the queued expunges (and the seq-number
	 * renumbering) pending for the next NOOP/CHECK/EXPUNGE/IDLE.
	 */
	if (se_flag == echomod::normal) {
		f_expunged = std::move(pcontext->f_expunged_uids);
		pcontext->async_change_mask &= ~REPORT_EXPUNGE;
	}
	f_flags = std::move(pcontext->f_flags);
	pcontext->async_change_mask &= ~(REPORT_FLAGS | REPORT_NEWMAIL);
	}

	imap_parser_echo_expunges(*pcontext, pstream, f_expunged);
	/*
	 * 3501 §7: "the server checks the mailbox for new messages as part of
	 * command execution. […] If new messages are found, the server sends
	 * untagged EXISTS and RECENT responses."
	 */
	if (pcontext->contents.refresh(*pcontext, pcontext->selected_folder,
	    f_expunged.size() > 0) == 0) {
		auto outlen = pcontext->enabled_rev2 ?
		          gx_snprintf(buff, std::size(buff), "* %zu EXISTS\r\n",
		          ctx.contents.n_exists()) :
		          gx_snprintf(buff, std::size(buff),
		          "* %zu EXISTS\r\n"
		          "* %u RECENT\r\n",
		          pcontext->contents.n_exists(),
		          pcontext->contents.n_recent);
		if (pstream == nullptr)
			pcontext->connection.write(buff, outlen);
		else if (pstream->write(buff, outlen) != STREAM_WRITE_OK)
			return;
	}

	for (auto uid : f_flags) {
		auto item = pcontext->contents.get_itemx(uid);
		if (item == nullptr)
			continue;
		unsigned int flag_bits = 0;
		std::string keywords;
		if (midb_agent::get_flags(pcontext->maildir,
		    pcontext->selected_folder, item->mid, &flag_bits,
		    &err, &keywords) != MIDB_RESULT_OK)
			continue;
		/*
		 * Announce a keyword to the _receiving_ session before this
		 * async FETCH shows it (covers the cross-session case where
		 * another connection introduced it).
		 */
		if (!keywords.empty()) {
			auto line = icp_make_kwannounce_line(*pcontext, keywords);
			if (line.size() > 0) {
				if (pstream == nullptr)
					pcontext->connection.write(line.c_str(), line.size());
				else
					pstream->write(line.c_str(), line.size());
			}
		}
		auto outlen = gx_snprintf(buff, std::size(buff), "* %d FETCH (FLAGS (", item->id);
		b_first = false;
		if (!ctx.enabled_rev2 && flag_bits & FLAG_RECENT) {
			outlen += gx_snprintf(&buff[outlen], std::size(buff) - outlen, "\\Recent");
			b_first = true;
		}
		if (flag_bits & FLAG_ANSWERED) {
			if (b_first)
				buff[outlen++] = ' ';
			outlen += gx_snprintf(&buff[outlen], std::size(buff) - outlen, "\\Answered");
			b_first = true;
		}
		if (flag_bits & FLAG_FLAGGED) {
			if (b_first)
				buff[outlen++] = ' ';
			outlen += gx_snprintf(&buff[outlen], std::size(buff) - outlen, "\\Flagged");
			b_first = true;
		}
		if (flag_bits & FLAG_DELETED) {
			if (b_first)
				buff[outlen++] = ' ';
			outlen += gx_snprintf(&buff[outlen], std::size(buff) - outlen, "\\Deleted");
			b_first = true;
		}
		if (flag_bits & FLAG_SEEN) {
			if (b_first)
				buff[outlen++] = ' ';
			outlen += gx_snprintf(&buff[outlen], std::size(buff) - outlen, "\\Seen");
			b_first = true;
		}
		if (flag_bits & FLAG_DRAFT) {
			if (b_first)
				buff[outlen++] = ' ';
			outlen += gx_snprintf(&buff[outlen], std::size(buff) - outlen, "\\Draft");
		}
		if (flag_bits & FLAG_FORWARDED) {
			if (b_first)
				buff[outlen++] = ' ';
			outlen += gx_snprintf(&buff[outlen], std::size(buff) - outlen, "$Forwarded");
			b_first = true;
		}
		if (!keywords.empty()) {
			if (b_first)
				buff[outlen++] = ' ';
			outlen += gx_snprintf(&buff[outlen], std::size(buff) - outlen, "%s", keywords.c_str());
		}
		outlen += gx_snprintf(&buff[outlen], std::size(buff) - outlen, "))\r\n");
		if (pstream == nullptr)
			pcontext->connection.write(buff, outlen);
		else if (pstream->write(buff, outlen) != STREAM_WRITE_OK)
			return;
	}
}

SCHEDULE_CONTEXT **imap_parser_get_contexts_list()
{
	return g_context_list2.data();
}

static int imap_parser_dispatch_cmd2(std::span<std::string> argv,
    imap_context &ctx)
{
	assert(argv.size() >= 2);
	auto pcontext = &ctx;
	char reply_buff[1024];
	static constexpr std::pair<const char *, int (*)(std::span<std::string>, imap_context &)> proc[] = {
		{"APPEND", icp_append},
		{"AUTHENTICATE", icp_authenticate},
		{"CAPABILITY", icp_capability},
		{"CHECK", icp_check},
		{"CLOSE", icp_close},
		{"COPY", icp_copy},
		{"CREATE", icp_create},
		{"DELETE", icp_delete},
		{"ENABLE", icp_enable},
		{"EXAMINE", icp_examine},
		{"EXPUNGE", icp_expunge},
		{"FETCH", icp_fetch},
		{"ID", icp_id},
		{"IDLE", icp_idle},
		{"LIST", icp_list},
		{"LOGIN", icp_login},
		{"LOGOUT", icp_logout},
		{"LSUB", icp_lsub},
		{"MOVE", icp_move},
		{"NAMESPACE", icp_namespace},
		{"NOOP", icp_noop},
		{"RENAME", icp_rename},
		{"SEARCH", icp_search},
		{"SELECT", icp_select},
		{"STARTTLS", icp_starttls},
		{"STATUS", icp_status},
		{"STORE", icp_store},
		{"SUBSCRIBE", icp_subscribe},
		{"UNSELECT", icp_unselect},
		{"UNSUBSCRIBE", icp_unsubscribe},
		{"XLIST", icp_xlist},
	}, proc_uid[] = {
		{"COPY", icp_uid_copy},
		{"EXPUNGE", icp_uid_expunge},
		{"FETCH", icp_uid_fetch},
		{"MOVE", icp_uid_move},
		{"SEARCH", icp_uid_search},
		{"STORE", icp_uid_store},
	};

	auto scmp = [](decltype(*proc) &p, const char *cmd) STATIC_IN_CXX23 { return strcasecmp(p.first, cmd) < 0; };
	if (argv.size() >= 3 && strcasecmp(argv[1].c_str(), "UID") == 0) {
		auto it = std::lower_bound(std::begin(proc_uid), std::end(proc_uid), argv[2].c_str(), scmp);
		if (it != std::end(proc_uid) && strcasecmp(argv[2].c_str(), it->first) == 0)
			return it->second(argv, *pcontext);
	} else {
		auto it = std::lower_bound(std::begin(proc), std::end(proc), argv[1].c_str(), scmp);
		if (it != std::end(proc) && strcasecmp(argv[1].c_str(), it->first) == 0)
			return it->second(argv, *pcontext);
	}

	auto imap_reply_str = resource_get_imap_code(1800, 1);
	auto string_length = gx_snprintf(reply_buff, std::size(reply_buff), "%s %s", argv[0].c_str(), imap_reply_str);
	pcontext->connection.write(reply_buff, string_length);
	return DISPATCH_CONTINUE;
}

static int imap_parser_dispatch_cmd(std::span<std::string> argv, imap_context &ctx) try
{
	assert(argv.size() >= 2);
	const bool credentials = strcasecmp(argv[1].c_str(), "LOGIN") == 0 ||
	                         strcasecmp(argv[1].c_str(), "AUTHENTICATE") == 0;
	/* Command handlers may modify arguments; copy only noncredential commands for logging. */
	std::vector<std::string> argv_copy;
	auto ac_clean = HX::make_scope_exit([&]() {
		for (auto &arg : argv_copy)
			safe_memset(arg.data(), 0, arg.size());
		if (credentials) {
			/* Parsed strings own copies; preserve only the public tag and command. */
			for (size_t i = 2; i < argv.size(); ++i)
				safe_memset(argv[i].data(), 0, argv[i].size());
			imap_scrub_buffer(ctx.command_buffer, std::size(ctx.command_buffer));
			imap_scrub_buffer(ctx.read_buffer + ctx.read_offset,
			                  std::size(ctx.read_buffer) - ctx.read_offset);
		}
	});
	if (g_imapcmd_debug != 0 && !credentials)
		argv_copy.assign(argv.begin(), argv.end());
	auto ret = imap_parser_dispatch_cmd2(argv, ctx);
	auto code = ret & DISPATCH_VALMASK;
	if (g_imapcmd_debug >= 2 || (g_imapcmd_debug >= 1 && code != 0 && code != 1700)) {
		fprintf(stderr, "[%s]:%hu %s ", ctx.connection.client_addr,
			ctx.connection.client_port, ctx.username);
		if (credentials) {
			fprintf(stderr, "< AUTH ****: ret=%xh code=%u\n", ret, code);
		} else {
			fprintf(stderr, "<");
			for (const auto &a : argv_copy)
				fprintf(stderr, " %s", a.empty() ? "\"\"" : a.c_str());
			fprintf(stderr, ": ret=%xh code=%u\n", ret, code);
		}
	}
	return icp_dval(argv.size() > 0 ? argv[0].c_str() : nullptr, ctx, ret);
} catch (const std::bad_alloc &) {
	return icp_dval(argv.size() > 0 ? argv[0].c_str() : nullptr, ctx, 1915);
}

imap_context::imap_context()
{
	auto pcontext = this;
    pcontext->connection.sockd = -1;
	imap_scrub_buffer(command_buffer, std::size(command_buffer));
	imap_scrub_buffer(read_buffer, std::size(read_buffer));
}

void imap_context::clear()
{
	auto pcontext = this;
	auto &ctx = *pcontext;
	pcontext->connection.reset();
	pcontext->proto_stat = iproto_stat::none;
	pcontext->sched_stat = isched_stat::none;
	ctx.enabled_rev2 = false;
	ctx.wrdat_content = nullptr;
	ctx.wrdat_backing.reset();
	pcontext->mid.clear();
	pcontext->write_buff = nullptr;
	pcontext->write_length = 0;
	pcontext->write_offset = 0;
	pcontext->selected_time = {};
	pcontext->selected_folder.clear();
	pcontext->b_readonly = false;
	pcontext->tag_string[0] = '\0';
	pcontext->command_len = 0;
	/* context is reused later, so clear the buffers fully */
	imap_scrub_buffer(pcontext->command_buffer, std::size(pcontext->command_buffer));
	pcontext->read_offset = 0;
	imap_scrub_buffer(pcontext->read_buffer, std::size(pcontext->read_buffer));
	pcontext->literal_ptr = nullptr;
	pcontext->literal_len = 0;
	pcontext->current_len = 0;
	pcontext->stream.clear();
	pcontext->f_flags.clear();
	pcontext->f_expunged_uids.clear();
	pcontext->contents.clear();
	pcontext->saved_uids.clear();
	pcontext->fstream.reset();
	ctx.authenticated_actor[0] = '\0';
	pcontext->announced_keywords.clear();
	/*
	 * Drop any pending async bits so a freshly pooled context does not
	 * start out flagged for a notification it has no queued changes for.
	 */
	pcontext->async_change_mask.store(0, std::memory_order_relaxed);
	pcontext->auth_times = 0;
	pcontext->username[0] = '\0';
	pcontext->maildir[0] = '\0';
}

static void *imps_thrwork(void *argp)
{
	pthread_setname_np(pthread_self(), "imps_thrwork");
	int peek_len;
	char tmp_buff;

	while (!g_parser_stop) {
		imap_context *ptail = nullptr, *pcontext = nullptr;
		{
			std::unique_lock ll_hold(g_list_lock);
			if (g_sleeping_list.size() > 0)
				ptail = g_sleeping_list.back();
		}
		if (ptail == nullptr) {
			usleep(100000);
			continue;
		}

		do {
			{
				std::unique_lock ll_hold(g_list_lock);
				if (g_sleeping_list.size() > 0) {
					pcontext = g_sleeping_list.front();
					g_sleeping_list.erase(g_sleeping_list.begin());
				} else {
					pcontext = nullptr;
				}
			}
			if (pcontext == nullptr)
				break;
			if (pcontext->sched_stat == isched_stat::idling) {
				if (pcontext->async_change_mask != 0) {
					pcontext->sched_stat = isched_stat::notifying;
					contexts_pool_wakeup_context(pcontext, sctx_status::turning);
					if (pcontext == ptail)
						break;
					continue;
				}
			}
			peek_len = recv(pcontext->connection.sockd, &tmp_buff, 1, MSG_PEEK);
			if (1 == peek_len) {
				contexts_pool_wakeup_context(pcontext, sctx_status::turning);
			} else if (peek_len < 0) {
				auto current_time = tp_now();
				if (current_time - pcontext->connection.last_timestamp >= g_autologout_time) {
					pcontext->sched_stat = isched_stat::autologout;
					contexts_pool_wakeup_context(pcontext, sctx_status::turning);
				} else {
					std::unique_lock ll_hold(g_list_lock);
					g_sleeping_list.emplace_back(pcontext);
				}
			} else {
				pcontext->sched_stat = isched_stat::disconnected;
				contexts_pool_wakeup_context(pcontext, sctx_status::turning);
			}
		} while (pcontext != ptail);
		usleep(100000);
	}
	return nullptr;
}

void imap_parser_log_info(imap_context *ctx, int level, const char *format, ...)
{
	char log_buf[2048];
	va_list ap;

	va_start(ap, format);
	vsnprintf(log_buf, sizeof(log_buf) - 1, format, ap);
	va_end(ap);
	log_buf[sizeof(log_buf) - 1] = '\0';
	const auto &co = ctx->connection;
	mlog(level, "rhost=[%s]:%hu user=%s %s", co.client_addr, co.client_port,
		ctx->username, log_buf);

}

static void imap_parser_event_proc(char *line)
{
	char *argv[4]{};
	if (g_imapcmd_debug >= 2)
		mlog(LV_DEBUG, "imapd-async-input: %s", line);
	auto argc = HX_split_fixed(line, " ", std::size(argv), argv);
	if (argc < 1)
		return;
	if (strcasecmp(argv[0], "FOLDER-TOUCH") == 0) {
		if (argc < 3)
			return;
		imap_parser_event_touch(argv[1], argv[2]);
	} else if (strcasecmp(argv[0], "MESSAGE-UFLAG") == 0) {
		if (argc < 4)
			return;
		imap_parser_event_flag(argv[1], argv[2], strtoul(argv[3], nullptr, 0));
	} else if (strcasecmp(argv[0], "MESSAGE-EXPUNGE") == 0) {
		if (argc < 4)
			return;
		imap_parser_event_expunge(argv[1], argv[2], strtoul(argv[3], nullptr, 0));
	}
}

static void add_select2(imap_context &ctx, const char *user_lo)
{
	std::unique_lock hl_hold(g_hash_lock);
	auto ctx_list = sh_query(user_lo);
	if (ctx_list != nullptr) {
		/* Ensure the memory block pointed to by ctx is not going by accidents */
		static_assert(!std::is_move_constructible_v<imap_context>);
		static_assert(!std::is_move_assignable_v<imap_context>);
		ctx_list->emplace_back(&ctx);
		return;
	}
	if (g_select_hash.size() > g_context_num)
		return;
	auto xpair = g_select_hash.emplace(user_lo, std::vector<imap_context *>());
	auto &list = xpair.first->second;
	list.emplace_back(&ctx);
}

void imap_parser_add_select(imap_context *pcontext)
{
	char temp_string[UADDR_SIZE];

	gx_strlcpy(temp_string, pcontext->username, std::size(temp_string));
	HX_strlower(temp_string);
	pcontext->selected_time = tp_now();
	add_select2(*pcontext, temp_string);
	system_services_broadcast_select(pcontext->username, pcontext->selected_folder);
}

static bool remove_select2(imap_context &ctx, const char *user_lo)
{
	std::unique_lock hl_hold(g_hash_lock);
	auto list = sh_query(user_lo);
	if (list == nullptr)
		return true;
	std::erase(*list, &ctx);
	if (list->size() == 0) {
		g_select_hash.erase(user_lo);
		return true;
	}
	ctx.async_change_mask = 0;
	ctx.f_flags.clear();
	ctx.f_expunged_uids.clear();
	for (auto other : *list)
		if (ctx.selected_folder == other->selected_folder)
			return false;
	return true;
}

void imap_parser_remove_select(imap_context *pcontext)
{
	char temp_string[UADDR_SIZE];

	pcontext->selected_time = {};
	gx_strlcpy(temp_string, pcontext->username, std::size(temp_string));
	HX_strlower(temp_string);
	if (remove_select2(*pcontext, temp_string))
		system_services_broadcast_unselect(pcontext->username, pcontext->selected_folder);
}

namespace {
struct bk {
	std::string user, dir, folder;
};
}

static std::vector<bk> scan_t1()
{
	std::vector<bk> temp_file;
	std::unique_lock hl_hold(g_hash_lock);
	auto cur_time = tp_now();

	try {
		for (const auto &xpair : g_select_hash) {
			auto plist = &xpair.second;
			for (auto ctx : *plist) {
				if (cur_time - ctx->selected_time <= SELECT_INTERVAL)
					continue;
				temp_file.emplace_back(ctx->username,
					ctx->maildir, ctx->selected_folder);
				ctx->selected_time = cur_time;
			}
		}
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "E-1816: ENOMEM");
	}
	return temp_file;
}

static struct timespec chrono_to_sys(time_duration d)
{
	using namespace std::chrono;
	struct timespec r;
	auto s = floor<seconds>(d);
	r.tv_sec  = s.count();
	r.tv_nsec = duration_cast<nanoseconds>(d - s).count();
	return r;
}

static void *imps_scanwork(void *argp)
{
	int err_num;

	while (!g_parser_stop) {
		auto wait_for = chrono_to_sys(SCAN_INTERVAL);
		clock_nanosleep(CLOCK_MONOTONIC, 0, &wait_for, nullptr);
		for (const auto &e : scan_t1()) {
			system_services_broadcast_select(e.user.c_str(), e.folder);
			midb_agent::ping_mailbox(e.dir.c_str(), &err_num);
		}
	}
	return nullptr;
}

void imap_parser_safe_write(imap_context *pcontext, const void *pbuff, size_t count)
{
	int opt;

	/* set socket to block mode */
	opt = fcntl(pcontext->connection.sockd, F_GETFL, 0);
	opt &= (~O_NONBLOCK);
	if (fcntl(pcontext->connection.sockd, F_SETFL, opt) < 0)
		mlog(LV_WARN, "W-1365: fcntl: %s", strerror(errno));
	/* end of set mode */
	pcontext->connection.write(pbuff, count);
	/* set the socket back to non-block mode */
	opt |= O_NONBLOCK;
	if (fcntl(pcontext->connection.sockd, F_SETFL, opt) < 0)
		mlog(LV_WARN, "W-1366: fcntl: %s", strerror(errno));
	/* end of set mode */
}
