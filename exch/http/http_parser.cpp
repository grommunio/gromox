// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
/* http parser is a module, which first read data from socket, parses rpc over http and
   relay the stream to pdu processor. it also process other http request
 */ 
#ifdef HAVE_CONFIG_H
#	include "config.h"
#endif
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>
#include <arpa/inet.h>
#include <fmt/format.h>
#ifdef HAVE_GSSAPI
#	include <gssapi/gssapi.h>
#endif
#include <libHX/endian.h>
#include <libHX/io.h>
#include <libHX/misc.h>
#include <libHX/proc.h>
#include <libHX/scope.hpp>
#include <libHX/socket.h>
#include <libHX/string.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30000000L
#	define WITH_SSLPROV 1
#	include <openssl/provider.h>
#endif
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <gromox/atomic.hpp>
#include <gromox/clock.hpp>
#include <gromox/config_file.hpp>
#include <gromox/cryptoutil.hpp>
#include <gromox/defs.h>
#include <gromox/fileio.h>
#include <gromox/hpm_common.h>
#include <gromox/http.hpp>
#include <gromox/listener_ctx.hpp>
#include <gromox/mail_func.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/threads_pool.hpp>
#include <gromox/util.hpp>
#include "auth_policy.hpp"
#include "cache.hpp"
#include "fastcgi.hpp"
#include "hpm_processor.hpp"
#include "http_parser.hpp"
#include "pdu_ndr.hpp"
#include "rewrite.hpp"
#include "resource.hpp"
#include "system_services.hpp"
#include "../oidc_bridge.hpp"
#if (defined(LIBRESSL_VERSION_NUMBER) && LIBRESSL_VERSION_NUMBER < 0x2090000fL) || \
    (defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER < 0x1010000fL)
#	define OLD_SSL 1
#endif
#define	MAX_RECLYING_REMAINING						0x4000000

#define OUT_CHANNEL_MAX_LENGTH						0x40000000
#define TOSEC(x) static_cast<long>(std::chrono::duration_cast<std::chrono::seconds>(x).count())

using namespace std::string_literals;
using namespace gromox;

enum {
	M_UNSPECIFIED_CONN, M_UNENCRYPTED_CONN, M_TLS_CONN,
};

static constexpr time_duration OUT_CHANNEL_MAX_WAIT = std::chrono::seconds(10);
static constexpr char uri_autod_xml[] = "/autodiscover/autodiscover.xml";

static std::string_view http_oidc_host(const http_request &request)
{
	auto it = request.f_others.find("Host");
	return it == request.f_others.end() ? std::string_view{} : it->second;
}

static bool is_autodiscover_xml(const char *uri)
{
	auto z = sizeof(uri_autod_xml) - 1;
	return strncasecmp(uri, uri_autod_xml, z) == 0 &&
	       (uri[z] == '\0' || uri[z] == '/' || uri[z] == '?');
}

namespace {

class VCONN_REF;

struct http_parser {
	http_parser(size_t context_num, time_duration timeout, int max_auth_times, int block_auth_fail, bool support_tls, const char *certificate_path, const char *cb_passwd, const char *key_path);
	~http_parser();
	int run();
	VCONN_REF get_vconnection(const char *host, int port, const char *cookie);
	ssize_t readsock(http_context *, const char *tag, void *buf, unsigned int size);

	int auth_finalize(http_context &, const char *);
	int auth_krb(http_context &ctx, std::string_view input, std::string &output);
	int auth_exthelper(http_context &, const std::string &proc, const char *input, std::string &output);
	tproc_status auth_spnego(http_context &ctx, const char *past_method);
	tproc_status auth_basic(http_context *, const char *);
	tproc_status auth_bearer(http_context *, const char *);
	tproc_status auth(http_context &ctx);

	tproc_status http_end(http_context *);
	tproc_status initssl(http_context *);
	tproc_status rdhead_no(http_context *, char *, unsigned int);
	tproc_status rdhead_mt(http_context *, char *, unsigned int);
	tproc_status rdhead_st(http_context *, ssize_t);
	tproc_status rdhead(http_context *);
	tproc_status rdbody_nochan2(http_context *);
	tproc_status rdbody_nochan(http_context *);
	tproc_status rdbody(http_context *);
	tproc_status wrrep(http_context *);
	tproc_status wrrep_nobuf(http_context *);
	tproc_status waitinchannel(http_context *, rpc_out_channel *);
	tproc_status waitrecycled(http_context *, rpc_out_channel *);
	tproc_status wait(http_context *);
	void vconnection_async_reply(const char *, int, const char *, dcerpc_call *);

#ifdef WITH_SSLPROV
	struct sslfree2 : public sslfree {
		using sslfree::operator();
		STATIC_IN_CXX23 inline void operator()(OSSL_PROVIDER *x) CONST_BEFORE_CXX23 { OSSL_PROVIDER_unload(x); }
	};
	std::unique_ptr<OSSL_PROVIDER, sslfree2> sslprov_default, sslprov_legacy;
#endif
	size_t g_context_num = 0;
	gromox::atomic_bool g_async_stop{false};
	bool g_support_tls = false;
	SSL_CTX *g_ssl_ctx = nullptr;
	int g_max_auth_times = 0;
	int g_block_auth_fail = 0;
	time_duration g_timeout;
	std::unique_ptr<http_context[]> g_context_list;
	std::vector<schedule_context *> g_context_list2;
	std::string g_certificate_path, g_private_key_path, g_certificate_passwd;
	std::unique_ptr<std::mutex[]> g_ssl_mutex_buf;
	std::mutex g_vconnection_lock; /* protects g_vconnection_hash */
	std::unordered_map<std::string, std::shared_ptr<virtual_connection>> g_vconnection_hash;
	std::string gss_helper_program;
};

/* A wrapper for exclusive access to a virtual_connection. */
class VCONN_REF {
	public:
	VCONN_REF() = default;
	explicit VCONN_REF(std::shared_ptr<virtual_connection> p) :
		pvconnection(std::move(p)), m_hold(pvconnection->lock)
	{}
	~VCONN_REF() { put(); }
	NOMOVE(VCONN_REF);
	bool operator==(std::nullptr_t) const { return pvconnection == nullptr; }
	void put();
	auto operator->() { return pvconnection.operator->(); }

	private:
	std::shared_ptr<virtual_connection> pvconnection;
	std::optional<std::lock_guard<std::mutex>> m_hold;
};

}

std::string g_http_remote_host_hdr;
static std::mutex g_remote_host_trusted_lock;
static std::vector<struct in6_addr> g_remote_host_trusted;
unsigned int g_http_debug;
size_t g_rqbody_flush_size, g_rqbody_max_size;
bool g_enforce_auth;
time_duration g_http_basic_auth_validity;
static thread_local http_context *g_context_key;

/* Parse an IP address and spit it out as in6_addr. */
static bool http_parse_addr(const char *s, struct in6_addr &a)
{
	if (inet_pton(AF_INET6, s, &a) == 1)
		return true;
	struct in_addr a4;
	if (inet_pton(AF_INET, s, &a4) != 1)
		return false;
	a = {};
	a.s6_addr[10] = a.s6_addr[11] = 0xFF;
	memcpy(&a.s6_addr[12], &a4, sizeof(a4));
	return true;
}

/* Replace the list of http_remote_host_trusted. On error, the old list stays. */
bool http_parser_set_remote_host_trusted(const char *list) try
{
	std::vector<struct in6_addr> v;
	for (auto &&s : gx_split_ws(list)) {
		struct in6_addr a;
		if (!http_parse_addr(s.c_str(), a)) {
			mlog(LV_ERR, "http_remote_host_trusted: \"%s\" is not an IP address", s.c_str());
			return false;
		}
		v.emplace_back(a);
	}
	std::lock_guard hold(g_remote_host_trusted_lock);
	g_remote_host_trusted = std::move(v);
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static bool http_remote_host_trusted(const char *peer)
{
	struct in6_addr a;
	if (!http_parse_addr(peer, a))
		return false;
	std::lock_guard hold(g_remote_host_trusted_lock);
	for (const auto &t : g_remote_host_trusted)
		if (memcmp(&t, &a, sizeof(t)) == 0)
			return true;
	return false;
}

static std::optional<http_parser> g_parser;
static listener_ctx http_listen_ctx;

static void http_parser_context_clear(http_context *pcontext);

static void httpctx_report(const http_context &ctx, size_t i)
{
	auto &cn = ctx.connection;
	if (cn.sockd < 0)
		return;
	mlog(LV_INFO, "%-3zu  %-2d  [%s]:%hu->[%s]:%hu", i, cn.sockd,
	        cn.client_addr, cn.client_port, cn.server_addr, cn.server_port);
	const char *chtyp;
	switch (ctx.channel_type) {
	using enum hchannel_type;
	case none: chtyp = "NONE"; break;
	case in:   chtyp = "IN";   break;
	case out:  chtyp = "OUT";  break;
	default:   chtyp = "?";    break;
	}
	mlog(LV_INFO, "   %4s  [%s]:%hu  %s",
		chtyp, ctx.host, ctx.port, ctx.username);
}

void http_report()
{
	/* There is no lock surrounding these structures, and they can be in an undefined state */
	mlog(LV_INFO, "HTTP Contexts:");
	mlog(LV_INFO, "Ctx  fd  src->host");
	mlog(LV_INFO, "   ChTy  RPCEndpoint, Username");
	mlog(LV_INFO, "-------------------------------------------------------------------------------");
	for (size_t i = 0; i < g_parser->g_context_num; ++i)
		httpctx_report(g_parser->g_context_list[i], i);
}

void http_parser_init(size_t context_num, time_duration timeout,
	int max_auth_times, int block_auth_fail, bool support_tls,
	const char *certificate_path, const char *cb_passwd,
	const char *key_path)
{
	g_parser.emplace(context_num, timeout, max_auth_times, block_auth_fail,
		support_tls, certificate_path, cb_passwd, key_path);
}

http_parser::http_parser(size_t context_num, time_duration timeout,
	int max_auth_times, int block_auth_fail, bool support_tls,
	const char *certificate_path, const char *cb_passwd,
	const char *key_path)
{
    g_context_num           = context_num;
    g_timeout               = timeout;
	g_max_auth_times        = max_auth_times;
	g_block_auth_fail       = block_auth_fail;
	g_support_tls = support_tls;
	g_async_stop = false;
	
	if (!support_tls)
		return;
	g_certificate_path = certificate_path;
	if (cb_passwd != nullptr)
		g_certificate_passwd = cb_passwd;
	else
		g_certificate_passwd.clear();
	g_private_key_path = key_path;
	gss_helper_program = g_config_file->get_value("gss_program");
}

#ifdef OLD_SSL
static void http_parser_ssl_locking(int mode, int n, const char *file, int line)
{
	if (mode & CRYPTO_LOCK)
		g_ssl_mutex_buf[n].lock();
	else
		g_ssl_mutex_buf[n].unlock();
}

static void http_parser_ssl_id(CRYPTO_THREADID* id)
{
	CRYPTO_THREADID_set_numeric(id, static_cast<uintptr_t>(pthread_self()));
}
#endif

virtual_connection::~virtual_connection()
{
	if (pprocessor != nullptr)
		pprocessor->wait_for_asyncs();
}

int http_parser_run()
{
	return g_parser->run();
}

int http_parser::run()
{
	SSL_library_init();
	OpenSSL_add_all_algorithms();
#ifdef WITH_SSLPROV
	sslprov_default.reset(OSSL_PROVIDER_load(nullptr, "default"));
	sslprov_legacy.reset(OSSL_PROVIDER_load(nullptr, "legacy"));
	if (sslprov_legacy == nullptr)
		mlog(LV_ERR, "openssl \"legacy\" provider not available; Outlook 2010 won't be able to login");
#endif
	if (g_support_tls) {
		SSL_load_error_strings();
		g_ssl_ctx = SSL_CTX_new(SSLv23_server_method());
		if (NULL == g_ssl_ctx) {
			mlog(LV_ERR, "http_parser: failed to init TLS context");
			return -1;
		}
		if (g_certificate_passwd.size() > 0)
			SSL_CTX_set_default_passwd_cb_userdata(g_ssl_ctx,
				deconst(g_certificate_passwd.c_str()));
		auto sloglevel = reinterpret_cast<void *>(static_cast<uintptr_t>(LV_ERR));
		for (const auto &file : gx_split(g_certificate_path, ':')) {
			if (SSL_CTX_use_certificate_chain_file(g_ssl_ctx,
			    file.c_str()) <= 0) {
				mlog(LV_ERR, "http_parser: failed to use certificate file \"%s\":", file.c_str());
				ERR_print_errors_cb(ssllog, sloglevel);
				return -2;
			}
		}
		for (const auto &file : gx_split(g_private_key_path, ':')) {
			if (SSL_CTX_use_PrivateKey_file(g_ssl_ctx,
			    file.c_str(), SSL_FILETYPE_PEM) <= 0) {
				mlog(LV_ERR, "Failed use private key file %s (details on stderr)", file.c_str());
				ERR_print_errors_fp(stderr);
				return -3;
			}
		}
		if (1 != SSL_CTX_check_private_key(g_ssl_ctx)) {
			mlog(LV_ERR, "http_parser: private key does not match certificate:");
			ERR_print_errors_cb(ssllog, sloglevel);
			return -4;
		}
		auto mp = g_config_file->get_value("tls_min_proto");
		if (mp != nullptr && tls_set_min_proto(g_ssl_ctx, mp) != 0) {
			mlog(LV_ERR, "http_parser: tls_min_proto value \"%s\" rejected", mp);
			return -4;
		}
		tls_set_renego(g_ssl_ctx);
		try {
			g_ssl_mutex_buf = std::make_unique<std::mutex[]>(CRYPTO_num_locks());
		} catch (const std::bad_alloc &) {
			mlog(LV_ERR, "http_parser: failed to allocate TLS locking buffer");
			return -5;
		}
#ifdef OLD_SSL
		CRYPTO_THREADID_set_callback(http_parser_ssl_id);
		CRYPTO_set_locking_callback(http_parser_ssl_locking);
#endif
	}
	try {
		g_context_list = std::make_unique<http_context[]>(g_context_num);
		g_context_list2.resize(g_context_num);
		for (size_t i = 0; i < g_context_num; ++i) {
			g_context_list[i].context_id = i;
			g_context_list2[i] = &g_context_list[i];
		}
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "http_parser: failed to allocate HTTP contexts");
        return -8;
    }
    return 0;
}

void http_parser_stop()
{
	g_parser->g_async_stop = true;
	g_parser.reset();
}

http_parser::~http_parser()
{
	g_context_list2.clear();
	g_context_list.reset();
	{
		std::lock_guard lk(g_vconnection_lock); /* shut up cov-scan */
		g_vconnection_hash.clear();
	}
	if (g_support_tls && g_ssl_ctx != nullptr)
		SSL_CTX_free(g_ssl_ctx);
	if (g_support_tls && g_ssl_mutex_buf != nullptr) {
		CRYPTO_set_id_callback(NULL);
		CRYPTO_set_locking_callback(NULL);
	}
}

int http_parser_threads_event_proc(int action)
{
	return 0;
}

int http_parser_get_context_socket(const schedule_context *ctx)
{
	return static_cast<const http_context *>(ctx)->connection.sockd;
}

time_point http_parser_get_context_timestamp(const schedule_context *ctx)
{
	return static_cast<const http_context *>(ctx)->connection.last_timestamp;
}

VCONN_REF http_parser::get_vconnection(const char *host,
    int port, const char *conn_cookie)
{
	std::shared_ptr<virtual_connection> vc;
	char tmp_buff[384];
	
	snprintf(tmp_buff, std::size(tmp_buff), "%s:%d:%s", conn_cookie, port, host);
	HX_strlower(tmp_buff);
	std::unique_lock vhold(g_vconnection_lock);
	auto it = g_vconnection_hash.find(tmp_buff);
	if (it != g_vconnection_hash.end())
		return VCONN_REF(it->second);
	return {};
}

void VCONN_REF::put()
{
	if (pvconnection == nullptr)
		return;
	auto &vc = *pvconnection;
	bool unused = vc.pcontext_in == nullptr && vc.pcontext_out == nullptr;
	m_hold.reset();
	if (unused) {
		/* A channel may have attached while no lock was held. */
		auto &hash = g_parser->g_vconnection_hash;
		std::lock_guard vc_hold(g_parser->g_vconnection_lock);
		std::lock_guard hold(vc.lock);
		auto it = hash.find(vc.hash_key);
		if (it != hash.end() && it->second == pvconnection &&
		    vc.pcontext_in == nullptr && vc.pcontext_out == nullptr)
			hash.erase(it);
	}
	pvconnection.reset();
}

static char *
http_parser_request_head(http_request::other_map &m, const char *k)
{
	auto i = m.find(k);
	return i != m.end() ? i->second.data() : nullptr;
}

/**
 * Trim data to the left of the current stream position. Semantically like {
 * memmove(&data[0], &data[current_pos], total_size - current_pos);
 * total_size -= current_pos; current_pos = 0; }
 */
static int http_parser_reconstruct_stream(STREAM &stream_src)
{
	int size1;
	int size1_used;
	STREAM stream_dst;
	auto pstream_src = &stream_src, pstream_dst = &stream_dst;
	int size = STREAM_BLOCK_SIZE;
	auto pbuff = pstream_src->get_read_buf(reinterpret_cast<unsigned int *>(&size));
	if (NULL == pbuff) {
		stream_src = std::move(stream_dst);
		return 0;
	}
	size1 = STREAM_BLOCK_SIZE;
	auto pbuff1 = pstream_dst->get_write_buf(reinterpret_cast<unsigned int *>(&size1));
	/*
	 * do not need to check the pbuff pointer because it will
	 * never be NULL because of stream's characteristic
	 */
	size1_used = 0;
	do {
		if (size <= size1 - size1_used) {
			memcpy(pbuff1, pbuff, size);
			size1_used += size;
		} else {
			auto size_copied = size1 - size1_used;
			memcpy(static_cast<char *>(pbuff1) + size1_used, pbuff, size_copied);
			size1 = STREAM_BLOCK_SIZE;
			pstream_dst->fwd_write_ptr(STREAM_BLOCK_SIZE);
			pbuff1 = pstream_dst->get_write_buf(reinterpret_cast<unsigned int *>(&size1));
			if (pbuff1 == nullptr)
				return -1;
			size1_used = size - size_copied;
			memcpy(pbuff1, static_cast<char *>(pbuff) + size_copied, size1_used);
		}
		size = STREAM_BLOCK_SIZE;
		pbuff = pstream_src->get_read_buf(reinterpret_cast<unsigned int *>(&size));
	} while (NULL != pbuff);
	pstream_dst->fwd_write_ptr(size1_used);
	auto tl = pstream_dst->get_total_length();
	stream_src = std::move(stream_dst);
	return tl;
}

static const char *status_text(http_status s)
{
	switch (s) {
	using enum http_status;
	case not_modified: return "Not Modified";
	case bad_request: return "Bad Request";
	case unauthorized: return "Unauthorized";
	case forbidden: return "Forbidden";
	case not_found: return "Not Found";
	case method_not_allowed: return "Method Not Allowed";
	case timeout: return "Request Timeout";
	case payload_too_large: return "Content Too Large";
	case uri_too_long: return "URI Too Long";
	case range_insatisfiable: return "Range Not Satisfiable";
	case too_many_ranges: return "Too Many Ranges";
	case not_impl: return "Not Implemented";
	case bad_gateway: return "Bad FCGI Gateway";
	case service_unavailable: return "Service Unavailable";
	case resources_exhausted: return "Resources Exhausted";
	case gateway_timeout: return "Gateway Timeout";
	default: return "Server Error";
	}
}

std::string http_make_err_response(const http_context &ctx, http_status code)
{
	if (static_cast<int>(code) < 0)
		/* see http.hpp for meaning */
		code = static_cast<http_status>(-static_cast<int>(code));
	auto msg = status_text(code);
	if (static_cast<int>(code) >= 1000)
		code = static_cast<http_status>(static_cast<int>(code) / 10);
	char dstring[32];
	make_rfc_date(dstring, std::size(dstring));
	auto rsp = fmt::format(
		"HTTP/1.1 {} {}\r\n"
		"Date: {}\r\n"
		"Content-Length: {}\r\n"
	        "Content-Type: text/plain; charset=utf-8\r\n"
		"Connection: {}\r\n",
		static_cast<int>(code), msg, dstring, strlen(msg) + 2,
		ctx.b_close ? "close" : "keep-alive");
	if (!ctx.b_close)
		rsp += fmt::format("Keep-Alive: timeout={}\r\n", TOSEC(g_parser->g_timeout));
	if (code == http_status::unauthorized) {
		auto policy = http_auth_policy_for(*g_config_file, *g_gxconfig, ctx.request.f_request_uri);
		if (policy.bearer)
			rsp += http_bearer_challenge(*g_gxconfig, ctx.auth_method == auth_method::bearer,
			       oidc_authorization_uri(http_oidc_host(ctx.request)));
		if (policy.basic)
			rsp += "WWW-Authenticate: Basic realm=\"msrpc realm\", charset=\"utf-8\"\r\n";
		if (policy.spnego) {
			if (ctx.auth_method == auth_method::negotiate_b64 && !ctx.last_gss_output.empty())
				rsp += "WWW-Authenticate: Negotiate " + ctx.last_gss_output + "\r\n";
			else if (ctx.auth_method == auth_method::negotiate && !ctx.last_gss_output.empty())
				rsp += "WWW-Authenticate: Negotiate " +
				       base64_encode(ctx.last_gss_output) + "\r\n";
			else
				rsp += "WWW-Authenticate: Negotiate\r\n";
		}
		/* The EWS Managed API probes without credentials */
		if (is_autodiscover_xml(ctx.request.f_request_uri.c_str()))
			rsp += "X-SOAP-Enabled: True\r\n";
	}
	rsp += "\r\n";
	rsp += msg;
	rsp += "\r\n";
	return rsp;
}

static tproc_status http_done(http_context *ctx, http_status code) try
{
	ctx->b_close = TRUE; /* rdbody not consumed yet */
	if (static_cast<int>(code) < 0)
		code = static_cast<http_status>(-static_cast<int>(code));
	if (hpm_processor_is_in_charge(ctx))
		hpm_processor_insert_ctx(ctx);
	else if (mod_fastcgi_is_in_charge(ctx))
		mod_fastcgi_insert_ctx(ctx);
	else if (mod_cache_is_in_charge(ctx))
		mod_cache_insert_ctx(ctx);
	auto rsp = http_make_err_response(*ctx, code);
	ctx->stream_out.clear();
	ctx->stream_out.write(rsp.c_str(), rsp.size());
	ctx->total_length = rsp.size();
	ctx->bytes_rw = 0;
	ctx->sched_stat = hsched_stat::wrrep;
	return tproc_status::loop;
} catch (const std::bad_alloc &) {
	ctx->b_close = TRUE;
	ctx->total_length = 0;
	ctx->bytes_rw = 0;
	ctx->sched_stat = hsched_stat::wrrep;
	return tproc_status::loop;
}

tproc_status http_parser::http_end(http_context *ctx)
{
	if (hpm_processor_is_in_charge(ctx))
		hpm_processor_insert_ctx(ctx);
	else if (mod_fastcgi_is_in_charge(ctx))
		mod_fastcgi_insert_ctx(ctx);
	else if (mod_cache_is_in_charge(ctx))
		mod_cache_insert_ctx(ctx);

	if (ctx->pchannel != nullptr) {
		auto &chan = ctx->pchannel;
		auto conn = get_vconnection(ctx->host,
			    ctx->port, chan->connection_cookie);
		if (conn != nullptr) {
			if (ctx->channel_type == hchannel_type::in) {
				if (conn->pcontext_in == ctx)
					conn->pcontext_in = nullptr;
				/*
				 * If this context died during a recycle handshake, it
				 * may (also) be published as the designated successor.
				 * Leaving that pointer dangling lets a later
				 * activate_inrecycling dereference a freed context.
				 */
				if (conn->pcontext_insucc == ctx)
					conn->pcontext_insucc = nullptr;
			}
			if (ctx->channel_type == hchannel_type::out) {
				if (conn->pcontext_out == ctx)
					conn->pcontext_out = nullptr;
				if (conn->pcontext_outsucc == ctx)
					conn->pcontext_outsucc = nullptr;
			}
			conn.put();
		}
		ctx->pchannel.reset();
	}

	ctx->connection.reset();
	http_parser_context_clear(ctx);
	return tproc_status::close;
}

/**
 * Returns
 * %cont:		context need continue to be processed
 * %idle:		empty loop
 * %polling_rdonly:	put the socket into epoll queue
 * %polling_wronly:	put the socket into epoll queue
 * %sleeping:		need to sleep the context
 * %close:		need to cose the context
 */
tproc_status http_parser::initssl(http_context *pcontext)
{
	if (NULL == pcontext->connection.ssl) {
		pcontext->connection.ssl = SSL_new(g_ssl_ctx);
		if (NULL == pcontext->connection.ssl) {
			mlog(LV_ERR, "E-1185: ENOMEM");
			return http_done(pcontext, http_status::enomem_CL);
		}
		SSL_set_fd(pcontext->connection.ssl, pcontext->connection.sockd);
	}
	if (SSL_accept(pcontext->connection.ssl) >= 0) {
		pcontext->sched_stat = hsched_stat::rdhead;
		return tproc_status::cont;
	}
	auto ssl_errno = SSL_get_error(pcontext->connection.ssl, -1);
	if (ssl_errno != SSL_ERROR_WANT_READ && ssl_errno != SSL_ERROR_WANT_WRITE) {
		unsigned long e;
		char buf[256];
		while ((e = ERR_get_error()) != 0) {
			ERR_error_string_n(e, buf, std::size(buf));
			mlog(LV_DEBUG, "SSL_accept [%s]: %s", pcontext->connection.client_addr, buf);
		}
		return tproc_status::runoff;
	}
	auto current_time = tp_now();
	if (current_time - pcontext->connection.last_timestamp < g_timeout)
		return tproc_status::polling_rdonly;
	pcontext->log(LV_DEBUG, "I-1920: timeout");
	return http_done(pcontext, http_status::timeout);
}

static enum http_method http_method_lookup(const char *s)
{
	/* Ordered by approximate use count */
#define E(k, v) if (strcasecmp(s, #k) == 0) return http_method::v;
	E(GET, get)
	E(POST, post)
	E(HEAD, head)
	E(RPC_IN_DATA, rpcin)
	E(RPC_OUT_DATA, rpcout)
	E(OPTIONS, options)
	E(PUT, put)
	E(DELETE, xdelete)
	E(PATCH, patch)
	return *s != '\0' ? http_method::other : http_method::none;
#undef E
}

/**
 * (No request line with method has been seen yet) - Read a HTTP request line.
 */
tproc_status http_parser::rdhead_no(http_context *pcontext, char *line,
    unsigned int line_length)
{
	auto &ctx = *pcontext;
	auto first_space = static_cast<char *>(memchr(line, ' ', line_length));
	if (first_space == nullptr) {
		pcontext->log(LV_DEBUG, "D-2320: request line missing a URI");
		return http_done(pcontext, http_status::bad_request_CL);
	}
	size_t method_len = first_space - line;
	if (method_len >= std::size(pcontext->request.method)) {
		pcontext->log(LV_DEBUG, "I-1922: request method error");
		return http_done(pcontext, http_status::bad_request_CL);
	}

	memcpy(pcontext->request.method, line, method_len);
	pcontext->request.method[method_len] = '\0';
	pcontext->request.imethod = http_method_lookup(pcontext->request.method);
	auto second_space = static_cast<char *>(memchr(&first_space[1], ' ', line_length - method_len - 1));
	if (second_space == nullptr) {
		pcontext->log(LV_DEBUG, "D-1923: request line without HTTP version");
		return http_done(pcontext, http_status::bad_request_CL);
	}
	size_t path_len = second_space - &first_space[1];
	size_t prot_len = line_length - (&second_space[6] - line);
	if (strncasecmp(&second_space[1], "HTTP/1.1", 8) == 0 &&
	    (second_space[9] == '\r' || second_space[9] == '\n' || second_space[9] == '\0')) {
		pcontext->b_close = false;
	} else if (strncasecmp(&second_space[1], "HTTP/1.0", 8) == 0 &&
	    (second_space[9] == '\r' || second_space[9] == '\n' || second_space[9] == '\0')) {
		pcontext->b_close = TRUE;
	} else {
		pcontext->log(LV_DEBUG, "I-1924: unrecognized HTTP protocol %.*s",
			static_cast<int>(prot_len), &second_space[1]);
		return http_done(pcontext, http_status::bad_request_CL);
	}
	if (path_len == 0)
		return http_done(pcontext, http_status::bad_request_CL);
	if (path_len >= http_request::uri_limit)
		return http_done(pcontext, http_status::uri_too_long_CL);
	if (!mod_rewrite_process(&first_space[1],
	    path_len, pcontext->request.f_request_uri)) {
		pcontext->request.f_request_uri = std::string_view(&first_space[1], path_len);
	} else if (ctx.request.f_request_uri.size() == 0) {
		ctx.log(LV_ERR, "mod_rewrite left a zero-length URI");
		return http_done(pcontext, http_status::bad_request_CL);
		/*
		 * Since mod_rewrite_process uses a uri_limit-long buffer, size
		 * won't be exceeded anymore.
		 */
	}
	memcpy(pcontext->request.version, &second_space[6], prot_len);
	pcontext->request.version[prot_len] = '\0';
	return tproc_status::runoff;
}

/**
 * (A HTTP request line with method has been seen) - Read header line(s)
 */
tproc_status http_parser::rdhead_mt(http_context *pcontext, char *line,
    unsigned int line_length) try
{
	auto &ctx = *pcontext;
	auto ptoken = static_cast<char *>(memchr(line, ':', line_length));
	if (NULL == ptoken) {
		pcontext->log(LV_DEBUG, "D-1925: request header has no colon");
		return http_done(pcontext, http_status::bad_request_CL);
	}
	char field_name[64];
	size_t tmp_len = ptoken - line;
	if (tmp_len == 0)
		return http_done(pcontext, http_status::bad_request_CL);
	if (tmp_len > std::size(field_name) - 1) {
		pcontext->log(LV_DEBUG, "%s: request header %.*s too long", __func__,
			static_cast<int>(std::max(tmp_len, static_cast<size_t>(64))), line);
		return http_done(pcontext, http_status::bad_request_CL);
	}
	memcpy(field_name, line, tmp_len);
	field_name[tmp_len] = '\0';
	HX_strrtrim(field_name);
	HX_strltrim(field_name);

	ptoken++;
	while (static_cast<size_t>(ptoken - line) < line_length) {
		if (*ptoken != ' ' && *ptoken != '\t')
			break;
		ptoken++;
	}
	tmp_len = line_length - static_cast<size_t>(ptoken - line);
	const bool public_oidc = oidc_http_public_request(ctx.request.f_request_uri);
	if (public_oidc || (oidc_bridge_enabled() && strcasecmp(field_name, "Host") == 0)) {
		/* The bridge rejects ambiguity only in the headers it consumes. */
		bool consumed = false;
		for (auto name : {"Host", "Content-Length", "Content-Type", "Transfer-Encoding",
		     "Authorization", "X-MS-RefreshTokenCredential", "X-MS-DeviceCredential"})
			consumed |= strcasecmp(field_name, name) == 0;
		if ((consumed && ctx.request.f_others.count(field_name)) ||
		    (public_oidc && (strcasecmp(field_name, "Transfer-Encoding") == 0 ||
		                     strcasecmp(field_name, "Authorization") == 0)))
			return http_done(pcontext, http_status::bad_request_CL);
		ctx.request.f_others[field_name] = std::string_view(ptoken, tmp_len);
	}
	if (0 == strcasecmp(field_name, "Host")) {
		char input[264]{}; /* [255long.name]:12345 */
		if (tmp_len >= sizeof(input)) {
			ctx.log(LV_DEBUG, "Host field of HTTP request too long");
			return http_done(pcontext, http_status::bad_request_CL);
		}
		strncpy(input, ptoken, tmp_len);
		char domain[256];
		*domain = '\0';
		if (HX_addrport_split(input, domain, std::size(domain), nullptr) > 0)
			ctx.request.f_host = domain;
	} else if (0 == strcasecmp(field_name, "User-Agent")) {
		pcontext->request.f_user_agent = std::string_view(ptoken, tmp_len);
	} else if (0 == strcasecmp(field_name, "Accept")) {
		pcontext->request.f_accept = std::string_view(ptoken, tmp_len);
	} else if (0 == strcasecmp(field_name,
		"Accept-Language")) {
		pcontext->request.f_accept_language = std::string_view(ptoken, tmp_len);
	} else if (0 == strcasecmp(field_name,
		"Accept-Encoding")) {
		pcontext->request.f_accept_encoding = std::string_view(ptoken, tmp_len);
	} else if (0 == strcasecmp(field_name,
		"Content-Type")) {
		pcontext->request.f_content_type = std::string_view(ptoken, tmp_len);
	} else if (0 == strcasecmp(field_name,
		"Content-Length")) {
		if (tmp_len >= 32) {
			ctx.log(LV_DEBUG, "Content-Length too long");
			return http_done(&ctx, http_status::bad_request_CL);
		}
		std::string s(ptoken, tmp_len);
		char *end = nullptr;
		ctx.request.content_len = strtoull(s.c_str(), &end, 10);
		if (end == nullptr || *end != '\0')
			return http_done(pcontext, http_status::bad_request_CL);
	} else if (0 == strcasecmp(field_name,
		"Transfer-Encoding")) {
		std::string s(ptoken, tmp_len);
		ctx.request.b_chunked = strcasecmp(s.c_str(), "chunked") == 0;
	} else if (0 == strcasecmp(field_name, "Cookie")) {
		auto &j = pcontext->request.f_cookie;
		if (!j.empty())
			j += "; ";
		j.append(ptoken, tmp_len);
	} else if (g_http_remote_host_hdr.size() > 0 &&
	    strcasecmp(field_name, g_http_remote_host_hdr.c_str()) == 0) {
		auto &cn = pcontext->connection;
		/*
		 * proxy_port is 0 until the header is accepted for the first
		 * time on this connection. Then proxy_addr keeps the socket
		 * peer for the subsequent requests (proxies reuse connections
		 * for different clients). gromox-http examines the peer on
		 * each request, because SIGHUP can change the list.
		 */
		const char *peer = cn.proxy_port != 0 ? cn.proxy_addr : cn.client_addr;
		if (http_remote_host_trusted(peer)) {
			if (cn.proxy_port == 0) {
				gx_strlcpy(cn.proxy_addr, cn.client_addr, std::size(cn.proxy_addr));
				cn.proxy_port = cn.client_port;
			}
			snprintf(cn.client_addr, std::size(cn.client_addr), "%.*s", static_cast<int>(tmp_len), ptoken);
			cn.client_port = 0;
		} else {
			if (cn.proxy_port != 0) {
				/* The list does not have the peer: use the peer again */
				gx_strlcpy(cn.client_addr, cn.proxy_addr, std::size(cn.client_addr));
				cn.client_port = cn.proxy_port;
				*cn.proxy_addr = '\0';
				cn.proxy_port = 0;
			}
			if (g_http_debug)
				pcontext->log(LV_DEBUG, "%s ignored: peer is not in http_remote_host_trusted",
					g_http_remote_host_hdr.c_str());
		}
	} else {
		if (strcasecmp(field_name, "Connection") == 0 &&
		    strncasecmp(ptoken, "keep-alive", tmp_len) == 0)
			/* for "Connection: Upgrade",
				we treat it as "close" */
			pcontext->b_close = FALSE;
		if (strcasecmp(field_name, "Connection") == 0 &&
		    strncasecmp(ptoken, "close", tmp_len) == 0)
			pcontext->b_close = TRUE;
		pcontext->request.f_others[field_name] = std::string_view(ptoken, tmp_len);
	}
	return tproc_status::runoff;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1085: ENOMEM");
	return http_done(pcontext, http_status::enomem_CL);
}

tproc_status http_parser::auth_basic(http_context *pcontext, const char *token) try
{
	auto &ctx = *pcontext;
	auto now = tp_now();
	if (ctx.prev_auth_status == http_status::ok &&
	    ctx.prev_auth_method == auth_method::basic &&
	    now - ctx.auth_ts < g_http_basic_auth_validity &&
	    strcmp(ctx.prev_auth_token, token) == 0) {
		/*
		 * The exact same Authorization line was used as previously,
		 * skip out on calling crypt() repeatedly for auth_validity
		 * time.
		 */
		ctx.auth_status = http_status::ok;
		ctx.auth_method = auth_method::basic;
		return tproc_status::runoff;
	}

	auto decoded = base64_decode(token);
	auto p = strchr(decoded.data(), ':');
	if (p == nullptr)
		return tproc_status::runoff;
	*p++ = '\0';
	gx_strlcpy(ctx.username, decoded.data(), std::size(ctx.username));
	gx_strlcpy(ctx.password, p, std::size(ctx.password));
	pcontext->auth_method = auth_method::basic;
	const char *auth_user = pcontext->username;
	std::string imp_store, imp_auth;
	bool is_impersonation = false;
	if (is_autodiscover_xml(pcontext->request.f_request_uri.c_str()) &&
	    parse_impersonation_address(pcontext->username, imp_store, imp_auth,
	    is_impersonation) && is_impersonation)
		auth_user = imp_auth.c_str();
	if (!system_services_judge_user(auth_user)) {
		pcontext->log(LV_DEBUG,
			"user %s is denied by user filter",
			auth_user);
		pcontext->auth_status = http_status::service_unavailable;
		return tproc_status::runoff;
	}

	sql_meta_result mres;
	if (system_services_auth_login(auth_user, pcontext->password,
	    WANTPRIV_BASIC, mres)) {
		/* Success */
		gx_strlcpy(pcontext->username, mres.username.c_str(), std::size(pcontext->username));
		gx_strlcpy(pcontext->maildir, mres.maildir.c_str(), std::size(pcontext->maildir));
		gx_strlcpy(pcontext->lang, mres.lang.c_str(), std::size(pcontext->lang));
		if ('\0' == pcontext->maildir[0]) {
			pcontext->log(LV_ERR, "maildir for \"%s\" absent: %s",
				pcontext->username, mres.errstr.c_str());
			pcontext->auth_status = http_status::service_unavailable;
			return tproc_status::runoff;
		}

		if (*pcontext->lang == '\0')
			gx_strlcpy(pcontext->lang, znul(g_config_file->get_value("user_default_lang")), sizeof(pcontext->lang));
		pcontext->auth_status = http_status::ok;
		ctx.auth_ts = now;
		gx_strlcpy(ctx.prev_auth_token, token, std::size(ctx.prev_auth_token));
		pcontext->log(LV_DEBUG, "htp_auth success");
		return tproc_status::runoff;
	}

	pcontext->auth_status = http_status::unauthorized;
	pcontext->log(LV_WARN, "HTTP auth rejected: %s", mres.errstr.c_str());
	pcontext->auth_times ++;
	if (pcontext->auth_times >= g_max_auth_times)
		system_services_ban_user(auth_user, g_block_auth_fail);
	return tproc_status::runoff;
} catch (const std::bad_alloc &) {
	pcontext->b_close = TRUE;
	pcontext->total_length = 0;
	pcontext->bytes_rw = 0;
	pcontext->sched_stat = hsched_stat::wrrep;
	return tproc_status::loop;
}

tproc_status http_parser::auth_bearer(http_context *pcontext, const char *token) try
{
	auto &ctx = *pcontext;
	while (HX_isspace(*token))
		++token;
	/*
	 * Empty bearer probe (Outlook capability hint, MS-OXCMAPIHTTP). Leave
	 * auth_method unset so the standard 401 path emits a
	 * plain Bearer challenge without an `error="invalid_token"` parameter.
	 */
	if (*token == '\0') {
		ctx.auth_status = http_status::unauthorized;
		return tproc_status::runoff;
	}
	pcontext->auth_method = auth_method::bearer;
	/*
	 * Outlook repeats the same token on every request. Like Basic, skip
	 * signature verification and the mailbox lookup for a short while.
	 * Only a digest of the token is kept, which fits prev_auth_token.
	 */
	unsigned char digest[SHA256_DIGEST_LENGTH];
	SHA256(reinterpret_cast<const unsigned char *>(token), strlen(token), digest);
	auto token_hash = bin2hex(digest, sizeof(digest));
	auto now = tp_now();
	if (ctx.prev_auth_status == http_status::ok &&
	    ctx.prev_auth_method == auth_method::bearer &&
	    now - ctx.auth_ts < g_http_basic_auth_validity &&
	    token_hash == ctx.prev_auth_token) {
		ctx.auth_status = http_status::ok;
		return tproc_status::runoff;
	}
	if (system_services_auth_login_oidc == nullptr) {
		pcontext->log(LV_ERR, "OIDC authentication service unavailable");
		ctx.auth_status = http_status::unauthorized;
		return tproc_status::runoff;
	}

	sql_meta_result mres;
	if (!system_services_auth_login_oidc(token, WANTPRIV_BASIC, mres)) {
		pcontext->auth_status = http_status::unauthorized;
		pcontext->log(LV_WARN, "HTTP bearer auth rejected: %s", mres.errstr.c_str());
		/* There is no user to ban, so an abusive connection is closed instead. */
		if (++pcontext->auth_times >= g_max_auth_times)
			pcontext->b_close = TRUE;
		return tproc_status::runoff;
	}
	if (!system_services_judge_user(mres.username.c_str())) {
		pcontext->log(LV_DEBUG, "user %s is denied by user filter", mres.username.c_str());
		pcontext->auth_status = http_status::service_unavailable;
		return tproc_status::runoff;
	}
	gx_strlcpy(pcontext->username, mres.username.c_str(), std::size(pcontext->username));
	gx_strlcpy(pcontext->maildir, mres.maildir.c_str(), std::size(pcontext->maildir));
	gx_strlcpy(pcontext->lang, mres.lang.c_str(), std::size(pcontext->lang));
	*pcontext->password = '\0';
	if ('\0' == pcontext->maildir[0]) {
		pcontext->log(LV_ERR, "maildir for \"%s\" absent: %s",
			pcontext->username, mres.errstr.c_str());
		pcontext->auth_status = http_status::service_unavailable;
		return tproc_status::runoff;
	}
	if (*pcontext->lang == '\0')
		gx_strlcpy(pcontext->lang, znul(g_config_file->get_value("user_default_lang")), sizeof(pcontext->lang));
	pcontext->auth_status = http_status::ok;
	ctx.auth_ts = now;
	gx_strlcpy(ctx.prev_auth_token, token_hash.c_str(), std::size(ctx.prev_auth_token));
	pcontext->log(LV_DEBUG, "htp_bearer success: %s", pcontext->username);
	return tproc_status::runoff;
} catch (const std::bad_alloc &) {
	return http_done(pcontext, http_status::enomem_CL);
}

static void ntlm_stop(struct HXproc &pi)
{
	if (pi.p_pid <= 0)
		return;
	if (pi.p_stdin >= 0)
		close(pi.p_stdin);
	if (pi.p_stdout >= 0)
		close(pi.p_stdout);
	if (pi.p_stderr >= 0)
		close(pi.p_stderr);
	kill(pi.p_pid, SIGKILL);
	waitpid(pi.p_pid, nullptr, 0);
	pi.p_pid = 0;
}

int http_parser::auth_finalize(http_context &ctx, const char *user)
{
	sql_meta_result mres;
	auto err = mysql_adaptor_meta(user, 0, mres);
	if (err != 0) {
		mlog(LV_DEBUG, "ntlm/krb auth success on \"%s\", but not found in Gromox", user);
		return 0;
	}
	gx_strlcpy(ctx.username, mres.username.c_str(), std::size(ctx.username));
	*ctx.password = '\0';
	gx_strlcpy(ctx.maildir, mres.maildir.c_str(), std::size(ctx.maildir));
	if (*ctx.maildir == '\0') {
		ctx.log(LV_ERR, "maildir for \"%s\" absent: %s",
			ctx.username, mres.errstr.c_str());
		return -1;
	}
	gx_strlcpy(ctx.lang, mres.lang.c_str(), std::size(ctx.lang));
	if (*ctx.lang == '\0')
		gx_strlcpy(ctx.lang, znul(g_config_file->get_value("user_default_lang")), sizeof(ctx.lang));
	return 1;
}

int http_parser::auth_exthelper(http_context &ctx, const std::string &prog,
    const char *encinput, std::string &gss_output)
{
	auto encsize = strlen(encinput);
	auto &pinfo = ctx.ntlm_proc;
	gss_output.clear();

	if (pinfo.p_pid <= 0) {
		auto args = HX_split(prog.c_str(), " ", nullptr, 0);
		auto cl_0 = HX::make_scope_exit([=]() { HX_zvecfree(args); });
		pinfo.p_flags = HXPROC_STDIN | HXPROC_STDOUT | HXPROC_STDERR;
		auto ret = HXproc_run_async(&args[0], &pinfo);
		if (ret < 0) {
			mlog(LV_ERR, "execv ntlm_auth: %s", strerror(-ret));
			return -1;
		}
		if (HXio_fullwrite(pinfo.p_stdin, "YR ", 3) < 0) {
			mlog(LV_ERR, "write ntlm_auth: %s", strerror(errno));
			return -1;
		}
	} else {
		if (HXio_fullwrite(pinfo.p_stdin, "KK ", 3) < 0) {
			mlog(LV_ERR, "write ntlm_auth: %s", strerror(errno));
			return -1;
		}
	}
	if (HXio_fullwrite(pinfo.p_stdin, encinput, encsize) < 0 ||
	    HXio_fullwrite(pinfo.p_stdin, "\n", 1) < 0) {
		mlog(LV_ERR, "write ntlm_auth: %s", strerror(errno));
		return -1;
	}

	struct pollfd pfd[] = {{pinfo.p_stdout, POLLIN}, {pinfo.p_stderr, POLLIN}};
	std::string output, errbuf;
	gss_output.clear();
 retry:
	auto nl_pos = errbuf.rfind('\n');
	if (nl_pos != errbuf.npos) {
		mlog(LV_DEBUG, "ntlm_auth(stderr): %.*s", static_cast<int>(nl_pos), errbuf.c_str());
		errbuf.erase(0, nl_pos + 1);
		goto retry;
	}
	nl_pos = output.find('\n');
	if (nl_pos == output.npos) {
		/* Line on stdout not complete yet, read more */
		auto ret = poll(pfd, std::size(pfd), 10 * 1000);
		if (ret < 0) {
			if (errno == EINTR)
				goto retry;
			mlog(LV_INFO, "ntlm_auth poll: %s", strerror(errno));
			return -1;
		} else if (ret == 0) {
			mlog(LV_INFO, "ntlm_auth poll timeout");
			return -1;
		}

		char buf[4096];
		if (pfd[1].revents & POLLIN) {
			/* Drain stderr first */
			auto bytes = read(pinfo.p_stderr, buf, std::size(buf) - 1);
			if (bytes > 0)
				errbuf.append(buf, bytes);
		}
		if (pfd[0].revents & POLLIN) {
			auto bytes = read(pinfo.p_stdout, buf, std::size(buf) - 1);
			if (bytes < 0) {
				mlog(LV_ERR, "ntlm_auth(stdout) error: %s", strerror(errno));
				return -1;
			} else if (bytes == 0) {
				mlog(LV_ERR, "ntlm_auth(stdout) EOF");
				return -1;
			}
			output.append(buf, bytes);
		}
		goto retry;
	}

	if (output[0] == 'T' && output[1] == 'T' && HX_isspace(output[2])) { // TT
		gss_output.assign(&output[3], &output[nl_pos]);
		return -99; /* MOAR */
	}
	std::string_view thisline(&output[0], &output[nl_pos]);
	if (output[0] == 'A' && output[1] == 'F' && HX_isspace(output[2])) { // AF
		/*
		 * squid-2.5-style
		 *
		 * The AF response contains the winbind (Unix-side) username.
		 * Depending on smb.conf "winbind use default domain", this can
		 * be just "user5", or it can be "DOMAIN\user5". Either way, an
		 * altnames entry is needed for this.
		 *
		 * samba's ntlm_auth returns "AF username".
		 * squid's negotiate_wrapper_auth returns "AF = username".
		 */
		auto v = gx_split(thisline, ' ');
		if (v.size() == 0)
			return -1;
		return auth_finalize(ctx, v.back().c_str());
	} else if (output[0] == 'O' && output[1] == 'K' && HX_isspace(output[2])) {
		/* squid-3.4-style */
		auto v = gx_split(thisline, ' ');
		for (auto &&elem : v)
			if (strncmp(elem.c_str(), "user=", 5) == 0)
				return auth_finalize(ctx, &elem[5]);
		mlog(LV_DEBUG, "ext_helper(%d): no user= parameter found in response", static_cast<int>(pinfo.p_pid));
		return -1;
	} else if (output[0] == 'N' && output[1] == 'A') {
		return 0;
	}
	return -1;
}

#ifdef HAVE_GSSAPI
const char gss_display_status_fail_message[] = "Call to gss_display_status failed. Reason: ";

static void krblog2(const char *msg, OM_uint32 code, OM_uint32 type)
{
	gss_buffer_desc gss_msg = GSS_C_EMPTY_BUFFER;
	OM_uint32 status = 0, context = 0;
	do {
		auto result = gss_display_status(&status, code, type,
		              GSS_C_NULL_OID, &context, &gss_msg);
		if (result == GSS_S_COMPLETE)
			mlog(LV_WARN, "E-9996: %s: %s", msg, static_cast<const char *>(gss_msg.value));
		else if (result == GSS_S_BAD_MECH)
			mlog(LV_WARN, "E-9995: %s: %s", gss_display_status_fail_message,
				"unsupported mechanism type was requested.");
		else if (result == GSS_S_BAD_STATUS)
			mlog(LV_WARN, "E-9994: %s: %s", gss_display_status_fail_message,
				"status value was not recognized, or the status type was neither GSS_C_GSS_CODE nor GSS_C_MECH_CODE.");
		gss_release_buffer(&status, &gss_msg);
	} while (context != 0);
}

static void krblog(const char* msg, OM_uint32 major, OM_uint32 minor)
{
	krblog2(msg, major, GSS_C_GSS_CODE);
	krblog2(msg, minor, GSS_C_MECH_CODE);
}

/**
 * returns negative for complete failure, returns 0 for auth-unsuccesful, 1 for
 * auth-success, 99 for GSS continue.
 */
int http_parser::auth_krb(http_context &ctx, std::string_view input,
    std::string &output)
{
	OM_uint32 status{};
	gss_name_t gss_srv_name{}, gss_username{};
	gss_buffer_desc gss_input_buf{}, gss_user_buf{}, gss_output_token{};
	auto cl_0 = HX::make_scope_exit([&]() { ctx.clear_gss(); });
	auto cl_1 = HX::make_scope_exit([&]() {
		if (gss_output_token.length != 0)
			gss_release_buffer(&status, &gss_output_token);
		if (gss_user_buf.length != 0)
			gss_release_buffer(&status, &gss_user_buf);
		if (gss_username != GSS_C_NO_NAME)
			gss_release_name(&status, &gss_username);
		if (gss_srv_name != GSS_C_NO_NAME)
			gss_release_name(&status, &gss_srv_name);
	});

	if (ctx.m_gss_srv_creds == GSS_C_NO_CREDENTIAL) {
		ctx.m_gss_ctx = GSS_C_NO_CONTEXT;
		auto p = g_config_file->get_value("http_krb_service_principal");
		if (p != nullptr && *p != '\0') {
			gss_input_buf.value  = deconst(p);
			gss_input_buf.length = strlen(p);
			auto ret = gss_import_name(&status, &gss_input_buf,
				   GSS_C_NT_HOSTBASED_SERVICE, &gss_srv_name);
			if (ret != GSS_S_COMPLETE) {
				krblog("Unable to import server name", ret, status);
				return 0;
			}
		} else {
			gss_srv_name = GSS_C_NO_NAME;
		}
		auto ret = gss_acquire_cred(&status, gss_srv_name,
		           GSS_C_INDEFINITE, GSS_C_NO_OID_SET, GSS_C_ACCEPT,
		           &ctx.m_gss_srv_creds, nullptr, nullptr);
		if (ret != GSS_S_COMPLETE) {
			krblog("Unable to acquire credentials handle", ret, status);
			return 0;
		}
	}

	gss_input_buf.value  = deconst(input.data());
	gss_input_buf.length = input.size();
	auto ret = gss_accept_sec_context(&status, &ctx.m_gss_ctx,
	           ctx.m_gss_srv_creds, &gss_input_buf, GSS_C_NO_CHANNEL_BINDINGS,
	           &gss_username, nullptr, &gss_output_token, nullptr, nullptr, nullptr);
	if (gss_output_token.length != 0)
		output.assign(static_cast<const char *>(gss_output_token.value), gss_output_token.length);
	else
		output.clear();

	if (ret == GSS_S_CONTINUE_NEEDED) {
		cl_0.release(); /* keep state for next round */
		return -99; /* MOAR */
	}
	output.clear();
	if (ret != GSS_S_COMPLETE) {
		krblog("Unable to accept security context", ret, status);
		return 0;
	}

	ret = gss_display_name(&status, gss_username, &gss_user_buf, nullptr);
	if (ret != 0) {
		krblog("Unable to convert username", ret, status);
		return 0;
	}
	std::string ub(static_cast<const char *>(gss_user_buf.value), gss_user_buf.length);
	return auth_finalize(ctx, ub.c_str());
}
#endif

tproc_status http_parser::auth_spnego(http_context &ctx,
    const char *past_method) try
{
	if (gss_helper_program != "internal-gss") {
		auto ret = auth_exthelper(ctx, gss_helper_program, past_method, ctx.last_gss_output);
		ctx.auth_status = ret <= 0 ? http_status::unauthorized : http_status::ok;
		ctx.auth_method = auth_method::negotiate_b64;
		if (ret <= 0 && ret != -99)
			ntlm_stop(ctx.ntlm_proc);
		return tproc_status::runoff;
	}

#ifdef HAVE_GSSAPI
	auto decoded = base64_decode(past_method);
	auto ret = auth_krb(ctx, decoded, ctx.last_gss_output);
	ctx.auth_status = ret <= 0 ? http_status::unauthorized : http_status::ok;
	ctx.auth_method = auth_method::negotiate;
#else
	static bool y = false;
	if (!y)
		mlog(LV_DEBUG, "Cannot handle Negotiate request: software built without GSSAPI");
	y = true;
#endif
	return tproc_status::runoff;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return tproc_status::runoff;
}

/*
 * Implementation notes.
 *
 * This function (and its subordinates) will, in general, only touch
 * ctx.auth_status and then return tproc_status::runoff, so that the caller can
 * invoke the right methods to get body processing going, depending on the
 * outcome of htp_auth.
 *
 * Only if the request is to be hard-aborted can htp_auth return with a
 * different status from http_done().
 */
tproc_status http_parser::auth(http_context &ctx)
{
	if (oidc_http_public_request(ctx.request.f_request_uri)) {
		if (http_oidc_host(ctx.request).empty() || ctx.request.b_chunked ||
		    ctx.request.content_len > oidc_bridge_max_request ||
		    (ctx.request.content_len && (!oidc_http_token_request(ctx.request.f_request_uri) ||
		                                 ctx.request.imethod != http_method::post)))
			return http_done(&ctx, http_status::bad_request_CL);
		ctx.auth_method = auth_method::none;
		ctx.auth_status = ctx.prev_auth_status = http_status::none;
		*ctx.username = *ctx.password = *ctx.maildir = *ctx.lang = '\0';
		return tproc_status::runoff;
	}

	auto policy = http_auth_policy_for(*g_config_file, *g_gxconfig, ctx.request.f_request_uri);
	/*
	 * Without an allowlisted Host, no Bearer challenge can be derived.
	 * The other schemes of the policy stay available.
	 */
	if (policy.bearer && strcmp(g_gxconfig->get_value("oauth2_authorization_uri"), "auto") == 0 &&
	    oidc_authorization_uri(http_oidc_host(ctx.request)).empty())
		policy.bearer = false;
	auto line = http_parser_request_head(ctx.request.f_others, "Authorization");
	if (policy.spnego && line == nullptr && ctx.auth_status == http_status::ok &&
	    (ctx.auth_method == auth_method::negotiate ||
	    ctx.auth_method == auth_method::negotiate_b64))
		/*
		 * Negotiate validity is stateful (and requires both sides to
		 * use Keep-Alive properly).
		 */
		return tproc_status::runoff;
	/* Under anything else, it resets */
	ctx.prev_auth_method = ctx.auth_method;
	ctx.prev_auth_status = ctx.auth_status;
	ctx.auth_method = auth_method::none;
	ctx.auth_status = http_status::none;
	if (line == nullptr) {
		if (g_enforce_auth || policy.required)
			ctx.auth_status = http_status::unauthorized;
		return tproc_status::runoff;
	}
	/* http://www.iana.org/assignments/http-authschemes */
	auto method = line;
	auto past_method = line;
	while (*past_method != '\0' && !HX_isspace(*past_method))
		++past_method;
	if (*past_method != '\0') {
		*past_method++ = '\0';
		while (HX_isspace(*past_method))
			++past_method;
	}
	if (strcasecmp(method, "Basic") == 0 &&
	    policy.basic) {
		auto ret = auth_basic(&ctx, past_method);
		if (ret != tproc_status::runoff)
			return ret;
	} else if ((strcasecmp(method, "Negotiate") == 0 || strcasecmp(method, "NTLM") == 0) &&
	    policy.spnego) {
		auto ret = auth_spnego(ctx, past_method);
		if (ret != tproc_status::runoff)
			return ret;
	} else if (strcasecmp(method, "Bearer") == 0 &&
	    policy.bearer) {
		auto ret = auth_bearer(&ctx, past_method);
		if (ret != tproc_status::runoff)
			return ret;
	}

	if ((g_enforce_auth || policy.required) && ctx.auth_status != http_status::ok)
		ctx.auth_status = http_status::unauthorized;
	return tproc_status::runoff;
}

static tproc_status htp_delegate_rpc(http_context *pcontext,
    size_t stream_1_written) try
{
	auto tmp_len = pcontext->request.f_request_uri.size();
	if (0 == tmp_len || tmp_len >= 1024) {
		pcontext->log(LV_DEBUG,
			"I-1926: rpcproxy request method error");
		return http_done(pcontext, http_status::bad_request_CL);
	}
	char tmp_buff[2048];
	gx_strlcpy(tmp_buff, pcontext->request.f_request_uri.c_str(), std::size(tmp_buff));
	char *ptoken;
	if (0 == strncasecmp(tmp_buff, "/rpc/rpcproxy.dll?", 18)) {
		ptoken = tmp_buff + 18;
	} else if (0 == strncasecmp(tmp_buff,
	    "/rpcwithcert/rpcproxy.dll?", 26)) {
		ptoken = tmp_buff + 26;
	} else {
		pcontext->log(LV_DEBUG,
			"I-1928: rpcproxy request method error");
		return http_done(pcontext, http_status::bad_request_CL);
	}
	auto ptoken1 = strchr(tmp_buff, ':');
	if (NULL == ptoken1) {
		pcontext->log(LV_DEBUG,
			"I-1929: rpcproxy request method error");
		return http_done(pcontext, http_status::bad_request_CL);
	}
	*ptoken1 = '\0';
	if (ptoken1 - ptoken > 128) {
		pcontext->log(LV_DEBUG,
			"I-1930: rpcproxy request method error");
		return http_done(pcontext, http_status::bad_request_CL);
	}
	ptoken1++;
	gx_strlcpy(pcontext->host, ptoken, std::size(pcontext->host));
	pcontext->port = strtol(ptoken1, nullptr, 0);
	if (pcontext->auth_status != http_status::ok) {
		pcontext->log(LV_DEBUG,
			"I-1931: authentication needed");
		return http_done(pcontext, http_status::unauthorized);
	}

	pcontext->total_length = pcontext->request.content_len;
	/* ECHO request 0x0 ~ 0x10, MS-RPCH 2.1.2.15 */
	if (pcontext->total_length > 0x10) {
		if (pcontext->request.imethod == http_method::rpcin) {
			pcontext->channel_type = hchannel_type::in;
			pcontext->pchannel = std::make_unique<rpc_in_channel>();
		} else {
			pcontext->channel_type = hchannel_type::out;
			pcontext->pchannel = std::make_unique<rpc_out_channel>();
		}
	}
	pcontext->bytes_rw = stream_1_written;
	return tproc_status::loop;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2391: ENOMEM");
	return http_done(pcontext, http_status::enomem_CL);
}

static tproc_status htp_delegate_hpm(http_context *pcontext)
{
	pcontext->bytes_rw = 0;
	pcontext->total_length = 0;

	auto ret = http_write_request(pcontext);
	if (ret != http_status::ok)
		return http_done(pcontext, ret);
	if (!pcontext->request.b_end)
		return tproc_status::loop;
	if (!hpm_processor_proc(pcontext))
		return http_done(pcontext, http_status::bad_request);
	pcontext->sched_stat = hsched_stat::wrrep;
	if (http_parser_reconstruct_stream(pcontext->stream_in) < 0) {
		mlog(LV_ERR, "E-1184: ENOMEM");
		return http_done(pcontext, http_status::enomem_CL);
	}
	if (pcontext->stream_out.get_total_length() == 0)
		return tproc_status::loop;
	unsigned int tmp_len = STREAM_BLOCK_SIZE;
	pcontext->write_buff = pcontext->stream_out.get_read_buf(&tmp_len);
	pcontext->write_length = tmp_len;
	return tproc_status::loop;
}

static tproc_status htp_delegate_fcgi(http_context *pcontext)
{
	pcontext->bytes_rw = 0;
	pcontext->total_length = 0;

	auto ret = http_write_request(pcontext);
	if (ret != http_status::ok)
		return http_done(pcontext, ret);
	if (!pcontext->request.b_end)
		return tproc_status::loop;
	if (!mod_fastcgi_relay_content(pcontext))
 		return http_done(pcontext, http_status::bad_gateway);
	pcontext->sched_stat = hsched_stat::wrrep;
	if (http_parser_reconstruct_stream(pcontext->stream_in) < 0) {
		mlog(LV_ERR, "E-1183: ENOMEM");
		return http_done(pcontext, http_status::enomem_CL);
	}
	return tproc_status::loop;
}

/**
 * Drop the body bytes in stream_in of a request that is answered without a
 * handler. Return whether the body is complete.
 */
static bool htp_drop_body(http_context &ctx)
{
	auto &rq = ctx.request;
	auto avail = ctx.stream_in.get_total_length();
	auto left = rq.content_len - rq.posted_size;
	if (avail < left) {
		rq.posted_size += avail;
		ctx.stream_in.clear();
		return false;
	}
	ctx.stream_in.fwd_read_ptr(left);
	rq.posted_size = rq.content_len;
	rq.b_end = true;
	return true;
}

static tproc_status htp_delegate_cache(http_context *pcontext)
{
	pcontext->bytes_rw = 0;
	pcontext->total_length = 0;

	if (pcontext->request.b_discard && !pcontext->request.b_chunked) {
		if (!htp_drop_body(*pcontext))
			return tproc_status::loop;
	} else {
		auto ret = http_write_request(pcontext);
		if (ret != http_status::ok)
			return http_done(pcontext, ret);
		if (!pcontext->request.b_end)
			return tproc_status::loop;
		if (!mod_cache_discard_content(pcontext))
			return http_done(pcontext, http_status::bad_gateway);
	}
	pcontext->sched_stat = hsched_stat::wrrep;
	if (http_parser_reconstruct_stream(pcontext->stream_in) < 0) {
		mlog(LV_ERR, "E-1182: ENOMEM");
		return http_done(pcontext, http_status::enomem_CL);
	}
	return tproc_status::loop;
}

static tproc_status http_done_soft(http_context &ctx, enum http_status status) try
{
	auto rsp = http_make_err_response(ctx, status);
	ctx.stream_out.clear();
	ctx.stream_out.write(rsp.c_str(), rsp.size());
	ctx.request.b_discard = true;
	return htp_delegate_cache(&ctx);
} catch (const std::bad_alloc &) {
	ctx.b_close = TRUE;
	ctx.total_length = 0;
	ctx.bytes_rw = 0;
	ctx.sched_stat = hsched_stat::wrrep;
	return tproc_status::loop;
}

tproc_status http_parser::rdhead_st(http_context *pcontext, ssize_t actual_read)
{
	while (true) {
		pcontext->stream_in.try_mark_line();
		switch (pcontext->stream_in.has_newline()) {
		case STREAM_LINE_FAIL:
			pcontext->log(LV_DEBUG,
				"I-1933: request header line too long");
			return http_done(pcontext, http_status::bad_request_CL);
		case STREAM_LINE_UNAVAILABLE:
			if (actual_read > 0)
				return tproc_status::cont;
			return tproc_status::polling_rdonly;
		case STREAM_LINE_AVAILABLE:
			/* continue to process line below */
			break;
		}

		char *line = nullptr;
		auto line_length = pcontext->stream_in.readline(&line);
		if (0 != line_length) {
			if (memchr(line, '\0', line_length) != nullptr) {
				/* RFC 9110 §5.5 */
				pcontext->log(LV_DEBUG, "NUL bytes in request\n");
				return http_done(pcontext, http_status::bad_request_CL);
			}
			auto ret = *pcontext->request.method == '\0' ?
			           rdhead_no(pcontext, line, line_length) :
			           rdhead_mt(pcontext, line, line_length);
			if (ret != tproc_status::runoff)
				return ret;
			continue;
		} else if (*pcontext->request.method == '\0') {
			/* extraneous blank lines before Request-Line */
			continue;
		}

		/* met the end of request header */
		pcontext->sched_stat = hsched_stat::rdbody;
		if (pcontext->request.f_host.empty())
			pcontext->request.f_host = pcontext->connection.server_addr;
		if (http_parser_reconstruct_stream(pcontext->stream_in) < 0) {
			mlog(LV_ERR, "E-1181: ENOMEM");
			return http_done(pcontext, http_status::enomem_CL);
		}
		auto stream_1_written = pcontext->stream_in.get_total_length();
		auto ret = auth(*pcontext);
		if (ret != tproc_status::runoff)
			return ret;
		if (pcontext->auth_status >= http_status::bad_request)
			return http_done_soft(*pcontext, http_status::unauthorized);
		if (pcontext->request.imethod == http_method::rpcin ||
		    pcontext->request.imethod == http_method::rpcout)
			return htp_delegate_rpc(pcontext, stream_1_written);
		auto status = hpm_processor_take_request(pcontext);
		if (status == http_status::ok)
			return htp_delegate_hpm(pcontext);
		else if (status != http_status::none)
			return http_done_soft(*pcontext, status);
		status = mod_fastcgi_take_request(pcontext);
		if (status == http_status::ok)
			return htp_delegate_fcgi(pcontext);
		else if (status != http_status::none)
			return http_done_soft(*pcontext, status);
		status = mod_cache_take_request(pcontext);
		if (status == http_status::ok)
			return htp_delegate_cache(pcontext);
		else if (status != http_status::none)
			return http_done_soft(*pcontext, status);
		return http_done_soft(*pcontext, http_status::not_found);
	}
	return tproc_status::runoff;
}

static char *now_str(char *buf, size_t bufsize)
{
	using namespace std::chrono;
	auto now   = system_clock::now();
	auto now_t = system_clock::to_time_t(now);
	struct tm now_tm;
	strftime(buf, bufsize, "%T", localtime_r(&now_t, &now_tm));
	auto z = strlen(buf);
	snprintf(&buf[z], bufsize - z, ".%06lu",
	         static_cast<unsigned long>(duration_cast<microseconds>(now.time_since_epoch()).count() % 1000000UL));
	return buf;
}

/*
 * Hide OAuth credentials in http_debug dumps. Framing stays visible, and a
 * value that is split across two reads is only partially hidden.
 */
static std::string http_debug_redact(const void *data, size_t len)
{
	std::string out(static_cast<const char *>(data), len);
	static constexpr char redacted[] = "[redacted]";
	for (auto key : {"access_token", "refresh_token", "id_token", "code_verifier", "tbidv2", "code"}) {
		auto klen = strlen(key);
		for (size_t pos = 0; (pos = out.find(key, pos)) != out.npos; ) {
			auto end = pos + klen;
			auto rest = std::string_view(out).substr(end);
			bool boundary = pos == 0 || strchr("\"?&", out[pos-1]) != nullptr;
			size_t vstart, vend;
			if (boundary && rest.starts_with("\":\"")) {
				/* JSON "key":"value" */
				vstart = end + 3;
				vend = out.find('"', vstart);
			} else if (boundary && rest.starts_with("=")) {
				/* form or query key=value */
				vstart = end + 1;
				vend = out.find_first_of("&\r\n \"", vstart);
			} else {
				pos = end;
				continue;
			}
			if (vend == out.npos)
				vend = out.size();
			out.replace(vstart, vend - vstart, redacted);
			pos = vstart + strlen(redacted);
		}
	}
	/* Header values: keep the scheme word of Authorization, hide broker credentials entirely. */
	std::string lower = out;
	HX_strlower(lower.data());
	for (auto hdr : {"authorization:", "x-ms-refreshtokencredential:", "x-ms-devicecredential:"}) {
		bool keep_scheme = strcmp(hdr, "authorization:") == 0;
		for (size_t pos = 0; (pos = lower.find(hdr, pos)) != lower.npos; ) {
			auto vstart = out.find_first_not_of(" \t", pos + strlen(hdr));
			if (vstart == out.npos)
				break;
			if (keep_scheme) {
				auto scheme_end = out.find_first_of(" \r\n", vstart);
				if (scheme_end == out.npos || out[scheme_end] != ' ') {
					pos = vstart;
					continue;
				}
				vstart = scheme_end + 1;
			}
			auto vend = out.find_first_of("\r\n", vstart);
			if (vend == out.npos)
				vend = out.size();
			out.replace(vstart, vend - vstart, redacted);
			lower.replace(vstart, vend - vstart, redacted);
			pos = vstart + strlen(redacted);
		}
	}
	return out;
}

static void http_debug_write(const void *data, size_t len)
{
	fflush(stderr);
	auto text = http_debug_redact(data, len);
	if (HXio_fullwrite(STDERR_FILENO, text.data(), text.size()) < 0)
		/* ignore */;
}

ssize_t http_parser::readsock(http_context *pcontext, const char *tag,
    void *pbuff, unsigned int size)
{
	ssize_t actual_read = pcontext->connection.ssl != nullptr ?
	                      SSL_read(pcontext->connection.ssl, pbuff, size) :
	                      read(pcontext->connection.sockd, pbuff, size);
	if (actual_read <= 0)
		return actual_read;
	if (g_http_debug) {
		auto &co = pcontext->connection;
		char tbuf[24];
		now_str(tbuf, std::size(tbuf));
		fprintf(stderr, "\e[1m<< %s [%s]:%hu",
		        now_str(tbuf, std::size(tbuf)),
		        co.client_addr, co.client_port);
		if (co.proxy_port != 0)
			fprintf(stderr, "->[%s]:%hu", co.proxy_addr, co.proxy_port);
		fprintf(stderr, "->[%s]:%hu %zd bytes\e[0m\n",
		        co.server_addr, co.server_port, actual_read);
		auto pfx = utf8_printable_prefix(pbuff, actual_read);
		http_debug_write(pbuff, pfx);
		if (pfx != static_cast<size_t>(actual_read))
			HX_hexdump(stderr, &static_cast<const char *>(pbuff)[pfx], actual_read - pfx);
		fprintf(stderr, "\n<<-%s\n", tag);
	}
	return actual_read;
}

tproc_status http_parser::rdhead(http_context *pcontext)
{
	unsigned int size = STREAM_BLOCK_SIZE;
	auto pbuff = pcontext->stream_in.get_write_buf(&size);
	if (NULL == pbuff) {
		mlog(LV_ERR, "E-1180: ENOMEM");
		return http_done(pcontext, http_status::enomem_CL);
	}
	auto actual_read = readsock(pcontext, "EOH", pbuff, size);
	auto current_time = tp_now();
	if (0 == actual_read) {
		pcontext->log(LV_DEBUG, "connection lost");
		return tproc_status::runoff;
	} else if (actual_read > 0) {
		pcontext->connection.last_timestamp = current_time;
		pcontext->stream_in.fwd_write_ptr(actual_read);
		return rdhead_st(pcontext, actual_read);
	}
	if (EAGAIN != errno) {
		pcontext->log(LV_DEBUG, "connection lost");
		return tproc_status::runoff;
	}
	/* check if context is timed out */
	if (current_time - pcontext->connection.last_timestamp < g_timeout)
		return rdhead_st(pcontext, actual_read);
	pcontext->log(LV_DEBUG, "I-1934: timeout");
	return http_done(pcontext, http_status::timeout);
}

tproc_status http_parser::wrrep_nobuf(http_context *pcontext)
{
	auto &ctx = *pcontext;
	if (hpm_processor_is_in_charge(pcontext)) {
		switch (hpm_processor_retrieve_response(pcontext)) {
		case HPM_RETRIEVE_ERROR:
			return http_done(pcontext, http_status::bad_request);
		case HPM_RETRIEVE_WRITE:
			break;
		case HPM_RETRIEVE_NONE:
			return tproc_status::cont;
		case HPM_RETRIEVE_WAIT:
			pcontext->sched_stat = hsched_stat::wait;
			/*
			 * Close the wakeup race with hpm_processor_wakeup_context():
			 * a wakeup may have fired after retrieve_response() decided
			 * to wait but before sched_stat became `wait`, in which case
			 * its contexts_pool_signal() was a no-op. The latch records
			 * such a wakeup; consume it and re-poll instead of parking,
			 * otherwise the context idles forever with an undelivered
			 * response and never releases its context_num slot.
			 */
			if (pcontext->hpm_wakeup_pending.exchange(false)) {
				pcontext->sched_stat = hsched_stat::wrrep;
				return tproc_status::loop;
			}
			return tproc_status::idle;
		case HPM_RETRIEVE_DONE:
			if (pcontext->b_close)
				return tproc_status::runoff;
			pcontext->request.clear();
			hpm_processor_insert_ctx(pcontext);
			pcontext->sched_stat = hsched_stat::rdhead;
			pcontext->stream_out.clear();
			return tproc_status::cont;
		}
	} else if (mod_fastcgi_is_in_charge(pcontext)) {
		switch (mod_fastcgi_check_response(pcontext)) {
		case RESPONSE_WAITING:
			return tproc_status::cont;
		case RESPONSE_TIMEOUT:
			pcontext->log(LV_DEBUG,
				"fastcgi execution timeout");
			return http_done(pcontext, http_status::gateway_timeout);
		}
		if (mod_fastcgi_check_responded(pcontext)) {
			if (!mod_fastcgi_read_response(pcontext) &&
			    pcontext->stream_out.get_total_length() == 0) {
				if (pcontext->b_close)
					return tproc_status::runoff;
				pcontext->request.clear();
				pcontext->sched_stat = hsched_stat::rdhead;
				pcontext->stream_out.clear();
				return tproc_status::cont;
			}
		} else if (!mod_fastcgi_read_response(pcontext)) {
			return http_done(pcontext, http_status::bad_gateway);
		}
	} else if (mod_cache_is_in_charge(pcontext) &&
	    !mod_cache_read_response(pcontext)) {
		if (!mod_cache_check_responded(pcontext))
			return http_done(pcontext, http_status::bad_request);
		if (pcontext->stream_out.get_total_length() == 0) {
			if (pcontext->b_close)
				return tproc_status::runoff;
			pcontext->request.clear();
			pcontext->sched_stat = hsched_stat::rdhead;
			pcontext->stream_out.clear();
			return tproc_status::cont;
		}
	} else if (pcontext->request.imethod != http_method::rpcin &&
	    pcontext->request.imethod != http_method::rpcout) {
		if (pcontext->stream_out.get_total_length() == 0) {
			if (pcontext->b_close)
				return tproc_status::runoff;
			pcontext->request.clear();
			pcontext->sched_stat = hsched_stat::rdhead;
			pcontext->stream_out.clear();
			return tproc_status::cont;
		}
	}

	pcontext->write_offset = 0;
	unsigned int tmp_len;
	if (pcontext->channel_type == hchannel_type::out &&
	    pcontext->pchannel->channel_stat == hchannel_stat::opened) {
		/* stream_out is shared resource of vconnection,
			lock it first before operating */
		auto chan = ctx.pchannel.get();
		auto pvconnection = get_vconnection(pcontext->host,
		                    pcontext->port, chan->connection_cookie);
		if (pvconnection == nullptr) {
			pcontext->log(LV_DEBUG,
				"virtual connection error in hash table");
			return tproc_status::runoff;
		}
		auto pnode = double_list_get_head(&chan->pdu_list);
		if (NULL == pnode) {
			/* PDU producers set wrrep with the lock held */
			pcontext->sched_stat = hsched_stat::wait;
			pvconnection.put();
			return tproc_status::idle;
		}
		pcontext->write_buff = static_cast<BLOB_NODE *>(pnode->pdata)->blob.pb;
		tmp_len = static_cast<BLOB_NODE *>(pnode->pdata)->blob.cb;
	} else {
		tmp_len = STREAM_BLOCK_SIZE;
		pcontext->write_buff = pcontext->stream_out.get_read_buf(&tmp_len);
		// if write_buff is nullptr, then tmp_len was set to 0
		if (pcontext->write_buff == nullptr &&
		    pcontext->channel_type == hchannel_type::out) {
			auto cs = pcontext->pchannel->channel_stat;
			/*
			 * A PDU was queued for this channel behind OUT_R2/A7,
			 * before its handshake was through. Finish that first.
			 */
			if (cs == hchannel_stat::waitrecycled) {
				pcontext->sched_stat = hsched_stat::wait;
				return tproc_status::loop;
			}
			/* http_done zeroes the length when it gives up */
			if (cs == hchannel_stat::recycling &&
			    pcontext->total_length > 0) {
				/* OUT_R2/C1 is still to come */
				pcontext->sched_stat = hsched_stat::rdbody;
				return tproc_status::loop;
			}
		}
	}

	/* if context is set to write response state, there's
	 * always data in stream_out. so we did not check
	 * whether pcontext->write_buff pointer is NULL. */
	pcontext->write_length = tmp_len;
	return tproc_status::runoff;
}

/**
 * Writeout the response.
 */
tproc_status http_parser::wrrep(http_context *pcontext)
{
	auto &ctx = *pcontext;
	if (NULL == pcontext->write_buff) {
		auto ret = wrrep_nobuf(pcontext);
		if (ret != tproc_status::runoff)
			return ret;
	}

	ssize_t written_len = pcontext->write_length - pcontext->write_offset; /*int-int*/
	if (written_len < 0)
		mlog(LV_WARN, "W-1533: wl=%zd. report me.", written_len);
	if (pcontext->channel_type == hchannel_type::out &&
	    pcontext->pchannel->channel_stat == hchannel_stat::opened) {
		auto pchannel_out = ctx.pchannel.get();
		auto hnode = double_list_get_head(&pchannel_out->pdu_list);
		bool rts_head = hnode != nullptr &&
		                static_cast<BLOB_NODE *>(hnode->pdata)->b_rts;
		if (pchannel_out->available_window < 1024 && !rts_head) {
			/*
			 * RTS PDUs (keepalive PING, flow control) are not
			 * subject to RPCH flow control (cf. the accounting
			 * below, which skips b_rts). Do not gate them,
			 * otherwise a window-starved channel cannot even ping
			 * anymore.
			 */
			/*
			 * Returning %dle unconditionally would never
			 * check the socket and never times out. The
			 * scan thread requeues idling contexts every
			 * few seconds without applying g_timeout, so a
			 * client that stopped sending flow control
			 * ACKs (killed process, dead network) left the
			 * context cycling turning<->idling forever and
			 * its socket parked in CLOSE_WAIT until
			 * context_num was exhausted. Detect dead peers
			 * and enforce the regular timeout.
			 */
			char tmp_byte;
			if (recv(pcontext->connection.sockd, &tmp_byte,
			    1, MSG_PEEK | MSG_DONTWAIT) == 0) {
				pcontext->log(LV_DEBUG, "connection lost (flow control window starved)");
				return tproc_status::runoff;
			}
			if (tp_now() - pcontext->connection.last_timestamp >= g_timeout) {
				pcontext->log(LV_DEBUG, "timeout (flow control window starved)");
				return tproc_status::runoff;
			}
			return tproc_status::idle;
		}
		if (!rts_head && written_len >= 0 &&
		    static_cast<size_t>(written_len) > pchannel_out->available_window)
			written_len = pchannel_out->available_window;
	}
	if (pcontext->write_buff == nullptr && written_len > 0) {
		mlog(LV_WARN, "W-1534: wl=%zd. report me.", written_len);
		written_len = 0;
	}
	if (g_http_debug) {
		auto &co = pcontext->connection;
		char tbuf[24];
		fprintf(stderr, "\e[1m>> %s [%s]:%hu",
		        now_str(tbuf, std::size(tbuf)),
		        co.server_addr, co.server_port);
		if (co.proxy_port != 0)
			fprintf(stderr, "->[%s]:%hu", co.proxy_addr, co.proxy_port);
		fprintf(stderr, "->[%s]:%hu %zd bytes\e[0m\n",
		        co.client_addr, co.client_port, written_len);
		auto pfx = utf8_printable_prefix(pcontext->write_buff, written_len);
		if (pfx == static_cast<size_t>(written_len)) {
			http_debug_write(pcontext->write_buff, written_len);
		} else {
			/*
			 * Unlike in ::readsock, here the write buffer
			 * contains both HTTP headers, MH chunks and ROP
			 * response buffer. Try to separate them so that the
			 * hexdump starts at the ROP part.
			 */
			auto b = static_cast<const uint8_t *>(pcontext->write_buff);
			if (b != nullptr) {
				http_debug_write(b, pfx);
				HX_hexdump(stderr, &b[pfx], written_len - pfx);
			}
		}
		fprintf(stderr, ">>-EOP\n");
	}
	if (pcontext->write_buff == nullptr)
		written_len = 0;
	else if (pcontext->connection.ssl != nullptr)
		written_len = SSL_write(pcontext->connection.ssl,
			      reinterpret_cast<char *>(pcontext->write_buff) + pcontext->write_offset,
			written_len);
	else if (pcontext->write_buff != nullptr)
		written_len = write(pcontext->connection.sockd,
			      reinterpret_cast<char *>(pcontext->write_buff) + pcontext->write_offset,
			written_len);

	auto current_time = tp_now();
	if (0 == written_len) {
		pcontext->log(LV_DEBUG, "connection lost");
		return tproc_status::runoff;
	} else if (written_len < 0) {
		if (EAGAIN != errno) {
			pcontext->log(LV_DEBUG, "connection lost");
			return tproc_status::runoff;
		}
		/* check if context is timed out */
		if (current_time - pcontext->connection.last_timestamp < g_timeout)
			return tproc_status::polling_wronly;
		pcontext->log(LV_DEBUG, "timeout");
		return tproc_status::runoff;
	}
	pcontext->connection.last_timestamp = current_time;
	pcontext->write_offset += written_len;
	pcontext->bytes_rw += written_len;
	if (pcontext->channel_type == hchannel_type::out &&
	    pcontext->pchannel->channel_stat == hchannel_stat::opened) {
		auto pchannel_out = ctx.chan_out();
		auto pvconnection = get_vconnection(pcontext->host,
		                    pcontext->port, pchannel_out->connection_cookie);
		auto pnode = double_list_get_head(&pchannel_out->pdu_list);
		if (pnode != nullptr && !static_cast<BLOB_NODE *>(pnode->pdata)->b_rts) {
			pchannel_out->available_window -= written_len;
			pchannel_out->bytes_sent += written_len;
		}
	}

	if (pcontext->write_offset < pcontext->write_length)
		return tproc_status::cont;
	pcontext->write_offset = 0;
	pcontext->write_buff = NULL;
	pcontext->write_length = 0;
	if (pcontext->channel_type == hchannel_type::out &&
	    pcontext->pchannel->channel_stat == hchannel_stat::opened) {
		/* stream_out is shared resource of vconnection,
			lock it first before operating */
		auto hch = ctx.chan_out();
		auto pvconnection = get_vconnection(pcontext->host,
		                    pcontext->port, hch->connection_cookie);
		if (pvconnection == nullptr) {
			pcontext->log(LV_DEBUG,
				"virtual connection error in hash table");
			return tproc_status::runoff;
		}
		auto pnode = double_list_pop_front(&pcontext->pchannel->pdu_list);
		if (pnode != nullptr) {
			free(static_cast<BLOB_NODE *>(pnode->pdata)->blob.pb);
			pdu_processor_free_blob(static_cast<BLOB_NODE *>(pnode->pdata));
		}
		pnode = double_list_get_head(&hch->pdu_list);
		if (pnode != nullptr) {
			pcontext->write_buff = static_cast<BLOB_NODE *>(pnode->pdata)->blob.pb;
			pcontext->write_length = static_cast<BLOB_NODE *>(pnode->pdata)->blob.cb;
		} else if (pcontext->total_length > 0 &&
		    pcontext->total_length - pcontext->bytes_rw <= MAX_RECLYING_REMAINING &&
		    !hch->b_obsolete) {
			/* begin of out channel recycling */
			if (hch->pcall->rts_outr2_a2()) {
				hch->pcall->move_pdus(hch->pdu_list);
				hch->b_obsolete = TRUE;
			}
		} else {
			pcontext->sched_stat = hsched_stat::wait;
		}
		return tproc_status::cont;
	}

	unsigned int tmp_len = STREAM_BLOCK_SIZE;
	pcontext->write_buff = pcontext->stream_out.get_read_buf(&tmp_len);
	pcontext->write_length = tmp_len;
	if (pcontext->write_buff != nullptr)
		return tproc_status::cont;
	if (pcontext->channel_type == hchannel_type::out &&
	    (pcontext->pchannel->channel_stat == hchannel_stat::waitinchannel ||
	    pcontext->pchannel->channel_stat == hchannel_stat::waitrecycled)) {
		/* to wait in channel for completing
			out channel handshaking */
		pcontext->sched_stat = hsched_stat::wait;
	} else if (hpm_processor_is_in_charge(pcontext) ||
	    mod_fastcgi_is_in_charge(pcontext) ||
	    mod_cache_is_in_charge(pcontext)) {
		pcontext->stream_out.clear();
		return tproc_status::cont;
	} else {
		if (pcontext->b_close)
			return tproc_status::runoff;
		pcontext->request.clear();
		pcontext->sched_stat = hsched_stat::rdhead;
	}
	pcontext->stream_out.clear();
	return tproc_status::cont;
}

tproc_status http_parser::rdbody_nochan2(http_context *pcontext)
{
	unsigned int size = STREAM_BLOCK_SIZE;
	auto pbuff = pcontext->stream_in.get_write_buf(&size);
	if (NULL == pbuff) {
		mlog(LV_ERR, "E-1179: ENOMEM");
		return http_done(pcontext, http_status::enomem_CL);
	}
	auto actual_read = readsock(pcontext, "EOB", pbuff, size);
	auto current_time = tp_now();
	if (0 == actual_read) {
		pcontext->log(LV_DEBUG, "connection lost");
		return tproc_status::endproc;
	} else if (actual_read > 0) {
		pcontext->connection.last_timestamp = current_time;
		pcontext->stream_in.fwd_write_ptr(actual_read);
		if (pcontext->request.b_discard && !pcontext->request.b_chunked) {
			if (!htp_drop_body(*pcontext))
				return tproc_status::cont;
		} else {
			auto ret = http_write_request(pcontext);
			if (ret != http_status::ok)
				return http_done(pcontext, ret);
			if (!pcontext->request.b_end)
				return tproc_status::cont;
		}
		if (hpm_processor_is_in_charge(pcontext)) {
			if (!hpm_processor_proc(pcontext))
				return http_done(pcontext, http_status::bad_request);
		} else if (mod_fastcgi_is_in_charge(pcontext)) {
			if (!mod_fastcgi_relay_content(pcontext))
				return http_done(pcontext, http_status::bad_gateway);
		} else if (mod_cache_is_in_charge(pcontext)) {
			if (!mod_cache_discard_content(pcontext))
				return http_done(pcontext, http_status::bad_gateway);
		}
		pcontext->sched_stat = hsched_stat::wrrep;
		if (http_parser_reconstruct_stream(pcontext->stream_in) < 0) {
			mlog(LV_ERR, "E-1178: ENOMEM");
			return http_done(pcontext, http_status::enomem_CL);
		}
		if (hpm_processor_is_in_charge(pcontext)) {
			if (pcontext->stream_out.get_total_length() != 0) {
				unsigned int tmp_len = STREAM_BLOCK_SIZE;
				pcontext->write_buff = pcontext->stream_out.get_read_buf(&tmp_len);
				pcontext->write_length = tmp_len;
			}
			return tproc_status::cont;
		} else if (mod_fastcgi_is_in_charge(pcontext)) {
			return tproc_status::cont;
		} else if (mod_cache_is_in_charge(pcontext)) {
			return tproc_status::cont;
		} else if (pcontext->request.b_discard) {
			return tproc_status::cont;
		}
		/* rpc_is_in_charge */
		pcontext->bytes_rw += actual_read;
		if (pcontext->bytes_rw < pcontext->total_length)
			return tproc_status::cont;
		return tproc_status::runoff;
	}
	if (EAGAIN != errno) {
		pcontext->log(LV_DEBUG, "connection lost");
		return tproc_status::endproc;
	}
	/* check if context is timed out */
	if (current_time - pcontext->connection.last_timestamp < g_timeout)
		return tproc_status::polling_rdonly;
	pcontext->log(LV_DEBUG, "I-1935: timeout");
	return http_done(pcontext, http_status::timeout);
}

tproc_status http_parser::rdbody_nochan(http_context *pcontext)
{
	auto is_rpc = pcontext->request.imethod == http_method::rpcin ||
	              pcontext->request.imethod == http_method::rpcout;
	/* An empty RPC echo request has no body to wait for */
	if ((!is_rpc && pcontext->total_length == 0) ||
	    pcontext->bytes_rw < pcontext->total_length) {
		auto ret = rdbody_nochan2(pcontext);
		if (ret == tproc_status::endproc)
			return tproc_status::runoff;
		if (ret != tproc_status::runoff)
			return ret;
	}
	if (pcontext->request.imethod != http_method::rpcin &&
	    pcontext->request.imethod != http_method::rpcout) {
		pcontext->log(LV_DEBUG, "I-1936: No plugin felt responsible for rq \"%s %s\"",
			pcontext->request.method,
			pcontext->request.f_request_uri.substr(0, pcontext->request.f_request_uri.find('?')).c_str());
		/* other http request here if wanted */
		return http_done(pcontext, http_status::method_not_allowed);
	}
	/* ECHO request */
	char response_buff[1024];
	auto response_len = gx_snprintf(response_buff, std::size(response_buff),
		"HTTP/1.1 200 Success\r\n"
		"Connection: Keep-Alive\r\n"
		"Keep-Alive: timeout=%ld\r\n"
		"Content-Length: 20\r\n"
		"Content-Type: application/rpc\r\n\r\n", TOSEC(g_timeout));
	pdu_processor_rts_echo(response_buff + response_len);
	response_len += 20;
	pcontext->stream_out.write(response_buff, response_len);
	pcontext->total_length = response_len;
	pcontext->bytes_rw = 0;
	pcontext->sched_stat = hsched_stat::wrrep;
	if (http_parser_reconstruct_stream(pcontext->stream_in) < 0) {
		mlog(LV_ERR, "E-1176: ENOMEM");
		return http_done(pcontext, http_status::enomem_CL);
	}
	return tproc_status::cont;
}

tproc_status http_parser::rdbody(http_context *pcontext)
{
	auto &ctx = *pcontext;
	if (pcontext->pchannel == nullptr ||
	    (pcontext->channel_type != hchannel_type::in &&
	    pcontext->channel_type != hchannel_type::out))
		return rdbody_nochan(pcontext);

	auto pchannel_in  = ctx.channel_type == hchannel_type::in ? ctx.chan_in() : nullptr;
	auto pchannel_out = ctx.channel_type == hchannel_type::out ? ctx.chan_out() : nullptr;
	assert(ctx.channel_type != hchannel_type::in || pchannel_in != nullptr);
	assert(ctx.channel_type != hchannel_type::out || pchannel_out != nullptr);
	auto frag_length  = pchannel_in != nullptr ?
	                    pchannel_in->frag_length : pchannel_out->frag_length;
	auto tmp_len = pcontext->stream_in.get_total_length();
	if (tmp_len < DCERPC_FRAG_LEN_OFFSET + 2 ||
	    (frag_length > 0 && tmp_len < frag_length)) {
		unsigned int size = STREAM_BLOCK_SIZE;
		auto pbuff = pcontext->stream_in.get_write_buf(&size);
		if (NULL == pbuff) {
			mlog(LV_ERR, "E-1175: ENOMEM");
			return http_done(pcontext, http_status::enomem_CL);
		}

		auto actual_read = readsock(pcontext, "EOB", pbuff, size);
		auto current_time = tp_now();
		if (0 == actual_read) {
			pcontext->log(LV_DEBUG, "connection lost");
			return tproc_status::runoff;
		} else if (actual_read > 0) {
			pcontext->bytes_rw += actual_read;
			if (pcontext->bytes_rw > pcontext->total_length) {
				pcontext->log(LV_DEBUG,
					"content length overflow when reading body");
				return tproc_status::runoff;
			}
			pcontext->connection.last_timestamp = current_time;
			pcontext->stream_in.fwd_write_ptr(actual_read);
		} else {
			if (EAGAIN != errno) {
				pcontext->log(LV_DEBUG, "connection lost");
				return tproc_status::runoff;
			}
			/* check if context is timed out */
			if (current_time - pcontext->connection.last_timestamp < g_timeout)
				return tproc_status::polling_rdonly;
			pcontext->log(LV_DEBUG, "I-1937: timeout");
			return http_done(pcontext, http_status::timeout);
		}
	}

	unsigned int tmp_len2 = STREAM_BLOCK_SIZE;
	auto pbuff = pcontext->stream_in.get_read_buf(&tmp_len2);
	if (pbuff == nullptr)
		return tproc_status::polling_rdonly;
	tmp_len = tmp_len2;
	pcontext->stream_in.rewind_read_ptr(tmp_len);
	if (tmp_len < DCERPC_FRAG_LEN_OFFSET + 2)
		return tproc_status::cont;

	if (0 == frag_length) {
		static_assert(std::is_same_v<decltype(frag_length), uint16_t>, "");
		auto pbd = static_cast<uint8_t *>(pbuff);
		auto pfrag = &pbd[DCERPC_FRAG_LEN_OFFSET];
		frag_length = (pbd[DCERPC_DREP_OFFSET] & DCERPC_DREP_LE) ?
			      le16p_to_cpu(pfrag) : be16p_to_cpu(pfrag);
		if (pchannel_in != nullptr)
			pchannel_in->frag_length = frag_length;
		else
			pchannel_out->frag_length = frag_length;
	}

	if (tmp_len < frag_length)
		return tproc_status::cont;
	g_context_key = pcontext;
	dcerpc_call *pcall = nullptr;
	auto result = pdu_processor_rts_input(static_cast<char *>(pbuff),
		 frag_length, &pcall);
	if (pchannel_in != nullptr &&
	    pchannel_in->channel_stat == hchannel_stat::opened) {
		if (PDU_PROCESSOR_ERROR == result) {
			/* ignore rts processing error under this condition */
			result = PDU_PROCESSOR_INPUT;
		} else if (PDU_PROCESSOR_FORWARD == result) {
			/* only under this condition, we can
			forward pdu to pdu processor */
			auto pvconnection = get_vconnection(pcontext->host,
			                    pcontext->port, pchannel_in->connection_cookie);
			if (pvconnection == nullptr) {
				pcontext->log(LV_DEBUG,
					"virtual connection error in hash table");
				return tproc_status::runoff;
			}
			if (pvconnection->pcontext_insucc == pcontext &&
			    pvconnection->pcontext_in != nullptr) {
				/*
				 * As per MS-RPCH v22 3.2.3.5.5.1, a successor
				 * is plugged until IN_R2/A5 came in on the
				 * predecessor.
				 */
				pvconnection.put();
				return tproc_status::idle;
			}
			if (pvconnection->pcontext_in != pcontext ||
			    NULL == pvconnection->pprocessor) {
				pvconnection.put();
				pcontext->log(LV_DEBUG,
					"virtual connection error in hash table");
				return tproc_status::runoff;
			}
			result = pvconnection->pprocessor->input(
				 static_cast<char *>(pbuff), frag_length, &pcall);
			pchannel_in->available_window -= frag_length;
			pchannel_in->bytes_received += frag_length;
			if (pcall != nullptr &&
			    pvconnection->pcontext_out != nullptr &&
			    pchannel_in->available_window < pvconnection->pcontext_out->chan_out()->window_size / 2) {
				auto och = pvconnection->pcontext_out->chan_out();
				pchannel_in->available_window = och->window_size;
				pdu_processor_rts_flowcontrolack_withdestination(
					pcall, pchannel_in->bytes_received,
					pchannel_in->available_window,
					pchannel_in->channel_cookie);
				/* if it is a fragment pdu, we must
					make the flowcontrol output */
				if (PDU_PROCESSOR_INPUT == result) {
					pcall->move_pdus(och->pdu_list);
					pvconnection->pcontext_out->sched_stat = hsched_stat::wrrep;
					contexts_pool_signal(pvconnection->pcontext_out);
				}
			}
		}
	}

	pcontext->stream_in.fwd_read_ptr(frag_length);
	if (pchannel_in != nullptr)
		pchannel_in->frag_length = 0;
	else
		pchannel_out->frag_length = 0;
	if (http_parser_reconstruct_stream(pcontext->stream_in) < 0) {
		mlog(LV_ERR, "E-1174: ENOMEM");
		return http_done(pcontext, http_status::enomem_CL);
	}

	switch (result) {
	case PDU_PROCESSOR_ERROR:
	case PDU_PROCESSOR_FORWARD:
		pcontext->log(LV_DEBUG, "pdu process error!");
		return tproc_status::runoff;
	case PDU_PROCESSOR_INPUT:
		/* do nothing */
		return tproc_status::cont;
	case PDU_PROCESSOR_OUTPUT: {
		if (pchannel_out != nullptr) {
			/* only under two conditions below, out channel
			   will produce PDU_PROCESSOR_OUTPUT */
			if (pchannel_out->channel_stat != hchannel_stat::openstart &&
			    pchannel_out->channel_stat != hchannel_stat::recycling) {
				pcontext->log(LV_DEBUG,
					"pdu process error! out channel can't output "
					"itself after virtual connection established");
				return tproc_status::runoff;
			}
			/* first send http response head */
			char dstring[32], response_buff[1024];
			make_rfc_date(dstring, std::size(dstring));
			auto response_len = gx_snprintf(
				response_buff, std::size(response_buff),
				"HTTP/1.1 200 Success\r\n"
				"Date: %s\r\n"
				"Cache-Control: private\r\n"
				"Content-Type: application/rpc\r\n"
				"Persistent-Auth: true\r\n"
				"Content-Length: %u\r\n\r\n",
				dstring, OUT_CHANNEL_MAX_LENGTH);
			pcontext->stream_out.write(response_buff, response_len);
			pcontext->total_length =
				OUT_CHANNEL_MAX_LENGTH + response_len;
			pcall->output_pdus(pcontext->stream_out);
			/* never free this kind of pcall */
			pchannel_out->pcall = pcall;
			pcontext->bytes_rw = 0;
			pcontext->sched_stat = hsched_stat::wrrep;
			pchannel_out->channel_stat = pchannel_out->channel_stat == hchannel_stat::openstart ?
			                             hchannel_stat::waitinchannel : hchannel_stat::waitrecycled;
			return tproc_status::loop;
		}
		/* in channel here, find the corresponding out channel first! */
		auto pvconnection = get_vconnection(pcontext->host,
		                    pcontext->port, pchannel_in->connection_cookie);
		if (pvconnection == nullptr) {
			delete pcall;
			pcontext->log(LV_DEBUG,
				"cannot find virtual connection in hash table");
			return tproc_status::runoff;
		}

		if ((pcontext != pvconnection->pcontext_in &&
		    pcontext != pvconnection->pcontext_insucc)
		    || NULL == pvconnection->pcontext_out) {
			pvconnection.put();
			delete pcall;
			pcontext->log(LV_DEBUG,
				"missing out channel in virtual connection");
			return tproc_status::runoff;
		}
		auto och = pvconnection->pcontext_out->chan_out();
		if (och->b_obsolete) {
			/* The next OUT channel takes over from pcontext_in. */
			auto hch = pvconnection->pcontext_in != nullptr ?
			           pvconnection->pcontext_in->pchannel.get() :
			           ctx.pchannel.get();
			pcall->move_pdus(hch->pdu_list);
			pvconnection.put();
			delete pcall;
			return tproc_status::cont;
		}
		pcall->move_pdus(och->pdu_list);
		pvconnection->pcontext_out->sched_stat = hsched_stat::wrrep;
		contexts_pool_signal(pvconnection->pcontext_out);
		pvconnection.put();
		delete pcall;
		return tproc_status::cont;
	}
	case PDU_PROCESSOR_TERMINATE:
		return tproc_status::runoff;
	}
	return tproc_status::runoff;
}

tproc_status http_parser::waitinchannel(http_context *pcontext,
    rpc_out_channel *pchannel_out)
{
	auto pvconnection = get_vconnection(pcontext->host,
	                    pcontext->port, pchannel_out->connection_cookie);
	if (pvconnection != nullptr) {
		if (pvconnection->pcontext_out == pcontext
		    && NULL != pvconnection->pcontext_in) {
			auto pchannel_in = pvconnection->pcontext_in->chan_in();
			pchannel_in->available_window =
				pchannel_out->window_size;
			pchannel_in->bytes_received = 0;
			pchannel_out->client_keepalive =
				pchannel_in->client_keepalive;
			if (!pchannel_out->pcall->rts_conn_c2(pchannel_out->window_size)) {
				pvconnection.put();
				pcontext->log(LV_DEBUG,
					"pdu process error! fail to setup conn/c2");
				return tproc_status::runoff;
			}
			pchannel_out->pcall->move_pdus(pchannel_out->pdu_list);
			pcontext->sched_stat = hsched_stat::wrrep;
			pchannel_out->channel_stat = hchannel_stat::opened;
			return tproc_status::loop;
		}
		pvconnection.put();
	}

	auto current_time = tp_now();
	/* check if context is timed out */
	if (current_time - pcontext->connection.last_timestamp < OUT_CHANNEL_MAX_WAIT)
		return tproc_status::idle;
	pcontext->log(LV_DEBUG, "no correpoding in "
		"channel coming during maximum waiting interval");
	return tproc_status::runoff;
}

tproc_status http_parser::waitrecycled(http_context *pcontext,
    rpc_out_channel *pchannel_out)
{
	auto pvconnection = get_vconnection(pcontext->host, pcontext->port,
	                    pchannel_out->connection_cookie);
	if (pvconnection != nullptr) {
		if (pvconnection->pcontext_out == pcontext
		    && NULL != pvconnection->pcontext_in) {
			auto pchannel_in = pvconnection->pcontext_in->pchannel.get();
			pchannel_out->client_keepalive =
				pchannel_in->client_keepalive;
			pchannel_out->channel_stat = hchannel_stat::opened;
			DOUBLE_LIST_NODE *pnode;
			/* PDUs parked on the IN channel are older than ours */
			while ((pnode = double_list_pop_front(&pchannel_out->pdu_list)) != nullptr)
				double_list_append_as_tail(&pchannel_in->pdu_list, pnode);
			while ((pnode = double_list_pop_front(&pchannel_in->pdu_list)) != nullptr)
				double_list_append_as_tail(
					&pchannel_out->pdu_list, pnode);
			pcontext->sched_stat = double_list_get_nodes_num(&pchannel_out->pdu_list) == 0 ?
			                       hsched_stat::wait : hsched_stat::wrrep;
			return tproc_status::loop;
		}
		pvconnection.put();
	}

	auto current_time = tp_now();
	/* check if context is timed out */
	if (current_time - pcontext->connection.last_timestamp < OUT_CHANNEL_MAX_WAIT)
		return tproc_status::idle;
	pcontext->log(LV_DEBUG, "channel is not "
		"recycled during maximum waiting interval");
	return tproc_status::runoff;
}

tproc_status http_parser::wait(http_context *pcontext)
{
	auto &ctx = *pcontext;
	if (hpm_processor_is_in_charge(pcontext)) {
		/*
		 * HPM contexts (EWS GetStreamingEvents, MH-emsmdb
		 * NotificationWait) park here with no pool-level timeout: the
		 * contexts-pool scan thread re-queues `idling` contexts every
		 * second without applying g_time_out (only `polling` contexts
		 * are timed out). Their sole wakeup is
		 * hpm_processor_wakeup_context(). Detect a peer that closed
		 * the connection so the context (and its context_num slot) is
		 * reclaimed even if such a wakeup was lost; without this,
		 * parked contexts accumulate until context_num is exhausted
		 * and gromox-http rejects all new connections until restarted.
		 */
		char tmp_buff;
		if (recv(pcontext->connection.sockd, &tmp_buff,
		    sizeof(tmp_buff), MSG_PEEK) == 0) {
			pcontext->log(LV_DEBUG, "connection lost (hpm wait)");
			return tproc_status::runoff;
		}
		return tproc_status::idle;
	}
	/* only hpm_processor or out channel can be set to hsched_stat::wait */
	auto pchannel_out = ctx.chan_out();
	switch (pchannel_out->channel_stat) {
	case hchannel_stat::waitinchannel:
		return waitinchannel(pcontext, pchannel_out);
	case hchannel_stat::waitrecycled:
		return waitrecycled(pcontext, pchannel_out);
	case hchannel_stat::recycled:
		return tproc_status::runoff;
	default:
		break;
	}

	char tmp_buff;
	if (recv(pcontext->connection.sockd, &tmp_buff, 1, MSG_PEEK) == 0) {
		pcontext->log(LV_DEBUG, "connection lost");
		return tproc_status::runoff;
	}

	auto current_time = tp_now();
	/* check keep alive */
	if (current_time - pcontext->connection.last_timestamp <
	    pchannel_out->client_keepalive / 2)
		return tproc_status::idle;
	/* stream_out is shared resource of vconnection,
		lock it first before operating */
	auto hch = ctx.pchannel.get();
	auto pvconnection = get_vconnection(pcontext->host,
	                    pcontext->port, hch->connection_cookie);
	/* recycling adds RTS PDUs to this pcall from other threads */
	if (!pchannel_out->pcall->rts_ping())
		return tproc_status::idle;
	pchannel_out->pcall->move_pdus(pchannel_out->pdu_list);
	pcontext->sched_stat = hsched_stat::wrrep;
	return tproc_status::loop;
}

tproc_status http_parser_process(schedule_context *vcontext)
{
	auto pcontext = static_cast<http_context *>(vcontext);
	auto ret = tproc_status::runoff;
	do {
		switch (pcontext->sched_stat) {
		case hsched_stat::initssl: ret = g_parser->initssl(pcontext); break;
		case hsched_stat::rdhead:  ret = g_parser->rdhead(pcontext);  break;
		case hsched_stat::rdbody:  ret = g_parser->rdbody(pcontext);  break;
		case hsched_stat::wrrep:   ret = g_parser->wrrep(pcontext);   break;
		case hsched_stat::wait:    ret = g_parser->wait(pcontext);    break;
		default: continue;
		}
	} while (ret == tproc_status::loop);
	if (ret != tproc_status::runoff)
		return ret;
	return g_parser->http_end(pcontext);
}

void http_parser_vconnection_async_reply(const char *host,
	int port, const char *connection_cookie, dcerpc_call *pcall)
{
	/* called from aemsi_thrwork */
	g_parser->vconnection_async_reply(host, port, connection_cookie, pcall);
}

void http_parser::vconnection_async_reply(const char *host,
	int port, const char *connection_cookie, dcerpc_call *pcall)
{
	/* system is going to stop now */
	if (g_async_stop) {
		mlog(LV_DEBUG, "noticed async_stop");
		return;
	}
	auto pvconnection = get_vconnection(host, port, connection_cookie);
	if (pvconnection == nullptr)
		return;
	if (pvconnection->pcontext_out == nullptr)
		return;
	auto och = pvconnection->pcontext_out->chan_out();
	if (och->b_obsolete) {
		if (NULL != pvconnection->pcontext_in) {
			auto ich = pvconnection->pcontext_in->pchannel.get();
			pcall->move_pdus(ich->pdu_list);
			return;
		}
	} else {
		pcall->move_pdus(och->pdu_list);
	}
	pvconnection->pcontext_out->sched_stat = hsched_stat::wrrep;
	contexts_pool_signal(pvconnection->pcontext_out);
}

int http_parser_get_param(int param)
{
	switch (param) {
	case MAX_AUTH_TIMES: return g_parser->g_max_auth_times;
	case BLOCK_AUTH_FAIL: return g_parser->g_block_auth_fail;
	case HTTP_SESSION_TIMEOUT:
		return std::chrono::duration_cast<std::chrono::seconds>(g_parser->g_timeout).count();
	case HTTP_SUPPORT_TLS: return g_parser->g_support_tls;
	default: return 0;
	}
}

SCHEDULE_CONTEXT **http_parser_get_contexts_list()
{
	return g_parser->g_context_list2.data();
}

http_context::http_context()
{
	auto pcontext = this;
	pcontext->node.pdata = pcontext;
#ifdef HAVE_GSSAPI
	m_gss_srv_creds = GSS_C_NO_CREDENTIAL;
	m_gss_ctx = GSS_C_NO_CONTEXT;
#endif
}

static void http_parser_context_clear(http_context *pcontext)
{
    if (NULL == pcontext) {
        return;
    }
	auto &ctx = *pcontext;
	ntlm_stop(ctx.ntlm_proc);
	pcontext->connection.reset();
	pcontext->sched_stat = hsched_stat::initssl;
	pcontext->hpm_wakeup_pending = false;
	pcontext->request.clear();
	pcontext->stream_in.clear();
	pcontext->stream_out.clear();
	pcontext->write_buff = NULL;
	pcontext->write_offset = 0;
	pcontext->write_length = 0;
	pcontext->b_close = TRUE;
	pcontext->auth_status = http_status::none;
	pcontext->auth_times = 0;
	pcontext->username[0] = '\0';
	pcontext->password[0] = '\0';
	pcontext->maildir[0] = '\0';
	pcontext->lang[0] = '\0';
	pcontext->channel_type = hchannel_type::none;
	pcontext->pchannel = NULL;
	if (mod_fastcgi_is_in_charge(pcontext))
		mod_fastcgi_insert_ctx(pcontext);
}

void http_context::clear_gss()
{
#ifdef HAVE_GSSAPI
	OM_uint32 st;
	if (m_gss_srv_creds != nullptr) {
		gss_release_cred(&st, &m_gss_srv_creds);
		m_gss_srv_creds = GSS_C_NO_CREDENTIAL;
	}
	if (m_gss_ctx != nullptr) {
		gss_delete_sec_context(&st, &m_gss_ctx, GSS_C_NO_BUFFER);
		m_gss_ctx = GSS_C_NO_CONTEXT;
	}
#endif
}

http_context::~http_context()
{
	auto pcontext = this;
	clear_gss();
	if (hpm_processor_is_in_charge(pcontext))
		hpm_processor_insert_ctx(pcontext);
	else if (mod_fastcgi_is_in_charge(pcontext))
		mod_fastcgi_insert_ctx(pcontext);
	else if (mod_cache_is_in_charge(pcontext))
		mod_cache_insert_ctx(pcontext);
}

void http_context::log(int level, const char *format, ...) const
{
	bool dolog = level < LV_DEBUG || g_http_debug;
	if (!dolog)
		return;
	va_list ap;
	char log_buf[2048];

	va_start(ap, format);
	vsnprintf(log_buf, sizeof(log_buf) - 1, format, ap);
	va_end(ap);
	log_buf[sizeof(log_buf) - 1] = '\0';
	
	if (*username == '\0')
		mlog(level, "rhost=[%s]:%hu ctxid=%u %s", connection.client_addr,
			connection.client_port, context_id, log_buf);
	else
		mlog(level, "rhost=[%s]:%hu user=%s %s", connection.client_addr,
			connection.client_port, username, log_buf);

}

http_context* http_parser_get_context()
{
	return g_context_key;
}

void http_parser_set_context(int context_id)
{
	if (context_id < 0 || static_cast<size_t>(context_id) >= g_parser->g_context_num)
		g_context_key = nullptr;
	else
		g_context_key = &g_parser->g_context_list[context_id];
}

bool http_parser_get_password(const char *username, std::string &password)
{
	http_context *pcontext;
	
	pcontext = http_parser_get_context();
	if (pcontext == nullptr)
		return false;
	if (strcasecmp(username, pcontext->username) != 0)
		return false;
	password = pcontext->password;
	return true;
}

BOOL http_context::try_create_vconnection() try
{
	auto pcontext = this;
	if (channel_type != hchannel_type::in && channel_type != hchannel_type::out)
		return FALSE;
	auto conn_cookie = pchannel->connection_cookie;
 RETRY_QUERY:
	auto pvconnection = g_parser->get_vconnection(pcontext->host,
	                    pcontext->port, conn_cookie);
	if (pvconnection != nullptr) {
		if (pcontext->channel_type == hchannel_type::out) {
			pvconnection->pcontext_out = pcontext;
			return TRUE;
		}
		pvconnection->pcontext_in = pcontext;
		if (pvconnection->pcontext_out != nullptr)
			contexts_pool_signal(pvconnection->pcontext_out);
		return TRUE;
	}

	auto hash_key = conn_cookie + ":"s + std::to_string(port) + ":" + host;
	HX_strlower(hash_key.data());
	auto nc = std::make_shared<virtual_connection>();
	nc->hash_key = hash_key;
	nc->pprocessor = pdu_processor::create(host, port);
	if (nc->pprocessor == nullptr) {
		pcontext->log(LV_DEBUG,
			"fail to create processor on %s:%d",
			pcontext->host, pcontext->port);
		return FALSE;
	}

	std::unique_lock vc_hold(g_parser->g_vconnection_lock);
	if (g_parser->g_vconnection_hash.size() >= g_parser->g_context_num + 1) {
		pcontext->log(LV_DEBUG, "W-1293: vconn hash full");
		return false;
	}
	auto xp = g_parser->g_vconnection_hash.try_emplace(std::move(hash_key), nc);
	if (!xp.second) {
		pcontext->log(LV_DEBUG, "W-1291: vconn suddenly started existing");
		goto RETRY_QUERY;
	}
	if (pcontext->channel_type == hchannel_type::out)
		nc->pcontext_out = pcontext;
	else
		nc->pcontext_in = pcontext;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1292: ENOMEM");
	return false;
}

void http_context::set_outchannel_flowcontrol(uint32_t bytes_received,
    uint32_t available_window)
{
	auto pcontext = this;
	if (pcontext->channel_type != hchannel_type::in)
		return;
	auto hch = pchannel.get();
	auto pvconnection = g_parser->get_vconnection(pcontext->host,
	                    pcontext->port, hch->connection_cookie);
	if (pvconnection == nullptr)
		return;
	if (pvconnection->pcontext_out == nullptr)
		return;
	auto pchannel_out = pvconnection->pcontext_out->chan_out();
	if (bytes_received + available_window > pchannel_out->bytes_sent) {
		pchannel_out->available_window = bytes_received
			+ available_window - pchannel_out->bytes_sent;
		contexts_pool_signal(pvconnection->pcontext_out);
	} else {
		pchannel_out->available_window = 0;
	}
}

BOOL http_context::recycle_inchannel(const char *predecessor_cookie)
{
	auto pcontext = this;
	if (pcontext->channel_type != hchannel_type::in)
		return FALSE;
	auto hch = chan_in();
	auto pvconnection = g_parser->get_vconnection(pcontext->host,
	                    pcontext->port, hch->connection_cookie);
	if (pvconnection == nullptr ||
	    pvconnection->pcontext_in == nullptr ||
	    strcmp(predecessor_cookie, pvconnection->pcontext_in->pchannel->channel_cookie) != 0)
		return false;
	auto ich = pvconnection->pcontext_in->chan_in();
	hch->life_time = ich->life_time;
	hch->client_keepalive = ich->client_keepalive;
	hch->available_window = ich->available_window.load();
	hch->bytes_received = ich->bytes_received;
	gx_strlcpy(hch->assoc_group_id, ich->assoc_group_id, std::size(hch->assoc_group_id));
	pvconnection->pcontext_insucc = pcontext;
	return TRUE;
}

BOOL http_context::recycle_outchannel(const char *predecessor_cookie)
{
	auto pcontext = this;
	if (pcontext->channel_type != hchannel_type::out)
		return FALSE;
	auto hch = chan_out();
	auto pvconnection = g_parser->get_vconnection(pcontext->host,
	                    pcontext->port, hch->connection_cookie);
	if (pvconnection == nullptr ||
	    pvconnection->pcontext_out == nullptr ||
	    strcmp(predecessor_cookie, pvconnection->pcontext_out->pchannel->channel_cookie) != 0)
		return false;
	auto och = pvconnection->pcontext_out->chan_out();
	if (!och->b_obsolete)
		return FALSE;
	auto pcall = och->pcall;
	if (!pcall->rts_outr2_a6())
		return FALSE;
	pcall->move_pdus(och->pdu_list);
	pvconnection->pcontext_out->sched_stat = hsched_stat::wrrep;
	contexts_pool_signal(pvconnection->pcontext_out);
	hch->client_keepalive = och->client_keepalive;
	hch->available_window = och->window_size;
	hch->window_size = och->window_size;
	pvconnection->pcontext_outsucc = pcontext;
	return TRUE;
}

BOOL http_context::activate_inrecycling(const char *successor_cookie)
{
	auto pcontext = this;
	if (pcontext->channel_type != hchannel_type::in)
		return FALSE;
	auto &hch = pchannel;
	auto pvconnection = g_parser->get_vconnection(pcontext->host,
	                    pcontext->port, hch->connection_cookie);
	/*
	 * Per MS-RPCH v22 §2.2.4.22, IN_R2/A5 arrives on the
	 * preceding instance.
	 */
	if (pvconnection == nullptr ||
	    pvconnection->pcontext_in != pcontext ||
	    pvconnection->pcontext_insucc == nullptr ||
	    strcmp(successor_cookie, pvconnection->pcontext_insucc->pchannel->channel_cookie) != 0)
		return false;
	auto succ = pvconnection->pcontext_insucc->pchannel.get();
	DOUBLE_LIST_NODE *pnode;

	/* Responses are parked here while the OUT channel is obsolete. */
	while ((pnode = double_list_pop_front(&hch->pdu_list)) != nullptr)
		double_list_append_as_tail(&succ->pdu_list, pnode);
	hch->channel_stat = hchannel_stat::recycled;
	pvconnection->pcontext_in = pvconnection->pcontext_insucc;
	pvconnection->pcontext_insucc = NULL;
	/* There may be a request waiting */
	contexts_pool_signal(pvconnection->pcontext_in);
	return TRUE;
}

BOOL http_context::activate_outrecycling(const char *successor_cookie)
{
	auto pcontext = this;
	if (pcontext->channel_type != hchannel_type::in)
		return FALSE;
	auto &hch = pchannel;
	auto pvconnection = g_parser->get_vconnection(pcontext->host,
	                    pcontext->port, hch->connection_cookie);
	/* A successor IN channel can be ahead of IN_R2/A5 on the old one. */
	if (pvconnection == nullptr ||
	    (pvconnection->pcontext_in != pcontext &&
	    pvconnection->pcontext_insucc != pcontext) ||
	    pvconnection->pcontext_out == nullptr ||
	    pvconnection->pcontext_outsucc == nullptr ||
	    strcmp(successor_cookie, pvconnection->pcontext_outsucc->pchannel->channel_cookie) != 0)
		return false;
	auto pchannel_out = pvconnection->pcontext_out->chan_out();
	if (!pchannel_out->pcall->rts_outr2_b3()) {
		pvconnection.put();
		pcontext->log(LV_DEBUG,
			"pdu process error! fail to setup r2/b3");
		return FALSE;
	}
	pchannel_out->pcall->move_pdus(pchannel_out->pdu_list);
	pvconnection->pcontext_out->sched_stat = hsched_stat::wrrep;
	contexts_pool_signal(pvconnection->pcontext_out);
	pvconnection->pcontext_out = pvconnection->pcontext_outsucc;
	pvconnection->pcontext_outsucc = NULL;
	contexts_pool_signal(pvconnection->pcontext_out);
	return TRUE;
}

void http_context::set_keep_alive(time_duration keepalive)
{
	auto pcontext = this;
	auto &hch = pchannel;
	auto pvconnection = g_parser->get_vconnection(pcontext->host,
	                    pcontext->port, hch->connection_cookie);
	if (pvconnection == nullptr ||
	    (pvconnection->pcontext_in != pcontext &&
	    pvconnection->pcontext_insucc != pcontext))
		return;
	auto &pchannel_in = pchannel;
	pchannel_in->client_keepalive = keepalive;
	if (NULL != pvconnection->pcontext_out) {
		auto pchannel_out = pvconnection->pcontext_out->pchannel.get();
		pchannel_out->client_keepalive = keepalive;
	}
}

rpc_channel::rpc_channel()
{
	double_list_init(&pdu_list);
}

rpc_channel::~rpc_channel()
{
	DOUBLE_LIST_NODE *pnode;

	while ((pnode = double_list_pop_front(&pdu_list)) != nullptr) {
		auto bnode = static_cast<BLOB_NODE *>(pnode->pdata);
		free(bnode->blob.pb);
		pdu_processor_free_blob(bnode);
	}
	double_list_free(&pdu_list);
}

rpc_out_channel::~rpc_out_channel()
{
	if (pcall != nullptr) {
		delete pcall;
		pcall = nullptr;
	}
}

int htls_thrwork(generic_connection &&conn)
{
	const bool use_tls = conn.mark == M_TLS_CONN;
	char buff[1024];

	if (fcntl(conn.sockd, F_SETFL, O_NONBLOCK) < 0)
		mlog(LV_WARN, "W-1408: fcntl: %s", strerror(errno));
	static const int flag = 1;
	if (setsockopt(conn.sockd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag)) < 0)
		/* ignore */;
	auto ctx = static_cast<http_context *>(contexts_pool_get_context(sctx_status::free));
	/* there's no context available in contexts pool, close the connection*/
	if (ctx == nullptr) {
		mlog(LV_NOTICE, "Rejecting connection from [%s]:%hu: "
			"reached %d connections (http.cfg:context_num)",
			conn.client_addr, conn.client_port,
			contexts_pool_get_param(MAX_CONTEXTS_NUM));
		auto len = gx_snprintf(buff, std::size(buff),
		           "HTTP/1.1 503 L-202 Service Unavailable\r\n"
		           "Content-Length: 0\r\n"
		           "Connection: close\r\n"
		           "\r\n");
		if (HXio_fullwrite(conn.sockd, buff, len) < 0)
			mlog(LV_WARN, "W-1984: write: %s", strerror(errno));
		return 0;
	}
	ctx->type = sctx_status::constructing;
	/* pass the client ipaddr into the ipaddr filter */
	std::string reason;
	if (!system_services_judge_addr(conn.client_addr, reason)) {
		auto len = gx_snprintf(buff, std::size(buff),
		           "HTTP/1.1 503 L-216 Service Unavailable\r\n"
		           "Content-Length: 0\r\n"
		           "Connection: close\r\n"
		           "\r\n");
		if (HXio_fullwrite(conn.sockd, buff, len) < 0)
			mlog(LV_WARN, "W-1983: write: %s", strerror(errno));
		mlog(LV_DEBUG, "Connection %s is denied by ipaddr filter: %s",
			conn.client_addr, reason.c_str());
		/* release the context */
		contexts_pool_insert(ctx, sctx_status::free);
		return 0;
	}

	/* construct the context object */
	ctx->connection = std::move(conn);
	ctx->sched_stat = use_tls ? hsched_stat::initssl : hsched_stat::rdhead;
	/*
	 * Valid the context and wake up one thread if there are some threads
	 * block on the condition variable
	 */
	ctx->polling_mask = POLLING_READ;
	contexts_pool_insert(ctx, sctx_status::polling);
	return 0;
}

static int http_parse_binds(listener_ctx &ctx, const config_file &gxcfg,
    const char *gxkey, const config_file &oldcfg, const char *oldkey,
    const char *oldportkey, unsigned int mark)
{
	auto line = gxcfg.get_value(gxkey);
	if (line != nullptr)
		return ctx.add_bunch(line, oldcfg.get_value("running_identity"), mark);
	auto host = oldcfg.get_value(oldkey);
	if (host != nullptr)
		mlog(LV_NOTICE, "%s:%s is deprecated in favor of %s:%s",
			oldcfg.m_filename.c_str(), oldkey,
			gxcfg.m_filename.c_str(), gxkey);
	else
		host = "::";
	auto ps = oldcfg.get_value(oldportkey);
	uint16_t port = mark == M_UNENCRYPTED_CONN ? 80 : 443;
	if (ps != nullptr) {
		mlog(LV_NOTICE, "%s:%s is deprecated in favor of %s:%s",
			oldcfg.m_filename.c_str(), oldportkey,
			gxcfg.m_filename.c_str(), gxkey);
		port = strtoul(ps, nullptr, 0);
	}
	if (port != 0 &&
	    ctx.add_inet(host, port, mark) != 0)
		return -1;
	return 0;
}

int listener_init(const config_file &gxcfg, const config_file &oldcfg,
    bool with_tls)
{
	auto &ctx = http_listen_ctx;
	ctx.m_thread_name = "http_accept";
	if (http_parse_binds(ctx, gxcfg, "http_listen", oldcfg,
	    "http_listen_addr", "http_listen_port", M_UNENCRYPTED_CONN) != 0)
		return EXIT_FAILURE;
	if (with_tls &&
	    http_parse_binds(ctx, gxcfg, "http_listen_tls", oldcfg,
	    "http_listen_addr", "http_listen_tls_port", M_TLS_CONN) != 0)
		return EXIT_FAILURE;
	return 0;
}

int listener_trigger_accept()
{
	if (http_listen_ctx.empty())
		return 0;
	auto ret = http_listen_ctx.watch_start(g_httpmain_stop, htls_thrwork);
	if (ret != 0) {
		mlog(LV_ERR, "listener: failed to create listener thread: %s", strerror(ret));
		return -1;
	}
	return 0;
}

void listener_stop()
{
	http_listen_ctx.reset();
}
