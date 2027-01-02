// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>
#include <libHX/io.h>
#include <libHX/string.h>
#include <vmime/utility/url.hpp>
#include <gromox/atomic.hpp>
#include <gromox/bounce_gen.hpp>
#include <gromox/config_file.hpp>
#include <gromox/database.h>
#include <gromox/defs.h>
#include <gromox/exmdb_client.hpp>
#include <gromox/exmdb_common_util.hpp>
#include <gromox/exmdb_ext.hpp>
#include <gromox/exmdb_provider_client.hpp>
#include <gromox/exmdb_rpc.hpp>
#include <gromox/exmdb_server.hpp>
#include <gromox/fileio.h>
#include <gromox/list_file.hpp>
#include <gromox/listener_ctx.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/paths.h>
#include <gromox/process.hpp>
#include <gromox/ruleproc.hpp>
#include <gromox/svc_common.h>
#include <gromox/svc_loader.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>
#include "db_engine.hpp"
#include "fts.hpp"
#include "parser.hpp"

using namespace std::string_literals;
using namespace gromox;
DECLARE_SVC_API(exmdb, );
using namespace exmdb;

static std::shared_ptr<config_file> g_config_during_init, g_config_during_init2;

static constexpr cfg_directive exmdb_gromox_cfg_defaults[] = {
	{"exmdb_deep_backtrace", "0", CFG_BOOL},
	{"exmdb_force_write_txn", "0", CFG_BOOL},
	{"exmdb_ics_log_file", ""},
	{"exmdb_optimize_stm", "1", CFG_BOOL},
	{"exmdb_parallelize_schemaup", "4"},
	{"exmdb_parallelize_sqliteshut", "4"},
	{"istore_standalone", "3"},
	{"outgoing_smtp_url", "sendmail://localhost"},
	CFG_TABLE_END,
};

static constexpr cfg_directive exmdb_cfg_defaults[] = {
	{"cache_interval", "1min", CFG_TIME, "1s"},
	{"dbg_synthesize_content", "0"},
	{"enable_dam", "1", CFG_BOOL},
	{"exmdb_body_autosynthesis", "1", CFG_BOOL},
	{"exmdb_eph_prefix", ""},
	{"exmdb_file_compression", "zstd-6"},
	{"exmdb_fts_batch", "100", CFG_SIZE, "1", "10000"},
	{"exmdb_fts_index", "1", CFG_BOOL},
	{"exmdb_fts_interval", "30s", CFG_TIME, "1s"},
	{"exmdb_fts_max_text", "1M", CFG_SIZE, "4K"},
	{"exmdb_fts_threads", "1", CFG_SIZE, "1", "64"},
	{"exmdb_hosts_allow", ""}, /* ::1 default set later during startup */
	{"exmdb_max_sqlite_spares", "3", CFG_SIZE},
	{"exmdb_msgid_index_batch", "256", CFG_SIZE},
	{"exmdb_msgid_index_pause_ms", "250", CFG_SIZE},
	{"exmdb_pf_read_per_user", "1"},
	{"exmdb_pf_read_states", "2"},
	{"exmdb_private_folder_softdelete", "1", CFG_BOOL},
	{"exmdb_schema_upgrades", "auto"},
	{"exmdb_search_nice", "0"},
	{"exmdb_table_park_max", "8", CFG_SIZE},
	{"exmdb_table_park_seconds", "600", CFG_SIZE},
	{"exrpc_debug", "0"},
	{"exrpc_slow_ms", "1000", CFG_SIZE},
	{"listen_port", "exmdb_listen_port", CFG_ALIAS},
	{"max_ext_rule_number", "20", CFG_SIZE},
	{"max_router_connections", "4095M", CFG_SIZE},
	{"max_rpc_stub_threads", "4095M", CFG_SIZE},
	{"max_rule_number", "1000", CFG_SIZE},
	{"max_store_message_count", "0", CFG_SIZE},
	{"populating_threads_num", "4", CFG_SIZE},
	{"rpc_proxy_connection_num", "100", CFG_SIZE},
	{"sqlite_busy_timeout", "60s", CFG_TIME_NS, "0s", "1h"},
	{"sqlite_debug", "0"},
	{"table_size", "5000", CFG_SIZE},
	{"x500_org_name", "Gromox default"},
	CFG_TABLE_END,
};

unsigned int g_dbg_synth_content;

static bool exmdb_provider_reload(std::shared_ptr<config_file> gxcfg = nullptr,
    std::shared_ptr<config_file> pconfig = nullptr)
{
	if (pconfig == nullptr)
		pconfig = config_file_initd("exmdb_provider.cfg", get_config_path(),
		          exmdb_cfg_defaults);
	if (pconfig == nullptr) {
		mlog(LV_ERR, "exmdb_provider: config_file_initd exmdb_provider.cfg: %s",
		       strerror(errno));
		return false;
	}
	if (gxcfg == nullptr)
		gxcfg = config_file_initd("gromox.cfg", get_config_path(),
		        exmdb_gromox_cfg_defaults);
	if (gxcfg == nullptr) {
		mlog(LV_ERR, "exmdb_provider: config_file_initd gromox.cfg: %s",
		       strerror(errno));
		return false;
	}
	g_exrpc_debug = pconfig->get_ll("exrpc_debug");
	g_exrpc_slow_ms = pconfig->get_ll("exrpc_slow_ms");
	g_table_park_max = pconfig->get_ll("exmdb_table_park_max");
	g_table_park_seconds = pconfig->get_ll("exmdb_table_park_seconds");
	g_exmdb_msgid_index_batch = pconfig->get_ll("exmdb_msgid_index_batch");
	g_exmdb_msgid_index_pause_ms = pconfig->get_ll("exmdb_msgid_index_pause_ms");
	gx_sqlite_debug = pconfig->get_ll("sqlite_debug");
	g_dbg_synth_content = pconfig->get_ll("dbg_synthesize_content");
	g_enable_dam = parse_bool(pconfig->get_value("enable_dam"));
	exmdb_body_autosynthesis = pconfig->get_ll("exmdb_body_autosynthesis");
	exmdb_pf_read_per_user = pconfig->get_ll("exmdb_pf_read_per_user");
	exmdb_pf_read_states = pconfig->get_ll("exmdb_pf_read_states");
	g_exmdb_pvt_folder_softdel = pconfig->get_ll("exmdb_private_folder_softdelete");
	g_exmdb_search_nice = pconfig->get_ll("exmdb_search_nice");
	g_exmdb_max_sqlite_spares = pconfig->get_ll("exmdb_max_sqlite_spares");
	g_sqlite_busy_timeout_ns = pconfig->get_ll("sqlite_busy_timeout");
	exmdb_eph_prefix = pconfig->get_value("exmdb_eph_prefix");
	fts_reload(*pconfig);
	gx_sql_deep_backtrace = gxcfg->get_ll("exmdb_deep_backtrace");
	gx_force_write_txn = gxcfg->get_ll("exmdb_force_write_txn");
	auto s = gxcfg->get_value("exmdb_ics_log_file");
	if (s != nullptr)
		g_exmdb_ics_log_file = s;
	s = pconfig->get_value("exmdb_schema_upgrades");
	if (strcmp(s, "auto") == 0)
		g_exmdb_schema_upgrades = EXMDB_UPGRADE_AUTO;
	else if (strcmp(s, "yes") == 0)
		g_exmdb_schema_upgrades = EXMDB_UPGRADE_YES;
	else
		g_exmdb_schema_upgrades = EXMDB_UPGRADE_NO;
	return true;
}

bool SVC_exmdb_provider(enum plugin_op reason, const struct dlfuncs &ppdata)
{
	switch(reason) {
	case PLUGIN_RELOAD:
		exmdb_provider_reload();
		return TRUE;
	case PLUGIN_EARLY_INIT: {
		LINK_SVC_API(ppdata);
		textmaps_init();
		exmdb_rpc_alloc = common_util_alloc;
		exmdb_rpc_free = [](void *) STATIC_IN_CXX23 {};
		auto pconfig = g_config_during_init = config_file_initd("exmdb_provider.cfg",
		               get_config_path(), exmdb_cfg_defaults);
		if (NULL == pconfig) {
			mlog(LV_ERR, "exmdb_provider: config_file_initd exmdb_provider.cfg: %s",
				strerror(errno));
			return FALSE;
		}
		auto gxcfg = g_config_during_init2 = config_file_initd("gromox.cfg",
		             get_config_path(), exmdb_gromox_cfg_defaults);
		if (gxcfg == nullptr) {
			mlog(LV_ERR, "exmdb_provider: config_file_initd exmdb_provider.cfg: %s",
				strerror(errno));
			return FALSE;
		}
		if (!exmdb_provider_reload(gxcfg, pconfig))
			return false;
		/*
		 * Looking at the config does not tell us [libgxs_exmdb_provider.so]
		 * what process we are in; hence the use of get_prog_id() instead.
		 * But we do need istore_standalone for other purposes.
		 */
		g_istore_standalone = gxcfg->get_ll("istore_standalone");
		auto prog_id = service_get_prog_id();
		if (strncmp(prog_id, "istore-worker:", 14) == 0)
			return TRUE; /* worker role; no listening socket */
		if (strcmp(prog_id, "istore-director") != 0)
			return TRUE; /* client role; no listening socket */
		/* Director role */
		if (exmdb_listener_init(*gxcfg, *pconfig) != 0)
			return FALSE;
		return TRUE;
	}
	case PLUGIN_INIT: {
		if (service_run_library({"libgxs_mysql_adaptor.so", SVC_mysql_adaptor}) != PLUGIN_LOAD_OK)
        		return false;
		auto pconfig = std::move(g_config_during_init);
		auto gxcfg = std::move(g_config_during_init2);
		if (gxcfg == nullptr) {
			mlog(LV_ERR, "emsmdb: config_file_initd gromox.cfg: %s",
			       strerror(errno));
			return false;
		}
		auto org_name = pconfig->get_value("x500_org_name");
		int connection_num = pconfig->get_ll("rpc_proxy_connection_num");
		size_t max_threads = pconfig->get_ll("max_rpc_stub_threads");
		size_t max_routers = pconfig->get_ll("max_router_connections");
		int table_size = pconfig->get_ll("table_size");
		char cache_int_s[64];
		int cache_interval = pconfig->get_ll("cache_interval");
		HX_unit_seconds(cache_int_s, std::size(cache_int_s), cache_interval, 0);
		int max_msg_count = pconfig->get_ll("max_store_message_count");
		int max_rule = pconfig->get_ll("max_rule_number");
		int max_ext_rule = pconfig->get_ll("max_ext_rule_number");
		int sfpop_max = pconfig->get_ll("populating_threads_num");
		int par_upg = gxcfg->get_ll("exmdb_parallelize_schemaup");
		int par_shut = gxcfg->get_ll("exmdb_parallelize_sqliteshut");
		auto str = pconfig->get_value("exmdb_file_compression");
		if (str == nullptr || !parse_bool(str))
			g_cid_compression = 0;
		else if (strcasecmp(str, "yes") == 0 ||
		    strcasecmp(str, "zstd") == 0)
			g_cid_compression = 6;
		else if (strncasecmp(str, "zstd-", 5) == 0)
			g_cid_compression = strtoul(str + 5, nullptr, 0);
		else
			mlog(LV_WARN, "Compression scheme \"%s\" not understood, deactivating", str);
		if (g_cid_compression == 0)
			mlog(LV_INFO, "Content File Compression: off");
		else
			mlog(LV_INFO, "Content File Compression: zstd-%d", g_cid_compression);

		g_exmdb_enable_optim_stm = gxcfg->get_ll("exmdb_optimize_stm");
		str = gxcfg->get_value("outgoing_smtp_url");
		std::string smtp_url;
		try {
			smtp_url = vmime::utility::url(str);
		} catch (const vmime::exceptions::malformed_url &e) {
			mlog(LV_ERR, "Malformed URL: outgoing_smtp_url=\"%s\": %s",
				str, e.what());
			return false;
		}

		mlog(LV_INFO, "exmdb_provider: x500=\"%s\", "
		        "rpc_proxyconn_num=%d, "
		        "db_hash_table_size=%d, cache_interval=%s, max_msgs_per_store=%d, "
		        "max_rule_per_folder=%d, max_ext_rule_per_folder=%d, "
		        "popul_num=%d, smtp=%s, getprop_optimize_stm=%u",
		        org_name, connection_num, table_size,
		        cache_int_s, max_msg_count, max_rule, max_ext_rule,
		        sfpop_max, smtp_url.c_str(), g_exmdb_enable_optim_stm);

		common_util_init(org_name, max_msg_count, max_rule, max_ext_rule, std::move(smtp_url));
		db_engine_init(table_size, cache_interval, sfpop_max, par_upg, par_shut);
		auto prog_id = service_get_prog_id();
		bool run_parser = strncmp(prog_id, "istore-", 7) == 0;
		if (run_parser)
			/* Director or worker */
			exmdb_parser_init(max_threads, max_routers);
		else
			/* This process seems to be a client */
			exmdb_parser_init(0, 0);

		exmdb_client.emplace(connection_num);
		exmdb_client->set_async_notif(exmdb_server::event_proc);
		exmdb_client->m_allow_lpc = run_parser && g_istore_standalone == 0;
		if (bounce_gen_init(get_config_path(), get_data_path()) != 0) {
			mlog(LV_ERR, "exmdb_provider: failed to start bounce producer");
			return FALSE;
		}
		if (0 != db_engine_run()) {
			mlog(LV_ERR, "exmdb_provider: failed to start db engine");
			db_engine_stop();
			return false;
		}
		if (run_parser && fts_run() != 0) {
			mlog(LV_ERR, "exmdb_provider: failed to start fts indexer");
			db_engine_stop();
			return FALSE;
		}
		g_host_id = znul(get_host_ID());
		/*
		 * If LPC is allowed, there has to be exmdb_provider in this
		 * process image, which means we are authoritative and should
		 * launch the socket.
		 */
		if (run_parser &&
		    exmdb_listener_run(get_config_path(), *pconfig) != 0) {
			mlog(LV_ERR, "exmdb_provider: failed to start exmdb listener");
			exmdb_listener_stop();
			exmdb_parser_stop();
			fts_stop();
			db_engine_stop();
			return FALSE;
		}
		if (exmdb_client_run_front(get_config_path()) != 0) {
			mlog(LV_ERR, "exmdb_provider: failed to start exmdb client");
			exmdb_listener_stop();
			exmdb_parser_stop();
			fts_stop();
			db_engine_stop();
			return FALSE;
		}

#define EXMIDL(n, p) register_service("exmdb_client_" #n, exmdb_client_local::n);
#define EXMIDU(n, p) EXMIDL(n, p)
#define IDLOUT
#include <gromox/exmdb_idef.hpp>
#undef EXMIDL
#undef EXMIDU
#undef IDLOUT
		register_service("exmdb_client_register_proc", exmdb_server::register_proc);
		register_service("exmdb_client_register_rearm", exmdb_server::register_rearm);
		register_service("pass_service", common_util_pass_service);
		register_service("exmdb_pickup_run", exmdb_pickup_run);
		register_service("exmdb_pickup_running", exmdb_pickup_running);
		register_service("exmdb_pickup_stop", exmdb_pickup_stop);
		/*
		 * Deferred-send scheduler. A worker runs its own store; a plain
		 * director executes; a split-worker director only wakes workers.
		 */
		if (strncmp(prog_id, "istore-worker:", 14) == 0) {
			if (deferred_run(defer_role::worker) == 0) {
				auto md = getenv("ISTORE_USER");
				if (md != nullptr)
					deferred_arm_store(md);
			}
		} else if (strcmp(prog_id, "istore-director") == 0) {
			auto role = (g_istore_standalone & ISTORE_SPLIT_WORKERS) ?
			            defer_role::director : defer_role::executor;
			if (deferred_run(role) != 0)
				mlog(LV_WARN, "exmdb_provider: deferred-send scheduler failed to start");
		}
		return TRUE;
	}
	case PLUGIN_FREE:
		deferred_stop();
		exmdb_listener_stop();
		exmdb_client.reset();
		exmdb_parser_stop();
		fts_stop();
		db_engine_stop();
		return TRUE;
	default:
		return TRUE;
	}
}

/* ex server.cpp */
namespace {

struct env_context {
	alloc_context alloc_ctx;
	const char *dir = nullptr;
	unsigned int account_id = 0;
	bool b_local = false, b_private = false;
};

}

static thread_local const char *g_id_key;
static thread_local std::optional<std::string> g_public_username_key;

namespace exmdb_server {

using evproc_t = void (*)(const char *, BOOL, uint32_t, const DB_NOTIFY *);
using rearm_t = void (*)(const char *);
static thread_local std::unique_ptr<env_context> g_env_key;
static std::vector<evproc_t> event_proc_handlers;
static std::vector<rearm_t> rearm_handlers;

void build_env(unsigned int flags, const char *dir) try
{
	common_util_build_tls();
	auto pctx = std::make_unique<env_context>();
	pctx->b_local = flags & EM_LOCAL;
	pctx->b_private = flags & EM_PRIVATE;
	pctx->dir = dir;
	pctx->account_id = 0;
	g_env_key = std::move(pctx);
} catch (const std::bad_alloc &) {
	gromox::mlog(LV_ERR, "%s: ENOMEM", __func__);
}

void free_env()
{
	g_env_key.reset();
}

void set_remote_id(const char *remote_id)
{
	g_id_key = remote_id;
}

alloc_context *get_alloc_context()
{
	auto pctx = g_env_key.get();
	if (pctx == nullptr || pctx->b_local)
		return NULL;
	return &pctx->alloc_ctx;
}

const char *get_remote_id()
{
	return g_id_key;
}

void set_public_username(const char *username)
{
	if (username != nullptr)
		g_public_username_key.emplace(username);
	else
		g_public_username_key.reset();
}

/**
 * Function may return, if acting as store owner. Callers must check for this.
 * In practice, this function is only ever used by readstate tracking.
 */
const char *get_public_username()
{
	return g_public_username_key ? g_public_username_key->c_str() : nullptr;
}

/* can not be called in local rpc thread without
	invoking exmdb_server::build_environment before! */
bool is_private()
{
	return g_env_key->b_private;
}

/* can not be called in local rpc thread without invoking exmdb_server::build_env before! */
const char *get_dir()
{
	return g_env_key->dir;
}

/* can not be called in local rpc thread without invoking exmdb_server::build_env before! */
void set_dir(const char *dir)
{
	g_env_key->dir = dir;
}

unsigned int get_account_id()
{
	unsigned int account_id = 0;
	auto pctx = g_env_key.get();
	if (pctx->account_id == 0) {
		if (pctx->b_private) {
			if (mysql_adaptor_get_id_from_maildir(pctx->dir, &account_id))
				pctx->account_id = account_id;
		} else {
			if (mysql_adaptor_get_id_from_homedir(pctx->dir, &account_id))
				pctx->account_id = account_id;
		}
	}
	return pctx->account_id;
}

const GUID *get_handle()
{
	auto pctx = g_env_key.get();
	if (pctx == nullptr || !pctx->b_local)
		return NULL;
	return common_util_get_handle();
}

void register_proc(void *f)
{
	event_proc_handlers.emplace_back(reinterpret_cast<evproc_t>(f));
	/*
	 * All modifications of event_proc_handlers happen during process startup,
	 * so exmdb_server::event_proc can run lock-free.
	 */
}

void event_proc(const char *dir, BOOL is_table,
    uint32_t notify_id, const DB_NOTIFY *datagram)
{
	for (auto f : event_proc_handlers)
		f(dir, is_table, notify_id, datagram);
}

/**
 * Plugins that keep notification subscriptions register here to be told
 * when the notify channel for a store was re-established (e.g. after a
 * restart of a standalone istore), so they can renew their subscriptions.
 * The handlers run in the listener thread and must not issue EXRPCs.
 */
void register_rearm(void *f)
{
	/* Startup only, like register_proc, so rearm_proc can run lock-free. */
	rearm_handlers.emplace_back(reinterpret_cast<rearm_t>(f));
	/*
	 * Only hook up once someone listens, so that a process without any
	 * rearm-capable plugin still logs that its subscriptions went stale.
	 */
	if (exmdb_client.has_value())
		exmdb_client->set_async_rearm(rearm_proc);
}

void rearm_proc(const char *dir)
{
	for (auto f : rearm_handlers)
		f(dir);
	if (rearm_handlers.size() >= event_proc_handlers.size())
		return;
	static std::atomic<time_point> last_log;
	auto prev = last_log.load();
	auto now = tp_now();
	if (prev + std::chrono::minutes(1) <= now &&
	    last_log.compare_exchange_strong(prev, now))
		mlog(LV_NOTICE, "exmdb_provider: Notify channel re-established after a drop. "
			"Subscriptions of %zu plugin(s) may be stale until clients reconnect.",
			event_proc_handlers.size() - rearm_handlers.size());
}

}

/* ex client.cpp */
static void buildenv(bool pvt)
{
	exmdb_server::build_env(pvt ? EM_PRIVATE : 0, nullptr);
}

int exmdb_client_run_front(const char *dir)
{
	return exmdb_client_run(dir, buildenv, exmdb_server::free_env);
}
