// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2020–2026 grommunio GmbH
// This file is part of Gromox.
#include <cassert>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <typeinfo>
#include <unistd.h>
#include <utility>
#include <vector>
#include <libHX/misc.h>
#include <libHX/option.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <sys/types.h>
#include <gromox/atomic.hpp>
#include <gromox/config_file.hpp>
#include <gromox/contexts_pool.hpp>
#include <gromox/defs.h>
#include <gromox/fileio.h>
#include <gromox/oxcmail.hpp>
#include <gromox/paths.h>
#include <gromox/process.hpp>
#include <gromox/svc_loader.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/threads_pool.hpp>
#include <gromox/util.hpp>
#include "auth_policy.hpp"
#include "hpm_processor.hpp"
#include "http_parser.hpp"
#include "cache.hpp"
#include "fastcgi.hpp"
#include "rewrite.hpp"
#include "pdu_processor.hpp"
#include "resource.hpp"
#include "system_services.hpp"
#include "../oidc_bridge.hpp"

using namespace gromox;

gromox::atomic_bool g_httpmain_stop;
std::shared_ptr<config_file> g_config_file, g_gxconfig;
static const char *opt_config_file;
static gromox::atomic_bool g_hup_signalled, g_usr_signalled;

static constexpr HXoption g_options_table[] = {
	{nullptr, 'c', HXTYPE_STRING, {}, {}, {}, 0, "Config file to read", "FILE"},
	HXOPT_AUTOHELP,
	HXOPT_TABLEEND,
};

static constexpr generic_module g_dfl_hpm_plugins[] = {
	{"builtin/oidc", HPM_oidc},
	{"libgromox_ews.so", HPM_ews},
	{"libgromox_mh_emsmdb.so", HPM_mh_emsmdb},
	{"libgromox_mh_nsp.so", HPM_mh_nsp},
	{"libgromox_oxdisco.so", HPM_oxdisco},
	{"libgromox_oab.so", HPM_oab},
};
static constexpr generic_module g_dfl_proc_plugins[] = {
	{"libgromox_emsmdb.so", PROC_exchange_emsmdb},
	{"libgromox_nsp.so", PROC_exchange_nsp},
	{"libgromox_rfr.so", PROC_exchange_rfr},
};
static constexpr generic_module g_dfl_svc_plugins[] = {
	{"libgxs_mysql_adaptor.so", SVC_mysql_adaptor},
	{"libgromox_auth.so/mgr", SVC_authmgr},
	{"libgromox_auth.so/oidc", SVC_oidc_adaptor},
	{"libgromox_authz.so/dnsbl", SVC_dnsbl_filter},
	{"libgromox_authz.so/user", SVC_user_filter},
	{"libgxs_exmdb_provider.so", SVC_exmdb_provider},
};

static void term_handler(int signo);

static constexpr cfg_directive gromox_cfg_defaults[] = {
	{"daemons_fd_limit", "http_fd_limit", CFG_ALIAS},
	{"http_auth_outlook", "legacy"},
	{"http_basic_auth_cred_caching", "1min", CFG_TIME_NS},
	{"http_fd_limit", "0", CFG_SIZE},
	{"http_remote_host_hdr", ""},
	{"http_remote_host_trusted", "::1 127.0.0.1"},
	{"istore_standalone", "3"},
	{"malloc_trim_interval", "10min", CFG_TIME},
	{"oauth2_authorization_uri", "auto"},
	{"oauth2_client_id", "00000002-0000-0ff1-ce00-000000000000"},
	{"oauth2_issuer_kind", ""},
	{"oauth2_trusted_issuers", ""},
	CFG_TABLE_END,
};

static constexpr cfg_directive http_cfg_defaults[] = {
	{"block_interval_auths", "1min", CFG_TIME, "1s"},
	{"config_file_path", PKGSYSCONFDIR "/http:" PKGSYSCONFDIR},
	{"context_average_mem", "256K", CFG_SIZE, "192K"},
	{"context_num", "400", CFG_SIZE},
	{"data_file_path", PKGDATADIR "/http:" PKGDATADIR},
	{"fastcgi_exec_timeout", "10min", CFG_TIME, "1min"},
	{"gss_program", "internal-gss"},
	{"http_auth_basic", "1", CFG_BOOL},
	{"http_auth_spnego", "0", CFG_BOOL},
	{"http_auth_times", "10", CFG_SIZE, "1"},
	{"http_conn_timeout", "3min", CFG_TIME, "30s"},
	{"http_debug", "0"},
	{"http_enforce_auth", "0", CFG_BOOL},
	{"http_krb_service_principal", ""},
	{"http_log_file", "-"},
	{"http_log_level", "4" /* LV_NOTICE */},
	{"http_rqbody_flush_size", "512K", CFG_SIZE},
	{"http_rqbody_max_size", "50M", CFG_SIZE, "1"},
	{"http_support_ssl", "http_support_tls", CFG_ALIAS},
	{"http_support_tls", "false", CFG_BOOL},
	{"http_thread_charge_num", "20", CFG_SIZE},
	{"http_thread_init_num", "5", CFG_SIZE},
	{"listen_port", "http_listen_port", CFG_ALIAS},
	{"listen_ssl_port", "http_listen_tls_port", CFG_ALIAS},
	{"msrpc_debug", "0"},
	{"ntlmssp_program", "/usr/bin/ntlm_auth --helper-protocol=squid-2.5-ntlmssp"},
	{"request_max_mem", "4M", CFG_SIZE, "1M"},
	{"running_identity", RUNNING_IDENTITY},
	{"thread_charge_num", "http_thread_charge_num", CFG_ALIAS},
	{"thread_init_num", "http_thread_init_num", CFG_ALIAS},
	{"tls_min_proto", "tls1.2"},
	{"user_default_lang", "en"},
	CFG_TABLE_END,
};

static bool http_reload_config(std::shared_ptr<config_file> xcfg = nullptr,
    std::shared_ptr<config_file> cfg = nullptr)
{
	if (cfg == nullptr)
		cfg = config_file_prg(opt_config_file, "http.cfg", http_cfg_defaults);
	if (opt_config_file != nullptr && cfg == nullptr) {
		mlog(LV_ERR, "config_file_init %s: %s", opt_config_file, strerror(errno));
		return false;
	}
	if (cfg == nullptr)
		return false;
	mlog_init("gromox-http", cfg->get_value("http_log_file"),
		cfg->get_ll("http_log_level"), cfg->get_value("running_identity"));
	g_http_debug = cfg->get_ll("http_debug");
	g_enforce_auth = cfg->get_ll("http_enforce_auth");
	g_msrpc_debug = cfg->get_ll("msrpc_debug");

	if (xcfg == nullptr)
		xcfg = config_file_prg(opt_config_file, "gromox.cfg", gromox_cfg_defaults);
	if (opt_config_file != nullptr && xcfg == nullptr) {
		mlog(LV_ERR, "config_file_init %s: %s", opt_config_file, strerror(errno));
		return false;
	}
	if (xcfg == nullptr)
		return false;
	g_http_remote_host_hdr = znul(xcfg->get_value("http_remote_host_hdr"));
	g_http_basic_auth_validity = std::chrono::duration_cast<time_duration>(std::chrono::nanoseconds(xcfg->get_ll("http_basic_auth_cred_caching")));
	return http_parser_set_remote_host_trusted(znul(xcfg->get_value("http_remote_host_trusted")));
}

int main(int argc, char **argv)
{
	char host_name[UDOM_SIZE], *ptoken;
	const char *dns_name, *dns_domain, *netbios_name;
	HXopt6_auto_result argp;
	
	setvbuf(stdout, nullptr, _IOLBF, 0);
	if (HX_getopt6(g_options_table, argc, argv, &argp,
	    HXOPT_USAGEONERR | HXOPT_ITER_OPTS) != HXOPT_ERR_SUCCESS)
		return EXIT_FAILURE;
	for (int i = 0; i < argp.nopts; ++i)
		if (argp.desc[i]->sh == 'c')
			opt_config_file = argp.oarg[i];

	startup_banner("gromox-http");
	setup_signal_defaults();
	struct sigaction sact{};
	sigemptyset(&sact.sa_mask);
	sact.sa_handler = [](int) STATIC_IN_CXX23 { g_usr_signalled = true; };
	sigaction(SIGUSR1, &sact, nullptr);
	sact.sa_handler = [](int) STATIC_IN_CXX23 { g_hup_signalled = true; };
	sigaction(SIGHUP, &sact, nullptr);
	sact.sa_handler = term_handler;
	sact.sa_flags   = SA_RESETHAND;
	sigaction(SIGINT, &sact, nullptr);
	sigaction(SIGTERM, &sact, nullptr);
	sact.sa_handler = SIG_IGN;
	sact.sa_flags   = SA_RESTART;
	sigaction(SIGPIPE, &sact, nullptr);
	g_config_file = config_file_prg(opt_config_file, "http.cfg", http_cfg_defaults);
	if (opt_config_file != nullptr && g_config_file == nullptr)
		mlog(LV_ERR, "resource: config_file_init %s: %s",
			opt_config_file, strerror(errno));
	auto gxconfig = config_file_prg(opt_config_file, "gromox.cfg", gromox_cfg_defaults);
	if (opt_config_file != nullptr && gxconfig == nullptr)
		mlog(LV_ERR, "%s: %s", opt_config_file, strerror(errno));
	if (g_config_file == nullptr || gxconfig == nullptr)
		return EXIT_FAILURE; /* e.g. permission error */
	g_gxconfig = gxconfig;
	if (!http_auth_config_valid(*gxconfig)) {
		mlog(LV_ERR, "Invalid http_auth_outlook mode or OAuth challenge configuration");
		return EXIT_FAILURE;
	}
	const bool use_oidc = strcmp(gxconfig->get_value("http_auth_outlook"), "legacy") != 0;
	if (!http_reload_config(gxconfig, g_config_file))
		return EXIT_FAILURE;
	setup_utf8_locale();

	auto str_val = g_config_file->get_value("host_id");
	if (str_val == NULL) {
		std::string hn;
		auto ret = canonical_hostname(hn);
		if (ret != 0)
			return EXIT_FAILURE;
		g_config_file->set_value("host_id", hn.c_str());
		str_val = g_config_file->get_value("host_id");
	}
	mlog(LV_INFO, "system: host ID is \"%s\"", str_val);
	gx_strlcpy(host_name, str_val, std::size(host_name));
	dns_name = str_val;
	
	ptoken = strchr(host_name, '.');
	netbios_name = host_name;
	if (NULL == ptoken) {
		dns_domain = str_val; 
	} else {
		*ptoken = '\0';
		dns_domain = ptoken + 1;
	}

	unsigned int thread_charge_num = g_config_file->get_ll("http_thread_charge_num");
	if (thread_charge_num % 4 != 0) {
		thread_charge_num = thread_charge_num / 4 * 4;
		g_config_file->set_value("http_thread_charge_num", std::to_string(thread_charge_num).c_str());
	}
	mlog(LV_INFO, "system: one thread is in charge of %d contexts",
		thread_charge_num);

	unsigned int context_num = g_config_file->get_ll("context_num");
	unsigned int thread_init_num = g_config_file->get_ll("http_thread_init_num");
	if (thread_init_num * thread_charge_num > context_num) {
		thread_init_num = context_num / thread_charge_num;
		if (0 == thread_init_num) {
			thread_init_num = 1;
			context_num = thread_charge_num;
			g_config_file->set_value("context_num", std::to_string(context_num).c_str());
			mlog(LV_NOTICE, "system: rectified contexts number to %d", context_num);
		}
		g_config_file->set_value("http_thread_init_num", std::to_string(thread_init_num).c_str());
	}
	mlog(LV_INFO, "system: threads pool initial threads number is %d",
		thread_init_num);

	unsigned int context_aver_mem = g_config_file->get_ll("context_average_mem") / (64 * 1024);
	char temp_buff[256];
	HX_unit_size(temp_buff, std::size(temp_buff), context_aver_mem * 64 * 1024, 1024, 0);
	mlog(LV_INFO, "http: context average memory is %s", temp_buff);
	
	std::chrono::seconds http_conn_timeout{g_config_file->get_ll("http_conn_timeout")};
	HX_unit_seconds(temp_buff, std::size(temp_buff), http_conn_timeout.count(), 0);
	mlog(LV_INFO, "http: http socket read write timeout is %s", temp_buff);
 
	int http_auth_times = g_config_file->get_ll("http_auth_times");
	mlog(LV_INFO, "http: maximum authentication failure count is %d",
			http_auth_times);

	int block_interval_auth = g_config_file->get_ll("block_interval_auths");
	HX_unit_seconds(temp_buff, std::size(temp_buff), block_interval_auth, 0);
	mlog(LV_INFO, "http: blocking clients for %s when authentication "
		"failure count is exceeded", temp_buff);
	
	auto http_support_tls = parse_bool(g_config_file->get_value("http_support_tls"));
	auto certificate_path = g_config_file->get_value("http_certificate_path");
	auto cb_passwd = g_config_file->get_value("http_certificate_passwd");
	auto private_key_path = g_config_file->get_value("http_private_key_path");
	if (http_support_tls) {
		if (NULL == certificate_path || NULL == private_key_path) {
			http_support_tls = false;
			mlog(LV_NOTICE, "http: TLS support deactivated because certificate or "
				"private key path is empty");
		} else {
			mlog(LV_INFO, "http: TLS support enabled");
		}
	} else {
		mlog(LV_NOTICE, "http: TLS support deactivated via config");
	}

	size_t max_request_mem = g_config_file->get_ll("request_max_mem");
	HX_unit_size(temp_buff, std::size(temp_buff), max_request_mem, 1024, 0);
	mlog(LV_INFO, "pdu_processor: maximum request memory is %s", temp_buff);

	uint64_t val = g_config_file->get_ll("http_rqbody_flush_size");
	HX_unit_size(temp_buff, std::size(temp_buff), val, 1024, 0);
	mlog(LV_INFO, "http: request bodies to disk when exceeding %s", temp_buff);
	g_rqbody_flush_size = val;
	
	val = g_config_file->get_ll("http_rqbody_max_size");
	HX_unit_size(temp_buff, std::size(temp_buff), val, 1024, 0);
	mlog(LV_INFO, "hpm_processor: HPM maximum size is %s", temp_buff);
	g_rqbody_max_size = val;

	std::chrono::seconds fastcgi_exec_timeout{g_config_file->get_ll("fastcgi_exec_timeout")};
	HX_unit_seconds(temp_buff, std::size(temp_buff), fastcgi_exec_timeout.count(), 0);
	mlog(LV_INFO, "http: fastcgi execution timeout is %s", temp_buff);
	if (listener_init(*gxconfig, *g_config_file, http_support_tls) != 0)
		return EXIT_FAILURE;
	/*
	 * cleanup_4's scope_exit is deliberately NOT registered here even
	 * though listener_init() just ran - see below, right after
	 * threads_pool's cleanup_28, for why.
	 */

	const char *program_identifier = "http";
	auto istore_standalone = gxconfig->get_ll("istore_standalone");
	if (istore_standalone & ISTORE_SPLIT_DIRECTOR) {
		/*
		 * The module is loaded in both cases, because http still needs
		 * the exmdb_client portion of libgxs_exmdb_provider.
		 */
		mlog(LV_INFO, "Information Store is in another process; using RPCs");
	} else {
		program_identifier = "istore-director";
		mlog(LV_INFO, "Information Store is set to run in this process image with LPC");
	}

	gx_set_umask();
	filedes_limit_bump(gxconfig->get_ll("http_fd_limit"));
	service_init({g_config_file, g_dfl_svc_plugins,
		context_num, program_identifier, argv[0]});
	auto cleanup_6 = HX::make_scope_exit(service_stop);
	if (!service_register_service("ndr_stack_alloc",
	    reinterpret_cast<void *>(pdu_processor_ndr_stack_alloc),
	    typeid(*pdu_processor_ndr_stack_alloc))) {
		mlog(LV_ERR, "service_register ndr_stack_alloc failed");
		return EXIT_FAILURE;
	}
	if (service_run_early() != 0) {
		mlog(LV_ERR, "system: failed to run PLUGIN_EARLY_INIT");
		return EXIT_FAILURE;
	}
	if (switch_user_exec(*g_config_file, argv) != 0)
		return EXIT_FAILURE;
	heap_reaper trimmer(gxconfig->get_ll("malloc_trim_interval"));
	if (0 != service_run()) {
		mlog(LV_ERR, "system: failed to run services");
		return EXIT_FAILURE;
	}

	if (iconv_validate() != 0)
		return EXIT_FAILURE;
	textmaps_init();
	if (0 != system_services_run()) { 
		mlog(LV_ERR, "system: failed to run system services");
		return EXIT_FAILURE;
	}

	if (use_oidc && system_services_auth_login_oidc == nullptr) {
		mlog(LV_ERR, "http_auth_outlook requires a configured OIDC verifier (oidc_issuer, oidc_audiences)");
		return EXIT_FAILURE;
	}

	pdu_processor_init(context_num, netbios_name,
		dns_name, dns_domain, TRUE, max_request_mem,
		g_dfl_proc_plugins);
	auto cleanup_12 = HX::make_scope_exit(pdu_processor_stop);
	if (0 != pdu_processor_run()) {
		mlog(LV_ERR, "system: could not start PDU processor");
		return EXIT_FAILURE;
	}

	hpm_processor_init(context_num, g_dfl_hpm_plugins);
	auto cleanup_14 = HX::make_scope_exit(hpm_processor_stop);
	if (0 != hpm_processor_run()) {
		mlog(LV_ERR, "system: could not start HPM processor");
		return EXIT_FAILURE;
	}
	if (use_oidc && strcmp(gxconfig->get_value("oauth2_authorization_uri"), "auto") == 0 &&
	    !oidc_bridge_enabled()) {
		mlog(LV_ERR, "oauth2_authorization_uri=auto requires a valid oidc_bridge.json");
		return EXIT_FAILURE;
	}

	if (mod_rewrite_run(g_config_file->get_value("config_file_path")) != 0) {
		mlog(LV_ERR, "system: failed to start mod_rewrite");
		return EXIT_FAILURE;
	}
	mod_fastcgi_init(context_num, fastcgi_exec_timeout); 
	auto cleanup_18 = HX::make_scope_exit(mod_fastcgi_stop);
	if (0 != mod_fastcgi_run()) { 
		mlog(LV_ERR, "system: failed to start mod_fastcgi");
		return EXIT_FAILURE;
	}

	mod_cache_init(context_num);
	auto cleanup_20 = HX::make_scope_exit(mod_cache_stop);
	if (0 != mod_cache_run()) {
		mlog(LV_ERR, "system: failed to start mod_cache");
		return EXIT_FAILURE;
	}

	http_parser_init(context_num, http_conn_timeout,
		http_auth_times, block_interval_auth, http_support_tls,
		certificate_path, cb_passwd, private_key_path);
	auto cleanup_22 = HX::make_scope_exit(http_parser_stop);
	if (0 != http_parser_run()) { 
		mlog(LV_ERR, "system: failed to start HTTP parser");
		return EXIT_FAILURE;
	}

	contexts_pool_init(http_parser_get_contexts_list(),
		context_num,
		http_parser_get_context_socket,
		http_parser_get_context_timestamp,
		thread_charge_num, http_conn_timeout); 
	auto cleanup_24 = HX::make_scope_exit(contexts_pool_stop);
	if (0 != contexts_pool_run()) { 
		mlog(LV_ERR, "system: failed to start context_pool");
		return EXIT_FAILURE;
	}
 
	threads_pool_init(thread_init_num, http_parser_process);
	auto cleanup_28 = HX::make_scope_exit(threads_pool_stop);
	threads_pool_register_event_proc(http_parser_threads_event_proc);
	if (threads_pool_run("http.cfg:http_thread_init_num") != 0) {
		mlog(LV_ERR, "system: failed to start thread pool");
		return EXIT_FAILURE;
	}

	/*
	 * Connection acceptance thread comes last on *startup* (htls_thrwork
	 * needs an initialized contexts_pool object), but its scope_exit is
	 * registered last on purpose too, precisely so it is the first thing
	 * torn down on *shutdown*. Without this, listener_stop() (which was
	 * previously registered right after listener_init(), i.e. first =
	 * torn down LAST) left the accept thread running throughout the
	 * teardown of contexts_pool/http_parser/hpm_processor/threads_pool
	 * below it - a still-live connection could be handed off via
	 * contexts_pool_insert() and processed into already-destroyed
	 * context arrays (observed as a segfault in hpm_processor_insert_ctx
	 * -> g_context_list[] during shutdown, 2026-09-02/03). Stopping (and
	 * joining, see listener_ctx::reset()) the accept thread before any
	 * of that is torn down closes the race.
	 */
	if (listener_trigger_accept() != 0) {
		mlog(LV_ERR, "system: failed listening socket setup");
		return EXIT_FAILURE;
	}
	auto cleanup_4 = HX::make_scope_exit(listener_stop);
	
	mlog(LV_INFO, "system: HTTP daemon is now running");
	while (!g_httpmain_stop) {
		sleep(3);
		if (g_hup_signalled.exchange(false)) {
			http_reload_config();
			service_trigger_all(PLUGIN_RELOAD);
			hpm_processor_trigger(PLUGIN_RELOAD);
			pdu_processor_trigger(PLUGIN_RELOAD);
		}
		if (g_usr_signalled.exchange(false)) {
			extern void http_report();
			http_report();
			service_trigger_all(PLUGIN_REPORT);
			hpm_processor_trigger(PLUGIN_REPORT);
			pdu_processor_trigger(PLUGIN_REPORT);
		}
	}
	service_trigger_all(PLUGIN_QUENCH_ASYNC);
	pdu_processor_trigger(PLUGIN_QUENCH_ASYNC);
	return EXIT_SUCCESS;
}

static void term_handler(int signo)
{
	g_httpmain_stop = true;
}
