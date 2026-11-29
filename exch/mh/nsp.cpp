// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <csignal>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <optional>
#include <pthread.h>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <variant>
#include <fmt/format.h>
#include <libHX/ctype_helper.h>
#include <libHX/endian.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <gromox/atomic.hpp>
#include <gromox/config_file.hpp>
#include <gromox/cookie_parser.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/hpm_common.h>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/process.hpp>
#include <gromox/svc_loader.hpp>
#include <gromox/util.hpp>
#include "mh_common.hpp"
#include "nsp_bridge.hpp"
#include "nsp_common.hpp"
#include "nsp_ops.hpp"

using namespace gromox;
using namespace hpm_mh;
DECLARE_HPM_API(mh_nsp, );
using namespace mh_nsp;

static constexpr int AVERAGE_SESSION_PER_CONTEXT = 10;

///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

/**
 * @brief	NSP processing context struct
 */
struct MhNspContext : public MhContext
{
	explicit MhNspContext(int contextId, const std::string &excver) :
		MhContext(contextId, *get_request(contextId),
		get_auth_info(contextId), excver)
	{
		this->write_response = mh_nsp::write_response;
		ext_push.init(push_buff.get(), static_cast<uint32_t>(push_buff_size), EXT_FLAG_UTF16 | EXT_FLAG_WCOUNT);
		epush = &ext_push;
	}

	ec_error_t getaddressbookurl(std::string *);
	ec_error_t getmailboxurl(const getmailboxurl_request &, getmailboxurl_response &);

	nsp_ext_pull ext_pull{};
	nsp_ext_push ext_push{};
};

class MhNspPlugin {
public:
	explicit MhNspPlugin(const struct dlfuncs &);
	~MhNspPlugin();
	NOMOVE(MhNspPlugin);

	http_status process(int, const void*, uint64_t);
private:
	using SessionIterator = std::unordered_map<std::string, session_data>::iterator;
	using ProcRes = std::optional<http_status>;

	static void* scanWork(void*);

	SessionIterator removeSession(SessionIterator);
	SessionIterator removeSession(const char*);

	ProcRes loadCookies(MhNspContext&);
	ProcRes bind(MhNspContext&);
	ProcRes unbind(MhNspContext&);
	ProcRes getMailboxUrl(MhNspContext&);
	ProcRes getAddressBookUrl(MhNspContext&);
	template<typename RQ, typename RS> ProcRes proxy(MhNspContext &);

	gromox::atomic_bool stop = false;
	pthread_t scan;
	std::mutex hashLock;
	std::unordered_map<std::string, int> users;
	std::unordered_map<std::string, session_data> sessions;
	std::string m_server_version;

	static constexpr std::pair<const char *, MhNspPlugin::ProcRes(MhNspPlugin::*)(MhNspContext&)> reqProcessors[19] = {
		{"bind", &MhNspPlugin::bind},
		{"comparemids", &MhNspPlugin::proxy<comparemids_request, comparemids_response>},
		{"dntomid", &MhNspPlugin::proxy<dntomid_request, dntomid_response>},
		{"getaddressbookurl", &MhNspPlugin::getAddressBookUrl},
		{"getmailboxurl", &MhNspPlugin::getMailboxUrl},
		{"getmatches", &MhNspPlugin::proxy<getmatches_request, getmatches_response>},
		{"getproplist", &MhNspPlugin::proxy<getproplist_request, getproplist_response>},
		{"getprops", &MhNspPlugin::proxy<getprops_request, getprops_response>},
		{"getspecialtable", &MhNspPlugin::proxy<getspecialtable_request, getspecialtable_response>},
		{"gettemplateinfo", &MhNspPlugin::proxy<gettemplateinfo_request, gettemplateinfo_response>},
		{"modlinkatt", &MhNspPlugin::proxy<modlinkatt_request, modlinkatt_response>},
		{"modprops", &MhNspPlugin::proxy<modprops_request, modprops_response>},
		{"querycolumn", &MhNspPlugin::proxy<querycolumns_request, querycolumns_response>},
		{"queryrows", &MhNspPlugin::proxy<queryrows_request, queryrows_response>},
		{"resolvenames", &MhNspPlugin::proxy<resolvenames_request, resolvenames_response>},
		{"resortrestriction", &MhNspPlugin::proxy<resortrestriction_request, resortrestriction_response>},
		{"seekentries", &MhNspPlugin::proxy<seekentries_request, seekentries_response>},
		{"unbind", &MhNspPlugin::unbind},
		{"updatestat", &MhNspPlugin::proxy<updatestat_request, updatestat_response>},
	};
};

///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

void* MhNspPlugin::scanWork(void* ptr)
{
	MhNspPlugin& plugin = *static_cast<MhNspPlugin*>(ptr);
	while (!plugin.stop) {
		auto cur_time = tp_now();
		{
		std::unique_lock hl_hold(plugin.hashLock);
		for (auto entry = plugin.sessions.begin(); entry != plugin.sessions.end(); ) {
			if (entry->second.expire_time < cur_time)
				entry = plugin.removeSession(entry);
			else
				++entry;
		}
		}
		sleep(3);
	}
	return nullptr;
}

///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

static constexpr struct cfg_directive mhnsp_gxcfg_deflt[] = {
	{"reported_server_version", "15.00.0847.4040"},
	CFG_TABLE_END,
};

/**
 * @brief	Initialize NSP plugin
 *
 * @throws	std::runtime_error
 *
 * @param	ppdata	Plugin API data
 */
MhNspPlugin::MhNspPlugin(const struct dlfuncs &ppdata)
{
	LINK_HPM_API(ppdata)
	if (!query_service1(nsp_interface_bind) ||
	    !query_service1(nsp_interface_compare_mids) ||
	    !query_service1(nsp_interface_dntomid) ||
	    !query_service1(nsp_interface_get_matches) ||
	    !query_service1(nsp_interface_get_proplist) ||
	    !query_service1(nsp_interface_get_props) ||
	    !query_service1(nsp_interface_get_specialtable) ||
	    !query_service1(nsp_interface_get_templateinfo) ||
	    !query_service1(nsp_interface_mod_linkatt) ||
	    !query_service1(nsp_interface_mod_props) ||
	    !query_service1(nsp_interface_query_columns) ||
	    !query_service1(nsp_interface_query_rows) ||
	    !query_service1(nsp_interface_resolve_namesw) ||
	    !query_service1(nsp_interface_resort_restriction) ||
	    !query_service1(nsp_interface_seek_entries) ||
	    !query_service1(nsp_interface_unbind) ||
	    !query_service1(nsp_interface_update_stat))
		throw std::runtime_error("exchange_nsp not loaded\n");
	auto cfg = config_file_initd("gromox.cfg", get_config_path(), mhnsp_gxcfg_deflt);
	if (cfg != nullptr)
		m_server_version = cfg->get_value("reported_server_version");
	size_t context_num = get_context_num();
	users.reserve(AVERAGE_SESSION_PER_CONTEXT*context_num);
	sessions.reserve(AVERAGE_SESSION_PER_CONTEXT*context_num);
	stop = false;
	if (pthread_create4(&scan, nullptr, &MhNspPlugin::scanWork, this)) {
		stop = true;
		throw std::runtime_error("failed to create scanning thread");
	}
}

/**
 * @brief	Destructor
 *
 * Stops the scan thread and block until it exited.
 */
MhNspPlugin::~MhNspPlugin()
{
	if (!stop) {
		stop = true;
		if (!pthread_equal(scan, {})) {
			pthread_kill(scan, SIGALRM);
			pthread_join(scan, nullptr);
		}
	}
}

/**
 * @brief	Remove a session
 *
 * Remove session and decrease users session count.
 * If the session count drops to zero, the user is automatically removed.
 *
 * Does not perform locking, any relevant locks must be acquired before calling.
 *
 * @param	session	Iterator to the session to remove
 *
 * @return	Iterator of the next element
 */
MhNspPlugin::SessionIterator MhNspPlugin::removeSession(SessionIterator session)
{
	if (session == sessions.end())
		return session;
	auto user = users.find(session->second.username);
	if (user != users.end() && --user->second <= 0)
		users.erase(user);
	return sessions.erase(session);
}

/**
 * @brief	Remove a session
 *
 * Remove session and decrease users session count.
 * If the session count drops to zero, the user is automatically removed.
 *
 * Does not perform locking, any relevant locks must be acquired before calling.
 *
 * @param	sessionID	ID of the session to remove
 *
 * @return	Iterator of the next element
 */
MhNspPlugin::SessionIterator MhNspPlugin::removeSession(const char* sessionID)
{return removeSession(sessions.find(sessionID));}

///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

static std::unique_ptr<MhNspPlugin> g_mhnsp_plugin; ///< Global plugin

static bool nsp_preproc(int);
static int nsp_retr(int);
static http_status nsp_proc(int, const void*, uint64_t);

/**
 * @brief	Plugin setup/teardown
 *
 * @param	reason	Whether to create ot destroy plugin
 * @param	plugdata	Data required for creation
 *
 * @return	TRUE if successful, false otherwise
 */
bool HPM_mh_nsp(enum plugin_op reason, const struct dlfuncs &plugdata)
{
	HPM_INTERFACE interface;

	switch (reason) {
	case PLUGIN_INIT: {
		if (service_run_library({"libgxs_mysql_adaptor.so", SVC_mysql_adaptor}) != PLUGIN_LOAD_OK)
			return false;
		std::unique_ptr<MhNspPlugin> created;
		try {
			created = std::make_unique<MhNspPlugin>(plugdata);
		} catch(std::bad_alloc& exc) {
			mlog(LV_ERR, "mh_nsp: failed to allocate plugin memory (%s)", exc.what());
		} catch(std::runtime_error& exc) {
			mlog(LV_ERR, "mh_nsp: failed to initialize plugin (%s)", exc.what());
		} catch(std::exception& exc) {
			mlog(LV_ERR, "mh_nsp: unknown error during initialization (%s)", exc.what());
		}
		interface.preproc = nsp_preproc;
		interface.proc = nsp_proc;
		interface.retr = nsp_retr;
		interface.send = nullptr;
		interface.receive = nullptr;
		interface.term = nullptr;
		if (!register_interface(&interface))
			return false;
		g_mhnsp_plugin = std::move(created);
		return TRUE;
	}
	case PLUGIN_FREE:
		g_mhnsp_plugin.reset();
		return TRUE;
	default:
		return false;
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

/**
 * @brief	Preprocess request
 *
 * @param	context_id	ID of request context
 *
 * @return	TRUE if request is valid, false on error
 */
static bool nsp_preproc(int context_id)
{
	auto prequest = get_request(context_id);
	if (prequest->imethod != http_method::post)
		return false;
	auto uri = prequest->f_request_uri.c_str();
	if (strncasecmp(uri, "/mapi/nspi/?MailboxId=", 22) != 0)
		return false;
	auto pconnection = get_connection(context_id);
	set_ep_info(context_id, &uri[22], pconnection->server_port);
	return TRUE;
}

ec_error_t MhNspContext::getaddressbookurl(std::string *dest) try
{
	unsigned int user_id = 0;

	if (!mysql_adaptor_get_user_ids(auth_info.username, &user_id, nullptr, nullptr))
		return ecError;
	char username1[13]{};
	gx_strlcpy(username1, auth_info.username, std::size(username1));
	HX_strlower(username1);
	auto token = strchr(auth_info.username, '@');
	if (token != nullptr)
		++token;
	else
		token = username1;
	*dest = fmt::format("https://{}/mapi/nspi/?MailboxId={}{}{}{}-{}{}-{}{}-{}{}-{}{}{}@{}",
		get_host_ID(), username1[0], username1[1], username1[2], username1[3],
		username1[4], username1[5], username1[6], username1[7], username1[8],
		username1[9], username1[10], username1[11], be32_to_cpu(cpu_to_le32(user_id)), token);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return ecServerOOM;
}

ec_error_t MhNspContext::getmailboxurl(const getmailboxurl_request &req,
    getmailboxurl_response &resp) try
{
	std::string tmp_buff = req.user_dn;
	auto token = strrchr(tmp_buff.data(), '/');
	if (token == nullptr || strncasecmp(token, "/cn=", 4) != 0)
		return getaddressbookurl(&resp.server_url);
	*token = '\0';
	token = strrchr(tmp_buff.data(), '/');
	if (token == nullptr || strncasecmp(token, "/cn=", 4) != 0)
		return getaddressbookurl(&resp.server_url);
	resp.server_url = fmt::format("https://{}/mapi/emsmdb/?MailboxId={}",
	                  get_host_ID(), &token[4]);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

static void produce_session(const char *tag, char *session)
{
	using gromox::rand;
	auto cur_time = time(nullptr);
	char temp_time[16], temp_name[16];
	snprintf(temp_time, std::size(temp_time), "%lx", static_cast<long>(cur_time));
	if (strlen(tag) >= 16) {
		memcpy(temp_name, tag, 16);
	} else {
		memset(temp_name, '0', 16);
		memcpy(temp_name, tag, strlen(tag));
	}
	for (char *c = temp_name, *end = temp_name+16; c < end; ++c)
		if (!HX_isalpha(*c) && !HX_isdigit(*c))
			*c = !HX_isalpha(*c) && !HX_isdigit(*c) ?
			     '0' + rand() % 10 : HX_tolower(*c);
	for (size_t i = 0; i < 32; ++i) {
		auto mod = i % 4;
		auto pos = i / 4;
		session[i] = mod == 0 || mod == 1 ? temp_name[pos*2+mod] :
		             mod == 2 ? 'a' + rand() % 26 : temp_time[pos];
	}
	session[32] = '\0';
}

///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

/**
 * @brief	Parse request cookies
 *
 * @param	Context object to process
 *
 * @return	std::nullopt if successful, plugin return code otherwise
 */
MhNspPlugin::ProcRes MhNspPlugin::loadCookies(MhNspContext& ctx)
{
	auto tmp_len = ctx.orig.f_cookie.size();
	if (tmp_len == 0) {
		if (strcasecmp(ctx.request_value, "Bind") != 0)
			return ctx.error_responsecode(resp_code::missing_cookie);
		ctx.session = nullptr;
		if (strcasecmp(ctx.request_value, "PING") == 0) {
			nsp_bridge_touch_handle(ctx.session_guid);
			return ctx.ping_response();
		}
		return std::nullopt;
	}

	cookie_jar pparser;
	if (pparser.add(ctx.orig.f_cookie) != ecSuccess)
		return ctx.error_responsecode(resp_code::enomem);
	auto string = pparser["sid"];
	if (string == nullptr || string->size() >= std::size(ctx.session_string))
		return ctx.error_responsecode(resp_code::invalid_ctx_cookie);
	gx_strlcpy(ctx.session_string, string->c_str(), std::size(ctx.session_string));
	if (strcasecmp(ctx.request_value, "PING") != 0 &&
	    strcasecmp(ctx.request_value, "Unbind") != 0) {
		string = pparser["sequence"];
		if (string == nullptr || !ctx.sequence_guid.from_str(string->c_str()))
			return ctx.error_responsecode(resp_code::invalid_ctx_cookie);
	}

	std::unique_lock hl_hold(hashLock);
	auto it = sessions.find(ctx.session_string);
	if (it == sessions.end())
		return ctx.error_responsecode(resp_code::ctx_not_found);
	if (it->second.expire_time < ctx.start_time) {
		removeSession(it);
		return ctx.error_responsecode(resp_code::ctx_not_found);
	}
	ctx.session = &it->second;
	if (strcasecmp(ctx.request_value, "PING") != 0 &&
	    strcasecmp(ctx.request_value, "Bind") !=0 &&
	    strcasecmp(ctx.request_value, "Unbind") != 0 &&
	    ctx.sequence_guid != ctx.session->sequence_guid)
			return ctx.error_responsecode(resp_code::invalid_seq);
	if (strcasecmp(ctx.request_value, "PING") != 0 &&
	    strcasecmp(ctx.request_value, "Unbind") != 0) {
		ctx.sequence_guid = GUID::random_new();
		ctx.session->sequence_guid = ctx.sequence_guid;
	}
	ctx.session_guid = ctx.session->session_guid;
	ctx.session->expire_time = ctx.start_time + session_valid_interval + session_valid_extragrace;
	if (strcasecmp(ctx.request_value, "PING") == 0) {
		nsp_bridge_touch_handle(ctx.session_guid);
		return ctx.ping_response();
	}
	return std::nullopt;
}

MhNspPlugin::ProcRes MhNspPlugin::bind(MhNspContext& ctx)
{
	bind_request request;
	if (ctx.ext_pull.g_nsp_request(request) != pack_result::ok)
		return ctx.error_responsecode(resp_code::invalid_rq_body);
	bind_response response;
	response.result = nsp_bridge_run(ctx.session_guid, request, response);
	if (response.result != ecSuccess) {
		if (ctx.ext_push.p_nsp_response(response) != pack_result::ok)
			return ctx.failure_response(RPC_X_BAD_STUB_DATA);
		return std::nullopt;
	}
	if (ctx.session != nullptr) {
		std::lock_guard hl_hold(hashLock);
		auto sd_iter = sessions.find(ctx.session_string);
		if (sd_iter != sessions.end()) {
			auto& psession = sd_iter->second;
			nsp_bridge_unbind(psession.session_guid);
			psession.session_guid = ctx.session_guid;
		}
	} else {
		produce_session(ctx.auth_info.username, ctx.session_string);
		ctx.sequence_guid = GUID::random_new();
		auto exptime = tp_now() + session_valid_interval + session_valid_extragrace;
		std::unique_lock hl_hold(hashLock);
		try {
			auto emplaced = sessions.try_emplace(ctx.session_string, ctx.session_guid, ctx.sequence_guid, ctx.auth_info.username, exptime);
			if (!emplaced.second) {
				hl_hold.unlock();
				nsp_bridge_unbind(ctx.session_guid);
				auto ret = ctx.failure_response(ecInsufficientResrc);
				cov_retake(hl_hold);
				return ret;
			}
			auto ucount = users.emplace(emplaced.first->second.username, 0);
			++ucount.first->second;
		} catch (const std::bad_alloc &) {
			hl_hold.unlock();
			nsp_bridge_unbind(ctx.session_guid);
			auto ret = ctx.failure_response(ecServerOOM);
			cov_retake(hl_hold);
			return ret;
		}
	}
	if (ctx.ext_push.p_nsp_response(response) != pack_result::ok)
		return ctx.failure_response(RPC_X_BAD_STUB_DATA);
	return std::nullopt;
}

MhNspPlugin::ProcRes MhNspPlugin::unbind(MhNspContext& ctx)
{
	unbind_request request;
	if (ctx.ext_pull.g_nsp_request(request) != pack_result::ok)
		return ctx.error_responsecode(resp_code::invalid_rq_body);
	unbind_response response;
	response.result = nsp_bridge_unbind(ctx.session_guid);
	{
		std::unique_lock hl_hold(hashLock);
		removeSession(ctx.session_string);
	}
	if (ctx.ext_push.p_nsp_response(response) != pack_result::ok)
		return ctx.failure_response(RPC_X_BAD_STUB_DATA);
	return std::nullopt;
}

template<typename RQ, typename RS>
MhNspPlugin::ProcRes MhNspPlugin::proxy(MhNspContext &ctx)
{
	RQ request;
	if (ctx.ext_pull.g_nsp_request(request) != pack_result::ok)
		return ctx.error_responsecode(resp_code::invalid_rq_body);
	RS response;
	response.result = nsp_bridge_run(ctx.session_guid, request, response);
	if (ctx.ext_push.p_nsp_response(response) != pack_result::ok)
		return ctx.failure_response(RPC_X_BAD_STUB_DATA);
	return std::nullopt;
}

MhNspPlugin::ProcRes MhNspPlugin::getMailboxUrl(MhNspContext& ctx)
{
	getmailboxurl_request request;
	if (ctx.ext_pull.g_nsp_request(request) != pack_result::ok)
		return ctx.error_responsecode(resp_code::invalid_rq_body);
	getmailboxurl_response response;
	response.result = ctx.getmailboxurl(request, response);
	if (ctx.ext_push.p_nsp_response(response) != pack_result::ok)
		return ctx.failure_response(RPC_X_BAD_STUB_DATA);
	return std::nullopt;
}

MhNspPlugin::ProcRes MhNspPlugin::getAddressBookUrl(MhNspContext& ctx)
{
	getaddressbookurl_request request;
	if (ctx.ext_pull.g_nsp_request(request) != pack_result::ok)
		return ctx.error_responsecode(resp_code::invalid_rq_body);
	getaddressbookurl_response response;
	response.result = ctx.getaddressbookurl(&response.server_url);
	if (ctx.ext_push.p_nsp_response(response) != pack_result::ok)
		return ctx.failure_response(RPC_X_BAD_STUB_DATA);
	return std::nullopt;
}

http_status MhNspPlugin::process(int context_id, const void *content,
    uint64_t length)
{
	auto heapctx = std::make_unique<MhNspContext>(context_id, m_server_version); /* huge object */
	MhNspContext &ctx = *heapctx;
	if (ctx.auth_info.auth_status != http_status::ok)
		return http_status::unauthorized;
	if (!ctx.loadHeaders())
		return http_status::none;
	if (ctx.request_value[0] == '\0')
		return ctx.error_responsecode(resp_code::invalid_verb);
	if (ctx.request_id[0] == '\0' || ctx.client_info[0] == '\0')
		return ctx.error_responsecode(resp_code::missing_header);
	auto result = loadCookies(ctx);
	if (result.has_value())
		return result.value();
	set_context(context_id);
	rpc_new_stack();
	auto cleanup_0 = HX::make_scope_exit([&]() { rpc_free_stack(); });

	ctx.ext_pull.init(content, length, cu_alloc1, EXT_FLAG_UTF16 | EXT_FLAG_WCOUNT);
	HX_strlower(ctx.request_value);
	auto proc = std::lower_bound(cbegin(reqProcessors), cend(reqProcessors),
	            ctx.request_value, [](decltype(*reqProcessors) &a, const char *b) STATIC_IN_CXX23 -> bool {
	            	return strcmp(a.first, b) < 0;
	            });
	if (proc == cend(reqProcessors) || strcmp(proc->first, ctx.request_value) != 0)
		return ctx.error_responsecode(resp_code::invalid_rq_type);
	result = (this->*proc->second)(ctx);
	if (result.has_value())
		return result.value();
	return ctx.normal_response();
}

static int nsp_retr(int)
{ return HPM_RETRIEVE_DONE; }

static http_status nsp_proc(int context_id, const void *content, uint64_t length)
{
	return g_mhnsp_plugin != nullptr ? g_mhnsp_plugin->process(context_id, content, length) : http_status::none;
}
