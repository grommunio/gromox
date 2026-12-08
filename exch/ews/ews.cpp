// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <limits>
#include <string>
#include <thread>
#include <tinyxml2.h>
#include <unordered_map>
#include <fmt/chrono.h>
#include <fmt/format.h>
#include <libHX/scope.hpp>
#include <vmime/utility/url.hpp>
#include <gromox/bounce_gen.hpp>
#include <gromox/config_file.hpp>
#include <gromox/exmdb_client.hpp>
#include <gromox/hpm_common.h>
#include <gromox/notify_types.hpp>
#include <gromox/paths.h>
#include <gromox/propval.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/svc_loader.hpp>
#include "exceptions.hpp"
#include "hash.hpp"
#include "requests.hpp"
#include "soaputil.hpp"

DECLARE_HPM_API(gromox::EWS, );

namespace gromox::EWS::Exceptions {

/**
 * @brief      Initialize EWSError
 *
 * @param t    EWS ResponseCode
 * @param m    Error message
 */
EWSError::EWSError(const char* t, const std::string& m) : DispatchError(m), type(t)
{}

} // gromox::EWS::Exceptions

using namespace gromox;
using namespace gromox::EWS;
using namespace tinyxml2;

using Exceptions::DispatchError;

namespace {

/**
 * @brief     Convert replica ID to replica GUID
 *
 * Currently only replica IDs 1 and 5 are supported.
 *
 * @param     mbinfo   Mailbox metadata
 * @param     replid   Replica ID
 *
 * @return    Replica GUID
 */
GUID replid_to_replguid(const gromox::EWS::Structures::sMailboxInfo& mbinfo, uint16_t replid)
{
	GUID guid;
	if (replid == 1)
		guid = mbinfo.isPublic ? rop_util_make_domain_guid(mbinfo.accountId) : rop_util_make_user_guid(mbinfo.accountId);
	else if (replid == 2)
		guid = exc_replid2;
	else if (replid == 3)
		guid = exc_replid3;
	else if (replid == 4)
		guid = exc_replid4;
	else if (replid == 5)
		guid = mbinfo.mailboxGuid;
	else
		throw DispatchError(Exceptions::E3193);
	return guid;
}

/**
 * @brief      Write basic response header
 *
 * @param      ctx_id          Request context identifier
 * @param      code            HTTP response code
 * @param      content_length  Length of the response body
 */
static void writeheader(detail::ContextKey ctx_id, http_status code,
    size_t content_length, bool chunked = false)
{
	static constexpr char templ[] =
	        "HTTP/1.1 {} {}\r\n"
	        "Content-Type: text/xml\r\n"
	        "Content-Length: {}\r\n"
	        "\r\n";
	static constexpr char templ_nolen[] =
	        "HTTP/1.1 {} {}\r\n"
	        "Content-Type: text/xml\r\n"
	        "\r\n";
	static constexpr char templ_chunked[] =
	        "HTTP/1.1 {} {}\r\n"
	        "Content-Type: text/xml\r\n"
	        "Transfer-Encoding: chunked\r\n"
	        "\r\n";
	const char* status = "OK";
	switch(code) {
	case http_status::bad_request: status = "Bad Request"; break;
	case http_status::server_error: status = "Internal Server Error"; break;
	default: break;
	}
	std::string rs;
	if (chunked)
		rs = fmt::format(templ_chunked, static_cast<int>(code), status);
	else if (content_length > 0)
		rs = fmt::format(templ, static_cast<int>(code), status, content_length);
	else
		rs = fmt::format(templ_nolen, static_cast<int>(code), status);
	write_response(ctx_id, rs.c_str(), rs.size());
}

/**
 * @brief      Write content
 *
 * @param      ctx_id    Context Id to write content to
 * @param      data      Data to write
 * @param      log       Whether write data to log
 * @param      loglevel  Log level
 */
static void writecontent(detail::ContextKey ctx_id, std::string_view data,
    bool log, gx_loglevel loglevel)
{
	write_response(ctx_id, data.data(), static_cast<int>(data.size()));
	if (log)
		mlog(loglevel, "[ews#%d] Response: %s", ctx_id, data.data());
}

/**
 * @brief      Write one HTTP/1.1 chunk (Transfer-Encoding: chunked)
 */
static void writechunk(detail::ContextKey ctx_id, std::string_view data,
    bool log, gx_loglevel loglevel)
{
	if (data.empty())
		return;
	std::string header = fmt::format("{:x}\r\n", data.size());
	write_response(ctx_id, header.c_str(), header.size());
	write_response(ctx_id, data.data(), static_cast<int>(data.size()));
	write_response(ctx_id, "\r\n", 2);
	if (log)
		mlog(loglevel, "[ews#%d] Response: %s", ctx_id, data.data());
}

} // anonymous namespace


/**
 * @brief      Context data for debugging purposes
 *
 * Will only be present if explicitely requested by the
 * `ews_debug` configuration directive.
 */
struct EWSPlugin::DebugCtx {
	static constexpr uint8_t FL_LOCK = 1 << 0;
	static constexpr uint8_t FL_RATELIMIT = 1 << 1;
	static constexpr uint8_t FL_LOOP_DETECT = 1 << 2;

	explicit DebugCtx(const std::string_view&);

	std::mutex requestLock{};
	std::mutex hashLock{};
	std::unordered_map<uint64_t, size_t> requestHashes; ///< How often a request with this hash value occurred
	gromox::time_point last{};
	gromox::time_duration minRequestTime{};
	uint32_t loopThreshold = 0;  ///< How many request repetitions to ignore before warning
	uint8_t flags = 0;
};

/**
 * @brief      Initialize debugging context
 *
 * Takes a string containing comma-separated debugging options.
 * Supported options are:
 * - `sequential`: Disable parallel processing of requests
 * - `rate_limit=<x>`: Only process <x> requests per second.
 *   Currently implies `sequential` (might be changed in the future).
 *
 * @param      opts    Debugging option string
 */
EWSPlugin::DebugCtx::DebugCtx(const std::string_view& opts)
{
	size_t start = 0;
	for (size_t end = opts.find(',', start); start != opts.npos;
	     end = opts.find(',', start)) {
		std::string_view opt = opts.substr(start, end - start);
		start = end + (end != std::string_view::npos);
		if (opt == "sequential") {
			flags |= FL_LOCK;
		} else if (opt.substr(0, 11) == "rate_limit=") {
			unsigned long rateLimit = static_cast<uint32_t>(std::stoul(std::string(opt.substr(11))));
			if (rateLimit) {
				flags |= FL_RATELIMIT | FL_LOCK;
				minRequestTime = std::chrono::nanoseconds(1000000000/rateLimit);
			}
		} else if (opt == "loop_detect") {
			flags |= FL_LOOP_DETECT;
		} else if (opt.substr(0, 12) == "loop_detect=") {
			flags |= FL_LOOP_DETECT;
			loopThreshold = static_cast<uint32_t>(std::stoul(std::string(opt.substr(12))));
		} else {
			mlog(LV_WARN, "[ews] Ignoring unknown debug directive '%s'", std::string(opt).c_str());
		}
	}
}

///////////////////////////////////////////////////////////////////////////////

bool EWSPlugin::_exmdb::get_message_property(const char *dir,
    const char *username, cpid_t cpid, uint64_t message_id, proptag_t proptag,
    void **ppval) const
{
	TPROPVAL_ARRAY propvals;
	if (!get_message_properties(dir, username, cpid, message_id,
	    {&proptag, 1}, &propvals))
		return false;
	*ppval = propvals.count == 1 && propvals.ppropval->proptag == proptag ?
	         propvals.ppropval->pvalue : nullptr;
	return true;
}


void* EWSContext::alloc(size_t count)
{
	return ndr_stack_alloc(NDR_STACK_IN, count);
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Deserialize request data and call processing function
 *
 * Provides a convenient handler function template when complete
 * de-serialization of request data is desired.
 *
 * @param      request   Request data
 * @param      response  Response data
 *
 * @tparam     T         Request data type
 */
template<typename T>
static void process(const XMLElement *request, XMLElement *response, EWSContext& context)
{
	Requests::process(T(request), response, context);
}

/**
 * Mapping of request names to handler functions.
 */
const std::unordered_map<std::string, EWSPlugin::Handler> EWSPlugin::requestMap = {
	{"AddDelegate", process<Structures::mAddDelegateRequest>},
	{"AddEntityFeedback", process<Structures::mAddEntityFeedbackRequest>},
	{"ConvertId", process<Structures::mConvertIdRequest>},
	{"CopyFolder", process<Structures::mCopyFolderRequest>},
	{"CopyItem", process<Structures::mCopyItemRequest>},
	{"CreateAttachment", process<Structures::mCreateAttachmentRequest>},
	{"CreateFolder", process<Structures::mCreateFolderRequest>},
	{"CreateItem", process<Structures::mCreateItemRequest>},
	{"CreateUserConfiguration", process<Structures::mCreateUserConfigurationRequest>},
	{"DeleteAttachment", process<Structures::mDeleteAttachmentRequest>},
	{"DeleteFolder", process<Structures::mDeleteFolderRequest>},
	{"DeleteItem", process<Structures::mDeleteItemRequest>},
	{"DeleteUserConfiguration", process<Structures::mDeleteUserConfigurationRequest>},
	{"EmptyFolder", process<Structures::mEmptyFolderRequest>},
	{"ExpandDL", process<Structures::mExpandDLRequest>},
	{"FindFolder", process<Structures::mFindFolderRequest>},
	{"FindItem", process<Structures::mFindItemRequest>},
	{"FindPeople", process<Structures::mFindPeopleRequest>},
	{"GetAppManifests", process<Structures::mGetAppManifestsRequest>},
	{"GetAppMarketplaceUrl", process<Structures::mGetAppMarketplaceUrlRequest>},
	{"GetAttachment", process<Structures::mGetAttachmentRequest>},
	{"GetDelegate", process<Structures::mGetDelegateRequest>},
	{"GetEvents", process<Structures::mGetEventsRequest>},
	{"GetFolder", process<Structures::mGetFolderRequest>},
	{"GetInboxRules", process<Structures::mGetInboxRulesRequest>},
	{"GetItem", process<Structures::mGetItemRequest>},
	{"GetMailTips", process<Structures::mGetMailTipsRequest>},
	{"GetPersona", process<Structures::mGetPersonaRequest>},
	{"GetRoomLists", process<Structures::mGetRoomListsRequest>},
	{"GetRooms", process<Structures::mGetRoomsRequest>},
	{"GetServerTimeZones", process<Structures::mGetServerTimeZonesRequest>},
	{"GetServiceConfiguration", process<Structures::mGetServiceConfigurationRequest>},
	{"GetStreamingEvents", process<Structures::mGetStreamingEventsRequest>},
	{"GetUnifiedGroupsSettings", process<Structures::mGetUnifiedGroupsSettingsRequest>},
	{"GetUserAvailabilityRequest", process<Structures::mGetUserAvailabilityRequest>},
	{"GetUserConfiguration", process<Structures::mGetUserConfigurationRequest>},
	{"GetUserOofSettingsRequest", process<Structures::mGetUserOofSettingsRequest>},
	{"GetUserPhoto", process<Structures::mGetUserPhotoRequest>},
	{"MarkAsJunk", process<Structures::mMarkAsJunkRequest>},
	{"MoveFolder", process<Structures::mMoveFolderRequest>},
	{"MoveItem", process<Structures::mMoveItemRequest>},
	{"RemoveDelegate", process<Structures::mRemoveDelegateRequest>},
	{"ResolveNames", process<Structures::mResolveNamesRequest>},
	{"UpdateDelegate", process<Structures::mUpdateDelegateRequest>},
	{"SendItem", process<Structures::mSendItemRequest>},
	{"SetUserOofSettingsRequest", process<Structures::mSetUserOofSettingsRequest>},
	{"Subscribe", process<Structures::mSubscribeRequest>},
	{"SyncFolderHierarchy", process<Structures::mSyncFolderHierarchyRequest>},
	{"SyncFolderItems", process<Structures::mSyncFolderItemsRequest>},
	{"Unsubscribe", process<Structures::mUnsubscribeRequest>},
	{"UpdateFolder", process<Structures::mUpdateFolderRequest>},
	{"UpdateInboxRules", process<Structures::mUpdateInboxRulesRequest>},
	{"UpdateItem", process<Structures::mUpdateItemRequest>},
	{"UpdateUserConfiguration", process<Structures::mUpdateUserConfigurationRequest>},
};

///////////////////////////////////////////////////////////////////////////////

static void ews_event_proc(const char*, BOOL table, uint32_t, const DB_NOTIFY*);
static void ews_rearm_proc(const char *);

/**
 * @brief      Preprocess request
 *
 * @param      ctx_id  Request context identifier
 *
 * @return     TRUE if the request is to be processed by this plugin, false otherwise
 */
bool EWSPlugin::preproc(detail::ContextKey ctx_id)
{
	auto req = get_request(ctx_id);
	return strcasecmp(req->f_request_uri.c_str(), "/EWS/Exchange.asmx") == 0;
}

http_status EWSPlugin::fault(detail::ContextKey ctx_id, http_status code,
    const std::string_view content)
{
	writeheader(ctx_id, code, content.length());
	if (content.length())
		write_response(ctx_id, content.data(), content.length());
	return code;
}

/**
 * @brief      Process request
 *
 * Checks if an authentication context exists, dispatches the request and
 * writes the response.
 *
 * @param      ctx_id   Request context identifier
 * @param      content  Request data
 * @param      len      Length of request data
 *
 * @return     TRUE if request was handled, false otherwise
 */
http_status EWSPlugin::proc(detail::ContextKey ctx_id, const void* content, uint64_t len)
{
	auto req = get_request(ctx_id);
	if (req->imethod != http_method::post)
		return http_status::method_not_allowed;
	HTTP_AUTH_INFO auth_info = get_auth_info(ctx_id);
	if (auth_info.auth_status != http_status::ok)
		return http_status::unauthorized;
	dispatch(ctx_id, auth_info, content, len);
	return http_status::ok;
}

/**
 * @brief      Dispatch request to appropriate handler
 *
 * @param      ctx_id     Request context identifier
 * @param      auth_info  Authentication context
 * @param      data       Request data
 * @param      len        Length of request data
 *
 * @return     Pair of response content and HTTP response code
 */
http_status EWSPlugin::dispatch(detail::ContextKey ctx_id, HTTP_AUTH_INFO &auth_info,
    const void *data, uint64_t len) try
{
	if (ctx_id < 0 || static_cast<size_t>(ctx_id) >= contexts.size())
		return fault(ctx_id, http_status::server_error, "Invalid context ID");
	std::unique_lock<std::mutex> lockProxy;
	if (debug) {
		if (debug->flags & DebugCtx::FL_LOCK)
			lockProxy = std::unique_lock<std::mutex>(debug->requestLock);
		if (debug->flags & DebugCtx::FL_RATELIMIT) {
			auto now = tp_now();
			std::this_thread::sleep_for(debug->last - now + debug->minRequestTime);
			debug->last = now;
		}
		if (debug->flags & DebugCtx::FL_LOOP_DETECT) {
			std::lock_guard hashGuard(debug->hashLock);
			uint64_t hash = FNV()(data, len);
			size_t count = debug->requestHashes[hash]++;
			if (count > debug->loopThreshold)
				mlog(LV_WARN, "[ews#%d]%s: Possible loop, request hash has been seen %zu time%s before", ctx_id,
				     timestamp().c_str(), count, count == 1 ? "" : "s");
		}
	}

	using namespace std::string_literals;
	auto &pc = contexts[ctx_id] =
	           std::make_unique<EWSContext>(ctx_id,
	           auth_info, static_cast<const char *>(data), len, *this);
	EWSContext& context = *pc;
	const XMLElement *request = context.request().body->FirstChildElement();
	if (!request)
		return fault(ctx_id, http_status::bad_request, "Missing request node");
	if (request->NextSibling())
		mlog(LV_WARN, "[ews#%d]%s Additional request nodes found - ignoring", ctx_id, timestamp().c_str());
	if (!rpc_new_stack())
		mlog(LV_WARN, "[ews#%d]%s Failed to allocate stack, exmdb might not work", ctx_id, timestamp().c_str());
	auto cl0 = HX::make_scope_exit([]{rpc_free_stack();});
	bool enableLog = logEnabled(request->Name());
	if (enableLog && request_logging >= 2)
		mlog(LV_DEBUG, "[ews#%d]%s Incoming data: %.*s", ctx_id, timestamp().c_str(),
		     len > INT_MAX ? INT_MAX : static_cast<int>(len), static_cast<const char *>(data));

	XMLElement *responseContainer = context.response().body->InsertNewChildElement(request->Name());
	responseContainer->SetAttribute("xmlns:m", Structures::NS_EWS_Messages::NS_URL);
	responseContainer->SetAttribute("xmlns:t", Structures::NS_EWS_Types::NS_URL);
	if (enableLog && request_logging)
		mlog(LV_DEBUG, "[ews#%d]%s Processing %s", ctx_id, timestamp().c_str(), request->Name());
	auto handler = requestMap.find(request->Name());
	if (handler == requestMap.end()) {
		std::string msg = fmt::format("Unknown request '{}'.", request->Name());
		if (response_logging && enableLog)
			mlog(LV_WARN, "[ews#%d]%s Done, code 500: unknown request '%s'", ctx_id, timestamp().c_str(), request->Name());
		return fault(ctx_id, http_status::server_error, SOAP::Envelope::fault("SOAP:Server", msg.c_str()));
	} else try {
		handler->second(request, responseContainer, context);
	} catch (const Exceptions::UnknownRequestError &err) {
		if ((request_logging || response_logging) && enableLog)
			mlog(LV_WARN, "[ews#%d]%s Error: %s", ctx_id, timestamp().c_str(), err.what());
		return fault(ctx_id, http_status::server_error, SOAP::Envelope::fault("SOAP:Server", err.what()));
	} catch (const Exceptions::InputError &err) {
		if (response_logging && enableLog)
			mlog(LV_WARN, "[ews#%d]%s Done, code 200, input error: '%s'", ctx_id, timestamp().c_str(), err.what());
		return fault(ctx_id, http_status::ok, SOAP::Envelope::fault("SOAP:Client", err.what()));
	} catch (const Exceptions::EWSError &err) {
		if (response_logging && enableLog)
			mlog(LV_WARN, "[ews#%d]%s Done, code 200, uncaught ews error: '%s'", ctx_id, timestamp().c_str(), err.what());
		return fault(ctx_id, http_status::ok, SOAP::Envelope::fault(err.type.c_str(), err.what()));
	}

	context.log(enableLog);
	return http_status::ok;
} catch (const Exceptions::EWSError &err) {
	/* Thrown before the handler runs, e.g. by ExchangeImpersonation */
	mlog(LV_WARN, "[ews#%d]%s Done, code 200, ews error: '%s'", ctx_id, timestamp().c_str(), err.what());
	return fault(ctx_id, http_status::ok, SOAP::Envelope::fault(err.type.c_str(), err.what()));
} catch (const std::exception &err) {
	mlog(LV_ERR, "[ews#%d]%s Error: %s", ctx_id, timestamp().c_str(), err.what());
	return fault(ctx_id, http_status::server_error, SOAP::Envelope::fault("SOAP:Server", err.what()));
}

/**
 * @brief     Check if logging is enabled for this request
 *
 * @param     requestName  Name of the request
 *
 * @return    true if logging is enabled, false otherwise
 */
bool EWSPlugin::logEnabled(const std::string_view requestName) const
{
	return std::binary_search(logFilters.begin(), logFilters.end(), requestName) != invertFilter;
}

EWSPlugin::EWSPlugin()
{
	loadConfig();
	cache.run(cache_interval);
	contexts.resize(get_context_num());
	exmdb.register_proc(reinterpret_cast<void*>(ews_event_proc));
	rearm_thread = std::thread([this]() {
		pthread_setname_np(pthread_self(), "ews/rearm");
		rearm_work();
	});
	if (exmdb.register_rearm != nullptr)
		exmdb.register_rearm(reinterpret_cast<void *>(ews_rearm_proc));
}

EWSPlugin::~EWSPlugin()
{
	teardown = true;
	{
		std::lock_guard lock(subscriptionLock);
		rearm_stop = true;
	}
	rearm_cv.notify_one();
	if (rearm_thread.joinable())
		rearm_thread.join();
}

EWSPlugin::_exmdb::_exmdb()
{
#define EXMIDL(n, p) do { \
	query_service2("exmdb_client_" #n, n); \
	if ((n) == nullptr) { \
		throw std::runtime_error("[ews]: failed to get the \"exmdb_client_"# n"\" service\n"); \
	} \
} while (false);
#define EXMIDU(n, p) EXMIDL(n, p)
#define IDLOUT
#include <gromox/exmdb_idef.hpp>
#undef EXMIDL
#undef EXMIDU
#undef IDLOUT
	query_service2("exmdb_client_register_proc", register_proc);
	 if (register_proc == nullptr)
		throw std::runtime_error("[ews]: failed to get the \"exmdb_client_register_proc\" service\n");
	/* Optional: without it, subscriptions are not renewed after a notify channel drop */
	query_service2("exmdb_client_register_rearm", register_rearm);
}

static constexpr cfg_directive x500_defaults[] = {
	{"x500_org_name", "Gromox default"},
	CFG_TABLE_END,
};

static constexpr cfg_directive ews_cfg_defaults[] = {
	{"ews_cache_attachment_instance_lifetime", "30000"},
	{"ews_cache_embedded_instance_lifetime", "30000"},
	{"ews_cache_interval", "5000"},
	{"ews_cache_message_instance_lifetime", "30000"},
	{"ews_event_stream_interval", "45000"},
	{"ews_lenient_change_keys", "0", CFG_BOOL},
	{"ews_log_filter", "!"},
	{"ews_log_timestamp", ""},
	{"ews_max_get_items", "0", CFG_SIZE},
	{"ews_max_pending_events", "4000", CFG_SIZE},
	{"ews_max_sync_changes", "512", CFG_SIZE},
	{"ews_max_user_photo_size", "5M", CFG_SIZE},
	{"ews_pretty_response", "0", CFG_BOOL},
	{"ews_request_logging", "0"},
	{"ews_response_logging", "0"},
	{"ews_schema_version", "V2017_07_11"},
	{"ews_streaming_subscription_timeout", "5min", CFG_TIME},
	CFG_TABLE_END,
};

static constexpr struct cfg_directive ews_gxcfg_deflt[] = {
	{"outgoing_smtp_url", "sendmail://localhost"},
	{"reported_server_version", "15.00.0847.4040"},
	CFG_TABLE_END,
};

/**
 * @brief      Load configuration file
 */
void EWSPlugin::loadConfig()
{
	auto gxcfg = config_file_initd("gromox.cfg", get_config_path(), ews_gxcfg_deflt);
	if (gxcfg == nullptr) {
		mlog(LV_INFO, "[ews]: Failed to load gromox.cfg: %s", strerror(errno));
		return;
	}
	auto str = gxcfg->get_value("reported_server_version");
	auto &ver = m_server_version;
	sscanf(str, "%hu.%hu.%hu.%hu", &ver.server[0], &ver.server[1], &ver.server[2], &ver.server[3]);

	auto cfg = config_file_initd("exmdb_provider.cfg", get_config_path(), x500_defaults);
	if (!cfg) {
		mlog(LV_INFO, "[ews]: Failed to load config file");
		return;
	}
	x500_org_name = cfg->get_value("x500_org_name");
	mlog(LV_INFO, "[ews]: x500 org name is \"%s\"", x500_org_name.c_str());

	cfg = config_file_initd("ews.cfg", get_config_path(), ews_cfg_defaults);
	lenient_change_keys = cfg->get_ll("ews_lenient_change_keys");
	pretty_response = cfg->get_ll("ews_pretty_response");
	request_logging = cfg->get_ll("ews_request_logging");
	response_logging = cfg->get_ll("ews_response_logging");

	cache_interval = std::chrono::milliseconds(cfg->get_ll("ews_cache_interval"));
	cache_attachment_instance_lifetime = std::chrono::milliseconds(cfg->get_ll("ews_cache_attachment_instance_lifetime"));
	cache_message_instance_lifetime = std::chrono::milliseconds(cfg->get_ll("ews_cache_message_instance_lifetime"));
	event_stream_interval = std::chrono::milliseconds(cfg->get_ll("ews_event_stream_interval"));
	cache_embedded_instance_lifetime = std::chrono::milliseconds(cfg->get_ll("ews_cache_embedded_instance_lifetime"));
	max_user_photo_size = cfg->get_ll("ews_max_user_photo_size");
	max_sync_changes = cfg->get_ll("ews_max_sync_changes");
	max_get_items = cfg->get_ll("ews_max_get_items");
	max_pending_events = cfg->get_ll("ews_max_pending_events");
	streaming_subscription_timeout = std::chrono::seconds(cfg->get_ll("ews_streaming_subscription_timeout"));
	ver.schema = cfg->get_value("ews_schema_version");

	str = gxcfg->get_value("outgoing_smtp_url");
	try {
		smtp_url = vmime::utility::url(str);
	} catch (const vmime::exceptions::malformed_url &e) {
		mlog(LV_ERR, "Malformed URL: outgoing_smtp_url=\"%s\": %s",
			str, e.what());
		return;
	}

	const char* logFilter = cfg->get_value("ews_log_filter");
	if (logFilter && strlen(logFilter)) {
		invertFilter = *logFilter == '!';
		logFilter += invertFilter;
		for (const char *sep = strchr(logFilter, ','); sep != nullptr;
		    logFilter = ++sep, sep = strchr(sep, ','))
			logFilters.emplace_back(std::string_view(logFilter, sep - logFilter));
		if (*logFilter)
			logFilters.emplace_back(logFilter);
		std::sort(logFilters.begin(), logFilters.end());
	}
	timestampFormat += cfg->get_value("ews_log_timestamp"); // Initially contains one space (' ')
	if (timestampFormat.size() == 1) // If nothing was configured
		timestampFormat.clear();    // Completely disable logging timestamps

	const char* debugOpts = cfg->get_value("ews_debug");
	if (debugOpts)
		debug = std::make_unique<DebugCtx>(debugOpts);
}

///////////////////////////////////////////////////////////////////////////////
//Plugin management

static std::unique_ptr<EWSPlugin> g_ews_plugin; ///< Current plugin

/**
 * @brief      Initialize plugin
 *
 * @param      apidata  HPM API data
 *
 * @return     TRUE if initialization was successful, false otherwise
 */
static BOOL ews_init(const struct dlfuncs &apidata)
{
	LINK_HPM_API(apidata)
	if (service_run_library({"libgxs_mysql_adaptor.so", SVC_mysql_adaptor}) != PLUGIN_LOAD_OK)
		return false;
	if (bounce_gen_init(get_config_path(), get_data_path()) != 0) {
		mlog(LV_ERR, "[ews] failed to start bounce producer");
		return false;
	}
	HPM_INTERFACE ifc{};
	ifc.preproc = &EWSPlugin::preproc;
	ifc.proc    = [](detail::ContextKey ctx, const void *cont, uint64_t len) STATIC_IN_CXX23 { return g_ews_plugin->proc(ctx, cont, len); };
	ifc.retr    = [](detail::ContextKey ctx) STATIC_IN_CXX23 { return g_ews_plugin ? g_ews_plugin->retr(ctx) : HPM_RETRIEVE_DONE; };
	ifc.term    = [](detail::ContextKey ctx) STATIC_IN_CXX23 { if (g_ews_plugin) g_ews_plugin->term(ctx); };
	if (!register_interface(&ifc))
		return false;
	try {
		g_ews_plugin.reset(new EWSPlugin());
	} catch (const std::exception &e) {
		mlog(LV_ERR, "[ews] failed to initialize plugin: %s", e.what());
		return false;
	}
	return TRUE;
}

/**
 * @brief      Plugin main function
 *
 * Used for (de-)initializing the plugin
 *
 * @param      reason  Reason the function is called
 * @param      data    Additional, reason specific data
 *
 * @return     TRUE if successful, false otherwise
 */
bool HPM_ews(enum plugin_op reason, const struct dlfuncs &data)
{
	if (reason == PLUGIN_INIT)
		return ews_init(data);
	else if (reason == PLUGIN_FREE)
		g_ews_plugin.reset();
	return TRUE;
}

static std::string_view to_sv(const XMLPrinter &p)
{
	/*
	 * Old tinyxml2 return `int`, which cause sign-extension when doing
	 * just `size_t x = p.CStrSize()`.
	 */
	size_t len = static_cast<std::make_unsigned_t<decltype(p.CStrSize())>>(p.CStrSize());
	if (len > 0) /* \0 is always included, but be extra safe */
		--len;
	return {p.CStr(), len};
}

/**
 * @brief      NotificationContext state management
 *
 * Update the notification context, processing available events, and manage
 * state transitions.
 *
 * @return     HPM retrieve return code
 */
int EWSContext::notify()
{
	using namespace Structures;
	using NS = NotificationContext::State;

	if (!m_notify || m_notify->state == NS::S_CLOSED)
		return HPM_RETRIEVE_DONE;
	NotificationContext& nctx = *m_notify;
	if (nctx.state == NS::S_WRITE) {
		/* Just wrote something -> got to sleep and set a wake up timer */
		nctx.state = NS::S_SLEEP;
		m_plugin.wakeContext(m_ctx_id, m_plugin.event_stream_interval);
		return HPM_RETRIEVE_WAIT;
	}

	XMLPrinter printer(nullptr, !m_plugin.pretty_response);
	bool logResponse = m_log && m_plugin.response_logging >= 2;
	auto loglevel = m_code == http_status::ok ? LV_DEBUG : LV_ERR;

	if (nctx.state == NS::S_INIT) {
		/* First call after initialization -> write context data */
		m_response.doc.Print(&printer);
		writeheader(m_ctx_id, m_code, 0, true);
		writechunk(m_ctx_id, to_sv(printer), logResponse, loglevel);
		nctx.state = NS::S_WRITE;
		return HPM_RETRIEVE_WRITE;
	}

	mGetStreamingEventsResponse data;
	mGetStreamingEventsResponseMessage& msg = data.ResponseMessages.emplace_back();
	SOAP::Envelope envelope(m_plugin.server_version(), SOAP::Envelope::WITHOUT_DECL);
	tinyxml2::XMLElement *response = envelope.body->InsertNewChildElement("m:GetStreamingEventsResponse");
	response->SetAttribute("xmlns:m", Structures::NS_EWS_Messages::NS_URL);
	response->SetAttribute("xmlns:t", Structures::NS_EWS_Types::NS_URL);
	auto flush = [&]() {
		data.serialize(response);
		envelope.doc.Print(&printer);
		writechunk(m_ctx_id, to_sv(printer), logResponse, loglevel);
		return HPM_RETRIEVE_WRITE;
	};

	if (nctx.state == NS::S_CLOSING) {
		/* Someone closed the stream -> write good bye letter and die */
		msg.ConnectionStatus = Enum::Closed;
		msg.success();
		nctx.state = NS::S_CLOSED;
		int ret = flush();
		write_response(m_ctx_id, "0\r\n\r\n", 5);
		return ret;
	}

	// S_SLEEP: Just woke up, check for new events and deliver update message
	bool moreAny = false;
	for (const auto &subscription : nctx.nct_subs) {
		try {
			auto[events, more] = getEvents(subscription);
			moreAny = moreAny || more;
			tNotification& notification = msg.Notifications.emplace_back();
			notification.SubscriptionId = subscription;
			notification.events = std::move(events);
			notification.MoreEvents = more;
			if (notification.events.empty())
				notification.events.emplace_back(aStatusEvent());
		} catch (...) {
			msg.ErrorSubscriptionIds.emplace_back(subscription);
		}
	}
	for (const tSubscriptionId &subscription : msg.ErrorSubscriptionIds)
		std::erase(nctx.nct_subs, subscription);
	if (msg.ErrorSubscriptionIds.empty())
		msg.success();
	else
		msg.error("ErrorInvalidSubscription", "Subscription is invalid.");
	// If there are no more subscriptions to monitor or the stream expired, close it
	// If there were more events than we could deliver in one message, proceed with the next chunk right away
	// Otherwise just go back to sleep
	nctx.state = nctx.nct_subs.empty() || tp_now() > nctx.expire ?
	             NS::S_CLOSING : moreAny ? NS::S_SLEEP : NS::S_WRITE;
	/*
	 * Report the connection as closing on the same chunk that reveals a
	 * faulted subscription, instead of only in a later, disconnected
	 * "goodbye" chunk. A client reading only this chunk still gets an
	 * immediate, correct signal to resubscribe.
	 */
	msg.ConnectionStatus = nctx.state == NS::S_CLOSING ? Enum::Closed : Enum::OK;
	if (nctx.state == NS::S_SLEEP)
		m_plugin.wakeContext(m_ctx_id, m_plugin.event_stream_interval);
	return flush();
}

int EWSPlugin::retr(detail::ContextKey ctx_id) try
{
	if (ctx_id < 0 || static_cast<size_t>(ctx_id) >= contexts.size() || !contexts[ctx_id])
		return HPM_RETRIEVE_DONE;
	EWSContext& context = *contexts[ctx_id];
	switch(context.state()) {
	case EWSContext::S_DEFAULT:
	case EWSContext::S_WRITE: {
		XMLPrinter printer(nullptr, !pretty_response);
		context.response().doc.Print(&printer);
		auto sv = to_sv(printer);
		writeheader(ctx_id, context.code(), sv.size());
		bool logResponse = context.log() && response_logging >= 2;
		auto loglevel = context.code() == http_status::ok ? LV_DEBUG : LV_ERR;
		writecontent(ctx_id, sv, logResponse, loglevel);
		context.state(EWSContext::S_DONE);
		if (context.log() && response_logging)
			mlog(loglevel, "[ews#%d]%s Done, code %d, %zu bytes, %.3fms",
				ctx_id, timestamp().c_str(),
				static_cast<int>(context.code()),
				sv.size(), std::chrono::duration<double, std::milli>(context.age()).count());
		return HPM_RETRIEVE_WRITE;
	}
	case EWSContext::S_DONE: return HPM_RETRIEVE_DONE;
	case EWSContext::S_STREAM_NOTIFY:
		return context.notify();
	}
	return HPM_RETRIEVE_DONE;
} catch (const std::exception &err) {
	mlog(LV_ERR, "[ews#%d]%s Retrieve error: %s", ctx_id, timestamp().c_str(), err.what());
	return HPM_RETRIEVE_ERROR;
}

void EWSPlugin::term(detail::ContextKey ctx)
{
	if (ctx >= 0 && static_cast<size_t>(ctx) < contexts.size())
		contexts[ctx].reset();
}

static void ews_event_proc(const char* dir, BOOL table, uint32_t ID, const DB_NOTIFY* notification)
{
	if (g_ews_plugin)
		g_ews_plugin->event(dir, table, ID, notification);
}

static void ews_rearm_proc(const char *dir)
{
	if (g_ews_plugin)
		g_ews_plugin->rearm(dir);
}

///////////////////////////////////////////////////////////////////////////////////////////////////
//Cache

EWSPlugin::ExmdbInstance::ExmdbInstance(const EWSPlugin &p,
    const std::string &d, uint32_t i, std::shared_ptr<const ExmdbInstance> par) :
	plugin(p), dir(d), instanceId(i), parent(std::move(par))
{}

/**
 * @brief     Unload instance
 */
EWSPlugin::ExmdbInstance::~ExmdbInstance()
{
	plugin.exmdb.unload_instance(dir.c_str(), instanceId);
}

/**
 * @brief      Initialize subscription object
 *
 * @param      uname   Name of creating user
 * @param      plugin  Parent plugin
 */
EWSPlugin::SubManager::SubManager(const char *uname, const EWSPlugin &plugin,
    detail::SubscriptionKey k) :
	ews(plugin), key(k), username(uname)
{}

/**
 * @brief      Cancel subscription
 */
EWSPlugin::SubManager::~SubManager()
{
	for (const auto &subKey : inner_subs)
		ews.unsubscribe(subKey, key);
	if (waitingContext >= 0)
		ews.unlinkSubscription(waitingContext);
}

/**
 * @brief      Wake up context and die
 */
EWSPlugin::WakeupNotify::~WakeupNotify()
{
	if (g_ews_plugin && !g_ews_plugin->teardown)
		wakeup_context(ctx_id);
}

static bool in_folders(const DB_NOTIFY &n, const std::unordered_set<uint64_t> &f)
{
	switch (n.type) {
	case db_notify_type::new_mail:
	case db_notify_type::message_created:
	case db_notify_type::message_deleted:
	case db_notify_type::message_modified:
		return f.contains(n.folder_id);
	case db_notify_type::folder_created:
		return f.contains(n.parent_id);
	case db_notify_type::folder_deleted:
	case db_notify_type::folder_modified:
		return f.contains(n.folder_id) || f.contains(n.parent_id);
	case db_notify_type::message_moved:
	case db_notify_type::message_copied:
		return f.contains(n.folder_id) || f.contains(n.old_folder_id);
	case db_notify_type::folder_moved:
	case db_notify_type::folder_copied:
		return f.contains(n.folder_id) || f.contains(n.old_folder_id) ||
		       f.contains(n.parent_id) || f.contains(n.old_parent_id);
	default:
		return false;
	}
}

void EWSPlugin::event(const char* dir, BOOL, uint32_t ID, const DB_NOTIFY* notification) const try
{
	using namespace Structures;
	detail::ExmdbSubscriptionKey key{dir, ID};
	detail::SubscriptionKey subKey;

	{
		std::unique_lock lock(subscriptionLock);
		auto it = subscriptions.find(key);
		if (it == subscriptions.end())
			return;
		subKey = it->second.parent;
	}

	sptr<SubManager> mgr;
	try {
		mgr = std::get<sptr<SubManager>>(cache.get(subKey));
	} catch (...) { // Key not found or type error
	}
	if (mgr == nullptr)
		return;
	else if (!mgr->folders.empty() && !in_folders(*notification, mgr->folders))
		return;

	std::unique_lock lock(subscriptionLock);
	if (mgr->overflow)
		/* Wait for the client to re-subscribe */
		return;
	if (max_pending_events != 0 && mgr->events.size() >= max_pending_events) {
		mgr->overflow = true;
		mgr->events.clear();
		mlog(LV_DEBUG, "[ews] %s: streaming event backlog exceeded ews_max_pending_events=%u; signalling resync",
			mgr->username.c_str(), max_pending_events);
		return;
	}
	sTimePoint now(clock::now());
	auto mkFid = [&](uint64_t fid) {
		return tFolderId(mkFolderEntryId(mgr->mailboxInfo,
		       eid_t(1, fid)).serialize());
	};
	auto mkMid = [&](uint64_t fid, uint64_t mid) {
		return tItemId(mkMessageEntryId(mgr->mailboxInfo,
		       eid_t(1, fid),
		       eid_t(1, mid)).serialize());
	};
	const auto &evt = *notification;
	switch (evt.type) {
	case db_notify_type::new_mail: {
		mgr->events.emplace_back(aNewMailEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id)));
		break;
	}
	case db_notify_type::folder_created: {
		mgr->events.emplace_back(aCreatedEvent(now, mkFid(evt.folder_id),
			mkFid(evt.parent_id)));
		break;
	}
	case db_notify_type::message_created: {
		mgr->events.emplace_back(aCreatedEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id)));
		break;
	}
	case db_notify_type::folder_deleted: {
		mgr->events.emplace_back(aDeletedEvent(now,
			mkFid(evt.folder_id), mkFid(evt.parent_id)));
		break;
	}
	case db_notify_type::message_deleted: {
		mgr->events.emplace_back(aDeletedEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id)));
		break;
	}
	case db_notify_type::folder_modified: {
		/*
		 * Take the count from the notification. Calling
		 * exmdb.get_folder_properties() here would run the LPC wrapper
		 * on the exmdb parser thread, whose build_env/free_env
		 * destroys the arena owning the current request's dir pointer.
		 */
		tModifiedEvent event(now, mkFid(evt.folder_id),
			mkFid(evt.parent_id));
		if (evt.have_unread)
			event.UnreadCount = evt.unread;
		mgr->events.emplace_back(std::move(event));
		break;
	}
	case db_notify_type::message_modified: {
		mgr->events.emplace_back(tModifiedEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id)));
		break;
	}
	case db_notify_type::folder_moved: {
		mgr->events.emplace_back(aMovedEvent(now, mkFid(evt.folder_id),
			mkFid(evt.parent_id),
			static_cast<aOldFolderId &&>(mkFid(evt.old_folder_id)),
			static_cast<aOldFolderId &&>(mkFid(evt.old_parent_id))));
		break;
	}
	case db_notify_type::message_moved: {
		mgr->events.emplace_back(aMovedEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id),
			static_cast<aOldItemId &&>(mkMid(evt.old_folder_id, evt.old_message_id)),
			static_cast<aOldFolderId &&>(mkFid(evt.old_folder_id))));
		break;
	}
	case db_notify_type::folder_copied: {
		mgr->events.emplace_back(aCopiedEvent(now, mkFid(evt.folder_id),
			mkFid(evt.parent_id),
			static_cast<aOldFolderId &&>(mkFid(evt.old_folder_id)),
			static_cast<aOldFolderId &&>(mkFid(evt.old_parent_id))));
		break;
	}
	case db_notify_type::message_copied: {
		mgr->events.emplace_back(aCopiedEvent(now,
			mkMid(evt.folder_id, evt.message_id),
			mkFid(evt.folder_id),
			static_cast<aOldItemId &&>(mkMid(evt.old_folder_id, evt.old_message_id)),
			static_cast<aOldFolderId &&>(mkFid(evt.old_folder_id))));
		break;
	}
	default:
		break;
	}
	if (mgr->waitingContext >= 0) try {
		// Reschedule next wakeup 0.1 seconds. Should be enough to gather related events.
		// Is still bound to the ObjectCache cleanup cycle and might take significantly longer than that.
		cache.get(mgr->waitingContext, std::chrono::milliseconds(100));
	} catch (const std::out_of_range &) {
		/*
		 * The context is linked but not currently parked in the cache
		 * (between wakeups, or not yet asleep), so there is no wakeup
		 * entry to bump. The event was already queued above; the 100ms
		 * fast wake is a best-effort optimisation, so skip it silently
		 * instead of throwing all the way to the outer handler and
		 * logging a misleading "Failed to process notification".
		 */
	}
} catch (const std::exception &err) {
	mlog(LV_ERR, "[ews#evt] %s: Failed to process notification: %s",
		err.what(), timestamp().c_str());
}

/**
 * @brief      Load message instance
 *
 * @param      dir   Home directory of user or domain
 * @param      fid   Parent folder ID
 * @param      mid   Message ID
 *
 * @return     Message instance information
 */
std::shared_ptr<EWSPlugin::ExmdbInstance> EWSPlugin::loadMessageInstance(const std::string& dir, uint64_t fid,
                                                                         uint64_t mid) const
{
	detail::MessageInstanceKey mkey{dir, mid};
	try {
		return std::get<std::shared_ptr<EWSPlugin::ExmdbInstance>>(cache.get(mkey, cache_message_instance_lifetime));
	} catch (const std::out_of_range &) {
	}
	uint32_t instanceId;
	if (!exmdb.load_message_instance(dir.c_str(), "", CP_ACP, false,fid, mid, &instanceId))
		throw DispatchError(Exceptions::E3077);
	std::shared_ptr<ExmdbInstance> instance(new ExmdbInstance(*this, dir, instanceId));
	cache.emplace(cache_message_instance_lifetime, mkey, instance);
	return instance;
}

/**
 * @brief      Whether a message instance still matches the store
 *
 * Saves by other clients change the change number. Read flag changes do
 * not, so the read flag is compared as well.
 */
static bool instance_current(const EWSPlugin &plugin, const std::string &dir,
    uint32_t inst, uint64_t mid)
{
	static constexpr proptag_t tags[] = {PidTagChangeNumber, PR_READ};
	TPROPVAL_ARRAY ip{}, sp{};
	if (!plugin.exmdb.get_instance_properties(dir.c_str(), 0, inst,
	    proptag_cspan{tags}, &ip) ||
	    !plugin.exmdb.get_message_properties(dir.c_str(), "", CP_ACP, mid,
	    proptag_cspan{tags}, &sp))
		return false;
	auto icn = ip.get<const eid_t>(PidTagChangeNumber);
	auto scn = sp.get<const eid_t>(PidTagChangeNumber);
	auto ird = ip.get<const uint8_t>(PR_READ);
	auto srd = sp.get<const uint8_t>(PR_READ);
	return icn != nullptr && scn != nullptr && icn->gcv() == scn->gcv() &&
	       (ird != nullptr && *ird != 0) == (srd != nullptr && *srd != 0);
}

/**
 * @brief      Whether the AttachmentIds of one message instance name the
 *             same attachments in another one
 *
 * An attachment with another number, or a new attachment with a number
 * the first instance had used, would make an id name the wrong attachment.
 */
static bool same_numbering(const EWSPlugin &plugin, const std::string &dir,
    uint32_t older, uint32_t newer)
{
	static constexpr proptag_t tags[] = {
		PR_ATTACH_NUM, PR_ATTACH_METHOD, PR_ATTACH_SIZE,
		PR_ATTACH_LONG_FILENAME, PR_DISPLAY_NAME, PR_ATTACH_CONTENT_ID,
	};
	TARRAY_SET ta{}, tb{};
	if (!plugin.exmdb.query_message_instance_attachment_table(dir.c_str(),
	    older, proptag_cspan{tags}, 0, INT32_MAX, &ta) ||
	    !plugin.exmdb.query_message_instance_attachment_table(dir.c_str(),
	    newer, proptag_cspan{tags}, 0, INT32_MAX, &tb))
		return false;
	std::unordered_map<uint32_t, const TPROPVAL_ARRAY *> rows;
	uint32_t next = 0;
	for (const auto &r : ta) {
		auto n = r.get<const uint32_t>(PR_ATTACH_NUM);
		if (n == nullptr)
			return false;
		rows.emplace(*n, &r);
		next = std::max(next, *n + 1);
	}
	for (const auto &r : tb) {
		auto n = r.get<const uint32_t>(PR_ATTACH_NUM);
		if (n == nullptr)
			return false;
		auto it = rows.find(*n);
		if (it == rows.end()) {
			if (*n < next)
				return false;
			continue;
		}
		for (auto tag : tags) {
			auto va = it->second->getval(tag), vb = r.getval(tag);
			if (va == nullptr || vb == nullptr) {
				if (va != vb)
					return false;
			} else if (!propval_compare_relop(RELOP_EQ, PROP_TYPE(tag), va, vb)) {
				return false;
			}
		}
	}
	return true;
}

/**
 * @brief      Load a message instance that matches the store
 *
 * Flushing a cached instance that missed a later change of the message
 * would undo that change, so such an instance is replaced. AttachmentIds
 * name attachments by their number in the cached instance. With @keepIds,
 * it is only replaced if those numbers still name the same attachments.
 *
 * @param      dir      Home directory of user or domain
 * @param      fid      Parent folder ID
 * @param      mid      Message ID
 * @param      keepIds  Whether the caller resolves AttachmentIds of the client
 *
 * @return     Message instance information
 */
std::shared_ptr<EWSPlugin::ExmdbInstance>
EWSPlugin::loadCurrentMessageInstance(const std::string &dir, uint64_t fid,
    uint64_t mid, bool keepIds) const
{
	detail::MessageInstanceKey mkey{dir, mid};
	std::shared_ptr<ExmdbInstance> cached;
	try {
		cached = std::get<std::shared_ptr<ExmdbInstance>>(cache.get(mkey,
		         cache_message_instance_lifetime));
	} catch (const std::out_of_range &) {
		return loadMessageInstance(dir, fid, mid);
	}
	if (instance_current(*this, dir, cached->instanceId, mid))
		return cached;
	uint32_t instanceId;
	if (!exmdb.load_message_instance(dir.c_str(), "", CP_ACP, false, fid,
	    mid, &instanceId))
		throw DispatchError(Exceptions::E3077);
	auto fresh = std::make_shared<ExmdbInstance>(*this, dir, instanceId);
	if (keepIds && !same_numbering(*this, dir, cached->instanceId,
	    fresh->instanceId))
		throw Exceptions::EWSError::ItemNotFound(Exceptions::E3585);
	unloadMessageInstance(dir, mid);
	if (!cache.emplace(cache_message_instance_lifetime, mkey, fresh))
		return loadMessageInstance(dir, fid, mid);
	return fresh;
}

/**
 * @brief      Drop a cached message instance and its attachment instances
 *
 * @param      dir   Home directory of user or domain
 * @param      mid   Message ID
 */
void EWSPlugin::unloadMessageInstance(const std::string &dir, uint64_t mid) const
{
	cache.evict_if([&](const CacheKey &key) {
		if (auto m = std::get_if<detail::MessageInstanceKey>(&key))
			return m->mid == mid && m->dir == dir;
		auto a = std::get_if<detail::AttachmentInstanceKey>(&key);
		return a != nullptr && a->mid == mid && a->dir == dir;
	});
}

/**
 * @brief      Drop a cached attachment instance
 *
 * @param      dir   Home directory of user or domain
 * @param      mid   Message ID
 * @param      aid   Attachment number
 */
void EWSPlugin::unloadAttachmentInstance(const std::string &dir, uint64_t mid,
    uint32_t aid) const
{
	cache.evict(detail::AttachmentInstanceKey{dir, mid, aid});
}

/**
 * @brief      Link subscription to a waiting context
 *
 * Registers the context as waiting for subscription events.
 *
 * If another context is already waiting, it is unlinked and closed.
 *
 * Linking fails if the subscription does not exist or was created by another user.
 *
 * @param      subscriptionId  Id of the subscription
 * @param      ctx             Context to link to
 *
 * @return     true if successful, false otherwise
 */
bool EWSPlugin::linkSubscription(const Structures::tSubscriptionId& subscriptionId, const EWSContext& ctx) const
{
	auto mgr = get_submgr(subscriptionId.tsub_rawkey, subscriptionId.timeout);
	if (mgr == nullptr || mgr->username != ctx.auth_info().username)
		return false;
	std::lock_guard subLock(mgr->lock);
	if (mgr->waitingContext >= 0)
		unlinkSubscription(mgr->waitingContext);
	mgr->waitingContext = ctx.context_id();
	return true;
}

/**
 * @brief      Load attachment instance
 *
 * @param      dir   Home directory of user or domain
 * @param      fid   Parent folder ID
 * @param      mid   Message ID
 * @param      aid   Attachment ID
 *
 * @return     Attachment instance information
 */
std::shared_ptr<EWSPlugin::ExmdbInstance> EWSPlugin::loadAttachmentInstance(const std::string& dir, uint64_t fid,
                                                                            uint64_t mid, uint32_t aid) const
{
	detail::AttachmentInstanceKey akey{dir, mid, aid};
	auto messageInstance = loadMessageInstance(dir, fid, mid);
	try {
		auto instance = std::get<std::shared_ptr<EWSPlugin::ExmdbInstance>>(cache.get(akey, cache_attachment_instance_lifetime));
		/* A reloaded message instance numbers its attachments anew */
		if (instance->parent == messageInstance)
			return instance;
		cache.evict(akey);
	} catch (const std::out_of_range &) {
	}
	uint32_t instanceId;
	if (!exmdb.load_attachment_instance(dir.c_str(),
	    messageInstance->instanceId, aid, &instanceId))
		throw DispatchError(Exceptions::E3078);
	/* exmdb reports "no such attachment" as success with instance 0 */
	if (instanceId == 0)
		throw Exceptions::EWSError::ItemNotFound(Exceptions::E3078);
	auto instance = std::make_shared<ExmdbInstance>(*this, dir,
	                instanceId, std::move(messageInstance));
	cache.emplace(cache_attachment_instance_lifetime, akey, instance);
	return instance;
}

/**
 * @brief      Create subscription
 *
 * @param      ID        Subscription ID
 * @param      username  Owner
 *
 * @return Pointer to created subscription
 */
std::shared_ptr<EWSPlugin::SubManager>
EWSPlugin::make_submgr(const Structures::tSubscriptionId &ID,
    const char *username) const
{
	auto mgr = std::make_shared<SubManager>(username, *this, ID.tsub_rawkey);
	cache.emplace(ID.timeout, ID.tsub_rawkey, mgr);
	return mgr;
}

/**
 * @brief     Create exmdb subscription and attach it to a subscription manager
 *
 * @param     maildir     Home directory of subscription target
 * @param     flags       Subscribed events
 * @param     all         Whether to subscribe to all
 * @param     folderId    Folder to subscribe to
 * @param     mgr         Subscription manager to attach to
 */
void EWSPlugin::subscribe(const std::string &maildir, uint16_t flags,
    bool all, uint64_t folderId, SubManager &mgr) const
{
	detail::ExmdbSubscriptionKey key{maildir, 0};
	if (!exmdb.subscribe_notification(maildir.c_str(), flags,
	    all ? TRUE : false, folderId, 0, &key.second))
		throw DispatchError(Exceptions::E3204);
	std::lock_guard lock(subscriptionLock);
	register_sub_locked(key, {mgr.key, flags, all, folderId});
	mgr.inner_subs.emplace_back(std::move(key));
}

/**
 * @brief     Record an exmdb subscription
 *
 * The ID was just issued by the server, so an older entry with the same key
 * cannot be valid anymore: the store's subscription list was lost (e.g. the
 * istore restarted) before the rearm notice for it was processed. Queue that
 * entry for renewal instead of dropping it.
 *
 * Must be called with subscriptionLock held.
 */
void EWSPlugin::register_sub_locked(const detail::ExmdbSubscriptionKey &key,
    const ExmdbSub &sub) const
{
	auto [it, added] = subscriptions.try_emplace(key, sub);
	if (added)
		return;
	rearm_pending.emplace_back(it->first, it->second);
	it->second = sub;
	rearm_cv.notify_one();
}

/**
 * @brief     Notify channel for a store was re-established
 *
 * The peer may have restarted and lost all subscriptions of @dir. Move them
 * to the renewal queue. This runs in the exmdb listener thread, which must
 * not issue EXRPCs, so the actual work happens in rearm_work.
 *
 * @param     dir    Home directory of the store
 */
void EWSPlugin::rearm(const char *dir) const try
{
	std::lock_guard lock(subscriptionLock);
	for (auto it = subscriptions.begin(); it != subscriptions.end(); ) {
		if (it->first.first != dir) {
			++it;
			continue;
		}
		rearm_pending.emplace_back(it->first, it->second);
		it = subscriptions.erase(it);
	}
	rearm_cv.notify_one();
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "[ews] ENOMEM while queueing the subscriptions of %s for renewal", dir);
}

/**
 * @brief     Replace one exmdb subscription by a fresh one
 *
 * @return    false if the server could not be reached and the attempt should
 *            be repeated later, true otherwise
 */
bool EWSPlugin::resubscribe(const detail::ExmdbSubscriptionKey &old_key,
    const ExmdbSub &sub) const
{
	sptr<SubManager> mgr;
	try {
		mgr = std::get<sptr<SubManager>>(cache.get(sub.parent));
	} catch (...) { // Key not found or type error
	}
	if (mgr == nullptr)
		/* Subscription ended in the meantime, nothing to renew */
		return true;
	const auto &dir = old_key.first;
	bool reissued;
	{
		std::lock_guard lock(subscriptionLock);
		reissued = subscriptions.contains(old_key);
	}
	/*
	 * If the old ID still exists on the server (the channel dropped but the
	 * server kept running), remove it. If the server reissued it to a
	 * subscription of ours in the meantime, leave it alone.
	 */
	if (!reissued)
		(void)exmdb.unsubscribe_notification(dir.c_str(), old_key.second);
	detail::ExmdbSubscriptionKey new_key{dir, 0};
	if (!exmdb.subscribe_notification(dir.c_str(), sub.flags,
	    sub.all ? TRUE : false, sub.folder, 0, &new_key.second))
		return false;
	std::unique_lock lock(subscriptionLock);
	auto &v = mgr->inner_subs;
	auto it = std::find(v.begin(), v.end(), old_key);
	if (it == v.end()) {
		/* Not ours anymore (cannot normally happen), drop the new one */
		lock.unlock();
		(void)exmdb.unsubscribe_notification(dir.c_str(), new_key.second);
		return true;
	}
	register_sub_locked(new_key, sub);
	/* Only the ID changes; the directory part may be read without the lock */
	it->second = new_key.second;
	return true;
}

/**
 * @brief     Renew queued exmdb subscriptions
 *
 * Runs in its own thread. Failed renewals (store not reachable yet) are
 * retried every few seconds until they succeed or the subscription ends.
 */
void EWSPlugin::rearm_work() const
{
	static constexpr auto retry_interval = std::chrono::seconds(5);
	std::unique_lock lock(subscriptionLock);
	while (!rearm_stop) {
		if (rearm_pending.empty()) {
			rearm_cv.wait(lock);
			continue;
		}
		ExmdbSubList batch;
		batch.swap(rearm_pending);
		lock.unlock();
		ExmdbSubList failed;
		size_t renewed = 0;
		for (auto &[key, sub] : batch) {
			bool ok = false;
			try {
				ok = resubscribe(key, sub);
			} catch (const std::bad_alloc &) {
			}
			if (!ok)
				failed.emplace_back(std::move(key), sub);
			else
				++renewed;
		}
		if (renewed > 0)
			mlog(LV_DEBUG, "[ews] renewed %zu notification subscription(s) after a notify channel drop", renewed);
		if (!failed.empty())
			mlog(LV_DEBUG, "[ews] %zu notification subscription(s) could not be renewed yet, retrying", failed.size());
		lock.lock();
		if (failed.empty())
			continue;
		rearm_pending.insert(rearm_pending.end(),
			std::make_move_iterator(failed.begin()),
			std::make_move_iterator(failed.end()));
		rearm_cv.wait_for(lock, retry_interval, [this]() { return rearm_stop; });
	}
}

/**
 * @brief      Get subscription with given key
 *
 * @param      subscriptionKey   Subscription key
 * @param      username          Name of accessing user
 *
 * @throw      AccessDenied      Accessing user is not the creator of this subscription
 *
 * @return     Pointer to subscription or nullptr if not found
 */
std::shared_ptr<EWSPlugin::SubManager>
EWSPlugin::get_submgr(detail::SubscriptionKey subscriptionKey,
    time_duration timeout) const try
{
	return std::get<sptr<SubManager>>(cache.get(subscriptionKey, timeout));
} catch (...) { // Key not found or type error
	return nullptr;
}

/**
 * @brief      Generate formatted timestamp according to timestampFormat
 *
 * @return     string containing the current time
 */
std::string EWSPlugin::timestamp() const try
{
	return timestampFormat.empty() ? std::string() :
	       fmt::format(fmt::runtime(timestampFormat), std::chrono::system_clock::now());
} catch (const fmt::format_error &err) {
	mlog(LV_WARN, "ews: failed to format timestamp according to specification '%s': %s",
	     timestampFormat.c_str(), err.what());
	return {};
}

/**
 * @brief      Unlink subscription from context
 *
 * Automatically cancels wake up timer, closing the stream immediately.
 *
 * @param      ctx_id  Context to unlink
 */
void EWSPlugin::unlinkSubscription(detail::ContextKey ctx_id) const
{
	auto& pOldCtx = contexts[ctx_id];
	if (pOldCtx) {
		pOldCtx->disableEventStream();
		cache.evict(ctx_id);
	}
}

/**
 * @brief      Detach subscription from a context without cancelling it
 *
 * Streaming subscriptions outlive the individual GetStreamingEvents
 * connection: the client reconnects with the same subscription id after
 * each connection timeout. Only drop the link to the context, leaving the
 * subscription in place until it times out or is explicitly unsubscribed.
 *
 * @param      id      Subscription to detach
 * @param      ctx_id  Context the subscription was attached to
 */
void EWSPlugin::detachSubscription(const Structures::tSubscriptionId &id,
    detail::ContextKey ctx_id) const
{
	auto mgr = get_submgr(id.tsub_rawkey, id.timeout);
	if (mgr == nullptr)
		return;
	std::lock_guard subLock(mgr->lock);
	if (mgr->waitingContext == ctx_id)
		mgr->waitingContext = -1;
}

/**
 * @brief      Remove subscription
 *
 * If the supplied username does not match the username of the subscription,
 * the call has no effect.
 *
 * @param      subscriptionKey   Subscription to remove
 * @param      username          Requesting user
 *
 * @return true if subscription was removed, false otherwise
 */
bool EWSPlugin::unsubscribe(detail::SubscriptionKey subscriptionKey,
    const char *username) const try
{
	CacheKey key = subscriptionKey;
	auto mgr = std::get<sptr<SubManager>>(cache.get(key));
	if (mgr->username != username)
		return false;
	cache.evict(key);
	return true;
} catch (...) { // Key not found or type error
	return false;
}

/**
 * @brief      Terminate exmdb subscription
 *
 * The key is only released if it still belongs to @parent; after a renewal,
 * a stale key may have been reissued by the server to another subscription.
 *
 * @param      key     Subscription key
 * @param      parent  Owning subscription manager
 */
void EWSPlugin::unsubscribe(const detail::ExmdbSubscriptionKey &key,
    detail::SubscriptionKey parent) const
{
	bool del = false;
	{
		std::unique_lock lk(subscriptionLock);
		auto it = subscriptions.find(key);
		if (it != subscriptions.end() && it->second.parent == parent) {
			subscriptions.erase(it);
			del = true;
		}
	}
	if (del)
		exmdb.unsubscribe_notification(key.first.c_str(), key.second);
}

/**
 * @brief     Schedule context wakeup
 *
 * @param     ID       Context ID
 * @param     timeout  Time until wake up
 */
void EWSPlugin::wakeContext(detail::ContextKey ID, time_duration timeout) const
{
	/*
	 * Reschedule an existing timer instead of emplacing a second one:
	 * emplace would fail and drop the new WakeupNotify, whose destructor
	 * fires an immediate spurious wakeup.
	 */
	if (cache.bump(ID, timeout))
		return;
	cache.emplace(timeout, ID, std::make_shared<WakeupNotify>(ID));
}

///////////////////////////////////////////////////////////////////////////////
// Util

/**
 * @brief      Generate folder entry ID
 *
 * @param      mbinfo  Mailbox metadata
 * @param      fid     Folder id
 *
 * @return     Folder entry ID
 */
gromox::EWS::Structures::sFolderEntryId EWSPlugin::mkFolderEntryId(const Structures::sMailboxInfo& mbinfo, uint64_t fid) const
{
	Structures::sFolderEntryId feid{};
	feid.provider_uid  = mbinfo.mailboxGuid;
	feid.eid_type      = mbinfo.isPublic ? eitLTPublicFolder : eitLTPrivateFolder;
	feid.folder_dbguid = replid_to_replguid(mbinfo, eid_t(fid).replid());
	feid.folder_gc     = rop_util_get_gc_array(fid);
	return feid;
}

/**
 * @brief      Generate message entry ID
 *
 * @param      mbinfo  Mailbox metadata
 * @param      fid     Parent folder id
 * @param      mid     Message id
 *
 * @return     Message entry ID
 */
Structures::sMessageEntryId EWSPlugin::mkMessageEntryId(const Structures::sMailboxInfo& mbinfo, uint64_t fid, uint64_t mid) const
{
	Structures::sMessageEntryId meid{};
	meid.provider_uid   = mbinfo.mailboxGuid;
	meid.eid_type       = mbinfo.isPublic ? eitLTPublicMessage : eitLTPrivateMessage;
	meid.folder_dbguid  = replid_to_replguid(mbinfo, eid_t(fid).replid());
	meid.folder_gc      = rop_util_get_gc_array(fid);
	meid.message_dbguid = replid_to_replguid(mbinfo, eid_t(mid).replid());
	meid.message_gc     = rop_util_get_gc_array(mid);
	return meid;
}

/**
 * @brief      Load embedded instance
 *
 * @param      dir   Home directory of user or domain
 * @param      aInst Attachment instance
 *
 * @return     Embedded instance information
 */
std::shared_ptr<EWSPlugin::ExmdbInstance> EWSPlugin::loadEmbeddedInstance(const std::string &dir,
    const std::shared_ptr<ExmdbInstance> &aInst) const
{
	detail::EmbeddedInstanceKey ekey{dir, aInst->instanceId};
	try {
		return std::get<std::shared_ptr<EWSPlugin::ExmdbInstance>>(cache.get(ekey, cache_embedded_instance_lifetime));
	} catch (const std::out_of_range &) {
	}
	uint32_t instanceId;
	/* exmdb reports "no embedded message" as success with instance 0 */
	if (!exmdb.load_embedded_instance(dir.c_str(), false, aInst->instanceId, &instanceId) ||
	    instanceId == 0)
		throw DispatchError(Exceptions::E3208);
	auto instance = std::make_shared<ExmdbInstance>(*this, dir, instanceId, aInst);
	cache.emplace(cache_embedded_instance_lifetime, ekey, instance);
	return instance;
}

/**
 * @brief      Start clean up thread
 *
 * @param      interval  Scan interval
 */
void EWSPlugin::ObjectCache::run(time_duration interval)
{
	if (running)
		return;
	running = true;
	scanThread = std::thread([this, interval]() { periodicScan(interval); });
}

/**
 * @brief      Stop clean up thread
 */
void EWSPlugin::ObjectCache::stop()
{
	if (!running)
		return;
	running = false;
	notify.notify_all();
	scanThread.join();
}

/**
 * @brief      Move expiry of a cached object closer
 *
 * The new lifespan is only applied if it ends before the current expiry,
 * i.e. an already scheduled earlier expiry is never delayed.
 *
 * @param      key       Object key
 * @param      lifespan  Maximum remaining lifespan
 *
 * @return     true if the object exists, false otherwise
 */
bool EWSPlugin::ObjectCache::bump(const CacheKey &key, time_duration lifespan)
{
	std::lock_guard guard(objectLock);
	auto it = objects.find(key);
	if (it == objects.end())
		return false;
	auto expire = tp_now() + lifespan;
	if (expire < it->second.first)
		it->second.first = expire;
	return true;
}

/**
 * @brief      Get cached object
 *
 * Throws std::out_of_range if object does not exist.
 *
 * @param      key     Object key
 *
 * @return     Copy of the cached object
 */
EWSPlugin::CacheObj EWSPlugin::ObjectCache::get(const CacheKey &key) const
{
	std::lock_guard guard(objectLock);
	return objects.at(key).second;
}

/**
 * @brief      Get cached object and bump lifespan
 *
 * Throws std::out_of_range if object does not exist.
 *
 * @param      key       Object key
 * @param      lifespan  New lifespan
 *
 * @return     Copy of the cached object
 */
EWSPlugin::CacheObj EWSPlugin::ObjectCache::get(const CacheKey &key,
    time_duration lifespan)
{
	std::lock_guard guard(objectLock);
	Container &cont = objects.at(key);
	cont.first = tp_now() + lifespan;
	return cont.second;
}

/**
 * @brief      Remove object from cache
 *
 * @param      key       Object key
 */
void EWSPlugin::ObjectCache::evict(const CacheKey &key) try
{
	node_t del; // delete object after releasing lock to avoid deadlocks
	std::lock_guard guard(objectLock);
	del = objects.extract(key);
} catch (const std::bad_variant_access &) {
	/* Shut up cov-scan. Getting here is contrived and mostly theoretical. */
}

/**
 * @brief      Scan cache for expired objects
 */
void EWSPlugin::ObjectCache::scan()
{
	std::vector<node_t> del; // delete objects after releasing lock to avoid deadlocks
	std::lock_guard guard(objectLock);
	auto now = std::chrono::steady_clock::now();
	for (auto it = objects.begin(); it != objects.end(); )
		if (it->second.first < now)
			del.emplace_back(objects.extract(it++));
		else
			++it;
}

/**
 * @brief      Periodically invoke scan
 *
 * @param sleepTime
 */
void EWSPlugin::ObjectCache::periodicScan(time_duration sleepTime)
{
	std::mutex notifyLock;
	std::unique_lock notifyGuard(notifyLock);
	while (running) {
		scan();
		notify.wait_for(notifyGuard, sleepTime);
	}
}

///////////////////////////////////////////////////////////////////////////////
// Hashing

template<>
inline uint64_t FNV::operator()(const std::string& str) noexcept
{
	return operator()(str.data(), str.size());
}

size_t std::hash<detail::AttachmentInstanceKey>::operator()(const detail::AttachmentInstanceKey& key) CONST_BEFORE_CXX23 noexcept
{
	return FNV(key.dir, key.mid, key.aid).value;
}

size_t std::hash<detail::MessageInstanceKey>::operator()(const detail::MessageInstanceKey& key) CONST_BEFORE_CXX23 noexcept
{
	return FNV(key.dir, key.mid).value;
}

size_t std::hash<detail::ExmdbSubscriptionKey>::operator()(const detail::ExmdbSubscriptionKey& key) CONST_BEFORE_CXX23 noexcept
{
	return FNV(key.first, key.second).value;
}

size_t std::hash<detail::EmbeddedInstanceKey>::operator()(const detail::EmbeddedInstanceKey& key) CONST_BEFORE_CXX23 noexcept
{
	return FNV(key.dir, key.aid).value;
}
