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

DECLARE_HPM_API(gromox::EWS, extern);

using namespace gromox;
using namespace gromox::EWS;
using namespace tinyxml2;

using Exceptions::DispatchError;

namespace {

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
		plugin().wakeContext(context_id(), plugin().event_stream_interval);
		return HPM_RETRIEVE_WAIT;
	}

	XMLPrinter printer(nullptr, !plugin().pretty_response);
	bool logResponse = m_log && plugin().response_logging >= 2;
	auto loglevel = m_code == http_status::ok ? LV_DEBUG : LV_ERR;

	if (nctx.state == NS::S_INIT) {
		/* First call after initialization -> write context data */
		m_response.doc.Print(&printer);
		writeheader(context_id(), m_code, 0, true);
		writechunk(context_id(), to_sv(printer), logResponse, loglevel);
		nctx.state = NS::S_WRITE;
		return HPM_RETRIEVE_WRITE;
	}

	mGetStreamingEventsResponse data;
	mGetStreamingEventsResponseMessage& msg = data.ResponseMessages.emplace_back();
	SOAP::Envelope envelope(plugin().server_version(), SOAP::Envelope::WITHOUT_DECL);
	tinyxml2::XMLElement *response = envelope.body->InsertNewChildElement("m:GetStreamingEventsResponse");
	response->SetAttribute("xmlns:m", Structures::NS_EWS_Messages::NS_URL);
	response->SetAttribute("xmlns:t", Structures::NS_EWS_Types::NS_URL);
	auto flush = [&]() {
		data.serialize(response);
		envelope.doc.Print(&printer);
		writechunk(context_id(), to_sv(printer), logResponse, loglevel);
		return HPM_RETRIEVE_WRITE;
	};

	if (nctx.state == NS::S_CLOSING) {
		/* Someone closed the stream -> write good bye letter and die */
		msg.ConnectionStatus = Enum::Closed;
		msg.success();
		nctx.state = NS::S_CLOSED;
		int ret = flush();
		write_response(context_id(), "0\r\n\r\n", 5);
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
		plugin().wakeContext(context_id(), plugin().event_stream_interval);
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
