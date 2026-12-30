// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2020–2026 grommunio GmbH
// This file is part of Gromox.
#include <chrono>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <utility>
#include <libHX/string.h>
#include <tinyxml2.h>
#include <gromox/hpm_common.h>
#include <gromox/mapidefs.h>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/util.hpp>
#include "plugin.hpp"
#include "soaperror.hpp"
#include "soaputil.hpp"
#include "../wsbase/structures.hpp"

DECLARE_HPM_API(gromox::EWS, extern);

namespace gromox::EWS {

using namespace Exceptions;
using namespace Structures;

namespace {

bool has_element(const tinyxml2::XMLElement *xml, const char *name)
{
	for (; xml != nullptr; xml = xml->NextSiblingElement())
		if (strcmp(xml->Name(), name) == 0 ||
		    has_element(xml->FirstChildElement(), name))
			return true;
	return false;
}

/**
 * @brief      Determine the time zone of a request's recurrence data
 *
 * Exchange takes recurrence patterns and range dates in the item's time
 * zone, whatever the request's TimeZoneContext says. macOS Calendar frames
 * them in the time zone of the request instead, that is TimeZoneContext or
 * UTC without one. Requests with MeetingTimeZone (Exchange 2007 style)
 * carry the zone with the item and are not converted. A TimeZoneContext
 * that cannot be resolved (including one lacking the mandatory
 * TimeZoneDefinition) leaves the recurrence unconverted rather than
 * guessing UTC.
 *
 * @param      req         Request envelope
 * @param      user_agent  User-Agent of the request
 *
 * @return     Frame, or nothing for no conversion
 */
std::optional<sRecurrenceFrame> make_recurrence_frame(const SOAP::Envelope &req,
    const std::string &user_agent)
{
	if (has_element(req.body, "MeetingTimeZone"))
		return std::nullopt;
	sRecurrenceFrame frame;
	if (!user_agent.starts_with("AppleExchangeWebServices/")) {
		frame.item_local = true;
		return frame;
	}
	auto def = req.header != nullptr ? req.header->FirstChildElement("TimeZoneContext") : nullptr;
	if (def == nullptr)
		return frame;
	def = def->FirstChildElement("TimeZoneDefinition");
	if (def == nullptr)
		return std::nullopt;
	auto tzdef = lookup_tz_get_tzdef(def->Attribute("Id"));
	if (tzdef) {
		frame.tz = std::move(*tzdef);
		return frame;
	}
	auto period = def->FirstChildElement("Periods");
	period = period != nullptr ? period->FirstChildElement("Period") : nullptr;
	auto bias = period != nullptr ? period->Attribute("Bias") : nullptr;
	if (bias == nullptr)
		return std::nullopt;
	bool negative = *bias == '-';
	if (*bias == '-' || *bias == '+')
		++bias;
	char *end = nullptr;
	auto sec = HX_strtoull8601p_sec(bias, &end);
	if (end == nullptr || end == bias)
		return std::nullopt;
	frame.bias = negative ? sec / 60 : -static_cast<int32_t>(sec / 60);
	return frame;
}

/**
 * @brief      Derive timezone information from request headers
 *
 * Attempts to construct a SerializableTimeZone from the SOAP TimeZoneContext
 * header. The header layout is simplified to a single Period definition by
 * Exchange clients and the Bias is expressed as an ISO-8601 duration string.
 *
 * @param      req   Request envelope
 *
 * @return     Populated timezone on success, empty optional otherwise
 */
static std::optional<tSerializableTimeZone>
context_to_timezone(const SOAP::Envelope &req)
{
	const tinyxml2::XMLElement *tag = req.header;
	if (tag == nullptr)
		return std::nullopt;
	/* SOAP::Envelope::clean() strips namespace prefixes from element names */
	tag = tag->FirstChildElement("TimeZoneContext");
	if (tag == nullptr)
		return std::nullopt;
	tag = tag->FirstChildElement("TimeZoneDefinition");
	if (tag == nullptr)
		return std::nullopt;
	tag = tag->FirstChildElement("Periods");
	if (tag == nullptr)
		return std::nullopt;
	tag = tag->FirstChildElement("Period");
	if (tag == nullptr)
		return std::nullopt;
	const char* bias = tag->Attribute("Bias");
	if (bias == nullptr || *bias == '\0')
		return std::nullopt;

	bool negative = false;
	const char* cursor = bias;
	if (*cursor == '-' || *cursor == '+') {
		negative = *cursor == '-';
		++cursor;
	}

	char* end = nullptr;
	auto seconds = HX_strtoull8601p_sec(cursor, &end);
	if (end == nullptr || end == cursor)
		return std::nullopt;

	auto minutes = static_cast<int32_t>(seconds / 60);
	if (negative)
		minutes = -minutes;
	return tSerializableTimeZone(minutes);
}

/**
 * @brief      Get the MailboxCulture header of a request
 *
 * @param      req   Request envelope
 *
 * @return     Locale string, empty if the header is absent or empty
 */
static std::string context_to_culture(const SOAP::Envelope &req)
{
	auto hdr = req.header != nullptr ?
	           req.header->FirstChildElement("MailboxCulture") : nullptr;
	return znul(hdr != nullptr ? hdr->GetText() : nullptr);
}

/**
 * Collect the request settings of a SOAP request
 *
 * @req:   Request envelope
 * @id:    HTTP context ID
 *
 * Returns the settings for the mailbox context.
 */
context_opts request_opts(const SOAP::Envelope &req, detail::ContextKey id)
{
	context_opts opts;
	opts.recurrence_frame = make_recurrence_frame(req, get_request(id)->f_user_agent);
	opts.culture = context_to_culture(req);
	opts.tz_context = context_to_timezone(req);
	auto ver = req.header != nullptr ?
	           req.header->FirstChildElement("RequestServerVersion") : nullptr;
	opts.pre2010 = ver != nullptr &&
	               strncmp(znul(ver->Attribute("Version")), "Exchange2007", 12) == 0;
	return opts;
}

} // Anonymous namespace

EWSContext::EWSContext(detail::ContextKey id, const HTTP_AUTH_INFO &ai,
    const char *data, uint64_t length, EWSPlugin &p) :
	detail::envelopes(data, length, p.server_version()),
	context(id, {ai.username, ai.maildir, ai.lang}, p, request_opts(m_request, id)),
	m_created(tp_now())
{
	tinyxml2::XMLElement *imp = nullptr;
	if (m_request.header && (imp = m_request.header->FirstChildElement("ExchangeImpersonation")) &&
	   (imp = imp->FirstChildElement("ConnectingSID")) != nullptr &&
	   (imp = imp->FirstChildElement()) != nullptr)
		impersonate(imp->Name(), imp->GetText());
}

EWSContext::~EWSContext()
{
	if (m_notify)
		for (const auto &sub : m_notify->nct_subs)
			be().detachSubscription(sub, context_id());
}

/**
 * @brief      Schedule notification stream for closing
 */
void EWSContext::disableEventStream()
{
	if (m_notify)
		m_notify->state = NotificationContext::S_CLOSING;
}

/**
 * @brief      Initialize notification context
 *
 * @param      timeout   Stream timeout (minutes)
 */
void EWSContext::enableEventStream(int timeout)
{
	m_state = S_STREAM_NOTIFY;
	auto expire = tp_now() + std::chrono::minutes(timeout);
	if (m_notify)
		mlog(LV_DEBUG, "EWSContext::m_notify already populated, programming error");
	m_notify = std::make_unique<NotificationContext>(expire);
}

/**
 * @brief      Setup impersonation for user
 *
 * @param      addrtype    Address type
 * @param      addr        Smtp address of the user to impersonate
 */
void EWSContext::impersonate(const char* addrtype, const char* addr)
{
	if (!addrtype || !addr || *addr == '\0')
		return;
	if (strcasecmp(addrtype, "sid") == 0)
		/*
		 * SID-based impersonation is part of MS-OXWSCDATA but not yet
		 * implemented. To add support, we need to use ldap to resolve
		 * SID (objectSid attribute) to username
		 *
		 * For now, SID impersonation returns "unsupported ConnectingSID".
		 */
		throw EWSError::ImpersonationFailed(E3276);
	if (strcasecmp(addrtype, "PrincipalName") != 0 &&
	    strcasecmp(addrtype, "PrimarySmtpAddress") != 0 &&
	    strcasecmp(addrtype, "SmtpAddress") != 0)
		throw EWSError::ImpersonationFailed(E3242(addrtype));

	sql_meta_result mres;
	if (mysql_adaptor_meta(addr, WANTPRIV_METAONLY, mres) != 0)
		throw EWSError::CannotFindUser(E3330(addr));
	if (!(permissions(mres.maildir, eid_t{1, PRIVATE_FID_IPMSUBTREE}) & frightsGromoxStoreOwner))
		throw EWSError::ImpersonateUserDenied(E3243(
		      znul(auth_info().username), mres.username));
	act_as(std::move(mres.username), std::move(mres.maildir));
}

/**
 * @brief      Add subscription to notification context
 *
 * @param      subscriptionId  Subscription to add
 *
 * @return     true if subscription was added, false on error (not found or no access)
 */
bool EWSContext::streamEvents(const tSubscriptionId& subscriptionId) const
{
	if (!m_notify)
		return false;
	m_notify->nct_subs.emplace_back(subscriptionId);
	return be().linkSubscription(subscriptionId, auth_info().username, context_id());
}

}
