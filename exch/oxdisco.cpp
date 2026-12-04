// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cassert>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include <tinyxml2.h>
#include <fmt/format.h>
#include <fmt/printf.h>
#include <json/value.h>
#include <json/writer.h>
#include <libHX/string.h>
#include <gromox/config_file.hpp>
#include <gromox/element_data.hpp> /* MESSAGE_CONTENT alias */
#include <gromox/fileio.h>
#include <gromox/hpm_common.h>
#include <gromox/idset.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/svc_loader.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>

using namespace std::string_literals;
using namespace gromox;
using namespace tinyxml2;

static constexpr char
	uri_autod_xml[] = "/autodiscover/autodiscover.xml",
	uri_autod_json[] = "/autodiscover/autodiscover.json",
	uri_autod_svc[] = "/autodiscover/autodiscover.svc",
	uri_wkmc11_xml[] = "/.well-known/autoconfig/mail/config-v1.1.xml",
	uri_wkcaldav[] = "/.well-known/caldav",
	uri_wkcarddav[] = "/.well-known/carddav",
	uri_mc11_xml[] = "/mail/config-v1.1.xml";

namespace {

enum class adv_setting {
	no, yes, not_old_mso, new_mso_only,
};

class OxdiscoPlugin {
	public:
	OxdiscoPlugin();

	http_status proc(int, const void *, uint64_t);
	std::pair<unsigned int, std::string> access_ok(const char *, const char *) const;
	static bool preproc(int);

	struct _exmdb {
		_exmdb();
		#define EXMIDL(n, p) GX_WUR EXMIDL_RETTYPE (*n) p;
		#define EXMIDU(n, p) EXMIDL_RETTYPE (*n) p;
		#define IDLOUT
		#include <gromox/exmdb_idef.hpp>
		#undef EXMIDL
		#undef EXMIDU
		#undef IDLOUT
	} exmdb;

	private:
	std::string x500_org_name = "Gromox default";
	uint server_id; // Hash of the name of the mail server
	std::string RedirectAddr; // Domain to perform Autodiscover
	std::string RedirectUrl; // URL for a subsequent Autodiscover request
	std::string host_id, m_server_version, m_server_version_dotted;
	int request_logging = 0; // 0 = none, 1 = request data
	int response_logging = 0; // 0 = none, 1 = response data
	int pretty_response = 0; // 0 = compact output, 1 = pretty printed response
	adv_setting m_advertise_rpch = adv_setting::yes, m_advertise_mh = adv_setting::yes;
	bool m_validate_scndrequest = true;

	void loadConfig();
	static void writeheader(int, int, size_t);
	static void writeheader_json(int, int, size_t);
	http_status die(int, unsigned int, const char *) const;
	http_status resp(int, const char *, const char *, const char *) const;
	int resp_web(tinyxml2::XMLElement *, const char *, const char *, const char *ua) const;
	int resp_eas(tinyxml2::XMLElement *, const char *) const;
	http_status resp_json(int, const char *) const;
	http_status resp_soap(int, const char *, const void *, uint64_t) const;
	http_status soap_send(int, const tinyxml2::XMLDocument &, unsigned int, const char *) const;
	http_status soap_fault(int, const char *) const;
	void soap_user(XMLElement *, const char *actor, const char *email, const std::vector<std::string> &) const;
	static void resp_mh(XMLElement *, const char *home, const char *dom, const std::string &, const std::string &, const std::string &, const std::string &, bool);
	void resp_rpch(XMLElement *, const char *home, const char *dom, const std::string &ews_url, const std::string &oab_url, const std::string &ecp_url, std::string &&serverdn, std::string &&mdbdn, const std::string &mailboxid, bool is_pvt) const;
	http_status resp_autocfg(int, const char *) const;
	http_status resp_dav(int) const;
	static tinyxml2::XMLElement *add_child(tinyxml2::XMLElement *, const char *, const char *);
	static tinyxml2::XMLElement *add_child(tinyxml2::XMLElement *, const char *, const std::string &);
	static const char *gtx(tinyxml2::XMLElement &, const char *);
	std::string get_redirect_addr(const char *) const;
	static bool advertise_prot(enum adv_setting, const char *ua);
};

}

DECLARE_HPM_API(,);

static constexpr char
	response_xmlns[] = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006",
	response_outlook_xmlns[] = "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a",
	response_mobile_xmlns[] = "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006",
	msas_base_url[] = "https://{}/Microsoft-Server-ActiveSync",
	mailbox_base_url[] = "https://{}/mapi/{}/?MailboxId={}@{}",
	ews_base_url[] = "https://{}/EWS/{}",
	oab_base_url[] = "https://{}/OAB/",
	web_base_url[] = "https://{}/web/",
	public_folder[] = "Public Folder",
	public_folder_email[] = "public.folder.root@";
static constexpr size_t soap_max_entries = 100;
static unsigned int ok_code = 200, bad_address_code = 501;
static constexpr char bad_address_msg[] = "Bad Address";
static unsigned int invalid_request_code = 600;
static constexpr char invalid_request_msg[] = "Invalid Request";
static unsigned int provider_unavailable_code = 601;
static constexpr char provider_unavailable_msg[] = "Provider is not available";
static unsigned int server_error_code = 603;
static constexpr char
	server_error_msg[] = "Server Error",
	not_supported_protocol[] = "ProtocolNotSupported",
	not_supported_protocol_message[] = "Protocol: The protocol '{}' is not supported. Supported protocols are: 'ActiveSync,AutodiscoverV1,Ews,Rest,Substrate,SubstrateSearchService,SubstrateNotificationService,OutlookMeetingScheduler,OutlookPay,Actions,Connectors,ConnectorsProcessors,ConnectorsWebhook,NotesClient,OwaPoweredExperience,ToDo,Weve,OutlookLocationsService,OutlookCloudSettingsService,OutlookTailoredExperiences,OwaPoweredExperienceV2,Speedway,SpeechAndLanguagePersonalization,SubstrateSignalService,CompliancePolicyService'.",
	no_protocol[] = "MissingProtocol",
	no_protocol_message[] = "A valid value must be provided for the query parameter 'Protocol'.",
	missing_parameter[] = "MandatoryParameterMissing",
	missing_parameter_message[] = "The get request sent does not match the valid format.",
	exchange_asmx[] = "Exchange.asmx",
	header_templ[] =
		"HTTP/1.1 {} {}\r\n"
		"Content-Type: text/xml\r\n"
		"Content-Length: {}\r\n"
		"X-SOAP-Enabled: True\r\n\r\n",
	header_templ_json[] =
		"HTTP/1.1 {} {}\r\n"
		"Content-Type: application/json\r\n"
		"Content-Length: {}\r\n\r\n",
	autodiscover_error_xmlns[] =
		"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006";

static const std::pair<const char *, const char *> protocol_list[] = {
	{"Actions", ""}, // outlook.office365.com/actionsb2netcore
	{"ActiveSync", "https://{}/Microsoft-Server-ActiveSync"},
	{"AutodiscoverV1", "https://{}/autodiscover/autodiscover.xml"},
	{"CompliancePolicyService", ""}, // outlook.office.com/CompliancePolicy/api/
	{"Connectors", ""}, // outlook.office365.com/connectors
	{"ConnectorsProcessors", ""}, // outlook.office365.com/connectorsprocessors
	{"ConnectorsWebhook", ""}, // outlook.office365.com/webhook
	{"Ews", "https://{}/EWS/Exchange.asmx"}, // outlook.office365.com/EWS/Exchange.asmx
	{"NotesClient", ""}, // substrate.office.com/notesfabric
	{"OutlookCloudSettingsService", ""}, // substrate.office.com/ows/v1/outlookcloudsettings/settings
	{"OutlookLocationsService", ""}, // outlook.office365.com/locations/api
	{"OutlookMeetingScheduler", ""}, // outlook.office.com/scheduling/api
	{"OutlookPay", ""}, // outlook.office.com/opay
	{"OutlookTailoredExperiences", ""}, // substrate.office.com/txpB2
	{"OwaPoweredExperience", ""}, // outlook.office365.com/
	{"OwaPoweredExperienceV2", ""}, // outlook.office.com/ows/v1.0/Opx/configuration
	{"Rest", ""}, // outlook.office.com/api
	{"SpeechAndLanguagePersonalization", ""}, // outlook.office365.com/slp
	{"Speedway", ""}, // outlook.office.com/ows/groupsapi/v0.1/
	{"Substrate", ""}, // substrate.office.com/
	{"SubstrateNotificationService", ""}, // substrate.office.com/insights
	{"SubstrateSearchService", ""}, // outlook.office365.com/search
	{"ToDo", ""}, // substrate.office.com/todob2
	{"Weve", ""}, // substrate.office.com/WeveB2
};

OxdiscoPlugin::OxdiscoPlugin()
{
	host_id = get_host_ID();
	loadConfig();
	server_id = std::hash<std::string>{}(host_id);

	mlog(LV_DEBUG, "[oxdisco] org %s RedirectAddr %s RedirectUrl %s request_logging %d response_logging %d pretty_response %d",
		x500_org_name.empty() ? "empty" : x500_org_name.c_str(),
		RedirectAddr.empty() ? "empty" : RedirectAddr.c_str(),
		RedirectUrl.empty() ? "empty" : RedirectUrl.c_str(),
		request_logging, response_logging, pretty_response);
}

static bool brkp(char c)
{
	return c == '\0' || c == '/' || c == '?';
}

template<typename T> static inline size_t umatch(const char *uri, T &&val)
{
	auto z = sizeof(val) - 1;
	return strncasecmp(uri, val, z) == 0 && brkp(uri[z]) ? z : SIZE_MAX;
}

/**
 * @brief      Preprocess request
 *
 * @param      ctx_id  Request context identifier
 *
 * @return     TRUE if the request is to be processed by this plugin, false otherwise
 */
bool OxdiscoPlugin::preproc(int ctx_id)
{
	auto req = get_request(ctx_id);
// In some cases the clients may issue unauthed GET requests
// In such case the plugin issues redirect in response
//	if (req->imethod != http_request::post)
//		/* emit("All requests must be POST"); */
//		return false;
	auto uri = req->f_request_uri.c_str();
	return umatch(uri, uri_autod_xml) != SIZE_MAX ||
	       umatch(uri, uri_autod_json) != SIZE_MAX ||
	       umatch(uri, uri_autod_svc) != SIZE_MAX ||
	       umatch(uri, uri_wkmc11_xml) != SIZE_MAX ||
	       umatch(uri, uri_wkcaldav) != SIZE_MAX ||
	       umatch(uri, uri_wkcarddav) != SIZE_MAX ||
	       umatch(uri, uri_mc11_xml) != SIZE_MAX;
}

static std::string extract_qparam(const char *qstr, const char *srkey)
{
	std::string ret;
	for (auto &&kvpair : gx_split(qstr, '&')) {
		auto k = kvpair.data();
		auto v = strchr(k, '=');
		if (v == nullptr) {
			ret.clear();
			continue;
		}
		*v = '\0';
		if (strcasecmp(k, srkey) != 0)
			continue;
		ret = ++v;
		auto bg = ret.begin();
		for (; *v != '\0'; ++v) {
			if (*v == '+') {
				*bg++ = ' ';
			} else if (v[0] == '%' && v[1] != '\0' && v[2] != '\0') {
				uint8_t a = HX_toupper(v[1]), b = HX_toupper(v[2]);
				uint8_t c = a >= '0' && a <= '9' ? a - '0' : a - 'A' + 10;
				c <<= 4;
				c |=        b >= '0' && b <= '9' ? b - '0' : b - 'A' + 10;
				*bg++ = c;
				v += 2;
			} else {
				*bg++ = *v;
			}
		}
		*bg = '\0';
	}
	return ret;
}

/**
 * Is it ok to give out metadata, such as their PR_DISPLAY_NAME?
 * If @actor has _any_ kind of permission (or a scndstore hint entry),
 * then allow it.
 */
std::pair<unsigned int, std::string> OxdiscoPlugin::access_ok(const char *target,
    const char *actor) const
{
	if (m_validate_scndrequest == 0 || strcasecmp(target, actor) == 0 ||
	    strncasecmp(target, public_folder_email, 19) == 0)
		return {ok_code, {}};
	unsigned int auth_user_id = 0, auth_domain_id = 0;
	if (!mysql_adaptor_get_user_ids(actor, &auth_user_id, &auth_domain_id, nullptr))
		return {server_error_code, server_error_msg};
	std::vector<sql_user> hints;
	auto err = mysql_adaptor_scndstore_hints(auth_user_id, hints);
	if (err != 0) {
		mlog(LV_ERR, "oxdisco: error retrieving secondary store hints: %s", strerror(err));
		return {server_error_code, server_error_msg};
	}
	if (std::any_of(hints.begin(), hints.end(),
	    [&](const sql_user &u) { return strcasecmp(u.username.c_str(), target) == 0; }))
		return {ok_code, {}};
	sql_meta_result mres;
	err = mysql_adaptor_meta(target, WANTPRIV_METAONLY, mres);
	if (err != 0) {
		mlog(LV_ERR, "oxdisco: cannot retrieve usermeta for %s: %s",
			target, strerror(err));
		return {server_error_code, server_error_msg};
	}
	uint32_t perm = 0;
	if (!exmdb.get_mbox_perm(mres.maildir.c_str(), actor, &perm)) {
		mlog(LV_ERR, "oxdisco: cannot access mailbox of %s to test for permissions", target);
		return {server_error_code, server_error_msg};
	}
	if (perm != 0)
		return {ok_code, {}};
	return {bad_address_code, fmt::format("{} (403 Permission Denied on {})", bad_address_msg, target)};
}

/**
 * @brief      Proccess request
 *
 * Checks checks the request data, processes the request and
 * writes the response.
 *
 * @param      ctx_id   Request context identifier
 * @param      content  Request data
 * @param      len      Length of request data
 *
 * @return http_status::none if left unhandled, http_status::ok if any response sent, or
 * >=http_status::bad_request to let httpd generate a response
 */
http_status OxdiscoPlugin::proc(int ctx_id, const void *content, uint64_t len) try
{
	HTTP_AUTH_INFO auth_info = get_auth_info(ctx_id);
	auto req = get_request(ctx_id);
	size_t l = req->f_request_uri.size();
	if (l == 0)
		return http_status::none;
	auto uri = req->f_request_uri.c_str();
	if (auto z0 = umatch(uri, uri_wkmc11_xml); z0 != SIZE_MAX) {
		if (uri[z0] != '?')
			return resp_autocfg(ctx_id, auth_info.username);
		auto username = extract_qparam(&uri[45], "emailaddress");
		return resp_autocfg(ctx_id, username.c_str());
	} else if (auto z1 = umatch(uri, uri_wkcaldav); z1 != SIZE_MAX && uri[z1] != '/') {
		/* Not using mod_rewrite: Silent rewrite disallowed by RFC */
		return resp_dav(ctx_id);
	} else if (auto z2 = umatch(uri, uri_wkcarddav); z2 != SIZE_MAX && uri[z2] != '/') {
		return resp_dav(ctx_id);
	} else if (auto z3 = umatch(uri, uri_mc11_xml); z3 != SIZE_MAX) {
		if (uri[z3] != '?')
			return resp_autocfg(ctx_id, auth_info.username);
		auto username = extract_qparam(&uri[45], "emailaddress");
		return resp_autocfg(ctx_id, username.c_str());
	} else if (umatch(uri, uri_autod_json) != SIZE_MAX) {
		return resp_json(ctx_id, uri);
	} else if (umatch(uri, uri_autod_svc) != SIZE_MAX) {
		if (auth_info.auth_status != http_status::ok)
			return http_status::unauthorized;
		return resp_soap(ctx_id, auth_info.username, content, len);
	} else if (umatch(uri, uri_autod_xml) == SIZE_MAX) {
		return http_status::not_found;
	}

	if (auth_info.auth_status != http_status::ok)
		return http_status::unauthorized;
	XMLDocument doc;
	if (doc.Parse(static_cast<const char *>(content), len) != XML_SUCCESS)
		return die(ctx_id, invalid_request_code, invalid_request_msg);

	auto root = doc.RootElement();
	auto name = root != nullptr ? root->Name() : nullptr;
	if (name == nullptr || strcasecmp(name, "Autodiscover") != 0)
		return die(ctx_id, invalid_request_code, invalid_request_msg);

	if (request_logging > 0)
		mlog(LV_DEBUG, "[oxdisco] incoming: %.*s",
			static_cast<int>(len), static_cast<const char *>(content));

	auto req_node = root->FirstChildElement("Request");
	if (req_node == nullptr)
		return die(ctx_id, invalid_request_code, invalid_request_msg);

	// TODO LegacyDN element if email is not available?
	auto email = gtx(*req_node, "EMailAddress");
	if (email == nullptr || strchr(email, '@') == nullptr)
		return die(ctx_id, invalid_request_code, invalid_request_msg);
	auto ars = gtx(*req_node, "AcceptableResponseSchema");
	if (ars == nullptr)
		return die(ctx_id, provider_unavailable_code, provider_unavailable_msg);
	bool eas_schema = strcasecmp(ars, response_mobile_xmlns) == 0;

	std::string auth_actor = auth_info.username;
	std::string target_email = email;
	bool eas_impersonation = false;
	if (eas_schema && !parse_impersonation_address(email, target_email,
	    auth_actor, eas_impersonation))
		return die(ctx_id, invalid_request_code, invalid_request_msg);
	if (eas_impersonation) {
		unsigned int auth_uid = 0, auth_did = 0;
		unsigned int conn_uid = 0, conn_did = 0;
		if (!mysql_adaptor_get_user_ids(auth_actor.c_str(), &auth_uid, &auth_did, nullptr) ||
		    !mysql_adaptor_get_user_ids(auth_info.username, &conn_uid, &conn_did, nullptr) ||
		    auth_uid != conn_uid || auth_did != conn_did)
			return http_status::unauthorized;
	}

	sql_meta_result mres{};
	if (strncasecmp(target_email.c_str(), public_folder_email, 19) != 0) {
		auto err = mysql_adaptor_meta(target_email.c_str(), WANTPRIV_METAONLY, mres);
		if (err != 0) {
			mlog(LV_DEBUG, "oxdisco: unknown mailbox \"%s\": %s", target_email.c_str(), strerror(err));
			return die(ctx_id, 404, "Not Found");
		}
		target_email = mres.username;
		if (eas_impersonation) {
			uint32_t perm = rightsNone;
			if (!exmdb.get_mbox_perm(mres.maildir.c_str(), auth_actor.c_str(), &perm))
				return http_status::unauthorized;
			if (!(perm & frightsGromoxStoreOwner)) {
				mlog(LV_DEBUG, "oxdisco: autodiscover impersonation denied: actor \"%s\" lacks frightsGromoxStoreOwner on \"%s\" (perm=0x%x)",
					auth_actor.c_str(), target_email.c_str(), perm);
				return http_status::unauthorized;
			}
		}
	}

	auto [err_code, reason] = access_ok(target_email.c_str(), auth_actor.c_str());
	if (err_code != ok_code) {
		if (eas_impersonation)
			return http_status::unauthorized;
		return die(ctx_id, err_code, reason.c_str());
	}
	if (!RedirectAddr.empty() || !RedirectUrl.empty())
		mlog(LV_DEBUG, "[oxdisco] send redirect response");
	return resp(ctx_id, auth_actor.c_str(), target_email.c_str(), ars);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1700: ENOMEM");
	return die(ctx_id, server_error_code, server_error_msg);
}

static constexpr cfg_directive autodiscover_cfg_defaults[] = {
	{"oxdisco_advertise_mh", "yes"},
	{"oxdisco_advertise_rpch", "yes"},
	{"oxdisco_pretty_response", "0", CFG_BOOL},
	{"oxdisco_redirect_addr", ""},
	{"oxdisco_redirect_url", ""},
	{"oxdisco_request_logging", "0", CFG_BOOL},
	{"oxdisco_response_logging", "0", CFG_BOOL},
	{"oxdisco_validate_scndrequest", "yes", CFG_BOOL},
	{"reported_server_version", "15.02.2562.057"},
	CFG_TABLE_END,
};

static enum adv_setting parse_adv(const char *s)
{
	if (strcasecmp(s, "no") == 0 || strcmp(s, "0") == 0)
		return adv_setting::no;
	else if (strcasecmp(s, "not_old_mso") == 0)
		return adv_setting::not_old_mso;
	else if (strcasecmp(s, "new_mso_only") == 0)
		return adv_setting::new_mso_only;
	return adv_setting::yes;
}

static std::string exver_dotted_to_hex(const char *s)
{
	unsigned int v[4]{};
	sscanf(s, "%u.%u.%u.%u", &v[0], &v[1], &v[2], &v[3]);
	uint32_t w = 0x70008000 | ((v[0] & 0x3F) << 22) | ((v[1] & 0x3F) << 16) | ((v[2] & 0x7FFFF));
	// struct v7_format { unsigned int magic:4 = 7, major:6, minor:6, a_flag_to_ignore:1, build:15; };
	return fmt::format("{:08X}", w);
}

/**
 * @brief      Loads configuration file
 *
 */
void OxdiscoPlugin::loadConfig()
{
	auto c = config_file_initd("autodiscover.ini", get_config_path(), nullptr);
	if (c != nullptr) {
		auto s = c->get_value("organization");
		if (s != nullptr) {
			auto &x = x500_org_name;
			x = s;
			std::erase(x, '\'');
		}
		s = c->get_value("hostname");
		if (s != nullptr)
			host_id = s;
		s = c->get_value("advertise_mh");
		if (s != nullptr)
			m_advertise_mh = parse_adv(s);
		s = c->get_value("advertise_rpch");
		if (s != nullptr)
			m_advertise_rpch = parse_adv(s);
	}
	c = config_file_initd("autodiscover.cfg", get_config_path(), nullptr);
	if (c != nullptr) {
		auto s = c->get_value("x500_org_name");
		if (s != nullptr)
			x500_org_name = s;
	}
	c = config_file_initd("gromox.cfg", get_config_path(), autodiscover_cfg_defaults);
	if (c != nullptr) {
		auto s = c->get_value("x500_org_name");
		if (s != nullptr)
			x500_org_name = s;
		RedirectAddr = c->get_value("oxdisco_redirect_addr");
		RedirectUrl = c->get_value("oxdisco_redirect_url");
		request_logging = c->get_ll("oxdisco_request_logging");
		response_logging = c->get_ll("oxdisco_response_logging");
		pretty_response = c->get_ll("oxdisco_pretty_response");
		m_advertise_mh = parse_adv(c->get_value("oxdisco_advertise_mh"));
		m_advertise_rpch = parse_adv(c->get_value("oxdisco_advertise_rpch"));
		m_validate_scndrequest = c->get_ll("oxdisco_validate_scndrequest");
		s = c->get_value("oxdisco_exonym");
		if (s != nullptr)
			host_id = s;
		m_server_version_dotted = c->get_value("reported_server_version");
		m_server_version = exver_dotted_to_hex(m_server_version_dotted.c_str());
	}
	if (x500_org_name.empty())
		x500_org_name = "Gromox default";
}

/**
 * @brief      Write basic response header
 *
 * @param      ctx_id          Request context identifier
 * @param      code            HTTP response code
 * @param      content_length  Length of the response body
 */
void OxdiscoPlugin::writeheader(int ctx_id, int code, size_t content_length)
{
	const char* status = "OK";
	switch(code) {
	case 400: status = "Bad Request"; break;
	case 500: status = "Internal Server Error"; break;
	}
	auto buff = fmt::format(header_templ, code, status, content_length);
	write_response(ctx_id, buff.c_str(), buff.size());
}

void OxdiscoPlugin::writeheader_json(int ctx_id, int code, size_t content_length)
{
	const char *status = "OK";
	switch (code) {
	case 400:
		status = "Bad Request";
			break;
	case 500:
		status = "Internal Server Error";
		break;
	}
	auto buff = fmt::format(header_templ_json, code, status, content_length);
	write_response(ctx_id, buff.c_str(), buff.size());
}

/**
 * @brief      Stop processing request and send error message
 *
 * @param      ctx_id          Request context identifier
 * @param      error_code      Error code for the Autodiscover response (similar to, but not equal to HTTP status codes)
 * @param      error_msg       Error message for the Autodiscover response
 * @return     BOOL the request was handled/a response was sent
 */
http_status OxdiscoPlugin::die(int ctx_id, unsigned int error_code,
    const char *error_msg) const
{
	struct tm timebuf;
	char error_time[13];
	auto rawtime = time(nullptr);
	auto timeinfo = localtime_r(&rawtime, &timebuf);
	strftime(error_time, std::size(error_time), "%T", timeinfo);

	XMLDocument doc;
	doc.InsertEndChild(doc.NewDeclaration());
	auto root = doc.NewElement("Autodiscover");
	doc.InsertEndChild(root);
	root->SetAttribute("xmlns", autodiscover_error_xmlns);
	auto resp = root->InsertNewChildElement("Response");
	auto err = resp->InsertNewChildElement("Error");
	err->SetAttribute("Time", error_time);
	err->SetAttribute("Id", server_id);
	auto ec = err->InsertNewChildElement("ErrorCode");
	ec->SetText(error_code);
	auto msg = err->InsertNewChildElement("Message");
	msg->SetText(error_msg);
	err->InsertNewChildElement("DebugData");
	XMLPrinter printer(nullptr, true);
	doc.Print(&printer);
	std::string data = printer.CStr();

	mlog(LV_DEBUG, "[oxdisco] die response: %zu, %s", data.size(), data.c_str());
	writeheader(ctx_id, 200, data.size());
	return write_response(ctx_id, data.c_str(), data.size());
}

/**
 * @brief      Gets value of an XMLElement
 *
 * @param      el              XMLElement
 * @param      tag             Tag to get value of
 *
 * @return     const char*     Value of the tag
 */
const char *OxdiscoPlugin::gtx(XMLElement &el, const char *tag)
{
	auto nd = el.FirstChildElement(tag);
	return nd != nullptr ? nd->GetText() : nullptr;
}

/**
 * @brief      Adds new child and set its value if necessary to an XMLElement
 *
 * @param      el              XMLElement
 * @param      tag             Tag to add
 * @param      val             Value of the tag
 * @return     XMLElement*     New child element
 */
XMLElement *OxdiscoPlugin::add_child(XMLElement *el,
	const char *tag, const char *val = nullptr)
{
	auto ch = el->InsertNewChildElement(tag);
	if (val != nullptr)
		ch->SetText(val);
	return ch;
}

XMLElement *OxdiscoPlugin::add_child(XMLElement *el, const char *tag,
    const std::string &val)
{
	auto ch = el->InsertNewChildElement(tag);
	ch->SetText(val.c_str());
	return ch;
}

/**
 * @brief      Create and send response
 *
 * @param      ctx_id          Request context identifier
 * @param      email           Email address for autodiscover
 * @param      ars             Acceptable response schema
 *
 * @return     BOOL            TRUE if response was successful, false otherwise
 */
http_status OxdiscoPlugin::resp(int ctx_id, const char *authuser,
    const char *email, const char *ars) const
{
	auto req = get_request(ctx_id);
	tinyxml2::XMLDocument respdoc;
	auto decl = respdoc.NewDeclaration();
	respdoc.InsertEndChild(decl);

	auto resproot = respdoc.NewElement("Autodiscover");
	resproot->SetAttribute("xmlns", response_xmlns);
	int ret;

	if (strcasecmp(ars, response_outlook_xmlns) == 0)
		ret = resp_web(resproot, authuser, email, req->f_user_agent.c_str());
	else if (strcasecmp(ars, response_mobile_xmlns) == 0)
		ret = resp_eas(resproot, email);
	else {
		respdoc.Clear();
		return die(ctx_id, provider_unavailable_code, provider_unavailable_msg);
	}
	if (ret < 0)
		return die(ctx_id, 503, "Internal Server Error");

	int code = 200;
	respdoc.InsertEndChild(resproot);
	XMLPrinter printer(nullptr, !pretty_response);
	respdoc.Print(&printer);

	const char* response = printer.CStr();
	if (response_logging > 0)
		mlog(LV_DEBUG, "[oxdisco] response: %s", response);

	writeheader(ctx_id, code, strlen(response));
	return write_response(ctx_id, response, strlen(response));
}

bool OxdiscoPlugin::advertise_prot(enum adv_setting adv, const char *ua)
{
	switch (adv) {
	case adv_setting::no:
		return false;
	case adv_setting::not_old_mso:
		return strncasecmp(ua, "Microsoft Office/", 17) != 0 ||
		       strtoul(&ua[17], nullptr, 10) >= 16;
	case adv_setting::new_mso_only:
		return strncasecmp(ua, "Microsoft Office/", 17) == 0 &&
		       strtoul(&ua[17], nullptr, 10) >= 16;
	default:
		return true;
	}
}

/**
 * @brief      Create response for outlook schema
 *
 * @param      el
 * @param      email
 */
int OxdiscoPlugin::resp_web(XMLElement *el, const char *authuser,
    const char *email, const char *user_agent) const
{
	auto resp = add_child(el, "Response");
	resp->SetAttribute("xmlns", response_outlook_xmlns);

	if (!RedirectUrl.empty()) {
		auto resp_acc = add_child(resp, "Account");
		add_child(resp_acc, "Action", "redirectUrl");
		add_child(resp_acc, "RedirectUrl", RedirectUrl.c_str());
		return 0;
	}
	else if (!RedirectAddr.empty()) {
		auto resp_acc = add_child(resp, "Account");
		add_child(resp_acc, "Action", "redirectAddr");
		add_child(resp_acc, "RedirectAddr", get_redirect_addr(email));
		return 0;
	}

	auto resp_user = add_child(resp, "User");
	add_child(resp_user, "AutoDiscoverSMTPAddress", email);

	auto domain = strchr(email, '@');
	if (domain == nullptr)
		return -1;
	++domain;
	bool is_private = strncasecmp(email, public_folder_email, 19) != 0;
	std::pair<std::string, std::string> homesrv_buf;
	if (mysql_adaptor_get_homeserver(is_private ? email : domain,
	    is_private, homesrv_buf) != 0) {
		mlog(LV_ERR, "oxdisco: no homeserver for \"%s\", does that user even exist?!",
			is_private ? email : domain);
		return -1;
	}
	const char *homesrv = homesrv_buf.second.c_str();
	if (*homesrv == '\0')
		homesrv = host_id.c_str();

	std::string DisplayName, essdn, serverdn, mdbdn, mailboxid;
	unsigned int user_id = 0, domain_id = 0;
	if (is_private) {
		if (!mysql_adaptor_get_user_displayname(email, DisplayName)) {
			mlog(LV_ERR, "oxdisco: could not obtain PR_DISPLAY_NAME for \"%s\"", email);
			return -1;
		}
		if (!mysql_adaptor_get_user_ids(email, &user_id, &domain_id, nullptr))
			return -1;
		if (cvt_username_to_essdn(email, x500_org_name.c_str(),
		    mysql_adaptor_get_user_ids, mysql_adaptor_get_domain_ids,
		    essdn) != ecSuccess)
			return -1;
		auto err = cvt_username_to_mailboxid(email, user_id, mailboxid);
		if (err != ecSuccess)
			return -1;
		err = cvt_username_to_serverdn(email, x500_org_name.c_str(),
		      user_id, serverdn);
		if (err != ecSuccess)
			return -1;
		err = cvt_username_to_mdbdn(email, x500_org_name.c_str(),
		      user_id, mdbdn);
		if (err != ecSuccess)
			mdbdn.clear();
	} else {
		DisplayName = public_folder;
		unsigned int org_id = 0;
		if (!mysql_adaptor_get_domain_ids(domain, &domain_id, &org_id))
			return -1;
		if (cvt_username_to_essdn(email, x500_org_name.c_str(),
		    mysql_adaptor_get_user_ids, mysql_adaptor_get_domain_ids,
		    essdn) != ecSuccess)
			return -1;
		auto err = cvt_username_to_mailboxid(domain, domain_id, mailboxid);
		if (err != ecSuccess)
			return -1;
		err = cvt_username_to_serverdn(email, x500_org_name.c_str(),
		      user_id, serverdn);
		if (err != ecSuccess)
			return -1;
		err = cvt_username_to_mdbdn(email, x500_org_name.c_str(),
		      user_id, mdbdn);
		if (err != ecSuccess)
			mdbdn.clear();
	}

	add_child(resp_user, "DisplayName", DisplayName);
	add_child(resp_user, "LegacyDN", essdn);
	static constexpr GUID dummyguid = {0xeeeeeeee, 0xeeee, 0xeeee, {0xee, 0xee}, {0xee, 0xee, 0xee, 0xee, 0xee, 0xee}}; /* えええ */
	char DeploymentId[39];
	dummyguid.to_str(DeploymentId, std::size(DeploymentId));
	add_child(resp_user, "DeploymentId", DeploymentId);

	auto resp_acc = add_child(resp, "Account");
	add_child(resp_acc, "AccountType", "email");
	add_child(resp_acc, "Action", "settings"); // TODO redirectAddr, redirectUrl
	add_child(resp_acc, "MicrosoftOnline", "False");
	add_child(resp_acc, "ConsumerMailbox", "False");

	auto ews_url = fmt::format(ews_base_url, homesrv, exchange_asmx);
	auto OABUrl = fmt::format(oab_base_url, homesrv);
	auto EcpUrl = fmt::format(web_base_url, homesrv);

	if (advertise_prot(m_advertise_mh, user_agent))
		resp_mh(resp_acc, homesrv, domain, ews_url, OABUrl, EcpUrl,
			mailboxid, is_private);
	if (advertise_prot(m_advertise_rpch, user_agent))
		resp_rpch(resp_acc, homesrv, domain, ews_url, OABUrl, EcpUrl,
			std::move(serverdn), std::move(mdbdn), mailboxid, is_private);

	std::vector<sql_user> hints;
	if (is_private && strcasecmp(authuser, email) == 0) {
		auto err = mysql_adaptor_scndstore_hints(user_id, hints);
		if (err != 0) {
			mlog(LV_ERR, "oxdisco: error retrieving secondary store hints: %s", strerror(err));
			return -1;
		}
	}

	if (is_private && hints.size() > 0) {
		for (const auto &user : hints) {
			auto am = add_child(resp_acc, "AlternativeMailbox");
			add_child(am, "Type", "Delegate");
			auto em = user.username.c_str();
			auto dn = user.propvals.find(PR_DISPLAY_NAME);
			/* DispName is required as per OXDSCLI v21 §2.2.4.1.1.2.5.1 */
			add_child(am, "DisplayName", dn != user.propvals.end() ? dn->second.c_str() : em);
			add_child(am, "SmtpAddress", em);
			add_child(am, "OwnerSmtpAddress", em);
		}
	}

	if (is_private) {
		auto pfe = fmt::format("{}{}", public_folder_email, domain);
		auto resp_pfi = add_child(resp_acc, "PublicFolderInformation");
		add_child(resp_pfi, "SmtpAddress", pfe);
	}

	return 0;
}

void OxdiscoPlugin::resp_mh(XMLElement *resp_acc, const char *homesrv,
    const char *domain,
    const std::string &ews_url, const std::string &OABUrl,
    const std::string &EcpUrl, const std::string &mailboxid,
    bool is_private)
{
	auto resp_prt = add_child(resp_acc, "Protocol");
	add_child(resp_prt, "OOFUrl", ews_url);
	add_child(resp_prt, "OABUrl", OABUrl);

	/*
	 * EXC2019 emits EXHTTP depending on whether the User-Agent indicates a
	 * new-enough Outlook. That is similar to using
	 * oxdisco_advertise_mh=new_mso_only.
	 */
	add_child(resp_prt, "Type", "EXHTTP");
	add_child(resp_prt, "Server", homesrv);
	add_child(resp_prt, "SSL", "On");
	add_child(resp_prt, "CertPrincipalName", "None");
	add_child(resp_prt, "AuthPackage", "basic");
	add_child(resp_prt, "ServerExclusiveConnect", "on");

	if (is_private) {
		add_child(resp_prt, "ASUrl", ews_url);
		add_child(resp_prt, "EwsUrl", ews_url);
		add_child(resp_prt, "EmwsUrl", ews_url);

		add_child(resp_prt, "EcpUrl", EcpUrl);
		add_child(resp_prt, "EcpUrl-photo", "?action=profile");
	}

	resp_prt = add_child(resp_acc, "Protocol");
	resp_prt->SetAttribute("Type", "mapiHttp");
	resp_prt->SetAttribute("Version", "1");
	auto resp_prt_mst = add_child(resp_prt, "MailStore");

	auto mst_url = fmt::format(mailbox_base_url, homesrv, "emsmdb", mailboxid, domain);
	add_child(resp_prt_mst, "InternalUrl", mst_url);
	add_child(resp_prt_mst, "ExternalUrl", mst_url);

	auto abk_url = fmt::format(mailbox_base_url, homesrv, "nspi", mailboxid, domain);
	auto resp_prt_abk = add_child(resp_prt, "AddressBook");
	add_child(resp_prt_abk, "InternalUrl", abk_url);
	add_child(resp_prt_abk, "ExternalUrl", abk_url);
}

void OxdiscoPlugin::resp_rpch(XMLElement *resp_acc, const char *homesrv,
    const char *domain, const std::string &ews_url, const std::string &OABUrl,
    const std::string &EcpUrl, std::string &&serverdn, std::string &&mdbdn,
    const std::string &mailboxid, bool is_private) const
{
	/*
	 * EXC2019 omits EXCH/EXPR if the X-MapiHttpCapability header is
	 * present. Gromox oxdisco_advertise_rpch=only_old_mso instead
	 * evaluates User-Agent and does not look at X-MHC.
	 */
	auto resp_prt = add_child(resp_acc, "Protocol");
	add_child(resp_prt, "Type", "EXCH");

	auto depl_server = fmt::format("{}@{}", mailboxid, domain);
	add_child(resp_prt, "Server", depl_server);
	add_child(resp_prt, "ServerVersion", m_server_version.c_str());
	if (serverdn.size() > 0)
		add_child(resp_prt, "ServerDN", std::move(serverdn));
	if (mdbdn.size() > 0)
		add_child(resp_prt, "MdbDN", std::move(mdbdn));

	add_child(resp_prt, "AuthPackage", "anonymous");
	add_child(resp_prt, "ServerExclusiveConnect", "off");

	if (is_private) {
		add_child(resp_prt, "OOFUrl", ews_url);
		add_child(resp_prt, "OABUrl", OABUrl);
		add_child(resp_prt, "PublicFolderServer", homesrv);
		add_child(resp_prt, "ASUrl", ews_url);
		add_child(resp_prt, "EwsUrl", ews_url);
		add_child(resp_prt, "EmwsUrl", ews_url);
		add_child(resp_prt, "EcpUrl", EcpUrl);
		add_child(resp_prt, "EcpUrl-photo", "?action=profile");
	}

	/* Exchange Proxy RPC (RPCH) */
	resp_prt = add_child(resp_acc, "Protocol");
	add_child(resp_prt, "Type", "EXPR");
	add_child(resp_prt, "Server", homesrv);
	add_child(resp_prt, "SSL", "On");
	add_child(resp_prt, "CertPrincipalName", "None");
	/* could also advertise <AuthPackage>Ntlm</AuthPackage> */
	add_child(resp_prt, "AuthPackage", "basic");
	add_child(resp_prt, "ServerExclusiveConnect", "on");
	if (is_private) {
		add_child(resp_prt, "OOFUrl", ews_url);
		add_child(resp_prt, "OABUrl", OABUrl);
	}

}

/**
 * @brief      Create response for mobilesync schema
 *
 * @param      el              Response XMLElement
 * @param      email           Email address for autodiscover
 */
int OxdiscoPlugin::resp_eas(XMLElement *el, const char *email) const
{
	auto resp = add_child(el, "Response");
	resp->SetAttribute("xmlns", response_mobile_xmlns);

	add_child(resp, "Culture", "en:us");

	auto resp_user = add_child(resp, "User");
	std::string dispname;
	if (!mysql_adaptor_get_user_displayname(email, dispname))
		return -1;
	add_child(resp_user, "DisplayName", std::move(dispname));
	add_child(resp_user, "EMailAddress", email);

	auto resp_act = add_child(resp, "Action");

	auto domain = strchr(email, '@');
	if (domain == nullptr)
		return -1;
	++domain;
	bool is_private = strncasecmp(email, public_folder_email, 19) != 0;
	std::pair<std::string, std::string> homesrv_buf;
	if (mysql_adaptor_get_homeserver(is_private ? email : domain,
	    is_private, homesrv_buf) != 0)
		return -1;
	const char *homesrv = homesrv_buf.second.c_str();
	if (*homesrv == '\0')
		homesrv = host_id.c_str();

	if (!RedirectAddr.empty() && strcasecmp(domain, RedirectAddr.c_str()) != 0) {
		auto redirect_addr = get_redirect_addr(email);
		add_child(resp_act, "Redirect", redirect_addr);
	}
	else {
		auto resp_set = add_child(resp_act, "Settings");
		auto resp_ser = add_child(resp_set, "Server");
		add_child(resp_ser, "Type", "MobileSync");
		auto url = fmt::format(msas_base_url, homesrv);
		add_child(resp_ser, "Url", url);
		add_child(resp_ser, "Name", url);
	}
	return 0;
}

http_status OxdiscoPlugin::resp_json(int ctx_id, const char *get_request_uri) const
{
	Json::Value respdoc;
	bool error = true;
	const char *find_q = strchr(get_request_uri, '?');
	if (find_q != nullptr) {
		auto protocol_name = extract_qparam(find_q + 1, "Protocol");
		if (!protocol_name.empty()) {
			auto iterator = std::lower_bound(std::begin(protocol_list),
			                std::end(protocol_list), protocol_name.c_str(),
			                [](const std::pair<const char *, const char *> &i, const char *n) STATIC_IN_CXX23 {
			                	return strcasecmp(i.first, n) < 0;
			                });
			if (iterator != std::end(protocol_list) &&
			    strcasecmp(iterator->first, protocol_name.c_str()) == 0) {
				respdoc["Protocol"] = iterator->first;
				respdoc["Url"] = fmt::format(fmt::runtime(iterator->second), host_id);
				error = false;
			}
			// protocol not supported
			if (error == true) {
				respdoc["ErrorCode"] = not_supported_protocol;
				auto err_rsp = fmt::format(not_supported_protocol_message, protocol_name);
				respdoc["ErrorMessage"] = err_rsp;
				error = false;
			}
		}
		// missing protocol
		if (error == true) {
			respdoc["ErrorCode"] = no_protocol;
			respdoc["ErrorMessage"] = no_protocol_message;
			error = false;
		}
	}
	// missing mandatory parameter
	if (error == true) {
		respdoc["ErrorCode"] = missing_parameter;
		respdoc["ErrorMessage"] = missing_parameter_message;
	}
	int code = 200;
	Json::StreamWriterBuilder swb;
	swb["indentation"] = "";
	auto response = Json::writeString(swb, respdoc);
	if (response_logging > 0)
		mlog(LV_DEBUG, "[oxdisco_v2] response: %s", response.c_str());
	writeheader_json(ctx_id, code, response.size());
	return write_response(ctx_id, response.c_str(), response.size());
}

/**
 * RFC draft proposal:
 * https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-autoconfig-00
 *
 * config-v1.1.xml MUST be available without authorization. This also means we
 * should not output anything that is dependent on the username, but there is
 * only so much that is optional.
 */
http_status OxdiscoPlugin::resp_autocfg(int ctx_id, const char *email) const
{
	static constexpr const char noparam[] =
		"Hostnames may be incorrect because no user was specified";
	tinyxml2::XMLDocument respdoc;
	auto decl = respdoc.NewDeclaration();
	respdoc.InsertEndChild(decl);

	/*
	 * One marker at the beginning (e.g. for interactive users that look at
	 * it with a text editor)
	 */
	assert(email != nullptr);
	if (*email == '\0')
		respdoc.InsertEndChild(respdoc.NewComment(noparam));

	auto resproot = respdoc.NewElement("clientConfig");
	resproot->SetAttribute("version", "1.1");
	respdoc.InsertEndChild(resproot);

	/*
	 * Because the HTTP request is unauthenticated anyway,
	 * produce a result even for non-existing users.
	 */
	const char *domain = nullptr;
	if (*email == '\0')
		/*
		 * One marker at the beginning (e.g. for interactive users that
		 * look at it with a command line utility like curl)
		 */
		respdoc.InsertEndChild(respdoc.NewComment(noparam));
	else
		domain = strchr(email, '@');
	if (domain == nullptr)
		domain = "";
	else
		++domain;
	bool is_private = strncasecmp(email, public_folder_email, 19) != 0;
	std::pair<std::string, std::string> homesrv_buf;
	if (mysql_adaptor_get_homeserver(is_private ? email : domain,
	    is_private, homesrv_buf) != 0)
		mlog(LV_INFO, "oxdisco: no homeserver for \"%s\", does that user even exist?!",
			is_private ? email : domain);
	const char *t_host_id = homesrv_buf.second.c_str();
	if (*t_host_id == '\0')
		t_host_id = host_id.c_str();

	auto resp_prov = add_child(resproot, "emailProvider");
	resp_prov->SetAttribute("id", domain);

	// TODO get all domains?
	add_child(resp_prov, "domain", domain);
	add_child(resp_prov, "displayName", "Gromox Mail ("s + domain + ")");
	add_child(resp_prov, "displayShortName", "Gromox/"s + domain);

	/*
	 * <https://wiki.mozilla.org/Thunderbird:Autoconfiguration:ConfigFileFormat> is not
	 * complete, and also lacks a formal specification by means of an XSD file.
	 *
	 * Which means you have to read the source code at
	 * https://hg-edge.mozilla.org/comm-central/file/tip/mail/components/accountcreation/modules/readFromXML.sys.mjs
	 * https://github.com/mozilla/releases-comm-central/blob/master/mail/components/accountcreation/modules/readFromXML.sys.mjs
	 *
	 * The first incomingServer is the one that will be highlighted as the
	 * preferred choice in the TB UI.
	 */
	auto srv = add_child(resp_prov, "incomingServer");
	srv->SetAttribute("type", "imap");
	add_child(srv, "hostname", t_host_id);
	add_child(srv, "port", "143");
	add_child(srv, "socketType", "STARTTLS");
	add_child(srv, "authentication", "password-cleartext");
	add_child(srv, "username", "%EMAILADDRESS%");

	srv = add_child(resp_prov, "incomingServer");
	srv->SetAttribute("type", "imap");
	add_child(srv, "hostname", t_host_id);
	add_child(srv, "port", "993");
	add_child(srv, "socketType", "SSL");
	add_child(srv, "authentication", "password-cleartext");
	add_child(srv, "username", "%EMAILADDRESS%");

	srv = add_child(resp_prov, "incomingServer");
	srv->SetAttribute("type", "pop3");
	add_child(srv, "hostname", t_host_id);
	add_child(srv, "port", "110");
	add_child(srv, "socketType", "STARTTLS");
	add_child(srv, "authentication", "password-cleartext");
	add_child(srv, "username", "%EMAILADDRESS%");

	srv = add_child(resp_prov, "incomingServer");
	srv->SetAttribute("type", "pop3");
	add_child(srv, "hostname", t_host_id);
	add_child(srv, "port", "995");
	add_child(srv, "socketType", "SSL");
	add_child(srv, "authentication", "password-cleartext");
	add_child(srv, "username", "%EMAILADDRESS%");

	/*
	 * Because EWS/EAS requires an additional TB plugin (Owl), put Exchange
	 * at the end.
	 */
	srv = add_child(resp_prov, "incomingServer");
	srv->SetAttribute("type", "exchange");
	add_child(srv, "hostname", t_host_id);
	add_child(srv, "port", "443");
	add_child(srv, "socketType", "SSL");
	add_child(srv, "authentication", "password-cleartext");
	add_child(srv, "username", "%EMAILADDRESS%");
	add_child(srv, "ewsURL", fmt::format(ews_base_url, t_host_id, exchange_asmx));
	add_child(srv, "easURL", fmt::format(msas_base_url, t_host_id));

	/* Bug in TB140: no outgoing server may be something else than SMTP. */
	srv = add_child(resp_prov, "outgoingServer");
	srv->SetAttribute("type", "smtp");
	add_child(srv, "hostname", t_host_id);
	add_child(srv, "port", "25");
	add_child(srv, "socketType", "none");
	add_child(srv, "authentication", "password-cleartext");
	add_child(srv, "username", "%EMAILADDRESS%");

	srv = add_child(resp_prov, "outgoingServer");
	srv->SetAttribute("type", "smtp");
	add_child(srv, "hostname", t_host_id);
	add_child(srv, "port", "587");
	add_child(srv, "socketType", "STARTTLS");
	add_child(srv, "authentication", "password-cleartext");
	add_child(srv, "username", "%EMAILADDRESS%");

	srv = add_child(resproot, "calendar");
	srv->SetAttribute("type", "caldav");
	add_child(srv, "serverURL", "https://"s + t_host_id + "/dav/");
	add_child(srv, "authentication", "http-basic");
	add_child(srv, "username", "%EMAILADDRESS%");

	srv = add_child(resproot, "addressBook");
	srv->SetAttribute("type", "carddav");
	add_child(srv, "serverURL", "https://"s + t_host_id + "/dav/");
	add_child(srv, "authentication", "http-basic");
	add_child(srv, "username", "%EMAILADDRESS%");

	srv = add_child(resproot, "webMail");
	auto el = add_child(srv, "loginPage");
	el->SetAttribute("url", ("https://"s + t_host_id + "/web/").c_str());
	el = add_child(srv, "loginPageInfo");
	el->SetAttribute("url", ("https://"s + t_host_id + "/web/").c_str());
	add_child(el, "username", "%EMAILADDRESS%");
	el = add_child(srv, "usernameField");
	el->SetAttribute("id", "username");
	el = add_child(srv, "passwordField");
	el->SetAttribute("id", "password");
	el = add_child(srv, "loginButton");
	el->SetAttribute("id", "kc-login");

	int code = 200;
	XMLPrinter printer(nullptr, !pretty_response);
	respdoc.Print(&printer);

	const char* response = printer.CStr();
	if (response_logging > 0)
		mlog(LV_DEBUG, "[oxdisco] response: %s", response);

	writeheader(ctx_id, code, strlen(response));
	return write_response(ctx_id, response, strlen(response));
}

static const char *local_name(const XMLElement *el)
{
	auto n = el->Name();
	auto p = strchr(n, ':');
	return p != nullptr ? p + 1 : n;
}

static XMLElement *soap_child(XMLElement *el, const char *name)
{
	if (el == nullptr)
		return nullptr;
	for (auto c = el->FirstChildElement(); c != nullptr; c = c->NextSiblingElement())
		if (strcmp(local_name(c), name) == 0)
			return c;
	return nullptr;
}

static bool same_org(const char *a, const char *b)
{
	auto da = strchr(a, '@'), db = strchr(b, '@');
	if (da == nullptr || db == nullptr)
		return false;
	unsigned int did_a = 0, did_b = 0, org_a = 0, org_b = 0;
	if (!mysql_adaptor_get_domain_ids(da + 1, &did_a, &org_a) ||
	    !mysql_adaptor_get_domain_ids(db + 1, &did_b, &org_b))
		return false;
	return did_a == did_b || (org_a != 0 && org_a == org_b);
}

void OxdiscoPlugin::soap_user(XMLElement *ur, const char *actor,
    const char *mailbox, const std::vector<std::string> &wanted) const
{
	auto finish = [&](const char *code, const std::string &msg,
	              const std::string &target = {}) {
		add_child(ur, "ErrorCode", code);
		add_child(ur, "ErrorMessage", msg);
		auto rt = add_child(ur, "RedirectTarget");
		if (target.empty())
			rt->SetAttribute("i:nil", "true");
		else
			rt->SetText(target.c_str());
		add_child(ur, "UserSettingErrors");
		add_child(ur, "UserSettings");
	};
	std::string email = znul(mailbox);
	if (email.size() > 0 && email[0] == '/') {
		std::string uname;
		if (cvt_essdn_to_username(email.c_str(), x500_org_name.c_str(),
		    mysql_adaptor_userid_to_name, uname) == ecSuccess)
			email = std::move(uname);
	}
	sql_meta_result mres{};
	unsigned int user_id = 0, domain_id = 0;
	std::string dispname, essdn, serverdn, mdbdn, mailboxid;
	std::pair<std::string, std::string> homesrv_buf;
	if (strchr(email.c_str(), '@') == nullptr ||
	    mysql_adaptor_meta(email.c_str(), WANTPRIV_METAONLY, mres) != 0 ||
	    !same_org(actor, mres.username.c_str()) ||
	    !mysql_adaptor_get_user_ids(mres.username.c_str(), &user_id, &domain_id, nullptr) ||
	    !mysql_adaptor_get_user_displayname(mres.username.c_str(), dispname) ||
	    mysql_adaptor_get_homeserver(mres.username.c_str(), true, homesrv_buf) != 0)
		return finish("InvalidUser", fmt::format("Invalid user: '{}'", znul(mailbox)));
	if (!RedirectUrl.empty()) {
		auto url = RedirectUrl;
		if (url.size() >= 16 &&
		    strcasecmp(&url[url.size()-16], "autodiscover.xml") == 0)
			url.replace(url.size() - 3, 3, "svc");
		return finish("RedirectUrl", "Redirection URL.", url);
	} else if (!RedirectAddr.empty()) {
		return finish("RedirectAddress", "Redirection address.",
		       get_redirect_addr(mres.username.c_str()));
	}
	auto user = mres.username.c_str();
	auto domain = strchr(user, '@') + 1;
	const char *homesrv = homesrv_buf.second.c_str();
	if (*homesrv == '\0')
		homesrv = host_id.c_str();
	auto org = x500_org_name.c_str();
	if (cvt_username_to_essdn(user, org, mysql_adaptor_get_user_ids,
	    mysql_adaptor_get_domain_ids, essdn) != ecSuccess)
		essdn.clear();
	if (cvt_username_to_mailboxid(user, user_id, mailboxid) != ecSuccess)
		mailboxid.clear();
	if (cvt_username_to_serverdn(user, org, user_id, serverdn) != ecSuccess)
		serverdn.clear();
	if (cvt_username_to_mdbdn(user, org, user_id, mdbdn) != ecSuccess)
		mdbdn.clear();
	static constexpr GUID dummyguid = {0xeeeeeeee, 0xeeee, 0xeeee, {0xee, 0xee}, {0xee, 0xee, 0xee, 0xee, 0xee, 0xee}};
	char depl_id[39];
	dummyguid.to_str(depl_id, std::size(depl_id));
	auto ews_url = fmt::format(ews_base_url, homesrv, exchange_asmx);
	/*
	 * The DN settings are in the GAL anyway. Host names are connection
	 * details and follow oxdisco_validate_scndrequest.
	 */
	std::optional<bool> conn_ok;
	auto may_connect = [&]() {
		if (!conn_ok.has_value())
			conn_ok = access_ok(user, actor).first == ok_code;
		return *conn_ok;
	};

	auto value_of = [&](const std::string &n) -> std::optional<std::string> {
		if (n == "UserDisplayName")
			return dispname;
		if (n == "UserDN")
			return essdn;
		if (n == "UserDeploymentId")
			return depl_id;
		if (n == "AutoDiscoverSMTPAddress")
			return mres.username;
		if (n == "InternalMailboxServerDN")
			return serverdn;
		if (n == "MailboxDN")
			return mdbdn;
		if (n == "InternalRpcClientServer")
			return mailboxid.empty() ? std::string() :
			       fmt::format("{}@{}", mailboxid, domain);
		if (n == "EwsSupportedSchemas")
			return "Exchange2007, Exchange2007_SP1, Exchange2010, Exchange2010_SP1, Exchange2010_SP2, Exchange2013, Exchange2013_SP1, Exchange2015";
		if (n == "CasVersion")
			return m_server_version_dotted;
		if (n == "GroupingInformation")
			return x500_org_name;
		if (n == "InternalMailboxServer" ||
		    n == "ExternalMailboxServer" || n == "PublicFolderServer")
			return may_connect() ? homesrv : std::string();
		if (n == "InternalEwsUrl" || n == "ExternalEwsUrl")
			return may_connect() ? ews_url : std::string();
		return std::nullopt;
	};

	add_child(ur, "ErrorCode", "NoError");
	add_child(ur, "ErrorMessage", "No error.");
	add_child(ur, "RedirectTarget")->SetAttribute("i:nil", "true");
	auto errs = add_child(ur, "UserSettingErrors");
	auto sets = add_child(ur, "UserSettings");
	for (const auto &n : wanted) {
		auto v = value_of(n);
		if (v.has_value() && !v->empty()) {
			auto us = add_child(sets, "UserSetting");
			us->SetAttribute("i:type", "StringSetting");
			add_child(us, "Name", n);
			add_child(us, "Value", *v);
			continue;
		}
		auto e = add_child(errs, "UserSettingError");
		if (!v.has_value()) {
			add_child(e, "ErrorCode", "InvalidSetting");
			add_child(e, "ErrorMessage", "Invalid user setting.");
		} else {
			add_child(e, "ErrorCode", "SettingIsNotAvailable");
			add_child(e, "ErrorMessage", "User setting is not available.");
		}
		add_child(e, "SettingName", n);
	}
}

http_status OxdiscoPlugin::soap_send(int ctx_id, const XMLDocument &doc,
    unsigned int code, const char *status) const
{
	XMLPrinter printer(nullptr, !pretty_response);
	doc.Print(&printer);
	if (response_logging > 0)
		mlog(LV_DEBUG, "[oxdisco] response: %s", printer.CStr());
	size_t body_len = printer.CStrSize() - 1;
	auto h = fmt::format("HTTP/1.1 {} {}\r\n"
	         "Content-Type: text/xml; charset=utf-8\r\n"
	         "Content-Length: {}\r\n\r\n", code, status, body_len);
	write_response(ctx_id, h.c_str(), h.size());
	return write_response(ctx_id, printer.CStr(), body_len);
}

/* SOAP 1.1 §4.4, §6.2 */
http_status OxdiscoPlugin::soap_fault(int ctx_id, const char *msg) const
{
	XMLDocument doc;
	doc.InsertEndChild(doc.NewDeclaration());
	auto env = doc.NewElement("s:Envelope");
	doc.InsertEndChild(env);
	env->SetAttribute("xmlns:s", "http://schemas.xmlsoap.org/soap/envelope/");
	auto f = add_child(add_child(env, "s:Body"), "s:Fault");
	add_child(f, "faultcode", "s:Client");
	add_child(f, "faultstring", msg)->SetAttribute("xml:lang", "en-US");
	return soap_send(ctx_id, doc, 500, "Internal Server Error");
}

/**
 * Autodiscover SOAP endpoint of MS-OXWSADISC. Only GetUserSettings.
 */
http_status OxdiscoPlugin::resp_soap(int ctx_id, const char *actor,
    const void *content, uint64_t len) const
{
	XMLDocument doc;
	if (doc.Parse(static_cast<const char *>(content), len) != XML_SUCCESS)
		return soap_fault(ctx_id, "The request is not well-formed XML.");
	if (request_logging > 0)
		mlog(LV_DEBUG, "[oxdisco] incoming: %.*s",
			static_cast<int>(len), static_cast<const char *>(content));
	auto root = doc.RootElement();
	if (root == nullptr || strcmp(local_name(root), "Envelope") != 0)
		return soap_fault(ctx_id, "The request is not a SOAP envelope.");
	auto rq = soap_child(soap_child(soap_child(root, "Body"),
	          "GetUserSettingsRequestMessage"), "Request");
	if (rq == nullptr)
		return soap_fault(ctx_id, "The operation is not supported.");
	std::vector<std::string> wanted;
	for (auto c = soap_child(soap_child(rq, "RequestedSettings"), "Setting");
	     c != nullptr; c = c->NextSiblingElement())
		if (strcmp(local_name(c), "Setting") == 0 && c->GetText() != nullptr &&
		    wanted.size() <= soap_max_entries)
			wanted.emplace_back(c->GetText());
	std::vector<const char *> users;
	for (auto u = soap_child(soap_child(rq, "Users"), "User");
	     u != nullptr; u = u->NextSiblingElement()) {
		if (strcmp(local_name(u), "User") != 0)
			continue;
		if (users.size() >= soap_max_entries) {
			users.clear();
			break;
		}
		auto mbox = soap_child(u, "Mailbox");
		users.emplace_back(mbox != nullptr ? mbox->GetText() : nullptr);
	}

	XMLDocument rdoc;
	rdoc.InsertEndChild(rdoc.NewDeclaration());
	auto env = rdoc.NewElement("s:Envelope");
	rdoc.InsertEndChild(env);
	env->SetAttribute("xmlns:s", "http://schemas.xmlsoap.org/soap/envelope/");
	env->SetAttribute("xmlns:a", "http://www.w3.org/2005/08/addressing");
	auto hdr = add_child(env, "s:Header");
	auto act = add_child(hdr, "a:Action",
	           "http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetUserSettingsResponse");
	act->SetAttribute("s:mustUnderstand", "1");
	auto svi = add_child(hdr, "h:ServerVersionInfo");
	svi->SetAttribute("xmlns:h", "http://schemas.microsoft.com/exchange/2010/Autodiscover");
	svi->SetAttribute("xmlns:i", "http://www.w3.org/2001/XMLSchema-instance");
	unsigned int ver[4]{};
	sscanf(m_server_version_dotted.c_str(), "%u.%u.%u.%u",
		&ver[0], &ver[1], &ver[2], &ver[3]);
	add_child(svi, "h:MajorVersion", std::to_string(ver[0]));
	add_child(svi, "h:MinorVersion", std::to_string(ver[1]));
	add_child(svi, "h:MajorBuildNumber", std::to_string(ver[2]));
	add_child(svi, "h:MinorBuildNumber", std::to_string(ver[3]));
	add_child(svi, "h:Version", "Exchange2015");
	auto rmsg = add_child(add_child(env, "s:Body"), "GetUserSettingsResponseMessage");
	rmsg->SetAttribute("xmlns", "http://schemas.microsoft.com/exchange/2010/Autodiscover");
	auto rsp = add_child(rmsg, "Response");
	rsp->SetAttribute("xmlns:i", "http://www.w3.org/2001/XMLSchema-instance");
	if (users.empty() || wanted.size() > soap_max_entries) {
		add_child(rsp, "ErrorCode", "InvalidRequest");
		add_child(rsp, "ErrorMessage", fmt::format("The request must name 1 to {} users and at most {} settings.", soap_max_entries, soap_max_entries));
		add_child(rsp, "UserResponses");
		return soap_send(ctx_id, rdoc, 200, "OK");
	}
	add_child(rsp, "ErrorCode", "NoError");
	add_child(rsp, "ErrorMessage");
	auto urs = add_child(rsp, "UserResponses");
	for (auto u : users)
		soap_user(add_child(urs, "UserResponse"), actor, u, wanted);
	return soap_send(ctx_id, rdoc, 200, "OK");
}

/**
 * RFC 6764 §5
 */
http_status OxdiscoPlugin::resp_dav(int ctx_id) const
{
	auto r = fmt::format("HTTP/1.1 307 Redirect\r\n"
			"Content-Length: 0\r\n"
			"Location: /dav/\r\n\r\n");
	return write_response(ctx_id, r.c_str(), r.size());
}

std::string OxdiscoPlugin::get_redirect_addr(const char *email) const
{
	std::string s_email = email;
	std::string username = s_email.substr(0, s_email.find('@'));
	std::string redirect_addr = username + "@" + RedirectAddr;
	return redirect_addr;
}

OxdiscoPlugin::_exmdb::_exmdb()
{
#define EXMIDL(n, p) do { \
	query_service2("exmdb_client_" #n, n); \
	if ((n) == nullptr) \
		throw std::runtime_error("oxdisco: failed to get the \"exmdb_client_"# n"\" service\n"); \
} while (false);
#define EXMIDU(n, p) EXMIDL(n, p)
#define IDLOUT
#include <gromox/exmdb_idef.hpp>
#undef EXMIDL
#undef EXMIDU
#undef IDLOUT
}

///////////////////////////////////////////////////////////////////////////////
//Plugin management

static std::unique_ptr<OxdiscoPlugin> g_oxdisco_plugin;

/**
 * @brief      Initialize plugin
 *
 * @param      apidata  HPM API data
 *
 * @return     TRUE if initialization was successful, false otherwise
 */
static BOOL oxdisco_init(const struct dlfuncs &apidata)
{
	LINK_HPM_API(apidata)
	if (service_run_library({"libgxs_mysql_adaptor.so", SVC_mysql_adaptor}) != PLUGIN_LOAD_OK)
		return false;
	HPM_INTERFACE ifc{};
	ifc.preproc = &OxdiscoPlugin::preproc;
	ifc.proc    = [](int ctx, const void *cont, uint64_t len) STATIC_IN_CXX23 { return g_oxdisco_plugin->proc(ctx, cont, len); };
	ifc.retr    = [](int ctx) STATIC_IN_CXX23 { return HPM_RETRIEVE_DONE; };
	ifc.term    = [](int ctx) STATIC_IN_CXX23 {};
	if (!register_interface(&ifc))
		return false;
	try {
		g_oxdisco_plugin.reset(new OxdiscoPlugin());
	} catch (const std::exception &e) {
		mlog(LV_DEBUG, "[oxdisco] failed to initialize plugin: %s", e.what());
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
bool HPM_oxdisco(enum plugin_op reason, const struct dlfuncs &data)
{
	if (reason == PLUGIN_INIT)
		return oxdisco_init(data);
	else if(reason == PLUGIN_FREE)
		g_oxdisco_plugin.reset();
	return TRUE;
}
