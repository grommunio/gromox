// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <set>
#include <utility>
#include <fmt/format.h>
#include <libHX/ctype_helper.h>
#include <libHX/io.h>
#include <libHX/string.h>
#include <gromox/algorithm.hpp>
#include <gromox/defs.h>
#include <gromox/fileio.h>
#include <gromox/hpm_common.h>
#include <gromox/json.hpp>
#include <gromox/util.hpp>
#include "oidc_bridge.hpp"
#include "oidc_provision.hpp"

namespace gromox::oidc_bridge {
namespace {
constexpr size_t max_response = 1048576;
const std::set<std::string> identity_scopes = {"openid", "profile", "email", "offline_access"};
const std::set<std::string> authorize_fields = {
	"client_id", "scope", "resource", "response_type", "redirect_uri", "state",
	"nonce", "code_challenge", "code_challenge_method", "login_hint", "prompt",
	"response_mode", "max_age", "ui_locales",
};
const std::set<std::string> token_fields = {
	"client_id", "scope", "resource", "grant_type", "code", "redirect_uri",
	"code_verifier", "refresh_token",
};
const std::set<std::string> config_keys = {
	"allow_native_broker_code", "allow_unbound_broker_tokens", "authority",
	"ca_file", "clients", "diagnostic", "keycloak_issuer", "keycloak_scopes",
	"public_hosts", "redirect_uris", "resources", "thunderbird_client_id",
	"thunderbird_hosts", "thunderbird_scope",
};
const std::set<std::string> client_keys = {
	"client_id", "keycloak_scopes", "redirect_uris", "require_pkce", "resource_permissions",
};
const std::vector<std::string> default_permissions = {"user_impersonation", ".default"};
const std::vector<std::string> allowed_permissions = {"user_impersonation", ".default", "EAS.AccessAsUser.All"};
/* Keycloak discovery is retried on demand, but not more often than this. */
#ifdef OIDC_BRIDGE_TEST
std::chrono::seconds discovery_retry{10};
#else
constexpr auto discovery_retry = std::chrono::seconds(10);
#endif

/* Configuration and string helpers. */

const std::string &get(const parameters &p, const char *k)
{
	static const std::string empty;
	auto i = p.find(k);
	return i == p.end() ? empty : i->second;
}

std::string trim_slashes(std::string s)
{
	while (!s.empty() && s.back() == '/')
		s.pop_back();
	return s;
}

std::string join(const std::vector<std::string> &v)
{
	std::string out;
	for (const auto &s : v) {
		if (!out.empty())
			out += ' ';
		out += s;
	}
	return out;
}

std::vector<std::string> string_list(const Json::Value &cfg, const char *key, bool optional = false)
{
	const auto &v = cfg[key];
	if (optional && v.isNull())
		return {};
	if (!v.isArray() || v.empty())
		throw std::invalid_argument(fmt::format("{}: expected nonempty string array", key));
	std::vector<std::string> out;
	for (const auto &item : v) {
		if (!item.isString() || item.asString().empty())
			throw std::invalid_argument(fmt::format("{}: expected nonempty string array", key));
		out.push_back(item.asString());
	}
	return out;
}

bool boolean(const Json::Value &cfg, const char *key)
{
	if (!cfg.isMember(key))
		return false;
	if (!cfg[key].isBool())
		throw std::invalid_argument(fmt::format("{}: expected boolean", key));
	return cfg[key].asBool();
}

void known_keys(const Json::Value &cfg, const std::set<std::string> &keys, const char *what)
{
	for (const auto &name : cfg.getMemberNames())
		if (keys.count(name) == 0)
			throw std::invalid_argument(fmt::format("{}: unknown key \"{}\"", what, name));
}

bool scope_char(unsigned char c)
{
	return c >= 0x21 && c <= 0x7e && c != '"' && c != '\\';
}

bool scope_char_or_space(unsigned char c)
{
	return c == ' ' || scope_char(c);
}

void custom_scopes(const std::vector<std::string> &scopes)
{
	for (const auto &scope : scopes)
		if (identity_scopes.count(scope) || !std::all_of(scope.begin(), scope.end(), scope_char))
			throw std::invalid_argument("Expected custom Keycloak scope");
}

/*
 * AD FS publishes its OAuth endpoints under /adfs/oauth2/ and, for clients
 * that select resources through scopes such as iOS Mail, under
 * /adfs/oauth2/v2.0/. Both forms share one implementation.
 */
std::string_view endpoint_name(std::string_view path)
{
	if (path == "/adfs/oauth2/authorize" || path == "/adfs/oauth2/v2.0/authorize")
		return "authorize";
	if (path == "/adfs/oauth2/token" || path == "/adfs/oauth2/v2.0/token")
		return "token";
	/* iOS Mail reads the token endpoint from this Entra ID style document. */
	if (path == "/adfs/.well-known/openid-configuration" ||
	    path == "/common/v2.0/.well-known/openid-configuration")
		return "discovery";
	if (oidc_provision_path(path))
		return "provision";
	return "unknown";
}

/* Windows broker UI hints: short tokens that never influence identity or grants. */
bool ui_hint(const std::string &value)
{
	if (value.empty() || value.size() > 32)
		return false;
	for (unsigned char c : value)
		if (!HX_isalnum(c) && c != '_' && c != '-' && c != '.')
			return false;
	return true;
}

std::string url_host(const std::string &url)
{
	if (!oidc_https_url(url, true))
		throw std::invalid_argument("Expected literal HTTPS URL without query or fragment");
	const auto end = url.find('/', 8);
	auto host = url.substr(8, end == url.npos ? end : end - 8);
	HX_strlower(host.data());
	if (host.ends_with(":443"))
		host.resize(host.size() - 4);
	return host;
}

bool pkce_char(unsigned char c, bool verifier)
{
	return HX_isalnum(c) || c == '_' || c == '-' || (verifier && (c == '.' || c == '~'));
}

bool pkce(const std::string &value, bool verifier)
{
	if (verifier ? (value.size() < 43 || value.size() > 128) : value.size() != 43)
		return false;
	for (unsigned char c : value)
		if (!pkce_char(c, verifier))
			return false;
	return true;
}

bool version(const std::string &s)
{
	size_t part = 0, digits = 0;
	for (auto c : s) {
		if (c == '.') {
			if (digits == 0 || ++part > 3)
				return false;
			digits = 0;
		} else if (!HX_isdigit(c) || ++digits > (part ? 5U : 3U)) {
			return false;
		}
	}
	return part >= 1 && digits != 0;
}

int hex(unsigned char c)
{
	if (!HX_isxdigit(c))
		return -1;
	return HX_isdigit(c) ? c - '0' : HX_tolower(c) - 'a' + 10;
}

/* URL-encoded forms and UTF-8 validation. */

std::string decode(std::string_view s)
{
	std::string result;
	for (size_t i = 0; i < s.size(); ++i) {
		unsigned char c = s[i];
		if (c == '%') {
			if (i + 2 >= s.size() || hex(s[i+1]) < 0 || hex(s[i+2]) < 0)
				throw oauth_error("invalid_request", "Malformed or duplicate parameters");
			c = hex(s[i+1]) * 16 + hex(s[i+2]);
			i += 2;
		} else if (c == '+') {
			c = ' ';
		}
		if (c < 32)
			throw oauth_error("invalid_request", "Malformed or duplicate parameters");
		result += c;
	}
	for (size_t i = 0; i < result.size(); ) {
		unsigned char first = result[i++];
		if (first < 128)
			continue;
		unsigned int count, cp, minimum;
		if (first >= 0xc2 && first <= 0xdf) {
			count = 1;
			cp = first & 31;
			minimum = 0x80;
		} else if (first >= 0xe0 && first <= 0xef) {
			count = 2;
			cp = first & 15;
			minimum = 0x800;
		} else if (first >= 0xf0 && first <= 0xf4) {
			count = 3;
			cp = first & 7;
			minimum = 0x10000;
		} else {
			throw oauth_error("invalid_request", "Malformed or duplicate parameters");
		}
		if (i + count > result.size())
			throw oauth_error("invalid_request", "Malformed or duplicate parameters");
		while (count--) {
			unsigned char c = result[i++];
			if ((c & 0xc0) != 0x80)
				throw oauth_error("invalid_request", "Malformed or duplicate parameters");
			cp = (cp << 6) | (c & 63);
		}
		if (cp < minimum || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
			throw oauth_error("invalid_request", "Malformed or duplicate parameters");
	}
	return result;
}

std::string encode(std::string_view s)
{
	static constexpr char digits[] = "0123456789ABCDEF";
	std::string result;
	for (unsigned char c : s) {
		if (HX_isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~')
			result += c;
		else if (c == ' ')
			result += '+';
		else {
			result += '%';
			result += digits[c >> 4];
			result += digits[c & 15];
		}
	}
	return result;
}

Json::Value array(std::initializer_list<const char *> values)
{
	Json::Value a(Json::arrayValue);
	for (auto v : values)
		a.append(v);
	return a;
}
}

parameters parse_form(std::string_view data)
{
	if (data.size() > oidc_bridge_max_request)
		throw oauth_error("invalid_request", "Request is too large");
	parameters out;
	while (!data.empty()) {
		auto end = data.find('&');
		auto part = data.substr(0, end);
		auto equals = part.find('=');
		if (equals == part.npos)
			throw oauth_error("invalid_request", "Malformed or duplicate parameters");
		auto key = decode(part.substr(0, equals));
		auto val = decode(part.substr(equals + 1));
		if (key.empty() || out.size() >= 64 || !out.emplace(std::move(key), std::move(val)).second)
			throw oauth_error("invalid_request", "Malformed or duplicate parameters");
		if (end == data.npos)
			break;
		data.remove_prefix(end + 1);
		if (data.empty())
			throw oauth_error("invalid_request", "Malformed or duplicate parameters");
	}
	return out;
}

std::string encode_form(const parameters &params)
{
	std::string out;
	for (const auto &[key, val] : params) {
		if (!out.empty())
			out += '&';
		out += encode(key) + "=" + encode(val);
	}
	return out;
}

/* JSON documents and optional broker capability claims. */

Json::Value parse_json(std::string_view text)
{
	if (text.size() > max_response)
		throw std::invalid_argument("JSON response is too large");
	Json::Value out;
	if (!oidc_parse_object(text, out))
		throw std::invalid_argument("Expected JSON object");
	return out;
}

bool cp1_claims(const std::string &value)
{
	if (value.size() > 4096)
		return false;
	try {
		auto claims = parse_json(value);
		Json::Value expected;
		expected["access_token"]["xms_cc"]["values"] = array({"CP1"});
		for (auto capability : {"CP1", "cp1", "Cp1", "cP1"}) {
			expected["access_token"]["xms_cc"]["values"][0] = capability;
			if (claims == expected)
				return true;
		}
	} catch (const std::exception &) {}
	return false;
}

/* Configuration and trusted issuer discovery. */

bridge::bridge(const Json::Value &config, transport fetcher) :
	m_authority(config.get("authority", "auto").asString()),
	m_issuer(config["keycloak_issuer"].asString()),
	m_ca_file(config.get("ca_file", "").asString()),
	m_public_hosts(string_list(config, "public_hosts")),
	m_resources(string_list(config, "resources", true)),
	m_redirects(string_list(config, "redirect_uris")),
	m_scopes(string_list(config, "keycloak_scopes")),
	m_native(boolean(config, "allow_native_broker_code")),
	m_unbound(boolean(config, "allow_unbound_broker_tokens")),
	m_diagnostic(boolean(config, "diagnostic")), m_transport(std::move(fetcher))
{
	known_keys(config, config_keys, "oidc_bridge.json");
	url_host(m_issuer);
	for (const auto &host : m_public_hosts)
		if (!oidc_host_pattern_valid(host))
			throw std::invalid_argument("Invalid public host allowlist entry");
	if (m_authority != "auto") {
		m_authority = trim_slashes(m_authority);
		url_host(m_authority);
		const auto path = m_authority.find('/', 8);
		if (path == m_authority.npos || m_authority.substr(path) != "/adfs")
			throw std::invalid_argument("Authority must end in /adfs");
	}
	if (m_unbound && !m_native)
		throw std::invalid_argument("Unbound broker tokens require native broker code support");
	std::set<std::string> resources;
	for (const auto &r : m_resources) {
		url_host(r);
		if (!resources.emplace(trim_slashes(r)).second)
			throw std::invalid_argument("Duplicate resource or trailing slash variant");
	}
	custom_scopes(m_scopes);
	m_clients.emplace(outlook_client, client_profile{m_redirects, m_scopes, default_permissions, true});
	if (config.isMember("clients")) {
		if (!config["clients"].isArray())
			throw std::invalid_argument("Expected client profile array");
		for (const auto &entry : config["clients"]) {
			if (!entry.isObject() || !entry["client_id"].isString() || entry["client_id"].asString().empty())
				throw std::invalid_argument("clients: expected explicit client identifier");
			known_keys(entry, client_keys, "clients");
			client_profile profile{string_list(entry, "redirect_uris"), string_list(entry, "keycloak_scopes"),
			                      default_permissions, true};
			custom_scopes(profile.scopes);
			if (entry.isMember("resource_permissions"))
				profile.permissions = string_list(entry, "resource_permissions");
			for (const auto &permission : profile.permissions)
				if (!ct_contains(allowed_permissions, permission))
					throw std::invalid_argument("Unsupported resource permission");
			if (entry.isMember("require_pkce"))
				profile.require_pkce = boolean(entry, "require_pkce");
			if (!m_clients.emplace(entry["client_id"].asString(), std::move(profile)).second)
				throw std::invalid_argument("Duplicate client profile");
		}
	}
	if (config.isMember("thunderbird_client_id"))
		m_thunderbird_client = config["thunderbird_client_id"].asString();
	if (config.isMember("thunderbird_scope"))
		m_thunderbird_scope = config["thunderbird_scope"].asString();
	m_thunderbird_hosts = string_list(config, "thunderbird_hosts", true);
	std::vector<std::string> dns_patterns;
	for (const auto &pattern : m_public_hosts)
		dns_patterns.emplace_back(pattern.substr(0, pattern.find(':')));
	for (const auto &host : m_thunderbird_hosts) {
		auto canonical = oidc_canonical_host(host);
		if (canonical.empty() || canonical.find(':') != canonical.npos ||
		    oidc_public_host(canonical, dns_patterns).empty())
			throw std::invalid_argument("thunderbird_hosts: expected an allowed DNS name without port");
	}
}

std::pair<unsigned int, Json::Value> bridge::fetch(const std::string &url, const std::string *data) const
{
	oidc_http_response out;
	bool ok = m_transport ? m_transport(url, data, out) :
	          data != nullptr ? oidc_https_post_form(url, m_ca_file, *data, out) :
	          oidc_https_get_response(url, m_ca_file, out);
	if (!ok || out.status < 100 || out.status > 599)
		throw std::runtime_error("Keycloak transport failed");
	return {static_cast<unsigned int>(out.status), parse_json(out.body)};
}

std::shared_ptr<const Json::Value> bridge::fetch_metadata() const
{
	auto [status, metadata] = fetch(trim_slashes(m_issuer) + "/.well-known/openid-configuration");
	if (status != 200 || metadata["issuer"] != m_issuer)
		throw std::invalid_argument("Keycloak discovery issuer mismatch");
	for (auto key : {"authorization_endpoint", "token_endpoint", "jwks_uri"})
		if (!metadata[key].isString() || url_host(metadata[key].asString()) != url_host(m_issuer))
			throw std::invalid_argument("Keycloak endpoint origin mismatch");
	const auto methods = string_list(metadata, "code_challenge_methods_supported");
	if (!ct_contains(methods, "S256"))
		throw std::invalid_argument("Keycloak must advertise S256 PKCE");
	string_list(metadata, "id_token_signing_alg_values_supported");
	return std::make_shared<const Json::Value>(std::move(metadata));
}

void bridge::discover()
{
	auto md = fetch_metadata();
	std::lock_guard lk(m_discovery_mtx);
	m_metadata = std::move(md);
}

/*
 * Keycloak metadata, discovered on first use. One request at a time performs
 * the fetch without holding the lock. Concurrent requests, and requests within
 * discovery_retry after a failure, get an immediate "unavailable". An
 * unreachable issuer at startup therefore only delays the bridge instead of
 * taking the daemon down.
 */
std::shared_ptr<const Json::Value> bridge::metadata() const
{
	{
		std::lock_guard lk(m_discovery_mtx);
		if (m_metadata != nullptr)
			return m_metadata;
		if (m_discovery_active || (m_discovery_attempt != time_point{} &&
		    tp_now() - m_discovery_attempt < discovery_retry))
			throw unavailable_error("Keycloak discovery pending");
		m_discovery_active = true;
	}
	std::shared_ptr<const Json::Value> md;
	std::string error;
	try {
		md = fetch_metadata();
	} catch (const std::exception &e) {
		error = e.what();
	}
	std::lock_guard lk(m_discovery_mtx);
	m_discovery_active = false;
	m_discovery_attempt = tp_now();
	if (md == nullptr) {
		mlog(LV_ERR, "oidc_bridge: Keycloak discovery failed: %s", error.c_str());
		throw unavailable_error("Keycloak discovery failed");
	}
	m_metadata = md;
	return md;
}

std::string bridge::authority(std::string_view host) const
{
	auto canonical = oidc_public_host(host, m_public_hosts);
	if (canonical.empty())
		throw oauth_error("invalid_request", "Host is not allowed");
	return m_authority == "auto" ? "https://" + canonical + "/adfs" : m_authority;
}

Json::Value bridge::discovery_document(std::string_view host, bool v2) const
{
	const auto a = authority(host) + (v2 ? "/oauth2/v2.0" : "/oauth2");
	const auto md = metadata();
	Json::Value out;
	out["issuer"] = m_issuer;
	out["access_token_issuer"] = m_issuer;
	out["authorization_endpoint"] = a + "/authorize";
	out["token_endpoint"] = a + "/token";
	out["jwks_uri"] = (*md)["jwks_uri"];
	out["response_types_supported"] = array({"code"});
	out["response_modes_supported"] = m_native || m_clients.size() > 1 ? array({"query", "form_post"}) : array({"query"});
	out["grant_types_supported"] = array({"authorization_code", "refresh_token"});
	out["subject_types_supported"] = md->get("subject_types_supported", array({"public"}));
	out["id_token_signing_alg_values_supported"] = (*md)["id_token_signing_alg_values_supported"];
	out["token_endpoint_auth_methods_supported"] = array({"none"});
	out["code_challenge_methods_supported"] = array({"S256"});
	return out;
}

/* Client, resource and scope policy. */

bool bridge::resource_allowed(const std::string &resource) const
{
	if (!m_resources.empty())
		return ct_contains(m_resources, resource);
	try {
		auto host = url_host(resource);
		auto canonical = oidc_public_host(host, m_public_hosts);
		return !canonical.empty() && (resource == "https://" + canonical + "/" || resource == "https://" + canonical);
	} catch (const std::invalid_argument &) {
		return false;
	}
}

const bridge::client_profile &bridge::client(const parameters &params) const
{
	auto found = m_clients.find(get(params, "client_id"));
	if (found == m_clients.end())
		throw oauth_error("unauthorized_client", "Client is not allowed");
	return found->second;
}

std::string bridge::scopes(const parameters &params, bool require_resource) const
{
	const auto &profile = client(params);
	const auto requested = gx_split_ws(get(params, "scope"));
	if (params.count("scope") && requested.empty())
		throw oauth_error("invalid_scope", "Explicit empty scope is not supported");
	const auto &resource = get(params, "resource");
	if (params.count("resource") && !resource_allowed(resource))
		throw oauth_error("invalid_resource", "Resource is not allowed");
	std::set<std::string> found;
	std::vector<std::string> translated;
	bool bare_permission = false;
	if (!resource.empty())
		found.insert(trim_slashes(resource));
	for (const auto &scope : requested) {
		if (identity_scopes.count(scope)) {
			if (!ct_contains(translated, scope))
				translated.push_back(scope);
			continue;
		}
		bool matched = false;
		/*
		 * Office WAM with an AD FS authority selects the resource by a
		 * qualified identity scope: https://mail.example.com//openid
		 */
		auto qualifiers = profile.permissions;
		if (m_native && get(params, "client_id") == outlook_client)
			qualifiers.emplace_back("openid");
		for (const auto &permission : qualifiers) {
			if (!resource.empty() && scope == permission) {
				found.insert(trim_slashes(resource));
				matched = true;
			} else if (get(params, "client_id") != outlook_client && scope == permission) {
				bare_permission = matched = true;
			}
			for (auto separator : {"/", "//"}) {
				const auto suffix = std::string(separator) + permission;
				if (scope.size() <= suffix.size() || !scope.ends_with(suffix))
					continue;
				const auto base = scope.substr(0, scope.size() - suffix.size());
				if (base.back() == '/')
					continue;
				if (resource_allowed(base) || resource_allowed(base + "/")) {
					found.insert(base);
					matched = true;
				}
			}
		}
		if (!matched)
			throw oauth_error("invalid_scope", "Scope is not allowed");
	}
	if (found.size() > 1)
		throw oauth_error("invalid_scope", "Request must select a single resource");
	if (require_resource && found.empty() && !bare_permission)
		throw oauth_error("invalid_scope", "Authorization must select a resource");
	if (!found.empty() || bare_permission)
		for (const auto &s : profile.scopes)
			if (!ct_contains(translated, s))
				translated.push_back(s);
	return join(translated);
}

bool bridge::qualified_openid(const parameters &p) const
{
	for (const auto &scope : gx_split_ws(get(p, "scope")))
		for (auto suffix : {"//openid", "/openid"}) {
			if (scope.size() <= strlen(suffix) || !scope.ends_with(suffix))
				continue;
			const auto base = scope.substr(0, scope.size() - strlen(suffix));
			if (base.back() != '/' && (resource_allowed(base) || resource_allowed(base + "/")))
				return true;
		}
	return false;
}

bool bridge::native_refresh_inherits_resource(const parameters &p) const
{
	return m_native && get(p, "client_id") == outlook_client && get(p, "grant_type") == "refresh_token" &&
	       get(p, "redirect_uri") == broker_redirect && ct_contains(m_redirects, broker_redirect) &&
	       get(p, "scope") == "openid" && !p.count("resource");
}

parameters bridge::translate(const parameters &p, bool authorize) const
{
	const auto &profile = client(p);
	const bool outlook = get(p, "client_id") == outlook_client;
	const auto &allowed = authorize ? authorize_fields : token_fields;
	const bool native_authorize = outlook && authorize && m_native &&
		get(p, "response_type") == "code" && get(p, "response_mode") == "form_post";
	const bool native_token = outlook && !authorize && m_native &&
		(get(p, "grant_type") == "refresh_token" || get(p, "redirect_uri") == broker_redirect);
	const bool mobile_without_scope = !outlook && authorize && !profile.require_pkce && !p.count("scope");
	const bool compatibility = native_authorize || native_token;

	for (const auto &[key, val] : p) {
		if (key == "tbidv2" && m_unbound && native_token) {
			const bool code = get(p, "grant_type") == "authorization_code" && get(p, "redirect_uri") == broker_redirect;
			const bool refresh = get(p, "grant_type") == "refresh_token" &&
				(!p.count("redirect_uri") || get(p, "redirect_uri") == broker_redirect);
			if (!(code || refresh) || val.empty() || val.size() > 4096 ||
			    !std::all_of(val.begin(), val.end(), [](unsigned char c) { return c >= 32 && c <= 126; }))
				throw oauth_error("invalid_request", "Unsupported token-binding parameter");
			continue;
		}
		if (key == "claims") {
			/* Client capability claim of the Outlook broker and of iOS Mail; consumed here. */
			if (!cp1_claims(val)) {
				if (m_diagnostic)
					mlog(LV_INFO, "oidc_bridge: unsupported claims request \"%s\"",
					     val.size() <= 256 && std::all_of(val.begin(), val.end(), [](unsigned char c) { return c >= 32 && c < 127; }) ? val.c_str() : "(unprintable)");
				throw oauth_error("invalid_request", "Unsupported claims request");
			}
			continue;
		}
		if (compatibility && (key == "windows_api_version" || key == "win_ver")) {
			if (!version(val))
				throw oauth_error("invalid_request", "Unsupported Windows version");
			continue;
		}
		if (compatibility && (key == "msafed" || key == "inline_device_modification" ||
		    key == "instance_aware" || key == "add_account" ||
		    /* Office WAM: compatibility level and market */
		    key == "wam_compat" || key == "mkt")) {
			if (!ui_hint(val)) {
				if (m_diagnostic)
					mlog(LV_INFO, "oidc_bridge: unsupported value for Windows parameter \"%s\"", key.c_str());
				throw oauth_error("invalid_request", "Unsupported Windows parameter");
			}
			continue;
		}
		if (authorize && key == "display") {
			/* OpenID Connect display hint; iOS Mail sends "ios". Keycloak has one layout. */
			if (!ui_hint(val))
				throw oauth_error("invalid_request", "Unsupported display parameter");
			continue;
		}
		if (!allowed.count(key) && key != "client-request-id" && key != "client_info" && !key.starts_with("x-client-")) {
			/* Parameter names are not secrets, but keep the log line bounded and printable. */
			if (m_diagnostic)
				mlog(LV_INFO, "oidc_bridge: unsupported %s parameter \"%s\"", authorize ? "authorize" : "token",
				     key.size() <= 64 && std::all_of(key.begin(), key.end(), [](unsigned char c) { return c > 32 && c < 127; }) ? key.c_str() : "(unprintable)");
			throw oauth_error("invalid_request", "Unsupported parameter");
		}
	}

	parameters out;
	for (const auto &[key, val] : p)
		if (allowed.count(key) && key != "resource")
			out[key] = val;
	const auto translated_scope = scopes(p, authorize);
	if (!authorize && native_refresh_inherits_resource(p))
		out.erase("scope");
	else if (p.count("scope"))
		out["scope"] = translated_scope;
	else if (native_authorize || mobile_without_scope)
		out["scope"] = "openid profile email " + join(profile.scopes);
	if ((authorize || get(p, "grant_type") == "authorization_code") &&
	    !ct_contains(profile.redirects, get(p, "redirect_uri")))
		throw oauth_error("invalid_request", "Redirect URI is not allowed");

	if (authorize) {
		if (!outlook && get(p, "state").empty())
			throw oauth_error("invalid_request", "Client authorization requires state");
		if (native_authorize) {
			/*
			 * Classic shape: resource and nonce.
			 * AD FS shape: wam_compat and a qualified openid scope.
			 */
			const bool classic = resource_allowed(get(p, "resource")) &&
			                     !get(p, "nonce").empty();
			const bool wam_adfs = !p.count("resource") &&
			                      p.count("wam_compat") && qualified_openid(p);
			if (get(p, "redirect_uri") != broker_redirect || !(classic || wam_adfs))
				throw oauth_error("invalid_request", "Native broker code requires broker redirect and either resource with nonce or a qualified openid scope");
		} else if (get(p, "response_type") != "code") {
			throw oauth_error("unsupported_response_type", "Only authorization code is supported");
		}
		if (!native_authorize && p.count("response_mode") && get(p, "response_mode") != "query" &&
		    (outlook || get(p, "response_mode") != "form_post"))
			throw oauth_error("invalid_request", "Only query response mode is supported");
		const bool omitted = !p.count("code_challenge") && !p.count("code_challenge_method");
		const bool optional_pkce = native_authorize || (!outlook && !profile.require_pkce);
		if (!(optional_pkce && omitted) &&
		    (get(p, "code_challenge_method") != "S256" || !pkce(get(p, "code_challenge"), false)))
			throw oauth_error("invalid_request", "S256 PKCE is required");
		if (!outlook && optional_pkce && omitted && get(p, "nonce").empty())
			throw oauth_error("invalid_request", "Unchallenged authorization requires nonce");
		if (!ct_contains(gx_split_ws(get(p, "scope")), "openid") &&
		    !(native_authorize && !p.count("scope")) && !mobile_without_scope)
			throw oauth_error("invalid_scope", "openid is required");
	} else if (get(p, "grant_type") == "authorization_code") {
		const bool omitted = (native_token || (!outlook && !profile.require_pkce)) && !p.count("code_verifier");
		if (get(p, "code").empty() || (!omitted && !pkce(get(p, "code_verifier"), true)))
			throw oauth_error("invalid_request", "Code and PKCE verifier are required");
	} else if (get(p, "grant_type") == "refresh_token") {
		if (get(p, "refresh_token").empty())
			throw oauth_error("invalid_request", "Refresh token is required");
	} else {
		throw oauth_error("unsupported_grant_type", "Grant type is not supported");
	}
	return out;
}

/* Authorization forwarding and granted-scope validation. */

std::string bridge::authorization_url(const parameters &p) const
{
	/* Validate the request before any discovery attempt. */
	auto query = encode_form(translate(p, true));
	return (*metadata())["authorization_endpoint"].asString() + "?" + query;
}

std::pair<unsigned int, Json::Value> bridge::token(const parameters &p) const
{
	const auto &profile = client(p);
	const auto translated = translate(p);
	const auto body = encode_form(translated);
	auto [status, payload] = fetch((*metadata())["token_endpoint"].asString(), &body);
	if (status == 200) {
		if (p.count("tbidv2")) {
			if (!payload["token_type"].isString())
				throw std::runtime_error("Expected ordinary bearer token response");
			auto type = payload["token_type"].asString();
			HX_strlower(type.data());
			if (type != "bearer")
				throw std::runtime_error("Expected ordinary bearer token response");
		}
		if (!payload["scope"].isString())
			throw std::runtime_error("Keycloak omitted granted scopes");
		const auto granted = gx_split_ws(payload["scope"].asString());
		auto required = gx_split_ws(get(translated, "scope"));
		required.insert(required.end(), profile.scopes.begin(), profile.scopes.end());
		if (native_refresh_inherits_resource(p))
			required.push_back("openid");
		for (const auto &s : required)
			if (!ct_contains(granted, s))
				throw oauth_error("invalid_scope", "Keycloak did not grant requested scopes");
		if (p.count("scope"))
			payload["scope"] = get(p, "scope");
		else
			payload.removeMember("scope");
	}
	return {status, std::move(payload)};
}

/* HTTP endpoint dispatch and public response headers. */

response bridge::handle(std::string_view method, std::string_view target,
    std::string_view host, const parameters &headers, std::string_view body) const
{
	response out;
	out.headers = {{"Cache-Control", "no-store"}, {"Pragma", "no-cache"},
	               {"X-Content-Type-Options", "nosniff"}};
	auto question = target.find('?');
	auto path = target.substr(0, question);
	const auto query = question == target.npos ? std::string_view{} : target.substr(question + 1);
	try {
		const auto a = authority(host);
		parameters lower;
		for (const auto &[key, value] : headers) {
			auto name = key;
			HX_strlower(name.data());
			if (!lower.emplace(std::move(name), value).second)
				throw oauth_error("invalid_request", "Duplicate headers are not supported");
		}
		if (lower.count("x-ms-refreshtokencredential") || lower.count("x-ms-devicecredential"))
			throw oauth_error("invalid_request", "Signed broker credentials are not supported");
		if (body.size() > oidc_bridge_max_request || lower.count("transfer-encoding"))
			throw oauth_error("invalid_request", "Unsupported request framing");
		const auto endpoint = endpoint_name(path);
		if (method == "GET" && endpoint == "provision" && question == target.npos) {
			const auto md = metadata();
			oidc_provision_options options;
			options.request_host = host;
			options.authority = a;
			options.keycloak_issuer = m_issuer;
			options.authorization_endpoint = (*md)["authorization_endpoint"].asString();
			options.token_endpoint = (*md)["token_endpoint"].asString();
			options.public_hosts = m_public_hosts;
			options.thunderbird_client_id = m_thunderbird_client;
			options.thunderbird_scopes = m_thunderbird_scope;
			options.thunderbird_hosts = m_thunderbird_hosts;
			auto provisioned = oidc_provision(path, options);
			out.status = provisioned.status;
			out.body = std::move(provisioned.body);
			out.content_type = std::move(provisioned.content_type);
			if (!provisioned.filename.empty())
				out.headers["Content-Disposition"] = "attachment; filename=\"" + provisioned.filename + "\"";
		} else if (method == "GET" && endpoint == "discovery" && question == target.npos) {
			out.body = json_to_str(discovery_document(host, path.starts_with("/common/")));
		} else if (method == "GET" && endpoint == "authorize") {
			auto form = parse_form(query);
			if (m_diagnostic) {
				auto resource = get(form, "resource");
				mlog(LV_INFO, "oidc_bridge: authorize request client=%s resource=%s prompt=%s",
				     get(form, "client_id") == outlook_client ? "outlook" : "other",
				     resource_allowed(resource) ? resource.c_str() : resource.empty() ? "(none)" : "(not allowed)",
				     ui_hint(get(form, "prompt")) ? get(form, "prompt").c_str() : "(none)");
			}
			out.location = authorization_url(form);
			out.status = 302;
			out.body = "{}";
		} else if (method == "POST" && endpoint == "token") {
			if (question != target.npos || lower.count("authorization"))
				throw oauth_error("invalid_request", "Public token endpoint requires form parameters only");
			auto type = get(lower, "content-type");
			type.resize(std::min(type.find(';'), type.size()));
			while (!type.empty() && type.back() == ' ')
				type.pop_back();
			HX_strlower(type.data());
			if (type != "application/x-www-form-urlencoded")
				throw oauth_error("invalid_request", "Expected URL-encoded form");
			auto form = parse_form(body);
			if (m_diagnostic) {
				/* Grant type, resource and scope are allowlisted values, never credentials. */
				auto resource = get(form, "resource"), scope = get(form, "scope");
				mlog(LV_INFO, "oidc_bridge: token request grant=%s client=%s resource=%s scope=%s",
				     ui_hint(get(form, "grant_type")) ? get(form, "grant_type").c_str() : "(other)",
				     get(form, "client_id") == outlook_client ? "outlook" : "other",
				     resource_allowed(resource) ? resource.c_str() : resource.empty() ? "(none)" : "(not allowed)",
				     scope.size() <= 128 && std::all_of(scope.begin(), scope.end(), scope_char_or_space) ? scope.c_str() : "(omitted)");
			}
			auto [status, payload] = token(form);
			out.status = status == 200 || status == 400 || status == 401 ? status : 502;
			out.body = json_to_str(payload);
			/* Keycloak's error code and description are fixed texts, keep them bounded anyway. */
			if (m_diagnostic && status != 200 && payload["error"].isString() && ui_hint(payload["error"].asString())) {
				auto description = payload["error_description"].isString() ? payload["error_description"].asString() : std::string();
				if (description.size() > 80 || !std::all_of(description.begin(), description.end(), scope_char_or_space))
					description = "(omitted)";
				mlog(LV_INFO, "oidc_bridge: Keycloak token response %u (%s: %s)", status,
				     payload["error"].asCString(), description.c_str());
			}
		} else {
			out.status = 404;
			out.body = "{\"error\":\"not_found\"}";
		}
	} catch (const oauth_error &error) {
		out.status = 400;
		Json::Value payload;
		payload["error"] = error.code;
		payload["error_description"] = error.what();
		out.body = json_to_str(payload);
		/* Both texts are fixed literals from this file, never request data. */
		if (m_diagnostic)
			mlog(LV_INFO, "oidc_bridge: rejected: %s (%s)", error.code.c_str(), error.what());
	} catch (const unavailable_error &) {
		out.status = 503;
		out.body = "{\"error\":\"temporarily_unavailable\"}";
	} catch (const std::exception &) {
		out.status = 502;
		out.body = "{\"error\":\"temporarily_unavailable\"}";
	}
	if (m_diagnostic)
		mlog(LV_INFO, "oidc_bridge: endpoint=%s status=%u", endpoint_name(path).data(), out.status);
	return out;
}
}

#ifndef OIDC_BRIDGE_TEST
/* Built-in HPM module lifecycle. */

namespace {
DECLARE_HPM_API(,);
std::unique_ptr<gromox::oidc_bridge::bridge> g_bridge;

bool public_path(std::string_view uri)
{
	return gromox::oidc_bridge::endpoint_name(uri.substr(0, uri.find('?'))) != "unknown";
}

bool preproc(int context)
{
	return oidc_http_public_request(get_request(context)->f_request_uri);
}

int retr(int)
{
	return HPM_RETRIEVE_DONE;
}

const char *reason_phrase(unsigned int status)
{
	switch (status) {
	case 200: return "OK";
	case 302: return "Found";
	case 400: return "Bad Request";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 502: return "Bad Gateway";
	case 503: return "Service Unavailable";
	default: return "Error";
	}
}

http_status process(int context, const void *data, uint64_t len) try
{
	const auto &request = *get_request(context);
	gromox::oidc_bridge::parameters headers;
	for (const auto &[key, value] : request.f_others) {
		auto name = key;
		HX_strlower(name.data());
		headers[std::move(name)] = value;
	}
	headers["content-type"] = request.f_content_type;
	if (request.b_chunked)
		headers["transfer-encoding"] = "chunked";
	auto result = g_bridge->handle(request.method, request.f_request_uri, headers["host"], headers,
	                              std::string_view(data == nullptr ? "" : static_cast<const char *>(data), len));
	auto head = fmt::format("HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
	            result.status, reason_phrase(result.status), result.content_type, result.body.size());
	for (const auto &[key, value] : result.headers)
		head += fmt::format("{}: {}\r\n", key, value);
	if (!result.location.empty())
		head += fmt::format("Location: {}\r\n", result.location);
	head += "\r\n";
	auto status = write_response(context, head.data(), head.size());
	if (status != http_status::ok)
		return status;
	return write_response(context, result.body.data(), result.body.size());
} catch (const std::bad_alloc &) {
	return http_status::resources_exhausted;
} catch (const std::exception &) {
	return http_status::server_error;
}
}

bool oidc_bridge_enabled()
{
	return g_bridge != nullptr;
}

bool oidc_http_public_request(std::string_view uri)
{
	return g_bridge != nullptr && public_path(uri);
}

bool oidc_http_token_request(std::string_view uri)
{
	return gromox::oidc_bridge::endpoint_name(uri.substr(0, uri.find('?'))) == "token";
}

std::string oidc_authorization_uri(std::string_view host)
{
	if (!g_bridge)
		return {};
	try {
		return g_bridge->authority(host) + "/oauth2/authorize";
	} catch (const std::exception &) {
		return {};
	}
}

bool HPM_oidc(enum plugin_op reason, const struct dlfuncs &data)
{
	if (reason == PLUGIN_FREE) {
		g_bridge.reset();
		return true;
	}
	if (reason != PLUGIN_INIT)
		return true;
	LINK_HPM_API(data)
	/*
	 * A broken oidc_bridge.json disables the bridge, which only prevents
	 * startup when http_auth_outlook depends on it (checked by main).
	 * Keycloak discovery happens on first use, so an unreachable issuer
	 * never blocks startup.
	 */
	try {
		auto file = gromox::fopen_sd("oidc_bridge.json", get_config_path());
		if (!file && errno != ENOENT)
			throw std::runtime_error(fmt::format("Cannot read oidc_bridge.json: {}", strerror(errno)));
		if (file) {
			size_t size = 0;
			std::unique_ptr<char[], gromox::stdlib_delete> json(HX_slurp_fd(fileno(file.get()), &size));
			if (json == nullptr)
				throw std::runtime_error(fmt::format("Cannot read oidc_bridge.json: {}", strerror(errno)));
			if (!oidc_http_init())
				gromox::mlog(LV_ERR, "oidc_bridge: libcurl unusable, Keycloak requests will fail");
			g_bridge = std::make_unique<gromox::oidc_bridge::bridge>(gromox::oidc_bridge::parse_json({json.get(), size}));
		}
	} catch (const std::exception &e) {
		gromox::mlog(LV_ERR, "oidc_bridge: disabled: %s", e.what());
		g_bridge.reset();
	}
	HPM_INTERFACE interface{};
	interface.preproc = preproc;
	interface.proc = process;
	interface.retr = retr;
	interface.term = nullptr;
	if (!register_interface(&interface)) {
		g_bridge.reset();
		return false;
	}
	return true;
}
#endif
