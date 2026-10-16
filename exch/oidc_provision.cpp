// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <libHX/ctype_helper.h>
#include <openssl/sha.h>
#include <json/value.h>
#include <zlib.h>
#include <gromox/algorithm.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/json.hpp>
#include <gromox/util.hpp>
#include "oidc_provision.hpp"

using namespace gromox;

/* Public host names and deployment allowlists. */

std::string oidc_canonical_host(std::string_view input)
{
	if (input.empty() || input.size() > 260)
		return {};
	auto colon = input.find(':');
	auto host = input.substr(0, colon);
	if (host.empty() || host.size() > 253 || host.back() == '.')
		return {};
	std::string out;
	size_t label = 0;
	for (unsigned char c : host) {
		c = HX_tolower(c);
		if (c == '.') {
			if (label == 0 || out.back() == '-')
				return {};
			label = 0;
		} else if ((!HX_isalnum(c) && c != '-') || (label == 0 && c == '-') ||
		           ++label > 63) {
			return {};
		}
		out += c;
	}
	if (label == 0 || out.back() == '-')
		return {};
	if (colon != input.npos) {
		std::string port(input.substr(colon + 1));
		if (port.empty() || port.size() > 5 || !HX_isdigit(port[0]) ||
		    (port.size() > 1 && port[0] == '0'))
			return {};
		char *end = nullptr;
		auto n = strtoul(port.c_str(), &end, 10);
		if (*end != '\0' || n == 0 || n > 65535)
			return {};
		if (n != 443)
			out += ":" + std::to_string(n);
	}
	return out;
}

bool oidc_host_pattern_valid(std::string_view pattern)
{
	if (!pattern.starts_with("*."))
		return !oidc_canonical_host(pattern).empty();
	pattern.remove_prefix(2);
	auto name = pattern.substr(0, pattern.find(':'));
	return name.find('.') != name.npos && !oidc_canonical_host(pattern).empty();
}

std::string oidc_public_host(std::string_view input, const std::vector<std::string> &patterns)
{
	auto host = oidc_canonical_host(input);
	if (host.empty())
		return {};
	for (const auto &pattern : patterns) {
		if (!oidc_host_pattern_valid(pattern))
			continue;
		if (!pattern.starts_with("*.")) {
			if (host == oidc_canonical_host(pattern))
				return host;
			continue;
		}
		auto suffix = "." + oidc_canonical_host(std::string_view(pattern).substr(2));
		if (host.size() <= suffix.size() || !host.ends_with(suffix))
			continue;
		auto prefix = std::string_view(host).substr(0, host.size() - suffix.size());
		if (prefix.find_first_of(".:") == prefix.npos)
			return host;
	}
	return {};
}

bool oidc_provision_path(std::string_view path)
{
	return path == "/oidc/" || path == "/oidc/outlook.reg" ||
	       path == "/oidc/thunderbird.xpi" || path == "/oidc/client.json";
}

namespace {

/* Registry and extension download formats. */

std::string digest(std::string_view value)
{
	unsigned char bytes[SHA256_DIGEST_LENGTH];
	SHA256(reinterpret_cast<const unsigned char *>(value.data()), value.size(), bytes);
	return bin2hex(bytes, sizeof(bytes));
}

std::string zip_manifest(const std::string &manifest)
{
	if (manifest.size() > 65536)
		throw std::invalid_argument("Provider metadata exceeds limit");
	static constexpr char name[] = "manifest.json";
	constexpr uint16_t name_size = sizeof(name) - 1;
	uint32_t crc = crc32(0, reinterpret_cast<const Bytef *>(manifest.data()), manifest.size());
	uint32_t size = manifest.size();
	EXT_PUSH ep;
	if (!ep.init(nullptr, 0, 0))
		throw std::bad_alloc();

	/* Local file header, followed by the uncompressed manifest. */
	ep.p_uint32(0x04034b50);
	ep.p_uint16(20);
	ep.p_uint16(0x800);
	ep.p_uint16(0);
	ep.p_uint16(0);
	ep.p_uint16(0x21);
	ep.p_uint32(crc);
	ep.p_uint32(size);
	ep.p_uint32(size);
	ep.p_uint16(name_size);
	ep.p_uint16(0);
	ep.p_bytes(name, name_size);
	ep.p_bytes(manifest);

	/* Central directory with one entry. */
	auto offset = ep.m_offset;
	ep.p_uint32(0x02014b50);
	ep.p_uint16(20);
	ep.p_uint16(20);
	ep.p_uint16(0x800);
	ep.p_uint16(0);
	ep.p_uint16(0);
	ep.p_uint16(0x21);
	ep.p_uint32(crc);
	ep.p_uint32(size);
	ep.p_uint32(size);
	ep.p_uint16(name_size);
	ep.p_uint16(0);
	ep.p_uint16(0);
	ep.p_uint16(0);
	ep.p_uint16(0);
	ep.p_uint32(0);
	ep.p_uint32(0);
	ep.p_bytes(name, name_size);

	/* End of central directory. */
	auto cd_size = ep.m_offset - offset;
	ep.p_uint32(0x06054b50);
	ep.p_uint16(0);
	ep.p_uint16(0);
	ep.p_uint16(1);
	ep.p_uint16(1);
	ep.p_uint32(cd_size);
	ep.p_uint32(offset);
	ep.p_uint16(0);
	/* Every push grows the buffer, so a short result means allocation failure. */
	if (ep.m_offset != 30 + name_size + size + 46 + name_size + 22)
		throw std::bad_alloc();
	return std::string(ep.m_cdata, ep.m_offset);
}

std::string https_origin(std::string_view url)
{
	if (!url.starts_with("https://"))
		return {};
	auto slash = url.find_first_of("/?#", 8);
	auto host = oidc_canonical_host(url.substr(8, slash == url.npos ? slash : slash - 8));
	return host.empty() ? std::string{} : "https://" + host;
}

} // namespace

/* Public download routes. */

oidc_provision_response oidc_provision(std::string_view path, const oidc_provision_options &cfg)
{
	if (!oidc_provision_path(path))
		return {404, "application/json", {}, "{\"error\":\"not_found\"}"};
	auto host = oidc_public_host(cfg.request_host, cfg.public_hosts);
	if (host.empty())
		return {403, "application/json", {}, "{\"error\":\"untrusted_host\"}"};
	auto authority_origin = https_origin(cfg.authority);
	if (authority_origin.empty())
		throw std::invalid_argument("Invalid OAuth authority");
	if (path == "/oidc/outlook.reg") {
		auto text = "Windows Registry Editor Version 5.00\r\n\r\n"
		    "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\AAD\\AuthTrustedDomains\\" + authority_origin + "/]\r\n"
		    "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\AAD\\AuthTrustedDomains\\" + authority_origin + "]\r\n\r\n"
		    "[HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Office\\16.0\\Common\\Identity]\r\n"
		    "\"EnableExchangeOnPremModernAuth\"=dword:00000001\r\n";
		std::string body("\xff\xfe", 2);
		for (unsigned char c : text) {
			body += c;
			body += '\0';
		}
		return {200, "application/octet-stream", "outlook-oidc.reg", std::move(body)};
	}
	if (path == "/oidc/") {
		std::string body = "<!doctype html><meta charset=\"utf-8\"><title>Mail authentication setup</title>"
		    "<h1>Mail authentication setup</h1><p><a href=\"outlook.reg\">Download Outlook registry settings</a>.</p>"
		    "<p>Deploy the machine trust settings and the setting for each Outlook user, then restart classic Outlook.</p>";
		if (!cfg.thunderbird_client_id.empty())
			body += "<p><a href=\"thunderbird.xpi\">Download the Thunderbird OAuth provider</a> or "
			        "<a href=\"client.json\">view the manual OAuth settings</a>.</p>"
			        "<p>Install the provider and select OAuth2 for the TLS-protected IMAP or Exchange account. "
			        "Outgoing SMTP authentication is configured separately.</p>";
		return {200, "text/html; charset=utf-8", {}, std::move(body)};
	}
	if (cfg.thunderbird_client_id.empty())
		return {404, "application/json", {}, "{\"error\":\"not_configured\"}"};
	auto issuer_origin = https_origin(cfg.keycloak_issuer);
	if (issuer_origin.empty() || https_origin(cfg.authorization_endpoint) != issuer_origin ||
	    https_origin(cfg.token_endpoint) != issuer_origin)
		throw std::invalid_argument("Provider endpoints do not match the configured issuer origin");
	auto hosts = cfg.thunderbird_hosts;
	if (hosts.empty())
		hosts.emplace_back(host.substr(0, host.find(':')));
	std::vector<std::string> dns_patterns;
	for (const auto &pattern : cfg.public_hosts)
		dns_patterns.emplace_back(pattern.substr(0, pattern.find(':')));
	for (auto &value : hosts) {
		auto canonical = oidc_canonical_host(value);
		if (canonical.empty() || canonical.find(':') != canonical.npos ||
		    oidc_public_host(canonical, dns_patterns).empty())
			throw std::invalid_argument("Thunderbird host is not an allowed DNS name");
		value = std::move(canonical);
	}
	sort_unique(hosts);
	std::string identity = cfg.keycloak_issuer + "\n" + cfg.thunderbird_client_id;
	for (const auto &value : hosts)
		identity += "\n" + value;
	auto id = digest(identity);
	Json::Value provider(Json::objectValue);
	provider["issuer"] = "gromox-" + id;
	provider["issuerIdentifier"] = cfg.keycloak_issuer;
	provider["clientId"] = cfg.thunderbird_client_id;
	provider["clientSecret"] = "";
	provider["authorizationEndpoint"] = cfg.authorization_endpoint;
	provider["tokenEndpoint"] = cfg.token_endpoint;
	provider["redirectionEndpoint"] = "https://localhost";
	provider["usePKCE"] = true;
	provider["useExternalBrowser"] = false;
	provider["scopes"] = cfg.thunderbird_scopes;
	provider["hostnames"] = Json::Value(Json::arrayValue);
	for (const auto &value : hosts)
		provider["hostnames"].append(value);
	if (path == "/oidc/client.json")
		return {200, "application/json", "oauth-client.json", json_to_str(provider)};
	Json::Value manifest(Json::objectValue);
	manifest["manifest_version"] = 2;
	manifest["name"] = "Gromox mail OAuth provider";
	manifest["version"] = "1.0";
	manifest["browser_specific_settings"]["gecko"]["id"] = "gromox-" + id + "@grommunio";
	manifest["browser_specific_settings"]["gecko"]["strict_min_version"] = "155.0";
	manifest["oauth_provider"] = provider;
	return {200, "application/x-xpinstall", "gromox-oauth.xpi", zip_manifest(json_to_str(manifest))};
}
