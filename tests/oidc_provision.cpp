// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <json/reader.h>
#include <zlib.h>
#include "../exch/oidc_provision.hpp"

static unsigned checks;

static void check(bool ok, const char *why)
{
	++checks;
	if (!ok) {
		fprintf(stderr, "FAIL: %s\n", why);
		exit(EXIT_FAILURE);
	}
}

static unsigned u16(const std::string &s, size_t at)
{
	return static_cast<unsigned char>(s.at(at)) | unsigned(static_cast<unsigned char>(s.at(at + 1))) << 8;
}

static unsigned u32(const std::string &s, size_t at)
{
	return u16(s, at) | u16(s, at + 2) << 16;
}

static Json::Value parse(const std::string &s)
{
	Json::Value v;
	Json::CharReaderBuilder b;
	auto r = std::unique_ptr<Json::CharReader>(b.newCharReader());
	check(r->parse(s.data(), s.data() + s.size(), &v, nullptr), "valid JSON");
	return v;
}

int main()
{
	/* Host syntax and allowlist boundaries. */
	for (auto bad : {
	    "",
	    "mail.example/evil",
	    "mail.example?evil",
	    "mail.example#evil",
	    "user@mail.example",
	    "mail.example\\evil",
	    "mail.example\r\nHost: evil",
	    "mail.example.",
	    ".mail.example",
	    "mail..example",
	    "-mail.example",
	    "mail-.example",
	    "mail.example:0",
	    "mail.example:65536",
	    "mail.example:00443",
	    "mail.example:443:80",
	    "mail.example:",
	    "[::1]"})
		check(oidc_canonical_host(bad).empty(), "reject unsafe authority host");
	check(oidc_canonical_host("MAIL.Example:443") == "mail.example", "canonical DNS and HTTPS port");
	check(oidc_canonical_host("mail.example:8443") == "mail.example:8443", "preserve nondefault port");
	check(oidc_canonical_host(std::string(64, 'a') + ".example").empty(), "DNS label limit");
	std::vector<std::string> allowed{"mail.example.com", "*.tenant.example.com", "alt.example.com:8443"};
	for (auto ok : {"mail.example.com", "MAIL.example.com:443", "a.tenant.example.com", "alt.example.com:8443"})
		check(!oidc_public_host(ok, allowed).empty(), "allowed host");
	for (auto bad : {"evil.example.com", "mail.example.com.evil", "tenant.example.com", "a.b.tenant.example.com", "mail.example.com:8443", "alt.example.com"})
		check(oidc_public_host(bad, allowed).empty(), "host allowlist boundary");
	for (auto bad : {"*", "*.com", "*.*.example.com", "*.example.com/evil"})
		check(!oidc_host_pattern_valid(bad), "reject broad or malformed wildcard");

	/* Outlook registry settings and fixed authority overrides. */
	oidc_provision_options cfg;
	cfg.request_host = "mail.example.com";
	cfg.authority = "https://mail.example.com/adfs";
	cfg.public_hosts = allowed;
	cfg.keycloak_issuer = "https://login.example.com/auth/realms/grommunio";
	cfg.authorization_endpoint = cfg.keycloak_issuer + "/protocol/openid-connect/auth";
	cfg.token_endpoint = cfg.keycloak_issuer + "/protocol/openid-connect/token";
	cfg.thunderbird_client_id = "gromox-thunderbird";
	auto reg = oidc_provision("/oidc/outlook.reg", cfg);
	check(reg.status == 200 && reg.filename == "outlook-oidc.reg", "registry attachment");
	check(reg.body.substr(0, 2) == std::string("\xff\xfe", 2), "registry UTF16LE BOM");
	std::string plain;
	for (size_t i = 2; i < reg.body.size(); i += 2) {
		check(reg.body.at(i + 1) == 0, "registry ASCII UTF16LE encoding");
		plain += reg.body[i];
	}
	check(plain.find("AuthTrustedDomains\\https://mail.example.com/]\r\n") != plain.npos, "trust exact authority origin with slash");
	check(plain.find("AuthTrustedDomains\\https://mail.example.com]\r\n") != plain.npos, "trust exact authority origin without slash");
	check(plain.find("EnableExchangeOnPremModernAuth") != plain.npos, "enable Outlook on-prem OAuth");
	check(plain.find("DisableAADWAM") == plain.npos, "retain supported broker");
	cfg.authority = "https://login.example.com/adfs";
	reg = oidc_provision("/oidc/outlook.reg", cfg);
	check(reg.status == 200, "fixed authority independent of download hostname");

	/* Thunderbird settings and the downloadable archive. */
	auto settings = parse(oidc_provision("/oidc/client.json", cfg).body);
	check(settings["authorizationEndpoint"].asString() == cfg.authorization_endpoint, "direct Keycloak authorization");
	check(settings["usePKCE"].asBool() && !settings["useExternalBrowser"].asBool(), "PKCE embedded browser");
	check(settings["hostnames"][0].asString() == "mail.example.com", "derive provider hostname");
	auto xpi = oidc_provision("/oidc/thunderbird.xpi", cfg);
	check(xpi.status == 200 && xpi.content_type == "application/x-xpinstall", "XPI download");
	const auto &zip = xpi.body;
	check(u32(zip, 0) == 0x04034b50 && u16(zip, 8) == 0, "stored ZIP local header");
	auto length = u32(zip, 18), name_length = u16(zip, 26);
	check(zip.substr(30, name_length) == "manifest.json", "single manifest filename");
	auto manifest_text = zip.substr(30 + name_length, length);
	check(u32(zip, 14) == crc32(0, reinterpret_cast<const Bytef *>(manifest_text.data()), manifest_text.size()), "ZIP CRC");
	auto manifest = parse(manifest_text);
	check(manifest["oauth_provider"] == settings, "download and manual settings agree");
	auto central = 30 + name_length + length;
	check(u32(zip, central) == 0x02014b50 && u32(zip, zip.size() - 22) == 0x06054b50, "ZIP central directory and footer");
	check(u32(zip, zip.size() - 6) == central && u16(zip, zip.size() - 12) == 1, "ZIP index points to sole entry");
	check(oidc_provision("/oidc/thunderbird.xpi", cfg).body == zip, "deterministic provider archive");

	/* Multiple hosts and rejected download configurations. */
	cfg.thunderbird_hosts = {"a.tenant.example.com", "mail.example.com", "mail.example.com"};
	auto multi = parse(oidc_provision("/oidc/client.json", cfg).body);
	check(multi["hostnames"].size() == 2 && multi["issuer"] != settings["issuer"], "stable distinct multi-host registration");
	cfg.thunderbird_hosts = {"evil.example.com"};
	try {
		oidc_provision("/oidc/client.json", cfg);
		check(false, "reject untrusted provider host");
	} catch (const std::invalid_argument &) {
		check(true, "provider host rejected");
	}
	cfg.thunderbird_hosts.clear();
	cfg.request_host = "alt.example.com:8443";
	check(parse(oidc_provision("/oidc/client.json", cfg).body)["hostnames"][0].asString() == "alt.example.com", "mail hostname does not inherit HTTP port");
	cfg.request_host = "evil.example.com";
	check(oidc_provision("/oidc/outlook.reg", cfg).status == 403, "no registry reflection from arbitrary Host");
	cfg.request_host = "mail.example.com";
	cfg.token_endpoint = "https://evil.example/token";
	try {
		oidc_provision("/oidc/client.json", cfg);
		check(false, "reject untrusted token endpoint");
	} catch (const std::invalid_argument &) {
		check(true, "provider endpoint rejected");
	}
	cfg.thunderbird_client_id.clear();
	check(oidc_provision("/oidc/thunderbird.xpi", cfg).status == 404, "disabled Thunderbird download");
	auto page = oidc_provision("/oidc/", cfg).body;
	check(page.find("thunderbird.xpi") == page.npos, "disabled Thunderbird link");
	for (auto bad : {"/oidc", "/oidc/else", "/oidc/outlook.reg/", "/oidc/../secret"})
		check(oidc_provision(bad, cfg).status == 404, "only exact public download paths");
	printf("OIDC provisioning tests passed (%u checks)\n", checks);
}
