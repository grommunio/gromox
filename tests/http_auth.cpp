// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <cstdio>
#include <cstdlib>
#include "../exch/http/auth_policy.hpp"

using namespace gromox;

static void check(bool ok, const char *what)
{
	if (ok)
		return;
	fprintf(stderr, "FAIL: %s\n", what);
	exit(EXIT_FAILURE);
}

int main()
{
	config_file cfg;
	cfg.set_value("http_auth_basic", "1");
	cfg.set_value("http_auth_spnego", "1");
	cfg.set_value("http_auth_outlook", "legacy");
	cfg.set_value("oauth2_authorization_uri", "https://login.example.test/adfs/oauth2/authorize");
	cfg.set_value("oauth2_client_id", "00000002-0000-0ff1-ce00-000000000000");
	cfg.set_value("oauth2_trusted_issuers", "");
	check(http_auth_config_valid(cfg), "legacy configuration");
	auto p = http_auth_policy_for(cfg, cfg, "/mapi/emsmdb/?MailboxId=test");
	check(p.basic && p.spnego && !p.bearer && !p.required, "legacy default");
	for (auto mode : {"mixed", "oidc"}) {
		cfg.set_value("http_auth_outlook", mode);
		check(http_auth_config_valid(cfg), "enabled configuration");
		for (auto uri : {"/mapi/emsmdb/?MailboxId=x", "/MAPI/nspi/", "/Autodiscover/Autodiscover.xml",
		     "/EWS/Exchange.asmx", "/OAB/abc/oab.xml"}) {
			p = http_auth_policy_for(cfg, cfg, uri);
			check(p.bearer, "Outlook endpoint advertises Bearer");
			check(p.required == (strcmp(mode, "oidc") == 0), "enforce configured policy");
			check(p.basic == !p.required && p.spnego == !p.required, "required mode disables password authentication");
		}
		for (auto uri : {"/web/index.php", "/rpc/rpcproxy.dll", "/mapi-elsewhere/", "/ews-elsewhere/"}) {
			p = http_auth_policy_for(cfg, cfg, uri);
			check(p.basic && p.spnego && !p.bearer && !p.required, "unrelated endpoints retain legacy policy");
		}
	}
	cfg.set_value("http_auth_outlook", "mixed");
	cfg.set_value("http_auth_basic", "0");
	cfg.set_value("http_auth_spnego", "0");
	p = http_auth_policy_for(cfg, cfg, "/mapi/nspi/");
	check(!p.basic && !p.spnego && p.bearer, "global legacy scheme switches honored");
	auto challenge = http_bearer_challenge(cfg, false);
	check(challenge == "WWW-Authenticate: Bearer client_id=\"00000002-0000-0ff1-ce00-000000000000\", authorization_uri=\"https://login.example.test/adfs/oauth2/authorize\"\r\n",
	      "MS-XOAUTH resource identifier and empty probe challenge");
	check(http_bearer_challenge(cfg, true).find(", error=\"invalid_token\"\r\n") != std::string::npos,
	      "failed token challenge");
	cfg.set_value("oauth2_issuer_kind", "ADFS");
	check(http_auth_config_valid(cfg), "AD FS issuer kind");
	check(http_bearer_challenge(cfg, true) == "WWW-Authenticate: Bearer client_id=\"00000002-0000-0ff1-ce00-000000000000\", authorization_uri=\"https://login.example.test/adfs/oauth2/authorize\", issuer_kind=\"ADFS\", error=\"invalid_token\"\r\n",
	      "issuer kind follows authority");
	for (auto bad : {"adfs", "AAD", "ADFS\"", "ADFS\r\nInjected: value"}) {
		cfg.set_value("oauth2_issuer_kind", bad);
		check(!http_auth_config_valid(cfg), "reject unknown issuer kind");
	}
	cfg.set_value("oauth2_issuer_kind", "");
	cfg.set_value("oauth2_trusted_issuers", "issuer-one,issuer-two");
	check(http_bearer_challenge(cfg, false).find("trusted_issuers=\"issuer-one,issuer-two\"") != std::string::npos,
	      "optional trusted issuers");
	for (auto key : {"oauth2_authorization_uri", "oauth2_client_id", "oauth2_trusted_issuers"}) {
		auto original = std::string(cfg.get_value(key));
		for (auto bad : {"https://example.test/\r\nInjected: value", "https://example.test/\"quote", "https://example.test/\\escape"}) {
			cfg.set_value(key, bad);
			check(!http_auth_config_valid(cfg), "reject header injection");
		}
		cfg.set_value(key, original.c_str());
	}
	cfg.set_value("oauth2_authorization_uri", "auto");
	check(http_auth_config_valid(cfg), "automatic authority configuration");
	check(http_bearer_challenge(cfg, false).empty(), "automatic authority fails closed without trusted host");
	check(http_bearer_challenge(cfg, false, "https://mail.example.test/adfs/oauth2/authorize").find(
	      "authorization_uri=\"https://mail.example.test/adfs/oauth2/authorize\"") != std::string::npos,
	      "automatic authority uses validated request host");
	for (auto bad : {"http://mail.example.test/", "https://mail.example.test/\r\nInjected: value", "https://mail.example.test/\""})
		check(http_bearer_challenge(cfg, false, bad).empty(), "reject invalid derived authority");
	cfg.set_value("oauth2_authorization_uri", "http://example.test/authorize");
	check(!http_auth_config_valid(cfg), "require HTTPS authority");
	cfg.set_value("http_auth_outlook", "typo");
	check(!http_auth_config_valid(cfg), "reject unknown mode");
	puts("HTTP authentication policy tests passed");
}
