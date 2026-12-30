// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
#define OIDC_BRIDGE_TEST 1
#include "../exch/oidc_bridge.cpp"
#include <iostream>
#include <gromox/json.hpp>

using namespace std::string_literals;
using namespace gromox::oidc_bridge;

namespace {
/* Test fixtures and request builders. */

unsigned int checks;
void check(bool ok, const char *message)
{
	++checks;
	if (!ok)
		throw std::runtime_error(message);
}

template<typename F> void rejected(F &&fn, const char *message)
{
	bool caught = false;
	try {
		fn();
	} catch (const std::exception &) {
		caught = true;
	}
	check(caught, message);
}

Json::Value configuration(bool native = false, bool unbound = false)
{
	auto cfg = parse_json(R"({
		"authority":"https://mail.example.com/adfs",
		"keycloak_issuer":"https://login.example.com/auth/realms/grommunio",
		"public_hosts":["mail.example.com","autodiscover.example.com"],
		"resources":["https://mail.example.com/","https://autodiscover.example.com/"],
		"keycloak_scopes":["gromox_mapi"],
		"redirect_uris":["ms-appx-web://Microsoft.AAD.BrokerPlugin/d3590ed6-52b3-4102-aeff-aad2292ab01c",
		"msauth.com.microsoft.Outlook://auth"]
	})");
	cfg["allow_native_broker_code"] = native;
	cfg["allow_unbound_broker_tokens"] = unbound;
	return cfg;
}

Json::Value metadata(const Json::Value &cfg)
{
	Json::Value v;
	const auto issuer = cfg["keycloak_issuer"].asString();
	v["issuer"] = issuer;
	v["authorization_endpoint"] = issuer + "/protocol/openid-connect/auth";
	v["token_endpoint"] = issuer + "/protocol/openid-connect/token";
	v["jwks_uri"] = issuer + "/protocol/openid-connect/certs";
	v["code_challenge_methods_supported"].append("S256");
	v["id_token_signing_alg_values_supported"].append("RS256");
	return v;
}

struct fixture {
	Json::Value config, document, payload;
	unsigned int status = 200;
	bool transport_ok = true;
	std::string sent_url;
	parameters sent;
	bridge app;
	explicit fixture(Json::Value cfg = configuration()) : config(std::move(cfg)),
		document(metadata(config)), payload(document),
		app(config, [this](const std::string &url, const std::string *body, oidc_http_response &out) {
			sent_url = url;
			sent = body ? parse_form(*body) : parameters{};
			out.status = status;
			out.body = gromox::json_to_str(payload);
			return transport_ok;
		})
	{
		app.discover();
	}

	void granted(const char *scope = "openid profile email offline_access gromox_mapi")
	{
		payload = parse_json(R"({"access_token":"signed-access-SECRET","id_token":"signed-id-SECRET",
		"refresh_token":"opaque-refresh-SECRET","token_type":"Bearer","expires_in":1200})");
		payload["scope"] = scope;
	}
};

parameters authorize()
{
	return {{"client_id", outlook_client}, {"redirect_uri", broker_redirect},
		{"response_type", "code"}, {"response_mode", "query"},
		{"scope", "openid profile https://mail.example.com//user_impersonation"},
		{"state", "state+with/special=chars"}, {"nonce", "nonce-unmodified"},
		{"code_challenge", std::string(43, 'X')}, {"code_challenge_method", "S256"}};
}

parameters exchange()
{
	return {{"client_id", outlook_client}, {"redirect_uri", broker_redirect},
		{"grant_type", "authorization_code"}, {"code", "opaque-code-SECRET"},
		{"code_verifier", std::string(64, 'V')}, {"scope", authorize()["scope"]}};
}

parameters native_authorize()
{
	auto p = authorize();
	for (auto key : {"scope", "state", "code_challenge", "code_challenge_method"})
		p.erase(key);
	p["response_mode"] = "form_post";
	p["resource"] = "https://mail.example.com/";
	p["claims"] = R"({"access_token":{"xms_cc":{"values":["CP1"]}}})";
	p["windows_api_version"] = "2.0.1";
	p["msafed"] = "0";
	p["inline_device_modification"] = "1";
	p["instance_aware"] = "true";
	p["add_account"] = "multiple";
	return p;
}

parameters native_exchange()
{
	auto p = exchange();
	p.erase("scope");
	p.erase("code_verifier");
	return p;
}

parameters refresh()
{
	return {{"client_id", outlook_client}, {"redirect_uri", broker_redirect},
		{"grant_type", "refresh_token"}, {"refresh_token", "refresh-SECRET"}, {"scope", "openid"}};
}

/* Issuer trust and client request policy. */

void configuration_and_discovery()
{
	fixture f;
	auto doc = f.app.discovery_document("mail.example.com");
	check(doc["issuer"] == f.config["keycloak_issuer"] && doc["access_token_issuer"] == doc["issuer"],
	      "Real token issuer preserved");
	check(doc["authorization_endpoint"] == "https://mail.example.com/adfs/oauth2/authorize", "Authority endpoints");
	auto entra = f.app.handle("GET", "/common/v2.0/.well-known/openid-configuration", "mail.example.com", {}, {});
	check(entra.status == 200 && parse_json(entra.body)["token_endpoint"] == "https://mail.example.com/adfs/oauth2/v2.0/token" &&
	      parse_json(entra.body)["authorization_endpoint"] == "https://mail.example.com/adfs/oauth2/v2.0/authorize",
	      "Entra style discovery advertises the v2.0 endpoints");
	check(f.app.handle("GET", "/common/.well-known/openid-configuration", "mail.example.com", {}, {}).status == 404,
	      "Other common paths stay unknown");
	check(doc["response_modes_supported"].size() == 1 && !doc.isMember("microsoft_multi_refresh_token"),
	      "Only implemented grants advertised");
	for (auto key : {"issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"}) {
		f.payload = f.document;
		f.payload[key] = "https://evil.example/";
		rejected([&] { f.app.discover(); }, "Untrusted discovery rejected");
	}
	f.payload = f.document;
	f.payload["code_challenge_methods_supported"][0] = "plain";
	rejected([&] { f.app.discover(); }, "Discovery requires S256");
	f.payload = f.document;
	f.payload["token_endpoint"] = "https://user:pass@login.example.com/token";
	rejected([&] { f.app.discover(); }, "Endpoint credentials rejected");
	f.payload = f.document;
	f.payload["id_token_signing_alg_values_supported"] = Json::arrayValue;
	rejected([&] { f.app.discover(); }, "Signing algorithms required");
	for (auto key : {"allow_native_broker_code", "allow_unbound_broker_tokens"}) {
		auto cfg = configuration();
		cfg[key] = "true";
		rejected([&] { bridge b(cfg); }, "Boolean option strictly typed");
	}
	rejected([&] { bridge b(configuration(false, true)); }, "Unbound mode requires native mode");
	for (auto value : {"openid", "has space", "has\\slash", "quote\""}) {
		auto cfg = configuration();
		cfg["keycloak_scopes"][0] = value;
		rejected([&] { bridge b(cfg); }, "Custom scopes restricted");
	}
	auto cfg = configuration();
	cfg["resources"].append("https://mail.example.com");
	rejected([&] { bridge b(cfg); }, "Duplicate slash variants rejected");
	cfg = configuration();
	cfg["public_hosts"][0] = "*";
	rejected([&] { bridge b(cfg); }, "Bare host wildcard rejected");
	cfg = configuration();
	cfg["authority"] = "https://mail.example.com";
	rejected([&] { bridge b(cfg); }, "Authority path required");
}

void authorization_policy()
{
	fixture f;
	auto p = authorize();
	auto translated = f.app.translate(p, true);
	check(translated["scope"] == "openid profile gromox_mapi", "Resource scope translated");
	for (auto key : {"state", "nonce", "code_challenge", "code_challenge_method", "redirect_uri"})
		check(translated[key] == p[key], "Code flow integrity field preserved");
	for (auto suffix : {"/user_impersonation", "//user_impersonation", "/.default", "//.default"}) {
		p = authorize();
		p["scope"] = "openid https://mail.example.com"s + suffix;
		check(f.app.translate(p, true)["scope"] == "openid gromox_mapi", "MSAL resource aliases");
	}
	p = authorize();
	p["scope"] = "openid user_impersonation";
	p["resource"] = "https://mail.example.com/";
	check(!f.app.translate(p, true).count("resource"), "Legacy resource removed upstream");
	for (const auto &[key, val] : parameters{
		{"resource", "https://evil.example/"}, {"client_id", "other-client"},
		{"redirect_uri", "https://evil.example/"}, {"code_challenge_method", "plain"},
		{"code_challenge", "short"}, {"request_uri", "https://evil.example/request"},
		{"response_type", "token"}, {"response_mode", "form_post"}}) {
		p = authorize();
		p[key] = val;
		rejected([&] { f.app.translate(p, true); }, "Unsafe authorization rejected");
	}
	for (auto scope : {"", "openid", "openid arbitrary",
		"openid https://mail.example.com.evil//user_impersonation",
		"openid https://mail.example.com//administrator",
		"openid https://mail.example.com/.default https://autodiscover.example.com/.default"}) {
		p = authorize();
		p["scope"] = scope;
		rejected([&] { f.app.translate(p, true); }, "Missing or foreign resource scope rejected");
	}
	p = authorize();
	p["resource"] = "https://mail.example.com";
	rejected([&] { f.app.translate(p, true); }, "Explicit resources match exactly");
}

/* Office WAM broker with an AD FS authority (issuer_kind="ADFS" challenge) */
parameters wam_adfs_authorize()
{
	auto p = native_authorize();
	p.erase("resource");
	p.erase("nonce");
	p["wam_compat"] = "2.0";
	p["mkt"] = "fr-FR";
	p["scope"] = "https://mail.example.com//openid offline_access openid profile";
	return p;
}

void wam_adfs_policy()
{
	fixture strict, f(configuration(true));
	auto p = wam_adfs_authorize();
	rejected([&] { strict.app.translate(p, true); }, "WAM AD FS shape is opt-in");
	auto translated = f.app.translate(p, true);
	check(translated["scope"] == "offline_access openid profile gromox_mapi", "Qualified openid selects resource");
	check(!translated.count("wam_compat") && !translated.count("mkt") && !translated.count("nonce"),
	      "WAM metadata not forwarded");
	p["scope"] = "https://autodiscover.example.com/openid openid";
	check(f.app.translate(p, true)["scope"] == "openid gromox_mapi", "Single-slash qualifier");
	for (auto scope : {"https://mail.example.com.evil//openid openid", "https://mail.example.com///openid openid",
	     "//openid openid", "openid profile", "https://mail.example.com//openid https://autodiscover.example.com//openid openid"}) {
		p = wam_adfs_authorize();
		p["scope"] = scope;
		rejected([&] { f.app.translate(p, true); }, "Qualified openid narrowly gated");
	}
	p = wam_adfs_authorize();
	p.erase("wam_compat");
	rejected([&] { f.app.translate(p, true); }, "Nonce-less shape requires wam_compat");
	p = wam_adfs_authorize();
	p["resource"] = "https://mail.example.com/";
	rejected([&] { f.app.translate(p, true); }, "Nonce-less shape excludes resource parameter");
	p = wam_adfs_authorize();
	p["wam_compat"] = "a b";
	rejected([&] { f.app.translate(p, true); }, "Bounded wam_compat value");
	p = wam_adfs_authorize();
	p["client_id"] = "other";
	rejected([&] { f.app.translate(p, true); }, "Qualified openid only for Outlook");
	auto x = native_exchange();
	x["wam_compat"] = "2.0";
	x["mkt"] = "fr-FR";
	x["scope"] = "https://mail.example.com//openid offline_access openid profile";
	translated = f.app.translate(x);
	check(!translated.count("wam_compat") && !translated.count("mkt"), "WAM token metadata not forwarded");
}

void native_policy()
{
	fixture strict, f(configuration(true));
	auto p = native_authorize();
	rejected([&] { strict.app.translate(p, true); }, "Native flow is opt-in");
	auto translated = f.app.translate(p, true);
	check(translated["scope"] == "openid profile email gromox_mapi", "Native identity and backing scopes");
	for (auto key : {"claims", "windows_api_version", "msafed", "resource",
	                "inline_device_modification", "instance_aware", "add_account", "code_challenge"})
		check(!translated.count(key), "Native metadata not forwarded");
	check(translated["nonce"] == p["nonce"] && translated["response_mode"] == "form_post",
	      "Native callback integrity fields retained");
	for (const auto &[key, val] : parameters{
		{"client_id", "other"}, {"redirect_uri", "msauth.com.microsoft.Outlook://auth"},
		{"response_type", "code id_token"}, {"response_mode", "query"}, {"nonce", ""},
		{"resource", "https://evil.example/"}, {"scope", "profile"},
		{"code_challenge", std::string(43, 'X')}, {"code_challenge_method", "S256"},
		{"claims", R"({"access_token":{"xms_cc":{"values":["CP1"],"essential":true}}})"},
		{"req_cnf", "SECRET"}, {"request", "SECRET"}, {"windows_api_version", "SECRET"},
		{"msafed", std::string(33, 'x')}, {"instance_aware", "a b"}, {"add_account", "x=y"},
		{"inline_device_modification", ""},
		{"web_page_uri", "https://example.com/"}, {"cert_token_use", "binding"}}) {
		p = native_authorize();
		p[key] = val;
		rejected([&] { f.app.translate(p, true); }, "Native flow narrowly gated");
	}
	for (auto key : {"nonce", "resource"}) {
		p = native_authorize();
		p.erase(key);
		rejected([&] { f.app.translate(p, true); }, "Native field required");
	}
	p = native_authorize();
	p["code_challenge"] = std::string(43, 'X');
	p["code_challenge_method"] = "S256";
	check(f.app.translate(p, true)["code_challenge"] == p["code_challenge"], "Optional valid PKCE preserved");
	wam_adfs_policy();
	p["code_challenge_method"] = "plain";
	rejected([&] { f.app.translate(p, true); }, "Native PKCE cannot downgrade");
	for (auto value : {"10.0.12345.1234", "2.0.1"}) {
		p = native_exchange();
		p["win_ver"] = value;
		check(!f.app.translate(p).count("win_ver"), "Bounded Windows version dropped");
	}
	for (auto value : {"", "1", "1.2.3.4.5", "1234.0", "1.123456", "1.2secret", "1..2"}) {
		p = native_exchange();
		p["win_ver"] = value;
		rejected([&] { f.app.translate(p); }, "Malformed metadata rejected");
	}
	p = native_exchange();
	rejected([&] { strict.app.translate(p); }, "Strict code exchange requires verifier");
	f.granted();
	auto [status, payload] = f.app.token(p);
	check(status == 200 && !f.sent.count("code_verifier") && !f.sent.count("scope"),
	      "Native code preserves inherited grant");
	check(payload["id_token"] == "signed-id-SECRET" && !payload.isMember("scope"), "Signed ID token unchanged");
	for (const auto &[key, val] : parameters{
		{"code", ""}, {"code_verifier", ""}, {"grant_type", "password"},
		{"redirect_uri", "msauth.com.microsoft.Outlook://auth"}}) {
		p = native_exchange();
		p[key] = val;
		rejected([&] { f.app.translate(p); }, "Native code exchange narrowly gated");
	}
	f.status = 400;
	f.payload = parse_json(R"({"error":"invalid_grant"})");
	check(f.app.token(native_exchange()).first == 400, "Keycloak PKCE/grant rejection retained");
}

/* Token binding and granted scopes. */

void binding_policy()
{
	fixture native(configuration(true)), unbound(configuration(true, true));
	auto p = native_exchange();
	p["tbidv2"] = "binding-SECRET";
	rejected([&] { native.app.translate(p); }, "Token binding rejected by default");
	check(!unbound.app.translate(p).count("tbidv2"), "Explicit unbound policy removes binding request");
	for (auto value : {"", "secret\n", "nonascii\xc3\xa9"}) {
		p["tbidv2"] = value;
		rejected([&] { unbound.app.translate(p); }, "Malformed binding rejected");
	}
	p["tbidv2"] = std::string(4097, 'x');
	rejected([&] { unbound.app.translate(p); }, "Oversized binding rejected");
	p["tbidv2"] = "binding-SECRET";
	unbound.granted();
	auto result = unbound.app.token(p);
	check(result.second["access_token"] == "signed-access-SECRET", "Bearer signature unchanged");
	for (const auto &value : {Json::Value(), Json::Value(7), Json::Value(Json::arrayValue), Json::Value("pop")}) {
		unbound.granted();
		unbound.payload["token_type"] = value;
		rejected([&] { unbound.app.token(p); }, "Unbound policy requires ordinary bearer response");
	}
	for (auto key : {"req_cnf", "client_assertion", "refresh_binding", "cert_token_use",
	                "session_key_jwe", "prt", "password"}) {
		p = native_exchange();
		p[key] = "SECRET";
		rejected([&] { unbound.app.translate(p); }, "Other security extensions remain rejected");
	}
}

void grant_validation()
{
	fixture f(configuration(true));
	f.granted();
	auto p = exchange();
	auto result = f.app.token(p);
	check(result.second["scope"] == p["scope"] && result.second["access_token"] == f.payload["access_token"],
	      "Aliases restored without token mutation");
	check(f.sent["scope"] == "openid profile gromox_mapi", "Requested scope translated upstream");
	for (auto grant : {"authorization_code", "refresh_token"}) {
		p = exchange();
		p["grant_type"] = grant;
		p.erase("scope");
		if (p["grant_type"] == "refresh_token") {
			p.erase("code");
			p.erase("code_verifier");
			p["refresh_token"] = "refresh-SECRET";
		}
		for (bool resource : {false, true}) {
			if (resource)
				p["resource"] = "https://mail.example.com/";
			f.granted();
			result = f.app.token(p);
			check(!f.sent.count("scope") && !result.second.isMember("scope"),
			      "Scope-less exchange inherits full grant");
			f.granted("openid profile");
			rejected([&] { f.app.token(p); }, "Backing scopes required even without requested scope");
		}
		p["scope"] = "";
		rejected([&] { f.app.translate(p); }, "Explicit empty scope rejected");
	}
	for (auto scope : {"gromox_mapi", "openid gromox_mapi", "openid profile"}) {
		f.granted(scope);
		rejected([&] { f.app.token(exchange()); }, "Explicit identity and resource scopes must all be granted");
	}
	p = refresh();
	f.granted();
	result = f.app.token(p);
	check(!f.sent.count("scope") && result.second["scope"] == "openid",
	      "Native openid refresh inherits original resource");
	check(result.second["refresh_token"] == f.payload["refresh_token"], "Rotated refresh token preserved");
	for (auto scope : {"gromox_mapi", "openid"}) {
		f.granted(scope);
		rejected([&] { f.app.token(p); }, "Inherited refresh requires identity and backing scopes");
	}
	for (const auto &[key, val] : parameters{
		{"scope", "openid profile"}, {"resource", "https://mail.example.com/"},
		{"redirect_uri", "msauth.com.microsoft.Outlook://auth"}}) {
		p = refresh();
		p[key] = val;
		check(f.app.translate(p).count("scope"), "Other refresh requests retain explicit scopes");
	}
	p = refresh();
	p["resource"] = "https://evil.example/";
	rejected([&] { f.app.translate(p); }, "Foreign resource not inherited");
	fixture strict;
	check(strict.app.translate(refresh())["scope"] == "openid", "Inheritance exception requires native mode");
	p = refresh();
	p["client_id"] = "other-client";
	rejected([&] { f.app.translate(p); }, "Refresh client restricted");
	for (const auto &value : {Json::Value(), Json::Value(true), Json::Value(123), Json::Value(Json::arrayValue)}) {
		f.granted();
		f.payload["scope"] = value;
		rejected([&] { f.app.token(native_exchange()); }, "Malformed granted-scope type rejected");
	}
	f.granted("openid profile gromox_mapix");
	rejected([&] { f.app.token(exchange()); }, "Backing scope must match exact word");
	auto cfg = configuration(true);
	cfg["keycloak_scopes"].append("mail_policy");
	fixture multi(cfg);
	multi.granted();
	rejected([&] { multi.app.token(native_exchange()); },
	      "All configured backing scopes required for scope-less exchange");
	multi.granted("openid profile email gromox_mapi mail_policy");
	check(multi.app.token(native_exchange()).first == 200, "Complete inherited backing scope grant accepted");
}

/* Wire format, HTTP boundaries and provisioning. */

void parsing_and_http()
{
	check(parse_form("state=a%2Bb%2Fc%3Dd&nonce=x+y")["state"] == "a+b/c=d", "Form decoding");
	check(parse_form(encode_form(authorize())) == authorize(), "Form roundtrip");
	check(parse_form("unicode=%E2%82%AC")["unicode"] == "\xe2\x82\xac", "Valid UTF8 accepted");
	for (auto malformed : {"key", "=value", "x=1&x=2", "x=%", "x=%GG", "x=%00", "x=%0a",
	                      "x=%FF", "x=%C0%AF", "x=%ED%A0%80", "x=%F4%90%80%80", "x=1&", "x=1&&y=2"})
		rejected([&] { parse_form(malformed); }, "Malformed form rejected");
	rejected([&] { parse_form("x=" + std::string(32768, 'X')); }, "Request bound enforced");
	std::string many;
	for (int i = 0; i < 65; ++i) {
		if (i)
			many += '&';
		many += std::to_string(i) + "=x";
	}
	rejected([&] { parse_form(many); }, "Parameter count bound enforced");
	for (auto value : {R"({"x":1,"x":2})", "{} {}", "[]", "{/*comment*/}", "{\"x\":1,}"})
		rejected([&] { parse_json(value); }, "Strict JSON object parser");
	check(cp1_claims(R"({"access_token":{"xms_cc":{"values":["cP1"]}}})"), "Exact capability recognized");
	check(!cp1_claims(R"({"access_token":{"xms_cc":{"values":["CP1","other"]}}})"), "Extra capabilities rejected");
	check(!cp1_claims(R"({"access_token":{"xms_cc":{"values":["CP1"],"values":["CP1"]}}})"),
	      "Duplicate claim members rejected");
	fixture f(configuration(true));
	f.granted();
	const parameters headers{{"Content-Type", "application/x-www-form-urlencoded"}};
	auto r = f.app.handle("GET", "/adfs/.well-known/openid-configuration", "mail.example.com", {}, {});
	check(r.status == 200 && r.headers["Cache-Control"] == "no-store", "Discovery HTTP response");
	r = f.app.handle("GET", "/adfs/oauth2/authorize?" + encode_form(authorize()), "mail.example.com", {}, {});
	check(r.status == 302 && r.location.starts_with(f.document["authorization_endpoint"].asString() + "?"),
	      "Authorization redirects only to discovered endpoint");
	r = f.app.handle("POST", "/adfs/oauth2/token", "mail.example.com", headers, encode_form(exchange()));
	check(r.status == 200 && parse_json(r.body)["access_token"] == "signed-access-SECRET", "Token HTTP response");
	for (auto key : {"Authorization", "Transfer-Encoding", "X-MS-RefreshTokenCredential", "x-ms-DeviceCredential"}) {
		auto bad = headers;
		bad[key] = "SECRET";
		r = f.app.handle("POST", "/adfs/oauth2/token", "mail.example.com", bad, encode_form(exchange()));
		check(r.status == 400 && r.body.find("SECRET") == r.body.npos,
		      "Sensitive unsupported headers rejected without reflection");
	}
	for (auto path : {"/adfs/oauth2/token?", "/adfs/oauth2/token?code=SECRET"})
		check(f.app.handle("POST", path, "mail.example.com", headers, encode_form(exchange())).status == 400,
		      "Token query rejected");
	check(f.app.handle("POST", "/adfs/oauth2/token", "mail.example.com", {}, encode_form(exchange())).status == 400,
	      "Content type required");
	check(f.app.handle("POST", "/adfs/oauth2/token", "mail.example.com",
	                   {{"content-type", "application/x-www-form-urlencoded"}},
	                   encode_form(exchange())).status == 200,
	      "Lowercase content type accepted");
	auto duplicate = headers;
	duplicate["content-type"] = "application/x-www-form-urlencoded";
	check(f.app.handle("POST", "/adfs/oauth2/token", "mail.example.com", duplicate, encode_form(exchange())).status == 400,
	      "Case-variant duplicate headers rejected");
	check(f.app.handle("GET", "/adfs/oauth2/token", "mail.example.com", {}, {}).status == 404,
	      "Wrong method rejected");
	check(f.app.handle("GET", "/adfs/unknown", "mail.example.com", {}, {}).status == 404,
	      "Unknown endpoint rejected");
	check(f.app.handle("GET", "/adfs/.well-known/openid-configuration", "evil.example", {}, {}).status == 400,
	      "Foreign Host rejected");
	check(f.app.handle("GET", "/adfs/.well-known/openid-configuration", "evil.example",
	                   {{"Forwarded", "host=mail.example.com;proto=https"},
	                    {"X-Forwarded-Host", "mail.example.com"}}, {}).status == 400,
	            "Forwarded headers cannot authorize untrusted Host");
	f.transport_ok = false;
	r = f.app.handle("POST", "/adfs/oauth2/token", "mail.example.com", headers, encode_form(exchange()));
	check(r.status == 502 && r.body.find("SECRET") == r.body.npos, "Transport error is generic");
	f.transport_ok = true;
	f.status = 503;
	f.payload = parse_json(R"({"error":"temporarily_unavailable"})");
	check(f.app.handle("POST", "/adfs/oauth2/token", "mail.example.com", headers, encode_form(exchange())).status == 502,
	      "Unexpected upstream HTTP status mapped");
}

void dynamic_authority_and_downloads()
{
	auto cfg = configuration();
	cfg["authority"] = "auto";
	cfg.removeMember("resources");
	cfg["public_hosts"].append("*.mail.example.com");
	cfg["public_hosts"].append("mail.example.com:8443");
	cfg["thunderbird_client_id"] = "gromox-thunderbird";
	fixture f(cfg);
	check(f.app.authority("MAIL.EXAMPLE.COM:443") == "https://mail.example.com/adfs", "Host canonicalized");
	check(f.app.authority("tenant.mail.example.com") == "https://tenant.mail.example.com/adfs",
	      "Controlled wildcard Host accepted");
	check(f.app.authority("mail.example.com:8443") == "https://mail.example.com:8443/adfs",
	      "Allowlisted nondefault port retained in authority");
	check(f.app.resource_allowed("https://mail.example.com:8443/"),
	      "Allowlisted nondefault resource port accepted");
	for (auto host : {"evil.example", "example.com@evil.example", "a.b.mail.example.com",
	                 "mail.example.com.evil", "mail.example.com\r\nInjected: x"})
		rejected([&] { f.app.authority(host); }, "Untrusted authority rejected");
	check(f.app.resource_allowed("https://tenant.mail.example.com/"), "Allowed origin resource accepted");
	for (auto resource : {"http://mail.example.com/", "https://mail.example.com/path",
	                     "https://mail.example.com/?scope=admin", "https://evil.example/"})
		check(!f.app.resource_allowed(resource), "Dynamic resources limited to trusted HTTPS origins");
	auto p = authorize();
	p["scope"] = "openid https://tenant.mail.example.com//user_impersonation";
	check(f.app.translate(p, true)["scope"] == "openid gromox_mapi", "Dynamic host uses fixed backing scope");
	for (auto path : {"/oidc/", "/oidc/outlook.reg", "/oidc/thunderbird.xpi", "/oidc/client.json"}) {
		auto r = f.app.handle("GET", path, "mail.example.com", {}, {});
		check(r.status == 200 && !r.body.empty() && r.headers["X-Content-Type-Options"] == "nosniff",
		      "Provisioning endpoint integrated");
	}
	auto discovery = f.app.handle("GET", "/adfs/.well-known/openid-configuration", "mail.example.com",
	                            {{"Forwarded", "host=evil.example;proto=http"}, {"X-Forwarded-Host",
	                                  "evil.example"}}, {});
	check(parse_json(discovery.body)["authorization_endpoint"] == "https://mail.example.com/adfs/oauth2/authorize",
	      "Forwarded headers cannot replace trusted authority");
	auto r = f.app.handle("GET", "/oidc/outlook.reg", "mail.example.com", {}, {});
	check(r.headers["Content-Disposition"].starts_with("attachment"), "Registry attachment disposition");
	check(f.app.handle("GET", "/oidc/outlook.reg?host=evil.example", "mail.example.com", {}, {}).status == 404,
	      "Downloads reject query overrides");
}

/* Additional clients keep separate grants and security policy. */

void additional_clients()
{
	constexpr auto apple = "f8d98a96-0999-43f5-8af3-69971c7bb423";
	constexpr auto redirect = "com.apple.mobilemail://oauth-redirect";
	auto cfg = configuration(true, true);
	auto profile = parse_json(R"({"client_id":"f8d98a96-0999-43f5-8af3-69971c7bb423",
		"redirect_uris":["com.apple.mobilemail://oauth-redirect"],
		"keycloak_scopes":["gromox_eas"],"resource_permissions":["EAS.AccessAsUser.All"]})");
	cfg["clients"].append(profile);
	fixture f(cfg);
	auto outlook = authorize();
	outlook["scope"] = "openid EAS.AccessAsUser.All";
	rejected([&] { f.app.translate(outlook, true); }, "Outlook cannot request EAS profile permission");
	auto p = authorize();
	p["client_id"] = apple;
	p["redirect_uri"] = redirect;
	p["scope"] = "openid offline_access EAS.AccessAsUser.All";
	check(f.app.translate(p, true)["scope"] == "openid offline_access gromox_eas",
	      "Explicit mobile resource permission maps only its backing scopes");
	for (auto scope : {"openid https://mail.example.com/EAS.AccessAsUser.All",
	                  "openid https://mail.example.com//EAS.AccessAsUser.All"}) {
		p["scope"] = scope;
		check(f.app.translate(p, true)["scope"] == "openid gromox_eas", "Qualified mobile resource scope");
	}
	p["scope"] = "openid";
	p["resource"] = "https://mail.example.com/";
	check(f.app.translate(p, true)["scope"] == "openid gromox_eas", "Legacy mobile resource uses profile scope");
	const auto valid = p;
	for (const auto &[key, val] : parameters{
		{"client_id", "unknown"}, {"redirect_uri", broker_redirect}, {"state", ""},
		{"scope", "openid user_impersonation"}, {"claims", R"({"id_token":{"acr":{"essential":true}}})"},
		{"tbidv2", "binding-SECRET"}, {"windows_api_version", "2.0.1"},
		{"resource", "https://evil.example/"}, {"response_mode", "fragment"}}) {
		p = valid;
		p[key] = val;
		rejected([&] { f.app.translate(p, true); },
		      "Additional client cannot use Outlook exemptions or foreign scopes");
	}
	p = valid;
	p.erase("code_challenge");
	p.erase("code_challenge_method");
	rejected([&] { f.app.translate(p, true); }, "Additional clients require PKCE by default");
	p = valid;
	p["response_mode"] = "form_post";
	check(f.app.translate(p, true)["response_mode"] == "form_post", "Mobile form_post with PKCE");
	/* Outlook for iOS and Android: the Outlook client with its mobile redirect and PKCE. */
	auto mobile_outlook = authorize();
	mobile_outlook["redirect_uri"] = "msauth.com.microsoft.Outlook://auth";
	check(f.app.translate(mobile_outlook, true)["scope"] == "openid profile gromox_mapi" &&
	      f.app.translate(mobile_outlook, true)["redirect_uri"] == mobile_outlook["redirect_uri"],
	      "Outlook mobile redirect uses the standard code flow of the Outlook profile");
	p = valid;
	p["claims"] = R"({"access_token":{"xms_cc":{"values":["cp1"]}}})";
	check(!f.app.translate(p, true).count("claims"), "Mobile capability claim consumed, not forwarded");
	/* iOS Mail selects the resource through a scope and uses the v2.0 endpoints. */
	p = valid;
	p.erase("resource");
	p["scope"] = "openid offline_access https://mail.example.com/EAS.AccessAsUser.All";
	p["display"] = "ios";
	p["ui_locales"] = "en-de";
	p["login_hint"] = "alice@example.com";
	auto ios = f.app.translate(p, true);
	check(ios["scope"] == "openid offline_access gromox_eas" && !ios.count("display") &&
	      ios["ui_locales"] == "en-de" && ios["login_hint"] == p["login_hint"],
	      "iOS Mail request translated, display hint consumed");
	p["display"] = "a b";
	rejected([&] { f.app.translate(p, true); }, "Malformed display hint rejected");
	p.erase("display");
	auto r = f.app.handle("GET", "/adfs/oauth2/v2.0/authorize?" + encode_form(p), "mail.example.com", {}, {});
	check(r.status == 302 && r.location.starts_with(f.document["authorization_endpoint"].asString() + "?"),
	      "v2.0 authorize endpoint shares the implementation");
	check(f.app.handle("GET", "/adfs/oauth2/v3.0/authorize?" + encode_form(p), "mail.example.com", {}, {}).status == 404,
	      "Other endpoint versions stay unknown");
	p = exchange();
	p["client_id"] = apple;
	p["redirect_uri"] = redirect;
	p["scope"] = "openid EAS.AccessAsUser.All";
	f.granted("openid gromox_eas");
	check(f.app.token(p).second["scope"] == p["scope"] && f.sent["scope"] == "openid gromox_eas",
	      "Mobile token aliases restored");
	check(f.app.handle("POST", "/adfs/oauth2/v2.0/token", "mail.example.com",
	      {{"content-type", "application/x-www-form-urlencoded"}}, encode_form(p)).status == 200,
	      "v2.0 token endpoint shares the implementation");
	f.granted("openid gromox_mapi");
	rejected([&] { f.app.token(p); }, "Outlook grant cannot satisfy EAS profile");
	p["scope"] = "openid EAS.AccessAsUser.All https://mail.example.com/.default";
	rejected([&] { f.app.translate(p); }, "Mixed profile aliases rejected");
	p["scope"] = "openid EAS.AccessAsUser.All";
	p.erase("scope");
	f.granted("openid gromox_eas");
	check(!f.app.token(p).second.isMember("scope") && !f.sent.count("scope"),
	      "Mobile code inherits original scope grant");
	p.erase("code");
	p.erase("code_verifier");
	p["grant_type"] = "refresh_token";
	p["refresh_token"] = "refresh-SECRET";
	check(!f.app.token(p).second.isMember("scope"), "Mobile refresh inherits profile scope grant");
	f.granted("openid gromox_mapi");
	rejected([&] { f.app.token(p); }, "Every mobile refresh requires EAS backing scope");
	p["scope"] = "openid";
	check(f.app.translate(p)["scope"] == "openid", "WAM identity-only refresh exception does not extend to mobile");
	p["tbidv2"] = "binding-SECRET";
	rejected([&] { f.app.translate(p); }, "Mobile token binding cannot use Outlook unbound option");
	cfg["clients"][0]["require_pkce"] = false;
	fixture optional(cfg);
	p = valid;
	p.erase("code_challenge");
	p.erase("code_challenge_method");
	p.erase("scope");
	check(optional.app.translate(p, true)["scope"] == "openid profile email gromox_eas",
	      "Explicit scope-less mobile code option requires allowed resource");
	for (auto key : {"nonce", "state", "resource"}) {
		auto invalid = p;
		invalid.erase(key);
		rejected([&] { optional.app.translate(invalid, true); },
		      "Unchallenged mobile authorization requires integrity and resource fields");
	}
	for (const auto &[key, val] : parameters{
		{"code_challenge", std::string(43, 'X')}, {"code_challenge_method", "S256"}}) {
		auto invalid = p;
		invalid[key] = val;
		rejected([&] { optional.app.translate(invalid, true); }, "Mobile partial PKCE cannot downgrade");
	}
	p = native_exchange();
	p["client_id"] = apple;
	p["redirect_uri"] = redirect;
	check(!optional.app.translate(p).count("code_verifier"), "Explicit mobile code option permits absent verifier");
	p["code_verifier"] = "";
	rejected([&] { optional.app.translate(p); }, "Mobile empty verifier rejected");
	cfg["clients"][0]["require_pkce"] = "false";
	rejected([&] { bridge b(cfg); }, "Mobile PKCE option strictly typed");
	cfg["clients"][0] = profile;
	cfg["clients"].append(profile);
	rejected([&] { bridge b(cfg); }, "Duplicate mobile client rejected");
	cfg["clients"] = Json::arrayValue;
	profile["client_id"] = outlook_client;
	cfg["clients"].append(profile);
	rejected([&] { bridge b(cfg); }, "Outlook client cannot be overridden");
}
}

/* Discovery happens on first use and is retried after the throttle window. */
static void lazy_discovery()
{
	auto cfg = configuration(true);
	bool reachable = false;
	bridge app(cfg, [&](const std::string &, const std::string *, oidc_http_response &out) {
		out.status = 200;
		out.body = gromox::json_to_str(metadata(cfg));
		return reachable;
	});
	auto r = app.handle("GET", "/adfs/.well-known/openid-configuration", "mail.example.com", {}, {});
	check(r.status == 503 && r.body == "{\"error\":\"temporarily_unavailable\"}", "Unreachable issuer answers 503");
	reachable = true;
	r = app.handle("GET", "/adfs/.well-known/openid-configuration", "mail.example.com", {}, {});
	check(r.status == 503, "Discovery retry is throttled");
	r = app.handle("GET", "/adfs/oauth2/authorize?" + encode_form(parameters{{"client_id", "other"}}), "mail.example.com", {}, {});
	check(r.status == 400, "Invalid requests are rejected without discovery");
	discovery_retry = std::chrono::seconds(0);
	r = app.handle("GET", "/adfs/.well-known/openid-configuration", "mail.example.com", {}, {});
	check(r.status == 200, "Discovery recovers after the retry window");
	discovery_retry = std::chrono::seconds(10);
}

int main() try
{
	configuration_and_discovery();
	lazy_discovery();
	authorization_policy();
	native_policy();
	binding_policy();
	grant_validation();
	parsing_and_http();
	dynamic_authority_and_downloads();
	additional_clients();
	std::cout << checks << " OAuth bridge checks passed\n";
	return 0;
} catch (const std::exception &error) {
	std::cerr << "OAuth bridge test failure: " << error.what() << '\n';
	return 1;
}
