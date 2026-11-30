// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.

/* Exercise the actual verifier with signed tokens and a deterministic IdP. */
#ifdef HAVE_CONFIG_H
#	include "config.h"
#endif
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>
#include <json/value.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30000000L
#	include <openssl/core_names.h>
#endif
#include <gromox/cryptoutil.hpp>
#include <gromox/json.hpp>
#include <gromox/plugin.hpp>
#include <gromox/util.hpp>
#include "../exch/oidc_adaptor.hpp"
#include "../exch/oidc_http.hpp"

using namespace gromox;

static unsigned int checks;

static void check(bool ok, const char *description)
{
	++checks;
	if (!ok)
		throw std::runtime_error(description);
}

static std::string encode(std::string_view input)
{
	auto result = base64_encode(input);
	result.erase(result.find_last_not_of('=') + 1);
	std::replace(result.begin(), result.end(), '+', '-');
	std::replace(result.begin(), result.end(), '/', '_');
	return result;
}

static std::unique_ptr<EVP_PKEY, sslfree> generate_key()
{
	std::unique_ptr<EVP_PKEY_CTX, sslfree> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
	check(ctx != nullptr, "RSA keygen context");
	check(EVP_PKEY_keygen_init(ctx.get()) == 1 &&
	      EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 2048) == 1, "RSA keygen init");
	EVP_PKEY *key = nullptr;
	check(EVP_PKEY_keygen(ctx.get(), &key) == 1, "RSA keygen");
	return std::unique_ptr<EVP_PKEY, sslfree>(key);
}

static std::string bn_encode(const BIGNUM *bn)
{
	std::string binary(BN_num_bytes(bn), '\0');
	BN_bn2bin(bn, reinterpret_cast<unsigned char *>(binary.data()));
	return encode(binary);
}

static Json::Value public_jwk(EVP_PKEY *key, const char *kid, const char *alg = "RS256")
{
	Json::Value result(Json::objectValue);
	result["kid"] = kid;
	result["kty"] = "RSA";
	result["use"] = "sig";
	result["alg"] = alg;
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30000000L
	BIGNUM *n_raw = nullptr, *e_raw = nullptr;
	check(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n_raw) == 1 &&
	      EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e_raw) == 1, "export RSA key");
	std::unique_ptr<BIGNUM, sslfree> n(n_raw), e(e_raw);
	result["n"] = bn_encode(n.get());
	result["e"] = bn_encode(e.get());
#else
	const RSA *rsa = EVP_PKEY_get0_RSA(key);
	const BIGNUM *n, *e;
	RSA_get0_key(rsa, &n, &e, nullptr);
	result["n"] = bn_encode(n);
	result["e"] = bn_encode(e);
#endif
	return result;
}

static Json::Value header(const char *kid = "first", const char *alg = "RS256")
{
	Json::Value result(Json::objectValue);
	result["alg"] = alg;
	result["kid"] = kid;
	return result;
}

static Json::Value claims()
{
	Json::Value result(Json::objectValue);
	result["iss"] = "https://idp.example/realms/mail";
	result["aud"] = "https://mail.example/";
	result["exp"] = Json::Int64(time(nullptr)) + 3600;
	result["nbf"] = Json::Int64(time(nullptr)) - 30;
	result["email"] = "user@example.com";
	return result;
}

static std::string sign_segments(EVP_PKEY *key, const std::string &input,
    const EVP_MD *md = EVP_sha256())
{
	std::unique_ptr<EVP_MD_CTX, sslfree> ctx(EVP_MD_CTX_create());
	check(ctx != nullptr && EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, key) == 1 &&
	      EVP_DigestSignUpdate(ctx.get(), input.data(), input.size()) == 1, "sign JWT");
	size_t size = 0;
	check(EVP_DigestSignFinal(ctx.get(), nullptr, &size) == 1, "signature size");
	std::string signature(size, '\0');
	check(EVP_DigestSignFinal(ctx.get(), reinterpret_cast<unsigned char *>(signature.data()),
	      &size) == 1, "signature output");
	signature.resize(size);
	return input + "." + encode(signature);
}

static std::string sign_raw(EVP_PKEY *key, const std::string &head,
    const std::string &payload, const EVP_MD *md = EVP_sha256())
{
	return sign_segments(key, encode(head) + "." + encode(payload), md);
}

static std::string sign(EVP_PKEY *key, const Json::Value &payload,
    const Json::Value &head = header(), const EVP_MD *md = EVP_sha256())
{
	return sign_raw(key, json_to_str(head), json_to_str(payload), md);
}

static bool accepts(const std::string &token)
{
	std::string username = "previous-user", error;
	bool accepted = oidc_verify_jwt(token, username, error);
	check(accepted ? !username.empty() && error.empty() : username.empty() && !error.empty(),
	      "verifier output must clear previous identity on failure");
	return accepted;
}

struct fake_idp {
	std::string jwks, discovery;
	unsigned int requests = 0;
	bool fail = false;
};
static fake_idp idp;

static bool fake_get(const std::string &url, std::string &body)
{
	++idp.requests;
	if (idp.fail)
		return false;
	if (url == "https://idp.example/realms/mail/.well-known/openid-configuration")
		body = idp.discovery;
	else if (url == "https://idp.example/keys")
		body = idp.jwks;
	else
		return false;
	return true;
}

static void set_keys(std::initializer_list<Json::Value> keys)
{
	Json::Value document(Json::objectValue);
	document["keys"] = Json::Value(Json::arrayValue);
	for (const auto &key : keys)
		document["keys"].append(key);
	idp.jwks = json_to_str(document);
}

static time_point fake_clock = tp_now();
static time_point fake_now()
{
	return fake_clock;
}
static const oidc_config default_cfg;

static void reset(const Json::Value &key, const char *jwks_uri = "")
{
	oidc_config cfg;
	cfg.issuer = "https://idp.example/realms/mail";
	cfg.audiences = {"https://mail.example/"};
	cfg.jwks_uri = jwks_uri;
	/* Exercise the fallback mechanism, which is disabled by default. */
	cfg.userid_claim = "email";
	cfg.userid_claim_fallback = {"preferred_username"};
	cfg.http_get = fake_get;
	cfg.now = fake_now;
	idp = {};
	Json::Value discovery(Json::objectValue);
	discovery["issuer"] = cfg.issuer;
	discovery["jwks_uri"] = "https://idp.example/keys";
	idp.discovery = json_to_str(discovery);
	set_keys({key});
	oidc_verifier_apply(std::move(cfg));
}

static void allow_refresh()
{
	fake_clock += default_cfg.jwks_refresh_min + std::chrono::seconds(1);
}

static void expire_cache()
{
	fake_clock += default_cfg.jwks_cache_lifetime + std::chrono::seconds(1);
}

static void test_claims(EVP_PKEY *key, const Json::Value &jwk)
{
	reset(jwk);
	check(accepts(sign(key, claims())), "valid signed JWT");
	check(idp.requests == 2, "first token fetches discovery and JWKS");
	auto p = claims();
	p["typ"] = "Bearer";
	check(accepts(sign(key, p)), "Keycloak access token type");
	for (const auto &value : {Json::Value("Refresh"), Json::Value("ID"),
	     Json::Value(123), Json::Value()}) {
		p["typ"] = value;
		check(!accepts(sign(key, p)), "non-access token purpose rejected");
	}
	for (const auto *binding : {"jkt", "x5t#S256", "tbh"}) {
		p = claims();
		p["cnf"][binding] = "confirmed-key-thumbprint";
		check(!accepts(sign(key, p)), "signed proof-of-possession token is not a bearer token");
	}
	for (const auto &value : {Json::Value(), Json::Value(false), Json::Value("key"),
	     Json::Value(Json::arrayValue), Json::Value(Json::objectValue)}) {
		p = claims();
		p["cnf"] = value;
		check(!accepts(sign(key, p)), "any confirmation claim requires unsupported binding validation");
	}
	p = claims();
	p.removeMember("exp");
	check(!accepts(sign(key, p)), "exp is mandatory");
	for (const auto &value : {Json::Value(), Json::Value(false), Json::Value(0),
	     Json::Value(-1), Json::Value(1.5), Json::Value("9999999999"),
	     Json::Value(Json::arrayValue), Json::Value(Json::objectValue),
	     Json::Value(Json::UInt64(-1))}) {
		p = claims();
		p["exp"] = value;
		check(!accepts(sign(key, p)), "exp rejects incorrect type/range");
	}
	p = claims();
	p["exp"] = Json::Int64(time(nullptr)) - 120;
	check(!accepts(sign(key, p)), "expired JWT");
	p["exp"] = Json::Int64(time(nullptr)) - 10;
	check(accepts(sign(key, p)), "expiry clock tolerance");
	p["exp"] = std::numeric_limits<Json::Int64>::max();
	check(accepts(sign(key, p)), "large positive exp does not overflow skew arithmetic");
	for (const auto &value : {Json::Value(), Json::Value(true), Json::Value(-1),
	     Json::Value(1.0), Json::Value("0"), Json::Value(Json::objectValue)}) {
		p = claims();
		p["nbf"] = value;
		check(!accepts(sign(key, p)), "nbf rejects incorrect type/range");
	}
	p = claims();
	p["nbf"] = Json::Int64(time(nullptr)) + 120;
	check(!accepts(sign(key, p)), "future nbf");
	p["nbf"] = Json::Int64(time(nullptr)) + 10;
	check(accepts(sign(key, p)), "nbf clock tolerance");
	p.removeMember("nbf");
	check(accepts(sign(key, p)), "nbf is optional");
	for (const auto &value : {Json::Value(), Json::Value(false), Json::Value(1),
	     Json::Value("https://other.example/realms/mail"), Json::Value(Json::arrayValue)}) {
		p = claims();
		p["iss"] = value;
		check(!accepts(sign(key, p)), "issuer exact string match");
	}
	for (const auto &value : {Json::Value(), Json::Value(true), Json::Value(1),
	     Json::Value("different-audience"), Json::Value(Json::arrayValue)}) {
		p = claims();
		p["aud"] = value;
		check(!accepts(sign(key, p)), "audience is mandatory and must match");
	}
	p = claims();
	p["aud"] = Json::Value(Json::arrayValue);
	p["aud"].append("other-audience");
	p["aud"].append("https://mail.example/");
	check(accepts(sign(key, p)), "matching audience array");
	p["aud"].append(1);
	check(!accepts(sign(key, p)), "mixed-type audience array is invalid");
	p = claims();
	p.removeMember("email");
	check(!accepts(sign(key, p)), "username claim is required");
	p["preferred_username"] = "fallback@example.com";
	check(accepts(sign(key, p)), "configured username fallback");
	p["email"] = std::string("victim@example.com\0suffix", 25);
	check(!accepts(sign(key, p)), "username cannot contain NUL");
	check(idp.requests == 2, "claim checks do not refetch keys");
}

static void test_malformed(EVP_PKEY *key, const Json::Value &jwk)
{
	reset(jwk);
	check(accepts(sign(key, claims())), "prime malformed input key cache");
	for (const auto &value : {Json::Value(), Json::Value(true), Json::Value(42),
	     Json::Value("text"), Json::Value(Json::arrayValue)}) {
		check(!accepts(sign(key, value)), "payload must be object");
		check(!accepts(sign(key, claims(), value)), "header must be object");
		auto h = header();
		h["alg"] = value;
		check(!accepts(sign(key, claims(), h)), "algorithm must be supported string");
		h = header();
		h["kid"] = value;
		check(!accepts(sign(key, claims(), h)), "key ID must be known nonempty string");
	}
	for (const char *field : {"crit", "b64"}) {
		auto h = header();
		h[field] = Json::Value(Json::arrayValue);
		check(!accepts(sign(key, claims(), h)), "unsupported JOSE extension rejected");
	}
	auto p = json_to_str(claims());
	check(!accepts(sign_raw(key, "{\"kid\":\"first\",\"alg\":\"none\",\"alg\":\"RS256\"}", p)),
	      "duplicate JSON header members");
	check(!accepts(sign_raw(key, json_to_str(header()), "{\"exp\":1," + p.substr(1))),
	      "duplicate JSON claim members");
	check(!accepts(sign_raw(key, "{/* comment */\"kid\":\"first\",\"alg\":\"RS256\"}", p)),
	      "JSON comments are not accepted");
	check(!accepts(sign_raw(key, "{\"kid\":\"first\",\"alg\":\"RS256\",}", p)),
	      "JSON trailing commas are not accepted");
	check(!accepts(sign_raw(key, json_to_str(header()), p + " {}")), "trailing JSON input");
	check(!accepts(sign_raw(key, "[]", p)), "array header");
	for (const char *token : {"", "x", "x.y", "x.y.z.w", "..", "e30.e30.===="})
		check(!accepts(token), "malformed compact JWT");
	check(!accepts(std::string(64 * 1024 + 1, 'x')), "JWT size limit");
	auto token = sign(key, claims());
	auto split = token.find('.');
	auto padded = token;
	padded.insert(split, "=");
	check(!accepts(padded), "base64url padding forbidden");
	padded = token;
	padded.insert(split, "\n");
	check(!accepts(padded), "base64url whitespace forbidden");
	/* Nonzero unused trailing bits, validly signed over the altered text */
	static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	for (const char *pad : {"a", "aa"}) {
		auto c = claims();
		c["pad"] = pad;
		auto body = encode(json_to_str(c));
		if (body.size() % 4 == 0)
			continue;
		auto idx = strchr(alphabet, body.back()) - alphabet;
		body.back() = alphabet[idx ^ 1];
		check(!accepts(sign_segments(key, encode(json_to_str(header())) + "." + body)),
		      "noncanonical base64url rejected");
	}
}

static void test_keys(EVP_PKEY *first, EVP_PKEY *second,
    const Json::Value &jwk1, const Json::Value &jwk2)
{
	reset(jwk1);
	check(accepts(sign(first, claims())), "prime signature test cache");
	check(!accepts(sign(second, claims())), "wrong RSA signature rejected");
	check(!accepts(sign(first, claims(), header("first", "RS384"), EVP_sha384())),
	      "JWK algorithm binds use of key");
	check(idp.requests == 2, "bad signature/algorithm cannot force network refresh");
	auto unrestricted = jwk1;
	unrestricted.removeMember("alg");
	reset(unrestricted);
	check(accepts(sign(first, claims(), header("first", "RS384"), EVP_sha384())), "RS384 signature");
	check(accepts(sign(first, claims(), header("first", "RS512"), EVP_sha512())), "RS512 signature");
	auto operations = jwk1;
	operations["key_ops"] = Json::Value(Json::arrayValue);
	operations["key_ops"].append("verify");
	reset(operations);
	check(accepts(sign(first, claims())), "verification-only JWK operations");
	for (const auto &field : {"use", "alg", "kty", "kid", "n", "e", "key_ops"}) {
		auto invalid = jwk1;
		invalid[field] = Json::Value(Json::objectValue);
		reset(invalid);
		check(!accepts(sign(first, claims())), "malformed JWK field rejected without exception");
	}
	for (const auto &use : {"enc", ""}) {
		auto invalid = jwk1;
		invalid["use"] = use;
		reset(invalid);
		check(!accepts(sign(first, claims())), "encryption key cannot verify signature");
	}
	reset(jwk1);
	set_keys({jwk1, jwk1});
	check(!accepts(sign(first, claims())), "ambiguous key IDs rejected");
	reset(jwk1);
	idp.jwks = "[]";
	check(!accepts(sign(first, claims())), "JWKS must be object");
	reset(jwk1);
	set_keys({jwk1, Json::Value(123), jwk2});
	check(accepts(sign(second, claims(), header("second"))), "valid key beside malformed entry");
}

static void test_rotation(EVP_PKEY *first, EVP_PKEY *second,
    const Json::Value &jwk1, const Json::Value &jwk2)
{
	auto old_token = sign(first, claims());
	auto new_token = sign(second, claims(), header("second"));
	reset(jwk1);
	check(accepts(old_token), "initial key fetched");
	set_keys({jwk2});
	for (unsigned int i = 0; i < 20; ++i)
		check(!accepts(new_token), "unknown key throttled after successful fetch");
	check(idp.requests == 2, "successful fetch has refresh minimum");
	allow_refresh();
	check(accepts(new_token), "rotation refresh accepts new key");
	check(!accepts(old_token), "rotation removes previous key");
	check(idp.requests == 3, "old key cannot immediately trigger second refresh");
	set_keys({});
	expire_cache();
	check(!accepts(new_token), "empty JWKS revokes all old keys");
	reset(jwk1);
	check(accepts(old_token), "prime cache expiry test");
	idp.fail = true;
	check(accepts(old_token), "cached key usable until bounded expiry");
	expire_cache();
	check(!accepts(old_token), "expired cache fails closed during IdP outage");
	for (unsigned int i = 0; i < 20; ++i)
		check(!accepts(old_token), "failed refresh throttled");
	check(idp.requests == 3, "failed fetch has refresh minimum");
	idp.fail = false;
	allow_refresh();
	check(accepts(old_token), "recovery after failure and rate-limit interval");
	reset(jwk1);
	check(accepts(old_token), "prime concurrent refresh test");
	set_keys({jwk2});
	allow_refresh();
	std::vector<std::thread> workers;
	std::vector<int> accepted(16);
	for (size_t i = 0; i < accepted.size(); ++i)
		workers.emplace_back([&, i]() {
			std::string name, error;
			accepted[i] = oidc_verify_jwt(new_token, name, error);
		});
	for (auto &thread : workers)
		thread.join();
	check(std::find(accepted.begin(), accepted.end(), 0) == accepted.end(),
	      "concurrent requests see a complete refreshed key set");
	check(idp.requests == 3, "concurrent unknown key causes only one refresh");
}

static void test_discovery(EVP_PKEY *key, const Json::Value &jwk)
{
	for (const char *body : {"[]", "{}",
	     "{\"issuer\":123,\"jwks_uri\":\"https://idp.example/keys\"}",
	     "{\"issuer\":\"https://other.example\",\"jwks_uri\":\"https://idp.example/keys\"}",
	     "{\"issuer\":\"https://idp.example/realms/mail\",\"jwks_uri\":\"http://idp.example/keys\"}"}) {
		reset(jwk);
		idp.discovery = body;
		check(!accepts(sign(key, claims())), "invalid discovery metadata");
		check(!accepts(sign(key, claims())), "discovery failure remains throttled");
		check(idp.requests == 1, "discovery failure rate limit");
	}
	reset(jwk, "https://idp.example/keys");
	check(accepts(sign(key, claims())), "explicit JWKS URI");
	check(idp.requests == 1, "explicit JWKS URI skips discovery");
	for (const char *url : {"http://example.com", "file:///tmp/key", "https://",
	     "https:///keys", "https://name:secret@example.com/keys", "https://example.com/#fragment",
	     "https://example.com/\nkeys", "https://example.com\\@evil.com"})
		check(!oidc_https_url(url), "unsafe URL rejected");
	check(oidc_https_url("https://example.com/keys?version=2"), "JWKS query string allowed");
	check(!oidc_https_url("https://example.com/realm?version=2", true), "issuer query string rejected");
}

/* Temporary config directory, removed also when a check throws. */
struct config_dir {
	std::string dir, filename;
	~config_dir();
};

config_dir::~config_dir()
{
	if (dir.empty())
		return;
	unlink(filename.c_str());
	rmdir(dir.c_str());
}

static int configure(const config_dir &cd, const char *text)
{
	std::ofstream file(cd.filename);
	file << text;
	file.close();
	oidc_config cfg;
	return oidc_verifier_load(cd.dir.c_str(), cfg);
}

static void test_config()
{
	auto tmpdir = getenv("TMPDIR");
	std::string path = tmpdir != nullptr && *tmpdir != '\0' ? tmpdir : "/tmp";
	path += "/gromox-oidc-test-XXXXXX";
	check(mkdtemp(path.data()) != nullptr, "temporary config directory");
	config_dir cd;
	cd.dir = path;
	cd.filename = cd.dir + "/gromox.cfg";
	check(configure(cd, "") == 0, "empty config stays idle");
	check(configure(cd, "oidc_jwks_uri = https://idp.example/keys\n") < 0, "issuer is required");
	check(configure(cd, "oidc_issuer = https://idp.example/realms/mail\n") < 0, "audience is required");
	check(configure(cd, "oidc_issuer = http://idp.example/realms/mail\noidc_audiences = mail\n") < 0,
	      "HTTPS issuer is required");
	check(configure(cd, "oidc_issuer = https://idp.example/realms/mail\noidc_audiences = mail\n"
	                "oidc_jwks_refresh_min = 1h\noidc_jwks_cache_lifetime = 5min\n") < 0,
	      "cache lifetime cannot be shorter than refresh minimum");
	check(configure(cd, "oidc_issuer = https://idp.example/realms/mail\noidc_audiences = mail\n") == 1,
	      "complete configuration accepted");
}

int main(int argc, char **argv) try
{
	check(SVC_oidc_adaptor(PLUGIN_EARLY_INIT, {}), "early initialization never fails");
#ifdef HAVE_CURL
	check(oidc_http_init() && oidc_http_init(), "curl initialization is idempotent");
#else
	check(!oidc_http_init(), "no-curl initialization fails closed");
	std::string unavailable = "stale";
	check(!oidc_https_get("https://idp.example/keys", "", unavailable) && unavailable.empty(),
	      "no-curl transport fails closed without stale output");
#endif
	if (argc == 4 && strcmp(argv[1], "--verify") == 0) {
		/* Integration probe: token arrives on stdin, never argv or logs. */
		oidc_config cfg;
		cfg.issuer = argv[2];
		cfg.audiences = gx_split_ws(argv[3]);
		if (!oidc_https_url(cfg.issuer, true) || cfg.audiences.empty())
			return EXIT_FAILURE;
		oidc_verifier_apply(std::move(cfg));
		std::string token, name, error;
		std::getline(std::cin, token);
		if (!oidc_verify_jwt(token, name, error)) {
			std::cerr << error << '\n';
			return EXIT_FAILURE;
		}
		std::cout << "OIDC signature, issuer, audience, time and identity claims verified\n";
		return EXIT_SUCCESS;
	}
	check(argc == 1, "usage: oidc [--verify issuer 'audience ...']");
	auto first = generate_key(), second = generate_key();
	auto jwk1 = public_jwk(first.get(), "first"), jwk2 = public_jwk(second.get(), "second");
	test_claims(first.get(), jwk1);
	test_malformed(first.get(), jwk1);
	test_keys(first.get(), second.get(), jwk1, jwk2);
	test_rotation(first.get(), second.get(), jwk1, jwk2);
	test_discovery(first.get(), jwk1);
	test_config();
	std::cout << "OIDC regression tests passed (" << checks << " checks)\n";
	return EXIT_SUCCESS;
} catch (const std::exception &e) {
	std::cerr << "OIDC test failed: " << e.what() << '\n';
	return EXIT_FAILURE;
}
