// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.

/* OIDC access-token verification for mail protocols, separate from PHP-MAPI SSO. */

#ifdef HAVE_CONFIG_H
#	include "config.h"
#endif
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <json/value.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30000000L
#	include <openssl/core_names.h>
#	include <openssl/param_build.h>
#endif
#include <gromox/algorithm.hpp>
#include <gromox/authmgr.hpp>
#include <gromox/clock.hpp>
#include <gromox/config_file.hpp>
#include <gromox/cryptoutil.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/plugin.hpp>
#include <gromox/svc_common.h>
#include <gromox/util.hpp>
#include "oidc_adaptor.hpp"
#include "oidc_http.hpp"

using namespace gromox;
using namespace std::string_literals;
DECLARE_SVC_API(,);

namespace {

struct jwk_entry {
	std::string kid, alg;
	std::unique_ptr<EVP_PKEY, sslfree> pkey;
};

}

static oidc_config g_cfg;
static std::mutex g_refresh_mtx;
static std::shared_mutex g_jwks_mtx;
static std::vector<jwk_entry> g_jwks;
/* Attempt time and discovered URI are protected by g_refresh_mtx. */
static time_point g_jwks_last_attempt;
static std::string g_discovered_jwks_uri;
/* Success time is protected by g_jwks_mtx, like the keys it describes. */
static time_point g_jwks_last_success;
static bool g_initialized;

static constexpr cfg_directive gromox_cfg_defaults[] = {
	{"oidc_audiences", ""},
	{"oidc_ca_path", ""},
	{"oidc_clock_skew", "60s", CFG_TIME, "0s", "5min"},
	{"oidc_issuer", ""},
	{"oidc_jwks_cache_lifetime", "5min", CFG_TIME, "30s", "1h"},
	{"oidc_jwks_refresh_min", "30s", CFG_TIME, "5s", "1h"},
	{"oidc_jwks_uri", ""},
	{"oidc_userid_claim", "preferred_username"},
	{"oidc_userid_claim_fallback", ""},
	CFG_TABLE_END,
};

/* JWT/JWK base64url is unpadded and must have zero unused trailing bits. */
static std::string b64url_decode(std::string s)
{
	if (s.empty() || s.size() % 4 == 1)
		return {};
	static constexpr char alphabet[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	unsigned int last = 0;
	for (unsigned char c : s) {
		auto p = c != '\0' ? strchr(alphabet, c) : nullptr;
		if (p == nullptr)
			return {};
		last = p - alphabet;
	}
	if ((s.size() % 4 == 2 && (last & 15) != 0) ||
	    (s.size() % 4 == 3 && (last & 3) != 0))
		return {};
	std::replace(s.begin(), s.end(), '-', '+');
	std::replace(s.begin(), s.end(), '_', '/');
	s.insert(s.size(), (4 - s.size() % 4) % 4, '=');
	return base64_decode(std::move(s));
}

static std::unique_ptr<EVP_PKEY, sslfree>
rsa_pkey_from_jwk(const std::string &n_b64url, const std::string &e_b64url)
{
	auto n_bin = b64url_decode(n_b64url);
	auto e_bin = b64url_decode(e_b64url);
	if (n_bin.size() < 256 || n_bin.size() > 1024 ||
	    e_bin.empty() || e_bin.size() > 8 || n_bin[0] == '\0' || e_bin[0] == '\0')
		return nullptr;
	std::unique_ptr<BIGNUM, sslfree> n_bn(BN_bin2bn(reinterpret_cast<const unsigned char *>(n_bin.data()),
		n_bin.size(), nullptr));
	std::unique_ptr<BIGNUM, sslfree> e_bn(BN_bin2bn(reinterpret_cast<const unsigned char *>(e_bin.data()),
		e_bin.size(), nullptr));
	if (n_bn == nullptr || e_bn == nullptr || BN_num_bits(n_bn.get()) < 2048 ||
	    !BN_is_odd(n_bn.get()) || !BN_is_odd(e_bn.get()) ||
	    BN_cmp(e_bn.get(), BN_value_one()) <= 0)
		return nullptr;
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30000000L
	std::unique_ptr<OSSL_PARAM_BLD, sslfree> bld(OSSL_PARAM_BLD_new());
	if (bld == nullptr ||
	    !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, n_bn.get()) ||
	    !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, e_bn.get()))
		return nullptr;
	std::unique_ptr<OSSL_PARAM, sslfree> params(OSSL_PARAM_BLD_to_param(bld.get()));
	if (params == nullptr)
		return nullptr;
	std::unique_ptr<EVP_PKEY_CTX, sslfree> ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
	if (ctx == nullptr || EVP_PKEY_fromdata_init(ctx.get()) <= 0)
		return nullptr;
	EVP_PKEY *raw = nullptr;
	if (EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) <= 0)
		return nullptr;
	return std::unique_ptr<EVP_PKEY, sslfree>(raw);
#else
	std::unique_ptr<RSA, sslfree> rsa(RSA_new());
	if (rsa == nullptr || RSA_set0_key(rsa.get(), n_bn.get(), e_bn.get(), nullptr) != 1)
		return nullptr;
	n_bn.release();
	e_bn.release();
	std::unique_ptr<EVP_PKEY, sslfree> pk(EVP_PKEY_new());
	if (pk == nullptr || EVP_PKEY_assign_RSA(pk.get(), rsa.get()) != 1)
		return nullptr;
	rsa.release();
	return pk;
#endif
}

static bool http_get(const std::string &url, std::string &out)
{
	if (!oidc_https_url(url))
		return false;
	if (g_cfg.http_get != nullptr)
		return g_cfg.http_get(url, out);
	if (oidc_https_get(url, g_cfg.ca_path, out))
		return true;
	mlog(LV_WARN, "oidc_adaptor: HTTPS request to %s failed", url.c_str());
	return false;
}

/* Caller holds g_refresh_mtx. g_cfg remains immutable after initialization. */
static bool resolve_jwks_uri(std::string &uri)
{
	if (!g_cfg.jwks_uri.empty()) {
		uri = g_cfg.jwks_uri;
		return true;
	}
	if (!g_discovered_jwks_uri.empty()) {
		uri = g_discovered_jwks_uri;
		return true;
	}
	auto disc = g_cfg.issuer;
	if (disc.back() != '/')
		disc += '/';
	disc += ".well-known/openid-configuration";
	std::string body;
	if (!http_get(disc, body))
		return false;
	Json::Value root;
	if (!oidc_parse_object(body, root) || !root["issuer"].isString() ||
	    root["issuer"].asString() != g_cfg.issuer || !root["jwks_uri"].isString())
		return false;
	uri = root["jwks_uri"].asString();
	if (!oidc_https_url(uri))
		return false;
	g_discovered_jwks_uri = uri;
	return true;
}

static bool rsa_sha_alg(const std::string &alg)
{
	return alg == "RS256" || alg == "RS384" || alg == "RS512";
}

static bool fetch_jwks()
{
	std::lock_guard refresh_lk(g_refresh_mtx);
	auto now = g_cfg.now();
	if (g_jwks_last_attempt != time_point{} &&
	    now - g_jwks_last_attempt < g_cfg.jwks_refresh_min)
		return false;
	/* Throttle both successes and failures, including discovery failures. */
	g_jwks_last_attempt = now;
	std::string uri;
	if (!resolve_jwks_uri(uri))
		return false;
	std::string body;
	Json::Value root;
	if (!http_get(uri, body) || !oidc_parse_object(body, root) ||
	    !root["keys"].isArray() || root["keys"].size() > 128) {
		/* The key set may have moved, so the next attempt repeats discovery. */
		g_discovered_jwks_uri.clear();
		mlog(LV_WARN, "oidc_adaptor: no usable JWKS document from %s", uri.c_str());
		return false;
	}
	std::vector<jwk_entry> new_jwks;
	for (const auto &k : root["keys"]) {
		if (!k.isObject() || !k["kty"].isString() || k["kty"].asString() != "RSA" ||
		    !k["kid"].isString() || k["kid"].asString().empty() ||
		    k["kid"].asString().size() > 256 || !k["n"].isString() || !k["e"].isString())
			continue;
		if (k.isMember("use") && (!k["use"].isString() || k["use"].asString() != "sig"))
			continue;
		if (k.isMember("alg") && (!k["alg"].isString() || !rsa_sha_alg(k["alg"].asString())))
			continue;
		if (k.isMember("key_ops")) {
			const auto &ops = k["key_ops"];
			/* Public signing keys must only authorize signature verification. */
			if (!ops.isArray() || ops.size() != 1 || !ops[0].isString() ||
			    ops[0].asString() != "verify")
				continue;
		}
		auto pk = rsa_pkey_from_jwk(k["n"].asString(), k["e"].asString());
		if (pk == nullptr)
			continue;
		jwk_entry e;
		e.kid = k["kid"].asString();
		if (k.isMember("alg"))
			e.alg = k["alg"].asString();
		for (const auto &existing : new_jwks)
			if (existing.kid == e.kid) {
				mlog(LV_WARN, "oidc_adaptor: ambiguous signing key IDs in JWKS");
				return false;
			}
		e.pkey = std::move(pk);
		new_jwks.push_back(std::move(e));
	}
	auto count = new_jwks.size();
	{
		std::unique_lock lk(g_jwks_mtx);
		/* An empty usable key set also revokes previously cached keys. */
		g_jwks = std::move(new_jwks);
		g_jwks_last_success = now;
	}
	mlog(LV_NOTICE, "oidc_adaptor: refreshed JWKS (%zu signing keys)", count);
	return true;
}

static bool aud_match(const Json::Value &aud_v)
{
	if (g_cfg.audiences.empty())
		return false;
	if (aud_v.isString())
		return ct_contains(g_cfg.audiences, aud_v.asString());
	if (!aud_v.isArray() || aud_v.empty())
		return false;
	bool matched = false;
	for (const auto &value : aud_v) {
		if (!value.isString())
			return false;
		matched |= ct_contains(g_cfg.audiences, value.asString());
	}
	return matched;
}

static std::string extract_username(const Json::Value &payload)
{
	const auto &v = payload[g_cfg.userid_claim];
	if (v.isString() && !v.asString().empty())
		return v.asString();
	for (const auto &fb : g_cfg.userid_claim_fallback) {
		const auto &fv = payload[fb];
		if (fv.isString() && !fv.asString().empty())
			return fv.asString();
	}
	return {};
}

static bool numeric_date(const Json::Value &value)
{
	return (value.type() == Json::intValue || value.type() == Json::uintValue) &&
	       value.isInt64() && value.asInt64() >= 0;
}

enum class signature_result { missing_key, invalid, valid };

static signature_result verify_cached(const std::string &kid, const std::string &alg,
    const EVP_MD *md, std::string_view msg, const std::string &sig)
{
	std::shared_lock lk(g_jwks_mtx);
	if (g_jwks_last_success == time_point{} ||
	    g_cfg.now() - g_jwks_last_success >= g_cfg.jwks_cache_lifetime)
		return signature_result::missing_key;
	EVP_PKEY *pkey = nullptr;
	for (const auto &e : g_jwks)
		if (e.kid == kid) {
			if (!e.alg.empty() && e.alg != alg)
				return signature_result::invalid;
			pkey = e.pkey.get();
			break;
		}
	if (pkey == nullptr)
		return signature_result::missing_key;
	std::unique_ptr<EVP_MD_CTX, sslfree> mctx(EVP_MD_CTX_create());
	if (mctx == nullptr ||
	    EVP_DigestVerifyInit(mctx.get(), nullptr, md, nullptr, pkey) <= 0 ||
	    EVP_DigestVerifyUpdate(mctx.get(), msg.data(), msg.size()) <= 0)
		return signature_result::invalid;
	return EVP_DigestVerifyFinal(mctx.get(),
	       reinterpret_cast<const unsigned char *>(sig.data()),
	       sig.size()) == 1 ? signature_result::valid : signature_result::invalid;
}

bool oidc_verify_jwt(const std::string &token, std::string &username,
    std::string &errstr) try
{
	username.clear();
	errstr.clear();
	if (token.size() > oidc_token_max) {
		errstr = "JWT exceeds size limit";
		return false;
	}
	auto p1 = token.find('.');
	if (p1 == token.npos) {
		errstr = "JWT malformed (no header.payload separator)";
		return false;
	}
	auto p2 = token.find('.', p1 + 1);
	if (p2 == token.npos || token.find('.', p2 + 1) != token.npos) {
		errstr = "JWT malformed (expected three segments)";
		return false;
	}
	std::string_view signed_msg(token.data(), p2);
	auto header_json = b64url_decode(token.substr(0, p1));
	auto payload_json = b64url_decode(token.substr(p1 + 1, p2 - p1 - 1));
	auto sig_bin = b64url_decode(token.substr(p2 + 1));
	if (header_json.empty() || payload_json.empty() || sig_bin.empty()) {
		errstr = "JWT base64url decoding failed";
		return false;
	}
	Json::Value header, payload;
	if (!oidc_parse_object(header_json, header)) {
		errstr = "JWT header is not a valid JSON object";
		return false;
	}
	if (!oidc_parse_object(payload_json, payload)) {
		errstr = "JWT payload is not a valid JSON object";
		return false;
	}
	if (!header["alg"].isString() || !header["kid"].isString() ||
	    header["kid"].asString().empty() || header["kid"].asString().size() > 256 ||
	    header.isMember("crit") || header.isMember("b64")) {
		errstr = "JWT invalid header or unsupported critical extension";
		return false;
	}
	if (header.isMember("typ")) {
		/* JOSE media type names are case-insensitive. */
		auto typ = header["typ"].isString() ? header["typ"].asString() : std::string();
		if (strcasecmp(typ.c_str(), "JWT") != 0 && strcasecmp(typ.c_str(), "at+jwt") != 0 &&
		    strcasecmp(typ.c_str(), "application/at+jwt") != 0) {
			errstr = "JWT unsupported token type";
			return false;
		}
	}
	/* Keycloak distinguishes access, ID and refresh tokens in payload.typ. */
	if (payload.isMember("typ") && (!payload["typ"].isString() ||
	    payload["typ"].asString() != "Bearer")) {
		errstr = "JWT is not an access token";
		return false;
	}
	/* This service validates bearer tokens, not proof of possession. */
	if (payload.isMember("cnf")) {
		errstr = "JWT proof-of-possession binding is not supported";
		return false;
	}
	auto alg = header["alg"].asString();
	const EVP_MD *md = nullptr;
	if (alg == "RS256")
		md = EVP_sha256();
	else if (alg == "RS384")
		md = EVP_sha384();
	else if (alg == "RS512")
		md = EVP_sha512();
	else {
		errstr = "JWT unsupported algorithm; only RS256/384/512 accepted";
		return false;
	}
	auto kid = header["kid"].asString();

	/* Reject invalid claims before a miss can cause network activity. */
	auto now = static_cast<Json::Int64>(time(nullptr));
	const auto &exp = payload["exp"];
	if (!numeric_date(exp) || exp.asInt64() == 0) {
		errstr = "JWT requires a positive integer exp claim";
		return false;
	}
	if (now - g_cfg.clock_skew.count() >= exp.asInt64()) {
		errstr = "JWT expired";
		return false;
	}
	if (payload.isMember("nbf")) {
		const auto &nbf = payload["nbf"];
		if (!numeric_date(nbf)) {
			errstr = "JWT invalid nbf claim";
			return false;
		}
		if (now + g_cfg.clock_skew.count() < nbf.asInt64()) {
			errstr = "JWT not yet valid";
			return false;
		}
	}
	if (g_cfg.issuer.empty() || !payload["iss"].isString() ||
	    payload["iss"].asString() != g_cfg.issuer) {
		errstr = "JWT issuer mismatch";
		return false;
	}
	if (!aud_match(payload["aud"])) {
		errstr = "JWT audience mismatch";
		return false;
	}

	/* A known key with an invalid signature must not cause a refresh. */
	auto result = verify_cached(kid, alg, md, signed_msg, sig_bin);
	if (result == signature_result::missing_key) {
		fetch_jwks();
		result = verify_cached(kid, alg, md, signed_msg, sig_bin);
	}
	if (result == signature_result::missing_key) {
		errstr = "JWT signing key unavailable";
		return false;
	}
	if (result != signature_result::valid) {
		errstr = "JWT signature invalid";
		return false;
	}
	/* Fetching keys can take seconds; do not accept a token that expired meanwhile. */
	now = static_cast<Json::Int64>(time(nullptr));
	if (now - g_cfg.clock_skew.count() >= exp.asInt64()) {
		errstr = "JWT expired";
		return false;
	}
	if (payload.isMember("nbf") && now + g_cfg.clock_skew.count() < payload["nbf"].asInt64()) {
		errstr = "JWT not yet valid";
		return false;
	}
	auto name = extract_username(payload);
	if (name.empty() || name.size() > 1024 ||
	    std::any_of(name.begin(), name.end(), [](unsigned char c) { return c <= 32 || c == 127; })) {
		errstr = "JWT lacks a usable username claim";
		return false;
	}
	username = std::move(name);
	return true;
} catch (const std::exception &) {
	/* JSON/type and allocation errors must not escape an HTTP auth callback. */
	username.clear();
	errstr = "JWT validation failed";
	return false;
}

static bool login_oidc(const char *token, unsigned int wantpriv,
    sql_meta_result &mres) try
{
	if (token == nullptr || strnlen(token, oidc_token_max + 1) > oidc_token_max) {
		mres.errstr = "JWT missing or exceeds size limit";
		return false;
	}
	std::string username;
	if (!oidc_verify_jwt(token, username, mres.errstr))
		return false;
	auto err = mysql_adaptor_meta(username.c_str(), wantpriv, mres);
	if (err != 0) {
		if (mres.errstr.empty())
			mres.errstr = "meta: "s + strerror(err);
		return false;
	}
	return true;
} catch (const std::exception &e) {
	mres.errstr = "OIDC authentication error: "s + e.what();
	return false;
}

int oidc_verifier_load(const char *search_path, oidc_config &cfg)
{
	auto pfile = config_file_initd("gromox.cfg", search_path, gromox_cfg_defaults);
	if (pfile == nullptr) {
		mlog(LV_ERR, "oidc_adaptor: failed to read gromox.cfg: %s", strerror(errno));
		return -1;
	}
	cfg = {};
	cfg.issuer = pfile->get_value("oidc_issuer");
	cfg.jwks_uri = pfile->get_value("oidc_jwks_uri");
	cfg.audiences = gx_split_ws(pfile->get_value("oidc_audiences"));
	auto v = pfile->get_value("oidc_userid_claim");
	if (*v != '\0')
		cfg.userid_claim = v;
	cfg.userid_claim_fallback = gx_split_ws(pfile->get_value("oidc_userid_claim_fallback"));
	cfg.ca_path = pfile->get_value("oidc_ca_path");
	cfg.jwks_refresh_min = std::chrono::seconds(pfile->get_ll("oidc_jwks_refresh_min"));
	cfg.jwks_cache_lifetime = std::chrono::seconds(pfile->get_ll("oidc_jwks_cache_lifetime"));
	cfg.clock_skew = std::chrono::seconds(pfile->get_ll("oidc_clock_skew"));
	if (cfg.issuer.empty() && cfg.jwks_uri.empty() && cfg.audiences.empty())
		return 0;
	if (!oidc_https_url(cfg.issuer, true) || cfg.audiences.empty() ||
	    (!cfg.jwks_uri.empty() && !oidc_https_url(cfg.jwks_uri)) ||
	    cfg.jwks_cache_lifetime < cfg.jwks_refresh_min) {
		mlog(LV_ERR, "oidc_adaptor: require HTTPS issuer/JWKS, oidc_audiences, "
		     "and cache lifetime >= refresh interval");
		return -1;
	}
	return 1;
}

void oidc_verifier_apply(oidc_config &&cfg)
{
	std::lock_guard refresh_lk(g_refresh_mtx);
	std::unique_lock jwks_lk(g_jwks_mtx);
	g_cfg = std::move(cfg);
	g_jwks.clear();
	g_jwks_last_attempt = {};
	g_jwks_last_success = {};
	g_discovered_jwks_uri.clear();
}

bool SVC_oidc_adaptor(enum plugin_op reason, const struct dlfuncs &ppdata) try
{
	if (reason == PLUGIN_EARLY_INIT) {
		/* curl must be set up before worker threads exist */
		oidc_http_init();
		return TRUE;
	}
	if (reason == PLUGIN_FREE) {
		std::lock_guard refresh_lk(g_refresh_mtx);
		std::unique_lock jwks_lk(g_jwks_mtx);
		g_jwks.clear();
		g_jwks_last_success = {};
		g_initialized = false;
		return TRUE;
	}
	if (reason == PLUGIN_RELOAD) {
		if (g_initialized)
			mlog(LV_NOTICE, "oidc_adaptor: OIDC changes in gromox.cfg require a process restart");
		return TRUE;
	}
	if (reason != PLUGIN_INIT)
		return TRUE;
	LINK_SVC_API(ppdata);
	oidc_config cfg;
	auto configured = oidc_verifier_load(get_config_path(), cfg);
	if (configured == 0) {
		mlog(LV_INFO, "oidc_adaptor: not configured; module idle");
		return TRUE;
	}
	if (configured < 0) {
		/* Daemons that enabled OIDC notice the missing service themselves. */
		mlog(LV_ERR, "oidc_adaptor: invalid OIDC configuration, auth_login_oidc is not registered");
		return TRUE;
	}
	mlog(LV_NOTICE, "oidc_adaptor: active; issuer=\"%s\" jwks_uri=\"%s\" audiences=%zu claim=%s",
	     cfg.issuer.c_str(), cfg.jwks_uri.c_str(),
	     cfg.audiences.size(), cfg.userid_claim.c_str());
	if (!oidc_http_init())
#ifdef HAVE_CURL
		mlog(LV_ERR, "oidc_adaptor: libcurl initialization failed or lacks asynchronous DNS, OIDC logins will be refused");
#else
		mlog(LV_ERR, "oidc_adaptor: built without libcurl, OIDC logins will be refused");
#endif
	oidc_verifier_apply(std::move(cfg));
	if (!register_service("auth_login_oidc", login_oidc)) {
		mlog(LV_ERR, "oidc_adaptor: could not register auth_login_oidc");
		return false;
	}
	g_initialized = true;
	return TRUE;
} catch (...) {
	return false;
}
