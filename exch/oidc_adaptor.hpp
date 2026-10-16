#pragma once
#include <chrono>
#include <string>
#include <vector>
#include <gromox/clock.hpp>
#include <gromox/defs.h>

struct oidc_config {
	std::string issuer, jwks_uri, ca_path;
	std::vector<std::string> audiences;
	std::string userid_claim = "preferred_username";
	std::vector<std::string> userid_claim_fallback;
	gromox::time_duration jwks_refresh_min = std::chrono::seconds(30);
	gromox::time_duration jwks_cache_lifetime = std::chrono::minutes(5);
	/* Compared against integer JWT timestamps */
	std::chrono::seconds clock_skew{60};
	/* Replaceable by tests */
	bool (*http_get)(const std::string &url, std::string &body) = nullptr;
	gromox::time_point (*now)() = gromox::tp_now;
};

/* -1: invalid configuration; 0: not configured; 1: configured */
extern GX_EXPORT int oidc_verifier_load(const char *search_path, oidc_config &);
extern GX_EXPORT void oidc_verifier_apply(oidc_config &&);
extern GX_EXPORT bool oidc_verify_jwt(const std::string &token, std::string &username, std::string &errstr);
