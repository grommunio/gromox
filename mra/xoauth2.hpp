// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <string>
#include <string_view>
#include <strings.h>
#include <gromox/authmgr.hpp>
#include <gromox/util.hpp>

namespace gromox {

struct xoauth2_secret {
	std::string value;
	~xoauth2_secret() { safe_memset(value.data(), 0, value.size()); }
};

struct xoauth2_request {
	std::string username;
	xoauth2_secret token;
};

inline int xoauth2_base64_digit(unsigned char c)
{
	static constexpr char alphabet[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	auto p = c != '\0' ? strchr(alphabet, c) : nullptr;
	return p == nullptr ? -1 : p - alphabet;
}

/* Strict SASL XOAUTH2: no extra fields, delegation or ambiguous Base64. */
inline bool xoauth2_parse(std::string_view encoded, xoauth2_request &result)
{
	result.username.clear();
	safe_memset(result.token.value.data(), 0, result.token.value.size());
	result.token.value.clear();
	if (encoded.empty() || encoded.size() > 65532 || encoded.size() % 4 != 0)
		return false;
	size_t padding = encoded.back() == '=' ? 1 : 0;
	if (padding && encoded[encoded.size() - 2] == '=')
		++padding;
	for (size_t i = 0; i < encoded.size() - padding; ++i)
		if (xoauth2_base64_digit(encoded[i]) < 0)
			return false;
	if (padding && (xoauth2_base64_digit(encoded[encoded.size() - padding - 1]) &
	    (padding == 2 ? 15 : 3)) != 0)
		return false;
	xoauth2_secret decoded;
	decoded.value.resize(encoded.size() / 4 * 3 + 1);
	size_t length = 0;
	if (base64_decode_sized(encoded, decoded.value.data(),
	    decoded.value.size(), &length) != 0)
		return false;
	decoded.value.resize(length);
	std::string_view input = decoded.value;
	if (!input.starts_with("user="))
		return false;
	auto separator = input.find('\1', 5);
	if (separator == input.npos || separator == 5)
		return false;
	auto username = input.substr(5, separator - 5);
	for (unsigned char c : username)
		if (c <= 32 || c == 127 || c == '!')
			return false;
	input.remove_prefix(separator + 1);
	if (!input.starts_with("auth=Bearer ") || input.size() <= 14 ||
	    input.substr(input.size() - 2) != "\1\1")
		return false;
	auto token = input.substr(12, input.size() - 14);
	for (unsigned char c : token)
		if (c <= 32 || c >= 127)
			return false;
	result.username = username;
	result.token.value = token;
	return true;
}

using xoauth2_meta_t = gromox::errno_t (*)(const char *username,
	unsigned int wantpriv, sql_meta_result &);

/**
 * @request is filled with the parsed SASL fields even on failure, so that
 * callers can log the attempted authzid; @result.errstr carries the reason.
 */
inline bool xoauth2_login(std::string_view encoded, authmgr_login_t2 verifier,
    xoauth2_meta_t resolver, unsigned int privilege, size_t max_username,
    xoauth2_request &request, sql_meta_result &result)
{
	if (verifier == nullptr) {
		result.errstr = "OIDC verifier unavailable";
		return false;
	}
	if (!xoauth2_parse(encoded, request)) {
		result.errstr = "malformed SASL XOAUTH2 response";
		return false;
	}
	if (request.username.size() >= max_username) {
		/* Keep the logged name bounded as well. */
		request.username.resize(max_username - 1);
		result.errstr = "SASL authzid too long";
		return false;
	}
	if (!verifier(request.token.value.c_str(), privilege, result))
		return false;
	if (result.username.empty() || result.username.size() >= max_username) {
		result.errstr = "token identity is empty or too long";
		return false;
	}
	/* SASL authzid never selects another mailbox or overrides token identity. */
	if (strcasecmp(request.username.c_str(), result.username.c_str()) == 0)
		return true;
	/* The client may have typed an alias; compare canonical identities. */
	sql_meta_result alias;
	if (resolver != nullptr &&
	    resolver(request.username.c_str(), WANTPRIV_METAONLY, alias) == 0 &&
	    strcasecmp(alias.username.c_str(), result.username.c_str()) == 0)
		return true;
	result.errstr = "SASL authzid does not resolve to the token identity";
	return false;
}

}
