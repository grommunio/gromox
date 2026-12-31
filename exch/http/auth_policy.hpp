// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <cstring>
#include <string>
#include <strings.h>
#include <gromox/config_file.hpp>

namespace gromox {

struct http_auth_policy {
	bool basic, spnego, bearer, required;
};

inline bool http_outlook_endpoint(const std::string &uri)
{
	return strncasecmp(uri.c_str(), "/mapi/", 6) == 0 ||
	       strncasecmp(uri.c_str(), "/autodiscover/", 14) == 0 ||
	       strncasecmp(uri.c_str(), "/ews/", 5) == 0 ||
	       strncasecmp(uri.c_str(), "/oab/", 5) == 0;
}

inline http_auth_policy http_auth_policy_for(const config_file &cfg,
    const config_file &gxcfg, const std::string &uri)
{
	http_auth_policy p{cfg.get_ll("http_auth_basic") != 0,
	                   cfg.get_ll("http_auth_spnego") != 0, false, false};
	if (!http_outlook_endpoint(uri))
		return p;
	auto mode = gxcfg.get_value("http_auth_outlook");
	p.bearer = mode != nullptr && strcmp(mode, "legacy") != 0;
	p.required = mode != nullptr && strcmp(mode, "oidc") == 0;
	if (p.required)
		p.basic = p.spnego = false;
	return p;
}

inline bool http_auth_quoted_value(const char *s)
{
	if (s == nullptr)
		return false;
	for (; *s != '\0'; ++s)
		if (static_cast<unsigned char>(*s) < 0x20 ||
		    static_cast<unsigned char>(*s) >= 0x7f || *s == '"' || *s == '\\')
			return false;
	return true;
}

inline bool http_auth_config_valid(const config_file &cfg)
{
	auto mode = cfg.get_value("http_auth_outlook");
	if (mode == nullptr || strcmp(mode, "legacy") == 0)
		return true;
	if (strcmp(mode, "mixed") != 0 && strcmp(mode, "oidc") != 0)
		return false;
	auto uri = cfg.get_value("oauth2_authorization_uri");
	auto client = cfg.get_value("oauth2_client_id");
	auto issuers = cfg.get_value("oauth2_trusted_issuers");
	auto kind = cfg.get_value("oauth2_issuer_kind");
	return http_auth_quoted_value(uri) &&
	       (strcmp(uri, "auto") == 0 || (strncmp(uri, "https://", 8) == 0 &&
	       uri[8] != '\0' && strchr(uri, ' ') == nullptr)) &&
	       http_auth_quoted_value(client) && *client != '\0' &&
	       http_auth_quoted_value(issuers) &&
	       (kind == nullptr || *kind == '\0' || strcmp(kind, "ADFS") == 0);
}

inline std::string http_bearer_challenge(const config_file &cfg, bool invalid,
    const std::string &automatic_uri = {})
{
	auto uri = cfg.get_value("oauth2_authorization_uri");
	if (uri != nullptr && strcmp(uri, "auto") == 0)
		uri = automatic_uri.c_str();
	if (!http_auth_quoted_value(uri) || strncmp(uri, "https://", 8) != 0 || uri[8] == '\0')
		return {};
	/* MS-XOAUTH: client_id identifies the resource, not the Outlook client. */
	std::string out = "WWW-Authenticate: Bearer client_id=\"";
	out += cfg.get_value("oauth2_client_id");
	out += "\", authorization_uri=\"";
	out += uri;
	out += '"';
	/* Microsoft 365 Outlook needs this hint for its AD FS sign-in path. */
	auto kind = cfg.get_value("oauth2_issuer_kind");
	if (kind != nullptr && strcmp(kind, "ADFS") == 0)
		out += ", issuer_kind=\"ADFS\"";
	auto issuers = cfg.get_value("oauth2_trusted_issuers");
	if (issuers != nullptr && *issuers != '\0') {
		out += ", trusted_issuers=\"";
		out += issuers;
		out += '"';
	}
	if (invalid)
		out += ", error=\"invalid_token\"";
	out += "\r\n";
	return out;
}

}
