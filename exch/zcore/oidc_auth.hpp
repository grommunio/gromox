// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <cstring>
#include <strings.h>
#include <gromox/authmgr.hpp>

inline bool zcore_oidc_authenticate(authmgr_login_t2 verify, const char *token,
    const char *username, sql_meta_result &result)
{
	if (verify == nullptr) {
		result.errstr = "OIDC login is not enabled";
		return false;
	}
	if (token == nullptr || username == nullptr || *token == '\0' ||
	    strnlen(token, gromox::oidc_token_max + 1) > gromox::oidc_token_max ||
	    strnlen(username, UADDR_SIZE) >= UADDR_SIZE) {
		result.errstr = "token or identity hint missing or too large";
		return false;
	}
	if (!verify(token, USER_PRIVILEGE_EAS, result))
		return false;
	if (result.username.empty() || result.username.size() >= UADDR_SIZE ||
	    result.username.find('\0') != result.username.npos || result.maildir.empty()) {
		result.errstr = "token identity has no usable mailbox";
		return false;
	}
	/* A supplied identity is a consistency check, never an impersonation target. */
	if (*username != '\0' && strcasecmp(username, result.username.c_str()) != 0) {
		result.errstr = "identity hint does not match the token identity";
		return false;
	}
	return true;
}
