// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
#pragma once
#include <string>
#include <string_view>
#include <vector>

std::string oidc_canonical_host(std::string_view);
bool oidc_host_pattern_valid(std::string_view);
std::string oidc_public_host(std::string_view, const std::vector<std::string> &);
bool oidc_provision_path(std::string_view);

inline constexpr char oidc_thunderbird_default_scope[] =
	"openid profile email gromox_imap gromox_mapi offline_access";

struct oidc_provision_options {
	std::string request_host, authority, keycloak_issuer;
	std::string authorization_endpoint, token_endpoint;
	std::vector<std::string> public_hosts;
	std::string thunderbird_client_id;
	std::string thunderbird_scopes = oidc_thunderbird_default_scope;
	std::vector<std::string> thunderbird_hosts;
};
struct oidc_provision_response {
	unsigned int status = 200;
	std::string content_type, filename, body;
};
oidc_provision_response oidc_provision(std::string_view, const oidc_provision_options &);
