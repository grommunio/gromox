// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
#pragma once
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <json/value.h>
#include <gromox/clock.hpp>
#include "oidc_http.hpp"
#include "oidc_provision.hpp"

/* HTTP authentication and routing integration. */
inline constexpr size_t oidc_bridge_max_request = 32768;
bool oidc_http_public_request(std::string_view);
/* True for the token endpoints, the only public bridge requests that carry a body. */
bool oidc_http_token_request(std::string_view);
bool oidc_bridge_enabled();
std::string oidc_authorization_uri(std::string_view host);

namespace gromox::oidc_bridge {

inline constexpr char outlook_client[] = "d3590ed6-52b3-4102-aeff-aad2292ab01c";
inline constexpr char broker_redirect[] =
	"ms-appx-web://Microsoft.AAD.BrokerPlugin/d3590ed6-52b3-4102-aeff-aad2292ab01c";
using parameters = std::map<std::string, std::string>;
using transport = std::function<bool(const std::string &, const std::string *, oidc_http_response &)>;

struct oauth_error : std::runtime_error {
	std::string code;
	oauth_error(std::string c, const char *description) :
		std::runtime_error(description), code(std::move(c)) {}
};

/* Keycloak metadata is not available yet. */
struct unavailable_error : std::runtime_error {
	using std::runtime_error::runtime_error;
};

struct response {
	unsigned int status = 200;
	std::string body;
	std::string content_type = "application/json";
	std::string location;
	std::map<std::string, std::string> headers;
};

/* Strict wire-format parsing and serialization. */
parameters parse_form(std::string_view);
std::string encode_form(const parameters &);
Json::Value parse_json(std::string_view);
bool cp1_claims(const std::string &);

class bridge {
public:
	explicit bridge(const Json::Value &, transport = {});
	/* Immediate discovery attempt, throws on failure. Requests discover lazily otherwise. */
	void discover();
	std::string authority(std::string_view host) const;
	/* The /common/v2.0/ variant advertises the v2.0 endpoints. */
	Json::Value discovery_document(std::string_view host, bool v2 = false) const;

	parameters translate(const parameters &, bool authorize = false) const;
	std::string authorization_url(const parameters &) const;
	std::pair<unsigned int, Json::Value> token(const parameters &) const;
	response handle(std::string_view method, std::string_view target,
		std::string_view host, const parameters &headers, std::string_view body) const;
	bool resource_allowed(const std::string &) const;
	bool native_refresh_inherits_resource(const parameters &) const;

	const std::string &issuer() const { return m_issuer; }
private:
	struct client_profile {
		std::vector<std::string> redirects, scopes, permissions;
		bool require_pkce = true;
	};
	const client_profile &client(const parameters &) const;
	std::string scopes(const parameters &, bool) const;
	bool qualified_openid(const parameters &) const;
	std::pair<unsigned int, Json::Value> fetch(const std::string &, const std::string * = nullptr) const;
	std::shared_ptr<const Json::Value> metadata() const;
	std::shared_ptr<const Json::Value> fetch_metadata() const;

	std::string m_authority, m_issuer, m_ca_file;
	std::vector<std::string> m_public_hosts, m_resources, m_redirects, m_scopes;
	std::map<std::string, client_profile> m_clients;
	std::string m_thunderbird_client;
	std::string m_thunderbird_scope = oidc_thunderbird_default_scope;
	std::vector<std::string> m_thunderbird_hosts;
	bool m_native = false, m_unbound = false, m_diagnostic = false;
	transport m_transport;
	mutable std::mutex m_discovery_mtx;
	mutable std::shared_ptr<const Json::Value> m_metadata;
	mutable gromox::time_point m_discovery_attempt;
	mutable bool m_discovery_active = false;
};
}
