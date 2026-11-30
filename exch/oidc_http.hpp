#pragma once
#include <string>
#include <string_view>
#include <json/value.h>
#include <gromox/defs.h>

struct oidc_http_response {
	long status = 0;
	std::string body;
};

/* Initialize before starting workers. A missing curl/asynchronous resolver fails closed. */
extern GX_EXPORT bool oidc_http_init();

extern GX_EXPORT bool oidc_https_url(const std::string &url, bool issuer = false);
/* Strict JSON object parser for protocol documents: no comments, duplicate keys or trailing data. */
extern GX_EXPORT bool oidc_parse_object(std::string_view, Json::Value &);
extern GX_EXPORT bool oidc_https_get(const std::string &url, const std::string &ca_file, std::string &out);
extern GX_EXPORT bool oidc_https_get_response(const std::string &url, const std::string &ca_file,
    oidc_http_response &out);
extern GX_EXPORT bool oidc_https_post_form(const std::string &url, const std::string &ca_file,
    const std::string &form, oidc_http_response &out);
