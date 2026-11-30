// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
#ifdef HAVE_CONFIG_H
#	include "config.h"
#endif
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <string_view>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <json/reader.h>
#include <libHX/ctype_helper.h>
#include <libHX/socket.h>
#include <libHX/string.h>
#ifdef HAVE_CURL
#	include <curl/curl.h>
#	include <openssl/ssl.h>
#endif
#include "oidc_http.hpp"

namespace {
constexpr size_t max_body = 1024 * 1024;
constexpr size_t max_headers = 32768;
constexpr size_t max_form = 65536;
#ifdef OIDC_HTTP_TEST
std::chrono::milliseconds request_timeout{10000};
#else
constexpr auto request_timeout = std::chrono::milliseconds(10000);
#endif

bool valid_hostname(std::string_view host)
{
	if (host.empty() || host.size() > 253)
		return false;
	bool nonnumeric = false;
	size_t label = 0;
	for (size_t i = 0; i < host.size(); ++i) {
		unsigned char c = host[i];
		if (c == '.') {
			if (!label || host[i - 1] == '-')
				return false;
			label = 0;
			continue;
		}
		if (!(HX_isalnum(c) || c == '-') || (label == 0 && c == '-') || ++label > 63)
			return false;
		nonnumeric |= !HX_isdigit(c);
	}
	return nonnumeric && host.back() != '-';
}

bool parse_url(const std::string &url, bool issuer)
{
	if (!url.starts_with("https://") || url.size() > 4096)
		return false;
	for (unsigned char c : url)
		if (c <= 32 || c >= 127 || c == '\\' || c == '#' || (issuer && c == '?'))
			return false;
	auto end = url.find_first_of("/?", 8);
	auto authority = url.substr(8, end == url.npos ? end : end - 8);
	if (authority.empty() || authority.find('@') != authority.npos)
		return false;
	/* HX_addrport_split needs one spare byte for portless specs */
	std::string host(authority.size() + 2, '\0');
	uint16_t port = 443;
	if (HX_addrport_split(authority.c_str(), host.data(), host.size(), &port) < 1 ||
	    port == 0)
		return false;
	host.resize(strlen(host.c_str()));
	if (authority.front() == '[') {
		struct in6_addr addr;
		return inet_pton(AF_INET6, host.c_str(), &addr) == 1;
	}
	struct in_addr addr;
	return inet_pton(AF_INET, host.c_str(), &addr) == 1 || valid_hostname(host);
}

#ifdef HAVE_CURL
std::once_flag curl_once;
std::atomic<bool> curl_ready{false};
bool curl_openssl = false;
int tls_state_index = -1;

struct curl_del {
	void operator()(CURL *x) const { curl_easy_cleanup(x); }
	void operator()(curl_slist *x) const { curl_slist_free_all(x); }
};

/* Response bounds and framing */
struct response_state {
	oidc_http_response response;
	size_t headers_size = 0;
	bool content_length = false, chunked = false, in_body = false;
	bool tls_close_notify = false;
};

std::string lower(std::string_view value)
{
	std::string out(value);
	HX_strlower(out.data());
	return out;
}

size_t write_body(char *data, size_t size, size_t count, void *arg) noexcept
{
	auto &out = static_cast<response_state *>(arg)->response.body;
	if (size && count > max_body / size)
		return 0;
	size_t length = size * count;
	if (length > max_body - out.size())
		return 0;
	try {
		out.append(data, length);
	} catch (...) {
		return 0;
	}
	return length;
}

size_t read_header(char *data, size_t size, size_t count, void *arg) noexcept try
{
	auto &state = *static_cast<response_state *>(arg);
	if (size && count > max_headers / size)
		return 0;
	size_t length = size * count;
	if (length > max_headers - state.headers_size)
		return 0;
	state.headers_size += length;
	std::string_view line(data, length);
	if (line.size() < 2 || line.substr(line.size() - 2) != "\r\n")
		return 0;
	line.remove_suffix(2);
	for (unsigned char c : line)
		if ((c < 32 && c != '\t') || c == 127)
			return 0;
	if (line.starts_with("HTTP/")) {
		if (line.size() < 13 ||
		    (!line.starts_with("HTTP/1.1 ") && !line.starts_with("HTTP/1.0 ")) ||
		    line[9] < '1' || line[9] > '5' || line[10] < '0' || line[10] > '9' ||
		    line[11] < '0' || line[11] > '9' || line[12] != ' ')
			return 0;
		state.content_length = state.chunked = state.in_body = false;
		return length;
	}
	if (line.empty()) {
		state.in_body = true;
		return length;
	}
	auto colon = line.find(':');
	if (colon == line.npos || colon == 0)
		return 0;
	auto name = line.substr(0, colon);
	for (unsigned char c : name)
		if (!(HX_isalnum(c) || strchr("!#$%&'*+-.^_`|~", c) != nullptr))
			return 0;
	auto value = line.substr(colon + 1);
	while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
		value.remove_prefix(1);
	while (!value.empty() && (value.back() == ' ' || value.back() == '\t'))
		value.remove_suffix(1);
	auto field = lower(name);
	if (field == "content-length") {
		if (state.in_body || state.content_length || state.chunked || value.empty())
			return 0;
		size_t n = 0;
		for (unsigned char c : value) {
			if (c < '0' || c > '9' || n > max_body / 10)
				return 0;
			n = n * 10 + c - '0';
			if (n > max_body)
				return 0;
		}
		state.content_length = true;
	} else if (field == "transfer-encoding") {
		if (state.in_body || state.chunked || state.content_length || lower(value) != "chunked")
			return 0;
		state.chunked = true;
	} else if (field == "content-encoding" && lower(value) != "identity") {
		return 0;
	}
	return length;
} catch (...) {
	return 0;
}

void tls_info(const SSL *ssl, int where, int ret)
{
	if ((where & SSL_CB_READ_ALERT) != SSL_CB_READ_ALERT || (ret & 0xff) != SSL_AD_CLOSE_NOTIFY)
		return;
	auto state = static_cast<response_state *>(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), tls_state_index));
	if (state != nullptr)
		state->tls_close_notify = true;
}

CURLcode strict_tls_eof(CURL *, void *ctx, void *arg)
{
	auto sctx = static_cast<SSL_CTX *>(ctx);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
	/* A close-delimited JSON response must end with an authenticated TLS EOF. */
	SSL_CTX_clear_options(sctx, SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif
	/*
	 * libcurl's OpenSSL BIO does not report BIO_eof, so OpenSSL turns a
	 * truncated stream into a plain EOF which libcurl accepts. Record the
	 * close_notify alert ourselves and check it after the transfer.
	 */
	if (SSL_CTX_set_ex_data(sctx, tls_state_index, arg) != 1)
		return CURLE_SSL_CONNECT_ERROR;
	SSL_CTX_set_info_callback(sctx, tls_info);
	return CURLE_OK;
}

/* Body length is given only by connection close (RFC 9112 §6.3 item 8). */
bool close_delimited(const response_state &state)
{
	auto status = state.response.status;
	return !state.content_length && !state.chunked &&
	       status >= 200 && status != 204 && status != 304;
}

template<typename T> bool setopt(CURL *curl, CURLoption option, T value)
{
	return curl_easy_setopt(curl, option, value) == CURLE_OK;
}

/* Verified HTTPS requests */
bool request(const std::string &url, const std::string &ca_file,
    const std::string *form, oidc_http_response &out) try
{
	out = {};
	if (!curl_ready.load(std::memory_order_acquire) || !oidc_https_url(url) ||
	    (form && form->size() > max_form))
		return false;
	/* Outlives the handle: TLS callbacks may still run during curl_easy_cleanup. */
	response_state state;
	std::unique_ptr<CURL, curl_del> curl(curl_easy_init());
	if (!curl)
		return false;
	if (!setopt(curl.get(), CURLOPT_URL, url.c_str()) ||
	    !setopt(curl.get(), CURLOPT_WRITEFUNCTION, write_body) || !setopt(curl.get(), CURLOPT_WRITEDATA, &state) ||
	    !setopt(curl.get(), CURLOPT_HEADERFUNCTION, read_header) || !setopt(curl.get(), CURLOPT_HEADERDATA, &state) ||
	    !setopt(curl.get(), CURLOPT_CONNECTTIMEOUT_MS, std::min<long>(5000, request_timeout.count())) ||
	    !setopt(curl.get(), CURLOPT_TIMEOUT_MS, static_cast<long>(request_timeout.count())) ||
	    !setopt(curl.get(), CURLOPT_NOSIGNAL, 1L) || !setopt(curl.get(), CURLOPT_FOLLOWLOCATION, 0L) ||
	    !setopt(curl.get(), CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1)) ||
	    !setopt(curl.get(), CURLOPT_SSL_VERIFYPEER, 1L) || !setopt(curl.get(), CURLOPT_SSL_VERIFYHOST, 2L) ||
	    !setopt(curl.get(), CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2)) ||
	    !setopt(curl.get(), CURLOPT_HTTP_CONTENT_DECODING, 0L) || !setopt(curl.get(), CURLOPT_ACCEPT_ENCODING, "identity") ||
	    !setopt(curl.get(), CURLOPT_PROXY, "") || !setopt(curl.get(), CURLOPT_USERAGENT, "gromox-oidc/1.0"))
		return false;
#if LIBCURL_VERSION_NUM >= 0x075500
	if (!setopt(curl.get(), CURLOPT_PROTOCOLS_STR, "https"))
		return false;
#else
	if (!setopt(curl.get(), CURLOPT_PROTOCOLS, static_cast<long>(CURLPROTO_HTTPS)))
		return false;
#endif
	if (!ca_file.empty() && !setopt(curl.get(), CURLOPT_CAINFO, ca_file.c_str()))
		return false;
	if (curl_openssl && (!setopt(curl.get(), CURLOPT_SSL_CTX_FUNCTION, strict_tls_eof) ||
	    !setopt(curl.get(), CURLOPT_SSL_CTX_DATA, &state)))
		return false;
	std::unique_ptr<curl_slist, curl_del> headers(curl_slist_append(nullptr, "Accept: application/json"));
	if (!headers)
		return false;
	if (form) {
		for (auto h : {"Content-Type: application/x-www-form-urlencoded", "Expect:"})
			if (curl_slist_append(headers.get(), h) == nullptr)
				return false;
		if (!setopt(curl.get(), CURLOPT_POST, 1L) || !setopt(curl.get(), CURLOPT_POSTFIELDS, form->data()) ||
		    !setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(form->size())))
			return false;
	}
	if (!setopt(curl.get(), CURLOPT_HTTPHEADER, headers.get()))
		return false;
	if (curl_easy_perform(curl.get()) != CURLE_OK ||
	    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &state.response.status) != CURLE_OK ||
	    state.response.status < 200 || state.response.status > 599)
		return false;
	if (curl_openssl && close_delimited(state) && !state.tls_close_notify)
		return false;
	out = std::move(state.response);
	return true;
} catch (...) {
	out = {};
	return false;
}
#else
bool request(const std::string &, const std::string &, const std::string *,
    oidc_http_response &out)
{
	out = {};
	return false;
}
#endif
}

/* Process lifetime and public transport API */
bool oidc_http_init()
{
#ifdef HAVE_CURL
	std::call_once(curl_once, [] {
		if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
			return;
		auto version = curl_version_info(CURLVERSION_NOW);
		if (!version || !(version->features & CURL_VERSION_ASYNCHDNS))
			return;
		curl_openssl = version->ssl_version != nullptr && strncmp(version->ssl_version, "OpenSSL/", 8) == 0;
		if (curl_openssl) {
			tls_state_index = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
			if (tls_state_index < 0)
				return;
		}
		/* Process lifetime: plugin unload must not tear down another worker's curl. */
		curl_ready.store(true, std::memory_order_release);
	});
	return curl_ready.load(std::memory_order_acquire);
#else
	return false;
#endif
}

bool oidc_https_url(const std::string &url, bool issuer) try
{
	return parse_url(url, issuer);
} catch (...) {
	return false;
}

/*
 * jsoncpp before 1.9.6 skips comments inside objects and arrays regardless of
 * allowComments, and older releases do not know allowTrailingCommas at all.
 * Reject both lexically: outside of strings, RFC 8259 JSON contains no '/'
 * and no ',' directly followed by '}' or ']'.
 */
static bool strict_json_syntax(std::string_view text)
{
	bool in_string = false, escape = false, comma = false;
	for (unsigned char c : text) {
		if (in_string) {
			if (escape)
				escape = false;
			else if (c == '\\')
				escape = true;
			else if (c == '"')
				in_string = false;
			continue;
		}
		if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
			continue;
		if (c == '/' || (comma && (c == '}' || c == ']')))
			return false;
		comma = c == ',';
		in_string = c == '"';
	}
	return true;
}

bool oidc_parse_object(std::string_view text, Json::Value &root) try
{
	if (!strict_json_syntax(text))
		return false;
	Json::CharReaderBuilder builder;
	builder["collectComments"] = false;
	builder["allowComments"] = false;
	builder["allowTrailingCommas"] = false;
	builder["rejectDupKeys"] = true;
	builder["failIfExtra"] = true;
	builder["stackLimit"] = 32;
	std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
	return reader->parse(text.data(), text.data() + text.size(), &root, nullptr) &&
	       root.isObject();
} catch (...) {
	return false;
}

bool oidc_https_get_response(const std::string &url, const std::string &ca_file, oidc_http_response &out)
{
	return request(url, ca_file, nullptr, out);
}

bool oidc_https_post_form(const std::string &url, const std::string &ca_file,
    const std::string &form, oidc_http_response &out)
{
	return request(url, ca_file, &form, out);
}

bool oidc_https_get(const std::string &url, const std::string &ca_file, std::string &out)
{
	out.clear();
	oidc_http_response response;
	if (!oidc_https_get_response(url, ca_file, response) || response.status != 200)
		return false;
	out = std::move(response.body);
	return true;
}
