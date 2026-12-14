// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
#define OIDC_HTTP_TEST 1
#include "../exch/oidc_http.cpp"
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <poll.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <gromox/cryptoutil.hpp>
#include <gromox/fileio.h>

namespace {
using steady_clock = std::chrono::steady_clock;
struct address {
	sockaddr_storage value{};
	socklen_t size = 0;
};
unsigned int checks;
void check(bool value, const char *why)
{
	++checks;
	if (!value)
		throw std::runtime_error(why);
}

std::string temp_template(const char *name)
{
	auto tmpdir = getenv("TMPDIR");
	std::string path = tmpdir != nullptr && *tmpdir != '\0' ? tmpdir : "/tmp";
	return path + "/" + name;
}

/* Temporary file, removed also when a later check throws mid-construction. */
struct tempfile {
	std::string path;
	~tempfile();
};

tempfile::~tempfile()
{
	if (!path.empty())
		unlink(path.c_str());
}

/* Isolated TLS fixture */
struct certificate {
	std::unique_ptr<EVP_PKEY, gromox::sslfree> key;
	std::unique_ptr<X509, gromox::sslfree> cert;
	std::unique_ptr<SSL_CTX, gromox::sslfree> ctx;
	tempfile ca;
	certificate(const char *san = "DNS:localhost,IP:127.0.0.1,IP:::1", bool expired = false);
};

struct server {
	gromox::wrapfd listener;
	std::thread worker;
	uint16_t port = 0;
	std::string sni, request;
	server(certificate &, std::string wire, bool clean = true,
	       int handshake_delay = 0, int fragment_delay = 0, int family = AF_INET);
	~server();
	std::string url(const char *host = "127.0.0.1") const;
	void join() { worker.join(); }

	private:
	void serve(certificate &, std::string wire, bool clean, int handshake_delay, int fragment_delay);
};

certificate::certificate(const char *san, bool expired)
{
	std::unique_ptr<EVP_PKEY_CTX, gromox::sslfree> gen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
	check(gen && EVP_PKEY_keygen_init(gen.get()) == 1 &&
	      EVP_PKEY_CTX_set_rsa_keygen_bits(gen.get(), 2048) == 1, "test RSA generator");
	EVP_PKEY *raw = nullptr;
	check(EVP_PKEY_keygen(gen.get(), &raw) == 1, "test RSA key");
	key.reset(raw);
	cert.reset(X509_new());
	check(bool(cert), "test certificate");
	X509_set_version(cert.get(), 2);
	ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
	X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600);
	X509_gmtime_adj(X509_getm_notAfter(cert.get()), expired ? -60 : 3600);
	X509_set_pubkey(cert.get(), key.get());
	std::unique_ptr<X509_NAME, gromox::sslfree> name(X509_NAME_new());
	check(name != nullptr && X509_NAME_add_entry_by_txt(name.get(), "CN",
	      MBSTRING_ASC, reinterpret_cast<const unsigned char *>("fixture.invalid"),
	      -1, -1, 0) == 1, "test subject");
	X509_set_subject_name(cert.get(), name.get());
	X509_set_issuer_name(cert.get(), name.get());
	X509V3_CTX extension_ctx{};
	X509V3_set_ctx(&extension_ctx, cert.get(), cert.get(), nullptr, nullptr, 0);
	auto ext = X509V3_EXT_conf_nid(nullptr, &extension_ctx, NID_subject_alt_name, const_cast<char *>(san));
	check(ext != nullptr && X509_add_ext(cert.get(), ext, -1) == 1, "test SAN");
	X509_EXTENSION_free(ext);
	check(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0, "test certificate signature");
	auto path = temp_template("gromox-oidc-ca-XXXXXX");
	int fd = mkstemp(path.data());
	check(fd >= 0, "test CA file");
	ca.path = std::move(path);
	FILE *file = fdopen(fd, "w");
	check(file != nullptr, "test CA stream");
	int wrote = PEM_write_X509(file, cert.get());
	fclose(file);
	check(wrote == 1, "test CA write");
	ctx.reset(SSL_CTX_new(TLS_server_method()));
	check(ctx && SSL_CTX_use_certificate(ctx.get(), cert.get()) == 1 &&
	      SSL_CTX_use_PrivateKey(ctx.get(), key.get()) == 1, "test TLS server context");
}

server::server(certificate &c, std::string wire, bool clean,
    int handshake_delay, int fragment_delay, int family)
{
	listener = gromox::wrapfd(socket(family, SOCK_STREAM, 0));
	check(listener.get() >= 0, "fixture socket");
	address addr;
	if (family == AF_INET) {
		auto a = reinterpret_cast<struct sockaddr_in *>(&addr.value);
		a->sin_family = family;
		a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		addr.size = sizeof(*a);
	} else {
		auto a = reinterpret_cast<struct sockaddr_in6 *>(&addr.value);
		a->sin6_family = family;
		a->sin6_addr = in6addr_loopback;
		addr.size = sizeof(*a);
	}
	check(bind(listener.get(), reinterpret_cast<sockaddr *>(&addr.value), addr.size) == 0 &&
	      listen(listener.get(), 1) == 0, "fixture bind/listen");
	check(getsockname(listener.get(), reinterpret_cast<sockaddr *>(&addr.value), &addr.size) == 0, "fixture port");
	port = ntohs(family == AF_INET ? reinterpret_cast<sockaddr_in *>(&addr.value)->sin_port :
	             reinterpret_cast<sockaddr_in6 *>(&addr.value)->sin6_port);
	worker = std::thread(&server::serve, this, std::ref(c), std::move(wire),
	         clean, handshake_delay, fragment_delay);
}

server::~server()
{
	if (worker.joinable())
		worker.join();
}

std::string server::url(const char *host) const
{
	return "https://" + std::string(host) + ":" + std::to_string(port) + "/keys?test=1";
}

/* Serve one connection: read the request, then write the canned response. */
void server::serve(certificate &c, std::string wire, bool clean,
    int handshake_delay, int fragment_delay)
{
	pollfd pfd{listener.get(), POLLIN, 0};
	if (poll(&pfd, 1, 2000) != 1)
		return;
	gromox::wrapfd fd(accept(listener.get(), nullptr, nullptr));
	if (fd.get() < 0)
		return;
	timeval timeout{1, 0};
	setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
	if (handshake_delay)
		std::this_thread::sleep_for(std::chrono::milliseconds(handshake_delay));
	std::unique_ptr<SSL, gromox::sslfree> ssl(SSL_new(c.ctx.get()));
	if (!ssl || SSL_set_fd(ssl.get(), fd.get()) != 1 || SSL_accept(ssl.get()) != 1)
		return;
	if (auto name = SSL_get_servername(ssl.get(), TLSEXT_NAMETYPE_host_name))
		sni = name;
	char buffer[1024];
	size_t expected = 0;
	while (request.size() < 131072) {
		auto end = request.find("\r\n\r\n");
		if (end != request.npos) {
			if (!expected) {
				expected = end + 4;
				auto pos = request.find("\r\nContent-Length: ");
				if (pos != request.npos && pos < end)
					expected += std::stoul(request.substr(pos + 18));
			}
			if (request.size() >= expected)
				break;
		}
		int n = SSL_read(ssl.get(), buffer, sizeof(buffer));
		if (n <= 0)
			return;
		request.append(buffer, n);
	}
	size_t sent = 0;
	while (sent < wire.size()) {
		if (fragment_delay)
			std::this_thread::sleep_for(std::chrono::milliseconds(fragment_delay));
		size_t length = fragment_delay ? 8 : std::min<size_t>(16384, wire.size() - sent);
		length = std::min(length, wire.size() - sent);
		int n = SSL_write(ssl.get(), wire.data() + sent, length);
		if (n <= 0)
			return;
		sent += n;
	}
	if (clean)
		SSL_shutdown(ssl.get());
}

/* Hosts with IPv6 disabled or unsupported cannot run the IPv6 subcase. */
bool have_ipv6_loopback()
{
	auto version = curl_version_info(CURLVERSION_NOW);
	if (version == nullptr || !(version->features & CURL_VERSION_IPV6))
		return false;
	gromox::wrapfd fd(socket(AF_INET6, SOCK_STREAM, 0));
	if (fd.get() < 0)
		return false;
	sockaddr_in6 a{};
	a.sin6_family = AF_INET6;
	a.sin6_addr = in6addr_loopback;
	return bind(fd.get(), reinterpret_cast<sockaddr *>(&a), sizeof(a)) == 0;
}

std::string framed(const std::string &body)
{
	return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

/* Transport policy and wire-format checks */
void test_urls()
{
	for (const auto &url : {"https://localhost", "https://example.test:443/keys?q=x", "https://[::1]:443/keys", "https://127.0.0.1/"})
		check(oidc_https_url(url), "valid HTTPS URL");
	for (const auto &url : {"http://localhost/", "https://", "https:///keys", "https://user@host/", "https://a\\b/",
	     "https://host/#fragment", "https://host\r\nx:y/", "https://host:0/", "https://host:65536/", "https://host:/",
	     "https://host:443:80/", "https://[127.0.0.1]/", "https://[::1%25lo]/", "https://a..b/", "https://-a/", "https://a-/",
	     "https://127.1/", "https://0177.0.0.1/", "https://host%0d/"})
		check(!oidc_https_url(url), "unsafe or ambiguous HTTPS URL");
	check(!oidc_https_url("https://host/?q=x", true), "issuer query rejected");
	check(!oidc_https_url("https://" + std::string(64, 'a') + "/"), "oversize hostname label rejected");
}

void test_transport(certificate &good)
{
	std::string out = "previous response";
	{
		server s(good, framed("{\"keys\":[]}"));
		check(oidc_https_get(s.url(), good.ca.path, out) && out == "{\"keys\":[]}", "verified numeric-IP TLS GET");
		s.join();
		check(s.sni.empty(), "numeric IP does not send DNS SNI");
		check(s.request.starts_with("GET /keys?test=1 HTTP/1.1\r\n"), "GET path/query preserved");
		check(s.request.find("Host: 127.0.0.1:" + std::to_string(s.port) + "\r\n") != s.request.npos, "HTTP authority port preserved");
	}
	{
		server s(good, framed("dns"));
		check(oidc_https_get(s.url("localhost"), good.ca.path, out) && out == "dns", "verified DNS TLS GET");
		s.join();
		check(s.sni == "localhost", "DNS SNI sent");
	}
	if (have_ipv6_loopback()) {
		server s(good, framed("ipv6"), true, 0, 0, AF_INET6);
		check(oidc_https_get(s.url("[::1]"), good.ca.path, out) && out == "ipv6", "verified IPv6 TLS GET");
	} else {
		std::cout << "IPv6 loopback unavailable, skipping IPv6 subcase\n";
	}
	{
		server s(good, framed("bad"));
		check(!oidc_https_get(s.url(), "", out) && out.empty(), "untrusted certificate rejected and previous output cleared");
	}
	certificate dns_only("DNS:localhost");
	{
		server s(dns_only, framed("bad"));
		check(!oidc_https_get(s.url(), dns_only.ca.path, out), "IP SAN mismatch rejected despite trusted certificate");
	}
	certificate ip_only("IP:127.0.0.1");
	{
		server s(ip_only, framed("bad"));
		check(!oidc_https_get(s.url("localhost"), ip_only.ca.path, out), "DNS SAN mismatch rejected despite trusted certificate");
	}
	certificate expired("IP:127.0.0.1", true);
	{
		server s(expired, framed("bad"));
		check(!oidc_https_get(s.url(), expired.ca.path, out), "expired trusted certificate rejected");
	}
}

void test_framing(certificate &c)
{
	std::string out;
	for (const auto &wire : {framed("body"), std::string("HTTP/1.0 200 OK\r\n\r\nbody"),
	     std::string("HTTP/1.1 200 OK\r\nTransfer-Encoding: ChUnKeD\r\n\r\n2;ignored=extension\r\nbo\r\n2\r\ndy\r\n0\r\nX-Checksum: ignored\r\n\r\n")}) {
		server s(c, wire);
		check(oidc_https_get(s.url(), c.ca.path, out) && out == "body", "valid HTTP body framing");
	}
	{
		server s(c, framed("body"), false);
		check(oidc_https_get(s.url(), c.ca.path, out) && out == "body", "complete length framing does not require TLS EOF");
	}
	{
		server s(c, "HTTP/1.1 200 OK\r\n\r\nbody", false);
		check(!oidc_https_get(s.url(), c.ca.path, out) && out.empty(), "close-delimited TLS truncation rejected");
	}
	{
		/* libcurl owns chunk parsing and may normalize a lone LF terminator. */
		server s(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\n0\r\n\r\n");
		bool ok = oidc_https_get(s.url(), c.ca.path, out);
		check(ok ? out == "body" : out.empty(), "curl chunk normalization preserves the bounded payload");
	}
	for (const auto *trailer : {"Content-Length: 0", "Content-Length: 9999999999999999999",
	     "Transfer-Encoding: gzip", "Content-Length: 4\r\nTransfer-Encoding: chunked"}) {
		/* Some curl versions discard framing trailers before the header callback. */
		server s(c, std::string("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n") + trailer + "\r\n\r\n");
		out = "stale";
		bool ok = oidc_https_get(s.url(), c.ca.path, out);
		check(ok ? out == "body" : out.empty(), "discarded trailers cannot change the decoded payload");
	}
	unsigned int invalid_case = 0;
	for (const auto &wire : {
	     "HTTP/1.1 302 Found\r\nLocation: https://localhost/keys\r\nContent-Length: 4\r\n\r\nbody",
	     "HTTP/1.1 500 Error\r\nContent-Length: 4\r\n\r\nbody",
	     "HTTP/1.1 2000 Bogus\r\nContent-Length: 4\r\n\r\nbody",
	     "HTTP/1.1 200 OK\nInjected: invalid\r\nContent-Length: 4\r\n\r\nbody",
	     "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nbody",
	     "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nbody",
	     "HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\nbody",
	     "HTTP/1.1 200 OK\r\nContent-Length: 4x\r\n\r\nbody",
	     "HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999999999\r\n\r\nbody",
	     "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	     "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
	     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	     "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nbody",
	     "HTTP/1.1 200 OK\r\nContent-Length : 4\r\n\r\nbody",
	     "HTTP/1.1 200 OK\r\n Header: folded\r\n\r\nbody",
	     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+4\r\nbody\r\n0\r\n\r\n",
	     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbod"}) {
		server s(c, wire);
		out = "stale";
		check(!oidc_https_get(s.url(), c.ca.path, out) && out.empty(),
		      ("invalid HTTP framing/status fails closed, case " + std::to_string(++invalid_case)).c_str());
	}
	{
		server s(c, framed(std::string(max_body, 'x')));
		check(oidc_https_get(s.url(), c.ca.path, out) && out.size() == max_body, "maximum JSON body accepted");
	}
	for (const auto &wire : {framed(std::string(max_body + 1, 'x')),
	     std::string("HTTP/1.1 200 OK\r\n\r\n") + std::string(max_body + 1, 'x'),
	     std::string("HTTP/1.1 200 OK\r\nX-Large: ") + std::string(max_headers, 'x') + "\r\n\r\n",
	     std::string("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n100001\r\n")}) {
		server s(c, wire);
		check(!oidc_https_get(s.url(), c.ca.path, out), "oversized body/header/chunk rejected");
	}
}

void test_post(certificate &c)
{
	oidc_http_response response;
	const std::string form = "grant_type=authorization_code&code=test%2Bcode&redirect_uri=https%3A%2F%2Fexample.test%2F";
	{
		server s(c, framed("{\"access_token\":\"fixture\"}"));
		check(oidc_https_post_form(s.url(), c.ca.path, form, response) && response.status == 200 &&
		      response.body == "{\"access_token\":\"fixture\"}", "form POST preserves token response");
		s.join();
		check(s.request.starts_with("POST /keys?test=1 HTTP/1.1\r\n"), "POST target preserved");
		check(s.request.find("Content-Type: application/x-www-form-urlencoded\r\n") != s.request.npos,
		      "POST content type is form encoded");
		check(s.request.substr(s.request.find("\r\n\r\n") + 4) == form, "POST body preserved exactly");
	}
	for (auto status : {400, 401, 429, 500}) {
		server s(c, "HTTP/1.1 " + std::to_string(status) + " Error\r\nContent-Length: 25\r\n\r\n{\"error\":\"invalid_grant\"}");
		check(oidc_https_post_form(s.url(), c.ca.path, form, response) && response.status == status &&
		      response.body == "{\"error\":\"invalid_grant\"}", "OAuth HTTP errors remain available to the caller");
	}
	{
		server s(c, "HTTP/1.1 302 Found\r\nLocation: https://localhost:1/leak\r\nContent-Length: 0\r\n\r\n");
		check(oidc_https_post_form(s.url(), c.ca.path, form, response) && response.status == 302 && response.body.empty(),
		      "POST redirect is reported without following it");
	}
	{
		server s(c, framed("ok"));
		check(oidc_https_post_form(s.url(), c.ca.path, std::string(max_form, 'a'), response), "maximum POST form accepted");
		s.join();
		check(s.request.size() > max_form, "maximum POST body completely received");
	}
	response = {200, "stale"};
	check(!oidc_https_post_form("https://localhost:1/", c.ca.path, std::string(max_form + 1, 'a'), response) &&
	      response.status == 0 && response.body.empty(), "oversized POST is rejected with cleared response");
	{
		server s(c, framed("bad"));
		response = {200, "stale"};
		check(!oidc_https_post_form(s.url(), "", form, response) && response.status == 0 && response.body.empty(),
		      "POST validates TLS and clears stale response on failure");
	}
}

void test_deadlines(certificate &c)
{
	std::string out;
	auto saved_timeout = request_timeout;
	request_timeout = std::chrono::milliseconds(300);
	for (auto delays : {std::pair{600, 0}, std::pair{0, 100}}) {
		server s(c, framed("slow"), true, delays.first, delays.second);
		auto start = steady_clock::now();
		check(!oidc_https_get(s.url(), c.ca.path, out), "stalled/trickled TLS transfer times out");
		check(steady_clock::now() - start < request_timeout * 10, "one absolute transport deadline");
	}
	request_timeout = saved_timeout;
}
}

int main(int argc, char **argv) try
{
	signal(SIGPIPE, SIG_IGN);
#ifndef HAVE_CURL
	test_urls();
	check(!oidc_http_init(), "no-curl initialization fails closed");
	oidc_http_response response{200, "stale"};
	check(!oidc_https_get_response("https://localhost/", "", response) && response.status == 0 && response.body.empty(),
	      "no-curl GET clears response");
	response = {200, "stale"};
	check(!oidc_https_post_form("https://localhost/", "", "code=test", response) && response.status == 0 && response.body.empty(),
	      "no-curl POST clears response");
	std::cout << "OIDC no-curl transport tests passed (" << checks << " checks)\n";
	return EXIT_SUCCESS;
#endif
	check(oidc_http_init() && oidc_http_init(), "curl initialization is idempotent");
	if ((argc == 3 || argc == 4) && std::string_view(argv[1]) == "--get") {
		std::string out;
		bool ok = oidc_https_get(argv[2], argc == 4 ? argv[3] : "", out);
		std::cout << "HTTPS GET " << (ok ? "succeeded" : "failed") << "; bytes=" << out.size() << '\n';
		return ok ? EXIT_SUCCESS : EXIT_FAILURE;
	}
	check(argc == 1, "usage: oidc_https [--get URL [CA-file]]");
	test_urls();
	certificate c;
	test_transport(c);
	test_framing(c);
	test_post(c);
	test_deadlines(c);
	std::cout << "OIDC HTTPS tests passed (" << checks << " checks)\n";
	return EXIT_SUCCESS;
} catch (const std::exception &e) {
	std::cerr << "OIDC HTTPS test failed: " << e.what() << '\n';
	return EXIT_FAILURE;
}
