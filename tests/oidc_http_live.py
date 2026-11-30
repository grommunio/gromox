#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only WITH linking exception
# SPDX-FileCopyrightText: 2026 grommunio GmbH
"""Probe a configured gromox-http OIDC bridge without credentials or tokens.

Example for a private backend configured with http_enforce_auth=yes,
http_auth_outlook=oidc, oauth2_authorization_uri=auto and Thunderbird downloads:
  python3 tests/oidc_http_live.py --url http://127.0.0.1:18080 \
      --host mail.example.com --alternate-host autodiscover.example.com \
      --issuer https://mail.example.com/auth/realms/grommunio

Only read-only/public requests and deliberately invalid authentication requests
are sent. No authorization code is requested or redeemed. Plain HTTP requires a
numeric loopback destination; HTTPS always verifies certificates. Response
bodies are inspected locally and never printed. Real authenticated connection
reuse is covered separately by http_oidc_live.py --token-stdin.
"""

import argparse
import http.client
import io
import ipaddress
import json
import re
import socket
import ssl
import sys
import urllib.parse
import zipfile


MAX_RESPONSE = 1024 * 1024
DISCOVERY = "/adfs/.well-known/openid-configuration"
TOKEN = "/adfs/oauth2/token"
MAPI = "/mapi/emsmdb/"
UNTRUSTED = "untrusted-oidc-probe.invalid"


class ProbeFailure(Exception):
    pass


def canonical_host(value):
    if not value or any(ord(c) <= 32 or ord(c) >= 127 for c in value):
        raise ValueError("Host must contain a literal hostname and optional port")
    parsed = urllib.parse.urlsplit("//" + value)
    if (parsed.netloc != value or not parsed.hostname or parsed.username is not None or
            parsed.password is not None or parsed.path or parsed.query or parsed.fragment):
        raise ValueError("Host must contain a literal hostname and optional port")
    port = parsed.port
    return parsed.hostname.lower() + (":" + str(port) if port and port != 443 else "")


def endpoint(value):
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or
            parsed.username is not None or parsed.password is not None or
            parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("URL must be an HTTP(S) origin without credentials or a path")
    if any(ord(c) <= 32 or ord(c) >= 127 for c in value):
        raise ValueError("URL must be literal ASCII")
    parsed.port
    if parsed.scheme == "http":
        try:
            loopback = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise ValueError("Plain HTTP requires a numeric loopback address")
    return parsed


def issuer_url(value):
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or
            parsed.password is not None or parsed.query or parsed.fragment or
            any(ord(c) <= 32 or ord(c) >= 127 for c in value)):
        raise ValueError("Issuer must be a literal HTTPS URL")
    parsed.port
    return value


def json_object(body, label):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON member")
            result[key] = value
        return result
    try:
        value = json.loads(body, object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ProbeFailure(label + ": invalid JSON") from exc
    if not isinstance(value, dict):
        raise ProbeFailure(label + ": expected JSON object")
    return value


class Probe:
    def __init__(self, args, parsed):
        self.args, self.parsed = args, parsed
        self.context = ssl.create_default_context(cafile=args.ca)
        self.checks = 0

    def check(self, condition, label):
        if not condition:
            raise ProbeFailure(label)
        self.checks += 1

    # HTTP transport and common response checks.

    def connection(self):
        cls = http.client.HTTPSConnection if self.parsed.scheme == "https" else http.client.HTTPConnection
        options = {"timeout": self.args.timeout}
        if self.parsed.scheme == "https":
            options["context"] = self.context
        return cls(self.parsed.hostname, self.parsed.port or
                   (443 if self.parsed.scheme == "https" else 80), **options)

    def read(self, response):
        body = response.read(MAX_RESPONSE + 1)
        self.check(len(body) <= MAX_RESPONSE, "Response exceeds size limit")
        return response, body

    def request(self, path, host=None, method="GET", body=None, headers=None, conn=None):
        own = conn is None
        if own:
            conn = self.connection()
        fields = {"Host": host or self.args.host, "Connection": "keep-alive",
                  "User-Agent": "GromoxOIDCIntegration/1.0"}
        fields.update(headers or {})
        try:
            conn.request(method, path, body=body, headers=fields)
            return self.read(conn.getresponse())
        finally:
            if own:
                conn.close()

    def status(self, response, expected, label):
        self.check(response.status == expected,
                   label + ": expected HTTP " + str(expected) + ", received " + str(response.status))

    def public_headers(self, response, label):
        self.check(response.getheader("Cache-Control") == "no-store", label + ": no-store missing")
        self.check(response.getheader("X-Content-Type-Options") == "nosniff", label + ": nosniff missing")
        self.check(response.getheader("WWW-Authenticate") is None, label + ": public endpoint challenged")

    def challenge(self, response, host, label):
        self.status(response, 401, label)
        values = [v for k, v in response.getheaders() if k.lower() == "www-authenticate"]
        bearer = [v for v in values if re.match(r"Bearer\s", v, re.I)]
        expected = 'authorization_uri="https://' + canonical_host(host) + '/adfs/oauth2/authorize"'
        self.check(any(expected in value for value in bearer), label + ": incorrect Host-derived authority")
        self.check(not any(re.match(r"(?:Basic|Negotiate)\b", value, re.I) for value in values),
                   label + ": password scheme advertised in OIDC-only mode")

    # Public metadata and downloadable client settings.

    def provider(self, value, host, label):
        self.check(value.get("issuerIdentifier") == self.args.issuer, label + ": actual issuer mismatch")
        self.check(isinstance(value.get("issuer"), str) and value["issuer"].startswith("gromox-"),
                   label + ": provider identifier missing")
        self.check(value.get("authorizationEndpoint") == self.args.issuer.rstrip("/") + "/protocol/openid-connect/auth",
                   label + ": wrong Keycloak authorization endpoint")
        self.check(value.get("tokenEndpoint") == self.args.issuer.rstrip("/") + "/protocol/openid-connect/token",
                   label + ": wrong Keycloak token endpoint")
        self.check(isinstance(value.get("clientId"), str) and bool(value["clientId"]),
                   label + ": public client missing")
        self.check(value.get("clientSecret") == "" and value.get("usePKCE") is True,
                   label + ": unexpected client authentication or PKCE setting")
        self.check(value.get("redirectionEndpoint") == "https://localhost", label + ": wrong native redirect")
        self.check(isinstance(value.get("scopes"), str) and bool(value["scopes"]), label + ": scopes missing")
        hosts = value.get("hostnames")
        hostname = urllib.parse.urlsplit("//" + host).hostname.lower()
        self.check(isinstance(hosts, list) and hostname in hosts and
                   all(isinstance(item, str) and canonical_host(item) == item and ":" not in item for item in hosts),
                   label + ": requested DNS hostname missing or invalid")

    def downloads(self, host):
        response, body = self.request("/oidc/", host)
        self.status(response, 200, "Setup page")
        self.public_headers(response, "Setup page")
        self.check(b"outlook.reg" in body and b"thunderbird.xpi" in body, "Setup links missing")
        response, body = self.request("/oidc/outlook.reg", host)
        self.status(response, 200, "Registry download")
        self.public_headers(response, "Registry download")
        self.check(response.getheader("Content-Disposition", "").startswith("attachment;"),
                   "Registry is not an attachment")
        self.check(body.startswith(b"\xff\xfe"), "Registry is not UTF-16LE with BOM")
        try:
            text = body.decode("utf-16")
        except UnicodeError as exc:
            raise ProbeFailure("Registry UTF-16 decoding failed") from exc
        origin = "https://" + canonical_host(host)
        trust = "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\AAD\\AuthTrustedDomains\\"
        self.check(text.startswith("Windows Registry Editor Version 5.00\r\n"), "Registry header missing")
        self.check(trust + origin + "]" in text and trust + origin + "/]" in text,
                   "Registry must trust both authority URL forms")
        self.check(
            '[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Common\\Identity]'.lower()
            in text.lower() and
            '"EnableExchangeOnPremModernAuth"=dword:00000001' in text,
            "Registry user policy missing")
        response, body = self.request("/oidc/client.json", host)
        self.status(response, 200, "Client metadata")
        self.public_headers(response, "Client metadata")
        provider = json_object(body, "Client metadata")
        self.provider(provider, host, "Client metadata")
        response, body = self.request("/oidc/thunderbird.xpi", host)
        self.status(response, 200, "Thunderbird download")
        self.public_headers(response, "Thunderbird download")
        self.check(response.getheader("Content-Disposition", "").startswith("attachment;"), "XPI is not an attachment")
        try:
            with zipfile.ZipFile(io.BytesIO(body)) as archive:
                self.check(archive.namelist() == ["manifest.json"], "XPI has unexpected files")
                self.check(archive.getinfo("manifest.json").file_size <= MAX_RESPONSE,
                           "XPI manifest exceeds size limit")
                self.check(archive.testzip() is None, "XPI CRC mismatch")
                manifest = json_object(archive.read("manifest.json"), "XPI manifest")
        except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
            raise ProbeFailure("Invalid XPI archive") from exc
        self.check(manifest.get("manifest_version") == 2 and manifest.get("oauth_provider") == provider,
                   "XPI and JSON provider settings differ")
        identity = manifest.get("applications", {}).get("gecko", {}).get("id")
        self.check(isinstance(identity, str) and identity.endswith("@grommunio"), "XPI extension identifier missing")
        return provider, identity

    def discovery(self, host, headers=None):
        response, body = self.request(DISCOVERY, host, headers=headers)
        self.status(response, 200, "Discovery")
        self.public_headers(response, "Discovery")
        value = json_object(body, "Discovery")
        origin = "https://" + canonical_host(host) + "/adfs"
        self.check(value.get("issuer") == self.args.issuer and value.get("access_token_issuer") == self.args.issuer,
                   "Discovery changed token issuer")
        self.check(value.get("authorization_endpoint") == origin + "/oauth2/authorize" and
                   value.get("token_endpoint") == origin + "/oauth2/token", "Discovery authority mismatch")
        self.check(value.get("jwks_uri") == self.args.issuer.rstrip("/") + "/protocol/openid-connect/certs",
                   "Discovery signing-key endpoint mismatch")
        self.check(value.get("response_types_supported") == ["code"] and
                   set(value.get("grant_types_supported", [])) == {"authorization_code", "refresh_token"} and
                   value.get("code_challenge_methods_supported") == ["S256"], "Unsupported flows advertised")
        return value

    # Raw malformed requests must be rejected before any body upload.

    def raw(self, headers, label, method="POST", path=TOKEN):
        destination = (self.parsed.hostname, self.parsed.port or (443 if self.parsed.scheme == "https" else 80))
        sock = socket.create_connection(destination, timeout=self.args.timeout)
        try:
            if self.parsed.scheme == "https":
                sock = self.context.wrap_socket(sock, server_hostname=self.parsed.hostname)
            sock.settimeout(self.args.timeout)
            data = (method + " " + path + " HTTP/1.1\r\n" +
                    "".join(key + ": " + value + "\r\n" for key, value in headers) + "\r\n").encode("ascii")
            sock.sendall(data)
            response = http.client.HTTPResponse(sock)
            response.begin()
            self.read(response)
            self.status(response, 400, label)
        except (socket.timeout, TimeoutError) as exc:
            raise ProbeFailure(label + ": server waited for a body instead of rejecting headers") from exc
        finally:
            sock.close()

    def malformed_requests(self):
        host = [("Host", self.args.host)]
        for extra in [[("Host", self.args.host)], [("host", self.args.host)]]:
            self.raw(host + extra + [("Content-Length", "0")], "Duplicate Host")
        for extra in [[("Content-Length", "0"), ("Content-Length", "0")],
                      [("Content-Length", "0"), ("content-length", "0")],
                      [("Content-Length", "0"), ("content-length", "1")]]:
            self.raw(host + extra, "Duplicate Content-Length")
        for value in ["chunked", "identity", "gzip"]:
            self.raw(host + [("Transfer-Encoding", value)], "Transfer-Encoding rejected")
        self.raw(host + [("Content-Length", "32769")], "Oversized body rejected before upload")
        for value in ["-1", "+1", "1x"]:
            self.raw(host + [("Content-Length", value)], "Malformed Content-Length")
        self.raw([("Content-Length", "0")], "Missing Host", method="GET", path=DISCOVERY)
        self.raw(host + [("Authorization", "Bearer deliberately-invalid")],
                 "Authorization on public endpoint", method="GET", path=DISCOVERY)
        self.raw(host + [("authorization", "Bearer deliberately-invalid"), ("Content-Length", "0")],
                 "Lowercase Authorization on token endpoint")
        self.raw(host + [("Content-Length", "1")],
                 "GET body rejected before upload", method="GET", path=DISCOVERY)
        response, body = self.request(TOKEN, method="POST", body=b"client_id=unconfigured-probe-client",
                                     headers={"content-type": "application/x-www-form-urlencoded"})
        self.status(response, 400, "Lowercase content type")
        self.check(json_object(body, "Lowercase content type").get("error") == "unauthorized_client",
                   "Valid framing did not reach client allowlist")

    # Public routes must not grant mailbox authentication or trust forwarded hosts.

    def host_and_path_boundaries(self):
        for path in [DISCOVERY, "/oidc/outlook.reg", MAPI]:
            response, _ = self.request(path, UNTRUSTED,
                                       headers={"Forwarded": "host=" + self.args.host + ";proto=https",
                                                "X-Forwarded-Host": self.args.host})
            self.status(response, 400, "Untrusted Host cannot be rescued by forwarded headers")
        self.discovery(self.args.host, {
            "Forwarded": "host=" + UNTRUSTED + ";proto=http",
            "X-Forwarded-Host": UNTRUSTED,
        })
        for path in ["/oidc/unknown", "/oidc/outlook.reg/", "/adfs/oauth2/authorize/", "/adfs/unimplemented"]:
            response, _ = self.request(path)
            self.status(response, 401, "Unknown path retains enforced authentication")
        response, _ = self.request("/oidc/outlook.reg?host=" + UNTRUSTED)
        self.status(response, 404, "Registry query override rejected")

    def same_connection(self):
        conn = self.connection()
        try:
            conn.connect()
            original = conn.sock
            sequence = [(MAPI, None, 401), (DISCOVERY, None, 200),
                        (MAPI, None, 401), ("/oidc/outlook.reg", None, 200),
                        (MAPI, "Bearer deliberately-invalid", 401),
                        (DISCOVERY, None, 200), (MAPI, None, 401)]
            for path, auth, expected in sequence:
                headers = {"Authorization": auth} if auth else None
                response, _ = self.request(path, headers=headers, conn=conn)
                self.status(response, expected, "Same-connection public/authentication transition")
                self.check(conn.sock is original and not response.will_close,
                           "Server replaced connection during transition probe")
                if expected == 401:
                    self.challenge(response, self.args.host, "Mailbox request after public endpoint")
        finally:
            conn.close()

    def run(self):
        providers = []
        for host in [self.args.host, self.args.alternate_host]:
            if not host:
                continue
            self.discovery(host)
            providers.append(self.downloads(host))
            response, _ = self.request(MAPI, host)
            self.challenge(response, host, "Mailbox challenge")
        if len(providers) == 2:
            first, second = providers
            self.check(first[0]["issuerIdentifier"] == second[0]["issuerIdentifier"] and
                       first[0]["authorizationEndpoint"] == second[0]["authorizationEndpoint"] and
                       first[0]["tokenEndpoint"] == second[0]["tokenEndpoint"],
                       "Hosts must retain one fixed upstream issuer")
            same_hosts = first[0]["hostnames"] == second[0]["hostnames"]
            self.check((first[1] == second[1]) == same_hosts,
                       "XPI identity must distinguish different provider host lists")
        self.host_and_path_boundaries()
        self.malformed_requests()
        self.same_connection()
        self.discovery(self.args.host)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True, help="Verified HTTPS origin or numeric loopback HTTP origin")
    parser.add_argument("--host", required=True, help="Allowed public Host header")
    parser.add_argument("--issuer", required=True, help="Exact configured Keycloak realm issuer")
    parser.add_argument("--alternate-host", help="Second allowed Host for authority and download checks")
    parser.add_argument("--ca", help="CA bundle for verified HTTPS")
    parser.add_argument("--timeout", type=float, default=5, help="Per-request deadline in seconds")
    args = parser.parse_args()
    try:
        parsed = endpoint(args.url)
        canonical_host(args.host)
        if args.alternate_host:
            canonical_host(args.alternate_host)
        issuer_url(args.issuer)
        if not 0 < args.timeout <= 60:
            raise ValueError("Timeout must be greater than zero and at most 60 seconds")
        probe = Probe(args, parsed)
        probe.run()
    except (ValueError, OSError, http.client.HTTPException, ProbeFailure) as exc:
        print("OIDC HTTP integration probe failed: " + str(exc), file=sys.stderr)
        return 1
    print(str(probe.checks) + " OIDC HTTP integration checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
