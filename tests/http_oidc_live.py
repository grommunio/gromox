#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 grommunio GmbH
# This file is part of Gromox.
"""Exercise an explicitly selected Gromox HTTP authentication test instance.

Example (a verified HTTPS deployment, without a token):
  python3 tests/http_oidc_live.py --url https://mail.example.test \
      --mailbox user@example.test --mode oidc

For an isolated backend, use --url http://127.0.0.1:18080 and optionally
--host mail.example.test. Plain HTTP requires a numeric loopback address;
hostnames are rejected to avoid DNS rebinding of token-bearing requests.
--token-stdin reads one access token from standard input; never put tokens in
arguments. The positive probe reads only the specified mailbox's Autodiscover
metadata. It then tests authentication changes on the same TCP connection.
No passwords are accepted, no messages are fetched, and response bodies,
tokens and mailbox names are never printed.
"""

import argparse
import http.client
import ipaddress
import re
import ssl
import sys
import urllib.parse
import xml.etree.ElementTree as ET


MAX_RESPONSE = 1024 * 1024
MAX_TOKEN = 65536
AUTODISCOVER = "/Autodiscover/Autodiscover.xml"
REQUEST_NS = "http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"
RESPONSE_NS = "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"


class ProbeFailure(Exception):
    pass


def authority(value):
    if not value or any(ord(c) <= 32 or ord(c) >= 127 for c in value):
        raise ValueError("Invalid host header")
    parsed = urllib.parse.urlsplit("//" + value)
    if (parsed.netloc != value or parsed.username is not None or
            parsed.password is not None or not parsed.hostname or
            parsed.path or parsed.query or parsed.fragment):
        raise ValueError("Host must contain only a hostname and optional port")
    parsed.port  # Reject malformed or out-of-range ports.
    return value


def endpoint(value):
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or
            parsed.username is not None or parsed.password is not None or
            parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("URL must be an HTTP(S) origin without credentials or a path")
    authority(parsed.netloc)
    if parsed.scheme == "http":
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            raise ValueError("Plain HTTP requires a numeric loopback address") from None
        if not address.is_loopback:
            raise ValueError("Plain HTTP requires a numeric loopback address")
    return parsed


def autodiscover_request(mailbox):
    root = ET.Element("Autodiscover", xmlns=REQUEST_NS)
    request = ET.SubElement(root, "Request")
    ET.SubElement(request, "EMailAddress").text = mailbox
    ET.SubElement(request, "AcceptableResponseSchema").text = RESPONSE_NS
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def read_token():
    value = sys.stdin.buffer.read(MAX_TOKEN + 1)
    if len(value) > MAX_TOKEN:
        raise ValueError("Token input exceeds the size limit")
    value = value.strip()
    if not re.fullmatch(rb"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value):
        raise ValueError("Standard input must contain exactly one compact JWT")
    return value.decode("ascii")


class SmokeTest:
    def __init__(self, args, parsed):
        self.args = args
        self.parsed = parsed
        self.context = ssl.create_default_context(cafile=args.ca)
        self.checks = 0

    def connection(self):
        if self.parsed.scheme == "https":
            return http.client.HTTPSConnection(
                self.parsed.hostname, self.parsed.port or 443,
                timeout=self.args.timeout, context=self.context)
        return http.client.HTTPConnection(
            self.parsed.hostname, self.parsed.port or 80,
            timeout=self.args.timeout)

    def request(self, conn, path, auth=None, body=b""):
        headers = {"Host": self.args.host or self.parsed.netloc,
                   "User-Agent": "GromoxOIDCSmoke/1.0",
                   "Content-Type": "text/xml; charset=utf-8",
                   "Connection": "keep-alive", "X-MapiHttpCapability": "1"}
        if auth is not None:
            headers["Authorization"] = auth
        conn.request("POST", path, body=body, headers=headers)
        response = conn.getresponse()
        payload = response.read(MAX_RESPONSE + 1)
        if len(payload) > MAX_RESPONSE:
            raise ProbeFailure("Response exceeds the size limit")
        return response, payload

    def unauthorized(self, response, label, invalid=False):
        if response.status != 401:
            raise ProbeFailure(label + ": expected HTTP 401, received " + str(response.status))
        challenges = [value for name, value in response.getheaders()
                      if name.lower() == "www-authenticate"]
        bearer = [value for value in challenges if re.search(r"\bBearer\s", value, re.I)]
        basic = any(re.search(r"\bBasic\s", value, re.I) for value in challenges)
        expected_bearer = self.args.mode != "legacy"
        expected_basic = self.args.mode != "oidc"
        if bool(bearer) != expected_bearer or basic != expected_basic:
            raise ProbeFailure(label + ": unexpected authentication schemes for " + self.args.mode)
        if self.args.mode == "oidc" and any(re.search(r"\bNegotiate\b", v, re.I)
                                             for v in challenges):
            raise ProbeFailure(label + ": OIDC-only mode offered Negotiate")
        if expected_bearer:
            if not any('authorization_uri="https://' in value and 'client_id="' in value
                       for value in bearer):
                raise ProbeFailure(label + ": incomplete Bearer discovery challenge")
            has_error = any('error="invalid_token"' in value for value in bearer)
            if has_error != invalid:
                raise ProbeFailure(label + ": incorrect invalid_token challenge")
        self.checks += 1

    def negative_probes(self):
        mailbox = urllib.parse.quote(self.args.mailbox, safe="")
        paths = [("MAPI emsmdb", "/mapi/emsmdb/?MailboxId=" + mailbox),
                 ("MAPI nspi", "/mapi/nspi/?MailboxId=" + mailbox),
                 ("Autodiscover", AUTODISCOVER),
                 ("EWS", "/EWS/Exchange.asmx"),
                 ("OAB", "/OAB/00000000-0000-0000-0000-000000000000/oab.xml")]
        variants = [("missing token", None, False),
                    ("empty Bearer", "Bearer", False),
                    ("invalid Bearer", "Bearer invalid", True)]
        if self.args.mode == "oidc":
            # Required OIDC rejects this before attempting any password lookup.
            variants.append(("disabled Basic", "Basic Og==", False))
        for name, path in paths:
            for kind, auth, invalid in variants:
                conn = self.connection()
                try:
                    response, _ = self.request(conn, path, auth)
                    self.unauthorized(response, name + " / " + kind, invalid)
                finally:
                    conn.close()

    def own_autodiscover(self, response, payload):
        if response.status != 200:
            raise ProbeFailure("Valid token: expected Autodiscover HTTP 200, received " + str(response.status))
        if b"<!DOCTYPE" in payload.upper():
            raise ProbeFailure("Unexpected Autodiscover document type")
        try:
            root = ET.fromstring(payload)
        except ET.ParseError as exc:
            raise ProbeFailure("Autodiscover response is not valid XML") from exc
        localname = lambda element: element.tag.rsplit("}", 1)[-1]
        if (localname(root) != "Autodiscover" or
                not any(localname(element) == "Action" and element.text == "settings"
                        for element in root.iter()) or
                any(localname(element) == "Error" for element in root.iter())):
            raise ProbeFailure("Autodiscover did not return mailbox settings")
        self.checks += 1

    def same_connection(self, token):
        conn = self.connection()
        body = autodiscover_request(self.args.mailbox)
        sequence = [("valid token", "Bearer " + token, False),
                    ("missing token after success", None, False),
                    ("invalid token after success", "Bearer invalid", True),
                    ("empty Bearer after success", "Bearer", False),
                    ("valid token again", "Bearer " + token, False)]
        try:
            conn.connect()
            original_socket = conn.sock
            for index, (label, auth, invalid) in enumerate(sequence):
                if conn.sock is not original_socket:
                    raise ProbeFailure("Server did not preserve the TCP connection")
                response, payload = self.request(conn, AUTODISCOVER, auth, body)
                if conn.sock is not original_socket or response.will_close:
                    raise ProbeFailure("Server closed or replaced the TCP connection during the identity test")
                if index in {0, 4}:
                    self.own_autodiscover(response, payload)
                else:
                    self.unauthorized(response, label, invalid)
        finally:
            conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True, help="HTTPS origin or numeric loopback HTTP origin")
    parser.add_argument("--mailbox", required=True, help="The test user's own canonical SMTP address")
    parser.add_argument("--mode", required=True, choices=["legacy", "mixed", "oidc"])
    parser.add_argument("--host", help="Optional Host header for an isolated backend")
    parser.add_argument("--ca", help="CA certificate file for verified HTTPS")
    parser.add_argument("--timeout", type=float, default=15, help="Per-request timeout in seconds")
    parser.add_argument("--token-stdin", action="store_true", help="Read an access token only from standard input")
    args = parser.parse_args()
    try:
        parsed = endpoint(args.url)
        if args.host:
            authority(args.host)
        if (not args.mailbox or "@" not in args.mailbox or
                any(ord(c) <= 32 for c in args.mailbox) or len(args.mailbox) > 320):
            raise ValueError("A canonical test mailbox address is required")
        if not 0 < args.timeout <= 300:
            raise ValueError("Timeout must be greater than zero and at most 300 seconds")
        if args.token_stdin and args.mode == "legacy":
            raise ValueError("Positive OIDC token tests require mixed or oidc mode")
        token = read_token() if args.token_stdin else None
        test = SmokeTest(args, parsed)
        test.negative_probes()
        if token is not None:
            test.same_connection(token)
        print("PASS: {} HTTP authentication checks ({}){}".format(
            test.checks, args.mode,
            "; same-connection identity isolation verified" if token is not None else ""))
        return 0
    except (ValueError, OSError, http.client.HTTPException, ProbeFailure) as exc:
        # No exception text from token-bearing HTTP operations is printed.
        if isinstance(exc, (ValueError, ProbeFailure)):
            print("FAIL: " + str(exc), file=sys.stderr)
        else:
            print("FAIL: transport error (" + type(exc).__name__ + ")", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
