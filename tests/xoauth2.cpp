// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include "../mra/xoauth2.hpp"

using namespace gromox;
static unsigned int checks, calls, resolves, privilege_seen;
static bool verifier_accepts = true;
static std::string canonical_username = "alice@example.test";

static void check(bool condition, const char *message)
{
	++checks;
	if (!condition) {
		fprintf(stderr, "FAIL: %s\n", message);
		exit(EXIT_FAILURE);
	}
}

static bool verifier(const char *token, unsigned int privilege, sql_meta_result &result)
{
	++calls;
	privilege_seen = privilege;
	check(std::string_view(token) == "signed.access.token", "verifier gets only token");
	result.username = canonical_username;
	return verifier_accepts;
}

/* Fake alias table: alias@example.test is an alternate name of alice's mailbox. */
static errno_t resolver(const char *username, unsigned int privilege, sql_meta_result &result)
{
	++resolves;
	check(privilege == WANTPRIV_METAONLY, "alias lookup is metadata only");
	if (std::string_view(username) != "alias@example.test")
		return ENOENT;
	result.username = "alice@example.test";
	return 0;
}

static std::string frame(std::string_view username = "alice@example.test",
    std::string_view token = "signed.access.token")
{
	return "user=" + std::string(username) + '\1' + "auth=Bearer " +
	       std::string(token) + "\1\1";
}

int main()
{
	xoauth2_request request;
	auto valid = base64_encode(frame());
	check(xoauth2_parse(valid, request), "standard SASL frame");
	check(request.username == "alice@example.test" &&
	      request.token.value == "signed.access.token", "decoded fields");
	for (auto bad : {"", "=", "*", "AAAA=", "====", "A===", "AA=A", "AA==extra",
	     "AB==", "AAF=", "AA-_", "AA A", "AA\tA", "AA\nA", "AA\rA"}) {
		check(!xoauth2_parse(bad, request), "invalid Base64 rejected");
		check(request.username.empty() && request.token.value.empty(), "failure clears old credentials");
	}
	for (auto bad : {std::string("user=alice@example.test"),
	     frame(""), frame("alice@example.test!other@example.test"),
	     frame(" alice@example.test"), frame("alice@example.test "),
	     frame("alice\r@example.test"), frame("alice\n@example.test"),
	     frame(std::string_view("alice\0@example.test", 19)),
	     frame("alice@example.test", ""), frame("alice@example.test", "token with spaces"),
	     frame("alice@example.test", "token\n"), frame("alice@example.test", "token\1extra"),
	     frame("alice@example.test", std::string_view("token\0tail", 10)),
	     frame() + "tail", frame() + '\1',
	     std::string("user=alice@example.test\1auth=Basic password\1\1"),
	     std::string("user=alice@example.test\1auth=bearer token\1\1"),
	     std::string("user=alice@example.test\1host=example.test\1auth=Bearer token\1\1"),
	     std::string("user=alice@example.test\1auth=Bearer token\1")})
		check(!xoauth2_parse(base64_encode(bad), request), "malformed or delegated SASL frame rejected");
	check(!xoauth2_parse(std::string(65536, 'A'), request), "bounded SASL response");
	for (unsigned int c = 0; c < 256; ++c) {
		auto raw = frame("alice@example.test", std::string(1, static_cast<char>(c)));
		check(xoauth2_parse(base64_encode(raw), request) == (c > 32 && c < 127),
		      "token rejects control/non-ASCII bytes");
	}
	sql_meta_result result;
	check(xoauth2_login(valid, verifier, resolver, USER_PRIVILEGE_IMAP, 256, request, result), "authorized canonical identity");
	check(privilege_seen == USER_PRIVILEGE_IMAP, "IMAP privilege passed to verifier");
	check(resolves == 0, "matching authzid needs no alias lookup");
	auto previous_calls = calls;
	check(!xoauth2_login("bad", verifier, resolver, USER_PRIVILEGE_IMAP, 256, request, result) &&
	      !result.errstr.empty() && request.username.empty(), "malformed input fails before verification");
	check(!xoauth2_login(valid, nullptr, resolver, USER_PRIVILEGE_IMAP, 256, request, result), "missing verifier fails closed");
	check(!xoauth2_login(valid, verifier, resolver, USER_PRIVILEGE_IMAP, 4, request, result), "bounded authzid before verification");
	check(calls == previous_calls && resolves == 0, "invalid requests do not call verifier or resolver");
	canonical_username = "other@example.test";
	check(!xoauth2_login(valid, verifier, resolver, USER_PRIVILEGE_IMAP, 256, request, result) &&
	      request.username == "alice@example.test" && !result.errstr.empty(),
	      "other mailbox cannot be selected; attempted authzid and reason reported");
	auto aliased = base64_encode(frame("alias@example.test"));
	check(!xoauth2_login(aliased, verifier, resolver, USER_PRIVILEGE_IMAP, 256, request, result), "alias of another mailbox cannot select it");
	canonical_username = "alice@example.test";
	resolves = 0;
	check(xoauth2_login(aliased, verifier, resolver, USER_PRIVILEGE_IMAP, 256, request, result) && resolves == 1 &&
	      result.username == "alice@example.test", "alias authzid resolves to the token mailbox");
	check(!xoauth2_login(aliased, verifier, nullptr, USER_PRIVILEGE_IMAP, 256, request, result), "alias needs a resolver");
	check(!xoauth2_login(base64_encode(frame("unknown@example.test")), verifier, resolver,
	      USER_PRIVILEGE_IMAP, 256, request, result), "unknown authzid rejected");
	canonical_username = "";
	check(!xoauth2_login(valid, verifier, resolver, USER_PRIVILEGE_IMAP, 256, request, result), "empty authenticated identity rejected");
	canonical_username.assign(256, 'a');
	check(!xoauth2_login(valid, verifier, resolver, USER_PRIVILEGE_IMAP, 256, request, result), "authenticated identity cannot truncate");
	canonical_username = "ALICE@EXAMPLE.TEST";
	check(xoauth2_login(valid, verifier, resolver, USER_PRIVILEGE_IMAP, 256, request, result), "canonical identity comparison is case insensitive");
	verifier_accepts = false;
	check(!xoauth2_login(valid, verifier, resolver, USER_PRIVILEGE_IMAP, 256, request, result), "signature or protocol privilege rejection honored");
	printf("PASS: %u XOAUTH2 framing and authorization checks\n", checks);
}
