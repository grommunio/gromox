// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include "../exch/zcore/oidc_auth.hpp"
#include <cstdio>
#include <cstdlib>

static unsigned int checks, calls, privilege;
static bool accepted = true;
static std::string canonical = "alice@example.test", maildir = "/test-only";

static bool verify(const char *token, unsigned int requested, sql_meta_result &result)
{
	++calls;
	privilege = requested;
	result.username = canonical;
	result.maildir = maildir;
	return accepted && std::string_view(token) == "signed.access.token";
}

static void check(bool ok, const char *message)
{
	++checks;
	if (!ok) {
		fprintf(stderr, "FAIL: %s\n", message);
		std::exit(EXIT_FAILURE);
	}
}

int main()
{
	sql_meta_result result;

	/* Invalid requests must not reach the verifier. */
	check(!zcore_oidc_authenticate(nullptr, "signed.access.token", "", result), "disabled OIDC fails closed");
	check(!zcore_oidc_authenticate(verify, nullptr, "", result), "missing token rejected");
	check(!zcore_oidc_authenticate(verify, "", "", result), "empty token rejected");
	check(!zcore_oidc_authenticate(verify, "signed.access.token", nullptr, result), "missing username argument rejected");
	check(!zcore_oidc_authenticate(verify, std::string(65537, 'x').c_str(), "", result), "oversized token rejected");
	check(!zcore_oidc_authenticate(verify, "signed.access.token", std::string(UADDR_SIZE, 'x').c_str(), result), "oversized identity hint rejected");
	check(calls == 0, "invalid inputs do not invoke verifier");

	/* Only the verified canonical mailbox may create an EAS session. */
	check(zcore_oidc_authenticate(verify, "signed.access.token", "alice@example.test", result), "canonical mailbox authenticates");
	check(privilege == USER_PRIVILEGE_EAS, "EAS privilege is mandatory");
	check(zcore_oidc_authenticate(verify, "signed.access.token", "ALICE@EXAMPLE.TEST", result), "canonical identity comparison ignores case");
	check(zcore_oidc_authenticate(verify, "signed.access.token", "", result) && result.username == canonical, "signed identity supplies omitted EAS user");
	for (auto user : {"bob@example.test", "alice", "DOMAIN\\alice", "alice@example.test ", "bob#alice@example.test"})
		check(!zcore_oidc_authenticate(verify, "signed.access.token", user, result), "identity mismatch and impersonation rejected");

	accepted = false;
	check(!zcore_oidc_authenticate(verify, "signed.access.token", "alice@example.test", result), "invalid JWT or denied account/EAS privilege rejected");
	accepted = true;
	check(!zcore_oidc_authenticate(verify, "invalid.token", "alice@example.test", result), "token cannot be replaced by identity hint");

	/* Invalid account metadata must not reach session creation. */
	canonical.clear();
	check(!zcore_oidc_authenticate(verify, "signed.access.token", "", result), "empty canonical account rejected");
	canonical.assign(UADDR_SIZE, 'x');
	check(!zcore_oidc_authenticate(verify, "signed.access.token", "", result), "oversized canonical account rejected");
	canonical = std::string("alice@example.test\0suffix", 25);
	check(!zcore_oidc_authenticate(verify, "signed.access.token", "alice@example.test", result), "embedded NUL cannot truncate canonical comparison");
	canonical = "alice@example.test";
	maildir.clear();
	check(!zcore_oidc_authenticate(verify, "signed.access.token", "", result), "missing mailbox rejected before session creation");
	printf("Zcore OIDC authorization tests passed (%u checks)\n", checks);
}
