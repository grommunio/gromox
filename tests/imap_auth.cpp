// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
/* Exercise the actual IMAP authentication handlers with an injected verifier. */
#include "../mra/imap/auth.cpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>

bool g_support_tls = true, g_force_tls = false, g_imap_auth_oidc = true;
int g_max_auth_times = 3;
std::shared_ptr<config_file> g_config_file = std::make_shared<config_file>();
static std::string output, mailbox = "alice@example.test";
static bool accept_token = true, allow_user = true;
static unsigned int code, checks, calls, meta_calls, wanted_privilege;

imap_context::imap_context() { connection.sockd = -1; }
void imap_parser_safe_write(imap_context *, const void *data, size_t size)
{
	output.append(static_cast<const char *>(data), size);
}
void imap_parser_log_info(imap_context *, int, const char *, ...) {}
const char *resource_get_default_charset(const char *) { return "UTF-8"; }
int icp_dval(const char *, imap_context &, unsigned int result)
{
	code = result & DISPATCH_VALMASK;
	return result & DISPATCH_ACTMASK;
}

static bool verify(const char *token, unsigned int privilege, sql_meta_result &result)
{
	++calls;
	wanted_privilege = privilege;
	result.username = mailbox;
	result.maildir = "/not-opened-by-this-test";
	result.lang = "en";
	return accept_token && std::string_view(token) == "signed.access.token";
}
authmgr_login_t2 system_services_auth_login_oidc = verify;

/* Fake alias table: alias@example.test is an alternate name of alice's mailbox. */
errno_t mysql_adaptor_meta(const char *username, unsigned int, sql_meta_result &result)
{
	++meta_calls;
	if (std::string_view(username) != "alias@example.test")
		return ENOENT;
	result.username = "alice@example.test";
	return 0;
}
static bool judge_user(const char *)
{
	return allow_user;
}
bool (*system_services_judge_user)(const char *) = judge_user;

static void check(bool ok, const char *what)
{
	++checks;
	if (ok)
		return;
	fprintf(stderr, "FAIL: %s\n", what);
	std::exit(EXIT_FAILURE);
}

static std::string frame(const char *user = "alice@example.test")
{
	return base64_encode("user=" + std::string(user) + "\1auth=Bearer signed.access.token\1\1");
}

static int authenticate(imap_context &ctx, const char *mechanism,
    const std::string *initial = nullptr)
{
	std::vector<std::string> args = {"a1", "AUTHENTICATE", mechanism};
	if (initial != nullptr)
		args.push_back(*initial);
	output.clear();
	return icp_authenticate(args, ctx);
}

static int continuation(imap_context &ctx, const std::string &input)
{
	std::memcpy(ctx.command_buffer, input.data(), input.size());
	ctx.command_buffer[input.size()] = '\0';
	ctx.command_len = input.size();
	code = 0; output.clear();
	return icp_xoauth2_response(ctx.command_buffer, ctx);
}

int main()
{
	imap_context ctx;
	ctx.proto_stat = iproto_stat::noauth;
	auto token = frame();
	check(authenticate(ctx, "XOAUTH2", &token) == 1802, "XOAUTH2 requires TLS even when password auth does not");
	check(calls == 0, "plaintext does not invoke verifier");
	/* The handler only tests TLS presence; TLS itself is owned by the existing parser. */
	ctx.connection.ssl = reinterpret_cast<SSL *>(1);
	g_imap_auth_oidc = false;
	check(authenticate(ctx, "XOAUTH2", &token) == 1800, "XOAUTH2 opt-in is required");
	g_imap_auth_oidc = true;
	system_services_auth_login_oidc = nullptr;
	check(authenticate(ctx, "XOAUTH2", &token) == 1800, "unavailable verifier fails closed");
	system_services_auth_login_oidc = verify;
	const auto malformed = token + std::string("\0ignored", 8);
	check(authenticate(ctx, "XOAUTH2", &malformed) == DISPATCH_CONTINUE &&
	      ctx.proto_stat == iproto_stat::xoauth2_error && calls == 0,
	      "owning initial-response string does not truncate embedded NUL");
	check(continuation(ctx, "") == DISPATCH_CONTINUE && code == 1904,
	      "malformed initial response completes failed authentication");
	check(authenticate(ctx, "XOAUTH2") == DISPATCH_CONTINUE,
	      "malformed continuation exchange begins");
	check(continuation(ctx, malformed) == DISPATCH_CONTINUE &&
	      ctx.proto_stat == iproto_stat::xoauth2_error && calls == 0,
	      "continuation preserves explicit length across embedded NUL");
	check(continuation(ctx, "") == DISPATCH_CONTINUE && code == 1904,
	      "malformed continuation completes failed authentication");
	ctx.auth_times = 0;
	check(authenticate(ctx, "XOAUTH2") == DISPATCH_CONTINUE && output == "+ \r\n" &&
	      ctx.proto_stat == iproto_stat::xoauth2, "two-step authentication challenge");
	check(continuation(ctx, "*") == DISPATCH_CONTINUE && code == 1800 &&
	      ctx.proto_stat == iproto_stat::noauth, "SASL cancellation restores unauthenticated state");
	const std::string empty_initial = "=";
	check(authenticate(ctx, "XOAUTH2", &empty_initial) == DISPATCH_CONTINUE && output == "+ \r\n" &&
	      ctx.proto_stat == iproto_stat::xoauth2 && calls == 0, "SASL-IR \"=\" is an empty initial response");
	check(continuation(ctx, "*") == DISPATCH_CONTINUE && code == 1800 &&
	      ctx.proto_stat == iproto_stat::noauth, "empty initial response exchange can be cancelled");
	check(authenticate(ctx, "XOAUTH2", &token) == (1705 | DISPATCH_TAG), "initial response authenticates");
	check(ctx.is_authed() && std::string_view(ctx.username) == "alice@example.test" &&
	      std::string_view(ctx.maildir) == "/not-opened-by-this-test", "canonical authenticated mailbox installed");
	check(meta_calls == 0, "matching authzid needs no alias lookup");
	check(wanted_privilege == USER_PRIVILEGE_IMAP, "IMAP privilege checked");
	check(authenticate(ctx, "XOAUTH2", &token) == 1803, "re-authentication cannot replace identity");
	ctx.proto_stat = iproto_stat::noauth; ctx.username[0] = ctx.maildir[0] = '\0';
	check(authenticate(ctx, "XOAUTH2") == DISPATCH_CONTINUE, "second two-step exchange begins");
	check(continuation(ctx, token) == DISPATCH_CONTINUE && code == 1705 && ctx.is_authed(),
	      "continuation authenticates with original tag");
	ctx.proto_stat = iproto_stat::noauth; ctx.username[0] = ctx.maildir[0] = '\0';
	mailbox = "other@example.test";
	check(authenticate(ctx, "XOAUTH2", &token) == DISPATCH_CONTINUE &&
	      ctx.proto_stat == iproto_stat::xoauth2_error && output.starts_with("+ "),
	      "mismatched authzid gets SASL error challenge");
	check(!ctx.is_authed() && !*ctx.username && !*ctx.maildir, "failed token never installs mailbox identity");
	check(continuation(ctx, "") == DISPATCH_CONTINUE && code == 1904 &&
	      ctx.proto_stat == iproto_stat::noauth, "empty error acknowledgement completes failed authentication");
	auto alias = frame("alias@example.test");
	check(authenticate(ctx, "XOAUTH2", &alias) == DISPATCH_CONTINUE &&
	      ctx.proto_stat == iproto_stat::xoauth2_error, "alias of another mailbox is rejected");
	check(continuation(ctx, "") == DISPATCH_CONTINUE && code == 1904, "alias rejection completes");
	mailbox = "alice@example.test"; meta_calls = 0;
	check(authenticate(ctx, "XOAUTH2", &alias) == (1705 | DISPATCH_TAG) && meta_calls == 1 &&
	      std::string_view(ctx.username) == "alice@example.test", "alias authzid is canonicalised to the token mailbox");
	ctx.proto_stat = iproto_stat::noauth; ctx.username[0] = ctx.maildir[0] = '\0';
	ctx.auth_times = 1; /* only the authzid mismatch above counts for the close test */
	accept_token = false;
	check(authenticate(ctx, "XOAUTH2", &token) == DISPATCH_CONTINUE, "invalid token gets error challenge");
	check(continuation(ctx, token) == DISPATCH_CONTINUE && code == 1904 && !ctx.is_authed(),
	      "token sent in error state is discarded, never reinterpreted as authentication");
	check(authenticate(ctx, "XOAUTH2", &token) == DISPATCH_CONTINUE, "final invalid token challenge");
	check(continuation(ctx, "") == DISPATCH_SHOULD_CLOSE && code == 1904,
	      "per-connection failures eventually close connection");
	accept_token = true; allow_user = false;
	check(authenticate(ctx, "XOAUTH2", &token) == (1901 | DISPATCH_TAG | DISPATCH_SHOULD_CLOSE),
	      "authenticated account user filter remains enforced");
	allow_user = true;
	check(authenticate(ctx, "LOGIN") == DISPATCH_CONTINUE && ctx.proto_stat == iproto_stat::username,
	      "legacy AUTHENTICATE LOGIN remains available");
	ctx.connection.ssl = nullptr;
	printf("PASS: %u IMAP authentication handler checks\n", checks);
}
