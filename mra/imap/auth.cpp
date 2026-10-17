// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <cstring>
#include <string_view>
#include <libHX/string.h>
#include <gromox/authmgr.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/util.hpp>
#include "imap.hpp"
#include "../xoauth2.hpp"

using namespace gromox;

static int icp_xoauth2(std::string_view response, imap_context &ctx) try
{
	ctx.proto_stat = iproto_stat::noauth;
	if (response == "*")
		return 1800 | DISPATCH_TAG;
	xoauth2_request request;
	sql_meta_result mres;
	if (!xoauth2_login(response, system_services_auth_login_oidc,
	    mysql_adaptor_meta, USER_PRIVILEGE_IMAP, std::size(ctx.username),
	    request, mres) ||
	    mres.maildir.empty() || mres.maildir.size() >= std::size(ctx.maildir)) {
		++ctx.auth_times;
		ctx.proto_stat = iproto_stat::xoauth2_error;
		/* XOAUTH2 clients acknowledge the SASL error challenge with an empty response. */
		static constexpr char challenge[] =
			"+ eyJzdGF0dXMiOiI0MDEiLCJzY2hlbWVzIjoiYmVhcmVyIn0=\r\n";
		imap_parser_safe_write(&ctx, challenge, sizeof(challenge) - 1);
		imap_parser_log_info(&ctx, LV_WARN, "XOAUTH2 rejected for \"%s\": %s",
			request.username.c_str(), mres.errstr.empty() ?
			"mailbox unavailable" : mres.errstr.c_str());
		return DISPATCH_CONTINUE;
	}
	if (!system_services_judge_user(mres.username.c_str()))
		return 1901 | DISPATCH_TAG | DISPATCH_SHOULD_CLOSE;
	gx_strlcpy(ctx.username, mres.username.c_str(), std::size(ctx.username));
	gx_strlcpy(ctx.maildir, mres.maildir.c_str(), std::size(ctx.maildir));
	if (mres.lang.empty())
		mres.lang = znul(g_config_file->get_value("default_lang"));
	gx_strlcpy(ctx.defcharset, resource_get_default_charset(mres.lang.c_str()),
		std::size(ctx.defcharset));
	ctx.proto_stat = iproto_stat::auth;
	imap_parser_log_info(&ctx, LV_DEBUG, "XOAUTH2 login ok");
	return 1705 | DISPATCH_TAG;
} catch (const std::bad_alloc &) {
	ctx.proto_stat = iproto_stat::noauth;
	return 1918 | DISPATCH_TAG;
}

int icp_xoauth2_response(const char *cmdbuf, imap_context &ctx)
{
	if (ctx.proto_stat == iproto_stat::xoauth2_error) {
		ctx.proto_stat = iproto_stat::noauth;
		if (strcmp(cmdbuf, "*") == 0)
			return icp_dval(cmdbuf, ctx, 1800 | DISPATCH_TAG);
		/* Do not ban an account named by an unauthenticated SASL response. */
		return icp_dval(cmdbuf, ctx, 1904 | DISPATCH_TAG |
		       (ctx.auth_times >= g_max_auth_times ? DISPATCH_SHOULD_CLOSE : 0));
	}
	return icp_dval(cmdbuf, ctx,
	       icp_xoauth2(std::string_view(cmdbuf, ctx.command_len), ctx));
}

int icp_authenticate(std::span<std::string> argv, imap_context &ctx)
{
	auto pcontext = &ctx;
	if (g_support_tls && g_force_tls && pcontext->connection.ssl == nullptr)
		return 1802;
	if (argv.size() < 3 || argv.size() > 4)
		return 1800;
	if (pcontext->is_authed())
		return 1803;
	if (strcasecmp(argv[2].c_str(), "XOAUTH2") == 0) {
		if (!g_imap_auth_oidc || system_services_auth_login_oidc == nullptr)
			return 1800;
		if (ctx.connection.ssl == nullptr)
			return 1802;
		gx_strlcpy(ctx.tag_string, argv[0].c_str(), std::size(ctx.tag_string));
		/* RFC 4959 section 3: "=" is an empty initial response, so just prompt. */
		if (argv.size() == 4 && argv[3] != "=")
			return icp_xoauth2(argv[3], ctx);
		ctx.proto_stat = iproto_stat::xoauth2;
		imap_parser_safe_write(&ctx, "+ \r\n", 4);
		return DISPATCH_CONTINUE;
	}
	if (argv.size() != 3 || strcasecmp(argv[2].c_str(), "LOGIN") != 0)
		return 1800;
	gx_strlcpy(pcontext->tag_string, argv[0].c_str(), std::size(pcontext->tag_string));
	pcontext->proto_stat = iproto_stat::username;
	static constexpr char prompt[] = "+ VXNlciBOYW1lAA==\r\n";
	imap_parser_safe_write(pcontext, prompt, strlen(prompt));
	return DISPATCH_CONTINUE;
}
