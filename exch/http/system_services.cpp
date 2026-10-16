// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#include <cstdio>
#include <gromox/authmgr.hpp>
#include <gromox/defs.h>
#include <gromox/svc_loader.hpp>
#include <gromox/util.hpp>
#include "system_services.hpp"

using namespace gromox;

decltype(system_services_judge_addr) system_services_judge_addr;
bool (*system_services_judge_user)(const char *);
void (*system_services_ban_user)(const char *, int);
decltype(system_services_auth_login) system_services_auth_login;
decltype(system_services_auth_login_oidc) system_services_auth_login_oidc;

int system_services_run()
{
#define E(f, s) do { \
	(f) = reinterpret_cast<decltype(f)>(service_query((s), typeid(decltype(*(f))))); \
	if ((f) == nullptr) { \
		mlog(LV_ERR, "system_services: failed to get the \"%s\" service", (s)); \
		return -1; \
	} \
} while (false)

	E(system_services_judge_addr, "ip_filter_judge");
	E(system_services_judge_user, "user_filter_judge");
	E(system_services_ban_user, "user_filter_ban");
	E(system_services_auth_login, "auth_login_gen");
	/*
	 * The OIDC verifier is independent of the legacy web SSO service.
	 * main() requires it before starting an OAuth-enabled listener.
	 */
	system_services_auth_login_oidc = reinterpret_cast<decltype(system_services_auth_login_oidc)>(
		service_query("auth_login_oidc",
		typeid(decltype(*system_services_auth_login_oidc))));
	return 0;
#undef E
}
