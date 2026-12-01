// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2024–2026 grommunio GmbH
// This file is part of Gromox.
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <vector>
#include <libHX/ctype_helper.h>
#include <libHX/option.h>
#include <gromox/config_file.hpp>
#include <gromox/freebusy.hpp>
#include <gromox/genimport.hpp>
#include <gromox/mapidefs.h>
#include <gromox/paths.h>
#include "mbop.hpp"

using namespace gromox;

namespace getfreebusy {

static constexpr struct HXoption g_options_table[] = {
	{{}, 'a', HXTYPE_STRING, {}, {}, {}, 0, "Start time (localtime; respects $TZ)"},
	{{}, 'b', HXTYPE_STRING, {}, {}, {}, 0, "End time (localtime; respects $TZ)"},
	{{}, 'x', HXTYPE_STRING, {}, {}, {}, 0, "Requestor account name (not the same as -d/-u)"},
	MBOP_AUTOHELP,
	HXOPT_TABLEEND,
};

static constexpr cfg_directive x500_defaults[] = {
	{"x500_org_name", "Gromox default"},
	CFG_TABLE_END,
};

static int xmktime(const char *str, time_t *out)
{
	char *end = nullptr;
	*out = strtol(str, &end, 0);
	if (end == nullptr || *end == '\0')
		/* looks like we've got ourselves a unixts */
		return 0;
	struct tm tm{};
	end = strptime(str, "%FT%T", &tm);
	if (end == nullptr) {
		mbop_fprintf(stderr, "\"%s\" not understood. Required format is \"2024-01-01T00:00:00\" (withour or with zone offset), or unixtime.\n", str);
		return -1;
	}
	int min_west = 0;
	bool has_zone = false;
	if (end != nullptr)
		has_zone = simple_zone_to_minwest(end, &min_west, &end);
	if (end != nullptr && *end != '\0') {
		mbop_fprintf(stderr, "Don't know what to do with: \"%s\". Remove it.\n", end);
		return -1;
	}
	tm.tm_wday = -1;
	tm.tm_isdst = -1;
	*out = has_zone ? timegm(&tm) + 60 * min_west : mktime(&tm);
	if (*out == -1 && tm.tm_wday == -1) {
		mbop_fprintf(stderr, "\"%s\" not understood by mktime\n", str);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *g_start_txt = nullptr, *g_end_txt = nullptr, *g_requestor = nullptr;
	HXopt6_auto_result result;
	if (HX_getopt6(g_options_table, argc, argv, &result, HXOPT_USAGEONERR |
	    HXOPT_ITER_OPTS) != HXOPT_ERR_SUCCESS || g_exit_after_optparse)
		return EXIT_PARAM;
	for (int i = 0; i < result.nopts; ++i) {
		switch (result.desc[i]->sh) {
		case 'a': g_start_txt = result.oarg[i]; break;
		case 'b': g_end_txt   = result.oarg[i]; break;
		case 'x': g_requestor = result.oarg[i]; break;
		}
	}

	time_t start_time = -1, end_time = -1;
	if (g_start_txt != nullptr && xmktime(g_start_txt, &start_time) < 0)
		return EXIT_PARAM;
	if (g_end_txt != nullptr && xmktime(g_end_txt, &end_time) < 0)
		return EXIT_PARAM;
	auto cfg = config_file_initd("exmdb_provider.cfg", PKGSYSCONFDIR, x500_defaults);
	if (cfg == nullptr) {
		mbop_fprintf(stderr, "config_file_initd exmdb_provider.cfg: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	std::vector<freebusy_event> fbout;
	auto err = get_freebusy(g_requestor, g_storedir, cfg->get_value("x500_org_name"),
	           start_time, end_time, fbout);
	if (err != ecSuccess) {
		mbop_fprintf(stderr, "get_freebusy: %s\n", mapi_strerror(err));
		return EXIT_FAILURE;
	}
	printf("Results (%zu row(s)):\n", fbout.size());
	for (const auto &e : fbout) {
		char start_tx[64], end_tx[64];
		struct tm tm{};
		localtime_r(&e.start_time, &tm);
		strftime(start_tx, std::size(start_tx), "%FT%T", &tm);
		localtime_r(&e.end_time, &tm);
		strftime(end_tx, std::size(end_tx), "%FT%T", &tm);
		printf("{start=%s, end=%s, busy=%u, details?=%u, meeting?=%u, "
		       "recurring?=%u, exception?=%u, reminder?=%u, private?=%u, "
		       "id=%s, subject=\"%s\", location=\"%s\"}}\n",
		       start_tx, end_tx, e.busy_status, e.has_details,
		       e.is_meeting, e.is_recurring, e.is_exception,
		       e.is_reminderset, e.is_private,
		       e.id ? e.id->c_str() : "",
		       e.subject ? e.subject->c_str() : "",
		       e.location ? e.location->c_str() : "");
	}
	return EXIT_SUCCESS;
}

}
