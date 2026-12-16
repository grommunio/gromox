// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
#include <fmt/format.h>
#include <libHX/defs.h>
#include <libHX/string.h>
#include <gromox/algorithm.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/fileio.h>
#include <gromox/ical.hpp>
#include <gromox/mapidefs.h>
#include <gromox/oxcmail.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>
#define MAX_TZRULE_NUMBER						128

#define MAX_TZDEFINITION_LENGTH					(68*MAX_TZRULE_NUMBER+270)

using namespace std::string_literals;
using namespace gromox;
using propididmap_t = std::unordered_map<uint16_t, uint16_t>;
using namemap = std::unordered_map<int, PROPERTY_NAME>;
using event_list_t = std::vector<const ical_component *>;
using uidxevent_list_t = std::unordered_map<std::string, event_list_t>;
using message_ptr = std::unique_ptr<MESSAGE_CONTENT, mc_delete>;

static constexpr char
	PidNameKeywords[] = "Keywords",
	PidNameLocationUrl[] = "urn:schemas:calendar:locationurl";
static constexpr size_t namemap_limit = 0x1000;
static constexpr uint32_t indet_rendering_pos = UINT32_MAX;
static constexpr char fmt_date[] = "%04d%02d%02d",
	fmt_datetimelcl[] = "%04d%02d%02dT%02d%02d%02d",  /* needs buf[16] */
	fmt_datetimeutc[] = "%04d%02d%02dT%02d%02d%02dZ"; /* needs buf[17] */
static constexpr size_t appt_max_exceptions = 1024;

static ec_error_t namemap_add(namemap &phash, uint32_t id, PROPERTY_NAME &&el) try
{
	/* Avoid uninitialized read when the copy/transfer is made */
	if (el.kind == MNID_ID)
		el.pname = nullptr;
	else
		el.lid = 0;
	if (phash.size() >= namemap_limit)
		return ecNPQuotaExceeded;
	if (!phash.emplace(id, std::move(el)).second)
		return ecDuplicateName;
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecMAPIOOM;
}

static ec_error_t oxcical_parse_vtsubcomponent(const ical_component &sub,
    int32_t *pbias, int32_t *pdaylightbias, int16_t *pyear, SYSTEMTIME *pdate)
{
	int dayofweek;
	int weekorder;
	const char *pvalue;
	const char *pvalue1;
	const char *pvalue2;

	*pdate = {};
	auto piline = sub.get_line("TZOFFSETTO");
	if (piline == nullptr)
		return ecInvalidParam;
	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return ecInvalidParam;
	int west = 0;
	if (!simple_zone_to_minwest(pvalue, &west, nullptr))
		return ecInvalidParam;
	*pbias = west;
	if (strcasecmp(sub.m_name.c_str(), "DAYLIGHT") == 0) {
		piline = sub.get_line("TZOFFSETFROM");
		if (piline == nullptr)
			return ecInvalidParam;
		pvalue = piline->get_first_subvalue();
		if (pvalue == nullptr)
			return ecInvalidParam;
		int fromwest = 0;
		if (!simple_zone_to_minwest(pvalue, &fromwest, nullptr))
			return ecInvalidParam;
		*pdaylightbias = west - fromwest;
	}
	piline = sub.get_line("DTSTART");
	if (piline == nullptr)
		return ecInvalidParam;
	if (piline->get_first_paramval("TZID") != nullptr)
		return ecInvalidParam;
	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return ecInvalidParam;
	ical_time itime{};
	if (!itime.assign_datetime(pvalue) || itime.type == itime_type::utc)
		/* Z specifier should not be used with VTIMEZONE.DTSTART */
		return ecInvalidParam;
	*pyear = itime.year;
	pdate->hour = itime.hour;
	pdate->minute = itime.minute;
	pdate->second = itime.second;
	piline = sub.get_line("RRULE");
	if (piline == nullptr) {
		pdate->year = 0;
		pdate->month = itime.month;
		pdate->dayofweek = ical_get_dayofweek(
			itime.year, itime.month, itime.day);
		pdate->day = ical_get_monthweekorder(itime.day);
		return ecSuccess;
	}
	pvalue = piline->get_first_subvalue_by_name("FREQ");
	if (pvalue == nullptr || strcasecmp(pvalue, "YEARLY") != 0)
		return ecInvalidParam;
	pvalue = piline->get_first_subvalue_by_name("BYDAY");
	pvalue1 = piline->get_first_subvalue_by_name("BYMONTHDAY");
	if ((pvalue == nullptr && pvalue1 == nullptr) ||
	    (pvalue != nullptr && pvalue1 != nullptr))
		return ecInvalidParam;
	pvalue2 = piline->get_first_subvalue_by_name("BYMONTH");
	if (pvalue2 == nullptr) {
		pdate->month = itime.month;
	} else {
		pdate->month = strtol(pvalue2, nullptr, 10);
		if (pdate->month < 1 || pdate->month > 12)
			return ecInvalidParam;
	}
	if (pvalue != nullptr) {
		pdate->year = 0;
		if (!ical_parse_byday(pvalue, &dayofweek, &weekorder))
			return ecInvalidParam;
		if (weekorder == -1)
			weekorder = 5;
		if (weekorder > 5 || weekorder < 1)
			return ecInvalidParam;
		pdate->dayofweek = dayofweek;
		pdate->day = weekorder;
	} else {
		pdate->year = 1;
		pdate->dayofweek = 0;
		pdate->day = strtol(pvalue1, nullptr, 10);
		if (abs(pdate->day) < 1 || abs(pdate->day) > 31)
			return ecInvalidParam;
	}
	return ecSuccess;
}

static ec_error_t oxcical_tzcom_to_def(const ical_component &vt, TZDEF &def) try
{
	auto piline = vt.get_line("TZID");
	if (piline == nullptr)
		return ecInvalidParam;
	auto keyname = deconst(piline->get_first_subvalue());
	if (keyname == nullptr)
		return ecInvalidParam;
	def.keyname = keyname;
	auto &rules = def.rules;
	rules.clear();

	for (const auto &comp : vt.component_list) {
		auto pcomponent = &comp;
		bool b_daylight;
		if (strcasecmp(pcomponent->m_name.c_str(), "STANDARD") == 0)
			b_daylight = false;
		else if (strcasecmp(pcomponent->m_name.c_str(), "DAYLIGHT") == 0)
			b_daylight = true;
		else
			continue;

		int32_t bias = 0, dstbias = 0;
		int16_t year = 0;
		SYSTEMTIME date{};
		auto err = oxcical_parse_vtsubcomponent(*pcomponent, &bias,
		           &dstbias, &year, &date);
		if (err != ecSuccess)
			return err;

		auto iter = ct_find_if(rules,
		            [=](const TZRULE &r) { return r.year == year; });
		if (iter == rules.end()) {
			rules.emplace_back();
			iter = std::prev(rules.end());
			iter->year = year;
		}
		if (b_daylight) {
			iter->daylightbias = dstbias;
			iter->daylightdate = date;
		} else {
			iter->bias = bias;
			iter->standarddate = date;
		}
	}
	if (rules.empty())
		return ecInvalidParam;
	std::sort(rules.begin(), rules.end());

	const TZRULE *std = nullptr, *dlit = nullptr;
	for (auto &r : rules) {
		if (r.standarddate.month != 0) {
			std = &r;
		} else if (std != nullptr) {
			r.standarddate = std->standarddate;
			r.bias = std->bias;
		}
		if (r.daylightdate.month != 0) {
			dlit = &r;
		} else if (dlit != nullptr) {
			r.daylightdate = dlit->daylightdate;
			r.daylightbias = dlit->daylightbias;
		}
		/* ignore the definition which has only STANDARD component
			or with the same STANDARD and DAYLIGHT component */
		if (r.daylightdate.month == 0 ||
		    r.standarddate == r.daylightdate)
			r.daylightdate = {};
	}
	if (rules.size() >= 2 &&
	    (rules[0].standarddate.month == 0 ||
	    rules[0].daylightdate.month == 0) &&
	    rules[1].standarddate.month != 0 &&
	    rules[1].daylightdate.month != 0)
		rules.erase(rules.begin());
	rules[0].year = 1601;
	rules[0].x[0] = 1;
	rules[0].x[4] = 1;
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecMAPIOOM;
}

static void oxcical_convert_to_tzstruct(const TZDEF &def, TZSTRUCT &s)
{
	s = {};
	if (def.rules.empty())
		return;
	auto &r        = def.rules.back();
	s.bias         = r.bias;
	s.daylightbias = r.daylightbias;
	s.standarddate = r.standarddate;
	s.daylightdate = r.daylightdate;
	s.standardyear = s.standarddate.year;
	s.daylightyear = s.daylightdate.year;
}

static ec_error_t oxcical_tzdefinition_to_binary(TZDEF &def,
	uint16_t tzrule_flags, BINARY *pbin)
{
	EXT_PUSH ext_push;

	if (!ext_push.init(pbin->pb, MAX_TZDEFINITION_LENGTH, 0))
		return ecMAPIOOM;
	for (auto &r : def.rules)
		r.flags = tzrule_flags;
	auto err = ext_push.p_tzdef(def);
	if (err == pack_result::alloc)
		return ecMAPIOOM;
	else if (err != pack_result::ok)
		return ecRpcFormat;
	pbin->cb = ext_push.m_offset;
	return ecSuccess;
}

static bool oxcical_timezonestruct_to_binary(const TZSTRUCT &s, BINARY *pbin)
{
	EXT_PUSH ext_push;

	if (!ext_push.init(pbin->pb, 256, 0) ||
	    ext_push.p_tzstruct(s) != pack_result::ok)
		return false;
	pbin->cb = ext_push.m_offset;
	return true;
}

/**
 * Breakdown RRULE into a MAPI recurrence pattern.
 * @apr: blank RECUR_PAT to fill in
 *
 * MS-OXOCAL v21 §2.1.3.2.2 specifies limitations, and not all RFC 5545
 * documents can be converted into MAPI.
 *
 * On success, returns %nullptr. On error, the error indicator string is returned.
 * @apr will not be filled with any exceptions.
 */
static const char *oxcical_parse_rrule(const ical_component *tzcom,
    const ical_line &iline, uint16_t calendartype, time_t start_time,
    uint32_t duration_minutes, APPOINTMENT_RECUR_PAT *apr)
{
	time_t tmp_time;
	ical_time itime1;
	ical_rrule irrule;
	const char *pvalue;
	uint32_t patterntype = 0;
	const ical_time *pitime;

	auto piline = &iline;
	if (piline->get_subval_list("BYYEARDAY") != nullptr ||
	    piline->get_subval_list("BYWEEKNO") != nullptr)
		/* OXOCAL p.88/89 */
		return "E-2801: RRULE.BYYEARDAY/BYWEEKNO not supported by MS-OXOCAL algorithm";
	auto psubval_list = piline->get_subval_list("BYMONTHDAY");
	if (psubval_list != nullptr && psubval_list->size() > 1)
		return "E-2802: RRULE.BYMONTHDAY with more than one element not supported by MS-OXOCAL algorithm";
	psubval_list = piline->get_subval_list("BYSETPOS");
	if (psubval_list != nullptr && psubval_list->size() > 1)
		return "E-2803: RRULE.BYSETPOS with more than one element not supported by MS-OXOCAL algorithm";
	psubval_list = piline->get_subval_list("BYSECOND");
	if (psubval_list != nullptr) {
		if (psubval_list->size() > 1)
			return "E-2804: MAPI does not support RRULE.BYSECOND";
		pvalue = piline->get_first_subvalue_by_name("BYSECOND");
		/* Try to cope with idempotent BYSECOND=0 amidst the unsupportedness */
		if (pvalue != nullptr && strtol(pvalue, nullptr, 10) != start_time % 60)
			return "E-2805: MAPI does not support RRULE.BYSECOND";
	}
	auto err = ical_parse_rrule(tzcom, start_time, &piline->value_list, &irrule);
	if (err != nullptr)
		return err;
	auto b_exceptional = irrule.b_start_exceptional;
	if (b_exceptional && !irrule.iterate())
		return "E-2807";
	ical_time itime_base = irrule.base_itime, itime_first = irrule.instance_itime;
	apr->readerversion2 = apr->default_readerversion;
	apr->writerversion2 = apr->default_writerversion;
	apr->recur_pat.readerversion = apr->recur_pat.default_version;
	apr->recur_pat.writerversion = apr->recur_pat.default_version;
	apr->recur_pat.slidingflag = 0;
	apr->recur_pat.firstdow = irrule.weekstart;
	auto itime = irrule.instance_itime;
	apr->starttimeoffset = 60 * itime.hour + itime.minute;
	apr->endtimeoffset = apr->starttimeoffset + duration_minutes;
	itime.hour = 0;
	itime.minute = 0;
	itime.second = 0;
	ical_itime_to_utc(nullptr, itime, &tmp_time);
	apr->recur_pat.startdate = rop_util_unix_to_rtime(tmp_time);
	if (irrule.endless()) {
 SET_INFINITE:
		apr->recur_pat.endtype = IDC_RCEV_PAT_ERB_NOEND;
		apr->recur_pat.occurrencecount = 10;
		apr->recur_pat.enddate = ENDDATE_MISSING;
	} else {
		itime = irrule.instance_itime;
		while (irrule.iterate()) {
			itime1 = irrule.instance_itime;
			if (itime1.year > 4500)
				goto SET_INFINITE;
			/* instances can not be in same day */
			if (itime1.year == itime.year &&
				itime1.month == itime.month &&
			    itime1.day == itime.day)
				return "E-2808";
			itime = itime1;
		}
		if (irrule.total_count != 0) {
			apr->recur_pat.endtype = IDC_RCEV_PAT_ERB_AFTERNOCCUR;
			apr->recur_pat.occurrencecount = irrule.total_count;
		} else {
			apr->recur_pat.endtype = IDC_RCEV_PAT_ERB_END;
			apr->recur_pat.occurrencecount = irrule.sequence();
		}
		if (b_exceptional)
			--apr->recur_pat.occurrencecount;
		pitime = irrule.get_until_itime();
		itime = pitime != nullptr ? *pitime : irrule.instance_itime;
		itime.hour = 0;
		itime.minute = 0;
		itime.second = 0;
		ical_itime_to_utc(nullptr, itime, &tmp_time);
		apr->recur_pat.enddate = rop_util_unix_to_rtime(tmp_time);
	}
	/*
	 * MS-OXCICAL v14 §2.2.3.2.2.1 p. 89 gives a BNF syntax for the things
	 * we must accept from iCal (and thus things we need not support).
	 *
	 * MS-OXOCAL v21 §2.2.1.44.1 p. 38 contains the limits for irrule.interval.
	 *
	 * RFC 5545 p. 43 contains a table of "limiters" and "expanders".
	 * MAPI does not support representing most limiters.
	 */
	switch (irrule.frequency) {
	case ical_frequency::second:
	case ical_frequency::minute:
	case ical_frequency::hour:
		return "E-2809: MAPI does not support FREQ=SECONDLY/MINUTELY/HOURLY";
	case ical_frequency::day:
		if (piline->get_subval_list("BYDAY") != nullptr ||
		    piline->get_subval_list("BYMONTH") != nullptr ||
		    piline->get_subval_list("BYSETPOS") != nullptr)
			return "E-2810: MAPI does not support FREQ=DAILY with BYDAY/BYMONTH/BYSETPOS limiters";
		apr->recur_pat.recurfrequency = IDC_RCEV_PAT_ORB_DAILY;
		if (irrule.interval > 999)
			return "E-2811: daily INTERVAL is too high for MAPI (>999)";
		apr->recur_pat.period = irrule.interval * 1440;
		apr->recur_pat.firstdatetime = apr->recur_pat.startdate % apr->recur_pat.period;
		patterntype = rptMinute;
		break;
	case ical_frequency::week:
		if (piline->get_subval_list("BYMONTH") != nullptr ||
		    piline->get_subval_list("BYSETPOS") != nullptr)
			return "E-2812: MAPI does not support FREQ=WEEKLY with BYMONTH/BYSETPOS limiters";
		apr->recur_pat.recurfrequency = IDC_RCEV_PAT_ORB_WEEKLY;
		if (irrule.interval > 99)
			return "E-2813: weekly INTERVAL is too high for MAPI (>99)";
		apr->recur_pat.period = irrule.interval;
		itime = itime_base;
		itime.hour = 0;
		itime.minute = 0;
		itime.second = 0;
		itime.leap_second = 0;
		ical_itime_to_utc(nullptr, itime, &tmp_time);
		apr->recur_pat.firstdatetime = rop_util_unix_to_rtime(tmp_time) %
			(10080 * irrule.interval);
		patterntype = rptWeek;
		if (irrule.test_bymask(rrule_by::day)) {
			psubval_list = piline->get_subval_list("BYDAY");
			apr->recur_pat.pts.weekrecur = 0;
			for (const auto &pnv2 : *psubval_list) {
				auto wd = weekday_to_int(pnv2.c_str());
				if (wd < 0)
					continue;
				apr->recur_pat.pts.weekrecur |= 1 << wd;
			}
		} else {
			ical_utc_to_datetime(tzcom, start_time, &itime);
			apr->recur_pat.pts.weekrecur = 1U << ical_get_dayofweek(itime.year, itime.month, itime.day);
		}
		break;
	case ical_frequency::month:
		if (piline->get_subval_list("BYMONTH") != nullptr)
			return "E-2814: MAPI does not support FREQ=MONTHLY with BYMONTH limiter";
		apr->recur_pat.recurfrequency = IDC_RCEV_PAT_ORB_MONTHLY;
		if (irrule.interval > 99)
			return "E-2815: monthly INTERVAL is too high for MAPI (>99)";
		apr->recur_pat.period = irrule.interval;
		itime = {};
		itime.year = 1601;
		itime.month = ((itime_base.year - 1601) * 12 + itime_base.month - 1) %
		              irrule.interval + 1;
		itime.year += itime.month/12;
		itime.month = (itime.month - 1) % 12 + 1;
		itime.day = 1;
		itime1 = {};
		itime1.year = 1601;
		itime1.month = 1;
		itime1.day = 1;
		apr->recur_pat.firstdatetime = itime.delta_day(itime1) * 1440;
		if (irrule.test_bymask(rrule_by::day) &&
		    irrule.test_bymask(rrule_by::setpos)) {
			/* Both limiters ("BYDAY=TU; BYSETPOS=4") */
			patterntype = rptMonthNth;
			psubval_list = piline->get_subval_list("BYDAY");
			apr->recur_pat.pts.monthnth.weekrecur = 0;
			for (const auto &pnv2 : *psubval_list) {
				auto wd = weekday_to_int(pnv2.c_str());
				if (wd < 0)
					continue;
				apr->recur_pat.pts.monthnth.weekrecur |= 1 << wd;
			}
			pvalue = piline->get_first_subvalue_by_name("BYSETPOS");
			/*
			 * MAPI does not support "fifth", only 1st/2nd/3rd/4th/last.
			 * BYSETPOS=-1 bijectively maps from and to order 5 in MAPI.
			 */
			int tmp_int = strtol(pvalue, nullptr, 10);
			if (tmp_int > 4 || tmp_int < -1)
				return "E-2816: MAPI does not support MONTHLY.BYSETPOS>4";
			else if (tmp_int == -1)
				tmp_int = 5;
			apr->recur_pat.pts.monthnth.recurnum = tmp_int;
		} else if (irrule.test_bymask(rrule_by::day) &&
		    !irrule.test_bymask(rrule_by::setpos)) {
			/* BYDAY limiter (e.g. "4TU") */
			patterntype = rptMonthNth;
			psubval_list = piline->get_subval_list("BYDAY");
			apr->recur_pat.pts.monthnth.weekrecur = 0;
			if (psubval_list->size() > 1)
				return "E-2817: MAPI does not support MONTHLY with multiple BYDAY";
			if (psubval_list->size() == 1) {
				int wd = 0, order = 0;
				if (!ical_parse_byday(psubval_list->begin()->c_str(), &wd, &order))
					return "E-2806: Parse error at RRULE(MONTHLY).BYDAY";
				apr->recur_pat.pts.monthnth.weekrecur |= 1 << wd;
				if (order > 4 || order < -1)
					return "E-2831: weekorder out of range for MAPI";
				else if (order == -1)
					order = 5;
				apr->recur_pat.pts.monthnth.recurnum = order;
			}
		} else if (!irrule.test_bymask(rrule_by::day) &&
		    irrule.test_bymask(rrule_by::setpos)) {
			return "E-2832: MAPI does not supported singular MONTHLY.BYSETPOS";
		} else {
			/* No extra limiters */
			int tmp_int;
			patterntype = rptMonth;
			pvalue = piline->get_first_subvalue_by_name("BYMONTHDAY");
			if (pvalue == nullptr) {
				ical_utc_to_datetime(tzcom, start_time, &itime);
				tmp_int = itime.day;
			} else {
				tmp_int = strtol(pvalue, nullptr, 10);
				if (tmp_int < -1)
					return "E-2818: bymonthday out of range";
				else if (tmp_int == -1)
					tmp_int = 31;
			}
			apr->recur_pat.pts.dayofmonth = tmp_int;
		}
		break;
	case ical_frequency::year:
		apr->recur_pat.recurfrequency = IDC_RCEV_PAT_ORB_YEARLY;
		if (irrule.interval > 8)
			return "E-2819: yearly INTERVAL is too high for MAPI (>99months)";
		apr->recur_pat.period = 12 * irrule.interval;
		itime = {};
		itime.year = 1601;
		itime.month = (itime_first.month - 1) % (12 * irrule.interval);
		itime.year += itime.month/12;
		itime.month = itime.month % 12 + 1;
		itime.day = 1;
		itime1 = {};
		itime1.year = 1601;
		itime1.month = 1;
		itime1.day = 1;
		apr->recur_pat.firstdatetime = itime.delta_day(itime1) * 1440;
		if (irrule.test_bymask(rrule_by::day) &&
		    irrule.test_bymask(rrule_by::setpos) &&
		    irrule.test_bymask(rrule_by::month)) {
			/* Both limiters ("BYDAY=TU; BYSETPOS=4") */
			if (irrule.test_bymask(rrule_by::monthday))
				return "E-2820";
			patterntype = rptMonthNth;
			psubval_list = piline->get_subval_list("BYDAY");
			apr->recur_pat.pts.monthnth.weekrecur = 0;
			for (const auto &pnv2 : *psubval_list) {
				auto wd = weekday_to_int(pnv2.c_str());
				if (wd < 0)
					continue;
				apr->recur_pat.pts.monthnth.weekrecur |= 1 << wd;
			}
			pvalue = piline->get_first_subvalue_by_name("BYSETPOS");
			int tmp_int = strtol(pvalue, nullptr, 10);
			if (tmp_int > 4 || tmp_int < -1)
				return "E-2821";
			else if (tmp_int == -1)
				tmp_int = 5;
			apr->recur_pat.pts.monthnth.recurnum = tmp_int;
		} else if (irrule.test_bymask(rrule_by::day) &&
		    !irrule.test_bymask(rrule_by::setpos) &&
		    irrule.test_bymask(rrule_by::month)) {
			/* BYDAY limiter ("BYDAY=4TU") */
			if (irrule.test_bymask(rrule_by::monthday))
				return "E-2827";
			patterntype = rptMonthNth;
			psubval_list = piline->get_subval_list("BYDAY");
			apr->recur_pat.pts.monthnth.weekrecur = 0;
			if (psubval_list->size() > 1)
				return "E-2872: MAPI does not support YEARLY with multiple BYDAY";
			if (psubval_list->size() == 1) {
				int wd = 0, order = 0;
				if (!ical_parse_byday(psubval_list->begin()->c_str(), &wd, &order))
					return "E-2873: Parse error at RRULE(YEARLY).BYDAY";
				apr->recur_pat.pts.monthnth.weekrecur |= 1 << wd;
				if (order > 4 || order < -1)
					return "E-2874: weekorder out of range for MAPI";
				else if (order == -1)
					order = 5;
				apr->recur_pat.pts.monthnth.recurnum = order;
			}
		} else {
			if (irrule.test_bymask(rrule_by::day) ||
			    irrule.test_bymask(rrule_by::setpos))
				return "E-2822";
			int tmp_int;
			patterntype = rptMonth;
			pvalue = piline->get_first_subvalue_by_name("BYMONTHDAY");
			if (pvalue == nullptr) {
				ical_utc_to_datetime(tzcom, start_time, &itime);
				tmp_int = itime.day;
			} else {
				tmp_int = strtol(pvalue, nullptr, 10);
				if (tmp_int < -1)
					return "E-2823";
				else if (tmp_int == -1)
					tmp_int = 31;
			}
			apr->recur_pat.pts.dayofmonth = tmp_int;
		}
		break;
	default:
		assert(false);
		return nullptr;
	}
	if (calendartype == CAL_HIJRI) {
		if (patterntype == rptMonth) {
			patterntype  = rptHjMonth;
			calendartype = CAL_DEFAULT;
		} else if (patterntype == rptMonthNth) {
			patterntype  = rptHjMonthNth;
			calendartype = CAL_DEFAULT;
		}
	}
	apr->recur_pat.patterntype = patterntype;
	apr->recur_pat.calendartype = calendartype;
	return nullptr;
}

static const ical_component *oxcical_find_vtimezone(const ical &pical, const char *tzid)
{
	const char *pvalue;

	for (const auto &comp : pical.component_list) {
		auto pcomponent = &comp;
		if (strcasecmp(pcomponent->m_name.c_str(), "VTIMEZONE") != 0)
			continue;
		auto piline = pcomponent->get_line("TZID");
		if (piline == nullptr)
			continue;
		pvalue = piline->get_first_subvalue();
		if (pvalue == nullptr)
			continue;
		if (strcasecmp(pvalue, tzid) == 0)
			return pcomponent;
	}
	return nullptr;
}

static const ical_component *oxcical_sole_vtimezone(const ical &pical)
{
	const ical_component *found = nullptr;
	for (const auto &comp : pical.component_list) {
		if (strcasecmp(comp.m_name.c_str(), "VTIMEZONE") != 0)
			continue;
		if (found != nullptr)
			return nullptr;
		found = &comp;
	}
	return found;
}

static ec_error_t oxcical_take_tzbin(bool b_dtstart, const BINARY &tmp_bin,
    namemap &phash, uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	PROPERTY_NAME propname = {MNID_ID, PSETID_Appointment, b_dtstart ?
		PidLidAppointmentTimeZoneDefinitionStartDisplay :
		PidLidAppointmentTimeZoneDefinitionEndDisplay};
	auto err = namemap_add(phash, *plast_propid, std::move(propname));
	if (err != ecSuccess)
		return err;
	err = pmsg->proplist.set(PROP_TAG(PT_BINARY, *plast_propid), &tmp_bin);
	if (err != ecSuccess)
		return err;
	(*plast_propid) ++;
	return ecSuccess;
}

static ec_error_t oxcical_parse_tzdisplay(bool b_dtstart,
    const ical_component &tzcom, namemap &phash, uint16_t *plast_propid,
    message_content *pmsg, std::string &errstr) try
{
	TZDEF def;
	BINARY tmp_bin;
	uint8_t bin_buff[MAX_TZDEFINITION_LENGTH];

	auto err = oxcical_tzcom_to_def(tzcom, def);
	if (err != ecSuccess)
		return err;
	if (def.rules.empty()) {
		errstr = "No sensible TZ rules found (e.g. RFC 5545 §3.6.5 VTIMEZONE without STANDARD/DAYLIGHT not permitted)";
		return ecInvalidParam;
	}
	tmp_bin.pb = bin_buff;
	tmp_bin.cb = 0;
	err = oxcical_tzdefinition_to_binary(def, TZRULE_FLAG_EFFECTIVE_TZREG,
	      &tmp_bin);
	if (err != ecSuccess)
		return err;
	return oxcical_take_tzbin(b_dtstart, tmp_bin, phash, plast_propid, pmsg);
} catch (const std::bad_alloc &) {
	return ecMAPIOOM;
}

static bool oxcical_parse_recurring_timezone(const ical_component &tzcom,
    namemap &phash, uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	BINARY tmp_bin;
	const char *ptzid;
	TZSTRUCT tz_struct;
	TZDEF def;
	uint8_t bin_buff[MAX_TZDEFINITION_LENGTH];

	if (oxcical_tzcom_to_def(tzcom, def) != ecSuccess)
		return false;
	auto piline = tzcom.get_line("TZID");
	if (piline == nullptr)
		return false;
	ptzid = piline->get_first_subvalue();
	if (ptzid == nullptr)
		return false;
	PROPERTY_NAME propname = {MNID_ID, PSETID_Appointment, PidLidTimeZoneDescription};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_UNICODE, *plast_propid), ptzid) != ecSuccess)
		return false;
	(*plast_propid) ++;
	oxcical_convert_to_tzstruct(def, tz_struct);
	tmp_bin.pb = bin_buff;
	tmp_bin.cb = 0;
	if (!oxcical_timezonestruct_to_binary(tz_struct, &tmp_bin))
		return false;
	propname = {MNID_ID, PSETID_Appointment, PidLidTimeZoneStruct};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_BINARY, *plast_propid), &tmp_bin) != ecSuccess)
		return false;
	(*plast_propid) ++;
	tmp_bin.pb = bin_buff;
	tmp_bin.cb = 0;
	if (oxcical_tzdefinition_to_binary(def,
	    TZRULE_FLAG_EFFECTIVE_TZREG | TZRULE_FLAG_RECUR_CURRENT_TZREG,
	    &tmp_bin) != ecSuccess)
		return false;
	propname = {MNID_ID, PSETID_Appointment, PidLidAppointmentTimeZoneDefinitionRecur};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_BINARY, *plast_propid), &tmp_bin) != ecSuccess)
		return false;
	(*plast_propid) ++;
	return true;
}

static ec_error_t oxcical_set_proposal(namemap &phash, uint16_t *plast_propid,
    MESSAGE_CONTENT *pmsg)
{
	uint8_t tmp_byte;
	PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, PidLidAppointmentCounterProposal};
	auto err = namemap_add(phash, *plast_propid, std::move(pn));
	if (err != ecSuccess)
		return err;
	tmp_byte = 1;
	err = pmsg->proplist.set(PROP_TAG(PT_BOOLEAN, *plast_propid), &tmp_byte);
	if (err != ecSuccess)
		return err;
	(*plast_propid) ++;
	return ecSuccess;
}

static unsigned int role_to_rcpttype(const char *r, const char *cu)
{
	/* Cf. OXCICAL v13 §2.1.3.1.1.20.2 */
	if (r == nullptr || strcasecmp(r, "chair") == 0 ||
	    strcasecmp(r, "req-participant") == 0)
		return MAPI_TO;
	if (strcasecmp(r, "opt-participant") == 0)
		return MAPI_CC;
	if (cu != nullptr && (strcasecmp(cu, "resource") == 0 ||
	    strcasecmp(cu, "room") == 0))
		return MAPI_BCC;
	if (strcasecmp(r, "non-participant") == 0)
		return MAPI_CC; /* OL2007 behavior */
	return MAPI_TO;
}

static uint32_t partstat_to_resp(const char *ps)
{
	if (ps == nullptr)
		return respNone;
	if (strcasecmp(ps, "ACCEPTED") == 0)
		return respAccepted;
	if (strcasecmp(ps, "TENTATIVE") == 0)
		return respTentative;
	if (strcasecmp(ps, "DECLINED") == 0)
		return respDeclined;
	return respNone;
}

static const char *resp_to_partstat(uint32_t r)
{
	switch (r) {
	case respAccepted: return "ACCEPTED";
	case respTentative: return "TENTATIVE";
	case respDeclined: return "DECLINED";
	default: return "NEEDS-ACTION";
	}
}

static ec_error_t oxcical_parse_recipients(const ical_component &main_ev,
    USERNAME_TO_ENTRYID username_to_entryid, MESSAGE_CONTENT *pmsg)
{
	BINARY tmp_bin;
	uint8_t tmp_byte;
	const char *prole;
	const char *prsvp;
	uint32_t tmp_int32;
	TARRAY_SET *prcpts;
	uint8_t tmp_buff[1024];
	const char *paddress;
	TPROPVAL_ARRAY *pproplist;
	const char *pdisplay_name;

	auto pmessage_class = pmsg->proplist.get<const char>(PR_MESSAGE_CLASS);
	if (pmessage_class == nullptr)
		pmessage_class = pmsg->proplist.get<char>(PR_MESSAGE_CLASS_A);
	if (pmessage_class == nullptr)
		pmessage_class = "IPM.Note";
	/*
	 * A published appointment carries attendees only when it is a
	 * meeting (CalDAV stores the organizer's and the attendees' copy
	 * that way). The organizer is often listed as attendee, too.
	 */
	const char *organizer = nullptr;
	bool appt = class_match_prefix(pmessage_class, "IPM.Appointment") == 0;
	if (appt) {
		auto line = main_ev.get_line("ORGANIZER");
		organizer = line != nullptr ? line->get_first_subvalue() : nullptr;
		if (organizer == nullptr || strncasecmp(organizer, "MAILTO:", 7) != 0 ||
		    main_ev.get_line("ATTENDEE") == nullptr)
			return ecSuccess;
		organizer += 7;
	}
	/*
	 * The ATTENDEE of a REPLY or COUNTER is the responder, which
	 * oxcical_parse_organizer puts into PR_SENT_REPRESENTING. Exchange
	 * lists only the organizer as recipient of a response.
	 */
	bool response = class_match_prefix(pmessage_class,
	                "IPM.Schedule.Meeting.Resp") == 0;

	prcpts = tarray_set_init();
	if (prcpts == nullptr)
		return ecMAPIOOM;
	tmp_byte = 0;
	pmsg->set_rcpts_internal(prcpts);
	for (const auto &line : main_ev.line_list) {
		auto piline = &line;
		/* Cf. [MS-OXCICAL] v20240416 §2.1.3.1.1.20.16 "property: ORGANIZER". */
		auto is_attendee  = strcasecmp(piline->m_name.c_str(), "ATTENDEE") == 0;
		auto is_organizer = strcasecmp(piline->m_name.c_str(), "ORGANIZER") == 0;
		if ((!is_attendee && !is_organizer) || (response && is_attendee))
			continue;
		paddress = piline->get_first_subvalue();
		if (paddress == nullptr || strncasecmp(paddress, "MAILTO:", 7) != 0) {
			if (paddress != nullptr && is_organizer)
				mlog(LV_WARN, "W-2745: %s has non-MAILTO URI \"%s\", skipping recipient entry",
					piline->m_name.c_str(), paddress);
			continue;
		}
		paddress += 7;
		if (appt && is_attendee && strcasecmp(paddress, organizer) == 0)
			continue;
		pdisplay_name = piline->get_first_paramval("CN");
		auto cutype = piline->get_first_paramval("CUTYPE");
		prole = piline->get_first_paramval("ROLE");
		prsvp = piline->get_first_paramval("RSVP");
		if (prsvp != nullptr && strcasecmp(prsvp, "TRUE") == 0)
			tmp_byte = 1;
		pproplist = prcpts->emplace();
		if (pproplist == nullptr)
			return ecMAPIOOM;
		auto err = pproplist->set(PR_ADDRTYPE, "SMTP");
		if (err != ecSuccess)
			return err;
		err = pproplist->set(PR_EMAIL_ADDRESS, paddress);
		if (err != ecSuccess)
			return err;
		err = pproplist->set(PR_SMTP_ADDRESS, paddress);
		if (err != ecSuccess)
			return err;
		if (pdisplay_name == nullptr)
			pdisplay_name = paddress;
		err = pproplist->set(PR_DISPLAY_NAME, pdisplay_name);
		if (err != ecSuccess)
			return err;
		err = pproplist->set(PR_TRANSMITABLE_DISPLAY_NAME, pdisplay_name);
		if (err != ecSuccess)
			return err;
		tmp_bin.pb = tmp_buff;
		tmp_bin.cb = 0;
		auto dtypx = DT_MAILUSER;
		if (!username_to_entryid(paddress, pdisplay_name, &tmp_bin, &dtypx))
			return ecError;
		err = pproplist->set(PR_ENTRYID, &tmp_bin);
		if (err != ecSuccess)
			return err;
		err = pproplist->set(PR_RECIPIENT_ENTRYID, &tmp_bin);
		if (err != ecSuccess)
			return err;
		err = pproplist->set(PR_RECORD_KEY, &tmp_bin);
		if (err != ecSuccess)
			return err;
		tmp_int32 = role_to_rcpttype(prole, cutype);
		err = pproplist->set(PR_RECIPIENT_TYPE, &tmp_int32);
		if (err != ecSuccess)
			return err;
		tmp_int32 = static_cast<uint32_t>(dtypx == DT_DISTLIST ? MAPI_DISTLIST : MAPI_MAILUSER);
		err = pproplist->set(PR_OBJECT_TYPE, &tmp_int32);
		if (err != ecSuccess)
			return err;
		tmp_int32 = static_cast<uint32_t>(dtypx);
		err = pproplist->set(PR_DISPLAY_TYPE, &tmp_int32);
		if (err != ecSuccess)
			return err;
		tmp_byte = 1;
		err = pproplist->set(PR_RESPONSIBILITY, &tmp_byte);
		if (err != ecSuccess)
			return err;
		tmp_int32 = recipSendable;
		if (is_organizer)
			tmp_int32 |= recipOrganizer | recipOriginal;
		else
			tmp_int32 |= recipAddedByOrganizer;
		err = pproplist->set(PR_RECIPIENT_FLAGS, &tmp_int32);
		if (err != ecSuccess)
			return err;
		if (appt) {
			auto ps = piline->get_first_paramval("PARTSTAT");
			tmp_int32 = is_organizer ? respOrganized : partstat_to_resp(ps);
			err = pproplist->set(PR_RECIPIENT_TRACKSTATUS, &tmp_int32);
			if (err != ecSuccess)
				return err;
		}
	}
	/*
	 * XXX: Value of tmp_byte is unclear, but it appears it coincides with
	 * the presence of any recipients.
	 */
	auto err = pmsg->proplist.set(PR_RESPONSE_REQUESTED, &tmp_byte);
	if (err != ecSuccess)
		return err;
	return pmsg->proplist.set(PR_REPLY_REQUESTED, &tmp_byte);
}

static ec_error_t oxcical_parse_categories(const ical_component &main_event,
   namemap &phash, uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	auto piline = main_event.get_line("CATEGORIES");
	if (piline == nullptr)
		return ecSuccess;

	char *tmp_buff[128];
	STRING_ARRAY strings_array;

	if (piline->value_list.size() == 0)
		return ecSuccess;
	auto &pivalue = piline->value_list.front();
	strings_array.count = 0;
	strings_array.ppstr = tmp_buff;
	for (const auto &pnv2 : pivalue.subval_list) {
		if (pnv2.empty())
			continue;
		strings_array.ppstr[strings_array.count++] = deconst(pnv2.c_str());
		if (strings_array.count >= 128)
			break;
	}
	if (0 != strings_array.count && strings_array.count < 128) {
		PROPERTY_NAME pn = {MNID_STRING, PS_PUBLIC_STRINGS, 0, deconst(PidNameKeywords)};
		auto err = namemap_add(phash, *plast_propid, std::move(pn));
		if (err != ecSuccess)
			return err;
		err = pmsg->proplist.set(PROP_TAG(PT_MV_UNICODE, *plast_propid), &strings_array);
		if (err != ecSuccess)
			return err;
		(*plast_propid) ++;
	}
	return ecSuccess;
}

static ec_error_t oxcical_parse_class(const ical_component &main_event,
    MESSAGE_CONTENT *pmsg)
{
	auto piline = main_event.get_line("CLASS");
	if (piline == nullptr) {
		uint32_t v = SENSITIVITY_NONE;
		return pmsg->proplist.set(PR_SENSITIVITY, &v);
	}

	uint32_t tmp_int32;
	const char *pvalue;

	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return ecSuccess;
	if (strcasecmp(pvalue, "PERSONAL") == 0 ||
	    strcasecmp(pvalue, "X-PERSONAL") == 0)
		tmp_int32 = SENSITIVITY_PERSONAL;
	else if (strcasecmp(pvalue, "PRIVATE") == 0)
		tmp_int32 = SENSITIVITY_PRIVATE;
	else if (strcasecmp(pvalue, "CONFIDENTIAL") == 0)
		tmp_int32 = SENSITIVITY_COMPANY_CONFIDENTIAL;
	else if (strcasecmp(pvalue, "PUBLIC"))
		tmp_int32 = SENSITIVITY_NONE;
	else
		return ecSuccess;
	return pmsg->proplist.set(PR_SENSITIVITY, &tmp_int32);
}

static ec_error_t oxcical_parse_body(const ical_component &main_event,
    const char *method, MESSAGE_CONTENT *pmsg)
{
	const char *linetype = "DESCRIPTION";
	if (method != nullptr && (strcasecmp(method, "reply") == 0 ||
	    strcasecmp(method, "counter") == 0))
		linetype = "COMMENT";
	auto piline = main_event.get_line(linetype);
	if (piline == nullptr)
		return ecSuccess;
	auto pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return ecSuccess;
	return pmsg->proplist.set(PR_BODY, pvalue);
}

static ec_error_t oxcical_parse_html(const ical_component &main_event,
    MESSAGE_CONTENT *pmsg)
{
	auto piline = main_event.get_line("X-ALT-DESC");
	if (piline == nullptr)
		return ecSuccess;
	auto pvalue = piline->get_first_paramval("FMTTYPE");
	if (pvalue == nullptr || strcasecmp(pvalue, "text/html") != 0)
		return ecSuccess;

	BINARY tmp_bin;
	uint32_t tmp_int32;

	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return ecSuccess;
	tmp_bin.cb = strlen(pvalue);
	tmp_bin.pc = deconst(pvalue);
	auto err = pmsg->proplist.set(PR_HTML, &tmp_bin);
	if (err != ecSuccess)
		return err;
	tmp_int32 = CP_UTF8;
	return pmsg->proplist.set(PR_INTERNET_CPID, &tmp_int32);
}

static ec_error_t oxcical_parse_dtstamp(const ical_component &main_event,
    const char *method, namemap &phash,
	uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	auto piline = main_event.get_line("DTSTAMP");
	if (piline == nullptr)
		return ecSuccess;

	time_t tmp_time;
	uint64_t tmp_int64;
	const char *pvalue;

	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return ecSuccess;
	if (!ical_datetime_to_utc(nullptr, pvalue, &tmp_time))
		return ecSuccess;
	PROPERTY_NAME propname = {MNID_ID, PSETID_Meeting};
	propname.lid = (method != nullptr && (strcasecmp(method, "REPLY") == 0 ||
	                strcasecmp(method, "COUNTER") == 0)) ?
	               PidLidAttendeeCriticalChange : PidLidOwnerCriticalChange;
	auto err = namemap_add(phash, *plast_propid, std::move(propname));
	if (err != ecSuccess)
		return err;
	tmp_int64 = rop_util_unix_to_nttime(tmp_time);
	err = pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &tmp_int64);
	if (err != ecSuccess)
		return err;
	(*plast_propid) ++;
	return ecSuccess;
}

static bool oxcical_parse_start_end(bool b_start, bool b_proposal,
    const ical_component &pmain_event, time_t unix_time,
    namemap &phash, uint16_t *plast_propid,  MESSAGE_CONTENT *pmsg)
{
	uint16_t comid = b_start ? PidLidCommonStart : PidLidCommonEnd;
	uint32_t sdtag = b_start ? PR_START_DATE : PR_END_DATE;
	uint64_t tmp_int64;

	tmp_int64 = rop_util_unix_to_nttime(unix_time);
	if (b_proposal) {
		PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, b_start ?
			PidLidAppointmentProposedStartWhole :
			PidLidAppointmentProposedEndWhole};
		if (namemap_add(phash, *plast_propid, std::move(pn)) != ecSuccess)
			return false;
		if (pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &tmp_int64) != ecSuccess)
			return false;
		(*plast_propid) ++;
		pn = {MNID_ID, PSETID_Common, comid};
		if (namemap_add(phash, *plast_propid, std::move(pn)) != ecSuccess ||
		    pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &tmp_int64) != ecSuccess ||
		    pmsg->proplist.set(sdtag, &tmp_int64) != ecSuccess)
			return false;
		++*plast_propid;
	}
	if (!b_proposal ||
	    (pmain_event.get_line("X-MS-OLK-ORIGINALEND") == nullptr &&
	    pmain_event.get_line("X-MS-OLK-ORIGINALSTART") == nullptr)) {
		PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, b_start ?
			PidLidAppointmentStartWhole : PidLidAppointmentEndWhole};
		if (namemap_add(phash, *plast_propid, std::move(pn)) != ecSuccess)
			return false;
		if (pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &tmp_int64) != ecSuccess)
			return false;
		(*plast_propid) ++;
		pn = {MNID_ID, PSETID_Common, comid};
		if (namemap_add(phash, *plast_propid, std::move(pn)) != ecSuccess ||
		    pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &tmp_int64) != ecSuccess ||
		    pmsg->proplist.set(sdtag, &tmp_int64) != ecSuccess)
			return false;
		++*plast_propid;
	}
	return true;
}

static bool oxcical_parse_subtype(namemap &phash, uint16_t *plast_propid,
    MESSAGE_CONTENT *pmsg, EXCEPTIONINFO *pexception)
{
	uint8_t tmp_byte;
	PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, PidLidAppointmentSubType};
	if (namemap_add(phash, *plast_propid, std::move(pn)) != ecSuccess)
		return false;
	tmp_byte = 1;
	if (pmsg->proplist.set(PROP_TAG(PT_BOOLEAN, *plast_propid), &tmp_byte) != ecSuccess)
		return false;
	(*plast_propid) ++;
	if (pexception != nullptr) {
		pexception->overrideflags |= ARO_SUBTYPE;
		pexception->subtype = 1;
	}
	return true;
}

static bool oxcical_set_stateflags(const char *method,
    namemap &hash, uint16_t &last_propid, message_content &msg)
{
	uint32_t val = 0;
	auto cls = msg.proplist.get<const char>(PR_MESSAGE_CLASS);
	if (method != nullptr && strcasecmp(method, "REQUEST") == 0)
		val = asfMeeting | asfReceived;
	else if (method != nullptr && strcasecmp(method, "CANCEL") == 0)
		val = asfMeeting | asfReceived | asfCanceled;
	else if (cls != nullptr && class_match_prefix(cls, "IPM.Appointment") == 0 &&
	    msg.children.prcpts != nullptr && msg.children.prcpts->count > 0)
		/* a published meeting, see oxcical_parse_recipients */
		val = asfMeeting;
	PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, PidLidAppointmentStateFlags};
	if (namemap_add(hash, last_propid, std::move(pn)) != ecSuccess)
		return false;
	if (msg.proplist.set(PROP_TAG(PT_LONG, last_propid), &val) != ecSuccess)
		return false;
	++last_propid;

	/* A published appointment without attendees is the owner's */
	if (val == 0 &&
	    (method == nullptr || strcasecmp(method, "PUBLISH") == 0)) {
		uint32_t rs = respOrganized;
		pn = {MNID_ID, PSETID_Appointment, PidLidResponseStatus};
		if (namemap_add(hash, last_propid, std::move(pn)) != ecSuccess)
			return false;
		if (msg.proplist.set(PROP_TAG(PT_LONG, last_propid), &rs) != ecSuccess)
			return false;
		++last_propid;
	}

	/* An incoming request should start as respNotResponded. */
	if (method != nullptr &&
	    (strcasecmp(method, "REQUEST") == 0 ||
	     strcasecmp(method, "CANCEL") == 0)) {
		uint32_t rs = respNotResponded;
		pn = {MNID_ID, PSETID_Appointment, PidLidResponseStatus};
		if (namemap_add(hash, last_propid, std::move(pn)) != ecSuccess)
			return false;
		if (msg.proplist.set(PROP_TAG(PT_LONG, last_propid), &rs) != ecSuccess)
			return false;
		++last_propid;

		rs = mtgRequest | mtgFull;
		pn = {MNID_ID, PSETID_Meeting, PidLidMeetingType};
		if (namemap_add(hash, last_propid, std::move(pn)) != ecSuccess)
			return false;
		if (msg.proplist.set(PROP_TAG(PT_LONG, last_propid), &rs) != ecSuccess)
			return false;
		++last_propid;
	}
	return true;
}

static bool oxcical_parse_dates(const ical_component *ptz_component,
    const ical_line &iline, std::vector<uint32_t> &dates)
{
	time_t tmp_time;
	const char *pvalue;

	auto piline = &iline;
	if (piline->value_list.size() == 0)
		return true;
	dates.clear();
	auto &pivalue = piline->value_list.front();
	pvalue = piline->get_first_paramval("VALUE");
	if (pvalue == nullptr || strcasecmp(pvalue, "DATE-TIME") == 0) {
		for (const auto &pnv2 : pivalue.subval_list) {
			if (pnv2.empty())
				continue;
			ical_time itime{};
			if (!itime.assign_datetime(pnv2.c_str()))
				continue;
			if (itime.type == itime_type::utc && ptz_component != nullptr) {
				/* Adjust itime to be in local time */
				ical_itime_to_utc(nullptr, itime, &tmp_time);
				ical_utc_to_datetime(ptz_component, tmp_time, &itime);
				/* return value not checked -- could oddly be an itime_type::floating now */
			}
			itime.hour = 0;
			itime.minute = 0;
			itime.second = 0;
			ical_itime_to_utc(nullptr, itime, &tmp_time);
			auto tmp_date = rop_util_unix_to_rtime(tmp_time);
			if (ct_contains(dates, tmp_date))
				return true;
			if (dates.size() >= appt_max_exceptions)
				return true;
			dates.emplace_back(tmp_date);
		}
	} else if (0 == strcasecmp(pvalue, "DATE")) {
		for (const auto &pnv2 : pivalue.subval_list) {
			if (pnv2.empty())
				continue;
			ical_time itime{};
			if (!itime.assign_date(pnv2.c_str()))
				continue;
			if (dates.size() >= appt_max_exceptions)
				return true;
			ical_itime_to_utc(nullptr, itime, &tmp_time);
			dates.emplace_back(rop_util_unix_to_rtime(tmp_time));
		}
	} else {
		return false;
	}
	return true;
}

static bool oxcical_parse_duration(uint32_t minutes, namemap &phash,
    uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, PidLidAppointmentDuration};
	if (namemap_add(phash, *plast_propid, std::move(pn)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_LONG, *plast_propid), &minutes) != ecSuccess)
		return false;
	(*plast_propid) ++;
	return true;
}

static ec_error_t oxcical_parse_dtvalue(const ical_component *ptz_component,
    const ical_line &piline, ical_time *pitime, time_t *putc_time,
    std::string &errstr) try
{
	auto pvalue = piline.get_first_subvalue();
	if (pvalue == nullptr) {
		errstr = "dtvalue without value";
		return ecInvalidParam;
	}
	time_t dummy_time;
	if (putc_time == nullptr)
		/* Caller does not care about result */
		putc_time = &dummy_time;
	auto pvalue1 = piline.get_first_paramval("VALUE");
	if (pvalue1 == nullptr || strcasecmp(pvalue1, "DATE-TIME") == 0) {
		if (!pitime->assign_datetime(pvalue)) {
			if (pvalue1 == nullptr)
				goto PARSE_DATE_VALUE;
			errstr = fmt::format("DATE-TIME \"{}\": wrong format", pvalue);
			return ecInvalidParam;
		}
		if (pitime->type == itime_type::utc) {
			if (!ical_itime_to_utc(nullptr, *pitime, putc_time)) {
				errstr = fmt::format("DATE-TIME \"{}\": not enough TZ info", pvalue);
				return ecInvalidParam;
			}
		} else {
			if (!ical_itime_to_utc(ptz_component, *pitime, putc_time)) {
				errstr = fmt::format("DATE-TIME \"{}\": not enough TZ info", pvalue);
				return ecInvalidParam;
			}
		}
	} else if (0 == strcasecmp(pvalue1, "DATE")) {
 PARSE_DATE_VALUE:
		*pitime = {};
		if (!pitime->assign_date(pvalue)) {
			errstr = fmt::format("DATE \"{}\": wrong format", pvalue);
			return ecInvalidParam;
		}
		if (!ical_itime_to_utc(ptz_component, *pitime, putc_time)) {
			errstr = fmt::format("DATE \"{}\": not enough TZ info", pvalue);
			return ecInvalidParam;
		}
	} else {
		errstr = fmt::format("dtvalue of unrecognized type \"{}\"", pvalue1);
		return ecInvalidParam;
	}
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

static bool oxcical_parse_uid(const ical_component &main_event,
    ical_time effective_itime, EXT_BUFFER_ALLOC alloc, namemap &phash,
    uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	auto piline = main_event.get_line("UID");
	if (piline == nullptr)
		return true;

	BINARY tmp_bin;
	EXT_PULL ext_pull;
	EXT_PUSH ext_push;
	const char *pvalue;
	char tmp_buff[1024];
	GLOBALOBJECTID globalobjectid;

	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return true;
	auto tmp_len = strlen(pvalue);
	if (strncasecmp(pvalue, EncodedGlobalId_hex, 32) == 0 &&
	    decode_hex_binary(pvalue, tmp_buff, std::size(tmp_buff))) {
		ext_pull.init(tmp_buff, tmp_len / 2, alloc, 0);
		if (ext_pull.g_goid(&globalobjectid) == pack_result::ok &&
		    ext_pull.m_offset == tmp_len / 2) {
			if (globalobjectid.year < 1601 || globalobjectid.year > 4500 ||
				globalobjectid.month > 12 || 0 == globalobjectid.month ||
				globalobjectid.day > ical_get_monthdays(
				globalobjectid.year, globalobjectid.month)) {
				globalobjectid.year = effective_itime.year;
				globalobjectid.month = effective_itime.month;
				globalobjectid.day = effective_itime.day;
			}
			goto MAKE_GLOBALOBJID;
		}
	}
	globalobjectid = {};
	globalobjectid.arrayid = EncodedGlobalId;
	globalobjectid.year = effective_itime.year;
	globalobjectid.month = effective_itime.month;
	globalobjectid.day = effective_itime.day;
	globalobjectid.creationtime = 0;
	globalobjectid.data.cb = 12 + tmp_len;
	globalobjectid.data.pv = alloc(globalobjectid.data.cb);
	if (globalobjectid.data.pv == nullptr)
		return false;
	static_assert(sizeof(ThirdPartyGlobalId) == 12);
	memcpy(globalobjectid.data.pb, ThirdPartyGlobalId, 12);
	memcpy(globalobjectid.data.pb + 12, pvalue, tmp_len);
 MAKE_GLOBALOBJID:
	if (!ext_push.init(tmp_buff, 1024, 0) ||
	    ext_push.p_goid(globalobjectid) != pack_result::ok)
		return false;
	tmp_bin.cb = ext_push.m_offset;
	tmp_bin.pc = tmp_buff;
	PROPERTY_NAME propname = {MNID_ID, PSETID_Meeting, PidLidGlobalObjectId};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_BINARY, *plast_propid), &tmp_bin) != ecSuccess)
		return false;
	(*plast_propid) ++;
	globalobjectid.year = 0;
	globalobjectid.month = 0;
	globalobjectid.day = 0;
	if (!ext_push.init(tmp_buff, 1024, 0) ||
	    ext_push.p_goid(globalobjectid) != pack_result::ok)
		return false;
	tmp_bin.cb = ext_push.m_offset;
	tmp_bin.pc = tmp_buff;
	propname = {MNID_ID, PSETID_Meeting, PidLidCleanGlobalObjectId};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_BINARY, *plast_propid), &tmp_bin) != ecSuccess)
		return false;
	(*plast_propid) ++;
	return true;
}

static bool oxcical_parse_location(const ical_component &main_event,
    namemap &phash, uint16_t *plast_propid, EXT_BUFFER_ALLOC alloc,
    MESSAGE_CONTENT *pmsg, EXCEPTIONINFO *pexception,
    EXTENDEDEXCEPTION *pext_exception) try
{
	auto piline = main_event.get_line("LOCATION");
	if (piline == nullptr)
		return true;

	int i;
	int tmp_len;
	const char *pvalue;
	char tmp_buff[1024];

	/* An empty LOCATION of an override clears the series location */
	pvalue = piline->value_list.empty() && pexception != nullptr ? "" :
	         piline->get_first_subvalue();
	if (pvalue == nullptr)
		return true;
	tmp_len = strlen(pvalue);
	if (tmp_len >= 1024)
		return true;
	memcpy(tmp_buff, pvalue, tmp_len + 1);
	if (!utf8_truncate(tmp_buff, 255))
		return true;
	tmp_len = strlen(tmp_buff);
	for (i=0; i<tmp_len; i++) {
		if ('\r' == tmp_buff[i] || '\n' == tmp_buff[i]) {
			memmove(tmp_buff + i, tmp_buff + i + 1, tmp_len - i);
			tmp_len --;
		}
	}
	PROPERTY_NAME propname = {MNID_ID, PSETID_Appointment, PidLidLocation};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_UNICODE, *plast_propid), tmp_buff) != ecSuccess)
		return false;
	(*plast_propid) ++;
	if (pexception != nullptr && pext_exception != nullptr) {
		pexception->overrideflags |= ARO_LOCATION;
		pexception->location = tmp_buff;
		pext_exception->location = tmp_buff;
	}
	pvalue = piline->get_first_paramval("ALTREP");
	if (pvalue == nullptr)
		return true;
	propname = {MNID_STRING, PS_PUBLIC_STRINGS, 0, deconst(PidNameLocationUrl)};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_UNICODE, *plast_propid), pvalue) != ecSuccess)
		return false;
	(*plast_propid) ++;
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static bool oxcical_parse_organizer(const ical_component &main_event,
	USERNAME_TO_ENTRYID username_to_entryid, MESSAGE_CONTENT *pmsg)
{
	auto piline = main_event.get_line("ORGANIZER");
	BINARY tmp_bin;
	uint8_t tmp_buff[1024];
	const char *paddress;
	const char *pdisplay_name;

	auto pvalue = pmsg->proplist.get<const char>(PR_MESSAGE_CLASS);
	if (pvalue == nullptr)
		pvalue = pmsg->proplist.get<char>(PR_MESSAGE_CLASS_A);
	if (pvalue == nullptr)
		pvalue = "IPM.Note";
	/*
	 * A REPLY or COUNTER carries the organizer as its addressee, and the
	 * responder is the ATTENDEE. The responder is whom the message
	 * represents. For a response that came by mail, oxcmail replaces
	 * this identity with the one of the mail headers.
	 */
	const bool response = class_match_prefix(pvalue,
	                      "IPM.Schedule.Meeting.Resp") == 0;
	if (response)
		piline = main_event.get_line("ATTENDEE");
	if (piline == nullptr)
		return true;
	paddress = piline->get_first_subvalue();
	if (paddress != nullptr) {
		if (strncasecmp(paddress, "MAILTO:", 7) == 0) {
			paddress += 7;
		} else {
			mlog(LV_WARN, "W-2744: %s has non-MAILTO URI \"%s\", "
				"address properties will be incomplete",
				piline->m_name.c_str(), paddress);
			paddress = nullptr;
		}
	}
	pdisplay_name = piline->get_first_paramval("CN");
	/*
	 * Some clients omit the CN parameter, which would leave
	 * PR_SENT_REPRESENTING_NAME unset. Outlook interprets a missing
	 * PR_SENT_REPRESENTING_NAME as if the current user were the organizer,
	 * which disables the response buttons. Fallback to filling it with the
	 * email address.
	 */
	if (pdisplay_name == nullptr)
		pdisplay_name = paddress;
	if (pdisplay_name != nullptr) {
		if (pmsg->proplist.set(PR_SENT_REPRESENTING_NAME, pdisplay_name) != ecSuccess ||
		    pmsg->proplist.set(PR_SENDER_NAME, pdisplay_name) != ecSuccess)
			return false;
	}
	if (paddress == nullptr)
		return true;
	tmp_bin.pb = tmp_buff;
	tmp_bin.cb = 0;
	if (!username_to_entryid(paddress, pdisplay_name, &tmp_bin, nullptr))
		return false;

	/*
	 * Cf. [MS-OXCICAL] v20240416 §2.1.3.1.1.20.61
	 * "property: X-MS-OLK-SENDER":
	 * Brief Description: The delegate sending the meeting on behalf of the
	 * organizer.
	 *
	 * Subsection 61 says PR_SENDER_* "SHOULD" be set based on X-MS-OLK-SENDER,
	 * but EXC2019 does not do that either, and X-MS-OLK-SENDER is only generated
	 * under peculiar circumstances (cf. doc/oxocal.rst).
	 */
	auto skb = "SMTP:"s + paddress;
	HX_strupper(skb.data());
	BINARY srchkey;
	srchkey.cb = skb.size() + 1;
	srchkey.pc = deconst(skb.c_str());
	if (pmsg->proplist.set(PR_SENT_REPRESENTING_ADDRTYPE, "SMTP") != ecSuccess ||
	    pmsg->proplist.set(PR_SENT_REPRESENTING_EMAIL_ADDRESS, paddress) != ecSuccess ||
	    pmsg->proplist.set(PR_SENT_REPRESENTING_SMTP_ADDRESS, paddress) != ecSuccess ||
	    pmsg->proplist.set(PR_SENT_REPRESENTING_ENTRYID, &tmp_bin) != ecSuccess ||
	    pmsg->proplist.set(PR_SENT_REPRESENTING_SEARCH_KEY, &srchkey) != ecSuccess)
		return false;
	/*
	 * Validated on Exchange: a response names SENT-BY of its ATTENDEE as
	 * the sender, and the attendee itself when there is none.
	 */
	auto sentby = response ? piline->get_first_paramval("SENT-BY") : nullptr;
	if (sentby != nullptr && strncasecmp(sentby, "MAILTO:", 7) == 0 &&
	    strcasecmp(sentby + 7, paddress) != 0) {
		paddress = sentby + 7;
		tmp_bin.cb = 0;
		if (!username_to_entryid(paddress, paddress, &tmp_bin, nullptr))
			return false;
		skb = "SMTP:"s + paddress;
		HX_strupper(skb.data());
		srchkey.cb = skb.size() + 1;
		srchkey.pc = deconst(skb.c_str());
		if (pmsg->proplist.set(PR_SENDER_NAME, paddress) != ecSuccess)
			return false;
	}
	if (pmsg->proplist.set(PR_SENDER_ADDRTYPE, "SMTP") != ecSuccess ||
	    pmsg->proplist.set(PR_SENDER_EMAIL_ADDRESS, paddress) != ecSuccess ||
	    pmsg->proplist.set(PR_SENDER_SMTP_ADDRESS, paddress) != ecSuccess ||
	    pmsg->proplist.set(PR_SENDER_ENTRYID, &tmp_bin) != ecSuccess ||
	    pmsg->proplist.set(PR_SENDER_SEARCH_KEY, &srchkey) != ecSuccess)
		return false;
	return true;
}

static bool oxcical_parse_sequence(const ical_component &main_event,
    namemap &phash, uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	auto piline = main_event.get_line("X-MICROSOFT-CDO-APPT-SEQUENCE");
	if (piline == nullptr)
		piline = main_event.get_line("SEQUENCE");
	if (piline == nullptr)
		return true;

	const char *pvalue;
	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return true;
	uint32_t tmp_int32 = strtol(pvalue, nullptr, 10);
	PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, PidLidAppointmentSequence};
	if (namemap_add(phash, *plast_propid, std::move(pn)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_LONG, *plast_propid), &tmp_int32) != ecSuccess)
		return false;
	(*plast_propid) ++;
	return true;
}

static constexpr std::pair<enum ol_busy_status, const char *> busy_status_names[] = {
	{olFree, "FREE"},
	{olTentative, "TENTATIVE"},
	{olBusy, "BUSY"},
	{olOutOfOffice, "OOF"},
	{olWorkingElsewhere, "WORKINGELSEWHERE"},
};

static ol_busy_status lookup_busy_by_name(const char *s)
{
	auto it = std::find_if(std::cbegin(busy_status_names), std::cend(busy_status_names),
	          [=](decltype(*busy_status_names) &p) { return strcasecmp(p.second, s) == 0; });
	return it != std::cend(busy_status_names) ? it->first : olBusyUnspecified;
}

static ol_busy_status lookup_busy_by_name(const ical_line *l)
{
	if (l == nullptr)
		return olBusyUnspecified;
	auto v = l->get_first_subvalue();
	return v != nullptr ? lookup_busy_by_name(v) : olBusyUnspecified;
}

static ol_busy_status lookup_busy_by_transp(const ical_line *l)
{
	if (l == nullptr)
		return olBusyUnspecified;
	auto v = l->get_first_subvalue();
	if (v == nullptr)
		return olBusyUnspecified;
	if (strcasecmp(v, "TRANSPARENT") == 0)
		return olFree;
	if (strcasecmp(v, "OPAQUE") == 0)
		return olBusy;
	return olBusyUnspecified;
}

static ol_busy_status lookup_busy_by_status(const ical_line *l)
{
	if (l == nullptr)
		return olBusyUnspecified;
	auto v = l->get_first_subvalue();
	if (v == nullptr)
		return olBusyUnspecified;
	if (strcasecmp(v, "CANCELLED") == 0)
		return olFree;
	if (strcasecmp(v, "TENTATIVE") == 0)
		return olTentative;
	if (strcasecmp(v, "CONFIRMED") == 0)
		return olBusy;
	return olBusyUnspecified;
}

static bool oxcical_set_busystatus(ol_busy_status busy_status,
    uint32_t pidlid, namemap &phash, uint16_t *plast_propid,
    MESSAGE_CONTENT *pmsg, EXCEPTIONINFO *pexception)
{
	if (busy_status == olBusyUnspecified)
		return true;
	PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, pidlid};
	if (namemap_add(phash, *plast_propid, std::move(pn)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_LONG, *plast_propid), &busy_status) != ecSuccess)
		return false;
	(*plast_propid) ++;
	if (pexception != nullptr) {
		pexception->overrideflags |= ARO_BUSYSTATUS;
		pexception->busystatus = busy_status;
	}
	return true;
}

static bool oxcical_parse_summary(const ical_component &main_event,
    MESSAGE_CONTENT *pmsg, EXT_BUFFER_ALLOC alloc, EXCEPTIONINFO *pexception,
    EXTENDEDEXCEPTION *pext_exception) try
{
	auto piline = main_event.get_line("SUMMARY");
	if (piline == nullptr)
		return true;
	int i;
	int tmp_len;
	const char *pvalue;
	char tmp_buff[1024];

	/* An empty SUMMARY of an override blanks the series subject */
	pvalue = piline->value_list.empty() && pexception != nullptr ? "" :
	         piline->get_first_subvalue();
	if (pvalue == nullptr)
		return true;
	tmp_len = strlen(pvalue);
	if (tmp_len >= 1024)
		return true;
	memcpy(tmp_buff, pvalue, tmp_len + 1);
	if (!utf8_truncate(tmp_buff, 255))
		return true;
	tmp_len = strlen(tmp_buff);
	for (i=0; i<tmp_len; i++) {
		if ('\r' == tmp_buff[i] || '\n' == tmp_buff[i]) {
			memmove(tmp_buff + i, tmp_buff + i + 1, tmp_len - i);
			tmp_len --;
		}
	}
	if (pmsg->proplist.set(PR_SUBJECT, tmp_buff) != ecSuccess)
		return false;
	if (pexception != nullptr && pext_exception != nullptr) {
		pexception->overrideflags |= ARO_SUBJECT;
		pexception->subject = tmp_buff;
		pext_exception->subject = tmp_buff;
	}
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static bool oxcical_parse_ownerapptid(const ical_component &main_event,
    MESSAGE_CONTENT *pmsg)
{
	auto piline = main_event.get_line("X-MICROSOFT-CDO-OWNERAPPTID");
	if (piline == nullptr)
		return true;
	const char *pvalue;

	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return true;
	uint32_t tmp_int32 = strtol(pvalue, nullptr, 10);
	return pmsg->proplist.set(PR_OWNER_APPT_ID, &tmp_int32) == ecSuccess;
}

static ec_error_t oxcical_parse_recurrence_id(const ical_component *ptz_component,
    const ical_line &piline, namemap &phash,
    uint16_t *plast_propid, MESSAGE_CONTENT *pmsg, std::string &errstr) try
{
	time_t tmp_time;
	ical_time itime{};
	uint64_t tmp_int64;

	auto err = oxcical_parse_dtvalue(ptz_component, piline, &itime,
	           &tmp_time, errstr);
	if (err != ecSuccess)
		return err;
	PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, PidLidExceptionReplaceTime};
	err = namemap_add(phash, *plast_propid, std::move(pn));
	if (err != ecSuccess)
		return err;
	tmp_int64 = rop_util_unix_to_nttime(tmp_time);
	err = pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &tmp_int64);
	if (err != ecSuccess)
		return err;
	(*plast_propid) ++;
	pn = {MNID_ID, PSETID_Meeting, PidLidIsException};
	err = namemap_add(phash, *plast_propid, std::move(pn));
	if (err != ecSuccess)
		return err;
	static constexpr uint8_t v_true = 1;
	err = pmsg->proplist.set(PROP_TAG(PT_BOOLEAN, *plast_propid), &v_true);
	if (err != ecSuccess)
		return err;
	(*plast_propid) ++;
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

static bool oxcical_parse_disallow_counter(const ical_component &main_event,
    namemap &phash, uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	auto piline = main_event.get_line("X-MICROSOFT-DISALLOW-COUNTER");
	if (piline == nullptr)
		return true;
	uint8_t tmp_byte;
	const char *pvalue;

	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return true;
	if (strcasecmp(pvalue, "TRUE") == 0)
		tmp_byte = 1;
	else if (strcasecmp(pvalue, "FALSE") == 0)
		tmp_byte = 0;
	else
		return true;

	PROPERTY_NAME pn = {MNID_ID, PSETID_Appointment, PidLidAppointmentNotAllowPropose};
	if (namemap_add(phash, *plast_propid, std::move(pn)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_BOOLEAN, *plast_propid), &tmp_byte) != ecSuccess)
		return false;
	(*plast_propid) ++;
	return true;
}

static uint32_t aptrecur_to_recurtype(const APPOINTMENT_RECUR_PAT &apr)
{
	switch (apr.recur_pat.recurfrequency) {
	case IDC_RCEV_PAT_ORB_DAILY:   return rectypeDaily;
	case IDC_RCEV_PAT_ORB_WEEKLY:  return rectypeWeekly;
	case IDC_RCEV_PAT_ORB_MONTHLY: return rectypeMonthly;
	case IDC_RCEV_PAT_ORB_YEARLY:  return rectypeYearly;
	default:                       return rectypeNone;
	}
}

static bool oxcical_parse_appt_not_recurring(namemap &phash, uint16_t &last_propid,
    message_content &msg)
{
	/*
	 * OL 2024/LTSC MSO (Version 2408 Build 16.0.17932.20638) seems picky
	 * about the presence of this prop. Let it be there at all times.
	 * OL 2021 MSO (Version 2310 Build 16.0.16924.20054) does not care.
	 */
	PROPERTY_NAME propname = {MNID_ID, PSETID_Appointment, PidLidRecurring};
	uint8_t flag = false;
	if (namemap_add(phash, last_propid, std::move(propname)) != ecSuccess ||
	    msg.proplist.set(PROP_TAG(PT_BOOLEAN, last_propid), &flag) != ecSuccess)
		return false;
	++last_propid;
	return true;
}

/*
 * MS-OXOCAL v22.1 §2.2.1.14/§2.2.1.15: the clip bounds of a series are
 * midnight in the local zone on the first/last day, stored as UTC.
 */
static uint64_t oxcical_clip_time(const ical_component *tz, uint32_t rtime)
{
	time_t t = rop_util_rtime_to_unix(rtime), u;
	ical_time itime;
	if (tz != nullptr && ical_utc_to_datetime(nullptr, t, &itime) &&
	    ical_itime_to_utc(tz, itime, &u))
		t = u;
	return rop_util_unix_to_nttime(t);
}

static bool oxcical_parse_appointment_recurrence(const ical_component *tz,
    const APPOINTMENT_RECUR_PAT *apr, namemap &phash, uint16_t *plast_propid,
    MESSAGE_CONTENT *pmsg)
{
	BINARY tmp_bin;
	EXT_PUSH ext_push;

	if (!ext_push.init(nullptr, 0, EXT_FLAG_UTF16) ||
	    ext_push.p_apptrecpat(*apr) != pack_result::ok)
		return false;
	tmp_bin.cb = ext_push.m_offset;
	tmp_bin.pb = ext_push.m_udata;
	PROPERTY_NAME propname = {MNID_ID, PSETID_Appointment, PidLidAppointmentRecur};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_BINARY, *plast_propid), &tmp_bin) != ecSuccess)
		return false;
	(*plast_propid) ++;
	propname = {MNID_ID, PSETID_Appointment, PidLidRecurring};
	uint8_t flag = 1;
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess ||
	    pmsg->proplist.set(PROP_TAG(PT_BOOLEAN, *plast_propid), &flag) != ecSuccess)
		return false;
	++*plast_propid;
	propname = {MNID_ID, PSETID_Appointment, PidLidRecurrenceType};
	uint32_t num = aptrecur_to_recurtype(*apr);
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess ||
	    pmsg->proplist.set(PROP_TAG(PT_LONG, *plast_propid), &num) != ecSuccess)
		return false;
	++*plast_propid;
	auto nt_time = apr->recur_pat.endtype == IDC_RCEV_PAT_ERB_NOEND ||
	               apr->recur_pat.endtype == IDC_RCEV_PAT_ERB_NOEND1 ?
	               rop_util_rtime_to_nttime(ENDDATE_MISSING) :
	               oxcical_clip_time(tz, apr->recur_pat.enddate);
	propname = {MNID_ID, PSETID_Appointment, PidLidClipEnd};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &nt_time) != ecSuccess)
		return false;
	(*plast_propid) ++;
	nt_time = oxcical_clip_time(tz, apr->recur_pat.startdate);
	propname = {MNID_ID, PSETID_Appointment, PidLidClipStart};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &nt_time) != ecSuccess)
		return false;
	(*plast_propid) ++;
	return true;
}

static void oxcical_replace_propid(TPROPVAL_ARRAY *pproplist,
    const propididmap_t &phash)
{
	int i;

	for (i=0; i<pproplist->count; i++) {
		auto proptag = pproplist->ppropval[i].proptag;
		auto propid = PROP_ID(proptag);
		if (!is_nameprop_id(propid))
			continue;
		auto it = phash.find(propid);
		if (it == phash.cend() || it->second == 0) {
			pproplist->erase(proptag);
			i --;
			continue;
		}
		pproplist->ppropval[i].proptag =
			PROP_TAG(PROP_TYPE(pproplist->ppropval[i].proptag), it->second);
	}
}

static bool oxcical_fetch_propname(MESSAGE_CONTENT *pmsg, namemap &phash,
    EXT_BUFFER_ALLOC alloc, GET_PROPIDS get_propids) try
{
	PROPID_ARRAY propids;
	PROPID_ARRAY propids1;
	PROPNAME_ARRAY propnames;

	propnames.count = 0;
	propnames.ppropname = static_cast<PROPERTY_NAME *>(alloc(sizeof(PROPERTY_NAME) * phash.size()));
	if (propnames.ppropname == nullptr)
		return false;
	for (const auto &pair : phash) {
		propids.emplace_back(pair.first);
		propnames.ppropname[propnames.count++] = pair.second;
	}
	if (!get_propids(&propnames, &propids1) ||
	    propids1.size() != propnames.size())
		return false;
	propididmap_t phash1;
	for (size_t i = 0; i < propids.size(); ++i)
		phash1.emplace(propids[i], propids1[i]);
	oxcical_replace_propid(&pmsg->proplist, phash1);
	if (pmsg->children.prcpts != nullptr)
		for (auto &rcpt : *pmsg->children.prcpts)
			oxcical_replace_propid(&rcpt, phash1);
	if (pmsg->children.pattachments != nullptr)
		for (auto &at : *pmsg->children.pattachments)
			oxcical_replace_propid(&at.proplist, phash1);
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static bool oxcical_parse_exceptional_attachment(ATTACHMENT_CONTENT *pattachment,
    const ical_component &, ical_time start_itime, ical_time end_itime,
    message_content *pmsg)
{
	BINARY tmp_bin;
	time_t tmp_time;
	uint8_t tmp_byte;
	uint32_t tmp_int32;
	uint64_t tmp_int64;

	tmp_int32 = ATTACH_EMBEDDED_MSG;
	if (pattachment->proplist.set(PR_ATTACH_METHOD, &tmp_int32) != ecSuccess ||
	    pattachment->proplist.set(PR_RENDERING_POSITION, &indet_rendering_pos) != ecSuccess)
		return false;
	auto newval = pattachment->pembedded->proplist.getval(PR_SUBJECT);
	if (newval != nullptr &&
	    pattachment->proplist.set(PR_DISPLAY_NAME, newval) != ecSuccess)
		return false;
	if (!ical_itime_to_utc(nullptr, start_itime, &tmp_time))
		return false;
	tmp_int64 = rop_util_unix_to_nttime(tmp_time);
	if (pattachment->proplist.set(PR_EXCEPTION_STARTTIME, &tmp_int64) != ecSuccess)
		return false;
	if (!ical_itime_to_utc(nullptr, end_itime, &tmp_time))
		return false;
	tmp_int64 = rop_util_unix_to_nttime(tmp_time);
	if (pattachment->proplist.set(PR_EXCEPTION_ENDTIME, &tmp_int64) != ecSuccess)
		return false;
	tmp_bin.cb = 0;
	tmp_bin.pb = nullptr;
	if (pattachment->proplist.set(PR_ATTACH_ENCODING, &tmp_bin) != ecSuccess)
		return false;
	tmp_int32 = afException;
	if (pattachment->proplist.set(PR_ATTACHMENT_FLAGS, &tmp_int32) != ecSuccess)
		return false;
	tmp_int32 = 0x00000000;
	if (pattachment->proplist.set(PR_ATTACHMENT_LINKID, &tmp_int32) != ecSuccess ||
	    pattachment->proplist.set(PR_ATTACH_FLAGS, &tmp_int32) != ecSuccess)
		return false;
	tmp_byte = 1;
	if (pattachment->proplist.set(PR_ATTACHMENT_HIDDEN, &tmp_byte) != ecSuccess)
		return false;
	tmp_byte = 0;
	if (pattachment->proplist.set(PR_ATTACHMENT_CONTACTPHOTO, &tmp_byte) != ecSuccess)
		return false;
	return true;
}

static bool oxcical_parse_atx_value(const ical_line &piline,
    int count, MESSAGE_CONTENT *pmsg)
{
	BINARY tmp_bin;
	uint8_t tmp_byte;
	uint32_t tmp_int32;
	uint64_t tmp_int64;
	char tmp_buff[1024];
	ATTACHMENT_LIST *pattachments;
	ATTACHMENT_CONTENT *pattachment;

	auto pvalue = piline.get_first_subvalue();
	if (pvalue == nullptr || strncasecmp(pvalue, "CID:", 4) == 0)
		return true;
	if (pmsg->children.pattachments == nullptr) {
		pattachments = attachment_list_init();
		if (pattachments == nullptr)
			return false;
		pmsg->set_attachments_internal(pattachments);
	} else {
		pattachments = pmsg->children.pattachments;
	}
	pattachment = attachment_content_init();
	if (pattachment == nullptr)
		return false;
	if (!pattachments->append_internal(pattachment)) {
		attachment_content_free(pattachment);
		return false;
	}
	tmp_bin.cb = gx_snprintf(tmp_buff, std::size(tmp_buff),
		"[InternetShortcut]\r\nURL=%s", pvalue);
	tmp_bin.pc = tmp_buff;
	if (pattachment->proplist.set(PR_ATTACH_DATA_BIN, &tmp_bin) != ecSuccess)
		return false;
	tmp_bin.cb = 0;
	tmp_bin.pb = nullptr;
	if (pattachment->proplist.set(PR_ATTACH_ENCODING, &tmp_bin) != ecSuccess ||
	    pattachment->proplist.set(PR_ATTACH_EXTENSION, ".URL") != ecSuccess)
		return false;
	const char *pvalue1 = strrchr(pvalue, '/'); /* CONST-STRCHR-MARKER */
	if (pvalue1 == nullptr)
		pvalue1 = pvalue;
	snprintf(tmp_buff, 256, "%s.url", pvalue1);
	if (pattachment->proplist.set(PR_ATTACH_LONG_FILENAME, tmp_buff) != ecSuccess ||
	    pattachment->proplist.set(PR_DISPLAY_NAME, tmp_buff) != ecSuccess)
		return false;
	tmp_int32 = ATTACH_BY_VALUE;
	if (pattachment->proplist.set(PR_ATTACH_METHOD, &tmp_int32) != ecSuccess)
		return false;
	pvalue1 = piline.get_first_paramval("FMTYPE");
	if (pvalue1 != nullptr &&
	    pattachment->proplist.set(PR_ATTACH_MIME_TAG, pvalue1) != ecSuccess)
		return false;
	tmp_int32 = 0;
	if (pattachment->proplist.set(PR_ATTACH_FLAGS, &tmp_int32) != ecSuccess)
		return false;
	tmp_int32 = 0;
	if (pattachment->proplist.set(PR_ATTACHMENT_LINKID, &tmp_int32) != ecSuccess)
		return false;
	tmp_byte = 0;
	if (pattachment->proplist.set(PR_ATTACHMENT_CONTACTPHOTO, &tmp_byte) != ecSuccess)
		return false;
	tmp_int64 = 0x0CB34557A3DD4000;
	if (pattachment->proplist.set(PR_EXCEPTION_STARTTIME, &tmp_int64) != ecSuccess ||
	    pattachment->proplist.set(PR_EXCEPTION_ENDTIME, &tmp_int64) != ecSuccess ||
	    pattachment->proplist.set(PR_RENDERING_POSITION, &indet_rendering_pos) != ecSuccess)
		return false;
	return true;
}

static bool oxcical_parse_atx_binary(const ical_line &piline,
    int count, MESSAGE_CONTENT *pmsg) try
{
	uint8_t tmp_byte;
	uint64_t tmp_int64;
	char tmp_buff[1024];
	ATTACHMENT_LIST *pattachments;
	ATTACHMENT_CONTENT *pattachment;

	auto pvalue = piline.get_first_paramval("ENCODING");
	if (pvalue == nullptr || strcasecmp(pvalue, "BASE64") != 0)
		return false;
	if (pmsg->children.pattachments == nullptr) {
		pattachments = attachment_list_init();
		if (pattachments == nullptr)
			return false;
		pmsg->set_attachments_internal(pattachments);
	} else {
		pattachments = pmsg->children.pattachments;
	}
	pattachment = attachment_content_init();
	if (pattachment == nullptr)
		return false;
	if (!pattachments->append_internal(pattachment)) {
		attachment_content_free(pattachment);
		return false;
	}
	std::string bcontent;
	BINARY tmp_bin{};
	pvalue = piline.get_first_subvalue();
	if (pvalue != nullptr) {
		bcontent = base64_decode(pvalue);
		tmp_bin.pc = bcontent.data();
		tmp_bin.cb = bcontent.size();
	}
	if (pattachment->proplist.set(PR_ATTACH_DATA_BIN, &tmp_bin) != ecSuccess)
		return false;
	tmp_bin.cb = 0;
	tmp_bin.pb = nullptr;
	if (pattachment->proplist.set(PR_ATTACH_ENCODING, &tmp_bin) != ecSuccess)
		return false;
	pvalue = piline.get_first_paramval("X-FILENAME");
	if (pvalue == nullptr)
		pvalue = piline.get_first_paramval("FILENAME");
	if (pvalue == nullptr) {
		snprintf(tmp_buff, std::size(tmp_buff), "calendar_attachment%d.dat", count);
		pvalue = tmp_buff;
	}
	const char *pvalue1 = strrchr(pvalue, '.'); /* CONST-STRCHR-MARKER */
	if (pvalue1 == nullptr)
		pvalue1 = ".dat";
	if (pattachment->proplist.set(PR_ATTACH_EXTENSION, pvalue1) != ecSuccess ||
	    pattachment->proplist.set(PR_ATTACH_LONG_FILENAME, pvalue) != ecSuccess ||
	    pattachment->proplist.set(PR_DISPLAY_NAME, pvalue) != ecSuccess)
		return false;
	uint32_t tmp_int32 = ATTACH_BY_VALUE;
	if (pattachment->proplist.set(PR_ATTACH_METHOD, &tmp_int32) != ecSuccess)
		return false;
	pvalue1 = piline.get_first_paramval("FMTYPE");
	if (pvalue1 != nullptr &&
	    pattachment->proplist.set(PR_ATTACH_MIME_TAG, pvalue1) != ecSuccess)
		return false;
	tmp_int32 = 0;
	if (pattachment->proplist.set(PR_ATTACH_FLAGS, &tmp_int32) != ecSuccess ||
	    pattachment->proplist.set(PR_ATTACHMENT_LINKID, &tmp_int32) != ecSuccess)
		return false;
	tmp_byte = 0;
	if (pattachment->proplist.set(PR_ATTACHMENT_CONTACTPHOTO, &tmp_byte) != ecSuccess)
		return false;
	tmp_int64 = 0x0CB34557A3DD4000;
	if (pattachment->proplist.set(PR_EXCEPTION_STARTTIME, &tmp_int64) != ecSuccess ||
	    pattachment->proplist.set(PR_EXCEPTION_ENDTIME, &tmp_int64) != ecSuccess)
		return false;
	if (pattachment->proplist.set(PR_RENDERING_POSITION, &indet_rendering_pos) != ecSuccess)
		return false;
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static bool oxcical_parse_attachment(const ical_line &piline,
    int count, MESSAGE_CONTENT *pmsg)
{
	auto v = piline.get_first_paramval("VALUE");
	if (v == nullptr)
		return oxcical_parse_atx_value(piline, count, pmsg);
	else if (strcasecmp(v, "BINARY") == 0)
		return oxcical_parse_atx_binary(piline, count, pmsg);
	return true;
}

static bool oxcical_parse_valarm(uint32_t reminder_delta, time_t start_time,
    namemap &phash, uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	uint8_t tmp_byte;
	uint64_t tmp_int64;
	PROPERTY_NAME propname = {MNID_ID, PSETID_Common, PidLidReminderDelta};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	if (pmsg->proplist.set(PROP_TAG(PT_LONG, *plast_propid), &reminder_delta) != ecSuccess)
		return false;
	(*plast_propid) ++;
	propname.guid = PSETID_Common;
	propname.kind = MNID_ID;
	propname.lid = PidLidReminderTime;
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	tmp_int64 = rop_util_unix_to_nttime(start_time);
	if (pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &tmp_int64) != ecSuccess)
		return false;
	(*plast_propid) ++;
	propname = {MNID_ID, PSETID_Common, PidLidReminderSignalTime};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	tmp_int64 = rop_util_unix_to_nttime(
		start_time - reminder_delta*60);
	if (pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &tmp_int64) != ecSuccess)
		return false;
	(*plast_propid) ++;
	propname = {MNID_ID, PSETID_Common, PidLidReminderSet};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess)
		return false;
	tmp_byte = 1;
	if (pmsg->proplist.set(PROP_TAG(PT_BOOLEAN, *plast_propid), &tmp_byte) != ecSuccess)
		return false;
	(*plast_propid) ++;
	return true;
}

static bool oxcical_parse_noalarm(time_t start_time, namemap &phash,
    uint16_t *plast_propid, MESSAGE_CONTENT *pmsg)
{
	uint32_t delta = 0;
	uint8_t set = 0;
	uint64_t due = rop_util_unix_to_nttime(start_time);
	PROPERTY_NAME propname = {MNID_ID, PSETID_Common, PidLidReminderDelta};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess ||
	    pmsg->proplist.set(PROP_TAG(PT_LONG, *plast_propid), &delta) != ecSuccess)
		return false;
	(*plast_propid) ++;
	propname = {MNID_ID, PSETID_Common, PidLidReminderTime};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess ||
	    pmsg->proplist.set(PROP_TAG(PT_SYSTIME, *plast_propid), &due) != ecSuccess)
		return false;
	(*plast_propid) ++;
	propname = {MNID_ID, PSETID_Common, PidLidReminderSet};
	if (namemap_add(phash, *plast_propid, std::move(propname)) != ecSuccess ||
	    pmsg->proplist.set(PROP_TAG(PT_BOOLEAN, *plast_propid), &set) != ecSuccess)
		return false;
	(*plast_propid) ++;
	return true;
}

static const ical_component *oxcical_main_event(const event_list_t &evlist,
    std::string &errstr) try
{
	if (evlist.size() == 0) {
		errstr = "There are no events in this ical object";
		return nullptr;
	} else if (evlist.size() == 1) {
		return evlist.front();
	}

	const ical_component *main_event = nullptr;
	for (const auto &event : evlist) {
		auto line = event->get_line("RECURRENCE-ID");
		if (line != nullptr) {
			if (event->get_line("X-MICROSOFT-RRULE") != nullptr ||
			    event->get_line("RRULE") != nullptr) {
				errstr = "E-2736: Instance within recurrence set has no RRULE line";
				return nullptr;
			}
			continue;
		}
		if (main_event != nullptr) {
			errstr = "E-2737: There is more than one \"main\" event in this calendar object";
			return nullptr;
		}
		main_event = event;
		if (main_event->get_line("X-MICROSOFT-RRULE") == nullptr &&
		    main_event->get_line("RRULE") == nullptr) {
			errstr = "E-2738: Main VEVENT in this calendar object has no RRULE line";
			return nullptr;
		}
	}
	if (main_event == nullptr)
		errstr = "E-2739: Some VEVENT.RECURRENCE-ID points to a UID but there was no RRULE line anywhere";
	return main_event;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2948: ENOMEM");
	errstr = "ENOMEM";
	return nullptr;
}

static bool oxcical_parse_allday(const ical_component &main_ev)
{
	auto line = main_ev.get_line("X-MICROSOFT-MSNCALENDAR-ALLDAYEVENT");
	if (line == nullptr)
		line = main_ev.get_line("X-MICROSOFT-CDO-ALLDAYEVENT");
	if (line == nullptr)
		return false;
	auto v = line->get_first_subvalue();
	return v != nullptr && strcasecmp(v, "true") == 0;
}

static bool oxcical_parse_importance(const ical_component &main_event,
    MESSAGE_CONTENT *msg)
{
	auto line = main_event.get_line("X-MICROSOFT-CDO-IMPORTANCE");
	if (line == nullptr)
		line = main_event.get_line("X-MICROSOFT-MSNCALENDAR-IMPORTANCE");
	if (line != nullptr) {
		auto str = line->get_first_subvalue();
		if (str == nullptr)
			return true;
		uint32_t imp = strtol(str, nullptr, 10);
		if (imp <= IMPORTANCE_HIGH &&
		    msg->proplist.set(PR_IMPORTANCE, &imp) != ecSuccess)
			return false;
		return true;
	}
	line = main_event.get_line("PRIORITY");
	if (line == nullptr)
		return true;
	auto str = line->get_first_subvalue();
	if (str == nullptr)
		return true;
	/*
	 * RFC 5545 §3.8.1.9 / MS-OXCICAL v13 §2.1.3.1.1.20.17 pg 58.
	 * (Decidedly different from OXCMAIL's X-Priority.)
	 */
	auto v = strtol(str, nullptr, 10);
	uint32_t imp;
	if (v >= 1 && v <= 4)
		imp = IMPORTANCE_HIGH;
	else if (v == 5)
		imp = IMPORTANCE_NORMAL;
	else if (v >= 6 && v <= 9)
		imp = IMPORTANCE_LOW;
	else
		return true;
	return msg->proplist.set(PR_IMPORTANCE, &imp) == ecSuccess;
}

static inline unsigned int dfl_alarm_offset(bool allday)
{
	return allday ? 1080 : 15;
}

/*
 * Exception start/end/original times are kept in the local time of the
 * series.
 * A time given in UTC needs to be moved there first.
 */
static time_t oxcical_wall_time(const ical_component *tz, const ical_time &itime)
{
	time_t t;
	ical_itime_to_utc(nullptr, itime, &t);
	if (itime.type != itime_type::utc || tz == nullptr)
		return t;
	ical_time lcl;
	if (ical_utc_to_datetime(tz, t, &lcl))
		ical_itime_to_utc(nullptr, lcl, &t);
	return t;
}

/**
 * @brief      Zone to read a RECURRENCE-ID in
 *
 * RFC 5545 3.8.4.4 lets RECURRENCE-ID name its own zone. A zone the
 * calendar does not declare is refused when DTSTART names one. Without
 * a TZID on DTSTART such a RECURRENCE-ID used to be read like DTSTART,
 * and still is.
 */
static ec_error_t oxcical_rid_zone(const ical &pical, const ical_line &line,
    const char *dtstart_tzid, const ical_component *dtstart_tz,
    const ical_component **rid_tz, std::string &errstr)
{
	*rid_tz = dtstart_tz;
	auto tzid = line.get_first_paramval("TZID");
	if (tzid == nullptr || (dtstart_tzid != nullptr &&
	    strcasecmp(tzid, dtstart_tzid) == 0))
		return ecSuccess;
	auto tz = oxcical_find_vtimezone(pical, tzid);
	if (tz != nullptr) {
		*rid_tz = tz;
		return ecSuccess;
	}
	if (dtstart_tzid == nullptr)
		return ecSuccess;
	errstr = fmt::format("E-2707: Timezone \"{}\" of RECURRENCE-ID "
	         "was not declared", tzid);
	return ecInvalidParam;
}

/**
 * @brief      Express a time given in another zone in the series zone
 *
 * Exception times, the original start and the instance date of the
 * GlobalObjectId are wall times of the series, like Exchange keeps
 * them.
 */
static ical_time oxcical_series_time(const ical_component *series_tz,
    const ical_component *tz, const ical_time &itime, time_t utc)
{
	ical_time lcl;
	if (series_tz == nullptr || tz == series_tz ||
	    itime.type == itime_type::utc ||
	    itime.type == itime_type::floating_day ||
	    !ical_utc_to_datetime(series_tz, utc, &lcl))
		return itime;
	return lcl;
}

static ec_error_t oxcical_import_internal(const char *method,
    bool b_proposal, uint16_t calendartype, const ical &pical,
    const event_list_t &pevent_list, EXT_BUFFER_ALLOC alloc,
    GET_PROPIDS get_propids, USERNAME_TO_ENTRYID username_to_entryid,
    message_content *pmsg, ical_time *pstart_itime, ical_time *pend_itime,
    EXCEPTIONINFO *pexception, EXTENDEDEXCEPTION *pext_exception,
    const ical_component *series_tz, std::string &errstr) try
{
	auto pmain_event = oxcical_main_event(pevent_list, errstr);
	if (pmain_event == nullptr)
		return ecInvalidParam;
	if (pexception != nullptr && pext_exception != nullptr) {
		*pexception = {};
		*pext_exception = {};
		pext_exception->changehighlight.size = sizeof(uint32_t);
	}
	auto err = oxcical_parse_recipients(*pmain_event, username_to_entryid, pmsg);
	if (err != ecSuccess)
		return err;
	uint16_t last_propid = 0x8000;
	namemap phash;
	if (b_proposal && (err = oxcical_set_proposal(phash, &last_propid, pmsg)) != ecSuccess)
		return err;
	err = oxcical_parse_categories(*pmain_event, phash, &last_propid, pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_class(*pmain_event, pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_body(*pmain_event, method, pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_html(*pmain_event, pmsg);
	if (err != ecSuccess)
		return err;
	bool b_allday = oxcical_parse_allday(*pmain_event);
	err = oxcical_parse_dtstamp(*pmain_event, method, phash, &last_propid, pmsg);
	if (err != ecSuccess)
		return err;

	auto piline = pmain_event->get_line("DTSTART");
	if (piline == nullptr) {
		errstr = "E-2741: oxcical_import_internal: no DTSTART";
		return ecInvalidParam;
	}
	auto pvalue1 = piline->get_first_paramval("VALUE");
	auto ptzid = piline->get_first_paramval("TZID");
	const ical_component *ptz_component = nullptr;
	if (ptzid != nullptr) {
		ptz_component = oxcical_find_vtimezone(pical, ptzid);
		if (ptz_component != nullptr) {
			err = oxcical_parse_tzdisplay(true, *ptz_component,
			      phash, &last_propid, pmsg, errstr);
			if (err != ecSuccess)
				return err;
		} else {
			/*
			 * As per RFC 5545 §3.2.19, """An individual "VTIMEZONE" calendar
			 * component MUST be specified for each unique "TZID" parameter
			 * value""".
			 */

			/* Some final heroic efforts */
			auto def = ianatz_to_tzdef(ptzid);
			if (def == nullptr)
				def = wintz_to_tzdef(ptzid);
			if (def == nullptr) {
				errstr = fmt::format("E-2070: Timezone \"{}\" was not declared", ptzid);
				return ecInvalidParam;
			}
			mlog(LV_DEBUG, "D-5324: synthesized data for TZID \"%s\" from internal db", ptzid);
			BINARY bin;
			bin.cb = def->size();
			bin.pc = deconst(def->data());
			err = oxcical_take_tzbin(true, bin, phash, &last_propid, pmsg);
			if (err != ecSuccess)
				return err;
		}
	} else if (pvalue1 != nullptr && strcasecmp(pvalue1, "DATE") == 0 &&
	    (ptz_component = oxcical_sole_vtimezone(pical)) != nullptr) {
		/*
		 * RFC 5545 §3.2.19 forbids TZID on DATE. With exactly
		 * one VTIMEZONE, as gromox and Exchange send, take the day
		 * in that zone.
		 */
		err = oxcical_parse_tzdisplay(true, *ptz_component,
		      phash, &last_propid, pmsg, errstr);
		if (err != ecSuccess)
			return err;
	}

	time_t start_time = 0, end_time = 0;
	ical_time start_itime{}, end_itime{};
	/*
	 * EXC2019 treats iCalendar floating time as if it was specified with
	 * UTC time. As a result, export of such MAPI objects can shift it.
	 * Gromox does the same, except for DATE values matched to a sole
	 * VTIMEZONE above.
	 */
	err = oxcical_parse_dtvalue(ptz_component, *piline, &start_itime,
	      &start_time, errstr);
	if (err != ecSuccess) {
		errstr.insert(0, "E-2196: ");
		return err;
	}
	if (!oxcical_parse_start_end(true, b_proposal,
	    *pmain_event, start_time, phash, &last_propid, pmsg)) {
		errstr = "E-2197: oxcical_parse_start_end returned an unspecified error";
		return ecInvalidParam;
	}
	if (pstart_itime != nullptr)
		*pstart_itime = oxcical_series_time(series_tz, ptz_component,
		                start_itime, start_time);

	piline = pmain_event->get_line("DTEND");
	if (piline != nullptr) {
		/*
		 * RFC 5545 3.8.2.2 lets DTEND name its own zone. Like Exchange,
		 * keep the end in the zone of the start, which is the one zone
		 * a series has. A DTEND without zone is read like DTSTART, a
		 * DATE value carries no zone, RFC 5545 3.2.19.
		 */
		auto pvalue = piline->get_first_paramval("TZID");
		auto vtype = piline->get_first_paramval("VALUE");
		auto end_tz = ptz_component;
		if (pvalue != nullptr && (vtype == nullptr ||
		    strcasecmp(vtype, "DATE") != 0) && (ptzid == nullptr ||
		    strcasecmp(pvalue, ptzid) != 0)) {
			if (ptzid != nullptr && ptz_component == nullptr) {
				errstr = fmt::format("E-2199: DTSTART zone "
				         "\"{}\" was not declared, DTEND "
				         "names another one", ptzid);
				return ecInvalidParam;
			}
			end_tz = oxcical_find_vtimezone(pical, pvalue);
			if (end_tz == nullptr) {
				errstr = fmt::format("E-2200: Timezone \"{}\" "
				         "of DTEND was not declared", pvalue);
				return ecInvalidParam;
			}
		}
		err = oxcical_parse_dtvalue(end_tz, *piline, &end_itime,
		      &end_time, errstr);
		if (err != ecSuccess) {
			errstr.insert(0, "E-2198: ");
			return err;
		}
		if (end_tz != ptz_component || (ptz_component != nullptr &&
		    end_itime.type == itime_type::utc))
			ical_utc_to_datetime(ptz_component, end_time,
				&end_itime);
		if (end_time < start_time) {
			errstr = "E-2795: ical not imported due to end_time < start_time";
			return ecInvalidParam;
		}
	} else {
		piline = pmain_event->get_line("DURATION");
		if (piline == nullptr) {
			end_itime = start_itime;
			if (pvalue1 != nullptr && strcasecmp(pvalue1, "DATE") == 0) {
				end_itime.hour = 0;
				end_itime.minute = 0;
				end_itime.second = 0;
				end_itime.leap_second = 0;
				end_itime.add_day(1);
			}
			ical_itime_to_utc(ptz_component, end_itime, &end_time);
		} else {
			long duration;
			auto pvalue = piline->get_first_subvalue();
			if (pvalue == nullptr ||
			    !ical_parse_duration(pvalue, &duration) || duration < 0) {
				errstr = fmt::format("E-2700: ical_parse_duration rejected \"{}\"", pvalue);
				return ecInvalidParam;
			}
			end_itime = start_itime;
			end_time = start_time + duration;
			end_itime.add_second(duration);
		}
	}

	if (pend_itime != nullptr)
		*pend_itime = oxcical_series_time(series_tz, ptz_component,
		              end_itime, end_time);
	if (ptz_component != nullptr) {
		err = oxcical_parse_tzdisplay(false, *ptz_component, phash,
		      &last_propid, pmsg, errstr);
		if (err != ecSuccess)
			return err;
	}
	if (!oxcical_parse_start_end(false, b_proposal,
	    *pmain_event, end_time, phash, &last_propid, pmsg)) {
		errstr = "E-2702: oxcical_parse_start_end returned an unspecified error";
		return ecInvalidParam;
	}
	uint32_t duration_min = (end_time - start_time) / 60;
	if (!oxcical_parse_duration(duration_min, phash, &last_propid, pmsg)) {
		errstr = "E-2703: oxcical_parse_duration returned an unspecified error";
		return ecInvalidParam;
	}

	/*
	 * The flag cannot apply to local times other than midnight. Clients
	 * like Thunderbird keep it when an allday event is turned into a
	 * timed one.
	 */
	if (b_allday && start_itime.type == itime_type::floating &&
	    end_itime.type == itime_type::floating &&
	    (start_itime.hour != 0 || start_itime.minute != 0 ||
	    start_itime.second != 0 || end_itime.hour != 0 ||
	    end_itime.minute != 0 || end_itime.second != 0))
		b_allday = false;
	if (!b_allday && start_itime.type != itime_type::utc &&
	    end_itime.type != itime_type::utc && start_itime.hour == 0 &&
	    start_itime.minute == 0 && start_itime.second == 0 &&
	    end_itime.hour == 0 && end_itime.minute == 0 &&
	    end_itime.second == 0)
		b_allday = true;
	if (b_allday && !oxcical_parse_subtype(phash, &last_propid, pmsg, pexception)) {
		errstr = "E-2704: oxcical_parse_subtype returned an unspecified error";
		return ecInvalidParam;
	}
	if (!oxcical_set_stateflags(method, phash, last_propid, *pmsg)) {
		errstr = "E-2325";
		return ecInvalidParam;
	}

	ical_time itime{};
	piline = pmain_event->get_line("RECURRENCE-ID");
	if (piline != nullptr) {
		auto pvalue = piline->get_first_paramval("TZID");
		const ical_component *rid_tz = nullptr;
		err = oxcical_rid_zone(pical, *piline, ptzid, ptz_component,
		      &rid_tz, errstr);
		if (err != ecSuccess)
			return err;
		/* A standalone occurrence update needs it just as much */
		if (pexception != nullptr ||
		    (pmain_event->get_line("RRULE") == nullptr &&
		    pmain_event->get_line("X-MICROSOFT-RRULE") == nullptr)) {
			err = oxcical_parse_recurrence_id(rid_tz,
			      *piline, phash, &last_propid, pmsg, errstr);
			if (err != ecSuccess) {
				errstr.insert(0, "E-2706: ");
				return err;
			}
		}
		if (pvalue != nullptr) {
			time_t rid_time = 0;
			err = oxcical_parse_dtvalue(rid_tz, *piline,
			      &itime, &rid_time, errstr);
			if (err != ecSuccess) {
				errstr.insert(0, "E-2708: ");
				return err;
			}
			/*
			 * An exception of a series carries the day in the
			 * series zone. A lone occurrence update does not know
			 * the series zone and keeps the day of its RECURRENCE-ID
			 * like Exchange, ruleproc matches it by
			 * PidLidExceptionReplaceTime.
			 */
			itime = oxcical_series_time(series_tz, rid_tz, itime,
			        rid_time);
		} else {
			err = oxcical_parse_dtvalue(nullptr, *piline, &itime,
			      nullptr, errstr);
			if (err != ecSuccess) {
				errstr.insert(0, "E-2709: ");
				return err;
			}
			if (itime.type != itime_type::utc &&
			    (itime.hour != 0 || itime.minute != 0 ||
			    itime.second != 0 || itime.leap_second != 0)) {
				errstr = "E-2710";
				return ecInvalidParam;
			}
		}
	}

	if (!oxcical_parse_uid(*pmain_event, itime, alloc,
	    phash, &last_propid, pmsg) ||
	    !oxcical_parse_location(*pmain_event, phash, &last_propid, alloc,
	    pmsg, pexception, pext_exception) ||
	    !oxcical_parse_organizer(*pmain_event, username_to_entryid, pmsg) ||
	    !oxcical_parse_importance(*pmain_event, pmsg)) {
		errstr = "E-2711";
		return ecInvalidParam;
	}
	if (!pmsg->proplist.has(PR_IMPORTANCE)) {
		int32_t tmp_int32 = IMPORTANCE_NORMAL;
		err = pmsg->proplist.set(PR_IMPORTANCE, &tmp_int32);
		if (err != ecSuccess)
			return err;
	}
	if (!oxcical_parse_sequence(*pmain_event, phash, &last_propid, pmsg)) {
		errstr = "E-2713";
		return ecInvalidParam;
	}

	piline = pmain_event->get_line("X-MICROSOFT-CDO-BUSYSTATUS");
	if (piline == nullptr)
		piline = pmain_event->get_line("X-MICROSOFT-MSNCALENDAR-BUSYSTATUS");
	auto busy_status = lookup_busy_by_name(piline);
	piline = pmain_event->get_line("X-MICROSOFT-CDO-INTENDEDSTATUS");
	if (piline == nullptr)
		piline = pmain_event->get_line("X-MICROSOFT-MSNCALENDAR-INTENDEDSTATUS");
	auto intent_status = lookup_busy_by_name(piline);
	if (method != nullptr && strcasecmp(method, "REQUEST") == 0) {
		/* OXCICAL v11 pg 73 */
		if (intent_status == olBusyUnspecified) {
			intent_status = busy_status;
			if (intent_status == olBusyUnspecified) {
				intent_status = olBusy;
				busy_status = olTentative;
			}
		}
	}
	if (busy_status == olBusyUnspecified)
		busy_status = lookup_busy_by_transp(pmain_event->get_line("TRANSP"));
	if (busy_status == olBusyUnspecified) {
		busy_status = lookup_busy_by_status(pmain_event->get_line("STATUS"));
		/* Exchange makes it tentative, a cancelled event stays free */
		if (busy_status != olFree && pexception == nullptr &&
		    (method == nullptr || strcasecmp(method, "PUBLISH") == 0))
			busy_status = olTentative;
	}
	/*
	 * N.B.: This edits the MAPI message destined for the Inbox folder; it is not
	 * editing the Calendar folder MAPI message (this does not exist yet).
	 */
	if (!oxcical_set_busystatus(busy_status, PidLidBusyStatus, phash,
	    &last_propid, pmsg, pexception)) {
		errstr = "E-2714";
		return ecInvalidParam;
	}
	if (!oxcical_set_busystatus(intent_status, PidLidIntendedBusyStatus, phash,
	    &last_propid, pmsg, nullptr)) {
		errstr = "E-2715";
		return ecInvalidParam;
	}

	if (!oxcical_parse_ownerapptid(*pmain_event, pmsg) ||
	    !oxcical_parse_disallow_counter(*pmain_event, phash,
	    &last_propid, pmsg) ||
	    !oxcical_parse_summary(*pmain_event, pmsg, alloc,
	    pexception, pext_exception)) {
		errstr = "E-2716";
		return ecInvalidParam;
	}

	piline = pmain_event->get_line("RRULE");
	if (piline == nullptr)
		piline = pmain_event->get_line("X-MICROSOFT-RRULE");
	if (piline == nullptr) {
		if (!oxcical_parse_appt_not_recurring(phash, last_propid, *pmsg)) {
			errstr = "E-2742";
			return ecInvalidParam;
		}
	} else {
		if (ptz_component != nullptr &&
		    !oxcical_parse_recurring_timezone(*ptz_component,
		    phash, &last_propid, pmsg)) {
			errstr = "E-2717";
			return ecInvalidParam;
		}

		APPOINTMENT_RECUR_PAT apr;
		auto ers = oxcical_parse_rrule(ptz_component, *piline,
		           calendartype, start_time, duration_min, &apr);
		if (ers != nullptr) {
			errstr = ers;
			return ecInvalidParam;
		}
		assert(apr.pexceptioninfo.empty());
		assert(apr.pextendedexception.empty());
		piline = pmain_event->get_line("EXDATE");
		if (piline == nullptr)
			piline = pmain_event->get_line("X-MICROSOFT-EXDATE");
		if (piline != nullptr && !oxcical_parse_dates(ptz_component,
		    *piline, apr.recur_pat.pdeletedinstancedates)) {
			errstr = "E-2719";
			return ecInvalidParam;
		}
		piline = pmain_event->get_line("RDATE");
		if (piline != nullptr) {
			if (!oxcical_parse_dates(ptz_component, *piline,
			    apr.recur_pat.pmodifiedinstancedates)) {
				errstr = "E-2720";
				return ecInvalidParam;
			}
			/*
			 * MS-OXOCAL v21 §2.2.1.44.1: ModifiedInstanceCount
			 * must not exceed DeletedInstanceCount; surplus
			 * EXDATEs stay plain deletions, and the pairing below
			 * would otherwise read deleted_dates beyond what
			 * EXDATE supplied.
			 */
			if (apr.recur_pat.pmodifiedinstancedates.size() >
			    apr.recur_pat.pdeletedinstancedates.size()) {
				errstr = "E-2721: ical object has more RDATE than EXDATE values";
				return ecInvalidParam;
			} else if (apr.pexceptioninfo.size() !=
			    apr.recur_pat.pmodifiedinstancedates.size()) {
				errstr = "E-2724: ical object did not meet condition #apr.exceptions == #apr.recur_pat.pmodifiedinstancedates";
				return ecInvalidParam;
			}
			for (size_t i = 0; i < apr.pexceptioninfo.size(); ++i) {
				auto &a = apr.pexceptioninfo[i];
				auto &b = apr.pextendedexception[i];
				a = {};
				b = {};
				b.startdatetime = a.startdatetime = apr.recur_pat.pmodifiedinstancedates[i];
				b.enddatetime = a.enddatetime = apr.recur_pat.pmodifiedinstancedates[i] + (end_time - start_time) / 60;
				b.originalstartdate = a.originalstartdate = apr.recur_pat.pdeletedinstancedates[i];
				a.overrideflags = 0;
				b.changehighlight.size = sizeof(uint32_t);
			}
		} else {
			apr.pexceptioninfo.clear();
		}

		ATTACHMENT_LIST *pattachments = nullptr;
		for (auto event : pevent_list) {
			if (event == pmain_event)
				continue;
			if (pattachments == nullptr) {
				pattachments = attachment_list_init();
				if (pattachments == nullptr)
					return ecMAPIOOM;
				pmsg->set_attachments_internal(pattachments);
			}
			auto pattachment = attachment_content_init();
			if (pattachment == nullptr)
				return ecMAPIOOM;
			if (!pattachments->append_internal(pattachment)) {
				attachment_content_free(pattachment);
				return ecMAPIOOM;
			}
			auto pembedded = message_content_init();
			if (pembedded == nullptr)
				return ecMAPIOOM;
			pattachment->set_embedded_internal(pembedded);
			err = pembedded->proplist.set(PR_MESSAGE_CLASS, IPM_Appointment_Exception);
			if (err != ecSuccess)
				return err;

			event_list_t tmp_list;
			tmp_list.emplace_back(event);
			EXCEPTIONINFO ei_new;
			EXTENDEDEXCEPTION ee_new;
			err = oxcical_import_internal(method, false,
			      calendartype, pical, tmp_list, alloc, get_propids,
			      username_to_entryid, pembedded, &start_itime,
			      &end_itime, &ei_new, &ee_new, ptz_component,
			      errstr);
			if (err != ecSuccess)
				return err;
			if (!oxcical_parse_exceptional_attachment(pattachment,
			    *event, start_itime, end_itime, pmsg)) {
				errstr = "E-2729";
				return ecInvalidParam;
			}
			/*
			 * Exchange keeps a SUMMARY equal to the series as
			 * inherited, so a later rename of the series reaches
			 * it.
			 */
			auto ssubj = pmsg->proplist.get<const char>(PR_SUBJECT);
			if (ei_new.overrideflags & ARO_SUBJECT &&
			    ssubj != nullptr && ei_new.subject == ssubj) {
				ei_new.overrideflags &= ~ARO_SUBJECT;
				ei_new.subject.clear();
				ee_new.subject.clear();
				pembedded->proplist.erase(PR_SUBJECT);
			}

			piline = event->get_line("RECURRENCE-ID");
			if (piline == nullptr)
				return ecInvalidParam;
			const ical_component *rid_tz = nullptr;
			err = oxcical_rid_zone(pical, *piline, ptzid,
			      ptz_component, &rid_tz, errstr);
			if (err != ecSuccess)
				return err;
			time_t rid_time = 0;
			err = oxcical_parse_dtvalue(rid_tz, *piline,
			      &itime, &rid_time, errstr);
			if (err != ecSuccess) {
				errstr.insert(0, "E-2730: ");
				return err;
			}
			itime = oxcical_series_time(ptz_component, rid_tz,
			        itime, rid_time);
			auto minutes = rop_util_unix_to_rtime(oxcical_wall_time(ptz_component, itime));
			if (std::any_of(apr.pexceptioninfo.cbegin(), apr.pexceptioninfo.cend(),
			    [&](const EXCEPTIONINFO &e) { return e.originalstartdate / 1440 == minutes / 1440; }))
				continue;
			/* deleted dates are midnights, EXDATE may have the day already */
			auto day = minutes / 1440 * 1440;
			if (!apr.recur_pat.contains_del(day)) {
				if (apr.recur_pat.pdeletedinstancedates.size() >= appt_max_exceptions) {
					errstr = "E-2731: That appointment has too many deleted instances for this implementation";
					return ecInvalidParam;
				}
				apr.recur_pat.pdeletedinstancedates.emplace_back(day);
			}
			ei_new.originalstartdate = minutes;
			ee_new.originalstartdate = minutes;
			minutes = rop_util_unix_to_rtime(oxcical_wall_time(ptz_component, start_itime));
			/* The day of the new start, MS-OXOCAL v22 2.2.1.44.1 */
			apr.recur_pat.pmodifiedinstancedates.emplace_back(
				minutes / 1440 * 1440);
			ei_new.startdatetime = minutes;
			ee_new.startdatetime = minutes;
			minutes = rop_util_unix_to_rtime(oxcical_wall_time(ptz_component, end_itime));
			ei_new.enddatetime = minutes;
			ee_new.enddatetime = minutes;

			apr.pexceptioninfo.emplace_back(std::move(ei_new));
			apr.pextendedexception.emplace_back(std::move(ee_new));
			assert(apr.pexceptioninfo.size() == apr.pextendedexception.size());
		}
		apr.recur_pat.sort_dels();
		apr.recur_pat.sort_mods();
		apr.sort_exceptions();
		if (!oxcical_parse_appointment_recurrence(ptz_component, &apr,
		    phash, &last_propid, pmsg)) {
			errstr = "E-2732";
			return ecInvalidParam;
		}
	}

	size_t tmp_count = 0;
	for (const auto &line : pmain_event->line_list) {
		if (strcasecmp(line.m_name.c_str(), "ATTACH") != 0)
			continue;
		tmp_count ++;
		if (!oxcical_parse_attachment(line, tmp_count, pmsg)) {
			errstr = "E-2733";
			return ecInvalidParam;
		}
	}

	bool b_alarm = false;
	uint32_t alarmdelta = 0;
	if (pmain_event->component_list.size() > 0) {
		auto palarm_component = &pmain_event->component_list.front();
		if (strcasecmp(palarm_component->m_name.c_str(), "VALARM") == 0) {
			b_alarm = true;
			piline = palarm_component->get_line("TRIGGER");
			const char *pvalue = nullptr;
			long duration;
			if (piline == nullptr ||
			    (pvalue = piline->get_first_subvalue()) == nullptr) {
				alarmdelta = dfl_alarm_offset(b_allday);
			} else if (pvalue != nullptr && ical_parse_duration(pvalue, &duration)) {
				alarmdelta = labs(duration) / 60;
			} else {
				pvalue1 = piline->get_first_paramval("RELATED");
				if (pvalue1 == nullptr) {
					time_t tmp_time;
					pvalue1 = piline->get_first_paramval("VALUE");
					alarmdelta = (pvalue1 == nullptr || strcasecmp(pvalue1, "DATE-TIME") == 0) &&
					            ical_datetime_to_utc(ptz_component, pvalue, &tmp_time) ?
					            llabs(start_time - tmp_time) / 60 :
					            dfl_alarm_offset(b_allday);
				} else {
					alarmdelta = strcasecmp(pvalue1, "START") == 0 &&
					            ical_parse_duration(pvalue, &duration) ?
					            labs(duration) / 60 :
					            dfl_alarm_offset(b_allday);
				}
			}
			if (!oxcical_parse_valarm(alarmdelta, start_time,
			    phash, &last_propid, pmsg)) {
				errstr = "E-2734";
				return ecInvalidParam;
			}
		}
	}
	if (!b_alarm && pexception == nullptr &&
	    (method == nullptr || strcasecmp(method, "PUBLISH") == 0) &&
	    !oxcical_parse_noalarm(start_time, phash, &last_propid, pmsg)) {
		errstr = "E-2734";
		return ecInvalidParam;
	}

	if (pexception != nullptr) {
		if (!b_alarm) {
			pexception->overrideflags |= ARO_REMINDER;
			pexception->reminderset = 0;
		} else {
			pexception->overrideflags |= ARO_REMINDERDELTA;
			pexception->reminderdelta = alarmdelta;
		}
	}
	if (!oxcical_fetch_propname(pmsg, phash, alloc, std::move(get_propids))) {
		errstr = "E-2735";
		return ecInvalidParam;
	}
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2949: ENOMEM");
	return ecMAPIOOM;
}

static ec_error_t oxcical_import_events(uint16_t calendartype,
    const ical &pical, const uidxevent_list_t &uid_list, EXT_BUFFER_ALLOC alloc,
    GET_PROPIDS get_propids, USERNAME_TO_ENTRYID username_to_entryid,
    std::vector<message_ptr> &msgvec, std::string &errstr)
{
	for (const auto &listentry : uid_list) {
		auto &event_list = listentry.second;
		message_ptr msg(message_content_init());
		if (msg == nullptr) {
			errstr.clear();
			return ecServerOOM;
		}
		msgvec.emplace_back(std::move(msg));
		auto pembedded = msgvec.back().get();
		auto err = pembedded->proplist.set(PR_MESSAGE_CLASS, "IPM.Appointment");
		if (err != ecSuccess) {
			errstr.clear();
			return err;
		}
		err = oxcical_import_internal("PUBLISH", false, calendartype,
		      pical, event_list, alloc, get_propids,
		      username_to_entryid, pembedded, nullptr, nullptr,
		      nullptr, nullptr, nullptr, errstr);
		if (err != ecSuccess)
			return err;
	}
	return ecSuccess;
}

#define E_2201 "E-2201: get_propids failed for an unspecified reason"

static ec_error_t oxcical_import_todo(const ical &pical,
    const ical_component &comp, EXT_BUFFER_ALLOC alloc,
    GET_PROPIDS get_propids, MESSAGE_CONTENT *pmsg, std::string &errstr) try
{
	namemap phash;
	uint16_t last_propid = 0x8000;
	auto err = oxcical_parse_categories(comp, phash, &last_propid, pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_class(comp, pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_body(comp, "", pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_html(comp, pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_dtstamp(comp, "", phash, &last_propid, pmsg);
	if (err != ecSuccess)
		return err;
	if (!oxcical_parse_summary(comp, pmsg, alloc, nullptr, nullptr)) {
		errstr = "E-2723: oxcical_parse_summary returned an unspecified error";
		return ecInvalidParam;
	}

	const PROPERTY_NAME namequeries[] = {
		{MNID_ID, PSETID_Task, PidLidTaskStatus},
		{MNID_ID, PSETID_Task, PidLidPercentComplete},
		{MNID_ID, PSETID_Task, PidLidTaskStartDate},
		{MNID_ID, PSETID_Task, PidLidTaskDueDate},
		{MNID_ID, PSETID_Task, PidLidTaskDateCompleted},
		{MNID_ID, PSETID_Task, PidLidTaskComplete},
	};
	enum { l_status = 0, l_pct, l_start, l_due, l_completed, l_completeflag };
	static_assert(l_completeflag + 1 == std::size(namequeries));
	const PROPNAME_ARRAY propnames = {std::size(namequeries), deconst(namequeries)};
	PROPID_ARRAY propids;
	if (!get_propids(&propnames, &propids) || propids.size() != propnames.size()) {
		errstr = E_2201;
		return ecRpcFailed;
	}

	auto line = comp.get_line("STATUS");
	if (line != nullptr) {
		auto val = line->get_first_subvalue();
		if (val != nullptr) {
			uint32_t v;
			if (strcasecmp(val, "NEEDS-ACTION") == 0)
				v = tsvNotStarted;
			else if (strcasecmp(val, "COMPLETED") == 0)
				v = tsvComplete;
			else if (strcasecmp(val, "IN-PROGRESS") == 0)
				v = tsvInProgress;
			else if (strcasecmp(val, "CANCELLED") == 0)
				v = tsvDeferred;
			else
				v = tsvNotStarted;
			pmsg->proplist.set(PROP_TAG(PT_LONG, propids[l_status]), &v);
			if (v == tsvComplete)
				pmsg->proplist.set(PROP_TAG(PT_BOOLEAN, propids[l_completeflag]), &byte_value_one);
		}
	}

	line = comp.get_line("PERCENT-COMPLETE");
	if (line != nullptr) {
		auto val = line->get_first_subvalue();
		if (val != nullptr) {
			double d = strtod(val, nullptr) / 100.0;
			pmsg->proplist.set(PROP_TAG(PT_DOUBLE, propids[l_pct]), &d);
		}
	}

	line = comp.get_line("DTSTART");
	if (line != nullptr) {
		auto tzid = line->get_first_paramval("TZID");
		const ical_component *tzc = tzid != nullptr ? oxcical_find_vtimezone(pical, tzid) : nullptr;
		ical_time itime{};
		time_t utctime;
		if (oxcical_parse_dtvalue(tzc, *line, &itime, &utctime,
		    errstr) == ecSuccess) {
			auto ntt = rop_util_unix_to_nttime(utctime);
			pmsg->proplist.set(PROP_TAG(PT_SYSTIME, propids[l_start]), &ntt);
		}
	}

	line = comp.get_line("DUE");
	if (line != nullptr) {
		auto tzid = line->get_first_paramval("TZID");
		const ical_component *tzc = tzid != nullptr ? oxcical_find_vtimezone(pical, tzid) : nullptr;
		ical_time itime{};
		time_t utctime;
		if (oxcical_parse_dtvalue(tzc, *line, &itime, &utctime,
		    errstr) == ecSuccess) {
			auto ntt = rop_util_unix_to_nttime(utctime);
			pmsg->proplist.set(PROP_TAG(PT_SYSTIME, propids[l_due]), &ntt);
		}
	}

	line = comp.get_line("COMPLETED");
	if (line != nullptr) {
		auto tzid = line->get_first_paramval("TZID");
		const ical_component *tzc = tzid != nullptr ? oxcical_find_vtimezone(pical, tzid) : nullptr;
		ical_time itime{};
		time_t utctime;
		if (oxcical_parse_dtvalue(tzc, *line, &itime, &utctime,
		    errstr) == ecSuccess) {
			auto ntt = rop_util_unix_to_nttime(utctime);
			pmsg->proplist.set(PROP_TAG(PT_SYSTIME, propids[l_completed]), &ntt);
			pmsg->proplist.set(PROP_TAG(PT_BOOLEAN, propids[l_completeflag]), &byte_value_one);
		}
	}

	ical_time itime{};
	oxcical_parse_uid(comp, itime, alloc, phash, &last_propid, pmsg);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2946: ENOMEM");
	return ecServerOOM;
}

static ec_error_t oxcical_import_journal(const ical &pical,
    const ical_component &comp, EXT_BUFFER_ALLOC alloc,
    MESSAGE_CONTENT *pmsg, std::string &errstr) try
{
	namemap phash;
	uint16_t last_propid = 0x8000;
	auto err = oxcical_parse_categories(comp, phash, &last_propid, pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_class(comp, pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_body(comp, "", pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_html(comp, pmsg);
	if (err != ecSuccess)
		return err;
	err = oxcical_parse_dtstamp(comp, "", phash, &last_propid, pmsg);
	if (err != ecSuccess)
		return err;
	if (!oxcical_parse_summary(comp, pmsg, alloc, nullptr, nullptr)) {
		errstr = "E-2722: oxcical_parse_summary returned an unspecified error";
		return ecInvalidParam;
	}
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2945: ENOMEM");
	return ecServerOOM;
}

/**
 * Build a by-UID lookup map for @pical.
 *
 * Any subsequent change to pical->component_list invalidates all entries of
 * @ul. (The caller should ensure that the uidxevent_list_t object does not
 * outlive a const ICAL *pointer.)
 */
static bool oxcical_classify_calendar(const ical &pical, uidxevent_list_t &ul) try
{
	for (const auto &comp : pical.component_list) {
		auto pcomponent = &comp;
		if (strcasecmp(pcomponent->m_name.c_str(), "VEVENT") != 0 &&
		    strcasecmp(pcomponent->m_name.c_str(), "VTODO") != 0 &&
                    strcasecmp(pcomponent->m_name.c_str(), "VJOURNAL") != 0)
			continue;
		auto piline = pcomponent->get_line("UID");
		auto puid = piline != nullptr ? piline->get_first_subvalue() : nullptr;
		if (puid != nullptr)
			ul[puid].emplace_back(pcomponent);
	}
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

/**
 * Validated on Exchange: the PARTSTAT of a response that came by mail is
 * the one of the ATTENDEE named like @responder, the From address. Other
 * ATTENDEEs, Sender and SENT-BY do not count, and without a match the
 * response is tentative. Without @responder, the first ATTENDEE answers.
 */
static const char *oxcical_get_partstat(const uidxevent_list_t &uid_list,
    const char *responder)
{
	if (uid_list.size() == 0)
		return nullptr;
	for (const auto &event : uid_list.cbegin()->second) {
		if (responder == nullptr) {
			auto piline = event->get_line("ATTENDEE");
			if (piline != nullptr)
				return piline->get_first_paramval("PARTSTAT");
			continue;
		}
		for (const auto &line : event->line_list) {
			if (strcasecmp(line.m_name.c_str(), "ATTENDEE") != 0)
				continue;
			auto addr = line.get_first_subvalue();
			if (addr != nullptr &&
			    strncasecmp(addr, "MAILTO:", 7) == 0 &&
			    strcasecmp(addr + 7, responder) == 0)
				return line.get_first_paramval("PARTSTAT");
		}
	}
	return nullptr;
}

/**
 * Validated on Exchange: ACCEPTED and DECLINED make a positive or negative
 * response, any other PARTSTAT or none a tentative one, for REPLY and
 * COUNTER alike.
 */
static const char *partstat_to_resp_class(const char *partstat)
{
	if (partstat != nullptr && strcasecmp(partstat, "ACCEPTED") == 0)
		return "IPM.Schedule.Meeting.Resp.Pos";
	if (partstat != nullptr && strcasecmp(partstat, "DECLINED") == 0)
		return "IPM.Schedule.Meeting.Resp.Neg";
	return "IPM.Schedule.Meeting.Resp.Tent";
}

static constexpr std::pair<enum calendar_scale, const char *> cal_scale_names[] = {
	/* keep ordered by CAL value */
	{CAL_GREGORIAN, "Gregorian"},
	{CAL_GREGORIAN_US, "Gregorian_us"},
	{CAL_JAPAN, "Japan"},
	{CAL_TAIWAN, "Taiwan"},
	{CAL_KOREA, "Korea"},
	{CAL_HIJRI, "Hijri"},
	{CAL_THAI, "Thai"},
	{CAL_HEBREW, "Hebrew"},
	{CAL_GREGORIAN_ME_FRENCH, "GregorianMeFrench"},
	{CAL_GREGORIAN_ARABIC, "GregorianArabic"},
	{CAL_GREGORIAN_XLIT_ENGLISH, "GregorianXlitEnglish"},
	{CAL_GREGORIAN_XLIT_FRENCH, "GregorianXlitFrench"},
	{CAL_LUNAR_JAPANESE, "JapanLunar"},
	{CAL_CHINESE_LUNAR, "ChineseLunar"},
	{CAL_SAKA, "Saka"},
	{CAL_LUNAR_ETO_CHN, "LunarEtoChn"},
	{CAL_LUNAR_ETO_KOR, "LunarEtoKor"},
	{CAL_LUNAR_ETO_ROKUYOU, "LunarRokuyou"},
	{CAL_LUNAR_KOREAN, "KoreaLunar"},
	{CAL_UMALQURA, "Umalqura"},
};

static uint32_t oxcical_get_calendartype(const ical_line *piline)
{
	const char *pvalue;

	if (piline == nullptr)
		return CAL_DEFAULT;
	pvalue = piline->get_first_subvalue();
	if (pvalue == nullptr)
		return CAL_DEFAULT;
	auto it = std::find_if(std::cbegin(cal_scale_names), std::cend(cal_scale_names),
	          [&](decltype(*cal_scale_names) &p) { return strcasecmp(pvalue, p.second) == 0; });
	return it != std::cend(cal_scale_names) ? it->first : CAL_DEFAULT;
}

/*
 * First timed property with neither TZID nor Z, i.e. floating time (RFC 5545
 * §3.3.5 form #1). VALUE=DATE is not reported; a date has no zone to name.
 */
static const ical_line *oxcical_first_floating_dt(const ical_component &comp)
{
	static constexpr const char *timed[] = {"DTSTART", "DTEND", "RECURRENCE-ID"};
	for (auto name : timed) {
		auto line = comp.get_line(name);
		if (line == nullptr)
			continue;
		auto vtype = line->get_first_paramval("VALUE");
		if (vtype != nullptr && strcasecmp(vtype, "DATE-TIME") != 0)
			continue;
		if (line->get_first_paramval("TZID") != nullptr)
			continue;
		/* Read in the zone of DTSTART, see oxcical_import_internal */
		auto dts = comp.get_line("DTSTART");
		if (strcmp(name, "DTEND") == 0 && dts != nullptr &&
		    dts->get_first_paramval("TZID") != nullptr)
			continue;
		auto value = line->get_first_subvalue();
		if (value == nullptr || *value == '\0')
			continue;
		auto len = strlen(value);
		if (value[len-1] != 'Z' && value[len-1] != 'z')
			return line;
	}
	return nullptr;
}

/* The reading is not recoverable afterwards, so say so as it happens */
static void oxcical_note_floating_times(const uidxevent_list_t &uid_list,
    const char *log_id)
{
	for (const auto &[uid, events] : uid_list)
		for (const auto *comp : events) {
			auto line = oxcical_first_floating_dt(*comp);
			if (line == nullptr)
				continue;
			mlog(LV_WARN, "W-2746: %s: %s \"%s\" (UID \"%s\") names no time "
				"zone; it is read as UTC, which shifts the appointment by "
				"the author's offset", log_id, line->m_name.c_str(),
				line->get_first_subvalue(), uid.c_str());
			break;
		}
}

/**
 * Read a bunch of VCALENDAR/VEVENT items from @pical and put each of them as
 * messages into @finalvec.
 */
ec_error_t oxcical_converter::ical_to_mapi_multi(const ical &pical,
    std::vector<message_ptr> &finalvec, std::string &errstr) try
{
	bool b_proposal;
	const char *pvalue = nullptr;

	b_proposal = false;
	auto piline = pical.get_line("X-MICROSOFT-CALSCALE");
	uint16_t calendartype = oxcical_get_calendartype(piline);
	auto mclass = "IPM.Appointment";
	std::vector<message_ptr> msgvec;
	uidxevent_list_t uid_list;
	if (!oxcical_classify_calendar(pical, uid_list) ||
	    uid_list.size() == 0) {
		errstr = "E-2412: iCal data contained no VEVENTs with UIDs";
		return ecInvalidParam;
	}
	oxcical_note_floating_times(uid_list, log_id);
	auto first_comp = uid_list.begin()->second.front();
	if (strcasecmp(first_comp->m_name.c_str(), "VTODO") == 0) {
		message_ptr msg(message_content_init());
		if (msg == nullptr)
			return ecMAPIOOM;
		msgvec.emplace_back(std::move(msg));
		auto pmsg = msgvec.back().get();
		if (pmsg->proplist.set(PR_MESSAGE_CLASS, "IPM.Task") != ecSuccess)
			return ecError;
		auto err = oxcical_import_todo(pical, *first_comp, alloc,
		           get_propids, pmsg, errstr);
		if (err != ecSuccess)
			return err;
		finalvec.insert(finalvec.end(), std::make_move_iterator(msgvec.begin()), std::make_move_iterator(msgvec.end()));
		return ecSuccess;
	} else if (strcasecmp(first_comp->m_name.c_str(), "VJOURNAL") == 0) {
		message_ptr msg(message_content_init());
		if (msg == nullptr)
			return ecMAPIOOM;
		msgvec.emplace_back(std::move(msg));
		auto pmsg = msgvec.back().get();
		if (pmsg->proplist.set(PR_MESSAGE_CLASS, "IPM.Activity") != ecSuccess)
			return ecError;
		auto err = oxcical_import_journal(pical, *first_comp, alloc,
		           pmsg, errstr);
		if (err != ecSuccess)
			return err;
		finalvec.insert(finalvec.end(), std::make_move_iterator(msgvec.begin()), std::make_move_iterator(msgvec.end()));
		return ecSuccess;
	}
	piline = pical.get_line("METHOD");
	if (piline == nullptr) {
		/* Behaves like METHOD:PUBLISH */
		auto err = oxcical_import_events(calendartype, pical, uid_list,
		           alloc, get_propids, username_to_entryid, msgvec, errstr);
		if (err != ecSuccess)
			return err;
		finalvec.insert(finalvec.end(), std::make_move_iterator(msgvec.begin()), std::make_move_iterator(msgvec.end()));
		return ecSuccess;
	}

	pvalue = piline->get_first_subvalue();
	if (pvalue != nullptr) {
		/* RFC 5546 territory */
		if (strcasecmp(pvalue, "PUBLISH") == 0) {
			if (uid_list.size() > 1) {
				auto err = oxcical_import_events(calendartype,
				           pical, uid_list, alloc, get_propids,
				           username_to_entryid, msgvec, errstr);
				if (err != ecSuccess)
					return err;
				finalvec.insert(finalvec.end(), std::make_move_iterator(msgvec.begin()), std::make_move_iterator(msgvec.end()));
				return ecSuccess;
			}
			mclass = "IPM.Appointment";
		} else if (strcasecmp(pvalue, "REQUEST") == 0) {
			if (uid_list.size() == 0) {
				errstr = "No event UIDs in ical object";
				return ecNotFound;
			} else if (uid_list.size() > 1) {
				errstr = "iCal/iTIP REQUEST file with multiple UIDs not supported by gromox-oxcical";
				return ecInvalidParam;
			}
			mclass = "IPM.Schedule.Meeting.Request";
		} else if (strcasecmp(pvalue, "REPLY") == 0) {
			if (uid_list.size() == 0) {
				errstr = "No event UIDs in ical object";
				return ecNotFound;
			} else if (uid_list.size() > 1) {
				errstr = "iCal/iTIP REPLY file with multiple UIDs not supported by gromox-oxcical";
				return ecInvalidParam;
			}
			mclass = partstat_to_resp_class(
			         oxcical_get_partstat(uid_list, responder));
		} else if (strcasecmp(pvalue, "COUNTER") == 0) {
			if (uid_list.size() == 0) {
				errstr = "No event UIDs in ical object";
				return ecNotFound;
			} else if (uid_list.size() > 1) {
				errstr = "iCal/iTIP COUNTER file with multiple UIDs not supported by gromox-oxcical";
				return ecInvalidParam;
			}
			mclass = partstat_to_resp_class(
			         oxcical_get_partstat(uid_list, responder));
			b_proposal = true;
		} else if (strcasecmp(pvalue, "CANCEL") == 0) {
			mclass = "IPM.Schedule.Meeting.Canceled";
		}
	}

	message_ptr msg(message_content_init());
	if (msg == nullptr)
		return ecMAPIOOM;
	msgvec.emplace_back(std::move(msg));
	auto pmsg = msgvec.back().get();
	auto err = pmsg->proplist.set(PR_MESSAGE_CLASS, mclass);
	if (err != ecSuccess)
		return err;
	err = oxcical_import_internal(pvalue, b_proposal, calendartype, pical,
	      uid_list.begin()->second, alloc, get_propids, username_to_entryid,
	      pmsg, nullptr, nullptr, nullptr, nullptr, nullptr, errstr);
	if (err != ecSuccess)
		return err;
	finalvec.insert(finalvec.end(), std::make_move_iterator(msgvec.begin()), std::make_move_iterator(msgvec.end()));
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2947: ENOMEM");
	return ecMAPIOOM;
}

/**
 * Reads one VCALENDAR/VEVENT item from @pical and turns it into a
 * message_content object (IPM.Appointment or otherwise).
 *
 * If @pical, contrary to expectations, has more than one VCALENDAR/VEVENT
 * item, the message_content object will be a blank IPM.Note with embedded
 * message attachments (IPM.Appointment).
 */
message_ptr oxcical_converter::ical_to_mapi_single(const ical &pical)
{
	std::vector<message_ptr> vec;
	std::string errstr;
	auto err = ical_to_mapi_multi(pical, vec, errstr);
	if (err != ecSuccess) {
		mlog(LV_ERR, "%s", errstr.c_str());
		return nullptr;
	}
	if (vec.size() == 0)
		return nullptr;
	if (vec.size() == 1)
		return std::move(vec.front());
	message_ptr cmsg(message_content_init());
	if (cmsg == nullptr)
		return nullptr;
	auto atlist = attachment_list_init();
	if (atlist == nullptr)
		return nullptr;
	cmsg->set_attachments_internal(atlist);
	for (auto &&emb : vec) {
		auto at = attachment_content_init();
		if (at == nullptr)
			return nullptr;
		if (!atlist->append_internal(at)) {
			attachment_content_free(at);
			return nullptr;
		}
		at->set_embedded_internal(emb.release());
	}
	return cmsg;
}

static int sprintf_dt(char *b, size_t z, const ical_time &t)
{
	return snprintf(b, z, fmt_date, t.year, t.month, t.day);
}

static int sprintf_dtlcl(char *b, size_t z, const ical_time &t)
{
	return snprintf(b, z, fmt_datetimelcl, t.year, t.month, t.day, t.hour,
	       t.minute, t.second);
}

static int sprintf_dtutc(char *b, size_t z, const ical_time &t)
{
	return snprintf(b, z, fmt_datetimeutc, t.year, t.month, t.day, t.hour,
	       t.minute, t.second);
}

static ical_component *oxcical_export_timezone1(ical &pical,
    int year, const char *tzid, TZSTRUCT *ptzstruct) try
{
	int day;
	int order;
	char tmp_buff[1024];

	auto pcomponent = &pical.append_comp("VTIMEZONE");
	pcomponent->append_line("TZID", tzid);
	/* STANDARD component */
	auto pcomponent1 = &pcomponent->append_comp("STANDARD");
	order = ptzstruct->standarddate.day;
	if (order == 5)
		order = -1;
	if (0 == ptzstruct->daylightdate.month) {
		strcpy(tmp_buff, "16010101T000000");
	} else if (ptzstruct->standarddate.year == 0) {
		day = ical_get_dayofmonth(year,
			ptzstruct->standarddate.month, order,
			ptzstruct->standarddate.dayofweek);
		snprintf(tmp_buff, std::size(tmp_buff), fmt_datetimelcl,
			year, (int)ptzstruct->standarddate.month,
			day, (int)ptzstruct->standarddate.hour,
			(int)ptzstruct->standarddate.minute,
			(int)ptzstruct->standarddate.second);
	} else if (1 == ptzstruct->standarddate.year) {
		snprintf(tmp_buff, std::size(tmp_buff), fmt_datetimelcl,
			year, (int)ptzstruct->standarddate.month,
			(int)ptzstruct->standarddate.day,
			(int)ptzstruct->standarddate.hour,
			(int)ptzstruct->standarddate.minute,
			(int)ptzstruct->standarddate.second);
	} else {
		return nullptr;
	}
	pcomponent1->append_line("DTSTART", tmp_buff);
	if (0 != ptzstruct->daylightdate.month) {
		if (0 == ptzstruct->standarddate.year) {
			auto piline = &pcomponent1->append_line("RRULE");
			piline->append_value("FREQ", "YEARLY");
			auto dow = weekday_to_str(ptzstruct->standarddate.dayofweek);
			if (dow == nullptr)
				return nullptr;
			snprintf(tmp_buff, std::size(tmp_buff), "%d%s", order, dow);
			piline->append_value("BYDAY", tmp_buff);
			piline->append_value("BYMONTH", std::to_string(ptzstruct->standarddate.month));
		} else if (1 == ptzstruct->standarddate.year) {
			auto piline = &pcomponent1->append_line("RRULE");
			piline->append_value("FREQ", "YEARLY");
			piline->append_value("BYMONTHDAY", std::to_string(ptzstruct->standarddate.day));
			piline->append_value("BYMONTH", std::to_string(ptzstruct->standarddate.month));
		}
	}
	int utc_offset = -(ptzstruct->bias + ptzstruct->daylightbias);
	tmp_buff[0] = utc_offset >= 0 ? '+' : '-';
	utc_offset = abs(utc_offset);
	sprintf(tmp_buff + 1, "%02d%02d", utc_offset/60, utc_offset%60);
	pcomponent1->append_line("TZOFFSETFROM", tmp_buff);
	utc_offset = -(ptzstruct->bias + ptzstruct->standardbias);
	tmp_buff[0] = utc_offset >= 0 ? '+' : '-';
	utc_offset = abs(utc_offset);
	sprintf(tmp_buff + 1, "%02d%02d", utc_offset/60, utc_offset%60);
	pcomponent1->append_line("TZOFFSETTO", tmp_buff);
	if (ptzstruct->daylightdate.month == 0)
		return pcomponent;
	/* DAYLIGHT component */
	pcomponent1 = &pcomponent->append_comp("DAYLIGHT");
	order = ptzstruct->daylightdate.day;
	if (order == 5)
		order = -1;
	if (0 == ptzstruct->daylightdate.year) {
		day = ical_get_dayofmonth(year,
			ptzstruct->daylightdate.month, order,
			ptzstruct->daylightdate.dayofweek);
		snprintf(tmp_buff, std::size(tmp_buff), fmt_datetimelcl,
			year, (int)ptzstruct->daylightdate.month,
			day, (int)ptzstruct->daylightdate.hour,
			(int)ptzstruct->daylightdate.minute,
			(int)ptzstruct->daylightdate.second);
	} else if (1 == ptzstruct->daylightdate.year) {
		snprintf(tmp_buff, std::size(tmp_buff), fmt_datetimelcl,
			year, (int)ptzstruct->daylightdate.month,
			(int)ptzstruct->daylightdate.day,
			(int)ptzstruct->daylightdate.hour,
			(int)ptzstruct->daylightdate.minute,
			(int)ptzstruct->daylightdate.second);
	} else {
		return nullptr;
	}
	pcomponent1->append_line("DTSTART", tmp_buff);
	if (0 == ptzstruct->daylightdate.year) {
		auto piline = &pcomponent1->append_line("RRULE");
		piline->append_value("FREQ", "YEARLY");
		auto dow = weekday_to_str(ptzstruct->daylightdate.dayofweek);
		if (dow == nullptr)
			return nullptr;
		snprintf(tmp_buff, std::size(tmp_buff), "%d%s", order, dow);
		piline->append_value("BYDAY", tmp_buff);
		piline->append_value("BYMONTH", std::to_string(ptzstruct->daylightdate.month));
	} else if (1 == ptzstruct->daylightdate.year) {
		auto piline = &pcomponent1->append_line("RRULE");
		piline->append_value("FREQ", "YEARLY");
		piline->append_value("BYMONTHDAY", std::to_string(ptzstruct->daylightdate.day));
		piline->append_value("BYMONTH", std::to_string(ptzstruct->daylightdate.month));
	}
	utc_offset = -(ptzstruct->bias + ptzstruct->standardbias);
	tmp_buff[0] = utc_offset >= 0 ? '+' : '-';
	utc_offset = abs(utc_offset);
	sprintf(tmp_buff + 1, "%02d%02d", utc_offset/60, utc_offset%60);
	pcomponent1->append_line("TZOFFSETFROM", tmp_buff);
	utc_offset = -(ptzstruct->bias + ptzstruct->daylightbias);
	tmp_buff[0] = utc_offset >= 0 ? '+' : '-';
	utc_offset = abs(utc_offset);
	sprintf(tmp_buff + 1, "%02d%02d", utc_offset/60, utc_offset%60);
	pcomponent1->append_line("TZOFFSETTO", tmp_buff);
	return pcomponent;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return nullptr;
}

static ical_component *oxcical_export_timezone(ical &pical,
    int year, const char *tzid, TZSTRUCT *ptzstruct)
{
	auto ncomp = pical.component_list.size();
	auto comp = oxcical_export_timezone1(pical, year, tzid, ptzstruct);
	if (comp == nullptr)
		while (pical.component_list.size() > ncomp)
			pical.component_list.pop_back();
	return comp;
}

static bool is_meeting_response(const char *s)
{
	return class_match_prefix(s, "IPM.Schedule.Meeting.Resp.Pos") == 0 ||
	       class_match_prefix(s, "IPM.Schedule.Meeting.Resp.Neg") == 0 ||
	       class_match_prefix(s, "IPM.Schedule.Meeting.Resp.Tent") == 0;
}

static constexpr addr_tags tags_sent_repr = {
	PR_SENT_REPRESENTING_NAME, PR_SENT_REPRESENTING_ADDRTYPE,
	PR_SENT_REPRESENTING_EMAIL_ADDRESS,
	PR_SENT_REPRESENTING_SMTP_ADDRESS, PR_SENT_REPRESENTING_ENTRYID,
};

static bool oxcical_export_recipient_table(ical_component &pevent_component,
    const char *org_name, cvt_id2user id2user, EXT_BUFFER_ALLOC alloc,
    const char *partstat, bool meeting, const MESSAGE_CONTENT *pmsg) try
{
	char tmp_value[334];

	if (pmsg->children.prcpts == nullptr)
		return true;
	auto str = pmsg->proplist.get<const char>(PR_MESSAGE_CLASS);
	if (str == nullptr)
		str = pmsg->proplist.get<char>(PR_MESSAGE_CLASS_A);
	if (str == nullptr)
		str = "IPM.Note";
	/* a published appointment only lists attendees for meetings */
	bool appt = class_match_prefix(str, "IPM.Appointment") == 0;
	if (appt && !meeting)
		return true;
	if (is_meeting_response(str)) {
		std::string addr;
		if (!oxcmail_get_smtp_address(pmsg->proplist, &tags_sent_repr,
		    org_name, id2user, addr))
			return true;
		str = addr.c_str();
		auto piline = &pevent_component.append_line("ATTENDEE");
		piline->append_param("PARTSTAT", partstat);
		/*
		 * Somebody other than the attendee submitted the answer, i.e. a
		 * delegate acting for the mailbox (RFC 5545 §3.2.18).
		 */
		auto sentby = pmsg->proplist.get<const char>(PR_SENDER_SMTP_ADDRESS);
		if (sentby != nullptr && strcasecmp(sentby, str) != 0) {
			snprintf(tmp_value, sizeof(tmp_value), "MAILTO:%s", sentby);
			piline->append_param("SENT-BY", tmp_value);
		}
		auto name = pmsg->proplist.get<const char>(
		            PR_SENT_REPRESENTING_NAME);
		if (name != nullptr && *name != '\0' &&
		    strcasecmp(name, str) != 0)
			piline->append_param("CN", name);
		snprintf(tmp_value, sizeof(tmp_value), "MAILTO:%s", str);
		piline->append_value(nullptr, tmp_value);
		return true;
	}
	auto flag = pmsg->proplist.get<const uint8_t>(PR_RESPONSE_REQUESTED);
	auto b_rsvp = flag != nullptr && *flag != 0;
	for (auto &rcpt : *pmsg->children.prcpts) {
		auto rcptflags = rcpt.get<const uint32_t>(PR_RECIPIENT_FLAGS);
		if (rcptflags == nullptr)
			continue;
		if (*rcptflags & (recipExceptionalDeleted | recipOrganizer))
			continue;
		auto rcpttype = rcpt.get<const uint32_t>(PR_RECIPIENT_TYPE);
		if (rcpttype != nullptr && *rcpttype == MAPI_ORIG)
			continue;
		auto piline = &pevent_component.append_line("ATTENDEE");
		const char *role =
			rcpttype == nullptr ? "REQ-PARTICIPANT" :
			*rcpttype == MAPI_CC ? "OPT-PARTICIPANT" :
			*rcpttype == MAPI_BCC ? "NON-PARTICIPANT" :
			"REQ-PARTICIPANT";
		piline->append_param("ROLE", role);
		if (partstat != nullptr) {
			piline->append_param("PARTSTAT", partstat);
		} else if (appt) {
			auto ts = rcpt.get<const uint32_t>(PR_RECIPIENT_TRACKSTATUS);
			piline->append_param("PARTSTAT", resp_to_partstat(ts != nullptr ? *ts : respNone));
		}
		if (b_rsvp)
			piline->append_param("RSVP", "TRUE");
		auto name = rcpt.get<const char>(PR_DISPLAY_NAME);
		if (name != nullptr)
			piline->append_param("CN", name);
		std::string username;
		if (oxcmail_get_smtp_address(rcpt, nullptr /* tags_self */, org_name,
		    id2user, username)) {
			snprintf(tmp_value, std::size(tmp_value), "MAILTO:%s", username.c_str());
			piline->append_value(nullptr, tmp_value);
		}
	}
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static bool oxcical_export_rrule(const ical_component *ptz_component,
    ical_component &pcomponent, const APPOINTMENT_RECUR_PAT *apr) try
{
	ical_time itime;
	const char *str_tag;

	str_tag = nullptr;
	switch (apr->recur_pat.calendartype) {
	case CAL_DEFAULT:
		switch (apr->recur_pat.patterntype) {
		case rptHjMonth:
		case rptHjMonthNth:
			str_tag = "X-MICROSOFT-RRULE";
			break;
		default:
			str_tag = "RRULE";
			break;
		}
		break;
	case CAL_GREGORIAN:
	case CAL_GREGORIAN_US:
	case CAL_JAPAN:
	case CAL_TAIWAN:
	case CAL_KOREA:
	case CAL_THAI:
	case CAL_GREGORIAN_ME_FRENCH:
	case CAL_GREGORIAN_ARABIC:
	case CAL_GREGORIAN_XLIT_ENGLISH:
	case CAL_GREGORIAN_XLIT_FRENCH:
		str_tag = "RRULE";
		break;
	case CAL_HIJRI:
	case CAL_HEBREW:
	case CAL_LUNAR_JAPANESE:
	case CAL_CHINESE_LUNAR:
	case CAL_SAKA:
	case CAL_LUNAR_ETO_CHN:
	case CAL_LUNAR_ETO_KOR:
	case CAL_LUNAR_ETO_ROKUYOU:
	case CAL_LUNAR_KOREAN:
	case CAL_UMALQURA:
		str_tag = "X-MICROSOFT-RRULE";
		break;
	}
	if (str_tag == nullptr)
		return false;
	auto piline = &pcomponent.append_line(str_tag);
	switch (apr->recur_pat.patterntype) {
	case rptMinute:
		piline->append_value("FREQ", "DAILY");
		piline->append_value("INTERVAL", std::to_string(apr->recur_pat.period / 1440));
		break;
	case rptWeek: {
		piline->append_value("FREQ", "WEEKLY");
		piline->append_value("INTERVAL", std::to_string(apr->recur_pat.period));
		auto &pivalue = piline->append_value("BYDAY");
		for (unsigned int wd = 0; wd < 7; ++wd)
			if (apr->recur_pat.pts.weekrecur & (1 << wd))
				pivalue.append_subval(weekday_to_str(wd));
		break;
	}
	case rptMonth:
	case rptHjMonth: {
		auto monthly = apr->recur_pat.period % 12 != 0;
		piline->append_value("FREQ", monthly ? "MONTHLY" : "YEARLY");
		if (monthly) {
			piline->append_value("INTERVAL", std::to_string(apr->recur_pat.period));
			if (apr->recur_pat.pts.dayofmonth == 31)
				piline->append_value("BYMONTHDAY", "-1");
			else
				piline->append_value("BYMONTHDAY", std::to_string(apr->recur_pat.pts.dayofmonth));
		} else {
			piline->append_value("INTERVAL", std::to_string(apr->recur_pat.period / 12));
			if (apr->recur_pat.pts.dayofmonth == 31)
				piline->append_value("BYMONTHDAY", "-1");
			else
				piline->append_value("BYMONTHDAY", std::to_string(apr->recur_pat.pts.dayofmonth));
			ical_get_itime_from_yearday(1601, apr->recur_pat.firstdatetime / 1440 + 1, &itime);
			piline->append_value("BYMONTH", std::to_string(itime.month));
		}
		break;
	}
	case rptMonthNth:
	case rptHjMonthNth: {
		auto monthly = apr->recur_pat.period % 12 != 0;
		piline->append_value("FREQ", monthly ? "MONTHLY" : "YEARLY");
		if (monthly) {
			piline->append_value("INTERVAL", std::to_string(apr->recur_pat.period));
			auto &pivalue = piline->append_value("BYDAY");
			for (unsigned int wd = 0; wd < 7; ++wd)
				if (apr->recur_pat.pts.monthnth.weekrecur & (1 << wd))
					pivalue.append_subval(weekday_to_str(wd));
			if (apr->recur_pat.pts.monthnth.recurnum == 5)
				piline->append_value("BYSETPOS", "-1");
			else
				piline->append_value("BYSETPOS", std::to_string(apr->recur_pat.pts.monthnth.recurnum));
		} else {
			piline->append_value("INTERVAL", std::to_string(apr->recur_pat.period / 12));
			auto &pivalue = piline->append_value("BYDAY");
			for (unsigned int wd = 0; wd < 7; ++wd)
				if (apr->recur_pat.pts.monthnth.weekrecur & (1 << wd))
					pivalue.append_subval(weekday_to_str(wd));
			if (apr->recur_pat.pts.monthnth.recurnum == 5)
				piline->append_value("BYSETPOS", "-1");
			else
				piline->append_value("BYSETPOS", std::to_string(apr->recur_pat.pts.monthnth.recurnum));
			ical_get_itime_from_yearday(1601, apr->recur_pat.firstdatetime / 1440 + 1, &itime);
			piline->append_value("BYMONTH", std::to_string(itime.month));
		}
		break;
	}
	default:
		return false;
	}
	if (apr->recur_pat.endtype == IDC_RCEV_PAT_ERB_AFTERNOCCUR) {
		piline->append_value("COUNT", std::to_string(apr->recur_pat.occurrencecount));
	} else if (apr->recur_pat.endtype == IDC_RCEV_PAT_ERB_END) {
		auto unix_time = rop_util_rtime_to_unix(apr->recur_pat.enddate + apr->starttimeoffset);
		ical_utc_to_datetime(nullptr, unix_time, &itime);
		if (!ical_itime_to_utc(ptz_component, itime, &unix_time))
			return false;
		ical_utc_to_datetime(nullptr, unix_time, &itime);
		char tmp_buff[1024];
		sprintf_dtutc(tmp_buff, std::size(tmp_buff), itime);
		piline->append_value("UNTIL", tmp_buff);
	}
	if (apr->recur_pat.patterntype == rptWeek) {
		auto wd = weekday_to_str(apr->recur_pat.firstdow);
		if (wd == nullptr)
			return false;
		piline->append_value("WKST", wd);
	}
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

/*
 * Every exception is exported as a VEVENT with RECURRENCE-ID, no matter
 * whether it changes more than the time (overrideflags == 0, Outlook moves).
 * Its date must not show up in EXDATE/RDATE as well. The dates are compared
 * by day, as the time part differs between producers.
 */
static bool oxcical_is_exception(const APPOINTMENT_RECUR_PAT &apr, uint32_t date, bool orig)
{
	return std::any_of(apr.pexceptioninfo.cbegin(), apr.pexceptioninfo.cend(),
	       [&](const EXCEPTIONINFO &j) {
	       	return (orig ? j.originalstartdate : j.startdatetime) / 1440 == date / 1440;
	       });
}

static bool oxcical_emit_exdates(const APPOINTMENT_RECUR_PAT &apr)
{
	return std::any_of(apr.recur_pat.pdeletedinstancedates.cbegin(),
	       apr.recur_pat.pdeletedinstancedates.cend(),
	       [&](uint32_t di) { return !oxcical_is_exception(apr, di, true); });
}

static bool oxcical_export_exdate(const char *tzid, bool b_date,
    ical_component &pcomponent, const APPOINTMENT_RECUR_PAT *apr) try
{
	ical_time itime;
	char tmp_buff[1024];
	ical_line *piline;

	if (apr->recur_pat.calendartype != CAL_DEFAULT ||
	    apr->recur_pat.patterntype == rptHjMonth ||
	    apr->recur_pat.patterntype == rptHjMonthNth)
		piline = &pcomponent.append_line("X-MICROSOFT-EXDATE");
	else
		piline = &pcomponent.append_line("EXDATE");
	auto &pivalue = piline->append_value();
	if (b_date)
		piline->append_param("VALUE", "DATE");
	else if (tzid != nullptr)
		piline->append_param("TZID", tzid);
	for (auto di : apr->recur_pat.pdeletedinstancedates) {
		if (oxcical_is_exception(*apr, di, true))
			continue;
		ical_utc_to_datetime(nullptr, rop_util_rtime_to_unix(di + apr->starttimeoffset), &itime);
		if (b_date)
			sprintf_dt(tmp_buff, std::size(tmp_buff), itime);
		else if (tzid == nullptr)
			sprintf_dtutc(tmp_buff, std::size(tmp_buff), itime);
		else
			sprintf_dtlcl(tmp_buff, std::size(tmp_buff), itime);
		pivalue.append_subval(tmp_buff);
	}
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

/*
 * EWS used to store the original day of a moved exception as its modified
 * date. Its EXDATE is not emitted, so neither must the RDATE be.
 */
static bool oxcical_is_modified(const APPOINTMENT_RECUR_PAT &apr, uint32_t date)
{
	return oxcical_is_exception(apr, date, false) ||
	       oxcical_is_exception(apr, date, true);
}

static bool oxcical_emit_rdates(const APPOINTMENT_RECUR_PAT &apr)
{
	return std::any_of(apr.recur_pat.pmodifiedinstancedates.cbegin(),
	       apr.recur_pat.pmodifiedinstancedates.cend(),
	       [&](uint32_t mi) { return !oxcical_is_modified(apr, mi); });
}

static bool oxcical_export_rdate(const char *tzid, bool b_date,
     ical_component &pcomponent, const APPOINTMENT_RECUR_PAT *apr) try
{
	ical_time itime;
	char tmp_buff[1024];

	auto piline = &pcomponent.append_line("RDATE");
	auto &pivalue = piline->append_value();
	if (b_date)
		piline->append_param("VALUE", "DATE");
	else if (tzid != nullptr)
		piline->append_param("TZID", tzid);
	for (auto mi : apr->recur_pat.pmodifiedinstancedates) {
		if (oxcical_is_modified(*apr, mi))
			continue;
		ical_utc_to_datetime(nullptr, rop_util_rtime_to_unix(mi), &itime);
		if (b_date)
			sprintf_dt(tmp_buff, std::size(tmp_buff), itime);
		else if (tzid == nullptr)
			sprintf_dtutc(tmp_buff, std::size(tmp_buff), itime);
		else
			sprintf_dtlcl(tmp_buff, std::size(tmp_buff), itime);
		pivalue.append_subval(tmp_buff);
	}
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static void oxcical_export_organizer(const MESSAGE_CONTENT &msg,
    ical_component &com, const char *org_name, cvt_id2user id2user)
{
	std::string buf;
	if (!oxcmail_get_smtp_address(msg.proplist, &tags_sent_repr, org_name,
	    id2user, buf))
		return;
	auto line = &com.append_line("ORGANIZER", "MAILTO:"s + buf);
	auto str = msg.proplist.get<char>(PR_SENT_REPRESENTING_NAME);
	if (str != nullptr)
		line->append_param("CN", str);
}

/**
 * The organizer of a reply is whoever the reply is addressed to. The
 * representing identity of a response is the responder, so the organizer
 * comes from the recipient table: the row flagged recipOrganizer, else
 * the first To row.
 */
static void oxcical_export_organizer_rcpt(const MESSAGE_CONTENT &msg,
    ical_component &com, const char *org_name, cvt_id2user id2user)
{
	if (msg.children.prcpts == nullptr)
		return;
	auto emit = [&](const TPROPVAL_ARRAY &rcpt) {
		std::string username;
		if (!oxcmail_get_smtp_address(rcpt, nullptr /* tags_self */,
		    org_name, id2user, username))
			return false;
		auto line = &com.append_line("ORGANIZER", "MAILTO:"s + username);
		auto name = rcpt.get<const char>(PR_DISPLAY_NAME);
		if (name != nullptr)
			line->append_param("CN", name);
		return true;
	};
	for (const auto &rcpt : *msg.children.prcpts) {
		auto fl = rcpt.get<const uint32_t>(PR_RECIPIENT_FLAGS);
		if (fl != nullptr && *fl & recipOrganizer && emit(rcpt))
			return;
	}
	for (const auto &rcpt : *msg.children.prcpts) {
		auto rcpttype = rcpt.get<const uint32_t>(PR_RECIPIENT_TYPE);
		if (rcpttype != nullptr && *rcpttype != MAPI_TO)
			continue;
		if (emit(rcpt))
			return;
	}
}

static const char *oxcical_export_uidx(ical_component &com)
{
	char buf[56];
	FLATUID aguid = GUID::random_new();
	GLOBALOBJECTID goid{};

	goid.arrayid = EncodedGlobalId;
	goid.creationtime = rop_util_unix_to_nttime(time(nullptr));
	goid.data.cb = sizeof(aguid);
	goid.data.pb = aguid.ab;
	EXT_PUSH ext_push;
	if (!ext_push.init(buf, std::size(buf), 0) ||
	    ext_push.p_goid(goid) != pack_result::ok)
		return "E-2224";
	auto buf1 = bin2hex(ext_push.m_cdata, ext_push.m_offset);
	HX_strupper(buf1.data());
	com.append_line("UID", std::move(buf1));
	return nullptr;
}

static const char *oxcical_export_uid(const MESSAGE_CONTENT &msg,
    ical_component &com, EXT_BUFFER_ALLOC alloc, GET_PROPIDS get_propids) try
{
	const PROPERTY_NAME propname = {MNID_ID, PSETID_Meeting, PidLidGlobalObjectId};
	const PROPNAME_ARRAY propnames = {1, deconst(&propname)};
	PROPID_ARRAY propids;

	if (!get_propids(&propnames, &propids) || propids.size() != 1)
		return E_2201;
	auto bin = msg.proplist.get<BINARY>(PROP_TAG(PT_BINARY, propids[0]));
	if (bin == nullptr)
		return oxcical_export_uidx(com);

 	GLOBALOBJECTID goid{};
	EXT_PULL ext_pull;
	ext_pull.init(bin->pb, bin->cb, alloc, 0);
	if (ext_pull.g_goid(&goid) != pack_result::ok)
		return oxcical_export_uidx(com);
	auto tp_uid = goid.third_party_uid();
	if (!tp_uid.empty()) {
		com.append_line("UID", std::move(tp_uid));
		return nullptr;
	}

	std::string buf;
	buf.resize(40 + goid.data.cb);
	EXT_PUSH ext_push;
	goid.year  = 0;
	goid.month = 0;
	goid.day   = 0;
	if (!ext_push.init(buf.data(), buf.size(), 0) ||
	    ext_push.p_goid(goid) != pack_result::ok)
		return "E-2223";
	auto buf1 = bin2hex(ext_push.m_cdata, ext_push.m_offset);
	HX_strupper(buf1.data());
	com.append_line("UID", std::move(buf1));
	return nullptr;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2216: ENOMEM");
	return strerror(ENOMEM);
}

static void append_dt(ical_component &com, const char *key,
    const ical_time &itime, bool b_date, const char *tzid)
{
	char txt[64];
	if (b_date)
		sprintf_dt(txt, std::size(txt), itime);
	else if (tzid == nullptr || itime.type == itime_type::utc)
		sprintf_dtutc(txt, std::size(txt), itime);
	else
		sprintf_dtlcl(txt, std::size(txt), itime);
	auto line = &com.append_line(key, txt);
	if (b_date)
		line->append_param("VALUE", "DATE");
	else if (tzid != nullptr)
		line->append_param("TZID", tzid);
}

static const char *oxcical_export_recid(const MESSAGE_CONTENT &msg,
    proptag_t proptag_xrt, bool b_exceptional, bool b_recurrence, bool b_date,
    ical_component &com, const ical_component *ptz_component,
    const char *tzid, EXT_BUFFER_ALLOC alloc, GET_PROPIDS get_propids)
{
	ical_time itime{};
	bool itime_is_set = false;

	auto lnum = msg.proplist.get<uint64_t>(proptag_xrt);
	if (lnum == nullptr) {
		const PROPERTY_NAME namequeries[] = {
			{MNID_ID, PSETID_Meeting, PidLidIsException},
			{MNID_ID, PSETID_Meeting, PidLidStartRecurrenceTime},
			{MNID_ID, PSETID_Meeting, PidLidGlobalObjectId},
		};
		enum {
			l_is_except = 0, l_startrecurtime, l_goid,
		};
		static_assert(l_goid + 1 == std::size(namequeries));
		const PROPNAME_ARRAY propnames = {std::size(namequeries), deconst(namequeries)};
		PROPID_ARRAY propids;

		if (!get_propids(&propnames, &propids) || propids.size() != propnames.size())
			return E_2201;
		auto flag = msg.proplist.get<const uint8_t>(PROP_TAG(PT_BOOLEAN, propids[l_is_except]));
		auto bin = msg.proplist.get<BINARY>(PROP_TAG(PT_BINARY, propids[l_goid]));
		auto num = msg.proplist.get<const uint32_t>(PROP_TAG(PT_LONG, propids[l_startrecurtime]));
		GLOBALOBJECTID goid{};
		/* A series is no instance unless flagged, e.g. an occurrence reply */
		if (b_recurrence && (flag == nullptr || *flag == 0))
			bin = nullptr;
		if (bin != nullptr) {
			EXT_PULL ext_pull;
			ext_pull.init(bin->pb, bin->cb, alloc, 0);
			if (ext_pull.g_goid(&goid) != pack_result::ok ||
			    !(goid.arrayid == EncodedGlobalId) ||
			    goid.month < 1 || goid.month > 12 || goid.day < 1 ||
			    goid.day > ical_get_monthdays(goid.year, goid.month))
				goid.year = 0;
		}
		/* A DATE value has no use for the time */
		if (goid.year >= 1601 && goid.year <= 4500 &&
		    (num != nullptr || b_date)) {
			itime.year  = goid.year;
			itime.month = goid.month;
			itime.day   = goid.day;
			if (num != nullptr && !b_date) {
				itime.hour   = (*num >> 12) & 0x1f;
				itime.minute = (*num >> 6) & 0x3f;
				itime.second = *num & 0x3f;
			}
			itime_is_set = true;
		}
	} else {
		auto xrt = rop_util_nttime_to_unix(*lnum);
		if (!ical_utc_to_datetime(ptz_component, xrt, &itime))
			return "E-2219";
		/*
		 * Handle this case just like DTSTART (regravitate_allday):
		 * Without a timezone, the local midnight of an all-day
		 * occurrence east of UTC is on the previous day in UTC.
		 */
		if (b_date && itime.hour >= 12 &&
		    !ical_utc_to_datetime(ptz_component, xrt + 12 * 3600, &itime))
			return "E-2219";
		itime_is_set = true;
	}
	if (!itime_is_set) {
		if (b_exceptional)
			return "E-2220";
	} else {
		append_dt(com, "RECURRENCE-ID", itime, b_date,
			ptz_component != nullptr ? tzid : nullptr);
	}
	return nullptr;
}

static const char *oxcical_export_task(const MESSAGE_CONTENT &msg,
    ical_component &com, const ical_component *tzcom,
    const char *tzid, GET_PROPIDS get_propids)
{
	const PROPERTY_NAME namequeries[] = {
		{MNID_ID, PSETID_Task, PidLidTaskStatus},
		{MNID_ID, PSETID_Task, PidLidPercentComplete},
		{MNID_ID, PSETID_Task, PidLidTaskDueDate},
		{MNID_ID, PSETID_Task, PidLidTaskDateCompleted},
	};
	enum {
		l_taskstatus = 0, l_pctcomplete, l_duedate, l_datecompl,
	};
	static_assert(l_datecompl + 1 == std::size(namequeries));
	const PROPNAME_ARRAY propnames = {std::size(namequeries), deconst(namequeries)};
	PROPID_ARRAY propids;

	if (!get_propids(&propnames, &propids) || propids.size() != propnames.size())
		return E_2201;
	auto num = msg.proplist.get<uint32_t>(PROP_TAG(PT_LONG, propids[l_taskstatus]));
	if (num != nullptr)
		com.append_line("STATUS",
			*num == tsvNotStarted ? "NEEDS-ACTION" :
			*num == tsvComplete ? "COMPLETED" : "IN-PROGRESS");

	auto dbl = msg.proplist.get<const double>(PROP_TAG(PT_DOUBLE, propids[l_pctcomplete]));
	if (dbl != nullptr) {
		auto v = std::clamp(static_cast<unsigned int>(100 * *dbl), 0U, 100U);
		com.append_line("PERCENT-COMPLETE", std::to_string(v));
	}

	auto lnum = msg.proplist.get<const uint64_t>(PROP_TAG(PT_SYSTIME, propids[l_duedate]));
	if (lnum != nullptr) {
		ical_time itime;
		if (!ical_utc_to_datetime(tzcom, rop_util_nttime_to_unix(*lnum), &itime))
			return "E-2221";
		append_dt(com, "DUE", itime, false, tzid);
	}

	lnum = msg.proplist.get<const uint64_t>(PROP_TAG(PT_SYSTIME, propids[l_datecompl]));
	if (lnum != nullptr) {
		ical_time itime;
		if (!ical_utc_to_datetime(tzcom, rop_util_nttime_to_unix(*lnum), &itime))
			return "E-2001";
		append_dt(com, "COMPLETED", itime, false, tzid);
	}
	return nullptr;
}

static void busystatus_to_line(ol_busy_status status, const char *key,
    ical_component *com)
{
	auto it = std::lower_bound(std::cbegin(busy_status_names),
	          std::cend(busy_status_names), status,
	          [](decltype(*busy_status_names) &p, ol_busy_status v) STATIC_IN_CXX23 { return p.first < v; });
	if (it != std::cend(busy_status_names) && it->first == status)
		com->append_line(key, it->second);
}

static void sensitivity_to_line(mapi_sensitivity n, ical_component *c)
{
	c->append_line("CLASS",
		n == SENSITIVITY_PERSONAL ? "PERSONAL" :
		n == SENSITIVITY_PRIVATE ? "PRIVATE" :
		n == SENSITIVITY_COMPANY_CONFIDENTIAL ? "CONFIDENTIAL" :
		"PUBLIC");
}

static void importance_to_lines(mapi_importance n, ical_component *c)
{
	/* RFC 5545 §3.8.1.9 / MS-OXCICAL v13 §2.1.3.1.1.20.17 pg 58 */
	if (n == IMPORTANCE_LOW) {
		c->append_line("PRIORITY", "9");
		c->append_line("X-MICROSOFT-CDO-IMPORTANCE", "0");
	} else if (n == IMPORTANCE_NORMAL) {
		c->append_line("PRIORITY", "5");
		c->append_line("X-MICROSOFT-CDO-IMPORTANCE", "1");
	} else if (n == IMPORTANCE_HIGH) {
		c->append_line("PRIORITY", "1");
		c->append_line("X-MICROSOFT-CDO-IMPORTANCE", "2");
	} else {
		c->append_line("PRIORITY", "9");
	}
}

static std::string oxcical_export_valarm(const MESSAGE_CONTENT &msg,
    ical_component &pical, GET_PROPIDS get_propids)
{
	const PROPERTY_NAME namequeries[] = {
		{MNID_ID, PSETID_Common, PidLidReminderSet},
		{MNID_ID, PSETID_Common, PidLidReminderDelta},
	};
	enum { l_remset = 0, l_remdelta };
	static_assert(l_remdelta + 1 == std::size(namequeries));
	const PROPNAME_ARRAY propnames = {std::size(namequeries), deconst(namequeries)};
	PROPID_ARRAY propids;

	if (!get_propids(&propnames, &propids) || propids.size() != propnames.size())
		return E_2201;
	auto flag = msg.proplist.get<uint8_t>(PROP_TAG(PT_BOOLEAN, propids[l_remset]));
	if (flag == nullptr || *flag == 0)
		return {};
	auto com = &pical.append_comp("VALARM");
	com->append_line("DESCRIPTION", "REMINDER");
	auto num = msg.proplist.get<uint32_t>(PROP_TAG(PT_LONG, propids[l_remdelta]));
	char tmp_buff[32];
	if (num == nullptr || *num == ENDDATE_MISSING_RDELTA)
		strcpy(tmp_buff, "-PT15M");
	else
		snprintf(tmp_buff, std::size(tmp_buff), "-PT%uM", *num);
	auto line = &com->append_line("TRIGGER", tmp_buff);
	line->append_param("RELATED", "START");
	com->append_line("ACTION", "DISPLAY");
	return {};
}

static std::string oxcical_export_internal(const char *method, const char *tzid,
    const message_content &msg, const std::string &log_id_s, ical &pical,
    const std::string &org_name_s, cvt_id2user id2user, EXT_BUFFER_ALLOC alloc,
    GET_PROPIDS get_propids, const char *parent_uid = nullptr,
    const message_content *series = nullptr) try
{
	const PROPERTY_NAME namequeries[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentCounterProposal},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentProposedStartWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentProposedEndWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentDuration},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentRecur},
		{MNID_ID, PSETID_Appointment, PidLidTimeZoneStruct},
		{MNID_ID, PSETID_Appointment, PidLidTimeZoneDescription},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentTimeZoneDefinitionRecur},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentTimeZoneDefinitionStartDisplay},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentTimeZoneDefinitionEndDisplay},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentSubType},
		{MNID_ID, PSETID_Appointment, PidLidExceptionReplaceTime},
		{MNID_ID, PSETID_Task, PidLidTaskStartDate},
		{MNID_STRING, PS_PUBLIC_STRINGS, 0, deconst(PidNameKeywords)},
		{MNID_ID, PSETID_Meeting, PidLidAttendeeCriticalChange},
		{MNID_ID, PSETID_Meeting, PidLidOwnerCriticalChange},
		{MNID_ID, PSETID_Appointment, PidLidBusyStatus},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentSequence},
		{MNID_ID, PSETID_Appointment, PidLidLocation},
		{MNID_STRING, PS_PUBLIC_STRINGS, 0, deconst(PidNameLocationUrl)},
		{MNID_ID, PSETID_Appointment, PidLidIntendedBusyStatus},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentNotAllowPropose},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentStateFlags},
	};
	enum {
		l_counterproposal, l_proposedstartwhole, l_proposedendwhole,
		l_startwhole, l_endwhole, l_duration, l_recur, l_tzstruct,
		l_tzdesc, l_tzdefrecur, l_tzdefstart, l_tzdefend, l_subtype, l_replacetime,
		l_taskstart, l_keywords, l_attcritchg, l_ownercritchg, l_busystatus,
		l_apptseq, l_location, l_locationurl, l_intendedbusy, l_nopropose,
		l_stateflags,
	};
	static_assert(l_stateflags + 1 == std::size(namequeries));
	std::string new_tzid;
	PROPID_ARRAY propids;
	APPOINTMENT_RECUR_PAT apprecurr;

	const PROPNAME_ARRAY pna = {std::size(namequeries), deconst(namequeries)};
	if (!get_propids(&pna, &propids) || propids.size() != pna.size())
		return E_2201;

	auto pmsg = &msg;
	auto log_id = log_id_s.c_str();
	auto org_name = org_name_s.c_str();

	auto num = pmsg->proplist.get<const uint32_t>(PR_MESSAGE_LOCALE_ID);
	auto planguage = num != nullptr ? lcid_to_ltag(*num) : nullptr;
	auto str = pmsg->proplist.get<const char>(PR_MESSAGE_CLASS);
	if (str == nullptr)
		str = pmsg->proplist.get<char>(PR_MESSAGE_CLASS_A);
	if (str == nullptr)
		str = "IPM.Note";
	auto icaltype = "VEVENT";
	const char *partstat = nullptr;
	bool b_proposal = false, b_exceptional = true, b_recurrence = false;
	bool is_task = false;
	if (method == nullptr) {
		b_exceptional = false;
		if (class_match_prefix(str, "IPM.Appointment") == 0) {
			method = "PUBLISH";
		} else if (class_match_prefix(str, "IPM.Schedule.Meeting.Request") == 0) {
			method = "REQUEST";
			partstat = "NEEDS-ACTION";
		} else if (class_match_prefix(str, "IPM.Schedule.Meeting.Resp.Pos") == 0) {
			method = "REPLY";
			partstat = "ACCEPTED";
		} else if (class_match_prefix(str, "IPM.Schedule.Meeting.Resp.Tent") == 0) {
			method = "REPLY";
			partstat = "TENTATIVE";
		} else if (class_match_prefix(str, "IPM.Schedule.Meeting.Resp.Neg") == 0) {
			method = "REPLY";
			partstat = "DECLINED";
		} else if (class_match_prefix(str, "IPM.Schedule.Meeting.Canceled") == 0) {
			method = "CANCEL";
			partstat = "NEEDS-ACTION";
		} else if (class_match_prefix(str, "IPM.Task") == 0) {
			method = "";
			icaltype = "VTODO";
			is_task = true;
		} else if (class_match_prefix(str, "IPM.Activity") == 0) {
			method = "";
			icaltype = "VJOURNAL";
		} else {
			return fmt::format("W-2060: oxcical_export does not handle message class \"{}\"", str);
		}
		/* Validated on Exchange: every proposal is a COUNTER */
		auto flag = pmsg->proplist.get<const uint8_t>(
		            PROP_TAG(PT_BOOLEAN, propids[l_counterproposal]));
		if (is_meeting_response(str) && flag != nullptr && *flag != 0) {
			b_proposal = true;
			method = "COUNTER";
		}
	}
	auto lnum = pmsg->proplist.get<const uint64_t>(PROP_TAG(PT_SYSTIME,
	            propids[b_proposal ? l_proposedstartwhole : l_startwhole]));
	bool has_start_time = false;
	time_t start_time = 0, end_time = 0;
	if (lnum != nullptr) {
		start_time = rop_util_nttime_to_unix(*lnum);
		has_start_time = true;
		lnum = pmsg->proplist.get<uint64_t>(PROP_TAG(PT_SYSTIME, propids[b_proposal ? l_proposedendwhole : l_endwhole]));
		if (lnum != nullptr) {
			end_time = rop_util_nttime_to_unix(*lnum);
		} else {
			end_time = start_time;
			num = pmsg->proplist.get<uint32_t>(PROP_TAG(PT_LONG, propids[l_duration]));
			if (num != nullptr)
				end_time += *num;
		}
	}

	const ical_component *ptz_component = nullptr;
	if (!b_exceptional) {

		if (*method != '\0')
			pical.append_line("METHOD", method);
		pical.append_line("PRODID", "gromox-oxcical");
		pical.append_line("VERSION", "2.0");

		auto bin = pmsg->proplist.get<const BINARY>(PROP_TAG(PT_BINARY, propids[l_recur]));
		if (bin != nullptr) {
			EXT_PULL ext_pull;
			ext_pull.init(bin->pb, bin->cb, nullptr, EXT_FLAG_UTF16);
			if (ext_pull.g_apptrecpat(&apprecurr) != pack_result::ok)
				return "E-2204: PidLidAppointmentRecur contents not recognized";
			b_recurrence = true;
		}

		if (b_recurrence) {
			auto it = std::lower_bound(std::cbegin(cal_scale_names), std::cend(cal_scale_names),
				  apprecurr.recur_pat.calendartype,
				  [&](decltype(*cal_scale_names) &p, unsigned int v) { return p.first < v; });
			str = it != std::cend(cal_scale_names) &&
			      it->first == apprecurr.recur_pat.calendartype ?
			      it->second : nullptr;
			if (apprecurr.recur_pat.patterntype == rptHjMonth ||
			    apprecurr.recur_pat.patterntype == rptHjMonthNth)
				str = "Hijri";
			if (str != nullptr)
				pical.append_line("X-MICROSOFT-CALSCALE", str);
		}

		struct tm tmp_tm;
		unsigned int year = 1601;
		if (has_start_time && gmtime_r(&start_time, &tmp_tm) != nullptr)
			year = tmp_tm.tm_year + 1900;

		tzid = NULL;
		if (b_recurrence) {
			bin = pmsg->proplist.get<BINARY>(PROP_TAG(PT_BINARY, propids[l_tzdefrecur]));
			if (bin != nullptr) {
				auto tzdef = EXT_PULL::bin_to_tzdef(*bin);
				if (tzdef) {
					new_tzid = tzdef->keyname;
					tzid = new_tzid.c_str();
					TZSTRUCT tz_struct;
					oxcical_convert_to_tzstruct(*tzdef, tz_struct);
					ptz_component = oxcical_export_timezone(pical, year - 1, tzid, &tz_struct);
					if (ptz_component == nullptr)
						return "E-2208: export_timezone returned an unspecified error";
				}
			}
		} else {
			bin = pmsg->proplist.get<BINARY>(PROP_TAG(PT_BINARY, propids[l_tzdefstart]));
			if (bin == nullptr || bin->cb == 0)
				bin = pmsg->proplist.get<BINARY>(PROP_TAG(PT_BINARY, propids[l_tzdefend]));
			if (bin != nullptr && bin->cb > 0) {
				auto tzdef = EXT_PULL::bin_to_tzdef(*bin);
				if (tzdef) {
					new_tzid = tzdef->keyname;
					tzid = new_tzid.c_str();
					TZSTRUCT tz_struct;
					oxcical_convert_to_tzstruct(*tzdef, tz_struct);
					ptz_component = oxcical_export_timezone(pical, year - 1, tzid, &tz_struct);
					if (ptz_component == nullptr)
						return "E-2210: export_timezone returned an unspecified error";
				}
			}
		}
		if (ptz_component == nullptr) {
			bin = pmsg->proplist.get<BINARY>(PROP_TAG(PT_BINARY, propids[l_tzstruct]));
			tzid = pmsg->proplist.get<char>(PROP_TAG(PT_UNICODE, propids[l_tzdesc]));
			if (tzid != nullptr && *tzid == '\0')
				tzid = nullptr;
			if (bin != nullptr && bin->cb > 0 && tzid != nullptr) {
				EXT_PULL ext_pull;
				TZSTRUCT tz_struct;

				ext_pull.init(bin->pb, bin->cb, alloc, 0);
				if (ext_pull.g_tzstruct(&tz_struct) != pack_result::ok) {
					mlog(LV_ERR, "E-2205: %s: PidLidTimeZoneStruct contents not recognized so TZ won't be exported", log_id);
				} else {
					ptz_component = oxcical_export_timezone(
							pical, year - 1, tzid, &tz_struct);
					if (ptz_component == nullptr)
						mlog(LV_ERR, "E-2206: %s: export_timezone returned an unspecified error and won't be exported", log_id);
				}
			}
		}
		bin = nullptr;
		if (b_recurrence && ptz_component == nullptr)
			bin = pmsg->proplist.get<BINARY>(PROP_TAG(PT_BINARY, propids[l_tzdefstart]));
		if (bin != nullptr) {
			auto tzdef = EXT_PULL::bin_to_tzdef(*bin);
			if (tzdef) {
				TZSTRUCT tz_struct;
				oxcical_convert_to_tzstruct(*tzdef, tz_struct);
				ptz_component = oxcical_export_timezone(pical,
				                year - 1, tzdef->keyname.c_str(), &tz_struct);
				if (ptz_component == nullptr) {
					mlog(LV_ERR, "E-2798: %s: export_timezone returned an unspecified error and won't be exported", log_id);
				} else {
					new_tzid = std::move(tzdef->keyname);
					tzid = new_tzid.c_str();
				}
			}
		}
	} else if (tzid != nullptr) {
		/* The series has emitted the zone already */
		ptz_component = oxcical_find_vtimezone(pical, tzid);
	}

	auto snum = pmsg->proplist.get<const uint8_t>(PROP_TAG(PT_BOOLEAN, propids[l_subtype]));
	bool b_allday = snum != nullptr && *snum != 0;
	auto pcomponent = icaltype != nullptr ? &pical.append_comp(icaltype) : &pical;

	auto stateflags = pmsg->proplist.get<const uint32_t>(PROP_TAG(PT_LONG, propids[l_stateflags]));
	bool meeting = stateflags != nullptr && (*stateflags & asfMeeting);
	if (strcmp(method, "REQUEST") == 0 || strcmp(method, "CANCEL") == 0 ||
	    (strcmp(method, "PUBLISH") == 0 && meeting))
		oxcical_export_organizer(*pmsg, *pcomponent, org_name, id2user);
	else if (strcmp(method, "REPLY") == 0 || strcmp(method, "COUNTER") == 0)
		oxcical_export_organizer_rcpt(*pmsg, *pcomponent, org_name, id2user);
	if (!oxcical_export_recipient_table(*pcomponent, org_name,
	    id2user, alloc, partstat, meeting, pmsg))
		return "E-2211: export_recipient_table - unspecified error";

	str = pmsg->proplist.get<char>(PR_BODY);
	if (str != nullptr) {
		auto kw = strcmp(method, "REPLY") == 0 ||
		          strcmp(method, "COUNTER") == 0 ?
		          "COMMENT" : "DESCRIPTION";
		auto piline = &pcomponent->append_line(kw, str);
		if (planguage != nullptr)
			piline->append_param("LANGUAGE", planguage);
	}
	/* IPM.Activity is RTF-only in Outlook, nothing in PR_BODY */

	if (!b_exceptional && b_recurrence) {
		if (!oxcical_export_rrule(ptz_component, *pcomponent, &apprecurr))
			return "E-2212: export_rrule - unspecified error";
		if (oxcical_emit_exdates(apprecurr) &&
		    !oxcical_export_exdate(tzid, b_allday, *pcomponent, &apprecurr))
			return "E-2213: export_exdate - unspecified error";
		if (oxcical_emit_rdates(apprecurr) &&
		    !oxcical_export_rdate(tzid, b_allday, *pcomponent, &apprecurr))
			return "E-2214: export_rdate - unspecified error";
	}

	if (parent_uid != nullptr) {
		pcomponent->append_line("UID", parent_uid);
	} else {
		auto err = oxcical_export_uid(*pmsg, *pcomponent, alloc, get_propids);
		if (err != nullptr)
			return err;
	}

	auto proptag_xrt = PROP_TAG(PT_SYSTIME, propids[l_replacetime]);
	auto err = oxcical_export_recid(*pmsg, proptag_xrt, b_exceptional,
	      b_recurrence, b_allday, *pcomponent, ptz_component, tzid, alloc,
	      get_propids);
	if (err != nullptr)
		return err;

	/*
	 * An exception without its own subject or location shows those of
	 * the series. Readers of the VEVENT do not inherit them, so write
	 * them out, like Exchange does.
	 */
	auto inherit = b_exceptional && series != nullptr ? series : nullptr;
	str = pmsg->proplist.get<char>(PR_SUBJECT);
	if (str == nullptr && inherit != nullptr)
		str = inherit->proplist.get<char>(PR_SUBJECT);
	if (str != nullptr) {
		auto piline = &pcomponent->append_line("SUMMARY", str);
		if (planguage != nullptr)
			piline->append_param("LANGUAGE", planguage);
	}

	int regravitate_allday = 0;
	ical_time start_day{};
	if (has_start_time) {
		ical_time itime;
		/*
		 * Though MS-OXOCAL v25 §2.2.1.9 requires that MUAs create
		 * allday events with start/end on midnight, MAPI itself does
		 * not enforce proper TZ metadata. Therefore, it is technically
		 * possible to cause a itime.hour!=0 situation. When that
		 * happens, the event is nudged forwards/backwards by OL.
		 *
		 * Since the HHMMSS part of the input timestamp is cut off anyway,
		 * only the hour>=12 case needs to be handled. To flip itime to
		 * the next day, adding 12 hours should do for *Gromox*
		 * (precise OL behavior was not investigated). If there is a
		 * STANDARD->DAYLIGHT switch, 12h may not be enough, but that's
		 * what you get when having non-midnight timestamps.
		 */
		if (!ical_utc_to_datetime(ptz_component, start_time, &itime))
			return "E-2002";
		regravitate_allday = b_allday && itime.hour >= 12 ? 12 * 3600 : 0;
		if (regravitate_allday != 0 && !ical_utc_to_datetime(ptz_component,
		    start_time + regravitate_allday, &itime))
			return "E-2271";
		start_day = {itime.year, itime.month, itime.day, 0, 0, 0};
		append_dt(*pcomponent, "DTSTART", itime, b_allday,
			ptz_component != nullptr ? tzid : nullptr);
	} else {
		lnum = pmsg->proplist.get<const uint64_t>(PROP_TAG(PT_SYSTIME, propids[l_taskstart]));
		if (lnum != nullptr) {
			ical_time itime;
			if (!ical_utc_to_datetime(ptz_component, rop_util_nttime_to_unix(*lnum), &itime))
				return "E-2003";
			regravitate_allday = b_allday && itime.hour >= 12 ? 12 * 3600 : 0;
			if (regravitate_allday != 0 && !ical_utc_to_datetime(ptz_component,
			    start_time + regravitate_allday, &itime))
				return "E-2272";
			append_dt(*pcomponent, "DTSTART", itime, b_allday,
				ptz_component != nullptr ? tzid : nullptr);
		}
	}

	if (has_start_time && start_time != end_time) {
		ical_time itime;
		if (!ical_utc_to_datetime(ptz_component, end_time + regravitate_allday, &itime))
			return "E-2222";
		/* DTEND;VALUE=DATE is exclusive and must not end up on DTSTART */
		if (b_allday && ical_time(itime.year, itime.month, itime.day,
		    0, 0, 0) <= start_day) {
			itime = start_day;
			itime.add_day(1);
		}
		append_dt(*pcomponent, "DTEND", itime, b_allday,
			ptz_component != nullptr ? tzid : nullptr);
	}

	if (is_task) {
		err = oxcical_export_task(*pmsg, *pcomponent, ptz_component,
		      tzid, get_propids);
		if (err != nullptr)
			return err;
	}

	auto sa = pmsg->proplist.get<const STRING_ARRAY>(PROP_TAG(PT_MV_UNICODE, propids[l_keywords]));
	if (sa != nullptr) {
		auto piline = &pical.append_line("CATEGORIES");
		auto &pivalue = piline->append_value();
		for (size_t i = 0; i < sa->count; ++i)
			pivalue.append_subval(sa->ppstr[i]);
	}

	num = pmsg->proplist.get<uint32_t>(PR_SENSITIVITY);
	sensitivity_to_line(num != nullptr ? static_cast<mapi_sensitivity>(*num) :
		SENSITIVITY_NONE, pcomponent);
	num = pmsg->proplist.get<uint32_t>(PR_IMPORTANCE);
	if (num != nullptr)
		importance_to_lines(static_cast<mapi_importance>(*num), pcomponent);
	auto ll_crittype = strcmp(method, "REPLY") == 0 || strcmp(method, "COUNTER") == 0 ?
	                   l_attcritchg : l_ownercritchg;
	lnum = pmsg->proplist.get<uint64_t>(PROP_TAG(PT_SYSTIME, propids[ll_crittype]));
	if (lnum != nullptr) {
		ical_time itime;
		char tmp_buff[1024];
		ical_utc_to_datetime(nullptr, rop_util_nttime_to_unix(*lnum), &itime);
		sprintf_dtutc(tmp_buff, std::size(tmp_buff), itime);
		pcomponent->append_line("DTSTAMP", tmp_buff);
	}

	auto pbusystatus = pmsg->proplist.get<int32_t>(PROP_TAG(PT_LONG, propids[l_busystatus]));
	if (pbusystatus != nullptr) {
		switch (static_cast<ol_busy_status>(*pbusystatus)) {
		case olFree:
		case olWorkingElsewhere:
			pcomponent->append_line("TRANSP", "TRANSPARENT");
			break;
		case olTentative:
		case olBusy:
		case olOutOfOffice:
			pcomponent->append_line("TRANSP", "OPAQUE");
			break;
		default:
			break;
		}
	}

	auto psequence = pmsg->proplist.get<uint32_t>(PROP_TAG(PT_LONG, propids[l_apptseq]));
	if (psequence != nullptr)
		pcomponent->append_line("SEQUENCE", std::to_string(*psequence));

	auto loctag = PROP_TAG(PT_UNICODE, propids[l_location]);
	auto locmsg = pmsg;
	str = pmsg->proplist.get<char>(loctag);
	if (str == nullptr && inherit != nullptr) {
		locmsg = inherit;
		str = inherit->proplist.get<char>(loctag);
	}
	if (str != nullptr) {
		auto piline = &pcomponent->append_line("LOCATION", str);
		str = locmsg->proplist.get<char>(PROP_TAG(PT_UNICODE,
		      propids[l_locationurl]));
		if (str != nullptr)
			piline->append_param("ALTREP", str);
		if (planguage != nullptr)
			piline->append_param("LANGUAGE", planguage);
	}

	if (psequence != nullptr)
		pcomponent->append_line("X-MICROSOFT-CDO-APPT-SEQUENCE", std::to_string(*psequence));
	auto inum = pmsg->proplist.get<int32_t>(PR_OWNER_APPT_ID);
	if (inum != nullptr)
		pcomponent->append_line("X-MICROSOFT-CDO-OWNERAPPTID", std::to_string(*inum));
	if (pbusystatus != nullptr)
		busystatus_to_line(static_cast<ol_busy_status>(*pbusystatus),
			"X-MICROSOFT-CDO-BUSYSTATUS", pcomponent);

	inum = pmsg->proplist.get<int32_t>(PROP_TAG(PT_LONG, propids[l_intendedbusy]));
	if (inum != nullptr)
		busystatus_to_line(static_cast<ol_busy_status>(*inum),
			"X-MICROSOFT-CDO-INTENDEDSTATUS", pcomponent);

	pcomponent->append_line("X-MICROSOFT-CDO-ALLDAYEVENT", b_allday ? "TRUE" : "FALSE");
	auto b_instance = b_exceptional || pcomponent->get_line("RECURRENCE-ID") != nullptr;
	pcomponent->append_line("X-MICROSOFT-CDO-INSTTYPE", b_instance ? "3" : b_recurrence ? "1" : "0");

	auto flag = pmsg->proplist.get<uint8_t>(PROP_TAG(PT_BOOLEAN, propids[l_nopropose]));
	if (flag != nullptr)
		pcomponent->append_line("X-MICROSOFT-DISALLOW-COUNTER", *flag != 0 ? "TRUE" : "FALSE");

	if (!b_exceptional && pmsg->children.pattachments != nullptr) {
		auto uid_line = pcomponent->get_line("UID");
		auto uid_val  = uid_line != nullptr ? uid_line->get_first_subvalue() : nullptr;
		for (auto &attachment : *pmsg->children.pattachments) {
			auto pembedded = attachment.pembedded;
			if (pembedded == nullptr)
				continue;
			str = pembedded->proplist.get<char>(PR_MESSAGE_CLASS);
			if (str == nullptr)
				str = pembedded->proplist.get<char>(PR_MESSAGE_CLASS_A);
			if (str == nullptr)
				str = "IPM.Note";
			if (class_match_prefix(str, IPM_Appointment_Exception))
				continue;
			if (!pembedded->proplist.has(proptag_xrt))
				continue;
			auto estr = oxcical_export_internal(method, tzid,
			            *pembedded, log_id, pical, org_name,
			            id2user, alloc, get_propids, uid_val, pmsg);
			if (estr.size() > 0)
				return estr;
		}
	}

	return oxcical_export_valarm(*pmsg, *pcomponent, std::move(get_propids));
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return "E-2097";
}
#undef E_2201

bool oxcical_converter::mapi_to_ical(const message_content &msg, ical &pical)
{
	auto err = oxcical_export_internal(nullptr, nullptr, msg, log_id, pical,
	           org_name, id2user, alloc, get_propids);
	if (err.size() > 0) {
		mlog(LV_ERR, "%s", err.c_str());
		return false;
	}
	return true;
}

bool oxcical_export_freebusy(const char *user, const char *fbuser,
    time_t starttime, const time_t endtime,
    const std::vector<freebusy_event> &fbdata, ical &ic)
{
	ic.append_line("METHOD", "PUBLISH");
	ic.append_line("PRODID", "gromox-oxcical");
	ic.append_line("VERSION", "2.0");
	auto &com = ic.append_comp("VFREEBUSY");
	com.append_line("ORGANIZER", user);
	auto line = &com.append_line("ATTENDEE");
	line->append_param("PARTSTAT", "ACCEPTED");
	line->append_param("CUTYPE", "INDIVIDUAL");
	char tmp_value[334];
	snprintf(tmp_value, sizeof(tmp_value), "MAILTO:%s", fbuser);
	line->append_value(nullptr, tmp_value);
	ical_time itime1, itime2;
	if (!ical_utc_to_datetime(nullptr, starttime, &itime1))
		return false;
	append_dt(com, "DTSTART", itime1, false, nullptr);
	if (!ical_utc_to_datetime(nullptr, endtime, &itime1))
		return false;
	append_dt(com, "DTEND", itime1, false, nullptr);
	time_t nowtime = time(nullptr);
	if (!ical_utc_to_datetime(nullptr, nowtime, &itime1))
		return false;
	append_dt(com, "DTSTAMP", itime1, false, nullptr);
	if (fbdata.size() == 0)
		return true;
	for (const auto &event : fbdata) {
		line = &com.append_line("FREEBUSY");
		switch (event.busy_status) {
		case olFree:
			line->append_param("FBTYPE", "FREE");
			break;
		case olTentative:
			line->append_param("FBTYPE", "BUSY-TENTATIVE");
			break;
		default:
			line->append_param("FBTYPE", "BUSY");
			break;
		}
		if (!ical_utc_to_datetime(nullptr, event.start_time, &itime1) ||
		    !ical_utc_to_datetime(nullptr, event.end_time, &itime2))
			return false;
		char start[17], end[17];
		sprintf_dtutc(start, std::size(start), itime1);
		sprintf_dtutc(end, std::size(end), itime2);
		line->append_value(nullptr, start + "/"s + end);
	}
	return true;
}
