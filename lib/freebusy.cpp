// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2023–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>
#include <fmt/format.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <gromox/defs.h>
#include <gromox/exmdb_client.hpp>
#include <gromox/exmdb_rpc.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/freebusy.hpp>
#include <gromox/ical.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mapi_types.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>

using namespace gromox;
using LLU = unsigned long long;

namespace {

struct freebusy_tags {
	freebusy_tags(const char *);

	uint32_t apptstartwhole = 0, apptendwhole = 0, busystatus = 0, recurring = 0,
		apptrecur = 0, apptsubtype = 0, private_flag = 0, apptstateflags = 0,
		clipend = 0, location = 0, reminderset = 0, globalobjectid = 0,
		timezonestruct = 0, tzdefrecur = 0, exreplacetime = 0;
	bool init_ok = false;
};

}

freebusy_tags::freebusy_tags(const char *dir)
{
	static const PROPERTY_NAME propname_buff[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole},
		{MNID_ID, PSETID_Appointment, PidLidBusyStatus},
		{MNID_ID, PSETID_Appointment, PidLidRecurring},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentRecur},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentSubType},
		{MNID_ID, PSETID_Common,      PidLidPrivate},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentStateFlags},
		{MNID_ID, PSETID_Appointment, PidLidClipEnd},
		{MNID_ID, PSETID_Appointment, PidLidLocation},
		{MNID_ID, PSETID_Common,      PidLidReminderSet},
		{MNID_ID, PSETID_Meeting,     PidLidGlobalObjectId},
		{MNID_ID, PSETID_Appointment, PidLidTimeZoneStruct},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentTimeZoneDefinitionRecur},
		{MNID_ID, PSETID_Appointment, PidLidExceptionReplaceTime},
	};

	const PROPNAME_ARRAY propnames = {std::size(propname_buff), deconst(propname_buff)};
	PROPID_ARRAY ids;
	if (exmdb_client->get_named_propids(dir, false, &propnames, &ids) &&
	    ids.size() == propnames.size()) {
		apptstartwhole = PROP_TAG(PT_SYSTIME, ids[0]);
		apptendwhole   = PROP_TAG(PT_SYSTIME, ids[1]);
		busystatus     = PROP_TAG(PT_LONG,    ids[2]);
		recurring      = PROP_TAG(PT_BOOLEAN, ids[3]);
		apptrecur      = PROP_TAG(PT_BINARY,  ids[4]);
		apptsubtype    = PROP_TAG(PT_BOOLEAN, ids[5]);
		private_flag   = PROP_TAG(PT_BOOLEAN, ids[6]);
		apptstateflags = PROP_TAG(PT_LONG,    ids[7]);
		clipend        = PROP_TAG(PT_SYSTIME, ids[8]);
		location       = PROP_TAG(PT_UNICODE, ids[9]);
		reminderset    = PROP_TAG(PT_BOOLEAN, ids[10]);
		globalobjectid = PROP_TAG(PT_BINARY,  ids[11]);
		timezonestruct = PROP_TAG(PT_BINARY,  ids[12]);
		tzdefrecur     = PROP_TAG(PT_BINARY,  ids[13]);
		exreplacetime  = PROP_TAG(PT_SYSTIME, ids[14]);
		init_ok = true;
	}
}

static bool fill_tzcom(ical_component &tzcom, const SYSTEMTIME &sys, int year,
    int from_bias, int to_bias, bool dstmonth)
{
	std::string str;
	if (!dstmonth) {
		str = "16010101T000000";
	} else if (sys.year == 0) {
		int day = ical_get_dayofmonth(year, sys.month, sys.day,	sys.dayofweek);
		str = ical_time{year, sys.month, day, sys.hour, sys.minute, sys.second}.fmt();
	} else if (sys.year == 1) {
		str = ical_time{year, sys.month, sys.day, sys.hour, sys.minute, sys.second}.fmt();
	} else {
		return false;
	}

	int utc_offset = -from_bias;
	tzcom.append_line("TZOFFSETFROM", fmt::format("{:+03}{:02}",
		utc_offset / 60, abs(utc_offset) % 60));
	utc_offset = -to_bias;
	tzcom.append_line("TZOFFSETTO", fmt::format("{:+03}{:02}",
		utc_offset / 60, abs(utc_offset) % 60));
	tzcom.append_line("DTSTART", std::move(str));

	if (!dstmonth)
		return true;
	if (sys.year == 0) {
		auto &line = tzcom.append_line("RRULE");
		line.append_value("FREQ", "YEARLY");
		int order = sys.day == 5 ? -1 : sys.day;
		auto dow = weekday_to_str(sys.dayofweek);
		if (dow == nullptr)
			return false;
		line.append_value("BYDAY", fmt::format("{}{}", order, dow));
		line.append_value("BYMONTH", fmt::format("{}", sys.month));
	} else if (sys.year == 1) {
		auto &line = tzcom.append_line("RRULE");
		line.append_value("FREQ", "YEARLY");
		line.append_value("BYMONTHDAY", fmt::format("{}", sys.day));
		line.append_value("BYMONTH", fmt::format("{}", sys.month));
	}
	return true;
}

static std::optional<ical_component> tz_to_vtimezone(int year,
    const char *tzid, const TZSTRUCT &tz)
{
	std::optional<ical_component> com("VTIMEZONE");
	com->append_line("TZID", tzid);

	auto &stdtime = com->append_comp("STANDARD");
	int std_bias  = tz.bias + tz.standardbias;
	int dst_bias  = tz.bias + tz.daylightbias;
	if (!fill_tzcom(stdtime, tz.standarddate, year, dst_bias, std_bias,
	    tz.daylightdate.month))
		return std::nullopt;
	if (tz.daylightdate.month == 0)
		return com;
	auto &dsttime = com->append_comp("DAYLIGHT");
	if (!fill_tzcom(dsttime, tz.daylightdate, year, std_bias, dst_bias,
	    tz.standarddate.month))
		return std::nullopt;
	return com;
}

static bool recurrencepattern_to_rrule(const ical_component *tzcom,
    time_t start_whole, const APPOINTMENT_RECUR_PAT &apr, ical_rrule *irrule)
{
	auto &rpat = apr.recur_pat;
	ical_time itime;
	ical_line line("RRULE");

	switch (rpat.patterntype) {
	case rptMinute:
		line.append_value("FREQ", "DAILY");
		line.append_value("INTERVAL", fmt::format("{}", rpat.period / 1440));
		break;
	case rptWeek: {
		line.append_value("FREQ", "WEEKLY");
		line.append_value("INTERVAL", fmt::format("{}", rpat.period));
		auto &val = line.append_value("BYDAY");
		for (unsigned int wd = 0; wd < 7; ++wd)
			if (rpat.pts.weekrecur & (1 << wd))
				val.append_subval(weekday_to_str(wd));
		break;
	}
	case rptMonth:
	case rptHjMonth: {
		auto monthly  = rpat.period % 12 != 0;
		auto interval = rpat.period;
		line.append_value("FREQ", monthly ? "MONTHLY" : "YEARLY");
		if (!monthly)
			interval /= 12;
		line.append_value("INTERVAL", fmt::format("{}", interval));
		line.append_value("BYMONTHDAY", fmt::format("{}",
			rpat.pts.dayofmonth == 31 ? -1 : rpat.pts.dayofmonth));//test what happens if making recurrence with day30/31 (rather than lastday)
		if (monthly)
			break;
		line.append_value("BYMONTH", fmt::format("{}",
			ical_firstdatetime_month(rpat.firstdatetime)));
		break;
	}
	case rptMonthNth:
	case rptHjMonthNth: {
		auto monthly  = rpat.period % 12 != 0;
		auto interval = rpat.period;
		line.append_value("FREQ", monthly ? "MONTHLY" : "YEARLY");
		if (!monthly)
			interval /= 12;
		line.append_value("INTERVAL", fmt::format("{}", interval));
		auto &pts = rpat.pts;
		auto &val = line.append_value("BYDAY");
		for (unsigned int wd = 0; wd < 7; ++wd)
			if (pts.monthnth.weekrecur & (1 << wd))
				val.append_subval(weekday_to_str(wd));
		line.append_value("BYSETPOS", fmt::format("{}",
			pts.monthnth.recurnum == 5 ? -1 : pts.monthnth.recurnum));
		if (monthly)
			break;
		line.append_value("BYMONTH", fmt::format("{}",
			ical_firstdatetime_month(rpat.firstdatetime)));
		break;
	}
	default:
		return false;
	}
	if (rpat.endtype == IDC_RCEV_PAT_ERB_AFTERNOCCUR) {
		line.append_value("COUNT", fmt::format("{}", rpat.occurrencecount));
	} else if (rpat.endtype == IDC_RCEV_PAT_ERB_END) {
		auto ut = rop_util_rtime_to_unix(rpat.enddate + apr.starttimeoffset);
		ical_utc_to_datetime(tzcom, ut, &itime);
		line.append_value("UNTIL", itime.fmt());
	}
	if (rpat.patterntype == rptWeek) {
		auto wd = weekday_to_str(rpat.firstdow);
		if (wd == nullptr)
			return false;
		line.append_value("WKST", wd);
	}
	auto err = ical_parse_rrule(tzcom, start_whole, &line.value_list, irrule);
	if (err == nullptr)
		return true;
	mlog(LV_ERR, "%s: RRULE parse: %s", __func__, err);
	return false;
}

/**
 * Expand the occurrences of a series that overlap or touch
 * [start_time, end_time], like the C1 to C3 conditions of get_freebusy do
 * for single appointments. A negative end_time yields just the next
 * occurrence.
 */
bool gromox::fb_recur_times(const ical_component *tzcom,
    time_t start_whole, const APPOINTMENT_RECUR_PAT &apr,
    time_t start_time, time_t end_time, std::vector<fb_instance> &evlist)
{
	ical_rrule irrule{};
	auto duration = static_cast<time_t>(apr.endtimeoffset - apr.starttimeoffset) * 60;

	if (!recurrencepattern_to_rrule(tzcom, start_whole, apr, &irrule))
		return false;
	do {
		ical_time itime = irrule.instance_itime;
		time_t ut{}, utnz{};
		if (!ical_itime_to_utc(tzcom, itime, &ut) ||
		    (end_time >= 0 && ut > end_time))
			break;
		if (ut + duration < start_time)
			continue;
		if (!ical_itime_to_utc(nullptr, itime, &utnz))
			break;
		/*
		 * Skip deleted instances. This includes the original slots of
		 * rescheduled instances; those re-enter via the exception loop
		 * below. Deleted dates are midnights, but tolerate blobs
		 * carrying a time of day.
		 */
		auto del_test = [&](uint32_t d) {
			auto du = rop_util_rtime_to_unix(d);
			return du / 86400 == utnz / 86400;
		};
		auto &rpat_del = apr.recur_pat;
		if (std::any_of(rpat_del.pdeletedinstancedates.cbegin(),
		    rpat_del.pdeletedinstancedates.cend(), del_test))
			continue;
		auto time_test = [&](const EXCEPTIONINFO &e) {
			return rop_util_rtime_to_unix(e.originalstartdate) == utnz;
		};
		if (std::any_of(apr.pexceptioninfo.cbegin(), apr.pexceptioninfo.cend(), time_test))
			continue;
		evlist.emplace_back(fb_instance{ut, ut + duration});
		if (end_time < 0)
			break;
	} while (irrule.iterate());
	if (apr.pexceptioninfo.size() != apr.pextendedexception.size()) {
		mlog(LV_ERR, "E-2725: programming error / invalid APR input");
		return false;
	}
	for (size_t i = 0; i < apr.pexceptioninfo.size(); ++i) {
		auto &ei = apr.pexceptioninfo[i];
		auto ut = rop_util_rtime_to_unix(ei.startdatetime);
		ical_time itime;
		if (!ical_utc_to_datetime(nullptr, ut, &itime) ||
		    !ical_itime_to_utc(tzcom, itime, &ut) || ut > end_time)
			continue;
		fb_instance event = {ut};
		ut = rop_util_rtime_to_unix(ei.enddatetime);
		if (!ical_utc_to_datetime(nullptr, ut, &itime) ||
		    !ical_itime_to_utc(tzcom, itime, &ut) || ut < start_time)
			continue;
		event.end_time = ut;
		ut = rop_util_rtime_to_unix(ei.originalstartdate);
		if (ical_utc_to_datetime(nullptr, ut, &itime) &&
		    ical_itime_to_utc(tzcom, itime, &ut))
			event.orig_start = ut;
		event.ei = &apr.pexceptioninfo[i];
		event.xe = &apr.pextendedexception[i];
		evlist.emplace_back(std::move(event));
	}
	return true;
}

static int goid_to_icaluid2(const BINARY *gobj, std::string &uid_buf) try
{
	/*
	 * XXX: This looks to be contain the same logic as oxcical_export_uid.
	 * Combine the two.
	 */
	EXT_PUSH ext_push;

	if (gobj == nullptr) {
		FLATUID aguid = GUID::random_new();
		GLOBALOBJECTID ngid{};
		ngid.arrayid = EncodedGlobalId;
		ngid.creationtime = rop_util_unix_to_nttime(time(nullptr));
		ngid.data.cb = sizeof(aguid);
		ngid.data.pv = &aguid;
		char ngidbuf[56];
		if (!ext_push.init(ngidbuf, std::size(ngidbuf), 0) ||
		    ext_push.p_goid(ngid) != pack_result::ok)
			return -EIO;
		uid_buf = bin2hex(ngidbuf, ext_push.m_offset);
		return 2;
	}

	EXT_PULL ext_pull;
	GLOBALOBJECTID ngid{};
	auto cl_0 = HX::make_scope_exit([&]() { free(ngid.data.pc); });
	ext_pull.init(gobj->pb, gobj->cb, malloc, 0);
	if (ext_pull.g_goid(&ngid) != pack_result::ok)
		return -EIO;
	auto tp_uid = ngid.third_party_uid();
	if (!tp_uid.empty()) {
		if (tp_uid.size() > 255)
			tp_uid.resize(255);//check if this is the typical boundary(OXFB)
		uid_buf = std::move(tp_uid);
		return 1;
	}

	std::string ngidbuf;
	ngidbuf.resize(40 + ngid.data.cb);
	ngid.year = ngid.month = ngid.day = 0;
	if (!ext_push.init(ngidbuf.data(), ngidbuf.size(), 0) ||
	    ext_push.p_goid(ngid) != pack_result::ok)
		return -EIO;
	ngidbuf.resize(ext_push.m_offset);
	uid_buf = bin2hex(ngidbuf);
	return 2;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2753: ENOMEM");
	return -ENOMEM;
}

static bool goid_to_icaluid(BINARY *gobj, std::string &uid_buf)
{
	auto ret = goid_to_icaluid2(gobj, uid_buf);
	if (ret < 0)
		return false;
	if (ret == 2)
		HX_strupper(uid_buf.data());
	return true;
}

unsigned int freebusy_perms(const char *actor, const char *target)
{
	eid_t cal_eid(1, PRIVATE_FID_CALENDAR);
	uint32_t perm = 0;
	if (!exmdb_client->get_folder_perm(target, cal_eid, actor, &perm))
		return 0;
	return perm & (frightsFreeBusySimple | frightsFreeBusyDetailed | frightsReadAny);
}

/**
 * Returns whether @eid, an entry of PidTagScheduleInfoDelegateEntryIds, is
 * @actor.
 */
bool delegate_eid_is(std::string_view eid, const char *org, const char *actor)
{
	std::string user;
	return cvt_entryid_to_smtpaddr(eid, org,
	       mysql_adaptor_userid_to_name, user) == ecSuccess &&
	       strcasecmp(user.c_str(), actor) == 0;
}

/**
 * @org:   X500DN setting, just passed through
 * @found: The result of the existence check
 *
 * Test @props for presence of an ACE for @actor, and their
 * permission level. (These are not the normal MAPI permissions.)
 * Returns an indication whether private items may be viewed.
 */
static bool sees_private_items(const TPROPVAL_ARRAY &props, const char *org,
    const char *actor, bool &found)
{
	auto eids  = props.get<const BINARY_ARRAY>(PR_SCHDINFO_DELEGATE_ENTRYIDS);
	auto flags = props.get<const LONG_ARRAY>(PR_DELEGATE_FLAGS);
	if (eids == nullptr || flags == nullptr)
		return false;
	for (size_t i = 0; i < eids->count && i < flags->count; ++i) {
		if (!delegate_eid_is(eids->pbin[i], org, actor))
			continue;
		found = true;
		return flags->pl[i] & DF_SHOWPRIVATE;
	}
	return false;
}

/**
 * Returns whether the delegate list of the store at @dir lets @actor see
 * private items, that is ShowPrivate in PidTagDelegateFlags of the
 * LocalFreebusy message.
 */
bool sees_private_items(const char *dir, const char *org, const char *actor)
{
	static constexpr proptag_t tags[] = {PR_SCHDINFO_DELEGATE_ENTRYIDS, PR_DELEGATE_FLAGS};
	/* Clients use the message named in PidTagFreeBusyEntryIds[1] */
	static constexpr proptag_t fbtag[] = {PR_FREEBUSY_ENTRYIDS};
	TPROPVAL_ARRAY fbprops;
	if (!exmdb_client->get_folder_properties(dir, CP_ACP,
	    eid_t(1, PRIVATE_FID_INBOX), fbtag, &fbprops))
		return false;
	auto fb = fbprops.get<const BINARY_ARRAY>(PR_FREEBUSY_ENTRYIDS);
	if (fb != nullptr && fb->count > 1 && fb->pbin[1].cb > 0) {
		static constexpr proptag_t mtags[] = {PR_MESSAGE_CLASS,
			PR_SCHDINFO_DELEGATE_ENTRYIDS, PR_DELEGATE_FLAGS};
		MESSAGE_ENTRYID meid;
		EXT_PULL ep;
		TPROPVAL_ARRAY props;
		ep.init(fb->pbin[1].pb, fb->pbin[1].cb, malloc, 0);
		bool found = false;
		if (ep.g_msg_eid(&meid) == pack_result::ok &&
		    exmdb_client->get_message_properties(dir, nullptr, CP_ACP,
		    eid_t(1, rop_util_gc_to_value(meid.message_gc)), mtags, &props) &&
		    props.has(PR_MESSAGE_CLASS))
			return sees_private_items(props, org, actor, found);
	}
	for (uint8_t tflags : {uint8_t{0}, uint8_t{TABLE_FLAG_ASSOCIATED}}) {
		uint32_t table_id = 0, row_count = 0;
		if (!exmdb_client->load_content_table(dir, CP_ACP,
		    eid_t(1, PRIVATE_FID_LOCAL_FREEBUSY), nullptr,
		    tflags | TABLE_FLAG_NONOTIFICATIONS, nullptr, nullptr,
		    &table_id, &row_count))
			return false;
		auto cl_0 = HX::make_scope_exit([&]() { exmdb_client->unload_table(dir, table_id); });
		TARRAY_SET rows;
		if (!exmdb_client->query_table(dir, nullptr, CP_ACP, table_id,
		    tags, 0, row_count, &rows))
			return false;
		for (const auto &row : rows) {
			bool found = false;
			auto ret = sees_private_items(row, org, actor, found);
			if (found)
				return ret;
		}
	}
	return false;
}

static bool appt_is_private(const TPROPVAL_ARRAY &props, const freebusy_tags &ptag)
{
	auto flag = props.get<const uint8_t>(ptag.private_flag);
	auto sens = props.get<const uint32_t>(PR_SENSITIVITY);
	return (flag != nullptr && *flag != 0) ||
	       (sens != nullptr && *sens == SENSITIVITY_PRIVATE);
}

/**
 * Returns whether the exception of @master that replaces the occurrence
 * originally at @orig_start is private. The closest exception within a
 * day counts, to absorb zone conversion errors.
 */
static bool exception_private(const message_content &master,
    const freebusy_tags &ptag, time_t orig_start)
{
	auto atts = master.children.pattachments;
	if (atts == nullptr)
		return false;
	const message_content *best = nullptr;
	time_t best_diff = 86400;
	for (const auto &at : *atts) {
		if (at.pembedded == nullptr)
			continue;
		auto rt = at.pembedded->proplist.get<const uint64_t>(ptag.exreplacetime);
		if (rt == nullptr)
			continue;
		time_t diff = std::abs(rop_util_nttime_to_unix(*rt) - orig_start);
		if (diff < best_diff) {
			best = at.pembedded;
			best_diff = diff;
		}
	}
	return best != nullptr && appt_is_private(best->proplist, ptag);
}

/* @def must have at least one rule */
static const TZRULE &effective_rule(const TZDEF &def)
{
	for (auto it = def.rules.rbegin(); it != def.rules.rend(); ++it)
		if (it->flags & TZRULE_FLAG_EFFECTIVE_TZREG)
			return *it;
	return def.rules.back();
}

ec_error_t get_freebusy(const char *username, const char *dir, const char *org,
    time_t start_time, time_t end_time, std::vector<freebusy_event> &fb_data)
{
	uint32_t permission = 0;
	eid_t cal_eid(1, PRIVATE_FID_CALENDAR);

	/* Store owners count as the owner */
	if (username != nullptr && exmdb_client->get_mbox_perm(dir, username,
	    &permission) && permission & frightsGromoxStoreOwner)
		username = nullptr;
	if (username != nullptr) {
		if (!exmdb_client->get_folder_perm(dir, cal_eid, username,
		    &permission))
			return ecRpcFailed;
		permission &= frightsFreeBusySimple | frightsFreeBusyDetailed |
		              frightsReadAny;
		if (permission == 0)
			return ecAccessDenied;
	} else {
		permission = frightsFreeBusyDetailed | frightsReadAny;
	}

	freebusy_tags ptag(dir);
	if (!ptag.init_ok)
		return ecRpcFailed;
	auto start_nttime = rop_util_unix_to_nttime(start_time < 0 ? 0 : start_time);
	auto end_nttime   = end_time < 0 ?
	                    SYSTEMTIME::maxyear * 31557600ULL * 10000000 :
	                    rop_util_unix_to_nttime(end_time);
	bool detailed     = permission & (frightsFreeBusyDetailed | frightsReadAny);
	/*
	 * PidLidClipEnd is local midnight of the last day, and an exception
	 * may move past it. fb_recur_times filters the occurrences anyway.
	 */
	static constexpr uint64_t clip_slack = 7ULL * 86400 * 10000000;
	auto clip_nttime  = start_nttime - clip_slack;
	/* Owners and delegates allowed to see private items get their details */
	bool see_private  = username == nullptr ||
	                    (detailed && sees_private_items(dir, org, username));

	/* C1: apptstartwhole >= start && apptstartwhole <= end */
	RESTRICTION_PROPERTY rst_1 = {RELOP_GE, ptag.apptstartwhole, {ptag.apptstartwhole, &start_nttime}};
	RESTRICTION_PROPERTY rst_2 = {RELOP_LE, ptag.apptstartwhole, {ptag.apptstartwhole, &end_nttime}};
	RESTRICTION rst_3[2]       = {{RES_PROPERTY, {&rst_1}}, {RES_PROPERTY, {&rst_2}}};
	RESTRICTION_AND_OR rst_4   = {std::size(rst_3), rst_3};

	/* C2: apptendwhole >= start && apptendwhole <= end */
	RESTRICTION_PROPERTY rst_5 = {RELOP_GE, ptag.apptendwhole, {ptag.apptendwhole, &start_nttime}};
	RESTRICTION_PROPERTY rst_6 = {RELOP_LE, ptag.apptendwhole, {ptag.apptendwhole, &end_nttime}};
	RESTRICTION rst_7[2]       = {{RES_PROPERTY, {&rst_5}}, {RES_PROPERTY, {&rst_6}}};
	RESTRICTION_AND_OR rst_8   = {std::size(rst_7), rst_7};

	/* C3: apptstartwhole < start && apptendwhole > end */
	RESTRICTION_PROPERTY rst_9  = {RELOP_LT, ptag.apptstartwhole, {ptag.apptstartwhole, &start_nttime}};
	RESTRICTION_PROPERTY rst_10 = {RELOP_GT, ptag.apptendwhole, {ptag.apptendwhole, &end_nttime}};
	RESTRICTION rst_11[2]       = {{RES_PROPERTY, {&rst_9}}, {RES_PROPERTY, {&rst_10}}};
	RESTRICTION_AND_OR rst_12   = {std::size(rst_11), rst_11};

	/* C4: have(clipend) && recurring && clipend >= start - slack */
	RESTRICTION_EXIST rst_13    = {ptag.clipend};
	RESTRICTION_PROPERTY rst_14 = {RELOP_EQ, ptag.recurring, {ptag.recurring, deconst(&byte_value_one)}};
	RESTRICTION_PROPERTY rst_15 = {RELOP_GE, ptag.clipend, {ptag.clipend, &clip_nttime}};
	RESTRICTION rst_16[3]       = {{RES_EXIST, {&rst_13}}, {RES_PROPERTY, {&rst_14}}, {RES_PROPERTY, {&rst_15}}};
	RESTRICTION_AND_OR rst_17   = {std::size(rst_16), rst_16};

	/* C5: !have(clipend) && recurring && apptstartwhole <= end */
	RESTRICTION_EXIST rst_18    = {ptag.clipend};
	RESTRICTION rst_19          = {RES_EXIST, {&rst_18}};
	RESTRICTION_PROPERTY rst_20 = {RELOP_EQ, ptag.recurring, {ptag.recurring, deconst(&byte_value_one)}};
	RESTRICTION_PROPERTY rst_21 = {RELOP_LE, ptag.apptstartwhole, {ptag.apptstartwhole, &end_nttime}};
	RESTRICTION rst_22[3]       = {{RES_NOT, {&rst_19}}, {RES_PROPERTY, {&rst_20}}, {RES_PROPERTY, {&rst_21}}};
	RESTRICTION_AND_OR rst_23   = {std::size(rst_22), rst_22};

	/* OR over C1-C5 */
	RESTRICTION rst_24[5]       = {{RES_AND, {&rst_4}}, {RES_AND, {&rst_8}}, {RES_AND, {&rst_12}}, {RES_AND, {&rst_17}}, {RES_AND, {&rst_23}}};
	RESTRICTION_AND_OR rst_25   = {std::size(rst_24), rst_24};
	RESTRICTION rst_26          = {RES_OR, {&rst_25}};

	uint32_t table_id = 0, row_count = 0;
	if (!exmdb_client->load_content_table(dir, CP_ACP, cal_eid, nullptr,
	    TABLE_FLAG_NONOTIFICATIONS, &rst_26, nullptr, &table_id, &row_count))
		return ecRpcFailed;

	auto cl_0 = HX::make_scope_exit([&]() { exmdb_client->unload_table(dir, table_id);});

	proptag_t proptags[] = {
		ptag.apptstartwhole, ptag.apptendwhole, ptag.busystatus,
		ptag.recurring, ptag.apptsubtype, ptag.private_flag,
		ptag.apptstateflags, ptag.location, ptag.reminderset,
		ptag.clipend, PR_SUBJECT, PidTagMid, PR_SENSITIVITY,
	};
	TARRAY_SET rows;
	if (!exmdb_client->query_table(dir, nullptr, CP_ACP, table_id,
	    proptags, 0, row_count, &rows))
		return ecRpcFailed;

	for (size_t i = 0; i < rows.count; ++i) {
		message_content *ctnt = nullptr;
		auto msgid = rows.pparray[i]->get<const eid_t>(PidTagMid);
		if (msgid == nullptr ||
		    !exmdb_client->read_message(dir, nullptr, CP_ACP, *msgid, &ctnt) ||
		    ctnt == nullptr)
			continue;
		std::string uid_buf;
		if (!goid_to_icaluid(ctnt->proplist.get<BINARY>(ptag.globalobjectid), uid_buf))
			continue;
		auto ts = rows.pparray[i]->get<const uint64_t>(ptag.apptstartwhole);
		if (ts == nullptr)
			continue;
		auto start_whole = rop_util_nttime_to_unix(*ts);
		ts = rows.pparray[i]->get<uint64_t>(ptag.apptendwhole);
		if (ts == nullptr)
			continue;
		auto end_whole   = rop_util_nttime_to_unix(*ts);
		auto subject     = rows.pparray[i]->get<char>(PR_SUBJECT);
		auto location    = rows.pparray[i]->get<char>(ptag.location);
		auto flag        = rows.pparray[i]->get<const uint8_t>(ptag.reminderset);
		bool is_reminder = flag != nullptr && *flag != 0;
		bool is_private  = appt_is_private(*rows.pparray[i], ptag);
		/* MS-OXWAVLS v17.0 §3.1.4.1.3.10 */
		bool withhold    = is_private && !see_private;
		std::optional<std::string> id;
		if (withhold)
			subject = location = nullptr;
		else
			id = uid_buf;
		auto inum = rows.pparray[i]->get<const int32_t>(ptag.busystatus);
		int32_t busy_type = inum == nullptr || *inum > olWorkingElsewhere ? 0 : *inum;
		auto num = rows.pparray[i]->get<uint32_t>(ptag.apptstateflags);
		bool is_meeting = num != nullptr && *num & asfMeeting;
		flag = rows.pparray[i]->get<uint8_t>(ptag.recurring);

		// non-recurring appointments
		using FBE = freebusy_event;
		if (flag == nullptr || *flag == 0) {
			fb_data.emplace_back(FBE{
				.start_time = start_whole, .end_time = end_whole,
				.id = std::move(id), .subject = FBE::optnul(subject),
				.location = FBE::optnul(location),
				.busy_status = static_cast<uint32_t>(busy_type),
				.has_details = detailed,
				.is_meeting = is_meeting, .is_recurring = false,
				.is_exception = false, .is_reminderset = is_reminder,
				.is_private = is_private});
			continue;
		}
		// recurring appointments
		auto add_span = [&](time_t span_start, time_t span_end) {
			if (start_time >= 0)
				span_start = std::max(span_start, start_time);
			if (end_time >= 0)
				span_end = std::min(span_end, end_time);
			if (span_end <= span_start)
				return;
			fb_data.emplace_back(FBE{
				.start_time = span_start, .end_time = span_end,
				.id = id, .subject = FBE::optnul(subject),
				.location = FBE::optnul(location),
				.busy_status = static_cast<uint32_t>(busy_type),
				.has_details = detailed,
				.is_meeting = is_meeting, .is_recurring = true,
				.is_exception = false, .is_reminderset = is_reminder,
				.is_private = is_private});
		};
		EXT_PULL ext_pull;
		std::optional<ical_component> tzcom;
		auto bin = ctnt->proplist.get<BINARY>(ptag.timezonestruct);
		if (bin == nullptr || bin->cb == 0) {
			auto zdef = ctnt->proplist.get<const BINARY>(ptag.tzdefrecur);
			if (zdef != nullptr && zdef->cb > 0) {
				auto def = EXT_PULL::bin_to_tzdef(*zdef);
				if (def && !def->rules.empty()) {
					auto &rule = effective_rule(*def);
					TZSTRUCT tz{};
					tz.bias = rule.bias;
					tz.standardbias = rule.standardbias;
					tz.daylightbias = rule.daylightbias;
					tz.standarddate = rule.standarddate;
					tz.daylightdate = rule.daylightdate;
					tz.standardyear = tz.standarddate.year;
					tz.daylightyear = tz.daylightdate.year;
					tzcom = tz_to_vtimezone(1600, "timezone", tz);
				}
			}
		}
		if (bin != nullptr && bin->cb > 0) {
			TZSTRUCT tz;
			ext_pull.init(bin->pb, bin->cb, exmdb_rpc_alloc, EXT_FLAG_UTF16);
			if (ext_pull.g_tzstruct(&tz) == pack_result::ok)
				tzcom = tz_to_vtimezone(1600, "timezone", tz);
			if (!tzcom.has_value())
				mlog(LV_WARN, "W-2748: %s: message %llu: unusable "
					"PidLidTimeZoneStruct, expanding in UTC", dir,
					LLU{msgid->gcv()});
		}

		bin = ctnt->proplist.get<BINARY>(ptag.apptrecur);
		if (bin == nullptr) {
			add_span(start_whole, end_whole);
			continue;
		}
		APPOINTMENT_RECUR_PAT apprecurr;
		ext_pull.init(bin->pb, bin->cb, nullptr, EXT_FLAG_UTF16);
		if (ext_pull.g_apptrecpat(&apprecurr) != pack_result::ok) {
			mlog(LV_WARN, "W-2747: %s: message %llu: unreadable "
				"PidLidAppointmentRecur, reporting the series span as busy",
				dir, LLU{msgid->gcv()});
			/* ClipEnd is the local midnight of the last day */
			auto clip = rows.pparray[i]->get<const uint64_t>(ptag.clipend);
			auto last = end_whole;
			if (end_time >= 0)
				last = clip == nullptr ? end_time :
				       rop_util_nttime_to_unix(*clip) + 2 * 86400 +
				       (end_whole - start_whole);
			add_span(start_whole, last);
			continue;
		}

		std::vector<fb_instance> event_list;
		if (!fb_recur_times(tzcom.has_value() ? &*tzcom : nullptr,
		    start_whole, apprecurr, start_time, end_time, event_list))
			continue;

		for (const auto &event : event_list) {
			if (event.ei == nullptr || event.xe == nullptr) {
				fb_data.emplace_back(FBE{
					.start_time = event.start_time,
					.end_time = event.end_time,
					.id = id, .subject = FBE::optnul(subject),
					.location = FBE::optnul(location),
					.busy_status = static_cast<uint32_t>(busy_type),
					.has_details = detailed,
					.is_meeting = is_meeting, .is_recurring = true,
					.is_exception = false, .is_reminderset = is_reminder,
					.is_private = is_private});
				continue;
			}

			bool ov_meeting  = (event.ei->overrideflags & ARO_MEETINGTYPE) ? event.ei->meetingtype & 1 : is_meeting;
			bool ov_reminder = (event.ei->overrideflags & ARO_REMINDER)    ? event.ei->reminderset == 0 : is_reminder;
			uint32_t ov_busy = (event.ei->overrideflags & ARO_BUSYSTATUS)  ? event.ei->busystatus : busy_type;
			/* A private exception withholds only its own details */
			bool ov_private  = is_private ||
			                   exception_private(*ctnt, ptag, event.orig_start);
			bool ov_withhold = ov_private && !see_private;
			std::optional<std::string> ov_subj, ov_loc;
			if (!ov_withhold && event.ei->overrideflags & ARO_SUBJECT)
				ov_subj = event.xe->subject;
			else if (!ov_withhold && subject != nullptr)
				ov_subj = subject;
			if (!ov_withhold && event.ei->overrideflags & ARO_LOCATION)
				ov_loc = event.xe->location;
			else if (!ov_withhold && location != nullptr)
				ov_loc = location;

			fb_data.emplace_back(FBE{
				.start_time = event.start_time, .end_time = event.end_time,
				.id = ov_withhold ? std::nullopt : id,
				.subject = std::move(ov_subj),
				.location = std::move(ov_loc),
				.busy_status = ov_busy, .has_details = detailed,
				.is_meeting = ov_meeting, .is_recurring = true,
				.is_exception = true, .is_reminderset = ov_reminder,
				.is_private = ov_private});
		}
	}

	cl_0.release();
	if (!exmdb_client->unload_table(dir, table_id))
		/* ignore, there is nothing we could realistically do other than to pass up the error */;

	return ecSuccess;
}

/**
 * Compute the merged free/busy view: one digit per interval from the
 * window start, 0 free, 1 tentative, 2 busy, 3 out of office. Where
 * events overlap, the stronger state wins.
 *
 * @elsewhere_digit: emit 4 for working elsewhere, which ranks between
 * free and tentative. Without it, such time counts as free (EWS).
 */
std::string gromox::fb_merged_view(const std::vector<freebusy_event> &events,
    time_t start, time_t end, time_t step, bool elsewhere_digit)
{
	/* Order the digits by the strength of their state: 0, 4, 1, 2, 3 */
	static constexpr auto rank = [](char c) {
		return c == '4' ? 1 : c == '0' ? 0 : c - '0' + 1;
	};
	std::string merged((end - start + step - 1) / step, '0');
	for (const auto &ev : events) {
		char c = ev.busy_status == olTentative ? '1' :
		         ev.busy_status == olBusy ? '2' :
		         ev.busy_status == olOutOfOffice ? '3' :
		         ev.busy_status == olWorkingElsewhere &&
		         elsewhere_digit ? '4' : '0';
		if (c == '0' || ev.end_time <= ev.start_time ||
		    ev.end_time <= start || ev.start_time >= end)
			continue;
		size_t first = std::max(ev.start_time, start) - start;
		size_t last = std::min(ev.end_time, end) - start;
		first /= step;
		last = (last + step - 1) / step;
		for (auto i = first; i < last; ++i)
			if (rank(c) > rank(merged[i]))
				merged[i] = c;
	}
	return merged;
}
