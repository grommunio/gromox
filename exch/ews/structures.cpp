// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
/**
 * @brief      Implementation of EWS structure methods
 *
 * This file only contains data type logic, the implementation
 * of (de-)serialization functions was moved to serialization.cpp.
 */
#include <algorithm>
#include <climits>
#include <ctime>
#include <iterator>
#include <set>
#include <utility>
#include <libHX/ctype_helper.h>
#include <libHX/string.h>
#include <vmime/header.hpp>
#include <vmime/text.hpp>
#include <gromox/algorithm.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/fileio.h>
#include <gromox/freebusy.hpp>
#include <gromox/ical.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/namedtags.hpp>
#include <gromox/oxcmail.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/util.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/usercvt.hpp>
#include "ews.hpp"
#include "structures.hpp"

using namespace gromox::EWS;
using namespace gromox::EWS::Exceptions;
using namespace gromox::EWS::Structures;
using namespace std::string_literals;
using namespace tinyxml2;

namespace {

/**
 * @brief Convert a GlobalObjectId binary to the EWS UID string.
 *
 * If the GOID wraps a third-party UID (vCal/CalDAV), extract the
 * original string instead of hex-encoding the entire blob.
 */
std::string goid_to_uid(const BINARY &goid_bin)
{
	GLOBALOBJECTID goid;
	EXT_PULL ep;
	ep.init(goid_bin.pb, goid_bin.cb,
	    EWSContext::alloc, 0);
	if (ep.g_goid(&goid) == pack_result::ok) {
		auto tp_uid = goid.third_party_uid();
		if (!tp_uid.empty())
			return tp_uid;
	}
	auto uid = bin2hex(goid_bin.pc, goid_bin.cb);
	HX_strupper(uid.data());
	return uid;
}

/**
 * @brief      Helper struct for property type derivation
 *
 * Provides a mapping from the requested EWS/C++ type to the (likely)
 * corresponding property type (e.g. std::string -> const char*).
 * Fundamental type are mapped automatically, compound types always need an
 * explicit mapping (via template specialization).
 *
 * Note that this is only for convenience and does not provide any type safety.
 *
 * @tparam     T     Requested type
 */
template<typename T> struct _propType {
	using type = typename std::conditional_t<std::is_fundamental_v<T>, T, void>;
};

template<> struct _propType<bool> {using type = uint8_t;};
template<> struct _propType<std::string> {using type = char*;};
template<> struct _propType<sBase64Binary> {using type = BINARY*;};

/**
 * Type alias mapping EWS/C++ type to property type.
 */
template<typename T> using PropType	= typename _propType<T>::type;

/**
 * Type used for the count member of a class.
 */
template<class C>
using count_t = decltype(C::count);

static constexpr uint32_t U_DEFAULT = 0, U_ANON = 0xffffffff;

/**
 * @brief     Access contained value, create if empty
 *
 * @param     container   (Possibly empty) container
 * @param     args        Arguments used for creation if container is empty
 *
 * @return    Reference to contained value
 */
template<typename T, typename... Args>
T& defaulted(std::optional<T>& container, Args&&... args)
{
	return container ? *container : container.emplace(std::forward<Args...>(args)...);
}

/**
 * @brief      Fill field from property
 *
 * @param      prop       Property or nullptr
 * @param      target     Destination variable
 *
 * @tparam     T          Type of the field
 * @tparam     PT         Type of the value contained in the property
 *
 * @return    Reference to target
 */
template<typename T, typename PT=PropType<T>, std::enable_if_t<!std::is_same_v<PT, void>, bool> = true>
std::optional<T>& fromProp(const TAGGED_PROPVAL* prop, std::optional<T>& target)
{
	if (!prop)
		return target;
	if constexpr (std::is_pointer_v<PT>)
		target.emplace(static_cast<PT>(prop->pvalue));
	else
		target.emplace(*static_cast<const PT*>(prop->pvalue));
	return target;
}

/**
 * @brief      Fill field from property
 *
 * @param      prop       Property or nullptr
 * @param      target     Destination variable
 *
 * @tparam     T          Type of the field
 * @tparam     PT         Type of the value contained in the property
 */
template<typename T, typename PT=PropType<T>, std::enable_if_t<!std::is_same_v<PT, void>, bool> = true>
void fromProp(const TAGGED_PROPVAL* prop, T& target)
{
	if (!prop)
		return;
	if constexpr (std::is_pointer_v<PT>)
		target = static_cast<PT>(prop->pvalue);
	else
		target = *static_cast<const PT*>(prop->pvalue);
}

/**
 * @brief      Read time point from property
 *
 * @param      prop    Property or nullptr
 * @param      target  Destination variable
 */
void fromProp(const TAGGED_PROPVAL* prop, std::optional<sTimePoint>& target)
{
	/* OXWSCDATA cannot represent everything that nttime can. */
	static constexpr uint64_t year10000 = 2650467744000000000ULL;
	if (prop == nullptr)
		return;
	auto nt = *static_cast<const uint64_t *>(prop->pvalue);
	if (nt < year10000)
		target.emplace(sTimePoint::fromNT(nt));
}

/**
 * @brief      Get maximum number of contained objects
 *
 * @tparam     C     Container class
 *
 * @return     Maximum number of objects
 */
template<class C>
constexpr size_t max_count()
{
	return std::numeric_limits<count_t<C>>::max();
}

Enum::ResponseTypeType respstatus_to_resptype(uint32_t status)
{
	switch (status) {
	case respOrganized:    return Enum::Organizer;
	case respTentative:    return Enum::Tentative;
	case respAccepted:     return Enum::Accept;
	case respDeclined:     return Enum::Decline;
	case respNotResponded: return Enum::NoResponseReceived;
	default:               return Enum::Unknown;
	}
}

std::optional<Enum::ResponseTypeType> respclass_to_resptype(const std::optional<std::string>& itemClass)
{
	if (!itemClass)
		return std::nullopt;

	const char* cls = itemClass->c_str();
	if (class_match_prefix(cls, "IPM.Schedule.Meeting.Resp.Pos") == 0)
		return Enum::Accept;
	if (class_match_prefix(cls, "IPM.Schedule.Meeting.Resp.Tent") == 0)
		return Enum::Tentative;
	if (class_match_prefix(cls, "IPM.Schedule.Meeting.Resp.Neg") == 0)
		return Enum::Decline;
	if (class_match_prefix(cls, "IPM.Schedule.Meeting.Resp") == 0)
		return Enum::Unknown;

	return std::nullopt;
}

Enum::LegacyFreeBusyType busystatus_to_legacyfb(uint32_t status)
{
	switch (status) {
	case olFree:             return Enum::Free;
	case olTentative:        return Enum::Tentative;
	case olBusy:             return Enum::Busy;
	case olOutOfOffice:      return Enum::OOF;
	case olWorkingElsewhere: return Enum::WorkingElsewhere;
	default:                 return Enum::NoData;
	}
}

Enum::MeetingRequestTypeType meettype_to_mrtype(uint32_t meetingType)
{
	if (meetingType == mtgEmpty)
		return Enum::None;
	if (meetingType & mtgOutOfDate)
		return Enum::Outdated;
	if (meetingType & mtgDelegatorCopy)
		return Enum::PrincipalWantsCopy;
	if (meetingType & mtgInfo)
		return Enum::InformationalUpdate;
	if (meetingType & mtgFull)
		return Enum::FullUpdate;
	if (meetingType == mtgRequest)
		return Enum::NewMeetingRequest;
	return Enum::FullUpdate;
}

/**
 * @brief      Convert STL vector to gromox array
 *
 * The resulting array does not own the content and merely provides a view of
 * the data, acting as a compatibility layer between STL and gromox types.
 *
 * Throws a DispatchError if the destination array type does not have
 * sufficient capacity for the data.
 *
 * @param      data  Data to wrap
 *
 * @tparam     C     Container class
 * @tparam     T     Contained object type
 *
 * @return     Gromox array view of the data
 */
template<class C, typename T>
inline C mkArray(const std::vector<T>& data)
{
	if (data.size() > max_count<C>())
		throw DispatchError(E3099);
	return C{count_t<C>(data.size()), deconst(data.data())};
}

/**
 * @brief      Determine size of the primary property structure
 *
 * Calculates amount of memory to allocate for a given type.
 * Includes only the primary structure used for storage, i.e. the contained
 * type itself for single values and a management structure
 * (e.g. BINARY, X_ARRAY) for complex types. Does not take into account any
 * further necessary allocations.
 *
 * In case of dynamic length types (e.g. PT_UNICODE), returns 0.
 *
 * @param      type  Property type ID
 *
 * @return     Memory requirement of property type
 */
static constexpr size_t typeWidth(proptype_t type)
{
	switch (type) {
	case PT_UNSPECIFIED:  return sizeof(TYPED_PROPVAL);
	case PT_BOOLEAN:      return 1;
	case PT_SHORT:        return 2;
	case PT_LONG:
	case PT_FLOAT:
	case PT_ERROR:        return 4;
	case PT_DOUBLE:
	case PT_CURRENCY:
	case PT_APPTIME:
	case PT_I8:
	case PT_SYSTIME:      return 8;
	case PT_OBJECT:
	case PT_BINARY:       return sizeof(BINARY);
	case PT_CLSID:        return sizeof(GUID);
	case PT_SVREID:       return sizeof(SVREID);
	case PT_SRESTRICTION: return sizeof(RESTRICTION);
	case PT_ACTIONS:      return sizeof(RULE_ACTIONS);
	case PT_MV_SHORT:     return sizeof(SHORT_ARRAY);
	case PT_MV_LONG:      return sizeof(LONG_ARRAY);
	case PT_MV_FLOAT:     return sizeof(FLOAT_ARRAY);
	case PT_MV_DOUBLE:
	case PT_MV_APPTIME:   return sizeof(DOUBLE_ARRAY);
	case PT_MV_CURRENCY:
	case PT_MV_I8:
	case PT_MV_SYSTIME:   return sizeof(LONGLONG_ARRAY);
	case PT_MV_STRING8:
	case PT_MV_UNICODE:   return sizeof(STRING_ARRAY);
	case PT_MV_CLSID:     return sizeof(GUID_ARRAY);
	case PT_MV_BINARY:    return sizeof(BINARY_ARRAY);
	default:              return 0;
	}
}

/**
 * @brief Generate space separated list of days as string
 *
 * @param weekrecur    Bit pattern
 * @param daysofweek   Return string
 *
 * PatternTypeSpecific Week/MonthNth (MS-OXOCAL v22.1 §2.2.1.44.1.4)
 * X  (1 bit): This bit is not used. MUST be zero and MUST be ignored.
 * Sa (1 bit): (0x00000040) The event occurs on Saturday.
 * F  (1 bit): (0x00000020) The event occurs on Friday.
 * Th (1 bit): (0x00000010) The event occurs on Thursday.
 * W  (1 bit): (0x00000008) The event occurs on Wednesday.
 * Tu (1 bit): (0x00000004) The event occurs on Tuesday.
 * M  (1 bit): (0x00000002) The event occurs on Monday.
 * Su (1 bit): (0x00000001) The event occurs on Sunday.
 * unused (3 bytes): These bits are not used. MUST be zero and MUST be ignored.
 * Nth Day of month: (bits M, Tu, W, Th, F, Sa, Su are set) - only rptMonthNth
 * Nth Weekday of month: (bits M, Tu, W, Th, F are set) - only rptMonthNth
 * Nth Weekend of month: (bits Sa, Su are set) - only rptMonthNth
 */
void daysofweek_to_str(const uint32_t& weekrecur, std::string& daysofweek)
{
	switch(weekrecur) {
	case 0x7F:
		daysofweek.append(Enum::Day); return;
	case 0x3E:
		daysofweek.append(Enum::Weekday); return;
	case 0x41:
		daysofweek.append(Enum::WeekendDay); return;
	}
	for (uint8_t wd = 0; wd < 7; ++wd)
		if (weekrecur & (1 << wd))
			daysofweek.append(Enum::DayOfWeekType::Choices[wd]).append(" ");
	// remove trailing space
	if (!daysofweek.empty() && HX_isspace(daysofweek.back()))
		daysofweek.pop_back();
}

/**
 * @brief Get the appointment recurrence pattern structure
 *
 * @param recurData    Recurrence data
 * @return APPOINTMENT_RECUR_PAT Appointment recurrence pattern
 */
static APPOINTMENT_RECUR_PAT getAppointmentRecurPattern(std::string_view sv)
{
	EXT_PULL ext_pull;
	APPOINTMENT_RECUR_PAT apprecurr;
	ext_pull.init(sv.data(), sv.size(), nullptr, EXT_FLAG_UTF16);
	if (ext_pull.g_apptrecpat(&apprecurr) != pack_result::ok)
		throw InputError(E3109);
	return apprecurr;
}

/**
 * @brief Get the recurrence pattern structure
 *
 * @param recurData    Recurrence data
 * @return RECURRENCE_PATTERN Recurrence pattern
 */
RECURRENCE_PATTERN getRecurPattern(const BINARY* recurData)
{
	EXT_PULL ext_pull;
	RECURRENCE_PATTERN recurr;
	ext_pull.init(recurData->pb, recurData->cb, gromox::zalloc, EXT_FLAG_UTF16);
	if (ext_pull.g_recpat(&recurr) != pack_result::ok)
		throw InputError(E3248);
	return recurr;
}

/**
 * @brief Get the Recurrence Pattern object
 *
 * @param recur_pat    Recurrence pattern
 * @return tRecurrencePattern
 */
tRecurrencePattern get_recurrence_pattern(const RECURRENCE_PATTERN& recur_pat)
{
	ical_time itime;
	std::string daysofweek;
	switch (recur_pat.patterntype) {
	case rptMinute:
		if (recur_pat.slidingflag)
			return tDailyRegeneratingPattern(recur_pat.period / 1440);
		return tDailyRecurrencePattern(recur_pat.period / 1440);
	case rptWeek: {
		daysofweek_to_str(recur_pat.pts.weekrecur, daysofweek);
		if (recur_pat.slidingflag)
			return tWeeklyRegeneratingPattern(recur_pat.period);
		return tWeeklyRecurrencePattern(recur_pat.period, daysofweek,
				Enum::DayOfWeekType(static_cast<uint8_t>(recur_pat.firstdow)));
	}
	case rptMonth:
	case rptMonthEnd:
	case rptHjMonth:
	case rptHjMonthEnd: {
		ical_get_itime_from_yearday(1601,
			recur_pat.firstdatetime / 1440 + 1, &itime);
		if (recur_pat.period % 12 != 0) {
			if (recur_pat.slidingflag)
				return tMonthlyRegeneratingPattern(recur_pat.period);
			return tAbsoluteMonthlyRecurrencePattern(recur_pat.period,
				recur_pat.pts.dayofmonth);
		}
		if (recur_pat.slidingflag)
			return tYearlyRegeneratingPattern(recur_pat.period);
		return tAbsoluteYearlyRecurrencePattern(recur_pat.pts.dayofmonth,
				Enum::MonthNamesType(static_cast<uint8_t>(itime.month - 1)));
	}
	case rptMonthNth:
	case rptHjMonthNth: {
		ical_get_itime_from_yearday(1601,
			recur_pat.firstdatetime / 1440 + 1, &itime);
		daysofweek_to_str(recur_pat.pts.weekrecur, daysofweek);
		Enum::DayOfWeekIndexType dayofweekindex(static_cast<uint8_t>(
			recur_pat.pts.monthnth.recurnum - 1));
		if (recur_pat.period % 12 != 0) {
			if (recur_pat.slidingflag)
				return tMonthlyRegeneratingPattern(recur_pat.period);
			return tRelativeMonthlyRecurrencePattern(recur_pat.period,
					daysofweek, dayofweekindex);
		}
		if (recur_pat.slidingflag)
			return tYearlyRegeneratingPattern(recur_pat.period);
		return tRelativeYearlyRecurrencePattern(daysofweek, dayofweekindex,
				Enum::MonthNamesType(static_cast<uint8_t>(itime.month - 1)));
	}
	default:
		throw InputError(E3110);
	}
}

/**
 * @brief Get the Recurrence Range object
 *
 * @param recur_pat    Recurrence pattern
 * @return tRecurrenceRange
 */
tRecurrenceRange get_recurrence_range(const RECURRENCE_PATTERN& recur_pat)
{
	auto startdate = rop_util_rtime_to_unix2(recur_pat.startdate);
	switch (recur_pat.endtype) {
	case IDC_RCEV_PAT_ERB_AFTERNOCCUR:
		return tNumberedRecurrenceRange(startdate, recur_pat.occurrencecount);
	case IDC_RCEV_PAT_ERB_END:
		return tEndDateRecurrenceRange(startdate,
			rop_util_rtime_to_unix2(recur_pat.enddate));
	default:
		return tNoEndRecurrenceRange(startdate);
	}
}

static inline EWS::time_point
rtime_to_tp(const TZDEF *tz, std::chrono::seconds tz_offset, uint32_t rtime)
{
	int32_t off = 0;
	if (tz != nullptr && tz_to_offset(*tz, rop_util_rtime_to_unix(rtime), off))
		return rop_util_rtime_to_unix2(rtime) + std::chrono::minutes(off);
	return rop_util_rtime_to_unix2(rtime) + tz_offset;
}

/**
 * @brief process deleted and modified occurrences
 *
 * @param entryid      Entryid of the master appointment
 * @param apprecurr    Appointment recurrence pattern
 * @param modOccs      Vector containing modified occurrences
 * @param delOccs      Vector containing deleted occurrences
 * @param tz           Recurrence time zone (may be nullptr)
 * @param tz_offset    Timezone offset (UTC minus local) in seconds, used without tz
 */
void process_occurrences(const TAGGED_PROPVAL* entryid, const APPOINTMENT_RECUR_PAT& apprecurr,
	std::vector<tOccurrenceInfoType>& modOccs,
	std::vector<tDeletedOccurrenceInfoType> &delOccs,
	const TZDEF *tz, std::chrono::seconds tz_offset)
{
	/*
	 * A deleted date with an exception for its day is a modified
	 * occurrence. ModifiedInstanceDates holds the new day, which
	 * says nothing about the original one. Older EWS exceptions
	 * carry only the original day, not the time.
	 */
	for (auto di : apprecurr.recur_pat.pdeletedinstancedates) {
		auto ei = std::find_if(apprecurr.pexceptioninfo.cbegin(),
		          apprecurr.pexceptioninfo.cend(),
		          [&](const EXCEPTIONINFO &e) { return e.originalstartdate / 1440 == di / 1440; });
		if (ei != apprecurr.pexceptioninfo.cend()) {
			modOccs.emplace_back(tOccurrenceInfoType({
				sOccurrenceId(*entryid, ei->originalstartdate / 1440 * 1440),
				rtime_to_tp(tz, tz_offset, ei->startdatetime),
				rtime_to_tp(tz, tz_offset, ei->enddatetime),
				rtime_to_tp(tz, tz_offset, di / 1440 * 1440 +
					apprecurr.starttimeoffset)}));
		} else {
			delOccs.emplace_back(tDeletedOccurrenceInfoType{rtime_to_tp(tz, tz_offset,
				di + apprecurr.starttimeoffset)});
		}
	}
}

/**
 * @brief      Build the item preview text
 *
 * Whitespace runs are collapsed and the result is cut after 256
 * characters.
 *
 * @param      text   Plain text body
 */
std::string mkPreview(const char *text)
{
	std::string out;
	size_t chars = 0;
	bool space = false;
	for (; *text != '\0'; ++text) {
		auto c = static_cast<unsigned char>(*text);
		if (HX_isspace(c)) {
			space = !out.empty();
			continue;
		}
		if ((c & 0xC0) != 0x80) {
			/* ASCII character, or the start byte of a multibyte sequence. */
			if (chars + space >= 256)
				break;
			if (space) {
				out += ' ';
				++chars;
				space = false;
			}
			++chars;
		}
		out += c;
	}
	return out;
}

constexpr const char *weekday_names[] =
	{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};

/**
 * @brief      Move the days of a DaysOfWeek list by a number of days
 *
 * Lists with Day, Weekday or WeekendDay cannot be moved and are returned
 * unchanged.
 */
std::string rotate_days(const std::string &list, int days)
{
	std::string out;
	for (const auto &day : gx_split(list, ' ')) {
		if (day.empty())
			continue;
		auto it = std::find_if(std::begin(weekday_names), std::end(weekday_names),
		          [&](const char *n) { return day == n; });
		if (it == std::end(weekday_names))
			return list;
		auto idx = (it - std::begin(weekday_names) + days) % 7;
		if (idx < 0)
			idx += 7;
		if (!out.empty())
			out += ' ';
		out += weekday_names[idx];
	}
	return out;
}

bool has_day(const std::string &list, int wday)
{
	for (const auto &day : gx_split(list, ' '))
		if (day == weekday_names[wday])
			return true;
	return false;
}

}

///////////////////////////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Construct from BINARY pointer
 *
 * @param      bin   Binary data. Must not be nullptr.
 */
sBase64Binary::sBase64Binary(const BINARY *bin) : std::string(*bin)
{}

/**
 * @brief     Initialize binary data from tagged propval
 *
 * Propval type must be PT_BINARY.
 */
sBase64Binary::sBase64Binary(const TAGGED_PROPVAL& tp)
{
	if (PROP_TYPE(tp.proptag) != PT_BINARY)
		throw DispatchError(E3049);
	assign(*static_cast<const BINARY *>(tp.pvalue));
}

/**
 * @brief     Create from (binary) string
 *
 * Does not decode the input but copies it directly.
 *
 * @param    data   Binary data to copy
 */
sBase64Binary::sBase64Binary(std::string &&data)
    noexcept(noexcept(std::string(std::move(data)))) :
	std::string(std::move(data))
{}

/**
 * @brief      Extract item id
 *
 * OccurrenceItemId and RecurringMasterItemId both yield the id of the
 * recurring master.
 *
 * @return     Item id corresponding to the stored variant
 */
tItemId sBaseItemId::itemId() const
{
	const auto& base = asVariant();
	if (std::holds_alternative<tItemId>(base))
		return std::get<tItemId>(base);
	if (std::holds_alternative<tOccurrenceItemId>(base)) {
		const auto& ocid = std::get<tOccurrenceItemId>(base);
		tItemId itemId(ocid.RecurringMasterId, tItemId::ID_GUESS);
		if (itemId.type != tItemId::ID_ITEM)
			throw EWSError::CalendarCannotUseIdForRecurringMasterId(E3478);
		itemId.ChangeKey = ocid.ChangeKey;
		return itemId;
	}
	// must be tReccurrenceMasterId then
	const auto& rmid = std::get<tRecurringMasterItemId>(base);
	tItemId itemId(rmid.OccurrenceId, tItemId::ID_GUESS);
	if (itemId.type != tItemId::ID_OCCURRENCE)
		throw EWSError::CalendarCannotUseIdForOccurrenceId(E3479);
	itemId.Id.resize(itemId.Id.size() - sizeof(uint32_t));
	itemId.type = tItemId::ID_ITEM;
	itemId.ChangeKey = rmid.ChangeKey;
	return itemId;
}

/**
 * @brief      Whether the id addresses a single occurrence
 */
bool sBaseItemId::isOccurrence() const
{
	if (holds_alternative<tOccurrenceItemId>())
		return true;
	auto id = std::get_if<tItemId>(&asVariant());
	return id != nullptr && id->type == tItemId::ID_OCCURRENCE;
}

///////////////////////////////////////////////////////////////////////////////////////////////////

#define TRY(expr, msg, rc) EWSContext::ext_error(expr, msg, rc)

/**
 * @brief      Create attachment ID from message entry ID and index
 */
sAttachmentId::sAttachmentId(const sMessageEntryId& meid, uint32_t num) : sMessageEntryId(meid), attachment_num(num)
{}

/**
 * @brief      Create attachment ID from message entry ID property and index
 */
sAttachmentId::sAttachmentId(const TAGGED_PROPVAL& tp, uint32_t num) : sMessageEntryId(tp), attachment_num(num)
{}

/**
 * @brief      Load attachment id from binary data
 */
sAttachmentId::sAttachmentId(const void* data, uint64_t size)
{
	EXT_PULL ext_pull;
	if (size > UINT32_MAX)
		throw EWSError::InvalidAttachmentId(E3081);
	ext_pull.init(data, size, EWSContext::alloc, 0);
	TRY(ext_pull.g_msg_eid(this), E3146, "ErrorInvalidAttachmentId");
	TRY(ext_pull.g_uint32(&attachment_num), E3147,"ErrorInvalidAttachmentId");
}

/**
 * @brief      Set the timezone id
 *
 * @param      tzid      Timezone to set
 * @param      setTz     Whether to set Id in the (Start|End)TimeZone
 * @param      setTzId   Whether to set (Start|End)TimeZoneId
 */
void sCalendarMeetingRequestCommon::timezoneId(std::string_view tzid, bool setTz, bool setTzId)
{
	if(setTz)
		EndTimeZone = StartTimeZone = tTimeZoneDefinition(tzid);
	if(setTzId)
		EndTimeZoneId = StartTimeZoneId = tzid;
}

/**
 * @brief      Attach the zone rules to (Start|End)TimeZone
 *
 * Exchange returns the periods and transitions with every zone, and
 * the EWS Managed API cannot use one without them. That matters most
 * for "Customized Time Zone", which no client can look up by name.
 *
 * @param      start     PidLidAppointmentTimeZoneDefinitionStartDisplay
 * @param      end       PidLidAppointmentTimeZoneDefinitionEndDisplay
 */
void sCalendarMeetingRequestCommon::timezoneRules(const TZDEF *start,
    const TZDEF *end)
{
	if (start == nullptr)
		start = end;
	if (start != nullptr && StartTimeZone)
		StartTimeZone->rules = start->rules;
	if (end == nullptr) {
		if (start != nullptr && EndTimeZone)
			EndTimeZone->rules = start->rules;
		return;
	}
	if (EndTimeZone) {
		EndTimeZone->Id = end->keyname;
		EndTimeZone->rules = end->rules;
	}
	if (EndTimeZoneId)
		EndTimeZoneId = end->keyname;
}

const std::string &sCalendarMeetingRequestCommon::timezoneId() const
{
	if(StartTimeZoneId)
		return *StartTimeZoneId;
	if(EndTimeZoneId)
		return *EndTimeZoneId;
	if(StartTimeZone)
		return StartTimeZone->Id;
	if(EndTimeZone)
		return EndTimeZone->Id;
	static const std::string empty;
	return empty;
}

/**
 * @brief      Compute the first and last occurrence of a series
 *
 * @param      eid    Entry ID of the recurring master
 * @param      apr    Appointment recurrence pattern
 * @param      tzbin  PidLidAppointmentTimeZoneDefinitionRecur (may be nullptr)
 * @param      start  PR_START_DATE of the master (may be nullptr)
 */
void sCalendarMeetingRequestCommon::firstLastOccurrence(const TAGGED_PROPVAL &eid,
    const APPOINTMENT_RECUR_PAT &apr, const BINARY *tzbin, const uint64_t *start) try
{
	auto &rp = apr.recur_pat;
	auto tzdef = tzbin != nullptr ? EXT_PULL::bin_to_tzdef(*tzbin) : std::nullopt;
	int64_t fixed = 0;
	if (start != nullptr)
		fixed = (rop_util_nttime_to_unix(*start) -
		        rop_util_rtime_to_unix(rp.startdate + apr.starttimeoffset)) / 60;
	auto toUtc = [&](uint32_t rtime) {
		int32_t off = fixed;
		if (tzdef && !tz_to_offset(*tzdef, rop_util_rtime_to_unix(rtime), off))
			off = fixed;
		return rop_util_rtime_to_unix2(rtime) + std::chrono::minutes(off);
	};
	auto mkOcc = [&](uint32_t date) {
		uint32_t ostart = date + apr.starttimeoffset;
		/* Older exceptions only carry the original day */
		for (const auto &ei : apr.pexceptioninfo)
			if (ei.originalstartdate / 1440 == date / 1440)
				return tOccurrenceInfoType(sOccurrenceId(eid, date),
				       toUtc(ei.startdatetime), toUtc(ei.enddatetime), toUtc(ostart));
		return tOccurrenceInfoType(sOccurrenceId(eid, date), toUtc(ostart),
		       toUtc(date + apr.endtimeoffset), toUtc(ostart));
	};

	FirstOccurrence.emplace(mkOcc(nthOccurrenceDate(apr, 1)));
	if (rp.endtype != IDC_RCEV_PAT_ERB_END &&
	    rp.endtype != IDC_RCEV_PAT_ERB_AFTERNOCCUR)
		return;
	if (auto last = lastOccurrenceDate(apr); last != 0)
		LastOccurrence.emplace(mkOcc(last));
} catch (const InputError &) {
	/* pattern type not enumerable */
}

/**
 * @brief      Offset of the frame at a given time
 *
 * @param      t     Time (UTC)
 *
 * @return     Offset in minutes east of UTC
 */
int32_t sRecurrenceFrame::offset(time_t t) const
{
	int32_t b = 0;
	if (tz && tz_to_offset(*tz, t, b))
		return -static_cast<int32_t>(b);
	return bias;
}

/**
 * @brief      Move the recurrence by whole days
 *
 * Monthly and yearly day rules are only moved where they match the start
 * of the range before but not after the move. This is a best guess at
 * whether the client gave them in UTC. DayOfWeekIndex is kept.
 *
 * @param      days  Number of days (may be negative)
 */
void tRecurrenceType::shift(int days)
{
	if (days == 0)
		return;
	auto delta = std::chrono::days(days);
	auto &rangeStart = std::visit([](auto &r) -> time_point & { return r.StartDate; }, RecurrenceRange);
	tm before{}, after{};
	auto ts = clock::to_time_t(rangeStart);
	gmtime_r(&ts, &before);
	rangeStart += delta;
	ts = clock::to_time_t(rangeStart);
	gmtime_r(&ts, &after);
	if (auto r = std::get_if<tEndDateRecurrenceRange>(&RecurrenceRange))
		r->EndDate += delta;
	std::visit([&](auto &p) {
		using T = std::decay_t<decltype(p)>;
		if constexpr (std::is_same_v<T, tWeeklyRecurrencePattern>)
			p.DaysOfWeek = rotate_days(p.DaysOfWeek, days);
		if constexpr (std::is_same_v<T, tRelativeMonthlyRecurrencePattern> ||
		    std::is_same_v<T, tRelativeYearlyRecurrencePattern>) {
			if (has_day(p.DaysOfWeek, before.tm_wday) &&
			    !has_day(p.DaysOfWeek, after.tm_wday))
				p.DaysOfWeek = rotate_days(p.DaysOfWeek, days);
		}
		if constexpr (std::is_same_v<T, tAbsoluteMonthlyRecurrencePattern>) {
			if (p.DayOfMonth == before.tm_mday)
				p.DayOfMonth = after.tm_mday;
		}
		if constexpr (std::is_same_v<T, tAbsoluteYearlyRecurrencePattern>) {
			if (p.DayOfMonth == before.tm_mday && p.Month.index() == before.tm_mon) {
				p.DayOfMonth = after.tm_mday;
				p.Month = Enum::MonthNamesType(static_cast<uint8_t>(after.tm_mon));
			}
		}
		if constexpr (std::is_same_v<T, tRelativeYearlyRecurrencePattern>) {
			if (p.Month.index() == before.tm_mon)
				p.Month = Enum::MonthNamesType(static_cast<uint8_t>(after.tm_mon));
		}
	}, RecurrencePattern);
}

/**
 * @brief      Zone the client gave the range start date with, if any
 */
std::optional<int32_t> tRecurrenceType::startDateZone() const
{
	return std::visit([](const auto &r) { return r.StartDateZone; }, RecurrenceRange);
}

/**
 * @brief      Whether a weekly pattern names a day of the week
 *
 * @param      wday   Day of the week, 0 is Sunday
 */
bool tRecurrenceType::weeklyOn(int wday) const
{
	auto p = std::get_if<tWeeklyRecurrencePattern>(&RecurrencePattern);
	return p != nullptr && has_day(p->DaysOfWeek, wday);
}

/**
 * @brief      Set the zone the range dates are written with
 */
void tRecurrenceType::zone(int32_t z)
{
	std::visit([z](auto &r) { r.StartDateZone = z; }, RecurrenceRange);
	if (auto r = std::get_if<tEndDateRecurrenceRange>(&RecurrenceRange))
		r->EndDateZone = z;
}

/**
 * @brief      Mark the range dates of a stored recurrence with its zone
 *
 * The pattern stays in the item's time zone and the range dates carry its
 * offset on their day, as in Exchange's GetItem responses. Only done for
 * series whose stored start agrees with the item start, so that series
 * written by earlier versions are returned as before.
 *
 * @param      rec     Recurrence in the item's time zone
 * @param      apr     Stored recurrence pattern
 * @param      start   Item start (UTC)
 * @param      tz      Item time zone, if known
 */
static void recurrence_zone(tRecurrenceType &rec,
    const APPOINTMENT_RECUR_PAT &apr, time_t start, const TZDEF *tz)
{
	auto first = rop_util_rtime_to_unix(apr.recur_pat.startdate + apr.starttimeoffset);
	int64_t east = (first - start) / 60;
	if (tz != nullptr) {
		int32_t b = 0;
		if (!tz_to_offset(*tz, start, b) || -b != east)
			return;
	} else if (std::abs(east) > 14 * 60) {
		return;
	}
	rec.zone(east);
	auto r = std::get_if<tEndDateRecurrenceRange>(&rec.RecurrenceRange);
	int32_t b = 0;
	if (r == nullptr || tz == nullptr ||
	    !tz_to_offset(*tz, clock::to_time_t(r->EndDate), b) ||
	    !tz_to_offset(*tz, clock::to_time_t(r->EndDate) + b * 60, b))
		return;
	r->EndDateZone = -b;
}

/**
 * @brief      Collect meetings that overlap or touch this one
 *
 * @param      user   Acting user (for free/busy permissions)
 * @param      dir    Store directory
 * @param      org    X500 organization name of the store
 * @param      goid   PidLidCleanGlobalObjectId of the item itself
 * @param      start  Start of the item
 * @param      end    End of the item
 */
void sCalendarMeetingRequestCommon::loadConflicts(const char *user,
    const char *dir, const char *org, const BINARY *goid, time_t start,
    time_t end)
{
	std::vector<freebusy_event> events;
	/* + 1 to also get the meetings starting at end */
	if (get_freebusy(user, dir, org, start, end + 1, events) != ecSuccess)
		return;
	std::string self;
	if (goid != nullptr)
		self = goid_to_uid(*goid);
	bool selfSeen = false;
	auto &conflicts = ConflictingMeetings.emplace();
	auto &adjacent = AdjacentMeetings.emplace();
	for (const auto &ev : events) {
		/* Private events of others come without ID */
		if (!self.empty() && ev.id ? *ev.id == self :
		    !selfSeen && ev.start_time == start && ev.end_time == end) {
			selfSeen = true;
			continue;
		}
		if (ev.busy_status == olFree)
			continue;
		if (ev.start_time < end && ev.end_time > start)
			conflicts.emplace_back(ev);
		else if (ev.start_time == end || ev.end_time == start)
			adjacent.emplace_back(ev);
	}
	ConflictingMeetingCount.emplace(conflicts.size());
	AdjacentMeetingCount.emplace(adjacent.size());
	if (conflicts.empty())
		ConflictingMeetings.reset();
	if (adjacent.empty())
		AdjacentMeetings.reset();
}

void sCalendarMeetingRequestCommon::update(const sShape &shape)
{
	fromProp(shape.get(NtAppointmentSequence), AppointmentSequenceNumber);
	fromProp(shape.get(NtConferencingType), ConferenceType);
	fromProp(shape.get(NtMeetingDoNotForward), DoNotForwardMeeting);
	fromProp(shape.get(NtAppointmentSubType), IsAllDayEvent);
	if (!IsAllDayEvent && shape.requested(shape.tag(NtAppointmentSubType)))
		IsAllDayEvent.emplace(false);
	fromProp(shape.get(NtConferencingCheck), IsOnlineMeeting);
	fromProp(shape.get(NtRecurring), IsRecurring);
	fromProp(shape.get(PR_RESPONSE_REQUESTED), IsResponseRequested);
	fromProp(shape.get(NtLocation), Location);
	fromProp(shape.get(NtFInvited), MeetingRequestWasSent);
	fromProp(shape.get(NtMeetingWorkspaceUrl), MeetingWorkspaceUrl);
	fromProp(shape.get(NtNetShowUrl), NetShowUrl);
	fromProp(shape.get(NtTimeZoneDescription), TimeZone);
	fromProp(shape.get(NtRecurrencePattern), When);


	/* MS-OXOCAL v22.1 §4.2.2.3: the represented sender organizes */
	const TAGGED_PROPVAL* prop;
	bool repr = shape.get(PR_SENT_REPRESENTING_EMAIL_ADDRESS) != nullptr ||
	            shape.get(PR_SENT_REPRESENTING_SMTP_ADDRESS) != nullptr;
	if ((prop = shape.get(repr ? PR_SENT_REPRESENTING_ADDRTYPE : PR_SENDER_ADDRTYPE)))
		fromProp(prop, defaulted(Organizer).Mailbox.RoutingType);
	if ((prop = shape.get(repr ? PR_SENT_REPRESENTING_EMAIL_ADDRESS : PR_SENDER_EMAIL_ADDRESS)))
		fromProp(prop, defaulted(Organizer).Mailbox.EmailAddress);
	if ((prop = shape.get(repr ? PR_SENT_REPRESENTING_NAME : PR_SENDER_NAME)))
		fromProp(prop, defaulted(Organizer).Mailbox.Name);
	if ((!Organizer || !Organizer->Mailbox.RoutingType ||
	    strcasecmp(Organizer->Mailbox.RoutingType->c_str(), "SMTP") != 0) &&
	    (prop = shape.get(repr ? PR_SENT_REPRESENTING_SMTP_ADDRESS : PR_SENDER_SMTP_ADDRESS))) {
		fromProp(prop, defaulted(Organizer).Mailbox.EmailAddress);
		Organizer->Mailbox.RoutingType = "SMTP";
	}
	/* iCal import leaves the name unset if ORGANIZER has no CN */
	auto sender = shape.get<char>(PR_SENDER_SMTP_ADDRESS);
	if (repr && Organizer && !Organizer->Mailbox.Name &&
	    Organizer->Mailbox.EmailAddress && sender != nullptr &&
	    strcasecmp(sender, Organizer->Mailbox.EmailAddress->c_str()) == 0 &&
	    (prop = shape.get(PR_SENDER_NAME)))
		fromProp(prop, Organizer->Mailbox.Name);

	const uint8_t* u8;
	if ((u8 = shape.get<uint8_t>(NtAppointmentNotAllowPropose)))
		AllowNewTimeProposal.emplace(!*u8);

	const uint32_t* u32;
	if ((u32 = shape.get<uint32_t>(NtAppointmentDuration)))
		Duration.emplace(fmt::format("PT{}M", *u32));
	if((u32 = shape.get<uint32_t>(NtIntendedBusyStatus)))
		IntendedFreeBusyStatus.emplace(busystatus_to_legacyfb(*u32));
	if ((u32 = shape.get<uint32_t>(NtBusyStatus)))
		LegacyFreeBusyStatus.emplace(busystatus_to_legacyfb(*u32));
	/*
	 * Only report what the shape actually loaded. Synthesising values for
	 * absent properties makes an id-only response (e.g. the item echoed
	 * back by UpdateItem) claim the item is not a meeting, which clients
	 * cache and act upon.
	 */
	if ((u32 = shape.get<uint32_t>(NtAppointmentStateFlags))) {
		AppointmentState.emplace(*u32);
		IsMeeting = *u32 & asfMeeting ? TRUE : false;
		IsCancelled = *u32 & asfCanceled ? TRUE : false;
	}
	if ((u32 = shape.get<uint32_t>(NtResponseStatus)))
		MyResponseType.emplace(respstatus_to_resptype(*u32));
	/* Exchange stores these on every item, some clients need them */
	if (!IsCancelled && shape.requested(shape.tag(NtAppointmentStateFlags)))
		IsCancelled = false;
	if (!LegacyFreeBusyStatus && shape.requested(shape.tag(NtBusyStatus)))
		LegacyFreeBusyStatus = Enum::Tentative;
	if (!MyResponseType && shape.requested(shape.tag(NtResponseStatus))) {
		/* Not received means organized by the owner */
		auto st = shape.get<uint32_t>(NtAppointmentStateFlags,
		          sShape::FL_ANY);
		bool rcvd = st != nullptr && *st & asfReceived;
		MyResponseType = respstatus_to_resptype(rcvd ?
		                 respNotResponded : respOrganized);
	}

	const uint64_t* u64;
	if ((u64 = shape.get<uint64_t>(NtAppointmentReplyTime)))
		AppointmentReplyTime.emplace(rop_util_nttime_to_unix2(*u64));
	/* Items that lost the common times still have the whole ones */
	if ((u64 = shape.get<uint64_t>(NtCommonEnd)) ||
	    (u64 = shape.get<uint64_t>(NtAppointmentEndWhole)))
		End.emplace(rop_util_nttime_to_unix2(*u64));
	if ((u64 = shape.get<uint64_t>(NtCommonStart)) ||
	    (u64 = shape.get<uint64_t>(NtAppointmentStartWhole)))
		Start.emplace(rop_util_nttime_to_unix2(*u64));
	if (!Duration && Start && End &&
	    shape.requested(shape.tag(NtAppointmentDuration)))
		Duration.emplace(fmt::format("PT{}M",
			(End->time - Start->time) / std::chrono::minutes(1)));

	auto tzstart = binary_to_tzdef(shape.get<BINARY>(
	               NtAppointmentTimeZoneDefinitionStartDisplay));
	auto tzend = binary_to_tzdef(shape.get<BINARY>(
	             NtAppointmentTimeZoneDefinitionEndDisplay));
	if (tzstart && tzstart->keyname.empty())
		tzstart.reset();
	if (tzend && tzend->keyname.empty())
		tzend.reset();
	const bool split_zones = tzstart && tzend &&
	    tzstart->keyname != tzend->keyname;
	if (split_zones) {
		StartTimeZone = tTimeZoneDefinition(tzstart->keyname);
		EndTimeZone = tTimeZoneDefinition(tzend->keyname);
		StartTimeZoneId = tzstart->keyname;
		EndTimeZoneId = tzend->keyname;
	} else {
		std::string tzid = tzstart ? tzstart->keyname :
		                   tzend ? tzend->keyname : std::string();
		const char *str;
		if (tzid.empty() && (str = shape.get<char>(NtCalendarTimeZone)) != nullptr)
			tzid = str;
		/* A description, not necessarily a zone name */
		if (tzid.empty() && (str = shape.get<char>(NtTimeZoneDescription)) != nullptr)
			tzid = str;
		/* A single all-day item stored at UTC midnight without any zone */
		auto u8allday = shape.get<uint8_t>(NtAppointmentSubType, sShape::FL_ANY);
		if (tzid.empty() && u8allday != nullptr && *u8allday &&
		    shape.get(NtAppointmentRecur) == nullptr &&
		    (shape.requested(shape.tag(NtAppointmentTimeZoneDefinitionStartDisplay)) ||
		    shape.requested(shape.tag(NtAppointmentTimeZoneDefinitionEndDisplay))) &&
		    (u64 = shape.get<uint64_t>(NtCommonStart, sShape::FL_ANY)) != nullptr &&
		    rop_util_nttime_to_unix(*u64) % 86400 == 0)
			tzid = "UTC";
		if (!tzid.empty()) {
			timezoneId(tzid);
			if (!tzstart && !tzend)
				tzstart.emplace(tzid);
		}
	}
	if (tzstart || tzend) {
		for (auto tz : {&tzstart, &tzend}) {
			if (!*tz || tTimeZoneDefinition::usable((*tz)->rules))
				continue;
			auto named = lookup_tz_get_tzdef(
			             (*tz)->keyname.c_str());
			if (named)
				(*tz)->rules = std::move(named->rules);
			else
				(*tz)->rules.clear();
		}
		timezoneRules(tzstart ? &*tzstart : nullptr,
			tzend ? &*tzend : nullptr);
	}

	Enum::CalendarItemTypeType calendarItemType = Enum::Single;
	if ((prop = shape.get(NtAppointmentRecur))) {
		calendarItemType = Enum::RecurringMaster;
		const BINARY* recurData = static_cast<BINARY*>(prop->pvalue);
		if (recurData->cb > 0) {
			auto apprecurr = getAppointmentRecurPattern(*recurData);
			auto& rec = Recurrence.emplace();
			rec.RecurrencePattern = get_recurrence_pattern(apprecurr.recur_pat);
			rec.RecurrenceRange = get_recurrence_range(apprecurr.recur_pat);
			auto entryid_propval = shape.get(PR_ENTRYID);
			if ((shape.special & sShape::Occurrences) && entryid_propval != nullptr)
				firstLastOccurrence(*entryid_propval, apprecurr,
					shape.get<BINARY>(NtAppointmentTimeZoneDefinitionRecur, sShape::FL_ANY),
					shape.get<uint64_t>(PR_START_DATE) != nullptr ?
					shape.get<uint64_t>(PR_START_DATE) :
					shape.get<uint64_t>(NtCommonStart, sShape::FL_ANY));
			auto sp = shape.get<uint64_t>(PR_START_DATE);
			if (!sp)
				sp = shape.get<uint64_t>(NtCommonStart);
			if (sp) {
				auto tzdef = binary_to_tzdef(shape.get<BINARY>(NtAppointmentTimeZoneDefinitionRecur, sShape::FL_ANY));
				recurrence_zone(rec, apprecurr,
					rop_util_nttime_to_unix(*sp), tzdef ? &*tzdef : nullptr);
			}

			// The count of the exceptions (modified and deleted occurrences)
			// is summed in deletedinstancecount
			if (apprecurr.recur_pat.pdeletedinstancedates.size() > 0) {
				std::vector<tOccurrenceInfoType> modOccs;
				std::vector<tDeletedOccurrenceInfoType> delOccs;
				std::chrono::seconds tz_offset{0};
				auto sp2 = shape.get<uint64_t>(PR_START_DATE);
				if (!sp2)
					sp2 = shape.get<uint64_t>(NtCommonStart);
				if (sp2) {
					auto su = rop_util_nttime_to_unix(*sp2);
					auto sl = rop_util_rtime_to_unix(apprecurr.recur_pat.startdate + apprecurr.starttimeoffset);
					tz_offset = std::chrono::seconds(su - sl);
				}
				std::optional<TZDEF> tzdef;
				if (auto bin = shape.get<BINARY>(NtAppointmentTimeZoneDefinitionRecur, sShape::FL_ANY))
					tzdef = EXT_PULL::bin_to_tzdef(*bin);
				if (entryid_propval != nullptr)
					process_occurrences(entryid_propval, apprecurr, modOccs,
						delOccs, tzdef ? &*tzdef : nullptr, tz_offset);
				if (modOccs.size() > 0)
					ModifiedOccurrences.emplace(modOccs);
				if (delOccs.size() > 0)
					DeletedOccurrences.emplace(delOccs);
			}
		}
	}
	if (calendarItemType != Enum::RecurringMaster) {
		bool isSeriesMember = (IsRecurring && *IsRecurring);
		if (!isSeriesMember) {
			const TAGGED_PROPVAL* recurFlag = shape.get(NtRecurring);
			if (recurFlag) {
				if (PROP_TYPE(recurFlag->proptag) == PT_BOOLEAN)
					isSeriesMember = *static_cast<const uint8_t*>(recurFlag->pvalue) != 0;
				else if (PROP_TYPE(recurFlag->proptag) == PT_LONG)
					isSeriesMember = *static_cast<const uint32_t*>(recurFlag->pvalue) != 0;
			}
		}
		if (shape.get(NtExceptionReplaceTime))
			calendarItemType = Enum::Exception;
		else if (isSeriesMember)
			calendarItemType = Enum::Occurrence;
		else
			calendarItemType = Enum::Single;
	}

	CalendarItemType.emplace(calendarItemType);
}


/**
 * @brief      Create occurrence ID from message entry ID property and basedate
 */
sOccurrenceId::sOccurrenceId(const TAGGED_PROPVAL& tp, uint32_t bd) : sMessageEntryId(tp), basedate(bd)
{}

/**
 * @brief      Load occurrence id from binary data
 */
sOccurrenceId::sOccurrenceId(const void* data, uint64_t size)
{
	EXT_PULL ext_pull;
	if (size > UINT32_MAX)
		throw EWSError::InvalidOccurrenceId(E3205);
	ext_pull.init(data, size, EWSContext::alloc, 0);
	TRY(ext_pull.g_msg_eid(this), E3206, "ErrorInvalidOccurrenceId");
	TRY(ext_pull.g_uint32(&basedate), E3207, "ErrorInvalidOccurrenceId");
	/* Ids from ModifiedOccurrences used to carry the start time */
	basedate -= basedate % 1440;
}

/**
 * @brief     Parse entry ID from binary data
 *
 * @param     data     Buffer containing the entry ID
 * @param     size     Size of the buffer
 */
sFolderEntryId::sFolderEntryId(const void* data, uint64_t size)
{
	init(data, size);
}

/**
 * @brief     Parse entry ID from binary data
 *
 * @param     data     Buffer containing the entry ID
 * @param     size     Size of the buffer
 */
void sFolderEntryId::init(const void* data, uint64_t size)
{
	EXT_PULL ext_pull;
	if (size > UINT32_MAX || (data == nullptr && size > 0))
		throw EWSError::InvalidFolderId(E3050);
	if (data == nullptr)
		return;
	ext_pull.init(data, size, EWSContext::alloc, 0);
	TRY(ext_pull.g_folder_eid(this), E3148, "ErrorInvalidFolderId");
}

/**
 * @brief     Retrieve account ID from entry ID
 *
 * @return    User or domain ID (depending on isPrivate())
 */
uint32_t sFolderEntryId::accountId() const
{
	return folder_dbguid.time_low;
}

/**
 * @brief     Retrieve folder ID from entryID
 *
 * @return    Folder ID
 */
eid_t sFolderEntryId::folderId() const
{
	return eid_t(1, rop_util_gc_to_value(folder_gc));
}

/**
 * @brief     Retrieve folder type
 *
 * @return    true if folder is private, false otherwise
 */
bool sFolderEntryId::isPrivate() const
{
	return eid_type == eitLTPrivateFolder;
}

/**
 * @brief     Parse entry ID from binary data
 *
 * @param     data     Buffer containing the entry ID
 * @param     size     Size of the buffer
 */
sMessageEntryId::sMessageEntryId(const void* data, uint64_t size)
{
	init(data, size);
}

/**
 * @brief      Create message entry ID from property
 */
sMessageEntryId::sMessageEntryId(const TAGGED_PROPVAL& tp)
{
	if (PROP_TYPE(tp.proptag) != PT_BINARY)
		throw DispatchError(E3082);
	const BINARY* bin = static_cast<const BINARY*>(tp.pvalue);
	if (bin != nullptr)
		init(bin->pv, bin->cb);
}

/**
 * @brief     Parse entry ID from binary data
 *
 * @param     data     Buffer containing the entry ID
 * @param     size     Size of the buffer
 */
void sMessageEntryId::init(const void* data, uint64_t size)
{
	EXT_PULL ext_pull;
	if (size > UINT32_MAX || (data == nullptr && size > 0))
		throw EWSError::InvalidId(E3050);
	if (data == nullptr)
		return;
	ext_pull.init(data, size, EWSContext::alloc, 0);
	TRY(ext_pull.g_msg_eid(this), E3149, "ErrorInvalidId");
}

/**
 * @brief     Retrieve account ID from entry ID
 *
 * @return    User or domain ID (depending on isPrivate())
 */
uint32_t sMessageEntryId::accountId() const
{
	return folder_dbguid.time_low;
}

/**
 * @brief     Retrieve parent folder ID from entryID
 *
 * @return    folder ID
 */
eid_t sMessageEntryId::folderId() const
{
	return eid_t(1, rop_util_gc_to_value(folder_gc));
}

/**
 * @brief     Retrieve message ID from entryID
 *
 * @return    message ID
 */
eid_t sMessageEntryId::messageId() const
{
	return eid_t(1, rop_util_gc_to_value(message_gc));
}

/**
 * @brief      Set message ID parrt of the entry ID
 *
 * @param      mid   Message ID
 *
 * @return     *this
 */
sMessageEntryId& sMessageEntryId::messageId(eid_t mid)
{
	message_gc = rop_util_get_gc_array(mid);
	return *this;
}

/**
 * @brief     Retrieve message type
 *
 * @return    true if message is private, false otherwise
 */
bool sMessageEntryId::isPrivate() const
{
	return eid_type == eitLTPrivateMessage;
}

#undef TRY

///////////////////////////////////////////////////////////////////////////////////////////////////

/**
 * List of known distinguished folder IDs
 *
 * Must be sorted alphabetically by name.
 */
decltype(sFolderSpec::distNameInfo) sFolderSpec::distNameInfo = {{
    {"archive", PRIVATE_FID_ARCHIVE, true},
    {"calendar", PRIVATE_FID_CALENDAR, true},
    {"conflicts", PRIVATE_FID_CONFLICTS, true},
    {"contacts", PRIVATE_FID_CONTACTS, true},
    {"conversationhistory", PRIVATE_FID_CONVERSATION_HISTORY, true},
    {"deleteditems", PRIVATE_FID_DELETED_ITEMS, true},
    {"drafts", PRIVATE_FID_DRAFT, true},
    {"imcontactlist", PRIVATE_FID_IMCONTACTLIST, true},
    {"inbox", PRIVATE_FID_INBOX, true},
    {"journal", PRIVATE_FID_JOURNAL, true},
    {"junkemail", PRIVATE_FID_JUNK, true},
    {"localfailures", PRIVATE_FID_LOCAL_FAILURES, true},
    {"msgfolderroot", PRIVATE_FID_IPMSUBTREE, true},
    {"notes", PRIVATE_FID_NOTES, true},
    {"outbox", PRIVATE_FID_OUTBOX, true},
    {"publicfoldersroot", PUBLIC_FID_IPMSUBTREE, false},
    {"quickcontacts", PRIVATE_FID_QUICKCONTACTS, true},
    {"recipientcache", PRIVATE_FID_RECIPIENT_CACHE, true},
    {"root", PRIVATE_FID_ROOT, true},
    {"scheduled", PRIVATE_FID_SCHEDULE, true},
    {"sentitems", PRIVATE_FID_SENT_ITEMS, true},
    {"serverfailures", PRIVATE_FID_SERVER_FAILURES, true},
    {"syncissues", PRIVATE_FID_SYNC_ISSUES, true},
    {"tasks", PRIVATE_FID_TASKS, true},
}};

/**
 * @brief     Derive folder specification from distinguished ID
 *
 * @param     folder  Distinguished ID
 */
sFolderSpec::sFolderSpec(const tDistinguishedFolderId& folder)
{
	auto it = std::find_if(distNameInfo.begin(), distNameInfo.end(),
	          [&](const DistNameInfo &elem) { return folder.Id == elem.name; });
	if (it == distNameInfo.end())
		throw EWSError::FolderNotFound(E3051(folder.Id));
	folderId = eid_t(1, it->id);
	location = it->isPrivate ? PRIVATE : PUBLIC;
	if (folder.Mailbox)
		target = folder.Mailbox->EmailAddress;
}

/**
 * @brief     Explicit initialization for direct serialization
 */
sFolderSpec::sFolderSpec(const std::string &t, uint64_t fid) :
	target(t), folderId(fid)
{}

/**
 * @brief      Check whether the folder is a distinguished (fixed ID) folder
 *
 * @return     true if the folder is distinguished, false otherwise
 */
bool sFolderSpec::isDistinguished() const
{
	return eid_t(folderId).gcv() < CUSTOM_EID_BEGIN;
}

const char *sFolderSpec::distinguishedName(uint64_t folder_id)
{
	auto gc = eid_t(folder_id).gcv();
	for (auto &e : distNameInfo)
		if (e.id == gc)
			return e.name;
	return nullptr;
}

/**
 * @brief     Trim target specification according to location
 */
sFolderSpec& sFolderSpec::normalize()
{
	if (location != PUBLIC || !target)
		return *this;
	size_t at = target->find('@');
	if (at == std::string::npos)
		return *this;
	target->erase(0, at + 1);
	return *this;
}

///////////////////////////////////////////////////////////////////////////////

sShape::PropInfo::PropInfo(uint8_t f, const PROPERTY_NAME* n) : name(n), flags(f)
{}

sShape::PropInfo::PropInfo(uint8_t f, const TAGGED_PROPVAL* p) : prop(p), flags(f)
{}

/**
 * @brief      Initialize shape from folder shape
 *
 * @param      shape  Requested shape
 */
sShape::sShape(const tFolderResponseShape& shape)
{
	shape.tags(*this);
}

/**
 * @brief      Initialize shape from item shape
 *
 * @param      shape  Requested shape
 */
sShape::sShape(const tItemResponseShape& shape)
{
	shape.tags(*this);
}

/**
 * @brief      Initialize shape from changes list
 *
 * @param      changes  List of folder changes
 */
sShape::sShape(const tFolderChange& changes)
{
	for (const auto &change : changes.Updates) {
		if (std::holds_alternative<tSetFolderField>(change))
			std::get<tSetFolderField>(change).fieldURI.tags(*this);
		else if (std::holds_alternative<tDeleteFolderField>(change))
			std::get<tDeleteFolderField>(change).fieldURI.tags(*this, false);
		else
			mlog(LV_WARN, "[ews] AppendToFolderField not implemented - ignoring");
	}
}

/**
 * @brief      Initialize shape from changes list
 *
 * @param      changes  List of item changes
 */
sShape::sShape(const tItemChange& changes)
{
	for (const auto &change : changes.Updates) {
		if (std::holds_alternative<tSetItemField>(change))
			std::get<tSetItemField>(change).fieldURI.tags(*this);
		else if (std::holds_alternative<tDeleteItemField>(change))
			std::get<tDeleteItemField>(change).fieldURI.tags(*this, false);
		else
			mlog(LV_WARN, "[ews] AppendToItemField not implemented - ignoring");
	}
}

/**
 * @brief      Initialize shape properties
 *
 * Marks each property as explicitely requested as field.
 *
 * @param      tp     Array of propvals
 */
sShape::sShape(const TPROPVAL_ARRAY& tp)
{
	props.reserve(tp.count);
	for (const auto &prop : tp)
		props.emplace(prop.proptag, PropInfo(FL_FIELD, &prop));
}

/**
 * @brief      Add a tag to the shape
 *
 * @param      tag    Tag ID
 * @param      flags  Shape target flags
 *
 * @return     Reference to self
 */
sShape &sShape::add(proptag_t tag, uint8_t flags)
{
	auto it = props.find(tag);
	if (it == props.end()) {
		if (flags & FL_RM)
			dTags.emplace_back(tag);
		else
			tags.emplace_back(tag);
		it = props.emplace(tag, flags).first;
	}
	it->second.flags |= flags;
	return *this;
}

/**
 * @brief      Add named property to the shape
 *
 * @param      name   Property name
 * @param      type   Property type
 * @param      flags  Shape target flags
 *
 * @return     Reference to self
 */
sShape &sShape::add(const PROPERTY_NAME &name, proptype_t type, uint8_t flags)
{
	names.emplace_back(name);
	namedTags.emplace_back(type);
	nameMeta.emplace_back(flags);
	namedCache.emplace_back(TAGGED_PROPVAL{});
	return *this;
}

/**
 * @brief      Provide array of tags marked for deletion
 *
 * @return     Tag array to delete
 */
PROPTAG_ARRAY sShape::remove() const
{
	return mkArray<PROPTAG_ARRAY>(dTags);
}

/**
 * @brief      Mark a property for deletion
 *
 * Drops a pending write of the same property.
 *
 * @param      tag    Tag to delete
 */
void sShape::remove(proptag_t tag)
{
	std::erase_if(wProps, [=](const TAGGED_PROPVAL &t) {
		return t.proptag == tag;
	});
	if (std::find(dTags.begin(), dTags.end(), tag) == dTags.end())
		dTags.emplace_back(tag);
}

/**
 * @brief      Whether the tag was originally requested
 *
 * @param      tag    Tag to check
 * @param      mask   Flag mask
 *
 * @return     True if the property was requested, false otherwise
 */
bool sShape::requested(proptag_t tag, uint8_t mask) const
{
	auto it = props.find(tag);
	return it != props.end() && (mask == FL_ANY || it->second.flags & mask) &&
	       readable(tag, access);
}

/**
 * @brief      Add property for writing
 *
 * Added properties currently cannot be read/removed and are not registered
 * in the central structure used by `get` due to lack of use cases and
 * significant additional overhead.
 *
 * Does not perform a deep copy of the property, the value must stay valid.
 *
 * @param      tp    Property to add
 */
void sShape::write(const TAGGED_PROPVAL& tp)
{
	/* Currently not needed, but I'll leave this here in case it becomes necessary
    TAGGED_PROPVAL* prop = EWSContext::alloc<TAGGED_PROPVAL>();
	*prop = tp;
	props[tp.proptag].prop = prop; */
	auto it = std::find_if(wProps.begin(), wProps.end(), [&](const TAGGED_PROPVAL& t){return t.proptag == tp.proptag;});
	if (it == wProps.end())
		wProps.emplace_back(tp);
	else
		*it = tp;
}

/**
 * @brief      Add named property for writing
 *
 * Automatically provides the correct tag ID.
 * If the name cannot be found nothing happens.
 *
 * @param      name  Property name
 * @param      tp    Property to add
 */
void sShape::write(const PROPERTY_NAME& name, const TAGGED_PROPVAL& tp)
{
	auto it = ct_find(names, name);
	if (it == names.end()) {
		namedTags.emplace_back(tp.proptag);
		nameMeta.emplace_back(0);
		names.emplace_back(name);
		namedCache.emplace_back(tp);
		return;
	}
	auto index = std::distance(names.begin(), it);
	if (PROP_ID(namedTags[index]) == 0) {
		namedCache[index] = tp;
		return;
	}
	TAGGED_PROPVAL augmented{namedTags[index], tp.pvalue};
	write(augmented);
}

/**
 * @brief      Provide array of properties to write to exmdb
 *
 * @return     Array of properties to write
 */
TPROPVAL_ARRAY sShape::write() const
{
	return mkArray<TPROPVAL_ARRAY>(wProps);
}

/**
 * @brief      Get property that is about to be written
 *
 * @param      tag  Tag of the property
 *
 * @return     Property or nullptr if not present
 */
const TAGGED_PROPVAL *sShape::writes(proptag_t tag) const
{
	auto it = std::find_if(wProps.begin(), wProps.end(), [=](const TAGGED_PROPVAL& tp){return tp.proptag == tag;});
	return it != wProps.end() ? &*it : nullptr;
}

/**
 * @brief      Get property that is about to be written
 *
 * @param      tag  Tag of the property
 *
 * @return     Property or nullptr if not present
 */
const TAGGED_PROPVAL* sShape::writes(const PROPERTY_NAME& name) const
{
	auto it = ct_find(names, name);
	if (it == names.end())
		return nullptr;
	size_t index = std::distance(names.begin(), it);
	if (namedCache.size() == names.size())
		/* Named property IDs have not yet been retrieved */
		return &namedCache[index];
	if (namedTags.size() == names.size())
		/* Named property IDS vae been retrieved */
		return writes(namedTags[index]);
	return nullptr;
}



/**
 * @brief      Reset all properties to unloaded
 *
 * @param      exception  Next item is an exception of the last series master
 */
void sShape::clean(bool exception)
{
	for (auto &entry : props)
		entry.second.prop = nullptr;
	tzWrite = 0;
	tzStartName.clear();
	tzEndName.clear();
	/* A private series makes all of its exceptions private */
	if (exception)
		applySeriesAccess();
	else
		privateItem = false;
	inException = exception;
}

/**
 * @brief      Give the next item the access level of the last series master
 */
void sShape::applySeriesAccess()
{
	privateItem = seriesPrivate;
	access = seriesAccess;
}

/**
 * @brief      Retrieve property by tag
 *
 * @param      tag   Tag ID
 * @param      mask  Mask of flags or FL_ANY
 *
 * @return     Pointer to property or nullptr if not found
 */
const TAGGED_PROPVAL *sShape::get(proptag_t tag, uint8_t mask) const
{
	auto it = props.find(tag);
	if (it == props.end() || (mask != FL_ANY && !(it->second.flags & mask)))
		return nullptr;
	return it->second.prop;
}

/**
 * @brief      Retrieve property by name
 *
 * @param      name  Property name
 * @param      mask  Mask of flags or FL_ANY
 *
 * @return     Pointer to property or nullptr if not found
 */
const TAGGED_PROPVAL* sShape::get(const PROPERTY_NAME& name, uint8_t mask) const
{
	auto it = ct_find(names, name);
	if (it == names.end())
		return nullptr;
	auto index = std::distance(names.begin(), it);
	return get(namedTags[index], mask);
}

/**
 * @brief      Get property data
 *
 * @param      tag   Tag ID
 * @param      mask  Mask of flags or FL_ANY
 *
 * @tparam     T     Property value type
 *
 * @return     Pointer to property value or nullptr if not found
 */
template<typename T> const T *sShape::get(proptag_t tag, uint8_t mask) const
{
	const TAGGED_PROPVAL* prop = get(tag, mask);
	return prop ? static_cast<const T *>(prop->pvalue) : nullptr;
}

template const BINARY *sShape::get<BINARY>(proptag_t, uint8_t) const;

/**
 * @brief      Get property data
 *
 * @param      name  Property name
 * @param      mask  Mask of flags or FL_ANY
 *
 * @tparam     T     Property value type
 *
 * @return     Pointer to property value or nullptr if not found
 */
template<typename T> const T* sShape::get(const PROPERTY_NAME& name, uint8_t mask) const
{
	auto it = ct_find(names, name);
	if (it == names.end())
		return nullptr;
	auto index = std::distance(names.begin(), it);
	return get<T>(namedTags[index], mask);
}

/*
 * Only expressions in structures.cpp can autoinstantiate get(),
 * structures.hpp declared the template as out-of-line.
 * structures.cpp has the definition available so can autoinstantiate,
 * but this does not apply to the other .cpp files. Therefore, some explicit instantiations:
 */
template const char *sShape::get<const char>(proptag_t, uint8_t) const;
template const uint64_t *sShape::get<const uint64_t>(proptag_t, uint8_t) const;
template const BINARY *sShape::get<const BINARY>(const PROPERTY_NAME &, uint8_t) const;

/**
 * @brief      Wrap requested property names
 *
 * @return     The propname array
 */
PROPNAME_ARRAY sShape::namedProperties() const
{
	return PROPNAME_ARRAY{static_cast<uint16_t>(names.size()), deconst(names.data())};
}

/**
 * @brief      Set named property IDs
 *
 * The ID array must have the same count as the stored property names.
 *
 * @param      ids   IDs of the named properties
 *
 * @return     true if successful, false otherwise.
 */
bool sShape::namedProperties(const PROPID_ARRAY& ids)
{
	if (ids.size() != names.size()) // Abort if sizes do not match
		return false;
	size_t namedAdd = 0, namedRm = 0;
	for (auto tag : namedTags) { /* remove all named tags */
		auto it = props.find(tag);
		if (it == props.end())
			continue;
		if (it->second.flags & FL_RM)
			++namedRm;
		else
			++namedAdd;
		props.erase(it);
	}
	if (tags.size() >= namedAdd)
		tags.resize(tags.size()-namedAdd);
	if (dTags.size() >=namedRm)
		dTags.resize(dTags.size()-namedRm);//Truncate named IDs
	for (size_t index = 0; index < names.size(); ++index) { //Add named IDs
		auto tag = PROP_TAG(PROP_TYPE(namedTags[index]), ids[index]);
		namedTags[index] = tag;
		if (!PROP_ID(tag))
			continue;
		if (nameMeta[index] & FL_RM) {
			dTags.emplace_back(tag);
			continue;
		}
		/* A name can be asked for as field and as extended property */
		auto [it, added] = props.emplace(tag,
		                   PropInfo(nameMeta[index], &names[index]));
		if (added)
			tags.emplace_back(tag);
		else
			it->second.flags |= nameMeta[index];
	}
	if (namedCache.size() == namedTags.size()) {
		for (size_t index = 0; index < namedTags.size(); ++index)
			if (namedCache[index].proptag != 0 &&
			    PROP_ID(namedTags[index]) != 0)
				write(names[index], TAGGED_PROPVAL{namedTags[index], namedCache[index].pvalue});
		namedCache.clear();
	}
	return true;
}

/**
 * @brief      Set properties
 *
 * @param      properties  Properties to set
 */
void sShape::properties(const TPROPVAL_ARRAY& properties)
{
	for (const auto &prop : properties)
		props[prop.proptag].prop = &prop;
	deriveSmtp();
	if (rights.has_value())
		redact();
}

/**
 * @brief      Fill in missing SMTP addresses of EX type originators
 */
void sShape::deriveSmtp()
{
	static constexpr proptag_t atags[][3] = {
		{PR_SENDER_ADDRTYPE, PR_SENDER_EMAIL_ADDRESS, PR_SENDER_SMTP_ADDRESS},
		{PR_SENT_REPRESENTING_ADDRTYPE, PR_SENT_REPRESENTING_EMAIL_ADDRESS, PR_SENT_REPRESENTING_SMTP_ADDRESS},
		{PR_RECEIVED_BY_ADDRTYPE, PR_RECEIVED_BY_EMAIL_ADDRESS, PR_RECEIVED_BY_SMTP_ADDRESS},
		{PR_RCVD_REPRESENTING_ADDRTYPE, PR_RCVD_REPRESENTING_EMAIL_ADDRESS, PR_RCVD_REPRESENTING_SMTP_ADDRESS},
	};
	static_assert(std::size(atags) == std::extent_v<decltype(smtpProps)>);
	for (size_t i = 0; i < std::size(atags); ++i) {
		auto it = props.find(atags[i][2]);
		if (it == props.end() || it->second.prop != nullptr)
			continue;
		auto type = get<char>(atags[i][0], FL_ANY);
		auto addr = get<char>(atags[i][1], FL_ANY);
		if (type == nullptr || addr == nullptr || strcasecmp(type, "EX") != 0)
			continue;
		const char *smtp = nullptr;
		if (x500Org != nullptr) {
			auto c = smtpCache.find(addr);
			if (c == smtpCache.end()) {
				std::string user;
				if (cvt_essdn_to_username(addr, x500Org,
				    mysql_adaptor_userid_to_name, user) != ecSuccess)
					user.clear();
				c = smtpCache.emplace(addr, std::move(user)).first;
			}
			if (!c->second.empty())
				smtp = c->second.c_str();
		}
		/* Sender and representee are often the same mailbox */
		auto sender = get<char>(PR_SENDER_EMAIL_ADDRESS, FL_ANY);
		if (smtp == nullptr && i == 1 && sender != nullptr &&
		    strcasecmp(sender, addr) == 0)
			smtp = get<char>(PR_SENDER_SMTP_ADDRESS, FL_ANY);
		if (smtp == nullptr)
			continue;
		smtpProps[i] = TAGGED_PROPVAL{atags[i][2], deconst(smtp)};
		it->second.prop = &smtpProps[i];
	}
}

/**
 * Named properties readable without frightsReadAny. The first one is only
 * readable with frightsFreeBusyDetailed, the second one is not passed on
 * as is, see putExtended().
 */
static const PROPERTY_NAME fbNameList[] = {
	NtLocation, NtAppointmentRecur,
	NtAppointmentStartWhole, NtAppointmentEndWhole,
	NtAppointmentDuration, NtAppointmentSubType, NtRecurring,
	NtRecurrenceType, NtRecurrencePattern, NtBusyStatus,
	NtAppointmentStateFlags, NtCommonStart, NtCommonEnd, NtClipStart,
	NtClipEnd, NtExceptionReplaceTime, NtIsException, NtPrivate,
	NtTimeZone, NtTimeZoneStruct,
	NtAppointmentTimeZoneDefinitionStartDisplay,
	NtAppointmentTimeZoneDefinitionEndDisplay,
	NtAppointmentTimeZoneDefinitionRecur,
	NtGlobalObjectId, NtCleanGlobalObjectId,
};

const PROPNAME_ARRAY sShape::fbNames = {std::size(fbNameList), deconst(fbNameList)};

/**
 * @brief      Limit item contents to what folder rights allow
 *
 * Readers without frightsReadAny only get times and busy status of items.
 * With frightsFreeBusyDetailed, they also get subject and location of
 * items that are not private. Readers who do not see private items only
 * get times and busy status of those, whatever their rights.
 *
 * @param      folderRights  Rights of the reader on the parent folder
 * @param      ids           IDs of fbNames in the store of the folder
 * @param      seesPrivate   Reader sees private items in full
 */
void sShape::restrict(uint32_t folderRights, const PROPID_ARRAY &ids,
    bool seesPrivate)
{
	/* Not after named tags, namedProperties() drops those from the end */
	add(PR_SENSITIVITY);
	privateItem = seriesPrivate = false;
	if (folderRights & frightsGromoxStoreOwner) {
		rights.reset();
		access = seriesAccess = Access::full;
		return;
	}
	rights = folderRights;
	seesPrivateItems = seesPrivate;
	fbIds.clear();
	locationId = recurId = 0;
	if (ids.size() != std::size(fbNameList))
		return;
	locationId = ids[0];
	recurId = ids[1];
	for (size_t i = 1; i < ids.size(); ++i)
		if (ids[i] != 0)
			fbIds.emplace_back(ids[i]);
}

/**
 * @brief      Determine access level of the current item and drop the rest
 */
void sShape::redact()
{
	auto sens = get<const uint32_t>(PR_SENSITIVITY, FL_ANY);
	if (sens != nullptr && *sens == SENSITIVITY_PRIVATE)
		privateItem = true;
	access = privateItem && !seesPrivateItems ? Access::fbsimple :
	         *rights & frightsReadAny ? Access::full :
	         !privateItem && *rights & frightsFreeBusyDetailed ?
	         Access::fbdetail : Access::fbsimple;
	if (!inException) {
		seriesPrivate = privateItem;
		seriesAccess = access;
	}
	if (access == Access::full)
		return;
	for (auto &entry : props)
		if (entry.second.prop != nullptr && !readable(entry.first, access))
			entry.second.prop = nullptr;
}

/**
 * @brief      Returns whether a property is readable at an access level
 */
bool sShape::readable(proptag_t tag, Access level) const
{
	if (level == Access::full)
		return true;
	auto id = PROP_ID(tag);
	if (level == Access::fbdetail) {
		if (id == PROP_ID(PR_SUBJECT) ||
		    id == PROP_ID(PR_NORMALIZED_SUBJECT) ||
		    id == PROP_ID(PR_SUBJECT_PREFIX))
			return true;
		if (locationId != 0 && id == locationId)
			return true;
	}
	static constexpr propid_t fbIdList[] = {
		PROP_ID(PR_ENTRYID), PROP_ID(PR_PARENT_ENTRYID),
		PROP_ID(PR_CHANGE_KEY), PROP_ID(PR_MESSAGE_CLASS),
		PROP_ID(PR_SENSITIVITY), PROP_ID(PR_START_DATE),
		PROP_ID(PR_END_DATE), PROP_ID(PR_MESSAGE_SIZE),
		PROP_ID(PR_CREATION_TIME), PROP_ID(PR_LAST_MODIFICATION_TIME),
		PROP_ID(PidTagMid), PROP_ID(PidTagFolderId),
		PROP_ID(PidTagChangeNumber),
	};
	if (std::find(std::begin(fbIdList), std::end(fbIdList), id) != std::end(fbIdList))
		return true;
	return is_nameprop_id(id) &&
	       std::find(fbIds.begin(), fbIds.end(), id) != fbIds.end();
}

/**
 * @brief      Returns whether the reader may read every property of every item
 */
bool sShape::allReadable() const
{
	return !rights.has_value() ||
	       (*rights & frightsReadAny && seesPrivateItems);
}

/**
 * @brief      Returns in which items a property may be filtered or sorted by
 */
sShape::Query sShape::queryable(proptag_t tag) const
{
	/* No item has a property with ID 0 */
	if (allReadable() || PROP_ID(tag) == 0 ||
	    readable(tag, Access::fbsimple))
		return Query::all;
	/* Private items are at Access::fbsimple here, see redact() */
	auto pubAccess = *rights & frightsReadAny ? Access::full :
	                 *rights & frightsFreeBusyDetailed ? Access::fbdetail :
	                 Access::fbsimple;
	return readable(tag, pubAccess) ? Query::publicOnly : Query::none;
}

/**
 * @brief      Returns the special fields to load for the current item
 */
uint64_t sShape::specials() const
{
	if (access == Access::full)
		return special;
	auto s = special & (Rights | Occurrences | ResponseObjects);
	if (s & Rights && privateItem && !seesPrivateItems)
		s |= Redacted;
	return s;
}

/**
 * @brief      Wrap requested property tag IDs
 *
 * @return     Tag ID array
 */
PROPTAG_ARRAY sShape::proptags() const
{
	return PROPTAG_ARRAY{static_cast<uint16_t>(tags.size()), deconst(tags.data())};
}

/**
 * @brief      Store extended properties
 *
 * @param      extprops  Location to store extended properties in
 */
void sShape::putExtended(std::vector<tExtendedProperty>& extprops) const
{
	for (const auto &prop : props)
		/* Exceptions in the recurrence blob carry subject and location */
		if (prop.second.flags & FL_EXT && prop.second.prop &&
		    (access == Access::full || recurId == 0 ||
		    PROP_ID(prop.first) != recurId))
			extprops.emplace_back(*prop.second.prop,
				prop.second.name ? *prop.second.name : NONAME);
}

/**
 * @brief      Get tag ID from name
 *
 * @param      name  Name to resolve
 *
 * @return     Property tag or 0 if unknown
 */
proptag_t sShape::tag(const PROPERTY_NAME &name) const
{
	auto it = ct_find(names, name);
	return it == names.end() ? 0 : namedTags[std::distance(names.begin(), it)];
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief     Default constructor
 *
 * Initializes given and seen member for deserialization
 */
sSyncState::sSyncState() :
	given(idset::type::id_packed),
	seen(idset::type::id_packed),
	read(idset::type::id_packed),
	seen_fai(idset::type::id_packed)
{}

/**
 * @brief     Deserialize sync state
 *
 * @param     data64  Base64 encoded data
 */
void sSyncState::init(const std::string& data64)
{
	EXT_PULL ext_pull;
	TPROPVAL_ARRAY propvals;

	std::string data = base64_decode(data64);

	seen.clear();
	given.clear();
	read.clear();
	seen_fai.clear();
	if (data.size() <= 16)
		return;
	if (data.size() > UINT32_MAX)
		throw EWSError::InvalidSyncStateData(E3052);
	ext_pull.init(data.data(), data.size(), EWSContext::alloc, EXT_FLAG_WCOUNT);
	if (ext_pull.g_tpropval_a(&propvals) != pack_result::ok)
		return;
	for (const auto &pv : propvals) {
		switch (pv.proptag) {
		case MetaTagIdsetGiven1:
			if (!given.deserialize(*static_cast<const BINARY *>(pv.pvalue)))
				throw EWSError::InvalidSyncStateData(E3053);
			break;
		case MetaTagCnsetSeen:
			if (!seen.deserialize(*static_cast<const BINARY *>(pv.pvalue)))
				throw EWSError::InvalidSyncStateData(E3054);
			break;
		case MetaTagCnsetRead:
			if (!read.deserialize(*static_cast<const BINARY *>(pv.pvalue)))
				throw EWSError::InvalidSyncStateData(E3055);
			break;
		case MetaTagCnsetSeenFAI:
			if (!seen_fai.deserialize(*static_cast<const BINARY *>(pv.pvalue)))
				throw EWSError::InvalidSyncStateData(E3056);
			break;
		case MetaTagReadOffset:
			/* PR_READ, but with long type -> number of read states already delivered */
			readOffset = *static_cast<uint32_t *>(pv.pvalue);
			break;
		}
	}
}

/**
 * @brief      Call convert on all idsets
 */
void sSyncState::convert()
{
	if (!given.convert() || !seen.convert() || !read.convert() || !seen_fai.convert())
			throw DispatchError(E3064);
}

/**
 * @brief     Update sync state with given and seen information
 *
 * @param     given_fids  Ids marked as given
 * @param     lastCn      Change number marked as seen
 */
void sSyncState::update(std::span<const eid_t> given_fids,
    std::span<const eid_t> deleted_fids, uint64_t lastCn)
{
	for (auto pid : deleted_fids)
		given.remove(pid);
	for (auto pid : given_fids)
		if (!given.append(pid))
			throw DispatchError(E3057);
	seen.clear();
	if (lastCn && !seen.append_range(1, 1, eid_t(lastCn).gcv()))
		throw DispatchError(E3058);
}

///////////////////////////////////////////////////////////////////////////////

sTimePoint::sTimePoint(time_point tp) : time(tp)
{}

sTimePoint::sTimePoint(time_point tp, const tSerializableTimeZone& tz) :
    time(tp), offset(tz.offset(tp))
{}

/**
 * @brief     Create time point from date-time string
 *
 * As of 2025-01-27 we have identified 3 different datetime formats sent by
 * the clients.
 * Zulu time (UTC), no DST, no offset:
 * `<t:Start>2024-04-29T19:30:00Z</t:Start>`
 * With the offset information in datetime, additionally a timezone tag:
 * `<t:Start>2024-11-27T13:00:00+01:00</t:Start>`
 * `<t:StartTimeZone Id="W. Europe Standard Time"/>`
 * `<t:EndTimeZone Id="W. Europe Standard Time"/>`
 * Local time with a timezone tag, it's necessary to calculate the offset:
 * `<t:Start>2024-09-25T09:00:00</t:Start>`
 * ```
 * <t:ExtendedProperty>
 *   <t:ExtendedFieldURI PropertyName="CalendarTimeZone" PropertySetId="A7B529B5-4B75-47A7-A24F-20743D6C55CD" PropertyType="String"/>
 *   <t:Value>Europe/Vienna</t:Value>
 * </t:ExtendedProperty>
 * ```
 * `<t:MeetingTimeZone TimeZoneName="W. Europe Standard Time"/>`
 *
 * @throw     DeserializationError   Conversion failed
 *
 * @param     Date-time string
 */
sTimePoint::sTimePoint(const char* dtstr)
{
	if (!dtstr)
		throw EWSError::SchemaValidation(E3150);
	tm t{};
	double seconds = 0;
	int tz_hour = 0, tz_min = 0;
	/* Timezone info is optional, date and time values mandatory */
	if (sscanf(dtstr, "%4d-%02d-%02dT%02d:%02d:%lf%03d:%02d", &t.tm_year,
	    &t.tm_mon, &t.tm_mday, &t.tm_hour, &t.tm_min, &seconds, &tz_hour,
	    &tz_min) < 6)
		throw EWSError::SchemaValidation(E3151);
	t.tm_year -= 1900;
	t.tm_mon -= 1;
	auto timestamp = timegm(&t);
	if (timestamp == static_cast<time_t>(-1))
		throw EWSError::ValueOutOfRange(E3152);
	time = clock::from_time_t(timestamp);
	time += std::chrono::duration_cast<time_point::duration>(std::chrono::duration<double>(seconds)); /* LIBCXX-GRANULARITY */
	offset = std::chrono::minutes(60 * (-tz_hour) + (tz_hour > 0 ? -tz_min : tz_min));
	if (strlen(dtstr) == 19)
		calcOffset = true;
}

/**
 * @brief      Generate time point from NT timestamp
 */
sTimePoint sTimePoint::fromNT(uint64_t timestamp)
{
	return sTimePoint{rop_util_nttime_to_unix2(timestamp)};
}

/**
 * @brief     Convert time point to NT timestamp
 */
uint64_t sTimePoint::toNT() const
{
	auto tmo = std::chrono::time_point_cast<time_point::duration>(time + offset); /* LIBCXX-GRANUALARITY */
	return rop_util_unix_to_nttime(tmo);
}

/**
 * @brief     Whether it's necessary to calculate the offset from timezone
 */
bool sTimePoint::needCalcOffset() const
{
	return calcOffset;
}

///////////////////////////////////////////////////////////////////////////////////////////////////
// Types implementation

tAlternateIdBase::tAlternateIdBase(Enum::IdFormatType format) : Format(format)
{}

tAlternateId::tAlternateId(Enum::IdFormatType format, std::string id, std::string mailbox) :
	tAlternateIdBase(format),
	Id(std::move(id)),
	Mailbox(std::move(mailbox))
{}

tAttachment::tAttachment(const sAttachmentId& aid, const sShape& shape)
{
	AttachmentId.emplace(aid);
	if (!fromProp(shape.get(PR_ATTACH_LONG_FILENAME), Name))
		fromProp(shape.get(PR_DISPLAY_NAME), Name);
	fromProp(shape.get(PR_ATTACH_MIME_TAG), ContentType);
	fromProp(shape.get(PR_ATTACH_CONTENT_ID), ContentId);
	fromProp(shape.get(PR_ATTACH_SIZE), Size);
	fromProp(shape.get(PR_LAST_MODIFICATION_TIME), LastModifiedTime);
	auto flags = shape.get<const uint32_t>(PR_ATTACH_FLAGS);
	if (flags != nullptr && *flags & ATT_MHTML_REF)
		IsInline = true;
}

sAttachment tAttachment::create(const sAttachmentId& aid, sShape&& shape)
{
	auto method = shape.get<const uint32_t>(PR_ATTACH_METHOD);
	if (method != nullptr) {
		switch (*method) {
		case ATTACH_EMBEDDED_MSG:
			return sAttachment(std::in_place_type_t<tItemAttachment>(), aid, std::move(shape));
		case ATTACH_BY_REFERENCE:
			return sAttachment(std::in_place_type_t<tReferenceAttachment>(), aid, std::move(shape));
		}
	}
	return sAttachment(std::in_place_type_t<tFileAttachment>(), aid, std::move(shape));
}

///////////////////////////////////////////////////////////////////////////////


tBaseFolderType::tBaseFolderType(const sShape& shape)
{
	const TAGGED_PROPVAL* prop;
	fromProp(shape.get(PR_CHANGE_KEY), defaulted(FolderId).ChangeKey);
	fromProp(shape.get(PR_CONTAINER_CLASS), FolderClass);
	fromProp(shape.get(PR_CONTENT_COUNT), TotalCount);
	fromProp(shape.get(PR_DISPLAY_NAME), DisplayName);
	fromProp(shape.get(PR_ENTRYID), defaulted(FolderId).Id);
	fromProp(shape.get(PR_FOLDER_CHILD_COUNT), ChildFolderCount);
	if ((prop = shape.get(PR_PARENT_ENTRYID)))
		fromProp(prop, defaulted(ParentFolderId).Id);
	if (auto v64 = shape.get<uint64_t>(PidTagFolderId)) {
		auto dn = sFolderSpec::distinguishedName(*v64);
		if (dn)
			DistinguishedFolderId.emplace(dn);
	}
	shape.putExtended(ExtendedProperty);
}

sFolder tBaseFolderType::create(const sShape& shape)
{
	enum Type : uint8_t { NORMAL, CALENDAR, TASKS, CONTACTS, SEARCH };
	const char* frClass = shape.get<char>(PR_CONTAINER_CLASS, sShape::FL_ANY);
	const uint32_t* frType = shape.get<uint32_t>(PR_FOLDER_TYPE, sShape::FL_ANY);
	Type folderType = NORMAL;
	if (frType && *frType == FOLDER_SEARCH) {
		folderType = SEARCH;
	} else if (frClass) {
		if (class_match_prefix(frClass, "IPF.Appointment") == 0)
			folderType = CALENDAR;
		else if (class_match_prefix(frClass, "IPF.Contact") == 0)
			folderType = CONTACTS;
		else if (class_match_prefix(frClass, "IPF.Task") == 0)
			folderType = TASKS;
	}
	switch (folderType) {
	case CALENDAR:
		return tCalendarFolderType(shape);
	case CONTACTS:
		return tContactsFolderType(shape);
	case SEARCH:
		return tSearchFolderType(shape);
	case TASKS:
		return tTasksFolderType(shape);
	default:
		return tFolderType(shape);
	}
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Create item id from binary data
 *
 * When providing the special IdType `ID_GUESS`, attempts to guess the correct
 * id type from the data. If guessing fails, the type is set to `ID_UNKNOWN`.
 *
 * @param      fEntryID
 * @param t
 */
tBaseItemId::tBaseItemId(const sBase64Binary& fEntryID, IdType t) : type(t)
{
	/* Extra byte is appended for encoding during serialization, prevent reallocation */
	Id.reserve(fEntryID.size() + 1);
	Id = fEntryID;
	if (type == ID_GUESS) {
		switch(Id.size()) {
		case 46: // Size of folder entry ids
			type = ID_FOLDER; break;
		case 70: // Size of message entry ids
			type = ID_ITEM; break;
		case 47: // Tagged folder entry id
		case 71: // Tagged message entry id
		case 75: { // Tagged attachment or occurence id
			char temp = Id.back();
			type = temp < 0 || temp > ID_OCCURRENCE ? ID_UNKNOWN : IdType(temp);
			Id.pop_back();
			break;
		}
		default:
			type = ID_UNKNOWN;
		}
	}
}

/**
 * @brief     Generate serialized string
 *
 * @return    String containing the Id including type marker
 */
std::string tBaseItemId::serializeId() const
{
	IdType t = type;
	if (t == ID_UNKNOWN)
		/* try to guess from entry id size, if that fails, someone forgot to mark the correct type */
		t = Id.size() == 46 ? ID_FOLDER :
		    Id.size() == 70 ? ID_ITEM : throw DispatchError(E3212);
	std::string data;
	data.reserve(Id.size()+1);
	data = Id;
	data.append(1, t);
	return data;
}


tBaseObjectChangedEvent::tBaseObjectChangedEvent(const sTimePoint& ts, std::variant<tFolderId, tItemId>&& oid, tFolderId&& fid) :
    TimeStamp(ts), objectId(std::move(oid)), ParentFolderId(std::move(fid))
{}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Default implementation for paging offset
 *
 * @return     Always 0
 */
uint32_t tBasePagingType::offset(uint32_t) const
{
	return 0;
}

/**
 * @brief      Default implementation for paging restriction
 *
 * @return     Always nullptr.
 */
RESTRICTION* tBasePagingType::restriction(const sGetNameId&) const
{
	return nullptr;
}

/**
 * @brief      Default implementation for paging update. Does nothing.
 */
void tBasePagingType::update(tFindResponsePagingAttributes&, uint32_t, uint32_t) const
{}


///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Create gromox event mask from event list
 *
 * @return gromox event mask
 *
 * @todo actual implementation...
 */
uint16_t tBaseSubscriptionRequest::eventMask() const
{
	uint16_t res = 0;
	for (auto event : EventTypes)
		switch(event.index()) {
		case 0: // CopiedEvent
			res |= fnevObjectCopied; break;
		case 1: // CreatedEvent
			res |= fnevObjectCreated; break;
		case 2: // DeletedEvent
			res |= fnevObjectDeleted; break;
		case 3: // ModifiedEvent
			res |= fnevObjectModified; break;
		case 4: // MovedEvent
			res |= fnevObjectMoved; break;
		case 5: // NewMailEvent
			res |= fnevNewMail; break;
		}
	return res;
}

///////////////////////////////////////////////////////////////////////////////
tTask::tTask(const sShape& shape) : tItem(shape)
{
	tTask::update(shape);
}

void tTask::update(const sShape& shape)
{
	tItem::update(shape);
	const TAGGED_PROPVAL* prop;
	fromProp(shape.get(NtTaskActualEffort), ActualWork);
	fromProp(shape.get(NtBilling), BillingInformation);
	if ((prop = shape.get(NtCompanies)) && PROP_TYPE(prop->proptag) == PT_MV_UNICODE) {
		const STRING_ARRAY* companies = static_cast<const STRING_ARRAY*>(prop->pvalue);
		Companies.emplace(companies->count);
		char** src = companies->ppstr;
		for (std::string &dest : *Companies)
			dest = *src++;
	}
	if ((prop = shape.get(NtTaskDateCompleted)))
		CompleteDate.emplace(rop_util_nttime_to_unix2(*static_cast<const uint64_t*>(prop->pvalue)));
	if ((prop = shape.get(NtTaskDueDate)))
		DueDate.emplace(rop_util_nttime_to_unix2(*static_cast<const uint64_t*>(prop->pvalue)));
	if ((prop = shape.get(NtTaskStartDate)))
		StartDate.emplace(rop_util_nttime_to_unix2(*static_cast<const uint64_t*>(prop->pvalue)));
	fromProp(shape.get(NtTaskComplete), IsComplete);
	fromProp(shape.get(NtTaskFRecurring), IsRecurring);
	if (!IsRecurring && shape.requested(shape.tag(NtTaskFRecurring)))
		IsRecurring.emplace(false);
	fromProp(shape.get(NtMileage), Mileage);
	fromProp(shape.get(NtTaskOwner), Owner);
	fromProp(shape.get(NtPercentComplete), PercentComplete);
	if (PercentComplete)
		*PercentComplete *= 100.0;
	else if (shape.requested(shape.tag(NtPercentComplete)))
		PercentComplete.emplace(0);
	if ((prop = shape.get(NtTaskStatus))) {
		const uint32_t* taskStatus = static_cast<const uint32_t*>(prop->pvalue);
		Enum::TaskStatusType statusType = Enum::NotStarted;
		switch (*taskStatus) {
			case tsvInProgress: statusType = Enum::InProgress; break;
			case tsvComplete:   statusType = Enum::Completed; break;
			case tsvWaiting:    statusType = Enum::WaitingOnOthers; break;
			case tsvDeferred:   statusType = Enum::Deferred; break;
		}
		Status.emplace(statusType);
	} else if (shape.requested(shape.tag(NtTaskStatus))) {
		Status.emplace(Enum::NotStarted);
	}
	fromProp(shape.get(NtTaskEstimatedEffort), TotalWork);
	if ((prop = shape.get(NtTaskRecurrence))) {
		const BINARY* recurData = static_cast<BINARY*>(prop->pvalue);
		if (recurData->cb > 0) {
			RECURRENCE_PATTERN recurr = getRecurPattern(recurData);
			auto& rec = Recurrence.emplace();
			rec.TaskRecurrencePattern = get_recurrence_pattern(recurr);
			rec.RecurrenceRange = get_recurrence_range(recurr);
		}
	}
}

///////////////////////////////////////////////////////////////////////////////
tCalendarItem::tCalendarItem(const sShape& shape) : tItem(shape)
{
	tCalendarItem::update(shape);
}

void tCalendarItem::update(const sShape& shape)
{
	tItem::update(shape);
	sCalendarMeetingRequestCommon::update(shape);
	/* Not received means organized by the owner */
	if (shape.specials() & sShape::IsOrganizer) {
		auto org = shape.get<uint8_t>(NtCalendarIsOrganizer, sShape::FL_ANY);
		auto st = shape.get<uint32_t>(NtAppointmentStateFlags, sShape::FL_ANY);
		/* An exception without either keeps the value of its series */
		if (org != nullptr || st != nullptr || !IsOrganizer)
			IsOrganizer.emplace(org != nullptr ? *org != 0 :
			                    st == nullptr || !(*st & asfReceived));
	}

	const TAGGED_PROPVAL* prop;
	if ((prop = shape.get(NtGlobalObjectId))) {
		const BINARY *goid = static_cast<BINARY *>(prop->pvalue);
		if (goid->cb > 0)
			UID.emplace(goid_to_uid(*goid));
	}

	if ((prop = shape.get(NtExceptionReplaceTime))) {
		RecurrenceId.emplace(rop_util_nttime_to_unix2(*static_cast<const uint64_t*>(prop->pvalue)));
		OriginalStart = RecurrenceId;
	}

	if ((prop = shape.get(PR_CREATION_TIME)))
		fromProp(prop, DateTimeStamp);
	else
		fromProp(shape.get(PR_LOCAL_COMMIT_TIME), DateTimeStamp);
}

/**
 * @brief      Set calendar item's datetime fields from written properties
 *             depending on their values
 *
 * @param      shape   Shape to update with generated fields
 */
void tCalendarItem::setDatetimeFields(sShape& shape)
{
	int32_t startOffset = 0, endOffset = 0;
	std::optional<uint64_t> startTime, endTime;
	fromProp(shape.writes(NtCommonStart), startTime);
	fromProp(shape.writes(NtCommonEnd), endTime);
	/* "blobs" and "offsets" are TZ_START and TZ_END masks of the sides they touch */
	auto set_zone = [&](const std::string &name, uint8_t blobs, uint8_t offsets) {
		auto buf = ianatz_to_tzdef(name.c_str());
		if (buf == nullptr)
			buf = wintz_to_tzdef(name.c_str());
		if (buf == nullptr)
			return;
		size_t len = buf->size();
		if (len > UINT32_MAX)
			throw InputError(E3293);
		BINARY *tmp_bin = EWSContext::construct<BINARY>(BINARY{static_cast<uint32_t>(buf->size()),
			{deconst(buf->data())}});
		bool to_start = blobs & sShape::TZ_START;
		bool to_end = blobs & sShape::TZ_END;
		if (to_start)
			shape.write(NtAppointmentTimeZoneDefinitionStartDisplay,
				TAGGED_PROPVAL{PT_BINARY, tmp_bin});
		if (to_end)
			shape.write(NtAppointmentTimeZoneDefinitionEndDisplay,
				TAGGED_PROPVAL{PT_BINARY, tmp_bin});
		if (to_start)
			shape.write(NtAppointmentTimeZoneDefinitionRecur,
				TAGGED_PROPVAL{PT_BINARY, tmp_bin});
		auto tzdef = EXT_PULL::bin_to_tzdef(*buf);
		if (!tzdef)
			throw EWSError::InternalServerError(E3294);
		/*
		 * Write PidLidTimeZoneStruct for freebusy and
		 * recurrence expansion code.
		 */
		if (to_start && tzdef->rules.size() > 0) {
			TZSTRUCT tzs{};
			auto &rule = tzdef->rules.back();
			tzs.bias = rule.bias;
			tzs.daylightbias = rule.daylightbias;
			tzs.standarddate = rule.standarddate;
			tzs.daylightdate = rule.daylightdate;
			tzs.standardyear = tzs.standarddate.year;
			tzs.daylightyear = tzs.daylightdate.year;
			auto tzdata = EWSContext::alloc<char>(48);
			EXT_PUSH ep;
			if (ep.init(tzdata, 48, 0) &&
			    ep.p_tzstruct(tzs) == pack_result::ok)
				shape.write(NtTimeZoneStruct,
					TAGGED_PROPVAL{PT_BINARY,
					EWSContext::construct<BINARY>(
					BINARY{ep.m_offset, {tzdata}})});
		}
		auto& op = shape.offsetProps;
		auto tag = shape.tag(NtCommonStart);
		if ((offsets & sShape::TZ_START) && tag != 0 &&
		    startTime.has_value() && ct_contains(op, tag))
			tz_to_offset(*tzdef, rop_util_nttime_to_unix(startTime.value()), startOffset);
		tag = shape.tag(NtCommonEnd);
		if ((offsets & sShape::TZ_END) && tag != 0 &&
		    endTime.has_value() && ct_contains(op, tag))
			tz_to_offset(*tzdef, rop_util_nttime_to_unix(endTime.value()), endOffset);
	};
	if (shape.tag(NtCalendarTimeZone) != 0) {
		std::optional<std::string> calTimezone;
		fromProp(shape.writes(NtCalendarTimeZone), calTimezone);
		if (calTimezone.has_value()) {
			constexpr uint8_t both = sShape::TZ_START | sShape::TZ_END;
			auto side = shape.tzWrite;
			/*
			 * An update that names both zones holds both names,
			 * but only the last one reached NtCalendarTimeZone.
			 */
			if ((side & both) == both && !shape.tzStartName.empty() &&
			    !shape.tzEndName.empty() &&
			    shape.tzStartName != shape.tzEndName) {
				set_zone(shape.tzStartName, sShape::TZ_START, sShape::TZ_START);
				set_zone(shape.tzEndName, sShape::TZ_END, sShape::TZ_END);
			} else {
				set_zone(calTimezone.value(), side == 0 ? both : side, both);
			}
		}
	}

	/* Only rewrite what the client set, not a deleted field */
	/* Minutes to NT ticks in 64 bits: 32 are full after 214 seconds */
	static constexpr int64_t ticks_per_minute = 600000000;
	if (startTime.has_value()) {
		auto start = EWSContext::construct<uint64_t>(*startTime + startOffset * ticks_per_minute);
		shape.write(NtCommonStart, TAGGED_PROPVAL{PT_SYSTIME, start});
		shape.write(NtAppointmentStartWhole, TAGGED_PROPVAL{PT_SYSTIME, start});
		shape.write(TAGGED_PROPVAL{PR_START_DATE, start});
	}
	if (endTime.has_value()) {
		auto end = EWSContext::construct<uint64_t>(*endTime + endOffset * ticks_per_minute);
		shape.write(NtCommonEnd, TAGGED_PROPVAL{PT_SYSTIME, end});
		shape.write(NtAppointmentEndWhole, TAGGED_PROPVAL{PT_SYSTIME, end});
		shape.write(TAGGED_PROPVAL{PR_END_DATE, end});
	}
}


///////////////////////////////////////////////////////////////////////////////

static bool date_ok(const SYSTEMTIME &t)
{
	return t.year == 0 && t.month >= 1 && t.month <= 12 &&
	       t.dayofweek >= 0 && t.dayofweek <= 6 &&
	       t.day >= 1 && t.day <= 5 &&
	       t.hour >= 0 && t.hour <= 23 &&
	       t.minute >= 0 && t.minute <= 59;
}

static bool bias_ok(int32_t b, int32_t max_bias)
{
	return b >= -max_bias && b <= max_bias;
}

tServerTimeZone::tServerTimeZone(TZDEF &&t, bool f) : tz(std::move(t)), full(f)
{}

/**
 * @brief      Whether the rules can be written as EWS transitions
 *
 * The rules may come from a client-supplied TZDEF blob.
 */
bool tTimeZoneDefinition::usable(const std::vector<TZRULE> &rules)
{
	static constexpr size_t max_rules = 64;
	static constexpr int32_t max_bias = 24 * 60;
	if (rules.empty() || rules.size() > max_rules)
		return false;
	for (size_t i = 0; i < rules.size(); ++i) {
		const auto &r = rules[i];
		if (i > 0 && (r.year <= rules[i-1].year ||
		    r.year < 1 || r.year > 9999))
			return false;
		if (!bias_ok(r.bias, max_bias) || !bias_ok(r.standardbias, max_bias) ||
		    !bias_ok(r.daylightbias, max_bias))
			return false;
		if (r.standarddate.month != 0 && r.daylightdate.month != 0 &&
		    (!date_ok(r.standarddate) || !date_ok(r.daylightdate)))
			return false;
	}
	return true;
}

///////////////////////////////////////////////////////////////////////////////

tConflictingMeeting::tConflictingMeeting(const freebusy_event &ev) :
	Subject(ev.subject), Start(clock::from_time_t(ev.start_time)),
	End(clock::from_time_t(ev.end_time)),
	LegacyFreeBusyStatus(busystatus_to_legacyfb(ev.busy_status)),
	Location(ev.location), uid(ev.id.value_or(""))
{}

///////////////////////////////////////////////////////////////////////////////

tCalendarEvent::tCalendarEvent(const freebusy_event& fb_event,
    bool include_details) :
	StartTime(clock::from_time_t(fb_event.start_time)),
	EndTime(clock::from_time_t(fb_event.end_time))
{
	switch (fb_event.busy_status) {
		case olFree:             BusyType = "Free"; break;
		case olTentative:        BusyType = "Tentative"; break;
		case olBusy:             BusyType = "Busy"; break;
		case olOutOfOffice:      BusyType = "OOF"; break;
		case olWorkingElsewhere: BusyType = "WorkingElsewhere"; break;
		default:                 BusyType = "NoData"; break;
	}

	if (!include_details || !fb_event.has_details)
		return;

	auto &details = CalendarEventDetails.emplace();
	if (fb_event.id)
		details.ID = *fb_event.id;
	if (fb_event.subject)
		details.Subject = *fb_event.subject;
	if (fb_event.location)
		details.Location = *fb_event.location;
	details.IsMeeting     = fb_event.is_meeting;
	details.IsRecurring   = fb_event.is_recurring;
	details.IsException   = fb_event.is_exception;
	details.IsReminderSet = fb_event.is_reminderset;
	details.IsPrivate     = fb_event.is_private;
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Cerate restriction to filter by date
 *
 * @param      time      Timestamp to filter by
 * @param      op        relop::ge for the beginning of the time range,
 *                       relop::lt or relop::le for its end
 * @param      getId     Function to retrieve named property IDs
 *
 * @return     Pointer to restriction or nullptr if no condition is set
 */
RESTRICTION* tCalendarView::datefilter(const sTimePoint& time, enum relop op, const sGetNameId& getId)
{
	static const PROPERTY_NAME startName = {MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole, nullptr},
		endName = {MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole, nullptr};
	// Counterintuitive: the window start is tested against the end of
	// the event and vice versa
	const PROPERTY_NAME &tagName = op == relop::ge ? endName : startName;
	RESTRICTION* res = EWSContext::construct<RESTRICTION>();
	res->rt = mapi_rtype::property;
	res->prop = EWSContext::construct<RESTRICTION_PROPERTY>();
	res->prop->relop = op;
	res->prop->proptag = res->prop->propval.proptag = PROP_TAG(PT_SYSTIME, getId(tagName));
	res->prop->propval.pvalue = EWSContext::construct<uint64_t>(time.toNT());
	return res;
}

/**
 * @brief      Generate restriction to filter by event time
 *
 * New restriction is stack allocated and must not be freed manually.
 *
 * @return     Pointer to restriction or nullptr if no condition is set
 */
/**
 * @brief      Generate restriction matching recurring masters touching the view
 *
 * The start/end filters of datefilter() compare against
 * PidLidAppointmentStartWhole/EndWhole, which on a recurring master describe
 * the *first* occurrence only. A series whose first occurrence predates the
 * requested window is therefore dropped before expansion can ever see it.
 *
 * This adds the series itself as a candidate:
 *
 *   recurring == 1 && exist(appointmentrecur) &&
 *   apptstartwhole <= windowEnd + slack &&
 *   (!exist(clipend) || clipend >= windowStart - slack)
 *
 * PidLidClipEnd marks the end of the whole series (absent for an open-ended
 * one), but only as the midnight of its last day, and an exception may be
 * moved before the first or past the last slot. The filter is therefore
 * deliberately permissive: it only has to avoid dropping a series, because
 * expandOccurrences() afterwards decides per occurrence. Without the blob
 * there is nothing to expand, so such an item is left to the plain date
 * filter.
 *
 * New restriction is stack allocated and must not be freed manually.
 *
 * @param      getId   Function to retrieve named property IDs
 *
 * @return     Pointer to restriction or nullptr if no window is set
 */
RESTRICTION* tCalendarView::recurfilter(const sGetNameId& getId) const
{
	/* A day for ClipEnd granularity, a day for the zone, and some leeway */
	static constexpr uint64_t slack = 7ULL * 86400 * 10000000;
	static const PROPERTY_NAME recurName = {MNID_ID, PSETID_Appointment, PidLidRecurring, nullptr},
		blobName = {MNID_ID, PSETID_Appointment, PidLidAppointmentRecur, nullptr},
		clipEndName = {MNID_ID, PSETID_Appointment, PidLidClipEnd, nullptr},
		startName = {MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole, nullptr};
	if (!StartDate && !EndDate)
		return nullptr;

	/* recurring == 1 */
	auto recurTag = PROP_TAG(PT_BOOLEAN, getId(recurName));
	auto isRecur = EWSContext::construct<RESTRICTION>();
	isRecur->rt = mapi_rtype::property;
	isRecur->prop = EWSContext::construct<RESTRICTION_PROPERTY>();
	isRecur->prop->relop = relop::eq;
	isRecur->prop->proptag = isRecur->prop->propval.proptag = recurTag;
	isRecur->prop->propval.pvalue = EWSContext::construct<uint8_t>(1);
	auto hasBlob = EWSContext::construct<RESTRICTION>();
	hasBlob->rt = mapi_rtype::exist;
	hasBlob->exist = EWSContext::construct<RESTRICTION_EXIST>();
	hasBlob->exist->proptag = PROP_TAG(PT_BINARY, getId(blobName));

	/* apptstartwhole <= windowEnd (first occurrence starts before view ends) */
	RESTRICTION *startsBefore = nullptr;
	if (EndDate) {
		startsBefore = EWSContext::construct<RESTRICTION>();
		startsBefore->rt = mapi_rtype::property;
		startsBefore->prop = EWSContext::construct<RESTRICTION_PROPERTY>();
		startsBefore->prop->relop = relop::le;
		startsBefore->prop->proptag = startsBefore->prop->propval.proptag =
			PROP_TAG(PT_SYSTIME, getId(startName));
		startsBefore->prop->propval.pvalue = EWSContext::construct<uint64_t>(EndDate->toNT() + slack);
	}

	/* !exist(clipend) || clipend >= windowStart */
	RESTRICTION *notEnded = nullptr;
	if (StartDate) {
		auto clipTag = PROP_TAG(PT_SYSTIME, getId(clipEndName));
		auto hasClip = EWSContext::construct<RESTRICTION>();
		hasClip->rt = mapi_rtype::exist;
		hasClip->exist = EWSContext::construct<RESTRICTION_EXIST>();
		hasClip->exist->proptag = clipTag;
		auto noClip = EWSContext::construct<RESTRICTION>();
		noClip->rt = mapi_rtype::r_not;
		noClip->xnot = EWSContext::construct<RESTRICTION_NOT>();
		noClip->xnot->res = std::move(*hasClip);

		auto clipLate = EWSContext::construct<RESTRICTION>();
		clipLate->rt = mapi_rtype::property;
		clipLate->prop = EWSContext::construct<RESTRICTION_PROPERTY>();
		clipLate->prop->relop = relop::ge;
		clipLate->prop->proptag = clipLate->prop->propval.proptag = clipTag;
		clipLate->prop->propval.pvalue = EWSContext::construct<uint64_t>(
			StartDate->toNT() > slack ? StartDate->toNT() - slack : 0);
		notEnded = tRestriction::any(noClip, clipLate);
	}

	return tRestriction::all(tRestriction::all(tRestriction::all(isRecur,
	       hasBlob), startsBefore), notEnded);
}

RESTRICTION* tCalendarView::restriction(const sGetNameId& getId) const
{
	/* EndDate is exclusive, except in a zero-length view */
	auto end_op = relop::lt;
	if (StartDate && EndDate && StartDate->toNT() == EndDate->toNT())
		end_op = relop::le;
	auto startRes = StartDate ? datefilter(*StartDate, relop::ge, getId) : nullptr;
	auto endRes = EndDate ? datefilter(*EndDate, end_op, getId) : nullptr;
	return tRestriction::any(tRestriction::all(startRes, endRes), recurfilter(getId));
}

///////////////////////////////////////////////////////////////////////////////

static bool has_calendar_events(const Enum::FreeBusyViewType &view)
{
	return view == "FreeBusy" || view == "FreeBusyMerged" ||
	       view == "Detailed" || view == "DetailedMerged";
}

static bool has_calendar_details(const Enum::FreeBusyViewType &view)
{
	return view == "Detailed" || view == "DetailedMerged";
}

bool tFreeBusyViewOptions::merged() const
{
	return RequestedView && (*RequestedView == "MergedOnly" ||
	       *RequestedView == "FreeBusyMerged" ||
	       *RequestedView == "DetailedMerged");
}

int32_t tFreeBusyViewOptions::interval() const
{
	return MergedFreeBusyIntervalInMinutes.value_or(30);
}

/**
 * One digit per interval from the window start: 0 free, 1 tentative,
 * 2 busy, 3 out of office.
 */
static std::string merged_freebusy(const std::vector<freebusy_event> &events,
    time_t start, time_t end, time_t step)
{
	std::string merged((end - start + step - 1) / step, '0');
	for (const auto &ev : events) {
		char c = ev.busy_status == olTentative ? '1' :
		         ev.busy_status == olBusy ? '2' :
		         ev.busy_status == olOutOfOffice ? '3' : '0';
		if (c == '0' || ev.end_time <= ev.start_time ||
		    ev.end_time <= start || ev.start_time >= end)
			continue;
		size_t first = std::max(ev.start_time, start) - start;
		size_t last = std::min(ev.end_time, end) - start;
		first /= step;
		last = (last + step - 1) / step;
		for (auto i = first; i < last; ++i)
			merged[i] = std::max(merged[i], c);
	}
	return merged;
}

tFreeBusyView::tFreeBusyView(const char *username, const char *dir,
    const char *org, time_t start_time, time_t end_time,
    const tFreeBusyViewOptions &options)
{
	std::vector<freebusy_event> fb_data;
	auto err = get_freebusy(username, dir, org, start_time, end_time, fb_data);
	if (err == ecAccessDenied)
		throw EWSError::NoFreeBusyAccess(E3627);
	if (err != ecSuccess)
		throw EWSError::FreeBusyGenerationFailed(E3144);

	bool detailed = std::all_of(fb_data.cbegin(), fb_data.cend(),
		[](const freebusy_event &fb_event) STATIC_IN_CXX23 {
			return fb_event.has_details;
		});
	auto requested = options.RequestedView.value_or("FreeBusy");
	if (requested == "Detailed" && !detailed)
		FreeBusyViewType = "FreeBusy";
	else if (requested == "DetailedMerged" && !detailed)
		FreeBusyViewType = "FreeBusyMerged";
	else
		FreeBusyViewType = requested;
	if (options.merged())
		MergedFreeBusy = merged_freebusy(fb_data, start_time, end_time,
		                 options.interval() * 60);

	/* Exchange omits an empty CalendarEventArray, and clients rely on it */
	if (fb_data.empty() || !has_calendar_events(FreeBusyViewType))
		return;
	auto &cal_events = CalendarEventArray.emplace();
	cal_events.reserve(fb_data.size());
	const auto include_details = has_calendar_details(FreeBusyViewType);
	for (const auto &event : fb_data)
		cal_events.emplace_back(event, include_details);
}

///////////////////////////////////////////////////////////////////////////////

/**
 * Alphabetically sorted array of valid folder-related XML tags
 */
decltype(tChangeDescription::folderTypes) tChangeDescription::folderTypes = {
	"CalendarFolder",
	"ContactsFolder",
	"Folder",
	"SearchFolder",
	"TasksFolder"
};

/**
 * Alphabetically sorted array of valid item-related XML tags
 */
decltype(tChangeDescription::itemTypes) tChangeDescription::itemTypes = {
	"CalendarItem",
	"Contact",
	"DistributionList",
	"Item",
	"MeetingCancellation",
	"MeetingMessage",
	"MeetingRequest",
	"MeetingResponse",
	"Message",
	"Network",
	"Person",
	"PostItem",
	"RoleMember",
	"SharingMessage",
	"Task",
};

/**
 * List of field -> conversion function mapping
 */
decltype(tChangeDescription::fields) tChangeDescription::fields = {{
	{"ActualWork", {[](auto &&...args) STATIC_IN_CXX23 { convInt32(NtTaskActualEffort, args...); }, "Task"}},
	{"AssistantName", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_ASSISTANT, args...); }}},
	{"BccRecipients", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.bccRecipients = xml; }, "Message"}},
	{"BillingInformation", {[](auto &&...args) STATIC_IN_CXX23 { convText(NtBilling, args...); }, "Task"}},
	{"Birthday", {[](auto &&...args) STATIC_IN_CXX23 { convDate(PR_BIRTHDAY, args...); }}},
	{"Body", {tChangeDescription::convBody}},
	{"BusinessHomePage", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_BUSINESS_HOME_PAGE, args...); }}},
	{"Categories", {[](auto &&...args) STATIC_IN_CXX23 { convStrArray(NtCategories, args...); }}},
	{"CcRecipients", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.ccRecipients = xml; }, "Message"}},
	{"Children", {[](auto &&...args) STATIC_IN_CXX23 { convStrArray(PR_CHILDRENS_NAMES, args...); }}},
	{"Companies", {[](auto &&...args) STATIC_IN_CXX23 { convStrArray(NtCompanies, args...); }, "Task"}},
	{"CompanyName", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_COMPANY_NAME, args...); }}},
	{"CompleteDate", {[](auto &&...args) STATIC_IN_CXX23 { convDate(NtTaskDateCompleted, args...); }, "Task"}},
	{"Department", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_DEPARTMENT_NAME, args...); }}},
	{"DisplayName", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_DISPLAY_NAME, args...); }}},
	{"DueDate", {[](auto &&...args) STATIC_IN_CXX23 { convDate(NtTaskDueDate, args...); }, "Task"}},
	{"End", {[](auto &&...args) STATIC_IN_CXX23 { convDate(NtCommonEnd, args...); }}},
	{"EndTimeZone", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 {
		convTzAttr(NtCalendarTimeZone, xml, shape);
		if (auto id = xml->Attribute("Id"); id != nullptr && *id != '\0') {
			shape.tzWrite |= sShape::TZ_END;
			shape.tzEndName = id;
		}
	}}},
	{"EndTimeZoneId", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 {
		convText(NtCalendarTimeZone, xml, shape);
		if (auto id = xml->GetText(); id != nullptr && *id != '\0') {
			shape.tzWrite |= sShape::TZ_END;
			shape.tzEndName = id;
		}
	}}},
	{"FileAs", {[](auto &&...args) STATIC_IN_CXX23 { convText(NtFileAs, args...); }}},
	{"FileAsMapping", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 {
		if (auto tag = shape.tag(NtFileUnderId))
			if (auto id = tContact::fileUnderId(Enum::FileAsMappingType(znul(xml->GetText()))))
				shape.write(mkProp(tag, *id));
	}, "Contact"}},
	{"Flag", {[](auto &&...args) STATIC_IN_CXX23 { convFlag(args...); }}},
	{"Generation", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_GENERATION, args...); }}},
	{"GivenName", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_GIVEN_NAME, args...); }}},
	{"Importance", {[](auto &&...args) STATIC_IN_CXX23 { convEnumIndex<Enum::ImportanceChoicesType>(PR_IMPORTANCE, args...); }}},
	{"Initials", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_INITIALS, args...); }}},
	{"IsAllDayEvent", {[](auto &&...args) STATIC_IN_CXX23 { convBool(NtAppointmentSubType, args...); }}},
	{"IsComplete", {[](const tinyxml2::XMLElement *, sShape &) STATIC_IN_CXX23 { throw EWSError::InvalidPropertySet(E3625); }, "Task"}},
	{"IsDeliveryReceiptRequested", {[](auto &&...args) STATIC_IN_CXX23 { convBool(PR_ORIGINATOR_DELIVERY_REPORT_REQUESTED, args...);}}},
	{"IsRead", {[](auto &&...args) STATIC_IN_CXX23 { convBool(PR_READ, args...); }}},
	{"IsReadReceiptRequested", {[](auto &&...args) STATIC_IN_CXX23 { convBool(PR_READ_RECEIPT_REQUESTED, args...); }}},
	{"JobTitle", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_TITLE, args...); }}},
	{"LastModifiedName", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_LAST_MODIFIER_NAME, args...); }}},
	{"Location", {[](auto &&...args) STATIC_IN_CXX23 { convText(NtLocation, args...); }, "CalendarItem"}},
	{"Manager", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_MANAGER_NAME, args...); }}},
	{"MiddleName", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_MIDDLE_NAME, args...); }}},
	{"Mileage", {[](auto &&...args) STATIC_IN_CXX23 { convText(NtMileage, args...); }, "Task"}},
	{"MimeContent", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.mimeContent = base64_decode(znul(xml->GetText())); }}},
	{"Nickname", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_NICKNAME, args...); }}},
	{"OfficeLocation", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_OFFICE_LOCATION, args...); }}},
	{"OptionalAttendees", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.optionalAttendees = xml; }, "CalendarItem"}},
	{"Owner", {[](auto &&...args) STATIC_IN_CXX23 { convText(NtTaskOwner, args...); }, "Task"}},
	{"PercentComplete", {[](auto &&...args) STATIC_IN_CXX23 { convPercentComplete(args...); }, "Task"}},
	{"PermissionSet", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.calendarPermissionSet = xml; }, "CalendarFolder"}},
	{"PermissionSet", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.permissionSet = xml; }}},
	{"PostalAddressIndex", {[](auto &&...args) STATIC_IN_CXX23 { convEnumIndex<Enum::PhysicalAddressIndexType>(NtPostalAddressIndex, args...); }}},
	{"Profession", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_PROFESSION, args...); }}},
	{"Recurrence", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.recurrence = xml; }, "CalendarItem"}},
	{"ReminderDueBy", {[](auto &&...args) STATIC_IN_CXX23 { convDate(NtReminderTime, args...); }}},
	{"ReminderIsSet", {[](auto &&...args) STATIC_IN_CXX23 { convBool(NtReminderSet, args...); }}},
	{"ReminderMinutesBeforeStart", {[](auto &&...args) STATIC_IN_CXX23 { convInt32(NtReminderDelta, args...); }}},
	{"RequiredAttendees", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.requiredAttendees = xml; }, "CalendarItem"}},
	{"Resources", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.resourceAttendees = xml; }, "CalendarItem"}},
	{"Sensitivity", {[](auto &&...args) STATIC_IN_CXX23 { convSensitivity(args...); }}},
	{"SpouseName", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_SPOUSE_NAME, args...); }}},
	{"Start", {[](auto &&...args) STATIC_IN_CXX23 { convDate(NtCommonStart, args...); }}},
	{"StartDate", {[](auto &&...args) STATIC_IN_CXX23 { convDate(NtTaskStartDate, args...); }, "Task"}},
	{"StartTimeZone", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 {
		convTzAttr(NtCalendarTimeZone, xml, shape);
		if (auto id = xml->Attribute("Id"); id != nullptr && *id != '\0') {
			shape.tzWrite |= sShape::TZ_START;
			shape.tzStartName = id;
		}
	}}},
	{"StartTimeZoneId", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 {
		convText(NtCalendarTimeZone, xml, shape);
		if (auto id = xml->GetText(); id != nullptr && *id != '\0') {
			shape.tzWrite |= sShape::TZ_START;
			shape.tzStartName = id;
		}
	}}},
	{"Status", {[](auto &&...args) STATIC_IN_CXX23 { convEnumIndex<Enum::TaskStatusType>(NtTaskStatus, args...); }, "Task"}},
	{"Subject", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_SUBJECT, args...); }}},
	{"Surname", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_SURNAME, args...); }}},
	{"ToRecipients", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { shape.toRecipients = xml; }, "Message"}},
	{"TotalWork", {[](auto &&...args) STATIC_IN_CXX23 { convInt32(NtTaskEstimatedEffort, args...); }, "Task"}},
	{"UID", {[](auto &&...args) STATIC_IN_CXX23 { convUID(args...); }}},
	{"WeddingAnniversary", {[](auto &&...args) STATIC_IN_CXX23 { convDate(PR_WEDDING_ANNIVERSARY, args...); }}},
	{"YomiCompanyName", {[](auto &&...args) STATIC_IN_CXX23 { convText(NtYomiCompanyName, args...); }}},
}};


/**
 * @brief      Find field information for given type/name combination
 *
 * Tries to find the best match for the type, i.e. if an exact match for the
 * given type exists, returns the corresponding field, otherwise selects the
 * generic fallback (unset type) for that field.
 *
 * This behavior is necessary because the typing is inconsistent in Outlook,
 * e.g. the item:Sensitivity URI might be given as Message::Sensitivity field.
 *
 * @param      type  Object type name
 * @param      name  Field name
 *
 * @return     Field information or nullptr if not found
 */
const tChangeDescription::Field* tChangeDescription::find(const char* type, const char* name)
{
	const Field *specific = nullptr, *general = nullptr;
	auto matches = fields.equal_range(name);
	for (auto it = matches.first; it != matches.second; ++it) {
		if (!it->second.type)
			general = &it->second;
		else if (!strcmp(it->second.type, type))
			specific = &it->second;
	}
	return specific ? specific : general;
}

/**
 * @brief      Create property
 *
 * @param      tag   Tag ID
 * @param      val   Property value
 *
 * @tparam     T     Type of the contained value
 *
 * @return     Property containing a copy of the value
 */
template<typename T>
TAGGED_PROPVAL tChangeDescription::mkProp(proptag_t tag, const T &val)
{
	return TAGGED_PROPVAL{tag, EWSContext::construct<T>(val)};
}

/**
 * @brief      Convert XML object to property
 *
 * @param      type   Object name
 * @param      name   Field name
 * @param      value  Value structure
 * @param      shape  Shape to write the property to
 */
void tChangeDescription::convProp(const char *type, const char *name, const tinyxml2::XMLElement *value, sShape &shape)
{
	const Field* field = find(type, name);
	if (!field) {
		mlog(LV_WARN, "ews: no conversion for %s::%s", type, name);
		return;
	}
	field->conv(value, shape);
}

/**
 * @brief      Convert Body tag to property
 *
 * @param      xml     XML node containing the body
 * @param      shape   Shape to store the data in
 */
void tChangeDescription::convBody(const tinyxml2::XMLElement *xml, sShape &shape)
{
	const char* bodyType = xml->Attribute("BodyType");
	Enum::BodyTypeType type = bodyType ? bodyType : Enum::Text;
	auto text = znul(xml->GetText());
	if (type == Enum::Text) {
		shape.write(TAGGED_PROPVAL{PR_BODY, const_cast<char*>(text)});
		return;
	}
	size_t len = strlen(text);
	if (len > UINT32_MAX)
		throw InputError(E3256);
	auto html = EWSContext::construct<BINARY>(BINARY{static_cast<uint32_t>(strlen(text)), {deconst(text)}});
	shape.write(TAGGED_PROPVAL{PR_HTML, html});
}

/**
 * @brief      Property conversion function for boolean fields
 *
 * @param      tag    Tag ID
 * @param      v      XML value node
 * @param      shape  Shape to store property in
 */
void tChangeDescription::convBool(proptag_t tag, const XMLElement *v, sShape &shape)
{
	bool value;
	if (v->QueryBoolText(&value))
		throw EWSError::InvalidExtendedPropertyValue(E3100(v->GetText() ? v->GetText() : "(nil)"));
	shape.write(mkProp(tag, static_cast<uint8_t>(value ? TRUE : false)));
}

/**
 * @brief      Property conversion function for boolean fields
 *
 * @param      name   Tag name
 * @param      v      XML value node
 * @param      shape  Shape to store property in
 */
void tChangeDescription::convBool(const PROPERTY_NAME &name,
    const XMLElement *v, sShape& shape)
{
	auto tag = shape.tag(name);
	if (tag)
		convBool(tag, v, shape);
}

/**
 * @brief      Property conversion function for datetime fields
 *
 * @param      tag    Tag ID
 * @param      v      XML value node
 * @param      shape  Shape to store property in
 */
void tChangeDescription::convDate(proptag_t tag, const XMLElement *v, sShape &shape)
{
	const char* text = v->GetText();
	if (!text)
		throw EWSError::InvalidExtendedPropertyValue(E3257);
	shape.write(mkProp(tag, sTimePoint(text).toNT()));
	if (strlen(text) == 19)
		shape.offsetProps.emplace_back(tag);
}

/**
 * @brief      Property conversion function for datetime fields
 *
 * @param      name   Tag name
 * @param      v      XML value node
 * @param      shape  Shape to store property in
 */
void tChangeDescription::convDate(const PROPERTY_NAME &name, const XMLElement *v, sShape &shape)
{
	auto tag = shape.tag(name);
	if (tag)
		convDate(tag, v, shape);
}


/**
 * @brief      Property coversion function for enumerations
 *
 * Converts string to corresponding index and stores it in a numeric property.
 *
 * @param      tag    Tag ID
 * @param      v      XML value node
 * @param      shape  Shape to store property in
 *
 * @tparam     ET     Enumeration type
 * @tparam     PT     Numeric property type
 */
template<typename ET, typename PT>
void tChangeDescription::convEnumIndex(proptag_t tag, const XMLElement *v, sShape &shape)
{
	shape.write(mkProp(tag, PT{ET{znul(v->GetText())}.index()}));
}

/**
 * @brief      Property coversion function for enumerations
 *
 * Converts string to corresponding index and stores it in a numeric property.
 *
 * @param      name   Property name
 * @param      v      XML value node
 * @param      shape  Shape to store property in
 *
 * @tparam     ET     Enumeration type
 * @tparam     PT     Numeric property type
 */
template<typename ET, typename PT>
void tChangeDescription::convEnumIndex(const PROPERTY_NAME &name, const XMLElement *v, sShape &shape)
{
	shape.write(mkProp(shape.tag(name), PT(ET(znul(v->GetText())).index())));
}

/**
 * @brief      Property conversion function for text fields
 *
 * @param      tag    Tag ID
 * @param      v      XML value node
 * @param      shape  Shape to store property in
 */
void tChangeDescription::convText(proptag_t tag, const XMLElement *v, sShape &shape)
{
	shape.write(TAGGED_PROPVAL{tag, deconst(znul(v->GetText()))});
}

/**
 * @brief      Property conversion function for text fields
 *
 * @param      name   Tag name
 * @param      v      XML value node
 * @param      shape  Shape to store property in
 */
void tChangeDescription::convText(const PROPERTY_NAME &name, const XMLElement *v, sShape &shape)
{
	auto tag = shape.tag(name);
	if (tag)
		convText(tag, v, shape);
}

void tChangeDescription::convTzAttr(const PROPERTY_NAME &name, const XMLElement *v, sShape &shape)
{
	const char *id = v->Attribute("Id");
	if (!id || !*id)
		return;
	auto tag = shape.tag(name);
	if (tag)
		shape.write(TAGGED_PROPVAL{tag, EWSContext::cpystr(id)});
}

void tChangeDescription::convInt32(const PROPERTY_NAME &name, const XMLElement *v, sShape &shape)
{
	auto tag = shape.tag(name);
	if (tag)
		shape.write(mkProp(tag, static_cast<int32_t>(strtol(znul(v->GetText()), nullptr, 10))));
}

/**
 * @brief      Property conversion function for task:PercentComplete
 *
 * EWS uses 0 to 100, PidLidPercentComplete stores 0.0 to 1.0.
 */
void tChangeDescription::convPercentComplete(const XMLElement *v, sShape &shape)
{
	double pc = strtod(znul(v->GetText()), nullptr);
	if (!(pc >= 0 && pc <= 100))
		throw EWSError::InvalidPercentCompleteValue(E3624);
	auto tag = shape.tag(NtPercentComplete);
	if (tag)
		shape.write(TAGGED_PROPVAL{tag, EWSContext::construct<double>(pc / 100.0)});
}

/* Written by upd_flag, which needs the stored item */
void tChangeDescription::convFlag(const XMLElement *v, sShape &shape)
{
	shape.flag = v;
}

void tChangeDescription::convSensitivity(const XMLElement *v, sShape &shape)
{
	convEnumIndex<Enum::SensitivityChoicesType>(PR_SENSITIVITY, v, shape);
	auto tag = shape.tag(NtPrivate);
	if (tag)
		shape.write(mkProp(tag, static_cast<uint8_t>(
			Enum::SensitivityChoicesType{znul(v->GetText())}.index() >= 2 ? TRUE : false)));
}

void tChangeDescription::convUID(const XMLElement *v, sShape &shape)
{
	const char *text = v->GetText();
	if (!text || !*text)
		return;
	auto bin = gromox::hex2bin(text);
	if (bin.empty())
		return;
	auto goid = EWSContext::construct<BINARY>();
	goid->cb  = bin.size();
	goid->pv  = EWSContext::alloc(bin.size());
	memcpy(goid->pv, bin.data(), bin.size());
	shape.write(NtGlobalObjectId, TAGGED_PROPVAL{PT_BINARY, goid});
	shape.write(NtCleanGlobalObjectId, TAGGED_PROPVAL{PT_BINARY, goid});
}

void tChangeDescription::convStrArray(proptag_t tag, const XMLElement *v, sShape &shape)
{
	uint32_t count = 0;
	for (const XMLElement *s = v->FirstChildElement("String"); s != nullptr;
	     s = s->NextSiblingElement("String"))
		++count;
	STRING_ARRAY* categories = EWSContext::construct<STRING_ARRAY>(STRING_ARRAY{count, EWSContext::alloc<char*>(count)});
	char** dest = categories->ppstr;
	for (const XMLElement *s = v->FirstChildElement("String"); s != nullptr;
	     s = s->NextSiblingElement("String"))
		*dest++ = EWSContext::cpystr(znul(s->GetText()));
	shape.write(TAGGED_PROPVAL{tag, categories});
}

void tChangeDescription::convStrArray(const PROPERTY_NAME &name, const XMLElement *v, sShape &shape)
{
	auto tag = shape.tag(name);
	if (tag)
		convStrArray(tag, v, shape);
}

///////////////////////////////////////////////////////////////////////////////

tContact::tContact(const sShape& shape) : tItem(shape)
{
	tContact::update(shape);
}

/**
 * @brief      Generate composite contact fields from written properties
 *
 * @param      shape   Shape to update with generated fields
 */
void tContact::genFields(sShape& shape)
{
	std::optional<std::string> street, city, state, country, postal;

	auto tag = shape.tag(NtBusinessAddress);
	if (tag != 0 && !shape.writes(tag)) {
		fromProp(shape.writes(NtBusinessAddressStreet), street);
		fromProp(shape.writes(NtBusinessAddressCity), city);
		fromProp(shape.writes(NtBusinessAddressState), state);
		fromProp(shape.writes(NtBusinessAddressCountry), country);
		fromProp(shape.writes(NtBusinessAddressPostalCode), postal);
		if (street || city || state || country || postal) {
			std::string addr = mkAddress(street, city, state, postal, country);
			shape.write(TAGGED_PROPVAL{tag, EWSContext::cpystr(addr)});
			street.reset(), city.reset(), state.reset(), country.reset(), postal.reset();
		}
	}
	if ((tag = shape.tag(NtHomeAddress)) && !shape.writes(tag)) {
		fromProp(shape.writes(PR_HOME_ADDRESS_STREET), street);
		fromProp(shape.writes(PR_HOME_ADDRESS_CITY), city);
		fromProp(shape.writes(PR_HOME_ADDRESS_STATE_OR_PROVINCE), state);
		fromProp(shape.writes(PR_HOME_ADDRESS_COUNTRY), country);
		fromProp(shape.writes(PR_HOME_ADDRESS_POSTAL_CODE), postal);
		if (street || city || state || country || postal) {
			std::string addr = mkAddress(street, city, state, postal, country);
			shape.write(TAGGED_PROPVAL{tag, EWSContext::cpystr(addr)});
			street.reset(), city.reset(), state.reset(), country.reset(), postal.reset();
		}
	}
	if ((tag = shape.tag(NtOtherAddress)) && !shape.writes(tag)) {
		fromProp(shape.writes(PR_OTHER_ADDRESS_STREET), street);
		fromProp(shape.writes(PR_OTHER_ADDRESS_CITY), city);
		fromProp(shape.writes(PR_OTHER_ADDRESS_STATE_OR_PROVINCE), state);
		fromProp(shape.writes(PR_OTHER_ADDRESS_COUNTRY), country);
		fromProp(shape.writes(PR_OTHER_ADDRESS_POSTAL_CODE), postal);
		if (street || city || state || country || postal) {
			std::string addr = mkAddress(street, city, state, postal, country);
			shape.write(TAGGED_PROPVAL{tag, EWSContext::cpystr(addr)});
		}
	}

	if ((tag = shape.tag(NtFileAs)) && !shape.writes(tag)) {
		const TAGGED_PROPVAL* displayName = shape.writes(PR_DISPLAY_NAME);
		if (displayName)
			shape.write(TAGGED_PROPVAL{tag, displayName->pvalue});
	}

	static constexpr struct {
		const PROPERTY_NAME &addr, &type, &disp;
	} emailCompanions[] = {
		{NtEmailAddress1, NtEmailAddressType1, NtEmailDisplayName1},
		{NtEmailAddress2, NtEmailAddressType2, NtEmailDisplayName2},
		{NtEmailAddress3, NtEmailAddressType3, NtEmailDisplayName3},
	};
	for (const auto &ec : emailCompanions) {
		auto addrTag = shape.tag(ec.addr);
		const auto *addrVal = addrTag ? shape.writes(addrTag) : nullptr;
		if (!addrVal)
			continue;
		/* Writes can invalidate pointers like addrVal */
		auto addr = addrVal->pvalue;
		if ((tag = shape.tag(ec.type)) && !shape.writes(tag))
			shape.write(TAGGED_PROPVAL{tag, deconst("SMTP")});
		if ((tag = shape.tag(ec.disp)) && !shape.writes(tag))
			shape.write(TAGGED_PROPVAL{tag, addr});
	}
}

/**
 * @brief      Build combined address from (optional) parts
 *
 * @param      street      Street part of the address
 * @param      city        City part of the address
 * @param      state       State part of the address
 * @param      postalCode  Postal code part of the address
 * @param      country     Country part of the address
 *
 * @return     Combined address string
 */
std::string tContact::mkAddress(const std::optional<std::string>& street, const std::optional<std::string>& city,
                                const std::optional<std::string>& state, const std::optional<std::string>& postal,
                                const std::optional<std::string>& country)
{
	auto get = [](const std::optional<std::string> &src) STATIC_IN_CXX23 { return src ? src->c_str() : ""; };
	auto con = [](bool src, const char *c) STATIC_IN_CXX23 { return src ? c : ""; };
	bool lines[] = {bool(street), city || state || postal, bool(country)};
	return fmt::format(addressTemplate, get(street), con(lines[0] || lines[1], "\n"),
	                    get(city), con(city && state, " "), get(state), con((city || state) && postal, " "), get(postal),
	                    con((lines[0] || lines[1]) && lines[2], "\n"), get(country));
}

namespace {

/* PidLidFileUnderId values, indexed like Enum::FileAsMappingType */
constexpr uint32_t fileUnderIds[] = {
	0xFFFFFFFE, 0x8017, 0x8037, 0x3A16, 0x8019, 0x8032, 0x8030, 0x8034,
	0x8018, 0x8036, 0x8035, 0x8033, 0x8031, 0x3001, 0x3A06, 0x8038,
	0x3A11, 0,
};

}

/**
 * @brief      Convert PidLidFileUnderId to FileAsMapping
 *
 * Special and unknown values are reported as None.
 */
Enum::FileAsMappingType tContact::fileAsMapping(uint32_t id)
{
	auto it = std::find(std::cbegin(fileUnderIds), std::cend(fileUnderIds), id);
	return Enum::FileAsMappingType(static_cast<uint8_t>(it == std::cend(fileUnderIds) ?
	       0 : it - std::cbegin(fileUnderIds)));
}

/**
 * @brief      Convert FileAsMapping to PidLidFileUnderId
 *
 * None has no single value (it also stands for user-entered FileAs
 * strings), so it leaves the property alone.
 */
std::optional<uint32_t> tContact::fileUnderId(const Enum::FileAsMappingType &m)
{
	if (m.index() == 0)
		return std::nullopt;
	return fileUnderIds[m.index()];
}

void tContact::update(const sShape& shape)
{
	fromProp(shape.get(PR_ASSISTANT), AssistantName);
	fromProp(shape.get(PR_BIRTHDAY), Birthday);
	fromProp(shape.get(PR_BUSINESS_HOME_PAGE), BusinessHomePage);
	fromProp(shape.get(PR_COMPANY_NAME), CompanyName);
	fromProp(shape.get(PR_DEPARTMENT_NAME), Department);
	fromProp(shape.get(PR_TITLE), JobTitle);
	fromProp(shape.get(PR_MANAGER_NAME), Manager);
	fromProp(shape.get(PR_OFFICE_LOCATION), OfficeLocation);
	fromProp(shape.get(PR_PROFESSION), Profession);
	fromProp(shape.get(PR_SPOUSE_NAME), SpouseName);
	fromProp(shape.get(PR_WEDDING_ANNIVERSARY), WeddingAnniversary);
	fromProp(shape.get(NtFileAs), FileAs);
	if (auto v32 = shape.get<uint32_t>(NtFileUnderId))
		FileAsMapping.emplace(fileAsMapping(*v32));
	const char* val;
	if ((val = shape.get<char>(PR_BUSINESS_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::BusinessPhone));
	if ((val = shape.get<char>(PR_HOME_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::HomePhone));
	if ((val = shape.get<char>(PR_PRIMARY_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::PrimaryPhone));
	if ((val = shape.get<char>(PR_BUSINESS2_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::BusinessPhone2));
	if ((val = shape.get<char>(PR_MOBILE_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::MobilePhone));
	if ((val = shape.get<char>(PR_PAGER_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::Pager));
	if ((val = shape.get<char>(PR_BUSINESS_FAX_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::BusinessFax));
	if ((val = shape.get<char>(PR_ASSISTANT_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::AssistantPhone));
	if ((val = shape.get<char>(PR_HOME2_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::HomePhone2));
	if ((val = shape.get<char>(PR_COMPANY_MAIN_PHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::CompanyMainPhone));
	if ((val = shape.get<char>(PR_HOME_FAX_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::HomeFax));
	if ((val = shape.get<char>(PR_OTHER_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::OtherTelephone));
	if ((val = shape.get<char>(PR_CALLBACK_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::Callback));
	if ((val = shape.get<char>(PR_RADIO_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::RadioPhone));
	if ((val = shape.get<char>(PR_CAR_TELEPHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::CarPhone));
	if ((val = shape.get<char>(PR_ISDN_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::Isdn));
	if ((val = shape.get<char>(PR_PRIMARY_FAX_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::OtherFax));
	if ((val = shape.get<char>(PR_TELEX_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::Telex));
	if ((val = shape.get<char>(PR_TTYTDD_PHONE_NUMBER)))
		defaulted(PhoneNumbers).emplace_back(tPhoneNumberDictionaryEntry(val, Enum::TtyTddPhone));

	std::optional<tPhysicalAddressDictionaryEntry> bAddr, hAddr, oAddr; // "Business", "Home", and "Other" address
	if ((val = shape.get<char>(NtBusinessAddressCity)))
		defaulted(bAddr, Enum::Business).City = val;
	if ((val = shape.get<char>(NtBusinessAddressCountry)))
		defaulted(bAddr, Enum::Business).CountryOrRegion = val;
	if ((val = shape.get<char>(NtBusinessAddressPostalCode)))
		defaulted(bAddr, Enum::Business).PostalCode = val;
	if ((val = shape.get<char>(NtBusinessAddressState)))
		defaulted(bAddr, Enum::Business).State = val;
	if ((val = shape.get<char>(NtBusinessAddressStreet)))
		defaulted(bAddr, Enum::Business).Street = val;
	if ((val = shape.get<char>(PR_HOME_ADDRESS_CITY)))
		defaulted(hAddr, Enum::Home).City = val;
	if ((val = shape.get<char>(PR_HOME_ADDRESS_COUNTRY)))
		defaulted(hAddr, Enum::Home).CountryOrRegion = val;
	if ((val = shape.get<char>(PR_HOME_ADDRESS_POSTAL_CODE)))
		defaulted(hAddr, Enum::Home).PostalCode = val;
	if ((val = shape.get<char>(PR_HOME_ADDRESS_STATE_OR_PROVINCE)))
		defaulted(hAddr, Enum::Home).State = val;
	if ((val = shape.get<char>(PR_HOME_ADDRESS_STREET)))
		defaulted(hAddr, Enum::Home).Street = val;
	if ((val = shape.get<char>(PR_OTHER_ADDRESS_CITY)))
		defaulted(oAddr, Enum::Other).City = val;
	if ((val = shape.get<char>(PR_OTHER_ADDRESS_COUNTRY)))
		defaulted(oAddr, Enum::Other).CountryOrRegion = val;
	if ((val = shape.get<char>(PR_OTHER_ADDRESS_POSTAL_CODE)))
		defaulted(oAddr, Enum::Other).PostalCode = val;
	if ((val = shape.get<char>(PR_OTHER_ADDRESS_STATE_OR_PROVINCE)))
		defaulted(oAddr, Enum::Other).State = val;
	if ((val = shape.get<char>(PR_OTHER_ADDRESS_STREET)))
		defaulted(oAddr, Enum::Other).Street = val;
	if (bAddr || hAddr || oAddr) {
		PhysicalAddresses.emplace().reserve(bAddr.has_value()+hAddr.has_value()+oAddr.has_value());
		if (bAddr)
			PhysicalAddresses->emplace_back(std::move(*bAddr));
		if (hAddr)
			PhysicalAddresses->emplace_back(std::move(*hAddr));
		if (oAddr)
			PhysicalAddresses->emplace_back(std::move(*oAddr));
	}

	const TAGGED_PROPVAL* prop;
	if ((prop = shape.get(PR_DISPLAY_NAME_PREFIX)))
		fromProp(prop, defaulted(CompleteName).Title);
	if ((prop = shape.get(PR_GIVEN_NAME))) {
		fromProp(prop, GivenName);
		fromProp(prop, defaulted(CompleteName).FirstName);
	}
	if ((prop = shape.get(PR_MIDDLE_NAME))) {
		fromProp(prop, MiddleName);
		fromProp(prop, defaulted(CompleteName).MiddleName);
	}
	if ((prop = shape.get(PR_SURNAME))) {
		fromProp(prop, Surname);
		fromProp(prop, defaulted(CompleteName).LastName);
	}
	if ((prop = shape.get(PR_GENERATION))) {
		fromProp(prop, Generation);
		fromProp(prop, defaulted(CompleteName).Suffix);
	}
	if ((prop = shape.get(PR_INITIALS))) {
		fromProp(prop, Initials);
		fromProp(prop, defaulted(CompleteName).Initials);
	}
	if ((prop = shape.get(PR_DISPLAY_NAME))) {
		fromProp(prop, DisplayName);
		fromProp(prop, defaulted(CompleteName).FullName);
	}
	if ((prop = shape.get(PR_NICKNAME))) {
		fromProp(prop, Nickname);
		fromProp(prop, defaulted(CompleteName).Nickname);
	}
	auto names = shape.get<const STRING_ARRAY>(PR_CHILDRENS_NAMES);
	if (names != nullptr)
		Children.emplace(names->begin(), names->end());
	if ((prop = shape.get(NtYomiFirstName)))
		fromProp(prop, defaulted(CompleteName).YomiFirstName);
	if ((prop = shape.get(NtYomiLastName)))
		fromProp(prop, defaulted(CompleteName).YomiLastName);
	if ((prop = shape.get(NtYomiCompanyName)))
		fromProp(prop, YomiCompanyName);
	auto str = shape.get<const char>(NtEmailAddress1);
	if (str) {
		auto &entry = defaulted(EmailAddresses).emplace_back(str, Enum::EmailAddress1);
		fromProp(shape.get(NtEmailDisplayName1), entry.Name);
		fromProp(shape.get(NtEmailAddressType1), entry.RoutingType);
	}
	if ((str =  shape.get<const char>(NtEmailAddress2))) {
		auto &entry = defaulted(EmailAddresses).emplace_back(str, Enum::EmailAddress2);
		fromProp(shape.get(NtEmailDisplayName2), entry.Name);
		fromProp(shape.get(NtEmailAddressType2), entry.RoutingType);
	}
	if ((str = shape.get<const char>(NtEmailAddress3))) {
		auto &entry = defaulted(EmailAddresses).emplace_back(str, Enum::EmailAddress3);
		fromProp(shape.get(NtEmailDisplayName3), entry.Name);
		fromProp(shape.get(NtEmailAddressType3), entry.RoutingType);
	}
	auto postidx = shape.get<const uint32_t>(NtPostalAddressIndex);
	if (postidx != nullptr)
		PostalAddressIndex.emplace(*postidx);
	if ((str = shape.get<const char>(NtImAddress1)))
		defaulted(ImAddresses).emplace_back(str, Enum::ImAddress1);
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Generate name restriction
 *
 * @param      name    Name to filter by
 * @param      op      Name comparator
 *
 * @return     Restriction filtering by name
 */
RESTRICTION* tContactsView::namefilter(const std::string& name, relop op)
{
	RESTRICTION* res = EWSContext::construct<RESTRICTION>();
	res->rt = mapi_rtype::property;
	res->prop = EWSContext::alloc<RESTRICTION_PROPERTY>();
	res->prop->relop = op;
	res->prop->propval.proptag = res->prop->proptag = PR_DISPLAY_NAME;
	res->prop->propval.pvalue = EWSContext::alloc(name.size()+1);
	strcpy(static_cast<char*>(res->prop->propval.pvalue), name.c_str());
	return res;
}

/**
 * @brief      Generate restriction to filter by names
 *
 * New restriction is stack allocated and must not be freed manually.
 *
 * @return     Pointer to restriction or nullptr if no condition is set
 */
RESTRICTION* tContactsView::restriction(const sGetNameId&) const
{
	auto initialRes = InitialName ? namefilter(*InitialName, relop::ge) : nullptr;
	auto finalRes = FinalName ? namefilter(*FinalName, relop::le) : nullptr;
	return tRestriction::all(initialRes, finalRes);
}

///////////////////////////////////////////////////////////////////////////////

tDistinguishedFolderId::tDistinguishedFolderId(const std::string_view& name) :
    Id(name)
{}

///////////////////////////////////////////////////////////////////////////////

tEffectiveRights::tEffectiveRights(uint32_t perm) :
    CreateAssociated(perm & frightsCreate),
    CreateContents(perm & frightsCreate),
    CreateHierarchy(perm & frightsCreateSubfolder),
    Delete(perm & frightsDeleteAny),
    Modify(perm & frightsEditAny),
    Read(perm & frightsReadAny)
{}

///////////////////////////////////////////////////////////////////////////////

decltype(tExtendedFieldURI::typeMap) tExtendedFieldURI::typeMap = {{
	{"ApplicationTime", PT_APPTIME},
	{"ApplicationTimeArray", PT_MV_APPTIME},
	{"Binary", PT_BINARY},
	{"BinaryArray", PT_MV_BINARY},
	{"Boolean", PT_BOOLEAN},
	{"CLSID", PT_CLSID},
	{"CLSIDArray", PT_MV_CLSID},
	{"Currency", PT_CURRENCY},
	{"CurrencyArray", PT_MV_CURRENCY},
	{"Double", PT_DOUBLE},
	{"DoubleArray", PT_MV_DOUBLE},
	{"Error", PT_ERROR},
	{"Float", PT_FLOAT},
	{"FloatArray", PT_MV_FLOAT},
	{"Integer", PT_LONG},
	{"IntegerArray", PT_MV_LONG},
	{"Long", PT_I8},
	{"LongArray", PT_MV_I8},
	{"Null", PT_NULL},
	{"Object", PT_OBJECT},
	//{"ObjectArray", ???},
	{"Short", PT_SHORT},
	{"ShortArray", PT_MV_SHORT},
	{"String", PT_UNICODE},
	{"StringArray", PT_MV_UNICODE},
	{"SystemTime", PT_SYSTIME},
	{"SystemTimeArray", PT_MV_SYSTIME},
}};

decltype(tExtendedFieldURI::propsetIds) tExtendedFieldURI::propsetIds = {
	&PSETID_Meeting,
	&PSETID_Appointment,
	&PSETID_Common,
	&PS_PUBLIC_STRINGS,
	&PSETID_Address,
	&PS_INTERNET_HEADERS,
	&PSETID_CalendarAssistant,
	&PSETID_UnifiedMessaging,
	&PSETID_Task,
	&PSETID_Sharing
};

/**
 * @brief     Generate URI from tag ID
 *
 * @param     tag     Property tag ID
 */
tExtendedFieldURI::tExtendedFieldURI(proptag_t tag) :
    PropertyTag(PROP_ID(tag)),
    PropertyType(typeName(PROP_TYPE(tag)))
{}

/**
 * @brief     Initialize from properties
 *
 * Maps
 * `PR_DISPLAY_NAME` -> Name
 * `PR_EMAIL_ADDRESS` -> EmailAddress
 * `PR_ADDRTYPE` ->RoutingType
 *
 * @param     tps     Properties to use
 */
tEmailAddressType::tEmailAddressType(const TPROPVAL_ARRAY& tps)
{
	const char* data;
	if ((data = tps.get<const char>(PR_DISPLAY_NAME)))
		Name = data;
	if ((data = tps.get<const char>(PR_EMAIL_ADDRESS)))
		EmailAddress = data;
	if ((data = tps.get<const char>(PR_ADDRTYPE)))
		RoutingType = data;
	if (RoutingType && strcasecmp(RoutingType->c_str(), "SMTP") != 0 &&
	    (data = tps.get<const char>(PR_SMTP_ADDRESS))) {
		EmailAddress = data;
		RoutingType = "SMTP";
	}
	if (blank(EmailAddress) &&
	    (data = tps.get<const char>(PR_SMTP_ADDRESS)) != nullptr &&
	    *data != '\0') {
		EmailAddress = data;
		RoutingType = "SMTP";
	}
	unresolved();
}

/**
 * @brief      Present a recipient without address like Exchange
 *
 * exmdb fills in PR_ADDRTYPE "NONE" and an empty PR_EMAIL_ADDRESS.
 */
void tEmailAddressType::unresolved()
{
	if (addressable() || !RoutingType ||
	    strcasecmp(RoutingType->c_str(), "NONE") != 0)
		return;
	EmailAddress.reset();
	RoutingType.reset();
	MailboxType.emplace("OneOff");
}

/**
 * @brief      Generate recipient properties
 *
 * @param      rcpt    Propval array to place recipient properties in
 * @param      type    Type of the recipient (MAPI_TO, MAPI_CC, or MAPI_BCC)
 */
void tEmailAddressType::mkRecipient(TPROPVAL_ARRAY* rcpt, uint32_t type) const
{
	if (rcpt == nullptr)
		throw EWSError::NotEnoughMemory(E3289);
	if (!addressable()) {
		/* An unresolved recipient keeps only its name */
		if (empty())
			throw EWSError::InvalidRecipients(E3290);
		auto name = Name->c_str();
		if (rcpt->set(PR_DISPLAY_NAME, name) == ecServerOOM ||
		    rcpt->set(PR_TRANSMITABLE_DISPLAY_NAME, name) == ecServerOOM ||
		    rcpt->set(PR_RECIPIENT_TYPE, &type) == ecServerOOM)
			throw EWSError::NotEnoughMemory(E3291);
		return;
	}
	auto displayname = Name ? Name->c_str() : EmailAddress->c_str();
	if (rcpt->set(PR_DISPLAY_NAME, displayname) == ecServerOOM ||
	    rcpt->set(PR_TRANSMITABLE_DISPLAY_NAME, displayname) == ecServerOOM ||
	    rcpt->set(PR_ADDRTYPE, RoutingType ? RoutingType->c_str() : "SMTP") == ecServerOOM ||
	    rcpt->set(PR_EMAIL_ADDRESS, EmailAddress->c_str()) == ecServerOOM ||
	    rcpt->set(PR_RECIPIENT_TYPE, &type) == ecServerOOM)
		throw EWSError::NotEnoughMemory(E3291);
}

tAttendee::tAttendee(const TPROPVAL_ARRAY& tps)
{
	const char* data;
	if ((data = tps.get<const char>(PR_DISPLAY_NAME)))
		Mailbox.Name = data;
	if ((data = tps.get<const char>(PR_EMAIL_ADDRESS)))
		Mailbox.EmailAddress = data;
	if ((data = tps.get<const char>(PR_ADDRTYPE)))
		Mailbox.RoutingType = data;
	if (Mailbox.RoutingType &&
	    strcasecmp(Mailbox.RoutingType->c_str(), "SMTP") != 0 &&
	    (data = tps.get<const char>(PR_SMTP_ADDRESS))) {
		Mailbox.EmailAddress = data;
		Mailbox.RoutingType = "SMTP";
	}
	if (tEmailAddressType::blank(Mailbox.EmailAddress) &&
	    (data = tps.get<const char>(PR_SMTP_ADDRESS)) != nullptr &&
	    *data != '\0') {
		Mailbox.EmailAddress = data;
		Mailbox.RoutingType = "SMTP";
	}
	Mailbox.unresolved();
	auto trackStatus = tps.get<const uint32_t>(PR_RECIPIENT_TRACKSTATUS);
	if (trackStatus)
		ResponseType.emplace(respstatus_to_resptype(*trackStatus));
	auto trackTime = tps.get<const uint64_t>(PR_RECIPIENT_TRACKSTATUS_TIME);
	if (trackTime)
		LastResponseTime.emplace(rop_util_nttime_to_unix2(*trackTime));
}

tEmailAddressDictionaryEntry::tEmailAddressDictionaryEntry(const std::string& email,
    const Enum::EmailAddressKeyType &eakt) :
	Entry(email), Key(eakt)
{}

tPhoneNumberDictionaryEntry::tPhoneNumberDictionaryEntry(std::string phone,
    Enum::PhoneNumberKeyType pnkt) :
	Entry(std::move(phone)), Key(std::move(pnkt))
{}

tImAddressDictionaryEntry::tImAddressDictionaryEntry(std::string addr,
    Enum::ImAddressKeyType iakt) :
	Entry(std::move(addr)), Key(std::move(iakt))
{}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Combine restrictions into an AND restriction
 *
 * If at least one restriction is a nullptr, the other is returned unchanged,
 * otherwise the restrictions are *moved* into the new parent restriction.
 *
 * New restriction is stack allocated and must not be freed manually.
 *
 * @param      r1    First restriction
 * @param      r2    Second restriction
 *
 * @return Pointer to combined restriction or nullptr if both inputs are nullptr
 */
RESTRICTION* tRestriction::all(RESTRICTION* r1, RESTRICTION* r2)
{
	if (!r1 || !r2)
		return r1 ? r1 : r2;
	RESTRICTION* res = EWSContext::construct<RESTRICTION>();
	res->rt = mapi_rtype::r_and;
	res->andor = EWSContext::construct<RESTRICTION_AND_OR>();
	res->andor->count = 2;
	res->andor->pres = EWSContext::alloc<RESTRICTION>(2);
	res->andor->pres[0] = std::move(*r1);
	res->andor->pres[1] = std::move(*r2);
	return res;
}

/**
 * @brief      Combine two restrictions with a logical OR
 *
 * Either argument may be nullptr, in which case the other is returned
 * unchanged. New restriction is stack allocated and must not be freed
 * manually.
 *
 * @return     Pointer to restriction or nullptr if both are empty
 */
RESTRICTION* tRestriction::any(RESTRICTION* r1, RESTRICTION* r2)
{
	if (!r1 || !r2)
		return r1 ? r1 : r2;
	RESTRICTION* res = EWSContext::construct<RESTRICTION>();
	res->rt = mapi_rtype::r_or;
	res->andor = EWSContext::construct<RESTRICTION_AND_OR>();
	res->andor->count = 2;
	res->andor->pres = EWSContext::alloc<RESTRICTION>(2);
	res->andor->pres[0] = std::move(*r1);
	res->andor->pres[1] = std::move(*r2);
	return res;
}


/**
 * @brief      Build restriction from XML data
 *
 * Automatically tries to resolve named properties to the correct tag.
 *
 * New restriction is stack allocated and must not be freed manually.
 *
 * @param      getId     Function to resolve property name
 * @param      getEssdn  Function to resolve SMTP addresses to ESSDNs
 *
 * @return     RESTRICTION* or nullptr if empty
 */
RESTRICTION *tRestriction::build(const sGetNameId &getId, const sGetEssdn &getEssdn) const
{
	if (!source)
		return nullptr;
	RESTRICTION* restriction = EWSContext::alloc<RESTRICTION>();
	deserialize(*restriction, source, getId, getEssdn);
	return restriction;
}

void tRestriction::deserialize(RESTRICTION &dst, const tinyxml2::XMLElement *src,
    const sGetNameId &getId, const sGetEssdn &getEssdn)
{
	const char* name = src->Name();
	if (!strcmp(name, "And") || !strcmp(name, "Or")) {
		build_andor(dst, src, getId, getEssdn);
	} else if (!strcmp(name, "Contains")) {
		build_contains(dst, src, getId);
		widen_addr(dst, src, getEssdn);
	} else if (!strcmp(name, "Excludes")) {
		build_excludes(dst, src, getId);
	} else if (!strcmp(name, "Exists")) {
		build_exists(dst, src, getId);
		widen_addr(dst, src, getEssdn);
	} else if (!strcmp(name, "Not")) {
		build_not(dst, src, getId, getEssdn);
	} else try {
		build_compare(dst, src, relop(Enum::RestrictionRelop(name).index()), getId);
		widen_addr(dst, src, getEssdn);
	} catch (const EnumError &) {
		/* The name of the node could not be mapped to a relop */
		throw EWSError::InvalidRestriction(E3220(name));
	}
}

void tRestriction::build_andor(RESTRICTION &dst, const tinyxml2::XMLElement *src,
    const sGetNameId &getId, const sGetEssdn &getEssdn)
{
	dst.rt = strcmp(src->Name(), "And") ? mapi_rtype::r_or : mapi_rtype::r_and;
	dst.andor = EWSContext::alloc<RESTRICTION_AND_OR>();
	dst.andor->count = 0;
	for (const tinyxml2::XMLElement *child = src->FirstChildElement();
	     child != nullptr; child = child->NextSiblingElement())
		++dst.andor->count;
	RESTRICTION* res = dst.andor->pres = EWSContext::alloc<RESTRICTION>(dst.andor->count);
	for (const tinyxml2::XMLElement *child = src->FirstChildElement();
	     child != nullptr; child = child->NextSiblingElement())
		deserialize(*res++, child, getId, getEssdn);
}

void tRestriction::build_compare(RESTRICTION &dst, const tinyxml2::XMLElement *src, relop op, const sGetNameId &getId)
{
	auto tag = getTag(src, getId);
	const tinyxml2::XMLElement *cmptarget = src->FirstChildElement("FieldURIOrConstant");
	if (!cmptarget)
		throw EWSError::InvalidRestriction(E3221);
	/* A multivalue property matches if any of its values does */
	proptype_t ctype = PROP_TYPE(tag) & ~MV_FLAG;
	void *constantData = loadConstant(cmptarget, ctype);
	dst.rt = constantData ? mapi_rtype::property : mapi_rtype::propcmp;
	if (constantData) {
		/* Constant found and loaded -> compare to static data */
		dst.prop = EWSContext::construct<RESTRICTION_PROPERTY>();
		dst.prop->relop = op;
		dst.prop->proptag = tag;
		dst.prop->propval = TAGGED_PROPVAL{CHANGE_PROP_TYPE(tag, ctype), constantData};
	} else {
		dst.pcmp = EWSContext::construct<RESTRICTION_PROPCOMPARE>();
		dst.pcmp->relop = op;
		dst.pcmp->proptag1 = tag;
		dst.pcmp->proptag2 = getTag(cmptarget, getId);
		if (!dst.pcmp->comparable())
			throw EWSError::InvalidRestriction(E3223(dst.pcmp->proptag1, dst.pcmp->proptag2));
	}
}

void tRestriction::build_contains(RESTRICTION &dst, const tinyxml2::XMLElement *src, const sGetNameId &getId)
{
	dst.rt = mapi_rtype::content;
	dst.cont = EWSContext::construct<RESTRICTION_CONTENT>();
	if (!(dst.cont->proptag = getTag(src, getId)))
		throw EWSError::InvalidRestriction(E3224);
	proptype_t ctype = PROP_TYPE(dst.cont->proptag) & ~MV_FLAG;
	dst.cont->propval.proptag = CHANGE_PROP_TYPE(dst.cont->proptag, ctype);
	if (!dst.cont->comparable())
			throw EWSError::InvalidRestriction(E3225);
	if (!(dst.cont->propval.pvalue = loadConstant(src, ctype)))
		throw EWSError::InvalidRestriction(E3226);
	const char* mode = src->Attribute("ContainmentMode");
	if (!mode || !strcmp(mode, "FullString"))
		dst.cont->fuzzy_level = FL_FULLSTRING;
	else if (!strcmp(mode, "Prefixed"))
		dst.cont->fuzzy_level = FL_PREFIX;
	else if (!strcmp(mode, "Substring"))
		dst.cont->fuzzy_level = FL_SUBSTRING;
	else if (!strcmp(mode, "PrefixOnWords"))
		dst.cont->fuzzy_level = FL_PREFIX_ON_ANY_WORD;
	else if (!strcmp(mode, "ExactPhrase"))
		dst.cont->fuzzy_level = FL_PHRASE_MATCH;
	else
		throw EWSError::InvalidRestriction(E3227(mode));
	const char* comp = src->Attribute("ContainmentComparison");
	if (!comp || !strcmp(comp, "Exact"))
		;
	else if (!strcmp(comp, "IgnoreCase"))
		dst.cont->fuzzy_level |= FL_IGNORECASE;
	else if (!strcmp(comp, "IgnoreNonSpacingCharacters"))
		dst.cont->fuzzy_level |= FL_IGNORENONSPACE;
	else if (!strcmp(comp, "Loose"))
		dst.cont->fuzzy_level |= FL_LOOSE;
	else if (!strcmp(comp, "LooseAndIgnoreCase"))
		dst.cont->fuzzy_level |= FL_LOOSE | FL_IGNORECASE;
	else if (!strcmp(comp, "LooseAndIgnoreNonSpace"))
		dst.cont->fuzzy_level |= FL_LOOSE | FL_IGNORENONSPACE;
	else if (!strcmp(comp, "IgnoreCaseAndNoneSpacingCharacters"))
		dst.cont->fuzzy_level |= FL_LOOSE | FL_IGNORECASE | FL_IGNORENONSPACE;
	else
		throw EWSError::InvalidRestriction(E3228(comp));
}

void tRestriction::build_excludes(RESTRICTION &dst, const tinyxml2::XMLElement *src, const sGetNameId &getId)
{
	dst.rt = mapi_rtype::bitmask;
	dst.bm = EWSContext::construct<RESTRICTION_BITMASK>();
	dst.bm->bitmask_relop = bm_relop::nez;
	if (!(dst.bm->proptag = getTag(src, getId)))
		throw EWSError::InvalidRestriction(E3229);
	if (!dst.bm->comparable())
		throw EWSError::InvalidRestriction(E3230(tExtendedFieldURI::typeName(PROP_TYPE(dst.bm->proptag)), dst.bm->proptag));
	const tinyxml2::XMLElement *bitmask = src->FirstChildElement("BitMask");
	if (!bitmask)
		throw EWSError::InvalidRestriction(E3231);
	dst.bm->mask = bitmask->UnsignedAttribute("Value");
}

void tRestriction::build_exists(RESTRICTION &dst, const tinyxml2::XMLElement *src, const sGetNameId &getId)
{
	dst.rt = mapi_rtype::exist;
	dst.exist = EWSContext::construct<RESTRICTION_EXIST>();
	if (!(dst.exist->proptag = getTag(src, getId)))
		throw EWSError::InvalidRestriction(E3232);
}

void tRestriction::build_not(RESTRICTION &dst, const tinyxml2::XMLElement *src,
    const sGetNameId &getId, const sGetEssdn &getEssdn)
{
	const tinyxml2::XMLElement *child = src->FirstChildElement();
	if (!child)
		throw EWSError::InvalidRestriction(E3233);
	dst.rt = mapi_rtype::r_not;
	dst.xnot = EWSContext::construct<RESTRICTION_NOT>();
	deserialize(dst.xnot->res, child, getId, getEssdn);
}

/**
 * @brief      Match address fields against their SMTP address
 *
 * Address fields are compared by SMTP address. Items carry it either in the
 * dedicated SMTP property or, with an SMTP address type, in the plain email
 * address property. Use the SMTP property where present and the email
 * address otherwise. Items with an EX address type and no SMTP property,
 * such as delivered mail for ReceivedBy, are compared by ESSDN.
 *
 * @param      dst       Restriction built for the field
 * @param      src       XML node the restriction was built from
 * @param      getEssdn  Function to resolve SMTP addresses to ESSDNs
 */
void tRestriction::widen_addr(RESTRICTION &dst, const tinyxml2::XMLElement *src,
    const sGetEssdn &getEssdn)
{
	static constexpr struct {
		const char *uri;
		proptag_t smtp, type, addr;
	} fields[] = {
		{"calendar:Organizer", PR_SENDER_SMTP_ADDRESS,
		 PR_SENDER_ADDRTYPE, PR_SENDER_EMAIL_ADDRESS},
		{"message:From", PR_SENT_REPRESENTING_SMTP_ADDRESS,
		 PR_SENT_REPRESENTING_ADDRTYPE, PR_SENT_REPRESENTING_EMAIL_ADDRESS},
		{"message:ReceivedBy", PR_RECEIVED_BY_SMTP_ADDRESS,
		 PR_RECEIVED_BY_ADDRTYPE, PR_RECEIVED_BY_EMAIL_ADDRESS},
		{"message:ReceivedRepresenting", PR_RCVD_REPRESENTING_SMTP_ADDRESS,
		 PR_RCVD_REPRESENTING_ADDRTYPE, PR_RCVD_REPRESENTING_EMAIL_ADDRESS},
		{"message:Sender", PR_SENDER_SMTP_ADDRESS,
		 PR_SENDER_ADDRTYPE, PR_SENDER_EMAIL_ADDRESS},
	};
	if (dst.rt != mapi_rtype::property && dst.rt != mapi_rtype::content &&
	    dst.rt != mapi_rtype::exist)
		return;
	auto uri = src->FirstChildElement("FieldURI");
	auto name = uri != nullptr ? uri->Attribute("FieldURI") : nullptr;
	if (name == nullptr)
		return;
	auto f = std::find_if(std::begin(fields), std::end(fields),
	         [&](const auto &e) { return strcmp(e.uri, name) == 0; });
	if (f == std::end(fields))
		return;

	auto exist = [](proptag_t tag) {
		auto r = EWSContext::construct<RESTRICTION>();
		r->rt = mapi_rtype::exist;
		r->exist = EWSContext::construct<RESTRICTION_EXIST>();
		r->exist->proptag = tag;
		return r;
	};
	auto negate = [](RESTRICTION *in) {
		auto r = EWSContext::construct<RESTRICTION>();
		r->rt = mapi_rtype::r_not;
		r->xnot = EWSContext::construct<RESTRICTION_NOT>();
		r->xnot->res = std::move(*in);
		return r;
	};
	if (dst.rt == mapi_rtype::exist) {
		dst = std::move(*any(exist(f->smtp), exist(f->addr)));
		return;
	}
	auto retag = [&](proptag_t tag) {
		auto r = EWSContext::construct<RESTRICTION>();
		r->rt = dst.rt;
		if (dst.rt == mapi_rtype::property) {
			r->prop = EWSContext::construct<RESTRICTION_PROPERTY>(*dst.prop);
			r->prop->proptag = r->prop->propval.proptag = tag;
		} else {
			r->cont = EWSContext::construct<RESTRICTION_CONTENT>(*dst.cont);
			r->cont->proptag = r->cont->propval.proptag = tag;
		}
		return r;
	};
	/* No SMTP property, but the given address type */
	auto useAddr = [&](const char *type) {
		auto r = EWSContext::construct<RESTRICTION>();
		r->rt = mapi_rtype::property;
		r->prop = EWSContext::construct<RESTRICTION_PROPERTY>();
		r->prop->relop = RELOP_EQ;
		r->prop->proptag = f->type;
		r->prop->propval = TAGGED_PROPVAL{f->type, deconst(type)};
		return all(negate(exist(f->smtp)), r);
	};
	RESTRICTION *viaEx = nullptr;
	if (dst.rt == mapi_rtype::property && PROP_TYPE(dst.prop->proptag) == PT_UNICODE) {
		/* An address that does not resolve is compared as is */
		auto addr = static_cast<const char *>(dst.prop->propval.pvalue);
		std::string essdn;
		if (getEssdn)
			essdn = getEssdn(addr);
		viaEx = retag(f->addr);
		if (!essdn.empty())
			viaEx->prop->propval.pvalue = EWSContext::cpystr(essdn);
		viaEx = all(useAddr("EX"), viaEx);
	}
	auto viaAddr = all(useAddr("SMTP"), retag(f->addr));
	auto viaSmtp = all(negate(useAddr("SMTP")), retag(f->smtp));
	if (viaEx != nullptr)
		viaSmtp = all(negate(useAddr("EX")), viaSmtp);
	dst = std::move(*any(any(viaAddr, viaEx), viaSmtp));
}

void *tRestriction::loadConstant(const tinyxml2::XMLElement *parent, proptype_t type)
{
	const tinyxml2::XMLElement *constantNode = parent->FirstChildElement("Constant");
	if (!constantNode)
		return nullptr;
	const char* value = constantNode->Attribute("Value");
	if (!value)
		throw EWSError::InvalidRestriction(E3234);
	size_t allocSize = typeWidth(type);
	auto dest = allocSize ? EWSContext::alloc(allocSize) : nullptr;
	switch(type) {
	case PT_SHORT:{
		int temp;
		XMLError res = constantNode->QueryIntAttribute("Value", &temp);
		if (res != XML_SUCCESS || temp < SHRT_MIN || temp > USHRT_MAX)
			throw EWSError::InvalidRestriction(E3235(value));
		*static_cast<int16_t *>(dest) = temp;
		break;
	}
	case PT_ERROR:
	case PT_LONG:
		if (constantNode->QueryIntAttribute("Value", static_cast<int32_t *>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidRestriction(E3236(value));
		break;
	case PT_FLOAT:
		if (constantNode->QueryFloatAttribute("Value", static_cast<float*>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidRestriction(E3237(value));
		break;
	case PT_DOUBLE:
	case PT_APPTIME:
		if (constantNode->QueryDoubleAttribute("Value", static_cast<double*>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidRestriction(E3238(value));
		break;
	case PT_BOOLEAN:
		if (constantNode->QueryBoolAttribute("Value", static_cast<bool*>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidRestriction(E3239(value));
		break;
	case PT_CURRENCY:
	case PT_I8:
		if (constantNode->QueryInt64Attribute("Value", static_cast<int64_t *>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidRestriction(E3240(value));
		break;
	case PT_SYSTIME:
		*static_cast<uint64_t*>(dest) = sTimePoint(constantNode->Attribute("Value")).toNT(); break;
	case PT_STRING8:
	case PT_UNICODE: {
		size_t len = strlen(value);
		dest = EWSContext::alloc(len + 1);
		memcpy(static_cast<char *>(dest), value, len + 1);
		break;
	}
	case PT_BINARY: {
		std::string_view src = value;
		auto bin = static_cast<BINARY *>(dest);
		bin->pv = EWSContext::alloc(src.size() + 1);
		size_t outlen = 0;
		if (base64nl_decode_sized(src, bin->pv, src.size() + 1, &outlen) < 0)
			throw EWSError::InvalidRestriction(E3580(src));
		bin->cb = outlen;
		break;
	}
	case PT_CLSID:
		if (!static_cast<GUID *>(dest)->from_str(value))
			throw EWSError::InvalidRestriction(E3581(value));
		break;
	default:
		throw EWSError::InvalidRestriction(E3241(tExtendedFieldURI::typeName(type)));
	}
	return dest;
}

/**
 * @brief     Generate URI from named property
 *
 * @param     type       Property type
 * @param     propname   Property name information
 */
tExtendedFieldURI::tExtendedFieldURI(proptype_t type, const PROPERTY_NAME &propname) :
    PropertyType(typeName(type)),
    PropertySetId(propname.guid)
{
	if (propname.kind == MNID_ID)
		PropertyId = propname.lid;
	else if (propname.kind == MNID_STRING)
		PropertyName = propname.pname;

	auto it = std::find_if(std::begin(propsetIds), std::end(propsetIds),
	          [&](const GUID *propsetId) { return *propsetId == propname.guid; });
	if (it != std::end(propsetIds))
		DistinguishedPropertySetId = Enum::DistinguishedPropertySetType(static_cast<uint8_t>(std::distance(std::begin(propsetIds), it)));
}

/**
 * @brief      Get Tag ID
 *
 * @return     Tag ID or 0 if named property
 */
proptag_t tExtendedFieldURI::tag() const
{
	return PropertyTag ? PROP_TAG(type(), *PropertyTag) : 0;
}

/**
 * @brief      Get Tag ID
 *
 * Automatically tries to resolve named properties to the correct tag.
 *
 * @param      getId   Function to resolve property name
 *
 * @return     Tag ID
 */
proptag_t tExtendedFieldURI::tag(const sGetNameId &getId) const
{
	return PROP_TAG(type(), PropertyTag ? *PropertyTag : getId(name()));
}

/**
 * @brief      Get property name
 *
 * @return     Property name or KIND_NONE name if regular tag.
 */
PROPERTY_NAME tExtendedFieldURI::name() const
{
	static constexpr PROPERTY_NAME NONAME{KIND_NONE, {}, 0, nullptr};
	if (!PropertySetId && !DistinguishedPropertySetId)
		return NONAME;
	PROPERTY_NAME name{};
	name.guid = PropertySetId ? *PropertySetId : *propsetIds[DistinguishedPropertySetId->index()];
	if (PropertyName) {
		name.kind = MNID_STRING;
		name.pname = deconst(PropertyName->c_str());
	} else if (PropertyId) {
		name.kind = MNID_ID;
		name.lid = *PropertyId;
	} else {
		return NONAME;
	}
	return name;
}

/**
 * @brief      Write tag information to shape
 *
 * @param      shape  Shape to store tag in
 * @param      add    Whether the tag is to be added or removed
 */
void tExtendedFieldURI::tags(sShape& shape, bool add) const
{
	if (PropertyTag)
		shape.add(tag(), add ? sShape::FL_EXT : sShape::FL_RM);
	else if ((PropertySetId || DistinguishedPropertySetId) && (PropertyName || PropertyId))
		shape.add(name(), type(), add ? sShape::FL_EXT : sShape::FL_RM);
	else
		throw InputError(E3061);
}

/**
 * @brief      Get tag type
 *
 * @return     Tag type ID
 */
proptype_t tExtendedFieldURI::type() const
{
	auto type = std::lower_bound(typeMap.cbegin(), typeMap.cend(), PropertyType.c_str(),
	            [](const TMEntry &v1, const char *v2) STATIC_IN_CXX23 {
	            	return strcmp(v1.first, v2) < 0;
	            });
	if (type == typeMap.end() || strcmp(type->first, PropertyType.c_str()))
		throw InputError(E3059(PropertyType));
	return type->second;
}

/**
 * @brief     Get EWS type name from tag type
 *
 * @param     type    Tag type to convert
 *
 * @return    EWS type name
 */
const char *tExtendedFieldURI::typeName(proptype_t type)
{
	switch (type) {
	case PT_MV_APPTIME: return "ApplicationTimeArray";
	case PT_APPTIME: return "ApplicationTime";
	case PT_BINARY: return "Binary";
	case PT_MV_BINARY: return "BinaryArray";
	case PT_BOOLEAN: return "Boolean";
	case PT_CLSID: return "CLSID";
	case PT_MV_CLSID: return "CLSIDArray";
	case PT_CURRENCY: return "Currency";
	case PT_MV_CURRENCY: return "CurrencyArray";
	case PT_DOUBLE: return "Double";
	case PT_MV_DOUBLE: return "DoubleArray";
	case PT_ERROR: return "Error";
	case PT_FLOAT: return "Float";
	case PT_MV_FLOAT: return "FloatArray";
	case PT_LONG: return "Integer";
	case PT_MV_LONG: return "IntegerArray";
	case PT_I8: return "Long";
	case PT_MV_I8: return "LongArray";
	case PT_NULL: return "Null";
	case PT_OBJECT: return "Object";
	case PT_SHORT: return "Short";
	case PT_MV_SHORT: return "ShortArray";
	case PT_UNICODE: return "String";
	case PT_MV_UNICODE: return "StringArray";
	case PT_SYSTIME: return "SystemTime";
	case PT_MV_SYSTIME: return "SystemTimeArray";
	default: return "Unknown";
	}
}

///////////////////////////////////////////////////////////////////////////////

tExtendedProperty::tExtendedProperty(const TAGGED_PROPVAL& tp, const PROPERTY_NAME& pn) :
	ExtendedFieldURI(pn.kind == KIND_NONE ?
	                 tExtendedFieldURI(tp.proptag) :
	                 tExtendedFieldURI(PROP_TYPE(tp.proptag), pn)),
	propval(tp)
{}

/**
 * @brief      Deserialize multi-value property
 *
 * @param      xml     XML values node
 * @param      type    Property type
 * @param      values  Member to write values to (&SomeType::some_member)
 *
 * @tparam     C     Container type
 * @tparam     T     Value type
 */
template<typename C, typename T>
void tExtendedProperty::deserializeMV(const XMLElement *xml, proptype_t type, T *C::* values)
{
	C* container = static_cast<C*>(propval.pvalue);
	container->count = 0;
	for (const XMLElement *child = xml->FirstChildElement("Value");
	     child != nullptr; child = child->NextSiblingElement("Value"))
		++container->count;
	container->*values = EWSContext::alloc<T>(container->count);
	const XMLElement *child = xml->FirstChildElement("Value");
	for (T *value = container->*values; value < container->*values + container->count; ++value) {
		deserialize(child, type&~MV_FLAG, value);
		child = child->NextSiblingElement("Value");
	}
}

/**
 * @brief      Deserialize property
 *
 * @param      xml   XML value node
 * @param      type  Property type
 * @param      dest  Value destination or nullptr to automatically allocate
 */
void tExtendedProperty::deserialize(const XMLElement *xml, proptype_t type, void *dest)
{
	size_t allocSize = typeWidth(type);
	if (!dest)
		propval.pvalue = dest = allocSize ? EWSContext::alloc(allocSize) : nullptr;
	const char* content = xml->GetText();
	switch(type) {
	case PT_SHORT:{
		int temp;
		XMLError res = xml->QueryIntText(&temp);
		if (res != XML_SUCCESS || temp < SHRT_MIN || temp > USHRT_MAX)
			/* be flexible, allow both signed and unsigned range */
			throw EWSError::InvalidExtendedPropertyValue(E3101(content ? content : "(nil)"));
		*static_cast<int16_t *>(dest) = temp;
		break;
	}
	case PT_ERROR:
	case PT_LONG:
		if (xml->QueryIntText(static_cast<int32_t *>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidExtendedPropertyValue(E3102(content ? content : "(nil)"));
		break;
	case PT_FLOAT:
		if (xml->QueryFloatText(static_cast<float*>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidExtendedPropertyValue(E3103(content ? content : "(nil)"));
		break;
	case PT_DOUBLE:
	case PT_APPTIME:
		if (xml->QueryDoubleText(static_cast<double*>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidExtendedPropertyValue(E3104(content ? content : "(nil)"));
		break;
	case PT_BOOLEAN:
		if (xml->QueryBoolText(static_cast<bool*>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidExtendedPropertyValue(E3105(content ? content : "(nil)"));
		break;
	case PT_CURRENCY:
	case PT_I8:
		if (xml->QueryInt64Text(static_cast<int64_t *>(dest)) != XML_SUCCESS)
			throw EWSError::InvalidExtendedPropertyValue(E3106(content ? content : "(nil)"));
		break;
	case PT_SYSTIME:
		*static_cast<uint64_t*>(dest) = sTimePoint(xml->GetText()).toNT(); break;
	case PT_STRING8:
	case PT_UNICODE: {
		auto src = znul(xml->GetText());
		size_t len = strlen(src);
		if (!dest)
			propval.pvalue = dest = EWSContext::alloc(len + 1);
		else
			dest = *static_cast<char**>(dest) = EWSContext::alloc<char>(len + 1);
		memcpy(static_cast<char*>(dest), src, len + 1);
		break;
	}
	case PT_BINARY: {
		std::string_view src = znul(content);
		auto bin = static_cast<BINARY *>(dest);
		bin->cb = 0;
		bin->pv = EWSContext::alloc(src.size() + 1);
		size_t outlen = 0;
		if (base64nl_decode_sized(src, bin->pv, src.size() + 1, &outlen) < 0)
			throw EWSError::InvalidExtendedPropertyValue(E3493(src));
		bin->cb = outlen;
		break;
	}
	case PT_MV_SHORT:
		deserializeMV(xml, type, &SHORT_ARRAY::ps); break;
	case PT_MV_LONG:
		deserializeMV(xml, type, &LONG_ARRAY::pl); break;
	case PT_MV_FLOAT:
		deserializeMV(xml, type, &FLOAT_ARRAY::mval); break;
	case PT_MV_DOUBLE:
	case PT_MV_APPTIME:
		deserializeMV(xml, type, &DOUBLE_ARRAY::mval); break;
	case PT_MV_I8:
	case PT_MV_CURRENCY:
	case PT_MV_SYSTIME:
		deserializeMV(xml, type, &LONGLONG_ARRAY::pll); break;
	case PT_MV_STRING8:
	case PT_MV_UNICODE:
		deserializeMV(xml, type, &STRING_ARRAY::ppstr); break;
	case PT_MV_BINARY:
		deserializeMV(xml, type, &BINARY_ARRAY::pbin); break;
	default:
		throw NotImplementedError(E3107(tExtendedFieldURI::typeName(type)));
	}
}

/**
 * @brief      Unpack multi-value property
 *
 * @param      data  Property data
 * @param      type  Property type
 * @param      xml   XML node to store values in
 * @param      value Pointer to member containing values
 *
 * @tparam     C     Structure used to hold values
 * @tparam     T     Type of the values to store
 */
template<typename C, typename T>
inline void tExtendedProperty::serializeMV(const void *data, proptype_t type,
    XMLElement *xml, T *C::* value) const
{
	const C* content = static_cast<const C*>(data);
	for (T *val = content->*value; val < content->*value + content->count; ++val) {
		if constexpr (std::is_same_v<T, char*>)
			serialize(*val, type&~MV_FLAG, xml->InsertNewChildElement("t:Value"));
		else
			serialize(val, type&~MV_FLAG, xml->InsertNewChildElement("t:Value"));
	}
}

/**
 * @brief      Write property value to XML
 *
 * @param      data  Property data
 * @param      type  Property type
 * @param      xml   XML node to store value(s) in
 */
void tExtendedProperty::serialize(const void *data, proptype_t type, XMLElement *xml) const
{
	switch (type) {
	case PT_BOOLEAN:
		return xml->SetText(bool(*(reinterpret_cast<const uint8_t*>(data))));
	case PT_SHORT:
		return xml->SetText(*reinterpret_cast<const int16_t *>(data));
	case PT_LONG:
	case PT_ERROR:
		return xml->SetText(*reinterpret_cast<const int32_t *>(data));
	case PT_I8:
	case PT_CURRENCY:
		return xml->SetText(*reinterpret_cast<const int64_t *>(data));
	case PT_SYSTIME:
		return sTimePoint::fromNT(*reinterpret_cast<const int64_t *>(data)).serialize(xml);
	case PT_FLOAT:
		return xml->SetText(*(reinterpret_cast<const float*>(data)));
	case PT_DOUBLE:
	case PT_APPTIME:
		return xml->SetText(*(reinterpret_cast<const double*>(data)));
	case PT_STRING8:
	case PT_UNICODE: {
		std::string filtered(reinterpret_cast<const char *>(data));
		utf8_filter(filtered.data());
		filtered.resize(strlen(filtered.c_str()));
		return xml->SetText(filtered.c_str());
	}
	case PT_BINARY:
		return xml->SetText(sBase64Binary(static_cast<const BINARY*>(data)).serialize().c_str());
	case PT_MV_SHORT:
		return serializeMV(data, type, xml, &SHORT_ARRAY::ps);
	case PT_MV_LONG:
		return serializeMV(data, type, xml, &LONG_ARRAY::pl);
	case PT_MV_I8:
	case PT_MV_CURRENCY:
	case PT_MV_SYSTIME:
		return serializeMV(data, type, xml, &LONGLONG_ARRAY::pll);
	case PT_MV_FLOAT:
		return serializeMV(data, type, xml, &FLOAT_ARRAY::mval);
	case PT_MV_DOUBLE:
	case PT_MV_APPTIME:
		return serializeMV(data, type, xml, &DOUBLE_ARRAY::mval);
	case PT_MV_STRING8:
	case PT_MV_UNICODE:
		return serializeMV(data, type, xml, &STRING_ARRAY::ppstr);
	case PT_MV_BINARY:
		return serializeMV(data, type, xml, &BINARY_ARRAY::pbin);
	}
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Generate SORTORDER_SET from FieldOrder list
 *
 * Result is stack allocated and must not be manually freed.
 *
 * @param      sorts   List of field orders
 * @param      getId   @param      getId
 *
 * @return     Pointer to SORTORDER_SET structure or nullptr if input array is empty
 */
SORTORDER_SET* tFieldOrder::build(const std::vector<tFieldOrder>& sorts, const sGetNameId& getId)
{
	if (sorts.empty())
		return nullptr;
	if (sorts.size() > UINT16_MAX)
		throw InputError(E3247);
	SORTORDER_SET* sset = EWSContext::construct<SORTORDER_SET>();
	sset->count = sorts.size();
	sset->ccategories = sset->cexpanded = 0;
	sset->psort = EWSContext::alloc<SORT_ORDER>(sset->count);
	SORT_ORDER* current = sset->psort;
	for (const tFieldOrder& sort : sorts) {
		auto tag = sort.fieldURI.tag(getId);
		current->type = PROP_TYPE(tag);
		current->propid = PROP_ID(tag);
		current->table_sort = sort.Order.index();
		++current;
	}
	return sset;
}

///////////////////////////////////////////////////////////////////////////////

decltype(tFieldURI::tagMap) tFieldURI::tagMap = {
	{"calendar:DateTimeStamp", PR_CREATION_TIME},
	{"calendar:End", PR_END_DATE},
	{"calendar:IsResponseRequested", PR_RESPONSE_REQUESTED},
	{"calendar:Organizer", PR_SENDER_ADDRTYPE},
	{"calendar:Organizer", PR_SENDER_EMAIL_ADDRESS},
	{"calendar:Organizer", PR_SENDER_NAME},
	{"calendar:Organizer", PR_SENDER_SMTP_ADDRESS},
	{"calendar:Organizer", PR_SENT_REPRESENTING_ADDRTYPE},
	{"calendar:Organizer", PR_SENT_REPRESENTING_EMAIL_ADDRESS},
	{"calendar:Organizer", PR_SENT_REPRESENTING_NAME},
	{"calendar:Organizer", PR_SENT_REPRESENTING_SMTP_ADDRESS},
	{"calendar:Start", PR_START_DATE},
	{"contacts:AssistantName", PR_ASSISTANT},
	{"contacts:Birthday", PR_BIRTHDAY},
	{"contacts:BusinessHomePage", PR_BUSINESS_HOME_PAGE},
	{"contacts:Children", PR_CHILDRENS_NAMES},
	{"contacts:CompanyName", PR_COMPANY_NAME},
	{"contacts:CompleteName", PR_DISPLAY_NAME_PREFIX},
	{"contacts:CompleteName", PR_DISPLAY_NAME},
	{"contacts:CompleteName", PR_GENERATION},
	{"contacts:CompleteName", PR_GIVEN_NAME},
	{"contacts:CompleteName", PR_INITIALS},
	{"contacts:CompleteName", PR_MIDDLE_NAME},
	{"contacts:CompleteName", PR_NICKNAME},
	{"contacts:CompleteName", PR_SURNAME},
	{"contacts:Department", PR_DEPARTMENT_NAME},
	{"contacts:DisplayName", PR_DISPLAY_NAME},
	{"contacts:Generation", PR_GENERATION},
	{"contacts:GivenName", PR_GIVEN_NAME},
	{"contacts:Initials", PR_INITIALS},
	{"contacts:JobTitle", PR_TITLE},
	{"contacts:Manager", PR_MANAGER_NAME},
	{"contacts:MiddleName", PR_MIDDLE_NAME},
	{"contacts:Nickname", PR_NICKNAME},
	{"contacts:OfficeLocation", PR_OFFICE_LOCATION},
	{"contacts:Profession", PR_PROFESSION},
	{"contacts:SpouseName", PR_SPOUSE_NAME},
	{"contacts:Surname", PR_SURNAME},
	{"contacts:WeddingAnniversary", PR_WEDDING_ANNIVERSARY},
	{"folder:ChildFolderCount", PR_FOLDER_CHILD_COUNT},
	{"folder:DisplayName", PR_DISPLAY_NAME},
	{"folder:DistinguishedFolderId", PidTagFolderId},
	{"folder:FolderClass", PR_CONTAINER_CLASS},
	{"folder:FolderId", PidTagFolderId},
	{"folder:ManagedFolderInformation", PR_FOLDER_TYPE},
	{"folder:ParentFolderId", PR_PARENT_ENTRYID},
	{"folder:TotalCount", PR_CONTENT_COUNT},
	{"folder:UnreadCount", PR_CONTENT_UNREAD},
	{"item:ConversationId", PR_CONVERSATION_ID},
	{"item:Culture", PR_MESSAGE_LOCALE_ID},
	{"item:DateTimeCreated", PR_CREATION_TIME},
	{"item:DateTimeReceived", PR_MESSAGE_DELIVERY_TIME},
	{"item:DateTimeSent", PR_CLIENT_SUBMIT_TIME},
	{"item:DisplayBcc", PR_DISPLAY_BCC},
	{"item:DisplayCc", PR_DISPLAY_CC},
	{"item:DisplayTo", PR_DISPLAY_TO},
	{"item:Flag", PR_FLAG_STATUS},
	{"item:HasAttachments", PR_HASATTACH},
	{"item:Importance", PR_IMPORTANCE},
	{"item:InReplyTo", PR_IN_REPLY_TO_ID},
	{"item:InternetMessageHeaders", PR_TRANSPORT_MESSAGE_HEADERS},
	{"item:IsAssociated", PR_ASSOCIATED},
	{"item:ItemClass", PR_MESSAGE_CLASS},
	{"item:LastModifiedName", PR_LAST_MODIFIER_NAME},
	{"item:LastModifiedTime", PR_LAST_MODIFICATION_TIME},
	{"item:ParentFolderId", PR_PARENT_ENTRYID},
	{"item:Sensitivity", PR_SENSITIVITY},
	{"item:Size", PR_MESSAGE_SIZE},
	{"item:Subject", PR_SUBJECT},
	{"meeting:DateTimeStamp", PR_CREATION_TIME},
	{"meeting:DateTimeStamp", PR_LOCAL_COMMIT_TIME},
	{"meeting:HasBeenProcessed", PR_PROCESSED},
	{"meeting:IsDelegated", PR_DELEGATED_BY_RULE},
	{"message:ConversationIndex", PR_CONVERSATION_INDEX},
	{"message:ConversationTopic", PR_CONVERSATION_TOPIC},
	{"message:From", PR_SENT_REPRESENTING_ADDRTYPE},
	{"message:From", PR_SENT_REPRESENTING_EMAIL_ADDRESS},
	{"message:From", PR_SENT_REPRESENTING_NAME},
	{"message:From", PR_SENT_REPRESENTING_SMTP_ADDRESS},
	{"message:InternetMessageId", PR_INTERNET_MESSAGE_ID},
	{"message:IsDeliveryReceiptRequested", PR_ORIGINATOR_DELIVERY_REPORT_REQUESTED},
	{"message:IsRead", PR_READ},
	{"message:IsReadReceiptRequested", PR_READ_RECEIPT_REQUESTED},
	{"message:IsResponseRequested", PR_RESPONSE_REQUESTED},
	{"message:ReceivedBy", PR_RECEIVED_BY_ADDRTYPE},
	{"message:ReceivedBy", PR_RECEIVED_BY_EMAIL_ADDRESS},
	{"message:ReceivedBy", PR_RECEIVED_BY_NAME},
	{"message:ReceivedRepresenting", PR_RCVD_REPRESENTING_ADDRTYPE},
	{"message:ReceivedRepresenting", PR_RCVD_REPRESENTING_EMAIL_ADDRESS},
	{"message:ReceivedRepresenting", PR_RCVD_REPRESENTING_NAME},
	{"message:References", PR_INTERNET_REFERENCES},
	{"message:Sender", PR_SENDER_ADDRTYPE},
	{"message:Sender", PR_SENDER_EMAIL_ADDRESS},
	{"message:Sender", PR_SENDER_NAME},
	{"message:Sender", PR_SENDER_SMTP_ADDRESS},
};

decltype(tFieldURI::nameMap) tFieldURI::nameMap = {
	{"calendar:AllowNewTimeProposal", {NtAppointmentNotAllowPropose, PT_BOOLEAN}},
	{"calendar:AppointmentReplyTime", {NtAppointmentReplyTime, PT_SYSTIME}},
	{"calendar:AppointmentState", {NtAppointmentStateFlags, PT_LONG}},
	{"calendar:AppointmentSequenceNumber", {NtAppointmentSequence, PT_LONG}},
	{"calendar:CalendarItemType", {NtAppointmentRecur, PT_BINARY}},
	{"calendar:CalendarItemType", {NtRecurring, PT_BOOLEAN}},
	{"calendar:CalendarItemType", {NtExceptionReplaceTime, PT_SYSTIME}},
	{"calendar:ConferenceType", {NtConferencingType, PT_LONG}},
	{"calendar:Duration", {NtAppointmentDuration, PT_LONG}},
	{"calendar:DeletedOccurrences", {NtAppointmentRecur, PT_BINARY}},
	{"calendar:DoNotForwardMeeting", {NtMeetingDoNotForward, PT_BOOLEAN}},
	{"calendar:End", {NtAppointmentEndWhole, PT_SYSTIME}},
	{"calendar:End", {NtCommonEnd, PT_SYSTIME}},
	{"calendar:EndTimeZone", {NtCalendarTimeZone, PT_UNICODE}},
	{"calendar:EndTimeZone", {NtTimeZoneDescription, PT_UNICODE}},
	{"calendar:EndTimeZone", {NtAppointmentTimeZoneDefinitionEndDisplay, PT_BINARY}},
	{"calendar:EndTimeZoneId", {NtCalendarTimeZone, PT_UNICODE}},
	{"calendar:EndTimeZoneId", {NtAppointmentTimeZoneDefinitionEndDisplay, PT_BINARY}},
	{"calendar:IsAllDayEvent", {NtAppointmentSubType, PT_BOOLEAN}},
	{"calendar:IsCancelled", {NtAppointmentStateFlags, PT_LONG}},
	{"calendar:IsMeeting", {NtAppointmentStateFlags, PT_LONG}},
	{"calendar:IsOnlineMeeting", {NtConferencingCheck, PT_BOOLEAN}},
	{"calendar:IsRecurring", {NtRecurring, PT_BOOLEAN}},
	{"calendar:LegacyFreeBusyStatus", {NtBusyStatus, PT_LONG}},
	{"calendar:Location", {NtLocation, PT_UNICODE}},
	{"calendar:MeetingRequestWasSent", {NtFInvited, PT_BOOLEAN}},
	{"calendar:MeetingWorkspaceUrl", {NtMeetingWorkspaceUrl, PT_UNICODE}},
	{"calendar:ModifiedOccurrences", {NtAppointmentRecur, PT_BINARY}},
	{"calendar:MyResponseType", {NtResponseStatus, PT_LONG}},
	{"calendar:NetShowUrl", {NtNetShowUrl, PT_UNICODE}},
	{"calendar:OriginalStart", {NtExceptionReplaceTime, PT_SYSTIME}},
	{"calendar:Recurrence", {NtAppointmentRecur, PT_BINARY}},
	{"calendar:RecurrenceId", {NtExceptionReplaceTime, PT_SYSTIME}},
	{"calendar:Start", {NtAppointmentStartWhole, PT_SYSTIME}},
	{"calendar:Start", {NtCommonStart, PT_SYSTIME}},
	{"calendar:StartTimeZone", {NtCalendarTimeZone, PT_UNICODE}},
	{"calendar:StartTimeZone", {NtTimeZoneDescription, PT_UNICODE}},
	{"calendar:StartTimeZone", {NtAppointmentTimeZoneDefinitionStartDisplay, PT_BINARY}},
	{"calendar:StartTimeZoneId", {NtCalendarTimeZone, PT_UNICODE}},
	{"calendar:StartTimeZoneId", {NtAppointmentTimeZoneDefinitionStartDisplay, PT_BINARY}},
	{"calendar:TimeZone", {NtTimeZoneDescription, PT_UNICODE}},
	{"calendar:UID", {NtGlobalObjectId, PT_BINARY}},
	{"calendar:When", {NtRecurrencePattern, PT_UNICODE}},
	{"contacts:CompleteName", {NtYomiFirstName, PT_UNICODE}},
	{"contacts:CompleteName", {NtYomiLastName, PT_UNICODE}},
	{"contacts:DisplayName", {NtFileAs, PT_UNICODE}},
	{"contacts:FileAs", {NtFileAs, PT_UNICODE}},
	{"contacts:FileAsMapping", {NtFileUnderId, PT_LONG}},
	{"contacts:PostalAddressIndex", {NtPostalAddressIndex, PT_LONG}},
	{"contacts:YomiCompanyName", {NtYomiCompanyName, PT_UNICODE}},
	{"item:Categories", {NtCategories, PT_MV_UNICODE}},
	{"item:Flag", {NtTaskDateCompleted, PT_SYSTIME}},
	{"item:Flag", {NtTaskDueDate, PT_SYSTIME}},
	{"item:Flag", {NtTaskStartDate, PT_SYSTIME}},
	{"item:ReminderDueBy", {NtReminderTime, PT_SYSTIME}},
	{"item:ReminderIsSet", {NtReminderSet, PT_BOOLEAN}},
	{"item:ReminderMinutesBeforeStart", {NtReminderDelta, PT_LONG}},
	{"meeting:IsOrganizer", {NtCalendarIsOrganizer, PT_BOOLEAN}},
	{"meeting:IsOutOfDate", {NtMeetingType, PT_LONG}},
	{"meeting:RecurrenceId", {NtExceptionReplaceTime, PT_SYSTIME}},
	{"meeting:ResponseType", {NtResponseStatus, PT_LONG}},
	{"meeting:UID", {NtGlobalObjectId, PT_BINARY}},
	{"meetingRequest:ChangeHighlights", {NtChangeHighlight, PT_LONG}},
	{"meetingRequest:IntendedFreeBusyStatus", {NtIntendedBusyStatus, PT_LONG}},
	{"meetingRequest:MeetingRequestType", {NtMeetingType, PT_LONG}},
	{"task:ActualWork", {NtTaskActualEffort, PT_LONG}},
	// {"task:AssignedTime", {}},
	{"task:BillingInformation", {NtBilling, PT_UNICODE}},
	// {"task:ChangeCount", {}},
	{"task:Companies", {NtCompanies, PT_MV_UNICODE}},
	{"task:CompleteDate", {NtTaskDateCompleted, PT_SYSTIME}},
	// {"task:Contacts", {}},
	// {"task:DelegationState", {}},
	// {"task:Delegator", {}},
	{"task:DueDate", {NtTaskDueDate, PT_SYSTIME}},
	// {"task:IsAssignmentEditable", {}},
	{"task:IsComplete", {NtTaskComplete, PT_BOOLEAN}},
	{"task:IsRecurring", {NtTaskFRecurring, PT_BOOLEAN}},
	// {"task:IsTeamTask", {}},
	{"task:Mileage", {NtMileage, PT_UNICODE}},
	{"task:Owner", {NtTaskOwner, PT_UNICODE}},
	{"task:PercentComplete", {NtPercentComplete, PT_DOUBLE}},
	{"task:Recurrence", {NtTaskRecurrence, PT_BINARY}},
	{"task:StartDate", {NtTaskStartDate, PT_SYSTIME}},
	{"task:Status", {NtTaskStatus, PT_LONG}},
	// {"task:StatusDescription", {}},
	{"task:TotalWork", {NtTaskEstimatedEffort, PT_LONG}},
};

decltype(tFieldURI::specialMap) tFieldURI::specialMap = {{
	{"calendar:AdjacentMeetingCount", sShape::Conflicts},
	{"calendar:AdjacentMeetings", sShape::Conflicts},
	{"calendar:ConflictingMeetingCount", sShape::Conflicts},
	{"calendar:ConflictingMeetings", sShape::Conflicts},
	{"calendar:FirstOccurrence", sShape::Occurrences},
	{"calendar:IsOrganizer", sShape::IsOrganizer},
	{"calendar:LastOccurrence", sShape::Occurrences},
	{"calendar:OptionalAttendees", sShape::OptionalAttendees},
	{"calendar:RequiredAttendees", sShape::RequiredAttendees},
	{"calendar:Resources", sShape::Resources},
	{"folder:EffectiveRights", sShape::Rights},
	{"folder:PermissionSet", sShape::Permissions},
	{"item:Attachments", sShape::Attachments},
	{"item:Body", sShape::Body},
	{"item:EffectiveRights", sShape::Rights},
	{"item:IsDraft", sShape::MessageFlags},
	{"item:IsFromMe", sShape::MessageFlags},
	{"item:IsResend", sShape::MessageFlags},
	{"item:IsSubmitted", sShape::MessageFlags},
	{"item:IsUnmodified", sShape::MessageFlags},
	{"item:MimeContent", sShape::MimeContent},
	{"item:Preview", sShape::Preview},
	{"item:ResponseObjects", sShape::ResponseObjects},
	{"item:StoreEntryId", sShape::StoreEntryId},
	{"item:TextBody", sShape::TextBody},
	{"item:UniqueBody", sShape::UniqueBody},
	{"meeting:AssociatedCalendarItemId", sShape::AssociatedCalendarItemId},
	{"message:BccRecipients", sShape::BccRecipients},
	{"message:CcRecipients", sShape::CcRecipients},
	{"message:ReplyTo", sShape::ReplyToRecipients},
	{"message:ToRecipients", sShape::ToRecipients},
}};


void tFieldURI::tags(sShape& shape, bool add) const
{
	if (FieldURI == "item:ItemId")
		return;
	auto tags = tagMap.equal_range(FieldURI);
	for (auto it = tags.first; it != tags.second; ++it)
		shape.add(it->second, add ? sShape::FL_FIELD : sShape::FL_RM);
	bool found = tags.first != tags.second;
	/*
	 * Only filled by deriveSmtp. Kept out of tagMap so that tag does not
	 * pick them for restrictions and sorting.
	 */
	static constexpr std::pair<const char *, proptag_t> smtpTags[] = {
		{"message:ReceivedBy", PR_RECEIVED_BY_SMTP_ADDRESS},
		{"message:ReceivedRepresenting", PR_RCVD_REPRESENTING_SMTP_ADDRESS},
	};
	for (const auto &[uri, tag] : smtpTags)
		if (FieldURI == uri)
			shape.add(tag, add ? sShape::FL_FIELD : sShape::FL_RM);

	auto names = nameMap.equal_range(FieldURI);
	for (auto it = names.first; it != names.second; ++it)
		shape.add(it->second.first, it->second.second,
		          add ? sShape::FL_FIELD : sShape::FL_RM);
	found |= names.first != names.second;

	auto specials = std::lower_bound(specialMap.cbegin(), specialMap.cend(), FieldURI.c_str(),
	                [](const SMEntry &v1, const char *v2) STATIC_IN_CXX23 {
	                	return strcmp(v1.first, v2) < 0;
	                });
	if (specials != specialMap.end() && specials->first == FieldURI) {
		shape.special |= specials->second;
		found = true;
	}
	if (found)
		return;
	if (FieldURI == "item:WebClientReadFormQueryString" ||
	    FieldURI == "item:WebClientEditFormQueryString")
		mlog(LV_DEBUG, "ews: unsupported field URI '%s' (ignored)", FieldURI.c_str());
	else
		mlog(LV_NOTICE, "ews: unknown field URI '%s' (ignored)", FieldURI.c_str());
}

/**
 * @brief      Return tag of the field
 *
 * If a field is mapped to multiple tags, only the first tag is returned.
 * Automatically tries to resolve named properties to the correct tag.
 *
 * @param      getId   Function to resolve property name
 *
 * @return    Tag or 0 if not found
 */
proptag_t tFieldURI::tag(const sGetNameId& getId) const
{
	auto tags = tagMap.equal_range(FieldURI);
	if (tags.first != tagMap.end())
		return tags.first->second;
	auto names = nameMap.equal_range(FieldURI);
	return names.first == nameMap.end() ? 0 :
	       PROP_TAG(names.first->second.second, getId(names.first->second.first));
}

///////////////////////////////////////////////////////////////////////////////

tItemAttachment::tItemAttachment(const sAttachmentId &aid, sShape &&shape) :
    tAttachment(aid, shape)
{
	Item.emplace(std::in_place_type_t<tMessage>(), sShape{});
	if (shape.mimeContent.has_value())
		std::get<tMessage>(*Item).MimeContent.emplace(std::move(*shape.mimeContent));
}

tFileAttachment::tFileAttachment(const sAttachmentId& aid, const sShape& shape) : tAttachment(aid, shape)
{
	const TAGGED_PROPVAL *tp = shape.get(PR_ATTACH_DATA_BIN);
	if (tp) {
		Content.emplace(*tp);
		Size = Content->size();
	}
}

/**
 * @brief      Properties of a new attachment made from this one
 *
 * @return     Properties, valid for the duration of the request
 */
std::vector<TAGGED_PROPVAL> tFileAttachment::props() const
{
	std::vector<TAGGED_PROPVAL> props;
	if (Name) {
		auto name = EWSContext::cpystr(*Name);
		props.emplace_back(PR_ATTACH_LONG_FILENAME, name);
		props.emplace_back(PR_ATTACH_FILENAME, name);
		props.emplace_back(PR_DISPLAY_NAME, name);
	}
	if (ContentType)
		props.emplace_back(PR_ATTACH_MIME_TAG, EWSContext::cpystr(*ContentType));
	if (ContentId)
		props.emplace_back(PR_ATTACH_CONTENT_ID, EWSContext::cpystr(*ContentId));
	static constexpr uint32_t method = ATTACH_BY_VALUE;
	props.emplace_back(PR_ATTACH_METHOD, deconst(&method));
	if (IsInline && *IsInline) {
		static constexpr uint32_t flags = ATT_MHTML_REF;
		props.emplace_back(PR_ATTACH_FLAGS, deconst(&flags));
	}
	if (IsContactPhoto && *IsContactPhoto)
		props.emplace_back(PR_ATTACHMENT_CONTACTPHOTO, deconst(&byte_value_one));
	if (Content) {
		auto bin = EWSContext::construct<BINARY>(BINARY{static_cast<uint32_t>(Content->size()), {EWSContext::alloc<char>(Content->size())}});
		memcpy(bin->pc, Content->data(), bin->cb);
		props.emplace_back(PR_ATTACH_DATA_BIN, bin);
		props.emplace_back(PR_ATTACH_SIZE, EWSContext::construct<int32_t>(bin->cb));
	}
	return props;
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief     Collect property tags and names for folder shape

 * @param     shape   Shape to store tags in
 */
void tFolderResponseShape::tags(sShape& shape) const
{
	for (auto tag : tagsStructural)
		shape.add(tag);
	size_t baseShape = BaseShape.index();
	for (auto tag : tagsIdOnly)
		shape.add(tag, sShape::FL_FIELD);
	if (baseShape >= 1)
		for (auto tag : tagsDefault)
			shape.add(tag, sShape::FL_FIELD);
	if (baseShape == 2) {
		/* "tagsAll" is really an _extra_ list (over default), not "all" */
		for (auto tag : tagsAll)
			shape.add(tag, sShape::FL_FIELD);

		/* XXX
		bool is_root = ... == PRIVATE_FID_ROOT;
		if (is_root)
			for (auto tag : tagsAllRootOnly)
				shape.add(tag, sShape::FL_FIELD);
		*/
	}
	if (AdditionalProperties)
		for (const auto& additional : *AdditionalProperties)
			additional.tags(shape);
}

///////////////////////////////////////////////////////////////////////////////

tFolderType::tFolderType(const sShape& shape) : tBaseFolderType(shape)
{
	fromProp(shape.get(PR_CONTENT_UNREAD), UnreadCount);
}

///////////////////////////////////////////////////////////////////////////////

uint32_t tFractionalPageView::offset(uint32_t total) const
{
	return static_cast<size_t>(total) * Numerator / Denominator;
}

void tFractionalPageView::update(tFindResponsePagingAttributes& attr, uint32_t count, uint32_t total) const
{
	attr.NumeratorOffset = offset(total) + count;
	attr.AbsoluteDenominator = total;
}

///////////////////////////////////////////////////////////////////////////////

tGuid::tGuid(const GUID& guid) : GUID(guid)
{}

std::string tGuid::serialize() const
{
	std::string repr(36, '\0');
	to_str(repr.data(), 37);
	return repr;
}

///////////////////////////////////////////////////////////////////////////////

/* bisected map (must be kept in lexicographic order) */
decltype(tIndexedFieldURI::tagMap) tIndexedFieldURI::tagMap = {{
	{{"contacts:PhoneNumber", "AssistantPhone"}, PR_ASSISTANT_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "BusinessFax"}, PR_BUSINESS_FAX_NUMBER},
	{{"contacts:PhoneNumber", "BusinessPhone"}, PR_BUSINESS_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "BusinessPhone2"}, PR_BUSINESS2_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "Callback"}, PR_CALLBACK_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "CarPhone"}, PR_CAR_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "CompanyMainPhone"}, PR_COMPANY_MAIN_PHONE_NUMBER},
	{{"contacts:PhoneNumber", "HomeFax"}, PR_HOME_FAX_NUMBER},
	{{"contacts:PhoneNumber", "HomePhone"}, PR_HOME_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "HomePhone2"}, PR_HOME2_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "Isdn"}, PR_ISDN_NUMBER},
	{{"contacts:PhoneNumber", "MobilePhone"}, PR_MOBILE_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "OtherFax"}, PR_PRIMARY_FAX_NUMBER},
	{{"contacts:PhoneNumber", "OtherTelephone"}, PR_OTHER_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "Pager"}, PR_PAGER_TELEPHONE_NUMBER}, // same as PR_BEEPER_TELEPHONE_NUMBER
	{{"contacts:PhoneNumber", "PrimaryPhone"}, PR_PRIMARY_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "RadioPhone"}, PR_RADIO_TELEPHONE_NUMBER},
	{{"contacts:PhoneNumber", "Telex"}, PR_TELEX_NUMBER},
	{{"contacts:PhoneNumber", "TtyTddPhone"}, PR_TTYTDD_PHONE_NUMBER},
	{{"contacts:PhysicalAddress:City", "Home"}, PR_HOME_ADDRESS_CITY},
	{{"contacts:PhysicalAddress:City", "Other"}, PR_OTHER_ADDRESS_CITY},
	{{"contacts:PhysicalAddress:CountryOrRegion", "Home"}, PR_HOME_ADDRESS_COUNTRY},
	{{"contacts:PhysicalAddress:CountryOrRegion", "Other"}, PR_OTHER_ADDRESS_COUNTRY},
	{{"contacts:PhysicalAddress:PostalCode", "Home"}, PR_HOME_ADDRESS_POSTAL_CODE},
	{{"contacts:PhysicalAddress:PostalCode", "Other"}, PR_OTHER_ADDRESS_POSTAL_CODE},
	{{"contacts:PhysicalAddress:State", "Home"}, PR_HOME_ADDRESS_STATE_OR_PROVINCE},
	{{"contacts:PhysicalAddress:State", "Other"}, PR_OTHER_ADDRESS_STATE_OR_PROVINCE},
	{{"contacts:PhysicalAddress:Street", "Home"}, PR_HOME_ADDRESS_STREET},
	{{"contacts:PhysicalAddress:Street", "Other"}, PR_OTHER_ADDRESS_STREET},
}};

/**
 * @brief      Mapping for indexed field URIs -> property name / type pairs
 *
 * Must be sorted alphabetically.
 *
 * Contains an entry for the respective composite address property for each
 * address part. Composite property *must* be specified after address part
 * property.
 */
decltype(tIndexedFieldURI::nameMap) tIndexedFieldURI::nameMap = {{
	{{"contacts:EmailAddress", "EmailAddress1"}, {NtEmailAddress1, PT_UNICODE}},
	{{"contacts:EmailAddress", "EmailAddress2"}, {NtEmailAddress2, PT_UNICODE}},
	{{"contacts:EmailAddress", "EmailAddress3"}, {NtEmailAddress3, PT_UNICODE}},
	{{"contacts:ImAddress", "ImAddress1"}, {NtImAddress1, PT_UNICODE}},
	{{"contacts:PhysicalAddress:City", "Business"}, {NtBusinessAddressCity, PT_UNICODE}},
	{{"contacts:PhysicalAddress:City", "Business"}, {NtBusinessAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:City", "Home"}, {NtHomeAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:City", "Other"}, {NtOtherAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:CountryOrRegion", "Business"}, {NtBusinessAddressCountry, PT_UNICODE}},
	{{"contacts:PhysicalAddress:CountryOrRegion", "Business"}, {NtBusinessAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:CountryOrRegion", "Home"}, {NtHomeAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:CountryOrRegion", "Other"}, {NtOtherAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:PostalCode", "Business"}, {NtBusinessAddressPostalCode, PT_UNICODE}},
	{{"contacts:PhysicalAddress:PostalCode", "Business"}, {NtBusinessAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:PostalCode", "Home"}, {NtHomeAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:PostalCode", "Other"}, {NtOtherAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:State", "Business"}, {NtBusinessAddressState, PT_UNICODE}},
	{{"contacts:PhysicalAddress:State", "Business"}, {NtBusinessAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:State", "Home"}, {NtHomeAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:State", "Other"}, {NtOtherAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:Street", "Business"}, {NtBusinessAddressStreet, PT_UNICODE}},
	{{"contacts:PhysicalAddress:Street", "Business"}, {NtBusinessAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:Street", "Home"}, {NtHomeAddress, PT_UNICODE}},
	{{"contacts:PhysicalAddress:Street", "Other"}, {NtOtherAddress, PT_UNICODE}},
}};

/**
 * @brief      Collect tags specified by indexed field URI
 *
 * Will add composite address fields.
 * As these fields are not mapped, this has no effect when reading.
 * When writing, this will cause the composite field tags to be resolved, but
 * not actively filled by the standard SetItemField mechanism. Instead, these
 * properties are explicitely synthesized by tContact::genFields.
 *
 * @param      shape   Shape to store tags in
 * @param      add     Whether tags are added or deleted
 */
void tIndexedFieldURI::tags(sShape& shape, bool add) const
{
	static auto compval = [](const auto &v1, const tIndexedFieldURI &v2) STATIC_IN_CXX23 {
	                      	return std::tie(v1.first.first, v1.first.second) <
	                      	       std::tie(v2.FieldURI, v2.FieldIndex);
	                      };
	auto tagIt = std::lower_bound(tagMap.begin(), tagMap.end(), *this, compval);
	if (tagIt != tagMap.end() && tagIt->first.first == FieldURI && tagIt->first.second == FieldIndex)
		shape.add(tagIt->second, add ? sShape::FL_FIELD : sShape::FL_RM);

	// Additional
	auto names = std::lower_bound(nameMap.begin(), nameMap.end(), *this, compval);
	while (names != nameMap.end() && names->first.first == FieldURI && names->first.second == FieldIndex) {
		shape.add(names->second.first, names->second.second,
		          add ? sShape::FL_FIELD : sShape::FL_RM);
		++names;
	}
}

/**
 * @brief      Get tag represented by indexed field URI
 *
 * If an indexed field URI corresponds to multiple tags, only the first match
 * is returned.
 *
 * @param      getId   Function to resolve named property
 *
 * @return
 */
proptag_t tIndexedFieldURI::tag(const sGetNameId &getId) const
{
	static auto compval = [](const auto &v1, const tIndexedFieldURI &v2) STATIC_IN_CXX23 {
	                      	return std::tie(v1.first.first, v1.first.second) <
	                      	       std::tie(v2.FieldURI, v2.FieldIndex);
	                      };
	auto tagIt = std::lower_bound(tagMap.begin(), tagMap.end(), *this, compval);
	if (tagIt != tagMap.end() && tagIt->first.first == FieldURI && tagIt->first.second == FieldIndex)
		return tagIt->second;

	auto names = std::lower_bound(nameMap.begin(), nameMap.end(), *this, compval);
	if (names != nameMap.end() && names->first.first == FieldURI && names->first.second == FieldIndex) {
		auto tagid = getId(names->second.first);
		return tagid ? PROP_TAG(names->second.second, tagid) : 0;
	}
	return 0;
}


///////////////////////////////////////////////////////////////////////////////

uint32_t tIndexedPageView::offset(uint32_t total) const
{
	return BasePoint == Enum::Beginning ? Offset :
	       total > Offset ? total - Offset : 0;
}

void tIndexedPageView::update(tFindResponsePagingAttributes& attr, uint32_t count, uint32_t) const
{
	attr.IndexedPagingOffset = Offset + count;
}

///////////////////////////////////////////////////////////////////////////////

tInternetMessageHeader::tInternetMessageHeader(const std::string_view& hn, const std::string_view& c) :
	HeaderName(hn),
	content(c)
{}

/**
 * @brief      Parse internet message headers
 *
 * @param      content   Content to parse
 *
 * @return List of header objects
 */
std::vector<tInternetMessageHeader> tInternetMessageHeader::parse(const char *content)
{
	std::vector<tInternetMessageHeader> result;
	auto vpctx = vmail_default_parsectx();
	vpctx.setInternationalizedEmailSupport(true); /* RFC 6532 */
	vmime::header hdr;
	hdr.parse(vpctx, content);
	for (const auto &hf : hdr.getFieldList()) {
		auto k = hf->getName();
		if (k.empty())
			continue;
		vmime::text txt;
		txt.parse(hf->getValue()->generate());
		result.emplace_back(k, txt.getConvertedText(vmime::charsets::UTF_8).c_str());
	}
	return result;
}

///////////////////////////////////////////////////////////////////////////////

tItem::tItem(const sShape& shape)
{
	tItem::update(shape);
}

/**
 * @brief      Build a body element from PR_HTML or PR_BODY
 *
 * @param      shape  Shape containing the properties
 * @param      mask   Flags the body properties must have been requested with
 */
static std::optional<tBody> mkBody(const sShape &shape, uint8_t mask)
{
	auto bodyHtml = shape.get<const BINARY>(PR_HTML, mask);
	if (bodyHtml != nullptr) {
		auto cpid = shape.get<cpid_t>(PR_INTERNET_CPID, sShape::FL_ANY);
		const char *cset;
		if (cpid && *cpid != CP_UTF8 && (cset = cpid_to_cset(*cpid)))
			return tBody(iconvtext(*bodyHtml, cset, "UTF-8"), Enum::HTML);
		return tBody(*bodyHtml, Enum::HTML);
	}
	auto bodyText = shape.get<const char>(PR_BODY, mask);
	if (bodyText != nullptr)
		return tBody(bodyText, Enum::Text);
	return std::nullopt;
}

void tItem::update(const sShape& shape)
{
	const uint32_t* v32;
	const TAGGED_PROPVAL* prop;
	const char *str;
	fromProp(shape.get(PR_ASSOCIATED), IsAssociated);
	if (auto body = mkBody(shape, sShape::FL_FIELD))
		Body = std::move(body);
	else if (shape.requested(PR_BODY) || shape.requested(PR_HTML))
		Body.emplace("", Enum::Text);
	if (shape.special & sShape::UniqueBody) {
		UniqueBody = mkBody(shape, sShape::FL_ANY);
		if (!UniqueBody)
			UniqueBody.emplace("", Enum::Text);
	}

	if (shape.special & (sShape::Preview | sShape::TextBody)) {
		auto text = shape.get<const char>(PR_BODY, sShape::FL_ANY);
		if (shape.special & sShape::TextBody)
			TextBody.emplace(znul(text), Enum::Text);
		if (shape.special & sShape::Preview)
			Preview.emplace(mkPreview(znul(text)));
	}
	if (shape.special & sShape::ResponseObjects)
		ResponseObjects.emplace(shape);
	if ((prop = shape.get(PR_CHANGE_KEY)))
		fromProp(prop, defaulted(ItemId).ChangeKey);
	fromProp(shape.get(PR_CLIENT_SUBMIT_TIME), DateTimeSent);
	if ((prop = shape.get(PR_CONVERSATION_ID))) {
		fromProp(prop, defaulted(ConversationId).Id);
		ConversationId->type = tItemId::ID_GENERIC;
	}
	prop = shape.get(PR_CREATION_TIME);
	if (prop == nullptr) {
		auto want = shape.requested(PR_CREATION_TIME);
		prop = shape.get(PR_LOCAL_COMMIT_TIME, want ? sShape::FL_ANY : sShape::FL_FIELD);
		if (prop == nullptr && want)
			prop = shape.get(PR_LAST_MODIFICATION_TIME, sShape::FL_ANY);
	}
	fromProp(prop, DateTimeCreated);
	fromProp(shape.get(PR_DISPLAY_BCC), DisplayBcc);
	fromProp(shape.get(PR_DISPLAY_CC), DisplayCc);
	fromProp(shape.get(PR_DISPLAY_TO),DisplayTo);
	if ((prop = shape.get(PR_ENTRYID)))
		fromProp(prop, defaulted(ItemId).Id);
	fromProp(shape.get(PR_HASATTACH), HasAttachments);

	v32 = shape.get<const uint32_t>(PR_IMPORTANCE);
	if (v32 != nullptr)
		Importance = *v32 == IMPORTANCE_LOW ? Enum::Low :
		             *v32 == IMPORTANCE_HIGH ? Enum::High : Enum::Normal;
	fromProp(shape.get(PR_IN_REPLY_TO_ID), InReplyTo);
	if ((v32 = shape.get<const uint32_t>(PR_MESSAGE_LOCALE_ID)) != nullptr &&
	    (str = lcid_to_ltag(*v32)) != nullptr)
		Culture.emplace(str);
	fromProp(shape.get(PR_LAST_MODIFIER_NAME), LastModifiedName);
	fromProp(shape.get(PR_LAST_MODIFICATION_TIME), LastModifiedTime);
	fromProp(shape.get(PR_MESSAGE_CLASS), ItemClass);
	fromProp(shape.get(PR_MESSAGE_DELIVERY_TIME), DateTimeReceived);
	/* Only for a client that asked for it, not e.g. for IdOnly */
	bool wantRcvd = shape.requested(PR_MESSAGE_DELIVERY_TIME);
	if (!DateTimeReceived && wantRcvd)
		fromProp(shape.get(PR_CREATION_TIME, sShape::FL_ANY), DateTimeReceived);
	if (!DateTimeReceived && wantRcvd)
		fromProp(shape.get(PR_LAST_MODIFICATION_TIME, sShape::FL_ANY), DateTimeReceived);
	if ((v32 = shape.get<const uint32_t>(PR_MESSAGE_FLAGS))) {
		IsSubmitted = *v32 & MSGFLAG_SUBMITTED;
		IsDraft = *v32 & MSGFLAG_UNSENT;
		IsFromMe = *v32 & MSGFLAG_FROMME;
		IsResend = *v32 & MSGFLAG_RESEND;
		IsUnmodified = *v32 & MSGFLAG_UNMODIFIED;
	}
	fromProp(shape.get(PR_MESSAGE_SIZE), Size);
	if ((prop = shape.get(PR_PARENT_ENTRYID)))
		fromProp(prop, defaulted(ParentFolderId).Id);

	v32 = shape.get<const uint32_t>(PR_SENSITIVITY);
	if (v32 != nullptr)
		Sensitivity = *v32 == SENSITIVITY_PRIVATE ? Enum::Private :
		              *v32 == SENSITIVITY_COMPANY_CONFIDENTIAL ? Enum::Confidential :
		              *v32 == SENSITIVITY_PERSONAL ? Enum::Personal : Enum::Normal;
	else if (shape.requested(PR_SENSITIVITY))
		Sensitivity = Enum::Normal; /* Exchange stamps it on every item */
	fromProp(shape.get(PR_SUBJECT), Subject);

	auto xprthdr = shape.get<const char>(PR_TRANSPORT_MESSAGE_HEADERS);
	if (xprthdr != nullptr) {
		auto hdrs = tInternetMessageHeader::parse(xprthdr);
		if (!hdrs.empty())
			InternetMessageHeaders.emplace(std::move(hdrs));
	}
	auto categories = shape.get<const STRING_ARRAY>(NtCategories);
	if (categories != nullptr) {
		Categories.emplace(categories->count);
		char** src = categories->ppstr;
		for (std::string& dest : *Categories)
			dest = *src++;
	}

	auto v64 = shape.get<const uint64_t>(NtReminderTime);
	if (v64 != nullptr)
		ReminderDueBy.emplace(rop_util_nttime_to_unix2(*v64));
	fromProp(shape.get(NtReminderSet), ReminderIsSet);
	fromProp(shape.get(NtReminderDelta), ReminderMinutesBeforeStart);
	/* Exchange stores these on every item, some clients need them */
	if (!DateTimeSent && shape.requested(PR_CLIENT_SUBMIT_TIME))
		fromProp(shape.get(PR_CREATION_TIME, sShape::FL_ANY),
		         DateTimeSent);
	if (!Importance && shape.requested(PR_IMPORTANCE))
		Importance = Enum::Normal;
	if (!ReminderDueBy && shape.requested(shape.tag(NtReminderTime)) &&
	    (v64 = shape.get<const uint64_t>(NtCommonStart, sShape::FL_ANY)))
		ReminderDueBy.emplace(rop_util_nttime_to_unix2(*v64));
	if (!ReminderIsSet && shape.requested(shape.tag(NtReminderSet)))
		ReminderIsSet = false;
	if (!ReminderMinutesBeforeStart &&
	    shape.requested(shape.tag(NtReminderDelta)))
		ReminderMinutesBeforeStart = 0;

	v32 = shape.get<const uint32_t>(PR_FLAG_STATUS);
	if (v32 != nullptr) {
		defaulted(Flag).FlagStatus = *v32 == followupComplete ? Enum::Complete :
		                             *v32 == followupFlagged ? Enum::Flagged :
		                             Enum::NotFlagged;
		if ((v64 = shape.get<const uint64_t>(NtTaskDateCompleted)))
			defaulted(Flag).CompleteDate.emplace(rop_util_nttime_to_unix2(*v64));
		if ((v64 = shape.get<const uint64_t>(NtTaskDueDate)))
			defaulted(Flag).DueDate.emplace(rop_util_nttime_to_unix2(*v64));
		if ((v64 = shape.get<const uint64_t>(NtTaskStartDate)))
			defaulted(Flag).StartDate.emplace(rop_util_nttime_to_unix2(*v64));
	} else if(shape.requested(PR_FLAG_STATUS)) {
		defaulted(Flag).FlagStatus = Enum::NotFlagged;
	}

	ExtendedProperty.clear();
	shape.putExtended(ExtendedProperty);
};

sItem tItem::create(const sShape& shape)
{
	const char* itemClass = shape.get<char>(PR_MESSAGE_CLASS, sShape::FL_ANY);
	if (!itemClass)
		return tItem(shape);
	if (class_match_prefix(itemClass, "IPM.Note") == 0 ||
	    class_match_prefix(itemClass, "IPM.StickyNote") == 0 ||
	    class_match_prefix(itemClass, "REPORT.IPM") == 0)
		return tMessage(shape);
	else if (class_match_prefix(itemClass, "IPM.Appointment") == 0 ||
	    strcasecmp(itemClass, IPM_Appointment_Exception) == 0)
		return tCalendarItem(shape);
	else if (class_match_prefix(itemClass, "IPM.Contact") == 0)
		return tContact(shape);
	else if (class_match_prefix(itemClass, "IPM.Task") == 0)
		return tTask(shape);
	else if (class_match_prefix(itemClass, "IPM.Schedule.Meeting.Canceled") == 0)
		return tMeetingCancellationMessage(shape);
	else if (class_match_prefix(itemClass, "IPM.Schedule.Meeting.Request") == 0)
		return tMeetingRequestMessage(shape);
	else if (class_match_prefix(itemClass, "IPM.Schedule.Meeting.Resp") == 0)
		return tMeetingResponseMessage(shape);
	else if (class_match_prefix(itemClass, "IPM.DistList") == 0)
		return tItem(shape);
	/* Exchange serves classes without a dedicated EWS type as Message */
	return tMessage(shape);
}

///////////////////////////////////////////////////////////////////////////////

decltype(tItemResponseShape::namedTagsDefault) tItemResponseShape::namedTagsDefault = {{
	{&NtCommonStart, PT_SYSTIME},
	{&NtCommonEnd, PT_SYSTIME},
	{&NtCalendarTimeZone, PT_UNICODE},
	{&NtAppointmentTimeZoneDefinitionStartDisplay, PT_BINARY},
	{&NtAppointmentTimeZoneDefinitionEndDisplay, PT_BINARY},
	{&NtEmailAddress1, PT_UNICODE},
	{&NtEmailAddress2, PT_UNICODE},
	{&NtEmailAddress3, PT_UNICODE},
	{&NtAppointmentRecur, PT_BINARY},
	{&NtRecurring, PT_BOOLEAN},
	{&NtExceptionReplaceTime, PT_SYSTIME},
	{&NtAppointmentStateFlags, PT_LONG},
	{&NtBusyStatus, PT_LONG},
	{&NtAppointmentSubType, PT_BOOLEAN},
	{&NtResponseStatus, PT_LONG},
	{&NtLocation, PT_UNICODE},
	{&NtGlobalObjectId, PT_BINARY},
	{&NtFInvited, PT_BOOLEAN},
	{&NtEmailDisplayName1, PT_UNICODE},
	{&NtEmailDisplayName2, PT_UNICODE},
	{&NtEmailDisplayName3, PT_UNICODE},
	{&NtEmailAddressType1, PT_UNICODE},
	{&NtEmailAddressType2, PT_UNICODE},
	{&NtEmailAddressType3, PT_UNICODE},
	{&NtImAddress1, PT_UNICODE},
	{&NtYomiFirstName, PT_UNICODE},
	{&NtYomiLastName, PT_UNICODE},
	{&NtYomiCompanyName, PT_UNICODE},
	{&NtTaskStatus, PT_LONG},
	{&NtPercentComplete, PT_DOUBLE},
	{&NtTaskStartDate, PT_SYSTIME},
	{&NtTaskDueDate, PT_SYSTIME},
	{&NtTaskDateCompleted, PT_SYSTIME},
	{&NtTaskActualEffort, PT_LONG},
	{&NtTaskEstimatedEffort, PT_LONG},
	{&NtTaskComplete, PT_BOOLEAN},
	{&NtTaskOwner, PT_UNICODE},
	{&NtTaskFRecurring, PT_BOOLEAN},
	{&NtTaskRecurrence, PT_BINARY},
	{&NtBilling, PT_UNICODE},
	{&NtMileage, PT_UNICODE},
	{&NtCompanies, PT_MV_UNICODE},
}};

decltype(tItemResponseShape::namedTagsAllProperties) tItemResponseShape::namedTagsAllProperties = {{
	{&NtAppointmentNotAllowPropose, PT_BOOLEAN},
	{&NtAppointmentReplyTime, PT_SYSTIME},
	{&NtAppointmentSequence, PT_LONG},
	{&NtAppointmentDuration, PT_LONG},
	{&NtTimeZoneDescription, PT_UNICODE},
	{&NtConferencingType, PT_LONG},
	{&NtConferencingCheck, PT_BOOLEAN},
	{&NtMeetingWorkspaceUrl, PT_UNICODE},
	{&NtNetShowUrl, PT_UNICODE},
	{&NtMeetingDoNotForward, PT_BOOLEAN},
	{&NtReminderTime, PT_SYSTIME},
	{&NtReminderSet, PT_BOOLEAN},
	{&NtReminderDelta, PT_LONG},
}};

/**
 * @brief     Collect property tags and names for folder shape

 * @param     shape   Shape to store tags in
 */
void tItemResponseShape::tags(sShape& shape) const
{
	for (auto tag : tagsStructural)
		shape.add(tag);
	for (auto tag : tagsIdOnly)
		shape.add(tag, sShape::FL_FIELD);
	/*
	 * CalendarItemType detection and recurrence tz_offset need these
	 * regardless of base shape. PR_START_DATE is always set on calendar
	 * items and is required to compute the timezone offset between real
	 * UTC and blob local-as-UTC rtimes.
	 */
	shape.add(NtAppointmentRecur, PT_BINARY, sShape::FL_FIELD);
	shape.add(NtRecurring, PT_BOOLEAN, sShape::FL_FIELD);
	shape.add(NtExceptionReplaceTime, PT_SYSTIME, sShape::FL_FIELD);
	shape.add(NtAppointmentTimeZoneDefinitionRecur, PT_BINARY);
	shape.add(PR_START_DATE, sShape::FL_FIELD);
	std::string_view type = BodyType ? *BodyType : Enum::Best;
	if ((IncludeMimeContent && *IncludeMimeContent) || (BodyType && type == Enum::Best))
		shape.special |= sShape::MimeContent;
	if (BodyType)
		shape.special |= sShape::Body;
	if (AdditionalProperties)
		for (const auto& additional : *AdditionalProperties)
			additional.tags(shape);
	if (shape.special & sShape::Body) {
		if (type == Enum::Best || type == Enum::Text)
			shape.add(PR_BODY, sShape::FL_FIELD);
		if (type == Enum::Best || type == Enum::HTML)
			shape.add(PR_HTML, sShape::FL_FIELD).add(PR_INTERNET_CPID);
		shape.special &= ~sShape::Body;
	}
	if (shape.special & (sShape::Preview | sShape::TextBody))
		shape.add(PR_BODY);
	if (shape.special & sShape::ResponseObjects) {
		shape.add(PR_MESSAGE_CLASS).add(PR_MESSAGE_FLAGS);
		shape.add(NtAppointmentStateFlags, PT_LONG);
	}
	if (shape.special & sShape::Occurrences)
		shape.add(NtAppointmentTimeZoneDefinitionRecur, PT_BINARY);
	if (shape.special & sShape::Conflicts) {
		shape.add(NtCommonStart, PT_SYSTIME);
		shape.add(NtCommonEnd, PT_SYSTIME);
		shape.add(NtCleanGlobalObjectId, PT_BINARY);
	}
	if (shape.special & sShape::UniqueBody) {
		if (type == Enum::Best || type == Enum::Text)
			shape.add(PR_BODY);
		if (type == Enum::Best || type == Enum::HTML)
			shape.add(PR_HTML).add(PR_INTERNET_CPID);
	}
	if (shape.special & sShape::MessageFlags) {
		shape.add(PR_MESSAGE_FLAGS, sShape::FL_FIELD);
		shape.special &= ~sShape::MessageFlags;
	}
	size_t baseShape = BaseShape.index();
	if (baseShape >= 1) {
		shape.special |= sShape::AssociatedCalendarItemId;
		shape.add(PR_MESSAGE_CLASS, sShape::FL_FIELD);
		for (auto tag : tagsDefault)
			shape.add(tag, sShape::FL_FIELD);
		for (const auto& named : namedTagsDefault)
			shape.add(*named.first, named.second, sShape::FL_FIELD);
	}
	if (baseShape >= 2) {
		shape.special |= sShape::IsOrganizer;
		for (auto tag : tagsAllProperties)
			shape.add(tag, sShape::FL_FIELD);
		for (const auto& named : namedTagsAllProperties)
			shape.add(*named.first, named.second, sShape::FL_FIELD);
	}
	/* Fallback for a missing PR_CREATION_TIME, see tItem::update */
	if (shape.requested(PR_CREATION_TIME))
		shape.add(PR_LOCAL_COMMIT_TIME);
	if (shape.requested(PR_CLIENT_SUBMIT_TIME))
		shape.add(PR_CREATION_TIME);
	/*
	 * The UTC fallback zone of all-day items needs these. Added last so
	 * that a field request made above keeps its flags.
	 */
	shape.add(NtAppointmentSubType, PT_BOOLEAN);
	shape.add(NtCommonStart, PT_SYSTIME);
	/* IsOrganizer and the MyResponseType fallback need the state */
	shape.add(NtAppointmentStateFlags, PT_LONG);
	if (shape.special & sShape::IsOrganizer)
		shape.add(NtCalendarIsOrganizer, PT_BOOLEAN);
}

///////////////////////////////////////////////////////////////////////////////

static inline bool tmsg_noaddr(const tSingleRecipient &r)
{
	return !r.Mailbox.EmailAddress || r.Mailbox.EmailAddress->empty();
}

tMessage::tMessage(const sShape& shape) : tItem(shape)
{
	tMessage::update(shape);
}

void tMessage::update(const sShape& shape)
{
	const TAGGED_PROPVAL* prop;
	fromProp(shape.get(PR_CONVERSATION_INDEX), ConversationIndex);
	fromProp(shape.get(PR_CONVERSATION_TOPIC), ConversationTopic);
	fromProp(shape.get(PR_INTERNET_MESSAGE_ID), InternetMessageId);
	fromProp(shape.get(PR_INTERNET_REFERENCES), References);
	fromProp(shape.get(PR_ORIGINATOR_DELIVERY_REPORT_REQUESTED), IsDeliveryReceiptRequested);
	if ((prop = shape.get(PR_RCVD_REPRESENTING_ADDRTYPE)))
		fromProp(prop, defaulted(ReceivedRepresenting).Mailbox.RoutingType);
	if ((prop = shape.get(PR_RCVD_REPRESENTING_EMAIL_ADDRESS)))
		fromProp(prop, defaulted(ReceivedRepresenting).Mailbox.EmailAddress);
	if ((prop = shape.get(PR_RCVD_REPRESENTING_NAME)))
		fromProp(prop, defaulted(ReceivedRepresenting).Mailbox.Name);
	if (ReceivedRepresenting && ReceivedRepresenting->Mailbox.RoutingType &&
	    strcasecmp(ReceivedRepresenting->Mailbox.RoutingType->c_str(), "SMTP") != 0 &&
	    (prop = shape.get(PR_RCVD_REPRESENTING_SMTP_ADDRESS))) {
		fromProp(prop, ReceivedRepresenting->Mailbox.EmailAddress);
		ReceivedRepresenting->Mailbox.RoutingType = "SMTP";
	}
	fromProp(shape.get(PR_READ), IsRead);
	fromProp(shape.get(PR_READ_RECEIPT_REQUESTED), IsReadReceiptRequested);
	fromProp(shape.get(PR_RESPONSE_REQUESTED), IsResponseRequested);
	if ((prop = shape.get(PR_RECEIVED_BY_ADDRTYPE)))
		fromProp(prop, defaulted(ReceivedBy).Mailbox.RoutingType);
	if ((prop = shape.get(PR_RECEIVED_BY_EMAIL_ADDRESS)))
		fromProp(prop, defaulted(ReceivedBy).Mailbox.EmailAddress);
	if ((prop = shape.get(PR_RECEIVED_BY_NAME)))
		fromProp(prop, defaulted(ReceivedBy).Mailbox.Name);
	if (ReceivedBy && ReceivedBy->Mailbox.RoutingType &&
	    strcasecmp(ReceivedBy->Mailbox.RoutingType->c_str(), "SMTP") != 0 &&
	    (prop = shape.get(PR_RECEIVED_BY_SMTP_ADDRESS))) {
		fromProp(prop, ReceivedBy->Mailbox.EmailAddress);
		ReceivedBy->Mailbox.RoutingType = "SMTP";
	}
	if ((prop = shape.get(PR_SENDER_ADDRTYPE)))
		fromProp(prop, defaulted(Sender).Mailbox.RoutingType);
	if ((prop = shape.get(PR_SENDER_EMAIL_ADDRESS)))
		fromProp(prop, defaulted(Sender).Mailbox.EmailAddress);
	if ((prop = shape.get(PR_SENDER_NAME)))
		fromProp(prop, defaulted(Sender).Mailbox.Name);
	if (Sender && Sender->Mailbox.RoutingType &&
	    strcasecmp(Sender->Mailbox.RoutingType->c_str(), "SMTP") != 0 &&
	    (prop = shape.get(PR_SENDER_SMTP_ADDRESS))) {
		fromProp(prop, Sender->Mailbox.EmailAddress);
		Sender->Mailbox.RoutingType = "SMTP";
	}
	if ((prop = shape.get(PR_SENT_REPRESENTING_ADDRTYPE)))
		fromProp(prop, defaulted(From).Mailbox.RoutingType);
	if ((prop = shape.get(PR_SENT_REPRESENTING_EMAIL_ADDRESS)))
		fromProp(prop, defaulted(From).Mailbox.EmailAddress);
	if ((prop = shape.get(PR_SENT_REPRESENTING_NAME)))
		fromProp(prop, defaulted(From).Mailbox.Name);
	if (From && From->Mailbox.RoutingType &&
	    strcasecmp(From->Mailbox.RoutingType->c_str(), "SMTP") != 0 &&
	    (prop = shape.get(PR_SENT_REPRESENTING_SMTP_ADDRESS))) {
		fromProp(prop, From->Mailbox.EmailAddress);
		From->Mailbox.RoutingType = "SMTP";
	}
	if (From && tmsg_noaddr(*From))
		From.reset();
	if (Sender && tmsg_noaddr(*Sender))
		Sender.reset();
	if (ReceivedBy && tmsg_noaddr(*ReceivedBy))
		ReceivedBy.reset();
	if (ReceivedRepresenting && tmsg_noaddr(*ReceivedRepresenting))
		ReceivedRepresenting.reset();
}

///////////////////////////////////////////////////////////////////////////////

tMeetingMessage::tMeetingMessage(const sShape& shape) : tMessage(shape)
{
	tMeetingMessage::update(shape);
}

void tMeetingMessage::update(const sShape& shape)
{
	const TAGGED_PROPVAL* prop;

	tMessage::update(shape);

	fromProp(shape.get(PR_DELEGATED_BY_RULE), IsDelegated);

	if ((prop = shape.get(NtMeetingType))) {
		const uint32_t* meetingType = static_cast<const uint32_t*>(prop->pvalue);
		IsOutOfDate.emplace((*meetingType == mtgOutOfDate));
	}

	fromProp(shape.get(PR_PROCESSED), HasBeenProcessed);

	if ((prop = shape.get(NtResponseStatus))) {
		const uint32_t* responseStatus = static_cast<const uint32_t*>(prop->pvalue);
		ResponseType.emplace(respstatus_to_resptype(*responseStatus));
	}
	else if (auto inferred = respclass_to_resptype(ItemClass))
		ResponseType.emplace(*inferred);

	if ((prop = shape.get(NtGlobalObjectId))) {
		const BINARY *goid = static_cast<const BINARY *>(prop->pvalue);
		if (goid->cb > 0)
			UID.emplace(goid_to_uid(*goid));
	}

	if ((prop = shape.get(NtExceptionReplaceTime)))
		RecurrenceId.emplace(rop_util_nttime_to_unix2(*static_cast<const uint64_t*>(prop->pvalue)));

	if ((prop = shape.get(PR_CREATION_TIME)))
		fromProp(prop, DateTimeStamp);
	else
		fromProp(shape.get(PR_LOCAL_COMMIT_TIME), DateTimeStamp);

	fromProp(shape.get(NtCalendarIsOrganizer), IsOrganizer);
}

///////////////////////////////////////////////////////////////////////////////

tMeetingRequestMessage::tMeetingRequestMessage(const sShape& shape) :
	tMeetingMessage(shape)
{
	tMeetingRequestMessage::update(shape);
}

void tMeetingRequestMessage::update(const sShape& shape)
{
	const TAGGED_PROPVAL* prop;

	tMeetingMessage::update(shape);
	sCalendarMeetingRequestCommon::update(shape);

	if ((prop = shape.get(NtMeetingType))) {
		const uint32_t meetingType = *static_cast<const uint32_t*>(prop->pvalue);
		MeetingRequestType.emplace(meettype_to_mrtype(meetingType));
	}

	if ((prop = shape.get(NtChangeHighlight))) {
		const uint32_t flags = *static_cast<const uint32_t*>(prop->pvalue);
		tChangeHighlights highlights;

		highlights.HasLocationChanged.emplace((flags & BIT_CH_LOCATION) != 0);
		if (highlights.HasLocationChanged.value_or(false) && Location.has_value())
			highlights.Location = Location;

		highlights.HasStartTimeChanged.emplace((flags & BIT_CH_START) != 0);
		if (highlights.HasStartTimeChanged.value_or(false) && Start.has_value())
			highlights.Start = Start;

		highlights.HasEndTimeChanged.emplace((flags & BIT_CH_END) != 0);
		if (highlights.HasEndTimeChanged.value_or(false) && End.has_value())
			highlights.End = End;

		ChangeHighlights.emplace(std::move(highlights));
	}
}

///////////////////////////////////////////////////////////////////////////////

tMovedCopiedEvent::tMovedCopiedEvent(const sTimePoint& ts, std::variant<tFolderId, tItemId>&& oid, tFolderId&& fid,
                                     std::variant<aOldFolderId, aOldItemId>&& ooid, tFolderId&& ofid) :
    tBaseObjectChangedEvent(ts, std::move(oid), std::move(fid)),
    oldObjectId(std::move(ooid)),
    OldParentFolderId(std::move(ofid))
{}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief     Collect property tags and names for path specification

 * @param     shape   Shape to write tags to
 */
void tPath::tags(sShape& shape, bool add) const
{
	return std::visit([&](auto &&v) { return v.tags(shape, add); }, asVariant());
}

/**
 * @brief     Get first tag specified by the path
 *
 * In most cases a path maps to exactly one tag,
 * for the other cases only the first mapped tag is returned.
 * Automatically tries to resolve named properties to the correct tag.
 *
 * @param      getId   Function to resolve property name
 *
 * @return    Tag or 0 if not found
 */
proptag_t tPath::tag(const sGetNameId &getId) const
{
	return std::visit([&](auto &&v) { return v.tag(getId); }, asVariant());
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      List of pre-defined profiles
 *
 * Index maps directly to Enum::PermissionLevelType/Enum::CalendarPermissionLevelType,
 * except for Enum::Custom.
 */
decltype(tBasePermission::profileTable) tBasePermission::profileTable = {
	0,
	frightsOwner,
	rightsPublishingEditor,
	rightsEditor,
	rightsPublishingAuthor,
	rightsAuthor,
	rightsNoneditingAuthor,
	rightsReviewer,
	rightsContributor,
	frightsFreeBusySimple,
	frightsFreeBusyDetailed,
};

/**
 * @brief      Create permission from properties
 *
 * The properties `PR_MEMBER_ID`, `PR_MEMBER_NAME`, `PR_MEMBER_RIGHTS` and
 * `PR_SMTP_ADDRESS` are expected.
 *
 * @param      props   Single row from the permission table
 */
tBasePermission::tBasePermission(const TPROPVAL_ARRAY& props)
{
	auto memberId = props.get<const uint32_t>(PR_MEMBER_ID);
	if (memberId && *memberId == 0) {
		UserId.DistinguishedUser = Enum::Default;
	} else if (memberId && *memberId == U_ANON) {
		UserId.DistinguishedUser = Enum::Anonymous;
	} else {
		fromProp(props.find(PR_SMTP_ADDRESS), UserId.PrimarySmtpAddress);
		fromProp(props.find(PR_MEMBER_NAME), UserId.DisplayName);
	}
	auto rights = props.get<const uint32_t>(PR_MEMBER_RIGHTS);
	if (!rights)
		rights = &uint_value_zero;
	CanCreateItems.emplace(*rights & frightsCreate);
	CanCreateSubFolders.emplace(*rights & frightsCreateSubfolder);
	IsFolderOwner.emplace(*rights & frightsOwner);
	IsFolderVisible.emplace(*rights & frightsVisible);
	IsFolderContact.emplace(*rights & frightsContact);
	EditItems.emplace(*rights & frightsEditAny ? Enum::All :
	                  *rights & frightsEditOwned ? Enum::Owned : Enum::None);
	DeleteItems.emplace(*rights & frightsDeleteAny ? Enum::All :
	                    *rights & frightsDeleteOwned ? Enum::Owned : Enum::None);
}


/**
 * @brief      Generate permission information
 *
 * @param      rights  Instance specific basic rights
 *
 * @return     PERMISSION_DATA struct representing the permission
 */
PERMISSION_DATA tBasePermission::write(uint32_t rights) const
{
	auto updateIf = [&](const std::optional<bool>& s, uint32_t f) {
	                	if (!s)
	                		return;
	                	if (*s)
	                		rights |= f;
	                	else
	                		rights &= ~f;
	                };
	updateIf(CanCreateItems, frightsCreate);
	updateIf(CanCreateSubFolders, frightsCreateSubfolder);
	updateIf(IsFolderOwner, frightsOwner);
	updateIf(IsFolderVisible, frightsVisible);
	updateIf(IsFolderContact, frightsContact);
	if (EditItems)
		rights |= *EditItems == Enum::All ? frightsEditAny :
		          *EditItems == Enum::Owned ? frightsEditOwned : 0;
	if (DeleteItems)
		rights |= *DeleteItems == Enum::All ? frightsDeleteAny :
		          *DeleteItems == Enum::Owned ? frightsDeleteOwned : 0;

	PERMISSION_DATA perm{UserId.DistinguishedUser ? ROW_MODIFY : ROW_ADD,
		                 TPROPVAL_ARRAY{0, EWSContext::alloc<TAGGED_PROPVAL>(3)}};
	uint16_t& count = perm.propvals.count;
	perm.propvals.ppropval[count++] = TAGGED_PROPVAL{PR_MEMBER_RIGHTS, EWSContext::construct<uint32_t>(rights)};
	if (UserId.DistinguishedUser) {
		const uint32_t *memberId = *UserId.DistinguishedUser == Enum::Anonymous ? &U_ANON : &U_DEFAULT;
		perm.propvals.ppropval[count++] = TAGGED_PROPVAL{PR_MEMBER_ID, const_cast<uint32_t*>(memberId)};
		return perm;
	}
	if (UserId.DisplayName)
		perm.propvals.ppropval[count++] = TAGGED_PROPVAL{PR_MEMBER_NAME, EWSContext::cpystr(*UserId.DisplayName)};
	if (UserId.PrimarySmtpAddress)
		perm.propvals.ppropval[count++] = TAGGED_PROPVAL{PR_SMTP_ADDRESS, EWSContext::cpystr(*UserId.PrimarySmtpAddress)};
	return perm;
}

/**
 * @brief      Rights of a calendar permission level
 *
 * Calendar levels that can read items can also read free/busy data, as in
 * Exchange and Outlook.
 */
static uint32_t calendarProfile(size_t index)
{
	uint32_t rights = tBasePermission::profileTable[index];
	if (rights & frightsReadAny)
		rights |= frightsFreeBusySimple | frightsFreeBusyDetailed;
	else if (rights & frightsFreeBusyDetailed)
		rights |= frightsFreeBusySimple;
	return rights;
}

/**
 * @brief      Create permission from properties
 *
 * The properties `PR_MEMBER_ID`, `PR_MEMBER_NAME`, `PR_MEMBER_RIGHTS` and
 * `PR_SMTP_ADDRESS` are expected.
 *
 * @param      props   Single row from the permission table
 */
tCalendarPermission::tCalendarPermission(const TPROPVAL_ARRAY& props) : tBasePermission(props)
{
	auto rights = props.get<const uint32_t>(PR_MEMBER_RIGHTS);
	if (!rights)
		rights = &uint_value_zero;
	ReadItems.emplace(*rights & frightsReadAny ? Enum::FullDetails :
	                  *rights & frightsFreeBusyDetailed ? Enum::TimeAndSubjectAndLocation :
	                  *rights & frightsFreeBusySimple ? Enum::TimeOnly : Enum::None);
	CalendarPermissionLevel = Enum::Custom;
	for (size_t i = 0; i < calendarProfiles; ++i) {
		/* The free/busy levels may come with a visible folder */
		auto masked = i >= profiles ? *rights & ~frightsVisible : *rights;
		if (*rights == profileTable[i] || masked == calendarProfile(i)) {
			CalendarPermissionLevel = static_cast<uint8_t>(i);
			break;
		}
	}
}


/**
 * @brief      Generate permission information
 *
 * @return     PERMISSION_DATA struct representing the permission
 */
PERMISSION_DATA tCalendarPermission::write() const
{
	static constexpr uint32_t fb = frightsFreeBusySimple | frightsFreeBusyDetailed;
	uint32_t rights = CalendarPermissionLevel == Enum::Custom ?
	                  0 : calendarProfile(CalendarPermissionLevel.index());
	if (ReadItems)
		rights |= *ReadItems == Enum::FullDetails ? frightsReadAny | fb :
		          *ReadItems == Enum::TimeAndSubjectAndLocation ? fb :
		          *ReadItems == Enum::TimeOnly ? frightsFreeBusySimple : 0;
	return tBasePermission::write(rights);
}

/**
 * @brief      Create permission from properties
 *
 * The properties `PR_MEMBER_ID`, `PR_MEMBER_NAME`, `PR_MEMBER_RIGHTS` and
 * `PR_SMTP_ADDRESS` are expected.
 *
 * @param      props   Single row from the permission table
 */
tPermission::tPermission(const TPROPVAL_ARRAY& props) : tBasePermission(props)
{
	auto rights = props.get<const uint32_t>(PR_MEMBER_RIGHTS);
	if (!rights)
		rights = &uint_value_zero;
	ReadItems.emplace(*rights & frightsReadAny ? Enum::FullDetails : Enum::None);
	auto index = ct_index(profileTable, *rights);
	if (index < profiles)
		PermissionLevel = static_cast<uint8_t>(index);
	else
		PermissionLevel = Enum::Custom;
}

/**
 * @brief      Generate permission information
 *
 * @return     PERMISSION_DATA struct representing the permission
 */
PERMISSION_DATA tPermission::write() const
{
	uint32_t rights = PermissionLevel == Enum::Custom ?
	                  0 : profileTable[PermissionLevel.index()];
	if (ReadItems)
		rights |= *ReadItems == Enum::FullDetails ? frightsReadAny : 0;
	return tBasePermission::write(rights);
}

/**
 * @brief      Create permission set from property table
 *
 * The properties `PR_MEMBER_ID`, `PR_MEMBER_NAME`, `PR_MEMBER_RIGHTS` and
 * `PR_SMTP_ADDRESS` are expected to be contained in the table.
 *
 * @param      propTable   Permission table
 */
tPermissionSet::tPermissionSet(const TARRAY_SET& propTable)
{
	Permissions.reserve(propTable.count);
	for (const TPROPVAL_ARRAY& props : propTable)
		Permissions.emplace_back(props);
}

/**
 * @brief      Generate list of permissions to write to exmdb
 *
 * @return     List of PERMISSION_DATA structures
 */
std::vector<PERMISSION_DATA> tPermissionSet::write() const
{
	std::vector<PERMISSION_DATA> res;
	res.reserve(Permissions.size());
	std::transform(Permissions.begin(), Permissions.end(), std::back_inserter(res),
	               [](const tPermission &perm) STATIC_IN_CXX23 { return perm.write(); });
	return res;
}

/**
 * @brief      Create permission set from property table
 *
 * The properties `PR_MEMBER_ID`, `PR_MEMBER_NAME`, `PR_MEMBER_RIGHTS` and
 * `PR_SMTP_ADDRESS` are expected to be contained in the table.
 *
 * @param      propTable   Permission table
 */
tCalendarPermissionSet::tCalendarPermissionSet(const TARRAY_SET& propTable)
{
	CalendarPermissions.reserve(propTable.count);
	for (const TPROPVAL_ARRAY& props : propTable)
		CalendarPermissions.emplace_back(props);
}

/**
 * @brief      Generate list of permissions to write to exmdb
 *
 * @return     List of PERMISSION_DATA structures
 */
std::vector<PERMISSION_DATA> tCalendarPermissionSet::write() const
{
	std::vector<PERMISSION_DATA> res;
	res.reserve(CalendarPermissions.size());
	std::transform(CalendarPermissions.begin(), CalendarPermissions.end(), std::back_inserter(res),
	               [](const tCalendarPermission &perm) STATIC_IN_CXX23 { return perm.write(); });
	return res;
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Calculate time zone offset for time point
 *
 * @param      tp      Time point to calculate offset for
 *
 * @return     Offset in minutes
 */
std::chrono::minutes tSerializableTimeZone::offset(time_point tp) const
{
	if (!hasDst())
		return std::chrono::minutes(Bias);
	auto temp = clock::to_time_t(tp) - Bias * 60;
	tm datetime;
	if (gmtime_r(&temp, &datetime) == nullptr)
		datetime = {};

	auto &first  = StandardTime.Month < DaylightTime.Month ? StandardTime : DaylightTime;
	auto &second = StandardTime.Month < DaylightTime.Month ? DaylightTime : StandardTime;

	int firstDO    = first.DayOrder == 5 ? -1 : static_cast<int>(first.DayOrder);
	int secondDO   = second.DayOrder == 5 ? -1 : static_cast<int>(second.DayOrder);
	int firstMday  = ical_get_dayofmonth(datetime.tm_year + 1900,
	                 first.Month, firstDO, static_cast<int>(first.DayOfWeek.index()));
	int secondMday = ical_get_dayofmonth(datetime.tm_year + 1900,
	                 second.Month, secondDO, static_cast<int>(second.DayOfWeek.index()));

	int64_t dStamp = static_cast<int64_t>(datetime.tm_sec) + datetime.tm_min * 60 +
	                 datetime.tm_hour * 3600 + datetime.tm_mday * 86400 +
	                 (datetime.tm_mon + 1) * 2678400;
	int64_t fStamp = static_cast<int64_t>(first.Time.second) + first.Time.minute * 60 +
	                 first.Time.hour * 3600 + firstMday * 86400 +
	                 first.Month * 2678400;
	int64_t sStamp = static_cast<int64_t>(second.Time.second) + second.Time.minute * 60 +
	                 second.Time.hour * 3600 + secondMday * 86400 +
	                 second.Month * 2678400;

	int bias = dStamp < fStamp || dStamp >= sStamp ? second.Bias : first.Bias;
	return std::chrono::minutes(Bias + bias);
}

/**
 * @brief      Convert from UTC to timezone
 *
 * @param      tp     Time point to convert
 *
 * @return     Adjusted time point
 */
EWS::time_point tSerializableTimeZone::apply(EWS::time_point tp) const
{
	return tp + offset(tp);
}

/**
 * @brief      Convert from UTC to timezone
 *
 * @param      tp     Time point to convert
 *
 * @return     Adjusted time point
 */
EWS::time_point tSerializableTimeZone::remove(EWS::time_point tp) const
{
	return tp - offset(tp);
}

/**
 * @brief      Check whether timezones change throughout the year
 *
 * @return     true iff both specifications are valid
 */
bool tSerializableTimeZone::hasDst() const
{
	return StandardTime.valid() && DaylightTime.valid();
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief     Check if all contained values are in the correct range
 *
 * @return    true iff specification is valid
 */
bool tSerializableTimeZoneTime::valid() const
{
	return Time.hour < 24 && Time.minute < 60 && Time.second < 60 && DayOrder >= 1 && DayOrder <= 5 &&
	       Month >= 1 && Month <= 12;
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Write property to shape
 *
 * @param      shape  Shape to write property to
 */
void tSetFolderField::put(sShape& shape) const
{
	const XMLElement *child = folder->FirstChildElement();
	if (!child)
		throw EWSError::InvalidExtendedPropertyValue(E3178);
	if (!strcmp(child->Name(), "ExtendedProperty")) {
		tExtendedProperty prop(child);
		if (prop.ExtendedFieldURI.tag())
			shape.write(prop.propval);
		else
			shape.write(prop.ExtendedFieldURI.name(), prop.propval);
	} else {
		convProp(folder->Name(), child->Name(), child, shape);
	}
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Write property to shape
 *
 * @param      shape  Shape to write property to
 */
void tSetItemField::put(sShape& shape) const
{
	const XMLElement *child = item->FirstChildElement();
	if (!child)
		throw EWSError::InvalidExtendedPropertyValue(E3108);
	if (!strcmp(child->Name(), "ExtendedProperty")) {
		tExtendedProperty prop(child);
		if (prop.ExtendedFieldURI.tag())
			shape.write(prop.propval);
		else
			shape.write(prop.ExtendedFieldURI.name(), prop.propval);
	} else if (std::holds_alternative<tIndexedFieldURI>(fieldURI.asVariant())) {
		const tIndexedFieldURI& uri = std::get<tIndexedFieldURI>(fieldURI.asVariant());
		auto getId = [&shape](const PROPERTY_NAME& name){return PROP_ID(shape.tag(name));};
		auto tag = uri.tag(getId);
		if (!tag) {
			mlog(LV_WARN, "ews: failed to resolve indexed property %s/%s", uri.FieldURI.c_str(), uri.FieldIndex.c_str());
			return;
		} else if (PROP_TYPE(tag) != PT_UNICODE) {
			/* All currently known indexed fields are text */
			mlog(LV_WARN, "ews: unsupported indexed property type for %s/%s", uri.FieldURI.c_str(), uri.FieldIndex.c_str());
			return;
		}
		const tinyxml2::XMLElement *value = item;
		// The value is contained in the lower most text node. The XML path is ignored.
		for (const tinyxml2::XMLElement *temp = item->FirstChildElement();
		     temp != nullptr; temp = temp->FirstChildElement())
			value = temp;
		const char*	text = value->GetText(); // Life time of the XML node exceeds shape, no need to copy value
		shape.write(TAGGED_PROPVAL{tag, const_cast<char *>(znul(text))});
	} else {
		convProp(item->Name(), child->Name(), child, shape);
	}
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Set the percentage, 0.0 to 1.0
 *
 * 100% completes the task and 0% resets it. Anything in between starts
 * a task that was not started or completed.
 */
void sTaskState::setPercent(double v)
{
	percent = v;
	if (v >= 1)
		status = tsvComplete;
	else if (v <= 0)
		status = tsvNotStarted;
	else if (status == tsvNotStarted || status == tsvComplete)
		status = tsvInProgress;
	settle();
}

/**
 * @brief      Set the status
 *
 * Completed implies 100% and Not Started 0%. The other states keep the
 * percentage unless the task was complete.
 */
void sTaskState::setStatus(uint32_t v)
{
	status = v;
	if (v == tsvComplete)
		percent = 1;
	else if (v == tsvNotStarted || percent >= 1)
		percent = 0;
	settle();
}

/**
 * @brief      Set the completion date, which completes the task
 */
void sTaskState::setCompleteDate(uint64_t v)
{
	completed = v;
	status = tsvComplete;
	percent = 1;
}

/**
 * @brief      Stamp or clear the completion date to match the status
 */
void sTaskState::settle()
{
	if (status != tsvComplete)
		completed.reset();
	else if (!completed)
		completed = rop_util_current_nttime();
}

/**
 * @brief      Write the task state to the shape
 *
 * The named properties must be registered in the shape.
 */
void sTaskState::write(sShape &shape) const
{
	shape.write(NtTaskStatus, TAGGED_PROPVAL{PT_LONG,
		EWSContext::construct<uint32_t>(status)});
	shape.write(NtPercentComplete, TAGGED_PROPVAL{PT_DOUBLE,
		EWSContext::construct<double>(percent)});
	shape.write(NtTaskComplete, TAGGED_PROPVAL{PT_BOOLEAN,
		EWSContext::construct<uint8_t>(status == tsvComplete)});
	if (completed)
		shape.write(NtTaskDateCompleted, TAGGED_PROPVAL{PT_SYSTIME,
			EWSContext::construct<uint64_t>(*completed)});
	else if (auto tag = shape.tag(NtTaskDateCompleted))
		shape.remove(tag);
}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Determine the responses applicable to an item
 *
 * Only response objects that CreateItem can process are listed.
 *
 * @param      shape  Shape containing the item properties
 */
tResponseObjects::tResponseObjects(const sShape &shape)
{
	auto cls = shape.get<const char>(PR_MESSAGE_CLASS, sShape::FL_ANY);
	auto v32 = shape.get<const uint32_t>(PR_MESSAGE_FLAGS, sShape::FL_ANY);
	uint32_t msgflags = v32 != nullptr ? *v32 : 0;
	v32 = shape.get<const uint32_t>(NtAppointmentStateFlags, sShape::FL_ANY);
	uint32_t apptstate = v32 != nullptr ? *v32 : 0;
	if (cls == nullptr)
		cls = "IPM.Note";
	if (class_match_prefix(cls, "IPM.Schedule.Meeting.Canceled") == 0)
		Objects.emplace_back(tRemoveItem::NAME);
	bool attendee = class_match_prefix(cls, "IPM.Schedule.Meeting.Request") == 0 ||
	                (class_match_prefix(cls, "IPM.Appointment") == 0 &&
	                (apptstate & (asfMeeting | asfReceived | asfCanceled)) == (asfMeeting | asfReceived));
	if (attendee)
		Objects.insert(Objects.end(), {tAcceptItem::NAME,
			tTentativelyAcceptItem::NAME, tDeclineItem::NAME});
	if (class_match_prefix(cls, "IPM.Appointment") == 0 &&
	    (apptstate & (asfMeeting | asfReceived)) == asfMeeting)
		Objects.emplace_back(tCancelCalendarItem::NAME);
	else if (!(msgflags & MSGFLAG_UNSENT) &&
	    class_match_prefix(cls, "IPM.Contact") != 0 &&
	    class_match_prefix(cls, "IPM.DistList") != 0 &&
	    class_match_prefix(cls, "IPM.Task") != 0 &&
	    (class_match_prefix(cls, "IPM.Appointment") != 0 || (apptstate & asfMeeting)))
		Objects.insert(Objects.end(), {tReplyToItem::NAME, tReplyAllToItem::NAME});
	Objects.emplace_back(tForwardItem::NAME);
	if ((msgflags & (MSGFLAG_RN_PENDING | MSGFLAG_UNSENT)) == MSGFLAG_RN_PENDING)
		Objects.emplace_back(tSuppressReadReceipt::NAME);
}

///////////////////////////////////////////////////////////////////////////////

std::atomic<detail::SubscriptionKey> tSubscriptionId::globcnt = 0;

/**
 * @brief      Constructor for single subscription ID
 *
 * @param      t   Subscription timeout (minutes)
 */
tSubscriptionId::tSubscriptionId(time_duration t) : tsub_rawkey(++globcnt), timeout(t)
{}

tSyncFolderHierarchyCU::tSyncFolderHierarchyCU(sFolder &&f)
    noexcept(noexcept(sFolder(std::move(f)))) :
	folder(std::move(f))
{}

///////////////////////////////////////////////////////////////////////////////

tSyncFolderItemsDelete::tSyncFolderItemsDelete(const sBase64Binary& meid) : ItemId(meid, tItemId::ID_ITEM)
{}

///////////////////////////////////////////////////////////////////////////////

tTargetFolderIdType::tTargetFolderIdType(sFolderId &&id)
    noexcept(noexcept(sFolderId(std::move(id)))) :
	FolderId(std::move(id))
{}

///////////////////////////////////////////////////////////////////////////////

mFreeBusyResponse::mFreeBusyResponse(tFreeBusyView &&fbv)
    noexcept(noexcept(std::optional<tFreeBusyView>(std::move(fbv)))) :
	FreeBusyView(std::move(fbv))
{}

///////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Initialize response message
 *
 * @param      rclass  Response class, either "Success", "Error" or "Warning"
 * @param      rcode   EWS Error code
 * @param      mt      Error message text
 */
mResponseMessageType::mResponseMessageType(const std::string& rclass,
    const std::optional<std::string> &rcode, const std::optional<std::string> &mt) :
	ResponseClass(rclass), MessageText(mt), ResponseCode(rcode),
	DescriptiveLinkKey(rclass == "Error" ?
		std::optional<int32_t>(0) : std::nullopt)
{}

/**
 * @brief      Convert EWSError to response message
 *
 * @param      err   Original EWS error
 */
mResponseMessageType::mResponseMessageType(const EWSError& err) :
	ResponseClass("Error"),
	MessageText(err.what()),
	ResponseCode(err.type),
	DescriptiveLinkKey(0)
{}

/**
 * @brief      Set response data to success
 *
 * @return     *this
 */
mResponseMessageType& mResponseMessageType::success()
{
	ResponseClass = "Success";
	ResponseCode = "NoError";
	return *this;
}

/**
 * @brief      Set response message to warning state
 *
 * @param      rcode   EWS Error code
 * @param      mt      Warning message text
 *
 * @return     *this
 */
mResponseMessageType& mResponseMessageType::warning(const std::string& rcode, const std::string& mt)
{
	ResponseClass = "Warning";
	MessageText = mt;
	ResponseCode = rcode;
	DescriptiveLinkKey = 0;
	return *this;
}

/**
 * @brief      Set response message to error state
 *
 * @param      rcode   EWS Error code
 * @param      mt      Error message text
 *
 * @return     *this
 */
mResponseMessageType& mResponseMessageType::error(const std::string& rcode, const std::string& mt)
{
	ResponseClass = "Error";
	MessageText = mt;
	ResponseCode = rcode;
	DescriptiveLinkKey = 0;
	return *this;
}
