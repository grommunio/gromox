// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
/**
 * @brief      Implementation of EWS structure (de-)serialization
 */
#include <cstdint>
#include <ctime>
#include <libHX/endian.h>
#include <libHX/string.h>
#include <gromox/ext_buffer.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/util.hpp>
#include "../wsbase/exceptions.hpp"
#include "plugin.hpp"
#include "rules_xml.hpp"
#include "serialization.hpp"
#include "../wsbase/structures.hpp"

using namespace gromox::EWS;
using namespace gromox::EWS::Exceptions;
using namespace gromox::EWS::Serialization;
using namespace gromox::EWS::Structures;
using namespace tinyxml2;

using namespace std::string_literals;

//Shortcuts to call toXML* and fromXML* functions on members
#define XMLINIT(name) name(fromXMLNode<decltype(name)>(xml, #name)) ///< Init member from XML node
#define VXMLINIT(name) name(fromXMLNodeVariantFind<decltype(name)>(xml)) ///< Init variant from XML node
#define XMLDUMPM(name) toXMLNode(xml, "m:"#name, name) ///< Write member into XML node (Messages namespace)
#define XMLDUMPT(name) toXMLNode(xml, "t:"#name, name) ///< Write member into XML node (Types namespace)
#define XMLINITA(name) name(fromXMLAttr<decltype(name)>(xml, #name)) ///< Initialize member from XML attribute
#define XMLDUMPA(name) toXMLAttr(xml, #name, name) ///< Write member into XML attribute

static void xml_set_filtered_text(tinyxml2::XMLElement *xml, const char *text)
{
	std::string filtered(text);
	utf8_filter(filtered.data());
	filtered.resize(strlen(filtered.c_str()));
	utf8_sanitize_codepoints(filtered);
	xml->SetText(filtered.c_str());
}

XMLError ExplicitConvert<EWS::time_point>::deserialize(const tinyxml2::XMLElement *xml, EWS::time_point &tp)
{
	const char* data = xml->GetText();
	if (!data)
		return tinyxml2::XML_NO_TEXT_NODE;
	tm t{};
	double seconds = 0;
	int tz_hour = 0, tz_min = 0;
	t.tm_hour = 0;
	t.tm_min = 0;
	/* Timezone info is optional, date and time values mandatory */
	/* Recurrence range start and end times are dates only */
	if (std::sscanf(data, "%4d-%02d-%02dT%02d:%02d:%lf%03d:%02d", &t.tm_year,
	    &t.tm_mon, &t.tm_mday, &t.tm_hour, &t.tm_min, &seconds, &tz_hour,
	    &tz_min) < 3)
		return tinyxml2::XML_CAN_NOT_CONVERT_TEXT;
	t.tm_year -= 1900;
	t.tm_mon -= 1;
	t.tm_hour -= tz_hour;
	t.tm_min -= tz_hour < 0 ? -tz_min : tz_min;
	auto timestamp = timegm(&t);
	if (timestamp == static_cast<time_t>(-1))
		return tinyxml2::XML_CAN_NOT_CONVERT_TEXT;
	tp = clock::from_time_t(timestamp);
	tp += std::chrono::duration_cast<time_point::duration>(std::chrono::duration<double>(seconds)); /* LIBCXX-GRANULARITY */
	return tinyxml2::XML_SUCCESS;
}

///////////////////////////////////////////////////////////////////////////////////////////////////

void sAttachmentId::serialize(XMLElement *xml) const
{
	xml->SetAttribute("Id", base64_encode(serializeId()).c_str());
}

void sOccurrenceId::serialize(XMLElement *xml) const
{
	xml->SetAttribute("Id", base64_encode(serializeId()).c_str());
}

/**
 * @brief     Decode Base64 encoded data from XML element
 */
sBase64Binary::sBase64Binary(const XMLElement *xml)
{
	const char* data = xml->GetText();
	if (!data)
		throw DeserializationError(E3034(xml->Name()));
	assign(base64_decode(data));
}

/**
 * @brief     Decode Base64 encoded data from XML attribute
 */
sBase64Binary::sBase64Binary(const XMLAttribute *xml) : std::string(base64_decode(xml->Value()))
{}

/**
 * @brief     Store Base64 encoded data in xml element
 *
 * @param     xml     XML element to store data in
 */
void sBase64Binary::serialize(XMLElement *xml) const
{
	xml->SetText(empty() ? "" : base64_encode(*this).c_str());
}

sBaseItemId::sBaseItemId(const tinyxml2::XMLElement *xml) :
    Base(fromXMLNodeDispatch<Base>(xml))
{}


sCalendarMeetingRequestCommon::sCalendarMeetingRequestCommon(const tinyxml2::XMLElement *xml) :
	XMLINIT(Start),
	XMLINIT(End),
	XMLINIT(OriginalStart),
	XMLINIT(IsAllDayEvent),
	XMLINIT(LegacyFreeBusyStatus),
	XMLINIT(Location),
	XMLINIT(IsMeeting),
	XMLINIT(IsCancelled),
	XMLINIT(IsRecurring),
	XMLINIT(MeetingRequestWasSent),
	XMLINIT(CalendarItemType),
	XMLINIT(IsResponseRequested),
	XMLINIT(MyResponseType),
	XMLINIT(Organizer),
	XMLINIT(RequiredAttendees),
	XMLINIT(OptionalAttendees),
	XMLINIT(Resources),
	XMLINIT(Recurrence),
	XMLINIT(StartTimeZone),
	XMLINIT(EndTimeZone),
	XMLINIT(ConferenceType),
	XMLINIT(AllowNewTimeProposal),
	XMLINIT(IsOnlineMeeting),
	XMLINIT(MeetingWorkspaceUrl),
	XMLINIT(NetShowUrl),
	XMLINIT(StartTimeZoneId),
	XMLINIT(EndTimeZoneId),
	XMLINIT(DoNotForwardMeeting),
	XMLINIT(IntendedFreeBusyStatus),
	XMLINIT(AppointmentReplyTime),
	XMLINIT(AppointmentSequenceNumber),
	XMLINIT(AppointmentState),
	XMLINIT(Duration),
	XMLINIT(TimeZone)
{}

/**
 * @brief     Read entry ID from XML attribute
 *
 * @param     xml     XML attribute containing Base64 encoded entry ID
 */
sFolderEntryId::sFolderEntryId(const XMLAttribute *xml)
{
	sBase64Binary bin(xml);
	init(bin.data(), bin.size());
}

/**
 * @brief     Parse time string
 *
 *  Accepts HH:MM:SS format.
 *
 * @param     xml
 */
sTime::sTime(const XMLElement *xml)
{
	const char* data = xml->GetText();
	if (!data)
		throw DeserializationError(E3041(xml->Name()));
	if (sscanf(data, "%02hhu:%02hhu:%02hhu", &hour, &minute, &second) != 3)
		throw DeserializationError(E3042(xml->Name(), xml->GetText()));
}

sTimePoint::sTimePoint(const tinyxml2::XMLAttribute *xml) :
	sTimePoint(xml->Value())
{}

sTimePoint::sTimePoint(const tinyxml2::XMLElement *xml) :
	sTimePoint(xml->GetText())
{}

void sTimePoint::serialize(XMLElement *xml) const
{
	auto tmo = std::chrono::time_point_cast<time_point::duration>(time - offset); /* LIBCXX-GRANULARITY */
	auto timestamp = clock::to_time_t(tmo);

	tm t;
	if (gmtime_r(&timestamp, &t) == nullptr)
		t = {};
	auto frac = time - std::chrono::floor<std::chrono::seconds>(time);
	unsigned long long fsec = std::chrono::duration_cast<std::chrono::nanoseconds>(frac).count();
	int off = -static_cast<int>(std::chrono::duration_cast<std::chrono::minutes>(offset).count());
	std::string dtstr = fmt::format("{:%FT%T}", t);
	if (fsec)
		dtstr += fmt::format(".{:09}", fsec);
	dtstr += off ? fmt::format("{:+03}{:02}", off / 60, abs(off) % 60) : "Z";
	xml->SetText(dtstr.c_str());
}

///////////////////////////////////////////////////////////////////////////////////////////////////

tAlternateId::tAlternateId(const tinyxml2::XMLElement *xml) :
	tAlternateIdBase(xml),
	XMLINITA(Id),
	XMLINITA(Mailbox)
{}

void tAlternateId::serialize(tinyxml2::XMLElement *xml) const
{
	tAlternateIdBase::serialize(xml);
	XMLDUMPA(Id);
	XMLDUMPA(Mailbox);
}

tAlternateIdBase::tAlternateIdBase(const tinyxml2::XMLElement *xml) :
	XMLINITA(Format)
{}

void tAlternateIdBase::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPA(Format);
}

tAlternatePublicFolderId::tAlternatePublicFolderId(const tinyxml2::XMLElement *xml) :
	tAlternateIdBase(xml),
	XMLINITA(FolderId)
{}

void tAlternatePublicFolderId::serialize(tinyxml2::XMLElement *xml) const
{
	tAlternateIdBase::serialize(xml);
	XMLDUMPA(FolderId);
}

tAlternatePublicFolderItemId::tAlternatePublicFolderItemId(const tinyxml2::XMLElement *xml) :
	tAlternatePublicFolderId(xml),
	XMLINITA(ItemId)
{}

void tAlternatePublicFolderItemId::serialize(tinyxml2::XMLElement *xml) const
{
	tAlternatePublicFolderId::serialize(xml);
	XMLDUMPA(ItemId);
}

void tAttachment::serialize(XMLElement *xml) const
{
	XMLDUMPT(AttachmentId);
	XMLDUMPT(Name);
	XMLDUMPT(ContentType);
	XMLDUMPT(ContentId);
	XMLDUMPT(ContentLocation);
	XMLDUMPT(AttachmentOriginalUrl);
	XMLDUMPT(Size);
	XMLDUMPT(LastModifiedTime);
	XMLDUMPT(IsInline);
}

tBaseFolderType::tBaseFolderType(const XMLElement *xml) :
	XMLINIT(FolderClass),
	XMLINIT(DisplayName)
{
	for (const tinyxml2::XMLElement *xp = xml->FirstChildElement("ExtendedProperty");
	     xp != nullptr; xp = xp->NextSiblingElement("ExtendedProperty"))
		ExtendedProperty.emplace_back(xp);
}

void tBaseFolderType::serialize(XMLElement *xml) const
{
	XMLDUMPT(FolderId);
	XMLDUMPT(ParentFolderId);
	XMLDUMPT(FolderClass);
	XMLDUMPT(DisplayName);
	XMLDUMPT(TotalCount);
	XMLDUMPT(ChildFolderCount);
	for (const tExtendedProperty &ep : ExtendedProperty)
		toXMLNode(xml, "t:ExtendedProperty", ep);
	XMLDUMPT(EffectiveRights);
	XMLDUMPT(DistinguishedFolderId);
}

tBaseItemId::tBaseItemId(const XMLElement *xml) :
	XMLINITA(Id), XMLINITA(ChangeKey)
{
	if (Id.empty()) {
		type = ID_UNKNOWN;
		return;
	} else {
		char t = Id.back();
		type = t < 0 || t > ID_OCCURRENCE ? ID_UNKNOWN : IdType(t);
		Id.pop_back();
	}
}

void tBaseItemId::serialize(XMLElement *xml) const
{
	IdType t = type;
	if (t == ID_UNKNOWN)
		/* try to guess from entry id size, if that fails, someone forgot to mark the correct type */
		t = Id.size() == 46 ? ID_FOLDER :
		    Id.size() == 70 ? ID_ITEM : throw DispatchError(E3212);
	Id.append(1, t);
	XMLDUMPA(Id);
	Id.pop_back();
	XMLDUMPA(ChangeKey);
}

void tBaseNotificationEvent::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Watermark);
}

void tBaseObjectChangedEvent::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Watermark);
	XMLDUMPT(TimeStamp);
	XMLDUMPT(objectId);
	XMLDUMPT(ParentFolderId);
}

tBasePagingType::tBasePagingType(const tinyxml2::XMLElement *xml) :
	XMLINITA(MaxEntriesReturned)
{}

tBasePermission::tBasePermission(const tinyxml2::XMLElement *xml) :
	XMLINIT(UserId),
	XMLINIT(CanCreateItems),
	XMLINIT(CanCreateSubFolders),
	XMLINIT(IsFolderOwner),
	XMLINIT(IsFolderVisible),
	XMLINIT(IsFolderContact),
	XMLINIT(EditItems),
	XMLINIT(DeleteItems)
{}

void tBasePermission::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(UserId);
	XMLDUMPT(CanCreateItems);
	XMLDUMPT(CanCreateSubFolders);
	XMLDUMPT(IsFolderOwner);
	XMLDUMPT(IsFolderVisible);
	XMLDUMPT(IsFolderContact);
	XMLDUMPT(EditItems);
	XMLDUMPT(DeleteItems);
}

tBaseSubscriptionRequest::tBaseSubscriptionRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(FolderIds),
	XMLINIT(EventTypes)
{}

tBody::tBody(const tinyxml2::XMLElement *xml) :
	std::string(fromXMLNode<std::string>(xml)),
	XMLINITA(BodyType),
	XMLINITA(IsTruncated)
{}

void tBody::serialize(tinyxml2::XMLElement *xml) const
{
	xml_set_filtered_text(xml, c_str());
	XMLDUMPA(BodyType);
	XMLDUMPA(IsTruncated);
}

tTask::tTask(const tinyxml2::XMLElement *xml) :
	tItem(xml),
	XMLINIT(ActualWork),
	XMLINIT(CompleteDate),
	XMLINIT(DueDate),
	XMLINIT(StartDate),
	XMLINIT(BillingInformation),
	XMLINIT(Companies),
	XMLINIT(IsComplete),
	XMLINIT(Mileage),
	XMLINIT(Owner),
	XMLINIT(PercentComplete),
	XMLINIT(Status),
	XMLINIT(TotalWork)
{}

void tTask::serialize(tinyxml2::XMLElement *xml) const
{
	tItem::serialize(xml);

	XMLDUMPT(ActualWork);
	XMLDUMPT(AssignedTime);
	XMLDUMPT(BillingInformation);
	XMLDUMPT(ChangeCount);
	XMLDUMPT(Companies);
	XMLDUMPT(CompleteDate);
	XMLDUMPT(Contacts);
	XMLDUMPT(Delegator);
	XMLDUMPT(DueDate);
	XMLDUMPT(IsAssignmentEditable);
	XMLDUMPT(IsComplete);
	XMLDUMPT(IsRecurring);
	XMLDUMPT(IsTeamTask);
	XMLDUMPT(Mileage);
	XMLDUMPT(Owner);
	XMLDUMPT(PercentComplete);
	XMLDUMPT(Recurrence);
	XMLDUMPT(StartDate);
	XMLDUMPT(Status);
	XMLDUMPT(StatusDescription);
	XMLDUMPT(TotalWork);
}

void tConflictingMeeting::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(ItemId);
	XMLDUMPT(Subject);
	XMLDUMPT(Start);
	XMLDUMPT(End);
	XMLDUMPT(LegacyFreeBusyStatus);
	XMLDUMPT(Location);
}

void tCalendarEventDetails::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(ID);
	XMLDUMPT(Subject);
	XMLDUMPT(Location);
	XMLDUMPT(IsMeeting);
	XMLDUMPT(IsRecurring);
	XMLDUMPT(IsException);
	XMLDUMPT(IsReminderSet);
	XMLDUMPT(IsPrivate);
}

void tCalendarEvent::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(StartTime);
	XMLDUMPT(EndTime);
	XMLDUMPT(BusyType);
	XMLDUMPT(CalendarEventDetails);
}

void tCalendarFolderType::serialize(tinyxml2::XMLElement *xml) const
{
	tBaseFolderType::serialize(xml);
	XMLDUMPT(PermissionSet);
}

tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase(const tinyxml2::XMLElement *xml) :
	XMLINIT(Interval)
{}

void tIntervalRecurrencePatternBase::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Interval);
}

tRelativeYearlyRecurrencePattern::tRelativeYearlyRecurrencePattern(const tinyxml2::XMLElement *xml) :
	XMLINIT(DaysOfWeek),
	XMLINIT(DayOfWeekIndex),
	XMLINIT(Month)
{}

void tRelativeYearlyRecurrencePattern::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(DaysOfWeek);
	XMLDUMPT(DayOfWeekIndex);
	XMLDUMPT(Month);
}

tAbsoluteYearlyRecurrencePattern::tAbsoluteYearlyRecurrencePattern(const tinyxml2::XMLElement *xml) :
	XMLINIT(DayOfMonth),
	XMLINIT(Month)
{}

void tAbsoluteYearlyRecurrencePattern::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(DayOfMonth);
	XMLDUMPT(Month);
}

tRelativeMonthlyRecurrencePattern::tRelativeMonthlyRecurrencePattern(const tinyxml2::XMLElement *xml) :
	tIntervalRecurrencePatternBase(xml),
	XMLINIT(DaysOfWeek),
	XMLINIT(DayOfWeekIndex)
{}

void tRelativeMonthlyRecurrencePattern::serialize(tinyxml2::XMLElement *xml) const
{
	tIntervalRecurrencePatternBase::serialize(xml);

	XMLDUMPT(DaysOfWeek);
	XMLDUMPT(DayOfWeekIndex);
}

tAbsoluteMonthlyRecurrencePattern::tAbsoluteMonthlyRecurrencePattern(const tinyxml2::XMLElement *xml) :
	tIntervalRecurrencePatternBase(xml),
	XMLINIT(DayOfMonth)
{}

void tAbsoluteMonthlyRecurrencePattern::serialize(tinyxml2::XMLElement *xml) const
{
	tIntervalRecurrencePatternBase::serialize(xml);

	XMLDUMPT(DayOfMonth);
}

tWeeklyRecurrencePattern::tWeeklyRecurrencePattern(const tinyxml2::XMLElement *xml) :
	tIntervalRecurrencePatternBase(xml),
	XMLINIT(DaysOfWeek),
	XMLINIT(FirstDayOfWeek)
{}

void tWeeklyRecurrencePattern::serialize(tinyxml2::XMLElement *xml) const
{
	tIntervalRecurrencePatternBase::serialize(xml);

	XMLDUMPT(DaysOfWeek);
	XMLDUMPT(FirstDayOfWeek);
}

void tDailyRecurrencePattern::serialize(tinyxml2::XMLElement *xml) const
{
	tIntervalRecurrencePatternBase::serialize(xml);
}

namespace {

/**
 * @brief      Read the zone designator of an xs:date or xs:dateTime value
 *
 * @return     Offset in minutes east of UTC, or nothing if absent
 */
std::optional<int32_t> xsdate_zone(const tinyxml2::XMLElement *xml)
{
	auto text = xml != nullptr ? xml->GetText() : nullptr;
	if (text == nullptr || strlen(text) < 10)
		return std::nullopt;
	const char *z = text + 10;
	if (*z == 'T')
		z += strcspn(z, "Z+-");
	if (*z == 'Z')
		return 0;
	int h = 0, m = 0;
	if ((*z == '+' || *z == '-') && sscanf(z + 1, "%2d:%2d", &h, &m) == 2)
		return (*z == '-' ? -1 : 1) * (h * 60 + m);
	return std::nullopt;
}

/**
 * @brief      Write a date as xs:date, with zone designator if known
 */
void xsdate_write(tinyxml2::XMLElement *xml, const char *name,
    gromox::EWS::time_point date, const std::optional<int32_t> &zone)
{
	tm t{};
	auto ts = clock::to_time_t(date);
	if (gmtime_r(&ts, &t) == nullptr)
		t = {};
	std::string s = fmt::format("{:%F}", t);
	if (zone && *zone == 0)
		s += 'Z';
	else if (zone)
		s += fmt::format("{}{:02}:{:02}", *zone < 0 ? '-' : '+',
		     std::abs(*zone) / 60, std::abs(*zone) % 60);
	xml->InsertNewChildElement(name)->SetText(s.c_str());
}

}

tRecurrenceRangeBase::tRecurrenceRangeBase(const tinyxml2::XMLElement *xml) :
	XMLINIT(StartDate),
	StartDateZone(xsdate_zone(xml->FirstChildElement("StartDate")))
{}

void tRecurrenceRangeBase::serialize(tinyxml2::XMLElement *xml) const
{
	xsdate_write(xml, "t:StartDate", StartDate, StartDateZone);
}

tNoEndRecurrenceRange::tNoEndRecurrenceRange(const tinyxml2::XMLElement *xml) :
	tRecurrenceRangeBase(xml)
{}

void tNoEndRecurrenceRange::serialize(tinyxml2::XMLElement *xml) const
{
	tRecurrenceRangeBase::serialize(xml);
}

tEndDateRecurrenceRange::tEndDateRecurrenceRange(const tinyxml2::XMLElement *xml) :
	tRecurrenceRangeBase(xml),
	XMLINIT(EndDate),
	EndDateZone(xsdate_zone(xml->FirstChildElement("EndDate")))
{}

void tEndDateRecurrenceRange::serialize(tinyxml2::XMLElement *xml) const
{
	tRecurrenceRangeBase::serialize(xml);
	xsdate_write(xml, "t:EndDate", EndDate, EndDateZone);
}

tNumberedRecurrenceRange::tNumberedRecurrenceRange(const tinyxml2::XMLElement *xml) :
	tRecurrenceRangeBase(xml),
	XMLINIT(NumberOfOccurrences)
{}

void tNumberedRecurrenceRange::serialize(tinyxml2::XMLElement *xml) const
{
	tRecurrenceRangeBase::serialize(xml);

	XMLDUMPT(NumberOfOccurrences);
}

tRecurrenceType::tRecurrenceType(const tinyxml2::XMLElement *xml) :
	VXMLINIT(RecurrencePattern),
	VXMLINIT(RecurrenceRange)
{}

void tRecurrenceType::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(RecurrencePattern);
	XMLDUMPT(RecurrenceRange);
}

tOccurrenceItemId::tOccurrenceItemId(const tinyxml2::XMLElement *xml) :
    XMLINITA(RecurringMasterId),
    XMLINITA(ChangeKey),
    XMLINITA(InstanceIndex)
{}

tRecurringMasterItemId::tRecurringMasterItemId(const tinyxml2::XMLElement *xml) :
    XMLINITA(OccurrenceId),
    XMLINITA(ChangeKey)
{}

void tOccurrenceInfoType::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(ItemId);
	XMLDUMPT(Start);
	XMLDUMPT(End);
	XMLDUMPT(OriginalStart);
}

void tDeletedOccurrenceInfoType::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Start);
}

void tTaskRecurrence::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(TaskRecurrencePattern);
	XMLDUMPT(RecurrenceRange);
}

void tNotification::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(SubscriptionId);
	XMLDUMPT(PreviousWatermark);
	XMLDUMPT(MoreEvents);
	for (const auto &event : events)
		XMLDUMPT(event);
}

namespace {

std::string tz_duration(int32_t minutes)
{
	auto m = minutes < 0 ? -static_cast<int64_t>(minutes) : minutes;
	std::string out = minutes < 0 ? "-PT" : "PT";
	if (m >= 60)
		out += fmt::format("{}H", m / 60);
	if (m % 60 != 0 || m == 0)
		out += fmt::format("{}M", m % 60);
	return out;
}

void tz_recurring_transition(XMLElement *group, const std::string &to,
    const SYSTEMTIME &st)
{
	static constexpr const char *wdays[] =
		{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
	auto tr = group->InsertNewChildElement("t:RecurringDayTransition");
	auto e = tr->InsertNewChildElement("t:To");
	e->SetAttribute("Kind", "Period");
	e->SetText(to.c_str());
	tr->InsertNewChildElement("t:TimeOffset")->SetText(tz_duration(st.hour * 60 + st.minute).c_str());
	tr->InsertNewChildElement("t:Month")->SetText(st.month);
	tr->InsertNewChildElement("t:DayOfWeek")->SetText(wdays[st.dayofweek % 7]);
	tr->InsertNewChildElement("t:Occurrence")->SetText(st.day >= 5 ? -1 : st.day);
}

/**
 * @brief      Write the periods and transitions of a zone
 *
 * Types.xsd TimeZoneDefinitionType. The EWS Managed API rejects a
 * definition that lacks any of the three lists.
 */
void tz_definition(XMLElement *xml, const std::string &keyname,
    const std::vector<TZRULE> &rules)
{
	if (!tTimeZoneDefinition::usable(rules))
		return;
	auto prefix = "trule:Microsoft/Registry/" + keyname + "/";
	auto periods = xml->InsertNewChildElement("t:Periods");
	auto groups = xml->InsertNewChildElement("t:TransitionsGroups");
	auto transitions = xml->InsertNewChildElement("t:Transitions");
	for (size_t i = 0; i < rules.size(); ++i) {
		const auto &rule = rules[i];
		bool dst = rule.standarddate.month != 0 && rule.daylightdate.month != 0;
		auto stdId = prefix + std::to_string(rule.year) + "-Standard";
		auto dstId = prefix + std::to_string(rule.year) + "-Daylight";
		auto p = periods->InsertNewChildElement("t:Period");
		p->SetAttribute("Bias", tz_duration(rule.bias + rule.standardbias).c_str());
		p->SetAttribute("Name", "Standard");
		p->SetAttribute("Id", stdId.c_str());
		if (dst) {
			p = periods->InsertNewChildElement("t:Period");
			p->SetAttribute("Bias", tz_duration(rule.bias + rule.daylightbias).c_str());
			p->SetAttribute("Name", "Daylight");
			p->SetAttribute("Id", dstId.c_str());
		}
		auto group = groups->InsertNewChildElement("t:TransitionsGroup");
		group->SetAttribute("Id", static_cast<unsigned int>(i));
		if (dst) {
			tz_recurring_transition(group, dstId, rule.daylightdate);
			tz_recurring_transition(group, stdId, rule.standarddate);
		} else {
			auto to = group->InsertNewChildElement("t:Transition")->InsertNewChildElement("t:To");
			to->SetAttribute("Kind", "Period");
			to->SetText(stdId.c_str());
		}
		auto tr = transitions->InsertNewChildElement(i == 0 ? "t:Transition" : "t:AbsoluteDateTransition");
		auto to = tr->InsertNewChildElement("t:To");
		to->SetAttribute("Kind", "Group");
		to->SetText(static_cast<unsigned int>(i));
		if (i > 0)
			tr->InsertNewChildElement("t:DateTime")->SetText(
				fmt::format("{:04}-01-01T00:00:00", rule.year).c_str());
	}
}

}

void tServerTimeZone::serialize(XMLElement *xml) const
{
	xml->SetAttribute("Id", tz.keyname.c_str());
	xml->SetAttribute("Name", tz.keyname.c_str());
	if (full)
		tz_definition(xml, tz.keyname, tz.rules);
}

tTimeZoneDefinition::tTimeZoneDefinition(const tinyxml2::XMLElement *xml) :
	XMLINITA(Id)
{}

void tTimeZoneDefinition::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPA(Id);
	xml->SetAttribute("Name", Id.c_str());
	tz_definition(xml, Id, rules);
}

tCalendarItem::tCalendarItem(const tinyxml2::XMLElement *xml) :
	tItem(xml),
	sCalendarMeetingRequestCommon(xml),
	XMLINIT(UID)
{}

void tCalendarItem::serialize(tinyxml2::XMLElement *xml) const
{
	/* Types.xsd CalendarItemType order */
	tItem::serialize(xml);
	XMLDUMPT(UID);
	XMLDUMPT(RecurrenceId);
	XMLDUMPT(DateTimeStamp);
	XMLDUMPT(Start);
	XMLDUMPT(End);
	XMLDUMPT(OriginalStart);
	XMLDUMPT(IsAllDayEvent);
	XMLDUMPT(LegacyFreeBusyStatus);
	XMLDUMPT(Location);
	XMLDUMPT(When);
	XMLDUMPT(IsMeeting);
	XMLDUMPT(IsCancelled);
	XMLDUMPT(IsRecurring);
	XMLDUMPT(MeetingRequestWasSent);
	XMLDUMPT(IsResponseRequested);
	XMLDUMPT(CalendarItemType);
	XMLDUMPT(MyResponseType);
	XMLDUMPT(Organizer);
	XMLDUMPT(RequiredAttendees);
	XMLDUMPT(OptionalAttendees);
	XMLDUMPT(Resources);
	XMLDUMPT(ConflictingMeetingCount);
	XMLDUMPT(AdjacentMeetingCount);
	XMLDUMPT(ConflictingMeetings);
	XMLDUMPT(AdjacentMeetings);
	XMLDUMPT(Duration);
	XMLDUMPT(TimeZone);
	XMLDUMPT(AppointmentReplyTime);
	XMLDUMPT(AppointmentSequenceNumber);
	XMLDUMPT(AppointmentState);
	XMLDUMPT(Recurrence);
	XMLDUMPT(FirstOccurrence);
	XMLDUMPT(LastOccurrence);
	XMLDUMPT(ModifiedOccurrences);
	XMLDUMPT(DeletedOccurrences);
	XMLDUMPT(StartTimeZone);
	XMLDUMPT(EndTimeZone);
	XMLDUMPT(ConferenceType);
	XMLDUMPT(AllowNewTimeProposal);
	XMLDUMPT(IsOnlineMeeting);
	XMLDUMPT(MeetingWorkspaceUrl);
	XMLDUMPT(NetShowUrl);
	XMLDUMPT(StartTimeZoneId);
	XMLDUMPT(EndTimeZoneId);
	XMLDUMPT(IntendedFreeBusyStatus);
	XMLDUMPT(IsOrganizer);
	XMLDUMPT(DoNotForwardMeeting);
}

tCalendarPermission::tCalendarPermission(const tinyxml2::XMLElement *xml) :
	tBasePermission(xml),
	XMLINIT(ReadItems),
	XMLINIT(CalendarPermissionLevel)
{}

void tCalendarPermission::serialize(tinyxml2::XMLElement *xml) const
{
	tBasePermission::serialize(xml);
	XMLDUMPT(ReadItems);
	XMLDUMPT(CalendarPermissionLevel);
}

tCalendarPermissionSet::tCalendarPermissionSet(const tinyxml2::XMLElement *xml) :
	XMLINIT(CalendarPermissions)
{}

void tCalendarPermissionSet::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(CalendarPermissions);
}

tCalendarView::tCalendarView(const tinyxml2::XMLElement *xml) :
	tBasePagingType(xml),
	XMLINITA(StartDate),
	XMLINITA(EndDate)
{}

tChangeDescription::tChangeDescription(const tinyxml2::XMLElement *xml) :
	fieldURI(fromXMLNodeVariantFind<tPath::Base>(xml))
{}

void tConflictResults::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Count);
}

tCompleteName::tCompleteName(const tinyxml2::XMLElement *xml) :
	XMLINIT(Title),
	XMLINIT(FirstName),
	XMLINIT(MiddleName),
	XMLINIT(LastName),
	XMLINIT(Suffix),
	XMLINIT(Initials),
	XMLINIT(FullName),
	XMLINIT(Nickname),
	XMLINIT(YomiFirstName),
	XMLINIT(YomiLastName)
{}

void tCompleteName::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Title);
	XMLDUMPT(FirstName);
	XMLDUMPT(MiddleName);
	XMLDUMPT(LastName);
	XMLDUMPT(Suffix);
	XMLDUMPT(Initials);
	XMLDUMPT(FullName);
	XMLDUMPT(Nickname);
	XMLDUMPT(YomiFirstName);
	XMLDUMPT(YomiLastName);
}

void tContactsFolderType::serialize(tinyxml2::XMLElement *xml) const
{
	tBaseFolderType::serialize(xml);
	XMLDUMPT(PermissionSet);
}

tPhysicalAddressDictionaryEntry::tPhysicalAddressDictionaryEntry(const tinyxml2::XMLElement *xml) :
	XMLINITA(Key),
	XMLINIT(Street),
	XMLINIT(City),
	XMLINIT(State),
	XMLINIT(CountryOrRegion),
	XMLINIT(PostalCode)
{}

void tPhysicalAddressDictionaryEntry::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPA(Key);
	XMLDUMPT(Street);
	XMLDUMPT(City);
	XMLDUMPT(State);
	XMLDUMPT(CountryOrRegion);
	XMLDUMPT(PostalCode);
}

tContact::tContact(const tinyxml2::XMLElement *xml) :
	tItem(xml),
	XMLINIT(FileAs),
	XMLINIT(FileAsMapping),
	XMLINIT(DisplayName),
	XMLINIT(GivenName),
	XMLINIT(Initials),
	XMLINIT(MiddleName),
	XMLINIT(Nickname),
	XMLINIT(CompleteName),
	XMLINIT(CompanyName),
	XMLINIT(YomiCompanyName),
	XMLINIT(EmailAddresses),
	XMLINIT(PhysicalAddresses),
	XMLINIT(PhoneNumbers),
	XMLINIT(AssistantName),
	XMLINIT(Birthday),
	XMLINIT(BusinessHomePage),
	XMLINIT(Children),
	XMLINIT(ContactSource),
	XMLINIT(Department),
	XMLINIT(Generation),
	XMLINIT(ImAddresses),
	XMLINIT(JobTitle),
	XMLINIT(Manager),
	XMLINIT(OfficeLocation),
	XMLINIT(PostalAddressIndex),
	XMLINIT(Profession),
	XMLINIT(SpouseName),
	XMLINIT(Surname),
	XMLINIT(WeddingAnniversary)
{}

void tContact::serialize(tinyxml2::XMLElement *xml) const
{
	tItem::serialize(xml);

	XMLDUMPT(FileAs);
	XMLDUMPT(FileAsMapping);
	XMLDUMPT(DisplayName);
	XMLDUMPT(GivenName);
	XMLDUMPT(Initials);
	XMLDUMPT(MiddleName);
	XMLDUMPT(Nickname);
	XMLDUMPT(CompleteName);
	XMLDUMPT(CompanyName);
	XMLDUMPT(YomiCompanyName);
	XMLDUMPT(EmailAddresses);
	XMLDUMPT(PhysicalAddresses);
	XMLDUMPT(PhoneNumbers);
	XMLDUMPT(AssistantName);
	XMLDUMPT(Birthday);
	XMLDUMPT(BusinessHomePage);
	XMLDUMPT(Children);
	XMLDUMPT(ContactSource);
	XMLDUMPT(Department);
	XMLDUMPT(Generation);
	XMLDUMPT(ImAddresses);
	XMLDUMPT(JobTitle);
	XMLDUMPT(Manager);
	XMLDUMPT(OfficeLocation);
	XMLDUMPT(PostalAddressIndex);
	XMLDUMPT(Profession);
	XMLDUMPT(SpouseName);
	XMLDUMPT(Surname);
	XMLDUMPT(WeddingAnniversary);
}

tContactsView::tContactsView(const tinyxml2::XMLElement *xml) :
	tBasePagingType(xml),
	XMLINITA(InitialName),
	XMLINITA(FinalName)
{}

tDistinguishedFolderId::tDistinguishedFolderId(const tinyxml2::XMLElement *xml) :
	XMLINIT(Mailbox),
	XMLINITA(ChangeKey),
	XMLINITA(Id)
{}

void tDistinguishedFolderId::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Mailbox);
	XMLDUMPA(ChangeKey);
	XMLDUMPA(Id);
}

tDuration::tDuration(const XMLElement *xml) :
	XMLINIT(StartTime), XMLINIT(EndTime)
{}

void tDuration::serialize(XMLElement *xml) const
{
	XMLDUMPT(StartTime);
	XMLDUMPT(EndTime);
}

void tEffectiveRights::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(CreateAssociated);
	XMLDUMPT(CreateContents);
	XMLDUMPT(CreateHierarchy);
	XMLDUMPT(Delete);
	XMLDUMPT(Modify);
	XMLDUMPT(Read);
}

void tResponseObjects::serialize(tinyxml2::XMLElement *xml) const
{
	for (auto name : Objects)
		xml->InsertNewChildElement(fmt::format("t:{}", name).c_str());
}

tEmailAddressType::tEmailAddressType(const tinyxml2::XMLElement *xml) :
	XMLINIT(Name),
	XMLINIT(EmailAddress),
	XMLINIT(RoutingType),
	XMLINIT(MailboxType),
	XMLINIT(ItemId),
	XMLINIT(OriginalDisplayName)
{}

void tEmailAddressType::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Name);
	XMLDUMPT(EmailAddress);
	XMLDUMPT(RoutingType);
	XMLDUMPT(MailboxType);
	XMLDUMPT(ItemId);
	XMLDUMPT(OriginalDisplayName);
}

tEmailAddressDictionaryEntry::tEmailAddressDictionaryEntry(const tinyxml2::XMLElement *xml) :
	Entry(fromXMLNode<std::string>(xml)),
	XMLINITA(Key),
	XMLINITA(Name),
	XMLINITA(RoutingType),
	XMLINITA(MailboxType)
{}

void tEmailAddressDictionaryEntry::serialize(tinyxml2::XMLElement *xml) const
{
	xml_set_filtered_text(xml, Entry.c_str());
	XMLDUMPA(Key);
	XMLDUMPA(Name);
	XMLDUMPA(RoutingType);
	XMLDUMPA(MailboxType);
}

void tItemAttachment::serialize(tinyxml2::XMLElement *xml) const
{
	tAttachment::serialize(xml);
	XMLDUMPT(Item);
}

tRoomType::tRoomType(const tinyxml2::XMLElement *xml) :
	XMLINIT(Id)
{}

void tRoomType::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Id);
}

void tRootItemId::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPA(RootItemId);
	XMLDUMPA(RootItemChangeKey);
}

tFileAttachment::tFileAttachment(const XMLElement *xml)
{
	if (const XMLElement *xp = xml->FirstChildElement("Name"))
		Name = fromXMLNode<std::string>(xp);
	if (const XMLElement *xp = xml->FirstChildElement("ContentType"))
		ContentType = fromXMLNode<std::string>(xp);
	if (const XMLElement *xp = xml->FirstChildElement("ContentId"))
		ContentId = fromXMLNode<std::string>(xp);
	if (const XMLElement *xp = xml->FirstChildElement("IsInline"))
		IsInline.emplace(fromXMLNode<bool>(xp));
	if (const XMLElement *xp = xml->FirstChildElement("IsContactPhoto"))
		IsContactPhoto.emplace(fromXMLNode<bool>(xp));
	if (const XMLElement *xp = xml->FirstChildElement("Content")) {
		/* eM Client sends an empty sharing_metadata.xml */
		if (xp->GetText() == nullptr)
			Content.emplace();
		else
			Content.emplace(xp);
	}
}

void tFileAttachment::serialize(tinyxml2::XMLElement *xml) const
{
	tAttachment::serialize(xml);
	XMLDUMPT(IsContactPhoto);
	XMLDUMPT(Content);
}

void tFindFolderParent::serialize(tinyxml2::XMLElement *xml) const
{
	tFindResponsePagingAttributes::serialize(xml);
	XMLDUMPT(Folders);
}

void tFindItemParent::serialize(tinyxml2::XMLElement *xml) const
{
	tFindResponsePagingAttributes::serialize(xml);
	if (Groups)
		XMLDUMPT(Groups);
	else
		XMLDUMPT(Items);
}

tPhoneNumberDictionaryEntry::tPhoneNumberDictionaryEntry(const tinyxml2::XMLElement *xml) :
	Entry(fromXMLNode<std::string>(xml)),
	XMLINITA(Key)
{}

void tPhoneNumberDictionaryEntry::serialize(tinyxml2::XMLElement *xml) const
{
	xml_set_filtered_text(xml, Entry.c_str());
	XMLDUMPA(Key);
}

tImAddressDictionaryEntry::tImAddressDictionaryEntry(const tinyxml2::XMLElement *xml) :
	Entry(fromXMLNode<std::string>(xml)),
	XMLINITA(Key)
{}

void tImAddressDictionaryEntry::serialize(tinyxml2::XMLElement *xml) const
{
	xml->SetText(Entry.c_str());
	XMLDUMPA(Key);
}

void tPersonaId::serialize(XMLElement *xml) const
{
	XMLDUMPA(Id);
}

void tPersona::serialize(XMLElement *xml) const
{
	XMLDUMPT(PersonaId);
	XMLDUMPT(PersonaType);
	XMLDUMPT(DisplayName);
	XMLDUMPT(GivenName);
	XMLDUMPT(Surname);
	XMLDUMPT(Nickname);
	XMLDUMPT(Title);
	XMLDUMPT(EmailAddress);
	XMLDUMPT(BusinessPhoneNumber);
	XMLDUMPT(MobilePhoneNumber);
	XMLDUMPT(HomeAddress);
	XMLDUMPT(Comment);
	XMLDUMPT(RelevanceScore);
}

tPullSubscriptionRequest::tPullSubscriptionRequest(const tinyxml2::XMLElement *xml) :
	tBaseSubscriptionRequest(xml),
	XMLINIT(Timeout)
{}

tPushSubscriptionRequest::tPushSubscriptionRequest(const tinyxml2::XMLElement *xml) :
	tBaseSubscriptionRequest(xml),
	XMLINIT(StatusFrequency),
	XMLINIT(URL),
	XMLINIT(CallerData)
{}

tExtendedFieldURI::tExtendedFieldURI(const tinyxml2::XMLElement *xml) :
	XMLINITA(PropertyTag),
	XMLINITA(PropertyType),
	XMLINITA(PropertyId),
	XMLINITA(DistinguishedPropertySetId),
	XMLINITA(PropertySetId),
	XMLINITA(PropertyName)
{}

void tExtendedFieldURI::serialize(XMLElement *xml) const
{
	XMLDUMPA(PropertyType);
	if (PropertyTag)
		xml->SetAttribute("PropertyTag", fmt::format("0x{:x}", *PropertyTag).c_str());
	XMLDUMPA(PropertyId);
	if (!DistinguishedPropertySetId)
		XMLDUMPA(PropertySetId);
	XMLDUMPA(DistinguishedPropertySetId);
	XMLDUMPA(PropertyName);
}

tExtendedProperty::tExtendedProperty(const XMLElement *xml) :
	XMLINIT(ExtendedFieldURI)
{
	const XMLElement *value  = xml->FirstChildElement("Value");
	const XMLElement *values = xml->FirstChildElement("Values");
	proptype_t type = ExtendedFieldURI.type();
	propval.proptag = ExtendedFieldURI.tag() ? ExtendedFieldURI.tag() : type;
	bool ismv = type & MV_FLAG;
	if (value && values)
		throw InputError(E3094);
	if (ismv && !values)
		throw InputError(E3095);
	if (!ismv && !value)
		throw InputError(E3096);
	deserialize(ismv ? values : value, type);
}

void tExtendedProperty::serialize(XMLElement *xml) const
{
	const void* data = propval.pvalue;
	if (!data)
		return;
	XMLDUMPT(ExtendedFieldURI);
	bool ismv = propval.proptag & MV_FLAG;
	auto value = xml->InsertNewChildElement(ismv ? "t:Values" : "t:Value");
	serialize(data, PROP_TYPE(propval.proptag), value);
}

tFieldOrder::tFieldOrder(const tinyxml2::XMLElement *xml) :
	fieldURI(fromXMLNodeVariantFind<tPath::Base>(xml)),
	XMLINITA(Order)
{}

tFieldURI::tFieldURI(const XMLElement *xml) :
	XMLINITA(FieldURI)
{}

void tFlagType::serialize(XMLElement *xml) const
{
	XMLDUMPT(FlagStatus);
	XMLDUMPT(StartDate);
	XMLDUMPT(DueDate);
	XMLDUMPT(CompleteDate);
}

tFolderChange::tFolderChange(const tinyxml2::XMLElement *xml) :
	VXMLINIT(folderId),
	XMLINIT(Updates)
{}

tFolderResponseShape::tFolderResponseShape(const XMLElement *xml) :
	XMLINIT(BaseShape),
	XMLINIT(AdditionalProperties)
{}

void tFolderType::serialize(XMLElement *xml) const
{
	tBaseFolderType::serialize(xml);
	XMLDUMPT(PermissionSet);
	XMLDUMPT(UnreadCount);
}

tFractionalPageView::tFractionalPageView(const tinyxml2::XMLElement *xml) :
	tBasePagingType(xml),
	XMLINITA(Numerator),
	XMLINITA(Denominator)
{}

void tFreeBusyView::serialize(XMLElement *xml) const
{
	XMLDUMPT(FreeBusyViewType);
	XMLDUMPT(MergedFreeBusy);
	XMLDUMPT(CalendarEventArray);
}

tFreeBusyViewOptions::tFreeBusyViewOptions(const tinyxml2::XMLElement *xml) :
	XMLINIT(TimeWindow), XMLINIT(MergedFreeBusyIntervalInMinutes), XMLINIT(RequestedView)
{}

void tGroupedItems::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(GroupIndex);
	XMLDUMPT(Items);
}

tGuid::tGuid(const XMLAttribute *xml)
{
	if (!from_str(xml->Value()))
		throw DeserializationError(E3063);
}

tIndexedFieldURI::tIndexedFieldURI(const XMLElement *xml) :
	XMLINITA(FieldURI),
	XMLINITA(FieldIndex)
{}

tIndexedPageView::tIndexedPageView(const tinyxml2::XMLElement *xml) :
	tBasePagingType(xml),
	XMLINITA(Offset),
	XMLINITA(BasePoint)
{}

void tInternetMessageHeader::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPA(HeaderName);
	xml_set_filtered_text(xml, content.c_str());
}

tFlagType::tFlagType(const tinyxml2::XMLElement *xml) :
	XMLINIT(FlagStatus),
	XMLINIT(StartDate),
	XMLINIT(DueDate),
	XMLINIT(CompleteDate)
{}

tItem::tItem(const tinyxml2::XMLElement *xml) :
	XMLINIT(MimeContent),
//	XMLINIT(ItemId),
//	XMLINIT(ParentFolderId),
	XMLINIT(ItemClass),
	XMLINIT(Subject),
	XMLINIT(Sensitivity),
	XMLINIT(Body),
//	XMLINIT(Attachments),
//	XMLINIT(DateTimeReceived),
//	XMLINIT(Size),
	XMLINIT(Categories),
	XMLINIT(Importance),
	XMLINIT(InReplyTo),
	XMLINIT(IsSubmitted),
	XMLINIT(IsDraft),
	XMLINIT(IsFromMe),
	XMLINIT(IsResend),
	XMLINIT(IsUnmodified),
//	XMLINIT(InternetMessageHeaders),
//	XMLINIT(DateTimeSent),
//	XMLINIT(DateTimeCreated),
	XMLINIT(ReminderIsSet),
	XMLINIT(ReminderMinutesBeforeStart),
	XMLINIT(DisplayCc),
	XMLINIT(DisplayTo),
	XMLINIT(DisplayBcc),
//	XMLINIT(HasAttachments),
//	XMLINIT(Culture),
//	XMLINIT(LastModifiedName),
//	XMLINIT(LastModifiedTime),
	XMLINIT(IsAssociated),
//	XMLINIT(ConversationId),
	XMLINIT(Flag)
{
	for (const tinyxml2::XMLElement *xp = xml->FirstChildElement("ExtendedProperty");
	     xp != nullptr; xp = xp->NextSiblingElement("ExtendedProperty"))
		ExtendedProperty.emplace_back(xp);
	auto atts = xml->FirstChildElement("Attachments");
	if (atts == nullptr)
		return;
	Attachments.emplace();
	for (auto xp = atts->FirstChildElement(); xp != nullptr;
	     xp = xp->NextSiblingElement())
		if (strcmp(xp->Name(), "FileAttachment") == 0)
			Attachments->emplace_back(tFileAttachment(xp));
		else
			/* Placeholder that toContent refuses */
			Attachments->emplace_back(tItemAttachment());
}

void tItem::serialize(XMLElement *xml) const
{
	auto mc = XMLDUMPT(MimeContent);
	if (mc)
		mc->SetAttribute("CharacterSet", "UTF-8");
	XMLDUMPT(ItemId);
	XMLDUMPT(ParentFolderId);
	XMLDUMPT(ItemClass);
	XMLDUMPT(Subject);
	XMLDUMPT(Sensitivity);
	XMLDUMPT(Body);
	XMLDUMPT(Attachments);
	XMLDUMPT(DateTimeReceived);
	XMLDUMPT(Size);
	XMLDUMPT(Categories);
	XMLDUMPT(Importance);
	XMLDUMPT(InReplyTo);
	XMLDUMPT(IsSubmitted);
	XMLDUMPT(IsDraft);
	XMLDUMPT(IsFromMe);
	XMLDUMPT(IsResend);
	XMLDUMPT(IsUnmodified);
	XMLDUMPT(InternetMessageHeaders);
	XMLDUMPT(DateTimeSent);
	XMLDUMPT(DateTimeCreated);
	XMLDUMPT(ResponseObjects);
	XMLDUMPT(ReminderDueBy);
	XMLDUMPT(ReminderIsSet);
	XMLDUMPT(ReminderMinutesBeforeStart);
	XMLDUMPT(DisplayCc);
	XMLDUMPT(DisplayTo);
	XMLDUMPT(DisplayBcc);
	XMLDUMPT(HasAttachments);
	for (const tExtendedProperty &ep : ExtendedProperty)
		toXMLNode(xml, "t:ExtendedProperty", ep);
	XMLDUMPT(Culture);
	XMLDUMPT(EffectiveRights);
	XMLDUMPT(LastModifiedName);
	XMLDUMPT(LastModifiedTime);
	XMLDUMPT(IsAssociated);
	XMLDUMPT(ConversationId);
	XMLDUMPT(UniqueBody);
	XMLDUMPT(Flag);
	XMLDUMPT(StoreEntryId);
	XMLDUMPT(Preview);
	XMLDUMPT(TextBody);
	XMLDUMPT(IconIndex);
	XMLDUMPT(SearchKey);
	XMLDUMPT(SortKey);
}

tItemChange::tItemChange(const XMLElement *xml) :
	ItemId(fromXMLNodeVariantFind<sBaseItemId::Base>(xml)),
	XMLINIT(Updates)
{}

tItemResponseShape::tItemResponseShape(const XMLElement *xml) :
	XMLINIT(BaseShape),
	XMLINIT(IncludeMimeContent),
	XMLINIT(BodyType),
	XMLINIT(AdditionalProperties)
{}

tMailbox::tMailbox(const XMLElement *xml) :
	XMLINIT(Name), XMLINIT(Address), XMLINIT(RoutingType)
{}

tMailboxData::tMailboxData(const tinyxml2::XMLElement *xml) :
	XMLINIT(Email), XMLINIT(AttendeeType), XMLINIT(ExcludeConflicts)
{}

void tOutOfOfficeMailTip::serialize(XMLElement *xml) const
{
	XMLDUMPT(OofState);
	XMLDUMPT(Duration);
	XMLDUMPT(OofReply);
}

void tMailTips::serialize(XMLElement *xml) const
{
	XMLDUMPT(RecipientAddress);
	XMLDUMPT(PendingMailTips);
	XMLDUMPT(OutOfOffice);
}

void tMailTipsServiceConfiguration::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(MailTipsEnabled);
	XMLDUMPT(MaxRecipientsPerGetMailTipsRequest);
	XMLDUMPT(MaxMessageSize);
	XMLDUMPT(LargeAudienceThreshold);
	XMLDUMPT(ShowExternalRecipientCount);
	XMLDUMPT(InternalDomains);
	XMLDUMPT(PolicyTipsEnabled);
	XMLDUMPT(LargeAudienceCap);
}

tMessage::tMessage(const tinyxml2::XMLElement *xml) :
	tItem(xml),
	XMLINIT(Sender),
	XMLINIT(ToRecipients),
	XMLINIT(CcRecipients),
	XMLINIT(BccRecipients),
	XMLINIT(IsReadReceiptRequested),
	XMLINIT(IsDeliveryReceiptRequested),
	XMLINIT(ConversationIndex),
	XMLINIT(ConversationTopic),
	XMLINIT(From),
	XMLINIT(InternetMessageId),
	XMLINIT(IsRead),
	XMLINIT(IsResponseRequested),
	XMLINIT(References),
	XMLINIT(ReplyTo),
	XMLINIT(ReceivedBy),
	XMLINIT(ReceivedRepresenting)
{}

void tMessage::serialize(tinyxml2::XMLElement *xml) const
{
	tItem::serialize(xml);
	XMLDUMPT(Sender);
	XMLDUMPT(ToRecipients);
	XMLDUMPT(CcRecipients);
	XMLDUMPT(BccRecipients);
	XMLDUMPT(IsReadReceiptRequested);
	XMLDUMPT(IsDeliveryReceiptRequested);
	XMLDUMPT(ConversationIndex);
	XMLDUMPT(ConversationTopic);
	XMLDUMPT(From);
	XMLDUMPT(InternetMessageId);
	XMLDUMPT(IsRead);
	XMLDUMPT(IsResponseRequested);
	XMLDUMPT(References);
	XMLDUMPT(ReplyTo);
	XMLDUMPT(ReceivedBy);
	XMLDUMPT(ReceivedRepresenting);
}

tMeetingMessage::tMeetingMessage(const tinyxml2::XMLElement *xml) :
	tMessage(xml),
	XMLINIT(AssociatedCalendarItemId),
	XMLINIT(IsDelegated),
	XMLINIT(IsOutOfDate),
	XMLINIT(HasBeenProcessed),
	XMLINIT(ResponseType),
	XMLINIT(UID),
	XMLINIT(RecurrenceId),
	XMLINIT(DateTimeStamp),
	XMLINIT(IsOrganizer)
{}

void tMeetingMessage::serialize(tinyxml2::XMLElement *xml) const
{
	tMessage::serialize(xml);
	XMLDUMPT(AssociatedCalendarItemId);
	XMLDUMPT(IsDelegated);
	XMLDUMPT(IsOutOfDate);
	XMLDUMPT(HasBeenProcessed);
	XMLDUMPT(ResponseType);
	XMLDUMPT(UID);
	XMLDUMPT(RecurrenceId);
	XMLDUMPT(DateTimeStamp);
	XMLDUMPT(IsOrganizer);
}

tChangeHighlights::tChangeHighlights(const tinyxml2::XMLElement *xml) :
	XMLINIT(HasLocationChanged),
	XMLINIT(Location),
	XMLINIT(HasStartTimeChanged),
	XMLINIT(Start),
	XMLINIT(HasEndTimeChanged),
	XMLINIT(End)
{}

void tChangeHighlights::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(HasLocationChanged);
	XMLDUMPT(Location);
	XMLDUMPT(HasStartTimeChanged);
	XMLDUMPT(Start);
	XMLDUMPT(HasEndTimeChanged);
	XMLDUMPT(End);
}

tMeetingRequestMessage::tMeetingRequestMessage(const tinyxml2::XMLElement *xml) :
	tMeetingMessage(xml),
	sCalendarMeetingRequestCommon(xml),
	XMLINIT(MeetingRequestType),
	XMLINIT(ChangeHighlights)
{}

void tMeetingRequestMessage::serialize(tinyxml2::XMLElement *xml) const
{
	/*
	 * Types.xsd MeetingRequestMessageType order. IsResponseRequested
	 * belongs to MessageType here.
	 */
	tMeetingMessage::serialize(xml);
	XMLDUMPT(MeetingRequestType);
	XMLDUMPT(IntendedFreeBusyStatus);
	XMLDUMPT(Start);
	XMLDUMPT(End);
	XMLDUMPT(OriginalStart);
	XMLDUMPT(IsAllDayEvent);
	XMLDUMPT(LegacyFreeBusyStatus);
	XMLDUMPT(Location);
	XMLDUMPT(When);
	XMLDUMPT(IsMeeting);
	XMLDUMPT(IsCancelled);
	XMLDUMPT(IsRecurring);
	XMLDUMPT(MeetingRequestWasSent);
	XMLDUMPT(CalendarItemType);
	XMLDUMPT(MyResponseType);
	XMLDUMPT(Organizer);
	XMLDUMPT(RequiredAttendees);
	XMLDUMPT(OptionalAttendees);
	XMLDUMPT(Resources);
	XMLDUMPT(ConflictingMeetingCount);
	XMLDUMPT(AdjacentMeetingCount);
	XMLDUMPT(ConflictingMeetings);
	XMLDUMPT(AdjacentMeetings);
	XMLDUMPT(Duration);
	XMLDUMPT(TimeZone);
	XMLDUMPT(AppointmentReplyTime);
	XMLDUMPT(AppointmentSequenceNumber);
	XMLDUMPT(AppointmentState);
	XMLDUMPT(Recurrence);
	XMLDUMPT(FirstOccurrence);
	XMLDUMPT(LastOccurrence);
	XMLDUMPT(ModifiedOccurrences);
	XMLDUMPT(DeletedOccurrences);
	XMLDUMPT(StartTimeZone);
	XMLDUMPT(EndTimeZone);
	XMLDUMPT(ConferenceType);
	XMLDUMPT(AllowNewTimeProposal);
	XMLDUMPT(IsOnlineMeeting);
	XMLDUMPT(MeetingWorkspaceUrl);
	XMLDUMPT(NetShowUrl);
	XMLDUMPT(ChangeHighlights);
	XMLDUMPT(StartTimeZoneId);
	XMLDUMPT(EndTimeZoneId);
	XMLDUMPT(DoNotForwardMeeting);
}

tAcceptItem::tAcceptItem(const tinyxml2::XMLElement *xml) :
	tMessage(xml),
	XMLINIT(ProposedStart),
	XMLINIT(ProposedEnd),
	XMLINIT(ReferenceItemId)
{
	if (!ItemClass)
		ItemClass.emplace("IPM.Schedule.Meeting.Resp.Pos");
}

void tAcceptItem::serialize(tinyxml2::XMLElement *xml) const
{
	tMessage::serialize(xml);
	XMLDUMPT(ReferenceItemId);
	XMLDUMPT(ProposedStart);
	XMLDUMPT(ProposedEnd);
}

tTentativelyAcceptItem::tTentativelyAcceptItem(const tinyxml2::XMLElement *xml) :
	tMessage(xml),
	XMLINIT(ProposedStart),
	XMLINIT(ProposedEnd),
	XMLINIT(ReferenceItemId)
{
	if (!ItemClass)
		ItemClass.emplace("IPM.Schedule.Meeting.Resp.Tent");
}

void tTentativelyAcceptItem::serialize(tinyxml2::XMLElement *xml) const
{
	tMessage::serialize(xml);
	XMLDUMPT(ReferenceItemId);
	XMLDUMPT(ProposedStart);
	XMLDUMPT(ProposedEnd);
}

tDeclineItem::tDeclineItem(const tinyxml2::XMLElement *xml) :
	tMessage(xml),
	XMLINIT(ProposedStart),
	XMLINIT(ProposedEnd),
	XMLINIT(ReferenceItemId)
{
	if (!ItemClass)
		ItemClass.emplace("IPM.Schedule.Meeting.Resp.Neg");
}

void tDeclineItem::serialize(tinyxml2::XMLElement *xml) const
{
	tMessage::serialize(xml);
	XMLDUMPT(ReferenceItemId);
	XMLDUMPT(ProposedStart);
	XMLDUMPT(ProposedEnd);
}

tSuppressReadReceipt::tSuppressReadReceipt(const tinyxml2::XMLElement *xml) :
	tMessage(xml),
	XMLINIT(ReferenceItemId)
{}

void tSuppressReadReceipt::serialize(tinyxml2::XMLElement *xml) const
{
	tMessage::serialize(xml);
	XMLDUMPT(ReferenceItemId);
}

tCancelCalendarItem::tCancelCalendarItem(const tinyxml2::XMLElement *xml) :
	tMessage(xml),
	XMLINIT(ReferenceItemId)
{
	if (!ItemClass)
		ItemClass.emplace("IPM.Schedule.Meeting.Canceled");
}

void tCancelCalendarItem::serialize(tinyxml2::XMLElement *xml) const
{
	tMessage::serialize(xml);
	XMLDUMPT(ReferenceItemId);
}

tRemoveItem::tRemoveItem(const tinyxml2::XMLElement *xml) :
	tMessage(xml),
	XMLINIT(ReferenceItemId)
{}

void tRemoveItem::serialize(tinyxml2::XMLElement *xml) const
{
	tMessage::serialize(xml);
	XMLDUMPT(ReferenceItemId);
}

/* The flat SmartResponseType or a nested <t:Message> */
static tMessage smart_message(const tinyxml2::XMLElement *xml)
{
	auto msg = xml->FirstChildElement("Message");
	return tMessage(msg != nullptr ? msg : xml);
}

tReplyToItem::tReplyToItem(const tinyxml2::XMLElement *xml) :
	XMLINIT(ReferenceItemId),
	Message(smart_message(xml)),
	XMLINIT(NewBodyContent),
	Nested(xml->FirstChildElement("Message") != nullptr)
{}

void tReplyToItem::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(ReferenceItemId);
	XMLDUMPT(Message);
	XMLDUMPT(NewBodyContent);
}

tReplyAllToItem::tReplyAllToItem(const tinyxml2::XMLElement *xml) :
	XMLINIT(ReferenceItemId),
	Message(smart_message(xml)),
	XMLINIT(NewBodyContent),
	XMLINIT(IsSpecificMessageReply),
	Nested(xml->FirstChildElement("Message") != nullptr)
{}

void tReplyAllToItem::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(ReferenceItemId);
	XMLDUMPT(Message);
	XMLDUMPT(NewBodyContent);
	XMLDUMPT(IsSpecificMessageReply);
}

tForwardItem::tForwardItem(const tinyxml2::XMLElement *xml) :
	XMLINIT(ReferenceItemId),
	Message(smart_message(xml)),
	XMLINIT(NewBodyContent),
	Nested(xml->FirstChildElement("Message") != nullptr)
{}

void tForwardItem::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(ReferenceItemId);
	XMLDUMPT(Message);
	XMLDUMPT(NewBodyContent);
}

void tModifiedEvent::serialize(tinyxml2::XMLElement *xml) const
{
	tBaseObjectChangedEvent::serialize(xml);
	XMLDUMPT(UnreadCount);
}

void tMovedCopiedEvent::serialize(tinyxml2::XMLElement *xml) const
{
	tBaseObjectChangedEvent::serialize(xml);
	XMLDUMPT(oldObjectId);
	XMLDUMPT(OldParentFolderId);
}

tPath::tPath(const XMLElement *xml) :
	Base(fromXMLNodeDispatch<Base>(xml))
{}

tPermission::tPermission(const tinyxml2::XMLElement *xml) :
	tBasePermission(xml),
	XMLINIT(ReadItems),
	XMLINIT(PermissionLevel)
{}

void tPermission::serialize(tinyxml2::XMLElement *xml) const
{
	tBasePermission::serialize(xml);
	XMLDUMPT(ReadItems);
	XMLDUMPT(PermissionLevel);
}

tPermissionSet::tPermissionSet(const tinyxml2::XMLElement *xml) :
	XMLINIT(Permissions)
{}

void tPermissionSet::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Permissions);
}

tReplyBody::tReplyBody(const XMLElement *xml):
	XMLINIT(Message), XMLINITA(lang)
{}

void tReplyBody::serialize(XMLElement *xml) const
{
	XMLDUMPT(Message);
	XMLDUMPA(lang);
}

tRestriction::tRestriction(const tinyxml2::XMLElement *xml) :
	source(xml->FirstChildElement())
{}

proptag_t tRestriction::getTag(const tinyxml2::XMLElement *parent, const sGetNameId &getId)
{
	tPath path(fromXMLNodeVariantFind<tPath::Base>(parent));
	return path.tag(getId);
}

tSerializableTimeZoneTime::tSerializableTimeZoneTime(const tinyxml2::XMLElement *xml) :
	XMLINIT(Bias),
	XMLINIT(Time),
	XMLINIT(DayOrder),
	XMLINIT(Month),
	XMLINIT(DayOfWeek),
	XMLINIT(Year)
{}

tSerializableTimeZone::tSerializableTimeZone(const tinyxml2::XMLElement *xml) :
	XMLINIT(Bias), XMLINIT(StandardTime), XMLINIT(DaylightTime)
{}

static inline bool strcmp_lt(const char *a, const char *b)
{
	return strcmp(a, b) < 0;
}

tSetFolderField::tSetFolderField(const tinyxml2::XMLElement *xml) :
	tChangeDescription(xml)
{
	for (const tinyxml2::XMLElement *child = xml->FirstChildElement();
	     child != nullptr; child = child->NextSiblingElement())
		if (std::binary_search(folderTypes.cbegin(), folderTypes.cend(),
		    child->Name(), strcmp_lt)) {
			folder = child;
			break;
		}
	if (!folder)
		throw InputError(E3177);
}

tSetItemField::tSetItemField(const tinyxml2::XMLElement *xml) :
	tChangeDescription(xml)
{
	for (const tinyxml2::XMLElement *child = xml->FirstChildElement();
	     child != nullptr; child = child->NextSiblingElement())
		if (std::binary_search(itemTypes.cbegin(), itemTypes.cend(),
		    child->Name(), strcmp_lt)) {
			item = child;
			break;
		}
	if (!item)
		throw InputError(E3097);
}

tSingleRecipient::tSingleRecipient(const tinyxml2::XMLElement *xml) :
	XMLINIT(Mailbox)
{}

void tSingleRecipient::serialize(XMLElement *xml) const
{
	XMLDUMPT(Mailbox);
}

tAttendee::tAttendee(const tinyxml2::XMLElement *xml) :
	XMLINIT(Mailbox),
	XMLINIT(ResponseType),
	XMLINIT(LastResponseTime),
	XMLINIT(ProposedStart),
	XMLINIT(ProposedEnd)
{}

void tAttendee::serialize(XMLElement *xml) const
{
	XMLDUMPT(Mailbox);
	XMLDUMPT(ResponseType);
	XMLDUMPT(LastResponseTime);
	XMLDUMPT(ProposedStart);
	XMLDUMPT(ProposedEnd);
}

void tSmtpDomain::serialize(XMLElement *xml) const
{
	XMLDUMPT(Name);
	XMLDUMPT(IncludeSubdomains);
}

tSubscriptionId::tSubscriptionId(const tinyxml2::XMLElement *xml)
{
	const char* data = xml->GetText();
	if (data == nullptr)
		throw DeserializationError(E3201);
	std::string_view dv(data);
	if (dv.size() != 12)
		throw DeserializationError(E3201);
	auto blob = base64_decode(std::move(dv));
	if (blob.size() != 8)
		throw DeserializationError(E3201);
	tsub_rawkey = le32p_to_cpu(&blob[0]);
	timeout = std::chrono::minutes(le32p_to_cpu(&blob[4]));
}

void tSubscriptionId::serialize(tinyxml2::XMLElement *xml) const
{
	uint32_t min = std::chrono::duration_cast<std::chrono::minutes>(timeout).count();
	uint32_t a[2] = {cpu_to_le32(tsub_rawkey), cpu_to_le32(min)};
	xml->SetText(base64_encode({reinterpret_cast<const char *>(a), sizeof(a)}).c_str());
}

tSuggestionsViewOptions::tSuggestionsViewOptions(const tinyxml2::XMLElement *xml) :
	XMLINIT(GoodThreshold),
	XMLINIT(MaximumResultsByDay),
	XMLINIT(MaximumNonWorkHourResultsByDay),
	XMLINIT(MeetingDurationInMinutes),
	XMLINIT(MinimumSuggestionQuality),
	XMLINIT(DetailedSuggestionsWindow),
	XMLINIT(CurrentMeetingTime),
	XMLINIT(GlobalObjectId)
{}

void tSyncFolderHierarchyCU::serialize(XMLElement *xml) const
{
	XMLDUMPT(folder);
}

void tSyncFolderHierarchyDelete::serialize(XMLElement *xml) const
{
	XMLDUMPT(FolderId);
}

void tSyncFolderItemsCU::serialize(XMLElement *xml) const
{
	XMLDUMPT(item);
}

void tSyncFolderItemsDelete::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(ItemId);
}

void tSyncFolderItemsReadFlag::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(ItemId);
	XMLDUMPT(IsRead);
}

tTargetFolderIdType::tTargetFolderIdType(const XMLElement *xml) :
	VXMLINIT(FolderId)
{}

void tTargetFolderIdType::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(FolderId);
}

tUserConfigurationName::tUserConfigurationName(const tinyxml2::XMLElement *xml) :
	tTargetFolderIdType(xml),
	XMLINITA(Name)
{}

void tUserConfigurationName::serialize(XMLElement *xml) const
{
	tTargetFolderIdType::serialize(xml);
	XMLDUMPA(Name);
}

void tUserConfigurationDictionaryObject::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(Type);
	XMLDUMPT(Value);
}

void tUserConfigurationDictionaryEntry::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(DictionaryKey);
	XMLDUMPT(DictionaryValue);
}

void tUserConfigurationDictionary::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(DictionaryEntry);
}

tUserConfiguration::tUserConfiguration(const tinyxml2::XMLElement *xml) :
    XMLINIT(UserConfigurationName),
    XMLINIT(ItemId),
    XMLINIT(XmlData),
    XMLINIT(BinaryData)
{}

void tUserConfiguration::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(UserConfigurationName);
	XMLDUMPT(ItemId);
	XMLDUMPT(Dictionary);
	XMLDUMPT(XmlData);
	XMLDUMPT(BinaryData);
}

tUserId::tUserId(const tinyxml2::XMLElement *xml) :
	XMLINIT(PrimarySmtpAddress),
	XMLINIT(DisplayName),
	XMLINIT(DistinguishedUser)
{}

void tUserId::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPT(PrimarySmtpAddress);
	XMLDUMPT(DisplayName);
	XMLDUMPT(DistinguishedUser);
}

tUserOofSettings::tUserOofSettings(const XMLElement *xml) :
	XMLINIT(OofState),
	XMLINIT(ExternalAudience),
	XMLINIT(Duration),
	XMLINIT(InternalReply),
	XMLINIT(ExternalReply)
{}

void tUserOofSettings::serialize(XMLElement *xml) const
{
	XMLDUMPT(OofState);
	XMLDUMPT(ExternalAudience);
	XMLDUMPT(Duration);
	XMLDUMPT(InternalReply);
	XMLDUMPT(ExternalReply);
}

///////////////////////////////////////////////////////////////////////////////////////////////////

mBaseMoveCopyFolder::mBaseMoveCopyFolder(const tinyxml2::XMLElement *xml, bool c) :
	XMLINIT(ToFolderId),
	XMLINIT(FolderIds),
	copy(c)
{}

mBaseMoveCopyItem::mBaseMoveCopyItem(const tinyxml2::XMLElement *xml, bool c) :
	XMLINIT(ToFolderId),
	XMLINIT(ItemIds),
	XMLINIT(ReturnNewItemIds),
	copy(c)
{}

mConvertIdRequest::mConvertIdRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(SourceIds),
	XMLINITA(DestinationFormat)
{}

void mConvertIdResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mConvertIdResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	tinyxml2::XMLElement *altid = XMLDUMPM(AlternateId);
	if (altid != nullptr)
		altid->SetAttribute("xsi:type", "t:AlternateIdType");
}

mMarkAsJunkRequest::mMarkAsJunkRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(ItemIds),
	XMLINITA(IsJunk),
	XMLINITA(MoveItem)
{}

void mMarkAsJunkResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mMarkAsJunkResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(MovedItemId);
}

mCopyFolderRequest::mCopyFolderRequest(const tinyxml2::XMLElement *xml) :
	mBaseMoveCopyFolder(xml, true)
{}

void mCopyFolderResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mCopyItemRequest::mCopyItemRequest(const tinyxml2::XMLElement *xml) :
	mBaseMoveCopyItem(xml, true)
{}

void mCopyItemResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mCreateFolderRequest::mCreateFolderRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(ParentFolderId),
	XMLINIT(Folders)
{}

void mCreateFolderResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mCreateItemRequest::mCreateItemRequest(const tinyxml2::XMLElement *xml) :
	XMLINITA(MessageDisposition),
	XMLINITA(SendMeetingInvitations),
	XMLINIT(SavedItemFolderId),
	XMLINIT(Items)
{}

void mCreateItemResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mDeleteFolderRequest::mDeleteFolderRequest(const tinyxml2::XMLElement *xml) :
	XMLINITA(DeleteType),
	XMLINIT(FolderIds)
{}

void mDeleteFolderResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mDeleteItemRequest::mDeleteItemRequest(const tinyxml2::XMLElement *xml) :
	XMLINITA(DeleteType),
	XMLINITA(SendMeetingCancellations),
	XMLINIT(ItemIds)
{}

void mDeleteItemResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mEmptyFolderRequest::mEmptyFolderRequest(const tinyxml2::XMLElement *xml) :
	XMLINITA(DeleteType),
	XMLINITA(DeleteSubFolders),
	XMLINIT(FolderIds)
{}

void mEmptyFolderResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mFindFolderRequest::mFindFolderRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(FolderShape),
	XMLINIT(FractionalPageFolderView),
	XMLINIT(IndexedPageFolderView),
	XMLINIT(Restriction),
	XMLINIT(ParentFolderIds),
	XMLINITA(Traversal)
{}

void mFindFolderResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(RootFolder);
}

void mFindFolderResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mFolderInfoResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(Folders);
}

mFindItemRequest::mFindItemRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(ItemShape),
	XMLINIT(IndexedPageItemView),
	XMLINIT(FractionalPageItemView),
	XMLINIT(CalendarView),
	XMLINIT(ContactsView),
	XMLINIT(Restriction),
	XMLINIT(SortOrder),
	XMLINIT(ParentFolderIds),
	XMLINIT(QueryString),
	XMLINITA(Traversal)
{}

void mFindItemResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(RootFolder);
}

void mFindItemResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mGetAppManifestsResponse::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	xml->InsertNewChildElement("m:Manifests");
}

void mGetAppMarketplaceUrlResponse::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(AppMarketplaceUrl);
}

void mGetUnifiedGroupsSettingsResponse::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(GroupsEnabled);
	XMLDUMPM(GroupCreationEnabled);
	XMLDUMPM(IsUnifiedGroupsAddressListPresent);
	XMLDUMPM(HiddenMembershipGroupsCreationEnabled);
}

mCreateAttachmentRequest::mCreateAttachmentRequest(const XMLElement *xml) :
	XMLINIT(ParentItemId)
{
	const XMLElement *attachments = xml->FirstChildElement("Attachments");
	if (attachments != nullptr)
		for (const XMLElement *fa = attachments->FirstChildElement("FileAttachment");
		    fa != nullptr; fa = fa->NextSiblingElement("FileAttachment"))
		        Attachments.emplace_back(fa);
}

void mCreateAttachmentResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(Attachments);
}

void mCreateAttachmentResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mGetAttachmentRequest::mGetAttachmentRequest(const XMLElement *xml) :
	XMLINIT(AttachmentIds)
{}

void mGetAttachmentResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(Attachments);
}

mDeleteAttachmentRequest::mDeleteAttachmentRequest(const XMLElement *xml) :
	XMLINIT(AttachmentIds)
{}

void mDeleteAttachmentResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(RootItemId);
}

void mDeleteAttachmentResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mGetEventsRequest::mGetEventsRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(SubscriptionId)
{}

void mGetEventsResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mGetEventsResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(Notification);
}

void mGetAttachmentResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mGetFolderRequest::mGetFolderRequest(const XMLElement *xml) :
	XMLINIT(FolderShape), XMLINIT(FolderIds)
{}

void mGetFolderResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(Folders);
}

void mGetFolderResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mFreeBusyResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessage);
	XMLDUMPM(FreeBusyView);
}

mGetMailTipsRequest::mGetMailTipsRequest(const XMLElement *xml) :
	XMLINIT(SendingAs),
	XMLINIT(Recipients)
{}

void mMailTipsResponseMessageType::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(MailTips);
}

void mGetMailTipsResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(ResponseMessages);
}

mGetRoomListsRequest::mGetRoomListsRequest(const XMLElement *)
{}

void mGetRoomListsResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(RoomLists);
}

mGetRoomsRequest::mGetRoomsRequest(const XMLElement *xml) :
	XMLINIT(RoomList)
{}

void mGetRoomsResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(Rooms);
}

mGetServerTimeZonesRequest::mGetServerTimeZonesRequest(const XMLElement *xml) :
	XMLINIT(Ids),
	XMLINITA(ReturnFullTimeZoneData)
{}

void mGetServerTimeZonesResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(TimeZoneDefinitions);
}

void mGetServerTimeZonesResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mGetServiceConfigurationRequest::mGetServiceConfigurationRequest(const XMLElement *xml) :
	XMLINIT(ActingAs), XMLINIT(RequestedConfiguration)
{}

void mGetServiceConfigurationResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(ResponseMessages);
}

void mGetServiceConfigurationResponseMessageType::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(MailTipsConfiguration);
}

mGetStreamingEventsRequest::mGetStreamingEventsRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(SubscriptionIds),
	XMLINIT(ConnectionTimeout)
{}

void mGetStreamingEventsResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mGetStreamingEventsResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(Notifications);
	XMLDUMPM(ErrorSubscriptionIds);
	XMLDUMPM(ConnectionStatus);
}

mGetUserAvailabilityRequest::mGetUserAvailabilityRequest(const XMLElement *xml) :
	XMLINIT(TimeZone),
	XMLINIT(MailboxDataArray),
	XMLINIT(FreeBusyViewOptions),
	XMLINIT(SuggestionsViewOptions)
{}

void mGetUserAvailabilityResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(FreeBusyResponseArray);
}

mGetUserOofSettingsRequest::mGetUserOofSettingsRequest(const XMLElement *xml) :
	XMLINIT(Mailbox)
{}

mCreateUserConfigurationRequest::mCreateUserConfigurationRequest(const XMLElement *xml) :
    XMLINIT(UserConfiguration)
{}

void mCreateUserConfigurationResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mGetUserConfigurationRequest::mGetUserConfigurationRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(UserConfigurationName),
	XMLINIT(UserConfigurationProperties)
{}

void mGetUserConfigurationResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(UserConfiguration);
}

void mGetUserConfigurationResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mUpdateUserConfigurationRequest::mUpdateUserConfigurationRequest(const XMLElement *xml) :
    XMLINIT(UserConfiguration)
{}

void mUpdateUserConfigurationResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mDeleteUserConfigurationRequest::mDeleteUserConfigurationRequest(const XMLElement *xml) :
	XMLINIT(UserConfigurationName)
{}

void mDeleteUserConfigurationResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

tDelegatePermissions::tDelegatePermissions(const XMLElement *xml) :
	XMLINIT(CalendarFolderPermissionLevel),
	XMLINIT(TasksFolderPermissionLevel),
	XMLINIT(InboxFolderPermissionLevel),
	XMLINIT(ContactsFolderPermissionLevel),
	XMLINIT(NotesFolderPermissionLevel),
	XMLINIT(JournalFolderPermissionLevel)
{}

void tDelegatePermissions::serialize(XMLElement *xml) const
{
	XMLDUMPT(CalendarFolderPermissionLevel);
	XMLDUMPT(TasksFolderPermissionLevel);
	XMLDUMPT(InboxFolderPermissionLevel);
	XMLDUMPT(ContactsFolderPermissionLevel);
	XMLDUMPT(NotesFolderPermissionLevel);
	XMLDUMPT(JournalFolderPermissionLevel);
}

tDelegateUser::tDelegateUser(const XMLElement *xml) :
	XMLINIT(UserId),
	XMLINIT(DelegatePermissions),
	XMLINIT(ViewPrivateItems)
{}

void tDelegateUser::serialize(XMLElement *xml) const
{
	XMLDUMPT(UserId);
	XMLDUMPT(DelegatePermissions);
	XMLDUMPT(ViewPrivateItems);
}

mGetDelegateRequest::mGetDelegateRequest(const XMLElement *xml) :
	XMLINIT(Mailbox),
	XMLINIT(UserIds),
	XMLINITA(IncludePermissions)
{}

void mDelegateUserResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(DelegateUser);
}

void mGetDelegateResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(ResponseMessages);
}

mAddDelegateRequest::mAddDelegateRequest(const XMLElement *xml) :
	XMLINIT(Mailbox),
	XMLINIT(DelegateUsers)
{}

mRemoveDelegateRequest::mRemoveDelegateRequest(const XMLElement *xml) :
	XMLINIT(Mailbox),
	XMLINIT(UserIds)
{}

mUpdateDelegateRequest::mUpdateDelegateRequest(const XMLElement *xml) :
	XMLINIT(Mailbox),
	XMLINIT(DelegateUsers)
{}

void mGetUserOofSettingsResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessage);
	XMLDUMPT(OofSettings);
	XMLDUMPM(AllowExternalOof);
}

mGetUserPhotoRequest::mGetUserPhotoRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(Email)
{}

void mGetUserPhotoResponse::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(HasChanged);
	XMLDUMPM(PictureData);
}

void mItemInfoResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(Items);
}

mMoveFolderRequest::mMoveFolderRequest(const tinyxml2::XMLElement *xml) :
	mBaseMoveCopyFolder(xml, false)
{}

void mMoveFolderResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mMoveItemRequest::mMoveItemRequest(const tinyxml2::XMLElement *xml) :
	mBaseMoveCopyItem(xml, false)
{}

void mMoveItemResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mResponseMessageType::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPA(ResponseClass);
	XMLDUMPM(MessageText);
	XMLDUMPM(ResponseCode);
	XMLDUMPM(DescriptiveLinkKey);
}

mSendItemRequest::mSendItemRequest(const tinyxml2::XMLElement *xml) :
	XMLINITA(SaveItemToFolder),
	XMLINIT(ItemIds),
	XMLINIT(SavedItemFolderId)
{}

void mSendItemResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mSetUserOofSettingsRequest::mSetUserOofSettingsRequest(const XMLElement *xml) :
	XMLINIT(Mailbox), XMLINIT(UserOofSettings)
{}

void mSetUserOofSettingsResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessage);
}

mSyncFolderHierarchyRequest::mSyncFolderHierarchyRequest(const XMLElement *xml) :
	XMLINIT(FolderShape),
	XMLINIT(SyncFolderId),
	XMLINIT(SyncState)
{}

void mSyncFolderHierarchyResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(SyncState);
	XMLDUMPM(IncludesLastFolderInRange);
	XMLDUMPM(Changes);
}

void mSyncFolderHierarchyResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mSyncFolderItemsRequest::mSyncFolderItemsRequest(const XMLElement *xml) :
	XMLINIT(ItemShape),
	XMLINIT(SyncFolderId),
	XMLINIT(SyncState),
	XMLINIT(MaxChangesReturned),
	XMLINIT(SyncScope)
{}

void mSyncFolderItemsResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(SyncState);
	XMLDUMPM(IncludesLastItemInRange);
	XMLDUMPM(Changes);
}

void mSyncFolderItemsResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mGetInboxRulesRequest::mGetInboxRulesRequest(const XMLElement *xml) :
	XMLINIT(MailboxSmtpAddress)
{}

void mGetInboxRulesResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(OutlookRuleBlobExists);
	if (InboxRules.empty())
		return;
	auto list = xml->InsertNewChildElement("m:InboxRules");
	for (const auto &rule : InboxRules)
		EWS::Rules::write_rule(list, rule);
}

mUpdateInboxRulesRequest::mUpdateInboxRulesRequest(const XMLElement *xml) :
	XMLINIT(MailboxSmtpAddress), XMLINIT(RemoveOutlookRuleBlob)
{
	auto ops = xml->FirstChildElement("Operations");
	if (ops == nullptr)
		throw DeserializationError(E3046("Operations", xml->Name()));
	try {
		Operations = EWS::Rules::parse_operations(ops);
	} catch (const Rules::ParseError &e) {
		throw DeserializationError(E3605(e.what()));
	}
}

void mUpdateInboxRulesResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	EWS::Rules::write_errors(xml, RuleOperationErrors);
}

mGetItemRequest::mGetItemRequest(const XMLElement *xml) :
	XMLINIT(ItemShape),
	XMLINIT(ItemIds)
{}

void mGetItemResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mGetItemResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(Items);
}

mAddEntityFeedbackRequest::mAddEntityFeedbackRequest(const XMLElement *xml)
{
	auto list = xml->FirstChildElement("EntityFeedbackEntries");
	if (list == nullptr)
		return;
	for (auto e = list->FirstChildElement("EntityFeedbackEntry"); e != nullptr;
	     e = e->NextSiblingElement("EntityFeedbackEntry"))
		++entries;
}

void mAddEntityFeedbackResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(ErrorCount);
	XMLDUMPM(ErrorDetails);
}

sSearchScope::sSearchScope(const XMLElement *xml)
{
	if (xml == nullptr)
		return;
	any = xml->FirstChildElement() != nullptr;
	for (auto e = xml->FirstChildElement("PrimaryMailboxSearchScope"); e != nullptr;
	     e = e->NextSiblingElement("PrimaryMailboxSearchScope")) {
		auto &scope = PrimaryMailboxSearchScope.emplace_back();
		auto folder = e->FirstChildElement("FolderScope");
		if (folder == nullptr)
			continue;
		if (auto id = folder->FirstChildElement("FolderId")) {
			auto attr = id->Attribute("Id");
			scope.FolderId.emplace(znul(attr));
		} else if (auto wk = folder->FirstChildElement("WellKnownFolder")) {
			auto name = wk->GetText();
			scope.WellKnownFolder.emplace(std::string_view(znul(name)));
		}
	}
}

mStartSearchSessionRequest::mStartSearchSessionRequest(const XMLElement *xml) :
	XMLINIT(SearchSessionId), XMLINIT(WarmupOptions),
	SearchScope(xml->FirstChildElement("SearchScope")), XMLINIT(IdFormat)
{}

mGetSearchSuggestionsRequest::mGetSearchSuggestionsRequest(const XMLElement *xml) :
	XMLINIT(SearchSessionId), XMLINIT(SuggestionTypes),
	XMLINIT(MaxSuggestionsCountPerSuggestionType)
{}

void tSearchSuggestions::serialize(XMLElement *xml) const
{
	XMLDUMPT(TDSuggestionsBatchId);
	XMLDUMPT(TDSuggestionsInstanceId);
	xml->InsertNewChildElement("t:Suggestions");
}

void mGetSearchSuggestionsResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(SearchSuggestions);
}

mExecuteSearchRequest::mExecuteSearchRequest(const XMLElement *xml) :
	XMLINIT(SearchSessionId),
	SearchScope(xml->FirstChildElement("SearchScope")), XMLINIT(Query),
	XMLINIT(ResultRowCount), XMLINIT(ResultRowOffset),
	XMLINIT(MaxPreviewLength), XMLINIT(IdFormat), XMLINIT(ItemTypes),
	XMLINIT(SearchRestrictions), XMLINIT(IncludeDeleted),
	XMLINIT(SortOrder), XMLINIT(ReturnAdditionalIds)
{}

/**
 * Return the name of an item type as ExecuteSearch reports it
 *
 * EXC names most types like the schema does, but not for messages.
 */
static const char *searchTypeName(const sItem &item)
{
	return std::visit([](const auto &i) STATIC_IN_CXX23 -> const char * {
		using T = std::decay_t<decltype(i)>;
		if constexpr (std::is_same_v<T, tMessage>)
			return "Message";
		else if constexpr (std::is_same_v<T, tMeetingMessage>)
			return "MeetingMessageType";
		else if constexpr (std::is_same_v<T, tMeetingRequestMessage>)
			return "MeetingRequestMessageType";
		else if constexpr (std::is_same_v<T, tMeetingResponseMessage>)
			return "MeetingResponseMessageType";
		else if constexpr (std::is_same_v<T, tMeetingCancellationMessage>)
			return "MeetingCancellationMessageType";
		else if constexpr (std::is_same_v<T, tCalendarItem>)
			return "CalendarItemType";
		else if constexpr (std::is_same_v<T, tContact>)
			return "ContactItemType";
		else if constexpr (std::is_same_v<T, tTask>)
			return "TaskType";
		else
			return "ItemType";
	}, item);
}

static std::string hexId(const std::string &bin)
{
	auto hex = bin2hex(bin);
	HX_strupper(hex.data());
	return hex;
}

/* Rewrite the ids of a search result item after it was serialized */
static void searchResultIds(XMLElement *e, const tItem &item, bool hexIds,
    bool additionalIds)
{
	auto iid = e->FirstChildElement("t:ItemId");
	auto pid = e->FirstChildElement("t:ParentFolderId");
	auto cid = e->FirstChildElement("t:ConversationId");
	if (hexIds) {
		if (iid != nullptr && item.ItemId) {
			iid->SetAttribute("Id", hexId(item.ItemId->Id).c_str());
			iid->DeleteAttribute("ChangeKey");
		}
		if (pid != nullptr && item.ParentFolderId) {
			pid->SetAttribute("Id", hexId(item.ParentFolderId->Id).c_str());
			pid->DeleteAttribute("ChangeKey");
		}
		if (cid != nullptr && item.ConversationId)
			cid->SetAttribute("Id", hexId(item.ConversationId->Id).c_str());
		return;
	}
	if (!additionalIds)
		return;
	if (iid != nullptr && item.ItemId) {
		iid->SetAttribute("xsi:type", "SearchResultItemIdType");
		toXMLNode(iid, "t:EntryId", sBase64Binary(std::string(item.ItemId->Id)));
	}
	if (cid != nullptr && item.ConversationId) {
		cid->SetAttribute("xsi:type", "SearchResultConversationIdType");
		toXMLNode(cid, "t:OutlookConversationId",
			sBase64Binary("\x04" + item.ConversationId->Id));
	}
}

void tSearchResults::serialize(XMLElement *xml) const
{
	if (!Items.empty()) {
		auto list = xml->InsertNewChildElement("t:Items");
		for (const sItem &item : Items) {
			auto e = list->InsertNewChildElement("t:Item");
			e->SetAttribute("xsi:type", searchTypeName(item));
			const auto &base = std::visit([e](const auto &i) -> const tItem & {
				i.serialize(e);
				return i;
			}, item);
			searchResultIds(e, base, hexIds, additionalIds);
		}
	}
	XMLDUMPT(MoreResultsAvailable);
	XMLDUMPT(RefinerTelemetryBatchId);
	XMLDUMPT(SearchResultsCount);
	XMLDUMPT(TotalResultsCount);
	if (!SearchTerms.empty()) {
		auto terms = xml->InsertNewChildElement("t:SearchTerms");
		for (const auto &term : SearchTerms)
			terms->InsertNewChildElement("t:SearchTerm")->SetText(term.c_str());
	}
	if (!QueryId.empty())
		xml->InsertNewChildElement("t:QueryId")->SetAttribute("Id", QueryId.c_str());
}

void mExecuteSearchResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(SearchResults);
}

mEndSearchSessionRequest::mEndSearchSessionRequest(const XMLElement *xml) :
	XMLINIT(SearchSessionId)
{}

mFindPeopleRequest::mFindPeopleRequest(const XMLElement *xml) :
	XMLINIT(QueryString)
{}

void mFindPeopleResponse::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(People);
	XMLDUMPM(TotalNumberOfPeopleInView);
	XMLDUMPM(FirstMatchingRowIndex);
	XMLDUMPM(FirstLoadedRowIndex);
}

mGetPersonaRequest::mGetPersonaRequest(const XMLElement *xml) :
	XMLINIT(EmailAddress)
{}

void mGetPersonaResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPT(Persona);
}

void tFindResponsePagingAttributes::serialize(XMLElement *xml) const
{
	XMLDUMPA(IndexedPagingOffset);
	XMLDUMPA(NumeratorOffset);
	XMLDUMPA(AbsoluteDenominator);
	XMLDUMPA(IncludesLastItemInRange);
	XMLDUMPA(TotalItemsInView);
}

void tResolution::serialize(XMLElement *xml) const
{
	XMLDUMPT(Mailbox);
	XMLDUMPT(Contact);
}

void tResolutionSet::serialize(XMLElement *xml) const
{
	tFindResponsePagingAttributes::serialize(xml);
	for (const auto &resol : Resolution)
		toXMLNode(xml, "t:Resolution", resol);
}

mResolveNamesRequest::mResolveNamesRequest(const XMLElement *xml) :
	XMLINIT(ParentFolderIds),
	XMLINIT(UnresolvedEntry),
	XMLINITA(ReturnFullContactData),
	XMLINITA(SearchScope),
	XMLINITA(ContactDataShape)
{}

void mResolveNamesResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(ResolutionSet);
}

void mResolveNamesResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mExpandDLRequest::mExpandDLRequest(const XMLElement *xml) :
	XMLINIT(Mailbox)
{}

void tDLExpansion::serialize(XMLElement *xml) const
{
	tFindResponsePagingAttributes::serialize(xml);
	for (const auto &mbx : Mailbox)
		toXMLNode(xml, "t:Mailbox", mbx);
}

void mExpandDLResponseMessage::serialize(XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(DLExpansion);
}

void mExpandDLResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mUpdateFolderRequest::mUpdateFolderRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(FolderChanges)
{}

void mUpdateFolderResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mSubscribeRequest::mSubscribeRequest(const tinyxml2::XMLElement *xml) :
	VXMLINIT(subscription)
{}

void mSubscribeResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mSubscribeResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mResponseMessageType::serialize(xml);
	XMLDUMPM(SubscriptionId);
	XMLDUMPM(Watermark);
}

mUnsubscribeRequest::mUnsubscribeRequest(const tinyxml2::XMLElement *xml) :
	XMLINIT(SubscriptionId)
{}

void mUnsubscribeResponse::serialize(tinyxml2::XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

mUpdateItemRequest::mUpdateItemRequest(const XMLElement *xml) :
	XMLINIT(ItemChanges),
	XMLINITA(ConflictResolution),
	XMLINITA(MessageDisposition),
	XMLINITA(SendMeetingInvitationsOrCancellations),
	XMLINITA(SuppressReadReceipts)
{}

void mUpdateItemResponse::serialize(XMLElement *xml) const
{
	XMLDUMPM(ResponseMessages);
}

void mUpdateItemResponseMessage::serialize(tinyxml2::XMLElement *xml) const
{
	mItemInfoResponseMessage::serialize(xml);
	XMLDUMPM(ConflictResults);
}
