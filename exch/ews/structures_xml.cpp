// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
/*
 * XML conversion of EWS structures
 *
 * Updates fields, restrictions and extended properties that are read from, or
 * written to, XML elements.
 */
#include <cstring>
#include <string>
#include <utility>
#include <variant>
#include <tinyxml2.h>
#include <libHX/string.h>
#include <gromox/ext_buffer.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/namedtags.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/util.hpp>
#include "ews.hpp"
#include "structures.hpp"
#include "requests.hpp"

using namespace gromox;
using namespace gromox::EWS;
using namespace gromox::EWS::Exceptions;
using namespace gromox::EWS::Structures;
using namespace std::string_literals;
using namespace tinyxml2;

/*
 * List of valid folder-related XML tags. Must be sorted so it can be used with
 * std::binary_search/std::lower_bound.
 */
decltype(tChangeDescription::folderTypes) tChangeDescription::folderTypes = {
	"CalendarFolder",
	"ContactsFolder",
	"Folder",
	"SearchFolder",
	"TasksFolder"
};

/* Lexicographically sorted list of valid item-related XML tags. */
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

/* List of field-to-conversion function mapping */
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
 * Create a property, copying the value.
 *
 * @tag:   Tag ID
 * @val:   Property value
 */
template<typename T>
TAGGED_PROPVAL tChangeDescription::mkProp(proptag_t tag, const T &val)
{
	return TAGGED_PROPVAL{tag, EWSContext::construct<T>(val)};
}

/**
 * Property conversion function for boolean fields
 *
 * @tag:    Tag ID
 * @v:      XML value node
 * @shape:  Shape to store property in
 */
void tChangeDescription::convBool(proptag_t tag, const XMLElement *v, sShape &shape)
{
	bool value;
	if (v->QueryBoolText(&value))
		throw EWSError::InvalidExtendedPropertyValue(E3100(v->GetText() ? v->GetText() : "(nil)"));
	shape.write(mkProp(tag, static_cast<uint8_t>(value ? TRUE : false)));
}

/**
 * Property conversion function for datetime fields
 *
 * @tag:    Tag ID
 * @v:      XML value node
 * @shape:  Shape to store property in
 */
void tChangeDescription::convDate(proptag_t tag, const XMLElement *v, sShape &shape)
{
	const char *text = v->GetText();
	if (!text)
		throw EWSError::InvalidExtendedPropertyValue(E3257);
	shape.write(mkProp(tag, sTimePoint(text).toNT()));
	if (strlen(text) == 19)
		shape.offsetProps.emplace_back(tag);
}

/**
 * Property coversion function for enumerations
 *
 * @tag:    Tag ID
 * @v:      XML value node
 * @shape:  Shape to store property in
 * @ET:     Enumeration type
 * @PT:     Numeric property type
 *
 * Converts string to corresponding index and stores it in a numeric property.
 */
template<typename ET, typename PT> void
tChangeDescription::convEnumIndex(proptag_t tag, const XMLElement *v, sShape &shape)
{
	shape.write(mkProp(tag, PT{ET{znul(v->GetText())}.index()}));
}

/**
 * Property coversion function for enumerations
 *
 * @name:   Property name
 * @v:      XML value node
 * @shape:  Shape to store property in
 * @ET:     Enumeration type
 * @PT:     Numeric property type
 *
 * Converts string to corresponding index and stores it in a numeric property.
 */
template<typename ET, typename PT>
void tChangeDescription::convEnumIndex(const PROPERTY_NAME &name,
    const XMLElement *v, sShape &shape)
{
	shape.write(mkProp(shape.tag(name), PT(ET(znul(v->GetText())).index())));
}

void tChangeDescription::convInt32(const PROPERTY_NAME &name,
    const XMLElement *v, sShape &shape)
{
	auto tag = shape.tag(name);
	if (tag)
		shape.write(mkProp(tag, static_cast<int32_t>(strtol(znul(v->GetText()), nullptr, 10))));
}

void tChangeDescription::convSensitivity(const XMLElement *v, sShape &shape)
{
	convEnumIndex<Enum::SensitivityChoicesType>(PR_SENSITIVITY, v, shape);
	auto tag = shape.tag(NtPrivate);
	if (tag)
		shape.write(mkProp(tag, static_cast<uint8_t>(
			Enum::SensitivityChoicesType{znul(v->GetText())}.index() >= 2 ? TRUE : false)));
}
