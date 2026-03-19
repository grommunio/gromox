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
#include <exception>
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
#include "../wsbase/exceptions.hpp"
#include "../wsbase/structures.hpp"
#include "requests.hpp"
#include "soaperror.hpp"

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

/**
 * Fill a part of an update from its XML element
 *
 * @part:  Part to fill
 * @xml:   XML element to parse
 *
 * A malformed element is no error here. It is kept in the part and
 * raised where the part is used. Filling a part again replaces it.
 */
template<typename T> static void
fillPart(sUpdatePart<T> &part, const XMLElement *xml)
{
	part.value.emplace();
	part.bad = nullptr;
	try {
		*part.value = T(xml);
	} catch (...) {
		part.bad = std::current_exception();
	}
}

/**
 * Fill a list part of an update from its XML element
 *
 * @part:  Part to fill
 * @xml:   XML element containing the entries
 * @name:  Element name of an entry
 *
 * Stops at the first malformed entry and keeps the entries in front of
 * it, see fillPart.
 */
template<typename T> static void fillList(sUpdatePart<std::vector<T>> &part,
    const XMLElement *xml, const char *name)
{
	part.value.emplace();
	part.bad = nullptr;
	try {
		for (auto entry = xml->FirstChildElement(name); entry != nullptr;
		     entry = entry->NextSiblingElement(name))
			part.value->emplace_back(entry);
	} catch (...) {
		part.bad = std::current_exception();
	}
}

/* List of field-to-conversion function mapping */
decltype(tChangeDescription::fields) tChangeDescription::fields = {{
	{"ActualWork", {[](auto &&...args) STATIC_IN_CXX23 { convInt32(NtTaskActualEffort, args...); }, "Task"}},
	{"AssistantName", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_ASSISTANT, args...); }}},
	{"BccRecipients", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { fillList(shape.upd().recipients[2], xml, "Mailbox"); }, "Message"}},
	{"BillingInformation", {[](auto &&...args) STATIC_IN_CXX23 { convText(NtBilling, args...); }, "Task"}},
	{"Birthday", {[](auto &&...args) STATIC_IN_CXX23 { convDate(PR_BIRTHDAY, args...); }}},
	{"Body", {tChangeDescription::convBody}},
	{"BusinessHomePage", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_BUSINESS_HOME_PAGE, args...); }}},
	{"Categories", {[](auto &&...args) STATIC_IN_CXX23 { convStrArray(NtCategories, args...); }}},
	{"CcRecipients", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { fillList(shape.upd().recipients[1], xml, "Mailbox"); }, "Message"}},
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
	{"OptionalAttendees", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { fillList(shape.upd().attendees[1], xml, "Attendee"); }, "CalendarItem"}},
	{"Owner", {[](auto &&...args) STATIC_IN_CXX23 { convText(NtTaskOwner, args...); }, "Task"}},
	{"PercentComplete", {[](auto &&...args) STATIC_IN_CXX23 { convPercentComplete(args...); }, "Task"}},
	{"PermissionSet", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { fillPart(shape.upd().calendarPermissionSet, xml); }, "CalendarFolder"}},
	{"PermissionSet", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { fillPart(shape.upd().permissionSet, xml); }}},
	{"PostalAddressIndex", {[](auto &&...args) STATIC_IN_CXX23 { convEnumIndex<Enum::PhysicalAddressIndexType>(NtPostalAddressIndex, args...); }}},
	{"Profession", {[](auto &&...args) STATIC_IN_CXX23 { convText(PR_PROFESSION, args...); }}},
	{"Recurrence", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { fillPart(shape.upd().recurrence, xml); }, "CalendarItem"}},
	{"ReminderDueBy", {[](auto &&...args) STATIC_IN_CXX23 { convDate(NtReminderTime, args...); }}},
	{"ReminderIsSet", {[](auto &&...args) STATIC_IN_CXX23 { convBool(NtReminderSet, args...); }}},
	{"ReminderMinutesBeforeStart", {[](auto &&...args) STATIC_IN_CXX23 { convInt32(NtReminderDelta, args...); }}},
	{"RequiredAttendees", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { fillList(shape.upd().attendees[0], xml, "Attendee"); }, "CalendarItem"}},
	{"Resources", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { fillList(shape.upd().attendees[2], xml, "Attendee"); }, "CalendarItem"}},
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
	{"ToRecipients", {[](const tinyxml2::XMLElement *xml, sShape &shape) STATIC_IN_CXX23 { fillList(shape.upd().recipients[0], xml, "Mailbox"); }, "Message"}},
	{"TotalWork", {[](auto &&...args) STATIC_IN_CXX23 { convInt32(NtTaskEstimatedEffort, args...); }, "Task"}},
	{"UID", {[](auto &&...args) STATIC_IN_CXX23 { convUID(args...); }}},
	{"WeddingAnniversary", {[](auto &&...args) STATIC_IN_CXX23 { convDate(PR_WEDDING_ANNIVERSARY, args...); }}},
	{"YomiCompanyName", {[](auto &&...args) STATIC_IN_CXX23 { convText(NtYomiCompanyName, args...); }}},
}};

/**
 * Determine size of the primary property structure
 *
 * @type:  Property type ID
 *
 * Calculates amount of memory to allocate for a given type. Includes only the
 * primary structure used for storage, i.e. the contained type itself for
 * single values and a management structure (e.g. BINARY, X_ARRAY) for complex
 * types. Does not take into account any further necessary allocations.
 *
 * In case of dynamic length types (e.g. PT_UNICODE), returns 0.
 * Returns the memory requirement for a property type.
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
 * Find field information for given type/name combination
 *
 * @type:  Object type name
 * @name:  Field name
 *
 * Tries to find the best match for the type, i.e. if an exact match for the
 * given type exists, returns the corresponding field, otherwise selects the
 * generic fallback (unset type) for that field.
 *
 * This behavior is necessary because the typing is inconsistent in Outlook,
 * e.g. the item:Sensitivity URI might be given as Message::Sensitivity field.
 *
 * Returns the field information, or nullptr if not found.
 */
const tChangeDescription::Field *
tChangeDescription::find(const char *type, const char *name)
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
 * Convert XML object to property
 *
 * @type:   Object name
 * @name:   Field name
 * @value:  Value structure
 * @shape:  Shape to write the property to
 */
void tChangeDescription::convProp(const char *type, const char *name,
    const tinyxml2::XMLElement *value, sShape &shape)
{
	const Field *field = find(type, name);
	if (!field) {
		mlog(LV_WARN, "ews: no conversion for %s::%s", type, name);
		return;
	}
	field->conv(value, shape);
}

/**
 * Convert Body tag to property
 *
 * @xml:     XML node containing the body
 * @shape:   Shape to store the data in
 */
void tChangeDescription::convBody(const tinyxml2::XMLElement *xml, sShape &shape)
{
	const char *bodyType = xml->Attribute("BodyType");
	Enum::BodyTypeType type = bodyType ? bodyType : Enum::Text;
	auto text = znul(xml->GetText());
	if (type == Enum::Text) {
		shape.write(TAGGED_PROPVAL{PR_BODY, const_cast<char *>(text)});
		return;
	}
	size_t len = strlen(text);
	if (len > UINT32_MAX)
		throw InputError(E3256);
	auto html = EWSContext::construct<BINARY>(BINARY{static_cast<uint32_t>(strlen(text)), {deconst(text)}});
	shape.write(TAGGED_PROPVAL{PR_HTML, html});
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
 * Property conversion function for boolean fields
 *
 * @name:   Tag name
 * @v:      XML value node
 * @shape:  Shape to store property in
 */
void tChangeDescription::convBool(const PROPERTY_NAME &name,
    const XMLElement *v, sShape &shape)
{
	auto tag = shape.tag(name);
	if (tag)
		convBool(tag, v, shape);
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
 * Property conversion function for datetime fields
 *
 * @name:   Tag name
 * @v:      XML value node
 * @shape:  Shape to store property in
 */
void tChangeDescription::convDate(const PROPERTY_NAME &name,
    const XMLElement *v, sShape &shape)
{
	auto tag = shape.tag(name);
	if (tag)
		convDate(tag, v, shape);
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
 * @tag:    Tag ID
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

/**
 * Property conversion function for text fields
 *
 * @tag:    Tag ID
 * @v:      XML value node
 * @shape:  Shape to store property in
 */
void tChangeDescription::convText(proptag_t tag, const XMLElement *v, sShape &shape)
{
	shape.write(TAGGED_PROPVAL{tag, deconst(znul(v->GetText()))});
}

/**
 * Property conversion function for text fields
 *
 * @name:   Tag name
 * @v:      XML value node
 * @shape:  Shape to store property in
 */
void tChangeDescription::convText(const PROPERTY_NAME &name,
    const XMLElement *v, sShape &shape)
{
	auto tag = shape.tag(name);
	if (tag)
		convText(tag, v, shape);
}

void tChangeDescription::convTzAttr(const PROPERTY_NAME &name,
    const XMLElement *v, sShape &shape)
{
	const char *id = v->Attribute("Id");
	if (!id || !*id)
		return;
	auto tag = shape.tag(name);
	if (tag)
		shape.write(TAGGED_PROPVAL{tag, EWSContext::cpystr(id)});
}

void tChangeDescription::convInt32(const PROPERTY_NAME &name,
    const XMLElement *v, sShape &shape)
{
	auto tag = shape.tag(name);
	if (tag)
		shape.write(mkProp(tag, static_cast<int32_t>(strtol(znul(v->GetText()), nullptr, 10))));
}

/**
 * Property conversion function for task:PercentComplete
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
	fillPart(shape.upd().flag, v);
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

/**
 * Build restriction from XML data
 *
 * @getId:     Function to resolve property name
 * @getEssdn:  Function to resolve SMTP addresses to ESSDNs
 *
 * Automatically tries to resolve named properties to the correct tag.
 * New restriction is stack allocated and must not be freed manually.
 * Returns a RESTRICTION *, or nullptr if empty.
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
	const char *name = src->Name();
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
	RESTRICTION *res = dst.andor->pres = EWSContext::alloc<RESTRICTION>(dst.andor->count);
	for (const tinyxml2::XMLElement *child = src->FirstChildElement();
	     child != nullptr; child = child->NextSiblingElement())
		deserialize(*res++, child, getId, getEssdn);
}

void tRestriction::build_compare(RESTRICTION &dst,
    const tinyxml2::XMLElement *src, relop op, const sGetNameId &getId)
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

void tRestriction::build_contains(RESTRICTION &dst,
    const tinyxml2::XMLElement *src, const sGetNameId &getId)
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

	const char *mode = src->Attribute("ContainmentMode");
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

	const char *comp = src->Attribute("ContainmentComparison");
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

void tRestriction::build_excludes(RESTRICTION &dst,
    const tinyxml2::XMLElement *src, const sGetNameId &getId)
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

void tRestriction::build_exists(RESTRICTION &dst,
    const tinyxml2::XMLElement *src, const sGetNameId &getId)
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

void tRestriction::widen_addr(RESTRICTION &dst, const tinyxml2::XMLElement *src,
    const sGetEssdn &getEssdn)
{
	auto uri = src->FirstChildElement("FieldURI");
	Requests::widen_addr(dst, uri != nullptr ? uri->Attribute("FieldURI") : nullptr,
		getEssdn);
}

void *tRestriction::loadConstant(const tinyxml2::XMLElement *parent, proptype_t type)
{
	const tinyxml2::XMLElement *constantNode = parent->FirstChildElement("Constant");
	if (!constantNode)
		return nullptr;
	const char *value = constantNode->Attribute("Value");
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
 * Deserialize multi-value property
 *
 * @xml:     XML values node
 * @type:    Property type
 * @values:  Member to write values to (&SomeType::some_member)
 * @C:       Container type
 * @T:       Value type
 */
template<typename C, typename T> void
tExtendedProperty::deserializeMV(const XMLElement *xml, proptype_t type, T *C::* values)
{
	C *container = static_cast<C *>(propval.pvalue);
	container->count = 0;
	for (const XMLElement *child = xml->FirstChildElement("Value");
	     child != nullptr; child = child->NextSiblingElement("Value"))
		++container->count;
	container->*values = EWSContext::alloc<T>(container->count);
	const XMLElement *child = xml->FirstChildElement("Value");
	for (T *value = container->*values;
	     value < container->*values + container->count; ++value) {
		deserialize(child, type & ~MV_FLAG, value);
		child = child->NextSiblingElement("Value");
	}
}

/**
 * Deserialize property
 *
 * @xml:   XML value node
 * @type:  Property type
 * @dest:  Value destination or nullptr to automatically allocate
 */
void tExtendedProperty::deserialize(const XMLElement *xml, proptype_t type, void *dest)
{
	size_t allocSize = typeWidth(type);
	if (!dest)
		propval.pvalue = dest = allocSize ? EWSContext::alloc(allocSize) : nullptr;
	const char *content = xml->GetText();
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
 * Unpack multi-value property
 *
 * @data:  Property data
 * @type:  Property type
 * @xml:   XML node to store values in
 * @value: Pointer to member containing values
 * @C:     Structure used to hold values
 * @T:     Type of the values to store
 */
template<typename C, typename T>
inline void tExtendedProperty::serializeMV(const void *data, proptype_t type,
    XMLElement *xml, T *C::* value) const
{
	const C *content = static_cast<const C *>(data);
	for (T *val = content->*value; val < content->*value + content->count; ++val) {
		if constexpr (std::is_same_v<T, char *>)
			serialize(*val, type&~MV_FLAG, xml->InsertNewChildElement("t:Value"));
		else
			serialize(val, type&~MV_FLAG, xml->InsertNewChildElement("t:Value"));
	}
}

/**
 * Write property value to XML
 *
 * @data:  Property data
 * @type:  Property type
 * @xml:   XML node to store value(s) in
 */
void tExtendedProperty::serialize(const void *data, proptype_t type,
    XMLElement *xml) const
{
	switch (type) {
	case PT_BOOLEAN:
		return xml->SetText(bool(*(reinterpret_cast<const uint8_t *>(data))));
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
		return xml->SetText(*(reinterpret_cast<const float *>(data)));
	case PT_DOUBLE:
	case PT_APPTIME:
		return xml->SetText(*(reinterpret_cast<const double *>(data)));
	case PT_STRING8:
	case PT_UNICODE: {
		std::string filtered(reinterpret_cast<const char *>(data));
		utf8_filter(filtered.data());
		filtered.resize(strlen(filtered.c_str()));
		return xml->SetText(filtered.c_str());
	}
	case PT_BINARY:
		return xml->SetText(sBase64Binary(static_cast<const BINARY *>(data)).serialize().c_str());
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
 * Write property to shape
 *
 * @shape: Shape to write property to
 */
void tSetFolderField::put(sShape &shape) const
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
 * Write property to shape
 *
 * @shape: Shape to write property to
 */
void tSetItemField::put(sShape &shape) const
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
		const tIndexedFieldURI &uri = std::get<tIndexedFieldURI>(fieldURI.asVariant());
		auto getId = [&shape](const PROPERTY_NAME &name) { return PROP_ID(shape.tag(name)); };
		auto tag = uri.tag(getId);
		if (!tag) {
			mlog(LV_WARN, "ews: failed to resolve indexed property %s/%s",
				uri.FieldURI.c_str(), uri.FieldIndex.c_str());
			return;
		} else if (PROP_TYPE(tag) != PT_UNICODE) {
			/* All currently known indexed fields are text */
			mlog(LV_WARN, "ews: unsupported indexed property type for %s/%s",
				uri.FieldURI.c_str(), uri.FieldIndex.c_str());
			return;
		}
		const tinyxml2::XMLElement *value = item;
		/* The value is contained in the lower most text node. The XML path is ignored. */
		for (const tinyxml2::XMLElement *temp = item->FirstChildElement();
		     temp != nullptr; temp = temp->FirstChildElement())
			value = temp;
		/* Lifetime of the XML node exceeds shape, no need to copy value */
		const char *text = value->GetText();
		shape.write(TAGGED_PROPVAL{tag, deconst(znul(text))});
	} else {
		convProp(item->Name(), child->Name(), child, shape);
	}
}
