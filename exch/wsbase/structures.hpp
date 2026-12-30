// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <atomic>
#include <chrono>
#include <climits>
#include <exception>
#include <list>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>
#include <gromox/clock.hpp>
#include <gromox/freebusy.hpp>
#include <gromox/idset.hpp>
#include <gromox/mapidefs.h>
#include <gromox/rop_util.hpp>

#include "enums.hpp"
#include "rules.hpp"

namespace tinyxml2 {
	class XMLElement;
	class XMLAttribute;
}

namespace gromox::wsbase {

namespace detail {

using SubscriptionKey = uint32_t;

}

class context;

/**
 * @brief      System clock with mapitime_t resolution
 *
 * Nanoseconds cannot hold MAPI dates past 2262, such as the 4500-08-31
 * end of a series without end.
 */
struct GX_EXPORT clock {
	using time_point = mapitime_point;
	using duration = time_point::duration;
	using rep = duration::rep;
	using period = duration::period;
	static constexpr bool is_steady = false;

	static time_point now() noexcept
	{
		return std::chrono::time_point_cast<duration>(std::chrono::system_clock::now());
	}
	static time_t to_time_t(time_point t) noexcept
	{
		return std::chrono::floor<std::chrono::seconds>(t).time_since_epoch().count();
	}
	static time_point from_time_t(time_t t) noexcept
	{
		return time_point(std::chrono::seconds(t));
	}
};
using time_point = clock::time_point;

}

namespace gromox::wsbase::Exceptions
{
class mb_error;
}

namespace gromox::wsbase::Structures {
/// Struct alias shortcut
#define ALIAS(Base, Name) struct a##Name : public Base {static constexpr char NAME[] = #Name; using Base::Base;}

struct tAppendToFolderField;
struct aCopiedEvent;
struct aCreatedEvent;
struct aDeletedEvent;
//struct aFreeBusyChangedEvent;
struct aMovedEvent;
struct aNewMailEvent;
struct aStatusEvent;
class sShape;
struct sShapeUpdate;
struct sRecurrenceFrame;
struct tAppendToItemField;
struct tCalendarFolderType;
struct tCalendarItem;
struct tContact;
struct tPersona;
struct tContactsFolderType;
struct tDeleteFolderField;
struct tDeleteItemField;
struct tDistinguishedFolderId;
struct tExtendedFieldURI;
struct tExtendedProperty;
struct tFieldURI;
struct tFileAttachment;
struct tFindResponsePagingAttributes;
struct tFolderChange;
struct tFolderId;
struct tFolderResponseShape;
struct tFolderType;
struct tIndexedFieldURI;
struct tItem;
struct tItemAttachment;
struct tItemChange;
struct tItemResponseShape;
struct tPath;
struct tMessage;
struct tMeetingMessage;
struct tMeetingRequestMessage;
struct tMeetingResponseMessage;
struct tMeetingCancellationMessage;
struct tAcceptItem;
struct tTentativelyAcceptItem;
struct tDeclineItem;
struct tSuppressReadReceipt;
struct tCancelCalendarItem;
struct tRemoveItem;
struct tReplyToItem;
struct tReplyAllToItem;
struct tForwardItem;
struct tModifiedEvent;
struct tReferenceAttachment;
struct tSearchFolderType;
struct tSerializableTimeZone;
struct tSetFolderField;
struct tSetItemField;
struct tSyncFolderHierarchyCreate;
struct tSyncFolderHierarchyUpdate;
struct tSyncFolderHierarchyDelete;
struct tSyncFolderItemsCreate;
struct tSyncFolderItemsUpdate;
struct tSyncFolderItemsDelete;
struct tSyncFolderItemsReadFlag;
struct tTask;
struct tTasksFolderType;


///////////////////////////////////////////////////////////////////////////////////////////////////
//XML namespace info types

/**
 * @brief Base struct (no namespace) for XML namespace information
 */
struct GX_EXPORT NSInfo {
	static constexpr char NS_ABBREV[] = "";
	static constexpr char NS_URL[] = "";
};

struct GX_EXPORT NS_Messages : public NSInfo {
	static constexpr char NS_ABBREV[] = "m:";
	static constexpr char NS_URL[] = "http://schemas.microsoft.com/exchange/services/2006/messages";
};

struct GX_EXPORT NS_Types : public NSInfo {
	static constexpr char NS_ABBREV[] = "t:";
	static constexpr char NS_URL[] = "http://schemas.microsoft.com/exchange/services/2006/types";
};

///////////////////////////////////////////////////////////////////////////////////////////////////

using sAttachment = std::variant<tItemAttachment, tFileAttachment, tReferenceAttachment>;

/**
 * @brief     Convenience wrapper for Base64 encoded data
 *
 * Automatically en- and decodes during (de-)serialization, providing direct
 * access to the binary data.
 */
struct GX_EXPORT sBase64Binary : public std::string {
	sBase64Binary() = default;
	sBase64Binary(const TAGGED_PROPVAL&);
	sBase64Binary(const BINARY*);
	explicit sBase64Binary(std::string &&o) noexcept(noexcept(std::string(std::move(o))));
	explicit sBase64Binary(const tinyxml2::XMLElement *);
	explicit sBase64Binary(const tinyxml2::XMLAttribute *);

	std::string serialize() const;
	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * @brief     Folder entry ID extension
 *
 * Provides conversions and access utilities.
 */
struct GX_EXPORT sFolderEntryId : public FOLDER_ENTRYID {
	sFolderEntryId() = default;
	explicit sFolderEntryId(const tinyxml2::XMLAttribute *);
	sFolderEntryId(const void*, uint64_t);

	sBase64Binary serialize() const;

	uint32_t accountId() const;
	eid_t folderId() const;
	bool isPrivate() const;
	private:
	void init(const void*, uint64_t);
};

using sFolderId = std::variant<tFolderId, tDistinguishedFolderId>;

/// Function to get tag id from property name
using sGetNameId = std::function<propid_t (const PROPERTY_NAME &)>;

/// Function to get the ESSDN of an SMTP address, empty if unknown
using sGetEssdn = std::function<std::string (const char *)>;

/**
 * @brief     Message entry ID extension
 *
 * Provides conversions and access utilities.
 */
struct GX_EXPORT sMessageEntryId : public MESSAGE_ENTRYID {
	sMessageEntryId() = default;
	sMessageEntryId(const void*, uint64_t);
	explicit sMessageEntryId(const TAGGED_PROPVAL&);

	uint32_t accountId() const;
	eid_t folderId() const;
	eid_t messageId() const;
	sMessageEntryId& messageId(eid_t);
	bool isPrivate() const;

	sBase64Binary serialize() const;
	private:
	void init(const void*, uint64_t);
};

/**
 * @brief      Attachment ID
 *
 * Allows referencing attachments by message entry ID and attachment index.
 *
 * @todo
 */
struct GX_EXPORT sAttachmentId : public sMessageEntryId {
	sAttachmentId(const sMessageEntryId&, uint32_t);
	sAttachmentId(const TAGGED_PROPVAL&, uint32_t);
	sAttachmentId(const void*, uint64_t);

	uint32_t attachment_num;

	void serialize(tinyxml2::XMLElement *) const;
	std::string serializeId() const;
};

/**
 * @brief      Occurrence ID
 *
 * Allows referencing modified occurrences by message entry ID and basedate.
 */
struct GX_EXPORT sOccurrenceId : public sMessageEntryId {
	sOccurrenceId(const TAGGED_PROPVAL&, uint32_t);
	sOccurrenceId(const void*, uint64_t);

	uint32_t basedate;

	void serialize(tinyxml2::XMLElement *) const;
	std::string serializeId() const;
};

/**
 * @brief      Folder specification
 *
 * Resolves folder ID and type either from the distinguished name or
 * the folder target string.
 */
struct GX_EXPORT sFolderSpec {
	sFolderSpec() = default;
	explicit sFolderSpec(const tDistinguishedFolderId&);
	sFolderSpec(const std::string&, uint64_t);

	sFolderSpec& normalize();
	bool isDistinguished() const;
	static const char *distinguishedName(uint64_t folder_id);

	std::optional<std::string> target;
	uint64_t folderId=0;
	enum : uint8_t { AUTO, PRIVATE, PUBLIC } location = AUTO;

	private:
	struct GX_EXPORT DistNameInfo {
		const char* name;
		uint64_t id;
		bool isPrivate;
	};

	static const std::array<DistNameInfo, 24> distNameInfo;
};

/**
 * Joint folder type
 */
using sFolder = std::variant<tFolderType, tCalendarFolderType, tContactsFolderType, tSearchFolderType, tTasksFolderType>;

using sFolderChangeDescription = std::variant<tAppendToFolderField, tSetFolderField, tDeleteFolderField>;

	// TODO: missing item types
	/*
	<Items>
		<DistributionList/>
		<PostItem/>
	</Items>
	*/
using sItem = std::variant<tItem, tMessage, tMeetingMessage, tMeetingRequestMessage,
	tMeetingResponseMessage, tMeetingCancellationMessage, tCalendarItem, tContact,
	tTask, tAcceptItem, tTentativelyAcceptItem, tDeclineItem, tSuppressReadReceipt,
	tCancelCalendarItem, tRemoveItem>;

/**
 * Superset of sItem used only for CreateItem's request body: adds the
 * smart-reply/forward wrapper types (tReplyToItem/tReplyAllToItem/
 * tForwardItem), which are request-only constructs that never appear as a
 * stored/loaded item and therefore don't fit sItem's generic
 * load/update/serialize machinery used by GetItem, UpdateItem, MarkAsJunk etc.
 */
using sCreateItem = std::variant<tItem, tMessage, tMeetingMessage, tMeetingRequestMessage,
	tMeetingResponseMessage, tMeetingCancellationMessage, tCalendarItem, tContact,
	tTask, tAcceptItem, tTentativelyAcceptItem, tDeclineItem, tSuppressReadReceipt,
	tCancelCalendarItem, tRemoveItem, tReplyToItem, tReplyAllToItem, tForwardItem>;

/**
 * c.f. Types.xsd:1502
 */
using sItemChangeDescription = std::variant<tAppendToItemField, tSetItemField, tDeleteItemField>;

/**
 * Mailbox metadata necessary for entry ID generation
 */
struct GX_EXPORT sMailboxInfo {
	GUID mailboxGuid{}; ///< PR_STORE_RECORD_KEY store property
	uint32_t accountId = 0; ///< MySQL account ID
	bool isPublic = false; ///< Whether it is a public (domain) store
};

using sNamedPropertyMap = std::unordered_map<proptag_t, PROPERTY_NAME>;

using sNotificationEvent = std::variant<aCreatedEvent, aDeletedEvent, tModifiedEvent, aMovedEvent, aCopiedEvent, aNewMailEvent, aStatusEvent/*, aFreeBusyEvent*/>;

class GX_EXPORT sShape {
	/**
	 * @brief     Property metadata
	 *
	 * Keep track of how properties were requested and whether they have been
	 * read.
	 * Enables distinction between extended properties and named fields that
	 * may be requested independently from each other.
	 */
	struct GX_EXPORT PropInfo {
		explicit PropInfo(uint8_t=0, const PROPERTY_NAME* = nullptr);
		PropInfo(uint8_t, const TAGGED_PROPVAL*);

		const TAGGED_PROPVAL* prop = nullptr;
		const PROPERTY_NAME* name = nullptr;
		uint8_t flags = 0;
	};

	std::vector<proptag_t> tags; ///< Tags requested + named tags

	std::vector<proptag_t> namedTags; ///< Named tags (ID and type, ID might be 0 if unknown)
	std::vector<PROPERTY_NAME> names; ///< Requested named properties
	std::vector<uint8_t> nameMeta; ///< Flags for named tags
	std::vector<TAGGED_PROPVAL> namedCache; ///< Properties that were written written before resolving names

	std::vector<TAGGED_PROPVAL> wProps; ///< List of properties meant to be written
	std::vector<proptag_t> dTags; ///< List of tags to remove

	std::unordered_map<proptag_t, PropInfo> props; ///< Tag -> Property mapping
	TAGGED_PROPVAL smtpProps[4]{}; ///< SMTP addresses derived from EX ones
	std::unordered_map<std::string, std::string> smtpCache; ///< ESSDN -> SMTP

	void deriveSmtp();
	void growNames();

	void collectExtendedProperty(const tExtendedFieldURI&);
	void collectExtendedProperty(const tFieldURI&);
	void collectExtendedProperty(const tIndexedFieldURI&);

	enum class Access : uint8_t { fbsimple, fbdetail, full };

	bool readable(proptag_t, Access) const;
	void redact();

	std::optional<uint32_t> rights; ///< Folder rights of a reader, unset for store owners
	Access access = Access::full; ///< What the current item may reveal
	Access seriesAccess = Access::full; ///< Access of the last series master
	bool privateItem = false; ///< Current item has private sensitivity
	bool seriesPrivate = false; ///< Last series master has private sensitivity
	bool inException = false; ///< Current item is an exception of a series
	bool seesPrivateItems = true; ///< Reader sees private items in full
	std::vector<propid_t> fbIds; ///< Named properties readable without frightsReadAny
	propid_t locationId = 0; ///< PidLidLocation in the store of the folder
	propid_t recurId = 0; ///< PidLidAppointmentRecur in the store of the folder

	public:
	static constexpr uint8_t FL_ANY =   0;
	static constexpr uint8_t FL_FIELD = 1 << 0; ///< Tag was requested as field
	static constexpr uint8_t FL_EXT =   1 << 1; ///< Tag was requested as extended attribute
	static constexpr uint8_t FL_RM =    1 << 2; ///< Tag was requested for removal

	static constexpr uint64_t ToRecipients =      1 << 0;
	static constexpr uint64_t CcRecipients =      1 << 1;
	static constexpr uint64_t BccRecipients =     1 << 2;
	static constexpr uint64_t Body =              1 << 3;
	static constexpr uint64_t MessageFlags =      1 << 4;
	static constexpr uint64_t MimeContent =       1 << 5;
	static constexpr uint64_t Attachments =       1 << 6;
	static constexpr uint64_t RequiredAttendees = 1 << 7;
	static constexpr uint64_t OptionalAttendees = 1 << 8;
	static constexpr uint64_t Resources =         1 << 9;
	static constexpr uint64_t Rights =            1 << 10;
	static constexpr uint64_t Permissions =       1 << 11;
	static constexpr uint64_t ReplyToRecipients = 1 << 12;
	static constexpr uint64_t Preview =           1 << 13;
	static constexpr uint64_t TextBody =          1 << 14;
	static constexpr uint64_t ResponseObjects =   1 << 15;
	static constexpr uint64_t Occurrences =       1 << 16;
	static constexpr uint64_t UniqueBody =        1 << 17;
	static constexpr uint64_t Conflicts =         1 << 18;
	static constexpr uint64_t Redacted =          1 << 19; ///< Private item withheld from the reader
	static constexpr uint64_t AssociatedCalendarItemId = 1 << 20;
	static constexpr uint64_t IsOrganizer =       1 << 21;
	static constexpr uint64_t StoreEntryId =      1 << 22;

	static constexpr uint64_t Recipients = ToRecipients | CcRecipients | BccRecipients | ReplyToRecipients;
	static constexpr uint64_t Attendees = RequiredAttendees | OptionalAttendees | Resources;

	sShape();
	explicit sShape(const TPROPVAL_ARRAY&);
	explicit sShape(const tFolderChange&);
	explicit sShape(const tFolderResponseShape&);
	explicit sShape(const tItemChange&);
	explicit sShape(const tItemResponseShape&);

	sShape(const sShape&) = delete;
	sShape(sShape&&) = delete;

	sShape& operator=(const sShape&) = delete;
	sShape& operator=(sShape&&) = delete;
	~sShape();

	void clean(bool = false);
	bool set_named_props(std::span<const gromox::propid_t>);
	const std::vector<property_name> &get_named_props() const { return names; }
	void properties(const TPROPVAL_ARRAY&);
	PROPTAG_ARRAY proptags() const;
	const std::vector<proptag_t> &proptags_vec() const { return tags; }
	proptag_t tag(const PROPERTY_NAME &) const;

	sShape &add(proptag_t, uint8_t = 0);
	sShape &add(const PROPERTY_NAME &, proptype_t, uint8_t = 0);
	void add(const tFolderChange &);
	void add(const tItemChange &);

	void write(const TAGGED_PROPVAL&);
	void write(const PROPERTY_NAME&, const TAGGED_PROPVAL&);
	TPROPVAL_ARRAY write() const;
	const TAGGED_PROPVAL *writes(proptag_t) const;
	const TAGGED_PROPVAL* writes(const PROPERTY_NAME&) const;

	PROPTAG_ARRAY remove() const;
	void remove(proptag_t);
	const std::vector<gromox::proptag_t> &remove_vec() const { return dTags; }

	bool requested(proptag_t, uint8_t = FL_FIELD) const;
	const TAGGED_PROPVAL *get(proptag_t, uint8_t = FL_FIELD) const;
	const TAGGED_PROPVAL* get(const PROPERTY_NAME&, uint8_t=FL_FIELD) const;
	template<typename T> const T *get(proptag_t, uint8_t = FL_FIELD) const;
	template<typename T> const T* get(const PROPERTY_NAME&, uint8_t=FL_FIELD) const;
	void putExtended(std::vector<tExtendedProperty>&) const;
	/**
	 * In which items the reader may filter or sort by a property. Private
	 * items have PR_SENSITIVITY set to SENSITIVITY_PRIVATE, public items
	 * are all others.
	 */
	enum class Query : uint8_t { none, publicOnly, all };

	void restrict(uint32_t, std::span<const gromox::propid_t>, bool);
	bool allReadable() const;
	/** Check whether properties of the current item were withheld */
	bool redacted() const { return access != Access::full; }
	Query queryable(proptag_t) const;
	void applySeriesAccess();
	uint64_t specials() const;
	sShapeUpdate &upd();
	const sShapeUpdate *updates() const;

	static const std::vector<property_name> fbNames; ///< Names to resolve for restrict()

	uint64_t special = 0; ///< Fields that are not directly accessible by properties
	std::string store; ///< For which store the named properties are valid
	std::optional<std::string> mimeContent; ///< MimeContent to write
	const char *x500Org = nullptr; ///< Organization for resolving EX addresses
	std::vector<proptag_t> offsetProps; ///< Datetime related MAPI props which require timezone offset calculation
	uint8_t tzWrite = 0; ///< Which calendar zone element this update named
	std::string tzStartName; ///< Zone named for the start, if any
	std::string tzEndName; ///< Zone named for the end, if any
	static constexpr uint8_t TZ_START = 1 << 0;
	static constexpr uint8_t TZ_END = 1 << 1;

	private:
	std::unique_ptr<sShapeUpdate> m_upd; ///< Typed parts of an update
};

/**
 * String class to be used in arrays (i.e. Types.xsd:3852)
 */
struct GX_EXPORT sString : public std::string, public NS_Types {
	static constexpr char NAME[] = "String";
	using std::string::string;
};

/**
 * @brief     Sync state helper class
 */
struct GX_EXPORT sSyncState {
	sSyncState();

	void convert();
	void init(const std::string&);
	void update(std::span<const eid_t>, std::span<const eid_t>, uint64_t);
	std::string serialize();

	gromox::idset given; ///< Set of known IDs
	gromox::idset seen;  ///< Set of known change numbers
	gromox::idset read;  ///< Set of read change numbers
	gromox::idset seen_fai; ///< Set of seen fai change numbers
	uint32_t readOffset = 0; ///< Number of read states already delivered

	private:
	static constexpr proptag_t MetaTagReadOffset = PROP_TAG(PT_LONG, 0x0e69); //PR_READ, but with long type
};

/**
 * @brief     Formatted time string helper struct
 *
 * Parses a time string in hh:mm:ss format into the hour, minute and second
 * members.
 */
struct GX_EXPORT sTime {
	sTime() = default;
	sTime(const tinyxml2::XMLElement *);

	uint8_t hour = 0;
	uint8_t minute = 0;
	uint8_t second = 0;
};

/**
 * @brief     Timepoint with time zone offset
 */
struct GX_EXPORT sTimePoint {
	explicit sTimePoint(time_point);
	sTimePoint(time_point, const tSerializableTimeZone&);
	explicit sTimePoint(const char*);
	explicit sTimePoint(const tinyxml2::XMLAttribute *);
	explicit sTimePoint(const tinyxml2::XMLElement *);

	void serialize(tinyxml2::XMLElement *) const;

	static sTimePoint fromNT(uint64_t);
	uint64_t toNT() const;
	bool needCalcOffset() const;

	time_point time{};
	std::chrono::minutes offset{0};
	bool calcOffset = false;
};

///////////////////////////////////////////////////////////////////////////////////////////////////

/**
 * Types.xsd:6659
 */
struct GX_EXPORT tAlternateIdBase {
	tAlternateIdBase() = default;
	explicit tAlternateIdBase(Enum::IdFormatType);
	explicit tAlternateIdBase(const tinyxml2::XMLElement *);

	void serialize(tinyxml2::XMLElement *) const;

	Enum::IdFormatType Format; //Attribute
};

/**
 * Types.xsd:6668
 */
struct GX_EXPORT tAlternateId : public tAlternateIdBase {
	static constexpr char NAME[] = "AlternateId";

	explicit tAlternateId(const tinyxml2::XMLElement *);
	tAlternateId(Enum::IdFormatType, std::string, std::string);

	void serialize(tinyxml2::XMLElement *) const;

	std::string Id; //Attribute
	std::string Mailbox; //Attribute
};

/**
 * Types.xsd:6683
 */
struct GX_EXPORT tAlternatePublicFolderId : public tAlternateIdBase {
	static constexpr char NAME[] = "AlternatePublicFolderId";

	explicit tAlternatePublicFolderId(const tinyxml2::XMLElement *);

	void serialize(tinyxml2::XMLElement *) const;

	std::string FolderId; //Attribute
};

/**
 * Types.xsd:6696
 */
struct GX_EXPORT tAlternatePublicFolderItemId : public tAlternatePublicFolderId {
	static constexpr char NAME[] = "AlternatePublicFolderItemId";

	explicit tAlternatePublicFolderItemId(const tinyxml2::XMLElement *);

	void serialize(tinyxml2::XMLElement *) const;

	std::string ItemId; //Attribute
};

using sAlternateId = std::variant<tAlternateId, tAlternatePublicFolderId, tAlternatePublicFolderItemId>;

/**
 * Types.xsd:1611
 */
struct GX_EXPORT tAttachment : public NS_Types {
	tAttachment() = default;
	explicit tAttachment(const sAttachmentId&, const sShape&);

	static sAttachment create(const sAttachmentId&, sShape&&);

	std::optional<sAttachmentId> AttachmentId;
	std::optional<std::string> Name;///< PR_ATTACH_LONG_FILENAME or PR_DISPLAYNAME
	std::optional<std::string> ContentType; ///< PR_ATTACH_MIME_TAG
	std::optional<std::string> ContentId; ///< PR_ATTACH_CONTENT_ID
	std::optional<std::string> ContentLocation;
	std::optional<std::string> AttachmentOriginalUrl;
	std::optional<int32_t> Size;
	std::optional<sTimePoint> LastModifiedTime; ///< PR_LAST_MODIFICATION_TIME
	std::optional<bool> IsInline; ///< PR_ATTACH_FLAGS & ATT_MHTML_REF
	std::optional<mapitime_t> CreationTime; ///< PR_CREATION_TIME, internal

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:2117
 */
struct GX_EXPORT tBaseItemId : public NS_Types {
	enum IdType : uint8_t {
		ID_UNKNOWN, ///< Unspecified
		ID_GENERIC, ///< Non-entry id, but uses the same tag layout
		ID_FOLDER, ///< 46 byte folder entry id
		ID_ITEM, ///< 70 byte message entry id
		ID_ATTACHMENT, ///< 70 byte message entry id + 4 byte attachment index
		ID_OCCURRENCE, ///< 70 byte message entry id + 4 byte occurrence day
		ID_GUESS, ///< Special marker to tell constructor to guess id type
	};

	mutable sBase64Binary Id; //Attribute
	std::optional<sBase64Binary> ChangeKey; //Attribute
	IdType type = ID_UNKNOWN;

	tBaseItemId() = default;
	tBaseItemId(const tinyxml2::XMLElement *);
	tBaseItemId(const sBase64Binary&, IdType=ID_UNKNOWN);

	void serialize(tinyxml2::XMLElement *) const;
	std::string serializeId() const;
};

/**
 * Types.xsd:6022
 */
struct GX_EXPORT tBaseNotificationEvent : public NS_Types {
	//<xs:element name="Watermark" type="t:WatermarkType" minOccurs="0" />

	inline void serialize(tinyxml2::XMLElement *) const {}
};

ALIAS(tBaseNotificationEvent, StatusEvent);

/**
 * Types.xsd:4192
 *
 * Also provides polymorphic interface for indexed and fractional page view.
 */
struct GX_EXPORT tBasePagingType {
	explicit tBasePagingType(const tinyxml2::XMLElement *xml);
	virtual ~tBasePagingType() = default;

	std::optional<int32_t> MaxEntriesReturned; // Attribute

	virtual RESTRICTION* restriction(const sGetNameId&) const;
	virtual uint32_t offset(uint32_t) const;
	virtual void update(tFindResponsePagingAttributes&, uint32_t, uint32_t) const;
};

/**
 * Types.xsd:6117
 *
 * Used slightly different than in the specification, as `Watermark` is
 * omitted and `tStreamingSubscriptionRequest` also derives from this struct.
 */
struct GX_EXPORT tBaseSubscriptionRequest {
	explicit tBaseSubscriptionRequest(const tinyxml2::XMLElement *);

	std::optional<std::vector<sFolderId>> FolderIds;
	std::vector<Enum::NotificationEventType> EventTypes;
	std::optional<bool> SubscribeToAllFolders;

	uint16_t eventMask() const;
	// <xs:element name="Watermark" type="t:WatermarkType" minOccurs="0"/>
};

/**
 * Types.xsd:1560
 */
struct GX_EXPORT tRequestAttachmentId : public tBaseItemId {
	static constexpr char NAME[] = "AttachmentId";

	using tBaseItemId::tBaseItemId;
};

/**
 * Types.xsd:1725
 */
struct GX_EXPORT tBody : public std::string {
	template<typename T>
	inline tBody(T&& content, const char* type) : std::string(std::forward<T>(content)), BodyType(type) {}

	explicit tBody(const tinyxml2::XMLElement *);

	Enum::BodyTypeType BodyType; //Attribute
	std::optional<bool> IsTruncated; //Attribute

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6288
 */
struct GX_EXPORT tCalendarEventDetails {
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<std::string> ID;
	std::optional<std::string> Subject;
	std::optional<std::string> Location;
	bool IsMeeting;
	bool IsRecurring;
	bool IsException;
	bool IsReminderSet;
	bool IsPrivate;
};

/**
 * Types.xsd:6301
 */
struct GX_EXPORT tCalendarEvent : public NS_Types {
	static constexpr char NAME[] = "CalendarEvent";

	tCalendarEvent(const freebusy_event&, bool include_details = true);

	void serialize(tinyxml2::XMLElement *) const;

	sTimePoint StartTime;
	sTimePoint EndTime;
	Enum::LegacyFreeBusyType BusyType;
	std::optional<tCalendarEventDetails> CalendarEventDetails;
};

struct GX_EXPORT tContactsView final : public tBasePagingType {
	explicit tContactsView(const tinyxml2::XMLElement *);

	std::optional<std::string> InitialName; // Attribute
	std::optional<std::string> FinalName; // Attribute

	RESTRICTION* restriction(const sGetNameId&) const override;

	static RESTRICTION* namefilter(const std::string&, relop);
};

/**
 * @brief      Duration
 *
 * Types.xsd:6316
 */
struct GX_EXPORT tDuration {
	static constexpr char NAME[] = "Duration";

	tDuration() = default;
	explicit tDuration(const tinyxml2::XMLElement *);

	void serialize(tinyxml2::XMLElement *) const;

	time_point StartTime{}, EndTime{};
};

/**
 * @brief      Identifier for a fully resolved email address
 *
 * Types.xsd:273
 */
struct GX_EXPORT tEmailAddressType : public NS_Types {
	static constexpr char NAME[] = "Mailbox";

	tEmailAddressType() = default;
	explicit tEmailAddressType(const tinyxml2::XMLElement *);
	explicit tEmailAddressType(const TPROPVAL_ARRAY&);

	/* A usable address, or neither address nor name */
	bool addressable() const { return !blank(EmailAddress); }
	bool empty() const { return blank(EmailAddress) && blank(Name); }
	void unresolved();
	static bool blank(const std::optional<std::string> &s)
	{
		return !s || s->find_first_not_of(" \t") == s->npos;
	}
	void mkRecipient(TPROPVAL_ARRAY*, uint32_t) const;

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<std::string> Name;
	std::optional<std::string> EmailAddress;
	std::optional<std::string> RoutingType;
	std::optional<Enum::MailboxTypeType> MailboxType;
	std::optional<std::string> ItemId;
	std::optional<std::string> OriginalDisplayName;
};

/**
 * Types.xsd:5359
 */
struct GX_EXPORT tEmailAddressDictionaryEntry : public NS_Types {
	static constexpr char NAME[] = "Entry";

	void serialize(tinyxml2::XMLElement *) const;

	tEmailAddressDictionaryEntry(const std::string&, const Enum::EmailAddressKeyType&);
	explicit tEmailAddressDictionaryEntry(const tinyxml2::XMLElement *);

	std::string Entry;
	Enum::EmailAddressKeyType Key; //Attribute
	std::optional<std::string> Name; //Attribute
	std::optional<std::string> RoutingType; //Attribute
	std::optional<Enum::MailboxTypeType> MailboxType; //Attribute
};

/**
 * Types.xsd:312
 */
struct GX_EXPORT tRoomListEntry : public tEmailAddressType {
	static constexpr char NAME[] = "Address";

	using tEmailAddressType::tEmailAddressType;
};

/**
 * Types.xsd:320
 */
struct GX_EXPORT tRoomType : public NS_Types {
	static constexpr char NAME[] = "Room";

	tRoomType() = default;
	explicit tRoomType(const tinyxml2::XMLElement *);

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tEmailAddressType> Id;
};

/**
 * Types.xsd:1582
 *
 * Note: Diverges from specification (does not inherit from tBaseItemId)
 * since tBaseItemId actually corresponds to ItemIdType…
 */
struct GX_EXPORT tRootItemId {
	static constexpr char NAME[] = "RootItemId";

	sBase64Binary RootItemId;
	sBase64Binary RootItemChangeKey;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd
 */
struct GX_EXPORT tPhoneNumberDictionaryEntry : public NS_Types {
	static constexpr char NAME[] = "Entry";

	void serialize(tinyxml2::XMLElement *) const;

	tPhoneNumberDictionaryEntry(std::string, Enum::PhoneNumberKeyType);
	explicit tPhoneNumberDictionaryEntry(const tinyxml2::XMLElement *);

	std::string Entry;
	Enum::PhoneNumberKeyType Key; //Attribute
};

/**
 * Types.xsd:5222
 */
struct GX_EXPORT tImAddressDictionaryEntry : public NS_Types {
	static constexpr char NAME[] = "Entry";

	void serialize(tinyxml2::XMLElement *) const;

	tImAddressDictionaryEntry(std::string, Enum::ImAddressKeyType);
	explicit tImAddressDictionaryEntry(const tinyxml2::XMLElement *);

	std::string Entry;
	Enum::ImAddressKeyType Key; //Attribute
};

/**
 * Types.xsd:2128 (PersonaId, simplified - just enough for FindPeople to
 * hand back an opaque, stable identifier; not a real MAPI EntryID like
 * tBaseItemId)
 */
struct GX_EXPORT tPersonaId : public NS_Types {
	static constexpr char NAME[] = "PersonaId";

	void serialize(tinyxml2::XMLElement *) const;

	std::string Id;
};

/**
 * Types.xsd:8508 (simplified)
 */
struct GX_EXPORT tPersona : public NS_Types {
	static constexpr char NAME[] = "Persona";

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tPersonaId> PersonaId;
	std::optional<std::string> PersonaType, DisplayName, GivenName, Surname;
	std::optional<tEmailAddressType> EmailAddress;
	std::optional<std::string> Title,
		Nickname, BusinessPhoneNumber, MobilePhoneNumber, HomeAddress, Comment;
	std::optional<int32_t> RelevanceScore;
};

/**
 * Types.xsd:6136
 */
struct GX_EXPORT tPullSubscriptionRequest : public tBaseSubscriptionRequest {
	static constexpr char NAME[] = "PullSubscriptionRequest";

	explicit tPullSubscriptionRequest(const tinyxml2::XMLElement *);

	int Timeout;
};

/**
 * Types.xsd:6139
 */
struct GX_EXPORT tPushSubscriptionRequest : public tBaseSubscriptionRequest {
	static constexpr char NAME[] = "PushSubscriptionRequest";

	explicit tPushSubscriptionRequest(const tinyxml2::XMLElement *);

	int StatusFrequency;
	std::string URL;
	std::optional<std::string> CallerData;
};

/**
 * Types.xsd:1665
 */
struct GX_EXPORT tReferenceAttachment : public tAttachment {
	static constexpr char NAME[] = "ReferenceAttachment";

	//tReferenceAttachment(const sAttachmentId&, const TPROPVAL_ARRAY&);
	using tAttachment::tAttachment;

	//<xs:element name="AttachLongPathName" type="xs:string" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="ProviderType" type="xs:string" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="ProviderEndpointUrl" type="xs:string" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="AttachmentThumbnailUrl" type="xs:string" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="AttachmentPreviewUrl" type="xs:string" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="PermissionType" type="xs:int" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="OriginalPermissionType" type="xs:int" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="AttachmentIsFolder" type="xs:boolean" minOccurs="0" maxOccurs="1"/>

	//void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:1862
 */
struct GX_EXPORT tFolderId : public tBaseItemId {
	static constexpr char NAME[] = "FolderId";

	using tBaseItemId::tBaseItemId;
};

ALIAS(tFolderId, OldFolderId);

/**
 * Types.xsd:1028
 */
struct GX_EXPORT tGuid : public GUID {
	explicit tGuid(const tinyxml2::XMLAttribute *);
	tGuid(const GUID&);

	std::string serialize() const;
};

/**
 * Types.xsd:6874
 */
struct GX_EXPORT tEffectiveRights {
	explicit tEffectiveRights(uint32_t);

	void serialize(tinyxml2::XMLElement *) const;

	bool CreateAssociated;
	bool CreateContents;
	bool CreateHierarchy;
	bool Delete;
	bool Modify;
	bool Read;
	//std::optional<bool> ViewPrivateItems;
};

/**
 * Types.xsd:1486
 */
struct GX_EXPORT tResponseObjects {
	explicit tResponseObjects(const sShape &);

	void serialize(tinyxml2::XMLElement *) const;

	std::vector<const char *> Objects;
};

/**
 * Types.xsd:1142
 */
struct GX_EXPORT tExtendedFieldURI {
	using TMEntry = std::pair<const char *, proptype_t>;

	static constexpr char NAME[] = "ExtendedFieldURI";

	tExtendedFieldURI() = default;
	explicit tExtendedFieldURI(const tinyxml2::XMLElement *);
	explicit tExtendedFieldURI(proptag_t);
	tExtendedFieldURI(proptype_t, const PROPERTY_NAME &);

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<int32_t> PropertyTag; //Attribute
	Enum::MapiPropertyTypeType PropertyType; //Attribute
	std::optional<int32_t> PropertyId; // Attribute
	std::optional<Enum::DistinguishedPropertySetType> DistinguishedPropertySetId; //Attribute
	std::optional<tGuid> PropertySetId; // Attribute.
	std::optional<std::string> PropertyName; //Attribute

	void tags(sShape&, bool=true) const;
	proptype_t type() const;

	proptag_t tag() const;
	proptag_t tag(const sGetNameId&) const;
	PROPERTY_NAME name() const;

	static const char *typeName(proptype_t);

	static std::array<const GUID*, 10> propsetIds; ///< Same order as Enum::DistinguishedPropertySetType, Types.xsd:1040
	static std::array<TMEntry, 26> typeMap; ///< Types.xsd:1060
};

/**
 * Types.xsd:1196
 */
struct GX_EXPORT tExtendedProperty {
	explicit tExtendedProperty(const tinyxml2::XMLElement *);
	explicit tExtendedProperty(const TAGGED_PROPVAL &, const property_name & = {});

	tExtendedFieldURI ExtendedFieldURI;
	TAGGED_PROPVAL propval{};

	void serialize(tinyxml2::XMLElement *) const;
	private:
	void serialize(const void *, proptype_t, tinyxml2::XMLElement *) const;
	void deserialize(const tinyxml2::XMLElement *, proptype_t, void * = nullptr);

	template<typename C, typename T>
	void serializeMV(const void *, proptype_t, tinyxml2::XMLElement *, T *C::*) const;
	template<typename C, typename T>
	void deserializeMV(const tinyxml2::XMLElement *, proptype_t, T *C::*);
};

/**
 * Types.xsd:1981
 */
struct GX_EXPORT tBaseFolderType : public NS_Types {
	explicit tBaseFolderType(const sShape&);
	explicit tBaseFolderType(const tinyxml2::XMLElement *);

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tFolderId> FolderId;
	std::optional<tFolderId> ParentFolderId;
	std::optional<std::string> FolderClass;
	std::optional<std::string> DisplayName;
	std::optional<int32_t> TotalCount;
	std::optional<int32_t> ChildFolderCount;
	std::vector<tExtendedProperty> ExtendedProperty;
	//<xs:element name="ManagedFolderInformation" type="t:ManagedFolderInformationType" minOccurs="0"/>
	std::optional<tEffectiveRights> EffectiveRights;
	std::optional<Enum::DistinguishedFolderIdNameType> DistinguishedFolderId;
	//<xs:element name="PolicyTag" type="t:RetentionTagType" minOccurs="0" />
	//<xs:element name="ArchiveTag" type="t:RetentionTagType" minOccurs="0" />
	//<xs:element name="ReplicaList" type="t:ArrayOfStringsType" minOccurs="0" />

	static sFolder create(const sShape&);
	protected:
	tBaseFolderType(const tBaseFolderType&) = default;
	tBaseFolderType(tBaseFolderType&&) noexcept = default;
	~tBaseFolderType() = default; ///< Abstract class, only available to derived classes
};

/**
 * Types.xsd:
 */
struct GX_EXPORT tFieldURI {
	using SMEntry = std::pair<const char*, uint64_t>;

	static constexpr char NAME[] = "FieldURI";

	tFieldURI(const tinyxml2::XMLElement *);
	explicit tFieldURI(std::string);

	void tags(sShape&, bool=true) const;
	proptag_t tag(const sGetNameId &) const;

	std::string FieldURI; //Attribute

	//Types.xsd:402
	static std::unordered_multimap<std::string, proptag_t> tagMap; ///< Mapping for normal properties
	static std::unordered_multimap<std::string, std::pair<PROPERTY_NAME, proptype_t>> nameMap; ///< Mapping for named properties
	static std::array<SMEntry, 31> specialMap; ///< Mapping for special properties
};

/**
 * Types.xsd:1654
 */
struct GX_EXPORT tFileAttachment : public tAttachment {
	static constexpr char NAME[] = "FileAttachment";

	tFileAttachment() = default;
	tFileAttachment(const tinyxml2::XMLElement *);
	tFileAttachment(const sAttachmentId&, const sShape&);

	std::optional<bool> IsContactPhoto;
	std::optional<sBase64Binary> Content;

	std::vector<TAGGED_PROPVAL> props() const;
	void serialize(tinyxml2::XMLElement *) const;
};


/**
 * Types.xsd:1947
 */
struct GX_EXPORT tFindResponsePagingAttributes {
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<int> IndexedPagingOffset; // Attribute
	std::optional<int> NumeratorOffset; // Attribute
	std::optional<int> AbsoluteDenominator; // Attribute
	std::optional<bool> IncludesLastItemInRange; // Attribute
	std::optional<int> TotalItemsInView; // Attribute
};

/**
 * Types.xsd:1973
 */
struct GX_EXPORT tFindFolderParent : public tFindResponsePagingAttributes {
	std::vector<sFolder> Folders;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:5777
 */
struct GX_EXPORT tGroupedItems : public NS_Types {
	std::string GroupIndex;
	std::vector<sItem> Items;
	// <xs:element name="GroupSummary" type="t:GroupSummaryType" minOccurs="0" />

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:2345
 */
struct GX_EXPORT tFindItemParent : public tFindResponsePagingAttributes {
	std::vector<sItem> Items;
	std::optional<std::vector<tGroupedItems>> Groups;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:2436
 */
struct GX_EXPORT tFlagType : public NS_Types {
	static constexpr char NAME[] = "Flag";

	tFlagType(const tinyxml2::XMLElement *);
	tFlagType() = default;

	Enum::FlagStatusType FlagStatus;
	std::optional<time_point> StartDate;
	std::optional<time_point> DueDate;
	std::optional<time_point> CompleteDate;
	/*
	 * These two are not on the wire. MS-OXOFLAG has the dates twice. The
	 * members above are the day in the local time of the user,
	 * PidLidTaskStartDate and PidLidTaskDueDate. These two are its UTC
	 * instant, PidLidCommonStart and PidLidCommonEnd. A flag to write
	 * without these stores the values above in both places.
	 */
	std::optional<time_point> CommonStart, CommonEnd;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:4212
 */
struct GX_EXPORT tFractionalPageView final : public tBasePagingType {
	tFractionalPageView(const tinyxml2::XMLElement *);

	int Numerator; // Attribute
	int Denominator; // Attribute

	uint32_t offset(uint32_t) const override;
	void update(tFindResponsePagingAttributes&, uint32_t, uint32_t total) const override;
};


/**
 * Types.xsd:1108
 */
struct GX_EXPORT tIndexedFieldURI {
	static constexpr char NAME[] = "IndexedFieldURI";

	tIndexedFieldURI(const tinyxml2::XMLElement *);

	void tags(sShape&, bool=true) const;
	proptag_t tag(const sGetNameId &) const;

	std::string FieldURI; //Attribute
	std::string FieldIndex; //Attribute

	using UIKey = std::pair<std::string, std::string>;
	//Types.xsd:988
	static std::array<std::pair<UIKey, proptag_t>, 29> tagMap;
	static std::array<std::pair<UIKey, std::pair<PROPERTY_NAME, proptype_t>>, 25> nameMap;
};

/**
 * Types.xsd:4203
 */
struct GX_EXPORT tIndexedPageView final : public tBasePagingType {
	explicit tIndexedPageView(const tinyxml2::XMLElement *);

	uint32_t Offset; // Attribute
	Enum::IndexBasePointType BasePoint; // Attribute

	uint32_t offset(uint32_t) const override;
	void update(tFindResponsePagingAttributes&, uint32_t, uint32_t) const override;
};

/**
 * Types.xsd:1538
 */
struct GX_EXPORT tInternetMessageHeader : public NS_Types {
	static constexpr char NAME[] = "InternetMessageHeader";

	tInternetMessageHeader(const std::string_view&, const std::string_view&);

	std::string HeaderName;
	std::string content;

	static std::vector<tInternetMessageHeader> parse(const char *);

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:1165
 */
struct GX_EXPORT tPath : public std::variant<tExtendedFieldURI, tFieldURI, tIndexedFieldURI> {
	using Base = std::variant<tExtendedFieldURI, tFieldURI, tIndexedFieldURI>;

	explicit tPath(const tinyxml2::XMLElement *);
	explicit inline tPath(Base &&b) : Base(std::move(b)) {}

	void tags(sShape&, bool=true) const;
	proptag_t tag(const sGetNameId &) const;

	inline const Base &asVariant() const { return *this; }
};

/**
 * Types.xsd:6722
 */
struct GX_EXPORT tUserId {
	tUserId() = default;
	explicit tUserId(const tinyxml2::XMLElement *);

	//<xs:element name="SID" type="xs:string" minOccurs="0" maxOccurs="1" />
	std::optional<std::string> PrimarySmtpAddress;
	std::optional<std::string> DisplayName;
	std::optional<Enum::DistinguishedUserType> DistinguishedUser;
	//<xs:element name="ExternalUserIdentity" type="xs:string" minOccurs="0" maxOccurs="1" />

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6895
 */
struct GX_EXPORT tDelegatePermissions {
	tDelegatePermissions() = default;
	explicit tDelegatePermissions(const tinyxml2::XMLElement *);

	std::optional<Enum::DelegateFolderPermissionLevelType> CalendarFolderPermissionLevel;
	std::optional<Enum::DelegateFolderPermissionLevelType> TasksFolderPermissionLevel;
	std::optional<Enum::DelegateFolderPermissionLevelType> InboxFolderPermissionLevel;
	std::optional<Enum::DelegateFolderPermissionLevelType> ContactsFolderPermissionLevel;
	std::optional<Enum::DelegateFolderPermissionLevelType> NotesFolderPermissionLevel;
	std::optional<Enum::DelegateFolderPermissionLevelType> JournalFolderPermissionLevel;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6909
 */
struct GX_EXPORT tDelegateUser {
	tDelegateUser() = default;
	explicit tDelegateUser(const tinyxml2::XMLElement *);

	tUserId UserId;
	std::optional<tDelegatePermissions> DelegatePermissions;
	std::optional<bool> ViewPrivateItems;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6773
 */
struct GX_EXPORT tBasePermission : public NS_Types {
	tBasePermission() = default;
	explicit tBasePermission(const TPROPVAL_ARRAY&);
	explicit tBasePermission(const tinyxml2::XMLElement *);

	tUserId UserId;
	std::optional<bool> CanCreateItems;
	std::optional<bool> CanCreateSubFolders;
	std::optional<bool> IsFolderOwner;
	std::optional<bool> IsFolderVisible;
	std::optional<bool> IsFolderContact;
	std::optional<Enum::PermissionActionType> EditItems;
	std::optional<Enum::PermissionActionType> DeleteItems;

	void serialize(tinyxml2::XMLElement *) const;
	PERMISSION_DATA write(uint32_t) const;

	static const std::array<uint32_t, 11> profileTable;
	static constexpr size_t profiles = 9;
	static constexpr size_t calendarProfiles = 11;
};

/**
 * Types.xsd:6803
 */
struct GX_EXPORT tCalendarPermission: public tBasePermission {
	static constexpr char NAME[] = "CalendarPermission";

	tCalendarPermission() = default;
	explicit tCalendarPermission(const TPROPVAL_ARRAY&);
	explicit tCalendarPermission(const tinyxml2::XMLElement *);

	std::optional<Enum::CalendarPermissionReadAccessType> ReadItems;
	Enum::CalendarPermissionLevelType CalendarPermissionLevel;

	PERMISSION_DATA write() const;
	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6789
 */
struct GX_EXPORT tPermission: public tBasePermission {
	static constexpr char NAME[] = "Permission";

	tPermission() = default;
	explicit tPermission(const TPROPVAL_ARRAY&);
	explicit tPermission(const tinyxml2::XMLElement *);

	std::optional<Enum::PermissionReadAccessType> ReadItems;
	Enum::PermissionLevelType PermissionLevel;

	PERMISSION_DATA write() const;
	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6864
 */
struct GX_EXPORT tCalendarPermissionSet : public NS_Types {
	tCalendarPermissionSet() = default;
	explicit tCalendarPermissionSet(const tinyxml2::XMLElement *);
	explicit tCalendarPermissionSet(const TARRAY_SET&);

	std::vector<tCalendarPermission> CalendarPermissions;
	//std::optional<std::vector<aUnknownEntry>> UnknownEntries;

	std::vector<PERMISSION_DATA> write() const;
	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6854
 */
struct GX_EXPORT tPermissionSet : public NS_Types {
	tPermissionSet() = default;
	explicit tPermissionSet(const tinyxml2::XMLElement *);
	explicit tPermissionSet(const TARRAY_SET&);

	std::vector<tPermission> Permissions;
	//std::optional<std::vector<aUnknownEntry>> UnknownEntries;

	std::vector<PERMISSION_DATA> write() const;
	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:5992
 */
struct GX_EXPORT tFieldOrder {
	explicit tFieldOrder(const tinyxml2::XMLElement *);

	static SORTORDER_SET* build(const std::vector<tFieldOrder>&, const sGetNameId&);

	tPath fieldURI;
	Enum::SortDirectionType Order; //Attribute;
};

/**
 * Types.xsd:2019
 */
struct GX_EXPORT tFolderType : public tBaseFolderType {
	static constexpr char NAME[] = "Folder";

	using tBaseFolderType::tBaseFolderType; // Construct from XML
	explicit tFolderType(const sShape&);

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tPermissionSet> PermissionSet;
	std::optional<int32_t> UnreadCount;
};

/**
 * Types.xsd:2031
 */
struct GX_EXPORT tCalendarFolderType : public tBaseFolderType {
	static constexpr char NAME[] = "CalendarFolder";

	using tBaseFolderType::tBaseFolderType;

	std::optional<tCalendarPermissionSet> PermissionSet;

	//<xs:element name="SharingEffectiveRights" type="t:CalendarPermissionReadAccessType" minOccurs="0"/>

	void serialize(tinyxml2::XMLElement *) const;

};

/**
 * Types.xsd:1386
 */
struct GX_EXPORT tChangeDescription {
	struct GX_EXPORT Field {
		using FieldConv = void (*)(const tinyxml2::XMLElement *, sShape &);

		FieldConv conv;
		const char* type = nullptr;
	};

	explicit tChangeDescription(const tinyxml2::XMLElement *);

	tPath fieldURI;

	static const Field* find(const char*, const char*);
	template<typename T>
	static TAGGED_PROPVAL mkProp(proptag_t, const T &);
	static void convProp(const char *, const char *, const tinyxml2::XMLElement *, sShape &);

	static void convBool(proptag_t, const tinyxml2::XMLElement *, sShape &);
	static void convBool(const PROPERTY_NAME &, const tinyxml2::XMLElement *, sShape &);
	static void convDate(proptag_t, const tinyxml2::XMLElement *, sShape &);
	static void convDate(const PROPERTY_NAME &, const tinyxml2::XMLElement *, sShape &);
	static void convText(proptag_t, const tinyxml2::XMLElement *, sShape &);
	static void convText(const PROPERTY_NAME &, const tinyxml2::XMLElement *, sShape &);
	static void convTzAttr(const PROPERTY_NAME &, const tinyxml2::XMLElement *, sShape &);
	static void convInt32(const PROPERTY_NAME &, const tinyxml2::XMLElement *, sShape &);
	static void convPercentComplete(const tinyxml2::XMLElement *, sShape &);
	template<typename ET, typename PT=uint32_t>
	static void convEnumIndex(proptag_t, const tinyxml2::XMLElement *, sShape &);
	template<typename ET, typename PT=uint32_t>
	static void convEnumIndex(const PROPERTY_NAME &, const tinyxml2::XMLElement *, sShape &);
	static void convStrArray(proptag_t, const tinyxml2::XMLElement *, sShape &);
	static void convStrArray(const PROPERTY_NAME &, const tinyxml2::XMLElement *, sShape &);
	static void convFlag(const tinyxml2::XMLElement *, sShape &);
	static void convSensitivity(const tinyxml2::XMLElement *, sShape &);
	static void convUID(const tinyxml2::XMLElement *, sShape &);
	static void convBody(const tinyxml2::XMLElement *, sShape &);

	static std::array<const char*, 15> itemTypes;
	static std::array<const char*, 5> folderTypes;
	static std::unordered_multimap<std::string, Field> fields;
};

/**
 * Types.xsd:1486
 *
 * TODO: implement functionality
 */
struct GX_EXPORT tAppendToFolderField : public tChangeDescription {
	static constexpr char NAME[] = "AppendToFolderField";

	using tChangeDescription::tChangeDescription;
};

/**
 * Types.xsd:1462
 *
 * TODO: implement functionality
 */
struct GX_EXPORT tAppendToItemField : public tChangeDescription {
	static constexpr char NAME[] = "AppendToItemField";

	using tChangeDescription::tChangeDescription;
};

/**
 * Types.xsd:6939
 */
struct GX_EXPORT tConflictResults {
	int Count = 0;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:2064
 */
struct GX_EXPORT tContactsFolderType : public tBaseFolderType {
	static constexpr char NAME[] = "ContactsFolder";

	using tBaseFolderType::tBaseFolderType;

	void serialize(tinyxml2::XMLElement *) const;

	//<xs:element name="SharingEffectiveRights" type="t:PermissionReadAccessType" minOccurs="0"/>
	std::optional<tPermissionSet> PermissionSet;
	//<xs:element name="SourceId" type="xs:string" minOccurs="0"/>
	//<xs:element name="AccountName" type="xs:string" minOccurs="0"/>
};

/**
 * Types.xsd:1454
 */
struct GX_EXPORT tDeleteFolderField : public tChangeDescription {
	static constexpr char NAME[] = "DeleteFolderField";

	using tChangeDescription::tChangeDescription;
};

/**
 * Types.xsd:1447
 */
struct GX_EXPORT tDeleteItemField : public tChangeDescription {
	static constexpr char NAME[] = "DeleteItemField";

	using tChangeDescription::tChangeDescription;
};

/**
 * Types.xsd:2078
 */
struct GX_EXPORT tSearchFolderType : public tBaseFolderType {
	static constexpr char NAME[] = "SearchFolder";

	using tBaseFolderType::tBaseFolderType;

	//void serialize(tinyxml2::XMLElement *) const;

	//<xs:element name="SearchParameters" type="t:SearchParametersType" minOccurs="0" />

};

/**
 * Types.xsd:2128
 */
struct GX_EXPORT tItemId : public tBaseItemId {
	static constexpr char NAME[] = "ItemId";

	using tBaseItemId::tBaseItemId;
};

ALIAS(tItemId, OldItemId);

/**
 * Types.xsd:6028
 */
struct GX_EXPORT tBaseObjectChangedEvent : public NS_Types {
	tBaseObjectChangedEvent(const sTimePoint&, std::variant<tFolderId, tItemId>&&, tFolderId&&);

	sTimePoint TimeStamp;
	std::variant<tFolderId, tItemId> objectId;
	tFolderId ParentFolderId;

	void serialize(tinyxml2::XMLElement *) const;
};

ALIAS(tBaseObjectChangedEvent, CreatedEvent);
ALIAS(tBaseObjectChangedEvent, DeletedEvent);
//ALIAS(tBaseObjectChangedEvent, FreeBusyChangedEvent);
ALIAS(tBaseObjectChangedEvent, NewMailEvent);

/**
 * Types.xsd:6043
 */
struct GX_EXPORT tModifiedEvent : public tBaseObjectChangedEvent {
	static constexpr char NAME[] = "ModifiedEvent";

	using tBaseObjectChangedEvent::tBaseObjectChangedEvent;

	std::optional<int32_t> UnreadCount;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6053
 */
struct GX_EXPORT tMovedCopiedEvent : public tBaseObjectChangedEvent {
	tMovedCopiedEvent(const sTimePoint&, std::variant<tFolderId, tItemId>&&, tFolderId&&, std::variant<aOldFolderId, aOldItemId>&&, tFolderId&&);

	std::variant<aOldFolderId, aOldItemId> oldObjectId;
	tFolderId OldParentFolderId;

	void serialize(tinyxml2::XMLElement *) const;
};

ALIAS(tMovedCopiedEvent, CopiedEvent);
ALIAS(tMovedCopiedEvent, MovedEvent);

/**
 * Types.xsd:396
 */
struct GX_EXPORT tSingleRecipient {
	tSingleRecipient() = default;
	explicit tSingleRecipient(const tinyxml2::XMLElement *);

	tEmailAddressType Mailbox;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:4419
 */
struct GX_EXPORT tAttendee : public NS_Types {
	static constexpr char NAME[] = "Attendee";

	tEmailAddressType Mailbox;
	std::optional<Enum::ResponseTypeType> ResponseType;
	std::optional<time_point> LastResponseTime{}, ProposedStart{}, ProposedEnd{};

	void serialize(tinyxml2::XMLElement *) const;
	bool addressable() const { return Mailbox.addressable(); }

	tAttendee() = default;
	explicit tAttendee(const TPROPVAL_ARRAY&);
	explicit tAttendee(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4529
 */
struct GX_EXPORT tRecurrencePatternBase  : public NS_Types {
// <xs:complexType name="RecurrencePatternBaseType" abstract="true" />
};

/**
 * Types.xsd:4531
 */
struct GX_EXPORT tIntervalRecurrencePatternBase : public tRecurrencePatternBase {
	int Interval;

	void serialize(tinyxml2::XMLElement *) const;

	tIntervalRecurrencePatternBase() = default;
	explicit tIntervalRecurrencePatternBase(const int& i) : Interval(i) {}
	explicit tIntervalRecurrencePatternBase(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4577
 *
 * @Interval: Years between occurrences (not in the XML type)
 */
struct GX_EXPORT tRelativeYearlyRecurrencePattern : public tRecurrencePatternBase {
	static constexpr char NAME[] = "RelativeYearlyRecurrence";

	std::string DaysOfWeek;
	Enum::DayOfWeekIndexType DayOfWeekIndex;
	Enum::MonthNamesType Month;
	int Interval = 1;

	void serialize(tinyxml2::XMLElement *) const;

	tRelativeYearlyRecurrencePattern() = default;
	explicit tRelativeYearlyRecurrencePattern(const std::string& dow,
		const Enum::DayOfWeekIndexType& dowi, const Enum::MonthNamesType& mnt) :
		DaysOfWeek(dow), DayOfWeekIndex(dowi), Month(mnt) {};
	explicit tRelativeYearlyRecurrencePattern(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4589
 *
 * @Interval: Years between occurrences (not in the XML type)
 */
struct GX_EXPORT tAbsoluteYearlyRecurrencePattern : public tRecurrencePatternBase {
	static constexpr char NAME[] = "AbsoluteYearlyRecurrence";

	int DayOfMonth;
	Enum::MonthNamesType Month;
	int Interval = 1;

	void serialize(tinyxml2::XMLElement *) const;

	tAbsoluteYearlyRecurrencePattern() = default;
	explicit tAbsoluteYearlyRecurrencePattern(const int& dom, const Enum::MonthNamesType& mnt) :
		DayOfMonth(dom), Month(mnt) {};
	explicit tAbsoluteYearlyRecurrencePattern(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4600
 */
struct GX_EXPORT tRelativeMonthlyRecurrencePattern :
    public tIntervalRecurrencePatternBase {
	static constexpr char NAME[] = "RelativeMonthlyRecurrence";

	std::string DaysOfWeek;
	Enum::DayOfWeekIndexType DayOfWeekIndex;

	void serialize(tinyxml2::XMLElement *) const;

	using tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase;
	tRelativeMonthlyRecurrencePattern() = default;
	explicit tRelativeMonthlyRecurrencePattern(const int& i, const std::string& dow, const Enum::DayOfWeekIndexType& dowi) :
		tIntervalRecurrencePatternBase(i), DaysOfWeek(dow), DayOfWeekIndex(dowi) {};
	explicit tRelativeMonthlyRecurrencePattern(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4611
 */
struct GX_EXPORT tAbsoluteMonthlyRecurrencePattern :
    public tIntervalRecurrencePatternBase {
	static constexpr char NAME[] = "AbsoluteMonthlyRecurrence";
	int DayOfMonth;

	void serialize(tinyxml2::XMLElement *) const;

	using tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase;
	tAbsoluteMonthlyRecurrencePattern() = default;
	explicit tAbsoluteMonthlyRecurrencePattern(const int& i, const int& dom) :
		tIntervalRecurrencePatternBase(i), DayOfMonth(dom) {};
	explicit tAbsoluteMonthlyRecurrencePattern(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4621
 */
struct GX_EXPORT tWeeklyRecurrencePattern : public tIntervalRecurrencePatternBase {
	static constexpr char NAME[] = "WeeklyRecurrence";

	std::string DaysOfWeek;
	std::optional<Enum::DayOfWeekType> FirstDayOfWeek;

	void serialize(tinyxml2::XMLElement *) const;

	using tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase;
	tWeeklyRecurrencePattern() = default;
	explicit tWeeklyRecurrencePattern(const int& i, const std::string& dow, const Enum::DayOfWeekType& fdow) :
		tIntervalRecurrencePatternBase(i), DaysOfWeek(dow), FirstDayOfWeek(fdow) {};
	explicit tWeeklyRecurrencePattern(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4632
 */
struct GX_EXPORT tDailyRecurrencePattern : public tIntervalRecurrencePatternBase {
	static constexpr char NAME[] = "DailyRecurrence";

	void serialize(tinyxml2::XMLElement *) const;

	using tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase;
	tDailyRecurrencePattern() = default;
	explicit tDailyRecurrencePattern(const int& i) : tIntervalRecurrencePatternBase(i) {};
};

/**
 * Types.xsd:4545
 * <xs:complexType name="RegeneratingPatternBaseType" abstract="true">
 */
struct GX_EXPORT tRegeneratingPatternBase : public tIntervalRecurrencePatternBase {
	using tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase;
};

/**
 * Types.xsd:4551
 */
struct GX_EXPORT tDailyRegeneratingPattern : public tIntervalRecurrencePatternBase {
	static constexpr char NAME[] = "DailyRegeneration";

	using tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase;
};

/**
 * Types.xsd:4551
 */
struct GX_EXPORT tWeeklyRegeneratingPattern : public tIntervalRecurrencePatternBase {
	static constexpr char NAME[] = "WeeklyRegeneration";

	using tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase;
};

/**
 * Types.xsd:4551
 */
struct GX_EXPORT tMonthlyRegeneratingPattern : public tIntervalRecurrencePatternBase {
	static constexpr char NAME[] = "MonthlyRegeneration";

	using tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase;
};

/**
 * Types.xsd:4551
 */
struct GX_EXPORT tYearlyRegeneratingPattern : public tIntervalRecurrencePatternBase {
	static constexpr char NAME[] = "YearlyRegeneration";

	using tIntervalRecurrencePatternBase::tIntervalRecurrencePatternBase;
};
/**
 * Types.xsd:4848
 */
// using tRecurrencePattern = std::variant<
// 	tRelativeYearlyRecurrencePattern,
// 	tAbsoluteYearlyRecurrencePattern,
// 	tRelativeMonthlyRecurrencePattern,
// 	tAbsoluteMonthlyRecurrencePattern,
// 	tWeeklyRecurrencePattern,
// 	tDailyRecurrencePattern
// >;

/**
 * Types.xsd:4861
 */
using tRecurrencePattern = std::variant<
	tRelativeYearlyRecurrencePattern,
	tAbsoluteYearlyRecurrencePattern,
	tRelativeMonthlyRecurrencePattern,
	tAbsoluteMonthlyRecurrencePattern,
	tWeeklyRecurrencePattern,
	tDailyRecurrencePattern,
	tDailyRegeneratingPattern,
	tWeeklyRegeneratingPattern,
	tMonthlyRegeneratingPattern,
	tYearlyRegeneratingPattern
>;

/**
 * Types.xsd:4814
 */
struct GX_EXPORT tRecurrenceRangeBase : public NS_Types {
	time_point StartDate{};
	std::optional<int32_t> StartDateZone; ///< zone offset of StartDate (minutes east of UTC)

	void serialize(tinyxml2::XMLElement *) const;

	tRecurrenceRangeBase() = default;
	explicit tRecurrenceRangeBase(time_point sd) : StartDate(sd) {}
	explicit tRecurrenceRangeBase(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4820
 */
struct GX_EXPORT tNoEndRecurrenceRange : public tRecurrenceRangeBase {
	static constexpr char NAME[] = "NoEndRecurrence";

	void serialize(tinyxml2::XMLElement *) const;

	using tRecurrenceRangeBase::tRecurrenceRangeBase;
	tNoEndRecurrenceRange() = default;
	explicit tNoEndRecurrenceRange(time_point sd) : tRecurrenceRangeBase(sd) {}
	explicit tNoEndRecurrenceRange(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4826
 */
struct GX_EXPORT tEndDateRecurrenceRange : public tRecurrenceRangeBase {
	static constexpr char NAME[] = "EndDateRecurrence";

	void serialize(tinyxml2::XMLElement *) const;

	time_point EndDate{};
	std::optional<int32_t> EndDateZone; ///< zone offset of EndDate (minutes east of UTC)

	using tRecurrenceRangeBase::tRecurrenceRangeBase;
	tEndDateRecurrenceRange() = default;
	explicit tEndDateRecurrenceRange(time_point sd, time_point ed) :
		tRecurrenceRangeBase(sd), EndDate(ed) {};
	explicit tEndDateRecurrenceRange(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4836
 */
struct GX_EXPORT tNumberedRecurrenceRange : public tRecurrenceRangeBase {
	static constexpr char NAME[] = "NumberedRecurrence";

	void serialize(tinyxml2::XMLElement *) const;

	int NumberOfOccurrences;

	using tRecurrenceRangeBase::tRecurrenceRangeBase;
	tNumberedRecurrenceRange() = default;
	explicit tNumberedRecurrenceRange(time_point sd, int noo) :
		tRecurrenceRangeBase(sd), NumberOfOccurrences(noo) {};
	explicit tNumberedRecurrenceRange(const tinyxml2::XMLElement *);
};

/**
 * Types.xsd:4878
 */
using tRecurrenceRange = std::variant<
	tNoEndRecurrenceRange,
	tEndDateRecurrenceRange,
	tNumberedRecurrenceRange
>;

/**
 * Types.xsd:4888
 */
struct GX_EXPORT tRecurrenceType {
	tRecurrencePattern RecurrencePattern;
	tRecurrenceRange RecurrenceRange;

	tRecurrenceType() = default;
	explicit tRecurrenceType(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	void shift(int);
	std::optional<int32_t> startDateZone() const;
	bool weeklyOn(int) const;
	void zone(int32_t);
};

/**
 * One part of an update that is no single property. The front end fills
 * it before the core reads it. A front end whose input is validated
 * where it is used does not throw while it fills: it keeps the input
 * error in `bad`, and the core raises it at the place of use.
 *
 * @value: Engaged if the update names this part
 * @bad:   Input error found while value was being filled
 */
template<typename T> struct sUpdatePart {
	std::optional<T> value;
	std::exception_ptr bad;

	explicit operator bool() const { return value.has_value(); }
	void raise() const { if (bad) std::rethrow_exception(bad); }
};

/**
 * Parts of an update that are no single property
 */
struct GX_EXPORT sShapeUpdate {
	sUpdatePart<tRecurrenceType> recurrence;
	sUpdatePart<tFlagType> flag;
	/* 0 required/To, 1 optional/Cc, 2 resource/Bcc. Set and empty clears. */
	sUpdatePart<std::vector<tAttendee>> attendees[3];
	sUpdatePart<std::vector<tEmailAddressType>> recipients[3];
	sUpdatePart<tPermissionSet> permissionSet;
	sUpdatePart<tCalendarPermissionSet> calendarPermissionSet;
};

/**
 * @brief      Time zone that a request expresses recurrence patterns in
 *
 * Recurrence patterns and ranges carry no time zone of their own. In a
 * request, they are taken relative to the TimeZoneContext, or UTC if there
 * is none, and converted to the time zone of the calendar item. Responses
 * return them in the item's time zone.
 */
struct GX_EXPORT sRecurrenceFrame {
	std::optional<TZDEF> tz; ///< Zone from TimeZoneContext
	int32_t bias = 0; ///< Fixed offset (minutes east of UTC) if no TZDEF
	bool item_local = false; ///< Client works in the item's time zone

	int32_t offset(time_t) const;
};

/**
 * Types.xsd:4904
 */
struct GX_EXPORT tOccurrenceInfoType : public NS_Types {
	static constexpr char NAME[] = "Occurrence";

	sOccurrenceId ItemId;
	time_point Start{}, End{}, OriginalStart{};

	void serialize(tinyxml2::XMLElement *) const;

	tOccurrenceInfoType(const sOccurrenceId id, time_point s, time_point e, time_point os) :
		ItemId(id), Start(s), End(e), OriginalStart(os) {};
};

/**
 * Abbreviated calendar item for ConflictingMeetings/AdjacentMeetings
 */
struct GX_EXPORT tConflictingMeeting : public NS_Types {
	static constexpr char NAME[] = "CalendarItem";

	explicit tConflictingMeeting(const freebusy_event &);

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tItemId> ItemId;
	std::optional<std::string> Subject;
	sTimePoint Start, End;
	Enum::LegacyFreeBusyType LegacyFreeBusyStatus;
	std::optional<std::string> Location;
	std::string uid; ///< not serialized, used to look up ItemId
};

/**
 * Types.xsd:4437
 */
struct GX_EXPORT tOccurrenceItemId {
	static constexpr char NAME[] = "OccurrenceItemId";

	explicit tOccurrenceItemId(const tinyxml2::XMLElement *);

	sBase64Binary RecurringMasterId;  // Attribute
	std::optional<sBase64Binary> ChangeKey;  // Attribute
	uint32_t InstanceIndex;  // Attribute
};

/**
 * Types.xsd:4447
 */
struct GX_EXPORT tRecurringMasterItemId {
	static constexpr char NAME[] = "RecurringMasterItemId";

	explicit tRecurringMasterItemId(const tinyxml2::XMLElement *);

	sBase64Binary OccurrenceId;  // Attribute
	std::optional<sBase64Binary> ChangeKey;  // Attribute
};

/**
 * @brief Variant of different id types.
 *
 * Not explicetly defined by the specification, but used multiple times.
 * Provides commonly used functionality for conversion.
 */
struct GX_EXPORT sBaseItemId :
    public std::variant<tItemId, tOccurrenceItemId, tRecurringMasterItemId> {
	using Base = std::variant<tItemId, tOccurrenceItemId, tRecurringMasterItemId>;

	explicit sBaseItemId(const tinyxml2::XMLElement *);
	explicit inline sBaseItemId(Base &&b) : Base(std::move(b)) {}

	tItemId itemId() const;
	bool isOccurrence() const;

	constexpr const Base &asVariant() const { return *this; }
	template<typename T> constexpr bool holds_alternative() const {return std::holds_alternative<T>(asVariant());}
};

/**
 * Types.xsd:4919
 */
struct GX_EXPORT tDeletedOccurrenceInfoType : public NS_Types {
	static constexpr char NAME[] = "DeletedOccurrence";

	time_point Start{};

	void serialize(tinyxml2::XMLElement *) const;

	tDeletedOccurrenceInfoType(time_point s) : Start(s) {}
};

/**
 * Types.xsd:4895
 */
struct GX_EXPORT tTaskRecurrence {
	// tTaskRecurrencePattern TaskRecurrencePattern;
	tRecurrencePattern TaskRecurrencePattern;
	tRecurrenceRange RecurrenceRange;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:2353
 */
struct GX_EXPORT tItem : public NS_Types {
	static constexpr char NAME[] = "Item";

	tItem() = default;
	explicit tItem(const sShape&);
	explicit tItem(const tinyxml2::XMLElement *);

	bool Redacted = false; ///< Reader got only a part, internal
	std::optional<sBase64Binary> MimeContent; ///< exmdb::read_message
	std::optional<tItemId> ItemId; ///< PR_ENTRYID+PR_CHANGEKEY
	std::optional<tFolderId> ParentFolderId; ///< PR_PARENT_ENTRYID
	std::optional<std::string> ItemClass; ///< PR_MESSAGE_CLASS
	std::optional<std::string> Subject; ///< PR_SUBJECT
	std::optional<Enum::SensitivityChoicesType> Sensitivity; ///< PR_SENSITIVITY
	std::optional<tBody> Body; ///< PR_BODY or PR_HTML
	std::optional<std::vector<sAttachment>> Attachments;
	std::optional<sTimePoint> DateTimeReceived; ///< PR_MESSAGE_DELIVERY_TIME
	std::optional<int32_t> Size; ///< PR_MESSAGE_SIZE_EXTENDED
	std::optional<std::vector<sString>> Categories; ///< Named property "PS_PUBLIC_STRINGS:Keywords:PT_MV_UNICODE"
	std::optional<Enum::ImportanceChoicesType> Importance; ///< PR_IMPORTANCE
	std::optional<std::string> InReplyTo; ///< PR_IN_REPLY_TO_ID
	std::optional<bool> IsSubmitted;
	std::optional<bool> IsDraft;
	std::optional<bool> IsFromMe;
	std::optional<bool> IsResend;
	std::optional<bool> IsUnmodified;
	std::optional<std::vector<tInternetMessageHeader>> InternetMessageHeaders;
	std::optional<sTimePoint> DateTimeSent;
	std::optional<sTimePoint> DateTimeCreated;
	std::optional<tResponseObjects> ResponseObjects;
	std::optional<time_point> ReminderDueBy;
	std::optional<bool> ReminderIsSet;
	//std::optional<time_point> ReminderNextTime;
	std::optional<int32_t> ReminderMinutesBeforeStart;
	std::optional<std::string> DisplayCc;
	std::optional<std::string> DisplayTo;
	std::optional<std::string> DisplayBcc;
	std::optional<bool> HasAttachments;
	std::vector<tExtendedProperty> ExtendedProperty;
	std::optional<std::string> Culture;
	std::optional<tEffectiveRights> EffectiveRights;
	std::optional<std::string> LastModifiedName;
	std::optional<sTimePoint> LastModifiedTime;
	std::optional<bool> IsAssociated;
	//<xs:element name="WebClientReadFormQueryString" type="xs:string" minOccurs="0" />
	//<xs:element name="WebClientEditFormQueryString" type="xs:string" minOccurs="0" />
	std::optional<tItemId> ConversationId;
	std::optional<tBody> UniqueBody;
	std::optional<tFlagType> Flag;
	std::optional<sBase64Binary> StoreEntryId;
	//<xs:element name="InstanceKey" type="xs:base64Binary" minOccurs="0" />
	//<xs:element name="NormalizedBody" type="t:BodyType" minOccurs="0"/>
	//<xs:element name="EntityExtractionResult" type="t:EntityExtractionResultType" minOccurs="0" />
	//<xs:element name="PolicyTag" type="t:RetentionTagType" minOccurs="0" />
	//<xs:element name="ArchiveTag" type="t:RetentionTagType" minOccurs="0" />
	//<xs:element name="RetentionDate" type="xs:dateTime" minOccurs="0" />
	std::optional<std::string> Preview;
	//<xs:element name="RightsManagementLicenseData" type="t:RightsManagementLicenseDataType" minOccurs="0" />
	//<xs:element name="PredictedActionReasons" type="t:NonEmptyArrayOfPredictedActionReasonType" minOccurs="0" />
	//<xs:element name="IsClutter" type="xs:boolean" minOccurs="0" />
	//<xs:element name="BlockStatus" type="xs:boolean" minOccurs="0" />
	//<xs:element name="HasBlockedImages" type="xs:boolean" minOccurs="0" />
	std::optional<tBody> TextBody;
	std::optional<std::string> IconIndex; ///< PR_ICON_INDEX
	std::optional<sBase64Binary> SearchKey; ///< PR_SEARCH_KEY
	std::optional<int64_t> SortKey; ///< Only set by ExecuteSearch
	//<xs:element name="Hashtags" type="t:ArrayOfStringsType" minOccurs="0" />
	//<xs:element name="Mentions" type="t:ArrayOfRecipientsType" minOccurs="0" />
	//<xs:element name="MentionedMe" type="xs:boolean" minOccurs="0" />
	//<xs:element name="MentionsPreview" type="t:MentionsPreviewType" minOccurs="0" />
	//<xs:element name="MentionsEx" type="t:NonEmptyArrayOfMentionActionsType" minOccurs="0" />
	//<xs:element name="AppliedHashtags" type="t:NonEmptyArrayOfAppliedHashtagType" minOccurs="0" />
	//<xs:element name="AppliedHashtagsPreview" type="t:AppliedHashtagsPreviewType" minOccurs="0" />
	//<xs:element name="Likes" type="t:NonEmptyArrayOfLikeType" minOccurs="0" />
	//<xs:element name="LikesPreview" type="t:LikesPreviewType" minOccurs="0" />
	//<xs:element name="PendingSocialActivityTagIds" type="t:ArrayOfStringsType" minOccurs="0" />
	//<xs:element name="AtAllMention" type="xs:boolean" minOccurs="0" />
	//<xs:element name="CanDelete" type="xs:boolean" minOccurs="0" />
	//<xs:element name="InferenceClassification" type="t:InferenceClassificationType" minOccurs="0" />

	void serialize(tinyxml2::XMLElement *) const;

	static sItem create(const sShape&);
	void update(const sShape&);
};

/**
 * Types.xsd:4093
 */
struct GX_EXPORT tTask : public tItem {
	static constexpr char NAME[] = "Task";

	tTask() = default;
	explicit tTask(const sShape&);
	explicit tTask(const tinyxml2::XMLElement *);
	void update(const sShape&);

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<int> ActualWork; // 0 <= ActualWork < 0x5AE980DF
	std::optional<time_point> AssignedTime, CompleteDate, DueDate, StartDate;
	std::optional<std::string> BillingInformation;
	std::optional<int> ChangeCount;
	std::optional<std::vector<std::string>> Companies;
	std::optional<std::vector<std::string>> Contacts;
	// <xs:element name="DelegationState" type="t:TaskDelegateStateType" minOccurs="0" />
	std::optional<std::string> Delegator;
	std::optional<int> IsAssignmentEditable;
	std::optional<bool> IsComplete;
	std::optional<bool> IsRecurring;
	std::optional<bool> IsTeamTask;
	std::optional<std::string> Mileage;
	std::optional<std::string> Owner;
	std::optional<double> PercentComplete;
	std::optional<tTaskRecurrence> Recurrence;
	std::optional<Enum::TaskStatusType> Status;
	std::optional<std::string> StatusDescription;
	std::optional<int> TotalWork; // 0 <= TotalWork < 0x5AE980DF
};

/**
 * @brief      Status, percentage and completion of a task
 *
 * Exchange keeps them in step whenever one of them is set, in the
 * order the fields arrive.
 */
struct GX_EXPORT sTaskState {
	void setPercent(double);
	void setStatus(uint32_t);
	void setCompleteDate(uint64_t);
	void write(sShape &) const;

	uint32_t status = 0; ///< PidLidTaskStatus
	double percent = 0; ///< PidLidPercentComplete, 0.0 to 1.0
	std::optional<uint64_t> completed; ///< PidLidTaskDateCompleted

	private:
	void settle();
};

/**
 * @brief      TimeZoneDefinitionType
 *
 * Only the Id attribute is read from requests. Responses carry the
 * periods and transitions when the rules are known.
 */
struct GX_EXPORT tTimeZoneDefinition {
	explicit tTimeZoneDefinition(const tinyxml2::XMLElement *);
	explicit inline tTimeZoneDefinition(std::string_view id) : Id(id) {}

	void serialize(tinyxml2::XMLElement *) const;
	static bool usable(const std::vector<TZRULE> &);

	std::string Id;
	std::vector<TZRULE> rules;
};


/**
 * Full time zone definition as returned by GetServerTimeZones
 *
 * Types.xsd:6444
 */
struct GX_EXPORT tServerTimeZone : public NS_Types {
	static constexpr char NAME[] = "TimeZoneDefinition";

	tServerTimeZone(TZDEF &&, bool);

	void serialize(tinyxml2::XMLElement *) const;

	TZDEF tz;
	bool full = true;
};

/**
 * @brief      Support struct to reduce redundancy
 *
 * Bundles overlapping properties and functionality of tCalendarItem and
 * tMeetingRequestMessage.
 */
struct GX_EXPORT sCalendarMeetingRequestCommon {
	sCalendarMeetingRequestCommon() = default;
	explicit sCalendarMeetingRequestCommon(const tinyxml2::XMLElement *);

	void update(const sShape &);

	void timezoneId(std::string_view, bool=true, bool=true);
	void timezoneRules(const TZDEF *, const TZDEF *);
	void firstLastOccurrence(const TAGGED_PROPVAL &, const APPOINTMENT_RECUR_PAT &, const BINARY *, const uint64_t *);
	void loadConflicts(const char *, const char *, const char *, const BINARY *, time_t, time_t);
	const std::string &timezoneId() const;

	//<!-- Single and Occurrence only -->
	std::optional<sTimePoint> Start;
	std::optional<sTimePoint> End;

	// <!-- Occurrence only -->
	std::optional<time_point> OriginalStart;
	std::optional<bool> IsAllDayEvent;
	std::optional<Enum::LegacyFreeBusyType> LegacyFreeBusyStatus;
	std::optional<std::string> Location;

	std::optional<std::string> When;
	std::optional<bool> IsMeeting;
	std::optional<bool> IsCancelled;
	std::optional<bool> IsRecurring;
	std::optional<bool> MeetingRequestWasSent;
	std::optional<Enum::CalendarItemTypeType> CalendarItemType;
	std::optional<bool> IsResponseRequested;
	std::optional<Enum::ResponseTypeType> MyResponseType;
	std::optional<tSingleRecipient> Organizer;
	std::optional<std::vector<tAttendee>> RequiredAttendees;
	std::optional<std::vector<tAttendee>> OptionalAttendees;
	std::optional<std::vector<tAttendee>> Resources;

	std::optional<int32_t> ConflictingMeetingCount;
	std::optional<int32_t> AdjacentMeetingCount;
	std::optional<std::vector<tConflictingMeeting>> ConflictingMeetings;
	std::optional<std::vector<tConflictingMeeting>> AdjacentMeetings;

	// <!-- Recurrence specific data, only valid if CalendarItemType is RecurringMaster -->
	std::optional<tRecurrenceType> Recurrence;
	std::optional<tOccurrenceInfoType> FirstOccurrence;
	std::optional<tOccurrenceInfoType> LastOccurrence;

	std::optional<std::vector<tOccurrenceInfoType>> ModifiedOccurrences;
	std::optional<std::vector<tDeletedOccurrenceInfoType>> DeletedOccurrences;

	// <xs:element name="MeetingTimeZone" type="t:TimeZoneType" minOccurs="0"/>
	std::optional<tTimeZoneDefinition> StartTimeZone;
	std::optional<tTimeZoneDefinition> EndTimeZone;

	std::optional<int32_t> ConferenceType;
	std::optional<bool> AllowNewTimeProposal;
	std::optional<bool> IsOnlineMeeting;
	std::optional<std::string> MeetingWorkspaceUrl;
	std::optional<std::string> NetShowUrl;

	// <xs:element name="StartWallClock" type="xs:dateTime" minOccurs="0" maxOccurs="1" />
	// <xs:element name="EndWallClock" type="xs:dateTime" minOccurs="0" maxOccurs="1" />

	std::optional<std::string> StartTimeZoneId;
	std::optional<std::string> EndTimeZoneId;

	std::optional<bool> DoNotForwardMeeting;
	std::optional<Enum::LegacyFreeBusyType> IntendedFreeBusyStatus;
	// <xs:element name="EnhancedLocation" type="t:EnhancedLocationType" minOccurs="0" />

	std::optional<time_point> AppointmentReplyTime;
	std::optional<int> AppointmentSequenceNumber;
	std::optional<int> AppointmentState;

	std::optional<std::string> Duration;
	std::optional<std::string> TimeZone;
};

/**
 * Types.xsd:4933
 */
struct GX_EXPORT tCalendarItem : public tItem, public sCalendarMeetingRequestCommon {
	static constexpr char NAME[] = "CalendarItem";

	tCalendarItem() = default;
	explicit tCalendarItem(const sShape&);
	explicit tCalendarItem(const tinyxml2::XMLElement *);
	void update(const sShape&);

	void serialize(tinyxml2::XMLElement *) const;

	bool mapNamedProperty(const TAGGED_PROPVAL&, const sNamedPropertyMap&);
	static void setDatetimeFields(sShape&);

	//<!-- iCalendar properties -->
	std::optional<std::string> UID;
	std::optional<time_point> RecurrenceId;
	std::optional<sTimePoint> DateTimeStamp;

	// <xs:element name="InboxReminders" type="t:ArrayOfInboxReminderType" minOccurs="0" />

	// <xs:element name="JoinOnlineMeetingUrl" type="xs:string" minOccurs="0" maxOccurs="1" />
	// <xs:element name="OnlineMeetingSettings" type="t:OnlineMeetingSettingsType" minOccurs="0" maxOccurs="1"/>
	// <xs:element name="IsOrganizer" type="xs:boolean" minOccurs="0" />
	std::optional<bool> IsOrganizer;

	// <xs:element name="CalendarActivityData" type="t:CalendarActivityDataType" minOccurs="0" maxOccurs="1"/>

};

/**
 * Types.xsd:4232
 */
struct GX_EXPORT tCalendarView final : public tBasePagingType {
	explicit tCalendarView(const tinyxml2::XMLElement *);

	std::optional<sTimePoint> StartDate; // Attribute
	std::optional<sTimePoint> EndDate; // Attribute

	RESTRICTION* restriction(const sGetNameId&) const override;

	static RESTRICTION *datefilter(const sTimePoint &, enum relop, const sGetNameId &);
	static SRestriction *window(const sTimePoint *, const sTimePoint *, const sGetNameId &, bool strict = false);

	private:
	static RESTRICTION *recurfilter(const sTimePoint *, const sTimePoint *, const sGetNameId &);
};

/**
 * Types.xsd:5317
 */
struct GX_EXPORT tCompleteName : public NS_Types {
	static constexpr char NAME[] = "CompleteName";

	void serialize(tinyxml2::XMLElement *) const;

	tCompleteName() = default;
	explicit tCompleteName(const tinyxml2::XMLElement *);

	std::optional<std::string> Title;
	std::optional<std::string> FirstName;
	std::optional<std::string> MiddleName;
	std::optional<std::string> LastName;
	std::optional<std::string> Suffix;
	std::optional<std::string> Initials;
	std::optional<std::string> FullName;
	std::optional<std::string> Nickname;
	std::optional<std::string> YomiFirstName;
	std::optional<std::string> YomiLastName;
};

/**
 * Types.xsd:5379
 */
struct GX_EXPORT tPhysicalAddressDictionaryEntry : public NS_Types {
	static constexpr char NAME[] = "Entry";

	void serialize(tinyxml2::XMLElement *) const;

	explicit inline tPhysicalAddressDictionaryEntry(Enum::PhysicalAddressKeyType pak) : Key(pak) {}
	explicit tPhysicalAddressDictionaryEntry(const tinyxml2::XMLElement *);

	Enum::PhysicalAddressKeyType Key; // Attribute

	std::optional<std::string> Street;
	std::optional<std::string> City;
	std::optional<std::string> State;
	std::optional<std::string> CountryOrRegion;
	std::optional<std::string> PostalCode;

};

/**
 * Types.xsd:5541
 */
struct GX_EXPORT tContact : public tItem {
	static constexpr char NAME[] = "Contact";

	tContact() = default;
	explicit tContact(const sShape&);
	explicit tContact(const tinyxml2::XMLElement *);
	void update(const sShape&);

	void serialize(tinyxml2::XMLElement *) const;

	static Enum::FileAsMappingType fileAsMapping(uint32_t);
	static std::optional<uint32_t> fileUnderId(const Enum::FileAsMappingType &);

	std::optional<std::string> FileAs;
	std::optional<Enum::FileAsMappingType> FileAsMapping;
	std::optional<std::string> DisplayName;
	std::optional<std::string> GivenName;
	std::optional<std::string> Initials;
	std::optional<std::string> MiddleName;
	std::optional<std::string> Nickname;
	std::optional<tCompleteName> CompleteName;
	std::optional<std::string> CompanyName;
	std::optional<std::string> YomiCompanyName;
	std::optional<std::vector<tEmailAddressDictionaryEntry>> EmailAddresses;
	// <xs:element name="AbchEmailAddresses" type="t:AbchEmailAddressDictionaryType" minOccurs="0" />
	std::optional<std::vector<tPhysicalAddressDictionaryEntry>> PhysicalAddresses;
	std::optional<std::vector<tPhoneNumberDictionaryEntry>> PhoneNumbers;
	std::optional<std::string> AssistantName;
	std::optional<sTimePoint> Birthday;
	std::optional<std::string> BusinessHomePage;
	std::optional<std::vector<sString>> Children;
	// <xs:element name="Companies" type="t:ArrayOfStringsType" minOccurs="0" />
	std::optional<Enum::ContactSourceType> ContactSource;
	std::optional<std::string> Department;
	std::optional<std::string> Generation;
	std::optional<std::vector<tImAddressDictionaryEntry>> ImAddresses;
	std::optional<std::string> JobTitle;
	std::optional<std::string> Manager;
	// <xs:element name="Mileage" type="xs:string" minOccurs="0" />
	std::optional<std::string> OfficeLocation;
	std::optional<Enum::PhysicalAddressIndexType> PostalAddressIndex;
	std::optional<std::string> Profession;
	std::optional<std::string> SpouseName;
	std::optional<std::string> Surname;
	std::optional<sTimePoint> WeddingAnniversary;
	// <xs:element name="HasPicture" type="xs:boolean" minOccurs="0" />
	// <xs:element name="PhoneticFullName" type="xs:string" minOccurs="0" />
	// <xs:element name="PhoneticFirstName" type="xs:string" minOccurs="0" />
	// <xs:element name="PhoneticLastName" type="xs:string" minOccurs="0" />
	// <xs:element name="Alias" type="xs:string" minOccurs="0" />
	// <xs:element name="Notes" type="xs:string" minOccurs="0" />
	// <xs:element name="Photo" type="xs:base64Binary" minOccurs="0" />
	// <xs:element name="UserSMIMECertificate" type="t:ArrayOfBinaryType" minOccurs="0" />
	// <xs:element name="MSExchangeCertificate" type="t:ArrayOfBinaryType" minOccurs="0" />
	// <xs:element name="DirectoryId" type="xs:string" minOccurs="0" />
	// <xs:element name="ManagerMailbox" type="t:SingleRecipientType" minOccurs="0" />
	// <xs:element name="DirectReports" type="t:ArrayOfRecipientsType" minOccurs="0" />
	// <xs:element name="AccountName" type="xs:string" minOccurs="0" />
	// <xs:element name="IsAutoUpdateDisabled" type="xs:boolean" minOccurs="0" />
	// <xs:element name="IsMessengerEnabled" type="xs:boolean" minOccurs="0" />
	// <xs:element name="Comment" type="xs:string" minOccurs="0" />
	// <xs:element name="ContactShortId" type="xs:int" minOccurs="0" />
	// <xs:element name="ContactType" type="xs:string" minOccurs="0" />
	// <xs:element name="Gender" type="xs:string" minOccurs="0" />
	// <xs:element name="IsHidden" type="xs:boolean" minOccurs="0" />
	// <xs:element name="ObjectId" type="xs:string" minOccurs="0" />
	// <xs:element name="PassportId" type="xs:long" minOccurs="0" />
	// <xs:element name="IsPrivate" type="xs:boolean" minOccurs="0" />
	// <xs:element name="SourceId" type="xs:string" minOccurs="0" />
	// <xs:element name="TrustLevel" type="xs:int" minOccurs="0" />
	// <xs:element name="CreatedBy" type="xs:string" minOccurs="0" />
	// <xs:element name="Urls" type="t:ContactUrlDictionaryType" minOccurs="0" />
	// <xs:element name="Cid" type="xs:long" minOccurs="0" />
	// <xs:element name="SkypeAuthCertificate" type="xs:string" minOccurs="0" />
	// <xs:element name="SkypeContext" type="xs:string" minOccurs="0" />
	// <xs:element name="SkypeId" type="xs:string" minOccurs="0" />
	// <xs:element name="SkypeRelationship" type="xs:string" minOccurs="0" />
	// <xs:element name="YomiNickname" type="xs:string" minOccurs="0" />
	// <xs:element name="XboxLiveTag" type="xs:string" minOccurs="0" />
	// <xs:element name="InviteFree" type="xs:boolean" minOccurs="0" />
	// <xs:element name="HidePresenceAndProfile" type="xs:boolean" minOccurs="0" />
	// <xs:element name="IsPendingOutbound" type="xs:boolean" minOccurs="0" />
	// <xs:element name="SupportGroupFeeds" type="xs:boolean" minOccurs="0" />
	// <xs:element name="UserTileHash" type="xs:string" minOccurs="0" />
	// <xs:element name="UnifiedInbox" type="xs:boolean" minOccurs="0" />
	// <xs:element name="Mris" type="t:ArrayOfStringsType" minOccurs="0" />
	// <xs:element name="Wlid" type="xs:string" minOccurs="0" />
	// <xs:element name="AbchContactId" type="t:GuidType" minOccurs="0" />
	// <xs:element name="NotInBirthdayCalendar" type="xs:boolean" minOccurs="0" />
	// <xs:element name="ShellContactType" type="xs:string" minOccurs="0" />
	// <xs:element name="ImMri" type="xs:string" minOccurs="0" />
	// <xs:element name="PresenceTrustLevel" type="xs:int" minOccurs="0" />
	// <xs:element name="OtherMri" type="xs:string" minOccurs="0" />
	// <xs:element name="ProfileLastChanged" type="xs:string" minOccurs="0" />
	// <xs:element name="MobileIMEnabled" type="xs:boolean" minOccurs="0" />
	// <xs:element name="PartnerNetworkProfilePhotoUrl" type="xs:string" minOccurs="0" />
	// <xs:element name="PartnerNetworkThumbnailPhotoUrl" type="xs:string" minOccurs="0" />
	// <xs:element name="PersonId" type="xs:string" minOccurs="0" />
	// <xs:element name="ConversationGuid" type="t:GuidType" minOccurs="0" />

	static constexpr char addressTemplate[] = "{}{}{}{}{}{}{}{}{}"; // Street, city, state, postal code, country

	static std::string mkAddress(const std::optional<std::string>&, const std::optional<std::string>&,
	                             const std::optional<std::string>&, const std::optional<std::string>&,
	                             const std::optional<std::string>&);

	static void genFields(sShape&);
	static void declareEmailBook(sShape &);
	static std::vector<gromox::proptag_t> emailBookTags(const sShape &);
	static void genEmailBook(sShape &, const TPROPVAL_ARRAY &);
};

struct GX_EXPORT tItemChange {
	static constexpr char NAME[] = "ItemChange";

	tItemChange(const tinyxml2::XMLElement *);

	sBaseItemId ItemId;
	std::vector<sItemChangeDescription> Updates;
	//<xs:element name="CalendarActivityData" type="t:CalendarActivityDataType" minOccurs="0" maxOccurs="1"/>
};

/**
 * Types.xsd:1287
 */
struct GX_EXPORT tItemResponseShape {
	tItemResponseShape() = default;
	explicit tItemResponseShape(const tinyxml2::XMLElement *);

	void tags(sShape&) const;

	Enum::DefaultShapeNamesType BaseShape;
	bool pre2010 = false; ///< Not in XML: leave newer elements out of the base shape
	std::optional<bool> IncludeMimeContent;
	std::optional<Enum::BodyTypeResponseType> BodyType;
	//std::optional<Enum::BodyTypeResponseType> UniqueBodyType;
	//std::optional<Enum::BodyTypeResponseType> NormalizedBodyType;
	//std::optional<bool> FilterHtmlContent;
	//std::optional<std::string> InlineImageUrlTemplate;
	//std::optional<bool> ConvertHtmlCodePageToUTF8;
	//std::optional<bool> AddBlankTargetToLinks;
	//std::optional<int32_t> MaximumBodySize;
	std::optional<std::vector<tPath>> AdditionalProperties;

	static constexpr std::array<proptag_t, 3> tagsStructural = {
		PR_MESSAGE_CLASS, PR_CREATION_TIME, PR_LAST_MODIFICATION_TIME,
	};
	static constexpr std::array<proptag_t, 2> tagsIdOnly = {PR_ENTRYID, PR_CHANGE_KEY};
	static constexpr std::array<proptag_t, 56> tagsDefault = {PR_SUBJECT, PR_HASATTACH,
		PR_ASSOCIATED, PR_SENDER_ADDRTYPE, PR_SENDER_EMAIL_ADDRESS, PR_SENDER_NAME,
		PR_SENDER_SMTP_ADDRESS,
		PR_CREATION_TIME, PR_CLIENT_SUBMIT_TIME,
		PR_SENSITIVITY, PR_MESSAGE_SIZE,
		PR_ORIGINATOR_DELIVERY_REPORT_REQUESTED,
		PR_SENT_REPRESENTING_ADDRTYPE, PR_SENT_REPRESENTING_EMAIL_ADDRESS,
		PR_SENT_REPRESENTING_NAME, PR_SENT_REPRESENTING_SMTP_ADDRESS,
		PR_LOCAL_COMMIT_TIME, PR_DISPLAY_NAME_PREFIX, PR_GIVEN_NAME, PR_MIDDLE_NAME,
		PR_SURNAME, PR_GENERATION, PR_INITIALS, PR_DISPLAY_NAME, PR_NICKNAME,
		PR_BUSINESS_TELEPHONE_NUMBER, PR_HOME_TELEPHONE_NUMBER, PR_PRIMARY_TELEPHONE_NUMBER,
		PR_BUSINESS2_TELEPHONE_NUMBER, PR_MOBILE_TELEPHONE_NUMBER, PR_PAGER_TELEPHONE_NUMBER,
		PR_BUSINESS_FAX_NUMBER, PR_ASSISTANT_TELEPHONE_NUMBER, PR_HOME2_TELEPHONE_NUMBER,
		PR_COMPANY_MAIN_PHONE_NUMBER, PR_HOME_FAX_NUMBER, PR_OTHER_TELEPHONE_NUMBER,
		PR_CALLBACK_TELEPHONE_NUMBER, PR_RADIO_TELEPHONE_NUMBER,
		PR_ASSISTANT, PR_BIRTHDAY, PR_BUSINESS_HOME_PAGE, PR_COMPANY_NAME,
		PR_DEPARTMENT_NAME, PR_TITLE, PR_OFFICE_LOCATION, PR_SPOUSE_NAME,
		PR_WEDDING_ANNIVERSARY, PR_CHILDRENS_NAMES, PR_MANAGER_NAME, PR_PROFESSION,
		PR_CAR_TELEPHONE_NUMBER, PR_ISDN_NUMBER, PR_PRIMARY_FAX_NUMBER,
		PR_TELEX_NUMBER, PR_TTYTDD_PHONE_NUMBER};
	static constexpr std::array<proptag_t, 13> tagsAllProperties = {
		PR_MESSAGE_FLAGS, PR_READ, PR_IMPORTANCE, PR_MESSAGE_LOCALE_ID,
		PR_CONVERSATION_INDEX, PR_CONVERSATION_TOPIC,
		PR_INTERNET_MESSAGE_ID, PR_INTERNET_REFERENCES,
		PR_MESSAGE_DELIVERY_TIME, PR_LAST_MODIFICATION_TIME,
		PR_LAST_MODIFIER_NAME, PR_IN_REPLY_TO_ID,
		PR_READ_RECEIPT_REQUESTED};
	static const std::array<std::pair<const PROPERTY_NAME *, proptype_t>, 42> namedTagsDefault;
	static const std::array<std::pair<const PROPERTY_NAME *, proptype_t>, 13> namedTagsAllProperties;
};

/**
 * Types.xsd:2089
 */
struct GX_EXPORT tTasksFolderType : public tBaseFolderType {
	static constexpr char NAME[] = "TasksFolder";
	using tBaseFolderType::tBaseFolderType;
};


/**
 * Types.xsd:6372
 */
struct GX_EXPORT tSerializableTimeZoneTime {
	tSerializableTimeZoneTime() = default;
	explicit tSerializableTimeZoneTime(const tinyxml2::XMLElement *);

	int32_t Bias = 0;
	sTime Time{};
	int32_t DayOrder = 0;
	int32_t Month = 0;
	Enum::DayOfWeekType DayOfWeek{};
	std::optional<int32_t> Year;

	bool valid() const;
};

/**
 * Types.xsd:1433
 */
struct GX_EXPORT tSetFolderField : public tChangeDescription {
	static constexpr char NAME[] = "SetFolderField";

	explicit tSetFolderField(const tinyxml2::XMLElement *);

	void put(sShape&) const;

	const tinyxml2::XMLElement *folder = nullptr;
};

/**
 * Types.xsd:1409
 */
struct GX_EXPORT tSetItemField : public tChangeDescription {
	static constexpr char NAME[] = "SetItemField";

	explicit tSetItemField(const tinyxml2::XMLElement *);

	void put(sShape&) const;

	const tinyxml2::XMLElement *item = nullptr;
};

/**
 * Types.xsd:6383
 */
struct GX_EXPORT tSerializableTimeZone {
	tSerializableTimeZone() = default;
	explicit tSerializableTimeZone(const tinyxml2::XMLElement *);
	explicit tSerializableTimeZone(int32_t bias) : Bias(bias) {}

	int32_t Bias = 0;
	tSerializableTimeZoneTime StandardTime{};
	tSerializableTimeZoneTime DaylightTime{};

	std::chrono::minutes offset(time_point) const;
	time_point apply(time_point) const;
	time_point remove(time_point) const;
	bool hasDst() const;
};

/**
 * Joint hierarchy change type
 *
 * Types.xsd:6223
 */
using tSyncFolderHierarchyChange = std::variant<tSyncFolderHierarchyCreate, tSyncFolderHierarchyUpdate, tSyncFolderHierarchyDelete>;

/**
 * @brief     Joint type for create and update
 *
 * Types.xsd:6223
 */
struct GX_EXPORT tSyncFolderHierarchyCU : public NS_Types {
	tSyncFolderHierarchyCU(sFolder &&o) noexcept(noexcept(sFolder(std::move(o))));

	sFolder folder;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6223
 */
struct GX_EXPORT tSyncFolderHierarchyCreate : public tSyncFolderHierarchyCU {
	using tSyncFolderHierarchyCU::tSyncFolderHierarchyCU;

	static constexpr char NAME[] = "Create";
};

/**
 * Types.xsd:6223
 */
struct GX_EXPORT tSyncFolderHierarchyUpdate : public tSyncFolderHierarchyCU {
	static constexpr char NAME[] = "Update";

	using tSyncFolderHierarchyCU::tSyncFolderHierarchyCU;
};

/**
 * Types.xsd:6233
 */
struct GX_EXPORT tSyncFolderHierarchyDelete : public NS_Types {
	static constexpr char NAME[] = "Delete";

	tSyncFolderHierarchyDelete(const sBase64Binary&);

	tFolderId FolderId;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:4031
 */
struct GX_EXPORT tMessage : public tItem {
	static constexpr char NAME[] = "Message";

	tMessage() = default;
	explicit tMessage(const sShape&);
	explicit tMessage(const tinyxml2::XMLElement *);
	void update(const sShape&);

	std::optional<tSingleRecipient> Sender; ///< PR_SENDER_ADDRTYPE, PR_SENDER_EMAIL_ADDRESS, PR_SENDER_NAME
	std::optional<std::vector<tEmailAddressType>> ToRecipients;
	std::optional<std::vector<tEmailAddressType>> CcRecipients;
	std::optional<std::vector<tEmailAddressType>> BccRecipients;
	std::optional<bool> IsReadReceiptRequested;
	std::optional<bool> IsDeliveryReceiptRequested;
	std::optional<sBase64Binary> ConversationIndex; ///< PR_CONVERSATION_INDEX
	std::optional<std::string> ConversationTopic; ///< PR_CONVERSATION_TOPIC
	//<xs:element name="ConversationTopic" type="xs:string" minOccurs="0" />
	std::optional<tSingleRecipient> From; ///< PR_SENT_REPRESENTING_ADDRTYPE, PR_SENT_REPRESENTING_EMAIL_ADDRESS, PR_SENT_REPRESENTING_NAME
	std::optional<std::string> InternetMessageId; ///< PR_INTERNET_MESSAGE_ID
	std::optional<bool> IsRead;
	std::optional<bool> IsResponseRequested;
	std::optional<std::string> References; ///< PR_INTERNET_REFERENCES
	std::optional<std::vector<tEmailAddressType>> ReplyTo;
	std::optional<tSingleRecipient> ReceivedBy;
	std::optional<tSingleRecipient> ReceivedRepresenting;

	//<xs:element name="ApprovalRequestData" type="t:ApprovalRequestDataType" minOccurs="0" />
	//<xs:element name="VotingInformation" type="t:VotingInformationType" minOccurs="0" />
	//<xs:element name="ReminderMessageData" type="t:ReminderMessageDataType" minOccurs="0" />
	//<xs:element name="MessageSafety" type="t:MessageSafetyType" minOccurs="0" />
	//<xs:element name="SenderSMTPAddress" type="t:SmtpAddressType" minOccurs="0"/>
	//<xs:element name="MailboxGuids" minOccurs="0" maxOccurs="1">
	//<xs:complexType>
	//  <xs:sequence>
	//	<xs:element name="MailboxGuid" type="t:GuidType" maxOccurs="unbounded"/>
	//  </xs:sequence>
	//</xs:complexType>
	//</xs:element>
	//<xs:element name="PublishedCalendarItemIcs" type="xs:string" minOccurs="0" />
	//<xs:element name="PublishedCalendarItemName" type="xs:string" minOccurs="0" />

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:5026
 */
struct GX_EXPORT tMeetingMessage : public tMessage {
	static constexpr char NAME[] = "MeetingMessage";

	tMeetingMessage() = default;
	explicit tMeetingMessage(const sShape&);
	explicit tMeetingMessage(const tinyxml2::XMLElement *);
	void update(const sShape&);

	std::optional<tItemId> AssociatedCalendarItemId;
	std::optional<bool> IsDelegated;
	std::optional<bool> IsOutOfDate;
	std::optional<bool> HasBeenProcessed;

	std::optional<Enum::ResponseTypeType> ResponseType;
	std::optional<std::string> UID;
	std::optional<time_point> RecurrenceId;
	std::optional<sTimePoint> DateTimeStamp;
	std::optional<bool> IsOrganizer;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:5053
 */
struct GX_EXPORT tChangeHighlights : public NS_Types {
	static constexpr char NAME[] = "ChangeHighlights";

	tChangeHighlights() = default;
	explicit tChangeHighlights(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<bool> HasLocationChanged;
	std::optional<std::string> Location;
	std::optional<bool> HasStartTimeChanged;
	std::optional<sTimePoint> Start;
	std::optional<bool> HasEndTimeChanged;
	std::optional<sTimePoint> End;
};

/**
 * Types.xsd:5064
 */
struct GX_EXPORT tMeetingRequestMessage :
    public tMeetingMessage, public sCalendarMeetingRequestCommon {
	static constexpr char NAME[] = "MeetingRequest";

	tMeetingRequestMessage() = default;
	explicit tMeetingRequestMessage(const sShape&);

	explicit tMeetingRequestMessage(const tinyxml2::XMLElement *);
	void update(const sShape&);

	void serialize(tinyxml2::XMLElement *) const;

	// <!--- MeetingRequest properties -->
	std::optional<Enum::MeetingRequestTypeType> MeetingRequestType;
	std::optional<tChangeHighlights> ChangeHighlights;
};

/**
 * Appointment members of a meeting response or cancellation
 *
 * These are read from the same properties as those of a meeting request. They
 * are for callers of the typed model and are not serialized.
 */
struct GX_EXPORT sMeetingReplyCommon {
	void update(const sShape &);

	std::optional<sTimePoint> Start, End;
	std::optional<std::string> Location;
	std::optional<bool> IsAllDayEvent;
	std::optional<Enum::CalendarItemTypeType> CalendarItemType;
};

/**
 * Types.xsd:5142
 */
struct GX_EXPORT tMeetingResponseMessage : public tMeetingMessage, public sMeetingReplyCommon {
	static constexpr char NAME[] = "MeetingResponse";

	using tMeetingMessage::tMeetingMessage;

	tMeetingResponseMessage() = default;
	explicit tMeetingResponseMessage(const sShape &);

	// <xs:element name="Recurrence" type="t:RecurrenceType" minOccurs="0" />
	// <xs:element name="ProposedStart" type="xs:dateTime" minOccurs="0" />
	// <xs:element name="ProposedEnd" type="xs:dateTime" minOccurs="0" />
	// <xs:element name="EnhancedLocation" type="t:EnhancedLocationType" minOccurs="0" />
};

/**
 * Types.xsd:5159
 */
struct GX_EXPORT tMeetingCancellationMessage : public tMeetingMessage, public sMeetingReplyCommon {
	static constexpr char NAME[] = "MeetingCancellation";

	using tMeetingMessage::tMeetingMessage;

	tMeetingCancellationMessage() = default;
	explicit tMeetingCancellationMessage(const sShape &);

	// <xs:element name="Recurrence" type="t:RecurrenceType" minOccurs="0" />
	// <xs:element name="EnhancedLocation" type="t:EnhancedLocationType" minOccurs="0" />
	// <xs:element name="DoNotForwardMeeting" type="xs:boolean" minOccurs="0"/>
};

/**
 * Types.xsd:3913
 */
struct GX_EXPORT tAcceptItem : public tMessage {
	static constexpr char NAME[] = "AcceptItem";

	using tMessage::tMessage;

	tAcceptItem() = default;
	tAcceptItem(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<time_point> ProposedStart, ProposedEnd;
	std::optional<tItemId> ReferenceItemId;
};

struct GX_EXPORT tTentativelyAcceptItem : public tMessage {
	static constexpr char NAME[] = "TentativelyAcceptItem";

	using tMessage::tMessage;

	tTentativelyAcceptItem() = default;
	tTentativelyAcceptItem(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<time_point> ProposedStart, ProposedEnd;
	std::optional<tItemId> ReferenceItemId;
};

struct GX_EXPORT tDeclineItem : public tMessage {
	static constexpr char NAME[] = "DeclineItem";

	using tMessage::tMessage;

	tDeclineItem() = default;
	tDeclineItem(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<time_point> ProposedStart, ProposedEnd;
	std::optional<tItemId> ReferenceItemId;
};

/**
 * Types.xsd:2330
 */
struct GX_EXPORT tSuppressReadReceipt : public tMessage {
	static constexpr char NAME[] = "SuppressReadReceipt";

	using tMessage::tMessage;

	tSuppressReadReceipt() = default;
	tSuppressReadReceipt(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tItemId> ReferenceItemId;
};

/**
 * Types.xsd:3947
 */
struct GX_EXPORT tCancelCalendarItem : public tMessage {
	static constexpr char NAME[] = "CancelCalendarItem";

	using tMessage::tMessage;

	tCancelCalendarItem() = default;
	tCancelCalendarItem(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tItemId> ReferenceItemId;
	/* Text above the body of the cancellation. No part of the XML form. */
	std::optional<std::string> Comment;
};

/**
 * Types.xsd:3925
 */
struct GX_EXPORT tRemoveItem : public tMessage {
	static constexpr char NAME[] = "RemoveItem";

	using tMessage::tMessage;

	tRemoveItem() = default;
	tRemoveItem(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tItemId> ReferenceItemId;
};

/**
 * Smart-reply/forward types, Types.xsd:2262. Besides the flat
 * SmartResponseType, the Outlook for Mac client sends a full nested
 * <t:Message> element alongside <t:ReferenceItemId>. Both are read into
 * Message.
 */
struct GX_EXPORT tReplyToItem : public NS_Types {
	static constexpr char NAME[] = "ReplyToItem";

	tReplyToItem() = default;
	explicit tReplyToItem(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	tItemId ReferenceItemId;
	tMessage Message;
	std::optional<tBody> NewBodyContent;
	bool Nested = false;
};

struct GX_EXPORT tReplyAllToItem : public NS_Types {
	static constexpr char NAME[] = "ReplyAllToItem";

	tReplyAllToItem() = default;
	explicit tReplyAllToItem(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	tItemId ReferenceItemId;
	tMessage Message;
	std::optional<tBody> NewBodyContent;
	std::optional<bool> IsSpecificMessageReply;
	bool Nested = false;
};

struct GX_EXPORT tForwardItem : public NS_Types {
	static constexpr char NAME[] = "ForwardItem";

	tForwardItem() = default;
	explicit tForwardItem(const tinyxml2::XMLElement *);
	void serialize(tinyxml2::XMLElement *) const;

	tItemId ReferenceItemId;
	tMessage Message;
	std::optional<tBody> NewBodyContent;
	bool Nested = false;
};

/**
 * Types.xsd:1611
 */
struct GX_EXPORT tItemAttachment : public tAttachment {
	static constexpr char NAME[] = "ItemAttachment";

	tItemAttachment() = default;
	tItemAttachment(const sAttachmentId &, sShape &&);

	//<xs:element name="Message" type="t:MessageType"/>
	//<xs:element name="SharingMessage" type="t:SharingMessageType"/>
	//<xs:element name="CalendarItem" type="t:CalendarItemType"/>
	//<xs:element name="Contact" type="t:ContactItemType"/>
	//<xs:element name="MeetingMessage" type="t:MeetingMessageType"/>
	//<xs:element name="MeetingRequest" type="t:MeetingRequestMessageType"/>
	//<xs:element name="MeetingResponse" type="t:MeetingResponseMessageType"/>
	//<xs:element name="MeetingCancellation" type="t:MeetingCancellationMessageType"/>
	//<xs:element name="Task" type="t:TaskType"/>
	//<xs:element name="PostItem" type="t:PostItemType"/>
	//<xs:element name="RoleMember" type="t:RoleMemberItemType"/>
	//<xs:element name="Network" type="t:NetworkItemType"/>
	//<xs:element name="Person" type="t:AbchPersonItemType"/>

	std::optional<sItem> Item;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Joint item change type
 *
 * Types.xsd:6211
 */
using tSyncFolderItemsChange = std::variant<tSyncFolderItemsCreate, tSyncFolderItemsUpdate, tSyncFolderItemsDelete, tSyncFolderItemsReadFlag>;

/**
 * @brief     Joint type for create and update
 *
 * Types.xsd:1634
 */
struct GX_EXPORT tSyncFolderItemsCU : public NS_Types {
	void serialize(tinyxml2::XMLElement *) const;

	sItem item;
};

struct GX_EXPORT tSyncFolderItemsCreate : public tSyncFolderItemsCU {
	static constexpr char NAME[] = "Create";
};

struct GX_EXPORT tSyncFolderItemsUpdate : public tSyncFolderItemsCU {
	static constexpr char NAME[] = "Update";
};

/**
 * Types.xsd:6198
 */
struct GX_EXPORT tSyncFolderItemsDelete : public NS_Types {
	static constexpr char NAME[] = "Delete";

	tSyncFolderItemsDelete(const sBase64Binary&);

	tItemId ItemId;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6204
 */
struct GX_EXPORT tSyncFolderItemsReadFlag : public NS_Types {
	static constexpr char NAME[] = "ReadFlagChange";

	tItemId ItemId;
	bool IsRead;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:1273
 */
struct GX_EXPORT tFolderResponseShape {
	tFolderResponseShape() = default;
	explicit tFolderResponseShape(const tinyxml2::XMLElement *);

	void tags(sShape&) const;

	Enum::DefaultShapeNamesType BaseShape;
	std::optional<std::vector<tPath>> AdditionalProperties;

	static constexpr proptag_t tagsStructural[] = {PR_CONTAINER_CLASS, PR_FOLDER_TYPE, PidTagFolderId};
	static constexpr proptag_t tagsIdOnly[] = {PR_ENTRYID, PR_CHANGE_KEY};
	static constexpr proptag_t tagsDefault[] = {PR_DISPLAY_NAME, PR_CONTENT_COUNT, PR_FOLDER_CHILD_COUNT, PR_CONTENT_UNREAD};
	/*
	https://learn.microsoft.com/en-us/exchange/client-developer/web-service-reference/baseshape
	"All" = "all the properties used by the Exchange Business Logic layer", for whatever that means.
	Here, it means tagsDefault + {our extra list}.
	*/
	static constexpr proptag_t tagsAll[] = {PR_CONTAINER_CLASS, PR_PARENT_ENTRYID, PR_CREATION_TIME, PR_LAST_MODIFICATION_TIME, PR_ATTR_HIDDEN, PR_ATTR_READONLY, PR_CONTAINER_FLAGS, PR_RECORD_KEY, PR_STORE_ENTRYID, PR_ACCESS, PR_ACCESS_LEVEL};
	static constexpr proptag_t tagsAllRootOnly[] = {PR_IPM_SUBTREE_ENTRYID, PR_SENTMAIL_ENTRYID};
};

/**
 * Types.xsd:6400
 */
struct GX_EXPORT tFreeBusyViewOptions;

struct GX_EXPORT tFreeBusyView {
	tFreeBusyView() = default;
	tFreeBusyView(const char*, const char*, const char*, time_t, time_t,
	              const tFreeBusyViewOptions&);

	void serialize(tinyxml2::XMLElement *) const;

	Enum::FreeBusyViewType FreeBusyViewType = "None";
	std::optional<std::string> MergedFreeBusy;
	std::optional<std::vector<tCalendarEvent>> CalendarEventArray;
	//<xs:element minOccurs="0" maxOccurs="1" name="WorkingHours" type="t:WorkingHours" />
};

/**
 * Types.xsd:6348
 */
struct GX_EXPORT tFreeBusyViewOptions {
	tFreeBusyViewOptions() = default;
	tFreeBusyViewOptions(const tinyxml2::XMLElement *);

	bool merged() const;
	int32_t interval() const;

	tDuration TimeWindow;
	std::optional<int32_t> MergedFreeBusyIntervalInMinutes;
	std::optional<Enum::FreeBusyViewType> RequestedView;
	/* Not on the wire: MergedFreeBusy has 4 for working elsewhere */
	bool elsewhere_digit = false;
};

/**
 * @brief      Mailbox/EmailAddress
 *
 * Types.xsd:6323
 */
struct GX_EXPORT tMailbox {
	static constexpr char NAME[] = "Mailbox";

	tMailbox() = default;
	explicit tMailbox(const tinyxml2::XMLElement *);

	std::optional<std::string> Name;
	std::string Address;
	std::optional<std::string> RoutingType;
};

/**
 * Types.xsd:1847
 */
struct GX_EXPORT tDistinguishedFolderId : public NS_Types {
	static constexpr char NAME[] = "DistinguishedFolderId";

	explicit tDistinguishedFolderId(const std::string_view&);
	explicit tDistinguishedFolderId(const tinyxml2::XMLElement *);

	std::optional<tEmailAddressType> Mailbox;
	std::optional<std::string> ChangeKey; //Attribute
	Enum::DistinguishedFolderIdNameType Id; //Attribute

	void serialize(tinyxml2::XMLElement *) const;
};

struct GX_EXPORT tFolderChange {
	static constexpr char NAME[] = "FolderChange";

	explicit tFolderChange(const tinyxml2::XMLElement *);

	sFolderId folderId;
	std::vector<sFolderChangeDescription> Updates;
};

/**
 * Types.xsd:6409
 */
struct GX_EXPORT tMailboxData {
	tMailboxData() = default;
	tMailboxData(const tinyxml2::XMLElement *);

	tMailbox Email;
	Enum::MeetingAttendeeType AttendeeType;
	std::optional<bool> ExcludeConflicts;
};

/**
 * @brief      Message reply body
 *
 * Type.xsd:6538
 */
struct GX_EXPORT tReplyBody {
	template<typename T> explicit tReplyBody(T &&m) : Message(std::forward<T>(m)) {}
	explicit tReplyBody(const tinyxml2::XMLElement *);

	std::optional<std::string> Message;
	std::optional<std::string> lang;

	void serialize(tinyxml2::XMLElement *) const;
};

struct GX_EXPORT tOutOfOfficeMailTip {
	Enum::OofState OofState;
	std::optional<tDuration> Duration;
	std::optional<tReplyBody> OofReply;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6987
 */
struct GX_EXPORT tMailTips {
	void serialize(tinyxml2::XMLElement *) const;

	tEmailAddressType RecipientAddress;
	std::vector<Enum::MailTipTypes> PendingMailTips;

	std::optional<tOutOfOfficeMailTip> OutOfOffice;

	//<xs:element minOccurs="0" maxOccurs="1" name="MailboxFull" type="xs:boolean" />
	//<xs:element minOccurs="0" maxOccurs="1" name="CustomMailTip" type="xs:string" />
	//<xs:element minOccurs="0" maxOccurs="1" name="TotalMemberCount" type="xs:int" />
	//<xs:element minOccurs="0" maxOccurs="1" name="ExternalMemberCount" type="xs:int" />
	//<xs:element minOccurs="0" maxOccurs="1" name="MaxMessageSize" type="xs:int" />
	//<xs:element minOccurs="0" maxOccurs="1" name="DeliveryRestricted" type="xs:boolean" />
	//<xs:element minOccurs="0" maxOccurs="1" name="IsModerated" type="xs:boolean" />
	//<xs:element minOccurs="0" maxOccurs="1" name="InvalidRecipient" type="xs:boolean" />
	//<xs:element minOccurs="0" maxOccurs="1" name="Scope" type="xs:int" />
	//<xs:element minOccurs="0" maxOccurs="1" name="RecipientSuggestions" type="t:ArrayOfRecipientSuggestionsType" />
	//<xs:element minOccurs="0" maxOccurs="1" name="PreferAccessibleContent" type="xs:boolean" />
};

/**
 * Types.xsd:6982
 */
struct GX_EXPORT tSmtpDomain {
	static constexpr char NAME[] = "Domain";

	void serialize(tinyxml2::XMLElement *) const;

	std::string Name;
	std::optional<bool> IncludeSubdomains;
};

/**
 * Types.xsd:6145
 *
 * Unlike the documentation, derives from tBaseSubscriptionRequest.
 */
struct GX_EXPORT tStreamingSubscriptionRequest : public tBaseSubscriptionRequest {
	static constexpr char NAME[] = "StreamingSubscriptionRequest";

	using tBaseSubscriptionRequest::tBaseSubscriptionRequest;
};

/**
 * Types.xsd:7040
 */
struct GX_EXPORT tMailTipsServiceConfiguration {
	void serialize(tinyxml2::XMLElement *) const;

	std::vector<tSmtpDomain> InternalDomains;
	int32_t MaxRecipientsPerGetMailTipsRequest = INT32_MAX;
	int32_t MaxMessageSize = INT32_MAX;
	int32_t LargeAudienceThreshold = INT32_MAX;
	int32_t LargeAudienceCap = INT32_MAX;
	bool MailTipsEnabled = false;
	bool PolicyTipsEnabled = false;
	bool ShowExternalRecipientCount = false;
};

/**
 * Types.xsd:6018
 *
 * While defined only as "NonEmptyStringType" in the speciification, this
 * struct is used to provide additional internal logic.
 */
struct GX_EXPORT tSubscriptionId {
	static constexpr char NAME[] = "SubscriptionId";

	tSubscriptionId() = default;
	explicit tSubscriptionId(gromox::time_duration timeout);
	explicit tSubscriptionId(const tinyxml2::XMLElement *);

	detail::SubscriptionKey tsub_rawkey = 0; ///< Counter value. 0 is reserved, 1 is first valid value.
	gromox::time_duration timeout = std::chrono::minutes(30); ///< subscription timeout

	void serialize(tinyxml2::XMLElement *) const;
	constexpr inline bool operator==(const tSubscriptionId &o) const { return tsub_rawkey == o.tsub_rawkey; }

	private:
	static std::atomic<detail::SubscriptionKey> globcnt;
};

/**
 * Types.xsd:6067
 */
struct GX_EXPORT tNotification : public NS_Messages {
	static constexpr char NAME[] = "Notification";

	tSubscriptionId SubscriptionId;
	//<xs:element name="PreviousWatermark" type="t:WatermarkType" minOccurs="0" />
	std::optional<bool> MoreEvents;
	std::list<sNotificationEvent> events;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:6432
 */
struct GX_EXPORT tSuggestionsViewOptions {
	explicit tSuggestionsViewOptions(const tinyxml2::XMLElement *);

	std::optional<int32_t> GoodThreshold;
	std::optional<int32_t> MaximumResultsByDay;
	std::optional<int32_t> MaximumNonWorkHourResultsByDay;
	std::optional<int32_t> MeetingDurationInMinutes;
	std::optional<Enum::SuggestionQuality> MinimumSuggestionQuality;
	tDuration DetailedSuggestionsWindow;
	std::optional<time_point> CurrentMeetingTime;
	std::optional<std::string> GlobalObjectId;
};

/**
 * Types.xsd:1898
 */
struct GX_EXPORT tTargetFolderIdType {
	tTargetFolderIdType() = default;
	explicit tTargetFolderIdType(sFolderId &&o) noexcept(noexcept(sFolderId(std::move(o))));
	explicit tTargetFolderIdType(const tinyxml2::XMLElement *);

	sFolderId FolderId;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * @brief      User out-of-office settings
 *
 * Types.xsd:6551
 */
struct GX_EXPORT tUserOofSettings {
	static constexpr char NAME[] = "UserOofSettings";

	tUserOofSettings() = default;
	explicit tUserOofSettings(const tinyxml2::XMLElement *);

	void serialize(tinyxml2::XMLElement *) const;

	Enum::OofState OofState;
	Enum::ExternalAudience ExternalAudience;
	std::optional<tDuration> Duration; ///< Out-of-office duration
	std::optional<tReplyBody> InternalReply; ///< Internal reply message
	std::optional<tReplyBody> ExternalReply; ///< External reply message

	//<xs:element minOccurs="0" maxOccurs="1" name="DeclineMeetingReply" type="t:ReplyBody" />
	//<xs:element minOccurs="0" maxOccurs="1" name="DeclineEventsForScheduledOOF" type="xs:boolean" />
	//<xs:element minOccurs="0" maxOccurs="1" name="DeclineAllEventsForScheduledOOF" type="xs:boolean" />
	//<xs:element minOccurs="0" maxOccurs="1" name="CreateOOFEvent" type="xs:boolean" />
	//<xs:element minOccurs="0" maxOccurs="1" name="OOFEventSubject" type="xs:string" />
	//<xs:element minOccurs="0" maxOccurs="1" name="AutoDeclineFutureRequestsWhenOOF" type="xs:boolean" />
	//<xs:element minOccurs="0" maxOccurs="1" name="OOFEventID" type="xs:string" />
	//<xs:element minOccurs="0" maxOccurs="1" name="EventsToDeleteIDs" type="t:ArrayOfEventIDType" />
};

/**
 * Types.xsd:4264
 */
struct GX_EXPORT tResolution {
	static constexpr char NAME[] = "Resolution";

	tResolution() = default;
	void serialize(tinyxml2::XMLElement *) const;

	tEmailAddressType Mailbox;
	std::optional<tContact> Contact;
};

/**
 * Types.xsd:4264
 */
struct GX_EXPORT tResolutionSet : public tFindResponsePagingAttributes {
	std::vector<tResolution> Resolution;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:5978
 *
 * Instead of directly mapping the XML data, it is cached to be directly
 * converted to the gromox RESTRICTION structure.
 */
class GX_EXPORT tRestriction {
	public:
	explicit tRestriction(const tinyxml2::XMLElement *);

	RESTRICTION *build(const sGetNameId &, const sGetEssdn & = {}) const;
	static RESTRICTION* all(RESTRICTION*, RESTRICTION*);
	static RESTRICTION* any(RESTRICTION*, RESTRICTION*);

	private:
	const tinyxml2::XMLElement *source = nullptr;  ///< XMLElement of the contained restriction

	static void build_andor(RESTRICTION &, const tinyxml2::XMLElement *, const sGetNameId &, const sGetEssdn &);
	static void build_compare(RESTRICTION &, const tinyxml2::XMLElement *, relop, const sGetNameId &);
	static void build_contains(RESTRICTION &, const tinyxml2::XMLElement *, const sGetNameId &);
	static void build_excludes(RESTRICTION &, const tinyxml2::XMLElement *, const sGetNameId &);
	static void build_exists(RESTRICTION &, const tinyxml2::XMLElement *, const sGetNameId &);
	static void build_not(RESTRICTION &, const tinyxml2::XMLElement *, const sGetNameId &, const sGetEssdn &);
	static void deserialize(RESTRICTION &, const tinyxml2::XMLElement *, const sGetNameId &, const sGetEssdn &);
	static void widen_addr(RESTRICTION &, const tinyxml2::XMLElement *, const sGetEssdn &);

	static void *loadConstant(const tinyxml2::XMLElement *, proptype_t);
	static proptag_t getTag(const tinyxml2::XMLElement *, const sGetNameId &);
};

///////////////////////////////////////////////////////////////////////////////////////////////////

/**
 * @brief      Response message type
 *
 * Messages.xsd:550
 */
struct GX_EXPORT mResponseMessageType : public NS_Messages {
	mResponseMessageType() = default;
	explicit mResponseMessageType(const std::string&, const std::optional<std::string>& = std::nullopt,
	                              const std::optional<std::string>& = std::nullopt);
	explicit mResponseMessageType(const Exceptions::mb_error&);

	std::string ResponseClass;
	std::optional<std::string> MessageText;
	std::optional<std::string> ResponseCode;
	std::optional<int32_t> DescriptiveLinkKey;

	mResponseMessageType& success();
	mResponseMessageType& warning(const std::string&, const std::string&);
	mResponseMessageType& error(const std::string&, const std::string&);

	void serialize(tinyxml2::XMLElement *) const;
};

///////////////////////////////////////////////////////////////////////////////

/**
 * Messages.xsd:861
 */
struct GX_EXPORT mBaseMoveCopyFolder {
	explicit mBaseMoveCopyFolder(bool c) : copy(c) {}
	mBaseMoveCopyFolder(const tinyxml2::XMLElement *, bool);

	tTargetFolderIdType ToFolderId;
	std::vector<tFolderId> FolderIds;

	bool copy;
};

/**
 * Messages.xsd:1080
 */
struct GX_EXPORT mBaseMoveCopyItem {
	explicit mBaseMoveCopyItem(bool c) : copy(c) {}
	mBaseMoveCopyItem(const tinyxml2::XMLElement *, bool);

	tTargetFolderIdType ToFolderId;
	std::vector<sBaseItemId> ItemIds;
	std::optional<bool> ReturnNewItemIds;

	bool copy;
};

/**
 * Messages.xsd:2265
 */
struct GX_EXPORT mConvertIdRequest {
	explicit mConvertIdRequest(const tinyxml2::XMLElement *);

	std::vector<sAlternateId> SourceIds;
	Enum::IdFormatType DestinationFormat; //Attribute
};

/**
 * Messages.xsd:2293
 */
struct GX_EXPORT mConvertIdResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "ConvertIdResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::optional<sAlternateId> AlternateId;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2283
 */
struct GX_EXPORT mConvertIdResponse {
	std::vector<mConvertIdResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};


/**
 * Messages.xsd:799
 */
struct GX_EXPORT mFolderInfoResponseMessage : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	std::vector<sFolder> Folders;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:990
 */
struct GX_EXPORT mItemInfoResponseMessage : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	std::vector<sItem> Items;

	void serialize(tinyxml2::XMLElement *) const;
};


/**
 * Messages.xsd:879
 */
struct GX_EXPORT mCopyFolderRequest : public mBaseMoveCopyFolder {
	mCopyFolderRequest() : mBaseMoveCopyFolder(true) {}
	explicit mCopyFolderRequest(const tinyxml2::XMLElement *);
};

/**
 * Messages.xsd:580
 */
struct GX_EXPORT mCopyFolderResponseMessage : public mFolderInfoResponseMessage {
	using mFolderInfoResponseMessage::mFolderInfoResponseMessage;
};

/**
 * Messages.xsd:919
 */
struct GX_EXPORT mCopyFolderResponse {
	std::vector<mCopyFolderResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1099
 */
struct GX_EXPORT mCopyItemRequest : public mBaseMoveCopyItem {
	mCopyItemRequest() : mBaseMoveCopyItem(true) {}
	explicit mCopyItemRequest(const tinyxml2::XMLElement *);
};

struct GX_EXPORT mCopyItemResponseMessage : public mItemInfoResponseMessage {
	static constexpr char NAME[] = "CopyItemResponseMessage";

	using mItemInfoResponseMessage::mItemInfoResponseMessage;
};

/**
 * Messages.xsd:1529
 */
struct GX_EXPORT mCopyItemResponse {
	std::vector<mCopyItemResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:768
 */
struct GX_EXPORT mCreateFolderRequest {
	mCreateFolderRequest() = default;
	explicit mCreateFolderRequest(const tinyxml2::XMLElement *);

	tTargetFolderIdType ParentFolderId;
	std::vector<sFolder> Folders;
};

/**
 * Messages.xsd:575
 */
struct GX_EXPORT mCreateFolderResponseMessage : public mFolderInfoResponseMessage {
	static constexpr char NAME[] = "CreateFolderResponseMessage";

	using mFolderInfoResponseMessage::mFolderInfoResponseMessage;
};

/**
 * Messages.xsd:896
 */
struct GX_EXPORT mCreateFolderResponse {
	std::vector<mCreateFolderResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:959
 */
struct GX_EXPORT mCreateItemRequest {
	mCreateItemRequest() = default;
	explicit mCreateItemRequest(const tinyxml2::XMLElement *);

	std::optional<Enum::MessageDispositionType> MessageDisposition; // Attribute
	std::optional<Enum::CalendarItemCreateOrDeleteOperationType> SendMeetingInvitations; //Attribute

	std::optional<tTargetFolderIdType> SavedItemFolderId;
	std::vector<sCreateItem> Items;
};

struct GX_EXPORT mCreateItemResponseMessage : public mItemInfoResponseMessage {
	static constexpr char NAME[] = "CreateItemResponseMessage";

	using mItemInfoResponseMessage::mItemInfoResponseMessage;
};

/**
 * Messages.xsd:990
 */
struct GX_EXPORT mCreateItemResponse {
	std::vector<mCreateItemResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:824
 */
struct GX_EXPORT mDeleteFolderRequest {
	mDeleteFolderRequest() = default;
	explicit mDeleteFolderRequest(const tinyxml2::XMLElement *);

	Enum::DisposalType DeleteType; // Attribute

	std::vector<tFolderId> FolderIds;
};

/**
 * Messages.xsd:573
 */
struct GX_EXPORT mDeleteFolderResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "DeleteFolderResponseMessage";

	using mResponseMessageType::mResponseMessageType;
};

/**
 * Messages.xsd:836
 */
struct GX_EXPORT mDeleteFolderResponse {
	std::vector<mDeleteFolderResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1040
 */
struct GX_EXPORT mDeleteItemRequest {
	mDeleteItemRequest() = default;
	explicit mDeleteItemRequest(const tinyxml2::XMLElement *);

	Enum::DisposalType DeleteType; // Attribute
	std::optional<Enum::CalendarItemCreateOrDeleteOperationType> SendMeetingCancellations;
	//<xs:attribute name="AffectedTaskOccurrences" type="t:AffectedTaskOccurrencesType" use="optional"/>
	//<xs:attribute name="SuppressReadReceipts" type="xs:boolean" use="optional"/>

	std::vector<sBaseItemId> ItemIds;
};

/**
 * Messages.xsd:1545
 */
struct GX_EXPORT mDeleteItemResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "DeleteItemResponseMessage";

	using mResponseMessageType::mResponseMessageType;
};

/**
 * Messages.xsd:1537
 */
struct GX_EXPORT mDeleteItemResponse {
	std::vector<mDeleteItemResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:842
 */
struct GX_EXPORT mEmptyFolderRequest {
	mEmptyFolderRequest() = default;
	explicit mEmptyFolderRequest(const tinyxml2::XMLElement *);

	Enum::DisposalType DeleteType; // Attribute
	bool DeleteSubFolders = false; // Attribute

	std::vector<sFolderId> FolderIds;
};

/**
 * Messages.xsd:574
 */
struct GX_EXPORT mEmptyFolderResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "EmptyFolderResponseMessage";

	using mResponseMessageType::mResponseMessageType;
};

/**
 * Messages.xsd:855
 */
struct GX_EXPORT mEmptyFolderResponse {
	std::vector<mEmptyFolderResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:781
 */
struct GX_EXPORT mFindFolderRequest {
	explicit mFindFolderRequest(const tinyxml2::XMLElement *);

	tFolderResponseShape FolderShape;
	std::optional<tFractionalPageView> FractionalPageFolderView; // Specified as variant, but easier to handle this way
	std::optional<tIndexedPageView> IndexedPageFolderView;
	std::optional<tRestriction> Restriction;
	std::vector<sFolderId> ParentFolderIds;
	Enum::FolderQueryTraversalType Traversal; // Attribute
};

/**
 * Messages.xsd:809
 */
struct GX_EXPORT mFindFolderResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "FindFolderResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::optional<tFindFolderParent> RootFolder;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:818
 */
struct GX_EXPORT mFindFolderResponse {
	std::vector<mFindFolderResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1154
 */
struct GX_EXPORT mFindItemRequest {
	explicit mFindItemRequest(const tinyxml2::XMLElement *);

	tItemResponseShape ItemShape;
	std::optional<tIndexedPageView> IndexedPageItemView;
	std::optional<tFractionalPageView> FractionalPageItemView;
	std::optional<tCalendarView> CalendarView;
	std::optional<tContactsView> ContactsView;
	//<xs:choice minOccurs="0">
	//  <xs:element name="GroupBy" type="t:GroupByType"/>
	//  <xs:element name="DistinguishedGroupBy" type="t:DistinguishedGroupByType"/>
	//</xs:choice>
	std::optional<tRestriction> Restriction;
	std::optional<std::vector<tFieldOrder>> SortOrder;
	//<xs:element name="SortOrder" type="t:NonEmptyArrayOfFieldOrdersType" minOccurs="0"/>
	std::vector<sFolderId> ParentFolderIds;
	std::optional<std::string> QueryString;
	Enum::ItemQueryTraversalType Traversal; // Attribute
};

/**
 * Messages.xsd:1553
 */
struct GX_EXPORT mFindItemResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "FindItemResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::optional<tFindItemParent> RootFolder;
	//<xs:element name="HighlightTerms" type="t:ArrayOfHighlightTermsType" minOccurs="0" />

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1563
 */
struct GX_EXPORT mFindItemResponse {
	std::vector<mFindItemResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1460
 */
struct GX_EXPORT mCreateAttachmentRequest {
	mCreateAttachmentRequest() = default;
	mCreateAttachmentRequest(const tinyxml2::XMLElement *);

	tItemId ParentItemId;
	std::vector<tFileAttachment> Attachments;
};

/**
 * Messages.xsd:1471
 */
struct GX_EXPORT mCreateAttachmentResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "CreateAttachmentResponseMessage";

	using mResponseMessageType::mResponseMessageType;
	using mResponseMessageType::success;

	void serialize(tinyxml2::XMLElement *) const;

	std::vector<sAttachment> Attachments;
};

struct GX_EXPORT mCreateAttachmentResponse {
	void serialize(tinyxml2::XMLElement *) const;

	std::vector<mCreateAttachmentResponseMessage> ResponseMessages;
};

/**
 * Messages.xsd:1482
 */
struct GX_EXPORT mGetAttachmentRequest {
	mGetAttachmentRequest() = default;
	mGetAttachmentRequest(const tinyxml2::XMLElement *);

	//<xs:element name="AttachmentShape" type="t:AttachmentResponseShapeType" minOccurs="0"/>
	std::vector<tRequestAttachmentId> AttachmentIds;
};

/**
 * Messages.xsd:1492
 */
struct GX_EXPORT mGetAttachmentResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "GetAttachmentResponseMessage";

	using mResponseMessageType::mResponseMessageType;
	using mResponseMessageType::success;

	void serialize(tinyxml2::XMLElement *) const;

	std::vector<sAttachment> Attachments;
};

struct GX_EXPORT mGetAttachmentResponse {
	void serialize(tinyxml2::XMLElement *) const;

	std::vector<mGetAttachmentResponseMessage> ResponseMessages;
};

/**
 * Messages.xsd:1502
 */
struct GX_EXPORT mDeleteAttachmentRequest {
	mDeleteAttachmentRequest() = default;
	mDeleteAttachmentRequest(const tinyxml2::XMLElement *);

	std::vector<tRequestAttachmentId> AttachmentIds;
};

/**
 * Messages.xsd:1512
 */
struct GX_EXPORT mDeleteAttachmentResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "DeleteAttachmentResponseMessage";

	using mResponseMessageType::mResponseMessageType;
	using mResponseMessageType::success;

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tRootItemId> RootItemId;
};

struct GX_EXPORT mDeleteAttachmentResponse {
	void serialize(tinyxml2::XMLElement *) const;

	std::vector<mDeleteAttachmentResponseMessage> ResponseMessages;
};

/**
 * Messages.xsd:2002
 */
struct GX_EXPORT mGetEventsRequest {
	mGetEventsRequest(const tinyxml2::XMLElement *);

	tSubscriptionId SubscriptionId;
	//<xs:element name="Watermark" type="t:WatermarkType"/>
};

/**
 * Messages.xsd:2016
 */
struct GX_EXPORT mGetEventsResponseMessage : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	std::optional<tNotification> Notification; // Only optional in case of error message

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2025
 */
struct GX_EXPORT mGetEventsResponse {
	std::vector<mGetEventsResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:692
 */
struct GX_EXPORT mGetFolderRequest {
	mGetFolderRequest() = default;
	mGetFolderRequest(const tinyxml2::XMLElement *);

	tFolderResponseShape FolderShape;
	std::vector<sFolderId> FolderIds;
};

struct GX_EXPORT mGetFolderResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "GetFolderResponseMessage";

	using mResponseMessageType::mResponseMessageType;
	using mResponseMessageType::success;

	void serialize(tinyxml2::XMLElement *) const;

	std::vector<sFolder> Folders;
};

/**
 * Messages.xsd:789
 */
struct GX_EXPORT mGetFolderResponse {
	void serialize(tinyxml2::XMLElement *) const;

	std::vector<mGetFolderResponseMessage> ResponseMessages;
};

/**
 * @brief      Get mail tips request
 *
 * Messages.xsg:1742
 */
struct GX_EXPORT mGetMailTipsRequest {
	explicit mGetMailTipsRequest(const tinyxml2::XMLElement *);

	tEmailAddressType SendingAs;
	std::vector<tEmailAddressType> Recipients;
	//Enum::MailTipTypes MailTipsRequested;
};

/**
 * Messages.xsd:1776
 */
struct GX_EXPORT mMailTipsResponseMessageType : public mResponseMessageType {
	static constexpr char NAME[] = "MailTipsResponseMessageType";

	using mResponseMessageType::success;

	std::optional<tMailTips> MailTips;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * @brief      Get mail tips response
 *
 * Messages.xsg:1760
 */
struct GX_EXPORT mGetMailTipsResponse : public mResponseMessageType {
	using mResponseMessageType::success;

	std::vector<mMailTipsResponseMessageType> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2685
 */
struct GX_EXPORT mGetRoomListsRequest {
	explicit mGetRoomListsRequest(const tinyxml2::XMLElement *);
};

/**
 * Messages.xsd:2696
 */
struct GX_EXPORT mGetRoomListsResponse : public mResponseMessageType {
	static constexpr char NAME[] = "GetRoomListsResponse";

	using mResponseMessageType::success;

	std::optional<std::vector<tRoomListEntry>> RoomLists;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2709
 */
struct GX_EXPORT mGetRoomsRequest {
	explicit mGetRoomsRequest(const tinyxml2::XMLElement *);

	tEmailAddressType RoomList;
};

/**
 * Messages.xsd:2723
 */
struct GX_EXPORT mGetRoomsResponse : public mResponseMessageType {
	static constexpr char NAME[] = "GetRoomsResponse";

	using mResponseMessageType::success;

	std::optional<std::vector<tRoomType>> Rooms;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1929
 */
struct GX_EXPORT mGetServerTimeZonesRequest {
	struct GX_EXPORT Id : public std::string, public NS_Types {
		static constexpr char NAME[] = "Id";
		using std::string::string;
	};

	mGetServerTimeZonesRequest() = default;
	explicit mGetServerTimeZonesRequest(const tinyxml2::XMLElement *);

	std::optional<std::vector<Id>> Ids;
	std::optional<bool> ReturnFullTimeZoneData; // Attribute
};

/**
 * Messages.xsd:1943
 */
struct GX_EXPORT mGetServerTimeZonesResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "GetServerTimeZonesResponseMessage";

	using mResponseMessageType::success;

	std::vector<tServerTimeZone> TimeZoneDefinitions;

	void serialize(tinyxml2::XMLElement *) const;
};

struct GX_EXPORT mGetServerTimeZonesResponse {
	void serialize(tinyxml2::XMLElement *) const;

	std::vector<mGetServerTimeZonesResponseMessage> ResponseMessages;
};

/**
 * Messages.xsd:2815
 */
struct GX_EXPORT mGetServiceConfigurationRequest {
	explicit mGetServiceConfigurationRequest(const tinyxml2::XMLElement *);

	std::optional<tEmailAddressType> ActingAs;
	std::vector<Enum::ServiceConfigurationType> RequestedConfiguration;
	//<xs:element minOccurs="0" maxOccurs="1" name="ConfigurationRequestDetails" type="t:ConfigurationRequestDetailsType" />
};

/**
 * Messages.xsd:2831
 */
struct GX_EXPORT mGetServiceConfigurationResponseMessageType :
    public mResponseMessageType {
	static constexpr char NAME[] = "ServiceConfigurationResponseMessageType";

	using mResponseMessageType::success;

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tMailTipsServiceConfiguration> MailTipsConfiguration;
	//<xs:element name="UnifiedMessagingConfiguration" type="t:UnifiedMessageServiceConfiguration" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="ProtectionRulesConfiguration" type="t:ProtectionRulesServiceConfiguration" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="PolicyNudgeRulesConfiguration" type="t:PolicyNudgeRulesServiceConfiguration" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="SharePointURLsConfiguration" type="t:SharePointURLsServiceConfiguration" minOccurs="0" maxOccurs="1"/>)
};

/**
 * Messages.xsd:2831
 */
struct GX_EXPORT mGetServiceConfigurationResponse : public mResponseMessageType {
	using mResponseMessageType::success;

	void serialize(tinyxml2::XMLElement *) const;

	std::vector<mGetServiceConfigurationResponseMessageType> ResponseMessages;
};

/**
 * Messages.xsd:2033
 */
struct GX_EXPORT mGetStreamingEventsRequest {
	explicit mGetStreamingEventsRequest(const tinyxml2::XMLElement *);

	std::vector<tSubscriptionId> SubscriptionIds;
	int ConnectionTimeout; //Minutes
};

/**
 * Messages.xsd:2048
 */
struct GX_EXPORT mGetStreamingEventsResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "GetStreamingEventsResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::vector<tNotification> Notifications;
	std::vector<tSubscriptionId> ErrorSubscriptionIds;
	std::optional<Enum::ConnectionStatusType> ConnectionStatus;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2063
 */
struct GX_EXPORT mGetStreamingEventsResponse {
	std::vector<mGetStreamingEventsResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2204
 */
struct GX_EXPORT mGetUserAvailabilityRequest {
	mGetUserAvailabilityRequest() = default;
	explicit mGetUserAvailabilityRequest(const tinyxml2::XMLElement *);

	std::optional<tSerializableTimeZone> TimeZone;
	std::vector<tMailboxData> MailboxDataArray;
	std::optional<tFreeBusyViewOptions> FreeBusyViewOptions;
	std::optional<tSuggestionsViewOptions> SuggestionsViewOptions;
};

/**
 * Messages.xsd:2182
 */
struct GX_EXPORT mFreeBusyResponse : public NS_Messages {
	static constexpr char NAME[] = "FreeBusyResponse";

	mFreeBusyResponse() = default;
	explicit mFreeBusyResponse(tFreeBusyView &&o) noexcept(noexcept(std::optional<tFreeBusyView>(std::move(o))));

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<tFreeBusyView> FreeBusyView;
	std::optional<mResponseMessageType> ResponseMessage;
};

/**
 * Messages.xsd:3486
 */
struct GX_EXPORT mGetAppManifestsRequest {
	explicit inline mGetAppManifestsRequest(const tinyxml2::XMLElement *) {} // nothing to do here for now

	//<xs:element name="ApiVersionSupported" type="xs:string" minOccurs="0" maxOccurs="1" />
	//<xs:element name="SchemaVersionSupported" type="xs:string" minOccurs="0" maxOccurs="1" />
	//<xs:element name="IncludeAllInstalledAddIns" type="xs:boolean" minOccurs="0" maxOccurs="1" />
	//<xs:element name="IncludeEntitlementData" type="xs:boolean" minOccurs="0" maxOccurs="1" />
	//<xs:element name="IncludeManifestData" type="xs:boolean" minOccurs="0" maxOccurs="1" />
	//<xs:element name="IncludeCustomAppsData" type="xs:boolean" minOccurs="0" maxOccurs="1" />
	//<xs:element name="ExtensionIds" type="m:ListOfExtensionIdsType" minOccurs="0" maxOccurs="1" />
	//<xs:element name="AddIns" type="m:ArrayOfPrivateCatalogAddInsType" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="IncludeExtensionMetaData" type="xs:boolean" minOccurs="0" maxOccurs="1" />
};

/**
 * Messages.xsd:3511
 */
struct GX_EXPORT mGetAppManifestsResponse : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	void serialize(tinyxml2::XMLElement *) const;
	//<xs:choice>
	//	<xs:element name="Apps" type="t:ArrayOfAppsType" maxOccurs="1"/>
	//	<xs:element name="Manifests" type="m:ArrayOfAppManifestsType" maxOccurs="1"/>
	//</xs:choice>
};

/**
 * Messages.xsd (GetAppMarketplaceUrlType)
 */
struct GX_EXPORT mGetAppMarketplaceUrlRequest {
	explicit inline mGetAppMarketplaceUrlRequest(const tinyxml2::XMLElement *) {} // nothing to do here for now

	//<xs:element name="ApiVersionSupported" type="xs:string" minOccurs="0" maxOccurs="1"/>
	//<xs:element name="SchemaVersionSupported" type="xs:string" minOccurs="0" maxOccurs="1"/>
};

/**
 * Messages.xsd (GetAppMarketplaceUrlResponseMessageType)
 */
struct GX_EXPORT mGetAppMarketplaceUrlResponse : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	void serialize(tinyxml2::XMLElement *) const;

	std::optional<std::string> AppMarketplaceUrl;
};

/**
 * GetUnifiedGroupsSettingsType, not in the published Messages.xsd
 */
struct GX_EXPORT mGetUnifiedGroupsSettingsRequest {
	explicit inline mGetUnifiedGroupsSettingsRequest(const tinyxml2::XMLElement *) {}
};

/**
 * GetUnifiedGroupsSettingsResponseMessage, as Exchange SE sends it
 */
struct GX_EXPORT mGetUnifiedGroupsSettingsResponse : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	void serialize(tinyxml2::XMLElement *) const;

	/* Gromox has no Microsoft 365 groups */
	bool GroupsEnabled = false, GroupCreationEnabled = false;
	bool IsUnifiedGroupsAddressListPresent = false;
	bool HiddenMembershipGroupsCreationEnabled = false;
};

/**
 * Messages.xsd:2204
 */
struct GX_EXPORT mGetUserAvailabilityResponse {
	void serialize(tinyxml2::XMLElement *) const;

	std::optional<std::vector<mFreeBusyResponse>> FreeBusyResponseArray;
	//<xs:element minOccurs="0" maxOccurs="1" name="SuggestionsResponse" type="m:SuggestionsResponseType" />
};

/**
 * Messages.xsd:4116
 */
struct GX_EXPORT mGetUserPhotoRequest {
	mGetUserPhotoRequest() = default;
	explicit mGetUserPhotoRequest(const tinyxml2::XMLElement *);

	std::string Email;
	// We currently have no means of resizing/converting photos, so we'll ignore the request data
	//<xs:element name="SizeRequested" type="t:UserPhotoSizeType" minOccurs="1" maxOccurs="1" />
	//<xs:element name="TypeRequested" type="t:UserPhotoTypeType" minOccurs="0" maxOccurs="1" />
};

/**
 * Messages.xsd:4131
 *
 * Does not utilize ResponseMessages array indirection,
 * instead contains response data directly.
 */
struct GX_EXPORT mGetUserPhotoResponse : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	bool HasChanged = true; // There is currently no mechanism to determine this, so always return true.
	sBase64Binary PictureData;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * @brief      Out-of-office settings request
 *
 * Messages.xsg:2215
 */
struct GX_EXPORT mGetUserOofSettingsRequest {
	mGetUserOofSettingsRequest() = default;
	explicit mGetUserOofSettingsRequest(const tinyxml2::XMLElement *);

	tMailbox Mailbox;
};

/**
 * @brief      Out-of-office settings response
 *
 * Messages.xsd:2228
 */
struct GX_EXPORT mGetUserOofSettingsResponse {
	mResponseMessageType ResponseMessage;
	std::optional<tUserOofSettings> OofSettings;

	/* OXWOOF v15 §7.1 says it's optional, but OL disagrees */
	std::string AllowExternalOof = "All";

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1968
 */
struct GX_EXPORT mMarkAsJunkRequest {
	explicit mMarkAsJunkRequest(const tinyxml2::XMLElement *);

	std::vector<sBaseItemId> ItemIds;
	bool IsJunk; //Attribute
	bool MoveItem; //Attribute
};

/**
 * Messages.xsd:1980
 */
struct GX_EXPORT mMarkAsJunkResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "MarkAsJunkResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::optional<tItemId> MovedItemId;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1975
 */
struct GX_EXPORT mMarkAsJunkResponse {
	std::vector<mMarkAsJunkResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:873
 */
struct GX_EXPORT mMoveFolderRequest : public mBaseMoveCopyFolder {
	mMoveFolderRequest() : mBaseMoveCopyFolder(false) {}
	explicit mMoveFolderRequest(const tinyxml2::XMLElement *);
};

/**
 * Messages.xsd:579
 */
struct GX_EXPORT mMoveFolderResponseMessage : public mFolderInfoResponseMessage {
	static constexpr char NAME[] = "MoveFolderResponseMessage";

	using mFolderInfoResponseMessage::mFolderInfoResponseMessage;
};

/**
 * Messages.xsd:914
 */
struct GX_EXPORT mMoveFolderResponse {
	std::vector<mMoveFolderResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1093
 */
struct GX_EXPORT mMoveItemRequest : public mBaseMoveCopyItem {
	mMoveItemRequest() : mBaseMoveCopyItem(false) {}
	explicit mMoveItemRequest(const tinyxml2::XMLElement *);
};

/**
 * Messages.xsd:597
 */
struct GX_EXPORT mMoveItemResponseMessage : public mItemInfoResponseMessage {
	static constexpr char NAME[] = "MoveItemResponseMessage";

	using mItemInfoResponseMessage::mItemInfoResponseMessage;
};

/**
 * Messages.xsd:1524
 */
struct GX_EXPORT mMoveItemResponse {
	std::vector<mMoveItemResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * @brief      Out-of-office settings set request
 *
 * Messages.xsd:2239
 */
struct GX_EXPORT mSetUserOofSettingsRequest {
	mSetUserOofSettingsRequest() = default;
	explicit mSetUserOofSettingsRequest(const tinyxml2::XMLElement *);

	tMailbox Mailbox;
	tUserOofSettings UserOofSettings;
};

/**
 * @brief      Out-of-office settings set response
 *
 * Messages.xsd:2254
 */
struct GX_EXPORT mSetUserOofSettingsResponse {
	mResponseMessageType ResponseMessage;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2098
 */
struct GX_EXPORT mSyncFolderHierarchyRequest {
	explicit mSyncFolderHierarchyRequest(const tinyxml2::XMLElement *);

	tFolderResponseShape FolderShape;
	std::optional<tTargetFolderIdType> SyncFolderId;
	std::optional<std::string> SyncState;
};

/**
 * Messages.xsd:2111
 */
struct GX_EXPORT mSyncFolderHierarchyResponseMessage : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	static constexpr char NAME[] = "SyncFolderHierarchyResponseMessage";

	std::optional<std::string> SyncState;
	std::optional<bool> IncludesLastFolderInRange;
	std::optional<std::vector<tSyncFolderHierarchyChange>> Changes;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2122
 */
struct GX_EXPORT mSyncFolderHierarchyResponse {
	std::vector<mSyncFolderHierarchyResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2129
 */
struct GX_EXPORT mSyncFolderItemsRequest {
	explicit mSyncFolderItemsRequest(const tinyxml2::XMLElement *);

	tItemResponseShape ItemShape;
	tTargetFolderIdType SyncFolderId;
	std::optional<std::string> SyncState;
	int32_t MaxChangesReturned;
	std::optional<Enum::SyncFolderItemsScopeType> SyncScope;

	//<xs:element name="Ignore" type="t:ArrayOfBaseItemIdsType" minOccurs="0"/>
};

struct GX_EXPORT mSyncFolderItemsResponseMessage : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	static constexpr char NAME[] = "SyncFolderItemsResponseMessage";

	std::optional<std::string> SyncState;
	std::optional<bool> IncludesLastItemInRange;
	std::vector<tSyncFolderItemsChange> Changes;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2156
 */
struct GX_EXPORT mSyncFolderItemsResponse {
	std::vector<mSyncFolderItemsResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:946
 */
struct GX_EXPORT mGetItemRequest {
	mGetItemRequest() = default;
	explicit mGetItemRequest(const tinyxml2::XMLElement *);

	tItemResponseShape ItemShape;
	std::vector<sBaseItemId> ItemIds;
};

struct GX_EXPORT mGetItemResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "GetItemResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::vector<sItem> Items;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1519
 */
struct GX_EXPORT mGetItemResponse {
	std::vector<mGetItemResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2781 (simplified)
 */
struct GX_EXPORT mFindPeopleRequest {
	mFindPeopleRequest() = default;
	explicit mFindPeopleRequest(const tinyxml2::XMLElement *);

	std::string QueryString;
};

/**
 * Messages.xsd:2788 (simplified)
 */
/*
 * Unlike most EWS operations, FindPeople's response is not wrapped in a
 * ResponseMessages/FindPeopleResponseMessage batch envelope - a real
 * Exchange capture showed ResponseClass sits directly on the
 * FindPeopleResponse root element, with People/TotalNumberOfPeopleInView/
 * FirstMatchingRowIndex/FirstLoadedRowIndex as direct children. Outlook
 * Mac silently discarded every prior (structurally over-nested) response
 * regardless of content correctness because of this.
 */
struct GX_EXPORT mFindPeopleResponse : public mResponseMessageType {
	using mResponseMessageType::mResponseMessageType;

	std::optional<std::vector<tPersona>> People;
	std::optional<uint32_t> TotalNumberOfPeopleInView;
	std::optional<uint32_t> FirstMatchingRowIndex, FirstLoadedRowIndex;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd (AddEntityFeedbackType)
 */
struct GX_EXPORT mAddEntityFeedbackRequest {
	explicit mAddEntityFeedbackRequest(const tinyxml2::XMLElement *);

	size_t entries = 0;
};

/**
 * Messages.xsd (AddEntityFeedbackResponseType)
 */
struct GX_EXPORT mAddEntityFeedbackResponse : public mResponseMessageType {
	using mResponseMessageType::success;

	int32_t ErrorCount = 0;
	std::string ErrorDetails;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:9062
 *
 * Only scopes within the primary mailbox are evaluated.
 */
struct GX_EXPORT sSearchScope {
	sSearchScope() = default;
	explicit sSearchScope(const tinyxml2::XMLElement *);

	struct Primary {
		/* Types.xsd:9008. Neither set means the whole mailbox. */
		std::optional<tDistinguishedFolderId> WellKnownFolder;
		std::optional<std::string> FolderId; ///< Depends on IdFormat
	};

	bool any = false; ///< At least one scope is named
	std::vector<Primary> PrimaryMailboxSearchScope;
};

/**
 * Messages.xsd:4311
 */
struct GX_EXPORT mStartSearchSessionRequest {
	explicit mStartSearchSessionRequest(const tinyxml2::XMLElement *);

	std::optional<std::string> SearchSessionId;
	std::optional<std::string> WarmupOptions;
	//<xs:element name="SuggestionTypes" type="t:SuggestionKindType" minOccurs="1" maxOccurs="1" />
	sSearchScope SearchScope;
	std::optional<Enum::IdFormatType> IdFormat;
	//<xs:element name="ApplicationId" type="xs:string" minOccurs="0" maxOccurs="1" />
	//<xs:element name="Scenario" type="xs:string" minOccurs="0" maxOccurs="1" />
};

/**
 * Messages.xsd:4337
 */
struct GX_EXPORT mGetSearchSuggestionsRequest {
	explicit mGetSearchSuggestionsRequest(const tinyxml2::XMLElement *);

	std::optional<std::string> SearchSessionId;
	//<xs:element name="Query" type="xs:string" minOccurs="0" maxOccurs="1" />
	std::optional<std::string> SuggestionTypes;
	//<xs:element name="SuggestionsPrimer" type="xs:boolean" minOccurs="0" maxOccurs="1" />
	std::optional<int64_t> MaxSuggestionsCountPerSuggestionType;
	//<xs:element name="SearchScope" type="t:ArrayOfSearchScopeType" minOccurs="0" maxOccurs="1" />
	//<xs:element name="Scenario" type="xs:string" minOccurs="0" maxOccurs="1"/>
};

/**
 * Types.xsd:9136
 */
struct GX_EXPORT tSearchSuggestions {
	int64_t TDSuggestionsBatchId = 0;
	std::string TDSuggestionsInstanceId;
	//<xs:element name="Suggestion" type="t:SuggestionType" minOccurs="0" maxOccurs="unbounded"/>
	//<xs:element name="DiagnosticsData" type="t:SearchDiagnosticsType" minOccurs="0" maxOccurs="1" />

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:4354
 */
struct GX_EXPORT mGetSearchSuggestionsResponse : public mResponseMessageType {
	using mResponseMessageType::success;

	std::optional<tSearchSuggestions> SearchSuggestions;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:4393
 */
struct GX_EXPORT mExecuteSearchRequest {
	explicit mExecuteSearchRequest(const tinyxml2::XMLElement *);

	//<xs:element name="ApplicationId" type="t:SearchApplicationIdType" minOccurs="1" maxOccurs="1"/>
	//<xs:element name="Scenario" type="xs:string" minOccurs="1" maxOccurs="1"/>
	std::optional<std::string> SearchSessionId;
	sSearchScope SearchScope;
	std::optional<std::string> Query;
	//<xs:element name="AnalyzedQuery" type="t:AnalyzedQuery" minOccurs="0" maxOccurs="1" />
	std::optional<int64_t> ResultRowCount;
	std::optional<int64_t> ResultRowOffset;
	//<xs:element name="MaxResultsCountHint" type="xs:long" minOccurs="0" maxOccurs="1" />
	std::optional<int64_t> MaxPreviewLength;
	//<xs:element name="SearchRefiners" minOccurs="0" maxOccurs="1">
	//<xs:element name="ExtendedKeywords" minOccurs="0" maxOccurs="1">
	//<xs:element name="RetrieveRefiners" type="xs:boolean" minOccurs="0" maxOccurs="1" />
	//<xs:element name="MaxRefinersCountPerRefinerType" type="xs:long" minOccurs="0" maxOccurs="1" />
	std::optional<Enum::IdFormatType> IdFormat;
	std::optional<std::string> ItemTypes;
	//<xs:element name="PropertySetName" type="t:SearchResultsPropertySetNameType" minOccurs="0" maxOccurs="1" />
	std::optional<tRestriction> SearchRestrictions;
	std::optional<bool> IncludeDeleted;
	std::optional<std::string> SortOrder;
	//<xs:element name="KeywordMatchOption" type="t:MatchOptionsType" default="Prefix" minOccurs="0" maxOccurs="1"/>
	std::optional<bool> ReturnAdditionalIds;
};

/**
 * Types.xsd:9255
 * @hexIds: IdFormat of the request is HexEntryId
 * @additionalIds: ReturnAdditionalIds of the request
 */
struct GX_EXPORT tSearchResults {
	std::vector<sItem> Items;
	//<xs:element name="Conversations" minOccurs="0" maxOccurs="1">
	//<xs:element name="People" minOccurs="0" maxOccurs="1">
	bool MoreResultsAvailable = false;
	int32_t RefinerTelemetryBatchId = 0;
	//<xs:element name="SearchRefiners" minOccurs="0" maxOccurs="1">
	//<xs:element name="DiagnosticsData" type="t:SearchDiagnosticsType" minOccurs="0" maxOccurs="1" />
	int32_t SearchResultsCount = 0;
	int32_t TotalResultsCount = 0;
	std::vector<std::string> SearchTerms;
	std::string QueryId;
	//<xs:element name="MailboxesInformation" minOccurs="0" maxOccurs="1">

	bool hexIds = false, additionalIds = false;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:4437
 */
struct GX_EXPORT mExecuteSearchResponse : public mResponseMessageType {
	using mResponseMessageType::success;

	std::optional<tSearchResults> SearchResults;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:4449
 */
struct GX_EXPORT mEndSearchSessionRequest {
	explicit mEndSearchSessionRequest(const tinyxml2::XMLElement *);

	std::optional<std::string> SearchSessionId;
};

/**
 * Messages.xsd (simplified)
 */
struct GX_EXPORT mGetPersonaRequest {
	explicit mGetPersonaRequest(const tinyxml2::XMLElement *);

	std::optional<tEmailAddressType> EmailAddress;
};

/**
 * Messages.xsd (simplified)
 */
struct GX_EXPORT mGetPersonaResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "GetPersonaResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::optional<tPersona> Persona;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1676
 */
struct GX_EXPORT mResolveNamesRequest {
	explicit mResolveNamesRequest(const tinyxml2::XMLElement *);

	std::optional<std::vector<sFolderId>> ParentFolderIds;
	std::string UnresolvedEntry;

	std::optional<bool> ReturnFullContactData; //Attribute
	std::optional<Enum::ResolveNamesSearchScopeType> SearchScope; //Attribute
	std::optional<Enum::DefaultShapeNamesType> ContactDataShape; //Attribute
};

/**
 * Messages.xsd:1706
 */
struct GX_EXPORT mResolveNamesResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "ResolveNamesResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::optional<tResolutionSet> ResolutionSet;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1694
 */
struct GX_EXPORT mResolveNamesResponse {
	std::vector<mResolveNamesResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * MS-OXWSDLIST / Messages.xsd
 */
struct GX_EXPORT mExpandDLRequest {
	explicit mExpandDLRequest(const tinyxml2::XMLElement *);

	tEmailAddressType Mailbox;
};

/**
 * MS-OXWSDLIST / Types.xsd
 */
struct GX_EXPORT tDLExpansion : public tFindResponsePagingAttributes {
	std::vector<tEmailAddressType> Mailbox;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * MS-OXWSDLIST / Messages.xsd
 */
struct GX_EXPORT mExpandDLResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "ExpandDLResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::optional<tDLExpansion> DLExpansion;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * MS-OXWSDLIST / Messages.xsd
 */
struct GX_EXPORT mExpandDLResponse {
	std::vector<mExpandDLResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1121
 */
struct GX_EXPORT mSendItemRequest {
	mSendItemRequest() = default;
	explicit mSendItemRequest(const tinyxml2::XMLElement *);

	bool SaveItemToFolder = false;  // Attribute

	std::vector<sBaseItemId> ItemIds;
	std::optional<tTargetFolderIdType> SavedItemFolderId;
};

/**
 * Messages.xsd:572
 */
struct GX_EXPORT mSendItemResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "SendItemResponseMessage";

	using mResponseMessageType::mResponseMessageType;
};

/**
 * Messages.xsd:1136
 */
struct GX_EXPORT mSendItemResponse {
	std::vector<mSendItemResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1951
 */
struct GX_EXPORT mSubscribeRequest {
	static constexpr char NAME[] = "Subscribe";

	explicit mSubscribeRequest(const tinyxml2::XMLElement *);

	std::variant<tPullSubscriptionRequest, tPushSubscriptionRequest, tStreamingSubscriptionRequest> subscription;
};

/**
 * Messages.xsd:1965
 */
struct GX_EXPORT mSubscribeResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "SubscribeResponseMessage";

	std::optional<tSubscriptionId> SubscriptionId;
	//<xs:element name="Watermark" type="t:WatermarkType"  minOccurs="0"/>

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:886
 */
struct GX_EXPORT mUpdateFolderRequest {
	mUpdateFolderRequest() = default;
	explicit mUpdateFolderRequest(const tinyxml2::XMLElement *);

	std::vector<tFolderChange> FolderChanges;
};

/**
 * Messages.xsd:578
 */
struct GX_EXPORT mUpdateFolderResponseMessage : public mFolderInfoResponseMessage {
	static constexpr char NAME[] = "UpdateFolderResponseMessage";

	using mFolderInfoResponseMessage::mFolderInfoResponseMessage;
};

/**
 * Messages.xsd:908
 */
struct GX_EXPORT mUpdateFolderResponse {
	std::vector<mUpdateFolderResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1975
 */
struct GX_EXPORT mSubscribeResponse {
	std::vector<mSubscribeResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:1982
 */
struct GX_EXPORT mUnsubscribeRequest {
	mUnsubscribeRequest(const tinyxml2::XMLElement *);

	tSubscriptionId SubscriptionId;
};

/**
 * Implicitly declared at Messages.xsd:1994
 */
struct GX_EXPORT mUnsubscribeResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "UnsubscribeResponseMessage";

	using mResponseMessageType::mResponseMessageType;
};

/**
 * Messages.xsd:1994
 */
struct GX_EXPORT mUnsubscribeResponse {
	std::vector<mUnsubscribeResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:973
 */
struct GX_EXPORT mUpdateItemRequest {
	explicit mUpdateItemRequest(const tinyxml2::XMLElement *);

	//<xs:element name="SavedItemFolderId" type="t:TargetFolderIdType" minOccurs="0"/>
	std::vector<tItemChange> ItemChanges;
	std::optional<std::string> ConflictResolution; //Attribute
	std::optional<Enum::MessageDispositionType> MessageDisposition;
	std::optional<Enum::CalendarItemUpdateOperationType> SendMeetingInvitationsOrCancellations;
	std::optional<bool> SuppressReadReceipts;
};

/**
 * Messages.xsd:1000
 */
struct GX_EXPORT mUpdateItemResponseMessage : public mItemInfoResponseMessage {
	static constexpr char NAME[] = "UpdateItemResponseMessage";

	using mItemInfoResponseMessage::mItemInfoResponseMessage;

	tConflictResults ConflictResults;

	void serialize(tinyxml2::XMLElement *) const;
};

struct GX_EXPORT mUpdateItemResponse {
	std::vector<mUpdateItemResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/*
 * Types.xsd:7203
 */
struct GX_EXPORT tUserConfigurationName : public tTargetFolderIdType {
	explicit tUserConfigurationName(const tinyxml2::XMLElement *);

	std::string Name; //Attribute

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:7227
 */
struct GX_EXPORT tUserConfigurationDictionaryObject {
	Enum::UserConfigurationDictionaryObjectTypesType Type;
	std::vector<std::string> Value;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:7234
 */
struct GX_EXPORT tUserConfigurationDictionaryEntry {
	tUserConfigurationDictionaryObject DictionaryKey;
	std::optional<tUserConfigurationDictionaryObject> DictionaryValue;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Types.xsd:7241
 */
struct GX_EXPORT tUserConfigurationDictionary {
	std::vector<tUserConfigurationDictionaryEntry> DictionaryEntry;

	void serialize(tinyxml2::XMLElement *) const;
};

/*
 * Types.xsd:7247
 */
struct GX_EXPORT tUserConfiguration {
	explicit inline tUserConfiguration(const tUserConfigurationName& ucn) : UserConfigurationName(ucn) {}
	explicit tUserConfiguration(const tinyxml2::XMLElement *);

	tUserConfigurationName UserConfigurationName;
	std::optional<tItemId> ItemId;
	std::optional<tUserConfigurationDictionary> Dictionary;
	std::optional<sBase64Binary> XmlData;
	std::optional<sBase64Binary> BinaryData;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2544
 */
struct GX_EXPORT mCreateUserConfigurationRequest {
	explicit mCreateUserConfigurationRequest(const tinyxml2::XMLElement *);

	tUserConfiguration UserConfiguration;
};

struct GX_EXPORT mCreateUserConfigurationResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "CreateUserConfigurationResponseMessage";

	using mResponseMessageType::mResponseMessageType;
};

struct GX_EXPORT mCreateUserConfigurationResponse {
	std::vector<mCreateUserConfigurationResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsg:2557
 */
struct GX_EXPORT mGetUserConfigurationRequest {
	explicit mGetUserConfigurationRequest(const tinyxml2::XMLElement *);

	tUserConfigurationName UserConfigurationName;
	Enum::UserConfigurationPropertyType UserConfigurationProperties;
};

/**
 * Messages.xsg:2571
 */
struct GX_EXPORT mGetUserConfigurationResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "GetUserConfigurationResponseMessage";

	using mResponseMessageType::mResponseMessageType;

	std::optional<tUserConfiguration> UserConfiguration;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsg:2581
 */
struct GX_EXPORT mGetUserConfigurationResponse {
	std::vector<mGetUserConfigurationResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2590
 */
struct GX_EXPORT mUpdateUserConfigurationRequest {
	explicit mUpdateUserConfigurationRequest(const tinyxml2::XMLElement *);

	tUserConfiguration UserConfiguration;
};

struct GX_EXPORT mUpdateUserConfigurationResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "UpdateUserConfigurationResponseMessage";

	using mResponseMessageType::mResponseMessageType;
};

struct GX_EXPORT mUpdateUserConfigurationResponse {
	std::vector<mUpdateUserConfigurationResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2605
 */
struct GX_EXPORT mDeleteUserConfigurationRequest {
	explicit mDeleteUserConfigurationRequest(const tinyxml2::XMLElement *);

	tUserConfigurationName UserConfigurationName;
};

struct GX_EXPORT mDeleteUserConfigurationResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "DeleteUserConfigurationResponseMessage";

	using mResponseMessageType::mResponseMessageType;
};

struct GX_EXPORT mDeleteUserConfigurationResponse {
	std::vector<mDeleteUserConfigurationResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2321
 */
struct GX_EXPORT mGetDelegateRequest {
	explicit mGetDelegateRequest(const tinyxml2::XMLElement *);

	tEmailAddressType Mailbox;
	std::optional<std::vector<tUserId>> UserIds;
	std::optional<bool> IncludePermissions;
};

struct GX_EXPORT mDelegateUserResponseMessage : public mResponseMessageType {
	static constexpr char NAME[] = "DelegateUserResponseMessageType";

	tDelegateUser DelegateUser;

	void serialize(tinyxml2::XMLElement *) const;
};

struct GX_EXPORT mGetDelegateResponse : public mResponseMessageType {
	using mResponseMessageType::success;

	std::vector<mDelegateUserResponseMessage> ResponseMessages;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * Messages.xsd:2274
 */
struct GX_EXPORT mAddDelegateRequest {
	explicit mAddDelegateRequest(const tinyxml2::XMLElement *);

	tEmailAddressType Mailbox;
	std::vector<tDelegateUser> DelegateUsers;
};

/**
 * Messages.xsd:2295
 */
struct GX_EXPORT mRemoveDelegateRequest {
	explicit mRemoveDelegateRequest(const tinyxml2::XMLElement *);

	tEmailAddressType Mailbox;
	std::vector<tUserId> UserIds;
};

/**
 * Messages.xsd:2305
 */
struct GX_EXPORT mUpdateDelegateRequest {
	explicit mUpdateDelegateRequest(const tinyxml2::XMLElement *);

	tEmailAddressType Mailbox;
	std::vector<tDelegateUser> DelegateUsers;
};

/**
 * @brief      Get inbox rules request
 *
 * Messages.xsg:2935
 */
struct GX_EXPORT mGetInboxRulesRequest {
	mGetInboxRulesRequest() = default;
	explicit mGetInboxRulesRequest(const tinyxml2::XMLElement *);

	std::optional<std::string> MailboxSmtpAddress;
};

/**
 * @brief      Get inbox rules response
 *
 * Messages.xsg:2959
 */
struct GX_EXPORT mGetInboxRulesResponse : public mResponseMessageType {
	static constexpr char NAME[] = "GetInboxRulesResponse";

	using mResponseMessageType::success;

	std::optional<bool> OutlookRuleBlobExists;
	std::vector<Rules::Rule> InboxRules;

	void serialize(tinyxml2::XMLElement *) const;
};

/**
 * @brief      Update inbox rules request
 *
 * MS-OXWSRULES v9.0 §3.1.4.2.3.1
 */
struct GX_EXPORT mUpdateInboxRulesRequest {
	mUpdateInboxRulesRequest() = default;
	explicit mUpdateInboxRulesRequest(const tinyxml2::XMLElement *);

	std::optional<std::string> MailboxSmtpAddress;
	std::optional<bool> RemoveOutlookRuleBlob;
	std::vector<Rules::Operation> Operations;
};

/**
 * @brief      Update inbox rules response
 *
 * MS-OXWSRULES v9.0 §3.1.4.2.3.2
 */
struct GX_EXPORT mUpdateInboxRulesResponse : public mResponseMessageType {
	static constexpr char NAME[] = "UpdateInboxRulesResponse";

	using mResponseMessageType::success;

	std::vector<Rules::OperationError> RuleOperationErrors;

	void serialize(tinyxml2::XMLElement *) const;
};

#undef ALIAS

extern GX_EXPORT void putBody(const Enum::BodyTypeType &, const char *text, sShape &, bool text_form = true);
extern GX_EXPORT void putBodyText(std::string_view html, sShape &);
extern GX_EXPORT void putSensitivity(uint32_t idx, sShape &);
extern GX_EXPORT void putDate(proptag_t, time_point, bool local, sShape &);
extern GX_EXPORT void putPercentComplete(double pc, sShape &);
extern GX_EXPORT void putStrArray(proptag_t, const std::vector<std::string> &, sShape &);
extern GX_EXPORT tTaskRecurrence taskRecurrenceOf(const RECURRENCE_PATTERN &);

}
