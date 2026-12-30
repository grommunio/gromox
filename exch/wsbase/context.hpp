#pragma once
#include <chrono>
#include <cstdint>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>
#include <gromox/clock.hpp>
#include <gromox/element_data.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/mapi_types.hpp>
#include <include/gromox/pcl.hpp>
#include "backend.hpp"
#include "exceptions.hpp"
#include "structures.hpp"

namespace gromox::wsbase {

/**
 * @brief      User a context works for
 */
struct GX_EXPORT identity {
	const char *username = nullptr, *maildir = nullptr, *lang = nullptr;
};

/**
 * Request settings of a context
 * @defer_send: SendItem leaves a message with a later send time to the store
 * @exception_attendees: An exception of a series has attendees of its own
 * @live_only: validate() takes a soft-deleted message as absent
 * @body_text: A new HTML body is also stored as text
 * @pre2010: The client asked for a schema older than Exchange 2010
 */
struct GX_EXPORT context_opts {
	std::string culture; ///< Language for server text, empty for the language of the user
	std::optional<Structures::sRecurrenceFrame> recurrence_frame; ///< Time zone of recurrences the caller passes
	std::optional<Structures::tSerializableTimeZone> tz_context; ///< Time zone the caller asks for
	bool defer_send = false, exception_attendees = false;
	bool live_only = false, body_text = false;
	bool pre2010 = false;
};

/**
 * Mailbox session of one user
 *
 * @identity:      The strings of the identity (must outlive the context)
 * @m_act_user:    Buffer to hold the username set by act_as
 * @m_act_maildir: Buffer to hold the maildir set by act_as
 * @m_tz_context:  Time zone the request asks for
 * @m_defer_send:  Whether SendItem may defer
 * @m_exception_attendees: Whether exceptions have attendees of their own
 * @m_live_only:   Whether validate refuses soft-deleted messages
 * @m_body_text:   Whether a new HTML body is also stored as text
 * @m_pre2010:     Whether the client asked for a schema older than Exchange 2010
 */
class GX_EXPORT context {
	public:
	context(detail::ContextKey, const identity &, const backend &, context_opts = {});
	NOMOVE(context);

	Structures::sFolder create(const std::string&, const Structures::sFolderSpec&, const Structures::sFolder&) const;
	Structures::sItem create(const std::string&, const Structures::sFolderSpec&, const MESSAGE_CONTENT&, bool = false) const;
	std::optional<uint64_t> createCalendarItemFromMeetingRequest(const Structures::tItemId&, uint32_t, const std::string * = nullptr, uint32_t * = nullptr) const;
	uint32_t occurrenceSequence(const std::string &, uint64_t, uint32_t, proptag_t) const;
	static uint32_t busyForResponse(uint32_t, const uint32_t *, const uint32_t *, const uint32_t *);
	uint32_t busyForResponse(const std::string &, const TPROPVAL_ARRAY &, uint32_t) const;
	uint32_t busyForResponse(const std::string &, uint64_t, uint32_t) const;
	std::optional<uint64_t> acceptOccurrence(const Structures::sFolderSpec &, const std::string &, const TPROPVAL_ARRAY &, uint32_t, uint32_t) const;
	std::optional<std::string> delegatePrincipal(const TPROPVAL_ARRAY &, const std::string &) const;
	void checkPrincipalCalendar(const std::string &) const;
	void remapNamedProps(const std::string &, const std::string &, MESSAGE_CONTENT &) const;
	const char* effectiveUser(const Structures::sFolderSpec&) const;
	std::string essdn_to_username(const std::string&) const;
	std::string exportContent(const std::string&, const MESSAGE_CONTENT&, const std::string&) const;
	std::optional<uint64_t> findMeetingObject(const Structures::tItemId &, const std::string * = nullptr) const;
	std::optional<std::pair<uint64_t, uint32_t>> findMeetingInstance(const Structures::tItemId &) const;
	std::string get_maildir(const Structures::tMailbox&) const;
	std::string get_maildir(const std::string&) const;
	uint32_t getAccountId(const std::string&, bool) const;
	std::string getDir(const Structures::sFolderSpec&) const;
	std::string storeOwner(const std::string &) const;
	std::string storeEntryId(const std::string &) const;
	bool actsAsOwner(const std::string &) const;
	bool onSendAsList(const std::string &) const;
	std::vector<TAGGED_PROPVAL> meetingIdentity(const std::string &) const;
	TAGGED_PROPVAL getFolderEntryId(const std::string&, uint64_t) const;
	template<typename T> const T *getFolderProp(const std::string &, uint64_t, proptag_t) const;
	TPROPVAL_ARRAY getFolderProps(const std::string&, uint64_t, proptag_cspan) const;
	std::pair<std::list<Structures::sNotificationEvent>, bool> getEvents(const Structures::tSubscriptionId&) const;
	TAGGED_PROPVAL getFolderEntryId(const Structures::sFolderSpec&) const;
	TPROPVAL_ARRAY getFolderProps(const Structures::sFolderSpec&, const PROPTAG_ARRAY&) const;
	TAGGED_PROPVAL getItemEntryId(const std::string&, uint64_t) const;
	template<typename T> const T *getItemProp(const std::string &, uint64_t, proptag_t) const;
	TPROPVAL_ARRAY getItemProps(const std::string &, uint64_t, proptag_cspan) const;
	GUID getMailboxGuid(const std::string&) const;
	Structures::sMailboxInfo getMailboxInfo(const std::string&, bool) const;
	propid_t getNamedPropId(const std::string &, const PROPERTY_NAME &, bool = false) const;
	void conflictItemIds(const Structures::sFolderSpec &, const std::string &, std::vector<Structures::tConflictingMeeting> &) const;
	PROPID_ARRAY getNamedPropIds(const std::string &, std::span<const property_name>, bool create = false) const;
	void getNamedTags(const std::string&, Structures::sShape&, bool=false) const;
	bool isOrganizer(const std::string &, uint64_t) const;
	Structures::sAttachment loadAttachment(const std::string&,const Structures::sAttachmentId&) const;
	Structures::sFolder loadFolder(const std::string&, uint64_t, Structures::sShape&) const;
	Structures::sItem loadItem(const std::string&, uint64_t, uint64_t, Structures::sShape&) const;
	TARRAY_SET loadPermissions(const std::string&, uint64_t, bool freebusy = false) const;
	Structures::sItem loadOccurrence(const std::string&, uint64_t, uint64_t, uint32_t, Structures::sShape&) const;
	std::vector<Structures::sItem> expandOccurrences(const std::string &, uint64_t, uint64_t, time_t, time_t, Structures::sShape &) const;
	std::vector<std::pair<uint32_t, mapitime_t>> occurrenceStarts(const std::string &, uint64_t, time_t, time_t, const Structures::sShape &, bool strict = false) const;
	std::vector<Structures::sItem> loadOccurrences(const std::string &, uint64_t, uint64_t, const std::vector<uint32_t> &, Structures::sShape &) const;
	uint32_t resolveOccurrenceIndex(const std::string &, uint64_t, uint32_t) const;
	std::pair<uint64_t, uint64_t> occurrenceTimes(const std::string &, uint64_t, uint32_t) const;
	std::pair<mapitime_t, mapitime_t> occurrenceBounds(const std::string &, uint64_t, uint32_t) const;
	uint64_t occurrenceAfter(const std::string &, uint64_t, uint64_t) const;
	std::pair<std::optional<TZDEF>, std::optional<TZDEF>> occurrenceZones(const std::string &, uint64_t, uint64_t, uint32_t) const;
	std::vector<TAGGED_PROPVAL> occurrenceProps(const std::string &, uint64_t, uint64_t, uint32_t, proptag_cspan) const;
	void checkOccurrence(const std::string &, uint64_t, uint32_t) const;
	void deleteOccurrence(const std::string &, uint64_t, uint64_t, uint32_t) const;
	void updateOccurrence(const std::string &, uint64_t, uint64_t, uint32_t, const TPROPVAL_ARRAY &, const proptag_cspan &) const;
	std::vector<mapitime_t> applyRecurrence(const std::string &, uint64_t, const Structures::tRecurrenceType &, Structures::sShape &) const;
	std::vector<mapitime_t> moveRecurrence(const std::string &, uint64_t, Structures::sShape &) const;
	std::vector<mapitime_t> exceptionReplaceTimes(const std::string &, uint64_t) const;
	void deleteExceptionAttachments(const std::string &, uint64_t, uint64_t, const std::vector<mapitime_t> &) const;
	static BINARY *taskRecurrence(const Structures::tTaskRecurrence &);
	static BINARY *taskRecurrenceNext(const BINARY &, uint32_t &minutes);
	void updateAttendees(const std::string&, const Structures::sFolderSpec&, uint64_t, const Structures::sShape&, const TARRAY_SET&, bool) const;
	void updateExceptionAttendees(const std::string &, const Structures::sFolderSpec &, uint64_t, uint32_t, const Structures::sShape &, bool, bool) const;
	inline bool exceptionAttendees() const { return m_exception_attendees; }
	void propagateAttendees(const std::string &, uint64_t, uint64_t, const std::vector<std::pair<std::string, uint32_t>> &, const std::vector<const TPROPVAL_ARRAY *> &) const;
	void updateMessageRecipients(const std::string&, const Structures::sFolderSpec&, uint64_t, const Structures::sShape&) const;
	void removeMeetingCancellation(const Structures::tItemId &) const;
	void loadSpecial(const std::string&, uint64_t, Structures::tBaseFolderType&, uint64_t) const;
	void loadSpecial(const std::string&, uint64_t, Structures::tCalendarFolderType&, uint64_t) const;
	void loadSpecial(const std::string&, uint64_t, Structures::tContactsFolderType&, uint64_t) const;
	void loadSpecial(const std::string&, uint64_t, Structures::tFolderType&, uint64_t) const;
	void loadSpecial(const std::string&, uint64_t, uint64_t, Structures::tItem&, uint64_t) const;
	void loadSpecial(const std::string&, uint64_t, uint64_t, Structures::tMessage&, uint64_t) const;
	void loadSpecial(const std::string&, uint64_t, uint64_t, Structures::tMeetingMessage &, uint64_t) const;
	void loadSpecial(const std::string&, uint64_t, uint64_t, Structures::tMeetingRequestMessage &, uint64_t) const;
	void loadSpecial(const std::string&, uint64_t, uint64_t, Structures::tCalendarItem&, uint64_t) const;
	binary_ptr mkPCL(const XID &, PCL = {}) const;
	uint64_t moveCopyFolder(const std::string &, const Structures::sFolderSpec &, uint64_t, uint32_t, bool, const char *newName = nullptr) const;
	uint64_t moveCopyItem(const std::string&, const Structures::sMessageEntryId&, uint64_t, bool) const;
	void normalize(Structures::tEmailAddressType&) const;
	void notifyReadReceipt(const std::string&, uint64_t) const;
	void normalize(Structures::tMailbox&) const;
	uint32_t permissions(const std::string&, uint64_t) const;
	void validate_sendas_perms(const std::string &) const;
	void validate_sendas_perms(const MESSAGE_CONTENT &) const;
	Structures::tDelegatePermissions readDelegatePermissions(const std::string&, const std::string&) const;
	Structures::sFolderSpec resolveFolder(const Structures::tDistinguishedFolderId&) const;
	Structures::sFolderSpec resolveFolder(const Structures::tFolderId&) const;
	Structures::sFolderSpec resolveFolder(const Structures::sFolderId&) const;
	Structures::sFolderSpec resolveFolder(const Structures::sMessageEntryId&) const;
	bool seesPrivateItems(const std::string &, const Structures::sFolderSpec &, uint32_t) const;
	void assertCanReadPrivate(const std::string &, const Structures::sFolderSpec &, uint32_t, uint64_t) const;
	void restrictShape(const std::string &, const Structures::sFolderSpec &, uint32_t, Structures::sShape &) const;
	const BINARY *findContactPhoto(const std::string &dir, const std::string &email) const;
	const BINARY *contact_photo(const std::string &dir, eid_t mid) const;
	void send(const std::string &dir, uint64_t log_msg_id, const MESSAGE_CONTENT &) const;
	bool assertSendable(const MESSAGE_CONTENT &) const;
	void submitDeferred(const std::string &dir, const Structures::sMessageEntryId &, const MESSAGE_CONTENT &, bool keep) const;
	std::vector<TAGGED_PROPVAL> submitIdentity(const std::string &dir, const TPROPVAL_ARRAY &, std::vector<proptag_t> &) const;
	void stampSubmitIdentity(const std::string &dir, MESSAGE_CONTENT &) const;
	static const char *submitMessageId(const TPROPVAL_ARRAY &);
	void sendMeetingCancellation(const std::string &, const Structures::sMessageEntryId &, const Structures::sFolderSpec &, bool, std::optional<uint32_t> = std::nullopt, const std::string * = nullptr) const;
	void sendOccurrenceUpdate(const std::string &, const Structures::sMessageEntryId &, const Structures::sFolderSpec &, bool, uint32_t) const;
	void suppressReadReceipt(const Structures::tItemId&) const;
	void cancelCalendarItem(const Structures::tItemId &, bool, const std::string * = nullptr) const;
	bool forwardMeeting(const Structures::tItemId &, const std::vector<Structures::tEmailAddressType> &, const std::string &, bool) const;
	static void commentBody(TPROPVAL_ARRAY &, const std::string &);
	std::vector<std::optional<bool>> delegateStates(const std::string &, const std::vector<std::string> &) const;
	void setDelegate(const std::string &, const std::string &, std::optional<bool>) const;
	void cancelRemovedAttendees(const std::string&, const Structures::sFolderSpec&, uint64_t, const TARRAY_SET&, bool) const;
	void sendMeetingUpdate(const std::string&, const Structures::sFolderSpec&, uint64_t, const TARRAY_SET *, bool, uint32_t, bool) const;
	static void setUnsendable(TPROPVAL_ARRAY &, proptag_t, const std::vector<TPROPVAL_ARRAY *> &);
	void markInvited(const std::string &, const Structures::sFolderSpec &, uint64_t) const;
	uint32_t nextSequence(const std::string&, const Structures::sFolderSpec&, uint64_t, bool, uint64_t) const;
	std::string rcptAddress(const TPROPVAL_ARRAY &) const;
	bool addressable(const TPROPVAL_ARRAY &) const;
	bool has_rcpt_address(const MESSAGE_CONTENT &) const;
	bool sendMeetingResponse(const Structures::tItemId&, MESSAGE_CONTENT&, bool) const;
	BINARY serialize(const XID&) const;
	const char *culture() const;
	bool pre2010() const { return m_pre2010; }
	void rcpt_add_unique(TARRAY_SET *, gromox::wsbase::Structures::tEmailAddressType, uint32_t) const;
	message_content_ptr toContent(const std::string &, std::string &) const;
	message_content_ptr toContent(const std::string &, const Structures::sFolderSpec &, Structures::sCreateItem &, bool) const;
	Structures::tSubscriptionId subscribe(const Structures::tPullSubscriptionRequest&) const;
	Structures::tSubscriptionId subscribe(const Structures::tPushSubscriptionRequest &) const;
	Structures::tSubscriptionId subscribe(const Structures::tStreamingSubscriptionRequest&) const;
	bool unsubscribe(const Structures::tSubscriptionId&) const;
	void updated(const std::string&, const Structures::sFolderSpec&) const;
	void updated(const std::string&, const Structures::sMessageEntryId&, Structures::sShape&) const;
	void updated(const std::string &, uint64_t, Structures::sShape &) const;
	bool setItemProps(const std::string &, const char *, uint64_t, const TPROPVAL_ARRAY &) const;
	void stampInstance(const std::string &, uint64_t, uint32_t) const;
	void updateReminder(const std::string &, uint64_t, Structures::sShape &) const;
	mapitime_t seriesSignalTime(const std::string &, uint64_t, const Structures::sShape &, const mapitime_t *, int32_t, const mapitime_t *, int32_t, mapitime_t, time_t) const;
	void validate(const std::string&, const Structures::sMessageEntryId&) const;
	bool writeDelegatePermissions(const std::string&, const std::string&, const Structures::tDelegatePermissions&) const;
	void writeDelegateFlags(const std::string &, const std::string &, std::optional<bool>, bool) const;
	void writePermissions(const std::string&, uint64_t, const std::vector<PERMISSION_DATA>&) const;
	void writePermission(const std::string &, uint64_t, const PERMISSION_DATA &) const;

	inline detail::ContextKey context_id() const { return m_ctx_id; }
	inline const identity &auth_info() const { return m_auth_info; }
	/*
	 * Return the authenticated user. auth_info() names the impersonated
	 * one.
	 */
	inline const char *actor() const { return m_actor; }
	inline const backend &be() const { return m_be; }
	/* Return the time zone of the request, if it names one */
	inline const std::optional<Structures::tSerializableTimeZone> &tz_context() const { return m_tz_context; }
	inline bool defer_send() const { return m_defer_send; }
	static void* alloc(size_t);
	template<typename T> static T* alloc(size_t=1);
	template<typename T, typename... Args> static T* construct(Args&&...);
	static void addAttachment(MESSAGE_CONTENT &, const Structures::tFileAttachment &);
	static void writeFlag(const Structures::tFlagType &,
	                      Structures::sShape &, const char *, bool, bool);
	static char *cpystr(const std::string_view);

	static void assertIdType(Structures::tBaseItemId::IdType, Structures::tBaseItemId::IdType);
	static void ext_error(pack_result, const char* = nullptr, const char* = nullptr);

	protected:
	void act_as(std::string user, std::string maildir);

	private:
	const void* getFolderProp(const std::string&, uint64_t, uint32_t) const;
	const void* getItemProp(const std::string&, uint64_t, uint32_t) const;
	int32_t recurTzOffset(const std::string &, uint64_t, const APPOINTMENT_RECUR_PAT &) const;
	bool saveRecurBlob(const std::string &, uint64_t, proptag_t, const APPOINTMENT_RECUR_PAT &) const;
	std::pair<proptag_t, APPOINTMENT_RECUR_PAT> loadRecurPat(const std::string &, uint64_t) const;
	void deleteExceptionAttachment(const std::string &, uint64_t, uint64_t, uint32_t) const;
	std::vector<mapitime_t> exceptionReplaceTimes(const std::string &, uint64_t, const std::vector<uint32_t> &) const;
	void toInstance(const std::string &, uint32_t, MESSAGE_CONTENT &) const;
	const tarray_set *exceptionRcpts(const std::string &, const message_content &, uint32_t) const;
	void loadExceptionAttendees(const std::string &, uint64_t, uint32_t, Structures::tCalendarItem &, uint64_t) const;
	void sendInstance(const std::string &, const Structures::sFolderSpec &, uint64_t, const MESSAGE_CONTENT &, uint32_t, const char *, bool) const;

	/* State shared by the occurrences of one recurring series */
	struct GX_EXPORT sOccurrenceSeries {
		struct exc_slot {
			uint64_t replace_time; /* PidLidExceptionReplaceTime */
			std::shared_ptr<backend::ExmdbInstance> inst;
		};
		uint64_t fid = 0, mid = 0;
		APPOINTMENT_RECUR_PAT apr{};
		bool aprValid = false;
		uint32_t startOff = 0, endOff = 1440;
		std::chrono::seconds tzOffset{0};
		std::optional<TZDEF> tzdef;
		std::vector<proptag_t> excTags;
		std::optional<Structures::sItem> base, occBase; /* occBase: + MimeContent */
		std::vector<exc_slot> exceptions; /* attachment order */

		struct times {
			clock::time_point orig_start, start, end;
		};

		void parse(const BINARY *, const uint64_t *, const BINARY *);
		clock::time_point toUtc(uint32_t) const;
		uint32_t toLocal(uint64_t) const;
		times occurrenceTimes(uint32_t) const;
		bool replaces(uint32_t, uint64_t) const;
		bool replaces(uint32_t, clock::time_point, uint64_t) const;
	};
	sOccurrenceSeries loadSeriesTimes(const std::string &, uint64_t) const;
	sOccurrenceSeries loadOccurrenceSeries(const std::string &, uint64_t, uint64_t, Structures::sShape &) const;
	void loadOccurrenceInstances(const std::string &, sOccurrenceSeries &, Structures::sShape &) const;
	Structures::sItem materializeOccurrence(const std::string &, sOccurrenceSeries &, uint32_t, Structures::sShape &) const;

	Structures::tSubscriptionId subscribe(const std::vector<Structures::sFolderId> &, uint16_t, bool, gromox::time_duration) const;

	void toContent(const std::string &, Structures::tCalendarItem &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tContact &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tItem &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tMessage &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tTask &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tAcceptItem &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tTentativelyAcceptItem &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tDeclineItem &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tReplyToItem &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tReplyAllToItem &, Structures::sShape &, message_content_ptr &) const;
	void toContent(const std::string &, Structures::tForwardItem &, Structures::sShape &, message_content_ptr &) const;
	enum class smart_type { reply, reply_all, forward };
	void smartResponse(const Structures::tItemId &, smart_type, const std::optional<Structures::tBody> &, bool, Structures::sShape &, message_content_ptr &) const;
	std::optional<uint64_t> findExistingByGoid(const Structures::sFolderSpec&, const std::string&, const MESSAGE_CONTENT&) const;
	std::optional<uint64_t> findDelegateMessage(const std::string &, std::optional<uint64_t>) const;
	void stampDelegateMessage(const std::string &, const BINARY_ARRAY *, uint64_t) const;

	inline void updateProps(Structures::tItem&, Structures::sShape&, const TPROPVAL_ARRAY&) const {}
	void updateProps(Structures::tCalendarItem&, Structures::sShape&, const TPROPVAL_ARRAY&) const;

	property_name getPropertyName(const std::string &, propid_t) const;

	detail::ContextKey m_ctx_id = -1;
	identity m_auth_info;
	const char *m_actor = nullptr;
	const backend &m_be;
	std::string m_act_user; ///< Buffer to hold the username set by act_as
	std::string m_act_maildir; ///< Buffer to hold the maildir set by act_as
	std::optional<Structures::sRecurrenceFrame> m_recurrence_frame; ///< Time zone of recurrences in the request
	std::string m_culture; ///< Language the request asks for, or empty
	std::optional<Structures::tSerializableTimeZone> m_tz_context;
	bool m_defer_send = false, m_exception_attendees = false;
	bool m_live_only = false, m_body_text = false;
	bool m_pre2010 = false;
	mutable std::unordered_map<std::string, bool> m_seesPrivateItems; ///< Whether the user sees private items, per store
};

/**
 * @brief      Get single folder property
 *
 * @param      dir   Store directory
 * @param      mid   Folder ID
 * @param      tag   Tag ID
 *
 * @tparam     T     Type to return
 *
 * @return     Pointer to property or nullptr if not found.
 */
template<typename T> const T *
context::getFolderProp(const std::string &dir, uint64_t mid, proptag_t tag) const
{
	return static_cast<const T *>(getFolderProp(dir, mid, tag));
}

/**
 * @brief      Get single item property
 *
 * @param      dir   Store directory
 * @param      mid   Message ID
 * @param      tag   Tag ID
 *
 * @tparam     T     Type to return
 *
 * @return     Pointer to property or nullptr if not found.
 */
template<typename T> const T *
context::getItemProp(const std::string &dir, uint64_t mid, proptag_t tag) const
{
	return static_cast<const T*>(getItemProp(dir, mid, tag));
}

/**
 * @brief      Throwing convenience wrapper for alloc
 *
 * @param      count  Number of elements to allocate memory for
 *
 * @tparam     T      Type to allocate memory for
 *
 * @return     Pointer to allocated memory
 */
template<typename T>
inline T *context::alloc(size_t count)
{
	T* res = static_cast<T*>(alloc(sizeof(T)*count));
	if (!res)
		throw Exceptions::mb_error::NotEnoughMemory(Exceptions::E3129);
	return res;
}

/**
 * @brief      Throwing convenience wrapper for alloc
 *
 * @param      count  Number of elements to allocate memory for
 *
 * @tparam     T      Type to allocate memory for
 *
 * @return     Pointer to allocated memory
 */
template<typename T, typename... Args>
inline T *context::construct(Args &&...args)
{
	static_assert(std::is_trivially_destructible_v<T>, "Can only construct trivially destructible types");
	return new(alloc<T>()) T(std::forward<Args>(args)...);
}

extern GX_EXPORT bool isTrulyDeleted(const APPOINTMENT_RECUR_PAT &, uint32_t);
extern GX_EXPORT uint32_t nthOccurrenceDate(const APPOINTMENT_RECUR_PAT &, uint32_t, bool = false);
extern GX_EXPORT uint32_t lastOccurrenceDate(const APPOINTMENT_RECUR_PAT &);

}
