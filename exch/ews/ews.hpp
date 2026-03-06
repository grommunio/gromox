// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <condition_variable>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>
#include <gromox/atomic.hpp>
#include <gromox/clock.hpp>
#include <gromox/element_data.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/hpm_common.h>
#include <gromox/http.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/plugin.hpp>
#include <include/gromox/pcl.hpp>

#include "exceptions.hpp"
#include "soaputil.hpp"
#include "structures.hpp"

struct DB_NOTIFY;

namespace gromox::EWS::detail {

struct AttachmentInstanceKey {
	std::string dir;
	uint64_t mid;
	uint32_t aid;

	inline bool operator==(const AttachmentInstanceKey& o) const
	{return mid == o.mid && aid == o.aid && dir == o.dir;}
};

struct MessageInstanceKey {
	std::string dir;
	uint64_t mid;

	inline bool operator==(const MessageInstanceKey& o) const
	{return mid == o.mid && dir == o.dir;}
};

using ExmdbSubscriptionKey = std::pair<std::string, uint32_t>;
using ContextKey = int;

struct EmbeddedInstanceKey {
	std::string dir;
	uint32_t aid;

	inline bool operator==(const EmbeddedInstanceKey& o) const
	{ return aid == o.aid && dir == o.dir; }
};

extern void *stack_alloc(size_t);

} // namespace gromox::EWS::detail

template<> struct std::hash<gromox::EWS::detail::AttachmentInstanceKey> {
	STATIC_IN_CXX23 size_t operator()(const gromox::EWS::detail::AttachmentInstanceKey &) CONST_BEFORE_CXX23 noexcept;
};

template<> struct std::hash<gromox::EWS::detail::ExmdbSubscriptionKey> {
	STATIC_IN_CXX23 size_t operator()(const gromox::EWS::detail::ExmdbSubscriptionKey &) CONST_BEFORE_CXX23 noexcept;
};

template<> struct std::hash<gromox::EWS::detail::MessageInstanceKey> {
	STATIC_IN_CXX23 size_t operator()(const gromox::EWS::detail::MessageInstanceKey &) CONST_BEFORE_CXX23 noexcept;
};

template<> struct std::hash<gromox::EWS::detail::EmbeddedInstanceKey> {
	STATIC_IN_CXX23 size_t operator()(const gromox::EWS::detail::EmbeddedInstanceKey &) CONST_BEFORE_CXX23 noexcept;
};

namespace gromox::EWS {

extern void link_api(const dlfuncs &);

/**
 * Mailbox backend of one front end
 *
 * @tag: Log prefix of the front end
 * @x500_org_name:       Organization name or empty string if not configured
 * @timestampFormat:     Format specification for log timestamps or empty to
 *                       disable timestamps
 * @lenient_change_keys: Accept UpdateItem without the current change key
 * @max_sync_changes:    SyncFolderItems items per page. Clamps client
 *                       MaxChangesReturned, 0=unlimited. Matches EXC's
 *                       512 limit.
 * @max_get_items:       Optional GetItem batch cap, 0=unlimited (EXC does not
 *                       cap this. On overflow, yields ErrorServerBusy).
 * @max_pending_events:  Per-subscription undelivered streaming-event cap,
 *                       0=unlimited. Backlog past this faults the subscription
 *                       out so the client re-subscribes and resyncs, instead
 *                       of pinning RSS.
 * @cache_interval:      Interval for cache cleanup
 * @cache_attachment_instance_lifetime: Lifetime of attachment instances
 * @cache_embedded_instance_lifetime: Lifetime of embedded instances
 * @cache_message_instance_lifetime: Lifetime of message instances
 *
 * Holds the exmdb function table, the instance cache, the subscription
 * bookkeeping and the tunables.
 */
class backend {
	public:
	struct no_services_t {};

	explicit backend(const char *tag);
	backend(const char *tag, no_services_t);
	virtual ~backend();
	NOMOVE(backend);

	struct _exmdb {
		explicit _exmdb(const char *tag);
		explicit _exmdb(no_services_t) {}

	#define EXMIDL(n, p) GX_WUR EXMIDL_RETTYPE (*n) p = nullptr;
	#define EXMIDU(n, p) EXMIDL_RETTYPE (*n) p = nullptr;
	#define IDLOUT
	#include <gromox/exmdb_idef.hpp>
	#undef EXMIDL
	#undef EXMIDU
	#undef IDLOUT
		bool get_message_property(const char*, const char *, cpid_t, uint64_t, uint32_t, void **ppval) const;
		void (*register_proc)(void *) = nullptr;
	} exmdb;

	struct ExmdbInstance {
		const backend &plugin; ///< Backend used to release the instance
		std::string dir; ///< Home directory of domain or user
		uint32_t instanceId; ///< Instance ID
		/* exmdb needs the parent instance to exist while this one is used */
		std::shared_ptr<const ExmdbInstance> parent;

		ExmdbInstance(const backend &, const std::string &, uint32_t,
		    std::shared_ptr<const ExmdbInstance> = {});
		ExmdbInstance(const ExmdbInstance&) = delete;
		ExmdbInstance& operator=(const ExmdbInstance&) = delete;
		~ExmdbInstance();
	};

	/**
	 * @brief      Subscription management struct
	 */
	struct SubManager {
		SubManager(const char *, const backend &);
		~SubManager();
		NOMOVE(SubManager);

		const backend &be; ///< Parent backend
		std::string username; ///< Name of the user who created the subscription
		Structures::sMailboxInfo mailboxInfo; ///< Target mailbox metadata
		std::mutex lock; ///< I/O mutex
		std::vector<detail::ExmdbSubscriptionKey> inner_subs; ///< Exmdb subscription keys
		std::unordered_set<uint64_t> folders; ///< Subscribed folder GC values, empty for all
		std::list<Structures::sNotificationEvent> events; ///< Events that occurred since last check
		detail::ContextKey waitingContext = -1; ///< ID of context waiting for events
		bool overflow = false; ///< Backlog hit ews_max_pending_events; faulted out so the client re-subscribes and resyncs
	};

	void start(void (*)(const char *, BOOL, uint32_t, const DB_NOTIFY *));
	void event(const char*, BOOL, uint32_t, const DB_NOTIFY*) const;
	bool linkSubscription(const Structures::tSubscriptionId &, const char *user, int waiter) const;
	std::shared_ptr<ExmdbInstance> loadAttachmentInstance(const std::string&, uint64_t, uint64_t, uint32_t) const;
	std::shared_ptr<ExmdbInstance> loadEmbeddedInstance(const std::string &, const std::shared_ptr<ExmdbInstance> &) const;
	std::shared_ptr<ExmdbInstance> loadMessageInstance(const std::string&, uint64_t, uint64_t) const;
	std::shared_ptr<ExmdbInstance> loadCurrentMessageInstance(const std::string &, uint64_t, uint64_t, bool = false) const;
	void unloadMessageInstance(const std::string&, uint64_t) const;
	void unloadAttachmentInstance(const std::string &, uint64_t, uint32_t) const;
	Structures::sFolderEntryId mkFolderEntryId(const Structures::sMailboxInfo &, uint64_t) const;
	Structures::sMessageEntryId mkMessageEntryId(const Structures::sMailboxInfo &, uint64_t, uint64_t) const;
	std::shared_ptr<SubManager> make_submgr(const Structures::tSubscriptionId &, const char *) const;
	detail::ExmdbSubscriptionKey subscribe(const std::string&, uint16_t, bool, uint64_t, detail::SubscriptionKey) const;
	std::shared_ptr<SubManager> get_submgr(detail::SubscriptionKey, gromox::time_duration) const;
	std::string timestamp() const;
	void unlinkSubscription(detail::ContextKey) const;
	void detachSubscription(const Structures::tSubscriptionId &, detail::ContextKey) const;
	bool unsubscribe(detail::SubscriptionKey, const char*) const;
	void unsubscribe(const detail::ExmdbSubscriptionKey&) const;
	void wakeContext(int, gromox::time_duration) const;

	const char *const tag = nullptr;
	std::string x500_org_name, smtp_url, timestampFormat = " ";
	bool lenient_change_keys = false;
	uint32_t max_sync_changes = 512, max_get_items = 0;
	uint32_t max_pending_events = 4000;
	gromox::time_duration streaming_subscription_timeout = std::chrono::minutes(5);
	gromox::time_duration cache_interval = std::chrono::seconds(5);
	gromox::time_duration cache_attachment_instance_lifetime = std::chrono::seconds(30);
	gromox::time_duration cache_embedded_instance_lifetime = std::chrono::seconds(30);
	gromox::time_duration cache_message_instance_lifetime = std::chrono::seconds(30);

	protected:
	void shutdown();
	virtual void waiter_wake(int waiter) const;
	virtual bool waiter_drop(int waiter) const;

	bool teardown = false;

	private:
	template<typename T> using sptr = std::shared_ptr<T>;

	struct WakeupNotify {
		inline WakeupNotify(const backend &b, detail::ContextKey id) : be(b), ctx_id(id) {}
		const backend &be;
		detail::ContextKey ctx_id;
		~WakeupNotify();
	};

	using CacheKey = std::variant<detail::AttachmentInstanceKey, detail::MessageInstanceKey, detail::SubscriptionKey, detail::ContextKey, detail::EmbeddedInstanceKey>;
	using CacheObj = std::variant<sptr<ExmdbInstance>, sptr<SubManager>, sptr<WakeupNotify>>;

	mutable std::mutex subscriptionLock;
	mutable std::unordered_map<detail::ExmdbSubscriptionKey, detail::SubscriptionKey> subscriptions;

	/**
	 * @brief      Timed object cache
	 *
	 * Objects are stored for a limited time and automatically removed once they
	 * expire.
	 *
	 * Once stored, only copies of the stored elements can be retrieved to avoid
	 * asynchronous destruction during access (use std::shared_ptr).
	 */
	class ObjectCache {
		private:
		mutable std::mutex objectLock; ///< Mutex to protect object map
		using Container = std::pair<gromox::time_point, CacheObj>;
		std::unordered_map<CacheKey, Container> objects; ///< Stored objects
		using node_t = typename decltype(objects)::node_type;

		std::condition_variable notify; ///< CV to signal stopping
		std::thread scanThread; ///< Thread used for periodic scanning
		gromox::atomic_bool running{false}; ///< Whether the scanner is running

		public:
		/**
		 * @brief      Clear cache and stop scanner
		 */
		~ObjectCache() { stop(); }
		void run(gromox::time_duration);
		void stop();

		/**
		 * @brief      Add object to cache
		 *
		 * @param      lifespan  Object life span
		 * @param      key       Object key
		 * @param      args      Object constructor arguments
		 *
		 * @tparam     KeyArg    Type to derive key from
		 * @tparam     Args      Object constructor arguments
		 *
		 * @return     true if emplaced, false if already present
		 */
		template<typename K, typename... Args>
		bool emplace(gromox::time_duration lifespan, K &&key, Args &&...args)
		{
			std::lock_guard guard(objectLock);
			auto res = objects.try_emplace(CacheKey(key), tp_now() + lifespan, std::forward<Args...>(args)...);
			return res.second;
		}

		bool bump(const CacheKey &, gromox::time_duration);
		CacheObj get(const CacheKey &) const;
		CacheObj get(const CacheKey &, gromox::time_duration);
		void evict(const CacheKey &);

		/**
		 * @brief      Remove all objects whose key matches @pred
		 */
		template<typename F> void evict_if(F &&pred)
		{
			std::vector<node_t> del; /* destroyed after unlocking */
			std::lock_guard guard(objectLock);
			for (auto it = objects.begin(); it != objects.end(); )
				if (pred(it->first))
					del.emplace_back(objects.extract(it++));
				else
					++it;
		}
		void scan();
		void periodicScan(gromox::time_duration);
	};

	mutable ObjectCache cache;
};

class EWSContext;

/**
 * Aggregation of plugin data and functions
 */
class EWSPlugin : public backend {
	public:
	using Handler = void (*)(const tinyxml2::XMLElement *, tinyxml2::XMLElement *, EWSContext &);

	EWSPlugin();
	~EWSPlugin();
	http_status proc(detail::ContextKey, const void*, uint64_t);
	static bool preproc(detail::ContextKey);
	bool logEnabled(const std::string_view) const;

	inline const SOAP::VersionInfo& server_version() const {return m_server_version;}

	int request_logging = 0; ///< 0 = none, 1 = request names, 2 = request data
	int response_logging = 0; ///< 0 = none, 1 = response names, 2 = response data
	int pretty_response = 0; ///< 0 = compact output, 1 = pretty printed response
	size_t max_user_photo_size = 5 << 20; ///< Maximum user photo file size (5 MiB)
	gromox::time_duration event_stream_interval = std::chrono::seconds(45); ///< How often to send updates for GetStreamingEvents

	int retr(detail::ContextKey);
	void term(detail::ContextKey);

	protected:
	void waiter_wake(int) const override;
	bool waiter_drop(int) const override;

	private:
	struct DebugCtx;

	static const std::unordered_map<std::string, Handler> requestMap;

	static http_status fault(detail::ContextKey, http_status, const std::string_view);

	std::vector<std::unique_ptr<EWSContext>> contexts;

	std::unique_ptr<DebugCtx> debug;
	std::vector<std::string> logFilters;
	SOAP::VersionInfo m_server_version;
	bool invertFilter = true;

	http_status dispatch(detail::ContextKey, HTTP_AUTH_INFO &, const void *, uint64_t);
	void loadConfig();
};

/**
 * @brief      EWS request context
 */
class EWSContext {
	public:
	enum State : uint8_t { S_DEFAULT, S_WRITE, S_DONE, S_STREAM_NOTIFY };

	EWSContext(detail::ContextKey, const HTTP_AUTH_INFO &, const char *, uint64_t, EWSPlugin &);
	~EWSContext();
	NOMOVE(EWSContext);

	Structures::sFolder create(const std::string&, const Structures::sFolderSpec&, const Structures::sFolder&) const;
	Structures::sItem create(const std::string&, const Structures::sFolderSpec&, const MESSAGE_CONTENT&, bool = false) const;
	std::optional<uint64_t> createCalendarItemFromMeetingRequest(const Structures::tItemId&, uint32_t, const std::string * = nullptr, uint32_t * = nullptr) const;
	uint32_t occurrenceSequence(const std::string &, uint64_t, uint32_t, proptag_t) const;
	std::optional<uint64_t> acceptOccurrence(const Structures::sFolderSpec &, const std::string &, const TPROPVAL_ARRAY &, uint32_t, uint32_t) const;
	std::optional<std::string> delegatePrincipal(const TPROPVAL_ARRAY &, const std::string &) const;
	void checkPrincipalCalendar(const std::string &) const;
	void remapNamedProps(const std::string &, const std::string &, MESSAGE_CONTENT &) const;
	void disableEventStream();
	const char* effectiveUser(const Structures::sFolderSpec&) const;
	void enableEventStream(int);
	std::string essdn_to_username(const std::string&) const;
	std::string exportContent(const std::string&, const MESSAGE_CONTENT&, const std::string&) const;
	std::optional<uint64_t> findMeetingObject(const Structures::tItemId &, const std::string * = nullptr) const;
	std::string get_maildir(const Structures::tMailbox&) const;
	std::string get_maildir(const std::string&) const;
	uint32_t getAccountId(const std::string&, bool) const;
	std::string getDir(const Structures::sFolderSpec&) const;
	std::string storeOwner(const std::string &) const;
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
	PROPID_ARRAY getNamedPropIds(const std::string&, const PROPNAME_ARRAY&, bool=false) const;
	void getNamedTags(const std::string&, Structures::sShape&, bool=false) const;
	bool isOrganizer(const std::string &, uint64_t) const;
	Structures::sAttachment loadAttachment(const std::string&,const Structures::sAttachmentId&) const;
	Structures::sFolder loadFolder(const std::string&, uint64_t, Structures::sShape&) const;
	Structures::sItem loadItem(const std::string&, uint64_t, uint64_t, Structures::sShape&) const;
	TARRAY_SET loadPermissions(const std::string&, uint64_t, bool freebusy = false) const;
	Structures::sItem loadOccurrence(const std::string&, uint64_t, uint64_t, uint32_t, Structures::sShape&) const;
	std::vector<Structures::sItem> expandOccurrences(const std::string &, uint64_t, uint64_t, time_t, time_t, Structures::sShape &) const;
	uint32_t resolveOccurrenceIndex(const std::string &, uint64_t, uint32_t) const;
	std::pair<uint64_t, uint64_t> occurrenceTimes(const std::string &, uint64_t, uint32_t) const;
	std::pair<std::optional<TZDEF>, std::optional<TZDEF>> occurrenceZones(const std::string &, uint64_t, uint64_t, uint32_t) const;
	void checkOccurrence(const std::string &, uint64_t, uint32_t) const;
	void deleteOccurrence(const std::string &, uint64_t, uint64_t, uint32_t) const;
	void updateOccurrence(const std::string &, uint64_t, uint64_t, uint32_t, const TPROPVAL_ARRAY &, const proptag_cspan &) const;
	void applyRecurrence(const std::string &, uint64_t, const Structures::tRecurrenceType &, Structures::sShape &) const;
	void moveRecurrence(const std::string &, uint64_t, Structures::sShape &) const;
	void updateAttendees(const std::string&, const Structures::sFolderSpec&, uint64_t, const Structures::sShape&, const TARRAY_SET&, bool) const;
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
	uint64_t moveCopyFolder(const std::string&, const Structures::sFolderSpec&, uint64_t, uint32_t, bool) const;
	uint64_t moveCopyItem(const std::string&, const Structures::sMessageEntryId&, uint64_t, bool) const;
	void normalize(Structures::tEmailAddressType&) const;
	void notifyReadReceipt(const std::string&, uint64_t) const;
	void normalize(Structures::tMailbox&) const;
	int notify();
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
	std::vector<TAGGED_PROPVAL> submitIdentity(const std::string &dir, const TPROPVAL_ARRAY &, std::vector<proptag_t> &) const;
	void stampSubmitIdentity(const std::string &dir, MESSAGE_CONTENT &) const;
	void sendMeetingCancellation(const std::string&, const Structures::sMessageEntryId&, const Structures::sFolderSpec&, bool, std::optional<uint32_t> = std::nullopt) const;
	void sendOccurrenceUpdate(const std::string &, const Structures::sMessageEntryId &, const Structures::sFolderSpec &, bool, uint32_t) const;
	void suppressReadReceipt(const Structures::tItemId&) const;
	void cancelCalendarItem(const Structures::tItemId&, bool) const;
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
	bool streamEvents(const Structures::tSubscriptionId&) const;
	void rcpt_add_unique(TARRAY_SET *, gromox::EWS::Structures::tEmailAddressType, uint32_t) const;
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
	void validate(const std::string&, const Structures::sMessageEntryId&) const;
	bool writeDelegatePermissions(const std::string&, const std::string&, const Structures::tDelegatePermissions&) const;
	void writeDelegateFlags(const std::string &, const std::string &, std::optional<bool>, bool) const;
	void writePermissions(const std::string&, uint64_t, const std::vector<PERMISSION_DATA>&) const;

	gromox::time_duration age() const { return tp_now() - m_created; }

	inline detail::ContextKey context_id() const { return m_ctx_id; }
	inline const HTTP_AUTH_INFO& auth_info() const {return m_auth_info;}
	/*
	 * Return the authenticated user. auth_info() names the impersonated
	 * one.
	 */
	inline const char *actor() const { return m_actor; }
	inline const EWSPlugin& plugin() const {return m_plugin;}
	inline const SOAP::Envelope& request() const {return m_request;}
	inline SOAP::Envelope& response() {return m_response;}
	/* Return the time zone of the request, if it names one */
	inline const std::optional<Structures::tSerializableTimeZone> &tz_context() const { return m_tz_context; }

	inline http_status code() const {return m_code;}
	inline void code(http_status c) {m_code = c;}
	inline bool log() const {return m_log;}
	inline void log(bool l) {m_log = l;}
	inline State state() const {return m_state;}
	inline void state(State s) {m_state = s;}

	static void* alloc(size_t);
	template<typename T> static T* alloc(size_t=1);
	template<typename T, typename... Args> static T* construct(Args&&...);
	static void addAttachment(MESSAGE_CONTENT &, const Structures::tFileAttachment &);
	static void writeFlag(const Structures::tFlagType &,
	                      Structures::sShape &, const char *, bool, bool);
	static char *cpystr(const std::string_view);

	static void assertIdType(Structures::tBaseItemId::IdType, Structures::tBaseItemId::IdType);
	static void ext_error(pack_result, const char* = nullptr, const char* = nullptr);

private:
	const void* getFolderProp(const std::string&, uint64_t, uint32_t) const;
	const void* getItemProp(const std::string&, uint64_t, uint32_t) const;
	int32_t recurTzOffset(const std::string &, uint64_t, const APPOINTMENT_RECUR_PAT &) const;
	bool saveRecurBlob(const std::string &, uint64_t, proptag_t, const APPOINTMENT_RECUR_PAT &) const;
	std::pair<proptag_t, APPOINTMENT_RECUR_PAT> loadRecurPat(const std::string &, uint64_t) const;
	void deleteExceptionAttachment(const std::string &, uint64_t, uint64_t, uint32_t) const;
	void toInstance(const std::string &, uint32_t, MESSAGE_CONTENT &) const;
	void sendInstance(const std::string &, const Structures::sFolderSpec &, uint64_t, const MESSAGE_CONTENT &, uint32_t, const char *, bool) const;

	/* State shared by the occurrences of one recurring series */
	struct sOccurrenceSeries {
		struct exc_slot {
			uint64_t replace_time; /* PidLidExceptionReplaceTime */
			std::shared_ptr<EWSPlugin::ExmdbInstance> inst;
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

	struct NotificationContext {
		enum State : uint8_t {
			S_INIT, ///< Just initialized, flush data and wait
			S_SLEEP, ///< Waiting for next wakeup
			S_WRITE, ///< Just wrote data, proceed with sleeping
			S_CLOSING, ///< All subscriptions died so we might as well
			S_CLOSED ///< isded
		};

		inline explicit NotificationContext(gromox::time_point e) : state(S_INIT), expire(e) {}

		State state;
		std::vector<Structures::tSubscriptionId> nct_subs;
		gromox::time_point expire;
	};

	void impersonate(const char*, const char*);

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

	PROPERTY_NAME *getPropertyName(const std::string &, propid_t) const;

	detail::ContextKey m_ctx_id = -1;
	http_status m_code = http_status::ok;
	State m_state = S_DEFAULT;
	bool m_log = false;
	HTTP_AUTH_INFO m_auth_info{};
	const char *m_actor = nullptr;
	SOAP::Envelope m_request;
	SOAP::Envelope m_response;
	EWSPlugin& m_plugin;
	std::string impersonationUser; ///< Buffer to hold username of impersonated user
	std::string impersonationMaildir; ///< Buffer to hold maildir of impersonated user
	gromox::time_point m_created{};
	std::unique_ptr<NotificationContext> m_notify;
	std::optional<Structures::sRecurrenceFrame> m_recurrence_frame; ///< Time zone of recurrences in the request
	std::string m_culture; ///< Language the request asks for, or empty
	std::optional<Structures::tSerializableTimeZone> m_tz_context; ///< Time zone the request asks for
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
EWSContext::getFolderProp(const std::string &dir, uint64_t mid, proptag_t tag) const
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
EWSContext::getItemProp(const std::string &dir, uint64_t mid, proptag_t tag) const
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
inline T* EWSContext::alloc(size_t count)
{
	T* res = static_cast<T*>(alloc(sizeof(T)*count));
	if (!res)
		throw Exceptions::EWSError::NotEnoughMemory(Exceptions::E3129);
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
inline T* EWSContext::construct(Args&&... args)
{
	static_assert(std::is_trivially_destructible_v<T>, "Can only construct trivially destructible types");
	return new(alloc<T>()) T(std::forward<Args>(args)...);
}

extern bool isTrulyDeleted(const APPOINTMENT_RECUR_PAT &, uint32_t);
extern uint32_t nthOccurrenceDate(const APPOINTMENT_RECUR_PAT &, uint32_t, bool = false);
extern uint32_t lastOccurrenceDate(const APPOINTMENT_RECUR_PAT &);
}
