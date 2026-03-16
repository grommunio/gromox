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

}
