// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <thread>
#include <typeinfo>
#include <unordered_map>
#include <fmt/chrono.h>
#include <fmt/format.h>
#include <vmime/utility/url.hpp>
#include <gromox/bounce_gen.hpp>
#include <gromox/config_file.hpp>
#include <gromox/exmdb_client.hpp>
#include <gromox/notify_types.hpp>
#include <gromox/plugin.hpp>
#include <gromox/process.hpp>
#include <gromox/propval.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/svc_loader.hpp>
#include <gromox/util.hpp>
#include "backend.hpp"
#include "exceptions.hpp"
#include "hash.hpp"

namespace gromox::wsbase::Exceptions {

/**
 * @brief      Initialize mb_error
 *
 * @param t    Response code
 * @param m    Error message
 */
mb_error::mb_error(const char* t, const std::string& m) : DispatchError(m), type(t)
{}

} // gromox::wsbase::Exceptions

using namespace gromox;
using namespace gromox::wsbase;

using Exceptions::DispatchError;

namespace {

/* Host functions, set by link_api */
decltype(dlfuncs::ndr_stack_alloc) g_stack_alloc;
decltype(dlfuncs::get_config_path) g_config_path;
decltype(dlfuncs::get_data_path) g_data_path;

/**
 * @brief     Convert replica ID to replica GUID
 *
 * Currently only replica IDs 1 and 5 are supported.
 *
 * @param     mbinfo   Mailbox metadata
 * @param     replid   Replica ID
 *
 * @return    Replica GUID
 */
GUID replid_to_replguid(const gromox::wsbase::Structures::sMailboxInfo& mbinfo, uint16_t replid)
{
	GUID guid;
	if (replid == 1)
		guid = mbinfo.isPublic ? rop_util_make_domain_guid(mbinfo.accountId) : rop_util_make_user_guid(mbinfo.accountId);
	else if (replid == 2)
		guid = exc_replid2;
	else if (replid == 3)
		guid = exc_replid3;
	else if (replid == 4)
		guid = exc_replid4;
	else if (replid == 5)
		guid = mbinfo.mailboxGuid;
	else
		throw DispatchError(Exceptions::E3193);
	return guid;
}

} // anonymous namespace

/* Binds the host functions the backend calls. */
void gromox::wsbase::link_api(const dlfuncs &f)
{
	g_stack_alloc = f.ndr_stack_alloc;
	g_config_path = f.get_config_path;
	g_data_path   = f.get_data_path;
}

void *gromox::wsbase::detail::stack_alloc(size_t size)
{
	/* 0 is NDR_STACK_IN, which only the plugin headers define */
	return g_stack_alloc(0, size);
}

///////////////////////////////////////////////////////////////////////////////

bool backend::_exmdb::get_message_property(const char *dir,
    const char *username, cpid_t cpid, uint64_t message_id, proptag_t proptag,
    void **ppval) const
{
	TPROPVAL_ARRAY propvals;
	if (!get_message_properties(dir, username, cpid, message_id,
	    {&proptag, 1}, &propvals))
		return false;
	*ppval = propvals.count == 1 && propvals.ppropval->proptag == proptag ?
	         propvals.ppropval->pvalue : nullptr;
	return true;
}

/**
 * Look up the exmdb client function pointers.
 *
 * @tag: Log prefix of the front end
 */
backend::_exmdb::_exmdb(const char *tag)
{
#define EXMIDL(n, p) do { \
	n = reinterpret_cast<decltype(n)>(service_query("exmdb_client_" #n, typeid(decltype(*(n))))); \
	if ((n) == nullptr) { \
		throw std::runtime_error(fmt::format("[{}]: failed to get the \"exmdb_client_" #n "\" service\n", tag)); \
	} \
} while (false);
#define EXMIDU(n, p) EXMIDL(n, p)
#define IDLOUT
#include <gromox/exmdb_idef.hpp>
#undef EXMIDL
#undef EXMIDU
#undef IDLOUT
	register_proc = reinterpret_cast<decltype(register_proc)>(service_query("exmdb_client_register_proc", typeid(decltype(*register_proc))));
	if (register_proc == nullptr)
		throw std::runtime_error(fmt::format("[{}]: failed to get the \"exmdb_client_register_proc\" service\n", tag));
	register_rearm = reinterpret_cast<decltype(register_rearm)>(service_query("exmdb_client_register_rearm", typeid(decltype(*register_rearm))));
	if (register_rearm == nullptr)
		throw std::runtime_error(fmt::format("[{}]: failed to get the \"exmdb_client_register_rearm\" service\n", tag));
}

static constexpr cfg_directive x500_defaults[] = {
	{"x500_org_name", "Gromox default"},
	CFG_TABLE_END,
};

static constexpr cfg_directive gromox_cfg_defaults[] = {
	{"outgoing_smtp_url", "sendmail://localhost"},
	CFG_TABLE_END,
};

backend::backend(const char *t) : exmdb(t), tag(t)
{
	if (service_run_library({"libgxs_mysql_adaptor.so",
	    SVC_mysql_adaptor}) != PLUGIN_LOAD_OK)
		throw std::runtime_error("failed to run the mysql_adaptor service");
	if (bounce_gen_init(g_config_path(), g_data_path()) != 0)
		throw std::runtime_error("failed to start bounce producer");

	auto gxcfg = config_file_initd("gromox.cfg", g_config_path(), gromox_cfg_defaults);
	if (gxcfg == nullptr) {
		mlog(LV_INFO, "[%s]: Failed to load gromox.cfg: %s", tag, strerror(errno));
	} else {
		auto str = gxcfg->get_value("outgoing_smtp_url");
		try {
			smtp_url = vmime::utility::url(str);
		} catch (const vmime::exceptions::malformed_url &e) {
			mlog(LV_ERR, "Malformed URL: outgoing_smtp_url=\"%s\": %s",
				str, e.what());
		}
	}

	auto cfg = config_file_initd("exmdb_provider.cfg", g_config_path(), x500_defaults);
	if (!cfg) {
		mlog(LV_INFO, "[%s]: Failed to load config file", tag);
		return;
	}
	x500_org_name = cfg->get_value("x500_org_name");
	mlog(LV_INFO, "[%s]: x500 org name is \"%s\"", tag, x500_org_name.c_str());
}

/**
 * Leave the exmdb table empty and read no files. The caller sets the
 * pointers.
 */
backend::backend(const char *t, no_services_t n) : exmdb(n), tag(t)
{}

backend::~backend()
{
	shutdown();
}

/**
 * Starts the cache scanner and register the exmdb notification
 * functions of the caller, unless @event_proc is nullptr. Call once, after the
 * tunables are set.
 */
void backend::start(void *event_proc, void *rearm_proc)
{
	cache.run(cache_interval);
	/* A front end without subscriptions passes nullptr. */
	if (event_proc == nullptr)
		return;
	exmdb.register_proc(event_proc);
	rearm_thread = std::thread([this]() {
		pthread_setname_np(pthread_self(), "ews/rearm");
		rearm_work();
	});
	if (exmdb.register_rearm != nullptr)
		exmdb.register_rearm(rearm_proc);
}

/**
 * Stops the scanner and drop all cached objects. May be called twice. Objects
 * dropped here still reach the hooks of the derived class, objects dropped by
 * ~backend reach the defaults.
 */
void backend::shutdown()
{
	teardown = true;
	{
		std::lock_guard lock(subscriptionLock);
		rearm_stop = true;
	}
	rearm_cv.notify_one();
	if (rearm_thread.joinable())
		rearm_thread.join();
	cache.stop();
	cache.evict_if([](const CacheKey &) { return true; });
}

void backend::waiter_wake(int) const
{}

bool backend::waiter_drop(int) const
{
	return false;
}

///////////////////////////////////////////////////////////////////////////////////////////////////
//Cache

backend::ExmdbInstance::ExmdbInstance(const backend &p,
    const std::string &d, uint32_t i, std::shared_ptr<const ExmdbInstance> par) :
	plugin(p), dir(d), instanceId(i), parent(std::move(par))
{}

/**
 * @brief     Unload instance
 */
backend::ExmdbInstance::~ExmdbInstance()
{
	plugin.exmdb.unload_instance(dir.c_str(), instanceId);
}

/**
 * @brief      Initialize subscription object
 *
 * @param      uname   Name of creating user
 * @param      b       Parent backend
 */
backend::SubManager::SubManager(const char *uname, const backend &b,
    detail::SubscriptionKey k) :
	be(b), key(k), username(uname)
{}

/**
 * @brief      Cancel subscription
 */
backend::SubManager::~SubManager()
{
	for (const auto &subKey : inner_subs)
		be.unsubscribe(subKey, key);
	if (waitingContext >= 0)
		be.unlinkSubscription(waitingContext);
}

/**
 * @brief      Wake up the waiter and die
 */
backend::WakeupNotify::~WakeupNotify()
{
	if (!be.teardown)
		be.waiter_wake(ctx_id);
}

static bool in_folders(const DB_NOTIFY &n, const std::unordered_set<uint64_t> &f)
{
	switch (n.type) {
	case db_notify_type::new_mail:
	case db_notify_type::message_created:
	case db_notify_type::message_deleted:
	case db_notify_type::message_modified:
		return f.contains(n.folder_id);
	case db_notify_type::folder_created:
		return f.contains(n.parent_id);
	case db_notify_type::folder_deleted:
	case db_notify_type::folder_modified:
		return f.contains(n.folder_id) || f.contains(n.parent_id);
	case db_notify_type::message_moved:
	case db_notify_type::message_copied:
		return f.contains(n.folder_id) || f.contains(n.old_folder_id);
	case db_notify_type::folder_moved:
	case db_notify_type::folder_copied:
		return f.contains(n.folder_id) || f.contains(n.old_folder_id) ||
		       f.contains(n.parent_id) || f.contains(n.old_parent_id);
	default:
		return false;
	}
}

void backend::event(const char* dir, BOOL, uint32_t ID, const DB_NOTIFY *notification) const try
{
	using namespace Structures;
	detail::ExmdbSubscriptionKey key{dir, ID};
	detail::SubscriptionKey subKey;

	{
		std::unique_lock lock(subscriptionLock);
		auto it = subscriptions.find(key);
		if (it == subscriptions.end())
			return;
		subKey = it->second.parent;
	}

	sptr<SubManager> mgr;
	try {
		mgr = std::get<sptr<SubManager>>(cache.get(subKey));
	} catch (...) { // Key not found or type error
	}
	if (mgr == nullptr)
		return;
	else if (!mgr->folders.empty() && !in_folders(*notification, mgr->folders))
		return;

	std::lock_guard lock(mgr->lock);
	if (mgr->overflow)
		/* Wait for the client to re-subscribe */
		return;
	if (max_pending_events != 0 && mgr->events.size() >= max_pending_events) {
		mgr->overflow = true;
		mgr->events.clear();
		mlog(LV_DEBUG, "[%s] %s: streaming event backlog exceeded max_pending_events=%u; signalling resync",
			tag, mgr->username.c_str(), max_pending_events);
		return;
	}
	/* Exchange stamps events to the second; no fractional part */
	sTimePoint now(std::chrono::time_point_cast<clock::duration>(
		std::chrono::floor<std::chrono::seconds>(clock::now())));
	auto mkFid = [&](uint64_t fid) {
		return tFolderId(mkFolderEntryId(mgr->mailboxInfo,
		       eid_t(1, fid)).serialize());
	};
	auto mkMid = [&](uint64_t fid, uint64_t mid) {
		return tItemId(mkMessageEntryId(mgr->mailboxInfo,
		       eid_t(1, fid),
		       eid_t(1, mid)).serialize());
	};
	const auto &evt = *notification;
	switch (evt.type) {
	case db_notify_type::new_mail: {
		mgr->events.emplace_back(aNewMailEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id)));
		break;
	}
	case db_notify_type::folder_created: {
		mgr->events.emplace_back(aCreatedEvent(now, mkFid(evt.folder_id),
			mkFid(evt.parent_id)));
		break;
	}
	case db_notify_type::message_created: {
		mgr->events.emplace_back(aCreatedEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id)));
		break;
	}
	case db_notify_type::folder_deleted: {
		mgr->events.emplace_back(aDeletedEvent(now,
			mkFid(evt.folder_id), mkFid(evt.parent_id)));
		break;
	}
	case db_notify_type::message_deleted: {
		mgr->events.emplace_back(aDeletedEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id)));
		break;
	}
	case db_notify_type::folder_modified: {
		/*
		 * Take the count from the notification. Calling
		 * exmdb.get_folder_properties() here would run the LPC wrapper
		 * on the exmdb parser thread, whose build_env/free_env
		 * destroys the arena owning the current request's dir pointer.
		 */
		tModifiedEvent event(now, mkFid(evt.folder_id),
			mkFid(evt.parent_id));
		if (evt.have_unread)
			event.UnreadCount = evt.unread;
		mgr->events.emplace_back(std::move(event));
		break;
	}
	case db_notify_type::message_modified: {
		mgr->events.emplace_back(tModifiedEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id)));
		break;
	}
	case db_notify_type::folder_moved: {
		mgr->events.emplace_back(aMovedEvent(now, mkFid(evt.folder_id),
			mkFid(evt.parent_id),
			static_cast<aOldFolderId &&>(mkFid(evt.old_folder_id)),
			static_cast<aOldFolderId &&>(mkFid(evt.old_parent_id))));
		break;
	}
	case db_notify_type::message_moved: {
		mgr->events.emplace_back(aMovedEvent(now,
			mkMid(evt.folder_id, evt.message_id), mkFid(evt.folder_id),
			static_cast<aOldItemId &&>(mkMid(evt.old_folder_id, evt.old_message_id)),
			static_cast<aOldFolderId &&>(mkFid(evt.old_folder_id))));
		break;
	}
	case db_notify_type::folder_copied: {
		mgr->events.emplace_back(aCopiedEvent(now, mkFid(evt.folder_id),
			mkFid(evt.parent_id),
			static_cast<aOldFolderId &&>(mkFid(evt.old_folder_id)),
			static_cast<aOldFolderId &&>(mkFid(evt.old_parent_id))));
		break;
	}
	case db_notify_type::message_copied: {
		mgr->events.emplace_back(aCopiedEvent(now,
			mkMid(evt.folder_id, evt.message_id),
			mkFid(evt.folder_id),
			static_cast<aOldItemId &&>(mkMid(evt.old_folder_id, evt.old_message_id)),
			static_cast<aOldFolderId &&>(mkFid(evt.old_folder_id))));
		break;
	}
	default:
		break;
	}
	if (mgr->waitingContext >= 0) try {
		// Reschedule next wakeup 0.1 seconds. Should be enough to gather related events.
		// Is still bound to the ObjectCache cleanup cycle and might take significantly longer than that.
		cache.get(mgr->waitingContext, std::chrono::milliseconds(100));
	} catch (const std::out_of_range &) {
		/*
		 * The context is linked but not currently parked in the cache
		 * (between wakeups, or not yet asleep), so there is no wakeup
		 * entry to bump. The event was already queued above; the 100ms
		 * fast wake is a best-effort optimisation, so skip it silently
		 * instead of throwing all the way to the outer handler and
		 * logging a misleading "Failed to process notification".
		 */
	}
} catch (const std::exception &err) {
	mlog(LV_ERR, "[%s#evt] %s: Failed to process notification: %s",
		tag, err.what(), timestamp().c_str());
}

/**
 * @brief      Load message instance
 *
 * @param      dir   Home directory of user or domain
 * @param      fid   Parent folder ID
 * @param      mid   Message ID
 *
 * @return     Message instance information
 */
std::shared_ptr<backend::ExmdbInstance>
backend::loadMessageInstance(const std::string &dir, uint64_t fid,
    uint64_t mid) const
{
	detail::MessageInstanceKey mkey{dir, mid};
	try {
		return std::get<std::shared_ptr<backend::ExmdbInstance>>(cache.get(mkey, cache_message_instance_lifetime));
	} catch (const std::out_of_range &) {
	}
	uint32_t instanceId;
	if (!exmdb.load_message_instance(dir.c_str(), "", CP_ACP, false,fid, mid, &instanceId))
		throw DispatchError(Exceptions::E3077);
	std::shared_ptr<ExmdbInstance> instance(new ExmdbInstance(*this, dir, instanceId));
	cache.emplace(cache_message_instance_lifetime, mkey, instance);
	return instance;
}

/**
 * @brief      Whether a message instance still matches the store
 *
 * Saves by other clients change the change number. Read flag changes do
 * not, so the read flag is compared as well.
 */
static bool instance_current(const backend &plugin, const std::string &dir,
    uint32_t inst, uint64_t mid)
{
	static constexpr proptag_t tags[] = {PidTagChangeNumber, PR_READ};
	TPROPVAL_ARRAY ip{}, sp{};
	if (!plugin.exmdb.get_instance_properties(dir.c_str(), 0, inst,
	    proptag_cspan{tags}, &ip) ||
	    !plugin.exmdb.get_message_properties(dir.c_str(), "", CP_ACP, mid,
	    proptag_cspan{tags}, &sp))
		return false;
	auto icn = ip.get<const eid_t>(PidTagChangeNumber);
	auto scn = sp.get<const eid_t>(PidTagChangeNumber);
	auto ird = ip.get<const uint8_t>(PR_READ);
	auto srd = sp.get<const uint8_t>(PR_READ);
	return icn != nullptr && scn != nullptr && icn->gcv() == scn->gcv() &&
	       (ird != nullptr && *ird != 0) == (srd != nullptr && *srd != 0);
}

/**
 * @brief      Whether the AttachmentIds of one message instance name the
 *             same attachments in another one
 *
 * An attachment with another number, or a new attachment with a number
 * the first instance had used, would make an id name the wrong attachment.
 */
static bool same_numbering(const backend &plugin, const std::string &dir,
    uint32_t older, uint32_t newer)
{
	static constexpr proptag_t tags[] = {
		PR_ATTACH_NUM, PR_ATTACH_METHOD, PR_ATTACH_SIZE,
		PR_ATTACH_LONG_FILENAME, PR_DISPLAY_NAME, PR_ATTACH_CONTENT_ID,
	};
	TARRAY_SET ta{}, tb{};
	if (!plugin.exmdb.query_message_instance_attachment_table(dir.c_str(),
	    older, proptag_cspan{tags}, 0, INT32_MAX, &ta) ||
	    !plugin.exmdb.query_message_instance_attachment_table(dir.c_str(),
	    newer, proptag_cspan{tags}, 0, INT32_MAX, &tb))
		return false;
	std::unordered_map<uint32_t, const TPROPVAL_ARRAY *> rows;
	uint32_t next = 0;
	for (const auto &r : ta) {
		auto n = r.get<const uint32_t>(PR_ATTACH_NUM);
		if (n == nullptr)
			return false;
		rows.emplace(*n, &r);
		next = std::max(next, *n + 1);
	}
	for (const auto &r : tb) {
		auto n = r.get<const uint32_t>(PR_ATTACH_NUM);
		if (n == nullptr)
			return false;
		auto it = rows.find(*n);
		if (it == rows.end()) {
			if (*n < next)
				return false;
			continue;
		}
		for (auto tag : tags) {
			auto va = it->second->getval(tag), vb = r.getval(tag);
			if (va == nullptr || vb == nullptr) {
				if (va != vb)
					return false;
			} else if (!propval_compare_relop(RELOP_EQ, PROP_TYPE(tag), va, vb)) {
				return false;
			}
		}
	}
	return true;
}

/**
 * @brief      Load a message instance that matches the store
 *
 * Flushing a cached instance that missed a later change of the message
 * would undo that change, so such an instance is replaced. AttachmentIds
 * name attachments by their number in the cached instance. With @keepIds,
 * it is only replaced if those numbers still name the same attachments.
 *
 * @param      dir      Home directory of user or domain
 * @param      fid      Parent folder ID
 * @param      mid      Message ID
 * @param      keepIds  Whether the caller resolves AttachmentIds of the client
 *
 * @return     Message instance information
 */
std::shared_ptr<backend::ExmdbInstance>
backend::loadCurrentMessageInstance(const std::string &dir, uint64_t fid,
    uint64_t mid, bool keepIds) const
{
	detail::MessageInstanceKey mkey{dir, mid};
	std::shared_ptr<ExmdbInstance> cached;
	try {
		cached = std::get<std::shared_ptr<ExmdbInstance>>(cache.get(mkey,
		         cache_message_instance_lifetime));
	} catch (const std::out_of_range &) {
		return loadMessageInstance(dir, fid, mid);
	}
	if (instance_current(*this, dir, cached->instanceId, mid))
		return cached;
	uint32_t instanceId;
	if (!exmdb.load_message_instance(dir.c_str(), "", CP_ACP, false, fid,
	    mid, &instanceId))
		throw DispatchError(Exceptions::E3077);
	auto fresh = std::make_shared<ExmdbInstance>(*this, dir, instanceId);
	if (keepIds && !same_numbering(*this, dir, cached->instanceId,
	    fresh->instanceId))
		throw Exceptions::mb_error::ItemNotFound(Exceptions::E3585);
	unloadMessageInstance(dir, mid);
	if (!cache.emplace(cache_message_instance_lifetime, mkey, fresh))
		return loadMessageInstance(dir, fid, mid);
	return fresh;
}

/**
 * @brief      Drop a cached message instance and its attachment instances
 *
 * @param      dir   Home directory of user or domain
 * @param      mid   Message ID
 */
void backend::unloadMessageInstance(const std::string &dir, uint64_t mid) const
{
	cache.evict_if([&](const CacheKey &key) {
		if (auto m = std::get_if<detail::MessageInstanceKey>(&key))
			return m->mid == mid && m->dir == dir;
		auto a = std::get_if<detail::AttachmentInstanceKey>(&key);
		return a != nullptr && a->mid == mid && a->dir == dir;
	});
}

/**
 * @brief      Drop a cached attachment instance
 *
 * @param      dir   Home directory of user or domain
 * @param      mid   Message ID
 * @param      aid   Attachment number
 */
void backend::unloadAttachmentInstance(const std::string &dir, uint64_t mid,
    uint32_t aid) const
{
	cache.evict(detail::AttachmentInstanceKey{dir, mid, aid});
}

/**
 * @brief      Link subscription to a waiting context
 *
 * Registers the context as waiting for subscription events.
 *
 * If another context is already waiting, it is unlinked and closed.
 *
 * Linking fails if the subscription does not exist or was created by another user.
 *
 * @param      subscriptionId  Id of the subscription
 * @param      user            Name of the requesting user
 * @param      waiter          Context to link to
 *
 * @return     true if successful, false otherwise
 */
bool backend::linkSubscription(const Structures::tSubscriptionId &subscriptionId,
    const char *user, int waiter) const
{
	auto mgr = get_submgr(subscriptionId.tsub_rawkey, subscriptionId.timeout);
	if (mgr == nullptr || mgr->username != user)
		return false;
	std::lock_guard subLock(mgr->lock);
	if (mgr->waitingContext >= 0)
		unlinkSubscription(mgr->waitingContext);
	mgr->waitingContext = waiter;
	return true;
}

/**
 * @brief      Load attachment instance
 *
 * @param      dir   Home directory of user or domain
 * @param      fid   Parent folder ID
 * @param      mid   Message ID
 * @param      aid   Attachment ID
 *
 * @return     Attachment instance information
 */
std::shared_ptr<backend::ExmdbInstance>
backend::loadAttachmentInstance(const std::string &dir, uint64_t fid,
    uint64_t mid, uint32_t aid) const
{
	detail::AttachmentInstanceKey akey{dir, mid, aid};
	auto messageInstance = loadMessageInstance(dir, fid, mid);
	try {
		auto instance = std::get<std::shared_ptr<backend::ExmdbInstance>>(cache.get(akey, cache_attachment_instance_lifetime));
		/* A reloaded message instance numbers its attachments anew */
		if (instance->parent == messageInstance)
			return instance;
		cache.evict(akey);
	} catch (const std::out_of_range &) {
	}
	uint32_t instanceId;
	if (!exmdb.load_attachment_instance(dir.c_str(),
	    messageInstance->instanceId, aid, &instanceId))
		throw DispatchError(Exceptions::E3078);
	/* exmdb reports "no such attachment" as success with instance 0 */
	if (instanceId == 0)
		throw Exceptions::mb_error::ItemNotFound(Exceptions::E3078);
	auto instance = std::make_shared<ExmdbInstance>(*this, dir,
	                instanceId, std::move(messageInstance));
	cache.emplace(cache_attachment_instance_lifetime, akey, instance);
	return instance;
}

/**
 * @brief      Create subscription
 *
 * @param      ID        Subscription ID
 * @param      username  Owner
 *
 * @return Pointer to created subscription
 */
std::shared_ptr<backend::SubManager>
backend::make_submgr(const Structures::tSubscriptionId &ID,
    const char *username) const
{
	auto mgr = std::make_shared<SubManager>(username, *this, ID.tsub_rawkey);
	cache.emplace(ID.timeout, ID.tsub_rawkey, mgr);
	return mgr;
}

/**
 * @brief     Create exmdb subscription and attach it to a subscription manager
 *
 * @param     maildir     Home directory of subscription target
 * @param     flags       Subscribed events
 * @param     all         Whether to subscribe to all
 * @param     folderId    Folder to subscribe to
 * @param     mgr         Subscription manager to attach to
 *
 * @return    Subscription key
 */
void backend::subscribe(const std::string &maildir,
    uint16_t flags, bool all, uint64_t folderId, SubManager &mgr) const
{
	detail::ExmdbSubscriptionKey key{maildir, 0};
	if (!exmdb.subscribe_notification(maildir.c_str(), flags,
	    all ? TRUE : false, folderId, 0, &key.second))
		throw DispatchError(Exceptions::E3204);
	std::lock_guard lock(subscriptionLock);
	register_sub_locked(key, {mgr.key, flags, all, folderId});
	mgr.inner_subs.emplace_back(std::move(key));
}

/**
 * Record an exmdb subscription
 *
 * The ID was just issued by the server, so an older entry with the same key
 * cannot be valid anymore: the store's subscription list was lost (e.g. the
 * istore restarted) before the rearm notice for it was processed. Queue that
 * entry for renewal instead of dropping it.
 *
 * Must be called with subscriptionLock held.
 */
void backend::register_sub_locked(const detail::ExmdbSubscriptionKey &key,
    const ExmdbSub &sub) const
{
	auto [it, added] = subscriptions.try_emplace(key, sub);
	if (added)
		return;
	rearm_pending.emplace_back(it->first, it->second);
	it->second = sub;
	rearm_cv.notify_one();
}

/**
 * Notify channel for a store was re-established
 *
 * @dir: Home directory of the store
 *
 * The peer may have restarted and lost all subscriptions of @dir. Move them
 * to the renewal queue. This runs in the exmdb listener thread, which must
 * not issue EXRPCs, so the actual work happens in rearm_work.
 */
void backend::rearm(const char *dir) const try
{
	std::lock_guard lock(subscriptionLock);
	for (auto it = subscriptions.begin(); it != subscriptions.end(); ) {
		if (it->first.first != dir) {
			++it;
			continue;
		}
		rearm_pending.emplace_back(it->first, it->second);
		it = subscriptions.erase(it);
	}
	rearm_cv.notify_one();
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "[ews] ENOMEM while queueing the subscriptions of %s for renewal", dir);
}

/**
 * Replace one exmdb subscription by a fresh one
 *
 * Returns false if the server could not be reached and the attempt should
 * be repeated later, true otherwise.
 */
bool backend::resubscribe(const detail::ExmdbSubscriptionKey &old_key,
    const ExmdbSub &sub) const
{
	sptr<SubManager> mgr;
	try {
		mgr = std::get<sptr<SubManager>>(cache.get(sub.parent));
	} catch (...) { // Key not found or type error
	}
	if (mgr == nullptr)
		/* Subscription ended in the meantime, nothing to renew */
		return true;
	const auto &dir = old_key.first;
	bool reissued;
	{
		std::lock_guard lock(subscriptionLock);
		reissued = subscriptions.contains(old_key);
	}
	/*
	 * If the old ID still exists on the server (the channel dropped but the
	 * server kept running), remove it. If the server reissued it to a
	 * subscription of ours in the meantime, leave it alone.
	 */
	if (!reissued)
		exmdb.unsubscribe_notification(dir.c_str(), old_key.second);
	detail::ExmdbSubscriptionKey new_key{dir, 0};
	if (!exmdb.subscribe_notification(dir.c_str(), sub.flags,
	    sub.all ? TRUE : false, sub.folder, 0, &new_key.second))
		return false;
	std::unique_lock lock(subscriptionLock);
	auto &v = mgr->inner_subs;
	auto it = std::find(v.begin(), v.end(), old_key);
	if (it == v.end()) {
		/* Not ours anymore (cannot normally happen), drop the new one */
		lock.unlock();
		exmdb.unsubscribe_notification(dir.c_str(), new_key.second);
		return true;
	}
	register_sub_locked(new_key, sub);
	/* Only the ID changes; the directory part may be read without the lock */
	it->second = new_key.second;
	return true;
}

/**
 * Renew queued exmdb subscriptions
 *
 * Runs in its own thread. Failed renewals (store not reachable yet) are
 * retried every few seconds until they succeed or the subscription ends.
 */
void backend::rearm_work() const
{
	static constexpr auto retry_interval = std::chrono::seconds(5);
	std::unique_lock lock(subscriptionLock);
	while (!rearm_stop) {
		if (rearm_pending.empty()) {
			rearm_cv.wait(lock);
			continue;
		}
		ExmdbSubList batch;
		batch.swap(rearm_pending);
		lock.unlock();
		ExmdbSubList failed;
		size_t renewed = 0;
		for (auto &[key, sub] : batch) {
			bool ok = false;
			try {
				ok = resubscribe(key, sub);
			} catch (const std::bad_alloc &) {
			}
			if (!ok)
				failed.emplace_back(std::move(key), sub);
			else
				++renewed;
		}
		if (renewed > 0)
			mlog(LV_DEBUG, "[ews] renewed %zu notification subscription(s) after a notify channel drop", renewed);
		if (!failed.empty())
			mlog(LV_DEBUG, "[ews] %zu notification subscription(s) could not be renewed yet, retrying", failed.size());
		lock.lock();
		if (failed.empty())
			continue;
		rearm_pending.insert(rearm_pending.end(),
			std::make_move_iterator(failed.begin()),
			std::make_move_iterator(failed.end()));
		rearm_cv.wait_for(lock, retry_interval, [this]() { return rearm_stop; });
	}
}

/**
 * @brief      Get subscription with given key
 *
 * @param      subscriptionKey   Subscription key
 * @param      username          Name of accessing user
 *
 * @throw      AccessDenied      Accessing user is not the creator of this subscription
 *
 * @return     Pointer to subscription or nullptr if not found
 */
std::shared_ptr<backend::SubManager>
backend::get_submgr(detail::SubscriptionKey subscriptionKey,
    time_duration timeout) const try
{
	return std::get<sptr<SubManager>>(cache.get(subscriptionKey, timeout));
} catch (...) { // Key not found or type error
	return nullptr;
}

/**
 * @brief      Generate formatted timestamp according to timestampFormat
 *
 * @return     string containing the current time
 */
std::string backend::timestamp() const try
{
	return timestampFormat.empty() ? std::string() :
	       fmt::format(fmt::runtime(timestampFormat), std::chrono::system_clock::now());
} catch (const fmt::format_error &err) {
	mlog(LV_WARN, "%s: failed to format timestamp according to specification '%s': %s",
	     tag, timestampFormat.c_str(), err.what());
	return {};
}

/**
 * @brief      Unlink subscription from context
 *
 * Automatically cancels wake up timer, closing the stream immediately.
 *
 * @param      ctx_id  Context to unlink
 */
void backend::unlinkSubscription(detail::ContextKey ctx_id) const
{
	if (waiter_drop(ctx_id))
		cache.evict(ctx_id);
}

/**
 * @brief      Detach subscription from a context without cancelling it
 *
 * Streaming subscriptions outlive the individual GetStreamingEvents
 * connection: the client reconnects with the same subscription id after
 * each connection timeout. Only drop the link to the context, leaving the
 * subscription in place until it times out or is explicitly unsubscribed.
 *
 * @param      id      Subscription to detach
 * @param      ctx_id  Context the subscription was attached to
 */
void backend::detachSubscription(const Structures::tSubscriptionId &id,
    detail::ContextKey ctx_id) const
{
	auto mgr = get_submgr(id.tsub_rawkey, id.timeout);
	if (mgr == nullptr)
		return;
	std::lock_guard subLock(mgr->lock);
	if (mgr->waitingContext == ctx_id)
		mgr->waitingContext = -1;
}

/**
 * @brief      Remove subscription
 *
 * If the supplied username does not match the username of the subscription,
 * the call has no effect.
 *
 * @param      subscriptionKey   Subscription to remove
 * @param      username          Requesting user
 *
 * @return true if subscription was removed, false otherwise
 */
bool backend::unsubscribe(detail::SubscriptionKey subscriptionKey,
    const char *username) const try
{
	CacheKey key = subscriptionKey;
	auto mgr = std::get<sptr<SubManager>>(cache.get(key));
	if (mgr->username != username)
		return false;
	cache.evict(key);
	return true;
} catch (...) { // Key not found or type error
	return false;
}

/**
 * @brief      Terminate exmdb subscription
 * The key is only released if it still belongs to @parent; after a renewal,
 * a stale key may have been reissued by the server to another subscription.
 *
 * @param      key    Subscription key
 * @param      parent Owning subscription manager
 */
void backend::unsubscribe(const detail::ExmdbSubscriptionKey &key,
    detail::SubscriptionKey parent) const
{
	bool del = false;
	{
		std::unique_lock lk(subscriptionLock);
		auto it = subscriptions.find(key);
		if (it != subscriptions.end() && it->second.parent == parent) {
			subscriptions.erase(it);
			del = true;
		}
	}
	if (del)
		exmdb.unsubscribe_notification(key.first.c_str(), key.second);
}

/**
 * @brief     Schedule context wakeup
 *
 * @param     ID       Context ID
 * @param     timeout  Time until wake up
 */
void backend::wakeContext(detail::ContextKey ID, time_duration timeout) const
{
	/*
	 * Reschedule an existing timer instead of emplacing a second one:
	 * emplace would fail and drop the new WakeupNotify, whose destructor
	 * fires an immediate spurious wakeup.
	 */
	if (cache.bump(ID, timeout))
		return;
	cache.emplace(timeout, ID, std::make_shared<WakeupNotify>(*this, ID));
}

///////////////////////////////////////////////////////////////////////////////
// Util

/**
 * @brief      Generate folder entry ID
 *
 * @param      mbinfo  Mailbox metadata
 * @param      fid     Folder id
 *
 * @return     Folder entry ID
 */
gromox::wsbase::Structures::sFolderEntryId
backend::mkFolderEntryId(const Structures::sMailboxInfo &mbinfo, eid_t fid) const
{
	Structures::sFolderEntryId feid{};
	feid.provider_uid  = mbinfo.mailboxGuid;
	feid.eid_type      = mbinfo.isPublic ? eitLTPublicFolder : eitLTPrivateFolder;
	feid.folder_dbguid = replid_to_replguid(mbinfo, fid.replid());
	feid.folder_gc     = rop_util_get_gc_array(fid);
	return feid;
}

/**
 * @brief      Generate message entry ID
 *
 * @param      mbinfo  Mailbox metadata
 * @param      fid     Parent folder id
 * @param      mid     Message id
 *
 * @return     Message entry ID
 */
Structures::sMessageEntryId
backend::mkMessageEntryId(const Structures::sMailboxInfo &mbinfo, eid_t fid,
    eid_t mid) const
{
	Structures::sMessageEntryId meid{};
	meid.provider_uid   = mbinfo.mailboxGuid;
	meid.eid_type       = mbinfo.isPublic ? eitLTPublicMessage : eitLTPrivateMessage;
	meid.folder_dbguid  = replid_to_replguid(mbinfo, fid.replid());
	meid.folder_gc      = rop_util_get_gc_array(fid);
	meid.message_dbguid = replid_to_replguid(mbinfo, mid.replid());
	meid.message_gc     = rop_util_get_gc_array(mid);
	return meid;
}

/**
 * @brief      Load embedded instance
 *
 * @param      dir   Home directory of user or domain
 * @param      aInst Attachment instance
 *
 * @return     Embedded instance information
 */
std::shared_ptr<backend::ExmdbInstance>
backend::loadEmbeddedInstance(const std::string &dir,
    const std::shared_ptr<ExmdbInstance> &aInst) const
{
	detail::EmbeddedInstanceKey ekey{dir, aInst->instanceId};
	try {
		return std::get<std::shared_ptr<backend::ExmdbInstance>>(cache.get(ekey, cache_embedded_instance_lifetime));
	} catch (const std::out_of_range &) {
	}
	uint32_t instanceId;
	/* exmdb reports "no embedded message" as success with instance 0 */
	if (!exmdb.load_embedded_instance(dir.c_str(), false, aInst->instanceId, &instanceId) ||
	    instanceId == 0)
		throw DispatchError(Exceptions::E3208);
	auto instance = std::make_shared<ExmdbInstance>(*this, dir, instanceId, aInst);
	cache.emplace(cache_embedded_instance_lifetime, ekey, instance);
	return instance;
}

/**
 * @brief      Start clean up thread
 *
 * @param      interval  Scan interval
 */
void backend::ObjectCache::run(time_duration interval)
{
	if (running)
		return;
	running = true;
	scanThread = std::thread([this, interval]() { periodicScan(interval); });
}

/**
 * @brief      Stop clean up thread
 */
void backend::ObjectCache::stop()
{
	if (!running)
		return;
	running = false;
	notify.notify_all();
	scanThread.join();
}

/**
 * @brief      Move expiry of a cached object closer
 *
 * The new lifespan is only applied if it ends before the current expiry,
 * i.e. an already scheduled earlier expiry is never delayed.
 *
 * @param      key       Object key
 * @param      lifespan  Maximum remaining lifespan
 *
 * @return     true if the object exists, false otherwise
 */
bool backend::ObjectCache::bump(const CacheKey &key, time_duration lifespan)
{
	std::lock_guard guard(objectLock);
	auto it = objects.find(key);
	if (it == objects.end())
		return false;
	auto expire = tp_now() + lifespan;
	if (expire < it->second.first)
		it->second.first = expire;
	return true;
}

/**
 * @brief      Get cached object
 *
 * Throws std::out_of_range if object does not exist.
 *
 * @param      key     Object key
 *
 * @return     Copy of the cached object
 */
backend::CacheObj backend::ObjectCache::get(const CacheKey &key) const
{
	std::lock_guard guard(objectLock);
	return objects.at(key).second;
}

/**
 * @brief      Get cached object and bump lifespan
 *
 * Throws std::out_of_range if object does not exist.
 *
 * @param      key       Object key
 * @param      lifespan  New lifespan
 *
 * @return     Copy of the cached object
 */
backend::CacheObj backend::ObjectCache::get(const CacheKey &key,
    time_duration lifespan)
{
	std::lock_guard guard(objectLock);
	Container &cont = objects.at(key);
	cont.first = tp_now() + lifespan;
	return cont.second;
}

/**
 * @brief      Remove object from cache
 *
 * @param      key       Object key
 */
void backend::ObjectCache::evict(const CacheKey &key) try
{
	node_t del; // delete object after releasing lock to avoid deadlocks
	std::lock_guard guard(objectLock);
	del = objects.extract(key);
} catch (const std::bad_variant_access &) {
	/* Shut up cov-scan. Getting here is contrived and mostly theoretical. */
}

/**
 * @brief      Scan cache for expired objects
 */
void backend::ObjectCache::scan()
{
	std::vector<node_t> del; // delete objects after releasing lock to avoid deadlocks
	std::lock_guard guard(objectLock);
	auto now = std::chrono::steady_clock::now();
	for (auto it = objects.begin(); it != objects.end(); )
		if (it->second.first < now)
			del.emplace_back(objects.extract(it++));
		else
			++it;
}

/**
 * @brief      Periodically invoke scan
 *
 * @param sleepTime
 */
void backend::ObjectCache::periodicScan(time_duration sleepTime)
{
	std::mutex notifyLock;
	std::unique_lock notifyGuard(notifyLock);
	while (running) {
		scan();
		notify.wait_for(notifyGuard, sleepTime);
	}
}

///////////////////////////////////////////////////////////////////////////////
// Hashing

template<>
inline uint64_t FNV::operator()(const std::string& str) noexcept
{
	return operator()(str.data(), str.size());
}

size_t std::hash<detail::AttachmentInstanceKey>::operator()(const detail::AttachmentInstanceKey& key) CONST_BEFORE_CXX23 noexcept
{
	return FNV(key.dir, key.mid, key.aid).value;
}

size_t std::hash<detail::MessageInstanceKey>::operator()(const detail::MessageInstanceKey& key) CONST_BEFORE_CXX23 noexcept
{
	return FNV(key.dir, key.mid).value;
}

size_t std::hash<detail::ExmdbSubscriptionKey>::operator()(const detail::ExmdbSubscriptionKey& key) CONST_BEFORE_CXX23 noexcept
{
	return FNV(key.first, key.second).value;
}

size_t std::hash<detail::EmbeddedInstanceKey>::operator()(const detail::EmbeddedInstanceKey& key) CONST_BEFORE_CXX23 noexcept
{
	return FNV(key.dir, key.aid).value;
}
