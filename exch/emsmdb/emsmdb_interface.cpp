// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#include <cassert>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <pthread.h>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <gromox/algorithm.hpp>
#include <gromox/atomic.hpp>
#include <gromox/clock.hpp>
#include <gromox/defs.h>
#include <gromox/mapidefs.h>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/notify_types.hpp>
#include <gromox/proc_common.h>
#include <gromox/process.hpp>
#include <gromox/range_set.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>
#include <gromox/workqueue.hpp>
#include "asyncemsmdb_interface.hpp"
#include "aux_types.hpp"
#include "common_util.hpp"
#include "emsmdb_interface.hpp"
#include "notify_response.hpp"
#include "processor_types.hpp"
#include "rop_ids.hpp"
#include "rop_processor.hpp"
#define NO_CXR 0xFFFFFFFF
#define	EMSMDB_PCMSPOLLMAX				60000
#define	EMSMDB_PCRETRY					6
#define	EMSMDB_PCRETRYDELAY				10000

#define HANDLE_EXCHANGE_EMSMDB			2

#define HANDLE_EXCHANGE_ASYNCEMSMDB		3
static constexpr unsigned int MAX_CONTENT_ROW_EVENTS = 6;

#define FLAG_PRIVILEGE_ADMIN			0x00000001

using namespace gromox;

template<> struct std::hash<GUID> {
	STATIC_IN_CXX23 std::size_t operator()(const GUID &g) CONST_BEFORE_CXX23
	{
		std::hash<uint64_t> h;
		uint64_t x[2];
		memcpy(x, &g, sizeof(x));
		return h(x[0]) ^ h(x[1]);
	}
};

namespace {

struct NOTIFY_ITEM {
	uint32_t handle = 0;
	uint8_t logon_id = 0;
	GUID guid{};
};

struct report_stats {
	size_t sessions = 0, logons = 0, pend_notif = 0;
};

}

static constexpr time_duration HANDLE_VALID_INTERVAL = std::chrono::seconds(2000);
static time_point g_start_time;
static std::mutex g_cxr_lock; /* protects g_cxr_bitmap */
static std::mutex g_lock; /* protects g_handle_hash & g_user_hash */
static std::mutex g_notify_lock;
static gromox::atomic_bool g_emsi_stop{true};
static workqueue::taskid_t g_emsi_task; /* workqueue task id */
static thread_local std::shared_ptr<emsmdb_session> g_handle_key;
static std::unordered_map<GUID, std::shared_ptr<emsmdb_session>> g_handle_hash;
static std::unordered_map<std::string, std::vector<emsmdb_session *>> g_user_hash; /* merely for counting sessions, otherwise no use */
static std::unordered_map<std::string, NOTIFY_ITEM> g_notify_hash;
static range_set<uint16_t> g_cxr_bitmap; /* Session Index (CXR) that are in use */
static std::atomic<uint64_t> g_session_serial;
static std::mutex g_rearm_lock; /* protects g_rearm_dirs */
/* store directory -> newest session serial that may hold stale state */
static std::unordered_map<std::string, uint64_t> g_rearm_dirs;
size_t ems_max_active_sessions, ems_max_active_users, ems_max_active_notifh;
size_t ems_max_pending_sesnotif;
unsigned int emsmdb_collapse_notif_storm;
static size_t ems_high_active_sessions, ems_high_active_users;
static size_t ems_high_active_notifh, ems_high_pending_sesnotif;

static void emsi_scanwork(std::any &);

static void emsmdb_report_one_ses(emsmdb_session &h, report_stats &st)
{
	auto &ei = h.info;
	size_t pn = 0;
	{
		std::lock_guard lk_occupied(h.notify_lock);
		pn = h.notify_list.size();
	}
	mlog(LV_INFO, "%-3u  %-32s  %-32s  %-4u %-4u %3zu",
		h.cxr, bin2hex(h.guid).c_str(), h.username,
		ei.cpid, ei.lcid_string, pn);
	++st.sessions;
	st.pend_notif += pn;
	for (unsigned int i = 0; i < std::size(ei.logmap.p); ++i) {
		auto li = ei.logmap.p[i].get();
		if (li == nullptr)
			continue;
		auto root = li->m_root.get();
		if (root == nullptr || root->type != ems_objtype::logon) {
			mlog(LV_INFO, "%5u  null", i);
			continue;
		}
		++st.logons;
		auto lo = static_cast<logon_object *>(root->pobject);
		mlog(LV_INFO, "  %-3u  %-32s  %s(%u/%u)", i,
			bin2hex(lo->mailbox_guid).c_str(),
			lo->account, lo->account_id, lo->domain_id);
	}
}

static void emsmdb_report_sessions(report_stats &st)
{
	std::lock_guard gl_hold(g_lock);
	mlog(LV_INFO, "EMSMDB Sessions:");
	mlog(LV_INFO, "CXR  %-32s  %-32s  CPID LCID #NF", "GUID", "USERNAME");
	mlog(LV_INFO, "LOGON  %-32s  MBOXUSER", "MBOXGUID");
	mlog(LV_INFO, "---------------------------------------------------------------------------------------");
	for (auto &e : g_handle_hash)
		emsmdb_report_one_ses(*e.second, st);
	mlog(LV_INFO, "Mailboxes %zu/%zu, EMSMDB ses %zu/%zu/%zu, ROPLogons %zu",
		g_user_hash.size(), ems_high_active_users,
		st.sessions, g_handle_hash.size(), ems_high_active_sessions,
		st.logons);
}

static void emsmdb_report_notifs(report_stats &st)
{
	std::lock_guard gl2(g_notify_lock);
	mlog(LV_INFO, "NotifyHandles %zu/%zu, NotifyPending %zu/%zu",
		g_notify_hash.size(), ems_high_active_notifh,
		st.pend_notif, ems_high_pending_sesnotif);
}

void emsmdb_report()
{
	report_stats st;
	emsmdb_report_sessions(st);
	emsmdb_report_notifs(st);
}

static uint32_t emsmdb_interface_get_timestamp()
{
	auto d = decltype(g_start_time)::clock::now() - g_start_time;
	return std::chrono::duration_cast<std::chrono::seconds>(d).count() + 1230336000;
}

std::shared_ptr<emsmdb_session> emsmdb_interface_get_handle_data_SP()
{
	return g_handle_key;
}

static std::shared_ptr<emsmdb_session> ei_lookup_session(const CXH &cxh)
{
	std::lock_guard gl_hold(g_lock);
	auto iter = g_handle_hash.find(cxh.guid);
	return iter != g_handle_hash.end() ? iter->second : nullptr;
}

bool emsmdb_interface_inspect_acxh(const ACXH *pacxh, std::string &username,
    uint16_t *pcxr, bool b_touch) try
{
	if (pacxh->handle_type != HANDLE_EXCHANGE_ASYNCEMSMDB)
		return FALSE;
	std::lock_guard gl_hold(g_lock);
	auto iter = g_handle_hash.find(pacxh->guid);
	if (iter == g_handle_hash.end())
		return false;
	auto phandle = iter->second.get();
	if (b_touch)
		phandle->last_time = tp_now();
	username = phandle->username;
	*pcxr = phandle->cxr;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

bool emsmdb_interface_notifications_pending(const ACXH &acxh)
{
	auto pacxh = &acxh;
	if (pacxh->handle_type != HANDLE_EXCHANGE_ASYNCEMSMDB)
		return FALSE;
	auto phandle = ei_lookup_session(acxh);
	if (phandle == nullptr)
		/* Removed meanwhile, do not park the wait */
		return true;
	std::lock_guard lk_occupied(phandle->notify_lock);
	return !phandle->notify_list.empty();
}

/**
 * Called by the mh_emsmdb module. Returns whether the session still exists.
 */
bool emsmdb_interface_touch_handle(const CXH &cxh)
{
	auto pcxh = &cxh;
	if (pcxh->handle_type != HANDLE_EXCHANGE_EMSMDB)
		return false;
	std::lock_guard gl_hold(g_lock);
	auto iter = g_handle_hash.find(pcxh->guid);
	if (iter == g_handle_hash.end())
		return false;
	iter->second->last_time = tp_now();
	return true;
}

emsmdb_session::emsmdb_session() :
	guid(GUID::random_new()), last_time(tp_now())
{}

emsmdb_session::~emsmdb_session()
{
	if (cxr == NO_CXR)
		return;
	std::lock_guard lk(g_cxr_lock);
	g_cxr_bitmap.erase(cxr);
}

static uint32_t ei_alloc_cxr()
{
	std::lock_guard lk(g_cxr_lock);
	auto n = g_cxr_bitmap.alloc_next_unused(0, UINT16_MAX);
	return n < UINT16_MAX ? n : NO_CXR;
}

static BOOL emsmdb_interface_create_handle(const char *username,
    uint16_t client_version[4], uint16_t client_mode, cpid_t cpid,
	uint32_t lcid_string, uint32_t lcid_sort, uint16_t *pcxr, CXH *pcxh)
{
	if (!acceptable_cpid_for_mapi(cpid))
		return FALSE;
	auto phandle = std::make_shared<emsmdb_session>();
	auto &temp_handle = *phandle;
	temp_handle.info.cpid = cpid;
	temp_handle.info.lcid_string = lcid_string;
	temp_handle.info.lcid_sort = lcid_sort;
	memcpy(temp_handle.info.client_version, client_version, sizeof(temp_handle.info.client_version));
	temp_handle.info.client_mode = client_mode;
	gx_strlcpy(temp_handle.username, username, std::size(temp_handle.username));
	HX_strlower(temp_handle.username);
	temp_handle.info.logmap.username = znul(username);
	phandle->cxr = ei_alloc_cxr();
	if (phandle->cxr == NO_CXR)
		return false;
	phandle->serial = ++g_session_serial;

	std::unique_lock gl_hold(g_lock);
	if (ems_max_active_sessions > 0 &&
	    g_handle_hash.size() >= ems_max_active_sessions) {
		mlog(LV_WARN, "W-2300: The global limit exchange_emsmdb.cfg:ems_max_active_sessions (%zu) has been reached.",
			ems_max_active_sessions);
		return FALSE;
	}

	try {
		g_handle_hash.emplace(temp_handle.guid, phandle);
		ems_high_active_sessions = std::max(ems_high_active_sessions, g_handle_hash.size());
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "E-1578: ENOMEM");
		return false;
	}
	auto uh_iter = g_user_hash.find(phandle->username);
	if (uh_iter == g_user_hash.end()) {
		if (ems_max_active_users > 0 &&
		    g_user_hash.size() >= ems_max_active_users) {
			mlog(LV_WARN, "W-2301: The global limit exchange_emsmdb.cfg:ems_max_active_users (%zu) has been reached.",
				ems_max_active_users);
			g_handle_hash.erase(phandle->guid);
			return FALSE;
		}
		try {
			auto xp = g_user_hash.emplace(phandle->username, std::vector<emsmdb_session *>{});
			ems_high_active_users = std::max(ems_high_active_users, g_user_hash.size());
			uh_iter = xp.first;
		} catch (const std::bad_alloc &) {
			g_handle_hash.erase(phandle->guid);
			gl_hold.unlock();
			mlog(LV_ERR, "E-1579: ENOMEM");
			cov_retake(gl_hold);
			return FALSE;
		}
	} else {
		if (emsmdb_max_cxh_per_user > 0 &&
		    uh_iter->second.size() >= emsmdb_max_cxh_per_user) {
			mlog(LV_WARN, "W-1580: \"%s\" has reached the limit exchange_emsmdb.cfg:emsmdb_max_cxh_per_user (%u)",
			        phandle->username, emsmdb_max_cxh_per_user);
			g_handle_hash.erase(phandle->guid);
			return FALSE;
		}
	}
	try {
		uh_iter->second.emplace_back(phandle.get());
	} catch (const std::bad_alloc &) {
		g_handle_hash.erase(phandle->guid);
		return FALSE;
	}
	*pcxr = phandle->cxr;
	gl_hold.unlock();
	pcxh->handle_type = HANDLE_EXCHANGE_EMSMDB;
	pcxh->guid = phandle->guid;
	cov_retake(gl_hold);
	return TRUE;
}

/**
 * Make the session unreachable and complete its pending async wait. The
 * session is destroyed when the caller drops the returned reference, unless
 * a request in progress still holds one.
 */
static std::shared_ptr<emsmdb_session> ei_unlink_session(const CXH &cxh)
{
	auto phandle = ei_lookup_session(cxh);
	if (phandle == nullptr)
		return nullptr;

	/* The only allocation, done before any state changes */
	std::string username = phandle->username;
	{
		std::unique_lock gl_hold(g_lock);
		phandle->removed = true;
		g_handle_hash.erase(cxh.guid);
		auto uh_iter = g_user_hash.find(username);
		if (uh_iter != g_user_hash.end()) {
			auto &uhv = uh_iter->second;
			gromox::erase_first(uhv, phandle.get());
			if (uhv.empty())
				g_user_hash.erase(uh_iter);
		}
	}
	/*
	 * Release an async wait still parked on this handle. Its tag
	 * (username:cxr) would otherwise outlive the handle and reject the
	 * waits of the next session that is assigned the same CXR.
	 */
	asyncemsmdb_interface_wakeup(std::move(username), phandle->cxr);
	return phandle;
}

void emsmdb_interface_remove_handle(const CXH &cxh)
{
	if (cxh.handle_type != HANDLE_EXCHANGE_EMSMDB)
		return;
	ei_unlink_session(cxh);
}

/**
 * Have emsi_scanwork drop the sessions that logged on to @dir before this
 * call. Runs in a notify listener thread, so no EXRPCs.
 */
void emsmdb_interface_rearm(const char *dir) try
{
	if (g_emsi_stop)
		return;
	auto serial = g_session_serial.load();
	std::lock_guard lk(g_rearm_lock);
	auto &newest = g_rearm_dirs[dir];
	newest = std::max(newest, serial);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
}

/**
 * Remember that the session of the current ROP processing has logged on to
 * the store at @dir.
 */
void emsmdb_interface_add_logon_dir(const char *dir) try
{
	auto ses = g_handle_key.get();
	if (ses == nullptr)
		return;
	std::lock_guard dl_hold(ses->logon_dir_lock);
	auto &v = ses->logon_dirs;
	if (std::find(v.cbegin(), v.cend(), dir) == v.cend())
		v.emplace_back(dir);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
}

static void emsi_drop_rearmed() try
{
	decltype(g_rearm_dirs) dirs;
	{
		std::lock_guard lk(g_rearm_lock);
		if (g_rearm_dirs.empty())
			return;
		std::swap(dirs, g_rearm_dirs);
	}
	std::vector<GUID> victims;
	{
		std::lock_guard gl_hold(g_lock);
		for (const auto &[guid, ses] : g_handle_hash) {
			std::lock_guard dl_hold(ses->logon_dir_lock);
			for (const auto &dir : ses->logon_dirs) {
				auto it = dirs.find(dir);
				if (it == dirs.end() || ses->serial > it->second)
					continue;
				victims.push_back(guid);
				break;
			}
		}
	}
	if (victims.empty())
		return;
	mlog(LV_NOTICE, "emsmdb: dropping %zu session(s) whose store's notify channel was re-established",
		victims.size());
	/* Wake all clients before the teardown EXRPCs of any session run */
	std::vector<std::shared_ptr<emsmdb_session>> hold;
	hold.reserve(victims.size());
	for (const auto &guid : victims) {
		if (g_emsi_stop)
			break;
		hold.push_back(ei_unlink_session({HANDLE_EXCHANGE_EMSMDB, guid}));
	}
	hold.clear();
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
}

void emsmdb_interface_init()
{
	g_start_time = decltype(g_start_time)::clock::now();
}

int emsmdb_interface_run()
{
	g_emsi_stop = false;
	g_emsi_task = global_workqueue.insert_task("emsi_scan",
	              std::chrono::seconds(3), emsi_scanwork);
	if (g_emsi_task < 0) {
		g_emsi_stop = true;
		mlog(LV_ERR, "%s: start emsi_scan: %s",
			__func__, strerror(-g_emsi_task));
		return -4;
	}
	return 0;
}

void emsmdb_interface_stop()
{
	if (!g_emsi_stop)
		g_emsi_stop = true;
	global_workqueue.delete_task(g_emsi_task);
	g_emsi_task = {};
	{ /* silence cov-scan, take locks even in single-thread scenarios */
		std::lock_guard lk(g_notify_lock);
		g_notify_hash.clear();
	}
	{
		std::lock_guard lk(g_rearm_lock);
		g_rearm_dirs.clear();
	}
	{
		std::lock_guard lk(g_lock);
		g_user_hash.clear();
		g_handle_hash.clear();
	}
}

ec_error_t emsmdb_interface_register_push_notification(CXH *pcxh, uint32_t rpc,
	uint8_t *pctx, uint16_t cb_ctx, uint32_t advise_bits, uint8_t *paddr,
	uint16_t cb_addr, uint32_t *phnotification)
{
	return ecNotSupported;
}

static BOOL emsmdb_interface_decode_version(const uint16_t pvers[3],
	uint16_t pnormal_vers[4])
{
	if (pvers[1] & 0x8000) {
		pnormal_vers[0] = (pvers[0] & 0xFF00) >> 8;
		pnormal_vers[1] = pvers[0] & 0xFF;
		pnormal_vers[2] = pvers[1] & 0x7FFF;
		pnormal_vers[3] = pvers[2];
		return TRUE;
	} else {
		pnormal_vers[0] = pvers[0];
		pnormal_vers[1] = 0;
		pnormal_vers[2] = pvers[1];
		pnormal_vers[3] = pvers[2];
		return FALSE;
	}
}

static void emsmdb_interface_encode_version(BOOL high_bit,
	const uint16_t pnormal_vers[4], uint16_t pvers[3])
{
	if (high_bit) {
		pvers[0] = (pnormal_vers[0] << 8) | pnormal_vers[1];
		pvers[1] = pnormal_vers[2] | 0x8000;
		pvers[2] = pnormal_vers[3];
	} else {
		pvers[0] = pnormal_vers[0];
		pvers[1] = pnormal_vers[2];
		pvers[2] = pnormal_vers[3];
	}
}

/**
 * @flags:	this is related to PR_PROFILE_CONNECT_FLAGS.
 * 		OXCRPC only specifies a handful,
 * 		CONNECT_USE_ADMIN_PRIVILEGE = 0x1U,
 * 		CONNECT_IGNORE_NO_PF = 0x8000U,
 */
ec_error_t emsmdb_interface_connect_ex(uint64_t hrpc, CXH *pcxh, const char *puser_dn,
    uint32_t flags, uint32_t con_mode, uint32_t limit, cpid_t cpid,
    uint32_t lcid_string, uint32_t lcid_sort, uint32_t cxr_link, uint16_t cnvt_cps,
    uint32_t *pmax_polls, uint32_t *pmax_retry, uint32_t *pretry_delay,
    uint16_t *pcxr, std::string &pdn_prefix, std::string &pdisplayname,
    const uint16_t pclient_vers[3], uint16_t pserver_vers[3],
    uint16_t pbest_vers[3], uint32_t *ptimestamp, const uint8_t *pauxin,
    uint32_t cb_auxin, uint8_t *pauxout, uint32_t *pcb_auxout) try
{
	AUX_INFO aux_out;
	EXT_PUSH ext_push;
	uint16_t client_mode;
	uint16_t client_version[4];
	AUX_CLIENT_CONTROL aux_control;
	bool is_success = false;

	auto cl_0 = HX::make_scope_exit([&]() {
		if (is_success)
			return;
		*pcxh = {};
		*pmax_polls = 0;
		*pmax_retry = 0;
		*pretry_delay = 0;
		*pcxr = 0;
		pdisplayname.clear();
		memset(pserver_vers, 0, 3 * sizeof(*pserver_vers));
		memset(pbest_vers, 0, 3 * sizeof(*pbest_vers));
		*ptimestamp = 0;
	});
	
	aux_out.rhe_version = 0;
	aux_out.rhe_flags = RHE_FLAG_LAST;

	AUX_HEADER aux_header;
	aux_header.version = AUX_VERSION_1;
	aux_header.type = AUX_TYPE_EXORGINFO;
	aux_header.immed = PUBLIC_FOLDERS_ENABLED | USE_AUTODISCOVER_FOR_PUBLIC_FOLDER_CONFIGURATION;
	aux_out.aux_list.emplace_back(std::move(aux_header));
	
	aux_control.enable_flags = ENABLE_COMPRESSION | ENABLE_HTTP_TUNNELING;
	aux_control.expiry_time = 604800000;
	aux_header.version = AUX_VERSION_1;
	aux_header.type = AUX_TYPE_CLIENT_CONTROL;
	aux_header.ppayload = &aux_control;
	aux_out.aux_list.emplace_back(std::move(aux_header));
	
	aux_header.version = AUX_VERSION_1;
	aux_header.type = AUX_TYPE_ENDPOINT_CAPABILITIES;
	aux_header.immed = ENDPOINT_CAPABILITIES_SINGLE_ENDPOINT;
	aux_out.aux_list.emplace_back(std::move(aux_header));

	DCERPC_INFO rpc_info;
	if (!ext_push.init(pauxout, 0x1008, EXT_FLAG_UTF16))
		return ecServerOOM;
	*pcb_auxout = aux_ext_push_aux_info(&ext_push, aux_out) != pack_result::ok ?
	              0 : ext_push.m_offset;
	aux_out.aux_list.clear();
	
	pdn_prefix.clear();
	rpc_info = get_rpc_info();
	if (flags & FLAG_PRIVILEGE_ADMIN)
		return ecLoginPerm;
	
	*pmax_polls = EMSMDB_PCMSPOLLMAX;
	*pmax_retry = EMSMDB_PCRETRY;
	*pretry_delay = EMSMDB_PCRETRYDELAY;
	
	if (*puser_dn == '\0')
		return ecAccessDenied;
	std::string username;
	auto ret = cvt_essdn_to_username(puser_dn, g_emsmdb_org_name,
	           mysql_adaptor_userid_to_name, username);
	if (ret != ecSuccess)
		return ecRpcFailed;
	if (*username.c_str() == '\0')
		return ecUnknownUser;
	if (strcasecmp(username.c_str(), rpc_info.username) != 0)
		return ecAccessDenied;
	std::string uds;
	if (!mysql_adaptor_get_user_displayname(username.c_str(), uds))
		return ecRpcFailed;
	pdisplayname.clear();
	if (!uds.empty()) {
		auto uds_cvt = cu_utf8_to_mb(cpid, uds);
		if (errno == ENOMEM)
			return ecServerOOM;
		else if (errno != 0)
			return ecRpcFailed;
		pdisplayname = std::move(uds_cvt);
	}
	if (pdisplayname.empty())
		pdisplayname = rpc_info.username;

	emsmdb_interface_decode_version(pclient_vers, client_version);
	emsmdb_interface_encode_version(TRUE, server_normal_version, pserver_vers);
	pbest_vers[0] = pclient_vers[0];
	pbest_vers[1] = pclient_vers[1];
	pbest_vers[2] = pclient_vers[2];
	
	if (cb_auxin > 0 && cb_auxin < 0x8)
		return ecRpcFailed;
	else if (cb_auxin > 0x1008)
		return RPC_X_BAD_STUB_DATA;
	
	client_mode = CLIENT_MODE_UNKNOWN;
	/* auxin parsing in commit history */
	/* just like EXCHANGE 2010 or later, we do
		not support session context linking */
	if (cxr_link == NO_CXR)
		*ptimestamp = emsmdb_interface_get_timestamp();
	if (!emsmdb_interface_create_handle(rpc_info.username, client_version,
	    client_mode, cpid, lcid_string, lcid_sort, pcxr, pcxh))
		return ecLoginFailure;
	is_success = true;
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

static bool enable_rop_chaining(uint16_t v[4])
{
	if (emsmdb_rop_chaining == 0)
		return false;
	return emsmdb_rop_chaining >= 2 || v[0] <= 14 || v[0] > 16 ||
	       (v[0] == 16 && v[2] >= 10000);
}

ec_error_t emsmdb_interface_rpc_ext2(CXH &cxh, uint32_t *pflags,
	const uint8_t *pin, uint32_t cb_in, uint8_t *pout, uint32_t *pcb_out,
	const uint8_t *pauxin, uint32_t cb_auxin, uint8_t *pauxout,
	uint32_t *pcb_auxout, uint32_t *ptrans_time) try
{
	auto pcxh = &cxh;
	auto input_flags = *pflags;
	*pflags = 0;
	*pcb_auxout = 0;
	*ptrans_time = 0;
	
	/* ms-oxcrpc 3.1.4.2 */
	if (cb_in < 8 || *pcb_out < 8) {
		*pcb_out = 0;
		*pcxh = {};
		return ecRpcFailed;
	}
	if (cb_in > 0x40000)
		return RPC_X_BAD_STUB_DATA;
	/*
	 * OXCRPC says to check *pcb_out for 0x40000 and *pcb_auxout for
	 * 0x1008, but this only applies to RPCH where those are INOUT
	 * parameters (cf. emsmdb_ndr_pull_ecdorpcext2). In our MH, *pcb_out is
	 * the buffer size MH is offering us (auxout is unused).
	 */
	if (cb_auxin > 0x1008) {
		*pcb_out = 0;
		*pcxh = {};
		return RPC_X_BAD_STUB_DATA;
	}
	auto first_time = tp_now();

	std::string username;
	uint16_t cxr = 0;

	auto phandle = ei_lookup_session(*pcxh);
	if (NULL == phandle) {
		*pcb_out = 0;
		*pcxh = {};
		return ecError;
	}
	std::unique_lock lk_processing(phandle->processing_lock);
	if (phandle->removed) {
		/* Removed while this request waited for the lock */
		*pcb_out = 0;
		*pcxh = {};
		return ecError;
	}
	auto rpc_info = get_rpc_info();
	if (0 != strcasecmp(phandle->username, rpc_info.username)) {
		*pcb_out = 0;
		*pcxh = {};
		return ecAccessDenied;
	}
	auto old_time = phandle->last_time.load(std::memory_order::relaxed);
	if (first_time - old_time > HANDLE_VALID_INTERVAL) {
		lk_processing.unlock();
		phandle.reset();
		emsmdb_interface_remove_handle(cxh);
		*pcb_out = 0;
		*pcxh = {};
		cov_retake(lk_processing);
		return ecError;
	}

	username = phandle->username; /* copy for later wakeup call */
	cxr = phandle->cxr;
	phandle->last_time.compare_exchange_strong(old_time, tp_now(),
		std::memory_order::relaxed, std::memory_order_relaxed);
	g_handle_key = phandle;
	/* auxin parsing in commit history */
	if (enable_rop_chaining(phandle->info.client_version))
		input_flags &= ~GROMOX_READSTREAM_NOCHAIN;
	else
		input_flags |= GROMOX_READSTREAM_NOCHAIN;

	auto result = rop_processor_proc(input_flags, pin, cb_in, pout, pcb_out);
	/*
	 * rop_processor_proc normally tries to send out notifications. But due
	 * to response size constraints, nothing is guaranteed, not even
	 * ropPending. So if there seem to be notifications left, wakeup the
	 * asyncems connection so the client knows about the situation.
	 */
	bool b_wakeup = false;
	{
		std::lock_guard lk_occupied(phandle->notify_lock);
		b_wakeup = !phandle->notify_list.empty();
	}
	lk_processing.unlock();
	phandle.reset();
	if (b_wakeup)
		asyncemsmdb_interface_wakeup(std::move(username), cxr);
	g_handle_key.reset();
	if (result != ecSuccess) {
		*pcb_out = 0;
		cov_retake(lk_processing);
		return result;
	}
	*ptrans_time = std::chrono::duration_cast<std::chrono::milliseconds>(tp_now() - first_time).count();
	cov_retake(lk_processing);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return ecServerOOM;
}
	
ec_error_t emsmdb_interface_async_connect_ex(CXH cxh, ACXH *pacxh)
{
	pacxh->handle_type = HANDLE_EXCHANGE_ASYNCEMSMDB;
	pacxh->guid = cxh.guid;
	return ecSuccess;
}

const GUID* emsmdb_interface_get_handle()
{
	auto phandle = g_handle_key;
	return phandle != nullptr ? &phandle->guid : nullptr;
}

emsmdb_info *emsmdb_interface_get_emsmdb_info()
{
	auto phandle = g_handle_key;
	return phandle != nullptr ? &phandle->info : nullptr;
}

BOOL emsmdb_interface_get_cxr(uint16_t *pcxr)
{
	auto phandle = g_handle_key;
	if (phandle == nullptr)
		return FALSE;
	*pcxr = phandle->cxr;
	return TRUE;
}

BOOL emsmdb_interface_alloc_handle_number(uint32_t *pnum)
{
	auto phandle = g_handle_key;
	if (phandle == nullptr)
		return FALSE;
	if (phandle->last_handle >= INT32_MAX) {
		mlog(LV_ERR, "E-2304: Very long lived connection, awkward situation - I am not implemented!");
		return false;
	}
	*pnum = phandle->last_handle++;
	return TRUE;
}

BOOL emsmdb_interface_get_cxh(CXH *pcxh)
{
	auto phandle = g_handle_key;
	if (phandle == nullptr)
		return FALSE;
	pcxh->handle_type = HANDLE_EXCHANGE_EMSMDB;
	pcxh->guid = phandle->guid;
	return TRUE;
}

BOOL emsmdb_interface_get_rop_left(uint16_t *psize)
{
	auto phandle = g_handle_key;
	*psize = phandle != nullptr ? phandle->rop_left : 0;
	return phandle != nullptr;
}

BOOL emsmdb_interface_set_rop_left(uint16_t size)
{
	auto phandle = g_handle_key;
	if (phandle == nullptr)
		return FALSE;
	phandle->rop_left = size;
	return TRUE;
}

BOOL emsmdb_interface_get_rop_num(int *pnum)
{
	auto phandle = g_handle_key;
	if (phandle == nullptr)
		return FALSE;
	*pnum = phandle->rop_num;
	return TRUE;
}

BOOL emsmdb_interface_set_rop_num(int num)
{
	auto phandle = g_handle_key;
	if (phandle == nullptr)
		return FALSE;
	phandle->rop_num = num;
	return TRUE;
}

/**
 * Generate keys for the notify map. Since the map can have different kinds of
 * elements, the tag formats need to be unique.
 */
static std::string make_table_notify_tag(const char *dir, uint32_t id)
{
	return std::to_string(id) + ":" + dir;
}

static std::string make_sub_notify_tag(const char *dir, uint32_t id)
{
	return std::to_string(id) + "|" + dir;
}

void emsmdb_interface_add_table_notify(const char *dir,
    uint32_t table_id, uint32_t handle, uint8_t logon_id, GUID *pguid) try
{
	NOTIFY_ITEM tmp_notify;
	
	tmp_notify.handle = handle;
	tmp_notify.logon_id = logon_id;
	tmp_notify.guid = *pguid;
	auto tag = make_table_notify_tag(dir, table_id);
	std::lock_guard nt_hold(g_notify_lock);
	if (ems_max_active_notifh > 0 &&
	    g_notify_hash.size() >= ems_max_active_notifh) {
		mlog(LV_WARN, "W-2302: g_notify_hash full (%zu handles)",
			ems_max_active_notifh);
		return;
	}
	g_notify_hash.insert_or_assign(std::move(tag), std::move(tmp_notify));
	ems_high_active_notifh = std::max(ems_high_active_notifh, g_notify_hash.size());
} catch (const std::bad_alloc &) {
	mlog(LV_WARN, "W-1541: ENOMEM");
}

static BOOL emsmdb_interface_get_table_notify(const char *dir, uint32_t table_id,
    uint32_t *phandle, uint8_t *plogon_id, GUID *pguid) try
{
	auto tag = make_table_notify_tag(dir, table_id);
	std::lock_guard nt_hold(g_notify_lock);
	const auto &nh = g_notify_hash;
	auto iter = nh.find(std::move(tag));
	if (iter == nh.cend())
		return FALSE;
	auto pnotify = &iter->second;
	*phandle = pnotify->handle;
	*plogon_id = pnotify->logon_id;
	*pguid = pnotify->guid;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_WARN, "%s: ENOMEM", __func__);
	return false;
}

/**
 * Remove a notify map entry, but only if it still belongs to the object
 * identified by @handle and @guid. A newer object may have taken over the tag.
 */
static void ei_remove_notify(const std::string &tag, uint32_t handle,
    const GUID &guid)
{
	std::lock_guard nt_hold(g_notify_lock);
	auto it = g_notify_hash.find(tag);
	if (it != g_notify_hash.end() && it->second.handle == handle &&
	    it->second.guid == guid)
		g_notify_hash.erase(it);
}

void emsmdb_interface_remove_table_notify(const char *dir, uint32_t table_id,
    uint32_t handle, const GUID &guid) try
{
	ei_remove_notify(make_table_notify_tag(dir, table_id), handle, guid);
} catch (const std::bad_alloc &) {
	mlog(LV_WARN, "%s: ENOMEM", __func__);
}

void emsmdb_interface_add_subscription_notify(const char *dir,
    uint32_t sub_id, uint32_t handle, uint8_t logon_id, GUID *pguid) try
{
	NOTIFY_ITEM tmp_notify;
	
	tmp_notify.handle = handle;
	tmp_notify.logon_id = logon_id;
	tmp_notify.guid = *pguid;
	auto tag = make_sub_notify_tag(dir, sub_id);
	std::lock_guard nt_hold(g_notify_lock);
	if (ems_max_active_notifh > 0 &&
	    g_notify_hash.size() >= ems_max_active_notifh) {
		mlog(LV_WARN, "W-2303: g_notify_hash full (%zu handles)",
			ems_max_active_notifh);
		return;
	}
	g_notify_hash.insert_or_assign(std::move(tag), std::move(tmp_notify));
	ems_high_active_notifh = std::max(ems_high_active_notifh, g_notify_hash.size());
} catch (const std::bad_alloc &) {
	mlog(LV_WARN, "W-1542: ENOMEM");
}

static BOOL emsmdb_interface_get_subscription_notify(const char *dir,
    uint32_t sub_id, uint32_t *phandle, uint8_t *plogon_id, GUID *pguid) try
{
	auto tag = make_sub_notify_tag(dir, sub_id);
	std::lock_guard nt_hold(g_notify_lock);
	const auto &nh = g_notify_hash;
	auto iter = nh.find(std::move(tag));
	if (iter == nh.cend())
		return FALSE;
	auto pnotify = &iter->second;
	*phandle = pnotify->handle;
	*plogon_id = pnotify->logon_id;
	*pguid = pnotify->guid;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_WARN, "%s: ENOMEM", __func__);
	return false;
}

void emsmdb_interface_remove_subscription_notify(const char *dir,
    uint32_t sub_id, uint32_t handle, const GUID &guid) try
{
	ei_remove_notify(make_sub_notify_tag(dir, sub_id), handle, guid);
} catch (const std::bad_alloc &) {
	mlog(LV_WARN, "%s: ENOMEM", __func__);
}

static bool emsmdb_interface_merge_content_row_event(uint32_t obj_handle,
    uint8_t logon_id, emsmdb_session::notify_list_t &nvec, uint16_t table_event)
{
	size_t count = 1;
	for (auto &pnotify : nvec) {
		if (pnotify->handle != obj_handle || pnotify->logon_id != logon_id)
			continue;
		if (!(pnotify->nflags & fnevTableModified))
			continue;
		if (pnotify->table_event == table_event) {
			count ++;
			if (count == MAX_CONTENT_ROW_EVENTS) {
				pnotify->ctrow_event_to_change();
				return TRUE;
			}
		} else if (pnotify->table_event == TABLE_EVENT_TABLE_CHANGED) {
			return TRUE;
		}
	}
	return FALSE;
}

static bool emsmdb_interface_merge_hierarchy_row_modified(const DB_NOTIFY *pmodified_row,
    uint32_t obj_handle, uint8_t logon_id, emsmdb_session::notify_list_t &nvec)
{
	auto row_folder_id = rop_util_nfid_to_eid(pmodified_row->row_folder_id);
	
	for (auto it = nvec.begin(); it != nvec.end(); ++it) {
		auto &pnotify = *it;
		if (pnotify->handle != obj_handle || pnotify->logon_id != logon_id)
			continue;
		if (!(pnotify->nflags & fnevTableModified))
			continue;
		if (pnotify->table_event == TABLE_EVENT_ROW_MODIFIED &&
		    pnotify->row_folder_id == row_folder_id) {
			/* move to back */
			//nvec.splice(nvec.end(), nvec, it); /* for list<> */
			std::rotate(it, it + 1, nvec.end()); /* for vector<> */
			return TRUE;
		}
	}
	return FALSE;
}

static bool emsmdb_interface_merge_message_modified(const DB_NOTIFY *pmodified_message,
    uint32_t obj_handle, uint8_t logon_id, const emsmdb_session::notify_list_t &nvec)
{
	eid_t folder_id(1, pmodified_message->folder_id);
	eid_t message_id(1, pmodified_message->message_id);
	for (auto &pnotify : nvec) {
		if (pnotify->handle != obj_handle || pnotify->logon_id != logon_id)
			continue;
		if (pnotify->nflags == (fnevObjectModified | NF_BY_MESSAGE) &&
		    pnotify->folder_id == folder_id &&
		    pnotify->message_id == message_id &&
		    pnotify->proptags.count == 0)
			return TRUE;
	}
	return FALSE;
}

static bool emsmdb_interface_merge_folder_modified(const DB_NOTIFY *pmodified_folder,
    uint32_t obj_handle, uint8_t logon_id, const emsmdb_session::notify_list_t &nvec)
{
	auto folder_id = rop_util_nfid_to_eid(pmodified_folder->folder_id);
	
	for (auto &pnotify : nvec) {
		if (pnotify->handle != obj_handle || pnotify->logon_id != logon_id)
			continue;
		if (pnotify->nflags == fnevObjectModified &&
		    pnotify->folder_id == folder_id &&
		    pnotify->proptags.count == 0)
			return TRUE;
	}
	return FALSE;
}

void emsmdb_interface_event_proc(const char *dir, BOOL b_table,
    uint32_t notify_id, const DB_NOTIFY *pdb_notify) try
{
	CXH cxh;
	uint8_t logon_id;
	uint32_t obj_handle;
	
	cxh.handle_type = HANDLE_EXCHANGE_EMSMDB;
	if (!b_table) {
		if (!emsmdb_interface_get_subscription_notify(dir,
		    notify_id, &obj_handle, &logon_id, &cxh.guid))
			return;
	} else {
		if (!emsmdb_interface_get_table_notify(dir,
		    notify_id, &obj_handle, &logon_id, &cxh.guid))
			return;
	}

	std::string username;
	uint16_t cxr = 0;
	auto phandle = ei_lookup_session(cxh);
	if (phandle == nullptr)
		return;
	username = phandle->username; /* Copy for later wakeup call */
	cxr = phandle->cxr;

	std::unique_lock lk_occupied(phandle->notify_lock);
	switch (pdb_notify->type) {
	case db_notify_type::cttbl_row_deleted:
	case db_notify_type::srchtbl_row_deleted:
		if (!emsmdb_interface_merge_content_row_event(obj_handle,
		    logon_id, phandle->notify_list, TABLE_EVENT_ROW_DELETED))
			break;
		return;
	case db_notify_type::cttbl_row_added:
	case db_notify_type::srchtbl_row_added:
		if (!emsmdb_collapse_notif_storm)
			break;
		if (!emsmdb_interface_merge_content_row_event(obj_handle,
		    logon_id, phandle->notify_list, TABLE_EVENT_ROW_ADDED))
			break;
		return;
	case db_notify_type::cttbl_row_modified:
	case db_notify_type::srchtbl_row_modified:
		if (!emsmdb_collapse_notif_storm)
			break;
		if (!emsmdb_interface_merge_content_row_event(obj_handle,
		    logon_id, phandle->notify_list, TABLE_EVENT_ROW_MODIFIED))
			break;
		return;
	case db_notify_type::hiertbl_row_modified:
		if (!emsmdb_interface_merge_hierarchy_row_modified(pdb_notify,
		    obj_handle, logon_id, phandle->notify_list))
			break;
		cxr = phandle->cxr;
		username = phandle->username;
		lk_occupied.unlock();
		phandle.reset();
		asyncemsmdb_interface_wakeup(std::move(username), cxr);
		cov_retake(lk_occupied);
		return;
	case db_notify_type::message_modified:
		if (!emsmdb_interface_merge_message_modified(pdb_notify,
		    obj_handle, logon_id, phandle->notify_list))
			break;
		return;
	case db_notify_type::folder_modified:
		if (!emsmdb_interface_merge_folder_modified(pdb_notify,
		    obj_handle, logon_id, phandle->notify_list))
			break;
		return;
	default:
		break;
	}
	auto notifnum = phandle->notify_list.size();
	if (notifnum >= ems_max_pending_sesnotif) {
		mlog(LV_WARN, "W-2305: EMS session %s reached maximum of %zu pending notifications",
			bin2hex(phandle->guid).c_str(), ems_max_pending_sesnotif);
		return;
	}
	ems_high_pending_sesnotif = std::max(ems_high_pending_sesnotif, notifnum);
	auto nfr = notify_response::create(obj_handle, logon_id);
	if (nfr == nullptr)
		return;
	nfr->rop_id = ropNotify;
	nfr->hindex = 0; /* ignore by system */
	nfr->result = ecSuccess; /* ignore by system */
	BOOL b_cache = phandle->info.client_mode == CLIENT_MODE_CACHED ? TRUE : false;
	if (nfr->cvt_from_dbnotify(b_cache, *pdb_notify) == ecSuccess) {
		phandle->notify_list.emplace_back(std::move(nfr));
		lk_occupied.unlock();
		phandle.reset();
	} else {
		lk_occupied.unlock();
		phandle.reset();
	}
	asyncemsmdb_interface_wakeup(std::move(username), cxr);
	cov_retake(lk_occupied);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
}

static void emsi_scanwork(std::any &)
{
	std::vector<GUID> temp_list;
	auto cur_time = tp_now();

	emsi_drop_rearmed();

	{
		std::unique_lock gl_hold(g_lock);
		for (const auto &[guid, phandle] : g_handle_hash) {
			if (cur_time - phandle->last_time.load(std::memory_order::relaxed) > HANDLE_VALID_INTERVAL) try {
				temp_list.emplace_back(guid);
			} catch (const std::bad_alloc &) {
				mlog(LV_ERR, "%s: ENOMEM", __func__);
				continue;
			}
		}
	}
	for (auto &&guid : temp_list)
		emsmdb_interface_remove_handle({HANDLE_EXCHANGE_EMSMDB, std::move(guid)});
}
