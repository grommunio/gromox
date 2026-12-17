// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#include <cassert>
#include <climits>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <libHX/string.h>
#include <gromox/algorithm.hpp>
#include <gromox/atomic.hpp>
#include <gromox/clock.hpp>
#include <gromox/defs.h>
#include <gromox/proc_common.h>
#include <gromox/process.hpp>
#include <gromox/util.hpp>
#include "attachment_object.hpp"
#include "common_util.hpp"
#include "emsmdb_interface.hpp"
#include "exmdb_client.hpp"
#include "fastdownctx_object.hpp"
#include "fastupctx_object.hpp"
#include "folder_object.hpp"
#include "icsdownctx_object.hpp"
#include "message_object.hpp"
#include "notify_response.hpp"
#include "processor_types.hpp"
#include "rop_dispatch.hpp"
#include "rop_ext.hpp"
#include "rop_ids.hpp"
#include "rop_processor.hpp"
#include "stream_object.hpp"
#include "table_object.hpp"

using namespace gromox;

static unsigned int g_emsmdb_full_parenting;
static unsigned int g_max_rop_payloads = 96;

size_t emsmdb_compress_threshold;
unsigned int emsmdb_max_obh_per_session = 500;
unsigned int emsmdb_max_cxh_per_user = 100;
unsigned int emsmdb_pvt_folder_softdel, emsmdb_rop_chaining;
uint16_t server_normal_version[4];

template<typename D, typename R> static unsigned long msec(std::chrono::duration<D, R> d)
{
	return std::chrono::duration_cast<std::chrono::microseconds>(d).count();
}

object_node::object_node(object_node &&o) noexcept :
	handle(std::move(o.handle)),
	type(std::move(o.type)), pobject(std::move(o.pobject))
{
	o.handle = 0;
	o.type = ems_objtype::none;
	o.pobject = nullptr;
}

object_node::~object_node()
{
	clear();
	/* Walk up instead of recursing when this was the last holder. */
	auto p = std::move(parent);
	while (p != nullptr && p.use_count() == 1) {
		auto next = std::move(p->parent);
		p.reset();
		p = std::move(next);
	}
}

void object_node::clear() noexcept
{
	switch (type) {
	case ems_objtype::logon: {
		auto logon = static_cast<logon_object *>(pobject);
		if (g_logon_debug)
			mlog(LV_DEBUG, "E-DBG: object_node(%p)::clear: logon=%p", this, pobject);
		delete logon;
		break;
	}
	case ems_objtype::folder:
		delete static_cast<folder_object *>(pobject);
		break;
	case ems_objtype::message:
		mlog(LV_DEBUG, "E-DBG: object_node(%p)::clear: msg=%p", this, pobject);
		delete static_cast<message_object *>(pobject);
		break;
	case ems_objtype::attach:
		delete static_cast<attachment_object *>(pobject);
		break;
	case ems_objtype::table:
		delete static_cast<table_object *>(pobject);
		break;
	case ems_objtype::stream:
		delete static_cast<stream_object *>(pobject);
		break;
	case ems_objtype::fastdownctx:
		delete static_cast<fastdownctx_object *>(pobject);
		break;
	case ems_objtype::fastupctx:
		delete static_cast<fastupctx_object *>(pobject);
		break;
	case ems_objtype::icsdownctx:
		delete static_cast<icsdownctx_object *>(pobject);
		break;
	case ems_objtype::icsupctx:
		delete static_cast<icsupctx_object *>(pobject);
		break;
	case ems_objtype::subscription:
		delete static_cast<subscription_object *>(pobject);
		break;
	default:
		break;
	}
	type = ems_objtype::none;
	pobject = nullptr;
}

void object_node::operator=(object_node &&o) noexcept
{
	if (this == &o)
		return;
	clear();
	type = std::move(o.type);
	pobject = std::move(o.pobject);
	o.type = ems_objtype::none;
	o.pobject = nullptr;
}

int32_t LOGMAP::insert_logon_item(uint8_t logon_id,
    std::unique_ptr<logon_object> &&plogon) try
{
	/* MS-OXCROPS 3.1.4.2 */
	auto plogmap = this;
	emsmdb_interface_add_logon_dir(plogon->get_dir());
	plogmap->p[logon_id] = std::make_unique<LOGON_ITEM>();
	plogmap->username = username;
	return plogmap->add_object_handle(logon_id, -1,
	       {ems_objtype::logon, std::move(plogon)});
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return -ENOMEM;
}

static bool object_dep(ems_objtype p, ems_objtype c)
{
	if (p == ems_objtype::logon)
		/* emsmdb special */
		return c == ems_objtype::fastdownctx || c == ems_objtype::fastupctx ||
		       c == ems_objtype::folder || c == ems_objtype::message ||
		       c == ems_objtype::icsdownctx || c == ems_objtype::icsupctx ||
		       c == ems_objtype::subscription || c == ems_objtype::table;

	if (p == ems_objtype::attach)
		return c == ems_objtype::stream || c == ems_objtype::message ||
		       c == ems_objtype::fastdownctx ||
		       c == ems_objtype::fastupctx;
	if (p == ems_objtype::message)
		return c == ems_objtype::attach || c == ems_objtype::stream ||
		       c == ems_objtype::table ||
		       c == ems_objtype::fastdownctx ||
		       c == ems_objtype::fastupctx ||
		       /* emsmdb special */
		       c == ems_objtype::logon;

	if (p != ems_objtype::folder)
		return false;
	return c == ems_objtype::stream || c == ems_objtype::table ||
	       c == ems_objtype::fastdownctx || c == ems_objtype::fastupctx ||
	       c == ems_objtype::icsdownctx || c == ems_objtype::icsupctx ||
	       /* emsmdb special */
	       c == ems_objtype::logon;
}

ec_error_t aoh_to_error(int x)
{
	switch (x) {
	case -EEXIST:
	case -ESRCH:
	case -EINVAL: return ecRpcInvalidHandle;
	case -ENOMEM: return ecServerOOM;
	default: return ecRpcFailed;
	}
}

int32_t LOGON_ITEM::add_object_handle(int32_t parent_handle,
    object_node &&in_object) try
{
	auto plogitem = this;
	auto eiuser = username.c_str();
	auto root = plogitem->m_root.get();
	const char *target = "";
	if (root != nullptr && root->type == ems_objtype::logon) {
		auto lo = static_cast<logon_object *>(root->pobject);
		if (lo != nullptr)
			target = lo->account;
	}
	if (emsmdb_max_obh_per_session > 0 &&
	    plogitem->phash.size() >= emsmdb_max_obh_per_session) {
		mlog(LV_NOTICE, "W-2357: \"%s\" accessing \"%s\": limit exchange_emsmdb.cfg:emsmdb_max_obh_per_session (%u) reached",
			eiuser, target, emsmdb_max_obh_per_session);
		return -EMFILE;
	}

	std::shared_ptr<object_node> parent;
	if (parent_handle < 0) {
		if (plogitem->m_root != nullptr) {
			mlog(LV_ERR, "E-2356: \"%s\" on \"%s\": duplicate root object", eiuser, target);
			return -EEXIST;
		}
	} else if (parent_handle >= 0 && parent_handle < INT32_MAX) {
		auto i = plogitem->phash.find(parent_handle);
		if (i == plogitem->phash.end()) {
			mlog(LV_NOTICE, "E-2355: \"%s\" on \"%s\": invalid child object assignment", eiuser, target);
			return -ESRCH;
		}
		parent = i->second;
	} else {
		mlog(LV_NOTICE, "E-2354: \"%s\" on \"%s\": use of invalid parent object", eiuser, target);
		return -EINVAL;
	}
	auto pobjnode = std::make_shared<object_node>(std::move(in_object));
	if (!emsmdb_interface_alloc_handle_number(&pobjnode->handle))
		return -ENOMEM;
	auto xp = plogitem->phash.emplace(pobjnode->handle, pobjnode);
	if (!xp.second)
		return -ENOMEM;
	if (parent == nullptr)
		plogitem->m_root = pobjnode;
	else if (g_emsmdb_full_parenting || object_dep(parent->type, pobjnode->type))
		pobjnode->parent = std::move(parent);
	if (pobjnode->type == ems_objtype::icsupctx) {
		auto pemsmdb_info = emsmdb_interface_get_emsmdb_info();
		pemsmdb_info->upctx_ref ++;
	}
	return pobjnode->handle;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return -ENOMEM;
}

int32_t LOGMAP::add_object_handle(uint8_t logon_id,
    int32_t parent_handle, object_node &&in_object)
{
	auto plogmap = this;
	auto plogitem = plogmap->p[logon_id].get();
	if (plogitem == nullptr)
		return -EINVAL;
	return plogitem->add_object_handle(parent_handle, std::move(in_object));
}

void *LOGON_ITEM::get_object(uint32_t obj_handle, ems_objtype *ptype)
{
	if (obj_handle >= INT32_MAX)
		return NULL;
	auto plogitem = this;
	if (g_rop_debug >= 1 && plogitem->m_root != nullptr) {
		auto lo = static_cast<logon_object *>(plogitem->m_root->pobject);
		if (lo != nullptr)
			g_last_rop_dir = lo->get_dir();
	}
	auto i = plogitem->phash.find(obj_handle);
	if (i == plogitem->phash.end())
		return NULL;
	*ptype = i->second->type;
	return i->second->pobject;
}

void *LOGMAP::get_object(uint8_t logon_id, uint32_t obj_handle,
    ems_objtype *ptype)
{
	auto plogitem = p[logon_id].get();
	if (plogitem == nullptr)
		return NULL;
	return plogitem->get_object(obj_handle, ptype);
}

void LOGON_ITEM::release_object_handle(uint32_t obj_handle)
{
	if (obj_handle >= INT32_MAX)
		return;
	auto plogitem = this;
	if (g_rop_debug > 0) {
		auto root = plogitem->m_root;
		if (root != nullptr) {
			auto obj = static_cast<logon_object *>(root->pobject);
			/* obj->dir may go away with .erase */
			static char lastdir[256];
			gx_strlcpy(lastdir, obj->dir, std::size(lastdir));
			g_last_rop_dir = lastdir;
		}
	}
	auto i = plogitem->phash.find(obj_handle);
	if (i == plogitem->phash.end())
		return;
	auto objnode = i->second;
	if (objnode->type == ems_objtype::icsupctx) {
		auto pemsmdb_info = emsmdb_interface_get_emsmdb_info();
		pemsmdb_info->upctx_ref --;
	}
	plogitem->phash.erase(objnode->handle);
}

void LOGMAP::release_object_handle(uint8_t logon_id, uint32_t obj_handle)
{
	auto plogitem = p[logon_id].get();
	if (plogitem == nullptr)
		return;
	return plogitem->release_object_handle(obj_handle);
}

logon_object *LOGON_ITEM::get_logon_object()
{
	auto plogitem = this;
	auto proot = plogitem->m_root;
	if (proot == nullptr)
		return nullptr;
	auto obj = static_cast<logon_object *>(proot->pobject);
	g_last_rop_dir = obj->get_dir();
	return obj;
}

logon_object *LOGMAP::get_logon_object(uint8_t logon_id)
{
	auto plogitem = p[logon_id].get();
	if (plogitem == nullptr)
		return nullptr;
	return plogitem->get_logon_object();
}

static uint32_t rpcext_cutoff = 32U << 10; /* OXCRPC v23 3.1.4.2.1.2.2 */

thread_local const char *g_last_rop_dir;

/**
 * ROPs which are part of an ICS upload or its state handling (the state stream
 * and checkpoint ROPs also appear in download configuration).
 */
static constexpr bool rop_is_icsup(uint8_t rop_id)
{
	switch (rop_id) {
	case ropSynchronizationImportMessageChange:
	case ropSynchronizationImportHierarchyChange:
	case ropSynchronizationImportDeletes:
	case ropSynchronizationUploadStateStreamBegin:
	case ropSynchronizationUploadStateStreamContinue:
	case ropSynchronizationUploadStateStreamEnd:
	case ropSynchronizationImportMessageMove:
	case ropSynchronizationOpenCollector:
	case ropSynchronizationImportReadStateChanges:
	case ropSynchronizationGetTransferState:
		return true;
	default:
		return false;
	}
}

/**
 * Pop a pending notification and serialize into the outgoing network packet.
 * @ext_push: Serializer for the RPC response
 * @ems_info: Current EMSMDB session
 *
 * Unreadable/unconvertible notifications will be deleted without serialization.
 *
 * Returns:
 * - ecRpcFailure: hard error that should percolate up the call chain
 * - ecNullObject: caller shall cease popping notifications
 * - ecSuccess: caller should pop more notifications
 */
static ec_error_t move_notification(EXT_PUSH &ext_push, emsmdb_info &ems_info)
{
	std::unique_ptr<notify_response> notif;
	{
		auto eh = emsmdb_interface_get_handle_data_SP();
		if (eh == nullptr)
			return ecRpcFailed;
		std::lock_guard lk_occupied(eh->notify_lock);
		if (eh->notify_list.empty())
			return ecNullObject;
		notif = pop_front_v(eh->notify_list);
	}

	auto orig_offset = ext_push.m_offset;
	ems_objtype type;
	auto object = ems_info.logmap.get_object(notif->logon_id, notif->handle, &type);
	if (object == nullptr)
		/* Object referenced by notification no longer exists */
		return ecSuccess;

	static constexpr size_t row_buf_size = 0x8000;
	auto row_buf = std::make_unique<uint8_t[]>(row_buf_size);
	BINARY row_bin{};
	if (type == ems_objtype::table && notif->nflags & fnevTableModified &&
	    (notif->table_event == TABLE_EVENT_ROW_ADDED ||
	    notif->table_event == TABLE_EVENT_ROW_MODIFIED)) {
		auto table = static_cast<table_object *>(object);
		auto cols  = table->get_columns();
		EXT_PUSH row_push;
		PROPERTY_ROW row_data{};
		TPROPVAL_ARRAY propvals{};
		bool row_ok = false;

		if (row_push.init(row_buf.get(), row_buf_size, EXT_FLAG_UTF16)) {
			auto err = notif->nflags & NF_BY_MESSAGE ?
			           table->read_row(notif->row_message_id,
			           	notif->row_instance, &propvals) :
			           table->read_row(notif->row_folder_id,
			           	0, &propvals);
			/*
			 * read_row yields ecSuccess with zero propvals when
			 * the row (or the whole table) is already gone
			 * server-side, or when not one requested column is
			 * present on the row; neither makes for a usable row
			 * notification.
			 */
			if (err == ecSuccess && propvals.count > 0 &&
			    cols != nullptr &&
			    cu_propvals_to_row(&propvals, *cols, &row_data) &&
			    row_push.p_proprow(*cols, row_data) == pack_result::ok) {
				row_bin.cb = row_push.m_offset;
				row_bin.pb = row_push.m_udata;
				notif->row_data = &row_bin;
				row_ok = true;
			}
		}
		if (!row_ok)
			/*
			 * Row data unreadable; degrade to TABLE_CHANGED so the
			 * client reloads instead of silently losing the
			 * notification.
			 */
			notif->ctrow_event_to_change();
	}
	if (rop_ext_push(ext_push, *notif) == pack_result::success)
		return ecSuccess;

	/*
	 * Response buffer is full. Truncate the outgoing packet to its
	 * original size, and put the notification back into the queue.
	 */
	ext_push.m_offset = orig_offset;
	{
		auto eh = emsmdb_interface_get_handle_data_SP();
		if (eh == nullptr)
			return ecSuccess;
		std::lock_guard lk_occupied(eh->notify_lock);
		eh->notify_list.emplace_back(std::move(notif));
	}

	/*
	 * Append a ropPending block to indicate there are more notifications
	 * waiting for retrieval.
	 */
	PENDING_RESPONSE pending;
	emsmdb_interface_get_cxr(&pending.session_index);
	auto status = rop_ext_push(ext_push, pending);
	if (status != pack_result::ok)
		ext_push.m_offset = orig_offset;

	return ecNullObject;
}
	
static ec_error_t rop_processor_execute_and_push(uint8_t *pbuff,
    uint32_t *pbuff_len, ROP_BUFFER *prop_buff, BOOL b_notify,
    std::vector<std::unique_ptr<rop_response>> &response_list) try
{
	BOOL b_icsup;
	EXT_PUSH ext_push;
	static constexpr size_t ext_buff_size = 0x8000;
	auto ext_buff = std::make_unique<uint8_t[]>(ext_buff_size);
	
	/* ms-oxcrpc 3.1.4.2.1.2 */
	if (*pbuff_len > rpcext_cutoff)
		*pbuff_len = rpcext_cutoff;
	auto endroom_needed = 5 * sizeof(uint16_t) + prop_buff->hnum * sizeof(uint32_t);
	auto tmp_len = *pbuff_len;
	if (tmp_len >= endroom_needed)
		tmp_len -= endroom_needed;
	else
		tmp_len = 0;
	if (tmp_len > ext_buff_size)
		tmp_len = ext_buff_size;
	if (!ext_push.init(ext_buff.get(), tmp_len, EXT_FLAG_UTF16))
		return ecServerOOM;
	const auto rop_num = prop_buff->rop_list.size();
	size_t rop_idx = 0;
	emsmdb_interface_set_rop_num(rop_num);
	b_icsup = FALSE;
	auto pemsmdb_info = emsmdb_interface_get_emsmdb_info();
	auto initial_upctx_ref = pemsmdb_info->upctx_ref.load();
	for (auto req_iter = prop_buff->rop_list.cbegin();
	     req_iter != prop_buff->rop_list.cend(); ++req_iter) {
		emsmdb_interface_set_rop_left(tmp_len - ext_push.m_offset);
		const rop_request *req = req_iter->get();
		/*
		 * One RPC may contain multiple ROPs and if one ROP fails,
		 * subsequent ROPs may still be invoked, albeit with
		 * INVALID_HANDLEs, thus also failing, though with
		 * ecNullObject. This is normal even if it generated worrying
		 * output with rop_debug=1.
		 *
		 * Think of it as close(open("nonexisting",O_RDONLY));
		 */
		std::unique_ptr<rop_response> rsp;
		g_last_rop_dir = nullptr;
		auto dispatch_start = tp_now();
		auto result = rop_dispatch(*req, rsp, prop_buff->phandles, prop_buff->hnum);
		bool dbg = g_rop_debug >= 2;
		if (g_rop_debug >= 1 && result != ecSuccess)
			dbg = true;
		if (g_rop_debug >= 1 && rsp != nullptr && rsp->result != ecSuccess)
			dbg = true;
		if (dbg) {
			char e1[32], e2[32];
			auto rpd = g_last_rop_dir != nullptr ? g_last_rop_dir : ".";
			if (rsp != nullptr)
				mlog(LV_DEBUG, "[%zu/%zu] %s %s %luµs EC=%s RS=%s",
					++rop_idx, rop_num, rpd,
					rop_idtoname(req->rop_id), msec(tp_now() - dispatch_start),
					mapi_errname_r(result, e1, std::size(e1)),
					mapi_errname_r(rsp->result, e2, std::size(e2)));
			else
				mlog(LV_DEBUG, "[%zu/%zu] %s %s %luµs EC=%s RS=none",
					++rop_idx, rop_num, rpd,
					rop_idtoname(req->rop_id), msec(tp_now() - dispatch_start),
					mapi_errname_r(result, e1, std::size(e1)));
		}
		switch (static_cast<uint32_t>(result)) {
		case ecSuccess:
			/* disable compression when RopReadStream
				RopFastTransferSourceGetBuffer success.
				in many cases, lzxpress will make buffer inflate! */
			if (req->rop_id == ropReadStream ||
			    req->rop_id == ropFastTransferSourceGetBuffer)
				prop_buff->rhe_flags &= ~RHE_FLAG_COMPRESSED;
			break;
		case ecBufferTooSmall: {
			BUFFERTOOSMALL_RESPONSE bts{};
			bts.rop_id = ropBufferTooSmall;
			bts.size_needed = rpcext_cutoff;
			bts.buffer = req->rq_bookmark;
			if (rop_ext_push(ext_push, req->logon_id, bts) != pack_result::success)
				return ecBufferTooSmall;
			goto MAKE_RPC_EXT;
		}
		default:
			return result;
		}
		if (rop_is_icsup(req->rop_id) ||
		    pemsmdb_info->upctx_ref != initial_upctx_ref)
			b_icsup = TRUE;
		/* some ROPs do not have response, for example ropRelease */
		if (rsp == nullptr)
			continue;
		uint32_t last_offset = ext_push.m_offset;
		auto status = rop_ext_push(ext_push, req->logon_id, *rsp);
		switch (status) {
		case pack_result::ok:
			try {
				response_list.emplace_back(std::move(rsp));
			} catch (const std::bad_alloc &) {
				return ecServerOOM;
			}
			break;
		case pack_result::bufsize: {
			/* MS-OXCPRPT 3.2.5.2, fail the whole RPC */
			if (req->rop_id == ropGetPropertiesAll &&
			    req_iter == prop_buff->rop_list.begin())
				return ecServerOOM;
			BUFFERTOOSMALL_RESPONSE bts{};
			bts.rop_id = ropBufferTooSmall;
			bts.size_needed = 0x8000;
			bts.buffer = req->rq_bookmark;
			ext_push.m_offset = last_offset;
			if (rop_ext_push(ext_push, req->logon_id, bts) != pack_result::success)
				return ecBufferTooSmall;
			goto MAKE_RPC_EXT;
		}
		case pack_result::alloc:
			return ecServerOOM;
		default:
			return ecRpcFailed;
		}
	}
	
	if (b_notify && !b_icsup) {
		ec_error_t err;
		while ((err = move_notification(ext_push, *pemsmdb_info)) == ecSuccess)
			/* keep looping */;
		if (err == ecRpcFailed)
			return err;
	}

 MAKE_RPC_EXT:
	if (rop_ext_make_rpc_ext(ext_buff.get(), ext_push.m_offset, prop_buff,
	    pbuff, pbuff_len) != pack_result::ok)
		return ecError;
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return ecServerOOM;
}

ec_error_t rop_processor_proc(uint32_t flags, const uint8_t *pin,
	uint32_t cb_in, uint8_t *pout, uint32_t *pcb_out)
{
	auto rlog_start = tp_now();
	uint32_t tmp_cb;
	uint32_t offset;
	EXT_PULL ext_pull;
	ROP_BUFFER rop_buff;
	uint32_t last_offset;
	/*
	 * (response_list.)GETPROPERTIESSPECIFIC_RESPONSE::pproptags can link
	 * to (rop_buff.)GETPROPERTIESSPECIFIC_REQUEST::pproptags, so watch
	 * lifetime and destruction order.
	 */
	std::vector<std::unique_ptr<rop_response>> response_list;
	
	ext_pull.init(pin, cb_in, common_util_alloc, EXT_FLAG_UTF16);
	switch (rop_ext_pull(ext_pull, rop_buff)) {
	case pack_result::ok:
		break;
	case pack_result::alloc:
		return ecServerOOM;
	default:
		return ecRpcFormat;
	}
	rop_buff.rhe_flags = 0;
	if (!(flags & RPCEXT2_FLAG_NOXORMAGIC))
		rop_buff.rhe_flags |= RHE_FLAG_XORMAGIC;
	if (!(flags & RPCEXT2_FLAG_NOCOMPRESSION))
		rop_buff.rhe_flags |= RHE_FLAG_COMPRESSED;
	tmp_cb = *pcb_out;
	auto result = rop_processor_execute_and_push(pout, &tmp_cb, &rop_buff,
	              TRUE, response_list);
	if (g_rop_debug >= 2 || (g_rop_debug >= 1 && result != ecSuccess))
		mlog(LV_DEBUG, "rop_proc_ex+push() %luµs EC=%xh",
			msec(tp_now() - rlog_start),
			static_cast<unsigned int>(result));
	if (result != ecSuccess)
		return result;
	offset = tmp_cb;
	last_offset = 0;
	auto count = response_list.size();
	if (!(flags & RPCEXT2_FLAG_CHAIN)) {
		rop_ext_set_rhe_flag_last(pout, last_offset);
		*pcb_out = offset;
		return ecSuccess;
	}

	/*
	 * Repeat execution of the last ROP (if it is a chainable ROP) to
	 * produce more responses pursuant to MS-OXCRPC v24 §3.1.4.2.1.2.2.
	 */
	if (rop_buff.rop_list.empty() || response_list.empty()) {
		rop_ext_set_rhe_flag_last(pout, last_offset);
		*pcb_out = offset;
		return ecSuccess;
	}
	auto prequest_mutable = static_cast<rop_request *>(rop_buff.rop_list.back().get());
	auto prequest = static_cast<const rop_request *>(prequest_mutable);
	auto presponse = static_cast<const rop_response *>(response_list.back().get());
	auto tail_response_ropid = presponse->rop_id;

	if (prequest->rop_id != presponse->rop_id) {
		rop_ext_set_rhe_flag_last(pout, last_offset);
		*pcb_out = offset;
		return ecSuccess;
	}
	rop_buff.rop_list[0] = std::move(rop_buff.rop_list.back());
	rop_buff.rop_list.erase(rop_buff.rop_list.begin() + 1, rop_buff.rop_list.end());
	auto holder_rsp = std::move(response_list.back()); // presponse stays valid
	response_list.clear();
	
	if (tail_response_ropid == ropQueryRows) {
		auto req = static_cast<QUERYROWS_REQUEST *>(prequest_mutable);
		auto rsp = static_cast<const QUERYROWS_RESPONSE *>(presponse);
		if (req->flags == QUERY_ROWS_FLAGS_ENABLEPACKEDBUFFERS) {
			rop_ext_set_rhe_flag_last(pout, last_offset);
			*pcb_out = offset;
			return ecSuccess;
		}
		while (presponse->result == ecSuccess &&
		       *pcb_out - offset >= 0x8000 && count < g_max_rop_payloads) {
			if (req->forward_read != 0) {
				if (rsp->seek_pos == BOOKMARK_END)
					break;
			} else {
				if (rsp->seek_pos == BOOKMARK_BEGINNING)
					break;
			}
			req->row_count -= rsp->count;
			if (req->row_count == 0)
				break;
			tmp_cb = *pcb_out - offset;
			result = rop_processor_execute_and_push(pout + offset,
			         &tmp_cb, &rop_buff, false, response_list);
			if (g_rop_debug >= 2 || (g_rop_debug >= 1 && result != ecSuccess))
				mlog(LV_DEBUG, "rop_proc_ex+chain() %luµs EC=%xh",
					msec(tp_now() - rlog_start),
					static_cast<unsigned int>(result));
			if (result != ecSuccess)
				break;
			if (response_list.empty())
				break;
			holder_rsp = std::move(response_list.front());
			response_list.erase(response_list.begin());
			presponse = holder_rsp.get();
			if (presponse->rop_id != ropQueryRows ||
			    presponse->result != ecSuccess)
				break;
			last_offset = offset;
			offset += tmp_cb;
			count ++;
		}
	} else if (tail_response_ropid == ropReadStream &&
	    !(flags & GROMOX_READSTREAM_NOCHAIN)) {
		while (presponse->result == ecSuccess &&
		       *pcb_out - offset >= 0x2000 && count < g_max_rop_payloads) {
			if (static_cast<const READSTREAM_RESPONSE *>(presponse)->data.cb == 0)
				break;
			tmp_cb = *pcb_out - offset;
			result = rop_processor_execute_and_push(pout + offset,
			         &tmp_cb, &rop_buff, false, response_list);
			if (g_rop_debug >= 2 || (g_rop_debug >= 1 && result != ecSuccess))
				mlog(LV_DEBUG, "rop_proc_ex+chain() %luµs EC=%xh",
					msec(tp_now() - rlog_start),
					static_cast<unsigned int>(result));
			if (result != ecSuccess)
				break;
			if (response_list.empty())
				break;
			holder_rsp = std::move(response_list.front());
			response_list.erase(response_list.begin());
			presponse = holder_rsp.get();
			if (presponse->rop_id != ropReadStream ||
			    presponse->result != ecSuccess)
				break;
			last_offset = offset;
			offset += tmp_cb;
			count ++;
		}
	} else if (tail_response_ropid == ropFastTransferSourceGetBuffer) {
		while (presponse->result == ecSuccess &&
		       *pcb_out - offset >= 0x2000 && count < g_max_rop_payloads) {
			auto sgb = static_cast<const FASTTRANSFERSOURCEGETBUFFER_RESPONSE *>(presponse);
			if (sgb->transfer_status == TRANSFER_STATUS_DONE ||
			    sgb->transfer_status == TRANSFER_STATUS_ERROR)
				break;
			tmp_cb = *pcb_out - offset;
			result = rop_processor_execute_and_push(pout + offset,
			         &tmp_cb, &rop_buff, false, response_list);
			if (g_rop_debug >= 2 || (g_rop_debug >= 1 && result != ecSuccess))
				mlog(LV_DEBUG, "rop_proc_ex+chain() %luµs EC=%xh",
					msec(tp_now() - rlog_start),
					static_cast<unsigned int>(result));
			if (result != ecSuccess)
				break;
			if (response_list.empty())
				break;
			holder_rsp = std::move(response_list.front());
			response_list.erase(response_list.begin());
			presponse = holder_rsp.get();
			if (presponse->rop_id != ropFastTransferSourceGetBuffer ||
			    presponse->result != ecSuccess)
				break;
			last_offset = offset;
			offset += tmp_cb;
			count ++;
		}
	}
	
	rop_ext_set_rhe_flag_last(pout, last_offset);
	*pcb_out = offset;
	return ecSuccess;
}

LOGON_ITEM::~LOGON_ITEM()
{
	if (g_logon_debug) {
		mlog(LV_DEBUG, "E-DBG: ~LOGON_ITEM(%p)", this);
		for (const auto &e : phash)
			mlog(LV_DEBUG, "E-DBG: LOGON_ITEM::phash entry %u -> %p ty%u",
				e.first, e.second.get(), static_cast<unsigned int>(e.second->type));
	}
	/*
	 * Objects need not hold their parent, but all of them use the logon
	 * object. Destroy them while m_root still keeps the logon alive.
	 */
	phash.clear();
}
