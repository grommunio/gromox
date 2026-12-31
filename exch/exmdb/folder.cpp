// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2020–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>
#include <fmt/format.h>
#include <libHX/string.h>
#include <gromox/algorithm.hpp>
#include <gromox/database.h>
#include <gromox/exmdb_common_util.hpp>
#include <gromox/exmdb_server.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>
#include "db_engine.hpp"
#define MAXIMUM_RECIEVE_FOLDERS				2000

using namespace gromox;
using LLD = long long;
using LLU = unsigned long long;

unsigned int exmdb_pf_read_per_user, exmdb_pf_read_states;

/* private only */
BOOL exmdb_server::get_folder_by_class(const char *dir, const char *str_class,
    uint64_t *pid, std::string *str_explicit) try
{
	char tmp_class[256];
	char sql_string[1024];
	
	if (!exmdb_server::is_private())
		return FALSE;
	auto class_len = std::min(strlen(str_class), static_cast<size_t>(255));
	memcpy(tmp_class, str_class, class_len);
	tmp_class[class_len] = '\0';
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	auto pstmt = pdb->prep("SELECT folder_id"
	             " FROM receive_table WHERE class=?");
	if (pstmt == nullptr)
		return FALSE;
	auto pdot = tmp_class + class_len;
	do {
		*pdot = '\0';
		sqlite3_bind_text(pstmt, 1, tmp_class, -1, SQLITE_STATIC);
		if (pstmt.step() == SQLITE_ROW) {
			*pid = eid_t(1, pstmt.col_uint64(0));
			*str_explicit = tmp_class;
			return TRUE;
		}
		sqlite3_reset(pstmt);
	} while ((pdot = strrchr(tmp_class, '.')) != NULL);
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "SELECT folder_id "
				"FROM receive_table WHERE class=''");
	pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	*pid = pstmt.step() == SQLITE_ROW ? eid_t(1, pstmt.col_uint64(0)) :
	       eid_t(1, PRIVATE_FID_INBOX);
	str_explicit->clear();
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

/* private only */
BOOL exmdb_server::set_folder_by_class(const char *dir,
    eid_t folder_id, const char *str_class, BOOL *pb_result)
{
	char sql_string[1024];
	
	if (!exmdb_server::is_private())
		return FALSE;
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	if (0 == folder_id) {
		auto pstmt = pdb->prep("DELETE FROM"
		             " receive_table WHERE class=?");
		if (pstmt == nullptr)
			return FALSE;
		sqlite3_bind_text(pstmt, 1, str_class, -1, SQLITE_STATIC);
		if (pstmt.step() != SQLITE_DONE || sql_transact.commit() != SQLITE_OK)
			return FALSE;
		*pb_result = TRUE;
		return TRUE;
	}
	snprintf(sql_string, std::size(sql_string), "SELECT folder_id FROM folders WHERE"
	          " folder_id=%llu", LLU{folder_id.gcv()});
	auto pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	if (pstmt.step() != SQLITE_ROW) {
		*pb_result = FALSE;
		return TRUE;
	}
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "SELECT "
			"count(*) FROM receive_table");
	pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW ||
	    sqlite3_column_int64(pstmt, 0) > MAXIMUM_RECIEVE_FOLDERS)
		return FALSE;
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "REPLACE INTO receive_table"
	         " VALUES (?, ?, %llu)", LLU{rop_util_current_nttime()});
	pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	sqlite3_bind_text(pstmt, 1, str_class, -1, SQLITE_STATIC);
	sqlite3_bind_int64(pstmt, 2, folder_id.gcv());
	if (pstmt.step() != SQLITE_DONE || sql_transact.commit() != SQLITE_OK)
		return FALSE;
	*pb_result = TRUE;
	return TRUE;
}

/* private only */
BOOL exmdb_server::get_folder_class_table(
	const char *dir, TARRAY_SET *ptable)
{
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	snprintf(sql_string, std::size(sql_string), "SELECT "
			"count(*) FROM receive_table");
	auto pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return FALSE;
	auto total_count = std::min(static_cast<uint64_t>(UINT32_MAX), pstmt.col_uint64(0));
	pstmt.finalize();
	if (0 == total_count) {
		ptable->count = 0;
		ptable->pparray = NULL;
		return TRUE;
	}
	ptable->pparray = cu_alloc<TPROPVAL_ARRAY *>(total_count);
	if (ptable->pparray == nullptr)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "SELECT class, folder_id,"
					" modified_time FROM receive_table");
	pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	ptable->count = 0;
	while (pstmt.step() == SQLITE_ROW) {
		auto ppropvals = cu_alloc<TPROPVAL_ARRAY>();
		if (ppropvals == nullptr)
			return FALSE;
		ppropvals->count = 3;
		ppropvals->ppropval = cu_alloc<TAGGED_PROPVAL>(3);
		if (ppropvals->ppropval == nullptr)
			return FALSE;
		ppropvals->ppropval[0].proptag = PidTagFolderId;
		auto v = cu_alloc<uint64_t>();
		ppropvals->ppropval[0].pvalue = v;
		if (ppropvals->ppropval[0].pvalue == nullptr)
			return FALSE;
		*v = eid_t(1, pstmt.col_uint64(1));
		ppropvals->ppropval[1].proptag = PR_MESSAGE_CLASS_A;
		ppropvals->ppropval[1].pvalue =
			common_util_dup(znul(reinterpret_cast<const char *>(sqlite3_column_text(pstmt, 0))));
		if (ppropvals->ppropval[1].pvalue == nullptr)
			return FALSE;
		ppropvals->ppropval[2].proptag = PR_LAST_MODIFICATION_TIME;
		v = cu_alloc<uint64_t>();
		ppropvals->ppropval[2].pvalue = v;
		if (ppropvals->ppropval[2].pvalue == nullptr)
			return FALSE;
		*v = sqlite3_column_int64(pstmt, 2);
		ptable->pparray[ptable->count++] = ppropvals;
	}
	return TRUE;
}

BOOL exmdb_server::is_folder_present(const char *dir,
    eid_t folder_id, BOOL *pb_exist)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	return cu_is_folder_present(pdb->psqlite, folder_id.gcv(), pb_exist);
}

BOOL exmdb_server::is_folder_deleted(const char *dir,
    eid_t folder_id, BOOL *pb_del)
{
	char sql_string[256];
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	snprintf(sql_string, std::size(sql_string), "SELECT is_deleted "
				"FROM folders WHERE folder_id=%llu",
				LLU{folder_id.gcv()});
	auto pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	*pb_del = pstmt.step() != SQLITE_ROW || sqlite3_column_int64(pstmt, 0) != 0 ? TRUE : false;
	return TRUE;
}

BOOL exmdb_server::get_folder_by_name(const char *dir, eid_t parent_id,
    const char *str_name, uint64_t *pfolder_id)
{
	uint64_t fid_val = 0;
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	parent_id = cu_resolve_folder(pdb->psqlite, parent_id);
	if (!common_util_get_folder_by_name(pdb->psqlite,
	    parent_id.gcv(), str_name, &fid_val))
		return FALSE;
	*pfolder_id = fid_val == 0 ? eid_t(0) :
	              (fid_val & NFID_UPPER_PART) == 0 ?
	              eid_t(1, fid_val) :
	              eid_t(fid_val >> 48, fid_val & NFID_LOWER_PART);
	return TRUE;
}

/**
 * Implementations are free in their EID assignment. The following describes
 * the choices made, not requirements.
 *
 * Creating a folder through EXRPC can reserve an ALLOCATE_EID_RANGE-sized block
 * of EIDs to facilitate the idset locality of message IDs. If the caller of
 * this EXRPC has not preselected an EID for the folder, an EID will be taken
 * from that reservation block.
 *
 * PRIVATE_FID_DRAFTS  fid 0xe       msgs  0x40002.. 0x50000
 * "1st Other Folder"  fid 0x1d0001  msgs 0x1d0002..0x1d2711
 * "2nd Other Folder"  fid 0x1d2711  msgs 0x1d2712..0x1d4e21
 *
 * The folder's own EID plays no role in locality considerations.
 */
BOOL exmdb_server::create_folder(const char *dir, cpid_t cpid,
    const TPROPVAL_ARRAY *inputset, uint64_t *pfolder_id, ec_error_t *errcode)
{
	TPROPVAL_ARRAY wset = *inputset, *pproperties = &wset;
	BOOL b_result;
	uint32_t type = 0, parent_type = 0;
	eid_t tmp_fid{};
	uint64_t folder_id = 0;
	char sql_string[128];
	PROBLEM_ARRAY tmp_problems;

	/* Validation of input params */
	auto folder_id_p = pproperties->get<const eid_t>(PidTagFolderId);
	if (folder_id_p != nullptr) {
		tmp_fid = *folder_id_p;
		common_util_remove_propvals(pproperties, PidTagFolderId);
	}
	*pfolder_id = 0;
	auto parent_fid_p = pproperties->get<const eid_t>(PidTagParentFolderId);
	*errcode = ecInvalidParam;
	if (parent_fid_p == nullptr || parent_fid_p->replid() != 1) {
		mlog(LV_ERR, "E-1581: create_folder_b_p request with no parent or wrong EID");
		return TRUE;
	}
	auto parent_id = parent_fid_p->gcv();
	common_util_remove_propvals(pproperties, PidTagParentFolderId);
	auto pname = pproperties->get<const char>(PR_DISPLAY_NAME);
	if (pname == nullptr) {
		mlog(LV_ERR, "E-1582: create_folder_b_p request with no name");
		return TRUE;
	}
	auto cn_p = pproperties->get<const eid_t>(PidTagChangeNumber);
	if (cn_p == nullptr) {
		mlog(LV_ERR, "E-1583: create_folder_b_p request without CN");
		return TRUE;
	}
	common_util_remove_propvals(pproperties, PidTagChangeNumber);
	auto change_num = cn_p->gcv();
	if (!pproperties->has(PR_PREDECESSOR_CHANGE_LIST)) {
		/* This could be relaxed, just auto-create PCL from CN */
		mlog(LV_ERR, "E-1584: create_folder_b_p request without PCL");
		return TRUE;
	}
	auto folder_type_p = pproperties->get<const uint32_t>(PR_FOLDER_TYPE);
	if (folder_type_p == nullptr) {
		type = FOLDER_GENERIC;
	} else {
		type = *folder_type_p;
		switch (type) {
		case FOLDER_GENERIC:
			break;
		case FOLDER_SEARCH:
			if (exmdb_server::is_private())
				break;
			mlog(LV_ERR, "E-1585: create_folder_b_p: search folders not allowed in public stores");
			return TRUE;
		default:
			mlog(LV_ERR, "E-5322: create_folder_b_p: unknown folder type %u", type);
			return TRUE;
		}
		common_util_remove_propvals(pproperties, PR_FOLDER_TYPE);
	}

	auto pdb = db_engine_get_db(dir);
	if (!pdb) {
		*errcode = ecError;
		return FALSE;
	}
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	parent_id = cu_resolve_folder(pdb->psqlite, eid_t(1, parent_id)).gcv();
	if (!common_util_get_folder_type(pdb->psqlite, parent_id, &parent_type)) {
		*errcode = ecNotFound;
		return FALSE;
	}
	if (parent_type == FOLDER_SEARCH) {
		/* Search folders should not have subordinates */
		*errcode = ecAccessDenied;
		return TRUE;
	}

	if (0 != tmp_fid) {
		/* FID collision check */
		auto tmp_val = tmp_fid.gcv();
		snprintf(sql_string, std::size(sql_string), "SELECT folder_id FROM"
		          " folders WHERE folder_id=%llu", LLU{tmp_val});
		auto pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr) {
			*errcode = ecError;
			return FALSE;
		}
		if (pstmt.step() == SQLITE_ROW) {
			*errcode = ecDuplicateName;
			return TRUE;
		}
		if (!cu_eid_is_allocated(pdb->psqlite, tmp_val, &b_result)) {
			*errcode = ecError;
			return FALSE;
		}
		if (!b_result) {
			*errcode = ecInvalidParam;
			return TRUE;
		}
	}

	/* Name collision check */
	auto qstr = "SELECT 1 FROM folders AS f INNER JOIN folder_properties AS fp "
	            "ON f.folder_id=fp.folder_id AND fp.proptag=? "
	            "WHERE f.parent_id=? AND f.is_deleted=0 AND fp.propval=? COLLATE NOCASE";
	auto pstmt = pdb->prep(qstr);
	*errcode = ecError;
	if (pstmt == nullptr)
		return FALSE;
	pstmt.bind_int64(1, PR_DISPLAY_NAME);
	pstmt.bind_int64(2, parent_id);
	pstmt.bind_text(3, pname);
	if (pstmt.step() == SQLITE_ROW) {
		*errcode = ecDuplicateName;
		return TRUE;
	}
	pstmt.finalize();

	uint64_t max_eid = 0;
	if (type == FOLDER_GENERIC) {
		snprintf(sql_string, std::size(sql_string), "SELECT "
			"max(range_end) FROM allocated_eids");
		pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
			return FALSE;
		max_eid = sqlite3_column_int64(pstmt, 0);
		pstmt.finalize();
		max_eid ++;
	}
	if (type == FOLDER_GENERIC) {
		snprintf(sql_string, std::size(sql_string), "INSERT INTO allocated_eids"
			" VALUES (%llu, %llu, %lld, 1)", LLU{max_eid}, LLU{max_eid +
			ALLOCATED_EID_RANGE - 1}, LLD{time(nullptr)});
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
		uint64_t cur_eid = 0;
		if (0 == tmp_fid) {
			folder_id = max_eid;
			cur_eid = max_eid + 1;
		} else {
			folder_id = tmp_fid.gcv();
			cur_eid = max_eid;
		}
		max_eid += ALLOCATED_EID_RANGE;
		pstmt = pdb->prep("INSERT INTO folders "
		        "(folder_id, parent_id, change_number, "
		        "cur_eid, max_eid) VALUES (?, ?, ?, ?, ?)");
		if (pstmt == nullptr)
			return FALSE;
		sqlite3_bind_int64(pstmt, 1, folder_id);
		sqlite3_bind_int64(pstmt, 2, parent_id);
		sqlite3_bind_int64(pstmt, 3, change_num);
		sqlite3_bind_int64(pstmt, 4, cur_eid);
		sqlite3_bind_int64(pstmt, 5, max_eid);
		if (pstmt.step() != SQLITE_DONE)
			return FALSE;
		pstmt.finalize();
		if (!cu_set_properties(MAPI_FOLDER,
		    folder_id, cpid, pdb->psqlite, pproperties, &tmp_problems))
			return FALSE;
		uint32_t next = 1, del_cnt = 0;
		cu_set_property(MAPI_FOLDER, folder_id, CP_ACP, pdb->psqlite,
			PR_INTERNET_ARTICLE_NUMBER_NEXT, &next, &b_result);
		cu_set_property(MAPI_FOLDER, folder_id, CP_ACP, pdb->psqlite,
			PR_DELETED_COUNT_TOTAL, &del_cnt, &b_result);
	} else {
		if (0 == tmp_fid) {
			if (!common_util_allocate_eid(pdb->psqlite, &max_eid))
				return FALSE;
			folder_id = max_eid;
		} else {
			folder_id = tmp_fid.gcv();
		}
		pstmt = pdb->prep("INSERT INTO folders (folder_id,"
		        " parent_id, change_number, is_search, cur_eid, "
		        "max_eid) VALUES (?, ?, ?, 1, 0, 0)");
		if (pstmt == nullptr)
			return FALSE;
		sqlite3_bind_int64(pstmt, 1, folder_id);
		sqlite3_bind_int64(pstmt, 2, parent_id);
		sqlite3_bind_int64(pstmt, 3, change_num);
		if (pstmt.step() != SQLITE_DONE)
			return FALSE;
		pstmt.finalize();
		if (!cu_set_properties(MAPI_FOLDER, folder_id, cpid,
		    pdb->psqlite, pproperties, &tmp_problems))
			return FALSE;
	}
	uint32_t art = 0, hcn = 0;
	if (!common_util_allocate_folder_art(pdb->psqlite, &art))
		return FALSE;
	cu_set_property(MAPI_FOLDER, folder_id, CP_ACP, pdb->psqlite,
		PR_INTERNET_ARTICLE_NUMBER, &art, &b_result);
	auto nt_time = rop_util_current_nttime();
	cu_set_property(MAPI_FOLDER, parent_id, CP_ACP, pdb->psqlite,
		PR_LOCAL_COMMIT_TIME_MAX, &nt_time, &b_result);
	cu_set_property(MAPI_FOLDER, folder_id, CP_ACP, pdb->psqlite,
		PR_LOCAL_COMMIT_TIME_MAX, &nt_time, &b_result);
	cu_set_property(MAPI_FOLDER, folder_id, CP_ACP, pdb->psqlite,
		PR_HIERARCHY_CHANGE_NUM, &hcn, &b_result);
	snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET"
		" propval=propval+1 WHERE folder_id=%llu AND "
		"proptag=%u", LLU{parent_id}, PR_HIERARCHY_CHANGE_NUM);
	pdb->exec(sql_string);
	cu_set_property(MAPI_FOLDER, parent_id, CP_ACP, pdb->psqlite,
		PR_HIER_REV, &nt_time, &b_result);
	cu_set_property(MAPI_FOLDER, folder_id, CP_ACP, pdb->psqlite,
		PR_HIER_REV, &nt_time, &b_result);

	auto ret = gx_sql_exec(pdb->psqlite, fmt::format("INSERT INTO permissions (folder_id, username, permission) "
	           "SELECT {}, username, permission FROM permissions AS i WHERE i.folder_id={}",
	           folder_id, parent_id));
	if (ret != SQLITE_OK)
		;

	db_conn::NOTIFQ notifq;
	auto dbase = pdb->lock_base_rd();
	pdb->notify_folder_creation(parent_id, folder_id, *dbase, notifq);
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	dg_notify(std::move(notifq));
	*pfolder_id = eid_t(1, folder_id);
	*errcode = ecSuccess;
	return TRUE;
}

BOOL exmdb_server::create_folder_v1(const char *dir, cpid_t cpid,
    const TPROPVAL_ARRAY *props, uint64_t *newfid)
{
	ec_error_t err = ecSuccess;
	auto ret = create_folder(dir, cpid, props, newfid, &err);
	return ret;
}

BOOL exmdb_server::get_folder_all_proptags(const char *dir, eid_t folder_id,
    PROPTAG_ARRAY *pproptags) try
{
	std::vector<proptag_t> tags;
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	if (!cu_get_proptags(MAPI_FOLDER,
	    folder_id.gcv(), pdb->psqlite, tags))
		return FALSE;
	if (sql_transact.commit() != SQLITE_OK)
		/* ignore failure to close readonly transactions */;
	pdb.reset();
	if (!ct_contains(tags, PR_SOURCE_KEY))
		tags.emplace_back(PR_SOURCE_KEY);
	pproptags->pproptag = cu_alloc<proptag_t>(tags.size());
	if (pproptags->pproptag == nullptr)
		return FALSE;
	pproptags->count = tags.size();
	memcpy(pproptags->pproptag, tags.data(), sizeof(tags[0]) * pproptags->count);
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

BOOL exmdb_server::get_folder_properties(const char *dir, cpid_t cpid,
    eid_t folder_id, proptag_cspan pproptags, TPROPVAL_ARRAY *ppropvals)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	return cu_get_properties(MAPI_FOLDER, folder_id.gcv(),
	       cpid, *pdb, pproptags, ppropvals);
}

/* no PROPERTY_PROBLEM for PidTagChangeNumber and PR_CHANGE_KEY */
BOOL exmdb_server::set_folder_properties(const char *dir, cpid_t cpid,
    eid_t folder_id, const TPROPVAL_ARRAY *pproperties,
    PROBLEM_ARRAY *pproblems)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	if (exmdb_server::is_private() && fid_val == PRIVATE_FID_ROOT) {
		for (unsigned int i = 0; i < pproperties->count; ++i) {
			if (pproperties->ppropval[i].proptag != PR_ADDITIONAL_REN_ENTRYIDS &&
			    pproperties->ppropval[i].proptag != PR_ADDITIONAL_REN_ENTRYIDS_EX &&
			    pproperties->ppropval[i].proptag != PR_REM_ONLINE_ENTRYID)
				continue;
			TPROPVAL_ARRAY values = {1, &pproperties->ppropval[i]};
			PROBLEM_ARRAY problem;
			if (!cu_set_properties(MAPI_FOLDER, PRIVATE_FID_INBOX,
			    CP_ACP, pdb->psqlite, &values, &problem))
				return FALSE;
		}
	}
	if (!cu_set_properties(MAPI_FOLDER,
	    fid_val, cpid, pdb->psqlite, pproperties, pproblems))
		return FALSE;

	db_conn::NOTIFQ notifq;
	auto dbase = pdb->lock_base_rd();
	pdb->notify_folder_modification(common_util_get_folder_parent_fid(
		pdb->psqlite, fid_val), fid_val, *dbase, notifq);
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	dg_notify(std::move(notifq));
	return TRUE;
}

BOOL exmdb_server::remove_folder_properties(const char *dir,
    eid_t folder_id, proptag_cspan pproptags)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	if (!cu_remove_properties(MAPI_FOLDER,
	    fid_val, pdb->psqlite, pproptags))
		return FALSE;

	db_conn::NOTIFQ notifq;
	auto dbase = pdb->lock_base_rd();
	pdb->notify_folder_modification(common_util_get_folder_parent_fid(
		pdb->psqlite, fid_val), fid_val, *dbase, notifq);
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	dg_notify(std::move(notifq));
	return TRUE;
}

/**
 * @username:   Used for permission checks after search folder object
 *              dereferencing [SFOD] and for adjusting public store readstates
 *
 * 1. The entryid for a SFO is the same as for the original message; 2.
 * deleting the SFO will delete the message from its actual generic folder; 3.
 * that deletion also invalidates/deletes all the SFOs that referenced it; 4.
 * permissions on referenced folders can be restricted after an SF was
 * populated, this does not immediately invalidate SFOs and necessitates
 * permission checks on dereference (also needed in message.cpp).
 *
 * Analogy for a SF is a filesystem directory with symlinks or hardlinks or
 * file bind mounts, but also not quite because of the three properties above.
 *
 * Because of #2, we need to perform additional permission checks, since
 * callers like emsmdb/zcore are generally indifferent to SFs.
 */
static bool folder_empty_sf(db_conn &db, cpid_t cpid, const char *username,
    uint64_t folder_id, unsigned int del_flags, BOOL *pb_partial,
    uint64_t *pnormal_size, uint64_t *pfai_size, uint32_t *pmessage_count,
    uint32_t *pfolder_count, db_base *dbase, db_conn::NOTIFQ &notifq)
{
	bool b_normal = del_flags & DEL_MESSAGES;
	bool b_fai    = del_flags & DEL_ASSOCIATED;
	/* always in private store, there's only hard deletion */
	if (!b_normal && !b_fai)
		return TRUE;
	char sql_string[226];
	snprintf(sql_string, std::size(sql_string), "SELECT messages.message_id,"
		 " messages.parent_fid, messages.message_size, "
		 "messages.is_associated FROM messages JOIN "
		 "search_result ON messages.message_id="
		 "search_result.message_id AND "
		 "search_result.folder_id=%llu", LLU{folder_id});
	auto pstmt = db.prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW) {
		bool is_associated = sqlite3_column_int64(pstmt, 3);
		if ((is_associated && !b_fai) ||
		    (!is_associated && !b_normal))
			continue;
		uint64_t message_id = sqlite3_column_int64(pstmt, 0);
		uint64_t parent_fid = sqlite3_column_int64(pstmt, 1);
		auto ret = have_delete_perm(db, username, parent_fid, message_id);
		if (ret < 0)
			return false;
		if (ret == 0) {
			*pb_partial = TRUE;
			continue;
		}
		if (pmessage_count != nullptr)
			(*pmessage_count) ++;
		if (is_associated && pfai_size != nullptr)
			*pfai_size += sqlite3_column_int64(pstmt, 2);
		else if (!is_associated && pnormal_size != nullptr)
			*pnormal_size += sqlite3_column_int64(pstmt, 2);
		db.proc_dynamic_event(cpid, dynamic_event::del_msg,
			folder_id, message_id, 0, *dbase, notifq);
		db.proc_dynamic_event(cpid, dynamic_event::del_msg,
			parent_fid, message_id, 0, *dbase, notifq);
		db.notify_link_deletion(folder_id, message_id, *dbase, notifq);
		db.notify_message_deletion(parent_fid, message_id, *dbase, notifq);
		snprintf(sql_string, std::size(sql_string), "DELETE FROM messages "
			"WHERE message_id=%llu", LLU{message_id});
		if (db.exec(sql_string) != SQLITE_OK)
			return FALSE;
	}
	return TRUE;
}

/**
 * Record the time of deletion on those messages selected by @cond which are
 * about to be soft-deleted. purge_softdelete goes by PR_LAST_MODIFICATION_TIME.
 */
static bool softdel_stamp_messages(db_conn &db, const std::string &cond)
{
	auto now = rop_util_current_nttime();
	for (uint32_t tag : {PR_LAST_MODIFICATION_TIME, PR_DELETED_ON}) {
		auto q = fmt::format("REPLACE INTO message_properties "
		         "(message_id, proptag, propval) SELECT message_id, {}, {} "
		         "FROM messages WHERE {} AND is_deleted=0", tag, now, cond);
		if (db.exec(q) != SQLITE_OK)
			return false;
	}
	return true;
}

/* Likewise, for one folder */
static bool softdel_stamp_folder(db_conn &db, uint64_t folder_id)
{
	auto now = rop_util_current_nttime();
	auto q = fmt::format("REPLACE INTO folder_properties "
	         "(folder_id, proptag, propval) VALUES ({0}, {1}, {3}), ({0}, {2}, {3})",
	         folder_id, uint32_t{PR_LAST_MODIFICATION_TIME},
	         uint32_t{PR_DELETED_ON}, now);
	return db.exec(q) == SQLITE_OK;
}

/**
 * @username:       Used for SFOD permission checks and for adjusting readstates
 * @pb_partial:     Indicator for the immediate caller that operation was not
 *                  fully carried out.
 * @pnormal_size:   Indicator for the top-level callframe (e.g.
 *                  exmdb_server::empty_folder) how much to adjust the store
 *                  size.
 * @pfai_size:      Indicator for the top-level callframe how much to adjust
 *                  the store size.
 * @pmessage_count: Indicator for immediate caller how many messages were purged.
 *                  Only relevant for the top-level folder; recursive calls use
 *                  %nullptr.
 * @pfolder_count:  Indicator for immediate caller how many folders were purged.
 *                  Only relevant for the top-level folder.
 *
 * Obtain the MIDs present in a folder, then delete messages by MIDs.
 */
static bool folder_empty_folder(db_conn &db, cpid_t cpid,
    const char *username, uint64_t folder_id, unsigned int del_flags,
    BOOL *pb_partial, uint64_t *pnormal_size, uint64_t *pfai_size,
    uint32_t *pmessage_count, uint32_t *pfolder_count, db_base *dbase,
    db_conn::NOTIFQ &notifq)
{
	bool b_hard   = del_flags & DELETE_HARD_DELETE;
	bool b_normal = del_flags & DEL_MESSAGES;
	bool b_fai    = del_flags & DEL_ASSOCIATED;
	auto s_normal = b_normal ? "0" : "NULL";
	auto s_fai    = b_fai ? "1" : "NULL";
	BOOL b_check = true;
	uint32_t folder_type;
	char sql_string[256];
	
	*pb_partial = FALSE;
	auto b_private = exmdb_server::is_private();
	if (!common_util_get_folder_type(db.psqlite, folder_id, &folder_type))
		return FALSE;
	if (folder_type == FOLDER_SEARCH)
		return folder_empty_sf(db, cpid, username, folder_id,
		       del_flags, pb_partial, pnormal_size, pfai_size,
		       pmessage_count, pfolder_count, dbase, notifq);

	if (b_normal || b_fai) {
		auto ret = need_msg_perm_check(db.psqlite, username, folder_id);
		if (ret < 0)
			return false;
		b_check = ret > 0 ? TRUE : false;
		/*
		 * First need to count the sizes before doing a sweeping
		 * removal. When a bulk delete is used (!b_check&&b_hard), we
		 * could also use COUNT() and SUM() to fill in pmessage_count,
		 * pmessage_size, pfai_size. But delete counters are currently
		 * inconsistent (XXX: GXL-407).
		 */
		snprintf(sql_string, std::size(sql_string), "SELECT message_id,"
		         " message_size, is_associated, is_deleted FROM messages "
		         "WHERE parent_fid=%llu AND is_associated IN (%s,%s)",
		         LLU{folder_id}, s_normal, s_fai);
		auto pstmt = db.prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		while (pstmt.step() == SQLITE_ROW) {
			bool is_deleted = pstmt.col_int64(3);
			if (!b_hard && is_deleted)
				continue;
			uint64_t message_id = sqlite3_column_int64(pstmt, 0);
			bool is_associated = sqlite3_column_int64(pstmt, 2);
			if (b_check) {
				BOOL b_owner = false;
				if (!cu_msg_test_owner(db,
				    message_id, username, &b_owner))
					return FALSE;
				if (!b_owner) {
					*pb_partial = TRUE;
					continue;
				}
			}
			if (pmessage_count != nullptr && b_hard)
				(*pmessage_count) ++;
			if (b_hard && is_associated && pfai_size != nullptr)
				*pfai_size += sqlite3_column_int64(pstmt, 1);
			else if (b_hard && !is_associated && pnormal_size != nullptr)
				*pnormal_size += sqlite3_column_int64(pstmt, 1);
			if (0 == is_deleted) {
				db.proc_dynamic_event(cpid, dynamic_event::del_msg,
					folder_id, message_id, 0, *dbase, notifq);
				db.notify_message_deletion(folder_id, message_id, *dbase, notifq);
			}
			if (b_check) {
				if (b_hard) {
					snprintf(sql_string, std::size(sql_string), "DELETE FROM messages "
						"WHERE message_id=%llu", LLU{message_id});
				} else {
					if (!softdel_stamp_messages(db,
					    fmt::format("message_id={}", message_id)))
						return false;
					snprintf(sql_string, std::size(sql_string), "UPDATE messages SET "
						"is_deleted=1 WHERE message_id=%llu",
						LLU{message_id});
					timeindex_delete(db, folder_id, message_id);
				}
				if (db.exec(sql_string) != SQLITE_OK)
					return FALSE;
			}
			if (!b_hard && !b_private) {
				snprintf(sql_string, std::size(sql_string), "DELETE FROM read_states"
					" WHERE message_id=%llu", LLU{message_id});
				if (db.exec(sql_string) != SQLITE_OK)
					return FALSE;
			}
		}
		pstmt.finalize();
		if (!b_check) {
			if (b_hard) {
				/* Sweep removal */
				snprintf(sql_string, std::size(sql_string), "DELETE FROM messages WHERE"
				         " parent_fid=%llu AND is_associated IN (%s,%s)",
				         LLU{folder_id}, s_normal, s_fai);
			} else {
				if (!softdel_stamp_messages(db,
				    fmt::format("parent_fid={} AND is_associated IN ({},{})",
				    folder_id, s_normal, s_fai)))
					return false;
				snprintf(sql_string, std::size(sql_string), "UPDATE messages SET is_deleted=1"
				         " WHERE parent_fid=%llu AND is_associated IN (%s,%s)",
				         LLU{folder_id}, s_normal, s_fai);
				/* only normal messages are indexed */
				if (b_normal)
					timeindex_delete(db, folder_id, 0);
			}
			if (db.exec(sql_string) != SQLITE_OK)
				return FALSE;
		}
	}
	if (!(del_flags & DEL_FOLDERS))
		return TRUE;
	snprintf(sql_string, std::size(sql_string), "SELECT folder_id,"
	         " is_deleted FROM folders WHERE parent_id=%llu", LLU{folder_id});

	auto pstmt = db.prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW) {
		uint64_t fid_val = sqlite3_column_int64(pstmt, 0);
		bool is_deleted = pstmt.col_int64(1);
		if (!b_hard && is_deleted)
			continue;
		auto ret = have_delete_perm(db, username, fid_val);
		if (ret < 0)
			return false;
		if (ret == 0) {
			*pb_partial = TRUE;
			continue;
		}
		BOOL b_partial = false;
		unsigned int new_flags = (del_flags & DELETE_HARD_DELETE) | DEL_MESSAGES | DEL_ASSOCIATED;
		if (!folder_empty_folder(db, cpid, username, fid_val,
		    new_flags, &b_partial, pnormal_size, pfai_size,
		    nullptr, nullptr, dbase, notifq))
			return FALSE;
		if (b_partial) {
			*pb_partial = TRUE;
			continue;
		}
		new_flags = (del_flags & DELETE_HARD_DELETE) | DEL_FOLDERS;
		if (!folder_empty_folder(db, cpid, username, fid_val,
		    new_flags, &b_partial, pnormal_size, pfai_size,
		    nullptr, nullptr, dbase, notifq))
			return FALSE;
		if (b_partial) {
			*pb_partial = TRUE;
			continue;
		}
		if (fid_val < CUSTOM_EID_BEGIN) {
			*pb_partial = TRUE;
			continue;
		}
		if (pfolder_count != nullptr && b_hard)
			(*pfolder_count) ++;
		if (b_hard) {
			snprintf(sql_string, std::size(sql_string), "DELETE FROM folders "
				"WHERE folder_id=%llu", LLU{fid_val});
		} else {
			if (!softdel_stamp_folder(db, fid_val))
				return false;
			snprintf(sql_string, std::size(sql_string), "UPDATE folders SET "
				"is_deleted=1 WHERE folder_id=%llu",
				LLU{fid_val});
			timeindex_delete(db, fid_val, 0);
		}
		if (db.exec(sql_string) != SQLITE_OK)
			return FALSE;
		db.notify_folder_deletion(folder_id, fid_val, *dbase, notifq);
	}
	return TRUE;
}

/**
 * Only deletes empty generic folders, or deletes (shuts down) the search
 * folder itself without modifying SF contents.
 */
BOOL exmdb_server::delete_folder(const char *dir, cpid_t cpid,
    eid_t folder_id, BOOL b_hard, BOOL *pb_result)
{
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	BOOL b_search = FALSE;
	auto fid_val  = folder_id.gcv();
	if (fid_val < CUSTOM_EID_BEGIN) {
		*pb_result = FALSE;
		return TRUE;
	}
	if (exmdb_server::is_private()) {
		if (!g_exmdb_pvt_folder_softdel)
			b_hard = TRUE;
		snprintf(sql_string, std::size(sql_string), "SELECT is_search FROM"
		          " folders WHERE folder_id=%llu", LLU{fid_val});
		auto pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		if (pstmt.step() != SQLITE_ROW) {
			/* Search folder already gone; treat as success */
			*pb_result = TRUE;
			return TRUE;
		}
		if (pstmt.col_int64(0) != 0)
			b_search = b_hard = TRUE;
	}

	db_conn::NOTIFQ notifq;
	auto dbase = pdb->lock_base_wr();
	if (!b_search) {
		/* Ensure that the folder has no subordinate folders and no messages. */
		snprintf(sql_string, std::size(sql_string), "SELECT count(*) FROM "
		          "folders WHERE parent_id=%llu AND is_deleted=0", LLU{fid_val});
		auto pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
			return FALSE;
		if (0 != sqlite3_column_int64(pstmt, 0)) {
			*pb_result = FALSE;
			return TRUE;
		}
		pstmt.finalize();
		snprintf(sql_string, std::size(sql_string), "SELECT count(*) FROM"
		         " messages WHERE parent_fid=%llu AND"
		         " is_deleted=0", LLU{fid_val});
		pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
			return FALSE;
		if (0 != sqlite3_column_int64(pstmt, 0)) {
			*pb_result = FALSE;
			return TRUE;
		}
	} else {
		snprintf(sql_string, std::size(sql_string), "SELECT message_id FROM"
		          " search_result WHERE folder_id=%llu", LLU{fid_val});
		auto pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		while (pstmt.step() == SQLITE_ROW)
			pdb->proc_dynamic_event(cpid, dynamic_event::del_msg,
				fid_val, pstmt.col_int64(0), 0, *dbase, notifq);
		pstmt.finalize();
		pdb->delete_dynamic(fid_val, dbase.get());
	}

	auto parent_id = common_util_get_folder_parent_fid(pdb->psqlite, fid_val);
	if (b_search) {
		/*
		 * Deleting (= shutdown of) a SF is different from emptying it.
		 * SF have "hardlinks" (entries with same msgid as objects in
		 * another folder), so emptying would mean purging messages.
		 */
		snprintf(sql_string, std::size(sql_string), "DELETE FROM folders"
		         " WHERE folder_id=%llu", LLU{fid_val});
	} else if (b_hard) {
		BOOL b_partial = false;
		uint64_t normal_size = 0, fai_size = 0;
		if (!folder_empty_folder(*pdb, cpid, nullptr, fid_val,
		    DELETE_HARD_DELETE | DEL_MESSAGES | DEL_ASSOCIATED | DEL_FOLDERS,
		    &b_partial, &normal_size, &fai_size,
		    nullptr, nullptr, dbase.get(), notifq) || b_partial ||
		    !cu_adjust_store_size(pdb->psqlite, ADJ_DECREASE, normal_size, fai_size))
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "DELETE FROM folders"
			" WHERE folder_id=%llu", LLU{fid_val});
	} else { /* softdel */
		auto account_id = get_account_id();
		auto nt_time = rop_util_current_nttime();
		uint64_t change_num = 0;
		void *pvalue = nullptr;
		if (cu_allocate_cn(pdb->psqlite, &change_num) != ecSuccess)
			return false;
		change_num = eid_t(1, change_num);
		TAGGED_PROPVAL nprop[5];
		nprop[0].proptag = PidTagChangeNumber;
		nprop[0].pvalue = &change_num;
		nprop[1].proptag = PR_CHANGE_KEY;
		nprop[1].pvalue = cu_xid_to_bin({
			exmdb_server::is_private() ?
				rop_util_make_user_guid(account_id) :
				rop_util_make_domain_guid(account_id),
			change_num});
		if (nprop[1].pvalue == nullptr ||
		    !cu_get_property(MAPI_FOLDER, fid_val, CP_ACP,
		    *pdb, PR_PREDECESSOR_CHANGE_LIST, &pvalue))
			return false;
		nprop[2].proptag = PR_PREDECESSOR_CHANGE_LIST;
		nprop[2].pvalue = common_util_pcl_append(static_cast<BINARY *>(pvalue),
				  static_cast<const BINARY *>(nprop[1].pvalue));
		if (nprop[2].pvalue == nullptr)
			return false;
		nprop[3].proptag = PR_LAST_MODIFICATION_TIME;
		nprop[3].pvalue = &nt_time;
		nprop[4].proptag = PR_DELETED_ON;
		nprop[4].pvalue = &nt_time;
		PROBLEM_ARRAY problems;
		const TPROPVAL_ARRAY npropds = {std::size(nprop), nprop};
		cu_set_properties(MAPI_FOLDER, fid_val, CP_ACP, pdb->psqlite,
			&npropds, &problems);
		snprintf(sql_string, std::size(sql_string), "UPDATE folders SET"
			" is_deleted=1 WHERE folder_id=%llu",
			LLU{fid_val});
		timeindex_delete(*pdb, fid_val, 0);
	}
	if (pdb->exec(sql_string) != SQLITE_OK)
		return FALSE;
	pdb->notify_folder_deletion(parent_id, fid_val, *dbase, notifq);

	/* Statistical updates for the parent folder */
	snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET"
		" propval=propval+1 WHERE folder_id=%llu AND "
	        "proptag=%u", LLU{parent_id}, PR_DELETED_FOLDER_COUNT);
	if (pdb->exec(sql_string) != SQLITE_OK)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET"
		" propval=propval+1 WHERE folder_id=%llu AND "
		 "proptag=%u", LLU{parent_id}, PR_HIERARCHY_CHANGE_NUM);
	if (pdb->exec(sql_string) != SQLITE_OK)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties "
		"SET propval=%llu WHERE folder_id=%llu AND proptag=?",
		LLU{rop_util_current_nttime()}, LLU{parent_id});
	auto pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	sqlite3_bind_int64(pstmt, 0, PR_HIER_REV);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 0, PR_LOCAL_COMMIT_TIME_MAX);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	pstmt.finalize();
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	dg_notify(std::move(notifq));
	*pb_result = TRUE;
	return TRUE;
}

/**
 * @username:   Used for SFOD permission checks and for adjusting readstates
 * @flags:      Zero or more of: DEL_MESSAGES, DEL_ASSOCIATED,
 *              DELETE_HARD_DELETE, DEL_FOLDERS.
 *
 * Search folders: Unlike delete_folder, empty_folder truly deletes referenced
 * messages.
 */
BOOL exmdb_server::empty_folder(const char *dir, cpid_t cpid,
    const char *username, eid_t folder_id, unsigned int flags,
    BOOL *pb_partial)
{
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	uint32_t message_count = 0, folder_count = 0;
	uint64_t normal_size = 0, fai_size = 0;

	db_conn::NOTIFQ notifq;
	auto dbase = pdb->lock_base_wr();
	if (!folder_empty_folder(*pdb, cpid, username, fid_val, flags,
	    pb_partial, &normal_size, &fai_size,
	    &message_count, &folder_count, dbase.get(), notifq))
		return FALSE;
	if (message_count > 0) {
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=propval+%u WHERE folder_id=%llu AND "
			"proptag=%u", message_count, LLU{fid_val},
		        PR_DELETED_COUNT_TOTAL);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
	}
	if (folder_count > 0) {
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=propval+%u WHERE folder_id=%llu AND "
			"proptag=%u", folder_count, LLU{fid_val},
		        PR_DELETED_FOLDER_COUNT);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=propval+1 WHERE folder_id=%llu AND "
		         "proptag=%u", LLU{fid_val}, PR_HIERARCHY_CHANGE_NUM);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=%llu WHERE folder_id=%llu AND proptag=%u",
		         LLU{rop_util_current_nttime()}, LLU{fid_val}, PR_HIER_REV);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
	}
	if (message_count > 0 || folder_count > 0) {
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=%llu WHERE folder_id=%llu AND proptag=%u",
			LLU{rop_util_current_nttime()}, LLU{fid_val},
		         PR_LOCAL_COMMIT_TIME_MAX);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
	}
	if (!cu_adjust_store_size(pdb->psqlite, ADJ_DECREASE, normal_size, fai_size))
		return FALSE;
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	dg_notify(std::move(notifq));
	return TRUE;
}

/**
 * Test whether @inner_fid is indeed a subordinate of @outer_fid,
 * and set *pb_included accordingly.
 */
BOOL exmdb_server::is_descendant_folder(const char *dir,
    eid_t parent_fid, eid_t child_fid, BOOL *b_status)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	parent_fid = cu_resolve_folder(pdb->psqlite, parent_fid);
	child_fid  = cu_resolve_folder(pdb->psqlite, child_fid);
	return cu_is_descendant_folder(pdb->psqlite, child_fid.gcv(),
	       parent_fid.gcv(), b_status) ? TRUE : false;
}

/**
 * @username:   Used for population of ACLs of newly created folders
 */
static BOOL folder_copy_generic_folder(sqlite3 *psqlite,
	BOOL b_guest, const char *username, uint64_t src_fid,
	uint64_t dst_pid, uint64_t *pdst_fid)
{
	uint32_t art;
	uint64_t nt_time;
	uint64_t last_eid;
	uint64_t change_num;
	char sql_string[256];
	
	if (cu_allocate_cn(psqlite, &change_num) != ecSuccess)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "SELECT "
		"max(range_end) FROM allocated_eids");
	auto pstmt = gx_sql_prep(psqlite, sql_string);
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return FALSE;
	last_eid = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "INSERT INTO allocated_eids"
			" VALUES (%llu, %llu, %lld, 1)", LLU{last_eid + 1},
			LLU{last_eid + ALLOCATED_EID_RANGE}, LLD{time(nullptr)});
	if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK)
		return FALSE;
	pstmt = gx_sql_prep(psqlite, "INSERT INTO folders "
	        "(folder_id, parent_id, change_number, "
	        "cur_eid, max_eid) VALUES (?, ?, ?, ?, ?)");
	if (pstmt == nullptr)
		return FALSE;
	sqlite3_bind_int64(pstmt, 1, last_eid + 1);
	sqlite3_bind_int64(pstmt, 2, dst_pid);
	sqlite3_bind_int64(pstmt, 3, change_num);
	sqlite3_bind_int64(pstmt, 4, last_eid + 2);
	sqlite3_bind_int64(pstmt, 5, last_eid + ALLOCATED_EID_RANGE);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "INSERT INTO folder_properties "
		"(folder_id, proptag, propval) SELECT %llu, proptag,"
		" propval FROM folder_properties WHERE folder_id=%llu AND proptag NOT IN (%u,%u)",
		LLU{last_eid + 1}, LLU{src_fid}, static_cast<unsigned int>(PR_SOURCE_KEY),
		static_cast<unsigned int>(PR_PARENT_SOURCE_KEY));
	if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK)
		return FALSE;
	if (b_guest) {
		snprintf(sql_string, std::size(sql_string), "INSERT INTO permissions "
					"(folder_id, username, permission) VALUES "
					"(%llu, ?, ?)", LLU{last_eid + 1});
		pstmt = gx_sql_prep(psqlite, sql_string);
		if (pstmt == nullptr)
			return FALSE;
		sqlite3_bind_text(pstmt, 1, username, -1, SQLITE_STATIC);
		sqlite3_bind_int64(pstmt, 2, rightsGromox7);
		if (pstmt.step() != SQLITE_DONE)
			return FALSE;
		pstmt.finalize();
	}
	if (!common_util_allocate_folder_art(psqlite, &art))
		return FALSE;
	nt_time = rop_util_current_nttime();
	snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties"
				" SET propval=? WHERE folder_id=%llu AND "
				"proptag=?", LLU{last_eid + 1});
	pstmt = gx_sql_prep(psqlite, sql_string);
	if (pstmt == nullptr)
		return FALSE;
	sqlite3_bind_int64(pstmt, 1, art);
	sqlite3_bind_int64(pstmt, 2, PR_INTERNET_ARTICLE_NUMBER);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 1, 1);
	sqlite3_bind_int64(pstmt, 2, PR_INTERNET_ARTICLE_NUMBER_NEXT);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 1, nt_time);
	sqlite3_bind_int64(pstmt, 2, PR_LAST_MODIFICATION_TIME);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 1, nt_time);
	sqlite3_bind_int64(pstmt, 2, PR_LOCAL_COMMIT_TIME_MAX);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 1, 0);
	sqlite3_bind_int64(pstmt, 2, PR_HIERARCHY_CHANGE_NUM);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 1, nt_time);
	sqlite3_bind_int64(pstmt, 2, PR_HIER_REV);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	*pdst_fid = last_eid + 1;
	return TRUE;
}

/**
 * @username:   Used for population of ACLs of newly created folders
 */
static bool folder_copy_search_folder(db_conn &db, cpid_t cpid,
    BOOL b_guest, const char *username, uint64_t src_fid, uint64_t dst_pid,
    uint64_t *pdst_fid, db_base *dbase, db_conn::NOTIFQ &notifq)
{
	uint32_t art;
	uint64_t nt_time;
	uint64_t last_eid;
	uint64_t change_num;
	char sql_string[256];
	
	if (cu_allocate_cn(db.psqlite, &change_num) != ecSuccess)
		return FALSE;
	if (!common_util_allocate_eid(db.psqlite, &last_eid))
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "INSERT INTO folders (folder_id, "
		"parent_id, change_number, is_search, search_flags,"
		" search_criteria, cur_eid, max_eid) SELECT %llu, "
		"%llu, %llu, 1, search_flags, search_criteria, 0, 0"
		" FROM folders WHERE folder_id=%llu", LLU{last_eid},
		LLU{dst_pid}, LLU{change_num}, LLU{src_fid});
	if (db.exec(sql_string) != SQLITE_OK)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "INSERT INTO folder_properties "
		"(folder_id, proptag, propval) SELECT %llu, proptag,"
		" propval FROM folder_properties WHERE folder_id=%llu AND proptag NOT IN (%u,%u)",
		LLU{last_eid}, LLU{src_fid}, static_cast<unsigned int>(PR_SOURCE_KEY),
		static_cast<unsigned int>(PR_PARENT_SOURCE_KEY));
	if (db.exec(sql_string) != SQLITE_OK)
		return FALSE;
	if (b_guest) {
		snprintf(sql_string, std::size(sql_string), "INSERT INTO permissions "
					"(folder_id, username, permission) VALUES "
					"(%llu, ?, ?)", LLU{last_eid});
		auto pstmt = db.prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		sqlite3_bind_text(pstmt, 1, username, -1, SQLITE_STATIC);
		sqlite3_bind_int64(pstmt, 2, rightsGromox7);
		if (pstmt.step() != SQLITE_DONE)
			return FALSE;
	}
	if (!common_util_allocate_folder_art(db.psqlite, &art))
		return FALSE;
	nt_time = rop_util_current_nttime();
	snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties"
				" SET propval=? WHERE folder_id=%llu AND "
				"proptag=?", LLU{last_eid});
	auto pstmt = db.prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	sqlite3_bind_int64(pstmt, 1, art);
	sqlite3_bind_int64(pstmt, 2, PR_INTERNET_ARTICLE_NUMBER);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 1, nt_time);
	sqlite3_bind_int64(pstmt, 2, PR_LAST_MODIFICATION_TIME);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 1, nt_time);
	sqlite3_bind_int64(pstmt, 2, PR_LOCAL_COMMIT_TIME_MAX);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 1, 0);
	sqlite3_bind_int64(pstmt, 2, PR_HIERARCHY_CHANGE_NUM);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	sqlite3_reset(pstmt);
	sqlite3_bind_int64(pstmt, 1, nt_time);
	sqlite3_bind_int64(pstmt, 2, PR_HIER_REV);
	if (pstmt.step() != SQLITE_DONE)
		return FALSE;
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "INSERT INTO search_result (folder_id, "
		"message_id) SELECT %llu, message_id WHERE folder_id=%llu",
		LLU{last_eid}, LLU{src_fid});
	if (db.exec(sql_string) != SQLITE_OK)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "SELECT message_id FROM "
	          "search_result WHERE folder_id=%llu", LLU{last_eid});
	pstmt = db.prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW)
		db.proc_dynamic_event(cpid, dynamic_event::new_msg, last_eid,
			sqlite3_column_int64(pstmt, 0), 0, *dbase, notifq);
	*pdst_fid = last_eid;
	return TRUE;
}

/**
 * @account_id: Used for the generation of PR_CHANGE_KEYs. This must be the id
 *              of the store.
 * @username:   Used for SFOD permission checks and for population of ACLs of
 *              newly created folders
 */
static bool folder_copy_sf_int(db_conn &db, cpid_t cpid,
    bool b_guest, const char *username, uint64_t fid_val, bool b_normal,
    bool b_fai, uint64_t dst_fid, BOOL *pb_partial, uint64_t *pnormal_size,
    uint64_t *pfai_size, db_base *dbase, db_conn::NOTIFQ &notifq)
{
	if (b_guest) {
		uint32_t permission = rightsNone;
		if (!cu_get_folder_permission(db.psqlite, dst_fid, username, &permission))
			return FALSE;
		if (!(permission & frightsCreate)) {
			*pb_partial = TRUE;
			return TRUE;
		}
	}
	if (!b_normal && !b_fai)
		return TRUE;
	char sql_string[202];
	snprintf(sql_string, std::size(sql_string), "SELECT messages.message_id,"
	         " messages.parent_fid, messages.is_associated "
	         "FROM messages JOIN search_result ON "
	         "messages.message_id=search_result.message_id"
	         " AND search_result.folder_id=%llu", LLU{fid_val});
	auto pstmt = db.prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW) {
		bool is_associated = pstmt.col_uint64(2);
		if (0 == is_associated) {
			if (!b_normal)
				continue;
		} else {
			if (!b_fai)
				continue;
		}
		auto message_id = pstmt.col_uint64(0);
		auto parent_fid = pstmt.col_uint64(1);
		if (b_guest) {
			uint32_t permission = rightsNone;
			if (!cu_get_folder_permission(db.psqlite, parent_fid, username, &permission))
				return FALSE;
			if (permission & (frightsOwner | frightsReadAny)) {
				/* do nothing */
			} else {
				BOOL b_owner = false;
				if (!cu_msg_test_owner(db,
				    message_id, username, &b_owner))
					return FALSE;
				if (!b_owner) {
					*pb_partial = TRUE;
					continue;
				}
			}
		}
		uint64_t message_id1 = 0;
		uint32_t message_size = 0;
		BOOL b_result = false;
		if (!cu_copy_message(db, message_id, dst_fid,
		    &message_id1, &b_result, &message_size))
			return FALSE;
		if (!b_result) {
			*pb_partial = TRUE;
			continue;
		}
		if (0 == is_associated) {
			if (pnormal_size != nullptr)
				*pnormal_size += message_size;
		} else {
			if (pfai_size != nullptr)
				*pfai_size += message_size;
		}
		db.proc_dynamic_event(cpid, dynamic_event::new_msg,
			dst_fid, message_id1, 0, *dbase, notifq);
	}
	return TRUE;
}

/**
 * @account_id: Used for the generation of PR_CHANGE_KEYs. This must be the id
 *              of the store.
 * @username:   Used for permission checks (SFOD & generic folders) and for
 *              population of ACLs of newly created folders.
 */
static bool folder_copy_folder_internal(db_conn &db,
    cpid_t cpid, BOOL b_guest, const char *username, uint64_t src_fid,
    BOOL b_normal, BOOL b_fai, BOOL b_sub, uint64_t dst_fid, BOOL *pb_partial,
    uint64_t *pnormal_size, uint64_t *pfai_size, uint32_t *pfolder_count,
    db_base *dbase, db_conn::NOTIFQ &notifq)
{
	uint32_t folder_type = 0;
	*pb_partial = FALSE;
	auto fid_val = src_fid;
	auto b_private = exmdb_server::is_private();
	if (!common_util_get_folder_type(db.psqlite, fid_val, &folder_type))
		return FALSE;
	if (folder_type == FOLDER_SEARCH)
		return folder_copy_sf_int(db, cpid, b_guest,
		       username, fid_val, b_normal, b_fai, dst_fid,
		       pb_partial, pnormal_size, pfai_size, dbase, notifq);

	BOOL b_check = true, b_result, b_partial;
	char sql_string[132];
	uint32_t message_size, permission = rightsNone;
	
	if (b_normal || b_fai) {
		if (!b_guest) {
			b_check = FALSE;
		} else {
			if (!cu_get_folder_permission(db.psqlite, fid_val, username, &permission))
				return FALSE;
			b_check	= (permission & (frightsOwner | frightsReadAny)) ? false : TRUE;
			if (!cu_get_folder_permission(db.psqlite, dst_fid, username, &permission))
				return FALSE;
			if (!(permission & frightsCreate)) {
				*pb_partial = TRUE;
				goto COPY_SUBFOLDER;
			}
		}
		auto s_normal = b_normal ? "0" : "NULL";
		auto s_fai    = b_fai ? "1" : "NULL";
		snprintf(sql_string, std::size(sql_string), "SELECT message_id,"
		         " is_associated, is_deleted FROM messages WHERE "
		         "parent_fid=%llu AND is_associated IN (%s,%s)",
		         LLU{fid_val}, s_normal, s_fai);

		auto pstmt = db.prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		while (pstmt.step() == SQLITE_ROW) {
			if (!b_private && pstmt.col_uint64(2) != 0)
				continue;
			auto message_id = pstmt.col_uint64(0);
			if (b_check) {
				BOOL b_owner = false;
				if (!cu_msg_test_owner(db,
				    message_id, username, &b_owner))
					return FALSE;
				if (!b_owner) {
					*pb_partial = TRUE;
					continue;
				}
			}
			uint64_t message_id1 = 0;
			if (!cu_copy_message(db, message_id, dst_fid,
			    &message_id1, &b_result, &message_size))
				return FALSE;
			if (!b_result) {
				*pb_partial = TRUE;
				continue;
			}
			auto is_associated = pstmt.col_uint64(1) != 0;
			if (0 == is_associated) {
				if (pnormal_size != nullptr)
					*pnormal_size += message_size;
			} else {
				if (pfai_size != nullptr)
					*pfai_size += message_size;
			}
			db.proc_dynamic_event(cpid, dynamic_event::new_msg,
				dst_fid, message_id1, 0, *dbase, notifq);
		}
	}
 COPY_SUBFOLDER:
	if (!b_sub)
		return TRUE;
	if (b_guest) {
		if (!cu_get_folder_permission(db.psqlite, dst_fid, username, &permission))
			return FALSE;
		if (!(permission & frightsCreateSubfolder)) {
			*pb_partial = TRUE;
			return TRUE;
		}
	}
	snprintf(sql_string, std::size(sql_string), "SELECT folder_id "
		  "FROM folders WHERE parent_id=%llu", LLU{fid_val});
	auto pstmt = db.prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW) {
		auto src_fid1 = pstmt.col_uint64(0);
		fid_val = src_fid1;
		if (b_check) {
			if (!cu_get_folder_permission(db.psqlite, fid_val, username, &permission))
				return FALSE;
			if (!(permission & (frightsReadAny | frightsVisible))) {
				*pb_partial = TRUE;
				continue;
			}
		}
		if (!common_util_get_folder_type(db.psqlite, fid_val, &folder_type))
			return FALSE;
		if (folder_type == FOLDER_SEARCH) {
			if (!folder_copy_search_folder(db, cpid,
			    b_guest, username, fid_val, dst_fid, &fid_val, dbase, notifq))
				return FALSE;
		} else {
			if (!folder_copy_generic_folder(db.psqlite,
			    b_guest, username, fid_val, dst_fid, &fid_val))
				return FALSE;
		}
		if (0 == fid_val) {
			*pb_partial = TRUE;
			continue;
		}
		if (pfolder_count != nullptr)
			(*pfolder_count) ++;
		if (folder_type == FOLDER_SEARCH)
			continue;
		if (!folder_copy_folder_internal(db,
		    cpid, b_guest, username, src_fid1, TRUE, TRUE, TRUE,
		    fid_val, &b_partial, pnormal_size, pfai_size, nullptr,
		    dbase, notifq))
			return FALSE;
		if (b_partial) {
			*pb_partial = TRUE;
			continue;
		}
	}
	return TRUE;
}

/**
 * @b_guest:    0=acting as store owner (no permission checks),
 *              1=acting as logon_mode::delegate or ::guest.
 *              XXX: This field appears redundant because it coincides with
 *              @username==STORE_OWNER_GRANTED.
 * @username:   Used for permission checks (SFOD & generic folders) and for
 *              population of ACLs of newly created folders
 *
 * Callers need to update the hierarchy change number when done with copy
 * operations.
 */
BOOL exmdb_server::copy_folder_internal(const char *dir, cpid_t cpid,
    BOOL b_guest, const char *username, eid_t src_fid, BOOL b_normal,
    BOOL b_fai, BOOL b_sub, eid_t dst_fid, BOOL *pb_collid, BOOL *pb_partial)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	src_fid = cu_resolve_folder(pdb->psqlite, src_fid);
	dst_fid = cu_resolve_folder(pdb->psqlite, dst_fid);
	auto src_val = src_fid.gcv();
	auto dst_val = dst_fid.gcv();
	if (!cu_is_descendant_folder(pdb->psqlite, dst_fid,
	    src_val, pb_collid))
		return FALSE;
	if (*pb_collid)
		return TRUE;

	uint32_t folder_count = 0;
	uint64_t normal_size = 0, fai_size = 0;
	BOOL b_partial = false;
	db_conn::NOTIFQ notifq;
	auto dbase = pdb->lock_base_wr();
	if (!folder_copy_folder_internal(*pdb, cpid,
	    b_guest, username, src_val, b_normal, b_fai, b_sub, dst_val,
	    &b_partial, &normal_size, &fai_size, &folder_count,
	    dbase.get(), notifq))
		return FALSE;
	char sql_string[256];
	if (folder_count > 0) {
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=propval+1 WHERE folder_id=%llu AND "
		         "proptag=%u", LLU{dst_val}, PR_HIERARCHY_CHANGE_NUM);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=%llu WHERE folder_id=%llu AND proptag=%u",
		         LLU{rop_util_current_nttime()}, LLU{dst_val}, PR_HIER_REV);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
	}
	if (normal_size + fai_size > 0 || folder_count > 0) {
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=%llu WHERE folder_id=%llu AND proptag=%u",
			LLU{rop_util_current_nttime()}, LLU{dst_val},
		         PR_LOCAL_COMMIT_TIME_MAX);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
	}
	if (!cu_adjust_store_size(pdb->psqlite, ADJ_INCREASE, normal_size, fai_size))
		return FALSE;
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	dg_notify(std::move(notifq));
	return TRUE;
}

/**
 * @username:   Used for permission checks (SFOD & generic folders) and for
 *              population of ACLs of newly created folders
 *
 * Callers need to update the hierarchy change number when done with copy
 * operations.
 */
BOOL exmdb_server::movecopy_folder(const char *dir, cpid_t cpid, BOOL b_guest,
    const char *username, eid_t src_pid, eid_t src_fid, eid_t dst_fid,
    const char *str_new, BOOL b_copy, ec_error_t *errcode)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return false;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;

	uint64_t tmp_fid = 0, fid_val = 0;
	char sql_string[256];
	uint32_t folder_type;
	
	src_fid = cu_resolve_folder(pdb->psqlite, src_fid);
	dst_fid = cu_resolve_folder(pdb->psqlite, dst_fid);
	auto src_val = src_fid.gcv();
	auto dst_val = dst_fid.gcv();
	auto parent_val = src_pid.gcv();
	if (!b_copy) {
		auto real_pid = common_util_get_folder_parent_fid(pdb->psqlite, src_val);
		if (real_pid != 0 && real_pid != src_val)
			parent_val = real_pid;
	}
	*errcode = ecError;
	if (!b_copy && src_val < CUSTOM_EID_BEGIN) {
		*errcode = ecAccessDenied;
		return TRUE;
	}
	if (b_copy &&
	    cu_store_msgsize_limit_reached(*pdb, PR_STORAGE_QUOTA_LIMIT) &&
	    cu_store_msgcount_limit_reached(pdb->psqlite)) {
		*errcode = ecQuotaExceeded;
		return TRUE;		
	}
	if (!common_util_get_folder_by_name(pdb->psqlite, dst_val, str_new, &tmp_fid))
		return FALSE;
	if (0 != tmp_fid) {
		*errcode = ecDuplicateName;
		return TRUE;
	}
	BOOL b_included = false;
	if (!cu_is_descendant_folder(pdb->psqlite, dst_val,
	    src_val, &b_included))
		return FALSE;
	if (b_included) {
		*errcode = ecRootFolder;
		return TRUE;
	}

	db_conn::NOTIFQ notifq;
	auto dbase = pdb->lock_base_wr();
	if (!b_copy) {
		snprintf(sql_string, std::size(sql_string), "UPDATE folders SET parent_id=%llu"
		        " WHERE folder_id=%llu", LLU{dst_val}, LLU{src_val});
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties "
			"SET propval=? WHERE folder_id=%llu AND proptag=%u",
		        LLU{src_val}, PR_DISPLAY_NAME);
		auto pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		sqlite3_bind_text(pstmt, 1, str_new, -1, SQLITE_STATIC);
		if (pstmt.step() != SQLITE_DONE)
			return FALSE;
		pstmt.finalize();
		auto nt_time = rop_util_current_nttime();
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=%llu WHERE folder_id=%llu AND proptag=%u",
		         LLU{nt_time}, LLU{parent_val}, PR_LOCAL_COMMIT_TIME_MAX);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=propval+1 WHERE folder_id=%llu AND "
		        "proptag=%u", LLU{parent_val}, PR_DELETED_FOLDER_COUNT);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=propval+1 WHERE folder_id=%llu AND "
		         "proptag=%u", LLU{parent_val}, PR_HIERARCHY_CHANGE_NUM);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
			"propval=%llu WHERE folder_id=%llu AND proptag=%u",
		         LLU{nt_time}, LLU{parent_val}, PR_HIER_REV);
		if (pdb->exec(sql_string) != SQLITE_OK)
			return FALSE;

		auto account_id = get_account_id();
		uint64_t change_num = 0;
		if (cu_allocate_cn(pdb->psqlite, &change_num) != ecSuccess)
			return false;
		change_num = eid_t(1, change_num);
		TAGGED_PROPVAL nprop[4];
		nprop[0].proptag = PidTagChangeNumber;
		nprop[0].pvalue  = &change_num;
		nprop[1].proptag = PR_CHANGE_KEY;
		nprop[1].pvalue  = cu_xid_to_bin({
			exmdb_server::is_private() ?
				rop_util_make_user_guid(account_id) :
				rop_util_make_domain_guid(account_id),
			change_num});
		void *pcl_val = nullptr;
		if (nprop[1].pvalue == nullptr ||
		    !cu_get_property(MAPI_FOLDER, src_val, CP_ACP, *pdb,
		    PR_PREDECESSOR_CHANGE_LIST, &pcl_val))
			return false;
		nprop[2].proptag = PR_PREDECESSOR_CHANGE_LIST;
		nprop[2].pvalue  = common_util_pcl_append(static_cast<BINARY *>(pcl_val),
				   static_cast<const BINARY *>(nprop[1].pvalue));
		if (nprop[2].pvalue == nullptr)
			return false;
		nprop[3].proptag = PR_LAST_MODIFICATION_TIME;
		nprop[3].pvalue  = &nt_time;
		PROBLEM_ARRAY problems;
		const TPROPVAL_ARRAY npropds = {std::size(nprop), nprop};
		cu_set_properties(MAPI_FOLDER, src_val, CP_ACP, pdb->psqlite,
			&npropds, &problems);
		fid_val = src_val;
		pdb->proc_dynamic_event(cpid, dynamic_event::move_folder,
			parent_val, dst_val, src_val, *dbase, notifq);
	} else {
		if (!common_util_get_folder_type(pdb->psqlite, src_val, &folder_type))
			return FALSE;
		if (folder_type == FOLDER_SEARCH) {
			if (!folder_copy_search_folder(*pdb, cpid,
			    b_guest, username, src_val, dst_val, &fid_val,
			    dbase.get(), notifq))
				return FALSE;
		} else {
			if (!folder_copy_generic_folder(pdb->psqlite,
			    b_guest, username, src_val, dst_val, &fid_val))
				return FALSE;
		}
		snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties "
			"SET propval=? WHERE folder_id=%llu AND proptag=%u",
		        LLU{fid_val}, PR_DISPLAY_NAME);
		auto pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		sqlite3_bind_text(pstmt, 1, str_new, -1, SQLITE_STATIC);
		if (pstmt.step() != SQLITE_DONE)
			return FALSE;
		pstmt.finalize();
		if (folder_type != FOLDER_SEARCH) {
			uint64_t normal_size = 0, fai_size = 0;
			BOOL b_partial = false;
			if (!folder_copy_folder_internal(*pdb,
			    cpid, b_guest, username, src_val, TRUE, TRUE, TRUE,
			    fid_val, &b_partial, &normal_size, &fai_size,
			    nullptr, dbase.get(), notifq))
				return FALSE;
			if (!cu_adjust_store_size(pdb->psqlite, ADJ_INCREASE,
			    normal_size, fai_size))
				return FALSE;
		}
	}
	auto nt_time = rop_util_current_nttime();
	snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
		"propval=%llu WHERE folder_id=%llu AND proptag=%u",
	         LLU{nt_time}, LLU{dst_val}, PR_LOCAL_COMMIT_TIME_MAX);
	if (pdb->exec(sql_string) != SQLITE_OK)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
		"propval=propval+1 WHERE folder_id=%llu AND "
	         "proptag=%u", LLU{dst_val}, PR_HIERARCHY_CHANGE_NUM);
	if (pdb->exec(sql_string) != SQLITE_OK)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "UPDATE folder_properties SET "
		"propval=%llu WHERE folder_id=%llu AND proptag=%u",
	         LLU{nt_time}, LLU{dst_val}, PR_HIER_REV);
	if (pdb->exec(sql_string) != SQLITE_OK)
		return FALSE;
	pdb->notify_folder_movecopy(b_copy, dst_val, fid_val, parent_val,
		src_val, *dbase, notifq);
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	dg_notify(std::move(notifq));
	*errcode = ecSuccess;
	return TRUE;
}

BOOL exmdb_server::get_search_criteria(const char *dir, eid_t folder_id,
    uint32_t *psearch_status, RESTRICTION **pprestriction,
    EID_ARRAY *pfolder_ids) try
{
	char sql_string[256];
	
	if (!exmdb_server::is_private())
		return FALSE;
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	snprintf(sql_string, std::size(sql_string), "SELECT is_search,"
				" search_flags, search_criteria FROM "
				"folders WHERE folder_id=%llu", LLU{fid_val});
	auto pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	if (pstmt.step() != SQLITE_ROW ||
		0 == sqlite3_column_int64(pstmt, 0) ||
		NULL == sqlite3_column_blob(pstmt, 2) ||
		0 == sqlite3_column_bytes(pstmt, 2)) {
		pstmt.finalize();
		*psearch_status = SEARCH_STATUS_NOT_INITIALIZED;
		if (pprestriction != nullptr)
			*pprestriction = NULL;
		if (pfolder_ids != nullptr)
			pfolder_ids->clear();
		return TRUE;
	}
	uint32_t search_flags = pstmt.col_uint64(1);
	if (NULL != pprestriction) {
		EXT_PULL ext_pull;
		ext_pull.init(sqlite3_column_blob(pstmt, 2),
			sqlite3_column_bytes(pstmt, 2), common_util_alloc, 0);
		*pprestriction = cu_alloc<RESTRICTION>();
		if (*pprestriction == nullptr ||
		    ext_pull.g_restriction(*pprestriction) != pack_result::ok)
			return FALSE;
	}
	pstmt.finalize();
	std::vector<uint64_t> src_fo;
	if (pfolder_ids != nullptr &&
	    !cu_load_search_scopes(pdb->psqlite, fid_val, src_fo))
		return FALSE;
	sql_transact = xtransaction();
	uint32_t method = 0;
	{
		auto dbase = pdb->lock_base_rd();
		auto it = dbase->search_method.find(fid_val);
		if (it != dbase->search_method.end())
			method = it->second;
	}
	pdb.reset();

	if (pfolder_ids != nullptr) {
		pfolder_ids->resize(src_fo.size());
		for (size_t i = 0; i < src_fo.size(); ++i)
			(*pfolder_ids)[i] = eid_t(1, src_fo[i]);
	}
	*psearch_status = 0;
	if (db_engine_check_populating(dir, fid_val))
		*psearch_status |= SEARCH_RUNNING | SEARCH_REBUILD | method;
	if (search_flags & STOP_SEARCH)
		*psearch_status |= SEARCH_STATIC | method;
	else if (search_flags & RESTART_SEARCH)
		*psearch_status |= (search_flags & STATIC_SEARCH ?
		                   SEARCH_STATIC : SEARCH_RUNNING) | method;
	if (search_flags & RECURSIVE_SEARCH)
		*psearch_status |= SEARCH_RECURSIVE;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

static bool folder_clear_search_folder(db_conn &db,
    cpid_t cpid, uint64_t folder_id, db_base *dbase, db_conn::NOTIFQ &notifq)
{
	char sql_string[128];
	
	snprintf(sql_string, std::size(sql_string), "SELECT message_id FROM "
	          "search_result WHERE folder_id=%llu", LLU{folder_id});
	auto pstmt = db.prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW)
		db.proc_dynamic_event(cpid, dynamic_event::del_msg,
			folder_id, pstmt.col_int64(0), 0, *dbase, notifq);
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "DELETE FROM search_result"
	        " WHERE folder_id=%llu", LLU{folder_id});
	return db.exec(sql_string) == SQLITE_OK;
}

/**
 * Check whether @prestriction and @pfolder_ids match the existing criteria and
 * scope. Errors count as "changed", which makes the caller proceed with the
 * code path for a full rebuild.
 */
static bool sf_criteria_unchanged(db_conn &db, uint64_t fid_val,
    const RESTRICTION *prestriction, std::span<const eid_t> pfolder_ids)
{
	char sql_string[128];
	if (prestriction != nullptr) {
		EXT_PUSH ext_push;
		static constexpr size_t buff_size = 0x8000;
		auto tmp_buff = std::make_unique<uint8_t[]>(buff_size);
		if (!ext_push.init(tmp_buff.get(), buff_size, 0) ||
		    ext_push.p_restriction(*prestriction) != pack_result::ok)
			return false;
		snprintf(sql_string, std::size(sql_string), "SELECT search_criteria"
		         " FROM folders WHERE folder_id=%llu", LLU{fid_val});
		auto pstmt = db.prep(sql_string);
		if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
			return false;
		auto blob = sqlite3_column_blob(pstmt, 0);
		size_t blen = sqlite3_column_bytes(pstmt, 0);
		if (blob == nullptr || blen != ext_push.m_offset ||
		    memcmp(blob, ext_push.m_udata, blen) != 0)
			return false;
	}
	if (pfolder_ids.empty())
		/* Caller reuses current data set, which is identical by definition. */
		return true;
	snprintf(sql_string, std::size(sql_string), "SELECT included_fid FROM"
	         " search_scopes WHERE folder_id=%llu", LLU{fid_val});
	auto pstmt = db.prep(sql_string);
	if (pstmt == nullptr)
		return false;
	std::vector<uint64_t> old_scope;
	while (pstmt.step() == SQLITE_ROW)
		old_scope.emplace_back(pstmt.col_uint64(0));
	if (old_scope.size() != pfolder_ids.size())
		return false;
	return std::all_of(pfolder_ids.begin(), pfolder_ids.end(),
	       [&](eid_t f) { return ct_contains(old_scope, f.gcv()); });
}

BOOL exmdb_server::set_search_criteria(const char *dir, cpid_t cpid,
    eid_t folder_id, uint32_t search_flags, const RESTRICTION *prestriction,
    std::span<const eid_t> pfolder_ids, BOOL *pb_result) try
{
	EXT_PULL ext_pull;
	EXT_PUSH ext_push;
	char sql_string[128];
	static constexpr size_t buff_size = 0x8000;
	auto tmp_buff = std::make_unique<uint8_t[]>(buff_size);
	
	if (!exmdb_server::is_private())
		return FALSE;
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	for (auto a_fid : pfolder_ids) {
		auto fid_val1 = a_fid.gcv();
		BOOL b_included = false;
		if (!cu_is_descendant_folder(pdb->psqlite, fid_val,
		    fid_val1, &b_included))
			return FALSE;
		if (b_included) {
			*pb_result = FALSE;
			return TRUE;
		}
	}
	snprintf(sql_string, std::size(sql_string), "SELECT search_flags FROM"
	          " folders WHERE folder_id=%llu", LLU{fid_val});
	auto pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return FALSE;
	uint32_t original_flags = pstmt.col_uint64(0);
	pstmt.finalize();
	if (search_flags & STOP_SEARCH) {
		/* EXC ignores the criteria that came with STOP_SEARCH. */
		if (original_flags == 0) {
			*pb_result = TRUE;
			return TRUE;
		}
		snprintf(sql_string, std::size(sql_string), "UPDATE folders SET "
		        "search_flags=%u WHERE folder_id=%llu",
		        (original_flags & ~RESTART_SEARCH) | STOP_SEARCH,
		        LLU{fid_val});
		if (pdb->exec(sql_string) != SQLITE_OK)
			return false;
		db_engine_cancel_populating(dir, fid_val);
		pdb->delete_dynamic(fid_val, pdb->lock_base_wr().get());
		if (sql_transact.commit() != SQLITE_OK)
			return false;
		*pb_result = TRUE;
		return TRUE;
	}
	/*
	 * Static searches are exempt because those folders do not get updated
	 * after the fact, so a restart must take a fresh snapshot.
	 */
	if (search_flags == original_flags &&
	    (search_flags & (RESTART_SEARCH | STATIC_SEARCH)) == RESTART_SEARCH &&
	    db_engine_check_populating(dir, fid_val) &&
	    sf_criteria_unchanged(*pdb, fid_val, prestriction, pfolder_ids)) {
		mlog(LV_DEBUG, "db_eng_sf: %s fid 0x%llx: identical criteria "
			"already populating, skipping rebuild", dir, LLU{fid_val});
		*pb_result = TRUE;
		return TRUE;
	}
	snprintf(sql_string, std::size(sql_string), "UPDATE folders SET search_flags=%u "
	        "WHERE folder_id=%llu", search_flags, LLU{fid_val});
	if (pdb->exec(sql_string) != SQLITE_OK)
		return false;
	if (NULL != prestriction) {
		if (!ext_push.init(tmp_buff.get(), buff_size, 0) ||
		    ext_push.p_restriction(*prestriction) != pack_result::ok)
			return false;
		snprintf(sql_string, std::size(sql_string), "UPDATE folders SET "
		          "search_criteria=? WHERE folder_id=%llu", LLU{fid_val});
		pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr)
			return false;
		sqlite3_bind_blob(pstmt, 1, ext_push.m_udata, ext_push.m_offset, SQLITE_STATIC);
		if (pstmt.step() != SQLITE_DONE)
			return false;
		pstmt.finalize();
	} else {
		if (original_flags == 0)
			return false;
		prestriction = cu_alloc<RESTRICTION>();
		if (prestriction == nullptr)
			return false;
		snprintf(sql_string, std::size(sql_string), "SELECT search_criteria FROM"
		          " folders WHERE folder_id=%llu", LLU{fid_val});
		pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr)
			return false;
		if (pstmt.step() != SQLITE_ROW)
			return false;
		ext_pull.init(sqlite3_column_blob(pstmt, 0),
			sqlite3_column_bytes(pstmt, 0), common_util_alloc, 0);
		if (ext_pull.g_restriction(deconst(prestriction)) != pack_result::ok)
			return false;
		pstmt.finalize();
	}

	std::vector<uint64_t> scope_list;
	if (pfolder_ids.size() > 0) {
		snprintf(sql_string, std::size(sql_string), "DELETE FROM search_scopes"
		        " WHERE folder_id=%llu", LLU{fid_val});
		if (pdb->exec(sql_string) != SQLITE_OK)
			return false;
		snprintf(sql_string, std::size(sql_string), "INSERT INTO "
		          "search_scopes VALUES (%llu, ?)", LLU{fid_val});
		pstmt = pdb->prep(sql_string);
		if (pstmt == nullptr)
			return false;
		auto pstmt1 = pdb->prep("SELECT COUNT(*) "
		              "FROM folders WHERE folder_id=?");
		if (pstmt1 == nullptr)
			return false;
		for (auto a_fid : pfolder_ids) {
			auto le_folder = a_fid.gcv();
			pstmt1.bind_int64(1, le_folder);
			if (pstmt1.step() != SQLITE_ROW)
				return false;
			if (0 == sqlite3_column_int64(pstmt1, 0)) {
				sqlite3_reset(pstmt);
				sqlite3_reset(pstmt1);
				continue;
			}
			scope_list.emplace_back(le_folder);
			pstmt.bind_int64(1, le_folder);
			if (pstmt.step() != SQLITE_DONE)
				return false;
			sqlite3_reset(pstmt);
			sqlite3_reset(pstmt1);
		}
	} else {
		if (original_flags == 0 ||
		    !cu_load_search_scopes(pdb->psqlite, fid_val, scope_list))
			return false;
	}

	BOOL b_update = false, b_populate = false;
	db_conn::NOTIFQ notifq;
	db_engine_cancel_populating(dir, fid_val);
	auto dbase = pdb->lock_base_wr();
	if (!folder_clear_search_folder(*pdb, cpid, fid_val, dbase.get(), notifq))
		return false;
	dbase->search_method.erase(fid_val);
	if (search_flags & RESTART_SEARCH) {
		b_populate = TRUE;
		if (!(search_flags & STATIC_SEARCH))
			b_update = TRUE;
	}
	if (b_update)
		pdb->update_dynamic(fid_val, search_flags,
			prestriction, scope_list, *dbase);
	else
		pdb->delete_dynamic(fid_val, dbase.get());
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	dg_notify(std::move(notifq));
	pstmt.finalize();
	pdb.reset();
	if (b_populate && !db_engine_enqueue_populating_criteria(dir,
	    cpid, fid_val, search_flags, prestriction, std::move(scope_list)))
		return FALSE;
	*pb_result = TRUE;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

/**
 * @username:   Identity for which to calculate permission bits
 */
BOOL exmdb_server::get_folder_perm(const char *dir, eid_t folder_id,
    const char *username, uint32_t *ppermission)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	return cu_get_folder_permission(pdb->psqlite,
	       folder_id.gcv(), username, ppermission);
}

BOOL exmdb_server::empty_folder_permission(const char *dir, eid_t folder_id)
{
	char sql_string[1024];
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	snprintf(sql_string, 1024, "DELETE FROM permissions WHERE"
	         " folder_id=%llu", LLU{folder_id.gcv()});
	if (pdb->exec(sql_string) != SQLITE_OK)
		return false;
	return sql_transact.commit() == SQLITE_OK ? TRUE : false;
}

/**
 * Adjust basic folder permissions like EXC.
 *
 * The adjustment is a convenience for users. Handing out ReadAny without
 * Visible leaves ReadAny meaningless. (Doing so would similar to chmod-644ing
 * a file in a POSIX fs, while keeping the enclosing directory on mode 0700.)
 */
static uint32_t permission_adjust(uint32_t v)
{
	if (v & frightsReadAny)
		v |= frightsVisible; /* 0x1 => 0x401 */
	if (v & frightsEditAny)
		v |= frightsEditOwned; /* 0x20 => 0x28 */
	if (v & frightsDeleteAny)
		v |= frightsDeleteOwned; /* 0x40 => 0x50 */
	if (v & frightsOwner)
		v |= frightsVisible | frightsContact; /* 0x100 => 0x500 */
	return v;
}

static bool ufp_add(const TPROPVAL_ARRAY &propvals, db_conn &db,
    uint64_t fid_val, xstmt &pstmt) try
{
	auto bin = propvals.get<const BINARY>(PR_ENTRYID);
	std::string ustg;
	const char *username = nullptr;
	if (bin != nullptr) {
		if (cvt_entryid_to_smtpaddr(*bin, g_exmdb_org_name,
		    mysql_adaptor_userid_to_name, ustg) != ecSuccess)
			return true;
		username = ustg.c_str();
	} else {
		username = propvals.get<const char>(PR_SMTP_ADDRESS);
		if (username == nullptr)
			return true;
	}
	auto num = propvals.get<const uint32_t>(PR_MEMBER_RIGHTS);
	if (num == nullptr)
		return true;
	auto permission = permission_adjust(*num);
	/*
	 * EXC2019 does REPLACE. So I guess that is our excuse for doing the
	 * same, even if it overwrites preexisting permissions.
	 */
	if (NULL == pstmt) {
		char sql_string[128];
		snprintf(sql_string, std::size(sql_string), "REPLACE INTO permissions"
					" (folder_id, username, permission) VALUES"
					" (%llu, ?, ?)", LLU{fid_val});
		pstmt = db.prep(sql_string);
		if (pstmt == nullptr)
			return false;
	}
	sqlite3_bind_text(pstmt, 1, username, -1, SQLITE_STATIC);
	sqlite3_bind_int64(pstmt, 2, permission);
	if (pstmt.step() != SQLITE_DONE)
		return false;
	sqlite3_reset(pstmt);
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static bool ufp_modify(const TPROPVAL_ARRAY &propvals, db_conn &db,
    uint64_t fid_val)
{
	auto snum = propvals.get<const int64_t>(PR_MEMBER_ID);
	if (snum == nullptr)
		return true;
	auto member_id = *snum;
	if (member_id == MEMBER_ID_DEFAULT || member_id == MEMBER_ID_ANONYMOUS) {
		char sql_string[128];
		snprintf(sql_string, std::size(sql_string), "SELECT member_id "
			"FROM permissions WHERE folder_id=%llu AND "
			"username=?", LLU{fid_val});
		auto pstmt1 = db.prep(sql_string);
		if (pstmt1 == nullptr)
			return false;
		auto uname = member_id == MEMBER_ID_DEFAULT ? "default" : "";
		pstmt1.bind_text(1, uname);
		if (pstmt1.step() != SQLITE_ROW) {
			pstmt1.finalize();
			snprintf(sql_string, std::size(sql_string), "SELECT config_value "
				"FROM configurations WHERE config_id=%d",
				member_id == MEMBER_ID_DEFAULT ?
				CONFIG_ID_DEFAULT_PERMISSION : CONFIG_ID_ANONYMOUS_PERMISSION);
			pstmt1 = db.prep(sql_string);
			if (pstmt1 == nullptr)
				return false;
			uint32_t permission = rightsNone;
			if (pstmt1.step() == SQLITE_ROW)
				permission = sqlite3_column_int64(pstmt1, 0);
			pstmt1.finalize();
			snprintf(sql_string, std::size(sql_string), "INSERT INTO permissions"
						" (folder_id, username, permission) VALUES"
						" (%llu, ?, ?)", LLU{fid_val});
			pstmt1 = db.prep(sql_string);
			if (pstmt1 == nullptr)
				return false;
			sqlite3_bind_text(pstmt1, 1, uname, -1, SQLITE_STATIC);
			sqlite3_bind_int64(pstmt1, 2, permission);
			if (pstmt1.step() != SQLITE_DONE)
				return false;
			member_id = sqlite3_last_insert_rowid(db.psqlite);
		} else {
			member_id = sqlite3_column_int64(pstmt1, 0);
		}
		pstmt1.finalize();
	}
	char sql_string[128];
	snprintf(sql_string, std::size(sql_string), "SELECT folder_id FROM"
	         " permissions WHERE member_id=%lld", LLD{member_id});
	auto pstmt1 = db.prep(sql_string);
	if (pstmt1 == nullptr)
		return false;
	if (pstmt1.step() != SQLITE_ROW ||
	    gx_sql_col_uint64(pstmt1, 0) != fid_val)
		return true;
	pstmt1.finalize();
	auto num = propvals.get<const uint32_t>(PR_MEMBER_RIGHTS);
	if (num == nullptr)
		return true;
	auto permission = permission_adjust(*num);
	snprintf(sql_string, std::size(sql_string), "UPDATE permissions SET permission=%u"
	         " WHERE member_id=%lld", permission, LLD{member_id});
	if (db.exec(sql_string) != SQLITE_OK)
		return false;
	return true;
}

static bool ufp_remove(const TPROPVAL_ARRAY &propvals, db_conn &db,
    uint64_t fid_val)
{
	auto member_id = propvals.get<const int64_t>(PR_MEMBER_ID);
	if (member_id == nullptr)
		return true;
	if (*member_id == MEMBER_ID_DEFAULT) {
		char sql_string[128];
		snprintf(sql_string, std::size(sql_string), "DELETE FROM permissions WHERE "
			"folder_id=%llu and username=\"default\"", LLU{fid_val});
		if (db.exec(sql_string) != SQLITE_OK)
			return false;
	} else if (*member_id == MEMBER_ID_ANONYMOUS) {
		char sql_string[128];
		snprintf(sql_string, std::size(sql_string), "DELETE FROM permissions WHERE "
			"folder_id=%llu and username=\"\"", LLU{fid_val});
		if (db.exec(sql_string) != SQLITE_OK)
			return false;
	} else {
		char sql_string[128];
		snprintf(sql_string, std::size(sql_string), "SELECT folder_id FROM"
			  " permissions WHERE member_id=%lld", LLD{*member_id});
		auto pstmt1 = db.prep(sql_string);
		if (pstmt1 == nullptr)
			return false;
		if (pstmt1.step() != SQLITE_ROW ||
		    gx_sql_col_uint64(pstmt1, 0) != fid_val)
			return true;
		pstmt1.finalize();
		snprintf(sql_string, std::size(sql_string), "DELETE FROM permissions"
			" WHERE member_id=%lld", LLD{*member_id});
		if (db.exec(sql_string) != SQLITE_OK)
			return false;
	}
	return true;
}

/**
 * @b_freebusy: Indicates that the client is in charge of FB bits.
 *
 * [After updating the database, update the table too!]
 */
BOOL exmdb_server::update_folder_permission(const char *dir, eid_t folder_id,
    BOOL unused_and_ignored, uint16_t count, const PERMISSION_DATA *prow)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	xstmt pstmt;
	for (unsigned int i = 0; i < count; ++i) {
		bool ret = true;
		switch (prow[i].flags) {
		case ROW_ADD:
			ret = ufp_add(prow[i].propvals, *pdb, fid_val, pstmt);
			break;
		case ROW_MODIFY:
			ret = ufp_modify(prow[i].propvals, *pdb, fid_val);
			break;
		case ROW_REMOVE:
			ret = ufp_remove(prow[i].propvals, *pdb, fid_val);
			break;
		}
		if (!ret)
			return false;
	}
	pstmt.finalize();
	return sql_transact.commit() == SQLITE_OK ? TRUE : false;
}

BOOL exmdb_server::empty_folder_rule(const char *dir, eid_t folder_id)
{
	char sql_string[1024];
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	snprintf(sql_string, 1024, "DELETE FROM rules WHERE "
	         "folder_id=%llu", LLU{folder_id.gcv()});
	if (pdb->exec(sql_string) != SQLITE_OK)
		return false;
	return sql_transact.commit() == SQLITE_OK ? TRUE : false;
}

/* after updating the database, update the table too! */
BOOL exmdb_server::update_folder_rule(const char *dir, eid_t folder_id,
    uint16_t count, const RULE_DATA *prow, BOOL *pb_exceed) try
{
	EXT_PUSH ext_push;
	char sql_string[256];
	static constexpr size_t bigbufsiz = 256 << 10;
	auto action_buff = std::make_unique<char[]>(bigbufsiz);
	auto condition_buff = std::make_unique<char[]>(bigbufsiz);
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	snprintf(sql_string, std::size(sql_string), "SELECT count(*) "
	          "FROM rules WHERE folder_id=%llu", LLU{fid_val});
	auto pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return FALSE;
	size_t rule_count = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();
	*pb_exceed = FALSE;
	for (unsigned int i = 0; i < count; ++i) {
		switch (prow[i].flags) {
		case ROW_ADD: {
			if (rule_count >= g_max_rule_num) {
				*pb_exceed = TRUE;
				return TRUE;
			}
			auto pname = prow[i].propvals.get<const char>(PR_RULE_NAME);
			auto pprovider = prow[i].propvals.get<const char>(PR_RULE_PROVIDER);
			if (pprovider == nullptr)
				continue;
			uint32_t seq_id;
			auto num = prow[i].propvals.get<const uint32_t>(PR_RULE_SEQUENCE);
			if (num == nullptr) {
				snprintf(sql_string, std::size(sql_string), "SELECT max(sequence)"
				          " FROM rules WHERE folder_id=%llu", LLU{fid_val});
				auto pstmt1 = pdb->prep(sql_string);
				if (pstmt1 == nullptr)
					continue;
				seq_id = pstmt1.step() != SQLITE_ROW ? 0 :
				         sqlite3_column_int64(pstmt1, 0);
				pstmt1.finalize();
				seq_id ++;
			} else {
				seq_id = *num;
			}
			num = prow[i].propvals.get<uint32_t>(PR_RULE_STATE);
			uint32_t state = num == nullptr ? 0 : *num;
			auto plevel = prow[i].propvals.get<const uint32_t>(PR_RULE_LEVEL);
			auto puser_flags = prow[i].propvals.get<const uint32_t>(PR_RULE_USER_FLAGS);
			auto pprovider_bin = prow[i].propvals.get<const BINARY>(PR_RULE_PROVIDER_DATA);
			auto pcondition = prow[i].propvals.get<RESTRICTION>(PR_RULE_CONDITION);
			if (pcondition == nullptr)
				continue;
			if (!ext_push.init(condition_buff.get(), bigbufsiz, 0) ||
			    ext_push.p_restriction(*pcondition) != pack_result::ok)
				return false;
			int condition_len = ext_push.m_offset;
			auto paction = prow[i].propvals.get<RULE_ACTIONS>(PR_RULE_ACTIONS);
			if (paction == nullptr)
				continue;
			if (!ext_push.init(action_buff.get(), bigbufsiz, 0) ||
			    ext_push.p_rule_actions(*paction) != pack_result::ok)
				return false;
			int action_len = ext_push.m_offset;
			if (NULL == pstmt) {
				snprintf(sql_string, std::size(sql_string), "INSERT INTO rules "
					"(name, provider, sequence, state, level, user_flags,"
					" provider_data, condition, actions, folder_id) VALUES"
					" (?, ?, ?, ?, ?, ?, ?, ?, ?, %llu)", LLU{fid_val});
				pstmt = pdb->prep(sql_string);
				if (pstmt == nullptr)
					return false;
			}
			if (pname != nullptr)
				sqlite3_bind_text(pstmt, 1, pname, -1, SQLITE_STATIC);
			else
				sqlite3_bind_null(pstmt, 1);
			sqlite3_bind_text(pstmt, 2, pprovider, -1, SQLITE_STATIC);
			sqlite3_bind_int64(pstmt, 3, seq_id);
			sqlite3_bind_int64(pstmt, 4, state);
			sqlite3_bind_int64(pstmt, 5, plevel != nullptr ? *plevel : 0);
			if (puser_flags != nullptr)
				sqlite3_bind_int64(pstmt, 6, *puser_flags);
			else
				sqlite3_bind_null(pstmt, 6);
			if (pprovider_bin != nullptr && pprovider_bin->cb > 0)
				sqlite3_bind_blob(pstmt, 7, pprovider_bin->pb,
					pprovider_bin->cb, SQLITE_STATIC);
			else
				sqlite3_bind_null(pstmt, 7);
			sqlite3_bind_blob(pstmt, 8, condition_buff.get(),
				condition_len, SQLITE_STATIC);
			sqlite3_bind_blob(pstmt, 9, action_buff.get(),
				action_len, SQLITE_STATIC);
			if (pstmt.step() != SQLITE_DONE)
				return false;
			sqlite3_reset(pstmt);
			++rule_count;
			break;
		}
		case ROW_MODIFY: {
			auto lnum = prow[i].propvals.get<const eid_t>(PR_RULE_ID);
			if (lnum == nullptr)
				continue;
			auto rule_id = lnum->gcv();
			snprintf(sql_string, std::size(sql_string), "SELECT folder_id "
			          "FROM rules WHERE rule_id=%llu", LLU{rule_id});
			auto pstmt1 = pdb->prep(sql_string);
			if (pstmt1 == nullptr)
				return false;
			if (pstmt1.step() != SQLITE_ROW ||
			    gx_sql_col_uint64(pstmt1, 0) != fid_val)
				continue;
			pstmt1.finalize();
			auto pprovider = prow[i].propvals.get<const char>(PR_RULE_PROVIDER);
			if (NULL != pprovider) {
				snprintf(sql_string, std::size(sql_string), "UPDATE rules SET"
				          " provider=? WHERE rule_id=%llu", LLU{rule_id});
				pstmt1 = pdb->prep(sql_string);
				if (pstmt1 == nullptr)
					return false;
				sqlite3_bind_text(pstmt1, 1, pprovider, -1, SQLITE_STATIC);
				if (pstmt1.step() != SQLITE_DONE)
					return false;
				pstmt1.finalize();
			}
			auto pname = prow[i].propvals.get<const char>(PR_RULE_NAME);
			if (pname != nullptr) {
				snprintf(sql_string, std::size(sql_string), "UPDATE rules SET"
				          " name=? WHERE rule_id=%llu", LLU{rule_id});
				pstmt1 = pdb->prep(sql_string);
				if (pstmt1 == nullptr)
					return false;
				sqlite3_bind_text(pstmt1, 1, pname, -1, SQLITE_STATIC);
				if (pstmt1.step() != SQLITE_DONE)
					return false;
				pstmt1.finalize();
			}
			auto num = prow[i].propvals.get<const uint32_t>(PR_RULE_SEQUENCE);
			if (num != nullptr) {
				snprintf(sql_string, std::size(sql_string), "UPDATE rules SET sequence=%u"
				        " WHERE rule_id=%llu", *num, LLU{rule_id});
				if (pdb->exec(sql_string) != SQLITE_OK)
					return false;
			}
			num = prow[i].propvals.get<uint32_t>(PR_RULE_STATE);
			if (num != nullptr) {
				snprintf(sql_string, std::size(sql_string), "UPDATE rules SET state=%u"
				        " WHERE rule_id=%llu", *num, LLU{rule_id});
				if (pdb->exec(sql_string) != SQLITE_OK)
					return false;
			}
			auto plevel = prow[i].propvals.get<uint32_t>(PR_RULE_LEVEL);
			if (NULL != plevel) {
				snprintf(sql_string, std::size(sql_string), "UPDATE rules SET level=%u"
				        " WHERE rule_id=%llu", *plevel, LLU{rule_id});
				if (pdb->exec(sql_string) != SQLITE_OK)
					return false;
			}
			auto puser_flags = prow[i].propvals.get<uint32_t>(PR_RULE_USER_FLAGS);
			if (NULL != puser_flags) {
				snprintf(sql_string, std::size(sql_string), "UPDATE rules SET user_flags=%u"
				        " WHERE rule_id=%llu", *puser_flags, LLU{rule_id});
				if (pdb->exec(sql_string) != SQLITE_OK)
					return false;
			}
			auto pprovider_bin = prow[i].propvals.get<BINARY>(PR_RULE_PROVIDER_DATA);
			if (NULL != pprovider_bin) {
				snprintf(sql_string, std::size(sql_string), "UPDATE rules SET "
				          "provider_data=? WHERE rule_id=%llu", LLU{rule_id});
				pstmt1 = pdb->prep(sql_string);
				if (pstmt1 == nullptr)
					return false;
				sqlite3_bind_blob(pstmt1, 1, pprovider_bin->pb,
						pprovider_bin->cb, SQLITE_STATIC);
				if (pstmt1.step() != SQLITE_DONE)
					return false;
				pstmt1.finalize();
			}
			auto pcondition = prow[i].propvals.get<RESTRICTION>(PR_RULE_CONDITION);
			if (NULL != pcondition) {
				if (!ext_push.init(condition_buff.get(), bigbufsiz, 0) ||
				    ext_push.p_restriction(*pcondition) != pack_result::ok)
					return false;
				int condition_len = ext_push.m_offset;
				snprintf(sql_string, std::size(sql_string), "UPDATE rules SET "
				          "condition=? WHERE rule_id=%llu", LLU{rule_id});
				pstmt1 = pdb->prep(sql_string);
				if (pstmt1 == nullptr)
					return false;
				sqlite3_bind_blob(pstmt1, 1, condition_buff.get(),
						condition_len, SQLITE_STATIC);
				if (pstmt1.step() != SQLITE_DONE)
					return false;
				pstmt1.finalize();
			}
			auto paction = prow[i].propvals.get<RULE_ACTIONS>(PR_RULE_ACTIONS);
			if (NULL != paction) {
				if (!ext_push.init(action_buff.get(), bigbufsiz, 0) ||
				    ext_push.p_rule_actions(*paction) != pack_result::ok)
					return false;
				int action_len = ext_push.m_offset;
				snprintf(sql_string, std::size(sql_string), "UPDATE rules SET "
				          "actions=? WHERE rule_id=%llu", LLU{rule_id});
				pstmt1 = pdb->prep(sql_string);
				if (pstmt1 == nullptr)
					return false;
				sqlite3_bind_blob(pstmt1, 1, action_buff.get(),
						action_len, SQLITE_STATIC);
				if (pstmt1.step() != SQLITE_DONE)
					return false;
				pstmt1.finalize();
			}
			break;
		}
		case ROW_REMOVE: {
			auto lnum = prow[i].propvals.get<const eid_t>(PR_RULE_ID);
			if (lnum == nullptr)
				continue;
			auto rule_id = lnum->gcv();
			snprintf(sql_string, std::size(sql_string), "SELECT folder_id "
			          "FROM rules WHERE rule_id=%llu", LLU{rule_id});
			auto pstmt1 = pdb->prep(sql_string);
			if (pstmt1 == nullptr)
				return false;
			if (pstmt1.step() != SQLITE_ROW ||
			    gx_sql_col_uint64(pstmt1, 0) != fid_val)
				continue;
			pstmt1.finalize();
			snprintf(sql_string, std::size(sql_string), "DELETE FROM rules"
			        " WHERE rule_id=%llu", LLU{rule_id});
			if (pdb->exec(sql_string) != SQLITE_OK)
				return false;
			if (rule_count > 0)
				--rule_count;
			break;
		}
		}
	}
	return sql_transact.commit() == SQLITE_OK ? TRUE : false;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

/**
 * @username:   Used for retrieving public store readstates
 *
 * Function only usable for public stores.
 */
BOOL exmdb_server::get_public_folder_unread_count(const char *dir,
    const char *username, eid_t folder_id, uint32_t *pcount) try
{
	if (exmdb_server::is_private())
		return FALSE;
	if (exmdb_pf_read_states <= 1) {
		*pcount = 0;
		return TRUE;
	}
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	/*
	 * cu_folder_counts may start multiple queries in some cases, use
	 * transaction to keep them consistent.
	 */
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	exmdb_server::set_public_username(username);
	auto cl_0 = HX::make_scope_exit([&]() { exmdb_server::set_public_username(nullptr); });
	*pcount = cu_folder_counts(pdb->psqlite, folder_id.gcv()).second;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}
