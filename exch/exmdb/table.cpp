// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021-2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iconv.h>
#include <list>
#include <map>
#include <optional>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>
#include <fmt/format.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <gromox/database.h>
#include <gromox/exmdb_common_util.hpp>
#include <gromox/exmdb_server.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/flat_set.hpp>
#include <gromox/fileio.h>
#include <gromox/mapidefs.h>
#include <gromox/propval.hpp>
#include <gromox/restriction.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/sortorder_set.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>
#include "db_engine.hpp"
#include "fts.hpp"
#include "parser.hpp"

using LLU = unsigned long long;
using namespace gromox;

namespace {

enum { TLC_EXTREMUM = false, TLC_LEAF = true };

struct condition_node {
	proptag_t proptag;
	void *pvalue;
};

struct CONTENT_ROW_PARAM {
	const db_conn &db;
	cpid_t cpid;
	sqlite3 *psqlite;
	sqlite3_stmt *pstmt;
	sqlite3_stmt *pstmt1;
	sqlite3_stmt *pstmt2;
	uint64_t folder_id;
	uint64_t inst_id;
	int row_type;
	const SORTORDER_SET *psorts;
	proptag_t instance_tag, extremum_tag;
};

struct HIERARCHY_ROW_PARAM {
	const db_conn &db;
	cpid_t cpid;
	sqlite3 *psqlite;
	sqlite3_stmt *pstmt;
	uint64_t folder_id;
};

}

using TABLE_GET_ROW_PROPERTY = bool (*)(const void *, uint32_t, void **);

static bool table_sum_table_count(db_conn &db, uint32_t table_id, uint32_t *prows)
{
	char sql_string[128];
	
	snprintf(sql_string, std::size(sql_string), "SELECT "
			"count(idx) FROM t%u", table_id);
	auto pstmt = db.eph_prep(sql_string);
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return FALSE;
	*prows = sqlite3_column_int64(pstmt, 0);
	return TRUE;
}

/**
 * @username:   Used for retrieving public store readstates
 */
static uint32_t table_sum_hierarchy(const db_conn &db,
	uint64_t folder_id, const char *username, BOOL b_depth) try
{
	auto &psqlite = db.psqlite;
	if (username == STORE_OWNER_GRANTED && b_depth)
		return cu_fld_count_subfolders(db, folder_id);
	if (username == STORE_OWNER_GRANTED) {
		char sql_string[128];
		snprintf(sql_string, std::size(sql_string), "SELECT count(*) FROM"
		          " folders WHERE parent_id=%llu", LLU{folder_id});
		auto pstmt = gx_sql_prep(psqlite, sql_string);
		if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
			return 0;
		return sqlite3_column_int64(pstmt, 0);
	}
	auto pstmt = gx_sql_prep(psqlite, "SELECT folder_id FROM folders "
	             "WHERE parent_id=?");
	if (pstmt == nullptr)
		return 0;
	uint32_t count = 0;
	std::vector<uint64_t> todo;
	auto parent = folder_id;
	while (true) {
		pstmt.bind_int64(1, parent);
		while (pstmt.step() == SQLITE_ROW) {
			auto fid = pstmt.col_uint64(0);
			uint32_t permission;
			if (fid == folder_id ||
			    !cu_get_folder_permission(psqlite, fid, username, &permission) ||
			    !(permission & (frightsReadAny | frightsVisible | frightsOwner)))
				continue;
			++count;
			if (b_depth)
				todo.push_back(fid);
		}
		pstmt.reset();
		if (todo.empty())
			return count;
		parent = todo.back();
		todo.pop_back();
	}
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return 0;
}

/**
 * @username:   Used for retrieving public store readstates
 */
static bool table_load_hierarchy(const db_conn &db,
	uint64_t folder_id, const char *username, uint8_t table_flags,
	const RESTRICTION *prestriction, sqlite3_stmt *pstmt,
	uint32_t *prow_count) try
{
	auto &psqlite = db.psqlite;
	auto pstmt1 = gx_sql_prep(psqlite, "SELECT folder_id FROM folders "
	              "WHERE parent_id=? AND is_deleted=?");
	if (pstmt1 == nullptr)
		return FALSE;
	pstmt1.bind_int64(2, !!(table_flags & TABLE_FLAG_SOFTDELETES));
	std::vector<std::pair<uint64_t, int>> todo;
	auto push_children = [&](uint64_t parent, int depth) {
		auto mark = todo.size();
		pstmt1.bind_int64(1, parent);
		while (pstmt1.step() == SQLITE_ROW) {
			auto fid = pstmt1.col_uint64(0);
			/* A parent loop can only return through @folder_id */
			if (fid != folder_id)
				todo.emplace_back(fid, depth);
		}
		pstmt1.reset();
		std::reverse(todo.begin() + mark, todo.end());
	};
	push_children(folder_id, 1);
	while (!todo.empty()) {
		auto [folder_id1, depth] = todo.back();
		todo.pop_back();
		uint32_t permission;
		if (username != STORE_OWNER_GRANTED &&
		    (!cu_get_folder_permission(psqlite, folder_id1,
		    username, &permission) ||
		    !(permission & (frightsReadAny | frightsVisible | frightsOwner))))
			continue;
		if (prestriction == nullptr ||
		    cu_eval_folder_restriction(db, folder_id1, prestriction)) {
			sqlite3_bind_int64(pstmt, 1, folder_id1);
			sqlite3_bind_int64(pstmt, 2, depth);
			if (gx_sql_step(pstmt) != SQLITE_DONE)
				return FALSE;
			(*prow_count) ++;
			sqlite3_reset(pstmt);
		}
		if (table_flags & TABLE_FLAG_DEPTH)
			push_children(folder_id1, depth + 1);
	}
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

/**
 * @username:   Used for retrieving public store readstates
 */
BOOL exmdb_server::sum_hierarchy(const char *dir, eid_t folder_id,
    const char *username, BOOL b_depth, uint32_t *pcount)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	*pcount = table_sum_hierarchy(*pdb, fid_val, username, b_depth);
	return TRUE;
}
	
/**
 * @username:   Used for retrieving public store readstates
 */
BOOL exmdb_server::load_hierarchy_table(const char *dir, eid_t folder_id,
    const char *username, uint8_t table_flags, const RESTRICTION *prestriction,
    uint32_t *ptable_id, uint32_t *prow_count) try
{
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto table_id = pdb->alloc_handle_id();
	if (table_id == 0)
		return false;
	if (!exmdb_server::is_private())
		exmdb_server::set_public_username(username);
	auto cl_0 = HX::make_scope_exit([]() STATIC_IN_CXX23 { exmdb_server::set_public_username(nullptr); });
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	auto table_transact = gx_sql_begin(pdb->m_sqlite_eph, txn_mode::write);
	if (!table_transact)
		return false;
	snprintf(sql_string, std::size(sql_string), "CREATE TABLE t%u "
		"(idx INTEGER PRIMARY KEY AUTOINCREMENT, "
		"folder_id INTEGER UNIQUE NOT NULL, "
		"depth INTEGER NOT NULL)", table_id);
	if (pdb->eph_exec(sql_string) != SQLITE_OK)
		return FALSE;

	std::list<table_node> holder;
	auto ptnode = &holder.emplace_back();
	ptnode->table_id = table_id;
	auto remote_id = exmdb_server::get_remote_id();
	if (NULL != remote_id) {
		ptnode->remote_id = strdup(remote_id);
		if (ptnode->remote_id == nullptr)
			return FALSE;
	}
	ptnode->type = table_type::hierarchy;
	ptnode->folder_id = fid_val;
	ptnode->table_flags = table_flags;
	if (table_flags & TABLE_FLAG_SUPPRESSNOTIFICATIONS) {
		/*
		 * XXX: Because of how get_handle is implemented,
		 * suppression only works for EMSMDB LPC.
		 */
		auto phandle_guid = exmdb_server::get_handle();
		if (phandle_guid == nullptr)
			memset(&ptnode->handle_guid, 0, sizeof(GUID));
		else
			ptnode->handle_guid = *phandle_guid;
	}
	if (NULL != prestriction) {
		ptnode->prestriction = prestriction->dup();
		if (ptnode->prestriction == nullptr)
			return FALSE;
	}
	snprintf(sql_string, std::size(sql_string), "INSERT INTO t%u (folder_id,"
					" depth) VALUES (?, ?)", ptnode->table_id);
	auto pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	*prow_count = 0;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	if (!table_load_hierarchy(*pdb, fid_val, username, table_flags,
	    prestriction, pstmt, prow_count))
		return FALSE;
	sql_transact = xtransaction();
	pstmt.finalize();
	if (table_transact.commit() != SQLITE_OK)
		return false;
	*ptable_id = ptnode->table_id;
	auto dbase = pdb->lock_base_wr();
	dbase->tables.table_list.splice(dbase->tables.table_list.end(), std::move(holder));
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

BOOL exmdb_server::sum_content(const char *dir, eid_t folder_id,
	BOOL b_fai, BOOL b_deleted, uint32_t *pcount)
{
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	snprintf(sql_string, std::size(sql_string), "SELECT count(*)"
	         " FROM messages WHERE parent_fid=%llu AND "
	         "(is_associated=%u AND is_deleted=%u)",
	         LLU{fid_val}, !!b_fai, !!b_deleted);
	auto pstmt = pdb->prep(sql_string);
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return FALSE;
	*pcount = sqlite3_column_int64(pstmt, 0);
	return TRUE;
}

/* Sort criteria a content table may carry; psort[] is indexed by category depth. */
static constexpr size_t gct_max_sorts = 16;

static std::string table_cond_to_where(const std::vector<condition_node> &list)
{
	std::string w;
	for (const auto &cnode : list) {
		if (w.empty())
			w = "WHERE ";
		else
			w += " AND ";
		if (cnode.pvalue == nullptr)
			w += fmt::format("v{:x} IS NULL", cnode.proptag);
		else
			w += fmt::format("v{:x}=?", cnode.proptag);
	}
	return w;
}

static std::string tlc_make_query_leaf(const SORTORDER_SET &sset,
    unsigned int depth, std::string &&where, proptag_t tag, bool multi)
{
	std::string qstr;
	if (multi)
		qstr = fmt::format("SELECT message_id, read_state, "
		       "inst_num, v{:x} FROM stbl {}", tag, std::move(where));
	else
		qstr = fmt::format("SELECT message_id, read_state, "
		       "inst_num FROM stbl {}", std::move(where));
	bool b_ord = false;
	for (unsigned int i = sset.ccategories; i < sset.count; ++i) {
		const auto &sort = sset.psort[i];
		auto ctag = PROP_TAG(sort.type, sort.propid);
		if (tablesort_is_minmax(sort.table_sort))
			continue;
		auto ord = sort.table_sort == TABLE_SORT_ASCEND ? " ASC" : " DESC";
		if (!b_ord) {
			qstr += fmt::format(" ORDER BY v{:x} {}", ctag, ord);
			b_ord = true;
		} else {
			qstr += fmt::format(", v{:x} {}", ctag, ord);
		}
	}
	/*
	 * For an uncategorized table, break ties on message_id (in the
	 * primary sort direction) so a reload reproduces the order
	 * that the live-insert notification path builds; otherwise
	 * same-key rows can appear reordered/duplicated in online-mode
	 * clients.
	 */
	if (b_ord && sset.ccategories == 0) {
		auto ord = sset.psort[0].table_sort == TABLE_SORT_ASCEND ? " ASC" : " DESC";
		qstr += fmt::format(", message_id {}", ord);
	}
	return qstr;
}

static std::string tlc_make_query_ext(const SORTORDER_SET &sset,
    unsigned int depth, std::string &&where, proptag_t tag, bool extremum)
{
	std::string qstr;
	if (extremum) {
		const auto &sort1 = sset.psort[depth+1];
		auto tag1 = PROP_TAG(sort1.type, sort1.propid);
		auto agg = sort1.table_sort == TABLE_SORT_MAXIMUM_CATEGORY ? "MAX" : "MIN";
		qstr = fmt::format("SELECT v{:x}, COUNT(*), {}(v{:x}) AS max_field, "
		       "SUM(read_state=0) FROM stbl {} GROUP BY v{:x} ORDER BY max_field",
		       tag, agg, tag1, std::move(where), tag);
	} else {
		qstr = fmt::format("SELECT v{:x}, COUNT(*), NULL, SUM(read_state=0) "
		       "FROM stbl {} GROUP BY v{:x} ORDER BY v{:x}",
		       tag, where, tag, tag);
	}
	qstr += sset.psort[depth].table_sort == TABLE_SORT_ASCEND ? " ASC" : " DESC";
	return qstr;
}

/**
 * The per-category queries only vary with the recursion depth, with whether
 * this is the message level, and with which of the enclosing category values
 * are NULL (those are inlined into the WHERE clause rather than bound). A
 * table with many categories therefore reuses the same handful of statements,
 * and the query text need only be built when one is missing.
 */
using tlc_stmt_cache = std::map<uint64_t, xstmt>;

static uint64_t tlc_stmt_key(const std::vector<condition_node> &cond_list,
    int depth, bool leaf)
{
	static_assert(gct_max_sorts <= 64,
		"nullmask below is a uint64_t, one bit per category depth");
	uint64_t nullmask = 0;
	size_t i = 0;
	for (const auto &cnode : cond_list) {
		if (cnode.pvalue == nullptr)
			nullmask |= static_cast<uint64_t>(1) << i;
		++i;
	}
	return nullmask << 16 | static_cast<uint64_t>(depth) << 1 | !!leaf;
}

static sqlite3_stmt *tlc_prep(tlc_stmt_cache &cache, sqlite3 *psqlite,
    uint64_t key, const SORTORDER_SET &sort, unsigned int depth,
    const std::vector<condition_node> &cond_list, proptag_t tag,
    bool leaf, bool special)
{
	auto iter = cache.find(key);
	if (iter != cache.end()) {
		sqlite3_reset(iter->second);
		return iter->second;
	}
	auto where = table_cond_to_where(cond_list);
	auto qstr = leaf ? tlc_make_query_leaf(sort, depth, std::move(where), tag, special) :
	            tlc_make_query_ext(sort, depth, std::move(where), tag, special);
	auto stmt = gx_sql_prep(psqlite, std::move(qstr));
	if (stmt == nullptr)
		return nullptr;
	return cache.emplace(key, std::move(stmt)).first->second;
}

static bool table_load_content_leaf(db_conn &db, sqlite3 *psqlite,
    const SORTORDER_SET *psorts, int depth, uint64_t parent_id,
    std::vector<condition_node> &cond_list, sqlite3_stmt *pstmt_insert,
    uint32_t *pheader_id, tlc_stmt_cache &stmt_cache) try
{
	proptag_t tmp_proptag{};
	int multi_index = -1;
	int64_t prev_id = -parent_id;

	for (unsigned int i = 0; i < psorts->count; ++i) {
		if ((psorts->psort[i].type & MVI_FLAG) == MVI_FLAG) {
			tmp_proptag = PROP_TAG(psorts->psort[i].type, psorts->psort[i].propid);
			multi_index = i;
			break;
		}
	}
	auto pstmt = tlc_prep(stmt_cache, psqlite,
		     tlc_stmt_key(cond_list, depth, TLC_LEAF),
		     *psorts, depth, cond_list, tmp_proptag,
		     TLC_LEAF, multi_index != -1);
	if (pstmt == nullptr)
		return FALSE;
	int bind_index = 1;
	size_t i = 0;
	for (const auto &cond : cond_list) {
		if (cond.pvalue == nullptr) {
			++i;
			continue;
		}
		proptype_t type = psorts->psort[i].type & ~MVI_FLAG;
		if (!common_util_bind_sqlite_statement(pstmt,
		    bind_index, type, cond.pvalue))
			return FALSE;
		bind_index++;
		++i;
	}
	while (gx_sql_step(pstmt) == SQLITE_ROW) {
		if (psorts->ccategories <= 0) {
			sqlite3_bind_null(pstmt_insert, 9);
			/* the row_id this row is expected to get */
			sqlite3_bind_int64(pstmt_insert, 12, prev_id + 1);
		} else if (0 == sqlite3_column_int64(pstmt, 1)) {
			/* unread(0) in extremum for message row */
			sqlite3_bind_int64(pstmt_insert, 9, 0);
		} else {
			/* read(1) in extremum for message row */
			sqlite3_bind_int64(pstmt_insert, 9, 1);
		}
		sqlite3_bind_int64(pstmt_insert, 1,
			sqlite3_column_int64(pstmt, 0));
		sqlite3_bind_int64(pstmt_insert, 2, CONTENT_ROW_MESSAGE);
		sqlite3_bind_null(pstmt_insert, 3);
		sqlite3_bind_int64(pstmt_insert, 4, parent_id);
		sqlite3_bind_int64(pstmt_insert, 5, depth);
		sqlite3_bind_null(pstmt_insert, 6);
		if (-1 != multi_index) {
			sqlite3_bind_int64(pstmt_insert, 7,
				sqlite3_column_int64(pstmt, 2));
			proptype_t type = psorts->psort[multi_index].type & ~MVI_FLAG;
			auto pvalue = common_util_column_sqlite_statement(pstmt, 3, type);
			if (pvalue == nullptr)
				sqlite3_bind_null(pstmt_insert, 8);
			else if (!common_util_bind_sqlite_statement(pstmt_insert,
			    8, type, pvalue))
				return FALSE;
		} else {
			sqlite3_bind_int64(pstmt_insert, 7, 0);
			sqlite3_bind_null(pstmt_insert, 8);
		}
		sqlite3_bind_int64(pstmt_insert, 10, prev_id);
		/* unread only applies to header rows */
		sqlite3_bind_null(pstmt_insert, 11);
		if (gx_sql_step(pstmt_insert) != SQLITE_DONE)
			return FALSE;
		prev_id = sqlite3_last_insert_rowid(db.m_sqlite_eph);
		sqlite3_reset(pstmt_insert);
	}
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static bool table_load_content(db_conn &db, sqlite3 *psqlite,
	const SORTORDER_SET *psorts, int depth, uint64_t parent_id,
    std::vector<condition_node> &cond_list, sqlite3_stmt *pstmt_insert,
	uint32_t *pheader_id, tlc_stmt_cache &stmt_cache) try
{
	if (depth == psorts->ccategories)
		return table_load_content_leaf(db, psqlite, psorts, depth,
		       parent_id, cond_list, pstmt_insert, pheader_id,
		       stmt_cache);

	auto tmp_proptag = PROP_TAG(psorts->psort[depth].type, psorts->psort[depth].propid);
	bool b_extremum = depth == psorts->ccategories - 1 &&
	             psorts->count > psorts->ccategories &&
	             tablesort_is_minmax(psorts->psort[depth+1].table_sort);
	auto pstmt = tlc_prep(stmt_cache, psqlite,
	             tlc_stmt_key(cond_list, depth, TLC_EXTREMUM),
	             *psorts, depth, cond_list, tmp_proptag,
	             TLC_EXTREMUM, b_extremum);
	if (pstmt == nullptr)
		return FALSE;
	int bind_index = 1;
	size_t i = 0;
	for (const auto &cond : cond_list) {
		if (cond.pvalue == nullptr) {
			++i;
			continue;
		}
		proptype_t type = psorts->psort[i].type & ~MVI_FLAG;
		if (!common_util_bind_sqlite_statement(pstmt, bind_index, type,
		    cond.pvalue))
			return FALSE;
		bind_index++;
		++i;
	}

	int64_t prev_id = -parent_id;
	auto &tmp_cnode = cond_list.emplace_back();
	while (gx_sql_step(pstmt) == SQLITE_ROW) {
		(*pheader_id) ++;
		uint64_t header_id = *pheader_id | 0x100000000000000ULL;
		sqlite3_bind_int64(pstmt_insert, 1, header_id);
		sqlite3_bind_int64(pstmt_insert, 2, CONTENT_ROW_HEADER);
		sqlite3_bind_int64(pstmt_insert, 3, depth < psorts->cexpanded);
		sqlite3_bind_int64(pstmt_insert, 4, parent_id);
		sqlite3_bind_int64(pstmt_insert, 5, depth);
		/* total messages */
		sqlite3_bind_int64(pstmt_insert, 6,
			sqlite3_column_int64(pstmt, 1));
		sqlite3_bind_int64(pstmt_insert, 7, 0);

		proptype_t type = psorts->psort[depth].type & ~MVI_FLAG;
		void *pvalue;
		if (!b_extremum || (pvalue = common_util_column_sqlite_statement(pstmt,
		    2, psorts->psort[depth + 1].type)) == nullptr)
			sqlite3_bind_null(pstmt_insert, 9);
		else if (!common_util_bind_sqlite_statement(pstmt_insert,
		    9, psorts->psort[depth + 1].type, pvalue))
			return FALSE;

		/* pvalue will be recorded in condition list */
		pvalue = common_util_column_sqlite_statement(pstmt, 0, type);
		if (pvalue == nullptr)
			sqlite3_bind_null(pstmt_insert, 8);
		else if (!common_util_bind_sqlite_statement(pstmt_insert, 8, type, pvalue))
			return FALSE;
		sqlite3_bind_int64(pstmt_insert, 10, prev_id);
		/*
		 * Unread is the number of unread messages anywhere below this
		 * header, which is what SUM over the group yields: the group holds
		 * every stbl row this category covers, at any depth.
		 */
		sqlite3_bind_int64(pstmt_insert, 11, sqlite3_column_int64(pstmt, 3));
		if (gx_sql_step(pstmt_insert) != SQLITE_DONE)
			return FALSE;
		prev_id = sqlite3_last_insert_rowid(db.m_sqlite_eph);
		sqlite3_reset(pstmt_insert);
		tmp_cnode.proptag = tmp_proptag;
		tmp_cnode.pvalue = pvalue;
		if (!table_load_content(db, psqlite, psorts,
		    depth + 1, prev_id, cond_list, pstmt_insert,
		    pheader_id, stmt_cache))
			return FALSE;
	}
	cond_list.pop_back();
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static inline const BINARY *get_conv_id(const RESTRICTION *x)
{
	if (x == nullptr || x->rt != RES_PROPERTY || x->prop == nullptr)
		return nullptr;
	auto y = x->prop;
	if (y->relop != RELOP_EQ || y->proptag != PR_CONVERSATION_ID ||
	    PROP_TYPE(y->propval.proptag) != PT_BINARY)
		return nullptr;
	auto b = static_cast<const BINARY *>(y->propval.pvalue);
	return b->cb == 16 ? b : nullptr;
}

namespace {
struct acsort {
	int dir = 0;
	proptag_t tag{};
};
}

static acsort accel_sorting(const SORTORDER_SET *set)
{
	if (set == nullptr)
		return {};
	if (set->count != 1)
		return {};
	auto &so = set->psort[0];
	int dir = so.table_sort == TABLE_SORT_ASCEND ? 1 : -1;
	auto tag = PROP_TAG(so.type, so.propid);
	switch (tag) {
	case PR_LAST_MODIFICATION_TIME:
	case PR_MESSAGE_DELIVERY_TIME:
	case PR_CLIENT_SUBMIT_TIME:
		return {dir, tag};
	default:
		return {};
	}
}

/*
 * Message-ID index (db_engine.cpp, msgid_index).
 *
 * msgid_keys() tells whether restriction @r can only match messages whose
 * PR_INTERNET_MESSAGE_ID equals one of the values it appends to @keys - a
 * RES_PROPERTY RELOP_EQ or a RES_CONTENT FL_FULLSTRING (case-insensitive or
 * not) on that property, on its own, inside a comment, as one term of a
 * RES_AND, or as every term of a RES_OR. Equal values have equal normalised
 * forms (MSGID_NORM_SQL: blanks, CR/LF/tab and angle brackets cut at both
 * ends, ASCII lower case like strcasecmp), so the messages the index gives for
 * those forms include every match. The restriction is still evaluated on each
 * of them: results are exactly those of reading every message.
 */
static bool msgid_tag(proptag_t t, proptag_t vtag, const void *v)
{
	return PROP_ID(t) == PROP_ID(PR_INTERNET_MESSAGE_ID) &&
	       (PROP_TYPE(t) == PT_UNICODE || PROP_TYPE(t) == PT_STRING8) &&
	       (PROP_TYPE(vtag) == PT_UNICODE || PROP_TYPE(vtag) == PT_STRING8) &&
	       v != nullptr;
}

static bool msgid_keys(const RESTRICTION *r, std::vector<std::string> &keys)
{
	switch (r->rt) {
	case RES_AND:
		for (size_t i = 0; i < r->andor->count; ++i) {
			std::vector<std::string> k;
			if (msgid_keys(&r->andor->pres[i], k)) {
				keys.insert(keys.end(), k.begin(), k.end());
				return true;
			}
		}
		return false;
	case RES_OR: {
		if (r->andor->count == 0)
			return false;
		std::vector<std::string> k;
		for (size_t i = 0; i < r->andor->count; ++i)
			if (!msgid_keys(&r->andor->pres[i], k))
				return false;
		keys.insert(keys.end(), k.begin(), k.end());
		return true;
	}
	case RES_PROPERTY: {
		auto p = r->prop;
		if (p->relop != RELOP_EQ ||
		    !msgid_tag(p->proptag, p->propval.proptag, p->propval.pvalue))
			return false;
		keys.emplace_back(static_cast<const char *>(p->propval.pvalue));
		return true;
	}
	case RES_CONTENT: {
		auto c = r->cont;
		if ((c->fuzzy_level & 0xFFFF) != FL_FULLSTRING ||
		    (c->fuzzy_level & ~(0xFFFFU | FL_IGNORECASE | FL_LOOSE)) != 0 ||
		    !msgid_tag(c->proptag, c->propval.proptag, c->propval.pvalue))
			return false;
		keys.emplace_back(static_cast<const char *>(c->propval.pvalue));
		return true;
	}
	case RES_COMMENT:
	case RES_ANNOTATION:
		return r->comment->pres != nullptr && msgid_keys(r->comment->pres, keys);
	default:
		return false;
	}
}

static bool msgid_restriction(const RESTRICTION *r)
{
	std::vector<std::string> keys;
	return r != nullptr && msgid_keys(r, keys);
}

/*
 * The messages (any folder) that can match @r by their Message-ID, sorted;
 * nullopt if @r has no such condition or the index is not complete yet (the
 * caller then reads every message as before).
 */
static std::optional<std::vector<uint64_t>> msgid_candidates(sqlite3 *db, const RESTRICTION *r)
{
	std::vector<std::string> keys;
	if (r == nullptr || !msgid_keys(r, keys))
		return std::nullopt;
	g_exrpc_note.msgid = -2;
	if (keys.size() > 64)
		return std::nullopt;
	sqlite3_stmt *st = nullptr;
	auto ret = sqlite3_prepare_v2(db, "SELECT (SELECT v FROM msgid_index_state WHERE k='next') >"
	           " (SELECT v FROM msgid_index_state WHERE k='limit')", -1, &st, nullptr);
	bool complete = ret == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW &&
	                sqlite3_column_int64(st, 0) == 1;
	sqlite3_finalize(st);
	if (!complete) {
		mlog(LV_DEBUG, "exmdb: Message-ID index not complete, reading the messages");
		return std::nullopt;
	}
	auto q = gx_sql_prep(db, "SELECT message_id FROM msgid_index WHERE norm=" MSGID_NORM_SQL("?"));
	if (q == nullptr)
		return std::nullopt;
	std::vector<uint64_t> mids;
	for (const auto &k : keys) {
		q.bind_text(1, k.c_str());
		while ((ret = q.step()) == SQLITE_ROW)
			mids.push_back(q.col_uint64(0));
		if (ret != SQLITE_DONE)
			return std::nullopt;
		sqlite3_reset(q);
	}
	std::sort(mids.begin(), mids.end());
	mids.erase(std::unique(mids.begin(), mids.end()), mids.end());
	g_exrpc_note.msgid = mids.size();
	mlog(LV_DEBUG, "exmdb: Message-ID lookup via the index: %zu key(s), %zu candidate(s)",
	     keys.size(), mids.size());
	return mids;
}

static std::string msgid_list(const std::vector<uint64_t> &mids)
{
	std::string out;
	for (auto m : mids) {
		if (!out.empty())
			out += ',';
		out += std::to_string(m);
	}
	return out;
}

/*
 * a table sorted on one of the msgtime_index times (accel) whose
 * restriction requires a bound on that same time - a RES_PROPERTY with
 * RELOP_GE/GT/LE/LT/EQ and a PT_SYSTIME value, on its own, in a comment or as
 * a term of a RES_AND - reads only that range of the index instead of the
 * whole folder (e.g. "modified since X, newest first"). An absent time
 * compares below every value (propval_compare_relop_nullok), so upper bounds
 * keep the rows without one. The restriction is still evaluated on every
 * message read.
 */
static void accel_window(const RESTRICTION *r, proptag_t tag, const char *col, std::string &cond)
{
	switch (r->rt) {
	case RES_AND:
		for (size_t i = 0; i < r->andor->count; ++i)
			accel_window(&r->andor->pres[i], tag, col, cond);
		return;
	case RES_COMMENT:
	case RES_ANNOTATION:
		if (r->comment->pres != nullptr)
			accel_window(r->comment->pres, tag, col, cond);
		return;
	case RES_PROPERTY: {
		auto p = r->prop;
		if (p->proptag != tag || PROP_TYPE(p->propval.proptag) != PT_SYSTIME ||
		    p->propval.pvalue == nullptr)
			return;
		auto v = *static_cast<const uint64_t *>(p->propval.pvalue);
		if (v > static_cast<uint64_t>(INT64_MAX))
			return;
		switch (p->relop) {
		case RELOP_GE: cond += fmt::format(" AND {}>={}", col, v); break;
		case RELOP_GT: cond += fmt::format(" AND {}>{}", col, v); break;
		case RELOP_EQ: cond += fmt::format(" AND {}={}", col, v); break;
		case RELOP_LE: cond += fmt::format(" AND ({} IS NULL OR {}<={})", col, col, v); break;
		case RELOP_LT: cond += fmt::format(" AND ({} IS NULL OR {}<{})", col, col, v); break;
		default: break;
		}
		return;
	}
	default:
		return;
	}
}

/* " AND <col> IN (...)" for the candidates, "" for none given */
static std::string mid_and(const std::string *mids, const char *col)
{
	return mids == nullptr ? std::string() : fmt::format(" AND {} IN ({})", col, *mids);
}

static std::string gct_makequery_fai(uint64_t fid_val, bool b_search, bool b_del,
    const std::string *mids)
{
	if (!b_search)
		return fmt::format("SELECT message_id FROM messages "
		       "WHERE parent_fid={} AND is_associated=1 AND is_deleted={}{}",
		       LLU{fid_val}, b_del, mid_and(mids, "message_id"));

	return fmt::format("SELECT m.message_id FROM messages AS m "
	       "JOIN search_result AS sr ON sr.folder_id={} AND "
	       "sr.message_id=m.message_id AND m.is_associated=1 "
	       "AND m.is_deleted={}{}", LLU{fid_val}, b_del, mid_and(mids, "m.message_id"));
}

static std::string gct_makequery_regular(uint64_t fid_val, bool b_search, bool b_del,
    const std::string *mids)
{
	if (!b_search)
		return fmt::format("SELECT message_id FROM messages "
		       "WHERE parent_fid={} AND is_deleted={} AND "
		       "is_associated=0{}", LLU{fid_val}, b_del, mid_and(mids, "message_id"));

	return fmt::format("SELECT m.message_id FROM messages AS m "
	       "JOIN search_result AS sr ON sr.folder_id={} AND "
	       "sr.message_id=m.message_id AND m.is_associated=0 "
	       "AND m.is_deleted={}{}", LLU{fid_val}, b_del, mid_and(mids, "m.message_id"));
}

static std::string gct_makequery_conv(uint64_t fid_val,
    const BINARY *conv_id, bool b_del, const std::string *mids)
{
	if (conv_id == nullptr)
		return fmt::format("SELECT message_id FROM messages "
		       "WHERE parent_fid IS NOT NULL AND is_associated=0 "
		       "AND is_deleted={}{}", b_del, mid_and(mids, "message_id"));

	return fmt::format("SELECT mp.message_id FROM message_properties AS mp "
	       "JOIN messages AS m ON mp.message_id=m.message_id "
	       "WHERE mp.proptag={} AND mp.propval=x'{}' "
	       "AND m.is_deleted={}{}", static_cast<uint32_t>(PR_CONVERSATION_ID),
	       bin2hex(conv_id->pv, conv_id->cb), b_del, mid_and(mids, "mp.message_id"));
}

/*
 * @mids: comma-separated candidates of a Message-ID restriction, or
 * nullptr; @prestriction: for the accel time window (accel_window).
 */
static std::string gct_makequery(uint64_t fid_val, unsigned int flags,
    const acsort &accel_pair, const BINARY *conv, bool b_private, bool b_search,
    const std::string *mids, const RESTRICTION *prestriction)
{
	if (!g_enable_dam && b_private && fid_val == PRIVATE_FID_DEFERRED_ACTION)
		return "SELECT message_id FROM messages WHERE 0";
	/*
	 * accel tag is only set under no-frills conditions anyway, so no harm
	 * in testing it before table_falgs.
	 */
	static constexpr char order_kw[2][5] = {"DESC", "ASC"};
	auto adir = order_kw[accel_pair.dir > 0];
	auto window = [&](const char *col) {
		std::string cond;
		if (prestriction != nullptr)
			accel_window(prestriction, accel_pair.tag, col, cond);
		if (!cond.empty()) {
			g_exrpc_note.window = true;
			mlog(LV_DEBUG, "exmdb: accel window on %s:%s", col, cond.c_str());
		}
		return cond;
	};
	/*
	 * The message_id tiebreak matches the (folder_id, <ts>, message_id)
	 * index and the live-insert notification path
	 * (dbeng_notify_cttbl_add_row), so a fresh load reproduces exactly
	 * what incremental notifications built. Same direction as the primary
	 * key keeps the ORDER BY index-satisfiable.
	 */
	if (accel_pair.tag == PR_LAST_MODIFICATION_TIME)
		return fmt::format("SELECT message_id FROM msgtime_index "
		       "WHERE folder_id={}{}{} ORDER BY mtime {}, message_id {}",
		       LLU{fid_val}, mid_and(mids, "message_id"), window("mtime"), adir, adir);
	else if (accel_pair.tag == PR_MESSAGE_DELIVERY_TIME)
		return fmt::format("SELECT message_id FROM msgtime_index "
		       "WHERE folder_id={}{}{} ORDER BY rcvtime {}, message_id {}",
		       LLU{fid_val}, mid_and(mids, "message_id"), window("rcvtime"), adir, adir);
	else if (accel_pair.tag == PR_CLIENT_SUBMIT_TIME)
		return fmt::format("SELECT message_id FROM msgtime_index "
		       "WHERE folder_id={}{}{} ORDER BY sndtime {}, message_id {}",
		       LLU{fid_val}, mid_and(mids, "message_id"), window("sndtime"), adir, adir);

	auto b_del = flags & TABLE_FLAG_SOFTDELETES;
	if (flags & TABLE_FLAG_CONVERSATIONMEMBERS)
		return gct_makequery_conv(fid_val, conv, b_del, mids);
	if (flags & TABLE_FLAG_ASSOCIATED)
		return gct_makequery_fai(fid_val, b_search, b_del, mids);

	return gct_makequery_regular(fid_val, b_search, b_del, mids);
}

/**
 * @username:   Used for retrieving public store readstates
 * @remote_id:  The client which is to receive notifications for the table,
 *              or nullptr for the in-process consumer. This is the table's
 *              owner, not the calling thread's peer. Search population
 *              reloads tables from a thread without a peer.
 * @ptable_id:  The ID to give the table. It is set to 0 when the folder of a
 *              private store does not exist.
 *
 * Under public mode username, always available for read state.
 */
static bool table_load_content_table(db_conn &db, db_base_wr_ptr &dbase,
    cpid_t cpid, uint64_t fid_val, const char *username, uint8_t table_flags,
	const RESTRICTION *prestriction, const SORTORDER_SET *psorts,
   const char *remote_id, uint32_t *ptable_id, uint32_t *prow_count) try
{
	unsigned int multi_index = 0; /* stbl column number (1-based) for MV propval */
	unsigned int col_read = 0; /* stbl column number for read_state */
	unsigned int col_inum = 0; /* stbl column number for inst_num */
	size_t tag_count = 0;
	void *pvalue;
	proptag_t tmp_proptags[gct_max_sorts];

	auto conv_id = (table_flags & TABLE_FLAG_CONVERSATIONMEMBERS) ?
	               get_conv_id(prestriction) : nullptr;
	if (psorts != nullptr && psorts->count > std::size(tmp_proptags))
		return FALSE;
	if (psorts != nullptr && psorts->ccategories > psorts->count)
		/* psort[] holds count entries and is indexed by category depth */
		return false;
	bool b_search = false;
	if (!exmdb_server::is_private()) {
		exmdb_server::set_public_username(username);
	} else {
		auto sql_string = fmt::format("SELECT is_search FROM "
		                  "folders WHERE folder_id={}", LLU{fid_val});
		auto pstmt = db.prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		if (pstmt.step() != SQLITE_ROW) {
			*ptable_id = 0;
			*prow_count = 0;
			return TRUE;
		}
		b_search = pstmt.col_int64(0) != 0;
	}
	auto cl_1 = HX::make_scope_exit([]() STATIC_IN_CXX23 { exmdb_server::set_public_username(nullptr); });
	auto table_id = *ptable_id;
	auto table_transact = gx_sql_begin(db.m_sqlite_eph, txn_mode::write);
	if (!table_transact)
		return false;
	auto sql_string = fmt::format("CREATE TABLE t{} "
		"(row_id INTEGER PRIMARY KEY AUTOINCREMENT, "
		"idx INTEGER DEFAULT NULL, "
		"prev_id INTEGER DEFAULT NULL, "
		"inst_id INTEGER NOT NULL, "
		"row_type INTEGER NOT NULL, "
		"row_stat INTEGER DEFAULT NULL, "	/* expanded(1) or collapsed(0) */
		"parent_id INTEGER DEFAULT NULL, "
		"depth INTEGER NOT NULL, "
		"count INTEGER DEFAULT NULL, "
		"unread INTEGER DEFAULT NULL, "
		"inst_num INTEGER NOT NULL, "
		"value NONE DEFAULT NULL, "
		"extremum NONE DEFAULT NULL)",		/* read(unread) for message row */
		table_id);
	if (db.eph_exec(sql_string) != SQLITE_OK)
		return FALSE;

	std::list<table_node> holder;
	auto ptnode = &holder.emplace_back();
	xstmt pstmt, pstmt1;
	sqlite3 *psqlite = nullptr;
	ptnode->table_id = table_id;
	auto cl_0 = HX::make_scope_exit([&]() {
		pstmt.finalize();
		pstmt1.finalize();
		if (psqlite != nullptr)
			sqlite3_close_v2(psqlite);
	});
	if (NULL != remote_id) {
		ptnode->remote_id = strdup(remote_id);
		if (ptnode->remote_id == nullptr)
			return false;
	}
	ptnode->type = table_type::content;
	ptnode->folder_id = fid_val;
	ptnode->table_flags = table_flags;
	ptnode->b_search = b_search ? TRUE : false;
	ptnode->cpid = cpid;
	if (!exmdb_server::is_private() && username != nullptr) {
		ptnode->username = strdup(username);
		if (ptnode->username == nullptr)
			return false;
	}
	if (NULL != prestriction) {
		ptnode->prestriction = prestriction->dup();
		if (ptnode->prestriction == nullptr)
			return false;
	}

	/* [Block 1] */
	xtransaction psort_transact;
	acsort accel_pair;
	if ((table_flags & (TABLE_FLAG_CONVERSATIONMEMBERS | TABLE_FLAG_ASSOCIATED | TABLE_FLAG_SOFTDELETES)) == 0 &&
	    !b_search)
		accel_pair = accel_sorting(psorts);
	if (accel_pair.dir != 0) {
		/*
		 * The accel/msgtime_index path loads without a stored sort
		 * order, but the live row-insert notification path needs to
		 * know the sort key to position new rows (rather than append
		 * at the bottom).
		 */
		ptnode->accel_tag = accel_pair.tag;
		ptnode->accel_dir = accel_pair.dir;
		g_exrpc_note.accel = true;
		psorts = nullptr;
	}
	if (NULL != psorts) {
		/*
		 * The propvals of the sort criterion proptags are copied from
		 * the individual messages to rows in stbl. Block 4 reads the
		 * msgids back in sorted order.
		 */
		ptnode->psorts = sortorder_set_dup(psorts);
		if (ptnode->psorts == nullptr)
			return false;
		if (sqlite3_open_v2(":memory:", &psqlite,
		    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK)
			return false;
		psort_transact = gx_sql_begin(psqlite, txn_mode::write);
		if (!psort_transact)
			return false;
		sql_string = "CREATE TABLE stbl (message_id INTEGER NOT NULL";
		for (size_t i = 0; i < psorts->count; ++i) {
			auto tmp_proptag = PROP_TAG(psorts->psort[i].type, psorts->psort[i].propid);
			if (tablesort_is_minmax(psorts->psort[i].table_sort))
				ptnode->extremum_tag = tmp_proptag;
			tmp_proptags[tag_count] = tmp_proptag;
			/* check if proptag is already in the field list */
			if (i >= psorts->ccategories) {
				size_t j;
				for (j = 0; j < tag_count; ++j)
					if (tmp_proptags[j] == tmp_proptag)
						break;
				if (j < tag_count)
					continue;
			}
			tag_count ++;
			proptype_t type = psorts->psort[i].type;
			if ((type & MVI_FLAG) == MVI_FLAG) {
				type &= ~MVI_FLAG;
				ptnode->instance_tag = tmp_proptag;
				multi_index = i + 2;
			}
			switch (type) {
			case PT_STRING8:
			case PT_UNICODE:
				sql_string += fmt::format(", v{:x} TEXT COLLATE NOCASE", tmp_proptag);
				break;
			case PT_FLOAT:
			case PT_DOUBLE:
			case PT_APPTIME:
				sql_string += fmt::format(", v{:x} REAL", tmp_proptag);
				break;
			case PT_CURRENCY:
			case PT_I8:
			case PT_SYSTIME:
			case PT_SHORT:
			case PT_LONG:
			case PT_BOOLEAN:
				sql_string += fmt::format(", v{:x} INTEGER", tmp_proptag);
				break;
			case PT_CLSID:
			case PT_SVREID:
			case PT_OBJECT:
			case PT_BINARY:
				sql_string += fmt::format(", v{:x} BLOB", tmp_proptag);
				break;
			default:
				return false;
			}
		}
		col_read = tag_count + 2;
		col_inum = tag_count + 3;
		sql_string += ", read_state INTEGER DEFAULT 0, inst_num INTEGER DEFAULT 0)";
		if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK)
			return false;
		sql_string = "INSERT INTO stbl VALUES (?";
		for (size_t i = 0; i < tag_count; ++i)
			sql_string += ", ?";
		sql_string += ", ?, ?)";
		pstmt1 = gx_sql_prep(psqlite, sql_string);
		if (pstmt1 == nullptr)
			return false;
	} else {
		sql_string = fmt::format("INSERT INTO t{} (inst_id,"
		             " prev_id, row_type, depth, inst_num, idx) VALUES "
		             "(?, ?, {}, 0, 0, ?)",
		             table_id, CONTENT_ROW_MESSAGE);
		pstmt1 = db.eph_prep(sql_string);
		if (pstmt1 == nullptr)
			return false;
	}

	/*
	 * [Block 2] Construct the SQL query that will scan the folder.
	 * a restriction that requires a Message-ID scans only the
	 * messages the index gives for it (still evaluated one by one below).
	 */
	std::optional<std::string> mids;
	if (prestriction != nullptr && conv_id == nullptr) {
		auto cand = msgid_candidates(db.psqlite, prestriction);
		if (cand.has_value())
			mids.emplace(msgid_list(*cand));
	}
	sql_string = gct_makequery(fid_val, table_flags, accel_pair, conv_id,
	             exmdb_server::is_private(), b_search,
	             mids.has_value() ? &*mids : nullptr, prestriction);
	/*
	 * A restriction that bounds a msgtime_index time on a table that does
	 * not walk that index (unsorted, or sorted on something else), e.g.
	 * the "delivered since" window of an ActiveSync client, scans only the
	 * messages in that range of the index. Same plain tables as accel
	 * sorting: the index holds the normal, not soft-deleted messages of a
	 * folder, which are exactly what such a table lists.
	 */
	if (prestriction != nullptr && accel_pair.dir == 0 && conv_id == nullptr &&
	    !b_search && (table_flags & (TABLE_FLAG_CONVERSATIONMEMBERS |
	    TABLE_FLAG_ASSOCIATED | TABLE_FLAG_SOFTDELETES)) == 0 &&
	    db.timeindex_present()) {
		static constexpr std::pair<proptag_t, const char *> tcols[] = {
			{PR_MESSAGE_DELIVERY_TIME, "rcvtime"},
			{PR_LAST_MODIFICATION_TIME, "mtime"},
			{PR_CLIENT_SUBMIT_TIME, "sndtime"},
		};
		for (const auto &[tag, col] : tcols) {
			std::string cond;
			accel_window(prestriction, tag, col, cond);
			if (cond.empty())
				continue;
			sql_string += fmt::format(" AND message_id IN (SELECT message_id"
			              " FROM msgtime_index WHERE folder_id={}{})", fid_val, cond);
			g_exrpc_note.window = true;
			mlog(LV_DEBUG, "exmdb: time window on %s:%s", col, cond.c_str());
		}
	}
	pstmt = db.prep(sql_string);
	if (pstmt == nullptr)
		return false;

	/*
	 * The loop below reads sort keys, category keys and read state one
	 * property at a time, so it issues on the order of (messages * sort
	 * tags) calls to cu_get_property, all of which can share one prepared
	 * statement.
	 */
	if (!db.begin_optim())
		return false;
	auto cl_optim = HX::make_scope_exit([&]() { db.end_optim(); });

	/*
	 * An unsorted table without a restriction takes every row the scan
	 * yields, in scan order, so rows can go in several at a time. row_id is
	 * assigned consecutively by AUTOINCREMENT, which prev_id and idx are
	 * derived from, so both are known before the insert.
	 */
	bool rows_done = psorts == nullptr && conv_id == nullptr &&
	                 prestriction == nullptr;
	if (rows_done) {
		auto stm = db.eph_prep(fmt::format("SELECT IFNULL(MAX(row_id), 0) FROM t{}", table_id));
		if (stm == nullptr || stm.step() != SQLITE_ROW)
			return false;
		uint64_t next_row = stm.col_uint64(0) + 1;
		stm.finalize();

		static constexpr unsigned int batch = 128;
		auto row_tpl = fmt::format("(?, ?, {}, 0, 0, ?)", CONTENT_ROW_MESSAGE);
		auto head = fmt::format("INSERT INTO t{} (inst_id, prev_id, "
		            "row_type, depth, inst_num, idx) VALUES ", table_id);
		std::string batch_sql = head;
		for (unsigned int i = 0; i < batch; ++i)
			batch_sql += (i == 0 ? "" : ", ") + row_tpl;
		auto bstm = db.eph_prep(batch_sql);
		if (bstm == nullptr)
			return false;

		std::vector<uint64_t> mids;
		mids.reserve(batch);
		auto flush = [&]() {
			sqlite3_stmt *st = bstm;
			xstmt tail;
			if (mids.size() != batch) {
				std::string s = head;
				for (size_t i = 0; i < mids.size(); ++i)
					s += (i == 0 ? "" : ", ") + row_tpl;
				tail = db.eph_prep(s);
				if (tail == nullptr)
					return false;
				st = tail;
			} else {
				sqlite3_reset(st);
			}
			for (size_t i = 0; i < mids.size(); ++i) {
				auto row = next_row + i;
				sqlite3_bind_int64(st, i * 3 + 1, mids[i]);
				sqlite3_bind_int64(st, i * 3 + 2, row - 1);
				sqlite3_bind_int64(st, i * 3 + 3, row);
			}
			if (gx_sql_step(st) != SQLITE_DONE)
				return false;
			next_row += mids.size();
			mids.clear();
			return true;
		};
		while (pstmt.step() == SQLITE_ROW) {
			mids.emplace_back(pstmt.col_uint64(0));
			if (mids.size() == batch && !flush())
				return false;
		}
		if (!mids.empty() && !flush())
			return false;
		pstmt.finalize();
		pstmt1.finalize();
	}

	std::optional<fts_candidates> fts_cand;
	if (prestriction != nullptr && conv_id == nullptr &&
	    !(table_flags & TABLE_FLAG_ASSOCIATED))
		fts_cand = fts_narrow(db, exmdb_server::get_dir(), cpid, prestriction);

	/*
	 * [Block 3] Loop for reading the folder content. The first pass either
	 * fills the MAPI content table, or, in case a sort criteria is
	 * defined, stbl.
	 */
	uint64_t last_row_id = 0;
	while (!rows_done && pstmt.step() == SQLITE_ROW) {
		uint64_t mid_val = pstmt.col_uint64(0);
		if (fts_cand.has_value() && !fts_cand->contains(mid_val))
			continue;
		if (conv_id != nullptr) {
			uint64_t parent_fid = 0;
			if (cu_msg_is_fai(db, mid_val))
				continue;
			if (!common_util_get_message_parent_folder(db.psqlite,
			    mid_val, &parent_fid))
				return false;
			if (parent_fid == 0)
				continue;
		} else if (prestriction != nullptr &&
		    !cu_eval_msg_restriction(db, cpid, mid_val, prestriction)) {
			continue;
		}
		sqlite3_bind_int64(pstmt1, 1, mid_val);
		if (NULL != psorts) {
			for (size_t i = 0; i < tag_count; ++i) {
				auto tmp_proptag = tmp_proptags[i];
				if (tmp_proptag == ptnode->instance_tag)
					continue;
				if (!cu_get_property(MAPI_MESSAGE, mid_val,
				    cpid, db, tmp_proptag, &pvalue))
					return false;
				if (pvalue == nullptr)
					sqlite3_bind_null(pstmt1, i + 2);
				else if (!common_util_bind_sqlite_statement(pstmt1,
				    i + 2, PROP_TYPE(tmp_proptag), pvalue))
					return false;
			}
			if (psorts->ccategories > 0) {
				if (!cu_get_property(MAPI_MESSAGE, mid_val,
				    CP_ACP, db, PR_READ, &pvalue))
					return false;
				sqlite3_bind_int64(pstmt1, col_read,
					pvb_disabled(pvalue) ? 0 : 1);
			}
			/* insert all instances into stbl */
			if (0 != ptnode->instance_tag) {
				if (!cu_get_property(MAPI_MESSAGE,
				    mid_val, cpid, db,
				    ptnode->instance_tag & ~MV_INSTANCE, &pvalue))
					return false;
				if (NULL == pvalue) {
 BIND_NULL_INSTANCE:
					sqlite3_bind_null(pstmt1, multi_index);
					sqlite3_bind_int64(pstmt1, col_inum, 0);
					if (pstmt1.step() != SQLITE_DONE)
						return false;
					sqlite3_reset(pstmt1);
					continue;
				}
				auto type = PROP_TYPE(ptnode->instance_tag) & ~MV_INSTANCE;
				switch (type) {
#define H(ctyp, memb, ptrify) { \
		auto sa = static_cast<ctyp *>(pvalue); \
		if (sa->count == 0) \
			goto BIND_NULL_INSTANCE; \
		for (size_t i = 0; i < sa->count; ++i) { \
			if (!common_util_bind_sqlite_statement(pstmt1, multi_index, type & ~MVI_FLAG, ptrify sa->memb[i])) \
				return false; \
			pstmt1.bind_int64(col_inum, i + 1); \
			if (pstmt1.step() != SQLITE_DONE) \
				return false; \
			pstmt1.reset(); \
		} \
		break; \
	}

				case PT_MV_SHORT: H(SHORT_ARRAY, ps, &)
				case PT_MV_LONG: H(LONG_ARRAY, pl, &)
				case PT_MV_CURRENCY:
				case PT_MV_I8:
				case PT_MV_SYSTIME: H(LONGLONG_ARRAY, pll, &)
				case PT_MV_FLOAT: H(FLOAT_ARRAY, mval, &)
				case PT_MV_DOUBLE:
				case PT_MV_APPTIME: H(DOUBLE_ARRAY, mval, &)
				case PT_MV_STRING8:
				case PT_MV_UNICODE: H(STRING_ARRAY, ppstr, )
				case PT_MV_CLSID: H(GUID_ARRAY, pguid, &)
				case PT_MV_BINARY: H(BINARY_ARRAY, pbin, &)
				default:
					return false;
#undef H
				}
				continue;
			}
		} else {
			sqlite3_bind_int64(pstmt1, 2, last_row_id);
			sqlite3_bind_int64(pstmt1, 3, last_row_id + 1);
		}
		if (pstmt1.step() != SQLITE_DONE)
			return false;
		if (psorts == nullptr)
			last_row_id = sqlite3_last_insert_rowid(db.m_sqlite_eph);
		sqlite3_reset(pstmt1);
	}
	pstmt.finalize();
	pstmt1.finalize();

	/* [Block 4] Second pass copying from stbl into the MAPI content table. */
	if (NULL != psorts) {
		/*
		 * With one stbl row per message and an ORDER BY that ends in
		 * message_id, the row order depends neither on the query plan
		 * nor on how SQLite sorts. A single sort in memory is then
		 * cheaper than the indexes. MAX/MIN keys are left out of
		 * ORDER BY, so such tables stay indexed.
		 */
		bool b_plain = psorts->ccategories == 0 &&
		               ptnode->instance_tag == 0 &&
		               ptnode->extremum_tag == 0;
		/*
		 * stbl is complete. SQLite may refuse to change temp_store
		 * while a transaction is open.
		 */
		if (psort_transact.commit() != SQLITE_OK)
			return false;
		/*
		 * Indexing the filled table costs less than upkeep per row.
		 * The keys are sorted in memory for it, so that stbl stays
		 * out of the temp directory.
		 */
		if (gx_sql_exec(psqlite, "PRAGMA temp_store=MEMORY") != SQLITE_OK)
			return false;
		for (size_t i = 0; !b_plain && i < tag_count; ++i) {
			sql_string = fmt::format("CREATE INDEX stbl_{} ON stbl (v{:x})",
			             i, tmp_proptags[i]);
			if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK)
				return false;
		}
		/*
		 * Rows can tie in the queries on an indexed stbl. Their order
		 * is up to the sorter, which therefore runs with its usual
		 * setup.
		 */
		if (!b_plain &&
		    gx_sql_exec(psqlite, "PRAGMA temp_store=DEFAULT") != SQLITE_OK)
			return false;
		sql_string = fmt::format("INSERT INTO t{} "
		             "(inst_id, row_type, row_stat, parent_id, depth, "
		             "count, inst_num, value, extremum, prev_id, "
		             "unread, idx) VALUES "
		             "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", table_id);
		pstmt = db.eph_prep(sql_string);
		if (pstmt == nullptr)
			return false;

		std::vector<condition_node> cond_list;
		tlc_stmt_cache stmt_cache;
		if (!table_load_content(db, psqlite, psorts, 0, 0, cond_list,
		    pstmt, &ptnode->header_id, stmt_cache))
			return false;
		stmt_cache.clear();
		pstmt.finalize();
		/*
		 * These serve later table operations; nothing above reads t{}
		 * through them.
		 */
		if (ptnode->instance_tag == 0)
			sql_string = fmt::format("CREATE UNIQUE INDEX t{}_4 ON t{} (inst_id)", table_id, table_id);
		else
			sql_string = fmt::format("CREATE INDEX t{}_4 ON t{} (inst_id)", table_id, table_id);
		if (db.eph_exec(sql_string) != SQLITE_OK)
			return false;
		if (psorts->ccategories > 0) {
			sql_string = fmt::format("CREATE UNIQUE INDEX t{}_1 ON "
			             "t{} (inst_id, inst_num)", table_id, table_id);
			if (db.eph_exec(sql_string) != SQLITE_OK)
				return FALSE;
			sql_string = fmt::format("CREATE INDEX t{}_2 ON"
			             " t{} (parent_id)", table_id, table_id);
			if (db.eph_exec(sql_string) != SQLITE_OK)
				return FALSE;
			sql_string = fmt::format("CREATE INDEX t{}_3 ON t{}"
			             " (parent_id, value)", table_id, table_id);
			if (db.eph_exec(sql_string) != SQLITE_OK)
				return FALSE;
		}
		sqlite3_close_v2(psqlite);
		psqlite = NULL;
		/* index the content table */
		if (psorts->ccategories > 0) {
			sql_string = fmt::format("SELECT row_id, "
			             "row_type, row_stat, depth, prev_id FROM "
			             "t{} ORDER BY row_id", table_id);
			pstmt = db.eph_prep(sql_string);
			if (pstmt == nullptr)
				return false;
			sql_string = fmt::format("UPDATE t{} SET idx=? WHERE row_id=?", table_id);
			pstmt1 = db.eph_prep(sql_string);
			if (pstmt1 == nullptr)
				return false;

			size_t i = 1;
			uint64_t prev_id = 0;
			int depth = 0;
			while (pstmt.step() == SQLITE_ROW) {
				if (0 != prev_id &&
					depth < sqlite3_column_int64(pstmt, 3) &&
				    gx_sql_col_uint64(pstmt, 4) != prev_id)
					continue;
				uint64_t row_id = pstmt.col_uint64(0);
				if (CONTENT_ROW_HEADER == sqlite3_column_int64(pstmt, 1)) {
					if (0 == sqlite3_column_int64(pstmt, 2)) {
						prev_id = row_id;
						depth = sqlite3_column_int64(pstmt, 3);
					} else {
						prev_id = 0;
					}
				}
				sqlite3_bind_int64(pstmt1, 1, i);
				sqlite3_bind_int64(pstmt1, 2, row_id);
				if (pstmt1.step() != SQLITE_DONE)
					return false;
				sqlite3_reset(pstmt1);
				i ++;
			}
			pstmt.finalize();
			pstmt1.finalize();
		} else {
			/*
			 * The rows were inserted with the idx that consecutive
			 * row_ids imply. This fixes up any row that deviates.
			 */
			sql_string = fmt::format("UPDATE t{} SET idx=row_id "
			             "WHERE idx IS NOT row_id", table_id);
			if (db.eph_exec(sql_string) != SQLITE_OK)
				return false;
		}
	}
	/*
	 * idx and prev_id are only consulted once the table is complete.
	 */
	sql_string = fmt::format("CREATE UNIQUE INDEX t{}_5 ON t{} (idx)",
	             table_id, table_id);
	if (db.eph_exec(sql_string) != SQLITE_OK)
		return FALSE;
	sql_string = fmt::format("CREATE UNIQUE INDEX t{}_6 ON t{} (prev_id)",
	             table_id, table_id);
	if (db.eph_exec(sql_string) != SQLITE_OK)
		return FALSE;
	cl_0.release();
	if (table_transact.commit() != SQLITE_OK)
		return false;
	dbase->tables.table_list.splice(dbase->tables.table_list.end(), std::move(holder));
	*prow_count = 0;
	table_sum_table_count(db, table_id, prow_count);
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return FALSE;
}

/*
 * table reuse. A client (webmail through zcore, EWS, Outlook) loads a
 * content table, reads a page of it and releases it, and does the same again
 * on its next request: every time the whole table is built anew (for a sorted
 * one, every message's sort keys read). A released content table is therefore
 * parked: it stays in the table list as a snapshot, notifies no one, and the
 * next load_content_table with the same folder, flags, code page, user
 * (public stores), restriction and sort order gets it back, as long as
 * nothing in its folder changed meanwhile (any add/delete/modify marks it
 * stale in db_engine.cpp: no maintenance cost for parked tables, and reuse
 * never depends on incremental maintenance being exact). At most
 * exmdb_table_park_max per mailbox, for exmdb_table_park_seconds.
 * Categorized and multi-value-instance tables are not parked (they carry
 * expand/collapse state of their client).
 */
static bool table_parkable(const table_node &t)
{
	/* Message-ID lookups are one-off and cheap with the index: not parked */
	return g_table_park_max > 0 && t.type == table_type::content &&
	       !t.cloned && t.instance_tag == 0 &&
	       (t.psorts == nullptr || t.psorts->ccategories == 0) &&
	       !msgid_restriction(t.prestriction);
}

/* the restriction as bytes ("" for none); nullopt if it cannot be serialized */
static std::optional<std::string> park_rkey(const RESTRICTION *r)
{
	if (r == nullptr)
		return std::string();
	EXT_PUSH ep;
	if (!ep.init(nullptr, 0, 0) || ep.p_restriction(*r) != pack_result::ok)
		return std::nullopt;
	return std::string(reinterpret_cast<const char *>(ep.m_udata), ep.m_offset);
}

static bool park_sorts_equal(const table_node &t, const SORTORDER_SET *s)
{
	if (t.accel_dir != 0)
		return s != nullptr && s->count == 1 && s->ccategories == 0 &&
		       PROP_TAG(s->psort[0].type, s->psort[0].propid) == t.accel_tag &&
		       (s->psort[0].table_sort == TABLE_SORT_ASCEND ? 1 : -1) == t.accel_dir;
	auto a = t.psorts;
	if (a == nullptr || s == nullptr)
		return a == nullptr && s == nullptr;
	if (a->count != s->count || a->ccategories != s->ccategories ||
	    a->cexpanded != s->cexpanded)
		return false;
	for (unsigned int i = 0; i < a->count; ++i)
		if (a->psort[i].type != s->psort[i].type ||
		    a->psort[i].propid != s->psort[i].propid ||
		    a->psort[i].table_sort != s->psort[i].table_sort)
			return false;
	return true;
}

/*
 * Moves parked tables past their time, and the oldest beyond the limit, into
 * @gone; their t$id tables are dropped by the caller after the lock is gone.
 */
static void park_expire(std::list<table_node> &table_list, std::list<table_node> &gone)
{
	auto now = tp_now();
	auto ttl = std::chrono::seconds(g_table_park_seconds.load());
	size_t parked = 0;
	for (auto it = table_list.begin(); it != table_list.end(); ) {
		auto next = std::next(it);
		if (it->parked && (it->park_stale || now - it->parked_since > ttl))
			gone.splice(gone.end(), table_list, it);
		else if (it->parked)
			++parked;
		it = next;
	}
	while (parked > g_table_park_max) {
		auto oldest = table_list.end();
		for (auto it = table_list.begin(); it != table_list.end(); ++it)
			if (it->parked && (oldest == table_list.end() ||
			    it->parked_since < oldest->parked_since))
				oldest = it;
		if (oldest == table_list.end())
			break;
		gone.splice(gone.end(), table_list, oldest);
		--parked;
	}
}

static void park_drop(db_conn &db, const std::list<table_node> &gone)
{
	for (const auto &t : gone)
		if (db.eph_exec(fmt::format("DROP TABLE t{}", t.table_id)) != SQLITE_OK)
			/* ignore - table ids are never reused */;
}

/* A parked table equal to this load, handed over to the caller; nullptr if none. */
static table_node *park_take(db_base &dbase, uint64_t fid_val, cpid_t cpid,
    const char *username, uint8_t table_flags, const RESTRICTION *prestriction,
    const SORTORDER_SET *psorts)
{
	if (g_table_park_max == 0)
		return nullptr;
	auto key = park_rkey(prestriction);
	if (!key.has_value())
		return nullptr;
	auto ttl = std::chrono::seconds(g_table_park_seconds.load());
	auto now = tp_now();
	bool pvt = exmdb_server::is_private();
	for (auto &t : dbase.tables.table_list) {
		if (!t.parked || t.park_stale || t.folder_id != fid_val || t.table_flags != table_flags ||
		    t.cpid != cpid || now - t.parked_since > ttl ||
		    t.park_rkey != *key || !park_sorts_equal(t, psorts))
			continue;
		if (!pvt && strcmp(znul(t.username), znul(username)) != 0)
			continue;
		auto rid = exmdb_server::get_remote_id();
		char *nrid = nullptr;
		if (rid != nullptr && (nrid = strdup(rid)) == nullptr)
			return nullptr;
		if (t.remote_id != nullptr)
			free(t.remote_id);
		t.remote_id = nrid;
		t.parked = false;
		t.park_rkey.clear();
		t.b_hint = false;
		mlog(LV_DEBUG, "exmdb: %s: reusing parked table %u (folder 0x%llx)",
		        exmdb_server::get_dir(), t.table_id, LLU{t.folder_id});
		return &t;
	}
	return nullptr;
}

/**
 * @ptable_id:  Output table id
 * @username:   Used for retrieving public store readstates
 *
 * *ptable_id can be 0 even with a success return code, indicating that no data
 * is available (e.g. folder was deleted while table object is still open).
 */
BOOL exmdb_server::load_content_table(const char *dir, cpid_t cpid,
    eid_t folder_id, const char *username, uint8_t table_flags,
    const RESTRICTION *prestriction, const SORTORDER_SET *psorts,
    uint32_t *ptable_id, uint32_t *prow_count)
{
	if (psorts != nullptr)
		/*
		 * Sorting is only implemented for scalars, so MV is rejected
		 * if it is not MVI.
		 */
		for (unsigned int i = 0; i < psorts->count; ++i)
			if ((psorts->psort[i].type & MVI_FLAG) == MV_FLAG)
				return false; // ecTooComplex
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	*ptable_id = pdb->alloc_handle_id();
	if (*ptable_id == 0)
		return false;
	auto dbase = pdb->lock_base_wr();
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	auto parked = park_take(*dbase, fid_val, cpid, username, table_flags,
	              prestriction, psorts);
	if (parked != nullptr) {
		*ptable_id = parked->table_id;
		*prow_count = 0;
		g_exrpc_note.accel = parked->accel_dir != 0;
		return table_sum_table_count(*pdb, parked->table_id, prow_count);
	}
	return table_load_content_table(*pdb, dbase, cpid, fid_val, username,
	       table_flags, prestriction, psorts, exmdb_server::get_remote_id(),
	       ptable_id, prow_count);
}

/**
 * Look up the messages of @folder_ids that match @prestriction, newest first
 * by delivery, submit, creation or modification time, then by message id.
 * Only those after @before_time/@before_mid in that order count. Returns up
 * to @count of them, @more says whether there are others.
 */
BOOL exmdb_server::search_messages(const char *dir, cpid_t cpid,
    std::span<const eid_t> folder_ids, const SRestriction *prestriction,
    uint64_t before_time, eid_t before_mid, uint32_t count,
    std::vector<eid_t> *mids, std::vector<uint64_t> *times, BOOL *more) try
{
	mids->clear();
	times->clear();
	*more = false;
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return false;
	/* As for a table load, see fts_narrow */
	auto dbase = pdb->lock_base_rd();
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	std::unordered_set<uint64_t> fids;
	for (auto fid : folder_ids)
		fids.insert(cu_resolve_folder(pdb->psqlite, fid).gcv());

	std::string timeSql = "COALESCE(";
	for (auto tag : {PR_MESSAGE_DELIVERY_TIME, PR_CLIENT_SUBMIT_TIME,
	     PR_CREATION_TIME, PR_LAST_MODIFICATION_TIME})
		timeSql += fmt::format("(SELECT propval FROM message_properties "
		           "AS p WHERE p.message_id=m.message_id AND "
		           "p.proptag={}), ", static_cast<uint32_t>(tag));
	timeSql += "0)";
	struct hit {
		uint64_t time, mid;
		auto operator<=>(const hit &) const = default;
	};
	const hit before{before_time, before_mid.gcv()};
	std::vector<hit> hits;
	auto add = [&](uint64_t time, uint64_t mid) {
		hit h{time, mid};
		if (before > h)
			hits.emplace_back(h);
	};
	auto cand = prestriction != nullptr ?
	            fts_narrow(*pdb, dir, cpid, prestriction) : std::nullopt;
	if (cand.has_value()) {
		auto stm = pdb->prep("SELECT m.parent_fid, " + timeSql +
		           " FROM messages AS m WHERE m.message_id=? AND "
		           "m.is_associated=0 AND m.is_deleted=0");
		if (stm == nullptr)
			return false;
		for (auto mid : cand->mids) {
			stm.bind_int64(1, mid);
			if (stm.step() == SQLITE_ROW &&
			    fids.contains(stm.col_uint64(0)))
				add(stm.col_uint64(1), mid);
			stm.reset();
		}
	} else {
		auto stm = pdb->prep("SELECT m.message_id, " + timeSql +
		           " FROM messages AS m WHERE m.parent_fid=? AND "
		           "m.is_associated=0 AND m.is_deleted=0");
		if (stm == nullptr)
			return false;
		for (auto fid : fids) {
			stm.bind_int64(1, fid);
			while (stm.step() == SQLITE_ROW)
				add(stm.col_uint64(1), stm.col_uint64(0));
			stm.reset();
		}
	}
	std::sort(hits.begin(), hits.end(), std::greater<>());
	for (const auto &h : hits) {
		if (prestriction != nullptr &&
		    !cu_eval_msg_restriction(*pdb, cpid, h.mid, prestriction))
			continue;
		if (mids->size() == count) {
			*more = true;
			break;
		}
		mids->emplace_back(1, h.mid);
		times->emplace_back(h.time);
	}
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

BOOL exmdb_server::reload_content_table(const char *dir, uint32_t table_id)
{
	BOOL b_result;
	uint32_t row_count;
	char sql_string[128];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto dbase = pdb->lock_base_wr();
	db_conn::NOTIFQ notifq;
	auto &table_list = dbase->tables.table_list;
	auto iter = std::find_if(table_list.begin(), table_list.end(),
	            [&](const table_node &t) {
	            	return t.type == table_type::content && t.table_id == table_id;
	            });
	if (iter == table_list.end())
		return TRUE;

	std::list<table_node> holder;
	holder.splice(holder.end(), table_list, iter);
	auto ptnode = &holder.back();
	snprintf(sql_string, std::size(sql_string), "DROP TABLE t%u", table_id);
	if (pdb->eph_exec(sql_string) != SQLITE_OK)
		/* ignore; the id won't be reused anyway */;
	if (ptnode->parked)
		/* nobody uses it; the next load builds it fresh */
		return TRUE;
	/*
	 * an accel-sorted table keeps its order only in accel_tag/
	 * accel_dir (psorts is null), so give that back to the loader;
	 * the reload used to come back unsorted.
	 */
	SORT_ORDER accel_so{};
	SORTORDER_SET accel_set{};
	const SORTORDER_SET *sorts = ptnode->psorts;
	if (ptnode->accel_dir != 0) {
		accel_so.type = PROP_TYPE(ptnode->accel_tag);
		accel_so.propid = PROP_ID(ptnode->accel_tag);
		accel_so.table_sort = ptnode->accel_dir > 0 ? TABLE_SORT_ASCEND : TABLE_SORT_DESCEND;
		accel_set.count = 1;
		accel_set.psort = &accel_so;
		sorts = &accel_set;
	}
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	b_result = table_load_content_table(*pdb, dbase, ptnode->cpid,
			ptnode->folder_id, ptnode->username, ptnode->table_flags,
			ptnode->prestriction, sorts, ptnode->remote_id,
			&table_id, &row_count);
	pdb->notify_cttbl_reload(table_id, *dbase, notifq);
	dg_notify(std::move(notifq));
	return b_result;
}

static BOOL table_load_permissions(sqlite3 *psqlite,
	uint64_t folder_id, sqlite3_stmt *pstmt, uint32_t *prow_count)
{
	BOOL b_default;
	BOOL b_anonymous;
	uint64_t member_id;
	char sql_string[256];
	const char *pusername;
	
	snprintf(sql_string, std::size(sql_string), "SELECT member_id, username"
	          " FROM permissions WHERE folder_id=%llu", LLU{folder_id});
	auto pstmt1 = gx_sql_prep(psqlite, sql_string);
	if (pstmt1 == nullptr)
		return FALSE;
	b_default = FALSE;
	b_anonymous = FALSE;
	while (pstmt1.step() == SQLITE_ROW) {
		member_id = sqlite3_column_int64(pstmt1, 0);
		sqlite3_bind_int64(pstmt, 1, member_id);
		if (gx_sql_step(pstmt) != SQLITE_DONE)
			return FALSE;
		(*prow_count) ++;
		sqlite3_reset(pstmt);
		if (sqlite3_column_type(pstmt1, 1) == SQLITE_NULL)
			return FALSE;
		pusername = reinterpret_cast<const char *>(sqlite3_column_text(pstmt1, 1));
		if (*pusername == '\0')
			b_anonymous = TRUE;
		else if (strcasecmp("default", pusername) == 0)
			b_default = TRUE;
	}
	if (!b_default) {
		sqlite3_bind_int64(pstmt, 1, MEMBER_ID_DEFAULT);
		if (gx_sql_step(pstmt) != SQLITE_DONE)
			return FALSE;
		(*prow_count) ++;
		sqlite3_reset(pstmt);
	}
	if (!b_anonymous) {
		sqlite3_bind_int64(pstmt, 1, MEMBER_ID_ANONYMOUS);
		if (gx_sql_step(pstmt) != SQLITE_DONE)
			return FALSE;
		(*prow_count) ++;
		sqlite3_reset(pstmt);
	}
	return TRUE;
}

BOOL exmdb_server::load_permission_table(const char *dir, eid_t folder_id,
    uint32_t table_flags, uint32_t *ptable_id, uint32_t *prow_count) try
{
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto table_id = pdb->alloc_handle_id();
	if (table_id == 0)
		return false;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val  = folder_id.gcv();
	auto table_transact = gx_sql_begin(pdb->m_sqlite_eph, txn_mode::write);
	if (!table_transact)
		return false;
	snprintf(sql_string, std::size(sql_string), "CREATE TABLE t%u (idx INTEGER PRIMARY KEY "
		"AUTOINCREMENT, member_id INTEGER UNIQUE NOT NULL)", table_id);
	if (pdb->eph_exec(sql_string) != SQLITE_OK)
		return FALSE;

	std::list<table_node> holder;
	auto ptnode = &holder.emplace_back();
	ptnode->table_id = table_id;
	auto remote_id = exmdb_server::get_remote_id();
	if (NULL != remote_id) {
		ptnode->remote_id = strdup(remote_id);
		if (ptnode->remote_id == nullptr)
			return FALSE;
	}
	ptnode->type = table_type::permission;
	ptnode->folder_id = fid_val;
	ptnode->table_flags = table_flags;
	snprintf(sql_string, std::size(sql_string), "INSERT INTO t%u "
		"(member_id) VALUES (?)", ptnode->table_id);
	auto pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	*prow_count = 0;
	if (!table_load_permissions(pdb->psqlite, fid_val, pstmt, prow_count))
		return FALSE;
	pstmt.finalize();
	if (table_transact.commit() != SQLITE_OK)
		return false;
	*ptable_id = ptnode->table_id;
	auto dbase = pdb->lock_base_wr();
	dbase->tables.table_list.splice(dbase->tables.table_list.end(), std::move(holder));
	return TRUE;
} catch (const std::bad_alloc &) {
	return false;
}

static bool table_evaluate_rule_restriction(sqlite3 *psqlite, uint64_t rule_id,
    const RESTRICTION *pres)
{
	void *pvalue;
	void *pvalue1;
	
	switch (pres->rt) {
	case RES_AND:
		for (size_t i = 0; i < pres->andor->count; ++i)
			if (!table_evaluate_rule_restriction(psqlite,
			    rule_id, &pres->andor->pres[i]))
				return FALSE;
		return TRUE;
	case RES_OR:
		for (size_t i = 0; i < pres->andor->count; ++i)
			if (table_evaluate_rule_restriction(psqlite,
			    rule_id, &pres->andor->pres[i]))
				return TRUE;
		return false;
	case RES_NOT:
		if (table_evaluate_rule_restriction(psqlite,
		    rule_id, &pres->xnot->res))
			return FALSE;
		return TRUE;
	case RES_CONTENT: {
		auto rcon = pres->cont;
		if (!rcon->comparable())
			return FALSE;
		if (!common_util_get_rule_property(rule_id, psqlite,
		    rcon->proptag, &pvalue))
			return FALSE;
		return rcon->eval(pvalue);
	}
	case RES_PROPERTY: {
		auto rprop = pres->prop;
		if (!rprop->comparable())
			return false;
		if (!common_util_get_rule_property(rule_id, psqlite,
		    rprop->proptag, &pvalue))
			return FALSE;
		if (pvalue == nullptr || rprop->proptag != PR_ANR)
			return rprop->eval(pvalue);
		return strcasestr(static_cast<char *>(pvalue),
		       static_cast<char *>(rprop->propval.pvalue)) != nullptr;
	}
	case RES_PROPCOMPARE: {
		auto rprop = pres->pcmp;
		if (!rprop->comparable())
			return FALSE;
		if (!common_util_get_rule_property(rule_id, psqlite,
		    rprop->proptag1, &pvalue) || pvalue == nullptr)
			return FALSE;
		if (!common_util_get_rule_property(rule_id, psqlite,
		    rprop->proptag2, &pvalue1) || pvalue1 == nullptr)
			return FALSE;
		return propval_compare_relop(rprop->relop,
		       PROP_TYPE(rprop->proptag1), pvalue, pvalue1);
	}
	case RES_BITMASK: {
		auto rbm = pres->bm;
		if (!rbm->comparable())
			return FALSE;
		if (!common_util_get_rule_property(rule_id, psqlite,
		    rbm->proptag, &pvalue))
			return FALSE;
		return rbm->eval(pvalue);
	}
	case RES_SIZE: {
		auto rsize = pres->size;
		if (!common_util_get_rule_property(rule_id, psqlite,
		    rsize->proptag, &pvalue))
			return FALSE;
		return rsize->eval(pvalue);
	}
	case RES_EXIST:
		if (!common_util_get_rule_property(rule_id, psqlite,
		    pres->exist->proptag, &pvalue) || pvalue == nullptr)
			return FALSE;
		return TRUE;
	case RES_COMMENT:
	case RES_ANNOTATION:
		if (pres->comment->pres == nullptr)
			return TRUE;
		return table_evaluate_rule_restriction(psqlite, rule_id,
		       pres->comment->pres);
	default:
		mlog(LV_WARN, "W-2240: restriction type %u unevaluated",
			static_cast<unsigned int>(pres->rt));
		return FALSE;
	}	
	return FALSE;
}

static BOOL table_load_rules(sqlite3 *psqlite, uint64_t folder_id,
	uint8_t table_flags, const RESTRICTION *prestriction,
	sqlite3_stmt *pstmt, uint32_t *prow_count)
{
	uint64_t rule_id;
	char sql_string[80];
	
	snprintf(sql_string, std::size(sql_string), "SELECT rule_id FROM "
	          "rules WHERE folder_id=%llu", LLU{folder_id});
	auto pstmt1 = gx_sql_prep(psqlite, sql_string);
	if (pstmt1 == nullptr)
		return FALSE;
	while (pstmt1.step() == SQLITE_ROW) {
		rule_id = sqlite3_column_int64(pstmt1, 0);
		if (prestriction != nullptr &&
		    !table_evaluate_rule_restriction(psqlite, rule_id, prestriction))
			continue;
		sqlite3_bind_int64(pstmt, 1, rule_id);
		if (gx_sql_step(pstmt) != SQLITE_DONE)
			return FALSE;
		(*prow_count) ++;
		sqlite3_reset(pstmt);
	}
	return TRUE;
}

BOOL exmdb_server::load_rule_table(const char *dir, eid_t folder_id,
    uint8_t table_flags, const RESTRICTION *prestriction, uint32_t *ptable_id,
    uint32_t *prow_count) try
{
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto table_id = pdb->alloc_handle_id();
	if (table_id == 0)
		return false;
	folder_id = cu_resolve_folder(pdb->psqlite, folder_id);
	auto fid_val  = folder_id.gcv();
	auto table_transact = gx_sql_begin(pdb->m_sqlite_eph, txn_mode::write);
	if (!table_transact)
		return false;
	snprintf(sql_string, std::size(sql_string), "CREATE TABLE t%u (idx INTEGER PRIMARY KEY "
		"AUTOINCREMENT, rule_id INTEGER UNIQUE NOT NULL)", table_id);
	if (pdb->eph_exec(sql_string) != SQLITE_OK)
		return FALSE;

	std::list<table_node> holder;
	auto ptnode = &holder.emplace_back();
	ptnode->table_id = table_id;
	auto remote_id = exmdb_server::get_remote_id();
	if (NULL != remote_id) {
		ptnode->remote_id = strdup(remote_id);
		if (ptnode->remote_id == nullptr)
			return FALSE;
	}
	ptnode->type = table_type::rule;
	ptnode->folder_id = fid_val;
	if (NULL != prestriction) {
		ptnode->prestriction = prestriction->dup();
		if (ptnode->prestriction == nullptr)
			return FALSE;
	}
	snprintf(sql_string, std::size(sql_string), "INSERT INTO t%u "
		"(rule_id) VALUES (?)", ptnode->table_id);
	auto pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	*prow_count = 0;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	if (!table_load_rules(pdb->psqlite, fid_val, table_flags, prestriction,
	    pstmt, prow_count))
		return FALSE;
	sql_transact = xtransaction();
	pstmt.finalize();
	if (table_transact.commit() != SQLITE_OK)
		return false;
	auto dbase = pdb->lock_base_wr();
	dbase->tables.table_list.splice(dbase->tables.table_list.end(), std::move(holder));
	*ptable_id = ptnode->table_id;
	return TRUE;
} catch (const std::bad_alloc &) {
	return false;
}

BOOL exmdb_server::unload_table(const char *dir, uint32_t table_id)
{
	char sql_string[128];
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	/* Only one SQL operation, no transaction needed. */
	auto dbase = pdb->lock_base_wr();
	auto &table_list = dbase->tables.table_list;
	auto iter = std::find_if(table_list.begin(), table_list.end(),
	            [&](const table_node &t) { return t.table_id == table_id; });
	if (iter == table_list.end())
		return TRUE;
	if (iter->parked)
		return TRUE;
	if (table_parkable(*iter)) {
		auto key = park_rkey(iter->prestriction);
		if (key.has_value()) {
			iter->parked = true;
			iter->park_stale = false;
			iter->parked_since = tp_now();
			iter->park_rkey = std::move(*key);
			iter->b_hint = false;
			std::list<table_node> gone;
			park_expire(table_list, gone);
			dbase.reset();
			mlog(LV_DEBUG, "exmdb: %s: parked table %u, dropped %zu", dir, table_id, gone.size());
			park_drop(*pdb, gone);
			return TRUE;
		}
	}

	std::list<table_node> holder;
	holder.splice(holder.end(), table_list, iter);
	/*
	 * Removing the node from table_list under the lock is what makes the
	 * table unobservable (readers check the list first). The physical
	 * DROP can then run unlocked, since table ids are never reused.
	 */
	dbase.reset();
	snprintf(sql_string, std::size(sql_string), "DROP TABLE t%u", table_id);
	if (pdb->eph_exec(sql_string) != SQLITE_OK)
		/* ignore - table_id is not going to get reused anyway */;
	return TRUE;
}

BOOL exmdb_server::sum_table(const char *dir,
	uint32_t table_id, uint32_t *prows)
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	/*
	 * Hold the base lock so reload_content_table/unload_table cannot
	 * drop t$id while it is being counted.
	 */
	auto dbase = pdb->lock_base_rd();
	auto &table_list = dbase->tables.table_list;
	if (std::none_of(table_list.cbegin(), table_list.cend(),
	    [&](const table_node &t) { return t.table_id == table_id; }))
		return FALSE;
	return table_sum_table_count(*pdb, table_id, prows);
}

static BOOL table_column_content_tmptbl(
	sqlite3_stmt *pstmt, sqlite3_stmt *pstmt1, sqlite3_stmt *pstmt2,
	const SORTORDER_SET *psorts, uint64_t folder_id, int row_type,
    proptag_t proptag, proptag_t instance_tag, proptag_t extremum_tag,
	void **ppvalue)
{
	int i;
	int depth;
	uint64_t row_id;
	
	switch (proptag) {
	case PidTagFolderId: {
		if (row_type != CONTENT_ROW_HEADER)
			break;
		auto v = cu_alloc<uint64_t>();
		*ppvalue = v;
		if (*ppvalue != nullptr)
			*v = eid_t(1, folder_id);
		return TRUE;
	}
	case PidTagInstID:
		*ppvalue = common_util_column_sqlite_statement(pstmt, 3, PT_I8);
		if (*ppvalue == nullptr)
			return TRUE;
		*static_cast<uint64_t *>(*ppvalue) = row_type == CONTENT_ROW_MESSAGE ?
			eid_t(1, *static_cast<uint64_t *>(*ppvalue)) :
			eid_t(2, *static_cast<uint64_t *>(*ppvalue) & NFID_LOWER_PART);
		return TRUE;
	case PidTagInstanceNum:
		*ppvalue = common_util_column_sqlite_statement(pstmt, 10, PT_LONG);
		return TRUE;
	case PR_ROW_TYPE: {
		auto v = cu_alloc<uint32_t>();
		*ppvalue = v;
		if (v == nullptr)
			return false;
		*v = psorts == nullptr || psorts->ccategories == 0 ||
		     row_type == CONTENT_ROW_MESSAGE ? TBL_LEAF_ROW :
			sqlite3_column_int64(pstmt, 8) == 0 ? TBL_EMPTY_CATEGORY :
			sqlite3_column_int64(pstmt, 5) == 0 ? TBL_COLLAPSED_CATEGORY :
			TBL_EXPANDED_CATEGORY;
		return TRUE;
	}
	case PR_DEPTH:
		*ppvalue = psorts != nullptr && psorts->ccategories != 0 ?
		           common_util_column_sqlite_statement(pstmt, 7, PT_LONG) :
		           nullptr;
		return TRUE;
	case PR_CONTENT_COUNT: {
		if (row_type != CONTENT_ROW_MESSAGE) {
			*ppvalue = common_util_column_sqlite_statement(pstmt, 8, PT_LONG);
			return TRUE;
		}
		*ppvalue = nullptr;
		return TRUE;
	}
	case PR_CONTENT_UNREAD: {
		if (row_type != CONTENT_ROW_MESSAGE) {
			*ppvalue = common_util_column_sqlite_statement(pstmt, 9, PT_LONG);
			return TRUE;
		}
		*ppvalue = nullptr;
		return TRUE;
	}
	}
	if (CONTENT_ROW_MESSAGE == row_type) {
		if (instance_tag == 0 || instance_tag != proptag)
			return false;
		*ppvalue = common_util_column_sqlite_statement(pstmt,
		           11, PROP_TYPE(instance_tag) & ~MVI_FLAG);
		return TRUE;
	}
	if (psorts == nullptr || psorts->ccategories == 0)
		return FALSE;
	if (extremum_tag == proptag) {
		*ppvalue = common_util_column_sqlite_statement(pstmt, 12, PROP_TYPE(proptag));
		return TRUE;
	}
	for (i=psorts->ccategories-1; i>=0; i--) {
		auto tmp_proptag = PROP_TAG(psorts->psort[i].type, psorts->psort[i].propid);
		if (proptag == tmp_proptag)
			break;
	}
	if (i < 0)
		return FALSE;
	depth = sqlite3_column_int64(pstmt, 7);
	if (i > depth)
		return FALSE;
	row_id = sqlite3_column_int64(pstmt, 0);
	for (; depth>i; depth--) {
		sqlite3_bind_int64(pstmt1, 1, row_id);
		if (gx_sql_step(pstmt1) != SQLITE_ROW)
			return FALSE;
		row_id = sqlite3_column_int64(pstmt1, 0);
		sqlite3_reset(pstmt1);
	}
	sqlite3_bind_int64(pstmt2, 1, row_id);
	if (gx_sql_step(pstmt2) != SQLITE_ROW)
		return FALSE;
	*ppvalue = common_util_column_sqlite_statement(pstmt2, 0,
	           PROP_TYPE(proptag) & ~MVI_FLAG);
	sqlite3_reset(pstmt2);
	return TRUE;
}

static void table_truncate_string(cpid_t cpid, char *pstring)
{
	cpid_cstr_compatible(cpid);
	auto string_len = strlen(pstring);
	if (string_len <= 510)
		return;
	pstring[510] = '\0';
	/*
	 * We might have cut off the value in the middle of a multibyte
	 * sequence, which now needs fixup. To that end, iconv is employed,
	 * which will stop at the first illegal/incomplete sequence.
	 */
	auto charset = cpid_to_cset(cpid);
	if (charset == nullptr)
		return;
	char tmp_buff[512];
	size_t in_len = 510, out_len = std::min(string_len, std::size(tmp_buff));
	auto pin  = pstring;
	auto pout = tmp_buff;
	memset(tmp_buff, 0, sizeof(tmp_buff));
	auto conv_id = iconv_open(charset, charset);
	if (conv_id == (iconv_t)-1)
		return;
	while (in_len > 0)
		if (iconv(conv_id, &pin, &in_len, &pout, &out_len) == static_cast<size_t>(-1))
			/* ignore */;
	if (iconv(conv_id, nullptr, nullptr, &pout, &out_len) == static_cast<size_t>(-1))
		/* ignore */;
	iconv_close(conv_id);
	if (out_len < sizeof(tmp_buff))
		gx_strlcpy(pstring, tmp_buff, string_len + 1);
}

const table_node *db_base::find_table(uint32_t table_id) const
{
	for (const auto &t : tables.table_list)
		if (t.table_id == table_id)
			return &t;
	return nullptr;
}

static bool query_hierarchy(db_conn &db, cpid_t cpid, uint32_t table_id,
    proptag_cspan pproptags, uint32_t start_pos, int32_t row_needed,
    TARRAY_SET *pset)
{
	char sql_string[1024];
	int32_t end_pos;

	if (row_needed > 0) {
		end_pos = start_pos + row_needed;
		snprintf(sql_string, std::size(sql_string), "SELECT folder_id, depth FROM"
			" t%u WHERE idx>=%u AND idx<%u ORDER BY idx ASC",
			table_id, start_pos + 1, end_pos + 1);
		// XXX: ridiculously large upfront allocation,
		// we do not know yet how many rows will come back
		pset->pparray = cu_alloc<TPROPVAL_ARRAY *>(row_needed);
	} else {
		end_pos = start_pos + row_needed;
		if (end_pos < 0)
			end_pos = 0;
		snprintf(sql_string, std::size(sql_string), "SELECT folder_id, depth FROM "
			"t%u WHERE idx>%u AND idx<=%u ORDER BY idx DESC",
			table_id, end_pos + 1, start_pos + 1);
		pset->pparray = cu_alloc<TPROPVAL_ARRAY *>(start_pos - end_pos);
	}
	if (pset->pparray == nullptr)
		return FALSE;
	auto pstmt = db.eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	auto sql_transact = gx_sql_begin(db.psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	if (!db.begin_optim())
		return FALSE;
	auto cl_0 = HX::make_scope_exit([&]() { db.end_optim(); });
	while (pstmt.step() == SQLITE_ROW) {
		auto folder_id = pstmt.col_uint64(0);
		auto mrow = pset->pparray[pset->count] = cu_alloc<TPROPVAL_ARRAY>();
		if (mrow == nullptr)
			return FALSE;
		mrow->count = 0;
		mrow->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
		if (mrow->ppropval == nullptr)
			return FALSE;
		cu_folder_memo memo;
		for (const auto tag : pproptags) {
			void *pvalue = nullptr;
			if (tag == PR_DEPTH) {
				auto v = cu_alloc<uint32_t>();
				pvalue = v;
				if (pvalue == nullptr)
					return FALSE;
				*v = sqlite3_column_int64(pstmt, 1);
			} else {
				if (!cu_get_property(MAPI_FOLDER, folder_id, cpid,
				    db, tag, &pvalue, &memo))
					return FALSE;
				if (pvalue == nullptr)
					continue;
				switch (PROP_TYPE(tag)) {
				case PT_UNICODE:
					utf8_truncate(static_cast<char *>(pvalue), 255);
					break;
				case PT_STRING8:
					table_truncate_string(cpid, static_cast<char *>(pvalue));
					break;
				case PT_BINARY:
					if (static_cast<BINARY *>(pvalue)->cb > 510)
						static_cast<BINARY *>(pvalue)->cb = 510;
					break;
				}
			}
			mrow->emplace_back(tag, pvalue);
		}
		++pset->count;
	}
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	return TRUE;
}

static bool query_content(db_conn &db, cpid_t cpid, uint32_t table_id,
    proptag_cspan pproptags, uint32_t start_pos, int32_t row_needed,
    const table_node *ptnode, TARRAY_SET *pset)
{
	char sql_string[1024];
	int32_t end_pos;

	if (row_needed > 0) {
		end_pos = start_pos + row_needed;
		snprintf(sql_string, std::size(sql_string), "SELECT * FROM t%u"
			" WHERE idx>=%u AND idx<%u ORDER BY idx ASC",
			table_id, start_pos + 1, end_pos + 1);
		pset->pparray = cu_alloc<TPROPVAL_ARRAY *>(row_needed);
	} else {
		end_pos = start_pos + row_needed;
		if (end_pos < 0)
			end_pos = 0;
		snprintf(sql_string, std::size(sql_string), "SELECT * FROM t%u"
			" WHERE idx>=%u AND idx<%u ORDER BY idx DESC",
			table_id, end_pos + 1, start_pos + 1);
		pset->pparray = cu_alloc<TPROPVAL_ARRAY *>(start_pos - end_pos);
	}
	if (pset->pparray == nullptr)
		return FALSE;
	auto pstmt = db.eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	xstmt pstmt1, pstmt2;
	if (NULL != ptnode->psorts && ptnode->psorts->ccategories > 0) {
		snprintf(sql_string, std::size(sql_string), "SELECT parent_id FROM"
			" t%u WHERE row_id=?", ptnode->table_id);
		pstmt1 = db.eph_prep(sql_string);
		if (pstmt1 == nullptr)
			return FALSE;
	}
	if (ptnode->psorts != nullptr) {
		snprintf(sql_string, std::size(sql_string), "SELECT value FROM"
			" t%u WHERE row_id=?", ptnode->table_id);
		pstmt2 = db.eph_prep(sql_string);
		if (pstmt2 == nullptr)
			return FALSE;
	}
	auto sql_transact = gx_sql_begin(db.psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	auto sql_transact_eph = gx_sql_begin(db.m_sqlite_eph, txn_mode::read);
	if (!sql_transact_eph)
		return false;
	if (!db.begin_optim())
		return FALSE;
	auto cl_0 = HX::make_scope_exit([&]() { db.end_optim(); });
	while (pstmt.step() == SQLITE_ROW) {
		auto inst_id = pstmt.col_uint64(3);
		uint32_t row_type = pstmt.col_uint64(4);
		auto mrow = pset->pparray[pset->count] = cu_alloc<TPROPVAL_ARRAY>();
		if (mrow == nullptr)
			return FALSE;
		mrow->count = 0;
		mrow->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
		if (mrow->ppropval == nullptr)
			return FALSE;
		for (const auto tag : pproptags) {
			void *pvalue = nullptr;
			if (!table_column_content_tmptbl(pstmt, pstmt1,
			    pstmt2, ptnode->psorts, ptnode->folder_id, row_type,
			    tag, ptnode->instance_tag,
			    ptnode->extremum_tag, &pvalue)) {
				if (row_type == CONTENT_ROW_HEADER)
					continue;
				if (!cu_get_property(MAPI_MESSAGE, inst_id, cpid,
				    db, tag, &pvalue))
					return FALSE;
			}
			if (pvalue == nullptr)
				continue;
			switch (PROP_TYPE(tag)) {
			case PT_UNICODE:
				utf8_truncate(static_cast<char *>(pvalue), 255);
				break;
			case PT_STRING8:
				table_truncate_string(cpid, static_cast<char *>(pvalue));
				break;
			case PT_BINARY:
				if (static_cast<BINARY *>(pvalue)->cb > 510)
					static_cast<BINARY *>(pvalue)->cb = 510;
				break;
			}
			mrow->emplace_back(tag, pvalue);
		}
		++pset->count;
	}
	sql_transact_eph = xtransaction();
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	return TRUE;
}

static bool query_perm(db_conn &db, cpid_t cpid, uint32_t table_id,
    proptag_cspan pproptags, uint32_t start_pos, int32_t row_needed,
    const table_node *ptnode, TARRAY_SET *pset)
{
	char sql_string[1024];
	int32_t end_pos;

	if (row_needed > 0) {
		end_pos = start_pos + row_needed;
		snprintf(sql_string, std::size(sql_string), "SELECT member_id FROM t%u "
			"WHERE idx>=%u AND idx<%u ORDER BY idx ASC",
			table_id, start_pos + 1, end_pos + 1);
		pset->pparray = cu_alloc<TPROPVAL_ARRAY *>(row_needed);
	} else {
		end_pos = start_pos + row_needed;
		if (end_pos < 0)
			end_pos = 0;
		snprintf(sql_string, std::size(sql_string), "SELECT member_id FROM t%u "
			"WHERE idx>%u AND idx<=%u ORDER BY idx DESC",
			table_id, end_pos + 1, start_pos + 1);
		pset->pparray = cu_alloc<TPROPVAL_ARRAY *>(start_pos - end_pos);
	}
	if (pset->pparray == nullptr)
		return FALSE;
	auto pstmt = db.eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW) {
		auto member_id = pstmt.col_int64(0);
		auto mrow = pset->pparray[pset->count] = cu_alloc<TPROPVAL_ARRAY>();
		if (mrow == nullptr)
			return FALSE;
		mrow->count = 0;
		mrow->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
		if (mrow->ppropval == nullptr)
			return FALSE;
		for (const auto tag : pproptags) {
			void *pvalue = nullptr;
			auto u_tag = tag;
			if (u_tag == PR_MEMBER_NAME_A)
				u_tag = PR_MEMBER_NAME;
			if (!cu_get_permission_property(member_id,
			    db.psqlite, u_tag, &pvalue))
				return FALSE;
			if (tag == PR_MEMBER_RIGHTS &&
			    !(ptnode->table_flags & PERMISSIONS_TABLE_FLAG_INCLUDEFREEBUSY))
				*static_cast<uint32_t *>(pvalue) &= ~(frightsFreeBusySimple | frightsFreeBusyDetailed);
			if (tag == PR_MEMBER_RIGHTS &&
			    (ptnode->table_flags & PERMISSIONS_TABLE_FLAG_ROPFILTER))
				*static_cast<uint32_t *>(pvalue) &= rightsMaxROP;
			if (pvalue == nullptr)
				continue;
			if (tag == PR_MEMBER_NAME_A)
				mrow->emplace_back(tag, cu_utf8_to_mb_dup(cpid, static_cast<char *>(pvalue)));
			else
				mrow->emplace_back(tag, pvalue);
		}
		++pset->count;
	}
	return TRUE;
}

static bool query_rule(db_conn &db, cpid_t cpid, uint32_t table_id,
    proptag_cspan pproptags, uint32_t start_pos, int32_t row_needed,
    TARRAY_SET *pset)
{
	char sql_string[1024];
	int32_t end_pos;

	if (row_needed > 0) {
		end_pos = start_pos + row_needed;
		snprintf(sql_string, std::size(sql_string), "SELECT rule_id FROM t%u "
			"WHERE idx>=%u AND idx<%u ORDER BY idx ASC",
			table_id, start_pos + 1, end_pos + 1);
		pset->pparray = cu_alloc<TPROPVAL_ARRAY *>(row_needed);
	} else {
		end_pos = start_pos + row_needed;
		if (end_pos < 0)
			end_pos = 0;
		snprintf(sql_string, std::size(sql_string), "SELECT rule_id FROM t%u "
			"WHERE idx>%u AND idx<=%u ORDER BY idx DESC",
			table_id, end_pos + 1, start_pos + 1);
		pset->pparray = cu_alloc<TPROPVAL_ARRAY *>(start_pos - end_pos);
	}
	if (pset->pparray == nullptr)
		return FALSE;
	auto pstmt = db.eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW) {
		auto rule_id = pstmt.col_uint64(0);
		auto mrow = pset->pparray[pset->count] = cu_alloc<TPROPVAL_ARRAY>();
		if (mrow == nullptr)
			return FALSE;
		mrow->count = 0;
		mrow->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
		if (mrow->ppropval == nullptr)
			return FALSE;
		for (const auto tag : pproptags) {
			void *pvalue = nullptr;
			auto u_tag = tag;
			if (u_tag == PR_RULE_NAME_A)
				u_tag = PR_RULE_NAME;
			else if (u_tag == PR_RULE_PROVIDER_A)
				u_tag = PR_RULE_PROVIDER;
			if (!common_util_get_rule_property(rule_id,
			    db.psqlite, u_tag, &pvalue))
				return FALSE;
			if (pvalue == nullptr)
				continue;
			if (tag == PR_RULE_NAME_A || tag == PR_RULE_PROVIDER_A)
				mrow->emplace_back(tag, cu_utf8_to_mb_dup(cpid, static_cast<char *>(pvalue)));
			else
				mrow->emplace_back(tag, pvalue);
		}
		++pset->count;
	}
	return TRUE;
}

/**
 * @username:   Used for retrieving public store readstates
 *
 * ...every property value returned in a row MUST
 * be less than or equal to 510 bytes in size.
 *
 * XXX: But that's stupid for rules, which are not objects and cannot be opened
 * any other way.
 */
/* what the table of this call is, for the slow-call log (parser.cpp) */
static void exrpc_note_table(const table_node &t)
{
	auto &n = g_exrpc_note;
	n.folder_id = t.folder_id;
	n.type = static_cast<int>(t.type);
	n.flags = t.table_flags;
	n.restricted = t.prestriction != nullptr;
	n.accel = t.accel_dir != 0;
	n.nsorts = 0;
	if (n.accel) {
		n.sort_tags[0] = t.accel_tag;
		n.sort_desc[0] = t.accel_dir < 0;
		n.nsorts = 1;
	} else if (t.psorts != nullptr) {
		for (unsigned int i = 0; i < t.psorts->count && n.nsorts < std::size(n.sort_tags); ++i, ++n.nsorts) {
			n.sort_tags[n.nsorts] = PROP_TAG(t.psorts->psort[i].type, t.psorts->psort[i].propid);
			n.sort_desc[n.nsorts] = t.psorts->psort[i].table_sort != TABLE_SORT_ASCEND;
		}
	}
}

BOOL exmdb_server::query_table(const char *dir, const char *username,
    cpid_t cpid, uint32_t table_id, proptag_cspan pproptags,
    uint32_t start_pos, int32_t row_needed, TARRAY_SET *pset) try
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	/* Transaction is managed in query_* subfunctions. */
	pset->count = 0;
	pset->pparray = NULL;
	auto dbase = pdb->lock_base_rd();
	auto ptnode = dbase->find_table(table_id);
	if (ptnode == nullptr)
		return TRUE;
	exrpc_note_table(*ptnode);
	if (!exmdb_server::is_private())
		exmdb_server::set_public_username(username);
	auto cl_0 = HX::make_scope_exit([]() STATIC_IN_CXX23 { exmdb_server::set_public_username(nullptr); });
	switch (ptnode->type) {
	case table_type::hierarchy:
		return query_hierarchy(*pdb, cpid, table_id,
		       pproptags, start_pos, row_needed, pset);
	case table_type::content:
		return query_content(*pdb, cpid, table_id, pproptags,
		       start_pos, row_needed, ptnode, pset);
	case table_type::permission:
		return query_perm(*pdb, cpid, table_id, pproptags,
		       start_pos, row_needed, ptnode, pset);
	case table_type::rule:
		return query_rule(*pdb, cpid, table_id, pproptags,
		       start_pos, row_needed, pset);
	}
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

static bool table_get_content_row_property(const void *pparam, proptag_t proptag,
    void **ppvalue)
{
	uint32_t *pinst_num;
	uint64_t parent_fid;
	
	auto prow_param = static_cast<const CONTENT_ROW_PARAM *>(pparam);
	if (proptag == PR_INSTANCE_SVREID) {
		auto eid = cu_alloc<SVREID>();
		if (eid == nullptr)
			return FALSE;
		*ppvalue = eid;
		eid->pbin = nullptr;
		if (CONTENT_ROW_HEADER == prow_param->row_type) {
			eid->folder_id  = eid_t(1, prow_param->folder_id);
			eid->message_id = eid_t(2, prow_param->inst_id & NFID_LOWER_PART);
			eid->instance = 0;
		} else {
			if (!common_util_get_message_parent_folder(prow_param->psqlite,
			    prow_param->inst_id, &parent_fid))
				return FALSE;	
			eid->folder_id  = eid_t(1, parent_fid);
			eid->message_id = eid_t(1, prow_param->inst_id);
			pinst_num = static_cast<uint32_t *>(common_util_column_sqlite_statement(
			            prow_param->pstmt, 10, PT_LONG));
			if (pinst_num == nullptr)
				return FALSE;
			eid->instance = *pinst_num;
		}
		return TRUE;
	}
	if (!table_column_content_tmptbl(prow_param->pstmt, prow_param->pstmt1,
	    prow_param->pstmt2, prow_param->psorts, prow_param->folder_id,
	    prow_param->row_type, proptag, prow_param->instance_tag,
	    prow_param->extremum_tag, ppvalue)) {
		if (CONTENT_ROW_HEADER == prow_param->row_type) {
			*ppvalue = NULL;
			return TRUE;
		}
		if (!cu_get_property(MAPI_MESSAGE, prow_param->inst_id,
		    prow_param->cpid, prow_param->db, proptag,
		    ppvalue))
			return FALSE;	
	}
	return TRUE;
}

static bool table_get_hierarchy_row_property(const void *pparam, proptag_t proptag,
    void **ppvalue)
{
	auto prow_param = static_cast<const HIERARCHY_ROW_PARAM *>(pparam);
	if (proptag != PR_DEPTH)
		return cu_get_property(MAPI_FOLDER, prow_param->folder_id,
		       prow_param->cpid, prow_param->db, proptag, ppvalue);
	auto v = cu_alloc<uint32_t>();
	*ppvalue = v;
	if (*ppvalue == nullptr)
		return FALSE;
	*v = sqlite3_column_int64(prow_param->pstmt, 2);
	return TRUE;
}

static bool table_evaluate_row_restriction(const RESTRICTION *pres,
    void *pparam, TABLE_GET_ROW_PROPERTY get_property)
{
	void *pvalue;
	void *pvalue1;
	
	switch (pres->rt) {
	case RES_AND:
		for (size_t i = 0; i < pres->andor->count; ++i)
			if (!table_evaluate_row_restriction(&pres->andor->pres[i],
			    pparam, get_property))
				return FALSE;
		return TRUE;
	case RES_OR:
		for (size_t i = 0; i < pres->andor->count; ++i)
			if (table_evaluate_row_restriction(&pres->andor->pres[i],
			    pparam, get_property))
				return TRUE;
		return FALSE;
	case RES_NOT:
		if (table_evaluate_row_restriction(&pres->xnot->res,
		    pparam, get_property))
			return FALSE;
		return TRUE;
	case RES_CONTENT: {
		auto rcon = pres->cont;
		if (!rcon->comparable())
			return FALSE;
		if (!get_property(pparam, rcon->proptag, &pvalue))
			return FALSE;
		return rcon->eval(pvalue);
	}
	case RES_PROPERTY: {
		auto rprop = pres->prop;
		if (!rprop->comparable())
			return false;
		if (!get_property(pparam, rprop->proptag, &pvalue))
			return FALSE;
		if (pvalue == nullptr || rprop->proptag != PR_ANR)
			return rprop->eval(pvalue);
		return strcasestr(static_cast<char *>(pvalue),
		       static_cast<char *>(rprop->propval.pvalue)) != nullptr;
	}
	case RES_PROPCOMPARE: {
		auto rprop = pres->pcmp;
		if (!rprop->comparable())
			return FALSE;
		if (!get_property(pparam, rprop->proptag1, &pvalue) ||
		    pvalue == nullptr)
			return FALSE;
		if (!get_property(pparam, rprop->proptag2, &pvalue1) ||
		    pvalue1 == nullptr)
			return FALSE;
		return propval_compare_relop(rprop->relop,
		       PROP_TYPE(rprop->proptag1), pvalue, pvalue1);
	}
	case RES_BITMASK: {
		auto rbm = pres->bm;
		if (!rbm->comparable())
			return FALSE;
		if (!get_property(pparam, rbm->proptag, &pvalue))
			return FALSE;
		return rbm->eval(pvalue);
	}
	case RES_SIZE: {
		auto rsize = pres->size;
		if (!get_property(pparam, rsize->proptag, &pvalue))
			return FALSE;
		return rsize->eval(pvalue);
	}
	case RES_EXIST:
		if (!get_property(pparam, pres->exist->proptag, &pvalue) ||
		    pvalue == nullptr)
			return FALSE;
		return TRUE;
	case RES_COMMENT:
	case RES_ANNOTATION:
		if (pres->comment->pres == nullptr)
			return TRUE;
		return table_evaluate_row_restriction(pres->comment->pres,
		       pparam, get_property);
	default:
		mlog(LV_WARN, "W-2241: restriction type %u unevaluated",
			static_cast<unsigned int>(pres->rt));
		return FALSE;
	}	
	return FALSE;
}

static bool match_tbl_hier(cpid_t cpid, uint32_t table_id, BOOL b_forward,
    uint32_t start_pos, const RESTRICTION *pres, proptag_cspan pproptags,
    int32_t *pposition, TPROPVAL_ARRAY *ppropvals, db_conn &db)
{
	char sql_string[1024];
	int idx = 0;

	if (b_forward)
		snprintf(sql_string, std::size(sql_string), "SELECT folder_id,"
		         " idx, depth FROM t%u WHERE idx>=%u ORDER BY"
		         " idx ASC", table_id, start_pos + 1);
	else
		snprintf(sql_string, std::size(sql_string), "SELECT folder_id,"
		         " idx, depth FROM t%u WHERE idx<=%u ORDER BY"
		         " idx DESC", table_id, start_pos + 1);
	auto pstmt = db.eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	auto sql_transact = gx_sql_begin(db.psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	while (pstmt.step() == SQLITE_ROW) {
		HIERARCHY_ROW_PARAM hierarchy_param{db};
		uint64_t folder_id;

		folder_id = sqlite3_column_int64(pstmt, 0);
		hierarchy_param.cpid = cpid;
		hierarchy_param.psqlite = db.psqlite;
		hierarchy_param.pstmt = pstmt;
		hierarchy_param.folder_id = folder_id;
		if (!table_evaluate_row_restriction(pres,
		    &hierarchy_param, table_get_hierarchy_row_property))
			continue;
		idx = sqlite3_column_int64(pstmt, 1);
		ppropvals->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
		if (ppropvals->ppropval == nullptr)
			return FALSE;
		cu_folder_memo memo;
		for (const auto tag : pproptags) {
			void *pvalue;
			if (tag == PR_DEPTH) {
				auto v = cu_alloc<uint32_t>();
				pvalue = v;
				if (pvalue == nullptr)
					return FALSE;
				*v = sqlite3_column_int64(pstmt, 2);
			} else {
				if (!cu_get_property(MAPI_FOLDER, folder_id, cpid,
				    db, tag, &pvalue, &memo))
					return FALSE;
				if (pvalue == nullptr)
					continue;
				switch (PROP_TYPE(tag)) {
				case PT_UNICODE:
					utf8_truncate(static_cast<char *>(pvalue), 255);
					break;
				case PT_STRING8:
					table_truncate_string(cpid, static_cast<char *>(pvalue));
					break;
				case PT_BINARY:
					if (static_cast<BINARY *>(pvalue)->cb > 510)
						static_cast<BINARY *>(pvalue)->cb = 510;
					break;
				}
			}
			ppropvals->emplace_back(tag, pvalue);
		}
		break;
	}
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	*pposition = idx - 1;
	return TRUE;
}

static bool match_tbl_ctnt(cpid_t cpid, uint32_t table_id, BOOL b_forward,
    uint32_t start_pos, const RESTRICTION *pres, proptag_cspan pproptags,
    int32_t *pposition, TPROPVAL_ARRAY *ppropvals, db_conn &db,
    const table_node *ptnode)
{
	char sql_string[1024];
	int row_type, idx = 0;
	uint64_t inst_id;

	/*
	 * a restriction that requires a Message-ID is evaluated on the
	 * rows of the messages the index gives for it only (plus the header
	 * rows of a categorized table); the others cannot match.
	 */
	std::string mid_cond;
	auto cand = msgid_candidates(db.psqlite, pres);
	if (cand.has_value()) {
		auto list = msgid_list(*cand);
		if (ptnode->psorts != nullptr && ptnode->psorts->ccategories > 0)
			mid_cond = fmt::format(" AND (row_type<>{} OR inst_id IN ({}))",
			           CONTENT_ROW_MESSAGE, list);
		else
			mid_cond = fmt::format(" AND inst_id IN ({})", list);
	}
	auto pstmt = db.eph_prep(b_forward ?
	             fmt::format("SELECT * FROM t{} WHERE idx>={}{} ORDER BY idx ASC",
	             table_id, start_pos + 1, mid_cond) :
	             fmt::format("SELECT * FROM t{} WHERE idx<={}{} ORDER BY idx DESC",
	             table_id, start_pos + 1, mid_cond));
	if (pstmt == nullptr)
		return FALSE;
	xstmt pstmt1, pstmt2;
	if (NULL != ptnode->psorts && ptnode->psorts->ccategories > 0) {
		snprintf(sql_string, std::size(sql_string), "SELECT parent_id FROM"
		         " t%u WHERE row_id=?", ptnode->table_id);
		pstmt1 = db.eph_prep(sql_string);
		if (pstmt1 == nullptr)
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "SELECT value FROM"
		         " t%u WHERE row_id=?", ptnode->table_id);
		pstmt2 = db.eph_prep(sql_string);
		if (pstmt2 == nullptr)
			return FALSE;
	} else {
		pstmt1 = NULL;
		pstmt2 = NULL;
	}
	auto sql_transact = gx_sql_begin(db.psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	auto sql_transact_eph = gx_sql_begin(db.m_sqlite_eph, txn_mode::read);
	if (!sql_transact_eph)
		return false;
	if (!db.begin_optim())
		return FALSE;
	auto cl_0 = HX::make_scope_exit([&]() { db.end_optim(); });
	while (pstmt.step() == SQLITE_ROW) {
		CONTENT_ROW_PARAM content_param{db};

		inst_id = sqlite3_column_int64(pstmt, 3);
		row_type = sqlite3_column_int64(pstmt, 4);
		content_param.cpid = cpid;
		content_param.psqlite = db.psqlite;
		content_param.pstmt = pstmt;
		content_param.pstmt1 = pstmt1;
		content_param.pstmt2 = pstmt2;
		content_param.folder_id = ptnode->folder_id;
		content_param.inst_id = inst_id;
		content_param.row_type = row_type;
		content_param.psorts = ptnode->psorts;
		content_param.instance_tag = ptnode->instance_tag;
		content_param.extremum_tag = ptnode->extremum_tag;
		if (!table_evaluate_row_restriction(pres,
		    &content_param, table_get_content_row_property))
			continue;
		idx = sqlite3_column_int64(pstmt, 1);
		ppropvals->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
		if (ppropvals->ppropval == nullptr)
			return FALSE;
		for (const auto tag : pproptags) {
			void *pvalue;
			if (!table_column_content_tmptbl(pstmt, pstmt1,
			    pstmt2, ptnode->psorts, ptnode->folder_id, row_type,
			    tag, ptnode->instance_tag,
			    ptnode->extremum_tag, &pvalue)) {
				if (row_type == CONTENT_ROW_HEADER)
					continue;
				if (!cu_get_property(MAPI_MESSAGE, inst_id, cpid,
				    db, tag, &pvalue))
					return FALSE;
			}
			if (pvalue == nullptr)
				continue;
			switch (PROP_TYPE(tag)) {
			case PT_UNICODE:
				utf8_truncate(static_cast<char *>(pvalue), 255);
				break;
			case PT_STRING8:
				table_truncate_string(cpid, static_cast<char *>(pvalue));
				break;
			case PT_BINARY:
				if (static_cast<BINARY *>(pvalue)->cb > 510)
					static_cast<BINARY *>(pvalue)->cb = 510;
				break;
			}
			ppropvals->emplace_back(tag, pvalue);
		}
		break;
	}
	sql_transact_eph = xtransaction();
	if (sql_transact.commit() != SQLITE_OK)
		return false;
	*pposition = idx - 1;
	return TRUE;
}

static bool match_tbl_rule(cpid_t cpid, uint32_t table_id, BOOL b_forward,
    uint32_t start_pos, const RESTRICTION *pres, proptag_cspan pproptags,
    int32_t *pposition, TPROPVAL_ARRAY *ppropvals, db_conn &db)
{
	char sql_string[1024];
	int idx = 0;
	uint64_t rule_id;

	if (b_forward)
		snprintf(sql_string, std::size(sql_string), "SELECT rule_id"
		         " idx FROM t%u WHERE idx>=%u ORDER BY"
		         " idx ASC", table_id, start_pos + 1);
	else
		snprintf(sql_string, std::size(sql_string), "SELECT rule_id,"
		         " idx FROM t%u WHERE idx<=%u ORDER BY"
		         " idx DESC", table_id, start_pos + 1);
	auto pstmt = db.eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW) {
		rule_id = sqlite3_column_int64(pstmt, 0);
		if (!table_evaluate_rule_restriction(
		    db.psqlite, rule_id, pres))
			continue;
		ppropvals->count = 0;
		ppropvals->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
		if (ppropvals->ppropval == nullptr)
			return FALSE;
		for (const auto tag : pproptags) {
			void *pvalue;
			auto u_tag = tag;
			if (u_tag == PR_RULE_NAME_A)
				u_tag = PR_RULE_NAME;
			else if (u_tag == PR_RULE_PROVIDER_A)
				u_tag = PR_RULE_PROVIDER;
			if (!common_util_get_rule_property(rule_id,
			    db.psqlite, u_tag, &pvalue))
				return FALSE;
			if (pvalue == nullptr)
				continue;
			if (tag == PR_RULE_NAME_A ||
			    tag == PR_RULE_PROVIDER_A)
				ppropvals->emplace_back(tag, cu_utf8_to_mb_dup(cpid, static_cast<char *>(pvalue)));
			else
				ppropvals->emplace_back(tag, pvalue);
		}
		break;
	}
	*pposition = idx - 1;
	return TRUE;
}

/**
 * @username:   Used for retrieving public store readstates
 */
BOOL exmdb_server::match_table(const char *dir, const char *username,
    cpid_t cpid, uint32_t table_id, BOOL b_forward, uint32_t start_pos,
    const RESTRICTION *pres, proptag_cspan pproptags,
    int32_t *pposition, TPROPVAL_ARRAY *ppropvals) try
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	/* Transaction is managed within match_tbl_* subfunctions. */
	auto dbase = pdb->lock_base_rd();
	auto ptnode = dbase->find_table(table_id);
	if (ptnode == nullptr) {
		*pposition = -1;
		return TRUE;
	}
	exrpc_note_table(*ptnode);
	if (!exmdb_server::is_private())
		exmdb_server::set_public_username(username);
	auto cl_0 = HX::make_scope_exit([]() STATIC_IN_CXX23 { exmdb_server::set_public_username(nullptr); });
	ppropvals->count = 0;
	ppropvals->ppropval = NULL;
	BOOL ret = TRUE;
	if (ptnode->type == table_type::hierarchy)
		ret = match_tbl_hier(cpid, table_id, b_forward, start_pos, pres,
		      pproptags, pposition, ppropvals, *pdb);
	else if (ptnode->type == table_type::content)
		ret = match_tbl_ctnt(cpid, table_id, b_forward, start_pos, pres,
		      pproptags, pposition, ppropvals, *pdb, ptnode);
	else if (ptnode->type == table_type::rule)
		ret = match_tbl_rule(cpid, table_id, b_forward, start_pos, pres,
		      pproptags, pposition, ppropvals, *pdb);
	else
		*pposition = -1;
	return ret;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

BOOL exmdb_server::locate_table(const char *dir,
	uint32_t table_id, uint64_t inst_id, uint32_t inst_num,
	int32_t *pposition, uint32_t *prow_type)
{
	int idx;
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	/* Only one SQL operation, no transaction needed. */
	auto dbase = pdb->lock_base_rd();
	auto ptnode = dbase->find_table(table_id);
	if (ptnode == nullptr) {
		*pposition = -1;
		return TRUE;
	}
	switch (ptnode->type) {
	case table_type::hierarchy:
		if (eid_t(inst_id).replid() == 1) {
			inst_id = eid_t(inst_id).gcv();
		} else {
			inst_id = eid_t(inst_id).replid();
			inst_id <<= 48;
			inst_id |= eid_t(inst_id).gcv();
		}
		snprintf(sql_string, std::size(sql_string), "SELECT idx FROM t%u "
		          "WHERE folder_id=%llu", ptnode->table_id, LLU{inst_id});
		break;
	case table_type::content:
		inst_id = eid_t(inst_id).replid() == 1 ?
		          eid_t(inst_id).gcv() :
		          eid_t(inst_id).gcv() | 0x100000000000000ULL;
		snprintf(sql_string, std::size(sql_string), "SELECT idx, row_type "
				"FROM t%u WHERE inst_id=%llu AND inst_num=%u",
				ptnode->table_id, LLU{inst_id}, inst_num);
		break;
	case table_type::permission:
		snprintf(sql_string, std::size(sql_string), "SELECT idx FROM t%u "
			"WHERE member_id=%llu", ptnode->table_id, LLU{inst_id});
		break;
	case table_type::rule:
		inst_id = eid_t(inst_id).gcv();
		snprintf(sql_string, std::size(sql_string), "SELECT idx FROM t%u "
		          "WHERE rule_id=%llu", ptnode->table_id, LLU{inst_id});
		break;
	default:
		return FALSE;
	}
	auto pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	*prow_type = 0;
	if (pstmt.step() == SQLITE_ROW) {
		idx = sqlite3_column_int64(pstmt, 0);
		if (ptnode->type == table_type::content)
			*prow_type = sqlite3_column_int64(pstmt, 1);
	} else {
		idx = 0;
	}
	*pposition = idx - 1;
	return TRUE;
}

static bool read_tblrow_hier(cpid_t cpid, uint32_t table_id,
    proptag_cspan pproptags, uint64_t inst_id, uint32_t inst_num,
    TPROPVAL_ARRAY *ppropvals, db_conn &db)
{
	uint32_t depth;
	uint64_t folder_id;
	char sql_string[1024];

	if (eid_t(inst_id).replid() == 1) {
		folder_id = eid_t(inst_id).gcv();
	} else {
		folder_id = eid_t(inst_id).replid();
		folder_id <<= 48;
		folder_id |= eid_t(inst_id).gcv();
	}
	snprintf(sql_string, std::size(sql_string), "SELECT depth FROM t%u"
	         " WHERE folder_id=%llu", table_id, LLU{folder_id});
	auto pstmt = db.eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	if (pstmt.step() != SQLITE_ROW) {
		ppropvals->count = 0;
		return TRUE;
	}
	depth = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();
	auto sql_transact = gx_sql_begin(db.psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	ppropvals->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
	if (ppropvals->ppropval == nullptr)
		return FALSE;
	cu_folder_memo memo;
	for (const auto tag : pproptags) {
		void *pvalue = nullptr;
		if (tag == PR_DEPTH) {
			auto v = cu_alloc<uint32_t>();
			pvalue = v;
			if (pvalue == nullptr)
				return FALSE;
			*v = depth;
		} else {
			if (!cu_get_property(MAPI_FOLDER, folder_id, cpid,
			    db, tag, &pvalue, &memo))
				return FALSE;
			if (pvalue == nullptr)
				continue;
			switch (PROP_TYPE(tag)) {
			case PT_UNICODE:
				utf8_truncate(static_cast<char *>(pvalue), 255);
				break;
			case PT_STRING8:
				table_truncate_string(cpid, static_cast<char *>(pvalue));
				break;
			case PT_BINARY:
				if (static_cast<BINARY *>(pvalue)->cb > 510)
					static_cast<BINARY *>(pvalue)->cb = 510;
				break;
			}
		}
		ppropvals->emplace_back(tag, pvalue);
	}
	return sql_transact.commit() == SQLITE_OK;
}

static bool read_tblrow_ctnt(cpid_t cpid, uint32_t table_id,
    proptag_cspan pproptags, uint64_t inst_id, uint32_t inst_num,
    TPROPVAL_ARRAY *ppropvals, db_conn &db, const table_node *ptnode)
{
	int row_type;
	char sql_string[1024];

	inst_id = eid_t(inst_id).replid() == 1 ?
		  eid_t(inst_id).gcv() :
		  eid_t(inst_id).gcv() | 0x100000000000000ULL;
	snprintf(sql_string, std::size(sql_string), "SELECT * FROM t%u"
	         " WHERE inst_id=%llu AND inst_num=%u",
	         table_id, LLU{inst_id}, inst_num);
	auto pstmt = db.eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	if (pstmt.step() != SQLITE_ROW) {
		ppropvals->count = 0;
		return TRUE;
	}
	row_type = sqlite3_column_int64(pstmt, 4);
	xstmt pstmt1, pstmt2;
	if (NULL != ptnode->psorts && ptnode->psorts->ccategories > 0) {
		snprintf(sql_string, std::size(sql_string), "SELECT parent_id FROM"
		         " t%u WHERE row_id=?", ptnode->table_id);
		pstmt1 = db.eph_prep(sql_string);
		if (pstmt1 == nullptr)
			return FALSE;
		snprintf(sql_string, std::size(sql_string), "SELECT value FROM"
		         " t%u WHERE row_id=?", ptnode->table_id);
		pstmt2 = db.eph_prep(sql_string);
		if (pstmt2 == nullptr)
			return FALSE;
	} else {
		pstmt1 = NULL;
		pstmt2 = NULL;
	}
	auto sql_transact = gx_sql_begin(db.psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	auto sql_transact_eph = gx_sql_begin(db.m_sqlite_eph, txn_mode::read);
	if (!sql_transact_eph)
		return false;
	ppropvals->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
	if (ppropvals->ppropval == nullptr)
		return FALSE;
	for (const auto tag : pproptags) {
		void *pvalue = nullptr;
		if (!table_column_content_tmptbl(pstmt, pstmt1,
		    pstmt2, ptnode->psorts, ptnode->folder_id, row_type,
		    tag, ptnode->instance_tag,
		    ptnode->extremum_tag, &pvalue)) {
			if (row_type == CONTENT_ROW_HEADER)
				continue;
			if (!cu_get_property(MAPI_MESSAGE, inst_id, cpid,
			    db, tag, &pvalue))
				return FALSE;
		}
		if (pvalue == nullptr)
			continue;
		switch (PROP_TYPE(tag)) {
		case PT_UNICODE:
			utf8_truncate(static_cast<char *>(pvalue), 255);
			break;
		case PT_STRING8:
			table_truncate_string(cpid, static_cast<char *>(pvalue));
			break;
		case PT_BINARY:
			if (static_cast<BINARY *>(pvalue)->cb > 510)
				static_cast<BINARY *>(pvalue)->cb = 510;
			break;
		}
		ppropvals->emplace_back(tag, pvalue);
	}
	sql_transact_eph = xtransaction();
	return sql_transact.commit() == SQLITE_OK;
}

/**
 * @username:   Used for retrieving public store readstates
 */
BOOL exmdb_server::read_table_row(const char *dir, const char *username,
    cpid_t cpid, uint32_t table_id, proptag_cspan pproptags,
    uint64_t inst_id, uint32_t inst_num, TPROPVAL_ARRAY *ppropvals) try
{
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	/* Transaction is managed within read_tblrow_* subfunction. */
	auto dbase = pdb->lock_base_rd();
	auto ptnode = dbase->find_table(table_id);
	if (ptnode == nullptr) {
		ppropvals->count = 0;
		return TRUE;
	}
	if (!exmdb_server::is_private())
		exmdb_server::set_public_username(username);
	auto cl_1 = HX::make_scope_exit([]() STATIC_IN_CXX23 { exmdb_server::set_public_username(nullptr); });
	ppropvals->count = 0;
	ppropvals->ppropval = nullptr;
	if (ptnode->type == table_type::hierarchy)
		return read_tblrow_hier(cpid, table_id, pproptags, inst_id,
		       inst_num, ppropvals, *pdb);
	else if (ptnode->type == table_type::content)
		return read_tblrow_ctnt(cpid, table_id, pproptags, inst_id,
		       inst_num, ppropvals, *pdb, ptnode);
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}
	
BOOL exmdb_server::mark_table(const char *dir,
	uint32_t table_id, uint32_t position, uint64_t *pinst_id,
	uint32_t *pinst_num, uint32_t *prow_type)
{
	char sql_string[256];
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	/* Only one SQL operation, no transaction needed. */
	*pinst_id = 0;
	*pinst_num = 0;
	*prow_type = 0;
	auto dbase = pdb->lock_base_rd();
	auto ptnode = dbase->find_table(table_id);
	if (ptnode == nullptr)
		return TRUE;
	switch (ptnode->type) {
	case table_type::hierarchy:
		snprintf(sql_string, std::size(sql_string), "SELECT folder_id FROM t%u"
				" WHERE idx=%u", ptnode->table_id, position + 1);
		break;
	case table_type::content:
		snprintf(sql_string, std::size(sql_string), "SELECT inst_id,"
			" inst_num, row_type FROM t%u WHERE idx=%u",
			ptnode->table_id, position + 1);
		break;
	case table_type::permission:
		snprintf(sql_string, std::size(sql_string), "SELECT member_id FROM t%u "
			"WHERE idx=%u", ptnode->table_id, position + 1);
		break;
	case table_type::rule:
		snprintf(sql_string, std::size(sql_string), "SELECT rule_id FROM t%u "
			"WHERE idx=%u", ptnode->table_id, position + 1);
		break;
	default:
		return FALSE;
	}
	auto pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	if (pstmt.step() == SQLITE_ROW) {
		*pinst_id = sqlite3_column_int64(pstmt, 0);
		switch (ptnode->type) {
		case table_type::hierarchy:
			*pinst_id = rop_util_nfid_to_eid(*pinst_id);
			break;
		case table_type::content:
			*pinst_id = rop_util_nfid_to_eid2(*pinst_id);
			*pinst_num = sqlite3_column_int64(pstmt, 1);
			*prow_type = sqlite3_column_int64(pstmt, 2);
			break;
		case table_type::rule:
			*pinst_id = eid_t(1, *pinst_id);
			break;
		default:
			break;
		}
	}
	return TRUE;
}

BOOL exmdb_server::get_table_all_proptags(const char *dir,
    uint32_t table_id, PROPTAG_ARRAY *pproptags) try
{
	char sql_string[256];
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto sql_transact = gx_sql_begin(pdb->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	auto dbase = pdb->lock_base_rd();

	auto ptnode = dbase->find_table(table_id);
	if (ptnode == nullptr) {
		pproptags->count = 0;
		pproptags->pproptag = NULL;
		return TRUE;
	}
	switch (ptnode->type) {
	case table_type::hierarchy: {
		maybe_flat_set<proptag_t> tags;
		snprintf(sql_string, std::size(sql_string), "SELECT "
			"folder_id FROM t%u", ptnode->table_id);
		auto pstmt = pdb->eph_prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		auto pstmt1 = pdb->prep("SELECT DISTINCT proptag "
		              "FROM folder_properties WHERE folder_id=?");
		if (pstmt1 == nullptr)
			return FALSE;
		while (pstmt.step() == SQLITE_ROW) {
			sqlite3_bind_int64(pstmt1, 1,
				sqlite3_column_int64(pstmt, 0));
			while (pstmt1.step() == SQLITE_ROW)
				tags.emplace(pstmt1.col_int64(0));
			sqlite3_reset(pstmt1);
		}
		pstmt.finalize();
		pstmt1.finalize();
		tags.emplace(PR_DEPTH);
		pproptags->count = 0;
		pproptags->pproptag = cu_alloc<proptag_t>(tags.size());
		if (pproptags->pproptag == nullptr)
			return FALSE;
		for (const auto tag : tags)
			pproptags->emplace_back(tag);
		return TRUE;
	}
	case table_type::content: {
		maybe_flat_set<proptag_t> tags;
		snprintf(sql_string, std::size(sql_string), "SELECT inst_id,"
				" row_type FROM t%u", ptnode->table_id);
		auto pstmt = pdb->eph_prep(sql_string);
		if (pstmt == nullptr)
			return FALSE;
		auto pstmt1 = pdb->prep("SELECT DISTINCT proptag "
		              "FROM message_properties WHERE message_id=?");
		if (pstmt1 == nullptr)
			return FALSE;
		while (pstmt.step() == SQLITE_ROW) {
			if (sqlite3_column_int64(pstmt, 1) != CONTENT_ROW_MESSAGE)
				continue;
			sqlite3_bind_int64(pstmt1, 1,
				sqlite3_column_int64(pstmt, 0));
			while (pstmt1.step() == SQLITE_ROW)
				tags.emplace(pstmt1.col_int64(0));
			sqlite3_reset(pstmt1);
		}
		pstmt.finalize();
		pstmt1.finalize();
		pproptags->count = 0;
		static constexpr proptag_t extras[] = {
			PidTagMid, PR_MESSAGE_SIZE,
			PR_ASSOCIATED, PidTagChangeNumber, PR_READ,
			PR_HASATTACH, PR_MESSAGE_FLAGS, PR_DISPLAY_TO,
			PR_DISPLAY_CC, PR_DISPLAY_BCC, PidTagInstID,
			PidTagInstanceNum, PR_ROW_TYPE, PR_DEPTH,
			PR_CONTENT_COUNT, PR_CONTENT_UNREAD,
		};
		tags.insert(std::cbegin(extras), std::cend(extras));
		pproptags->count = 0;
		pproptags->pproptag = cu_alloc<proptag_t>(tags.size());
		if (pproptags->pproptag == nullptr)
			return FALSE;
		for (const auto tag : tags)
			pproptags->emplace_back(tag);
		return TRUE;
	}
	case table_type::permission:
		pproptags->count = 4;
		pproptags->pproptag = cu_alloc<proptag_t>(4);
		if (pproptags->pproptag == nullptr)
			return FALSE;
		pproptags->pproptag[0] = PR_ENTRYID;
		pproptags->pproptag[1] = PR_MEMBER_ID;
		pproptags->pproptag[2] = PR_MEMBER_NAME;
		pproptags->pproptag[3] = PR_MEMBER_RIGHTS;
		return TRUE;
	case table_type::rule:
		pproptags->count = 10;
		pproptags->pproptag = cu_alloc<proptag_t>(10);
		if (pproptags->pproptag == nullptr)
			return FALSE;
		pproptags->pproptag[0] = PR_RULE_ID;
		pproptags->pproptag[1] = PR_RULE_SEQUENCE;
		pproptags->pproptag[2] = PR_RULE_STATE;
		pproptags->pproptag[3] = PR_RULE_NAME;
		pproptags->pproptag[4] = PR_RULE_PROVIDER;
		pproptags->pproptag[5] = PR_RULE_LEVEL;
		pproptags->pproptag[6] = PR_RULE_USER_FLAGS;
		pproptags->pproptag[7] = PR_RULE_PROVIDER_DATA;
		pproptags->pproptag[8] = PR_RULE_CONDITION;
		pproptags->pproptag[9] = PR_RULE_ACTIONS;
		return TRUE;
	}
	return FALSE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

static BOOL table_traverse_sub_contents(uint32_t step,
	uint64_t parent_id, sqlite3_stmt *pstmt,
	sqlite3_stmt *pstmt1, uint32_t *pcount)
{
	uint64_t row_id;
	DOUBLE_LIST tmp_list;
	
	double_list_init(&tmp_list);
	sqlite3_bind_int64(pstmt1, 1, parent_id);
	while (gx_sql_step(pstmt1) == SQLITE_ROW) {
		(*pcount) ++;
		if (sqlite3_column_int64(pstmt1, 1) == 0)
			continue;
		row_id = sqlite3_column_int64(pstmt1, 0);
		if (1 == step) {
			sqlite3_bind_int64(pstmt, 1, row_id);
			if (gx_sql_step(pstmt) != SQLITE_ROW)
				return FALSE;
			*pcount += sqlite3_column_int64(pstmt, 0);
			sqlite3_reset(pstmt);
			continue;
		}
		auto pnode = cu_alloc<DOUBLE_LIST_NODE>();
		if (pnode == nullptr)
			return FALSE;
		auto v = cu_alloc<uint64_t>();
		pnode->pdata = v;
		if (pnode->pdata == nullptr)
			return FALSE;
		*v = row_id;
		double_list_append_as_tail(&tmp_list, pnode);
	}
	sqlite3_reset(pstmt1);
	if (step == 1)
		return TRUE;
	DOUBLE_LIST_NODE *pnode;
	while ((pnode = double_list_pop_front(&tmp_list)) != nullptr)
		if (!table_traverse_sub_contents(step - 1,
		    *static_cast<uint64_t *>(pnode->pdata), pstmt, pstmt1, pcount))
			return FALSE;	
	return TRUE;
}

static BOOL table_expand_sub_contents(int depth,
	uint64_t parent_id, sqlite3_stmt *pstmt,
	sqlite3_stmt *pstmt1, uint32_t *pidx)
{
	uint64_t row_id;
	uint8_t row_stat;
	
	sqlite3_bind_int64(pstmt, 1, -parent_id);
	if (gx_sql_step(pstmt) != SQLITE_ROW) {
		sqlite3_reset(pstmt);
		return TRUE;
	}
	do {
		row_id = sqlite3_column_int64(pstmt, 0);
		row_stat = sqlite3_column_int64(pstmt, 1);
		sqlite3_reset(pstmt);
		(*pidx) ++;
		sqlite3_bind_int64(pstmt1, 1, *pidx);
		sqlite3_bind_int64(pstmt1, 2, row_id);
		if (gx_sql_step(pstmt1) != SQLITE_DONE)
			return FALSE;
		sqlite3_reset(pstmt1);
		if (depth > 0 && row_stat != 0 &&
		    !table_expand_sub_contents(depth - 1, row_id,
		    pstmt, pstmt1, pidx))
			return FALSE;
		sqlite3_bind_int64(pstmt, 1, row_id);
	} while (gx_sql_step(pstmt) == SQLITE_ROW);
	sqlite3_reset(pstmt);
	return TRUE;
}

BOOL exmdb_server::expand_table(const char *dir,
	uint32_t table_id, uint64_t inst_id, BOOL *pb_found,
	int32_t *pposition, uint32_t *prow_count)
{
	int depth;
	uint32_t idx;
	uint64_t row_id;
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto dbase = pdb->lock_base_rd();
	auto sql_transact_eph = gx_sql_begin(pdb->m_sqlite_eph, txn_mode::write);
	if (!sql_transact_eph)
		return false;
	auto ptnode = dbase->find_table(table_id);
	if (ptnode == nullptr) {
		*pb_found = FALSE;
		return TRUE;
	}
	if (ptnode->type != table_type::content ||
	    eid_t(inst_id).replid() != 2) {
		*pb_found = FALSE;
		return TRUE;
	}
	inst_id = eid_t(inst_id).gcv() | 0x100000000000000ULL;
	snprintf(sql_string, std::size(sql_string), "SELECT row_id, row_type, "
			"row_stat, depth, idx FROM t%u WHERE inst_id=%llu"
			" AND inst_num=0", ptnode->table_id, LLU{inst_id});
	auto pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	if (pstmt.step() != SQLITE_ROW ||
		CONTENT_ROW_HEADER != sqlite3_column_int64(pstmt, 1)) {
		*pb_found = FALSE;
		return TRUE;
	}
	*pb_found = TRUE;
	if (0 != sqlite3_column_int64(pstmt, 2)) {
		*pposition = -1;
		return TRUE;
	}
	row_id = sqlite3_column_int64(pstmt, 0);
	depth = sqlite3_column_int64(pstmt, 3);
	idx = sqlite3_column_int64(pstmt, 4);
	*pposition = idx - 1;
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "SELECT count(*) FROM"
			" t%u WHERE parent_id=?", ptnode->table_id);
	pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	if (ptnode->psorts->ccategories == depth + 1) {
		sqlite3_bind_int64(pstmt, 1, row_id);
		if (pstmt.step() != SQLITE_ROW)
			return FALSE;
		*prow_count = sqlite3_column_int64(pstmt, 0);
	} else {
		snprintf(sql_string, std::size(sql_string), "SELECT row_id, row_stat "
				"FROM t%u WHERE parent_id=?", ptnode->table_id);
		auto pstmt1 = pdb->eph_prep(sql_string);
		if (pstmt1 == nullptr)
			return FALSE;
		*prow_count = 0;
		if (!table_traverse_sub_contents(ptnode->psorts->ccategories - depth - 1,
		    row_id, pstmt, pstmt1, prow_count))
			return FALSE;
	}
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "UPDATE t%u SET row_stat=1 "
	        "WHERE row_id=%llu", ptnode->table_id, LLU{row_id});
	if (pdb->eph_exec(sql_string) != SQLITE_OK)
		return FALSE;
	if (*prow_count == 0)
		return TRUE;
	snprintf(sql_string, std::size(sql_string), "SELECT row_id "
		"FROM t%u WHERE idx>%u ORDER BY idx DESC",
		ptnode->table_id, idx);
	pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "UPDATE t%u SET idx=idx+%u"
			" WHERE row_id=?", ptnode->table_id, *prow_count);
	auto pstmt1 = pdb->eph_prep(sql_string);
	if (pstmt1 == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW) {
		sqlite3_bind_int64(pstmt1, 1,
			sqlite3_column_int64(pstmt, 0));
		if (pstmt1.step() != SQLITE_DONE)
			return FALSE;
		sqlite3_reset(pstmt1);
	}
	pstmt.finalize();
	pstmt1.finalize();
	snprintf(sql_string, std::size(sql_string), "SELECT row_id, row_stat"
			" FROM t%u WHERE prev_id=?", ptnode->table_id);
	pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "UPDATE t%u SET"
		" idx=? WHERE row_id=?", ptnode->table_id);
	pstmt1 = pdb->eph_prep(sql_string);
	if (pstmt1 == nullptr)
		return FALSE;
	if (!table_expand_sub_contents(ptnode->psorts->ccategories - depth - 1,
	    row_id, pstmt, pstmt1, &idx))
		return false;
	return sql_transact_eph.commit() == SQLITE_OK ? TRUE : false;
}

BOOL exmdb_server::collapse_table(const char *dir,
	uint32_t table_id, uint64_t inst_id, BOOL *pb_found,
	int32_t *pposition, uint32_t *prow_count)
{
	int depth;
	uint32_t idx;
	uint64_t row_id;
	uint64_t prev_id;
	char sql_string[256];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto dbase = pdb->lock_base_rd();
	auto ptnode = dbase->find_table(table_id);
	if (ptnode == nullptr) {
		*pb_found = FALSE;
		return TRUE;
	}
	if (ptnode->type != table_type::content ||
	    eid_t(inst_id).replid() != 2) {
		*pb_found = FALSE;
		return TRUE;
	}
	inst_id = eid_t(inst_id).gcv() | 0x100000000000000ULL;
	auto sql_transact_eph = gx_sql_begin(pdb->m_sqlite_eph, txn_mode::write);
	if (!sql_transact_eph)
		return false;
	snprintf(sql_string, std::size(sql_string), "SELECT row_id, row_type, "
		"row_stat, depth, idx FROM t%u WHERE inst_id=%llu AND"
		" inst_num=0", ptnode->table_id, LLU{inst_id});
	auto pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	if (pstmt.step() != SQLITE_ROW ||
		CONTENT_ROW_HEADER != sqlite3_column_int64(pstmt, 1)) {
		*pb_found = FALSE;
		return TRUE;
	}
	*pb_found = TRUE;
	if (0 == sqlite3_column_int64(pstmt, 2)) {
		*pposition = -1;
		return TRUE;
	}
	row_id = sqlite3_column_int64(pstmt, 0);
	depth = sqlite3_column_int64(pstmt, 3);
	idx = sqlite3_column_int64(pstmt, 4);
	*pposition = idx - 1;
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "UPDATE t%u SET row_stat=0 "
	        "WHERE row_id=%llu", ptnode->table_id, LLU{row_id});
	if (pdb->eph_exec(sql_string) != SQLITE_OK)
		return FALSE;
	*prow_count = 0;
	prev_id = row_id;
	snprintf(sql_string, std::size(sql_string), "SELECT row_id, "
			"depth, prev_id FROM t%u WHERE idx>%u "
			"ORDER BY idx ASC", ptnode->table_id, idx);
	pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "UPDATE t%u SET"
		" idx=? WHERE row_id=?", ptnode->table_id);
	dbase.reset();
	auto pstmt1 = pdb->eph_prep(sql_string);
	if (pstmt1 == nullptr)
		return FALSE;
	while (pstmt.step() == SQLITE_ROW) {
		row_id = sqlite3_column_int64(pstmt, 0);
		if (0 != prev_id &&
			(depth > sqlite3_column_int64(pstmt, 1) ||
		    gx_sql_col_uint64(pstmt, 2) == prev_id)) {
			if (*prow_count == 0)
				break;
			prev_id = 0;
		}
		if (0 != prev_id) {
			(*prow_count) ++;
			sqlite3_bind_null(pstmt1, 1);
		} else {
			idx ++;
			sqlite3_bind_int64(pstmt1, 1, idx);
		}
		sqlite3_bind_int64(pstmt1, 2, row_id);
		if (pstmt1.step() != SQLITE_DONE)
			return FALSE;
		sqlite3_reset(pstmt1);
	}
	return sql_transact_eph.commit() == SQLITE_OK ? TRUE : false;
}

BOOL exmdb_server::store_table_state(const char *dir, uint32_t table_id,
    uint64_t inst_id, uint32_t inst_num, uint32_t *pstate_id) try
{
	const unsigned long long busy_timeout_ns = g_sqlite_busy_timeout_ns.load();
	int depth;
	void *pvalue;
	uint64_t row_id;
	uint64_t last_id;
	sqlite3 *psqlite;
	EXT_PUSH ext_push;
	char tmp_buff[1024];
	
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto dbase = pdb->lock_base_rd();
	auto ptnode = dbase->find_table(table_id);
	*pstate_id = 0;
	if (ptnode == nullptr)
		return TRUE;
	if (ptnode->type != table_type::content)
		return TRUE;
	const auto &state_path = exmdb_eph_prefix + "/" + exmdb_server::get_dir() + "/tablestate.sqlite3";
	auto ret = gx_mkbasedir(state_path.c_str(), FMODE_PRIVATE | S_IXUSR | S_IXGRP);
	if (ret < 0) {
		mlog(LV_ERR, "E-2327: mkbasedir %s: %s", state_path.c_str(), strerror(-ret));
		return false;
	}
	/*
	 * sqlite3_open does not expose O_EXCL, so let's create the file under
	 * EXCL semantics ahead of time.
	 */
	auto tfd = open(state_path.c_str(), O_RDWR | O_CREAT | O_EXCL, FMODE_PRIVATE);
	if (tfd >= 0) {
		close(tfd);
		ret = sqlite3_open_v2(state_path.c_str(), &psqlite, SQLITE_OPEN_READWRITE, nullptr);
		if (ret != SQLITE_OK) {
			mlog(LV_ERR, "E-1435: sqlite3_open %s: %s", state_path.c_str(), sqlite3_errstr(ret));
			return FALSE;
		}
		sqlite3_busy_timeout(psqlite, busy_timeout_ns / 1000000);
		if (gx_sql_exec(psqlite, "PRAGMA journal_mode=OFF") != SQLITE_OK ||
		    gx_sql_exec(psqlite, "PRAGMA synchronous=OFF") != SQLITE_OK)
			/* keep going with existing mode */;
		const char *sql_string = (
			"CREATE TABLE state_info "
			"(state_id INTEGER PRIMARY KEY AUTOINCREMENT, "
			"folder_id INTEGER NOT NULL, "
			"table_flags INTEGER NOT NULL, "
			"sorts BLOB, "
			"message_id INTEGER DEFAULT NULL, "
			"inst_num INTEGER DEFAULT NULL, "
			"header_id INTEGER DEFAULT NULL, "
			"header_stat INTEGER DEFAULT NULL)");
		if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK) {
			sqlite3_close_v2(psqlite);
			if (remove(state_path.c_str()) < 0 && errno != ENOENT)
				mlog(LV_WARN, "W-1348: remove %s: %s", state_path.c_str(), strerror(errno));
			return FALSE;
		}
		sql_string = ("CREATE UNIQUE INDEX state_index"
		             " ON state_info (folder_id, table_flags, sorts)");
		if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK) {
			sqlite3_close_v2(psqlite);
			if (remove(state_path.c_str()) < 0 && errno != ENOENT)
				mlog(LV_WARN, "W-5326: remove %s: %s", state_path.c_str(), strerror(errno));
			return FALSE;
		}
	} else if (errno == EEXIST) {
		ret = sqlite3_open_v2(state_path.c_str(), &psqlite, SQLITE_OPEN_READWRITE, nullptr);
		if (ret != SQLITE_OK) {
			mlog(LV_ERR, "E-1436: sqlite3_open %s: %s", state_path.c_str(), sqlite3_errstr(ret));
			return FALSE;
		}
		sqlite3_busy_timeout(psqlite, busy_timeout_ns / 1000000);
		if (gx_sql_exec(psqlite, "PRAGMA journal_mode=OFF") != SQLITE_OK ||
		    gx_sql_exec(psqlite, "PRAGMA synchronous=OFF") != SQLITE_OK)
			/* keep going with existing mode */;
	} else {
		mlog(LV_ERR, "E-1943: open %s: %s", state_path.c_str(), strerror(errno));
		return false;
	}
	auto cl_0 = HX::make_scope_exit([&]() { sqlite3_close_v2(psqlite); });
	static constexpr char sel_with_sort[] =
		("SELECT state_id FROM "
		"state_info WHERE folder_id=? AND table_flags=? "
		"AND sorts=?");
	static constexpr char sel_no_sort[] =
		("SELECT state_id FROM "
		"state_info WHERE folder_id=? AND table_flags=? "
		"AND sorts IS NULL");
	bool cond_with_sort = ptnode->psorts != nullptr && ptnode->psorts->ccategories != 0;
	auto pstmt = gx_sql_prep(psqlite, cond_with_sort ?
	             sel_with_sort : sel_no_sort);
	if (pstmt == nullptr)
		return FALSE;
	sqlite3_bind_int64(pstmt, 1, ptnode->folder_id);
	sqlite3_bind_int64(pstmt, 2, ptnode->table_flags);
	if (cond_with_sort) {
		if (!ext_push.init(tmp_buff, sizeof(tmp_buff), 0) ||
		    ext_push.p_sortorder_set(*ptnode->psorts) != pack_result::ok)
			return FALSE;
		sqlite3_bind_blob(pstmt, 3, ext_push.m_udata, ext_push.m_offset, SQLITE_STATIC);
	}
	if (pstmt.step() == SQLITE_ROW)
		*pstate_id = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();
	auto sql_transact = gx_sql_begin(psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	if (0 == *pstate_id) {
		const char *sql_string = ("INSERT INTO state_info"
		                         "(folder_id, table_flags, sorts) VALUES (?, ?, ?)");
		pstmt = gx_sql_prep(psqlite, sql_string);
		if (pstmt == nullptr)
			return FALSE;
		sqlite3_bind_int64(pstmt, 1, ptnode->folder_id);
		sqlite3_bind_int64(pstmt, 2, ptnode->table_flags);
		if (ptnode->psorts == nullptr || ptnode->psorts->ccategories == 0)
			sqlite3_bind_null(pstmt, 3);
		else
			sqlite3_bind_blob(pstmt, 3, ext_push.m_udata, ext_push.m_offset, SQLITE_STATIC);
		if (pstmt.step() != SQLITE_DONE)
			return FALSE;
		*pstate_id = sqlite3_last_insert_rowid(psqlite);
		pstmt.finalize();
	} else {
		if (NULL != ptnode->psorts && 0 != ptnode->psorts->ccategories) {
			auto sql_string = fmt::format("DROP TABLE s{}", *pstate_id);
			if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK)
				return FALSE;
		}
		if (eid_t(inst_id).replid() != 1) {
			auto sql_string = fmt::format("UPDATE "
				"state_info SET message_id=NULL, "
				"inst_num=NULL WHERE state_id={}",
				*pstate_id);
			if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK)
				return FALSE;
		}
	}
	if (eid_t(inst_id).replid() == 1) {
		auto sql_string = fmt::format("UPDATE "
			"state_info SET message_id={}, "
			"inst_num={} WHERE state_id={}",
			eid_t(inst_id).gcv(), inst_num, *pstate_id);
		if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK)
			return FALSE;
	}
	if (ptnode->psorts == nullptr || ptnode->psorts->ccategories == 0)
		return TRUE;
	auto sql_string = fmt::format("CREATE TABLE s{} "
			"(depth INTEGER NOT NULL ", *pstate_id);
	for (unsigned int i = 0; i < ptnode->psorts->ccategories; ++i) {
		auto tmp_proptag = PROP_TAG(ptnode->psorts->psort[i].type, ptnode->psorts->psort[i].propid);
		proptype_t type = ptnode->psorts->psort[i].type;
		if (ptnode->instance_tag == tmp_proptag)
			type &= ~MVI_FLAG;
		switch (type) {
		case PT_STRING8:
		case PT_UNICODE:
			sql_string += fmt::format(", v{:x} TEXT", tmp_proptag);
			break;
		case PT_FLOAT:
		case PT_DOUBLE:
		case PT_APPTIME:
			sql_string += fmt::format(", v{:x} REAL", tmp_proptag);
			break;
		case PT_CURRENCY:
		case PT_I8:
		case PT_SYSTIME:
		case PT_SHORT:
		case PT_LONG:
		case PT_BOOLEAN:
			sql_string += fmt::format(", v{:x} INTEGER", tmp_proptag);
			break;
		case PT_CLSID:
		case PT_SVREID:
		case PT_OBJECT:
		case PT_BINARY:
			sql_string += fmt::format(", v{:x} BLOB", tmp_proptag);
			break;
		default:
			return FALSE;
		}
	}
	sql_string += ')';
	if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK)
		return FALSE;

	auto sql_transact_eph = gx_sql_begin(pdb->m_sqlite_eph, txn_mode::read);
	if (!sql_transact_eph)
		return false;

	sql_string = fmt::format("SELECT row_id, inst_id,"
	             " row_stat, depth FROM t{}", ptnode->table_id);
	pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;

	sql_string = fmt::format("INSERT INTO s{} VALUES (?", *pstate_id);
	for (unsigned int i = 0; i < ptnode->psorts->ccategories; ++i)
		sql_string += ", ?";
	sql_string += ')';
	auto pstmt1 = gx_sql_prep(psqlite, sql_string);
	if (pstmt1 == nullptr)
		return FALSE;

	sql_string = fmt::format("SELECT parent_id FROM"
	             " t{} WHERE row_id=?", ptnode->table_id);
	auto pstmt2 = pdb->eph_prep(sql_string);
	if (pstmt2 == nullptr)
		return FALSE;

	sql_string = fmt::format("SELECT value FROM"
	             " t{} WHERE row_id=?", ptnode->table_id);
	auto stm_sel_vtx = pdb->eph_prep(sql_string);
	if (stm_sel_vtx == nullptr)
		return FALSE;
	uint64_t inst_id1 = eid_t(inst_id).replid() == 2 ?
	                    eid_t(inst_id).gcv() | 0x100000000000000ULL : 0;

	while (pstmt.step() == SQLITE_ROW) {
		depth = sqlite3_column_int64(pstmt, 3);
		if (ptnode->psorts->ccategories == depth)
			continue;	
		if (gx_sql_col_uint64(pstmt, 1) == inst_id1) {
			last_id = sqlite3_last_insert_rowid(psqlite);
			sql_string = fmt::format("UPDATE state_info SET header_id={},"
				" header_stat={} WHERE state_id={}", LLU{last_id + 1},
				LLU{pstmt.col_uint64(2)}, *pstate_id);
			if (gx_sql_exec(psqlite, sql_string) != SQLITE_OK)
				return FALSE;
		} else {
			if (0 == sqlite3_column_int64(pstmt, 2)) {
				if (depth >= ptnode->psorts->cexpanded)
					continue;
			} else {
				if (depth < ptnode->psorts->cexpanded)
					continue;
			}
		}
		sqlite3_bind_int64(pstmt1, 1, depth);
		row_id = sqlite3_column_int64(pstmt, 0);
		int i = depth;
		while (true) {
			stm_sel_vtx.bind_int64(1, row_id);
			proptype_t type = ptnode->psorts->psort[i].type & ~MVI_FLAG;
			if (stm_sel_vtx.step() != SQLITE_ROW)
				return FALSE;
			pvalue = common_util_column_sqlite_statement(stm_sel_vtx, 0, type);
			stm_sel_vtx.reset();
			if (pvalue == nullptr)
				sqlite3_bind_null(pstmt1, i + 2);
			else if (!common_util_bind_sqlite_statement(pstmt1, i + 2, type, pvalue))
				return FALSE;
			if (i == 0)
				break;
			i --;
			sqlite3_bind_int64(pstmt2, 1, row_id);
			if (pstmt2.step() != SQLITE_ROW)
				return FALSE;
			row_id = sqlite3_column_int64(pstmt2, 0);
			sqlite3_reset(pstmt2);
		}
		for (i=depth+1; i<ptnode->psorts->ccategories; i++)
			sqlite3_bind_null(pstmt1, i + 2);
		if (pstmt1.step() != SQLITE_DONE)
			return FALSE;
		sqlite3_reset(pstmt1);
	}
	return sql_transact.commit() == SQLITE_OK ? TRUE : false;
} catch (const std::bad_alloc &) {
	return false;
}

BOOL exmdb_server::restore_table_state(const char *dir, uint32_t table_id,
    uint32_t state_id, int32_t *pposition) try
{
	void *pvalue;
	uint32_t idx;
	uint64_t row_id;
	uint64_t row_id1;
	uint8_t row_stat;
	uint64_t inst_num;
	EXT_PUSH ext_push;
	uint64_t header_id;
	uint64_t message_id;
	uint8_t header_stat;
	uint64_t current_id;
	xstmt pstmt1, pstmt2, stm_upd_tx;
	char tmp_buff[1024];
	char sql_string[1024];
	struct stat node_stat;
	
	row_id1 = 0;
	*pposition = -1;
	if (state_id == 0)
		return TRUE;
	auto pdb = db_engine_get_db(dir);
	if (!pdb)
		return FALSE;
	auto dbase = pdb->lock_base_rd();
	auto ptnode = dbase->find_table(table_id);
	if (ptnode == nullptr)
		return TRUE;
	if (ptnode->type != table_type::content)
		return TRUE;
	const auto &state_path = exmdb_eph_prefix + "/" + exmdb_server::get_dir() + "/tablestate.sqlite3";
	if (stat(state_path.c_str(), &node_stat) != 0)
		return TRUE;
	sqlite3 *psqlite = nullptr;
	auto ret = sqlite3_open_v2(state_path.c_str(), &psqlite, SQLITE_OPEN_READWRITE, nullptr);
	if (ret != SQLITE_OK) {
		mlog(LV_ERR, "E-1437: sqlite3_open %s: %s", state_path.c_str(), sqlite3_errstr(ret));
		return false;
	}
	auto cl_0 = HX::make_scope_exit([&]() { sqlite3_close_v2(psqlite); });
	sqlite3_busy_timeout(psqlite, g_sqlite_busy_timeout_ns / 1000000);
	if (gx_sql_exec(psqlite, "PRAGMA journal_mode=OFF") != SQLITE_OK ||
	    gx_sql_exec(psqlite, "PRAGMA synchronous=OFF") != SQLITE_OK)
		/* keep going with existing mode */;
	snprintf(sql_string, std::size(sql_string), "SELECT folder_id, table_flags,"
			" sorts, message_id, inst_num, header_id, header_stat"
			" FROM state_info WHERE state_id=%u", state_id);
	auto pstmt = gx_sql_prep(psqlite, sql_string);
	if (pstmt == nullptr)
		return FALSE;	
	if (pstmt.step() != SQLITE_ROW)
		return TRUE;
	message_id = sqlite3_column_int64(pstmt, 3);
	inst_num = sqlite3_column_int64(pstmt, 4);
	if (gx_sql_col_uint64(pstmt, 0) != ptnode->folder_id ||
		ptnode->table_flags != sqlite3_column_int64(pstmt, 1)) {
		pstmt.finalize();
		goto RESTORE_POSITION;
	}
	if (NULL == ptnode->psorts || 0 == ptnode->psorts->ccategories) {
		if (SQLITE_NULL != sqlite3_column_type(pstmt, 2)) {
			pstmt.finalize();
			goto RESTORE_POSITION;
		}
	} else {
		if (!ext_push.init(tmp_buff, sizeof(tmp_buff), 0) ||
		    ext_push.p_sortorder_set(*ptnode->psorts) != pack_result::ok) {
			pstmt.finalize();
			goto RESTORE_POSITION;
		}
		if (static_cast<unsigned int>(sqlite3_column_bytes(pstmt, 2)) != ext_push.m_offset ||
		    memcmp(sqlite3_column_blob(pstmt, 2), ext_push.m_udata, ext_push.m_offset) != 0) {
			pstmt.finalize();
			goto RESTORE_POSITION;
		}
	}
	header_id = sqlite3_column_int64(pstmt, 5);
	header_stat = sqlite3_column_int64(pstmt, 6);
	pstmt.finalize();
	if (ptnode->psorts == nullptr || ptnode->psorts->ccategories == 0)
		goto RESTORE_POSITION;
	{
	auto table_transact = gx_sql_begin(pdb->m_sqlite_eph, txn_mode::write);
	if (!table_transact)
		return false;
	/* reset table into initial state */
	snprintf(sql_string, std::size(sql_string), "SELECT row_id, "
		"row_stat, depth FROM t%u WHERE row_type=%u",
		ptnode->table_id, CONTENT_ROW_HEADER);
	pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "UPDATE t%u SET "
		"row_stat=? WHERE row_id=?", ptnode->table_id);
	pstmt1 = pdb->eph_prep(sql_string);
	if (pstmt1 == nullptr)
		return FALSE;

	unsigned int depth = 0;
	while (pstmt.step() == SQLITE_ROW) {
		row_id = sqlite3_column_int64(pstmt, 0);
		row_stat = sqlite3_column_int64(pstmt, 1);
		depth = pstmt.col_uint64(2);
		if (depth >= ptnode->psorts->cexpanded) {
			if (row_stat == 0)
				continue;
			row_stat = 0;
		} else {
			if (row_stat != 0)
				continue;
			row_stat = 1;
		}
		sqlite3_bind_int64(pstmt1, 1, row_stat);
		sqlite3_bind_int64(pstmt1, 2, row_id);
		if (pstmt.step() != SQLITE_DONE)
			return FALSE;
		sqlite3_reset(pstmt1);
	}
	pstmt.finalize();
	pstmt1.finalize();
	/* end of resetting table */
	snprintf(sql_string, std::size(sql_string), "SELECT * FROM"
			" s%u ORDER BY ROWID ASC", state_id);
	pstmt = gx_sql_prep(psqlite, sql_string);
	if (pstmt == nullptr)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "SELECT row_id FROM t%u WHERE"
			" parent_id=? AND value IS NULL", ptnode->table_id);
	pstmt1 = pdb->eph_prep(sql_string);
	if (pstmt1 == nullptr)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "SELECT row_id FROM t%u WHERE"
				" parent_id=? AND value=?", ptnode->table_id);
	pstmt2 = pdb->eph_prep(sql_string);
	if (pstmt2 == nullptr)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "UPDATE t%u SET "
		"row_stat=? WHERE row_id=?", ptnode->table_id);
	stm_upd_tx = pdb->eph_prep(sql_string);
	if (stm_upd_tx == nullptr)
		return FALSE;
	current_id = 0;
	while (pstmt.step() == SQLITE_ROW) {
		current_id ++;
		depth = pstmt.col_uint64(0);
		row_id = 0;
		unsigned int i;
		for (i=0; i<=depth; i++) {
			proptype_t type = ptnode->psorts->psort[i].type & ~MVI_FLAG;
			pvalue = common_util_column_sqlite_statement(pstmt, i + 1, type);
			if (NULL == pvalue) {
				sqlite3_bind_int64(pstmt1, 1, row_id);
				if (pstmt1.step() != SQLITE_ROW) {
					sqlite3_reset(pstmt1);
					break;
				}
				row_id = sqlite3_column_int64(pstmt1, 0);
				sqlite3_reset(pstmt1);
			} else {
				sqlite3_bind_int64(pstmt2, 1, row_id);
				if (!common_util_bind_sqlite_statement(pstmt2, 2, type, pvalue))
					return FALSE;
				if (pstmt2.step() != SQLITE_ROW) {
					sqlite3_reset(pstmt2);
					break;
				}
				row_id = sqlite3_column_int64(pstmt2, 0);
				sqlite3_reset(pstmt2);
			}
		}
		if (i <= depth)
			continue;
		if (header_id == current_id) {
			row_stat = header_stat;
			row_id1 = row_id;
		} else {
			row_stat = depth >= ptnode->psorts->cexpanded;
		}
		stm_upd_tx.bind_int64(1, row_stat);
		stm_upd_tx.bind_int64(2, row_id);
		if (stm_upd_tx.step() != SQLITE_DONE)
			return FALSE;
		stm_upd_tx.reset();
	}
	pstmt.finalize();
	pstmt1.finalize();
	pstmt2.finalize();
	stm_upd_tx.finalize();
	sqlite3_close_v2(psqlite);
	cl_0.release();
	snprintf(sql_string, std::size(sql_string), "UPDATE t%u SET idx=NULL", ptnode->table_id);
	if (pdb->eph_exec(sql_string) != SQLITE_OK)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "SELECT row_id, row_stat"
			" FROM t%u WHERE prev_id=?", ptnode->table_id);
	pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return false;
	snprintf(sql_string, std::size(sql_string), "UPDATE t%u SET"
		" idx=? WHERE row_id=?", ptnode->table_id);
	pstmt1 = pdb->eph_prep(sql_string);
	if (pstmt1 == nullptr)
		return false;
	idx = 0;
	sqlite3_bind_int64(pstmt, 1, 0);
	if (pstmt.step() == SQLITE_ROW &&
	    !common_util_indexing_sub_contents(ptnode->psorts->ccategories,
	    pstmt, pstmt1, &idx))
		return FALSE;
	pstmt.finalize();
	pstmt1.finalize();
	if (table_transact.commit() != SQLITE_OK)
		return false;
	}
 RESTORE_POSITION:
	if (message_id != 0)
		snprintf(sql_string, std::size(sql_string), "SELECT idx FROM t%u WHERE "
				"inst_id=%llu AND inst_num=%llu", ptnode->table_id,
				LLU{message_id}, LLU{inst_num});
	else
		snprintf(sql_string, std::size(sql_string), "SELECT idx FROM t%u WHERE"
		          " row_id=%llu", ptnode->table_id, LLU{row_id1});
	pstmt = pdb->eph_prep(sql_string);
	if (pstmt == nullptr)
		return false;
	*pposition = pstmt.step() == SQLITE_ROW ? sqlite3_column_int64(pstmt, 0) - 1 : -1;
	return TRUE;
} catch (const std::bad_alloc &) {
	return false;
}
