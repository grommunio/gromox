// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#define _GNU_SOURCE 1 /* AT_* */
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <new>
#include <optional>
#include <sqlite3.h>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>
#include <fmt/format.h>
#include <libHX/io.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <gromox/algorithm.hpp>
#include <gromox/config_file.hpp>
#include <gromox/database.h>
#include <gromox/dbop.h>
#include <gromox/exmdb_common_util.hpp>
#include <gromox/exmdb_server.hpp>
#include <gromox/fileio.h>
#include <gromox/mail_func.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mapierr.hpp>
#include <gromox/mkstore.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/tie.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>
#include "db_engine.hpp"
#include "parser.hpp"

using LLU = unsigned long long;
using namespace std::string_literals;
using namespace gromox;

namespace {

struct rm_walk {
	std::optional<dev_t> dev; /* filesystem of the top directory */
	std::string path;
	size_t fails = 0;
};

struct sql_del {
	STATIC_IN_CXX23 void operator()(sqlite3 *x) CONST_BEFORE_CXX23 { sqlite3_close_v2(x); }
};

}

static constexpr char store_trash_suffix[] = "@deleting";
static constexpr const char *store_parts[] =
	{"cid", "config", "eml", "exmdb", "ext", "tmp"};

static constexpr cfg_directive oof_defaults[] = {
	{"allow_external_oof", "0", CFG_BOOL},
	{"external_audience", "0", CFG_BOOL},
	{"oof_state", "0"},
	CFG_TABLE_END,
};

BOOL exmdb_server::vacuum(const char *dir)
{
	return db_engine_vacuum(dir);
}

BOOL exmdb_server::unload_store(const char *dir)
{
	return db_engine_unload_db(dir);
}

BOOL exmdb_server::set_maintenance(const char *dir, uint32_t mode)
{
	return db_engine_set_maint(dir, static_cast<enum db_maint_mode>(mode)) ? TRUE : false;
}

BOOL exmdb_server::cgkreset(const char *dir, uint32_t flags)
{
	return db_engine_cgkreset(dir, flags);
}

BOOL exmdb_server::store_eid_to_user(const char *, const STORE_ENTRYID *store_eid,
    char **maildir, uint32_t *user_id, uint32_t *domain_id)
{
	unsigned int uid = 0, domid = 0;
	enum display_type dt;

	if (store_eid == nullptr || store_eid->pserver_name == nullptr)
		return false;
	if (store_eid->wrapped_provider_uid == g_muidStorePrivate) {
		sql_meta_result mres;
		if (!mysql_adaptor_get_user_ids(store_eid->pserver_name, &uid, &domid, &dt) ||
		    mysql_adaptor_meta(store_eid->pserver_name, WANTPRIV_METAONLY, mres) != 0)
			return false;
		*maildir = common_util_dup(mres.maildir);
	} else if (store_eid->wrapped_provider_uid == g_muidStorePublic) {
		std::string es_result;
		char md[256];
		if (cvt_essdn_to_username(store_eid->pmailbox_dn,
		    g_exmdb_org_name, mysql_adaptor_userid_to_name, es_result) != ecSuccess ||
		    !mysql_adaptor_get_user_ids(es_result.c_str(), &uid, &domid, &dt) ||
		    !mysql_adaptor_get_homedir_by_id(domid, md, std::size(md)))
			return false;
		*maildir = common_util_dup(md);
	} else {
		return false;
	}
	if (*maildir == nullptr)
		return false;
	*user_id = uid;
	*domain_id = domid;
	return TRUE;
}

namespace exmdb {

int need_msg_perm_check(sqlite3 *db, const char *user, uint64_t fid)
{
	if (user == STORE_OWNER_GRANTED)
		return false;
	uint32_t perms;
	if (!cu_get_folder_permission(db, fid, user, &perms))
		return -1;
	if (perms & (frightsOwner | frightsDeleteAny))
		return false;
	if (perms & frightsDeleteOwned)
		return true;
	/* Not enouugh perms to act within this folder, so skip it */
	return -1;
}

int have_delete_perm(const db_conn &db, const char *user, uint64_t fid, uint64_t mid)
{
	if (user == STORE_OWNER_GRANTED)
		return true;
	uint32_t perms;
	if (!cu_get_folder_permission(db.psqlite, fid, user, &perms))
		return -1;
	if (mid == 0)
		/* Whether the folder itself may be deleted */
		return !!(perms & frightsOwner);

	/* For messages inside. */
	if (perms & (frightsOwner | frightsDeleteAny))
		return true;
	if (!(perms & frightsDeleteOwned))
		return false;
	BOOL owner = false;
	if (!cu_msg_test_owner(db, mid, user, &owner))
		return -1;
	return !!owner;
}

static std::string autoreply_fspath(const char *dir, proptag_t proptag)
{
	switch (proptag) {
	case PR_EC_OUTOFOFFICE:
	case PR_EC_OUTOFOFFICE_FROM:
	case PR_EC_OUTOFOFFICE_UNTIL:
	case PR_EC_ALLOW_EXTERNAL:
	case PR_EC_EXTERNAL_AUDIENCE:
		return dir + "/config/autoreply.cfg"s;
	case PR_EC_OUTOFOFFICE_MSG:
	case PR_EC_OUTOFOFFICE_SUBJECT:
		return dir + "/config/internal-reply"s;
	case PR_EC_EXTERNAL_REPLY:
	case PR_EC_EXTERNAL_SUBJECT:
		return dir + "/config/external-reply"s;
	default:
		return {};
	}
}

ec_error_t autoreply_make_oofstate(const char *dir, void *&outptr)
{
	auto result = cu_alloc<uint8_t>();
	if (result == nullptr)
		return ecServerOOM;
	outptr = result;
	*result = 0;
	auto cfg = config_file_init(autoreply_fspath(dir, PR_EC_OUTOFOFFICE).c_str(), oof_defaults);
	if (cfg == nullptr)
		return ecSuccess;
	auto oofstate = cfg->get_ll("oof_state");
	if (oofstate <= 1) {
		*result = oofstate;
		return ecSuccess;
	}
	auto from = cfg->get_value("START_TIME");
	auto to   = cfg->get_value("END_TIME");
	auto now  = time(nullptr);
	if (from != nullptr && to != nullptr)
		*result = strtoll(from, nullptr, 0) <= now && now < strtoll(to, nullptr, 0);
	return ecSuccess;
}

}

/**
 * @username:    Used for permission checking
 * @normal_size: Size that the caller should subtract from store size
 * @fai_size:    Size that the caller should subtract from store size/FAI
 * @msg_count:   Indicator for the caller to update the folder commit time
 */
static bool folder_purge_softdel(db_conn &db, cpid_t cpid,
    const char *username, uint64_t folder_id, unsigned int del_flags,
    bool *partial, uint64_t *normal_size, uint64_t *fai_size,
    uint32_t *msg_count, uint32_t *fld_count, mapitime_t cutoff,
    const db_base *dbase, db_conn::NOTIFQ &notifq)
{
	uint32_t folder_type = 0;
	if (!common_util_get_folder_type(db.psqlite, folder_id, &folder_type))
		return false;
	if (folder_type == FOLDER_SEARCH)
		/* Search folders do not have real messages */
		return true;

	auto ret = need_msg_perm_check(db.psqlite, username, folder_id);
	if (ret < 0)
		return false;
	auto b_check = ret > 0;
	if (!b_check) {
		/* With enough permissions, a bulk delete is feasible. */
		char qstr[294];
		snprintf(qstr, sizeof(qstr),
		         "SELECT m.is_associated, COUNT(m.message_id), SUM(m.message_size) "
		         "FROM messages AS m INNER JOIN message_properties AS mp "
		         "ON m.message_id=mp.message_id AND m.is_deleted=1 AND m.parent_fid=%llu AND "
		         "mp.proptag=%u AND mp.propval<=%llu GROUP BY m.is_associated",
		         LLU{folder_id}, PR_LAST_MODIFICATION_TIME, LLU{cutoff});
		auto stm = gx_sql_prep(db.psqlite, qstr);
		if (stm == nullptr)
			return false;
		while (true) {
			ret = stm.step();
			if (ret == SQLITE_DONE)
				break;
			else if (ret != SQLITE_ROW)
				return false;

			auto assoc = stm.col_uint64(0);
			auto count = stm.col_uint64(1);
			auto size  = stm.col_uint64(2);
			if (!assoc && normal_size != nullptr)
				*normal_size += size;
			else if (assoc && fai_size != nullptr)
				*fai_size += size;
			if (msg_count != nullptr)
				*msg_count += count;
		}
		stm.finalize();
		snprintf(qstr, sizeof(qstr), "DELETE FROM messages "
		         "WHERE message_id IN (SELECT m.message_id "
		         "FROM messages AS m INNER JOIN message_properties AS mp "
		         "ON m.message_id=mp.message_id AND m.is_deleted=1 AND m.parent_fid=%llu AND "
		         "mp.proptag=%u AND mp.propval<=%llu)",
			 LLU{folder_id}, PR_LAST_MODIFICATION_TIME, LLU{cutoff});
		if (gx_sql_exec(db.psqlite, qstr) != SQLITE_OK)
			return false;
	} else {
		/*
		 * Permission-checked path: collect deletable messages first
		 * so the cursor is closed before any DELETEs run.
		 */
		struct msg_info { uint64_t id = 0, size = 0; bool assoc = false; };
		std::vector<msg_info> to_delete;
		char qstr[257];
		snprintf(qstr, sizeof(qstr), "SELECT m.message_id, m.message_size, m.is_associated "
		         "FROM messages AS m INNER JOIN message_properties AS mp "
		         "ON m.message_id=mp.message_id AND m.is_deleted=1 AND m.parent_fid=%llu AND "
		         "mp.proptag=%u AND mp.propval<=%llu",
			 LLU{folder_id}, PR_LAST_MODIFICATION_TIME, LLU{cutoff});
		auto stmt = gx_sql_prep(db.psqlite, qstr);
		if (stmt == nullptr)
			return false;
		while (true) {
			ret = stmt.step();
			if (ret == SQLITE_DONE)
				break;
			else if (ret != SQLITE_ROW)
				return false;

			auto msgid = stmt.col_uint64(0);
			ret = have_delete_perm(db, username, folder_id, msgid);
			if (ret < 0)
				return false;
			if (ret == 0) {
				*partial = true;
				continue;
			}
			to_delete.emplace_back(msgid, stmt.col_uint64(1), stmt.col_uint64(2) != 0);
		}
		stmt.finalize();
		for (const auto &mi : to_delete) {
			if (msg_count != nullptr)
				++*msg_count;
			if (!mi.assoc && normal_size != nullptr)
				*normal_size += mi.size;
			else if (mi.assoc && fai_size != nullptr)
				*fai_size += mi.size;
			snprintf(qstr, sizeof(qstr), "DELETE FROM messages WHERE message_id=%llu", LLU{mi.id});
			if (gx_sql_exec(db.psqlite, qstr) != SQLITE_OK)
				return false;
		}
	}

	if (!(del_flags & DEL_FOLDERS))
		return true;

	/* Collect subfolder IDs so the cursor is closed before recursion. */
	char qstr[80];
	snprintf(qstr, sizeof(qstr), "SELECT folder_id,"
	         " is_deleted FROM folders WHERE parent_id=%llu", LLU{folder_id});
	auto stm = gx_sql_prep(db.psqlite, qstr);
	if (stm == nullptr)
		return FALSE;
	struct subfld_info { uint64_t id = 0; bool is_del = false; };
	std::vector<subfld_info> subfolders;
	while (true) {
		ret = stm.step();
		if (ret == SQLITE_DONE)
			break;
		else if (ret != SQLITE_ROW)
			return false;
		subfolders.emplace_back(stm.col_uint64(0), stm.col_uint64(1) != 0);
	}
	stm.finalize();

	for (const auto &sf : subfolders) {
		bool sub_partial = false;
		if (!folder_purge_softdel(db, cpid, username, sf.id,
		    del_flags, &sub_partial, normal_size, fai_size,
		    msg_count, fld_count, cutoff, dbase, notifq))
			return false;
		if (sub_partial) {
			*partial = true;
			continue;
		}
		/*
		 * Try to delete folder itself if permissible. Do this last,
		 * just like Unix permissions act in a filesystem (deep
		 * directory with no perms can block toplevel dir deletion).
		 */
		if (!sf.is_del)
			continue;
		ret = have_delete_perm(db, username, sf.id);
		if (ret < 0)
			return false;
		if (ret == 0) {
			*partial = true;
			continue;
		}
		if (fld_count != nullptr)
			++*fld_count;
		snprintf(qstr, sizeof(qstr), "DELETE FROM folders "
		         "WHERE folder_id=%llu", LLU{sf.id});
		if (gx_sql_exec(db.psqlite, qstr) != SQLITE_OK)
			return false;
		db.notify_folder_deletion(folder_id, sf.id, *dbase, notifq);
	}
	return true;
}

/**
 * @username:   Used for permission checking, can be %STORE_OWNER_GRANTED
 *              or a less-privileged user.
 * @folder_id:	use 0 to scan entire store
 * @age:	soft-deleted items older than this age
 */
BOOL exmdb_server::purge_softdelete(const char *dir, const char *username,
    eid_t folder_id, uint32_t del_flags, mapitime_t cutoff,
    uint32_t *cnt_folders, uint32_t *cnt_messages,
    uint64_t *sz_normal, uint64_t *sz_fai)
{
	del_flags &= DEL_FOLDERS;

	auto db = db_engine_get_db(dir);
	if (!db)
		return false;
	folder_id = cu_resolve_folder(db->psqlite, folder_id);
	auto fid_val = folder_id.gcv();
	auto xact = gx_sql_begin(db->psqlite, txn_mode::write);
	if (!xact)
		return false;
	uint64_t normal_size = 0, fai_size = 0;
	uint32_t msg_count = 0, fld_count = 0;
	bool partial = false;

	auto dbase = db->lock_base_wr();
	db_conn::NOTIFQ notifq;
	if (!folder_purge_softdel(*db, CP_ACP, username, fid_val, del_flags,
	    &partial, &normal_size, &fai_size, &msg_count, &fld_count, cutoff,
	    dbase.get(), notifq))
		return false;
	char qstr[116];
	if (msg_count > 0) {
		snprintf(qstr, sizeof(qstr), "UPDATE folder_properties SET "
		         "propval=propval+%u WHERE folder_id=%llu AND "
		         "proptag=%u", msg_count, LLU{fid_val}, PR_DELETED_COUNT_TOTAL);
		if (gx_sql_exec(db->psqlite, qstr) != SQLITE_OK)
			return false;
	}
	if (fld_count > 0) {
		snprintf(qstr, sizeof(qstr), "UPDATE folder_properties SET "
		         "propval=propval+%u WHERE folder_id=%llu AND "
		         "proptag=%u", fld_count, LLU{fid_val}, PR_DELETED_FOLDER_COUNT);
		if (gx_sql_exec(db->psqlite, qstr) != SQLITE_OK)
			return false;
		snprintf(qstr, sizeof(qstr), "UPDATE folder_properties SET "
		         "propval=propval+1 WHERE folder_id=%llu AND "
		         "proptag=%u", LLU{fid_val}, PR_HIERARCHY_CHANGE_NUM);
		if (gx_sql_exec(db->psqlite, qstr) != SQLITE_OK)
			return false;
		snprintf(qstr, sizeof(qstr), "UPDATE folder_properties SET "
		         "propval=%llu WHERE folder_id=%llu AND proptag=%u",
		         LLU{rop_util_current_nttime()}, LLU{fid_val}, PR_HIER_REV);
		if (gx_sql_exec(db->psqlite, qstr) != SQLITE_OK)
			return false;
	}
	if (msg_count > 0 || fld_count > 0) {
		snprintf(qstr, sizeof(qstr), "UPDATE folder_properties SET "
		         "propval=%llu WHERE folder_id=%llu AND proptag=%u",
		         LLU{rop_util_current_nttime()}, LLU{fid_val},
		         PR_LOCAL_COMMIT_TIME_MAX);
		if (gx_sql_exec(db->psqlite, qstr) != SQLITE_OK)
			return false;
	}
	if (!cu_adjust_store_size(db->psqlite, ADJ_DECREASE, normal_size, fai_size))
		return false;
	char nbuf[32], fbuf[32];
	HX_unit_size(nbuf, std::size(nbuf), normal_size + fai_size, 0, 0);
	HX_unit_size(fbuf, std::size(fbuf), fai_size, 0, 0);
	*cnt_messages = msg_count;
	*cnt_folders  = fld_count;
	*sz_normal    = normal_size;
	*sz_fai       = fai_size;
	mlog(LV_NOTICE, "I-2401: purge_softdelete %s: deleted %u messages, %u folders, reclaimed %sB (and %sB FAI)",
		dir, msg_count, fld_count, nbuf, fbuf);
	if (xact.commit() != SQLITE_OK)
		return false;
	dg_notify(std::move(notifq));
	return TRUE;
}

static bool purg_discover_ids(sqlite3 *db, const std::string &query,
    std::vector<std::string> &used)
{
	auto stm = gx_sql_prep(db, query.c_str());
	if (stm == nullptr)
		return false;
	while (true) {
		auto ret = stm.step();
		if (ret == SQLITE_DONE)
			break;
		else if (ret != SQLITE_ROW)
			return false;
		used.emplace_back(stm.col_text(0));
	}
	return true;
}

#if defined(FMT_VERSION) && FMT_VERSION >= 90000
namespace {
unsigned int format_as(proptag_t x) { return x; }
}
#endif

static bool purg_discover_cids(sqlite3 *db, const char *dir,
    std::vector<std::string> &used)
{
	used.clear();
	auto query = fmt::format("SELECT propval FROM message_properties "
	             "WHERE proptag IN ({},{},{},{},{},{})",
	             PR_TRANSPORT_MESSAGE_HEADERS,
	             PR_TRANSPORT_MESSAGE_HEADERS_A,
	             PR_BODY, PR_BODY_A, PR_HTML, PR_RTF_COMPRESSED);
	if (!purg_discover_ids(db, query, used))
		return false;
	query = fmt::format("SELECT propval FROM attachment_properties "
	        "WHERE proptag IN ({},{})",
	        PR_ATTACH_DATA_BIN, PR_ATTACH_DATA_OBJ);
	return purg_discover_ids(db, query, used);
}

static bool purg_discover_mids(sqlite3 *db, const char *dir, std::vector<std::string> &used)
{
	used.clear();
	if (!purg_discover_ids(db, "SELECT mid_string FROM messages", used))
		return false;

	std::unique_ptr<sqlite3, sql_del> midb;
	auto dbpath = dir + "/exmdb/midb.sqlite3"s;
	auto ret = access(dbpath.c_str(), R_OK);
	if (ret < 0 && errno == ENOENT)
		/* File is allowed to be absent and is equivalent to used={}. */
		return true;
	ret = sqlite3_open_v2(dbpath.c_str(), &unique_tie(midb),
	      SQLITE_OPEN_READWRITE, nullptr);
	if (ret != SQLITE_OK) {
		mlog(LV_ERR, "E-2018: cannot open %s: %s", dbpath.c_str(), sqlite3_errstr(ret));
		return false;
	}
	sqlite3_busy_timeout(midb.get(), g_sqlite_busy_timeout_ns / 1000000);
	return purg_discover_ids(midb.get(), "SELECT mid_string FROM messages", used);
}

static std::pair<uint64_t, size_t>
purg_delete_unused_files4(const std::string &cid_dir, const std::string &subdir,
    const std::vector<std::string> &used_ids, time_t upper_bound_ts)
{
	std::unique_ptr<DIR, file_deleter> dh(opendir((cid_dir + "/" + subdir).c_str()));
	if (dh == nullptr) {
		if (errno == ENOENT)
			return {0, 0};
		mlog(LV_ERR, "E-2011: cannot open %s/%s: %s",
			cid_dir.c_str(), subdir.c_str(), strerror(errno));
		return {UINT64_MAX, 0};
	}

	struct dirent *de;
	auto dfd = dirfd(dh.get());
	uint64_t bytes = 0;
	size_t filecount = 0;
	while ((de = readdir(dh.get())) != nullptr) {
		if (*de->d_name == '.')
			continue;
		std::string defix;
		if (subdir.empty()) {
			defix = de->d_name;
			if (defix.size() > 4 &&
			    (defix.compare(defix.size() - 4, 4, ".zst") == 0 ||
			    defix.compare(defix.size() - 4, 4, ".v1z") == 0))
				defix.erase(defix.size() - 4);
		} else {
			defix = subdir + "/" + de->d_name;
		}
		if (std::binary_search(used_ids.begin(), used_ids.end(), defix))
			continue;
		struct stat sb;
		if (fstatat(dfd, de->d_name, &sb, 0) != 0)
			/* e.g. removal by another racing entity, just don't bother */
			continue;
		if (S_ISDIR(sb.st_mode)) {
			auto [a, b] = purg_delete_unused_files4(cid_dir, defix.c_str(),
			              used_ids, upper_bound_ts);
			if (a != UINT64_MAX) {
				bytes += a;
				filecount += b;
			}
			if (unlinkat(dfd, de->d_name, AT_REMOVEDIR) != 0 && errno != ENOTEMPTY)
				mlog(LV_ERR, "E-2399: unlink %s/%s: %s",
					subdir.c_str(), de->d_name, strerror(errno));
			continue;
		}
		if (sb.st_mtime >= upper_bound_ts)
			continue;
		/* Pairs with the LOCK_SH+futimens in cu_cid_writeout */
		wrapfd fd = openat(dfd, de->d_name, O_RDONLY);
		if (fd.get() < 0 || flock(fd.get(), LOCK_EX | LOCK_NB) != 0 ||
		    fstat(fd.get(), &sb) != 0 || sb.st_mtime >= upper_bound_ts)
			continue;
		if (unlinkat(dfd, de->d_name, 0) != 0) {
			mlog(LV_ERR, "E-2392: unlink %s/%s: %s", subdir.c_str(), de->d_name, strerror(errno));
		} else {
			bytes += sb.st_size;
			++filecount;
		}
	}
	return {bytes, filecount};
}

static uint64_t purg_delete_unused_files(const std::string &cid_dir,
    const std::vector<std::string> &used_ids, time_t upper_bound_ts)
{
	mlog(LV_INFO, "I-2019: purge_data: processing %s...", cid_dir.c_str());
	auto [bytes, filecount] = purg_delete_unused_files4(cid_dir, {}, used_ids, upper_bound_ts);
	if (bytes == UINT64_MAX)
		return bytes;
	char buf[32];
	HX_unit_size(buf, std::size(buf), bytes, 0, 0);
	mlog(LV_NOTICE, "I-2017: Purged %zu files (%sB) from %s",
	     filecount, buf, cid_dir.c_str());
	return bytes;
}

static bool purg_clean_cid(sqlite3 *db, const char *maildir, time_t upper_bound_ts)
{
	std::vector<std::string> used;
	if (!purg_discover_cids(db, maildir, used))
		return false;
	sort_unique(used);
	return purg_delete_unused_files(maildir + "/cid"s,
	       std::move(used), upper_bound_ts) < UINT64_MAX;
}

static bool purg_clean_mid(sqlite3 *db, const char *maildir, time_t upper_bound_ts)
{
	std::vector<std::string> used;
	if (!purg_discover_mids(db, maildir, used))
		return false;
	sort_unique(used);
	if (purg_delete_unused_files(maildir + "/eml"s, used, upper_bound_ts) == UINT64_MAX)
		return false;
	if (purg_delete_unused_files(maildir + "/ext"s, used, upper_bound_ts) == UINT64_MAX)
		return false;
	return true;
}

BOOL exmdb_server::purge_datafiles(const char *dir)
{
	auto db = db_engine_get_db(dir);
	if (!db)
		return false;
	auto sql_transact = gx_sql_begin(db->psqlite, txn_mode::read);
	if (!sql_transact)
		return false;
	auto upper_bound_ts = time(nullptr) - 60;
	return purg_clean_cid(db->psqlite, dir, upper_bound_ts) &&
	       purg_clean_mid(db->psqlite, dir, upper_bound_ts) ? TRUE : false;
}

BOOL exmdb_server::autoreply_tsquery(const char *dir, const char *peer,
    uint64_t window, uint64_t *status) try
{
	if (window == 0)
		window = INT64_MAX;
	if (strcmp(peer, OOF_STATE_CHANGE_PEER) == 0) {
		/*
		 * Age of the Out of Office settings. Every writer of the state,
		 * grommunio-admin-api included, rewrites autoreply.cfg.
		 */
		struct stat sb;
		auto now = time(nullptr);
		*status = stat(autoreply_fspath(dir, PR_EC_OUTOFOFFICE).c_str(), &sb) == 0 &&
		          sb.st_mtime <= now ? now - sb.st_mtime : now;
		return TRUE;
	}
	auto db = db_engine_get_db(dir);
	if (!db)
		return false;
	auto adb = db->psqlite;
	auto stm = gx_sql_prep(adb, "SELECT `ts` FROM `autoreply_ts` WHERE `peer`=?");
	if (stm == nullptr)
		return false;
	stm.bind_text(1, peer);
	auto now = time(nullptr);
	if (stm.step() == SQLITE_ROW) {
		auto last_sent = stm.col_int64(0);
		*status = now - last_sent;
		if (*status < window)
			return TRUE;
	} else {
		*status = now;
	}
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

BOOL exmdb_server::autoreply_tsupdate(const char *dir, const char *peer) try
{
	auto db = db_engine_get_db(dir);
	if (!db)
		return false;
	auto adb = db->psqlite;
	auto stm = gx_sql_prep(adb, "REPLACE INTO `autoreply_ts` (`peer`,`ts`) VALUES (?,?)");
	if (stm == nullptr)
		return false;
	stm.bind_text(1, peer);
	stm.bind_int64(2, time(nullptr));
	return stm.step() == SQLITE_DONE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

/*
 * Having the OOF config separate from exchange.sqlite3 means it is unaffected
 * by `mkprivate -f`.
 */
static ec_error_t autoreply_getprop1(const char *dir,
    proptag_t proptag, void *&value)
{
	MIME_FIELD mime_field;
	auto path = autoreply_fspath(dir, proptag);

	switch (proptag) {
	case PR_OOF_STATE:
		return autoreply_make_oofstate(dir, value);
	case PR_EC_OUTOFOFFICE: {
		auto oofstate = cu_alloc<uint32_t>();
		if (oofstate == nullptr)
			return ecServerOOM;
		auto cfg = config_file_init(path.c_str(), oof_defaults);
		*oofstate = cfg != nullptr ? cfg->get_ll("oof_state") : 0;
		value = oofstate;
		return ecSuccess;
	}
	case PR_EC_OUTOFOFFICE_MSG:
	case PR_EC_EXTERNAL_REPLY: {
		struct stat st;
		wrapfd fd = open(path.c_str(), O_RDONLY);
		if (fd.get() < 0 || fstat(fd.get(), &st) != 0)
			return ecNotFound;
		auto buf = cu_alloc<char>(st.st_size + 1);
		if (buf == nullptr)
			return ecServerOOM;
		if (read(fd.get(), buf, st.st_size) != st.st_size)
			return ecReadFault;
		buf[st.st_size] = '\0';
		auto ptr = strstr(buf, "\r\n\r\n");
		value = ptr != nullptr ? &ptr[4] : nullptr;
		return value != nullptr ? ecSuccess : ecNotFound;
	}
	case PR_EC_OUTOFOFFICE_SUBJECT:
	case PR_EC_EXTERNAL_SUBJECT: {
		struct stat st;
		wrapfd fd = open(path.c_str(), O_RDONLY);
		if (fd.get() < 0 || fstat(fd.get(), &st) != 0)
			return ecNotFound;
		auto buf = cu_alloc<char>(st.st_size);
		if (buf == nullptr)
			return ecServerOOM;
		if (buf == nullptr || read(fd.get(), buf, st.st_size) != st.st_size)
			return ecReadFault;
		size_t offset = 0;
		while (auto parsed = parse_mime_field(&buf[offset], st.st_size - offset, &mime_field)) {
			offset += parsed;
			std::string subject;
			if (strcasecmp(mime_field.name.c_str(), "Subject") == 0 &&
			    mime_string_to_utf8(mime_field.value, subject)) {
				value = common_util_dup(subject.c_str());
				return value != nullptr ? ecSuccess : ecServerOOM;
			}
			if (buf[offset] == '\r' && buf[offset+1] == '\n')
				break;
		}
		return ecNotFound;
	}
	case PR_EC_OUTOFOFFICE_FROM:
	case PR_EC_OUTOFOFFICE_UNTIL: {
		auto cfg = config_file_init(path.c_str(), oof_defaults);
		if (cfg == nullptr)
			return ecNotFound;
		auto ts = cu_alloc<mapitime_t>();
		if (ts == nullptr)
			return ecServerOOM;
		auto key = proptag == PR_EC_OUTOFOFFICE_FROM ? "START_TIME" : "END_TIME";
		auto sval = cfg->get_value(key);
		if (sval == nullptr)
			return ecNotFound;
		*ts = rop_util_unix_to_nttime(strtoll(sval, nullptr, 0));
		value = ts;
		return ecSuccess;
	}
	case PR_EC_ALLOW_EXTERNAL:
	case PR_EC_EXTERNAL_AUDIENCE: {
		auto cfg = config_file_init(path.c_str(), oof_defaults);
		if (cfg == nullptr) {
			value = deconst(&byte_value_zero);
			return ecSuccess;
		}
		auto key = proptag == PR_EC_ALLOW_EXTERNAL ? "allow_external_oof" : "external_audience";
		value = deconst(cfg->get_ll(key) == 0 ? &byte_value_zero : &byte_value_one);
		return ecSuccess;
	}
	}
	return ecNotFound;
}

BOOL exmdb_server::autoreply_getprop(const char *dir, cpid_t cpid,
    proptag_cspan pproptags, TPROPVAL_ARRAY *ppropvals) try
{
	ppropvals->count = 0;
	ppropvals->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
	if (ppropvals->ppropval == nullptr)
		return false;
	for (const auto tag : pproptags) {
		void *value = nullptr;
		auto err = autoreply_getprop1(dir, tag, value);
		if (err == ecSuccess) {
			if (value != nullptr) {
				ppropvals->emplace_back(tag, value);
				continue;
			}
			err = ecNotFound;
		}
		auto erp = cu_alloc<uint32_t>();
		if (erp == nullptr)
			return false;
		*erp = err;
		ppropvals->emplace_back(CHANGE_PROP_TYPE(tag, PT_ERROR), erp);
	}
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

static BOOL autoreply_setprop1(const char *dir, const TAGGED_PROPVAL &pv)
{
	auto path = autoreply_fspath(dir, pv.proptag);

	/* Ensure file exists for the sake of config_file_init() */
	auto config_dir = dir + "/config"s;
	if (mkdir(config_dir.c_str(), FMODE_PRIVATE | S_IXUSR | S_IXGRP) != 0 &&
	    errno != EEXIST) {
		mlog(LV_ERR, "E-1490: mkdir %s: %s", config_dir.c_str(), strerror(errno));
		return false;
	}
	auto fdtest = open(path.c_str(), O_CREAT | O_WRONLY, FMODE_PUBLIC);
	if (fdtest < 0)
		return false;
	close(fdtest);

	switch (pv.proptag) {
	case PR_EC_OUTOFOFFICE: {
		auto cfg = config_file_init(path.c_str(), oof_defaults);
		if (cfg == nullptr)
			return false;
		auto v = *static_cast<const uint32_t *>(pv.pvalue);
		cfg->set_value("OOF_STATE", v == 1 ? "1" : v == 2 ? "2" : "0");
		return cfg->save();
	}
	case PR_EC_OUTOFOFFICE_FROM:
	case PR_EC_OUTOFOFFICE_UNTIL: {
		auto cfg = config_file_init(path.c_str(), oof_defaults);
		if (cfg == nullptr)
			return false;
		auto ts = rop_util_nttime_to_unix(*static_cast<const mapitime_t *>(pv.pvalue));
		cfg->set_value(pv.proptag == PR_EC_OUTOFOFFICE_FROM ?
			"START_TIME" : "END_TIME", std::to_string(ts).c_str());
		return cfg->save();
	}
	case PR_EC_OUTOFOFFICE_MSG:
	case PR_EC_EXTERNAL_REPLY: {
		wrapfd fd = open(path.c_str(), O_RDONLY);
		struct stat st{};
		std::string buf;

		static constexpr char ct_hdr[] = "Content-Type: text/html; charset=\"utf-8\"\r\n\r\n";
		if (fd.get() < 0 || fstat(fd.get(), &st) != 0) {
			buf = ct_hdr;
		} else {
			buf.resize(st.st_size);
			auto rdret = read(fd.get(), buf.data(), buf.size());
			if (rdret < 0 || static_cast<size_t>(rdret) != buf.size())
				return false;
			auto token = buf.find("\r\n\r\n");
			if (token != buf.npos)
				buf.erase(token + 4);
			else
				buf = ct_hdr;
		}
		buf += static_cast<const char *>(pv.pvalue);
		gromox::tmpfile tf;
		auto fdw = tf.open_linkable((dir + "/config"s).c_str(), O_WRONLY, FMODE_PUBLIC);
		if (fdw < 0)
			return false;
		auto wrret = HXio_fullwrite(fdw, buf.c_str(), buf.size());
		if (wrret < 0 || static_cast<size_t>(wrret) != buf.size())
			return false;
		return tf.link_to_overwrite(path.c_str()) == 0;
	}
	case PR_EC_OUTOFOFFICE_SUBJECT:
	case PR_EC_EXTERNAL_SUBJECT: {
		auto newsubj = static_cast<const char *>(pv.pvalue);
		wrapfd fd = open(path.c_str(), O_RDONLY);
		struct stat st{};
		std::string buf;

		if (fd.get() < 0 || fstat(fd.get(), &st) != 0) {
			buf = fmt::format(
				   "Content-Type: text/html;\r\n\tcharset=\"utf-8\"\r\nSubject: {}\r\n\r\n",
				   newsubj);
		} else {
			buf.resize(st.st_size);
			auto rdret = read(fd.get(), buf.data(), buf.size());
			if (rdret < 0 || static_cast<size_t>(rdret) != buf.size())
				return false;
			auto marker = buf.find("\r\n\r\n");
			if (marker == buf.npos) {
				buf = fmt::format(
				      "Content-Type: text/html;\r\n\tcharset=\"utf-8\"\r\nSubject: {}\r\n\r\n",
				      newsubj);
			} else {
				std::string_view body_sv(buf);
				body_sv.remove_prefix(marker);
				buf = fmt::format(
				      "Content-Type: text/html;\r\n\tcharset=\"utf-8\"\r\nSubject: {}{}",
				      newsubj, body_sv);
			}
		}
		gromox::tmpfile tf;
		auto fdw = tf.open_linkable((dir + "/config"s).c_str(), O_WRONLY, FMODE_PUBLIC);
		if (fdw < 0)
			return false;
		auto wrret = HXio_fullwrite(fdw, buf.c_str(), buf.size());
		if (wrret < 0 || static_cast<size_t>(wrret) != buf.size())
			return false;
		return tf.link_to_overwrite(path.c_str()) == 0;
	}
	case PR_EC_ALLOW_EXTERNAL:
	case PR_EC_EXTERNAL_AUDIENCE: {
		auto cfg = config_file_init(path.c_str(), oof_defaults);
		if (cfg == nullptr)
			return false;
		auto key = pv.proptag == PR_EC_ALLOW_EXTERNAL ?
			"ALLOW_EXTERNAL_OOF" : "EXTERNAL_AUDIENCE";
		cfg->set_value(key, *static_cast<const uint8_t *>(pv.pvalue) ? "1" : "0");
		return cfg->save();
	}
	}
	return false;
}

BOOL exmdb_server::autoreply_setprop(const char *dir, cpid_t cpid,
    const TPROPVAL_ARRAY *ppropvals, PROBLEM_ARRAY *pproblems) try
{
	for (const auto &p : *ppropvals)
		if (!autoreply_setprop1(dir, p))
			return false;
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

BOOL exmdb_server::recalc_store_size(const char *dir, uint32_t flags)
{
	auto db = db_engine_get_db(dir);
	if (!db)
		return false;
	auto sql_transact = gx_sql_begin(db->psqlite, txn_mode::write);
	if (!sql_transact)
		return false;
	auto idb = db->psqlite;
	auto comp = [&](proptag_t tag, const char *wh) {
		char query[240];
		gx_snprintf(query, std::size(query), "REPLACE INTO store_properties "
			"(proptag,propval) VALUES (%u, (SELECT COALESCE((SELECT SUM(message_size) "
			"FROM messages WHERE %s), 0)))",
			tag, wh);
		return gx_sql_exec(idb, query) == SQLITE_OK;
	};
#ifdef EXC
	/*
	 * In EXC2019, softdeleting an item decreases PR_MESSAGE_SIZE_EXTENDED,
	 * restoring it (or other forms of creation) re-increases it.
	 *
	 * This means a user can fill up the disk with endless softdelete items.
	 */
	if (!comp(PR_MESSAGE_SIZE_EXTENDED, "is_deleted=0"))
		return false;
	if (!comp(PR_NORMAL_MESSAGE_SIZE_EXTENDED, "is_deleted=0 AND is_associated=0"))
		return false;
	if (!comp(PR_ASSOC_MESSAGE_SIZE_EXTENDED, "is_deleted=0 AND is_associated=1"))
		return false;
	if (!comp(PR_DELETED_MESSAGE_SIZE_EXTENDED, "is_deleted=1"))
		return false;
	if (!comp(PR_DELETED_NORMAL_MESSAGE_SIZE_EXTENDED, "is_deleted=1 AND is_associated=0"))
		return false;
	if (!comp(PR_DELETED_ASSOC_MESSAGE_SIZE_EXTENDED, "is_deleted=1 AND is_associated=1"))
		return false;
#else
	/* Gromox tracks/reports actual use that is controllable by the user (GXL-407). */
	if (!comp(PR_MESSAGE_SIZE_EXTENDED, "1"))
		return false;
	if (!comp(PR_NORMAL_MESSAGE_SIZE_EXTENDED, "is_associated=0"))
		return false;
	if (!comp(PR_ASSOC_MESSAGE_SIZE_EXTENDED, "is_associated=1"))
		return false;
	char query[240];
	snprintf(query, std::size(query), "DELETE FROM store_properties WHERE proptag IN (%u,%u,%u)",
	         PR_DELETED_MESSAGE_SIZE_EXTENDED,
	         PR_DELETED_NORMAL_MESSAGE_SIZE_EXTENDED,
	         PR_DELETED_ASSOC_MESSAGE_SIZE_EXTENDED);
	if (gx_sql_exec(idb, query) != SQLITE_OK)
		return false;
#endif
	/* recount the running message counts too (db_engine.cpp) */
	sqlite3_stmt *cst = nullptr;
	bool have_counts = sqlite3_prepare_v2(idb, "SELECT n FROM store_msgcount LIMIT 0",
	                   -1, &cst, nullptr) == SQLITE_OK;
	sqlite3_finalize(cst);
	if (have_counts && gx_sql_exec(idb, "UPDATE store_msgcount SET n=(SELECT COUNT(*)"
	    " FROM messages AS m WHERE m.is_associated=store_msgcount.is_associated"
	    " AND m.is_deleted=store_msgcount.is_deleted)") != SQLITE_OK)
		return false;
	/* and the running folder counts (db_engine.cpp) */
	cst = nullptr;
	have_counts = sqlite3_prepare_v2(idb, "SELECT n FROM folder_msgcount LIMIT 0",
	              -1, &cst, nullptr) == SQLITE_OK;
	sqlite3_finalize(cst);
	if (have_counts && gx_sql_exec(idb, "DELETE FROM folder_msgcount;"
	    " INSERT INTO folder_msgcount SELECT m.parent_fid, m.is_associated,"
	    " m.is_deleted, COALESCE(m.read_state, 0) <> 0, COUNT(*) FROM messages AS m"
	    " WHERE m.parent_fid IS NOT NULL AND m.is_associated IS NOT NULL AND"
	    " m.is_deleted IS NOT NULL GROUP BY 1, 2, 3, 4") != SQLITE_OK)
		return false;
	/*
	 * Currently folder sizes are calculated on-the-fly, but perhaps we
	 * should keep a rolling number for folders too?
	 */
	return sql_transact.commit() == SQLITE_OK ? TRUE : false;
}

static bool imapfile_name_ok(const std::string &type, const std::string &mid)
{
	if (type != "eml" && type != "ext" && type != "tmp/imap.rfc822")
		return false;
	return midstr_ok(mid);
}

BOOL exmdb_server::imapfile_read(const char *dir, const std::string &type,
    const std::string &mid, std::string *data)
{
	if (!imapfile_name_ok(type, mid))
		return false;
	size_t slurp_size = 0;
	std::unique_ptr<char[], stdlib_delete> slurp_data(HX_slurp_file((dir + "/"s + type + "/" + mid).c_str(), &slurp_size));
	if (slurp_data == nullptr)
		return false;
	data->assign(slurp_data.get(), slurp_size);
	return TRUE;
}

BOOL exmdb_server::imapfile_write(const char *dir, const std::string &type,
    const std::string &mid, const std::string &data)
{
	if (!imapfile_name_ok(type, mid))
		return false;
	gromox::tmpfile tf;
	auto fd = tf.open_linkable(dir, O_WRONLY, FMODE_PRIVATE);
	if (fd < 0)
		return false;
	auto wrret = HXio_fullwrite(fd, data.data(), data.size());
	if (wrret < 0 || static_cast<size_t>(wrret) != data.size())
		return false;

	auto tgt = fmt::format("{}/{}/{}", dir, type, mid);
	/* The store directory itself is not created. */
	for (auto z = tgt.find('/', strlen(dir) + 1); z != tgt.npos;
	     z = tgt.find('/', z + 1)) {
		auto sub = tgt.substr(0, z);
		if (mkdir(sub.c_str(), FMODE_PRIVATE | S_IXUSR | S_IXGRP) != 0 &&
		    errno != EEXIST) {
			mlog(LV_ERR, "E-1941: mkdir %s: %s", sub.c_str(), strerror(errno));
			return false;
		}
	}
	auto err = tf.link_to_overwrite(tgt.c_str());
	if (err != 0) {
		mlog(LV_ERR, "E-1752: link_to %s: %s", tgt.c_str(), strerror(err));
		return false;
	}
	return TRUE;
}

BOOL exmdb_server::imapfile_delete(const char *dir, const std::string &type,
    const std::string &mid)
{
	if (!imapfile_name_ok(type, mid))
		return false;
	auto fn = dir + "/"s + type + "/" + mid;
	if (remove(fn.c_str()) < 0 && errno != ENOENT) {
		mlog(LV_WARN, "W-1370: remove %s: %s",
			fn.c_str(), strerror(errno));
		return false;
	}
	return TRUE;
}

BOOL exmdb_server::read_delegates(const char *dir, uint32_t mode,
    std::vector<std::string> *vec) try
{
	std::string fn = dir + "/config/"s;
	if (mode == 0)
		fn += "delegates.txt";
	else if (mode == 1)
		fn += "sendas.txt";
	else
		return false;
	auto err = read_file_by_line(fn.c_str(), *vec);
	return err == 0 || err == ENOENT;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

/**
 * This EXRPC only edits the Send-On-Behalf/Send-As list.
 * The delegator needs to give permissions for folders separately.
 */
BOOL exmdb_server::write_delegates(const char *dir, uint32_t mode,
    const std::vector<std::string> &vec)
{
	std::string config_dir = dir + "/config"s;
	std::string fn = config_dir;
	if (mode == 0)
		fn += "/delegates.txt";
	else if (mode == 1)
		fn += "/sendas.txt";
	else
		return false;
	if (mkdir(config_dir.c_str(), FMODE_PUBLIC | S_IXUSR | S_IXGRP | S_IXOTH) != 0 &&
	    errno != EEXIST) {
		mlog(LV_ERR, "E-2345: mkdir %s: %s", config_dir.c_str(), strerror(errno));
		return false;
	}
	gromox::tmpfile fd;
	if (fd.open_linkable(config_dir.c_str(), O_CREAT | O_TRUNC | O_WRONLY, FMODE_PUBLIC) < 0) {
		mlog(LV_ERR, "E-2024: open %s: %s", config_dir.c_str(), strerror(errno));
		return false;
	}
	for (const auto &u : vec) {
		auto wr_ret = write(fd, u.c_str(), u.size());
		if (wr_ret < 0 || static_cast<size_t>(wr_ret) != u.size() ||
		    write(fd, "\r\n", 2) != 2) {
			mlog(LV_ERR, "E-1687: write %s: %s", fd.m_path.c_str(), strerror(errno));
			return false;
		}
	}
	auto err = fd.link_to_overwrite(fn.c_str());
	if (err != 0) {
		mlog(LV_ERR, "E-1686: link %s %s: %s", fd.m_path.c_str(),
			fn.c_str(), strerror(err));
		return false;
	}
	return TRUE;
}

static bool store_dir_syntax_ok(std::string_view dir)
{
	/* gx_mkbasedir takes 255 bytes and "/eml/R-xx" is appended */
	if (dir.empty() || dir[0] != '/' || dir.size() > 246)
		return false;
	/* midb commands cannot convey these */
	for (unsigned char c : dir)
		if (c < 0x21 || c == 0x7f || c == '{')
			return false;
	unsigned int ncomp = 0;
	while (!dir.empty()) {
		dir.remove_prefix(1);
		auto comp = dir.substr(0, dir.find('/'));
		if (comp.empty() || comp == "." || comp == ".." ||
		    comp.ends_with(store_trash_suffix))
			return false;
		dir.remove_prefix(comp.size());
		++ncomp;
	}
	return ncomp >= 2;
}

static ec_error_t store_fserr(int e)
{
	return e == EACCES || e == EPERM || e == EROFS ? STG_E_ACCESSDENIED : ecError;
}

static bool store_dir_check(const char *dir, sql_dir_info &info,
    ec_error_t &result)
{
	result = ecInvalidParam;
	if (!store_dir_syntax_ok(dir))
		return true;
	auto err = mysql_adaptor_get_dir_info(dir, info);
	if (err == ENOENT) {
		result = ecNotFound;
	} else if (err == ELOOP) {
		mlog(LV_ERR, "E-2769: %s overlaps another maildir or homedir",
			dir);
		result = ecAccessDenied;
	} else if (err != 0) {
		mlog(LV_ERR, "E-2770: get_dir_info %s: %s", dir, strerror(err));
		return false;
	} else if (info.dir != dir) {
		/* SQL compares by collation, the filesystem by bytes */
		result = ecNotFound;
	} else if (info.is_pvt != exmdb_server::is_private()) {
		result = ecInvalidParam;
	} else if (!info.homeserver.empty() && info.homeserver != g_host_id) {
		mlog(LV_ERR, "E-2771: %s is served by %s, not by %s", dir,
			info.homeserver.c_str(), g_host_id.c_str());
		result = ecAccessDenied;
	} else {
		result = ecSuccess;
	}
	return true;
}

static std::unique_ptr<DIR, file_deleter>
store_opendir(int dfd, const char *name)
{
	wrapfd fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
	            O_CLOEXEC);
	auto d = fd.get() >= 0 ? fdopendir(fd.get()) : nullptr;
	if (d != nullptr)
		fd.release();
	return std::unique_ptr<DIR, file_deleter>(d);
}

static bool store_only_dirs(int dfd, const char *name)
{
	auto dh = store_opendir(dfd, name);
	if (dh == nullptr)
		return false;
	const struct dirent *de;
	for (errno = 0; (de = readdir(dh.get())) != nullptr; errno = 0) {
		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		if (!store_only_dirs(dirfd(dh.get()), de->d_name))
			return false;
	}
	return errno == 0;
}

static ec_error_t store_dir_vacant(const char *dir)
{
	struct stat sb;
	if (lstat(dir, &sb) != 0) {
		if (errno == ENOENT)
			return ecSuccess;
		auto se = errno;
		mlog(LV_ERR, "E-2777: lstat %s: %s", dir, strerror(se));
		return store_fserr(se);
	}
	if (!S_ISDIR(sb.st_mode) || !store_only_dirs(AT_FDCWD, dir))
		return ecDuplicateName;
	/* tables.sqlite3 could not be created later */
	if (access(dir, W_OK | X_OK) != 0 && errno != ENOENT) {
		auto se = errno;
		mlog(LV_ERR, "E-2792: access %s: %s", dir, strerror(se));
		return store_fserr(se);
	}
	return ecSuccess;
}

static ec_error_t store_mkdb(const char *dir, const sql_dir_info &info)
{
	auto exmdb_dir = dir + "/exmdb"s;
	auto dbpath = exmdb_dir + "/exchange.sqlite3";
	auto ret = gx_mkbasedir(dbpath.c_str(),
	           FMODE_PRIVATE | S_IXUSR | S_IXGRP);
	if (ret < 0) {
		mlog(LV_ERR, "E-2772: mkbasedir %s: %s", dbpath.c_str(),
			strerror(-ret));
		return store_fserr(-ret);
	}
	gromox::tmpfile tf;
	auto fd = tf.open_linkable(exmdb_dir.c_str(), O_RDWR | O_EXCL | O_CLOEXEC,
	          FMODE_PRIVATE);
	if (fd < 0) {
		mlog(LV_ERR, "E-2773: open %s: %s", tf.m_path.c_str(), strerror(-fd));
		return store_fserr(-fd);
	}
	sqlite3 *db = nullptr;
	auto cl_0 = HX::make_scope_exit([&]() { sqlite3_close_v2(db); });
	ret = sqlite3_open_v2(tf.m_path.c_str(), &db,
	      SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, nullptr);
	if (ret != SQLITE_OK) {
		mlog(LV_ERR, "E-2774: sqlite3_open %s: %s",
			tf.m_path.c_str(), sqlite3_errstr(ret));
		return ecError;
	}
	/* No journal file that could be left behind */
	if (gx_sql_exec(db, "PRAGMA journal_mode=MEMORY") != SQLITE_OK)
		return ecError;
	{
		auto xact = gx_sql_begin(db, txn_mode::write);
		if (!xact)
			return ecError;
		auto kind = info.is_pvt ? sqlite_kind::pvt : sqlite_kind::pub;
		ret = dbop_sqlite_create(db, kind, 0);
		if (ret == 0 && info.is_pvt)
			ret = mkstore_private(db, info.id, info.lang.c_str(),
			      get_data_path(), 0);
		else if (ret == 0)
			ret = mkstore_public(db, info.id, get_data_path(), 0);
		if (ret != 0 || xact.commit() != SQLITE_OK)
			return ecError;
	}
	sqlite3_close_v2(db);
	db = nullptr;
	auto err = tf.link_to_noreplace(dbpath.c_str());
	if (err == EEXIST)
		return ecDuplicateName;
	if (err != 0) {
		mlog(LV_ERR, "E-2776: link %s %s: %s", tf.m_path.c_str(),
			dbpath.c_str(), strerror(err));
		return ecError;
	}
	return ecSuccess;
}

/**
 * The create_store call makes the mailbox directory and exmdb/exchange.sqlite3
 * for a user or domain, like gromox-mkprivate(8) and gromox-mkpublic(8) do.
 * The directory has to be the maildir or homedir of exactly one user or domain
 * in the SQL database. This server must be the home server of that entry, and
 * the directory must not lie above or below the directory of another entry.
 * The service needs write permission on the directory above the mailbox
 * directory.
 *
 * Results other than ecSuccess:
 * - ecDuplicateName: There is something at the place of the mailbox directory.
 * - ecBusy: The store is in use or in maintenance mode.
 * - STG_E_ACCESSDENIED: The service lacks filesystem permissions.
 * - ecAccessDenied: The directory overlaps with that of another user or domain
 *   or is served by another host. create_store: the object has no mailbox.
 * - ecInvalidParam: The directory name is malformed or of the wrong store type
 *   for the connection.
 * - ecNotFound: No user or domain has that directory.
 * - ecError: Anything else. The log of the service has the reason.
 */
BOOL exmdb_server::create_store(const char *dir, ec_error_t *e_result) try
{
	sql_dir_info info;
	if (!store_dir_check(dir, info, *e_result))
		return false;
	if (*e_result != ecSuccess)
		return TRUE;
	if (info.is_pvt && info.dtypx != DT_MAILUSER &&
	    info.dtypx != DT_ROOM && info.dtypx != DT_EQUIPMENT) {
		mlog(LV_ERR, "E-2791: %s: display type %xh has no mailbox",
			dir, static_cast<unsigned int>(info.dtypx));
		*e_result = ecAccessDenied;
		return TRUE;
	}
	/* Claiming would unload a store that is there. */
	*e_result = store_dir_vacant(dir);
	if (*e_result != ecSuccess)
		return TRUE;
	if (!db_engine_claim(dir)) {
		*e_result = ecBusy;
		return TRUE;
	}
	auto cl_0 = HX::make_scope_exit([&]() { db_engine_release(dir); });
	/* Someone else may have held the claim in between. */
	*e_result = store_dir_vacant(dir);
	if (*e_result != ecSuccess)
		return TRUE;
	*e_result = store_mkdb(dir, info);
	if (*e_result != ecSuccess)
		return TRUE;
	mlog(LV_NOTICE, "I-2778: created store %s", dir);
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

static bool store_owner_deleted(const sql_dir_info &info)
{
	if (!info.is_pvt)
		/* domains.domain_status has the AF_DOMAIN bits unshifted */
		return info.status == AF_DOMAIN_DELETED >> 4;
	return (info.status & AF_USER__MASK) == AF_USER_DELETED ||
	       (info.status & AF_DOMAIN__MASK) == AF_DOMAIN_DELETED;
}

/* Mailboxes lie one or two levels below a domain or host directory. */
static std::string store_find_nested(int dfd, const char *name)
{
	static constexpr char db[] = "/exmdb/exchange.sqlite3";
	struct stat sb;
	std::string sub = name;
	if (fstatat(dfd, (sub + db).c_str(), &sb, 0) == 0)
		return sub;
	auto dh = store_opendir(dfd, name);
	if (dh == nullptr)
		return {};
	const struct dirent *de;
	while ((de = readdir(dh.get())) != nullptr) {
		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		sub = name + "/"s + de->d_name;
		if (fstatat(dfd, (sub + db).c_str(), &sb, 0) == 0)
			return sub;
	}
	return {};
}

static ec_error_t store_dir_removable(const char *dir)
{
	struct stat sb;
	if (lstat(dir, &sb) != 0) {
		if (errno == ENOENT)
			return ecSuccess;
		auto se = errno;
		mlog(LV_ERR, "E-2779: lstat %s: %s", dir, strerror(se));
		return store_fserr(se);
	}
	if (!S_ISDIR(sb.st_mode)) {
		mlog(LV_ERR, "E-2780: %s is not a directory", dir);
		return ecInvalidParam;
	}
	auto dh = store_opendir(AT_FDCWD, dir);
	if (dh == nullptr) {
		if (errno == ENOENT)
			return ecSuccess;
		auto se = errno;
		mlog(LV_ERR, "E-2781: open %s: %s", dir, strerror(se));
		return store_fserr(se);
	}
	const struct dirent *de;
	for (errno = 0; (de = readdir(dh.get())) != nullptr; errno = 0) {
		std::string_view name = de->d_name;
		bool part = std::find(std::begin(store_parts), std::end(store_parts),
		            name) != std::end(store_parts);
		if (name == "." || name == ".." || part ||
		    fstatat(dirfd(dh.get()), de->d_name, &sb, AT_SYMLINK_NOFOLLOW) != 0 ||
		    !S_ISDIR(sb.st_mode))
			continue;
		auto nested = store_find_nested(dirfd(dh.get()), de->d_name);
		if (nested.empty())
			continue;
		mlog(LV_ERR, "E-2782: %s/%s is another mailbox",
			dir, nested.c_str());
		return ecInvalidParam;
	}
	if (errno != 0) {
		auto se = errno;
		mlog(LV_ERR, "E-2783: read %s: %s", dir, strerror(se));
		return store_fserr(se);
	}
	return ecSuccess;
}

static void store_rm_fail(rm_walk &w, const char *op, const char *why)
{
	++w.fails;
	mlog(LV_ERR, "E-2784: %s %s: %s", op, w.path.c_str(), why);
}

/* Never follows symbolic links, never leaves the first filesystem. */
static void store_rm_entry(rm_walk &w, int dfd, const char *name)
{
	struct stat sb;
	if (fstatat(dfd, name, &sb, AT_SYMLINK_NOFOLLOW) != 0) {
		if (errno != ENOENT)
			store_rm_fail(w, "stat", strerror(errno));
		return;
	}
	if (!S_ISDIR(sb.st_mode)) {
		if (unlinkat(dfd, name, 0) != 0 && errno != ENOENT)
			store_rm_fail(w, "unlink", strerror(errno));
		return;
	}
	if (!w.dev) {
		w.dev = sb.st_dev;
	} else if (sb.st_dev != *w.dev) {
		store_rm_fail(w, "rmdir", "is on another filesystem");
		return;
	}
	auto dh = store_opendir(dfd, name);
	if (dh == nullptr) {
		store_rm_fail(w, "open", strerror(errno));
		return;
	}
	auto fails = w.fails;
	auto plen = w.path.size();
	const struct dirent *de;
	for (errno = 0; (de = readdir(dh.get())) != nullptr; errno = 0) {
		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		w.path += '/';
		w.path += de->d_name;
		store_rm_entry(w, dirfd(dh.get()), de->d_name);
		w.path.resize(plen);
	}
	if (errno != 0)
		store_rm_fail(w, "read", strerror(errno));
	if (w.fails == fails && unlinkat(dfd, name, AT_REMOVEDIR) != 0 &&
	    errno != ENOENT)
		store_rm_fail(w, "rmdir", strerror(errno));
}

static bool store_rmtree(const std::string &path)
{
	rm_walk w;
	w.path = path;
	store_rm_entry(w, AT_FDCWD, path.c_str());
	return w.fails == 0;
}

static bool store_rm_eph(const char *dir)
{
	if (exmdb_eph_prefix.empty())
		return true;
	bool ok = true;
	auto leaf = exmdb_eph_prefix + "/" + dir;
	for (const auto file : {"/tables.sqlite3", "/tablestate.sqlite3"}) {
		for (const auto suffix : {"", "-journal", "-shm", "-wal"}) {
			auto path = leaf + file + suffix;
			if (unlink(path.c_str()) == 0 || errno == ENOENT)
				continue;
			mlog(LV_ERR, "E-2786: unlink %s: %s", path.c_str(), strerror(errno));
			ok = false;
		}
	}
	if (rmdir(leaf.c_str()) != 0 && errno != ENOENT) {
		mlog(LV_ERR, "E-2787: rmdir %s: %s", leaf.c_str(), strerror(errno));
		ok = false;
	}
	return ok;
}

/**
 * The delete_store call removes the mailbox directory of a user or domain that
 * is marked as deleted. The directory is renamed to <dir>@deleting and then
 * removed with its content. Symbolic links are removed and not followed. What
 * cannot be removed stays in <dir>@deleting, and another call tries again.
 *
 * - ecAccessDenied: delete_store: the user or domain is not marked as deleted.
 * - ecInvalidParam: delete_store: it is not a directory or holds other mailboxes.
 * - ecWarnWithErrors: The store was removed, but something is left in
 *   dir@deleting.
 */
BOOL exmdb_server::delete_store(const char *dir, ec_error_t *e_result) try
{
	sql_dir_info info;
	if (!store_dir_check(dir, info, *e_result))
		return false;
	if (*e_result != ecSuccess)
		return TRUE;
	if (!store_owner_deleted(info)) {
		mlog(LV_ERR, "E-2793: %s: %s not marked as deleted, status %xh",
			dir, info.is_pvt ? "user" : "domain", info.status);
		*e_result = ecAccessDenied;
		return TRUE;
	}
	*e_result = store_dir_removable(dir);
	if (*e_result != ecSuccess)
		return TRUE;
	if (!db_engine_claim(dir)) {
		*e_result = ecBusy;
		return TRUE;
	}
	auto cl_0 = HX::make_scope_exit([&]() { db_engine_release(dir); });

	struct stat sb;
	bool gone = lstat(dir, &sb) != 0 && errno == ENOENT;
	/* Remove the leftovers of an interrupted call first. */
	auto trash = dir + std::string(store_trash_suffix);
	if (!store_rmtree(trash)) {
		*e_result = gone ? ecWarnWithErrors : ecError;
		return TRUE;
	}
	bool clean = true;
	if (!gone) {
		if (rename(dir, trash.c_str()) != 0) {
			auto se = errno;
			mlog(LV_ERR, "E-2788: rename %s %s: %s", dir,
				trash.c_str(), strerror(se));
			*e_result = store_fserr(se);
			return TRUE;
		}
		/* The store is gone. Later failures are no errors. */
		deferred_cancel_store(dir);
		clean = store_rmtree(trash);
		if (clean)
			mlog(LV_NOTICE, "I-2789: removed store %s", dir);
		else
			mlog(LV_WARN, "W-2790: removed store %s, but not all of %s",
				dir, trash.c_str());
	}
	if (!store_rm_eph(dir))
		clean = false;
	*e_result = clean ? ecSuccess : ecWarnWithErrors;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}
