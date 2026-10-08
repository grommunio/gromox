#pragma once
#include <cstdint>
#include <sqlite3.h>
#include <string>
#include <utility>
#include <gromox/dbop.h>
#include <gromox/mapi_types.hpp>

enum cnguid_type { CN_USER, CN_DOMAIN };

/* See common_util_allocate_eid() for notes on cur_eid/last_cn. */
struct mkstore_ctx {
	const char *lang = nullptr;
	uint64_t cur_eid = ALLOCATED_EID_RANGE, last_cn = CHANGE_NUMBER_BEGIN;
	uint32_t last_art = 0;
};

extern void adjust_rights(int fd);
extern void adjust_rights(const char *);
extern bool make_mailbox_hierarchy(const std::string &basedir);
extern int mbop_truncate_chown(const char *, const char *, bool);
extern int mbop_insert_namedprops(sqlite3 *, const char *);
extern int mbop_insert_storeprops(sqlite3 *, const std::pair<uint32_t, uint64_t> *);
extern int mbop_slurp(const char *, const char *, std::string &);
extern int mbop_create_generic_folder(mkstore_ctx &, sqlite3 *, uint64_t fid, uint64_t parent, int secid, const char *dispname, const char *cont_cls = nullptr, bool hidden = false);
extern int mbop_create_search_folder(mkstore_ctx &, sqlite3 *, uint64_t fid, uint64_t parent, int secid, const char *dispname);
extern int mbop_upgrade(const char *, gromox::sqlite_kind, unsigned int dbop_flags);
