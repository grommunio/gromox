// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <cstdint>
#include <optional>
#include <unordered_set>
#include <gromox/mapi_types.hpp>

struct config_file;
struct db_conn;

struct fts_candidates {
	std::unordered_set<uint64_t> mids;
	inline bool contains(uint64_t mid) const { return mids.contains(mid); }
};

extern void fts_reload(const config_file &);
extern int fts_run();
extern void fts_stop();
extern void fts_touch(const char *dir, bool now = false);
extern void fts_cancel(const char *dir);
extern bool fts_enabled();
extern bool fts_mark_dirty(const char *dir, uint64_t mid);
extern bool fts_invalidate(const char *dir);
extern void fts_read_failed();
extern bool fts_affects_text(gromox::proptag_t);
extern std::optional<fts_candidates> fts_narrow(const db_conn &, const char *dir, cpid_t, const SRestriction *);
extern bool fts_eval_all_indexed(const db_conn &, uint64_t msgid, const SContentRestriction &);
