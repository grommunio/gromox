// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <pthread.h>
#include <sqlite3.h>
#include <string>
#include <string_view>
#include <tuple>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <libHX/scope.hpp>
#include <gromox/atomic.hpp>
#include <gromox/clock.hpp>
#include <gromox/config_file.hpp>
#include <gromox/database.h>
#include <gromox/exmdb_common_util.hpp>
#include <gromox/exmdb_server.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mapitags.hpp>
#include <gromox/process.hpp>
#include <gromox/tie.hpp>
#include <gromox/util.hpp>
#include "db_engine.hpp"
#include "fts.hpp"

using namespace std::string_literals;
using namespace gromox;
using LLU = unsigned long long;

namespace {

enum fts_col : unsigned int {
	C_SUBJECT, C_BODY, C_SENDER, C_RCPT, C_ATTACH, C_OTHER, C_CLASS, C_MAX,
};

static constexpr const char *fts_colname[] = {
	"subject", "body", "sender", "recipients", "attachments", "other",
	"class",
};
/* Columns of PR_SEARCH_ALL_INDEXED_PROPS. The message class is not text. */
static constexpr unsigned int C_ALL = (1U << C_CLASS) - 1;

struct proptag_col {
	proptag_t tag;
	fts_col col;
};

/*
 * These message properties are indexed. Named properties have IDs from
 * 0x8000 on and go into C_OTHER.
 */
static constexpr proptag_col fts_msg_props[] = {
	{PR_SUBJECT, C_SUBJECT},
	{PR_NORMALIZED_SUBJECT, C_SUBJECT},
	{PR_SUBJECT_PREFIX, C_SUBJECT},
	{PR_CONVERSATION_TOPIC, C_SUBJECT},
	{PR_BODY, C_BODY},
	{PR_SENDER_NAME, C_SENDER},
	{PR_SENDER_EMAIL_ADDRESS, C_SENDER},
	{PR_SENDER_SMTP_ADDRESS, C_SENDER},
	{PR_SENT_REPRESENTING_NAME, C_SENDER},
	{PR_SENT_REPRESENTING_EMAIL_ADDRESS, C_SENDER},
	{PR_SENT_REPRESENTING_SMTP_ADDRESS, C_SENDER},
	{PR_DISPLAY_TO, C_RCPT},
	{PR_DISPLAY_CC, C_RCPT},
	{PR_DISPLAY_BCC, C_RCPT},
	{PR_MESSAGE_CLASS, C_CLASS},
	/* Contacts and the like */
	{PR_DISPLAY_NAME, C_OTHER},
	{PR_DISPLAY_NAME_PREFIX, C_OTHER},
	{PR_GENERATION, C_OTHER},
	{PR_GIVEN_NAME, C_OTHER},
	{PR_SURNAME, C_OTHER},
	{PR_NICKNAME, C_OTHER},
	{PR_COMPANY_NAME, C_OTHER},
	{PR_DEPARTMENT_NAME, C_OTHER},
	{PR_TITLE, C_OTHER},
	{PR_OFFICE_LOCATION, C_OTHER},
	{PR_CALLBACK_TELEPHONE_NUMBER, C_OTHER},
	{PR_BUSINESS_TELEPHONE_NUMBER, C_OTHER},
	{PR_HOME_TELEPHONE_NUMBER, C_OTHER},
	{PR_PRIMARY_TELEPHONE_NUMBER, C_OTHER},
	{PR_BUSINESS2_TELEPHONE_NUMBER, C_OTHER},
	{PR_MOBILE_TELEPHONE_NUMBER, C_OTHER},
	{PR_RADIO_TELEPHONE_NUMBER, C_OTHER},
	{PR_CAR_TELEPHONE_NUMBER, C_OTHER},
	{PR_OTHER_TELEPHONE_NUMBER, C_OTHER},
	{PR_PAGER_TELEPHONE_NUMBER, C_OTHER},
	{PR_PRIMARY_FAX_NUMBER, C_OTHER},
	{PR_BUSINESS_FAX_NUMBER, C_OTHER},
	{PR_HOME_FAX_NUMBER, C_OTHER},
	{PR_TELEX_NUMBER, C_OTHER},
	{PR_ASSISTANT_TELEPHONE_NUMBER, C_OTHER},
	{PR_HOME2_TELEPHONE_NUMBER, C_OTHER},
	{PR_TTYTDD_PHONE_NUMBER, C_OTHER},
	{PR_COMPANY_MAIN_PHONE_NUMBER, C_OTHER},
	{PR_HOME_ADDRESS_CITY, C_OTHER},
	{PR_HOME_ADDRESS_COUNTRY, C_OTHER},
	{PR_HOME_ADDRESS_POSTAL_CODE, C_OTHER},
	{PR_HOME_ADDRESS_POST_OFFICE_BOX, C_OTHER},
	{PR_HOME_ADDRESS_STATE_OR_PROVINCE, C_OTHER},
	{PR_HOME_ADDRESS_STREET, C_OTHER},
	{PR_OTHER_ADDRESS_CITY, C_OTHER},
	{PR_OTHER_ADDRESS_COUNTRY, C_OTHER},
	{PR_OTHER_ADDRESS_POSTAL_CODE, C_OTHER},
	{PR_OTHER_ADDRESS_STREET, C_OTHER},
};

/* Recipient and attachment properties, for RES_SUBRESTRICTION */
static constexpr proptag_t fts_rcpt_props[] = {
	PR_DISPLAY_NAME, PR_EMAIL_ADDRESS, PR_SMTP_ADDRESS,
};
static constexpr proptag_t fts_attach_props[] = {
	PR_ATTACH_LONG_FILENAME, PR_ATTACH_FILENAME, PR_DISPLAY_NAME,
	PR_ATTACH_EXTENSION,
};

/**
 * %DOC_PARTIAL: the index does not hold the text as the matcher sees it.
 *               A value was cut at exmdb_fts_max_text, is not UTF-8 or is
 *               stored in a code page.
 * %DOC_FAILED:  the message could not be read
 * %DOC_DIRTY:   the message changed without a new change number
 * %DOC_READING: the indexer is reading the message again
 */
enum {
	DOC_PARTIAL = 0x1U, DOC_FAILED = 0x2U, DOC_DIRTY = 0x4U,
	DOC_READING = 0x8U,
};

/**
 * @changed:   a mark was set since the last run began
 * @retry:     documents with DOC_FAILED have yet to be read again
 * @cancel:    the store is wanted elsewhere and the run has to end
 * @watermark: change number at which the index was last found complete,
 *             or 0 if that is not known
 */
struct store_ent {
	bool is_private = true, queued = false, running = false;
	bool changed = false, retry = true;
	gromox::atomic_bool cancel{false};
	uint64_t watermark = 0;
	time_point last_run{}, due{};
};

using sqlite_ptr = std::unique_ptr<sqlite3, db_close>;

struct fts_doc {
	uint64_t mid = 0, cn = 0;
	unsigned int flags = 0;
	std::string col[C_MAX];
};

/**
 * One run of the indexer on one store
 * @last_cn: last change number of the store when the run began
 * @more:    work is left for another run
 * @err:     result code of the first index statement that failed
 */
struct fts_job {
	const char *dir = nullptr;
	const db_conn *db = nullptr;
	sqlite3 *idx = nullptr;
	const gromox::atomic_bool *cancel = nullptr;
	uint64_t last_cn = 0;
	time_point t_end{};
	unsigned int env_flags = 0;
	int err = SQLITE_OK;
	size_t n_done = 0;
	bool more = false;
};

enum class ctx_type { message, rcpt, attach };

/**
 * @err: result code of a query that failed
 */
struct fts_query_ctx {
	sqlite3 *idx = nullptr;
	cpid_t cpid = CP_UTF8;
	int err = SQLITE_OK;
	std::map<std::string, std::unordered_set<uint64_t>> cache;

	std::optional<std::unordered_set<uint64_t>> match(std::string_view needle, unsigned int colmask);
	std::optional<std::unordered_set<uint64_t>> eval(const SRestriction &, ctx_type);
};

}

static constexpr int64_t FTS_SCHEMA = 4;
static constexpr unsigned int FTS_FOLD = UTF8FOLD_CASE | UTF8FOLD_NONSPACE;
/*
 * One write transaction of the indexer holds this much text at most.
 * fts_mark waits for the transaction while its caller keeps the store locked.
 */
static constexpr size_t FTS_BATCH_BYTES = 256U << 10;
/*
 * The index is in use while the indexer runs in this process. g_fts_off is
 * set when fts_run did not start it.
 */
static gromox::atomic_bool g_fts_enabled{true}, g_fts_running{false};
static gromox::atomic_bool g_fts_off{false}, g_fts_stop{false};
/*
 * contentless_delete needs SQLite 3.43. With an older library the index
 * keeps a copy of the text.
 */
static gromox::atomic_bool g_fts_contentless{true};
static std::atomic<unsigned int> g_fts_threads_num{1}, g_fts_batch{100};
static std::atomic<size_t> g_fts_max_text{1U << 20};
static std::atomic<long long> g_fts_interval_s{30};
/* g_fts_lock protects g_fts_stores and g_fts_queue. */
static std::mutex g_fts_lock;
static std::condition_variable g_fts_cv;
static std::unordered_map<std::string, store_ent> g_fts_stores;
static std::list<std::string> g_fts_queue;
static std::vector<pthread_t> g_fts_threads;
static thread_local bool g_fts_in_worker, g_fts_read_failed;

/* Whether @ret says that the index file is broken */
static inline bool fts_damaged(int ret)
{
	return ret == SQLITE_CORRUPT || ret == SQLITE_NOTADB;
}

static std::string fts_path(const char *dir)
{
	return dir + "/exmdb/fts.sqlite3"s;
}

static inline bool is_string_type(uint16_t t)
{
	return t == PT_UNICODE || t == PT_STRING8 ||
	       t == PT_MV_UNICODE || t == PT_MV_STRING8;
}

/**
 * Build an FTS5 query that asks for the trigrams of @raw_needle in the
 * columns of @colmask.
 *
 * Returns an empty string if the index cannot be asked for this needle.
 */
static std::string fts_make_query(std::string_view raw_needle,
    unsigned int colmask)
{
	static constexpr size_t max_terms = 24;
	/* The indexed text is folded in the same way. */
	auto needle = utf8_fold(raw_needle, FTS_FOLD);
	if (needle.find('\0') != needle.npos || !utf8_valid(needle.c_str()))
		return {};

	/* Start of every code point, and the end of the needle */
	std::vector<size_t> off;
	for (size_t i = 0; i < needle.size();
	     i += utf8_byte_num[static_cast<unsigned char>(needle[i])])
		off.push_back(i);
	off.push_back(needle.size());
	if (off.size() < 4)
		return {};
	size_t ntri = off.size() - 3;
	/*
	 * A subset of the trigrams still yields a superset of the matches.
	 * Take them at even distances.
	 */
	std::vector<size_t> pick;
	if (ntri <= max_terms) {
		for (size_t i = 0; i < ntri; ++i)
			pick.push_back(i);
	} else {
		for (size_t i = 0; i < max_terms; ++i)
			pick.push_back(i * (ntri - 1) / (max_terms - 1));
		pick.erase(std::unique(pick.begin(), pick.end()), pick.end());
	}

	std::string q = "{";
	for (unsigned int c = 0; c < C_MAX; ++c) {
		if (!(colmask & (1U << c)))
			continue;
		if (q.size() > 1)
			q += ' ';
		q += fts_colname[c];
	}
	q += "}: ";

	q += '(';
	bool first = true;
	for (auto i : pick) {
		auto tri = std::string_view(needle).substr(off[i], off[i+3] - off[i]);
		if (!first)
			q += " AND ";
		first = false;
		q += '"';
		for (auto ch : tri) {
			if (ch == '"')
				q += '"';
			q += ch;
		}
		q += '"';
	}
	q += ')';
	return q;
}

/* Returns the columns that hold @tag in @ctx, or 0 if it is not indexed. */
static unsigned int fts_colmask(proptag_t tag, ctx_type ctx)
{
	/* The matcher reads a string property under either type. */
	if (PROP_TYPE(tag) == PT_STRING8)
		tag = CHANGE_PROP_TYPE(tag, PT_UNICODE);
	switch (ctx) {
	case ctx_type::message:
		if (tag == PR_SEARCH_ALL_INDEXED_PROPS)
			return C_ALL;
		for (const auto &e : fts_msg_props)
			if (e.tag == tag)
				return 1U << e.col;
		/* All named props are indexed */
		return PROP_ID(tag) >= 0x8000 ? 1U << C_OTHER : 0;
	case ctx_type::rcpt:
		for (auto t : fts_rcpt_props)
			if (t == tag)
				return 1U << C_RCPT;
		return 0;
	case ctx_type::attach:
		for (auto t : fts_attach_props)
			if (t == tag)
				return 1U << C_ATTACH;
		return 0;
	}
	return 0;
}

/**
 * Fill @colmask and @needle for the string @pv that is looked for in @tag.
 *
 * Returns false if the index cannot be used for it.
 */
static bool fts_needle(proptag_t tag, const TAGGED_PROPVAL &pv, cpid_t cpid,
    ctx_type ctx, unsigned int &colmask, std::string_view &needle)
{
	if (!is_string_type(PROP_TYPE(tag)))
		return false;
	auto ntype = PROP_TYPE(pv.proptag);
	if (ntype != PT_UNICODE && ntype != PT_STRING8)
		return false;
	/* Values are indexed as UTF-8 */
	auto ltype = PROP_TYPE(tag);
	if ((ltype == PT_STRING8 || ltype == PT_MV_STRING8 || ntype == PT_STRING8) &&
	    cpid != CP_UTF8)
		return false;
	if (pv.pvalue == nullptr)
		return false;
	colmask = fts_colmask(tag, ctx);
	if (colmask == 0)
		return false;
	auto raw = static_cast<const char *>(pv.pvalue);
	/* The matcher compares ill-formed bytes as they are. */
	if (!utf8_valid(raw))
		return false;
	needle = raw;
	return !fts_make_query(needle, colmask).empty();
}

/* Fill @colmask and @needle for a content restriction. */
static bool fts_leaf(const SContentRestriction &rc, cpid_t cpid, ctx_type ctx,
    unsigned int &colmask, std::string_view &needle)
{
	if (!rc.comparable())
		return false;
	switch (rc.fuzzy_level & 0xFFFF & ~(FL_PREFIX_ON_ANY_WORD | FL_PHRASE_MATCH)) {
	case FL_FULLSTRING:
	case FL_SUBSTRING:
	case FL_PREFIX:
		break;
	default:
		return false;
	}
	return fts_needle(rc.proptag, rc.propval, cpid, ctx, colmask, needle);
}

/*
 * Fill @colmask and @needle for a property restriction. Strings compare
 * equal regardless of ASCII case, which the folded index covers.
 */
static bool fts_prop_leaf(const SPropertyRestriction &rp, cpid_t cpid,
    ctx_type ctx, unsigned int &colmask, std::string_view &needle)
{
	return rp.relop == RELOP_EQ && rp.comparable() &&
	       fts_needle(rp.proptag, rp.propval, cpid, ctx, colmask, needle);
}

/**
 * Returns whether @res is RES_AND{EXIST X, NOT EXIST X}. Outlook pads its
 * quick search with such a term.
 */
static bool fts_contradiction(const SRestriction &res)
{
	if (res.rt != RES_AND)
		return false;
	for (const auto &a : *res.andor) {
		if (a.rt != RES_EXIST)
			continue;
		for (const auto &b : *res.andor)
			if (b.rt == RES_NOT && b.xnot->res.rt == RES_EXIST &&
			    b.xnot->res.exist->proptag == a.exist->proptag)
				return true;
	}
	return false;
}

/* Returns whether @res looks at nothing but the message class */
static bool fts_class_only(const SRestriction &res, ctx_type ctx)
{
	switch (res.rt) {
	case RES_CONTENT:
		return fts_colmask(res.cont->proptag, ctx) == 1U << C_CLASS;
	case RES_PROPERTY:
		return fts_colmask(res.prop->proptag, ctx) == 1U << C_CLASS;
	case RES_AND:
	case RES_OR:
		if (res.andor->count == 0)
			return false;
		for (const auto &sub : *res.andor)
			if (!fts_class_only(sub, ctx))
				return false;
		return true;
	default:
		return false;
	}
}

/* Whether fts_query_ctx::eval can narrow @res down */
static bool fts_narrowable(const SRestriction &res, cpid_t cpid, ctx_type ctx)
{
	unsigned int colmask = 0;
	std::string_view needle;
	switch (res.rt) {
	case RES_AND:
		for (const auto &sub : *res.andor)
			if (fts_narrowable(sub, cpid, ctx))
				return true;
		return fts_contradiction(res);
	case RES_OR:
		for (const auto &sub : *res.andor)
			if (!fts_narrowable(sub, cpid, ctx))
				return false;
		return true;
	case RES_CONTENT:
		/* An uncomparable needle never matches */
		return !res.cont->comparable() ||
		       fts_leaf(*res.cont, cpid, ctx, colmask, needle);
	case RES_PROPERTY:
		return fts_prop_leaf(*res.prop, cpid, ctx, colmask, needle);
	case RES_SUBRESTRICTION:
		if (ctx != ctx_type::message)
			return false;
		if (res.sub->subobject == PR_MESSAGE_RECIPIENTS)
			return fts_narrowable(res.sub->res, cpid, ctx_type::rcpt);
		if (res.sub->subobject == PR_MESSAGE_ATTACHMENTS)
			return fts_narrowable(res.sub->res, cpid, ctx_type::attach);
		return false;
	case RES_COMMENT:
	case RES_ANNOTATION:
		return res.comment->pres != nullptr &&
		       fts_narrowable(*res.comment->pres, cpid, ctx);
	default:
		return false;
	}
}

std::optional<std::unordered_set<uint64_t>>
fts_query_ctx::match(std::string_view needle, unsigned int colmask)
{
	auto q = fts_make_query(needle, colmask);
	if (q.empty())
		return std::nullopt;
	auto it = cache.find(q);
	if (it != cache.end())
		return it->second;
	auto stm = gx_sql_prep(idx, "SELECT rowid FROM text WHERE text MATCH ?");
	if (stm == nullptr) {
		err = sqlite3_errcode(idx);
		return std::nullopt;
	}
	stm.bind_text(1, q);
	std::unordered_set<uint64_t> set;
	int ret;
	while ((ret = stm.step()) == SQLITE_ROW)
		set.insert(stm.col_uint64(0));
	if (ret != SQLITE_DONE) {
		err = ret;
		return std::nullopt;
	}
	return cache.emplace(std::move(q), std::move(set)).first->second;
}

std::optional<std::unordered_set<uint64_t>>
fts_query_ctx::eval(const SRestriction &res, ctx_type ctx)
{
	unsigned int colmask = 0;
	std::string_view needle;

	switch (res.rt) {
	case RES_AND: {
		if (fts_contradiction(res))
			return std::unordered_set<uint64_t>{};
		/*
		 * Most messages share a few classes. The class is looked at
		 * only if nothing else narrows the candidates.
		 */
		std::optional<std::unordered_set<uint64_t>> acc;
		for (bool cls : {false, true}) {
			if (cls && acc.has_value())
				break;
			for (const auto &sub : *res.andor) {
				if (fts_class_only(sub, ctx) != cls)
					continue;
				auto r = eval(sub, ctx);
				if (!r.has_value())
					continue;
				if (!acc.has_value()) {
					acc = std::move(r);
					continue;
				}
				std::erase_if(*acc, [&](uint64_t m) {
					return !r->contains(m);
				});
			}
		}
		return acc;
	}
	case RES_OR: {
		/*
		 * Outlook tests one needle against many properties. Run one
		 * query per needle.
		 */
		std::map<std::string_view, unsigned int> by_needle;
		std::unordered_set<uint64_t> acc;
		for (const auto &sub : *res.andor) {
			if (sub.rt == RES_CONTENT &&
			    fts_leaf(*sub.cont, cpid, ctx, colmask, needle)) {
				by_needle[needle] |= colmask;
				continue;
			}
			auto r = eval(sub, ctx);
			if (!r.has_value())
				return std::nullopt;
			acc.merge(*r);
		}
		for (const auto &[n, mask] : by_needle) {
			auto r = match(n, mask);
			if (!r.has_value())
				return std::nullopt;
			acc.insert(r->begin(), r->end());
		}
		return acc;
	}
	case RES_CONTENT:
		if (!res.cont->comparable())
			return std::unordered_set<uint64_t>{};
		if (!fts_leaf(*res.cont, cpid, ctx, colmask, needle))
			return std::nullopt;
		return match(needle, colmask);
	case RES_PROPERTY:
		if (!fts_prop_leaf(*res.prop, cpid, ctx, colmask, needle))
			return std::nullopt;
		return match(needle, colmask);
	case RES_SUBRESTRICTION:
		if (ctx != ctx_type::message)
			return std::nullopt;
		if (res.sub->subobject == PR_MESSAGE_RECIPIENTS)
			return eval(res.sub->res, ctx_type::rcpt);
		if (res.sub->subobject == PR_MESSAGE_ATTACHMENTS)
			return eval(res.sub->res, ctx_type::attach);
		return std::nullopt;
	case RES_COMMENT:
	case RES_ANNOTATION:
		if (res.comment->pres == nullptr)
			return std::nullopt;
		return eval(*res.comment->pres, ctx);
	default:
		return std::nullopt;
	}
}

/**
 * Returns SQLITE_ROW if @idx has a meta table, and SQLITE_DONE if not. This
 * avoids error logs on a fresh file.
 */
static int fts_has_meta(sqlite3 *idx)
{
	auto stm = gx_sql_prep(idx, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'");
	return stm != nullptr ? stm.step() : sqlite3_errcode(idx);
}

static bool fts_meta_get(sqlite3 *idx, const char *key, int64_t &v)
{
	auto stm = gx_sql_prep(idx, "SELECT value FROM meta WHERE key=?");
	if (stm == nullptr)
		return false;
	stm.bind_text(1, key);
	if (stm.step() != SQLITE_ROW)
		return false;
	v = stm.col_int64(0);
	return true;
}

static bool fts_meta_get(sqlite3 *idx, const char *key, std::string &v)
{
	auto stm = gx_sql_prep(idx, "SELECT value FROM meta WHERE key=?");
	if (stm == nullptr)
		return false;
	stm.bind_text(1, key);
	if (stm.step() != SQLITE_ROW)
		return false;
	v = stm.col_text(0);
	return true;
}

static bool fts_meta_set(sqlite3 *idx, const char *key, int64_t v)
{
	auto stm = gx_sql_prep(idx, "REPLACE INTO meta (key, value) VALUES (?, ?)");
	if (stm == nullptr)
		return false;
	stm.bind_text(1, key);
	stm.bind_int64(2, v);
	return stm.step() == SQLITE_DONE;
}

static bool fts_meta_set(sqlite3 *idx, const char *key, const std::string &v)
{
	auto stm = gx_sql_prep(idx, "REPLACE INTO meta (key, value) VALUES (?, ?)");
	if (stm == nullptr)
		return false;
	stm.bind_text(1, key);
	stm.bind_text(2, v);
	return stm.step() == SQLITE_DONE;
}

/**
 * Obtain the store GUID (PR_STORE_RECORD_KEY) and most recent CN.
 */
static bool fts_store_guid(const db_conn &db, std::string &guid,
    uint64_t &last_cn)
{
	auto stm = db.prep("SELECT config_value FROM configurations WHERE config_id=?");
	if (stm == nullptr)
		return false;
	stm.bind_int64(1, CONFIG_ID_MAILBOX_GUID);
	if (stm.step() != SQLITE_ROW)
		return false;
	guid = stm.col_text(0);
	stm.reset();
	stm.bind_int64(1, CONFIG_ID_LAST_CHANGE_NUMBER);
	if (stm.step() != SQLITE_ROW)
		return false;
	last_cn = stm.col_uint64(0);
	return true;
}

/*
 * Whether a restriction on @tag can be evaluated without opening the texts
 * and the recipients of a message
 */
static bool fts_plain_prop(proptag_t tag)
{
	switch (PROP_ID(tag)) {
	case PROP_ID(PR_BODY):
	case PROP_ID(PR_HTML):
	case PROP_ID(PR_RTF_COMPRESSED):
	case PROP_ID(PR_TRANSPORT_MESSAGE_HEADERS):
	case PROP_ID(PR_DISPLAY_TO):
	case PROP_ID(PR_DISPLAY_CC):
	case PROP_ID(PR_DISPLAY_BCC):
	case PROP_ID(PR_SEARCH_ALL_INDEXED_PROPS):
		return false;
	default:
		return true;
	}
}

static bool fts_plain_props(const SRestriction &res)
{
	switch (res.rt) {
	case RES_AND:
	case RES_OR:
		for (const auto &sub : *res.andor)
			if (!fts_plain_props(sub))
				return false;
		return true;
	case RES_NOT:
		return fts_plain_props(res.xnot->res);
	case RES_CONTENT:
		return fts_plain_prop(res.cont->proptag);
	case RES_PROPERTY:
		return fts_plain_prop(res.prop->proptag);
	case RES_BITMASK:
	case RES_EXIST:
		return true;
	default:
		return false;
	}
}

/**
 * Whether a table of the (non-search) folder @fid_val should ask the index
 * about @res.
 *
 * A query reads the lists of up to 24 trigrams, which cover the entire store.
 * With common ones (e.g. "com" of a Message-ID) that can take seconds in a
 * large store with a cold cache, and every needle needs other pages.
 * Comparing plain properties of the few messages in a small folder is cheaper.
 */
bool fts_worthwhile(const db_conn &db, uint64_t fid_val, const SRestriction &res)
{
	static constexpr unsigned int small_folder = 500;
	if (!fts_plain_props(res))
		return true;
	auto stm = db.prep("SELECT COUNT(*) FROM (SELECT 1 FROM messages "
	           "WHERE parent_fid=? LIMIT ?)");
	if (stm == nullptr)
		return true;
	stm.bind_int64(1, fid_val);
	stm.bind_int64(2, small_folder + 1);
	return stm.step() != SQLITE_ROW || stm.col_uint64(0) > small_folder;
}

/**
 * Look up the messages that can match @res.
 *
 * Returns the candidates, or nullopt if the index cannot narrow @res down.
 * Messages that the index does not cover yet are among the candidates.
 * Associated messages are not indexed and never among them.
 *
 * A content table load calls this under the base lock, which it took before
 * its read transaction. Every change of a message is committed under that
 * lock, so the index is never ahead of what the caller reads. The search
 * folder population holds neither. Its candidates are those of the moment
 * of the index query, as if it had scanned the folders then.
 * proc_dynamic_event applies the changes after that moment.
 */
std::optional<fts_candidates> fts_narrow(const db_conn &db, const char *dir,
    cpid_t cpid, const SRestriction *res) try
{
	if (!g_fts_running || res == nullptr || dir == nullptr)
		return std::nullopt;
	if (cu_has_inner_count(*res))
		return std::nullopt;
	/* Outlook wraps its searches in a RES_COUNT. */
	while (res->rt == RES_COUNT)
		res = &res->count->sub_res;
	if (!fts_narrowable(*res, cpid, ctx_type::message))
		return std::nullopt;
	auto path = fts_path(dir);
	sqlite_ptr idx;
	auto ret = sqlite3_open_v2(path.c_str(), &unique_tie(idx),
	           SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, nullptr);
	if (ret != SQLITE_OK)
		/* There is no index yet. */
		return std::nullopt;

	sqlite3_busy_timeout(idx.get(), 2000);
	auto t_start = tp_now();
	int64_t schema = 0, watermark = 0, contentless = 0, fold = 0;
	std::string guid, have_guid;
	uint64_t last_cn = 0, cn_before = 0;
	/*
	 * cgkreset may set the change numbers back while this runs, and the
	 * watermark is of no use then. last_cn is compared at the end.
	 */
	if (!fts_store_guid(db, guid, cn_before))
		return std::nullopt;
	/*
	 * Matches, watermark and flags have to agree. Read them in one
	 * transaction.
	 */
	auto xact = gx_sql_begin(idx.get(), txn_mode::read);
	/* The writes of the indexer may never touch the damaged pages. */
	auto failed = [&](int err) {
		if (fts_damaged(err)) {
			xact = xtransaction();
			fts_invalidate(dir);
		}
		return std::nullopt;
	};
	if (!xact || fts_has_meta(idx.get()) != SQLITE_ROW ||
	    !fts_meta_get(idx.get(), "schema", schema) || schema != FTS_SCHEMA ||
	    !fts_meta_get(idx.get(), "fold", fold) ||
	    fold != utf8_fold_version() ||
	    !fts_meta_get(idx.get(), "contentless", contentless) ||
	    (contentless && !g_fts_contentless) ||
	    !fts_meta_get(idx.get(), "guid", have_guid) ||
	    !fts_meta_get(idx.get(), "watermark", watermark) ||
	    !fts_store_guid(db, guid, last_cn) || have_guid != guid)
		return failed(sqlite3_errcode(idx.get()));
	if (static_cast<uint64_t>(watermark) > last_cn)
		/* The index is of a later state of the store than @db shows. */
		return std::nullopt;

	fts_query_ctx qc;
	qc.idx  = idx.get();
	qc.cpid = cpid;
	auto set = qc.eval(*res, ctx_type::message);
	if (!set.has_value())
		return failed(qc.err);

	fts_candidates cand;
	cand.mids = std::move(*set);
	size_t n_hits = cand.mids.size();
	/* Messages that the index does not cover in full */
	auto stm = gx_sql_prep(idx.get(), "SELECT mid FROM docs WHERE flags!=0");
	if (stm == nullptr)
		return failed(sqlite3_errcode(idx.get()));
	while ((ret = stm.step()) == SQLITE_ROW)
		cand.mids.insert(stm.col_uint64(0));
	if (ret != SQLITE_DONE)
		return failed(ret);
	stm.finalize();

	/*
	 * Messages that are not indexed yet or have changed since. Change
	 * numbers need not be of one range, so one above the watermark may
	 * well be indexed.
	 */
	auto known = gx_sql_prep(idx.get(), "SELECT 1 FROM docs WHERE mid=? AND cn=?");
	if (known == nullptr)
		return failed(sqlite3_errcode(idx.get()));
	stm = db.prep("SELECT message_id, change_number FROM messages "
	      "WHERE change_number>? AND is_associated=0");
	if (stm == nullptr)
		return std::nullopt;
	stm.bind_int64(1, watermark);
	size_t n_delta = 0;
	while ((ret = stm.step()) == SQLITE_ROW) {
		auto mid = stm.col_uint64(0);
		known.reset();
		known.bind_int64(1, mid);
		known.bind_int64(2, stm.col_uint64(1));
		auto kret = known.step();
		if (kret == SQLITE_ROW)
			continue;
		if (kret != SQLITE_DONE)
			return failed(kret);
		cand.mids.insert(mid);
		++n_delta;
	}
	known.finalize();
	if (ret != SQLITE_DONE)
		return std::nullopt;
	if (!fts_store_guid(db, guid, last_cn) || last_cn < cn_before)
		return std::nullopt;
	auto t_diff = std::chrono::duration<double>(tp_now() - t_start).count();
	mlog(LV_DEBUG, "fts: %s: %zu hits, %zu unindexed, %zu candidates in %.3fs",
	     dir, n_hits, n_delta, cand.mids.size(), t_diff);
	return cand;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return std::nullopt;
}

/**
 * Call @f with the column and the UTF-8 text of every indexed value of
 * message @mid (GCV form). The walk ends when @f returns false.
 *
 * Returns false if the message could not be read.
 */
template<typename F>
static bool fts_collect(const db_conn &db, uint64_t mid, F &&f)
{
	void *pv = nullptr;
	auto emit = [&](fts_col col, proptag_t tag, const void *v) {
		if (v == nullptr)
			return true;
		if (PROP_TYPE(tag) == PT_MV_UNICODE) {
			for (auto s : *static_cast<const STRING_ARRAY *>(v))
				if (s != nullptr && !f(col, s))
					return false;
			return true;
		}
		return f(col, static_cast<const char *>(v));
	};
	for (const auto &e : fts_msg_props) {
		if (!cu_get_property(MAPI_MESSAGE, mid, CP_UTF8, db, e.tag, &pv))
			return false;
		if (!emit(e.col, e.tag, pv))
			return true;
	}

	/* Named string properties */
	auto stm = db.prep("SELECT proptag FROM message_properties "
	           "WHERE message_id=? AND proptag>=2147483648");
	if (stm == nullptr)
		return false;
	stm.bind_int64(1, mid);
	std::vector<proptag_t> named;
	int ret;
	while ((ret = stm.step()) == SQLITE_ROW) {
		proptag_t tag = stm.col_uint64(0);
		auto t = PROP_TYPE(tag);
		if (t == PT_UNICODE || t == PT_STRING8)
			named.push_back(CHANGE_PROP_TYPE(tag, PT_UNICODE));
		else if (t == PT_MV_UNICODE || t == PT_MV_STRING8)
			named.push_back(CHANGE_PROP_TYPE(tag, PT_MV_UNICODE));
	}
	if (ret != SQLITE_DONE)
		return false;
	stm.finalize();
	std::sort(named.begin(), named.end());
	named.erase(std::unique(named.begin(), named.end()), named.end());
	for (auto tag : named) {
		if (!cu_get_property(MAPI_MESSAGE, mid, CP_UTF8, db, tag, &pv))
			return false;
		if (!emit(C_OTHER, tag, pv))
			return true;
	}

	/* Recipients and attachment names */
	for (auto [sql, type, col] : {
	     std::tuple{"SELECT recipient_id FROM recipients WHERE message_id=?", MAPI_MAILUSER, C_RCPT},
	     std::tuple{"SELECT attachment_id FROM attachments WHERE message_id=?", MAPI_ATTACH, C_ATTACH}}) {
		stm = db.prep(sql);
		if (stm == nullptr)
			return false;
		stm.bind_int64(1, mid);
		std::vector<uint64_t> ids;
		while ((ret = stm.step()) == SQLITE_ROW)
			ids.push_back(stm.col_uint64(0));
		if (ret != SQLITE_DONE)
			return false;
		stm.finalize();
		for (auto id : ids) {
			if (col == C_RCPT) {
				for (auto tag : fts_rcpt_props) {
					if (!cu_get_property(type, id, CP_UTF8, db, tag, &pv))
						return false;
					if (!emit(col, tag, pv))
						return true;
				}
			} else {
				for (auto tag : fts_attach_props) {
					if (!cu_get_property(type, id, CP_UTF8, db, tag, &pv))
						return false;
					if (!emit(col, tag, pv))
						return true;
				}
			}
		}
	}
	return true;
}

/**
 * Evaluate a content restriction on PR_SEARCH_ALL_INDEXED_PROPS, that is,
 * on every indexed value of message @mid.
 */
bool fts_eval_all_indexed(const db_conn &db, uint64_t mid,
    const SContentRestriction &rc)
{
	auto loose = rc;
	/* Every value is one string, whatever type the tag of @rc has. */
	loose.proptag = PR_SEARCH_ALL_INDEXED_PROPS;
	/* A content index ignores diacritics, and so does this. */
	loose.fuzzy_level |= FL_IGNORENONSPACE;
	bool found = false;
	fts_collect(db, mid, [&](fts_col col, const char *s) {
		if (col == C_CLASS)
			return true;
		found = loose.eval(s);
		return !found;
	});
	return found;
}

/**
 * Empty the index file. The file is in use by other connections and is
 * therefore not removed. They find no meta table until fts_create has run.
 */
static bool fts_reset(sqlite3 *idx)
{
	sqlite3_db_config(idx, SQLITE_DBCONFIG_RESET_DATABASE, 1, nullptr);
	auto ret = gx_sql_exec(idx, "VACUUM");
	sqlite3_db_config(idx, SQLITE_DBCONFIG_RESET_DATABASE, 0, nullptr);
	return ret == SQLITE_OK;
}

static bool fts_create(sqlite3 *idx, const std::string &guid)
{
	bool contentless = g_fts_contentless;
	auto schema = std::string(
		"CREATE TABLE meta (key TEXT PRIMARY KEY, value);"
		"CREATE TABLE docs (mid INTEGER PRIMARY KEY, cn INTEGER NOT NULL, flags INTEGER NOT NULL DEFAULT 0);"
		"CREATE INDEX docs_flags ON docs(flags) WHERE flags!=0;"
		"CREATE VIRTUAL TABLE text USING fts5("
		" subject, body, sender, recipients, attachments, other, class,"
		" tokenize='trigram', detail='column'") +
		(contentless ? ", content='', contentless_delete=1);" : ");");
	auto xact = gx_sql_begin(idx, txn_mode::write);
	if (!xact || gx_sql_exec(idx, schema.c_str()) != SQLITE_OK ||
	    !fts_meta_set(idx, "schema", FTS_SCHEMA) ||
	    !fts_meta_set(idx, "contentless", contentless) ||
	    !fts_meta_set(idx, "fold", utf8_fold_version()) ||
	    !fts_meta_set(idx, "guid", guid) ||
	    !fts_meta_set(idx, "watermark", 0) ||
	    !fts_meta_set(idx, "ready", 0))
		return false;
	return xact.commit() == SQLITE_OK;
}

/* Remove the index of a store. No thread of this process may use it. */
static void fts_unlink(const char *dir)
{
	auto path = fts_path(dir);
	if (unlink(path.c_str()) != 0 && errno != ENOENT)
		mlog(LV_ERR, "fts: unlink %s: %s", path.c_str(), strerror(errno));
	unlink((path + "-wal").c_str());
	unlink((path + "-shm").c_str());
}

/**
 * Open the index for writing. Make it anew if it is missing or unusable.
 * @guid: Store GUID (PR_STORE_RECORD_KEY) from exchange.sqlite3
 */
static sqlite_ptr fts_open_rw(const char *dir, const std::string &guid)
{
	auto path = fts_path(dir);
	sqlite_ptr idx;
	auto ret = sqlite3_open_v2(path.c_str(), &unique_tie(idx),
	           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
	           SQLITE_OPEN_NOMUTEX, nullptr);
	if (ret != SQLITE_OK) {
		mlog(LV_ERR, "fts: cannot open %s: %s", path.c_str(),
			sqlite3_errstr(ret));
		return nullptr;
	}
	sqlite3_busy_timeout(idx.get(), 10000);

	int64_t schema = 0, contentless = 0, fold = 0, any = 0;
	std::string have_guid;
	ret = fts_has_meta(idx.get());
	bool fit = ret == SQLITE_ROW &&
	     fts_meta_get(idx.get(), "schema", schema) && schema == FTS_SCHEMA &&
	     fts_meta_get(idx.get(), "guid", have_guid) && have_guid == guid &&
	     fts_meta_get(idx.get(), "fold", fold) &&
	     fold == utf8_fold_version() &&
	     fts_meta_get(idx.get(), "contentless", contentless) &&
	     (!contentless || g_fts_contentless) &&
	     fts_meta_get(idx.get(), "watermark", any) &&
	     fts_meta_get(idx.get(), "ready", any);
	if (ret == SQLITE_ROW && !fit) {
		/* The last statement tells an error from a wrong value. */
		ret = sqlite3_errcode(idx.get());
		if (ret == SQLITE_OK) {
			mlog(LV_NOTICE, "fts: %s: index was made for another schema, "
			     "store or fold version, rebuilding", dir);
			ret = SQLITE_DONE;
		}
	}
	if (fts_damaged(ret)) {
		mlog(LV_ERR, "fts: %s: index is damaged, rebuilding", dir);
		ret = SQLITE_DONE;
	}
	if (!fit && ret != SQLITE_DONE) {
		/* An error such as SQLITE_BUSY says nothing about the index. */
		mlog(LV_ERR, "fts: %s: cannot read index: %s", dir,
			sqlite3_errstr(ret));
		return nullptr;
	}
	if (!fit && !fts_reset(idx.get()))
		return nullptr;

	if (gx_sql_exec(idx.get(), "PRAGMA journal_mode=WAL") != SQLITE_OK ||
	    gx_sql_exec(idx.get(), "PRAGMA synchronous=NORMAL") != SQLITE_OK)
		/* keep going with existing mode */;
	if (!fit && !fts_create(idx.get(), guid)) {
		mlog(LV_ERR, "fts: %s: cannot create index", dir);
		return nullptr;
	}
	return idx;
}

/* Returns the largest size up to @max that splits no UTF-8 sequence of @s. */
static size_t fts_cut(std::string_view s, size_t max)
{
	if (max >= s.size())
		return s.size();
	while (max > 0 && (static_cast<uint8_t>(s[max]) & 0xC0) == 0x80)
		--max;
	return max;
}

/**
 * Returns whether an indexed property of message @mid is a string in a code
 * page. The matcher converts such a value by the code page of the client,
 * and the index holds it unconverted. Some code pages read even ASCII bytes
 * as other characters.
 */
static bool fts_has_cp_text(const db_conn &db, uint64_t mid)
{
	static const std::string query = [] {
		std::string m, r, a;
		for (const auto &e : fts_msg_props)
			m += std::to_string(PROP_ID(e.tag)) + ",";
		for (auto tag : fts_rcpt_props)
			r += std::to_string(PROP_ID(tag)) + ",";
		for (auto tag : fts_attach_props)
			a += std::to_string(PROP_ID(tag)) + ",";
		/*
		 * The low 12 bits are the same for PT_STRING8 and
		 * PT_MV_STRING8. No property has the ID 0.
		 */
		return "SELECT 1 FROM message_properties "
		       "WHERE message_id=?1 AND proptag&4095=30 AND "
		       "(proptag>=2147483648 OR proptag>>16 IN (" + m + "0)) "
		       "UNION ALL SELECT 1 FROM recipients AS r "
		       "JOIN recipients_properties AS p ON p.recipient_id=r.recipient_id "
		       "WHERE r.message_id=?1 AND p.proptag&4095=30 AND "
		       "p.proptag>>16 IN (" + r + "0) "
		       "UNION ALL SELECT 1 FROM attachments AS a "
		       "JOIN attachment_properties AS p ON p.attachment_id=a.attachment_id "
		       "WHERE a.message_id=?1 AND p.proptag&4095=30 AND "
		       "p.proptag>>16 IN (" + a + "0)";
	}();
	auto stm = db.prep(query.c_str());
	if (stm == nullptr)
		return true;
	stm.bind_int64(1, mid);
	return stm.step() != SQLITE_DONE;
}

/* Read the indexable text of one message from the store */
static void fts_gather(const db_conn &db, fts_doc &doc)
{
	size_t max_text = g_fts_max_text;
	g_fts_read_failed = false;
	auto ok = fts_collect(db, doc.mid, [&](fts_col c, const char *raw) {
		auto &dst = doc.col[c];
		std::string_view text = raw;
		/* The tokenizer reads ill-formed bytes its own way. */
		if (!utf8_valid(raw))
			doc.flags |= DOC_PARTIAL;
		if (text.size() > max_text) {
			/* What is beyond the limit need not be folded. */
			text = text.substr(0, fts_cut(text, max_text));
			doc.flags |= DOC_PARTIAL;
		}
		auto folded = utf8_fold(text, FTS_FOLD);
		/* One byte is for the separator. */
		size_t room = max_text > dst.size() + 1 ?
		              max_text - dst.size() - 1 : 0;
		auto len = fts_cut(folded, room);
		if (len < folded.size())
			doc.flags |= DOC_PARTIAL;
		if (len == 0)
			return true;
		if (!dst.empty())
			dst += '\n';
		dst.append(folded, 0, len);
		return true;
	});
	/* An unreadable body comes as a placeholder or not at all. */
	if (!ok || g_fts_read_failed)
		doc.flags |= DOC_FAILED;
	else if (fts_has_cp_text(db, doc.mid))
		doc.flags |= DOC_PARTIAL;
}

/* Whether the run has to end */
static bool fts_over(const fts_job &j)
{
	return g_fts_stop || *j.cancel || tp_now() >= j.t_end;
}

/**
 * Note the result code of the index statement that failed most recently.
 * Statements that are finalized after the failed statement overwrite the code
 * of the connection.
 */
static bool fts_fail(fts_job &j)
{
	if (j.err == SQLITE_OK)
		j.err = sqlite3_errcode(j.idx);
	return false;
}

/**
 * Read the text for @docs. The batch ends early when it holds
 * FTS_BATCH_BYTES of text or when the run has to end.
 *
 * Returns false if @docs was cut short.
 */
static bool fts_gather_batch(const fts_job &j, std::vector<fts_doc> &docs)
{
	size_t bytes = 0;
	for (size_t i = 0; i < docs.size(); ++i) {
		fts_gather(*j.db, docs[i]);
		/*
		 * The values live in the memory of the env. Release it after
		 * every message.
		 */
		exmdb_server::free_env();
		exmdb_server::build_env(j.env_flags, j.dir);
		for (const auto &c : docs[i].col)
			bytes += c.size();
		if (i + 1 < docs.size() &&
		    (bytes >= FTS_BATCH_BYTES || fts_over(j))) {
			docs.resize(i + 1);
			return false;
		}
	}
	return true;
}

/**
 * Write one batch to the index.
 * @docs:      documents to store
 * @gone:      documents to remove
 * @keep:      flags that an existing document keeps. A document that has
 *             one of them is not removed.
 * @watermark: new watermark, or 0 to leave it as it is
 */
static bool fts_write(fts_job &j, const std::vector<fts_doc> &docs,
    const std::vector<uint64_t> &gone, unsigned int keep, uint64_t watermark)
{
	if (g_fts_stop || *j.cancel)
		/* A write would delay the stop. A later run reads the batch. */
		return false;
	auto xact = gx_sql_begin(j.idx, txn_mode::write);
	if (!xact)
		return fts_fail(j);
	auto del = gx_sql_prep(j.idx, "DELETE FROM text WHERE rowid=?");
	auto ins = gx_sql_prep(j.idx, "INSERT INTO text (rowid, subject, body, "
	           "sender, recipients, attachments, other, class) "
	           "VALUES (?,?,?,?,?,?,?,?)");
	auto doc = gx_sql_prep(j.idx, "INSERT INTO docs (mid, cn, flags) VALUES (?,?,?) "
	           "ON CONFLICT(mid) DO UPDATE SET cn=excluded.cn, "
	           "flags=excluded.flags|(docs.flags&?)");
	auto ddoc = gx_sql_prep(j.idx, "DELETE FROM docs WHERE mid=? AND flags&?=0");
	if (del == nullptr || ins == nullptr || doc == nullptr || ddoc == nullptr)
		return fts_fail(j);

	for (const auto &d : docs) {
		del.reset();
		del.bind_int64(1, d.mid);
		if (del.step() != SQLITE_DONE)
			return fts_fail(j);
		ins.reset();
		ins.bind_int64(1, d.mid);
		for (unsigned int c = 0; c < C_MAX; ++c)
			ins.bind_text(c + 2, d.col[c]);
		if (ins.step() != SQLITE_DONE)
			return fts_fail(j);
		doc.reset();
		doc.bind_int64(1, d.mid);
		doc.bind_int64(2, d.cn);
		doc.bind_int64(3, d.flags);
		doc.bind_int64(4, keep);
		if (doc.step() != SQLITE_DONE)
			return fts_fail(j);
	}
	for (auto mid : gone) {
		ddoc.reset();
		ddoc.bind_int64(1, mid);
		ddoc.bind_int64(2, keep);
		if (ddoc.step() != SQLITE_DONE)
			return fts_fail(j);
		if (sqlite3_changes(j.idx) == 0)
			/* A mark was set on it meanwhile. */
			continue;
		del.reset();
		del.bind_int64(1, mid);
		if (del.step() != SQLITE_DONE)
			return fts_fail(j);
	}
	if (watermark != 0 && !fts_meta_set(j.idx, "watermark", watermark))
		return fts_fail(j);
	if (xact.commit() != SQLITE_OK)
		return fts_fail(j);
	j.n_done += docs.size();
	return true;
}

/**
 * Wait for the write transactions on the store to end. Every writer calls
 * fts_mark inside its transaction, so the changes of all earlier marks are
 * committed or rolled back afterwards.
 */
static bool fts_barrier(const db_conn &db)
{
	auto xact = gx_sql_begin(db.psqlite, txn_mode::write);
	return xact && xact.commit() == SQLITE_OK;
}

/* Index the messages above @watermark. Returns false on error. */
static bool fts_index_new(fts_job &j, uint64_t &watermark)
{
	unsigned int batch = std::max(1U, g_fts_batch.load());
	while (watermark < j.last_cn && !fts_over(j)) {
		std::vector<fts_doc> docs;
		uint64_t batch_max = watermark;
		{
			auto xact = gx_sql_begin(j.db->psqlite, txn_mode::read);
			if (!xact)
				return false;
			/*
			 * A message above last_cn stays above the watermark
			 * for a later run.
			 */
			auto stm = j.db->prep("SELECT message_id, change_number, parent_fid "
			           "FROM messages WHERE change_number>? AND "
			           "change_number<=? AND is_associated=0 "
			           "ORDER BY change_number LIMIT ?");
			if (stm == nullptr)
				return false;
			stm.bind_int64(1, watermark);
			stm.bind_int64(2, j.last_cn);
			stm.bind_int64(3, batch);
			int ret;
			while ((ret = stm.step()) == SQLITE_ROW) {
				batch_max = stm.col_uint64(1);
				/*
				 * Embedded messages have no parent_fid and
				 * are not searched.
				 */
				if (sqlite3_column_type(stm, 2) == SQLITE_NULL)
					continue;
				auto &d = docs.emplace_back();
				d.mid = stm.col_uint64(0);
				d.cn  = batch_max;
			}
			if (ret != SQLITE_DONE)
				return false;
			stm.finalize();
			if (!fts_gather_batch(j, docs))
				batch_max = docs.back().cn;
		}
		if (batch_max == watermark)
			/* No message is above the watermark. */
			batch_max = j.last_cn;
		/* A stored watermark that is too low merely costs a query. */
		if ((!docs.empty() || watermark == 0) &&
		    !fts_write(j, docs, {}, DOC_DIRTY | DOC_READING, batch_max))
			return false;
		watermark = batch_max;
	}
	j.more = watermark < j.last_cn;
	return true;
}

/* Read the documents with DOC_DIRTY again. Returns false on error. */
static bool fts_index_dirty(fts_job &j)
{
	unsigned int batch = std::max(1U, g_fts_batch.load());
	while (!fts_over(j)) {
		std::vector<uint64_t> mids;
		/* This uses the partial index docs_flags. */
		auto stm = gx_sql_prep(j.idx, "SELECT mid FROM docs "
		           "WHERE flags!=0 AND flags&? LIMIT ?");
		if (stm == nullptr)
			return fts_fail(j);
		stm.bind_int64(1, DOC_DIRTY | DOC_READING);
		stm.bind_int64(2, batch);
		int ret;
		while ((ret = stm.step()) == SQLITE_ROW)
			mids.push_back(stm.col_uint64(0));
		if (ret != SQLITE_DONE)
			return fts_fail(j);
		stm.finalize();
		if (mids.empty())
			return true;
		/*
		 * Replace the mark by DOC_READING before reading. A change
		 * that races sets the mark again. DOC_READING keeps the
		 * document a candidate until the new text is stored, even
		 * if this run fails.
		 */
		{
			auto xact = gx_sql_begin(j.idx, txn_mode::write);
			if (!xact)
				return fts_fail(j);
			auto upd = gx_sql_prep(j.idx, "UPDATE docs SET "
			           "flags=(flags&~?)|? WHERE mid=?");
			if (upd == nullptr)
				return fts_fail(j);
			for (auto mid : mids) {
				upd.reset();
				upd.bind_int64(1, DOC_DIRTY);
				upd.bind_int64(2, DOC_READING);
				upd.bind_int64(3, mid);
				if (upd.step() != SQLITE_DONE)
					return fts_fail(j);
			}
			upd.finalize();
			if (xact.commit() != SQLITE_OK)
				return fts_fail(j);
		}
		/* The writers that set these marks may not have committed. */
		if (!fts_barrier(*j.db))
			return false;
		std::vector<fts_doc> docs;
		std::vector<uint64_t> gone;
		{
			auto xact = gx_sql_begin(j.db->psqlite, txn_mode::read);
			auto msg = j.db->prep("SELECT change_number, parent_fid, "
			           "is_associated FROM messages WHERE message_id=?");
			if (!xact || msg == nullptr)
				return false;
			for (auto mid : mids) {
				msg.reset();
				msg.bind_int64(1, mid);
				ret = msg.step();
				if (ret != SQLITE_ROW && ret != SQLITE_DONE)
					return false;
				if (ret == SQLITE_DONE ||
				    sqlite3_column_type(msg, 1) == SQLITE_NULL ||
				    msg.col_int64(2) != 0) {
					gone.push_back(mid);
					continue;
				}
				auto &d = docs.emplace_back();
				d.mid = mid;
				d.cn  = msg.col_uint64(0);
			}
			msg.finalize();
			/* What is cut off keeps DOC_READING for later. */
			fts_gather_batch(j, docs);
		}
		if (!fts_write(j, docs, gone, DOC_DIRTY, 0))
			return false;
	}
	j.more = true;
	return true;
}

/**
 * Compare the documents with the messages of the store. Remove those of
 * deleted messages, and index the messages that have none.
 *
 * Returns false on error.
 */
static bool fts_index_sweep(fts_job &j)
{
	/*
	 * The counts differ when a message was deleted, and when a message
	 * has no document. If there is one of each, the counts are equal
	 * and the sums over the low halves of the IDs differ.
	 */
	auto stm = gx_sql_prep(j.idx, "SELECT COUNT(*), "
	           "SUM(mid&4294967295) FROM docs");
	if (stm == nullptr || stm.step() != SQLITE_ROW)
		return fts_fail(j);
	auto n_docs = stm.col_int64(0), sum_docs = stm.col_int64(1);
	stm = j.db->prep("SELECT COUNT(*), SUM(message_id&4294967295) "
	      "FROM messages WHERE parent_fid IS NOT NULL AND is_associated=0");
	if (stm == nullptr || stm.step() != SQLITE_ROW)
		return false;
	auto n_msgs = stm.col_int64(0), sum_msgs = stm.col_int64(1);
	stm.finalize();
	if (n_docs == n_msgs && sum_docs == sum_msgs)
		return true;

	std::vector<fts_doc> docs;
	std::vector<uint64_t> gone;
	{
		auto xact = gx_sql_begin(j.db->psqlite, txn_mode::read);
		if (!xact)
			return false;
		std::unordered_map<uint64_t, uint64_t> live;
		stm = j.db->prep("SELECT message_id, change_number "
		      "FROM messages WHERE parent_fid IS NOT NULL AND is_associated=0");
		if (stm == nullptr)
			return false;
		int ret;
		while ((ret = stm.step()) == SQLITE_ROW)
			live.emplace(stm.col_uint64(0), stm.col_uint64(1));
		if (ret != SQLITE_DONE)
			return false;

		stm = gx_sql_prep(j.idx, "SELECT mid FROM docs");
		if (stm == nullptr)
			return fts_fail(j);
		while ((ret = stm.step()) == SQLITE_ROW) {
			auto mid = stm.col_uint64(0);
			if (live.erase(mid) == 0)
				gone.push_back(mid);
		}
		if (ret != SQLITE_DONE)
			return fts_fail(j);
		stm.finalize();

		/* What is left in @live has no document. */
		for (const auto &[mid, cn] : live) {
			if (docs.size() >= std::max(1U, g_fts_batch.load())) {
				j.more = true;
				break;
			}
			auto &d = docs.emplace_back();
			d.mid = mid;
			d.cn  = cn;
		}
		if (!fts_gather_batch(j, docs))
			j.more = true;
	}
	if (!fts_write(j, docs, {}, DOC_DIRTY | DOC_READING, 0))
		return false;
	/*
	 * A document with a mark may belong to a message that is not
	 * committed yet. It is left to fts_index_dirty. The index is locked
	 * for one part of @gone at a time.
	 */
	size_t lim = std::max(1U, g_fts_batch.load()), n_gone = 0;
	/*
	 * FTS5 tokenizes the stored text again to delete a document from an
	 * index with content. A part therefore holds FTS_BATCH_BYTES of text
	 * at most. The length is NULL in a contentless index.
	 */
	stm = gx_sql_prep(j.idx, "SELECT length(subject)+length(body)+"
	      "length(sender)+length(recipients)+length(attachments)+"
	      "length(other)+length(class) FROM text WHERE rowid=?");
	if (stm == nullptr)
		return fts_fail(j);
	while (n_gone < gone.size()) {
		if (n_gone > 0 && fts_over(j)) {
			/* The next run finds the rest again. */
			j.more = true;
			break;
		}
		std::vector<uint64_t> part;
		for (size_t size = 0; n_gone < gone.size() &&
		     part.size() < lim && size < FTS_BATCH_BYTES; ++n_gone) {
			part.push_back(gone[n_gone]);
			stm.reset();
			stm.bind_int64(1, gone[n_gone]);
			auto ret = stm.step();
			if (ret == SQLITE_ROW)
				size += stm.col_int64(0);
			else if (ret != SQLITE_DONE)
				return fts_fail(j);
		}
		stm.reset();
		if (!fts_write(j, {}, part, DOC_DIRTY | DOC_READING, 0))
			return false;
	}
	if (n_gone > 0)
		mlog(LV_DEBUG, "fts: %s: dropped %zu deleted messages", j.dir, n_gone);
	return true;
}

/**
 * Bring the index of one store up to date, for five seconds at most.
 * @cancel:   set by another thread when the run has to end
 * @known_wm: change number at which the index was last found complete, or 0
 * @retry:    read the documents with DOC_FAILED again
 *
 * Returns true if work is left and the store has to be queued again.
 */
static bool fts_catchup(const std::string &dir, bool is_private,
    const gromox::atomic_bool &cancel, uint64_t &known_wm, bool &retry)
{
	unsigned int env_flags = is_private ? EM_PRIVATE : 0;
	exmdb_server::build_env(env_flags, dir.c_str());
	auto cl_env = HX::make_scope_exit(exmdb_server::free_env);
	auto pdb = db_engine_get_db(dir.c_str());
	if (!pdb)
		return false;
	std::string guid;
	uint64_t last_cn = 0;
	if (!fts_store_guid(*pdb, guid, last_cn))
		return false;
	if (known_wm != 0 && known_wm == last_cn &&
	    access(fts_path(dir.c_str()).c_str(), F_OK) == 0)
		/* Nothing changed */
		return false;
	known_wm = 0;
	auto idx = fts_open_rw(dir.c_str(), guid);
	if (idx == nullptr)
		return false;
	int64_t watermark = 0, ready = 0;
	if (!fts_meta_get(idx.get(), "watermark", watermark) ||
	    !fts_meta_get(idx.get(), "ready", ready))
		return false;
	if (static_cast<uint64_t>(watermark) > last_cn) {
		/* The store was restored or reset. */
		mlog(LV_NOTICE, "fts: %s: change numbers went backwards, rebuilding", dir.c_str());
		return fts_reset(idx.get());
	}
	/*
	 * A writer may have called fts_mark when there was no index, or the
	 * index from before a reset. Its transaction has to end before the
	 * store is read for a new index. A cgkreset changes last_cn.
	 */
	if (watermark == 0 && (!fts_barrier(*pdb) ||
	    !fts_store_guid(*pdb, guid, last_cn)))
		return false;

	fts_job j;
	j.dir       = dir.c_str();
	j.env_flags = env_flags;
	j.db        = &*pdb;
	j.idx       = idx.get();
	j.cancel    = &cancel;
	j.last_cn   = last_cn;
	j.t_end     = tp_now() + std::chrono::seconds(5);
	auto wm = static_cast<uint64_t>(watermark);
	bool ok = true;
	if (retry) {
		/* The cause of a read error may be gone after a restart. */
		auto stm = gx_sql_prep(j.idx, "UPDATE docs SET flags=flags|? "
		           "WHERE flags!=0 AND flags&?");
		if (stm != nullptr) {
			stm.bind_int64(1, DOC_DIRTY);
			stm.bind_int64(2, DOC_FAILED);
		}
		ok = (stm != nullptr && stm.step() == SQLITE_DONE) || fts_fail(j);
		retry = !ok;
	}
	ok = ok && fts_index_new(j, wm);
	if (ok && !j.more)
		ok = fts_index_dirty(j);
	if (ok && !j.more)
		ok = fts_index_sweep(j);
	if (ok && !j.more && !ready) {
		ok = fts_meta_set(j.idx, "ready", 1) || fts_fail(j);
		if (ok)
			mlog(LV_INFO, "fts: %s: initial index complete", dir.c_str());
	}
	if (j.n_done > 0)
		mlog(LV_DEBUG, "fts: %s: indexed %zu messages (watermark %llu/%llu)",
		     dir.c_str(), j.n_done, LLU{wm}, LLU{last_cn});
	if (fts_damaged(j.err)) {
		mlog(LV_ERR, "fts: %s: index is damaged, rebuilding", dir.c_str());
		return fts_reset(j.idx);
	}
	if (ok && !j.more)
		known_wm = last_cn;
	return ok && j.more;
}

static void *fts_worker(void *)
{
	g_fts_in_worker = true;
	/* Moving a queue element between lists allocates nothing. */
	std::list<std::string> cur;
	std::unique_lock lk(g_fts_lock);
	while (!g_fts_stop) {
		auto now = tp_now();
		auto pick = g_fts_queue.end();
		auto next_due = time_point::max();
		for (auto it = g_fts_queue.begin(); it != g_fts_queue.end(); ++it) {
			auto &e = g_fts_stores[*it];
			if (e.running)
				continue;
			if (e.due <= now) {
				pick = it;
				break;
			}
			next_due = std::min(next_due, e.due);
		}
		if (pick == g_fts_queue.end()) {
			if (next_due == time_point::max())
				g_fts_cv.wait(lk);
			else
				g_fts_cv.wait_until(lk, next_due);
			continue;
		}
		cur.splice(cur.begin(), g_fts_queue, pick);

		auto &ent = g_fts_stores[cur.front()];
		ent.queued = false;
		ent.running = true;
		ent.cancel = false;
		bool priv = ent.is_private, retry = ent.retry;
		/* A mark is a change that the watermark does not show. */
		uint64_t known_wm = ent.changed ? 0 : ent.watermark;
		ent.changed = false;
		lk.unlock();
		bool more = false;
		try {
			more = fts_catchup(cur.front(), priv, ent.cancel, known_wm, retry);
		} catch (const std::bad_alloc &) {
			mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
		}
		lk.lock();
		ent.running = false;
		ent.watermark = known_wm;
		ent.retry = retry;
		ent.last_run = tp_now();

		/* A cancelled run is not taken up again at once. */
		bool again = more && !ent.cancel;
		if (!ent.queued && again) {
			ent.queued = true;
			g_fts_queue.splice(g_fts_queue.end(), cur);
		}
		cur.clear();
		if (!ent.queued)
			continue;

		/* The other queued stores have their turn first. */
		ent.due = ent.last_run;
		if (!again)
			ent.due += std::chrono::seconds(g_fts_interval_s.load());

		/* A worker that skipped the running store may be asleep. */
		g_fts_cv.notify_one();
	}
	return nullptr;
}

/**
 * Queue a store for the indexer.
 * @now: do not wait for exmdb_fts_interval to pass
 *
 * Every request that opens a store calls this.
 */
void fts_touch(const char *dir, bool now) try
{
	if (!g_fts_running || g_fts_in_worker || dir == nullptr || *dir == '\0')
		return;
	bool is_private = exmdb_server::is_private();
	std::lock_guard lk(g_fts_lock);
	auto &e = g_fts_stores[dir];
	e.is_private = is_private;
	auto due = tp_now();
	if (!now)
		due = std::max(due, e.last_run +
		      std::chrono::seconds(g_fts_interval_s.load()));
	if (e.queued && e.due <= due)
		return;
	if (!e.queued)
		g_fts_queue.emplace_back(dir);
	e.queued = true;
	e.due = due;
	g_fts_cv.notify_one();
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
}

/**
 * End the run of the indexer on a store and take the store off the queue.
 * This is for a caller that wants the store closed.
 */
void fts_cancel(const char *dir) try
{
	std::lock_guard lk(g_fts_lock);
	auto it = g_fts_stores.find(dir);
	if (it == g_fts_stores.end())
		return;
	it->second.cancel = true;
	if (!it->second.queued)
		return;
	it->second.queued = false;
	std::erase(g_fts_queue, it->first);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
}

/**
 * Busy handler of fts_mark. The indexer gives up the write lock only for a
 * moment between two batches, and a waiter that sleeps long misses it.
 */
static int fts_mark_wait(void *deadline, int)
{
	if (tp_now() >= *static_cast<const time_point *>(deadline))
		return 0;
	usleep(1000);
	return 1;
}

/**
 * Note in the index of @dir a change that the indexer does not see by the
 * change numbers.
 * @mid: the message that changed
 * @all: the whole index is void and @mid is not used
 *
 * Returns false if the index could not be written.
 */
static bool fts_mark(const char *dir, uint64_t mid, bool all) try
{
	if (g_fts_off) {
		/*
		 * The index would be stale when exmdb_fts_index is turned
		 * on again.
		 */
		fts_unlink(dir);
		return true;
	}
	auto path = fts_path(dir);
	/*
	 * Without an index there is nothing to invalidate. The file's
	 * presence is tested first, because the indexer may create it at any moment.
	 */
	if (access(path.c_str(), F_OK) != 0 && errno == ENOENT)
		return true;
	time_point deadline = tp_now() + std::chrono::nanoseconds(g_sqlite_busy_timeout_ns);
	sqlite_ptr idx;
	auto ret = sqlite3_open_v2(path.c_str(), &unique_tie(idx),
	           SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, nullptr);
	if (ret == SQLITE_OK) {
		sqlite3_busy_handler(idx.get(), fts_mark_wait, &deadline);
		/* Leave the checkpoint to the indexer. */
		sqlite3_db_config(idx.get(), SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
			1, nullptr);
		/* The mark has to be on disk before the store commits. */
		ret = gx_sql_exec(idx.get(), "PRAGMA synchronous=FULL");
		if (ret == SQLITE_OK)
			ret = fts_has_meta(idx.get());
		if (ret == SQLITE_DONE)
			return true;
	}
	if (ret == SQLITE_ROW && !all) {
		/*
		 * A new row gets cn 0. This way the mark survives a first
		 * indexing that runs at the same time.
		 */
		auto stm = gx_sql_prep(idx.get(), "INSERT INTO docs (mid, cn, flags) "
		           "VALUES (?1, 0, ?2) ON CONFLICT(mid) DO UPDATE SET flags=flags|?2");
		if (stm != nullptr) {
			stm.bind_int64(1, mid);
			stm.bind_int64(2, DOC_DIRTY);
		}
		ret = stm != nullptr ? stm.step() : sqlite3_errcode(idx.get());
	}
	/*
	 * SQLITE_ERROR means that another thread emptied the index after
	 * fts_has_meta. The indexer makes an emptied index anew.
	 */
	bool ok = ret == SQLITE_DONE;
	if (!ok && (ret == SQLITE_ROW || ret == SQLITE_ERROR || fts_damaged(ret))) {
		ok = fts_reset(idx.get());
		if (!ok)
			ret = sqlite3_errcode(idx.get());
	}
	idx.reset();
	if (!ok)
		mlog(LV_ERR, "fts: %s: cannot note the change of message %llu: %s",
			dir, LLU{mid}, sqlite3_errstr(ret));
	{
		std::lock_guard lk(g_fts_lock);
		auto it = g_fts_stores.find(dir);
		if (it != g_fts_stores.end())
			it->second.changed = true;
	}
	fts_touch(dir, !ok);
	return ok;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return false;
}

/**
 * Mark a message for reindexing. This is for a change of its text without a
 * new change number, and for a change number that was allocated earlier.
 *
 * The caller is inside its write transaction on the store and has not
 * changed the message yet, or it has and will not commit before this
 * returns. It must not commit if the result is false.
 */
bool fts_mark_dirty(const db_conn &db, const char *dir, uint64_t mid)
{
	return cu_msg_is_fai(db, mid) || fts_mark(dir, mid, false);
}

/**
 * Declare the index of a store void, for a change of all change numbers.
 * The same rules apply as they do for `fts_mark_dirty`.
 */
bool fts_invalidate(const char *dir)
{
	return fts_mark(dir, 0, true);
}

/* A content file could not be read. This is for fts_gather. */
void fts_read_failed()
{
	g_fts_read_failed = true;
}

/* Whether a change of property @tag changes the indexed text of a message */
bool fts_affects_text(proptag_t tag)
{
	switch (PROP_TYPE(tag)) {
	case PT_UNICODE:
	case PT_STRING8:
	case PT_MV_UNICODE:
	case PT_MV_STRING8:
		return true;
	}
	/* PR_BODY may be made from these. */
	return tag == PR_HTML || tag == PR_RTF_COMPRESSED;
}

/* Whether the index is in use in this process */
bool fts_enabled()
{
	return g_fts_running;
}

void fts_reload(const config_file &cfg)
{
	g_fts_enabled = parse_bool(cfg.get_value("exmdb_fts_index"));
	g_fts_batch = cfg.get_ll("exmdb_fts_batch");
	g_fts_max_text = cfg.get_ll("exmdb_fts_max_text");
	g_fts_interval_s = cfg.get_ll("exmdb_fts_interval");
	g_fts_threads_num = cfg.get_ll("exmdb_fts_threads");
}

/**
 * Check what the SQLite library supports, and set g_fts_contentless.
 *
 * Returns false if the trigram tokenizer is missing.
 */
static bool fts_probe()
{
	sqlite3 *mem = nullptr;
	bool have_trigram = sqlite3_open(":memory:", &mem) == SQLITE_OK &&
	     sqlite3_exec(mem, "CREATE VIRTUAL TABLE t USING fts5(a, "
	                  "tokenize='trigram', detail='column')",
	                  nullptr, nullptr, nullptr) == SQLITE_OK;
	g_fts_contentless = have_trigram &&
	     sqlite3_exec(mem, "CREATE VIRTUAL TABLE u USING fts5(a, tokenize='trigram', "
	                  "content='', contentless_delete=1, detail='column')",
	                  nullptr, nullptr, nullptr) == SQLITE_OK;
	sqlite3_close(mem);
	return have_trigram;
}

int fts_run() try
{
	g_fts_stop = false;
	if (!g_fts_enabled) {
		mlog(LV_INFO, "fts: full-text index disabled");
		g_fts_off = true;
		return 0;
	}
	if (!fts_probe()) {
		mlog(LV_WARN, "fts: SQLite %s has no FTS5 trigram tokenizer, "
		     "full-text index disabled", sqlite3_libversion());
		g_fts_off = true;
		return 0;
	}
	/* Without the data of ICU, utf8_fold leaves diacritics in place. */
	if (utf8_fold("\xC3\x89", FTS_FOLD) != "e") {
		mlog(LV_ERR, "fts: Unicode folding does not work, "
		     "full-text index disabled");
		g_fts_off = true;
		return 0;
	}
	auto n = std::max(1U, g_fts_threads_num.load());
	g_fts_threads.reserve(n);
	for (unsigned int i = 0; i < n; ++i) {
		pthread_t tid;
		auto ret = pthread_create4(&tid, nullptr, fts_worker);
		if (ret != 0) {
			mlog(LV_ERR, "fts: cannot start indexer thread: %s", strerror(ret));
			fts_stop();
			return -1;
		}
		char name[16];
		snprintf(name, sizeof(name), "fts/%u", i);
		pthread_setname_np(tid, name);
		g_fts_threads.push_back(tid);
	}
	g_fts_off = false;
	g_fts_running = true;
	mlog(LV_INFO, "fts: full-text index enabled, %u thread(s)%s", n,
	     g_fts_contentless ? "" : ", storing text (SQLite < 3.43)");
	return 0;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return -1;
}

void fts_stop()
{
	g_fts_running = false;
	{
		std::lock_guard lk(g_fts_lock);
		g_fts_stop = true;
	}
	g_fts_cv.notify_all();
	for (auto tid : g_fts_threads)
		pthread_join(tid, nullptr);
	g_fts_threads.clear();
	std::lock_guard lk(g_fts_lock);
	g_fts_queue.clear();
	g_fts_stores.clear();
}
