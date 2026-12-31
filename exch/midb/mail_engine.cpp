// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#ifdef HAVE_CONFIG_H
#	include "config.h"
#endif
#include <algorithm>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <climits>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <optional>
#include <pthread.h>
#include <set>
#include <span>
#include <sqlite3.h>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>
#include <fmt/format.h>
#include <libHX/ctype_helper.h>
#include <libHX/io.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <vmime/addressList.hpp>
#include <vmime/header.hpp>
#include <vmime/mailboxGroup.hpp>
#include <vmime/text.hpp>
#include <gromox/algorithm.hpp>
#include <gromox/atomic.hpp>
#include <gromox/database.h>
#include <gromox/dbop.h>
#include <gromox/defs.h>
#include <gromox/exmdb_client.hpp>
#include <gromox/fileio.h>
#include <gromox/json.hpp>
#include <gromox/mail.hpp>
#include <gromox/mail_func.hpp>
#include <gromox/midb.hpp>
#include <gromox/mjson.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/notify_types.hpp>
#include <gromox/oxcmail.hpp>
#include <gromox/process.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/safeint.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>
#include "cmd_parser.hpp"
#include "common_util.hpp"
#include "mail_engine.hpp"
#include "system_services.hpp"
#define MAX_DIGLEN						256*1024
#define RELOAD_INTERVAL					3600
#define MAX_DB_WAITING_THREADS			5

using LLU = unsigned long long;
using namespace std::string_literals;
using namespace gromox;

enum {
	CONFIG_ID_USERNAME = 1, /* obsolete */
};

enum class midb_cond {
	x_none,	all, answered, deleted, draft, flagged,
	is_new, old, recent, seen,
	unanswered, undeleted, undraft, unflagged, unseen,

	/* ct_headers */
	header,

	/* ct_keyword */
	bcc, body, cc, from, keyword, subject, text, to, unkeyword,

	/* ct_time */
	before, on, sent_before, sent_on, sent_since, since,

	/* ct_size */
	larger, smaller,

	/* ct_seq */
	id, uid,
};

enum class midb_conj {
	c_and, c_or, c_not,
};

namespace {

struct syncfolder_entry {
	uint64_t parent_fid = 0, commit_max = 0;;
	std::string display_name;
};

struct syncmessage_entry {
	uint64_t mod_time = 0, recv_time = 0;
	uint32_t msg_flags = 0;
	std::string midstr;
	bool answered = false, forwarded = false, flagged = false;
	bool delmarked = false;
	std::string keywords;
};

using syncfolder_list = std::unordered_map<uint64_t /* folder_id */, syncfolder_entry>;
using syncmessage_list = std::unordered_map<uint64_t /* message_id */, syncmessage_entry>;

struct ct_node;
using CONDITION_TREE = std::vector<ct_node>;
struct ct_node {
	std::optional<CONDITION_TREE> pbranch;
	enum midb_conj conjunction = midb_conj::c_and;
	enum midb_cond condition = midb_cond::x_none;

	union {
		time_t ct_time;
		size_t ct_size;
	};
	std::string ct_headers[2], ct_keyword;
	imap_seq_list ct_seq;
};
using CONDITION_TREE_NODE = ct_node;

struct KEYWORD_ENUM {
	MJSON *pjson = nullptr;
	BOOL b_result = false;
	bool b_body_only = false;
	const char *charset = nullptr;
	const char *keyword = nullptr;
};

/* What midb_notif_handler needs of a DB_NOTIFY */
struct deferred_notif {
	uint32_t sub_id = 0;
	db_notify_type type{};
	uint64_t parent_id = 0, folder_id = 0, message_id = 0;
	uint64_t old_folder_id = 0, old_message_id = 0;
};

struct IDB_ITEM {
	IDB_ITEM() = default;
	~IDB_ITEM();
	NOMOVE(IDB_ITEM);

	sqlite3 *psqlite = nullptr;
	std::string username;
	time_t last_time = 0, load_time = 0;
	uint32_t sub_id = 0;
	propid_t kw_propid = 0;
	/* client reference count, item can be flushed into file system only count is 0 */
	std::atomic<int> reference{0};
	std::timed_mutex giant_lock;
	/*
	 * Notifications that arrive while me_sync_mailbox runs are kept here
	 * and applied at its end; the thread that delivers them serves all
	 * stores and must not wait for giant_lock that long.
	 */
	std::mutex defer_lock;
	std::vector<deferred_notif> deferred;
	bool syncing = false, defer_overflow = false;
};

struct idb_item_del {
	STATIC_IN_CXX23 void operator()(IDB_ITEM *) CONST_BEFORE_CXX23;
};

}

using IDB_REF = std::unique_ptr<IDB_ITEM, idb_item_del>;

enum {
	FIELD_NONE = 0,
	FIELD_UID,
};

unsigned int g_midb_schema_upgrades;
unsigned int g_midb_cache_interval, g_midb_reload_interval;
unsigned long long g_midb_busy_timeout_ns;

static constexpr time_duration DB_LOCK_TIMEOUT = std::chrono::seconds(60);
static constexpr size_t SYNC_COMMIT_CHUNK = 4096; /* multiple sqlite transactions for big operations */
static size_t g_table_size;
static gromox::atomic_bool g_midb_stop; /* stop signal for scanning thread */
static pthread_t g_scan_tid;
static char g_org_name[256];
static std::mutex g_hash_lock;
static std::unordered_map<std::string, IDB_ITEM> g_hash_table;
static std::mutex g_resync_lock; /* guards g_resync_list only */
/* Stores to re-subscribe after a notify channel reconnect */
static std::set<std::string> g_resync_list;

static bool ct_hint_seq(const imap_seq_list &plist, unsigned int num, unsigned int max_uid);

template<typename T> static inline bool
array_find_str(const T &kwlist, const char *s)
{
	for (const auto kw : kwlist)
		if (strcasecmp(s, kw) == 0)
			return true;
	return false;
}

template<typename T> static inline bool
array_find_istr(const T &kwlist, const char *s)
{
	for (const auto kw : kwlist)
		if (strcasecmp(s, kw) == 0)
			return true;
	return false;
}

static std::string make_midb_path(const char *d)
{
	return d + "/exmdb/midb.sqlite3"s;
}

static std::string me_ct_to_utf8(const char *charset, std::string_view sv)
{
	if (strcasecmp(charset, "UTF-8") == 0||
	    strcasecmp(charset, "US-ASCII") == 0)
		return std::string(sv);
	auto out = iconvtext(sv, charset, "UTF-8");
	if (out.empty() && errno == EINVAL)
		/*
		 * Unresolvable charset: a plainly unknown name, or spam debris
		 * like an HTML meta fragment in charset=. Match the raw bytes
		 * rather than nothing.
		 */
		return std::string(sv);
	return out;
}

static uint64_t me_get_digest(sqlite3 *psqlite, const char *mid_string,
    Json::Value &digest) try
{
	auto dir = cu_get_maildir();
	std::string slurp_data;
	bool have_ext = false;

	/* ext files may be absent (only midb generates them) */
	if (exmdb_client->imapfile_read(dir, "ext", mid_string, &slurp_data))
		if (str_to_json(slurp_data.c_str(), digest) &&
		    digest.isMember("structure") && digest.isMember("mimes"))
			have_ext = true;
	if (!have_ext) {
		/*
		 * eml files are generally present, either because http wrote
		 * it, or midb's me_insert_message wrote it.
		 */
		if (!exmdb_client->imapfile_read(dir, "eml", mid_string, &slurp_data))
			return 0;
		vmime::message vmsg;
		auto vpctx = vmail_default_parsectx();
		vmsg.parse(vpctx, slurp_data);
		if (vmail_to_digest(slurp_data, vmsg, digest) <= 0)
			return 0;
		digest["file"] = "";
		auto djson = json_to_str(digest);
		if (!exmdb_client->imapfile_write(dir, "ext", mid_string, djson)) {
			mlog(LV_ERR, "E-1754: imapfile_write %s/ext/%s did not complete",
				dir, mid_string);
			return 0;
		}
	}
	auto pstmt = gx_sql_prep(psqlite, "SELECT uid, recent, read,"
	             " unsent, flagged, replied, forwarded, deleted,"
	             " folder_id, keywords, received FROM messages"
	             " WHERE mid_string=?");
	if (pstmt == nullptr)
		return 0;
	sqlite3_bind_text(pstmt, 1, mid_string, -1, SQLITE_STATIC);
	if (pstmt.step() != SQLITE_ROW)
		return 0;
	auto folder_id = pstmt.col_uint64(8);
	digest["file"]      = mid_string;
	digest["uid"]       = Json::Value::UInt64(pstmt.col_int64(0));
	digest["recent"]    = Json::Value::UInt64(pstmt.col_int64(1));
	digest["read"]      = Json::Value::UInt64(pstmt.col_int64(2));
	digest["unsent"]    = Json::Value::UInt64(pstmt.col_int64(3));
	digest["flag"]      = Json::Value::UInt64(pstmt.col_int64(4));
	digest["replied"]   = Json::Value::UInt64(pstmt.col_int64(5));
	digest["forwarded"] = Json::Value::UInt64(pstmt.col_int64(6));
	digest["deleted"]   = Json::Value::UInt64(pstmt.col_int64(7));
	digest["keywords"]  = pstmt.col_text(9);
	/*
	 * The digest has the date of the first Received header, or Date.
	 * Prefer the delivery time, which SEARCH already uses.
	 */
	auto rcvd = pstmt.col_uint64(10);
	if (rcvd != 0) {
		char buf[64];
		make_rfc_date(buf, std::size(buf), rop_util_nttime_to_unix(rcvd));
		digest["received"] = base64_encode(buf);
	}
	return folder_id;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1139: ENOMEM");
	return 0;
}

/**
 * Decode RFC 2047 encoded-words to UTF-8 for IMAP SEARCH matching, using
 * vmime. Legacy mails may carry raw 8-bit text (in the message's charset)
 * around the encoded-words; convert everything to UTF-8 first (encoded-words
 * are pure ASCII and unaffected), then have vmime decode them.
 */
static std::string me_ct_decode_mime(const char *charset,
    std::string_view sv_in) try
{
	auto vpctx = vmail_default_parsectx();
	vmime::text vtext;
	vtext.parse(vpctx, me_ct_to_utf8(charset, sv_in));
	return vtext.getConvertedText(vmime::charsets::UTF_8);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1968: ENOMEM");
	return {};
} catch (const vmime::exception &) {
	return {};
}

static void me_ct_enum_mime(MJSON_MIME *pmime, void *param) try
{
	auto penum = static_cast<KEYWORD_ENUM *>(param);
	if (penum->b_result)
		return;
	if (pmime->get_mtype() != mime_type::single &&
	    pmime->get_mtype() != mime_type::single_obj)
		return;

	if (strncmp(pmime->ctype.c_str(), "text/", 5) != 0) {
		const auto &filename = pmime->filename;
		if (filename.size() > 0) {
			auto rs = me_ct_decode_mime(penum->charset, filename);
			if (strcasestr(rs.c_str(), penum->keyword) != nullptr)
				penum->b_result = TRUE;
		}
	}
	std::string content;
	if (!exmdb_client->imapfile_read(cu_get_maildir(), "eml",
	    penum->pjson->filename, &content))
		return;
	std::string_view ctview(content.data() + pmime->begin,
	                 std::min(content.size(), pmime->get_content_length()));
	if (strcasecmp(pmime->encoding.c_str(), "base64") == 0) {
		content = base64_decode(ctview);
	} else if (strcasecmp(pmime->encoding.c_str(), "quoted-printable") == 0) {
		auto xl = qpnl_decode_sized(ctview, &content[0], content.size());
		if (xl < 0)
			return;
		content.resize(xl);
	} else if (penum->b_body_only) {
		content = std::string(ctview);
	}

	const auto &charset = pmime->charset;
	auto rs = me_ct_to_utf8(charset.size() > 0 ? charset.c_str() : penum->charset, content);
	if (strcasestr(rs.c_str(), penum->keyword) != nullptr)
		penum->b_result = TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2338: ENOMEM");
}

static bool match_addr_vmime(const vmime::mailbox &m, const char *keyword)
{
	EMAIL_ADDR ea(m);
	if (*ea.display_name != '\0' &&
	    strcasestr(ea.display_name, keyword) != nullptr)
		return true;
	if (*ea.addr != '\0' && strcasestr(ea.addr, keyword) != nullptr)
		return true;
	/*
	 * Dovecot would always match a `SEARCH FROM <`. That suggests it
	 * performs some kind of normalization with the header. Something
	 * similar in vmime would go like this:
	 *
	 * auto rg = m.generate();
	 * return rg.size() > 0 && strcasestr(rg.c_str(), keyword) != nullptr;
	 *
	 * except that vmime's normalization will, for a mailbox without a
	 * displayname, not add <> around the address when there is no need to.
	 */
	return false;
}

/**
 * From/To/Cc/Bcc keywords should match against the envelope address structure,
 * not the raw header octets (RFC 3501 §6.4.4). Try the existing raw RFC
 * 2047-decoded substring match first (keeps display-name / comment-as-name /
 * substring hits), then a vmime-parsed form so that commented/folded addresses
 * like "<u (c)@ (c) d.org>" still match the contiguous "u@d.org".
 */
static bool me_ct_match_addr(const char *charset, const char *raw,
    const char *keyword) try
{
	auto rs = me_ct_decode_mime(charset, raw);
	if (strcasestr(rs.c_str(), keyword) != nullptr)
		return true;
	vmime::addressList al;
	try {
		al.parse(raw);
	} catch (const vmime::exception &) {
		return false;
	}
	for (const auto &a : al.getAddressList()) {
		auto grp = vmime::dynamicCast<vmime::mailboxGroup>(a);
		if (grp != nullptr) {
			for (const auto &m : grp->getMailboxList())
				if (match_addr_vmime(*m, keyword))
					return true;
			continue;
		}
		auto mb = vmime::dynamicCast<vmime::mailbox>(a);
		if (mb != nullptr && match_addr_vmime(*mb, keyword))
			return true;
	}
	return false;
} catch (const std::bad_alloc &) {
	return false;
}

/**
 * Converts a date string to unixtime, truncating/ignoring time and zone and
 * normalizing to midnight UTC. This is for facilitating
 * SENTBEFORE/SENTON/SENTSINCE comparisons (RFC 3501 §6.4.4) that ignore those
 * parts of the date. (This lines up with the code in `me_ct_build_internal`,
 * which also turns dates into a TZ-less midnight via timegm).
 */
static bool me_ct_sent_date(const char *date_str, time_t *out)
{
	struct tm tmp_tm{};
	auto p = strptime(date_str, "%a, %d %b %Y", &tmp_tm);
	if (p == nullptr)
		p = strptime(date_str, "%d %b %Y", &tmp_tm);
	if (p == nullptr)
		return false;
	tmp_tm.tm_hour = tmp_tm.tm_min = tmp_tm.tm_sec = 0;
	*out = timegm(&tmp_tm);
	return *out != static_cast<time_t>(-1);
}

static bool me_ct_search_head(const char *charset, const char *mid_string,
    const std::string &tag, const std::string &value)
{
	std::string content;
	if (!exmdb_client->imapfile_read(cu_get_maildir(), "eml",
	    mid_string, &content))
		return false;
	auto vpctx = vmail_default_parsectx();
	vmime::header hdr;
	hdr.parse(vpctx, content);

	for (const auto &hf : hdr.getFieldList()) {
		auto hk = hf->getName();
		if (strcasecmp(hk.c_str(), tag.c_str()) != 0)
			continue;
		vmime::text txt;
		txt.parse(hf->getValue()->generate());
		auto tdec = txt.getConvertedText(vmime::charsets::UTF_8);
		if (strcasestr(tdec.c_str(), value.c_str()) != nullptr)
			return true;
	}
	return false;
}

enum ctm_field {
	CTM_MSGID, CTM_MODTIME, CTM_UID, CTM_RECENT, CTM_READ, CTM_UNSENT,
	CTM_FLAGGED, CTM_REPLIED, CTM_FWD, CTM_DELETED, CTM_RCVDTIME,
	CTM_FOLDERID, CTM_SIZE, CTM_KEYWORDS,
};

static bool kw_test(const char *kw, const std::string &ct_keyword)
{
	if (kw == nullptr)
		return false;
	std::string_view sv = kw;
	const std::string_view want = ct_keyword;
	for (size_t pos = 0; pos < sv.size(); ) {
		auto sp = sv.find(' ', pos);
		if (sp == sv.npos)
			sp = sv.size();
		auto tok = sv.substr(pos, sp - pos);
		if (tok.size() == want.size() &&
		    strncasecmp(tok.data(), want.data(), tok.size()) == 0)
			return true;
		pos = sp + 1;
	}
	return false;
}

static bool me_ct_match_mail(sqlite3 *psqlite, const char *charset,
    xstmt &stm, const char *mid_string, int id, int total_mail,
    uint32_t uidnext, const CONDITION_TREE *ptree) try
{
	size_t sp = 0;
	bool b_loaded, b_result, b_result1;
	midb_conj conjunction;
	KEYWORD_ENUM keyword_enum;
	std::vector<const CONDITION_TREE *> trees;
	std::vector<CONDITION_TREE::const_iterator> nodes;
	std::vector<midb_conj> conjunctions;
	std::vector<bool> results;
	CONDITION_TREE::const_iterator pnode;
	Json::Value digest;
	
#define PUSH_MATCH(TREE, NODE, CONJUNCTION, RESULT) do { \
	trees.emplace_back(TREE); \
	nodes.emplace_back(NODE); \
	conjunctions.emplace_back(CONJUNCTION); \
	results.emplace_back(RESULT); \
	++sp; \
} while (false);
	
#define POP_MATCH(TREE, NODE, CONJUNCTION, RESULT) do { \
	assert(trees.size() == sp); \
	assert(nodes.size() == sp); \
	assert(conjunctions.size() == sp); \
	assert(results.size() == sp); \
	TREE = trees.back(); trees.pop_back(); \
	NODE = nodes.back(); nodes.pop_back(); \
	CONJUNCTION = conjunctions.back(); conjunctions.pop_back(); \
	RESULT = results.back(); results.pop_back(); \
	--sp; \
} while (false);

/* begin of recursion procedure */
	while (true) {
 PROC_BEGIN:
	b_result = true;
	b_loaded = false;
	for (pnode = ptree->begin(); pnode != ptree->end(); ++pnode) {
		{
		auto ptree_node = &*pnode;
		conjunction = ptree_node->conjunction;
		if ((b_result && conjunction == midb_conj::c_or) ||
		    (!b_result && conjunction == midb_conj::c_and))
			continue;
		b_result1 = false;
		if (ptree_node->pbranch.has_value()) {
			PUSH_MATCH(ptree, pnode, conjunction, b_result)
			ptree = &*ptree_node->pbranch;
			goto PROC_BEGIN;
		}
		switch (ptree_node->condition) {
		case midb_cond::all:
			b_result1 = true;
			break;
		case midb_cond::keyword:
		case midb_cond::unkeyword: {
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			auto kw = stm.col_text(CTM_KEYWORDS);
			bool found = kw_test(kw, ptree_node->ct_keyword);
			b_result1 = ptree_node->condition == midb_cond::keyword ? found : !found;
			break;
		}
		case midb_cond::answered:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_REPLIED) != 0)
				b_result1 = true;
			break;
		case midb_cond::bcc: {
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			std::string val;
			if (!get_digest(digest, "bcc", val))
				break;
			if (me_ct_match_addr(charset, base64_decode(val).c_str(),
			    ptree_node->ct_keyword.c_str()))
				b_result1 = true;
			break;
		}
		case midb_cond::before: {
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			auto tmp_time = rop_util_nttime_to_unix(stm.col_int64(CTM_RCVDTIME));
			if (tmp_time < ptree_node->ct_time)
				b_result1 = true;
			break;
		}
		case midb_cond::body: {
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			MJSON temp_mjson;
			if (!temp_mjson.load_from_json(digest))
				break;
			temp_mjson.path = cu_get_maildir() + "/eml"s;
			keyword_enum.pjson = &temp_mjson;
			keyword_enum.b_result = FALSE;
			keyword_enum.charset = charset;
			keyword_enum.keyword = ptree_node->ct_keyword.c_str();
			keyword_enum.b_body_only = true;
			temp_mjson.enum_mime(me_ct_enum_mime, &keyword_enum);
			if (keyword_enum.b_result)
				b_result1 = true;
			break;
		}
		case midb_cond::cc: {
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			std::string val;
			if (!get_digest(digest, "cc", val))
				break;
			if (me_ct_match_addr(charset, base64_decode(val).c_str(),
			    ptree_node->ct_keyword.c_str()))
				b_result1 = true;
			break;
		}
		case midb_cond::deleted:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_DELETED) != 0)
				b_result1 = true;
			break;
		case midb_cond::draft:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_UNSENT) != 0)
				b_result1 = true;
			break;
		case midb_cond::flagged:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_FLAGGED) != 0)
				b_result1 = true;
			break;
		case midb_cond::from: {
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			std::string val;
			if (!get_digest(digest, "from", val))
				break;
			if (me_ct_match_addr(charset, base64_decode(val).c_str(),
			    ptree_node->ct_keyword.c_str()))
				b_result1 = true;
			break;
		}
		case midb_cond::header:
			b_result1 = me_ct_search_head(charset, mid_string,
				ptree_node->ct_headers[0],
				ptree_node->ct_headers[1]);
			break;
		case midb_cond::id:
			b_result1 = ct_hint_seq(ptree_node->ct_seq, id, total_mail);
			break;
		case midb_cond::larger:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_uint64(CTM_SIZE) > ptree_node->ct_size)
				b_result1 = true;
			break;
		case midb_cond::is_new:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_RECENT) != 0 &&
			    stm.col_int64(CTM_READ) == 0)
				b_result1 = true;
			break;
		case midb_cond::old:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_RECENT) == 0)
				b_result1 = true;
			break;
		case midb_cond::on: {
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			auto tmp_time = rop_util_nttime_to_unix(stm.col_int64(CTM_RCVDTIME));
			if (tmp_time >= ptree_node->ct_time &&
			    tmp_time < ptree_node->ct_time + 86400)
				b_result1 = true;
			break;
		}
		case midb_cond::recent:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_RECENT) != 0)
				b_result1 = true;
			break;
		case midb_cond::seen:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_READ) != 0)
				b_result1 = true;
			break;
		case midb_cond::sent_before: {
			/*
			 * Surely this could be optimized by adding
			 * dedicated recv_time/snd_time columns to
			 * midb.sqlite3(?) in addition to the existing
			 * mod_time.
			 */
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			std::string val;
			if (!get_digest(digest, "date", val))
				break;
			time_t tmp_time{};
			if (me_ct_sent_date(base64_decode(val).c_str(), &tmp_time) &&
			    tmp_time < ptree_node->ct_time)
				b_result1 = true;
			break;
		}
		case midb_cond::sent_on: {
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			std::string val;
			if (!get_digest(digest, "date", val))
				break;
			time_t tmp_time{};
			if (me_ct_sent_date(base64_decode(val).c_str(), &tmp_time) &&
			    tmp_time >= ptree_node->ct_time &&
			    tmp_time < ptree_node->ct_time + 86400)
				b_result1 = true;
			break;
		}
		case midb_cond::sent_since: {
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			std::string val;
			if (!get_digest(digest, "date", val))
				break;
			time_t tmp_time{};
			if (me_ct_sent_date(base64_decode(val).c_str(), &tmp_time) &&
			    tmp_time >= ptree_node->ct_time)
				b_result1 = true;
			break;
		}
		case midb_cond::since: {
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			auto tmp_time = rop_util_nttime_to_unix(stm.col_int64(CTM_RCVDTIME));
			if (tmp_time >= ptree_node->ct_time)
				b_result1 = true;
			break;
		}
		case midb_cond::smaller:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_uint64(CTM_SIZE) < ptree_node->ct_size)
				b_result1 = true;
			break;
		case midb_cond::subject: {
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			std::string val;
			if (!get_digest(digest, "subject", val))
				break;
			auto rs = me_ct_decode_mime(charset, base64_decode(val).c_str());
			if (strcasestr(rs.c_str(),
			    ptree_node->ct_keyword.c_str()) != nullptr)
				b_result1 = true;
			break;
		}
		case midb_cond::text: {
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			std::string val;
			if (get_digest(digest, "cc", val)) {
				auto rs = me_ct_decode_mime(charset, base64_decode(val).c_str());
				if (strcasestr(rs.c_str(),
				    ptree_node->ct_keyword.c_str()) != nullptr)
					b_result1 = true;
			}
			if (b_result1)
				break;
			if (get_digest(digest, "from", val)) {
				auto rs = me_ct_decode_mime(charset, base64_decode(val).c_str());
				if (strcasestr(rs.c_str(),
				    ptree_node->ct_keyword.c_str()) != nullptr)
					b_result1 = true;
			}
			if (b_result1)
				break;
			if (get_digest(digest, "subject", val)) {
				auto rs = me_ct_decode_mime(charset, base64_decode(val).c_str());
				if (strcasestr(rs.c_str(),
				    ptree_node->ct_keyword.c_str()) != nullptr)
					b_result1 = true;
			}
			if (b_result1)
				break;
			if (get_digest(digest, "to", val)) {
				auto rs = me_ct_decode_mime(charset, base64_decode(val).c_str());
				if (strcasestr(rs.c_str(),
				    ptree_node->ct_keyword.c_str()) != nullptr)
					b_result1 = true;
			}
			if (b_result1)
				break;
			MJSON temp_mjson;
			if (!temp_mjson.load_from_json(digest))
				break;
			temp_mjson.path = cu_get_maildir() + "/eml"s;
			keyword_enum.pjson = &temp_mjson;
			keyword_enum.b_result = FALSE;
			keyword_enum.charset = charset;
			keyword_enum.keyword = ptree_node->ct_keyword.c_str();
			keyword_enum.b_body_only = false;
			temp_mjson.enum_mime(me_ct_enum_mime, &keyword_enum);
			if (keyword_enum.b_result)
				b_result1 = true;
			break;
		}
		case midb_cond::to: {
			if (!b_loaded) {
				if (me_get_digest(psqlite, mid_string, digest) == 0)
					break;
				b_loaded = true;
			}
			std::string val;
			if (!get_digest(digest, "to", val))
				break;
			if (me_ct_match_addr(charset, base64_decode(val).c_str(),
			    ptree_node->ct_keyword.c_str()))
				b_result1 = true;
			break;
		}
		case midb_cond::unanswered:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_REPLIED) == 0)
				b_result1 = true;
			break;
		case midb_cond::uid:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			b_result1 = ct_hint_seq(ptree_node->ct_seq,
				    stm.col_int64(CTM_UID), uidnext);
			break;
		case midb_cond::undeleted:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_DELETED) == 0)
				b_result1 = true;
			break;
		case midb_cond::undraft:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_UNSENT) == 0)
				b_result1 = true;
			break;
		case midb_cond::unflagged:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_FLAGGED) == 0)
				b_result1 = true;
			break;
		case midb_cond::unseen:
			stm.reset();
			stm.bind_text(1, mid_string);
			if (stm.step() != SQLITE_ROW)
				break;
			if (stm.col_int64(CTM_READ) == 0)
				b_result1 = true;
			break;
		default:
			mlog(LV_DEBUG, "mail_engine: condition stat %u unknown!",
				static_cast<unsigned int>(ptree_node->condition));
			break;
		}
		}
		
 RECURSION_POINT:
		switch (conjunction) {
		case midb_conj::c_and:
			b_result &= b_result1;
			break;
		case midb_conj::c_or:
			b_result |= b_result1;
			break;
		case midb_conj::c_not:
			b_result &= !b_result1;
			break;
		}
	}
	if (sp > 0) {
		b_result1 = b_result;
		POP_MATCH(ptree, pnode, conjunction, b_result)
		goto RECURSION_POINT;
	}
	return b_result;
}
/* end of recursion procedure */

} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1133: ENOMEM");
	return false;
}

static int me_ct_compile_criteria(std::span<std::string> argv,
    size_t i, std::vector<std::string> &argv_out)
{
	static constexpr const char *kwlist1[] =
		{"ALL", "ANSWERED", "DELETED", "DRAFT", "FLAGGED", "NEW",
		"OLD", "RECENT", "SEEN", "UNANSWERED", "UNDELETED", "UNDRAFT",
		"UNFLAGGED", "UNSEEN"};
	static constexpr const char *kwlist2[] =
		{"BCC", "BEFORE", "BODY", "CC", "FROM", "KEYWORD", "LARGER",
		"ON", "SENTBEFORE", "SENTON", "SENTSINCE", "SINCE", "SMALLER",
		"SUBJECT", "TEXT", "TO", "UID", "UNKEYWORD"};
	
	if (argv.size() < i + 1)
		return -1;
	auto keyword = argv[i].c_str();
	argv_out.emplace_back(argv[i]);
	if (strcasecmp(keyword, "OR") == 0) {
		i ++;
		if (argv.size() < i + 1)
			return -1;
		auto tmp_argc = me_ct_compile_criteria(argv, i, argv_out);
		if (tmp_argc == -1)
			return -1;
		i += tmp_argc;
		if (argv.size() < i + 1)
			return -1;
		auto tmp_argc1 = me_ct_compile_criteria(argv, i, argv_out);
		if (tmp_argc1 == -1)
			return -1;
		return tmp_argc + tmp_argc1 + 1;
	} else if (array_find_istr(kwlist1, keyword)) {
		return 1;
	} else if (array_find_istr(kwlist2, keyword)) {
		i ++;
		if (argv.size() < i + 1)
			return -1;
		argv_out.emplace_back(argv[i]);
		return 2;
	} else if (strcasecmp(keyword, "HEADER") == 0) {
		i ++;
		if (argv.size() < i + 1)
			return -1;
		argv_out.emplace_back(argv[i]);
		i++;
		if (argv.size() < i + 1)
			return -1;
		argv_out.emplace_back(argv[i]);
		return 3;
	} else if (strcasecmp(keyword, "NOT") == 0) {
		i ++;
		if (argv.size() < i + 1)
			return -1;
		auto tmp_argc = me_ct_compile_criteria(argv, i, argv_out);
		if (-1 == tmp_argc)
			return -1;
		return tmp_argc + 1;
	} else {
		/* <sequence set> or () as default */
		return 1;
	}
}

static enum midb_cond cond_str_to_cond(const char *s)
{
#define E(kw) if (strcasecmp(s, #kw) == 0) return midb_cond::kw
#define E2(a, kw) if (strcasecmp(s, #a) == 0) return midb_cond::kw
	E(all);
	E(answered);
	E(bcc);
	E(before);
	E(body);
	E(cc);
	E(deleted);
	E(draft);
	E(flagged);
	E(from);
	E(header);
	E(id);
	E(keyword);
	E(larger);
	E2(new, is_new);
	E(old);
	E(on);
	E(recent);
	E(seen);
	E2(sentbefore, sent_before);
	E2(senton, sent_on);
	E2(sentsince, sent_since);
	E(since);
	E(smaller);
	E(subject);
	E(text);
	E(to);
	E(uid);
	E(unanswered);
	E(undeleted);
	E(undraft);
	E(unflagged);
	E(unkeyword);
	E(unseen);
#undef E2
#undef E
	return midb_cond::x_none;
}

static std::optional<CONDITION_TREE> me_ct_build_internal(const char *charset,
    std::span<std::string> argv) try
{
	static constexpr const char *kwlist1[] =
		{"BCC", "BODY", "CC", "FROM", "KEYWORD", "SUBJECT", "TEXT",
		"TO", "UNKEYWORD"};
	static constexpr const char *kwlist2[] =
		{"BEFORE", "ON", "SENTBEFORE", "SENTON", "SENTSINCE", "SINCE"};
	static constexpr const char *kwlist3[] =
		{"ALL", "ANSWERED", "DELETED", "DRAFT", "FLAGGED", "NEW",
		"OLD", "RECENT", "SEEN", "UNANSWERED", "UNDELETED", "UNDRAFT",
		"UNFLAGGED", "UNSEEN"};
	int len;
	struct tm tmp_tm;
	std::vector<std::string> tmp_argv;
	auto plist = std::make_optional<CONDITION_TREE>();

	for (size_t i = 0; i < argv.size(); ++i) {
		auto keyword = argv[i].data();
		ct_node ctn, *ptree_node = &ctn;
		if (strcasecmp(keyword, "NOT") == 0) {
			ptree_node->conjunction = midb_conj::c_not;
			i ++;
			if (i >= argv.size())
				return {};
			keyword = argv[i].data();
		} else {
			ptree_node->conjunction = midb_conj::c_and;
		}
		if (array_find_istr(kwlist1, keyword)) {
			ptree_node->condition = cond_str_to_cond(keyword);
			i ++;
			if (i + 1 > argv.size())
				return {};
			ptree_node->ct_keyword = me_ct_to_utf8(charset, argv[i].data());
		} else if (array_find_istr(kwlist2, keyword)) {
			if (i + 1 > argv.size())
				return {};
			ptree_node->condition = cond_str_to_cond(keyword);
			i ++;
			if (i + 1 > argv.size())
				return {};
			memset(&tmp_tm, 0, sizeof(tmp_tm));
			if (strptime(argv[i].data(), "%d-%b-%Y", &tmp_tm) == nullptr)
				return {};
			tmp_tm.tm_wday = -1;
			ptree_node->ct_time = timegm(&tmp_tm);
			if (ptree_node->ct_time == -1 && tmp_tm.tm_wday == -1)
				return {};
		} else if (keyword[0] == '(') {
			len = strlen(keyword);
			keyword[len-1] = '\0';
			auto tmp_argc = parse_imap_args(&keyword[1], len - 2, tmp_argv);
			if (tmp_argc == -1)
				return {};
			ptree_node->pbranch = me_ct_build_internal(charset, tmp_argv);
			if (!ptree_node->pbranch.has_value())
				return {};
		} else if (strcasecmp(keyword, "OR") == 0) {
			i ++;
			if (i + 1 > argv.size())
				return {};
			auto tmp_argc = me_ct_compile_criteria(argv, i, tmp_argv);
			if (tmp_argc == -1)
				return {};
			i += tmp_argc;
			if (i + 1 > argv.size())
				return {};
			auto tmp_argc1 = me_ct_compile_criteria(argv, i, tmp_argv);
			if (tmp_argc1 == -1)
				return {};
			auto plist1 = me_ct_build_internal(charset, tmp_argv);
			if (!plist1.has_value())
				return {};
			if (plist1->size() != 2)
				return {};
			plist1->back().conjunction = midb_conj::c_or;
			ptree_node->pbranch = std::move(plist1);
			i += tmp_argc1 - 1;
		} else if (array_find_istr(kwlist3, keyword)) {
			ptree_node->condition = cond_str_to_cond(keyword);
		} else if (strcasecmp(keyword, "HEADER") == 0) {
			ptree_node->condition = midb_cond::header;
			i ++;
			if (i + 1 > argv.size())
				return {};
			ptree_node->ct_headers[0] = argv[i];
			i ++;
			if (i + 1 > argv.size())
				return {};
			ptree_node->ct_headers[1] = argv[i];
		} else if (strcasecmp(keyword, "LARGER") == 0 ||
		    strcasecmp(keyword, "SMALLER") == 0) {
			ptree_node->condition = strcasecmp(keyword, "LARGER") == 0 ?
			                        midb_cond::larger : midb_cond::smaller;
			i ++;
			if (i + 1 > argv.size())
				return {};
			ptree_node->ct_size = strtol(argv[i].data(), nullptr, 0);
		} else if (strcasecmp(keyword, "UID") == 0) {
			ptree_node->condition = midb_cond::uid;
			i ++;
			if (i + 1 > argv.size())
				return {};
			imap_seq_list r;
			if (parse_imap_seq(r, argv[i].data()) != 0)
				return {};
			ptree_node->ct_seq = std::move(r);
		} else {
			imap_seq_list r;
			if (parse_imap_seq(r, keyword) != 0)
				return {};
			ptree_node->condition = midb_cond::id;
			ptree_node->ct_seq = std::move(r);
		}
		plist->emplace_back(std::move(ctn));
	}
	return plist;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1971: ENOMEM");
	return {};
}

static std::optional<CONDITION_TREE> me_ct_build(std::span<std::string> argv)
{
	if (strcasecmp(argv[0].c_str(), "CHARSET") != 0)
		return me_ct_build_internal("UTF-8", argv);
	if (argv.size() < 3)
		return {};
	return me_ct_build_internal(argv[1].c_str(), argv.subspan(2));
}

static bool ct_hint_seq(const imap_seq_list &list,
    unsigned int num, unsigned int max_uid)
{
	for (const auto &seq : list) {
		uint32_t lo = seq.lo == SEQ_STAR ? max_uid : seq.lo;
		uint32_t hi = seq.hi == SEQ_STAR ? max_uid : seq.hi;
		/*
		 * Resolution of STAR may reduce @hi to below @lo. Order is
		 * irrelevant (RFC 3501 §6.4.8/§9) and needs to be reversed for
		 * the sake of testing for lo<=n<=hi.
		 */
		if (lo > hi)
			std::swap(lo, hi);
		if (lo <= num && num <= hi)
			return true;
	}
	return false;
}

static std::optional<std::vector<int>> me_ct_match(const char *charset,
    sqlite3 *psqlite, uint64_t folder_id, const CONDITION_TREE *ptree,
    bool b_uid) try
{
	uint32_t uid;
	uint32_t uidnext;
	char sql_string[1024];

	snprintf(sql_string, std::size(sql_string), "SELECT count(message_id) "
	          "FROM messages WHERE folder_id=%llu", LLU{folder_id});
	auto pstmt = gx_sql_prep(psqlite, sql_string);
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return {};
	auto total_mail = pstmt.col_uint64(0);
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "SELECT uidnext FROM"
	          " folders WHERE folder_id=%llu", LLU{folder_id});
	pstmt = gx_sql_prep(psqlite, sql_string);
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return {};
	uidnext = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();
	/* Match this column list to ctm_field */
	auto pstmt_message = gx_sql_prep(psqlite, "SELECT message_id, mod_time, "
	                     "uid, recent, read, unsent, flagged, replied, forwarded,"
	                     "deleted, received, folder_id, size, keywords FROM messages "
	                     "WHERE mid_string=?");
	if (pstmt_message == nullptr)
		return {};
	snprintf(sql_string, std::size(sql_string), "SELECT mid_string, uid FROM "
	          "messages WHERE folder_id=%llu ORDER BY uid", LLU{folder_id});
	pstmt = gx_sql_prep(psqlite, sql_string);
	if (pstmt == nullptr)
		return {};
	std::optional<std::vector<int>> presult;
	presult.emplace();
	for (size_t i = 1; pstmt.step() == SQLITE_ROW; ++i) {
		auto mid_string = pstmt.col_text(0);
		uid = sqlite3_column_int64(pstmt, 1);
		if (me_ct_match_mail(psqlite, charset, pstmt_message,
		    mid_string, i, total_mail, uidnext, ptree))
			presult->emplace_back(b_uid ? uid : i);
	}
	return presult;
} catch (const std::bad_alloc &) {
	return {};
}

static uint64_t me_get_folder_id_raw(IDB_ITEM *pidb, std::string_view name)
{
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT "
	             "folder_id FROM folders WHERE name=? COLLATE NOCASE LIMIT 1");
	if (pstmt == nullptr)
		return 0;
	pstmt.bind_text(1, name);
	return pstmt.step() != SQLITE_ROW ? 0 :
	       sqlite3_column_int64(pstmt, 0);
}

static uint64_t me_get_folder_id(IDB_ITEM *pidb, std::string_view name)
{
	return me_get_folder_id_raw(pidb, base64_decode(name));
}

static void me_extract_digest_fields(const Json::Value &digest,
    std::string &subject, std::string &from, std::string &rcpt,
    size_t *psize)
{
	std::string val;
	
	subject.clear();
	if (get_digest(digest, "subject", val))
		subject = base64_decode(val);
	from.clear();
	if (get_digest(digest, "from", val)) {
		EMAIL_ADDR temp_address(base64_decode(val).c_str());
		from = temp_address.addr;
	}
	rcpt.clear();
	if (get_digest(digest, "to", val)) {
		val = base64_decode(val);
		for (size_t i = 0; i < val.size(); ++i) {
			if (val[i] == ',' || val[i] == ';') {
				val[i] = '\0';
				break;
			}
		}
		HX_strrtrim(val.data());
		EMAIL_ADDR temp_address(val.c_str());
		rcpt = temp_address.addr;
	}
	*psize = 0;
	if (digest.isObject() && digest["size"].isUInt64())
		*psize = digest["size"].asUInt64();
}

static inline bool atom_special(char c)
{
	/*
	 * For a slightly better user experience reading translated keyword
	 * names, ban brackets symmetrically.
	 */
	return c == '(' || c == ')' || c == '{' || c == '}' || c == ' ' ||
	       (c >= 0x00 && c <= 0x1F) || c == 0x7F || c == '%' || c == '*' ||
	       c == '"' || c == '\\' || c == '[' || c == ']';
}

/**
 * Turn message object categories into a single space-separated string of
 * IMAP atoms.
 */
static std::string me_join_categories(const STRING_ARRAY *sa)
{
	std::string kw;
	if (sa == nullptr)
		return kw;
	for (std::string categ : *sa) {
		std::replace_if(categ.begin(), categ.end(), atom_special, '_');
		if (!kw.empty())
			kw += ' ';
		kw += std::move(categ);
	}
	return kw;
}

/* @out stays 0 while the store has not registered PidNameKeywords yet */
static bool me_get_kw_propid(IDB_ITEM *pidb, const char *dir, propid_t &out)
{
	out = pidb->kw_propid;
	if (out != 0)
		return true;
	const property_name req[] = {{MNID_STRING, PS_PUBLIC_STRINGS, 0, deconst("Keywords")}};
	PROPID_ARRAY rsp{};
	if (!exmdb_client->get_named_propids(dir, false, req, &rsp) ||
	    rsp.size() != std::size(req))
		return false;
	out = pidb->kw_propid = rsp[0];
	return true;
}

/* Request PidNameKeywords too once the store has registered it */
static bool me_add_kw_proptag(IDB_ITEM *pidb, const char *dir,
    std::vector<proptag_t> &tags, proptag_t &kw_tag)
{
	propid_t kw_propid = 0;
	if (!me_get_kw_propid(pidb, dir, kw_propid))
		return false;
	kw_tag = PROP_TAG(PT_MV_UNICODE, kw_propid);
	if (kw_propid != 0)
		tags.emplace_back(kw_tag);
	return true;
}

static bool me_insert_message(xstmt &stm_insert, uint32_t *puidnext,
    uint64_t message_id, sqlite3 *db, syncmessage_entry e) try
{
	MESSAGE_CONTENT *pmsgctnt;
	auto dir = cu_get_maildir();
	std::string djson;
	if (e.midstr.size() > 0 &&
	    !exmdb_client->imapfile_read(dir, "ext", e.midstr, &djson))
		e.midstr.clear();
	Json::Value digest;
	if (djson.size() > 0) {
		if (!str_to_json(djson.c_str(), digest) ||
		    !digest.isMember("structure") || !digest.isMember("mimes")) {
			djson.clear();
			digest = {};
		}
	}
	if (digest.empty()) {
		if (!cu_switch_allocator())
			return false;
		if (!exmdb_client->read_message(dir, nullptr, CP_ACP,
			eid_t(1, message_id), &pmsgctnt)) {
			cu_switch_allocator();
			mlog(LV_ERR, "E-2394: read_message(%s,%llu) EXRPC failed",
				dir, LLU{message_id});
			return false;
		}
		if (NULL == pmsgctnt) {
			cu_switch_allocator();
			mlog(LV_ERR, "E-2398: read_message(%s,%llu) EXRPC: no message by this id",
				dir, LLU{message_id});
			return false;
		}
		auto log_id = dir + ":m"s + std::to_string(message_id);
		auto imail = vmime::make_shared<vmime::message>();
		oxcmail_converter cvt;
		cvt.log_id = log_id.c_str();
		cvt.alloc = cu_alloc_bytes;
		cvt.get_propids = cu_get_propids;
		cvt.get_propname = cu_get_propname;
		auto err = cvt.mapi_to_inet(*pmsgctnt, imail);
		if (err != ecSuccess) {
			mlog(LV_ERR, "E-1222: oxcmail_export %s failed: %s", log_id.c_str(), mapi_strerror(err));
			cu_switch_allocator();
			return false;
		}
		cu_switch_allocator();

		/* Reparse the vmime::message to fill in the values for getParsedOffset. */
		std::string emlcontent;
		try {
			emlcontent = vmail_to_string(*imail);
		} catch (const vmime::exception &exc) {
			mlog(LV_ERR, "E-1771: vmail_to_string failed: %s", exc.what());
			return false;
		}
		vmime::message vparsed;
		auto vpctx = vmail_default_parsectx();
		vparsed.parse(vpctx, emlcontent);
		if (vmail_to_digest(emlcontent, vparsed, digest) <= 0)
			return false;

		digest.removeMember("file");
		djson = json_to_str(digest);
		char guidtxt[GUIDSTR_SIZE]{};
		GUID::random_new().to_str(guidtxt, std::size(guidtxt), 32);
		e.midstr = fmt::format("R-{}/{}", &guidtxt[30], guidtxt);
		if (!exmdb_client->imapfile_write(dir, "ext", e.midstr, djson)) {
			mlog(LV_ERR, "E-1770: imapfile_write %s/ext/%s incomplete", dir, e.midstr.c_str());
			return false;
		}
		if (!exmdb_client->imapfile_write(dir, "eml", e.midstr, emlcontent)) {
			mlog(LV_ERR, "E-1772: imapfile_write %s/eml/%s failed", dir, e.midstr.c_str());
			return false;
		}
	}
	(*puidnext) ++;
	bool b_unsent = e.msg_flags & MSGFLAG_UNSENT;
	bool b_read   = e.msg_flags & MSGFLAG_READ;
	djson.clear();
	size_t size = 0;
	std::string from, rcpt, subject;
	me_extract_digest_fields(digest, subject, from, rcpt, &size);
	stm_insert.reset();
	stm_insert.bind_int64(1, message_id);
	stm_insert.bind_text(2, e.midstr);
	stm_insert.bind_int64(3, e.mod_time);
	stm_insert.bind_int64(4, *puidnext);
	stm_insert.bind_int64(5, b_unsent);
	stm_insert.bind_int64(6, b_read);
	stm_insert.bind_text(7, subject);
	stm_insert.bind_text(8, from);
	stm_insert.bind_text(9, rcpt);
	stm_insert.bind_int64(10, size);
	stm_insert.bind_int64(11, e.recv_time);
	stm_insert.bind_text(12, e.keywords);
	if (stm_insert.step() != SQLITE_DONE) {
		mlog(LV_ERR, "E-2075: sqlite_step not finished");
		return false;
	}
	auto qstr = "UPDATE messages SET flagged=" + std::to_string(e.flagged);
	if (e.answered)
		qstr += ", replied=1";
	if (e.forwarded)
		qstr += ", forwarded=1";
	if (e.delmarked)
		qstr += ", deleted=1";
	qstr += " WHERE message_id=" + std::to_string(message_id);
	if (gx_sql_exec(db, qstr.c_str()) != SQLITE_OK)
		return false;
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1137: ENOMEM");
	return false;
}

static bool me_sync_message(IDB_ITEM *pidb, xstmt &stm_insert,
    xstmt &stm_update, uint32_t *puidnext, uint64_t message_id,
    const syncmessage_entry &e, uint64_t old_mtime,
    bool old_unsent, bool old_read, std::string_view old_kw)
{
	if (e.midstr.size() > 0 || e.mod_time <= old_mtime) {
		auto new_unsent = !!(e.msg_flags & MSGFLAG_UNSENT);
		auto new_read   = !!(e.msg_flags & MSGFLAG_READ);
		if (old_unsent != new_unsent || old_read != new_read ||
		    old_kw != e.keywords) {
			stm_update.reset();
			stm_update.bind_int64(1, new_unsent);
			stm_update.bind_int64(2, new_read);
			stm_update.bind_text(3, e.keywords);
			stm_update.bind_int64(4, message_id);
			if (stm_update.step() != SQLITE_DONE)
				return false;
		}
		return true;
	}
	auto qstr = fmt::format("SELECT m.uid, f.name FROM messages AS m "
	            "INNER JOIN folders AS f ON m.folder_id=f.folder_id "
	            "WHERE m.message_id={}", message_id);
	auto stm = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (stm != nullptr && stm.step() == SQLITE_ROW) {
		/* me_insert_message will assign a new IMAPUID, so kill the old one */
		auto folder_name = stm.col_text(1);
		system_services_broadcast_event(fmt::format("MESSAGE-EXPUNGE {} {} {}",
			pidb->username, base64_encode(folder_name), stm.col_uint64(0)).c_str());
	}
	stm.finalize();
	qstr = fmt::format("DELETE FROM messages WHERE message_id={}", message_id);
	if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
		return false;
	/* e.midstr is known to be empty */
	return me_insert_message(stm_insert, puidnext, message_id, pidb->psqlite, e);
}

/**
 * Commit the in-progress resync transaction and start a fresh one. This
 * function is used to checkpoint a long operation like X-RSYF at chunk
 * boundaries. The function also distinguishes SQLITE_FULL from other error
 * codes, so that an operator sees the real cause (disk/WAL exhaustion) rather
 * than a generic failure. On any commit error, the transaction is left for the
 * caller's xtransaction dtor to roll back.
 *
 * Returns a bool indicating the success of the entire commit—rebegin cycle.
 */
static bool me_sync_checkpoint(sqlite3 *db, xtransaction &xact, const char *dir)
{
	auto ret = xact.commit();
	if (ret == SQLITE_FULL) {
		mlog(LV_ERR, "E-2456: sync_mailbox %s: disk or WAL full while committing resync; aborting", dir);
		return false;
	} else if (ret != SQLITE_OK) {
		mlog(LV_ERR, "E-2457: sync_mailbox %s: commit failed during resync: %s",
			dir, sqlite3_errstr(ret));
		return false;
	}
	xact = gx_sql_begin(db, txn_mode::write);
	if (!xact) {
		mlog(LV_ERR, "E-2458: sync_mailbox %s: could not reopen transaction after checkpoint", dir);
		return false;
	}
	return true;
}

/*
 * folders.commit_max of a folder whose contents are not complete. No commit
 * time is negative; 0 is what a folder without PR_LOCAL_COMMIT_TIME_MAX has.
 */
static constexpr int64_t sync_incomplete = -1;

/**
 * @complete:	set to false if the list of messages is not whole, if a
 * 		message could not be added or updated, or if midb is stopping
 */
static bool me_sync_contents(IDB_ITEM *pidb, uint64_t folder_id,
    xtransaction *xact = nullptr, bool *complete = nullptr) try
{
	TARRAY_SET rows;
	uint32_t uidnext;
	uint32_t uidnext1;
	char sql_string[1024];
	
	auto dir = cu_get_maildir();
	mlog(LV_NOTICE, "Running sync_contents for %s, folder %llu",
	        dir, LLU{folder_id});

	proptag_t kw_tag = 0;
	std::vector<proptag_t> proptags = {
		PidTagMid, PR_MESSAGE_FLAGS, PR_LAST_MODIFICATION_TIME,
		PR_MESSAGE_DELIVERY_TIME, PidTagMidString, PR_FLAG_STATUS,
		PR_ICON_INDEX, PR_MSG_STATUS,
	};
	if (!me_add_kw_proptag(pidb, dir, proptags, kw_tag))
		return false;
	/* Without the whole list, nothing may be deleted from the index */
	bool whole_list = false;
	{
		uint32_t table_id = 0, row_count = 0;
		if (!exmdb_client->load_content_table(dir, CP_ACP,
		    eid_t(1, folder_id), nullptr, TABLE_FLAG_NONOTIFICATIONS,
		    nullptr, nullptr, &table_id, &row_count))
			return false;
		auto cl_0 = HX::make_scope_exit([&]() { exmdb_client->unload_table(dir, table_id); });
		if (!exmdb_client->query_table(dir, nullptr, CP_ACP, table_id,
		    proptags, 0, row_count, &rows))
			return false;
		/* An unknown table (e.g. exmdb restarted) gives no rows and no error */
		whole_list = rows.count == row_count;
	}

	snprintf(sql_string, std::size(sql_string), "SELECT uidnext FROM"
	          " folders WHERE folder_id=%llu", LLU{folder_id});
	auto pstmt = gx_sql_prep(pidb->psqlite, sql_string);
	if (pstmt == nullptr)
		return FALSE;
	if (pstmt.step() != SQLITE_ROW)
		return TRUE;
	uidnext = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();
	uidnext1 = uidnext;

	syncmessage_list syncmessagelist;
	for (size_t i = 0; i < rows.count; ++i) {
		auto lnum = rows.pparray[i]->get<const eid_t>(PidTagMid);
		if (lnum == nullptr) {
			whole_list = false;
			continue;
		}
		auto message_id = lnum->gcv();
		/*
		 * See description of flag mapping in functions me_psflg, me_pgflg
		 */
		auto flags = rows.pparray[i]->get<uint32_t>(PR_MESSAGE_FLAGS);
		if (flags == nullptr) {
			whole_list = false;
			continue;
		}
		*flags &= ~(MSGFLAG_HASATTACH | MSGFLAG_FROMME | MSGFLAG_ASSOCIATED |
		          MSGFLAG_RN_PENDING | MSGFLAG_NRN_PENDING);
		auto mod_time = rows.pparray[i]->get<uint64_t>(PR_LAST_MODIFICATION_TIME);
		auto recv_time = rows.pparray[i]->get<uint64_t>(PR_MESSAGE_DELIVERY_TIME);
		auto midstr = rows.pparray[i]->get<const char>(PidTagMidString);
		auto msgstatus = rows.pparray[i]->get<const uint32_t>(PR_MSG_STATUS);
		auto num = rows.pparray[i]->get<const uint32_t>(PR_FLAG_STATUS);
		bool flagged = (num != nullptr && *num == followupFlagged) ||
		               (msgstatus != nullptr && *msgstatus & MSGSTATUS_TAGGED);
		bool delmarked = msgstatus != nullptr && *msgstatus & MSGSTATUS_DELMARKED;
		num = rows.pparray[i]->get<const uint32_t>(PR_ICON_INDEX);
		bool answered = (num != nullptr && *num == MAIL_ICON_REPLIED) ||
		                (msgstatus != nullptr && *msgstatus & MSGSTATUS_ANSWERED);
		bool forwarded = num != nullptr && *num == MAIL_ICON_FORWARDED;
		auto sa = rows.pparray[i]->get<const STRING_ARRAY>(kw_tag);
		syncmessagelist.emplace(message_id, syncmessage_entry{
			mod_time != nullptr ? *mod_time : 0,
			recv_time != nullptr ? *recv_time : 0,
			*flags, znul(midstr), answered, forwarded, flagged,
			delmarked, me_join_categories(sa)});
	}

	size_t totalmsgs = syncmessagelist.size(), procmsgs = 0;
	bool all_synced = whole_list;
	if (complete != nullptr)
		*complete = false;
	auto stm_select_msg = gx_sql_prep(pidb->psqlite, "SELECT message_id,"
	                      " mid_string, mod_time, unsent, read, keywords"
	                      " FROM messages WHERE message_id=?");
	if (stm_select_msg == nullptr)
		return FALSE;
	snprintf(sql_string, std::size(sql_string), "INSERT INTO messages (message_id, "
		"folder_id, mid_string, mod_time, uid, unsent, read, subject,"
		" sender, rcpt, size, received, keywords) VALUES (?, %llu, ?, ?, ?, ?, "
		"?, ?, ?, ?, ?, ?, ?)", LLU{folder_id});
	auto stm_insert_msg = gx_sql_prep(pidb->psqlite, sql_string);
	if (stm_insert_msg == nullptr)
		return FALSE;
	auto stm_upd_msg = gx_sql_prep(pidb->psqlite, "UPDATE messages"
	              " SET unsent=?, read=?, keywords=? WHERE message_id=?");
	if (stm_upd_msg == nullptr)
		return FALSE;
	for (const auto &[message_id, entry] : syncmessagelist) {
		if (g_midb_stop)
			break;
		stm_select_msg.reset();
		stm_select_msg.bind_int64(1, message_id);
		if (stm_select_msg.step() != SQLITE_ROW) {
			if (!me_insert_message(stm_insert_msg, &uidnext,
			    message_id, pidb->psqlite, entry))
				/* retried by the next sync */
				all_synced = false;
		} else {
			auto old_mtime  = stm_select_msg.col_int64(2);
			bool old_unsent = stm_select_msg.col_int64(3);
			bool old_read   = stm_select_msg.col_int64(4);
			if (!me_sync_message(pidb, stm_insert_msg, stm_upd_msg,
			    &uidnext, message_id, entry, old_mtime, old_unsent,
			    old_read, stm_select_msg.col_text(5)))
				all_synced = false;
		}
		if (++procmsgs % 512 == 0)
			mlog(LV_NOTICE, "sync_contents %s fld %llu progress: %zu/%zu",
			        dir, LLU{folder_id}, procmsgs, totalmsgs);
		/*
		 * Checkpoint long resyncs so the WAL and the write-lock hold
		 * stay bounded. The prepared statements survive the
		 * COMMIT/BEGIN. The folder's commit_max is only advanced once
		 * the whole folder is done (in me_sync_mailbox), so an
		 * interrupted resync simply reprocesses this folder next time
		 * rather than recording it as up to date with partial
		 * contents.
		 */
		if (xact != nullptr && procmsgs % SYNC_COMMIT_CHUNK == 0) {
			/*
			 * Reset any statement cursor still positioned on a
			 * row; SQLite refuses to COMMIT while a statement is
			 * active.
			 */
			stm_select_msg.reset();
			stm_insert_msg.reset();
			stm_upd_msg.reset();
			/*
			 * Persist folders.uidnext together with this chunk.
			 * The committed message rows already carry assigned
			 * uids; if we commit them without advancing the folder
			 * counter and the resync is then interrupted, the
			 * rerun would reassign uids starting from the stale
			 * counter and collide with the retained rows (the
			 * messages.uid index is not unique, so the collision
			 * would be silent). Advancing it here keeps the
			 * durable rows and the counter consistent at every
			 * commit boundary.
			 */
			if (uidnext != uidnext1) {
				snprintf(sql_string, std::size(sql_string),
				         "UPDATE folders SET uidnext=%u WHERE folder_id=%llu",
				         uidnext, LLU{folder_id});
				if (gx_sql_exec(pidb->psqlite, sql_string) != SQLITE_OK)
					return false;
				uidnext1 = uidnext;
			}
			if (!me_sync_checkpoint(pidb->psqlite, *xact, dir))
				return false;
		}
	}
	if (g_midb_stop)
		return true;
	if (procmsgs > 512)
		/* display final value */
			mlog(LV_NOTICE, "sync_contents %s fld %llu progress: %zu/%zu",
			        dir, LLU{folder_id}, procmsgs, totalmsgs);
	stm_select_msg.finalize();
	stm_insert_msg.finalize();
	stm_upd_msg.finalize();
	snprintf(sql_string, std::size(sql_string), "SELECT message_id FROM "
	          "messages WHERE folder_id=%llu", LLU{folder_id});
	pstmt = gx_sql_prep(pidb->psqlite, sql_string);
	if (pstmt == nullptr)
		return FALSE;

	std::vector<uint64_t> temp_list;
	while (whole_list && pstmt.step() == SQLITE_ROW) {
		uint64_t message_id = sqlite3_column_int64(pstmt, 0);
		if (syncmessagelist.find(message_id) == syncmessagelist.cend())
			temp_list.emplace_back(message_id);
	}
	pstmt.finalize();
	if (temp_list.size() > 0) {
		pstmt = gx_sql_prep(pidb->psqlite, "DELETE "
		        "FROM messages WHERE message_id=?");
		if (pstmt == nullptr)
			return FALSE;
		for (auto id : temp_list) {
			sqlite3_reset(pstmt);
			pstmt.bind_int64(1, id);
			if (pstmt.step() != SQLITE_DONE)
				return FALSE;
		}
		pstmt.finalize();
	}
	if (uidnext != uidnext1) {
		snprintf(sql_string, std::size(sql_string), "UPDATE folders SET uidnext=%u "
		        "WHERE folder_id=%llu", uidnext, LLU{folder_id});
		if (gx_sql_exec(pidb->psqlite, sql_string) != SQLITE_OK)
			return FALSE;
	}
	snprintf(sql_string, std::size(sql_string), "UPDATE folders SET sort_field=%d "
	        "WHERE folder_id=%llu", FIELD_NONE, LLU{folder_id});
	if (gx_sql_exec(pidb->psqlite, sql_string) != SQLITE_OK)
		return false;
	if (complete != nullptr)
		*complete = all_synced;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1208: ENOMEM");
	return false;
}

/**
 * @pstmt:        prepared statement for lookup of folder names
 *                (re-uses in-memory copy of folder list)
 * @folder_id:    inspect this folder
 * @encoded_name: folder path; encoded for use within midb
 */
static BOOL me_get_encoded_name(const syncfolder_list &map,
    uint64_t folder_id, std::string &encoded_name) try
{
	std::vector<std::string> temp_list;
	do {
		auto it = map.find(folder_id);
		if (it == map.cend())
			return FALSE;
		folder_id = it->second.parent_fid;
		temp_list.emplace_back(it->second.display_name);
	} while (PRIVATE_FID_IPMSUBTREE != folder_id);
	std::reverse(temp_list.begin(), temp_list.end());
	encoded_name.clear();
	for (auto &&name : temp_list) {
		if (!encoded_name.empty())
			encoded_name += '/';
		encoded_name += std::move(name);
	}
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1207: ENOMEM");
	return false;
}

static uint64_t me_get_top_folder_id(const syncfolder_list &map,
    uint64_t folder_id)
{
	while (true) {
		auto it = map.find(folder_id);
		if (it == map.cend())
			return 0;
		if (it->second.parent_fid == PRIVATE_FID_IPMSUBTREE)
			return folder_id;
		folder_id = it->second.parent_fid;
	}
}

static inline bool ipf_note(const char *c)
{
	return c == nullptr || class_match_prefix(c, "IPF.Note") == 0;
}

static void notif_apply(IDB_ITEM *, const char *dir, const deferred_notif &,
    bool replay = false);

/* More than this during one sync: the store is synced once more instead */
static constexpr size_t MAX_DEFERRED_NOTIFS = 4096;

/**
 * Keep the notification if its store is being synced.
 */
static bool me_defer_notif(const char *dir, const deferred_notif &n) try
{
	std::lock_guard hhold(g_hash_lock);
	auto it = g_hash_table.find(dir);
	if (it == g_hash_table.end())
		return false;
	auto &idb = it->second;
	std::lock_guard dl(idb.defer_lock);
	if (!idb.syncing)
		return false;
	if (idb.deferred.size() < MAX_DEFERRED_NOTIFS)
		idb.deferred.push_back(n);
	else
		idb.defer_overflow = true;
	return true;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

/**
 * Apply what me_defer_notif kept. The sync may or may not have seen these
 * changes; the notif_* functions cope with both. Called with giant_lock held.
 */
static void me_apply_deferred_notifs(IDB_ITEM *pidb, const char *dir)
{
	/*
	 * For all rounds together: changes that keep coming must not keep
	 * the caller, who holds giant_lock, here.
	 */
	size_t budget = MAX_DEFERRED_NOTIFS;
	while (true) {
		std::vector<deferred_notif> list;
		{
			std::lock_guard dl(pidb->defer_lock);
			if (pidb->defer_overflow || g_midb_stop ||
			    pidb->deferred.size() > budget) {
				pidb->deferred.clear();
				pidb->defer_overflow = pidb->syncing = false;
				if (!g_midb_stop)
					mlog(LV_NOTICE, "sync_mailbox %s: too many changes "
						"meanwhile, will sync once more", dir);
				midb_notif_rearm(dir);
				return;
			}
			if (pidb->deferred.empty()) {
				pidb->syncing = false;
				return;
			}
			list.swap(pidb->deferred);
		}
		budget -= list.size();
		for (const auto &n : list) {
			if (g_midb_stop)
				break;
			if (n.sub_id == pidb->sub_id)
				notif_apply(pidb, dir, n, true);
		}
	}
}

static BOOL me_sync_mailbox(IDB_ITEM *pidb, bool force_resync = false) try
{
	auto dir = cu_get_maildir();
	mlog(LV_NOTICE, "Running sync_mailbox for %s", dir);
	{
		std::lock_guard dl(pidb->defer_lock);
		pidb->syncing = true;
	}
	auto cl_err = HX::make_scope_exit([&]() {
		mlog(LV_NOTICE, "sync_mailbox aborted for %s", dir);
		{
			/* The next sync starts over */
			std::lock_guard dl(pidb->defer_lock);
			pidb->deferred.clear();
			pidb->defer_overflow = pidb->syncing = false;
		}
		/* Without a subscription, the scan thread evicts the store */
		if (pidb->sub_id != 0)
			exmdb_client->unsubscribe_notification(dir, pidb->sub_id);
		pidb->sub_id = 0;
	});
	/*
	 * Subscribe before looking at the contents, or a change made between
	 * the two is missed. What is notified during the sync is kept by
	 * me_defer_notif and applied at the end of it; a change the sync has
	 * seen already is then found made.
	 *
	 * Subscribe first, then drop the old id. Ids are scoped to the store.
	 * An equal id means the peer restarted and reissued it just now.
	 */
	auto old_sub = pidb->sub_id;
	if (!exmdb_client->subscribe_notification(dir,
	    fnevObjectCreated | fnevObjectDeleted | fnevObjectModified |
	    fnevObjectMoved | fnevObjectCopied, TRUE,
	    0, 0, &pidb->sub_id))
		pidb->sub_id = 0;
	if (old_sub != 0 && old_sub != pidb->sub_id)
		exmdb_client->unsubscribe_notification(dir, old_sub);
	unsigned int table_id = 0, row_count = 0;
	if (!exmdb_client->load_hierarchy_table(dir,
	    eid_t(1, PRIVATE_FID_IPMSUBTREE),
	    NULL, TABLE_FLAG_DEPTH|TABLE_FLAG_NONOTIFICATIONS,
	    NULL, &table_id, &row_count))
		return FALSE;	

	static constexpr proptag_t proptag_buff[] =
		{PidTagFolderId, PidTagParentFolderId, PR_ATTR_HIDDEN,
		PR_CONTAINER_CLASS, PR_DISPLAY_NAME, PR_LOCAL_COMMIT_TIME_MAX};
	TARRAY_SET rows{};
	if (!exmdb_client->query_table(dir, NULL,
	    CP_ACP, table_id, proptag_buff, 0, row_count, &rows)) {
		exmdb_client->unload_table(dir, table_id);
		return FALSE;
	}
	exmdb_client->unload_table(dir, table_id);
	if (rows.count != row_count) {
		/* Folders missing from the list would be deleted from the index */
		mlog(LV_WARN, "sync_mailbox %s: got %u of %u folders",
			dir, static_cast<unsigned int>(rows.count), row_count);
		return false;
	}

	/*
	 * Step 1: Avoid making too many exmdb requests and just take a
	 * "snapshot" of the entire folder list for faster lookup. The folder
	 * list remains "flat" in the sense that we remember PR_DISPLAY_NAME
	 * and not PR_FOLDER_PATH.
	 */
	syncfolder_list syncfolderlist;
	/*
	 * A row can lack a property without an error from exmdb. Such a
	 * folder is not known to be gone: no folder may be deleted from the
	 * index then.
	 */
	bool whole_list = true;
	auto incomplete = [&](size_t row, const char *what) {
		mlog(LV_WARN, "sync_mailbox %s: folder row %zu has no %s, "
			"no folder is deleted from the index", dir, row, what);
		whole_list = false;
	};
	for (size_t i = 0; i < rows.count; ++i) {
		auto lnum = rows.pparray[i]->get<const eid_t>(PidTagFolderId);
		if (lnum == nullptr) {
			incomplete(i, "ID");
			continue;
		}
		auto folder_id = lnum->gcv();
		auto flag = rows.pparray[i]->get<const uint8_t>(PR_ATTR_HIDDEN);
		if (flag != nullptr && *flag != 0) {
			mlog(LV_NOTICE, "sync_mailbox %s fld %llu skipped: PR_ATTR_HIDDEN=1",
			        dir, LLU{folder_id});
			continue;
		}
		if (!ipf_note(rows.pparray[i]->get<const char>(PR_CONTAINER_CLASS))) {
			mlog(LV_NOTICE, "sync_mailbox %s fld %llu skipped: PR_CONTAINER_CLASS not IPF.Note",
			        dir, LLU{folder_id});
			continue;
		}
		lnum = rows.pparray[i]->get<const eid_t>(PidTagParentFolderId);
		if (lnum == nullptr) {
			incomplete(i, "parent ID");
			continue;
		}
		auto parent_fid = lnum->gcv();
		auto num = rows.pparray[i]->get<uint64_t>(PR_LOCAL_COMMIT_TIME_MAX);
		syncfolder_entry entry = {parent_fid, num != nullptr ? *num : 0};
		if (folder_id == PRIVATE_FID_INBOX) {
			entry.display_name = "INBOX";
		} else {
			auto str = rows.pparray[i]->get<char>(PR_DISPLAY_NAME);
			if (str == nullptr) {
				incomplete(i, "name");
				continue;
			}
			if (strlen(str) >= 256)
				continue;
			entry.display_name = str;
			if (parent_fid == PRIVATE_FID_IPMSUBTREE &&
			    strncasecmp(str, "inbox", 5) == 0)
				entry.display_name += "."s + std::to_string(folder_id);
		}
		syncfolderlist.emplace(folder_id, std::move(entry));
	}

	/* syncfolderlist is now complete and can be used to construct pathnames */

	{
	auto pidb_transact = gx_sql_begin(pidb->psqlite, txn_mode::write);
	if (!pidb_transact)
		return false;

	/*
	 * "rename" all folders to NULL temporarily so that there
	 * is no conflict when adding any new folders' names
	 * (name column is set to UNIQUE)
	 */
	auto ret = gx_sql_exec(pidb->psqlite, "UPDATE folders SET name=NULL");
	if (ret != SQLITE_OK)
		/* ignore */;

	/*
	 * Step 2: Now iterate over the in-memory folder list and synchronize
	 * contents from exmdb to midb.
	 */
	auto stm_select = gx_sql_prep(pidb->psqlite, "SELECT folder_id, parent_fid, "
	              "commit_max, name FROM folders WHERE folder_id=?");
	if (stm_select == nullptr)
		return false;
	auto stm_insert = gx_sql_prep(pidb->psqlite, "INSERT INTO folders (folder_id, "
	                  "parent_fid, commit_max, name, unsub) VALUES (?, ?, ?, ?, ?)");
	if (stm_insert == nullptr)
		return false;
	for (const auto &[folder_id, entry] : syncfolderlist) {
		if (g_midb_stop)
			break;
		switch (me_get_top_folder_id(syncfolderlist, folder_id)) {
		case PRIVATE_FID_OUTBOX:
		case PRIVATE_FID_SYNC_ISSUES:
			continue;			
		}
		const auto &parent_fid = entry.parent_fid;
		const auto &commit_max = entry.commit_max;
		std::string encoded_name;
		if (!me_get_encoded_name(syncfolderlist, folder_id, encoded_name))
			continue;
		stm_select.reset();
		stm_select.bind_int64(1, folder_id);

		if (stm_select.step() != SQLITE_ROW) {
			stm_insert.reset();
			stm_insert.bind_int64(1, folder_id);
			stm_insert.bind_int64(2, parent_fid);
			/* Not up to date before its contents are complete */
			stm_insert.bind_int64(3, sync_incomplete);
			stm_insert.bind_text(4, encoded_name);
			/* Only INBOX gets to be subscribed by default */
			stm_insert.bind_int64(5, folder_id == PRIVATE_FID_INBOX ? 0 : 1);
			auto rx = stm_insert.step();
			if (rx == SQLITE_CONSTRAINT) {
				mlog(LV_ERR, "E-1224: XXX: Not implemented: midb is unable to cope with folder deletions that occurred while midb was not connected to exmdb");
				return false;
			} else if (rx != SQLITE_DONE) {
				/* step() will already log */
				return false;
			}
		} else {
			if (stm_select.col_uint64(1) != parent_fid) {
				auto qstr = fmt::format("UPDATE folders SET "
					"parent_fid={} WHERE folder_id={}",
					parent_fid, folder_id);
				if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
					return false;
			}
			if (strcasecmp(encoded_name.c_str(), znul(stm_select.col_text(3))) != 0) {
				auto ust = gx_sql_prep(pidb->psqlite, "UPDATE folders SET name=? "
				           "WHERE folder_id=?");
				if (ust == nullptr ||
				    ust.bind_text(1, encoded_name) != SQLITE_OK ||
				    ust.bind_int64(2, folder_id) != SQLITE_OK ||
				    ust.step() != SQLITE_DONE)
					/* ignore */;
			}
			if (stm_select.col_uint64(2) == commit_max && !force_resync)
				continue;	
			/* A forced resync can be interrupted as well */
			auto qstr = fmt::format("UPDATE folders SET commit_max={}"
			            " WHERE folder_id={}", sync_incomplete, folder_id);
			if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
				return false;
		}
		/* Cleanup so me_sync_contents can end the transaction */
		stm_select.reset();
		bool complete = false;
		if (!me_sync_contents(pidb, folder_id, &pidb_transact, &complete))
			return false;
		if (!complete) {
			if (!g_midb_stop)
				mlog(LV_WARN, "sync_mailbox %s fld %llu is incomplete, "
				        "the next sync reads it again", dir, LLU{folder_id});
			continue;
		}
		auto qstr = fmt::format("UPDATE folders SET commit_max={}"
		        " WHERE folder_id={}", commit_max, folder_id);
		if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
			return false;
	}
	if (g_midb_stop)
		return true;
	stm_select.finalize();
	stm_insert.finalize();

	/*
	 * Step 3: Loop over all folders in midb.sqlite3 and see if some
	 * are gone (synchronize deletions).
	 */
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT folder_id FROM folders");
	if (pstmt == nullptr)
		return false;

	std::vector<uint64_t> temp_list;
	while (whole_list && pstmt.step() == SQLITE_ROW) {
		uint64_t folder_id = sqlite3_column_int64(pstmt, 0);
		if (syncfolderlist.find(folder_id) == syncfolderlist.cend())
			temp_list.emplace_back(folder_id);
	}
	pstmt.finalize();
	if (temp_list.size() > 0) {
		pstmt = gx_sql_prep(pidb->psqlite, "DELETE"
		        " FROM folders WHERE folder_id=?");
		if (pstmt == nullptr)
			return false;
		for (auto id : temp_list) {
			sqlite3_reset(pstmt);
			pstmt.bind_int64(1, id);
			if (pstmt.step() != SQLITE_DONE)
				return false;
		}
		pstmt.finalize();
	}
	auto cret = pidb_transact.commit();
	if (cret == SQLITE_FULL) {
		mlog(LV_ERR, "E-2406: sync_mailbox %s: disk or WAL full while committing resync; aborting", dir);
		return false;
	} else if (cret != SQLITE_OK) {
		return false;
	}
	}
	cl_err.release();
	pidb->load_time = time(nullptr);
	mlog(LV_NOTICE, "Ended sync_mailbox for %s", dir);
	me_apply_deferred_notifs(pidb, dir);
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1206: ENOMEM");
	return false;
}

static IDB_REF me_peek_idb(const char *path)
{
	IDB_ITEM *pidb = nullptr;
	{
		std::unique_lock hhold(g_hash_lock);
		auto it = g_hash_table.find(path);
		if (it == g_hash_table.end())
			return {};
		pidb = &it->second;
		pidb->reference ++;
	}
	/*
	 * Bound the wait like me_get_idb does. The exmdb notification dispatch
	 * is serial per connection, so an unbounded lock() here would let one
	 * store stuck in a long command stall new-mail notifications for every
	 * other store on that connection. (During a sync, midb_notif_handler
	 * does not come here, see me_defer_notif.) On timeout the caller (X-RSYM /
	 * midb_notif_handler) treats it as "not peekable right now" and a
	 * later (re)sync reconciles the missed delta.
	 */
	if (!pidb->giant_lock.try_lock_for(DB_LOCK_TIMEOUT)) {
		{
			std::unique_lock hhold(g_hash_lock);
			pidb->reference --;
		}
		mlog(LV_ERR, "E-2405: mail_engine: timed out peeking a reference on %s", path);
		return {};
	}
	if (pidb->psqlite != nullptr)
		return IDB_REF(pidb);
	pidb->last_time = 0;
	pidb->giant_lock.unlock();
	std::unique_lock hhold(g_hash_lock);
	pidb->reference --;
	return {};
}

static int me_autoupgrade(sqlite3 *db, const char *filedesc)
{
	if (g_midb_schema_upgrades == MIDB_UPGRADE_NO)
		return 0;
	auto recent = dbop_sqlite_recentversion(sqlite_kind::midb);
	auto current = dbop_sqlite_schemaversion(db, sqlite_kind::midb);
	if (current < 0) {
		mlog(LV_ERR, "dbop_sqlite: %s: impossible to determine schemaversion", filedesc);
		return -1;
	}
	if (current >= recent)
		return 0;
	mlog(LV_NOTICE, "dbop_sqlite: %s: current schema EM-%d; upgrading to EM-%d.",
		filedesc, current, recent);
	auto ret = dbop_sqlite_upgrade(db, filedesc, sqlite_kind::midb, DBOP_VERBOSE);
	if (ret != 0) {
		mlog(LV_NOTICE, "dbop_sqlite upgrade %s: %s",
		        filedesc, strerror(-ret));
		return -1;
	}
	mlog(LV_NOTICE, "dbop_sqlite: upgrade %s: complete", filedesc);
	return 0;
}

static bool me_init_idb(const char *path)
{
	sqlite3 *db = nullptr;
	auto cl_0 = HX::make_scope_exit([&]() { sqlite3_close_v2(db); });
	if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK)
		return false;
	/* No journal file that could be left behind */
	if (gx_sql_exec(db, "PRAGMA journal_mode=MEMORY") != SQLITE_OK)
		return false;
	auto xact = gx_sql_begin(db, txn_mode::write);
	return xact && dbop_sqlite_create(db, sqlite_kind::midb, 0) == 0 &&
	       xact.commit() == SQLITE_OK;
}

static void me_create_idb(const char *dir, const std::string &midb_path) try
{
	if (access(midb_path.c_str(), F_OK) == 0 ||
	    access((dir + "/exmdb/exchange.sqlite3"s).c_str(), F_OK) != 0)
		return;
	/* sqlite would apply a leftover WAL to the new file */
	for (const auto suffix : {"-wal", "-shm", "-journal"}) {
		auto stale = midb_path + suffix;
		if (unlink(stale.c_str()) != 0 && errno != ENOENT) {
			mlog(LV_ERR, "E-2796: unlink %s: %s",
				stale.c_str(), strerror(errno));
			return;
		}
	}
	gromox::tmpfile tf;
	auto fd = tf.open_linkable((dir + "/exmdb"s).c_str(),
	          O_RDWR | O_EXCL | O_CLOEXEC, FMODE_PRIVATE);
	if (fd < 0) {
		mlog(LV_ERR, "E-2766: open %s: %s", tf.m_path.c_str(), strerror(-fd));
		return;
	}
	errno_t err = EIO;
	if (me_init_idb(tf.m_path.c_str()))
		err = tf.link_to_noreplace(midb_path.c_str());
	/* EEXIST: someone else has made the file in the meantime */
	if (err == 0)
		mlog(LV_NOTICE, "mail_engine: created %s", midb_path.c_str());
	else if (err != EEXIST)
		mlog(LV_ERR, "E-2767: could not create %s: %s",
			midb_path.c_str(), strerror(err));
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2797: ENOMEM");
}

static IDB_REF me_get_idb(const char *path, bool force_resync = false)
{
	BOOL b_load;
	
	b_load = FALSE;
	std::unique_lock hhold(g_hash_lock);
	if (g_hash_table.size() >= g_table_size) {
		mlog(LV_WARN, "W-1295: too many sqlites referenced at once (midb.cfg:table_size=%zu)", g_table_size);
		return {};
	}
	std::string midb_path;
	decltype(g_hash_table.try_emplace(path)) xp;
	try {
		midb_path = make_midb_path(path);
		xp = g_hash_table.try_emplace(path);
	} catch (const std::bad_alloc &) {
		hhold.unlock();
		mlog(LV_ERR, "E-1294: me_get_idb ENOMEM");
		cov_retake(hhold);
		return {};
	}
	auto pidb = &xp.first->second;
	if (xp.second) {
		unsigned int user_id = 0;
		if (!mysql_adaptor_get_id_from_maildir(path, &user_id) ||
		    mysql_adaptor_userid_to_name(user_id, pidb->username) != ecSuccess) {
			g_hash_table.erase(xp.first);
			mlog(LV_ERR, "E-2400: user for path %s not found", path);
			return {};
		}
		me_create_idb(path, midb_path);
		auto ret = sqlite3_open_v2(midb_path.c_str(), &pidb->psqlite,
		           SQLITE_OPEN_READWRITE, nullptr);
		if (ret != SQLITE_OK) {
			g_hash_table.erase(xp.first);
			mlog(LV_ERR, "E-1438: sqlite3_open %s: %s",
				midb_path.c_str(), sqlite3_errstr(ret));
			return {};
		}
		ret = me_autoupgrade(pidb->psqlite, midb_path.c_str());
		if (ret != 0) {
			sqlite3_close_v2(pidb->psqlite);
			pidb->psqlite = nullptr;
			return {};
		}
		sqlite3_busy_timeout(pidb->psqlite, g_midb_busy_timeout_ns / 1000000);
		if (gx_sql_exec(pidb->psqlite, "PRAGMA foreign_keys=ON") != SQLITE_OK ||
		    gx_sql_exec(pidb->psqlite, "PRAGMA journal_mode=WAL") != SQLITE_OK ||
		    gx_sql_exec(pidb->psqlite, "PRAGMA synchronous=FULL") != SQLITE_OK)
			/* keep going with existing mode */;
		if (gx_sql_exec(pidb->psqlite, "DELETE FROM mapping") != SQLITE_OK)
			return {};
		/* Delete obsolete field (old midb versions cannot use the db then however) */
		// gx_sql_exec(pidb->psqlite, "DELETE FROM configurations WHERE config_id=1");
		b_load = TRUE;
		/*
		 * Set before g_hash_lock is released, or midb_notif_handler
		 * could see the new item first and wait for its whole sync.
		 * The sync that follows, by whichever thread, resets it.
		 */
		std::lock_guard dl(pidb->defer_lock);
		pidb->syncing = true;
	} else if (pidb->reference > MAX_DB_WAITING_THREADS) {
		hhold.unlock();
		mlog(LV_ERR, "E-2402: mail_engine: there are already %u threads waiting on %s",
			MAX_DB_WAITING_THREADS, path);
		cov_retake(hhold);
		return {};
	}
	pidb->reference ++;
	hhold.unlock();
	if (!pidb->giant_lock.try_lock_for(DB_LOCK_TIMEOUT)) {
		hhold.lock();
		pidb->reference --;
		hhold.unlock();
		mlog(LV_ERR, "E-2403: mail_engine: timed out obtaining a reference on %s", path);
		cov_retake(hhold);
		return {};
	}
	/* No subscription: the last sync failed and the index may be incomplete */
	if (b_load || force_resync ||
	    (pidb->sub_id == 0 && pidb->psqlite != nullptr)) {
		if (!me_sync_mailbox(pidb, force_resync)) {
			pidb->giant_lock.unlock();
			hhold.lock();
			pidb->reference--;
			hhold.unlock();
			cov_retake(hhold);
			return {};
		}
	} else if (pidb->psqlite == nullptr) {
		pidb->last_time = 0;
		pidb->giant_lock.unlock();
		hhold.lock();
		pidb->reference--;
		hhold.unlock();
		mlog(LV_ERR, "E-2404: sqlite object went away on %s, retry", path);
		cov_retake(hhold);
		return {};
	}
	cov_retake(hhold);
	return IDB_REF(pidb);
}

void idb_item_del::operator()(IDB_ITEM *pidb) CONST_BEFORE_CXX23
{
	pidb->last_time = time(nullptr);
	pidb->giant_lock.unlock();
	std::lock_guard hhold(g_hash_lock);
	pidb->reference --;
}

IDB_ITEM::~IDB_ITEM()
{
	if (psqlite != nullptr)
		sqlite3_close_v2(psqlite);
}

/**
 * Flag the store for the scan thread to resync. This function runs in the
 * listener thread, hence no RPCs allowed from here.
 */
void midb_notif_rearm(const char *dir) try
{
	std::lock_guard rl(g_resync_lock);
	g_resync_list.emplace(dir);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
}

/**
 * Evict a bounded batch of flagged stores per scan tick. The next load
 * re-subscribes and reconciles missed changes through the per-folder
 * commit_max diff. Stores still in use are retried on a later tick.
 */
static void me_drain_resync_queue()
{
	constexpr size_t MAX_PER_TICK = 64;
	std::vector<std::string> batch;
	{
		std::lock_guard rl(g_resync_lock);
		while (!g_resync_list.empty() && batch.size() < MAX_PER_TICK)
			batch.emplace_back(std::move(g_resync_list.extract(g_resync_list.begin()).value()));
	}
	for (auto &dir : batch) {
		uint32_t old_sub = 0;
		time_t old_last = 0;
		bool busy = false, present = false;
		{
			std::lock_guard hhold(g_hash_lock);
			auto it = g_hash_table.find(dir);
			if (it != g_hash_table.end()) {
				if (it->second.reference != 0) {
					busy = true;
				} else {
					old_sub = it->second.sub_id;
					old_last = it->second.last_time;
					g_hash_table.erase(it);
					present = true;
				}
			}
		}
		if (busy) {
			std::lock_guard rl(g_resync_lock);
			try {
				g_resync_list.insert(std::move(dir));
			} catch (const std::bad_alloc &) {
			}
			continue;
		}
		if (!present)
			continue;
		if (cu_build_environment(dir.c_str())) {
			auto pidb = me_get_idb(dir.c_str()).release();
			if (pidb != nullptr) {
				/*
				 * A reload is no client access. Release the
				 * reference like idb_item_del, but keep the
				 * time of the last access, or a store nobody
				 * uses would stay cached and be reloaded
				 * forever when midb_reload_interval <=
				 * midb_cache_interval. giant_lock is still
				 * held, so a client access cannot be lost: it
				 * either stamped the item before (kept by
				 * max) or stamps it after.
				 */
				pidb->last_time = std::max(pidb->last_time, old_last);
				pidb->giant_lock.unlock();
				std::lock_guard hhold(g_hash_lock);
				pidb->reference--;
			}
			cu_free_environment();
		}
		if (old_sub != 0) {
			uint32_t new_sub = 0;
			{
				std::lock_guard hhold(g_hash_lock);
				auto it = g_hash_table.find(dir);
				if (it != g_hash_table.end())
					new_sub = it->second.sub_id;
			}
			/* equal id: reissued by the restarted peer to the reload */
			if (old_sub != new_sub)
				exmdb_client->unsubscribe_notification(dir.c_str(), old_sub);
		}
	}
}

static void *midbme_scanwork(void *param)
{
	pthread_setname_np(pthread_self(), "mail_engine");
	int count;

	count = 0;
	while (!g_midb_stop) {
		std::vector<std::pair<std::string, uint32_t>> unsub_list;
		sleep(1);
		me_drain_resync_queue();
		if (count < 10) {
			count ++;
			continue;
		}
		count = 0;
		std::vector<std::string> reload_list;
		std::unique_lock hhold(g_hash_lock);
		for (auto it = g_hash_table.begin(); it != g_hash_table.end(); ) {
			auto pidb = &it->second;
			auto now_time = time(nullptr);
			auto last_diff = now_time - pidb->last_time;
			auto load_diff = now_time - pidb->load_time;
			bool idle = std::cmp_greater(last_diff,
			            g_midb_cache_interval);
			bool stale = std::cmp_greater(load_diff,
			             g_midb_reload_interval);
			if (pidb->reference == 0 && pidb->sub_id != 0 &&
			    !idle && stale) {
				/*
				 * Dropping a store still in use would also
				 * drop its subscription until the next client
				 * access, and IDLE sessions never make one.
				 * The resync queue reloads and resubscribes
				 * it instead, at a bounded rate.
				 */
				try {
					reload_list.emplace_back(it->first);
				} catch (const std::bad_alloc &) {
					mlog(LV_ERR, "%s: ENOMEM", __func__);
				}
				++it;
				continue;
			}
			bool do_clean = pidb->reference == 0 &&
			             (pidb->sub_id == 0 || idle || stale);
			if (!do_clean) {
				++it;
				continue;
			}
			if (pidb->sub_id != 0) try {
				unsub_list.emplace_back(it->first.c_str(), pidb->sub_id);
			} catch (const std::bad_alloc &) {
				mlog(LV_ERR, "E-1622: ENOMEM");
			}
			mlog(LV_INFO, "I-2175: Closing user %s midb.sqlite3 (sub=%u, c=%lld, l=%lld)",
			        pidb->username.c_str(), pidb->sub_id,
			        static_cast<long long>(last_diff),
			        static_cast<long long>(load_diff));
			it = g_hash_table.erase(it);
		}
		hhold.unlock();
		for (const auto &dir : reload_list)
			midb_notif_rearm(dir.c_str());
		for (auto &&e : unsub_list) {
			if (cu_build_environment(e.first.c_str())) {
				exmdb_client->unsubscribe_notification(e.first.c_str(), e.second);
				cu_free_environment();
			}
		}
		cov_retake(hhold);
	}
	std::unique_lock hhold(g_hash_lock);
	for (auto it = g_hash_table.begin(); it != g_hash_table.end(); ) {
		auto pidb = &it->second;
		if (pidb->sub_id != 0 &&
		    cu_build_environment(it->first.c_str())) {
			exmdb_client->unsubscribe_notification(it->first.c_str(), pidb->sub_id);
			cu_free_environment();
		}
		it = g_hash_table.erase(it);
	}
	return nullptr;
}

/**
 * Reset the inactivity timer on midb.sqlite.
 *
 * Request:
 * 	M-PING <store-dir>
 * Response:
 * 	TRUE
 */
static int me_mping(std::span<char *> argv, int sockd)
{
	me_get_idb(argv[1]);
	if (!exmdb_client->ping_store(argv[1]))
		return cmd_write(sockd, "FALSE\r\n");
	return cmd_write(sockd, "TRUE\r\n");
}

/**
 * Emit the list of folders in the store. Special-use folders are not part of
 * the list as imapd will unconditionally list them.
 *
 * Request:
 * 	M-ENUM <store-dir>
 * Response:
 * 	TRUE <#folders>
 * 	<folder-id> <folder-name>  // repeat x #folders
 */
static int me_menum(std::span<char *> argv, int sockd) try
{
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT folder_id, name FROM folders"
	             " WHERE name IS NOT NULL"); /* not yet named by a sync */
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	size_t count = 0;
	std::string rsp;
	rsp.reserve(65536);
	while (pstmt.step() == SQLITE_ROW) {
		rsp += std::to_string(pstmt.col_uint64(0)) + " " +
		       base64_encode(znul(pstmt.col_text(1))) + "\r\n"s;
		count ++;
	}
	pstmt.finalize();
	pidb.reset();
	rsp.insert(0, "TRUE " + std::to_string(count) + "\r\n");
	return cmd_write(sockd, rsp.c_str(), rsp.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2531: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * Insert mail into exmdb and midb.sqlite.
 *
 * (Placement of eml/ in the filesystem needs to be done by midb user like
 * imapd ahead of the call.)
 *
 * Request:
 * 	M-INST <store-dir> <folder-name> <mid> <flags> <delivery-time>
 * Response:
 * 	TRUE
 */
static int me_minst(std::span<char *> argv, int sockd) try
{
	uint32_t tmp_flags;
	uint64_t change_num;
	uint64_t message_id;
	char sql_string[1024];
	
	uint8_t b_unsent = strchr(argv[4], midb_flag::unsent) != nullptr;
	uint8_t b_read = strchr(argv[4], midb_flag::seen) != nullptr;
	uint8_t b_answered  = strchr(argv[4], midb_flag::answered) != nullptr;
	uint8_t b_flagged   = strchr(argv[4], midb_flag::flagged) != nullptr;
	uint8_t b_forwarded = strchr(argv[4], midb_flag::forwarded) != nullptr;
	std::string pbuff;
	if (!exmdb_client->imapfile_read(argv[1], "eml", argv[3], &pbuff)) {
		mlog(LV_ERR, "E-2071: imapfile_read %s/eml/%s failed", argv[1], argv[3]);
		return MIDB_E_DISK_ERROR;
	}
	MAIL imail;
	if (!imail.refonly_parse(pbuff.c_str(), pbuff.size()))
		return MIDB_E_IMAIL_RETRIEVE;

	Json::Value digest;
	{
		vmime::message vmsg;
		auto vpctx = vmail_default_parsectx();
		vmsg.parse(vpctx, pbuff);
		if (vmail_to_digest(pbuff, vmsg, digest) <= 0)
			return MIDB_E_IMAIL_DIGEST;
	}
	digest["file"] = argv[3];
	auto djson = json_to_str(digest);
	if (!exmdb_client->imapfile_write(argv[1], "ext", argv[3], djson)) {
		mlog(LV_ERR, "E-2073: imapfile_write %s/ext/%s failed", argv[1], argv[3]);
		return MIDB_E_DISK_ERROR;
	}
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER_TRYCREATE;
	else if (folder_id == PRIVATE_FID_DRAFT)
		b_unsent = true;
	unsigned int user_id = 0;
	if (!mysql_adaptor_get_user_ids(pidb->username.c_str(), &user_id, nullptr, nullptr))
		return MIDB_E_SSGETID;
	oxcmail_converter cvt;
	cvt.alloc = cu_alloc_bytes;
	cvt.get_propids = cu_get_propids_create;
	auto pmsgctnt = cvt.inet_to_mapi(imail);
	imail.clear();
	pbuff.clear();
	if (pmsgctnt == nullptr)
		return MIDB_E_OXCMAIL_IMPORT;
	auto nt_time = rop_util_unix_to_nttime(strtol(argv[5], nullptr, 0));
	if (pmsgctnt->proplist.set(PR_MESSAGE_DELIVERY_TIME, &nt_time) != ecSuccess)
		return MIDB_E_NO_MEMORY;
	static_assert(std::is_same_v<decltype(b_read), uint8_t>);
	if (b_read && pmsgctnt->proplist.set(PR_READ, &b_read) != ecSuccess)
		return MIDB_E_NO_MEMORY;
	if (0 != b_unsent) {
		tmp_flags = MSGFLAG_UNSENT;
		if (pmsgctnt->proplist.set(PR_MESSAGE_FLAGS, &tmp_flags) != ecSuccess)
			return MIDB_E_NO_MEMORY;
	}
	if (b_answered) {
		const uint32_t val = MAIL_ICON_REPLIED;
		if (pmsgctnt->proplist.set(PR_ICON_INDEX, &val) != ecSuccess)
			return MIDB_E_NO_MEMORY;
	} else if (b_forwarded) {
		const uint32_t val = MAIL_ICON_FORWARDED;
		if (pmsgctnt->proplist.set(PR_ICON_INDEX, &val) != ecSuccess)
			return MIDB_E_NO_MEMORY;
	}
	if (b_flagged) {
		static constexpr uint32_t val = followupFlagged, icon = olRedFlagIcon;
		if (pmsgctnt->proplist.set(PR_FLAG_STATUS, &val) != ecSuccess ||
		    pmsgctnt->proplist.set(PR_FOLLOWUP_ICON, &icon) != ecSuccess)
			return MIDB_E_NO_MEMORY;
	}

	if (!exmdb_client->allocate_message_id(argv[1],
		eid_t(1, folder_id), &message_id) ||
	    !exmdb_client->allocate_cn(argv[1], &change_num))
		return MIDB_E_MDB_ALLOCID;
	snprintf(sql_string, std::size(sql_string), "INSERT INTO mapping"
		" (message_id, mid_string, flag_string) VALUES"
		" (%llu, ?, ?)", LLU{eid_t(message_id).gcv()});
	auto pstmt = gx_sql_prep(pidb->psqlite, sql_string);
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	sqlite3_bind_text(pstmt, 1, argv[3], -1, SQLITE_STATIC);
	sqlite3_bind_text(pstmt, 2, argv[4], -1, SQLITE_STATIC);
	if (pstmt.step() != SQLITE_DONE)
		return MIDB_E_SQLUNEXP;
	pstmt.finalize();
	std::string username;
	try {
		username = pidb->username;
	} catch (const std::bad_alloc &) {
		return MIDB_E_NO_MEMORY;
	}
	pidb.reset();
	if (pmsgctnt->proplist.set(PidTagMid, &message_id) != ecSuccess ||
	    pmsgctnt->proplist.set(PidTagChangeNumber, &change_num) != ecSuccess)
		return MIDB_E_NO_MEMORY;
	auto pbin = cu_xid_to_bin({rop_util_make_user_guid(user_id), change_num});
	if (pbin == nullptr ||
	    pmsgctnt->proplist.set(PR_CHANGE_KEY, pbin) != ecSuccess)
		return MIDB_E_NO_MEMORY;
	auto newval = cu_pcl_append(NULL, pbin);
	if (newval == nullptr ||
	    pmsgctnt->proplist.set(PR_PREDECESSOR_CHANGE_LIST, newval) != ecSuccess)
		return MIDB_E_NO_MEMORY;
	ec_error_t e_result = ecRpcFailed;
	uint64_t outmid = 0, outcn = 0;
	if (!exmdb_client->write_message(argv[1], CP_ACP,
	    eid_t(1, folder_id), pmsgctnt.get(), djson.c_str(),
	    &outmid, &outcn, &e_result))
		return MIDB_E_MDB_WRITEMESSAGE;
	if (e_result == MAPI_E_STORE_FULL)
		return MIDB_E_MAILBOX_FULL;
	if (e_result != ecSuccess)
		return MIDB_E_MDB_WRITEMESSAGE;
	return cmd_write(sockd, "TRUE\r\n");
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1136: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * Mail deletion from exmdb and midb.sqlite
 *
 * Request:
 * 	M-DELE <store-dir> <folder-name> <mid>...
 * Response:
 * 	TRUE
 */
static int me_mdele(std::span<char *> argv, int sockd)
{
	BOOL b_partial;
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	unsigned int user_id = 0;
	if (!mysql_adaptor_get_user_ids(pidb->username.c_str(), &user_id, nullptr, nullptr))
		return MIDB_E_SSGETID;
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT message_id,"
	             " folder_id FROM messages WHERE mid_string=?");
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;

	/* Translate midb GCVs into Exch-MIDs (glossary.rst:MID). */
	std::vector<eid_t> message_ids;
	for (size_t i = 3; i < argv.size(); ++i) {
		sqlite3_reset(pstmt);
		sqlite3_bind_text(pstmt, 1, argv[i], -1, SQLITE_STATIC);
		if (SQLITE_ROW != pstmt.step() ||
		    gx_sql_col_uint64(pstmt, 1) != folder_id)
			continue;
		message_ids.emplace_back(eid_t(1, pstmt.col_uint64(0)));
	}
	pstmt.finalize();
	if (!exmdb_client->delete_messages(argv[1], CP_ACP, nullptr,
	    eid_t(1, folder_id), message_ids, TRUE, &b_partial))
		return MIDB_E_MDB_DELETEMESSAGES;

	/*
	 * exmdb notifications may only arrive belatedly (or not at all),
	 * therefore we should explicitly drop the messages from midb.sqlite
	 * _now_, lest
	 *
	 * - the *same* midb client asking for a message listing after M-DELE
	 *   could see messages again that really ought to be gone
	 * - the *same* IMAP client asking for a message listing after EXPUNGE
	 *   could see messages with IMAPUIDs that were just deleted, which can
	 *   upset clients.
	 *
	 * While resynchronization can still "bring back" those messages (and
	 * break midb client expectations), resync via RSYM/RSYF is considered
	 * a debugging tool, and resync-upon-first-open of midb.sqlite is when
	 * no clients are connected.
	 */
	auto pidb_transact = gx_sql_begin(pidb->psqlite, txn_mode::write);
	if (!pidb_transact)
		return false;
	pstmt = gx_sql_prep(pidb->psqlite, "DELETE FROM messages WHERE mid_string=?");
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	for (size_t i = 3; i < argv.size(); ++i) {
		pstmt.reset();
		pstmt.bind_text(1, argv[i]);
		if (pstmt.step() != SQLITE_DONE)
			/* ignore */;
	}
	pstmt.finalize();
	if (pidb_transact.commit() != SQLITE_OK)
		/* ignore */;
	pidb.reset();

	return cmd_write(sockd, "TRUE\r\n");
}

/**
 * Duplicate a message.
 *
 * Request:
 * 	M-COPY <store-dir> <src-folder-name> <src-mid> <dst-folder-name>
 * Response:
 * 	TRUE <new-mid>
 */
static int me_mcopy(std::span<char *> argv, int sockd) try
{
	if (strlen(argv[4]) >= 1024)
		return MIDB_E_PARAMETER_ERROR;
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto src_fid = me_get_folder_id(pidb.get(), argv[2]);
	if (src_fid == 0)
		return MIDB_E_NO_FOLDER;
	auto dst_fid = me_get_folder_id(pidb.get(), argv[4]);
	if (dst_fid == 0)
		return MIDB_E_NO_FOLDER_TRYCREATE;
	/* Match this column list to ctm_field */
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT message_id, mod_time, "
	             "uid, recent, read, unsent, flagged, replied, forwarded,"
	             "deleted, received, folder_id, size, keywords FROM messages "
	             "WHERE mid_string=?");
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	sqlite3_bind_text(pstmt, 1, argv[3], -1, SQLITE_STATIC);
	if (pstmt.step() != SQLITE_ROW ||
	    pstmt.col_uint64(CTM_FOLDERID) != src_fid)
		return MIDB_E_NO_MESSAGE;
	uint64_t src_mid = pstmt.col_uint64(CTM_MSGID), message_id = 0;
	pstmt.finalize();
	if (!exmdb_client->allocate_message_id(argv[1],
	    eid_t(1, dst_fid), &message_id))
		return MIDB_E_MDB_ALLOCID;

	/*
	 * exmdb-level copy: this triggers an event and some other midb threads
	 * will instantiate the midb message (and decide mid_string)
	 */
	BOOL e_result = false;
	if (!exmdb_client->movecopy_message(argv[1], CP_UTF8, eid_t(1, src_mid),
	    eid_t(1, dst_fid), message_id,
	    false, &e_result) || !e_result)
		return MIDB_E_MDB_WRITEMESSAGE;

	pidb.reset(); /* release giant lock, let event get processed */
	std::string mid_string;
	for (unsigned int i = 0; i < 10; ++i) {
		pidb = me_get_idb(argv[1]);
		if (pidb == nullptr)
			return MIDB_E_HASHTABLE_FULL;
		pstmt = gx_sql_prep(pidb->psqlite, "SELECT mid_string FROM messages WHERE message_id=?");
		if (pstmt == nullptr)
			return MIDB_E_NO_MEMORY;
		pstmt.bind_int64(1, eid_t(message_id).gcv());
		if (pstmt.step() == SQLITE_ROW) {
			mid_string = "TRUE "s + pstmt.col_text(0) + "\r\n";
			pstmt.finalize();
			break;
		}
		pstmt.reset();
		pidb.reset();
		usleep(100000);
	}
	if (mid_string.empty())
		mid_string = "FALSE\r\n";
	return cmd_write(sockd, mid_string.c_str(), mid_string.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1486: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * Rename a folder.
 *
 * Request:
 * 	M-RENF <store-dir> <old-folder-name> <new-folder-name>
 * Response:
 * 	TRUE
 */
static int me_mrenf(std::span<char *> argv, int sockd)
{
	if (strlen(argv[3]) >= 1024 || strcmp(argv[2], argv[3]) == 0)
		return MIDB_E_PARAMETER_ERROR;
	auto decod2 = base64_decode(argv[2]);
	auto decoded_name = base64_decode(argv[3]);
	if (decoded_name.empty())
		return MIDB_E_PARAMETER_ERROR;
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	unsigned int user_id = 0;
	if (!mysql_adaptor_get_user_ids(pidb->username.c_str(), &user_id, nullptr, nullptr))
		return MIDB_E_SSGETID;
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT folder_id,"
	             " parent_fid FROM folders WHERE name=? COLLATE NOCASE");
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	pstmt.bind_text(1, decod2);
	if (pstmt.step() != SQLITE_ROW)
		return MIDB_E_NO_FOLDER;
	/*
	 * Forbid renaming from "INBOX" to something else. Technically it is
	 * permitted by IMAP, but the semantics are completely different from a
	 * rename (it is no longer a rename but a group move) and not
	 * implemented.
	 */
	auto folder_id = pstmt.col_uint64(0);
	if (folder_id == PRIVATE_FID_INBOX)
		return MIDB_E_NOTPERMITTED;
	auto parent_id = pstmt.col_uint64(1);
	pstmt.finalize();
	if (me_get_folder_id(pidb.get(), argv[3]) != 0)
		return MIDB_E_FOLDER_EXISTS;

	/* cf. mmakf for example */
	const char *ptoken = decoded_name.c_str(), *ptoken1;
	uint64_t folder_id1 = PRIVATE_FID_IPMSUBTREE;
	while ((ptoken1 = strchr(ptoken, '/')) != NULL) {
		auto parent_name = std::string_view(decoded_name.c_str(), ptoken1 - decoded_name.c_str());
		auto folder_id2 = me_get_folder_id_raw(pidb.get(), parent_name);
			if (0 == folder_id2) {
				std::string temp_name(ptoken, ptoken1 - ptoken);
				if (!cu_create_folder(argv[1],
				    user_id, eid_t(1, folder_id1),
				    temp_name.c_str(), &folder_id2))
					return MIDB_E_CREATEFOLDER;
				folder_id1 = eid_t(folder_id2).gcv();
			} else {
				folder_id1 = folder_id2;
			}
		ptoken = ptoken1 + 1;
	}
	pidb.reset();
	if (parent_id != folder_id1) {
		ec_error_t errcode = ecSuccess;
		if (!exmdb_client->movecopy_folder(argv[1], CP_ACP, false,
		    nullptr, eid_t(1, parent_id),
		    eid_t(1, folder_id),
		    eid_t(1, folder_id1),
		    ptoken, false, &errcode))
			return MIDB_E_MDB_MOVECOPY;
		if (errcode == ecDuplicateName)
			return MIDB_E_FOLDER_EXISTS;
		if (errcode != ecSuccess)
			return MIDB_E_MDB_PARTIAL;
	}

	uint64_t change_num = 0;
	if (!exmdb_client->allocate_cn(argv[1], &change_num))
		return MIDB_E_MDB_ALLOCID;
	static constexpr proptag_t tmp_proptag[] = {PR_PREDECESSOR_CHANGE_LIST};
	TPROPVAL_ARRAY propvals;
	if (!exmdb_client->get_folder_properties(argv[1], CP_ACP,
	    eid_t(1, folder_id), tmp_proptag, &propvals))
		return MIDB_E_MDB_GETFOLDERPROPS;
	auto pbin1 = propvals.get<BINARY>(PR_PREDECESSOR_CHANGE_LIST);

	auto nt_time = rop_util_current_nttime();
	TAGGED_PROPVAL propval_buff[5];
	TPROPVAL_ARRAY pset = {0, propval_buff};
	pset.emplace_back(PidTagChangeNumber, &change_num);
	auto pbin = cu_xid_to_bin({rop_util_make_user_guid(user_id), change_num});
	if (pbin == nullptr)
		return MIDB_E_NO_MEMORY;
	pset.emplace_back(PR_CHANGE_KEY, pbin);
	pset.emplace_back(PR_PREDECESSOR_CHANGE_LIST, cu_pcl_append(pbin1, pbin));
	if (propval_buff[2].pvalue == nullptr)
		return MIDB_E_NO_MEMORY;
	pset.emplace_back(PR_LAST_MODIFICATION_TIME, &nt_time);
	if (parent_id == folder_id1)
		pset.emplace_back(PR_DISPLAY_NAME, ptoken);

	PROBLEM_ARRAY problems;
	if (!exmdb_client->set_folder_properties(argv[1], CP_ACP,
	    eid_t(1, folder_id), &pset, &problems))
		return MIDB_E_MDB_SETFOLDERPROPS;
	return cmd_write(sockd, "TRUE\r\n");
}

/**
 * Create a folder.
 *
 * Request:
 * 	M-MAKF <store-dir> <folder-path>
 * folder-path: this specifies both the parent where to anchor at,
 * and the new folder's name.
 * Response:
 * 	TRUE
 */
static int me_mmakf(std::span<char *> argv, int sockd)
{
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	unsigned int user_id = 0;
	if (!mysql_adaptor_get_user_ids(pidb->username.c_str(), &user_id, nullptr, nullptr))
		return MIDB_E_SSGETID;
	auto decoded_name = base64_decode(argv[2]);
	if (decoded_name.empty())
		return MIDB_E_PARAMETER_ERROR;
	if (me_get_folder_id_raw(pidb.get(), decoded_name) != 0)
		return MIDB_E_FOLDER_EXISTS;

	/*
	 * Example:
	 * @decoded_name := A/B/C/D/E (input)
	 * @parent_name   = stepwise A, A/B, A/B/C, A/B/C/D  (path/level where to operate)
	 * @temp_name     = stepwise A, B, C, D              (parent name)
	 */
	const char *ptoken = decoded_name.c_str(), *ptoken1;
	uint64_t folder_id1 = PRIVATE_FID_IPMSUBTREE;
	while ((ptoken1 = strchr(ptoken, '/')) != NULL) {
		auto parent_name = std::string_view(decoded_name.c_str(), ptoken1 - decoded_name.c_str());
		auto folder_id2 = me_get_folder_id_raw(pidb.get(), parent_name);
			if (0 == folder_id2) {
				std::string temp_name(ptoken, ptoken1 - ptoken);
				if (!cu_create_folder(argv[1],
				    user_id, eid_t(1, folder_id1),
				    temp_name.c_str(), &folder_id2))
					return MIDB_E_CREATEFOLDER;
				folder_id1 = eid_t(folder_id2).gcv();
			} else {
				folder_id1 = folder_id2;
			}
		ptoken = ptoken1 + 1;
	}
	pidb.reset();
	uint64_t new_fid = 0;
	if (!cu_create_folder(argv[1],
	    user_id, eid_t(1, folder_id1),
	    ptoken, &new_fid) || new_fid == 0)
		return MIDB_E_CREATEFOLDER;
	return cmd_write(sockd, "TRUE\r\n");
}

/**
 * Remove a folder.
 *
 * Request:
 * 	M-REMF <store-dir> <folder-name>
 * Response:
 * 	TRUE
 */
static int me_mremf(std::span<char *> argv, int sockd)
{
	BOOL b_result;
	BOOL b_partial;
	
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (0 == folder_id) {
		pidb.reset();
		return cmd_write(sockd, "TRUE\r\n");
	}
	pidb.reset();
	if (folder_id < CUSTOM_EID_BEGIN)
		return MIDB_E_NOTPERMITTED;
	folder_id = eid_t(1, folder_id);
	if (!exmdb_client->empty_folder(argv[1], CP_ACP, nullptr, folder_id,
	    DELETE_HARD_DELETE | DEL_MESSAGES | DEL_ASSOCIATED, &b_partial) || b_partial ||
	    !exmdb_client->empty_folder(argv[1], CP_ACP, nullptr, folder_id,
	    DELETE_HARD_DELETE | DEL_FOLDERS, &b_partial) || b_partial ||
	    !exmdb_client->delete_folder(argv[1], CP_ACP, folder_id, TRUE,
	    &b_result) || !b_result)
		return MIDB_E_MDB_DELETEFOLDER;
	return cmd_write(sockd, "TRUE\r\n");
}

/**
 * Lookup UID for a message.
 *
 * Request:
 * 	P-UNID <store-dir> <folder-name> <mid>
 * Response:
 * 	TRUE <uid>
 */
static int me_punid(std::span<char *> argv, int sockd)
{
	int temp_len;
	uint32_t uid;
	char temp_buff[1024];

	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT folder_id,"
	             " uid FROM messages WHERE mid_string=?");
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	sqlite3_bind_text(pstmt, 1, argv[3], -1, SQLITE_STATIC);
	if (pstmt.step() != SQLITE_ROW ||
	    gx_sql_col_uint64(pstmt, 0) != folder_id)
		return MIDB_E_NO_MESSAGE;
	uid = sqlite3_column_int64(pstmt, 1);
	pstmt.finalize();
	pidb.reset();
	temp_len = gx_snprintf(temp_buff, std::size(temp_buff), "TRUE %u\r\n", uid);
	return cmd_write(sockd, temp_buff, temp_len);
}

/**
 * Folder summary
 *
 * Request:
 * 	P-FDDT <store-dir> <folder-name>
 * Response:
 * 	TRUE <#messages> <#recents> <#unreads> <uidvalidity> <uidnext>
 */
static int me_pfddt(std::span<char *> argv, int sockd)
{
	char temp_buff[1024];
	char sql_string[1024];
	
	auto decoded_name = base64_decode(argv[2]);
	if (decoded_name.empty())
		return MIDB_E_PARAMETER_ERROR;
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT folder_id,"
	             " uidnext FROM folders WHERE name=?");
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	pstmt.bind_text(1, decoded_name);
	if (pstmt.step() != SQLITE_ROW)
		return MIDB_E_NO_FOLDER_TRYCREATE;
	auto folder_id = pstmt.col_uint64(0);
	auto uidnext = pstmt.col_uint64(1);
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "SELECT count(message_id) "
	          "FROM messages WHERE folder_id=%llu", LLU{folder_id});
	pstmt = gx_sql_prep(pidb->psqlite, sql_string);
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	if (pstmt.step() != SQLITE_ROW)
		return MIDB_E_NO_FOLDER;
	size_t total = pstmt.col_uint64(0);
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "SELECT count(message_id) FROM "
	          "messages WHERE folder_id=%llu AND read=0", LLU{folder_id});
	pstmt = gx_sql_prep(pidb->psqlite, sql_string);
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	size_t unreads = pstmt.step() == SQLITE_ROW ? pstmt.col_uint64(0) : 0;
	pstmt.finalize();
	snprintf(sql_string, std::size(sql_string), "SELECT count(message_id) FROM"
	          " messages WHERE folder_id=%llu AND recent!=0", LLU{folder_id});
	pstmt = gx_sql_prep(pidb->psqlite, sql_string);
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	size_t recents = pstmt.step() == SQLITE_ROW ? pstmt.col_uint64(0) : 0;
	pstmt.finalize();
	pidb.reset();
	auto temp_len = gx_snprintf(temp_buff, std::size(temp_buff), "TRUE %zu %zu %zu %llu %llu\r\n",
	                total, recents, unreads, LLU{folder_id},
	                LLU{uidnext + 1});
	return cmd_write(sockd, temp_buff, temp_len);
}

/**
 * Folder aggregate octet size and \Deleted count, for the IMAP4rev2 STATUS
 * SIZE and DELETED items (computed on demand, so the common P-FDDT summary
 * path is unaffected).
 *
 * Request:
 * 	P-FDSZ <store-dir> <folder-name>
 * Response:
 * 	TRUE <total-octets> <#deleted>
 */
static int me_pfdsz(std::span<char *> argv, int sockd)
{
	char temp_buff[256], sql_string[1024];

	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER_TRYCREATE;
	snprintf(sql_string, std::size(sql_string),
	         "SELECT COALESCE(SUM(size), 0), "
	         "COUNT(CASE WHEN deleted!=0 THEN 1 END) "
	         "FROM messages WHERE folder_id=%llu", LLU{folder_id});
	auto stm = gx_sql_prep(pidb->psqlite, sql_string);
	if (stm == nullptr)
		return MIDB_E_SQLPREP;
	if (stm.step() != SQLITE_ROW)
		return MIDB_E_NO_FOLDER;
	uint64_t total_size = stm.col_uint64(0);
	size_t deleted = stm.col_uint64(1);
	stm.finalize();
	pidb.reset();
	auto temp_len = gx_snprintf(temp_buff, std::size(temp_buff),
	                "TRUE %llu %zu\r\n", LLU{total_size}, deleted);
	return cmd_write(sockd, temp_buff, temp_len);
}

/**
 * Subscribe to a folder.
 *
 * Request:
 * 	P-SUBF <store-dir> <folder-name>
 * Response:
 * 	TRUE
 */
static int me_psubf(std::span<char *> argv, int sockd)
{
	char sql_string[1024];

	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER_TRYCREATE;
	snprintf(sql_string, std::size(sql_string), "UPDATE folders SET unsub=0"
	        " WHERE folder_id=%llu", LLU{folder_id});
	auto ret = gx_sql_exec(pidb->psqlite, sql_string);
	pidb.reset();
	return cmd_write(sockd, ret == SQLITE_OK ? "TRUE\r\n" : "FALSE\r\n");
}

/**
 * Unsubscribe from a folder.
 *
 * Request:
 * 	P-UNSF <store-dir> <folder-name>
 * Response:
 * 	TRUE
 */
static int me_punsf(std::span<char *> argv, int sockd)
{
	char sql_string[1024];

	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	snprintf(sql_string, std::size(sql_string), "UPDATE folders SET unsub=1"
	        " WHERE folder_id=%llu", LLU{folder_id});
	auto ret = gx_sql_exec(pidb->psqlite, sql_string);
	pidb.reset();
	return cmd_write(sockd, ret == SQLITE_OK ? "TRUE\r\n" : "FALSE\r\n");
}

/**
 * List folders subscribed to.
 *
 * Request:
 * 	P-SUBL <store-dir>
 * Response:
 * 	TRUE <#folders>
 * 	<folder-id> <folder-name>  // repeat x #folders
 */
static int me_psubl(std::span<char *> argv, int sockd) try
{
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT folder_id, name FROM folders"
	             " WHERE unsub=0 AND name IS NOT NULL");
	if (pstmt == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	size_t count = 0;
	std::string rsp;
	rsp.reserve(65536);
	for (; pstmt.step() == SQLITE_ROW; ++count)
		rsp += std::to_string(pstmt.col_uint64(0)) + " " +
		       base64_encode(znul(pstmt.col_text(1))) + "\r\n"s;
	pstmt.finalize();
	pidb.reset();
	rsp.insert(0, "TRUE " + std::to_string(count) + "\r\n");
	return cmd_write(sockd, rsp.c_str(), rsp.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2532: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

namespace {

struct simu_node {
	uint32_t uid;
	unsigned int size;
	std::string flags, mid_string, keywords;
};

}

static int simu_query(IDB_ITEM *pidb, const char *sql_string,
    size_t total_mail, std::vector<simu_node> &temp_list) try
{
	auto pstmt = gx_sql_prep(pidb->psqlite, sql_string);
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	while (pstmt.step() == SQLITE_ROW) {
		simu_node sn;
		sn.mid_string = pstmt.col_text(1);
		sn.uid = pstmt.col_int64(2);
		sn.flags = "(";
		if (pstmt.col_int64(3) != 0)
			sn.flags += midb_flag::answered;
		if (pstmt.col_int64(4) != 0)
			sn.flags += midb_flag::unsent;
		if (pstmt.col_int64(5) != 0)
			sn.flags += midb_flag::flagged;
		if (pstmt.col_int64(6) != 0)
			sn.flags += midb_flag::deleted;
		if (pstmt.col_int64(7) != 0)
			sn.flags += midb_flag::seen;
		if (pstmt.col_int64(8) != 0)
			sn.flags += midb_flag::recent;
		if (pstmt.col_int64(9) != 0)
			sn.flags += midb_flag::forwarded;
		sn.flags += ')';
		sn.size = pstmt.col_uint64(10);
		sn.keywords = znul(pstmt.col_text(11));
		temp_list.emplace_back(std::move(sn));
	}
	return 0;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2417: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * Give summary of messages present in folder (via IMAP UID)
 *
 * Request:
 * 	P-SIMU <store-dir> <folder-name> <uid(min)> <uid(max)>
 * Response:
 * 	TRUE <#msgcount>
 * 	- <midstr> <uid> <flags> <size> <base64(keywords)>  // repeat x #msgcount
 *
 * The keyword field is always present (possibly empty), so each line has a
 * fixed count of six space-separated fields.
 *
 * midb_agent:list_mail [POP3 logic] uses midstr and size.
 * midb_agent:fetch_simple_uid [IMAP logic] uses midstr, uid, flags, keywords.
 */
static int me_psimu(std::span<char *> argv, int sockd) try
{
	/*
	 * Avoid generating absurd amounts of kw data. Clients have sanity
	 * limits of their own and would just reject overly long lines.
	 */
	static constexpr size_t MAX_KEYWORD_FIELD = 8U * 1024;

	int total_mail = 0;
	seq_node::value_type first = strtol(argv[3], nullptr, 0), last = strtol(argv[4], nullptr, 0);
	if (first < 1 && first != SEQ_STAR)
		return MIDB_E_PARAMETER_ERROR;
	if (last < 1 && last != SEQ_STAR)
		return MIDB_E_PARAMETER_ERROR;
	if (first != SEQ_STAR && last != SEQ_STAR && last < first)
		std::swap(first, last);
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER_TRYCREATE;

	std::string qstr;
	if (first == SEQ_STAR && last == SEQ_STAR)
		/* "MAX:MAX" */
		qstr = "SELECT 0, mid_string, uid, replied, unsent, flagged,"
		       " deleted, read, recent, forwarded, size, keywords"
		       " FROM messages WHERE folder_id=" + std::to_string(folder_id) +
		       " ORDER BY uid DESC LIMIT 1";
	else if (first == SEQ_STAR)
		/* "MAX:99" */
		qstr = fmt::format("SELECT 0, mid_string, uid, replied, unsent, "
		       "flagged, deleted, read, recent, forwarded, size, keywords "
		       "FROM messages WHERE folder_id={} AND uid<={} "
		       "ORDER BY uid DESC LIMIT 1", folder_id, last);
	else if (last == SEQ_STAR)
		/* "99:MAX" */
		qstr = fmt::format("SELECT 0, mid_string, uid, replied, unsent, "
		       "flagged, deleted, read, recent, forwarded, size, keywords "
		       "FROM messages WHERE folder_id={} AND uid>={} ORDER BY uid",
		       folder_id, first);
	else
		qstr = fmt::format("SELECT 0, mid_string, uid, replied, unsent, "
		       "flagged, deleted, read, recent, forwarded, size, keywords "
		       "FROM messages WHERE folder_id={} AND uid>={} AND uid<={} "
		       "ORDER BY uid", folder_id, first, last);

	std::vector<simu_node> temp_list;
	auto iret = simu_query(pidb.get(), qstr.c_str(), total_mail, temp_list);
	if (iret != 0)
		return iret;
	if (temp_list.size() == 0 && (first == SEQ_STAR || last == SEQ_STAR)) {
		/*
		 * RFC 3501: "a UID range of 559:* always includes the UID of
		 * the last message in the mailbox, even if 559 is higher than
		 * any assigned UID value".
		 */
		qstr = "SELECT 0, mid_string, uid, replied, unsent, flagged,"
		       " deleted, read, recent, forwarded, size, keywords"
		       " FROM messages WHERE folder_id=" + std::to_string(folder_id) +
		       " ORDER BY uid DESC LIMIT 1";
		iret = simu_query(pidb.get(), qstr.c_str(), total_mail, temp_list);
		if (iret != 0)
			return iret;
	}

	std::string rsp;
	rsp.reserve(65536);
	rsp += "TRUE " + std::to_string(temp_list.size()) + "\r\n";
	for (const auto &sn : temp_list) {
		auto kw = base64_encode(sn.keywords);
		if (kw.size() > MAX_KEYWORD_FIELD) {
			mlog(LV_WARN, "W-2408: %s:%s: Keyword set of %zu bytes exceeds "
				"the P-SIMU line budget. No keywords will be reported.",
				argv[1], sn.mid_string.c_str(), sn.keywords.size());
			kw.clear();
		}
		rsp += fmt::format("- {} {} {} {} {}\r\n", sn.mid_string, sn.uid,
		       sn.flags, sn.size, kw);
		if (rsp.size() < rsp.capacity() / 2)
			continue;
		auto ret = cmd_write(sockd, rsp.c_str(), rsp.size());
		if (ret != 0)
			return ret;
		rsp.clear();
	}
	pidb.reset();
	return cmd_write(sockd, rsp.c_str(), rsp.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1204: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * List \Deleted-flagged mails
 *
 * Request:
 * 	P-DELL <dir> <folder-name>
 * Response:
 * 	TRUE <#messages>
 * 	- <mid> <uid>  // repeat x #messages
 */
static int me_pdell(std::span<char *> argv, int sockd) try
{
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	auto qstr = "SELECT count(message_id) FROM messages WHERE folder_id=" +
	            std::to_string(folder_id) + " AND deleted=1";
	auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	if (pstmt.step() != SQLITE_ROW)
		return MIDB_E_NO_FOLDER;
	size_t length = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();
	qstr = "SELECT mid_string, uid FROM messages WHERE folder_id=" +
	       std::to_string(folder_id) + " AND deleted=1 ORDER BY uid";
	pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;

	std::string rsp;
	rsp.reserve(65536);
	rsp += "TRUE " + std::to_string(length) + "\r\n";
	while (pstmt.step() == SQLITE_ROW) {
		auto mid_string = pstmt.col_text(0);
		uint32_t uid = pstmt.col_uint64(1);
		rsp += fmt::format("- {} {}\r\n", mid_string, uid);
		if (rsp.size() < rsp.capacity() / 2)
			continue;
		auto ret = cmd_write(sockd, rsp.c_str(), rsp.size());
		if (ret != 0)
			return ret;
		rsp.clear();
	}
	pstmt.finalize();
	pidb.reset();
	return cmd_write(sockd, rsp.c_str(), rsp.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2533: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

static int dtlu_query(IDB_ITEM *pidb, const char *sql_string,
    size_t total_mail, std::vector<std::string> &temp_list)
{
	auto pstmt = gx_sql_prep(pidb->psqlite, sql_string);
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	while (pstmt.step() == SQLITE_ROW)
		temp_list.emplace_back(pstmt.col_text(0));
	return 0;
}

/**
 * Fetch detail (via IMAP UID)
 *
 * Request:
 * 	P-DTLU <store-dir> <folder-name> <1-based imapuid(min)> <1-based imapuid(max)>
 * Response:
 * 	TRUE <#messages>
 * 	- <digest>  // repeat x #messages
 */
static int me_pdtlu(std::span<char *> argv, int sockd) try
{
	int total_mail = 0;
	char sql_string[1024];
	
	seq_node::value_type first = strtol(argv[3], nullptr, 0), last = strtol(argv[4], nullptr, 0);
	if (first < 1 && first != SEQ_STAR)
		return MIDB_E_PARAMETER_ERROR;
	if (last < 1 && last != SEQ_STAR)
		return MIDB_E_PARAMETER_ERROR;
	if (first != SEQ_STAR && last != SEQ_STAR && last < first)
		std::swap(first, last);
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	/* UNSET always means MAX, never MIN */
	if (first == SEQ_STAR && last == SEQ_STAR)
		snprintf(sql_string, std::size(sql_string), "SELECT mid_string"
		         " FROM messages WHERE folder_id=%llu ORDER BY uid DESC LIMIT 1",
		         LLU{folder_id});
	else if (first == SEQ_STAR)
		snprintf(sql_string, std::size(sql_string), "SELECT mid_string "
		         "FROM messages WHERE folder_id=%llu AND uid<=%u "
		         " ORDER BY uid DESC LIMIT 1", LLU{folder_id}, last);
	else if (last == SEQ_STAR)
		snprintf(sql_string, std::size(sql_string), "SELECT mid_string "
		         "FROM messages WHERE folder_id=%llu AND uid>=%u"
		         " ORDER BY uid", LLU{folder_id}, first);
	else if (last == first)
		snprintf(sql_string, std::size(sql_string), "SELECT mid_string "
		         "FROM messages WHERE folder_id=%llu AND uid=%u",
		         LLU{folder_id}, first);
	else
		snprintf(sql_string, std::size(sql_string), "SELECT mid_string "
		         "FROM messages WHERE folder_id=%llu AND uid>=%u AND"
		         " uid<=%u ORDER BY uid", LLU{folder_id}, first, last);

	std::vector<std::string> temp_list;
	auto iret = dtlu_query(pidb.get(), sql_string, total_mail, temp_list);
	if (iret != 0)
		return iret;
	if (temp_list.empty() && (first == SEQ_STAR || last == SEQ_STAR)) {
		/* Rerun like in pshru */
		snprintf(sql_string, std::size(sql_string), "SELECT mid_string"
		         " FROM messages WHERE folder_id=%llu ORDER BY uid"
		         " DESC LIMIT 1", LLU{folder_id});
		iret = dtlu_query(pidb.get(), sql_string, total_mail, temp_list);
		if (iret != 0)
			return iret;
	}

	char temp_buff[32];
	auto temp_len = gx_snprintf(temp_buff, std::size(temp_buff),
	                "TRUE %zu\r\n", temp_list.size());
	auto ret = cmd_write(sockd, temp_buff, temp_len);
	if (ret != 0)
		return ret;
	for (const auto &dt : temp_list) {
		Json::Value digest;
		if (me_get_digest(pidb->psqlite, dt.c_str(), digest) == 0)
			digest = Json::objectValue;
		auto djson = json_to_str(digest);
		djson.insert(0, "- ", 2);
		djson.append("\r\n", 2);
		ret = cmd_write(sockd, djson.c_str(), djson.size());
		if (ret != 0)
			return ret;
	}
	return 0;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1210: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

static std::string flags_rn(sqlite3 *db, uint64_t gcv)
{
	auto qstr = "SELECT replied,unsent,flagged,forwarded,deleted,read,recent "
	            "FROM messages WHERE message_id=" + std::to_string(gcv);
	auto stm = gx_sql_prep(db, qstr.c_str());
	std::string out = "TRUE -\r\n";
	if (stm == nullptr || stm.step() != SQLITE_ROW)
		return out;
	out.resize(6);
	out.back() = '(';
	if (stm.col_uint64(0)) out += midb_flag::answered;
	if (stm.col_uint64(1)) out += midb_flag::unsent;
	if (stm.col_uint64(2)) out += midb_flag::flagged;
	if (stm.col_uint64(3)) out += midb_flag::forwarded;
	if (stm.col_uint64(4)) out += midb_flag::deleted;
	if (stm.col_uint64(5)) out += midb_flag::seen;
	if (stm.col_uint64(6)) out += midb_flag::recent;
	out += ")\r\n";
	return out;
}

/* Used for setting a single uint32 property */
static int me_set_u32(const char *dir, uint64_t msg_id, proptag_t tag,
    uint32_t new_value)
{
	const TAGGED_PROPVAL tp[] = {{tag, &new_value}};
	const TPROPVAL_ARRAY ta = {std::size(tp), deconst(tp)};
	PROBLEM_ARRAY problems{};
	if (!exmdb_client->set_message_properties(dir,
	    nullptr, CP_ACP, eid_t(1, msg_id),
	    &ta, &problems))
		return MIDB_E_MDB_SETMSGPROPS;
	return 0;
}

/**
 * Set flags on message. For (S)een and (U)nsent, exmdb is contacted(!), which
 * is different from GFLG.
 *
 * Request:
 * 	P-SFLG <store-dir> <folder-name> <mid> <flags>
 * Response:
 * 	TRUE
 */
static int me_psflg(std::span<char *> argv, int sockd) try
{
	uint64_t read_cn;
	uint64_t message_id;
	PROBLEM_ARRAY problems;

	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT message_id,"
	             " folder_id FROM messages WHERE mid_string=?");
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	sqlite3_bind_text(pstmt, 1, argv[3], -1, SQLITE_STATIC);
	if (SQLITE_ROW != pstmt.step() ||
	    gx_sql_col_uint64(pstmt, 1) != folder_id)
		return MIDB_E_NO_MESSAGE;
	message_id = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();

	/*
	 * The backnotification (msg_modified) arrives belatedly, so we UPDATE
	 * the table here already.
	 * (This does not integrate with msg_added at all. If msg_added arrives
	 * belatedly, UPDATE will update 0 rows.)
	 */
	std::string qstr = "UPDATE messages SET ";
	bool set_answered  = strchr(argv[4], midb_flag::answered)  != nullptr;
	bool set_unsent    = strchr(argv[4], midb_flag::unsent)    != nullptr;
	bool set_flagged   = strchr(argv[4], midb_flag::flagged)   != nullptr;
	bool set_forwarded = strchr(argv[4], midb_flag::forwarded) != nullptr;
	bool set_deleted   = strchr(argv[4], midb_flag::deleted)   != nullptr;
	bool set_seen      = strchr(argv[4], midb_flag::seen)      != nullptr;
	bool set_recent    = strchr(argv[4], midb_flag::recent)    != nullptr;
	if (set_answered)  qstr += "replied=1,";
	if (set_unsent)    qstr += "unsent=1,";
	if (set_flagged)   qstr += "flagged=1,";
	if (set_forwarded) qstr += "forwarded=1,";
	if (set_deleted)   qstr += "deleted=1,";
	if (set_seen)      qstr += "read=1,";
	if (set_recent)    qstr += "recent=1,";
	if (qstr.back() == ',') {
		qstr.pop_back();
		qstr += " WHERE message_id=" + std::to_string(message_id);
		if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
			return MIDB_E_DISK_ERROR;
	}

	static constexpr proptag_t mftags[] = {
		PR_MESSAGE_FLAGS, PR_MSG_STATUS, PR_ICON_INDEX,
		PR_FLAG_STATUS, PR_FOLLOWUP_ICON,
	};
	TPROPVAL_ARRAY propvals{};
	if (!exmdb_client->get_message_properties(argv[1], NULL,
	    CP_ACP, eid_t(1, message_id),
	    mftags, &propvals))
		return MIDB_E_MDB_GETMSGPROPS;
	uint32_t message_flags = 0, msg_status = 0, icon_index = 0;
	uint32_t flag_status = 0, followup_icon = 0;
	if (auto p = propvals.get<const uint32_t>(PR_MESSAGE_FLAGS); p != nullptr)
		message_flags = *p;
	else
		return MIDB_E_MDB_GETMSGPROPS;
	if (auto p = propvals.get<const uint32_t>(PR_MSG_STATUS); p != nullptr)
		msg_status = *p;
	if (auto p = propvals.get<const uint32_t>(PR_ICON_INDEX); p != nullptr)
		icon_index = *p;
	if (auto p = propvals.get<const uint32_t>(PR_FLAG_STATUS); p != nullptr)
		flag_status = *p;
	if (auto p = propvals.get<const uint32_t>(PR_FOLLOWUP_ICON); p != nullptr)
		followup_icon = *p;

	/*
	 * \Answered:
	 * PR_MSG_STATUS |= MSGSTATUS_ANSWERED
	 * PR_ICON_INDEX = MAIL_ICON_REPLIED
	 *
	 * \Flagged:
	 * PR_MSG_STATUS |= MSGSTATUS_TAGGED
	 * PR_TODO_ITEM_FLAGS |= (f&MSGFLAG_UNSENT) ? TDIP_ActiveRecip : TDIP_Active
	 * PR_FLAG_STATUS = 2
	 * PR_FOLLOWUP_ICON = 6
	 * PidLidTaskStatus = tsvNotStarted
	 * PidLidFlagRequest = "Follow up"
	 * PidLidPercentComplete = 0
	 * PidLidTaskComplete = false
	 * PidLidToDoTitle = {PR_SUBJECT}
	 * PidLidValidFlagStringProof = {current time}
	 *
	 * \Deleted:
	 * PR_MSG_STATUS |= MSGSTATUS_DELETED
	 *
	 * \Draft:
	 * PR_MESSAGE_FLAGS |= MSGFLAG_UNSENT;
	 *
	 * $MDNSent:
	 * PR_MSG_STATUS |= MSGSTATUS_MDNSENT;
	 *
	 * $Forwarded not supported
	 * \Recent not supported
	 */
	if (set_unsent && !(message_flags & MSGFLAG_UNSENT)) {
		message_flags |= MSGFLAG_UNSENT;
		auto ret = me_set_u32(argv[1], message_id, PR_MESSAGE_FLAGS, message_flags);
		if (ret != 0)
			return ret;
	}
	if (set_answered && (icon_index != MAIL_ICON_REPLIED ||
	    !(msg_status & MSGSTATUS_ANSWERED))) {
		/*
		 * OL overwrites whatever icon was there before, e.g. in case a
		 * replied mail was later forwarded. So we do the same.
		 */
		icon_index = MAIL_ICON_REPLIED;
		msg_status |= MSGSTATUS_ANSWERED;
		const TAGGED_PROPVAL tp[] = {
			{PR_ICON_INDEX, &icon_index},
			{PR_MSG_STATUS, &msg_status},
		};
		const TPROPVAL_ARRAY ta = {std::size(tp), deconst(tp)};
		if (!exmdb_client->set_message_properties(argv[1],
		    nullptr, CP_ACP, eid_t(1, message_id),
		    &ta, &problems))
			return MIDB_E_MDB_SETMSGPROPS;
	}
	if (set_forwarded && icon_index != MAIL_ICON_FORWARDED) {
		icon_index = MAIL_ICON_FORWARDED;
		auto ret = me_set_u32(argv[1], message_id, PR_ICON_INDEX, icon_index);
		if (ret != 0)
			return ret;
	}
	if (set_flagged && (!(msg_status & MSGSTATUS_TAGGED) ||
	    flag_status == 0 || followup_icon == olNoFlagIcon)) {
		/* Keep e.g. flag_status=followupComplete, followup_icon=olGreenFlagIcon */
		if (flag_status == 0)
			flag_status = followupFlagged;
		if (followup_icon == olNoFlagIcon)
			followup_icon = olRedFlagIcon;
		msg_status |= MSGSTATUS_TAGGED;
		const TAGGED_PROPVAL tp[] = {
			{PR_FLAG_STATUS, &flag_status},
			{PR_FOLLOWUP_ICON, &followup_icon},
			{PR_MSG_STATUS, &msg_status},
		};
		const TPROPVAL_ARRAY ta = {std::size(tp), deconst(tp)};
		if (!exmdb_client->set_message_properties(argv[1],
		    nullptr, CP_ACP, eid_t(1, message_id),
		    &ta, &problems))
			return MIDB_E_MDB_SETMSGPROPS;
	}
	if (set_seen && !(message_flags & MSGFLAG_READ) &&
	    !exmdb_client->set_message_read_state(argv[1], nullptr,
	    eid_t(1, message_id), 1, &read_cn))
		return MIDB_E_MDB_SETMSGRD;
	if (set_deleted && !(msg_status & MSGSTATUS_DELMARKED)) {
		msg_status |= MSGSTATUS_DELMARKED;
		auto ret = me_set_u32(argv[1], message_id, PR_MSG_STATUS, msg_status);
		if (ret != 0)
			return ret;
	}
	auto new_flags = flags_rn(pidb->psqlite, message_id);
	pidb.reset();
	return cmd_write(sockd, new_flags.c_str(), new_flags.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1751: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * Remove flags on message. Flags (S)een and (U)nsent trigger contact to exmdb.
 *
 * Request:
 * 	P-RFLG <store-dir> <folder-name> <mid> <flags>
 * Response:
 * 	TRUE
 */
static int me_prflg(std::span<char *> argv, int sockd) try
{
	uint64_t read_cn;
	uint64_t message_id;
	PROBLEM_ARRAY problems;

	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT message_id,"
	             " folder_id FROM messages WHERE mid_string=?");
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	sqlite3_bind_text(pstmt, 1, argv[3], -1, SQLITE_STATIC);
	if (SQLITE_ROW != pstmt.step() ||
	    gx_sql_col_uint64(pstmt, 1) != folder_id)
		return MIDB_E_NO_MESSAGE;
	message_id = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();

	std::string qstr = "UPDATE messages SET ";
	bool set_answered  = strchr(argv[4], midb_flag::answered)  != nullptr;
	bool set_unsent    = strchr(argv[4], midb_flag::unsent)    != nullptr;
	bool set_flagged   = strchr(argv[4], midb_flag::flagged)   != nullptr;
	bool set_forwarded = strchr(argv[4], midb_flag::forwarded) != nullptr;
	bool set_deleted   = strchr(argv[4], midb_flag::deleted)   != nullptr;
	bool set_seen      = strchr(argv[4], midb_flag::seen)      != nullptr;
	bool set_recent    = strchr(argv[4], midb_flag::recent)    != nullptr;
	if (set_answered)  qstr += "replied=0,";
	if (set_unsent)    qstr += "unsent=0,";
	if (set_flagged)   qstr += "flagged=0,";
	if (set_forwarded) qstr += "forwarded=0,";
	if (set_deleted)   qstr += "deleted=0,";
	if (set_seen)      qstr += "read=0,";
	if (set_recent)    qstr += "recent=0,";
	if (qstr.back() == ',') {
		qstr.pop_back();
		qstr += " WHERE message_id=" + std::to_string(message_id);
		if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
			return MIDB_E_DISK_ERROR;
	}

	static constexpr proptag_t mftags[] = {
		PR_MESSAGE_FLAGS, PR_MSG_STATUS, PR_ICON_INDEX,
		PR_FLAG_STATUS, PR_FOLLOWUP_ICON,
	};
	TPROPVAL_ARRAY propvals{};
	if (!exmdb_client->get_message_properties(argv[1], nullptr,
	    CP_ACP, eid_t(1, message_id),
	    mftags, &propvals) || propvals.count == 0)
		return MIDB_E_MDB_GETMSGPROPS;
	uint32_t message_flags = 0, msg_status = 0, icon_index = 0;
	uint32_t flag_status = 0, followup_icon = 0;
	if (auto p = propvals.get<const uint32_t>(PR_MESSAGE_FLAGS); p != nullptr)
		message_flags = *p;
	else
		return MIDB_E_MDB_GETMSGPROPS;
	if (auto p = propvals.get<const uint32_t>(PR_MSG_STATUS); p != nullptr)
		msg_status = *p;
	if (auto p = propvals.get<const uint32_t>(PR_ICON_INDEX); p != nullptr)
		icon_index = *p;
	if (auto p = propvals.get<const uint32_t>(PR_FLAG_STATUS); p != nullptr)
		flag_status = *p;
	if (auto p = propvals.get<const uint32_t>(PR_FOLLOWUP_ICON); p != nullptr)
		followup_icon = *p;

	/*
	 * \Answer:
	 * PR_MSG_STATUS &= ~MSGSTATUS_ANSWERED
	 * PR_ICON_INDEX untouched
	 *
	 * \Flagged:
	 * PR_MSG_STATUS &= ~MSGSTATUS_TAGGED
	 * PR_TODO_ITEM_FLAGS = TDIP_None
	 * Removes PR_FLAG_STATUS, PR_FOLLOWUP_ICON, PidLidTaskStatus,
	 * PidLidFlagRequest, PidLidPercentComplete, PidLidTaskComplete,
	 * PidLidToDoTitle
	 *
	 * \Deleted:
	 * PR_MSGFLAG_STATUS &= ~MSGSTATUS_DELETED
	 *
	 * \Draft:
	 * PR_MESSAGE_FLAGS &= ~MSGFLAG_UNSENT;
	 *
	 * $MDNSent:
	 * PR_MSG_STATUS &= ~MSGSTATUS_MDNSENT;
	 */
	if (set_unsent && message_flags & MSGFLAG_UNSENT) {
		message_flags &= ~MSGFLAG_UNSENT;
		auto ret = me_set_u32(argv[1], message_id, PR_MESSAGE_FLAGS, message_flags);
		if (ret != 0)
			return ret;
	}
	if (set_answered && msg_status & MSGSTATUS_ANSWERED) {
		msg_status &= ~MSGSTATUS_ANSWERED;
		auto ret = me_set_u32(argv[1], message_id, PR_MSG_STATUS, msg_status);
		if (ret != 0)
			return ret;
	}
	if (set_answered && icon_index == MAIL_ICON_REPLIED) {
		static constexpr proptag_t proptags_1[] = {PR_ICON_INDEX};
		if (!exmdb_client->remove_message_properties(argv[1], CP_ACP,
		    eid_t(1, message_id), proptags_1))
			return MIDB_E_MDB_SETMSGPROPS;
	}
	if (set_forwarded && icon_index == MAIL_ICON_FORWARDED) {
		static constexpr proptag_t proptags_1[] = {PR_ICON_INDEX};
		if (!exmdb_client->remove_message_properties(argv[1], CP_ACP,
		    eid_t(1, message_id), proptags_1))
			return MIDB_E_MDB_SETMSGPROPS;
	}
	if (set_flagged && ((msg_status & MSGSTATUS_TAGGED) ||
	    flag_status == followupFlagged)) {
		msg_status &= ~MSGSTATUS_TAGGED;
		/* Leave followupComplete states intact */
		if (flag_status != followupComplete) {
			flag_status = 0;
			followup_icon = olNoFlagIcon;
		}
		const TAGGED_PROPVAL tp[] = {
			{PR_FLAG_STATUS, &flag_status},
			{PR_FOLLOWUP_ICON, &followup_icon},
			{PR_MSG_STATUS, &msg_status},
		};
		const TPROPVAL_ARRAY ta = {std::size(tp), deconst(tp)};
		if (!exmdb_client->set_message_properties(argv[1],
		    nullptr, CP_ACP, eid_t(1, message_id),
		    &ta, &problems))
			return MIDB_E_MDB_SETMSGPROPS;
	}
	if (set_seen && (message_flags & MSGFLAG_READ) &&
	    !exmdb_client->set_message_read_state(argv[1], nullptr,
	    eid_t(1, message_id), 0, &read_cn))
		return MIDB_E_MDB_SETMSGRD;
	if (set_deleted && msg_status & MSGSTATUS_DELMARKED) {
		msg_status &= ~MSGSTATUS_DELMARKED;
		auto ret = me_set_u32(argv[1], message_id, PR_MSG_STATUS, msg_status);
		if (ret != 0)
			return ret;
	}
	auto new_flags = flags_rn(pidb->psqlite, message_id);
	pidb.reset();
	return cmd_write(sockd, new_flags.c_str(), new_flags.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2342: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

static int me_set_categories(const char *dir, uint64_t msg_id,
    std::vector<std::string> &&vec)
{
	const PROPERTY_NAME kw_name[] = {{MNID_STRING, PS_PUBLIC_STRINGS, 0, deconst("Keywords")}};
	PROPID_ARRAY kw_rsp{};
	if (!exmdb_client->get_named_propids(dir, TRUE, kw_name, &kw_rsp) ||
	    kw_rsp.size() != std::size(kw_name) || kw_rsp[0] == 0)
		return MIDB_E_MDB_SETMSGPROPS;
	const proptag_t tags[] = {PROP_TAG(PT_MV_UNICODE, kw_rsp[0])};
	if (vec.empty()) {
		if (!exmdb_client->remove_message_properties(dir, CP_ACP,
		    eid_t(1, msg_id), tags))
			return MIDB_E_MDB_SETMSGPROPS;
		return MIDB_I_SUCCESS;
	}

	std::vector<char *> ptrs;
	for (auto &k : vec)
		ptrs.emplace_back(k.data());
	STRING_ARRAY sa = {static_cast<uint32_t>(ptrs.size()), ptrs.data()};
	const TAGGED_PROPVAL tp[] = {{tags[0], deconst(&sa)}};
	const TPROPVAL_ARRAY ta = {std::size(tp), deconst(tp)};
	PROBLEM_ARRAY problems;
	if (!exmdb_client->set_message_properties(dir, nullptr,
	    CP_ACP, eid_t(1, msg_id), &ta, &problems))
		return MIDB_E_MDB_SETMSGPROPS;
	return MIDB_I_SUCCESS;
}

/**
 * Atoms are a lossy rendering of category names, so keep the spelling of
 * categories that are already on the message.
 */
static std::vector<std::string> me_kw_to_categories(IDB_ITEM *pidb,
    const char *dir, uint64_t msg_id, const std::string &keywords)
{
	auto vec = gx_split_ws(keywords);
	std::vector<std::string> out;
	propid_t kw_propid = 0;
	TPROPVAL_ARRAY propvals;
	const STRING_ARRAY *sa = nullptr;
	if (!vec.empty() && me_get_kw_propid(pidb, dir, kw_propid) &&
	    kw_propid != 0) {
		const proptag_t tags[] = {PROP_TAG(PT_MV_UNICODE, kw_propid)};
		if (exmdb_client->get_message_properties(dir, nullptr, CP_ACP,
		    eid_t(1, msg_id), tags, &propvals))
			sa = propvals.get<const STRING_ARRAY>(tags[0]);
	}
	for (auto &atom : vec) {
		for (size_t i = 0; sa != nullptr && i < sa->count; ++i) {
			std::string san = sa->ppstr[i];
			std::replace_if(san.begin(), san.end(), atom_special, '_');
			if (strcasecmp(san.c_str(), atom.c_str()) == 0) {
				atom = sa->ppstr[i];
				break;
			}
		}
		if (!ct_contains(out, atom))
			out.emplace_back(std::move(atom));
	}
	return out;
}

/**
 * Set the custom IMAP keywords (MAPI categories, PidNameKeywords) on a
 * message. The keyword set passed in fully replaces any prior set. The caller
 * is responsible for computing the result set for any +/- operations it
 * effectively wants to do.
 *
 * Request:
 * 	M-SKWD <store-dir> <folder-name> <mid> <base64(keywords)>
 * Response:
 * 	TRUE
 */
static int me_mskwd(std::span<char *> argv, int sockd) try
{
	/*
	 * An empty keyword set can be used to clear the set. Because
	 * base64_encode("") is a zero-length string, the parser rightfully
	 * sees the line as 4 args and some excess whitespace.
	 */
	std::string keywords;
	if (argv.size() >= 5)
		keywords = base64_decode(argv[4]);
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;

	/* This exists to save a roundtrip to istore when the value does not change */
	auto stm = gx_sql_prep(pidb->psqlite, "SELECT message_id,"
	           " folder_id, keywords FROM messages WHERE mid_string=?");
	if (stm == nullptr)
		return MIDB_E_SQLPREP;
	stm.bind_text(1, argv[3]);
	if (stm.step() != SQLITE_ROW || stm.col_uint64(1) != folder_id)
		return MIDB_E_NO_MESSAGE;
	uint64_t msg_id = stm.col_uint64(0);
	std::string old_kw = znul(stm.col_text(2));
	stm.finalize();
	if (old_kw == keywords)
		return cmd_write(sockd, "TRUE\r\n");

	/*
	 * Send changes to the information store first. It is the "source of
	 * truth". Only once that succeeds is the midb column refreshed, so
	 * that a change notification re-syncing from exmdb in between cannot
	 * resurrect the prior keyword set.
	 */
	auto err = me_set_categories(argv[1], msg_id,
	           me_kw_to_categories(pidb.get(), argv[1], msg_id, keywords));
	if (err != MIDB_I_SUCCESS)
		return err;

	/* exmdb committed; now refresh the midb cache column. */
	stm = gx_sql_prep(pidb->psqlite, "UPDATE messages"
	      " SET keywords=? WHERE mid_string=?");
	if (stm == nullptr)
		return MIDB_E_SQLPREP;
	stm.bind_text(1, keywords);
	stm.bind_text(2, argv[3]);
	if (stm.step() != SQLITE_DONE)
		return MIDB_E_DISK_ERROR;
	stm.finalize();
	pidb.reset();
	return cmd_write(sockd, "TRUE\r\n");
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2172: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * Get flags on message from midb.sqlite without contacting exmdb.
 * You better hope that the change notification socket is working,
 * because otherwise changes from SFLG/RFLG won't be visible.
 *
 * Request:
 * 	P-GFLG <store-dir> <folder-name> <mid>
 * Response:
 * 	TRUE <flags>
 *
 * Flags: e.g. Answered(A), Unsent(U), Flagged(F), Deleted(D), Read/Seen(S),
 * Recent(R), Forwarded(W)
 */
static int me_pgflg(std::span<char *> argv, int sockd) try
{
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT folder_id, recent, "
	             "read, unsent, flagged, replied, forwarded, deleted, keywords "
	             "FROM messages WHERE mid_string=?");
	if (pstmt == nullptr)
		return MIDB_E_SQLPREP;
	sqlite3_bind_text(pstmt, 1, argv[3], -1, SQLITE_STATIC);
	if (SQLITE_ROW != pstmt.step() ||
	    gx_sql_col_uint64(pstmt, 0) != folder_id)
		return MIDB_E_NO_MESSAGE;
	std::string ans = "TRUE (";
	if (pstmt.col_int64(5) != 0) ans += midb_flag::answered;
	if (pstmt.col_int64(3) != 0) ans += midb_flag::unsent;
	if (pstmt.col_int64(4) != 0) ans += midb_flag::flagged;
	if (pstmt.col_int64(6) != 0) ans += midb_flag::forwarded;
	if (pstmt.col_int64(7) != 0) ans += midb_flag::deleted;
	if (pstmt.col_int64(2) != 0) ans += midb_flag::seen;
	if (pstmt.col_int64(1) != 0) ans += midb_flag::recent;
	ans += ")";
	/*
	 * Append the custom keywords base64-encoded after the flag group so
	 * the caller can report a consistent flag set (incl. keywords) in
	 * async FETCH notifications. base64 may contain flag letters, so it
	 * must stay outside the parentheses the flag parser scans.
	 */
	std::string kw = znul(pstmt.col_text(8));
	if (!kw.empty())
		ans += " " + base64_encode(kw);
	/*
	 * If the response line is extended in the future by more data items,
	 * we will have to either shift keywords to the back, or emit `=`
	 * (illegal encoding that leads to nothing when using error-ignoring
	 * forms of the decoder).
	 */
	pstmt.finalize();
	pidb.reset();
	ans += "\r\n";
	return cmd_write(sockd, ans.c_str(), ans.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2419: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * List the distinct custom keywords present across all messages in a folder.
 *
 * Request:
 * 	P-KWLS <store-dir> <folder-name>
 * Response:
 * 	TRUE[ <base64(keyword)>]...
 */
static int me_pkwls(std::span<char *> argv, int sockd) try
{
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	auto stm = gx_sql_prep(pidb->psqlite, "SELECT DISTINCT keywords "
	           "FROM messages WHERE folder_id=? AND keywords IS NOT NULL "
	           "AND keywords!=''");
	if (stm == nullptr)
		return MIDB_E_SQLPREP;
	stm.bind_int64(1, folder_id);
	std::vector<std::string> kwset;
	while (stm.step() == SQLITE_ROW) {
		std::string_view row = znul(stm.col_text(0));
		for (size_t pos = 0; pos < row.size(); ) {
			auto sp = row.find(' ', pos);
			if (sp == std::string_view::npos)
				sp = row.size();
			if (sp > pos) {
				std::string tok(row.substr(pos, sp - pos));
				if (!ct_contains(kwset, tok))
					kwset.emplace_back(std::move(tok));
			}
			pos = sp + 1;
		}
	}
	stm.finalize();
	pidb.reset();
	std::string rsp = "TRUE";
	rsp.reserve(4096);
	for (const auto &kw : kwset) {
		rsp += " " + base64_encode(kw);
		if (rsp.size() < 32 * 1024)
			continue;
		auto wr = cmd_write(sockd, rsp.c_str(), rsp.size());
		if (wr != 0)
			return wr;
		rsp.clear();
	}
	rsp += "\r\n";
	return cmd_write(sockd, rsp.c_str(), rsp.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2536: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * Search and list messages
 *
 * Request:
 * 	P-SRHL <store-dir> <folder-name> <charset> <condition-tree-spec>
 * ct-spec: \0 terminated list of \0-terminated strings
 * ct-spec e.g. "UNDELETED\x00\x00"
 * ct-spec max elems 1024
 * Response:
 * 	TRUE <uid>...
 */
static int me_psrhl(std::span<char *> argv, int sockd) try
{
	char *parg;
	sqlite3 *psqlite;
	size_t decode_len;
	std::vector<std::string> tmp_argv;
	char tmp_buff[16*1024];
	
	auto tmp_len = strlen(argv[4]);
	if (tmp_len >= sizeof(tmp_buff) ||
	    base64_decode_sized({argv[4], tmp_len}, tmp_buff,
	    std::size(tmp_buff), &decode_len) != 0)
		return MIDB_E_PARAMETER_ERROR;
	parg = tmp_buff;
	while (parg - tmp_buff >= 0 &&
	       static_cast<size_t>(parg - tmp_buff) + 1 < decode_len) {
		tmp_argv.emplace_back(parg);
		parg += strlen(parg) + 1;
	}
	if (tmp_argv.size() == 0)
		return MIDB_E_PARAMETER_ERROR;
	auto ptree = me_ct_build(tmp_argv);
	if (!ptree.has_value())
		return MIDB_E_PARAMETER_ERROR;
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	pidb.reset();
	auto midb_path = make_midb_path(argv[1]);
	auto ret = sqlite3_open_v2(midb_path.c_str(), &psqlite, SQLITE_OPEN_READWRITE, nullptr);
	if (ret != SQLITE_OK) {
		mlog(LV_ERR, "E-1439: sqlite3_open %s: %s", midb_path.c_str(), sqlite3_errstr(ret));
		return MIDB_E_HASHTABLE_FULL;
	}
	sqlite3_busy_timeout(psqlite, g_midb_busy_timeout_ns / 1000000);
	auto presult = me_ct_match(argv[3], psqlite, folder_id, &*ptree, false);
	if (!presult.has_value()) {
		sqlite3_close_v2(psqlite);
		return MIDB_E_MNG_CTMATCH;
	}
	sqlite3_close_v2(psqlite);

	std::string rsp = "TRUE";
	rsp.reserve(65536);
	for (auto result : *presult) {
		rsp += " " + std::to_string(result);
		if (rsp.size() < rsp.capacity() / 2)
			continue;
		ret = cmd_write(sockd, rsp.c_str(), rsp.size());
		if (ret != 0)
			return ret;
		rsp.clear();
	}
	rsp += "\r\n";
	return cmd_write(sockd, rsp.c_str(), rsp.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2534: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * Search by UIDs
 *
 * Request:
 * 	P-SRHU <store-dir> <folder-name> <charset> <uid-list>
 * uid-list: \0 terminated list of \0-terminated UIDs
 * uid-list e.g. "1\x00""2\x00\x00"
 * uid-list max elem 1024
 * Response:
 * 	TRUE <uid-list>
 * uid-list: space-separated IDs
 */
static int me_psrhu(std::span<char *> argv, int sockd) try
{
	char *parg;
	sqlite3 *psqlite;
	size_t decode_len;
	std::vector<std::string> tmp_argv;
	char tmp_buff[16*1024];
	
	auto tmp_len = strlen(argv[4]);
	if (tmp_len >= sizeof(tmp_buff) ||
	    base64_decode_sized({argv[4], tmp_len}, tmp_buff,
	    std::size(tmp_buff), &decode_len) != 0)
		return MIDB_E_PARAMETER_ERROR;
	parg = tmp_buff;
	while (parg - tmp_buff >= 0 &&
	       static_cast<size_t>(parg - tmp_buff) + 1 < decode_len) {
		tmp_argv.emplace_back(parg);
		parg += strlen(parg) + 1;
	}
	if (tmp_argv.size() == 0)
		return MIDB_E_PARAMETER_ERROR;
	auto ptree = me_ct_build(tmp_argv);
	if (!ptree.has_value())
		return MIDB_E_PARAMETER_ERROR;
	auto pidb = me_get_idb(argv[1]);
	if (pidb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	auto folder_id = me_get_folder_id(pidb.get(), argv[2]);
	if (folder_id == 0)
		return MIDB_E_NO_FOLDER;
	pidb.reset();
	auto midb_path = make_midb_path(argv[1]);
	auto ret = sqlite3_open_v2(midb_path.c_str(), &psqlite, SQLITE_OPEN_READWRITE, nullptr);
	if (ret != SQLITE_OK) {
		mlog(LV_ERR, "E-1505: sqlite3_open %s: %s", midb_path.c_str(), sqlite3_errstr(ret));
		return MIDB_E_HASHTABLE_FULL;
	}
	sqlite3_busy_timeout(psqlite, g_midb_busy_timeout_ns / 1000000);
	auto presult = me_ct_match(argv[3], psqlite, folder_id, &*ptree, true);
	if (!presult.has_value()) {
		sqlite3_close_v2(psqlite);
		return MIDB_E_MNG_CTMATCH;
	}
	sqlite3_close_v2(psqlite);

	std::string rsp = "TRUE";
	rsp.reserve(65536);
	for (auto result : *presult) {
		rsp += " " + std::to_string(result);
		if (rsp.size() < rsp.capacity() / 2)
			continue;
		ret = cmd_write(sockd, rsp.c_str(), rsp.size());
		if (ret != 0)
			return ret;
		rsp.clear();
    }
	rsp += "\r\n";
	return cmd_write(sockd, rsp.c_str(), rsp.size());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2535: ENOMEM");
	return MIDB_E_NO_MEMORY;
}

/**
 * Unload a midb database. (For diagnostic purposes.)
 *
 * Request:
 * 	X-UNLD <store-dir>
 * Response:
 * 	TRUE 1
 */
static int me_xunld(std::span<char *> argv, int sockd)
{
	std::lock_guard hhold(g_hash_lock);
	auto it = g_hash_table.find(argv[1]);
	if (it == g_hash_table.end())
		return MIDB_E_STORE_NOT_LOADED;
	auto pidb = &it->second;
	if (pidb->reference != 0)
		return MIDB_E_STORE_BUSY;
	if (pidb->sub_id != 0)
		exmdb_client->unsubscribe_notification(argv[1], pidb->sub_id);
	g_hash_table.erase(it);
	return cmd_write(sockd, "TRUE 1\r\n");
}

/**
 * Force-resynchronize a mailbox.
 *
 * Request:
 * 	X-RSYM <store-dir>
 * Response:
 * 	TRUE 0: synchro failure
 * 	TRUE 1: was loaded before (tracking changes live), now is synchronized
 * 	TRUE 2: was unloaded before (not tracking), now is synchronized
 */
static int me_xrsym(std::span<char *> argv, int sockd)
{
	auto idb = me_peek_idb(argv[1]);
	if (idb == nullptr) {
		/*
		 * There is a time between me_peek_idb and me_get_idb that
		 * another thread may have invoked me_get_idb and already
		 * triggered an initial sync. Therefore, we are passing `true`
		 * here to force resync in any case.
		 */
		me_get_idb(argv[1], true);
		return cmd_write(sockd, "TRUE 2\r\n");
	} else if (!me_sync_mailbox(idb.get(), true)) {
		return cmd_write(sockd, "TRUE 0\r\n");
	} else {
		return cmd_write(sockd, "TRUE 1\r\n");
	}
}

/**
 * Force-resynchronize a folder
 *
 * Request:
 * 	X-RSYF <store-dir> <exmdb-folder-id-gc-value>
 * Response:
 * 	TRUE 1
 * 	FALSE 1
 * 	(also the regular FALSE 0 by way of midb core)
 */
static int me_xrsyf(std::span<char *> argv, int sockd)
{
	auto idb = me_get_idb(argv[1]);
	if (idb == nullptr)
		return MIDB_E_HASHTABLE_FULL;
	if (!me_sync_contents(idb.get(), strtoul(argv[2], nullptr, 0)))
		return cmd_write(sockd, "FALSE 1\r\n");
	else
		return cmd_write(sockd, "TRUE 1\r\n");
}

static void notif_msg_added(IDB_ITEM *pidb,
    uint64_t folder_id, uint64_t message_id) try
{
	auto dir = cu_get_maildir();
	{
		/* Added by a sync that ran while the notification waited */
		auto stm = gx_sql_prep(pidb->psqlite, fmt::format("SELECT 1 FROM "
		           "messages WHERE message_id={}", message_id).c_str());
		auto ret = stm != nullptr ? stm.step() : SQLITE_ERROR;
		if (ret == SQLITE_ROW)
			return;
		if (ret != SQLITE_DONE) {
			/* Unknown: have the store synced again */
			midb_notif_rearm(dir);
			return;
		}
	}
	proptag_t kw_tag = 0;
	std::vector<proptag_t> tmp_proptags =
		{PR_MESSAGE_DELIVERY_TIME, PR_LAST_MODIFICATION_TIME,
		PidTagMidString, PR_MESSAGE_FLAGS, PR_FLAG_STATUS,
		PR_ICON_INDEX, PR_MSG_STATUS};
	if (!me_add_kw_proptag(pidb, dir, tmp_proptags, kw_tag))
		return;
	TPROPVAL_ARRAY propvals;
	if (!exmdb_client->get_message_properties(dir, nullptr, CP_ACP,
	    eid_t(1, message_id), tmp_proptags, &propvals))
		return;

	auto lnum = propvals.get<const uint64_t>(PR_LAST_MODIFICATION_TIME);
	auto mod_time = lnum != nullptr ? *lnum : 0;
	lnum = propvals.get<uint64_t>(PR_MESSAGE_DELIVERY_TIME);
	auto received_time = lnum != nullptr ? *lnum : 0;
	auto num = propvals.get<const uint32_t>(PR_MESSAGE_FLAGS);
	auto message_flags = num != nullptr ? *num : 0;
	num = propvals.get<const uint32_t>(PR_FLAG_STATUS);
	bool b_flagged = num != nullptr && *num == followupFlagged;
	num = propvals.get<const uint32_t>(PR_ICON_INDEX);
	bool set_answered = num != nullptr && *num == MAIL_ICON_REPLIED;
	bool set_forwarded = num != nullptr && *num == MAIL_ICON_FORWARDED;
	bool b_delmarked = false;
	num = propvals.get<const uint32_t>(PR_MSG_STATUS);
	if (num != nullptr) {
		set_answered |= *num & MSGSTATUS_ANSWERED;
		b_flagged    |= *num & MSGSTATUS_TAGGED;
		b_delmarked  |= *num & MSGSTATUS_DELMARKED;
	}

	std::string flags_buff;
	char mid_string[128];
	auto str = propvals.get<const char>(PidTagMidString);
	if (str == nullptr) {
		auto qstr = fmt::format("SELECT mid_string, flag_string"
		            " FROM mapping WHERE message_id={}", message_id);
		auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
		if (pstmt == nullptr)
			return;
		if (pstmt.step() == SQLITE_ROW) {
			/*
			 * Get back the flags we temporarily put down during
			 * M-INST, especially e.g. \Deleted which is not
			 * transferred to MAPI.
			 */
			flags_buff = znul(pstmt.col_text(1));
			gx_strlcpy(mid_string, pstmt.col_text(0), std::size(mid_string));
			str = mid_string;
		}
		pstmt.finalize();
		if (str != nullptr) {
			qstr = fmt::format("DELETE FROM mapping"
			        " WHERE message_id={}", message_id);
			if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
				return;
		}
	}
	auto qstr = fmt::format("SELECT uidnext FROM folders WHERE folder_id={}", folder_id);
	auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return;

	uint32_t uidnext = sqlite3_column_int64(pstmt, 0);
	pstmt.finalize();
	qstr = fmt::format("UPDATE folders SET"
		" uidnext=uidnext+1, sort_field={} "
		"WHERE folder_id={}", static_cast<int>(FIELD_NONE), folder_id);
	if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
		return;
	qstr = fmt::format("INSERT INTO messages ("
		"message_id, folder_id, mid_string, mod_time, uid, "
		"unsent, read, subject, sender, rcpt, size, received, keywords)"
		" VALUES (?, {}, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", folder_id);
	pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr)
		return;	
	auto sa = propvals.get<const STRING_ARRAY>(kw_tag);
	if (!me_insert_message(pstmt, &uidnext, message_id, pidb->psqlite,
	    syncmessage_entry{mod_time, received_time, message_flags,
	    znul(str), set_answered, set_forwarded, b_flagged, b_delmarked,
	    me_join_categories(sa)}))
		return;
	if (flags_buff.find(midb_flag::deleted) == flags_buff.npos)
		return;
	qstr = fmt::format("UPDATE messages SET deleted=1 WHERE message_id={}", message_id);
	if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
		return;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2418: ENOMEM");
}

static void notif_msg_deleted(IDB_ITEM *pidb,
    uint64_t folder_id, uint64_t message_id, const std::string &username,
    const char *folder_name) try
{
	auto qstr = fmt::format("SELECT folder_id, uid FROM "
	            "messages WHERE message_id={}", message_id);
	auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW ||
	    gx_sql_col_uint64(pstmt, 0) != folder_id)
		return;
	auto uid = pstmt.col_uint64(1);
	pstmt.finalize();
	qstr = fmt::format("DELETE FROM messages WHERE message_id={}", message_id);
	if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
		return;
	system_services_broadcast_event(fmt::format("MESSAGE-EXPUNGE {} {} {}",
		username, base64_encode(folder_name), uid).c_str());
	qstr = fmt::format("UPDATE folders SET sort_field={} "
	       "WHERE folder_id={}", static_cast<int>(FIELD_NONE), folder_id);
	if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
		return;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2420: ENOMEM");
}

/* No folder tree is that deep; a chain of parents that long is a loop */
static constexpr unsigned int MAX_FOLDER_DEPTH = 256;

/**
 * The start of the path of what is in @parent_id. False if that folder is not
 * in the index, or is there without a name: the last sync could not tell its
 * path then, and nothing can be derived from it.
 */
static bool me_path_prefix(IDB_ITEM *pidb, uint64_t parent_id,
    std::string &prefix)
{
	prefix.clear();
	if (parent_id == PRIVATE_FID_IPMSUBTREE)
		return true;
	auto qstr = fmt::format("SELECT name FROM folders"
	            " WHERE folder_id={} AND name IS NOT NULL", parent_id);
	auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return false;
	prefix = pstmt.col_text(0);
	prefix += '/';
	return true;
}

/**
 * Is @ancestor the folder @folder_id or one of its parents in the index?
 * Also true if that cannot be told.
 */
static bool me_is_self_or_ancestor(IDB_ITEM *pidb, uint64_t ancestor,
    uint64_t folder_id)
{
	auto pstmt = gx_sql_prep(pidb->psqlite, "SELECT parent_fid"
	             " FROM folders WHERE folder_id=?");
	if (pstmt == nullptr)
		return true;
	for (unsigned int depth = 0; depth < MAX_FOLDER_DEPTH; ++depth) {
		if (folder_id == ancestor)
			return true;
		pstmt.reset();
		if (pstmt.bind_int64(1, folder_id) != SQLITE_OK)
			return true;
		auto ret = pstmt.step();
		if (ret == SQLITE_DONE)
			return false;
		if (ret != SQLITE_ROW)
			return true;
		folder_id = pstmt.col_uint64(0);
	}
	return true;
}

/**
 * @replay: the notification was kept during a sync and is applied late
 */
static BOOL notif_folder_added(IDB_ITEM *pidb,
    uint64_t parent_id, uint64_t folder_id, bool replay) try
{
	std::string decoded_name;
	if (!me_path_prefix(pidb, parent_id, decoded_name))
		return FALSE;

	static constexpr proptag_t tmp_proptags[] =
		{PR_DISPLAY_NAME, PR_CONTAINER_CLASS, PR_ATTR_HIDDEN};
	bool b_waited = false;
 REQUERY_FOLDER:
	TPROPVAL_ARRAY propvals{};
	if (!exmdb_client->get_folder_properties(cu_get_maildir(), CP_ACP,
	    eid_t(1, folder_id), tmp_proptags, &propvals))
		return FALSE;		
	auto flag = propvals.get<const uint8_t>(PR_ATTR_HIDDEN);
	if (flag != nullptr && *flag != 0)
		return FALSE;
	auto cont_class = propvals.get<const char>(PR_CONTAINER_CLASS);
	auto str = propvals.get<const char>(PR_DISPLAY_NAME);
	if (str == nullptr)
		return FALSE;
	if (cont_class == nullptr && replay) {
		/*
		 * The caller holds giant_lock and may have many of these:
		 * do not wait for the class, let the next sync look at it,
		 * unless the sync has seen the folder already.
		 */
		auto qstr = fmt::format("SELECT folder_id FROM"
		            " folders WHERE folder_id={}", folder_id);
		auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
		if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
			midb_notif_rearm(cu_get_maildir());
		return FALSE;
	}
	if (cont_class == nullptr && !b_waited) {
		/* outlook will set the PR_CONTAINER_CLASS
			after RopCreateFolder, so try to wait! */
		sleep(1);
		b_waited = true;
		goto REQUERY_FOLDER;
	}
	if (!ipf_note(cont_class))
		return FALSE;
	auto temp_name = std::move(decoded_name) + str;
	if (parent_id == PRIVATE_FID_IPMSUBTREE && strncasecmp(str, "inbox", 5) == 0)
		temp_name += "." + std::to_string(folder_id);
	/*
	 * Not with the commit time of the folder: it may be newer than messages
	 * whose notifications get lost, and no sync would read the folder.
	 */
	auto stm = gx_sql_prep(pidb->psqlite, "INSERT INTO folders (folder_id, parent_fid, "
	           "commit_max, name, unsub) VALUES (?, ?, ?, ?, ?)");
	/* Only INBOX gets to be subscribed by default */
	if (stm == nullptr ||
	    stm.bind_int64(1, folder_id) != SQLITE_OK ||
	    stm.bind_int64(2, parent_id) != SQLITE_OK ||
	    stm.bind_int64(3, sync_incomplete) != SQLITE_OK ||
	    stm.bind_text(4, temp_name) != SQLITE_OK ||
	    stm.bind_int64(5, folder_id == PRIVATE_FID_INBOX ? 0 : 1) != SQLITE_OK ||
	    stm.step() != SQLITE_DONE)
		return FALSE;
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1477: ENOMEM");
	return false;
}

static void notif_folder_deleted(IDB_ITEM *pidb,
    uint64_t folder_id) try
{
	auto qstr = fmt::format("DELETE FROM folders WHERE folder_id={}", folder_id);
	if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
		return;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2421: ENOMEM");
}

static void me_update_subfolders_name(IDB_ITEM *pidb,
    uint64_t parent_id, const std::string &parent_name,
    unsigned int depth = 0) try
{
	if (depth >= MAX_FOLDER_DEPTH)
		return;
	auto qstr = fmt::format("SELECT folder_id, name"
	            " FROM folders WHERE parent_fid={}", parent_id);
	auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr)
		return;	
	while (pstmt.step() == SQLITE_ROW) {
		uint64_t folder_id = pstmt.col_int64(0);
		auto ptoken = strrchr(znul(pstmt.col_text(1)), '/');
		if (ptoken == nullptr)
			continue;
		auto temp_name = parent_name + ptoken;
		auto ust = gx_sql_prep(pidb->psqlite, "UPDATE folders SET name=? WHERE folder_id=?");
		if (ust == nullptr ||
		    ust.bind_text(1, temp_name) != SQLITE_OK ||
		    ust.bind_int64(2, folder_id) != SQLITE_OK ||
		    ust.step() != SQLITE_DONE) {
			/* Its subfolders keep the path that matches its own */
			midb_notif_rearm(cu_get_maildir());
			continue;
		}
		ust.finalize();
		me_update_subfolders_name(pidb, folder_id, temp_name, depth + 1);
	}
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2422: ENOMEM");
}

static void notif_folder_moved(IDB_ITEM *pidb,
    uint64_t parent_id, uint64_t folder_id, bool replay) try
{
	auto qstr = fmt::format("SELECT folder_id "
	            "FROM folders WHERE folder_id={}", folder_id);
	auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr)
		return;	
	if (pstmt.step() != SQLITE_ROW) {
		pstmt.finalize();
		notif_folder_added(pidb, parent_id, folder_id, replay);
		return;
	}
	pstmt.finalize();
	if (me_is_self_or_ancestor(pidb, folder_id, parent_id)) {
		/*
		 * A move that was kept during a sync which has read a later
		 * state of the tree: applying it would make a loop.
		 */
		midb_notif_rearm(cu_get_maildir());
		return;
	}
	std::string decoded_name;
	if (!me_path_prefix(pidb, parent_id, decoded_name))
		return;
	static constexpr proptag_t tmp_proptags[] = {PR_DISPLAY_NAME};
	TPROPVAL_ARRAY propvals;
	if (!exmdb_client->get_folder_properties(cu_get_maildir(), CP_ACP,
	    eid_t(1, folder_id), tmp_proptags, &propvals))
		return;		

	auto str = propvals.get<const char>(PR_DISPLAY_NAME);
	if (str == nullptr)
		return;
	auto tmp_len = strlen(str);
	if (tmp_len >= 256)
		return;
	auto temp_name = std::move(decoded_name) + str;
	auto ust = gx_sql_prep(pidb->psqlite,
	           "UPDATE folders SET parent_fid=?, name=? WHERE folder_id=?");
	if (ust == nullptr ||
	    ust.bind_int64(1, parent_id) != SQLITE_OK ||
	    ust.bind_text(2, temp_name) != SQLITE_OK ||
	    ust.bind_int64(3, folder_id) != SQLITE_OK ||
	    ust.step() != SQLITE_DONE) {
		/* E.g. the path is taken: the index does not match the store */
		midb_notif_rearm(cu_get_maildir());
		return;
	}
	ust.finalize();
	me_update_subfolders_name(pidb, folder_id, temp_name);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1478: ENOMEM");
}

static void notif_folder_modified(IDB_ITEM *pidb,
    uint64_t folder_id) try
{
	if (folder_id == PRIVATE_FID_IPMSUBTREE || folder_id == PRIVATE_FID_INBOX)
		return;
	/* Without a name: the last sync could not tell its path, nor can this */
	auto qstr = fmt::format("SELECT name, parent_fid FROM folders"
	            " WHERE folder_id={} AND name IS NOT NULL", folder_id);
	auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return;
	std::string decoded_name = pstmt.col_text(0);
	uint64_t parent_fid = pstmt.col_uint64(1);
	pstmt.finalize();

	static constexpr proptag_t tmp_proptags[] = {PR_DISPLAY_NAME};
	TPROPVAL_ARRAY propvals;
	if (!exmdb_client->get_folder_properties(cu_get_maildir(), CP_ACP,
	    eid_t(1, folder_id), tmp_proptags, &propvals))
		return;		
	auto str = propvals.get<const char>(PR_DISPLAY_NAME);
	if (str == nullptr)
		return;
	auto pdisplayname = strrchr(decoded_name.c_str(), '/');
	std::string new_path;
	if (pdisplayname == nullptr) {
		if (strcmp(decoded_name.c_str(), str) == 0)
			return;
		new_path = str;
	} else {
		if (strcmp(pdisplayname + 1, str) == 0)
			return;
		new_path = std::string(decoded_name, pdisplayname - decoded_name.c_str() + 1) + str;
	}
	if (parent_fid == PRIVATE_FID_IPMSUBTREE && strncasecmp(str, "inbox", 5) == 0)
		new_path += "." + std::to_string(folder_id);
	auto xact = gx_sql_begin(pidb->psqlite, txn_mode::write);
	if (!xact)
		return;
	auto ust = gx_sql_prep(pidb->psqlite, "UPDATE folders SET name=? "
	           "WHERE folder_id=?");
	if (ust == nullptr ||
	    ust.bind_text(1, new_path) != SQLITE_OK ||
	    ust.bind_int64(2, folder_id) != SQLITE_OK ||
	    ust.step() != SQLITE_DONE) {
		midb_notif_rearm(cu_get_maildir());
		return;
	}
	ust.finalize();
	me_update_subfolders_name(pidb, folder_id, new_path);
	if (xact.commit() != SQLITE_OK)
		/* already logged, ignore */;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2423: ENOMEM");
}

static void notif_msg_modified(IDB_ITEM *pidb, uint64_t folder_id,
    const std::string &folder_name, uint64_t message_id) try
{
	TPROPVAL_ARRAY propvals;
	auto dir = cu_get_maildir();
	proptag_t kw_tag = 0;
	std::vector<proptag_t> tmp_proptags = {
		PR_MESSAGE_FLAGS, PR_LAST_MODIFICATION_TIME, PidTagMidString,
		PR_FLAG_STATUS, PR_ICON_INDEX,
	};
	if (!me_add_kw_proptag(pidb, dir, tmp_proptags, kw_tag))
		return;
	if (!exmdb_client->get_message_properties(dir, nullptr, CP_ACP,
	    eid_t(1, message_id), tmp_proptags, &propvals))
		return;
	auto num = propvals.get<const uint32_t>(PR_MESSAGE_FLAGS);
	auto message_flags = num != nullptr ? *num : 0;
	num = propvals.get<const uint32_t>(PR_FLAG_STATUS);
	bool b_flagged = num != nullptr && *num == followupFlagged;
	num = propvals.get<const uint32_t>(PR_ICON_INDEX);
	bool set_answered = num != nullptr && *num == MAIL_ICON_REPLIED;
	bool set_forwarded = num != nullptr && *num == MAIL_ICON_FORWARDED;
	auto sa = propvals.get<const STRING_ARRAY>(kw_tag);
	auto keywords = me_join_categories(sa);
	auto str = propvals.get<const char>(PidTagMidString);
	if (str != nullptr) {
 UPDATE_MESSAGE_FLAGS:
		auto b_unsent = !!(message_flags & MSGFLAG_UNSENT);
		auto b_read   = !!(message_flags & MSGFLAG_READ);
		auto qstr = fmt::format("UPDATE messages SET read={}, "
		            "unsent={}, flagged={}, keywords=?",
		            b_read, b_unsent, b_flagged);
		if (set_answered)
			qstr += ", replied=1";
		if (set_forwarded)
			qstr += ", forwarded=1";
		qstr += " WHERE message_id=" + std::to_string(message_id);
		auto ust = gx_sql_prep(pidb->psqlite, qstr.c_str());
		if (ust == nullptr || ust.bind_text(1, keywords) != SQLITE_OK ||
		    ust.step() != SQLITE_DONE)
			/* uh.. still notify? */;
		ust.finalize();

		qstr = "SELECT uid FROM messages WHERE message_id=" + std::to_string(message_id);
		auto stm = gx_sql_prep(pidb->psqlite, qstr.c_str());
		if (stm != nullptr && stm.step() == SQLITE_ROW)
			system_services_broadcast_event(fmt::format("MESSAGE-UFLAG {} {} {}",
				pidb->username, base64_encode(folder_name),
				stm.col_uint64(0)).c_str());
		return;
	}
	auto ts = propvals.get<const uint64_t>(PR_LAST_MODIFICATION_TIME);
	auto mod_time = ts != nullptr ? *ts : 0;
	auto qstr = fmt::format("SELECT m.mod_time, m.uid FROM messages AS m "
	            "LEFT JOIN folders AS f ON m.folder_id=f.folder_id "
	            "WHERE m.message_id={}", message_id);
	auto pstmt = gx_sql_prep(pidb->psqlite, qstr.c_str());
	if (pstmt == nullptr || pstmt.step() != SQLITE_ROW)
		return;
	if (gx_sql_col_uint64(pstmt, 0) == mod_time) {
		pstmt.finalize();
		goto UPDATE_MESSAGE_FLAGS;
	}
	uint32_t uid = pstmt.col_uint64(1);
	pstmt.finalize();
	qstr = fmt::format("DELETE FROM messages WHERE message_id={}", message_id);
	if (gx_sql_exec(pidb->psqlite, qstr.c_str()) != SQLITE_OK)
		return;	
	system_services_broadcast_event(fmt::format("MESSAGE-EXPUNGE {} {} {}",
		pidb->username, base64_encode(folder_name), uid).c_str());
	return notif_msg_added(pidb, folder_id, message_id);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2424: ENOMEM");
}

static void notif_apply(IDB_ITEM *pidb, const char *dir,
    const deferred_notif &nt, bool replay) try
{
	uint64_t parent_id = 0, folder_id = 0, message_id = 0;
	auto n = &nt;

	switch (n->type) {
	case db_notify_type::folder_created: {
		folder_id = n->folder_id;
		parent_id = n->parent_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s fld-add f%llu",
				dir, LLU{folder_id});
		notif_folder_added(pidb, parent_id, folder_id, replay);
		break;
	}
	case db_notify_type::message_created: {
		folder_id = n->folder_id;
		message_id = n->message_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s msg-add f%llu:m%llu",
				dir, LLU{folder_id}, LLU{message_id});
		notif_msg_added(pidb, folder_id, message_id);
		break;
	}
	case db_notify_type::folder_deleted: {
		folder_id = n->folder_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s fld-del f%llu",
				dir, LLU{folder_id});
		notif_folder_deleted(pidb, folder_id);
		break;
	}
	case db_notify_type::message_deleted: {
		folder_id = n->folder_id;
		message_id = n->message_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s msg-del f%llu:m%llu",
				dir, LLU{folder_id}, LLU{message_id});

		auto qstr = fmt::format("SELECT name FROM folders WHERE folder_id={}", folder_id);
		auto stm = gx_sql_prep(pidb->psqlite, qstr.c_str());
		if (stm == nullptr || stm.step() != SQLITE_ROW)
			return;
		std::string name = znul(stm.col_text(0));
		/* end implicit transaction since we have not attempted to read
		 * past the last row yet */
		stm.finalize();
		notif_msg_deleted(pidb, folder_id,
			message_id, pidb->username, name.c_str());
		folder_id = 0;
		break;
	}
	case db_notify_type::folder_modified: {
		folder_id = n->folder_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s fld-mod f%llu",
				dir, LLU{folder_id});
		notif_folder_modified(pidb, folder_id);
		break;
	}
	case db_notify_type::message_modified: {
		message_id = n->message_id;
		folder_id = n->folder_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s msg-mod f%llu:m%llu",
				dir, LLU{folder_id}, LLU{message_id});
		break;
	}
	case db_notify_type::folder_moved: {
		folder_id = n->folder_id;
		parent_id = n->parent_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s fld-mov f%llu to new parent f%llu",
				dir, LLU{folder_id}, LLU{parent_id});
		notif_folder_moved(pidb, parent_id, folder_id, replay);
		break;
	}
	case db_notify_type::message_moved: {
		folder_id = n->old_folder_id;
		message_id = n->old_message_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s msg-mov m%llu to new parent f%llu",
				dir, LLU{message_id}, LLU{folder_id});

		auto qstr = fmt::format("SELECT name FROM folders WHERE folder_id={}", folder_id);
		auto stm = gx_sql_prep(pidb->psqlite, qstr.c_str());
		if (stm == nullptr || stm.step() != SQLITE_ROW)
			return;
		std::string name = znul(stm.col_text(0));
		stm.finalize();
		notif_msg_deleted(pidb, folder_id,
			message_id, pidb->username, name.c_str());
		folder_id = n->folder_id;
		message_id = n->message_id;
		notif_msg_added(pidb, folder_id, message_id);
		break;
	}
	case db_notify_type::folder_copied: {
		folder_id = n->folder_id;
		parent_id = n->parent_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s fld-copy f%llu parent=f%llu",
				dir, LLU{folder_id}, LLU{parent_id});
		if (!notif_folder_added(pidb, parent_id, folder_id, replay))
			break;
		if (replay)
			/* giant_lock is held: leave the contents to the next sync */
			midb_notif_rearm(dir);
		else
			me_sync_contents(pidb, folder_id);
		break;
	}
	case db_notify_type::message_copied: {
		folder_id = n->folder_id;
		message_id = n->message_id;
		if (g_cmd_debug >= 2)
			mlog(LV_DEBUG, "midb-async: %s msg-copy m%llu to folder f%llu",
				dir, LLU{message_id}, LLU{folder_id});
		notif_msg_added(pidb, folder_id, message_id);
		break;
	}
	default:
		break;
	}

	std::string folder_name;
	if (folder_id != 0) {
		auto qstr = "SELECT name FROM folders WHERE folder_id=" + std::to_string(folder_id);
		auto stm = gx_sql_prep(pidb->psqlite, qstr.c_str());
		if (stm != nullptr && stm.step() == SQLITE_ROW)
			folder_name = znul(stm.col_text(0));
	}

	switch (n->type) {
	case db_notify_type::message_modified:
		notif_msg_modified(pidb, folder_id, folder_name, message_id);
		break;
	default:
		break;
	}

	/* Broadcast a FOLDER-TOUCH event */
	auto qstr = fmt::format("FOLDER-TOUCH {} {}", pidb->username, base64_encode(folder_name));
	system_services_broadcast_event(qstr.c_str());
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
}

void midb_notif_handler(const char *dir,
    BOOL b_table, uint32_t notify_id, const DB_NOTIFY *pdb_notify) try
{
	if (b_table)
		return;
	const deferred_notif n = {notify_id, pdb_notify->type,
		pdb_notify->parent_id, pdb_notify->folder_id,
		pdb_notify->message_id, pdb_notify->old_folder_id,
		pdb_notify->old_message_id};
	/* A sync can take long, and this thread serves all stores */
	if (me_defer_notif(dir, n))
		return;
	cu_set_maildir(dir);
	auto pidb = me_peek_idb(dir);
	if (pidb == nullptr) {
		/*
		 * Busy for DB_LOCK_TIMEOUT: do not lose the change. No effect
		 * on a store that is not loaded.
		 */
		midb_notif_rearm(dir);
		return;
	}
	if (pidb->sub_id != notify_id)
		return;
	notif_apply(pidb.get(), dir, n);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2346: ENOMEM");
}

void me_init(const char *org_name,
    size_t table_size)
{
	gx_strlcpy(g_org_name, org_name, std::size(g_org_name));
	g_table_size = table_size;
}

static constexpr struct {
	const char key[8];
	midb_cmd value;
} me_commands[] = {
	{"M-INST", {me_minst, 6}},
	{"M-DELE", {me_mdele, 4, INT_MAX}},
	{"M-COPY", {me_mcopy, 5}},
	{"M-MAKF", {me_mmakf, 3}},
	{"M-REMF", {me_mremf, 3}},
	{"M-RENF", {me_mrenf, 4}},
	{"M-ENUM", {me_menum, 2}},
	{"M-PING", {me_mping, 2}},
	{"P-UNID", {me_punid, 4}},
	{"P-FDDT", {me_pfddt, 3}},
	{"P-FDSZ", {me_pfdsz, 3}},
	{"P-SUBF", {me_psubf, 3}},
	{"P-UNSF", {me_punsf, 3}},
	{"P-SUBL", {me_psubl, 2}},
	{"P-SIMU", {me_psimu, 5}},
	{"P-DELL", {me_pdell, 3}},
	{"P-DTLU", {me_pdtlu, 5}},
	{"P-SFLG", {me_psflg, 5}},
	{"P-RFLG", {me_prflg, 5}},
	{"M-SKWD", {me_mskwd, 4, 5}},
	{"P-GFLG", {me_pgflg, 4}},
	{"P-KWLS", {me_pkwls, 3}},
	{"P-SRHL", {me_psrhl, 5}},
	{"P-SRHU", {me_psrhu, 5}},
	{"X-UNLD", {me_xunld, 2}},
	{"X-RSYM", {me_xrsym, 2}},
	{"X-RSYF", {me_xrsyf, 3}},
};

int me_run()
{
	if (sqlite3_config(SQLITE_CONFIG_MULTITHREAD) != SQLITE_OK)
		mlog(LV_WARN, "mail_engine: failed to change "
			"to multiple thread mode for sqlite engine");
	if (sqlite3_config(SQLITE_CONFIG_MEMSTATUS, 0) != SQLITE_OK)
		mlog(LV_WARN, "mail_engine: failed to close"
			" memory statistic for sqlite engine");
	if (!oxcmail_init_library(g_org_name, mysql_adaptor_get_user_ids,
	    mysql_adaptor_get_domain_ids, mysql_adaptor_userid_to_name)) {
		mlog(LV_ERR, "mail_engine: failed to init oxcmail library");
		return -1;
	}
	g_midb_stop = false;
	auto ret = pthread_create4(&g_scan_tid, nullptr, midbme_scanwork, nullptr);
	if (ret != 0) {
		mlog(LV_ERR, "mail_engine: failed to create scan thread: %s", strerror(ret));
		return -5;
	}
	for (const auto &e : me_commands)
		cmd_parser_register_command(e.key, e.value);
	return 0;
}

void me_stop()
{
	g_midb_stop = true;
	if (!pthread_equal(g_scan_tid, {})) {
		pthread_kill(g_scan_tid, SIGALRM);
		pthread_join(g_scan_tid, NULL);
	}
	{ /* silence cov-scan, take locks even in single-thread scenarios */
		std::lock_guard lk(g_hash_lock);
		g_hash_table.clear();
	}
}
