// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cstdint>
#include <tuple>
#include <vector>
#include <gromox/exmdb_common_util.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mapitags.hpp>
#include "db_engine.hpp"
#include "fts.hpp"

using namespace gromox;

namespace {

enum fts_col : unsigned int {
	C_SUBJECT, C_BODY, C_SENDER, C_RCPT, C_ATTACH, C_OTHER, C_MAX,
};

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

}

/**
 * Call @f with the column and the UTF-8 text of every indexed value of
 * message @mid. The walk ends when @f returns false.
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
	fts_collect(db, mid, [&](fts_col, const char *s) {
		found = loose.eval(s);
		return !found;
	});
	return found;
}
