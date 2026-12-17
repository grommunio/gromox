// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <exception>
#include <initializer_list>
#include <string>
#include <utility>
#include <gromox/mapidefs.h>
#include <gromox/mapitags.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>
#include "../exch/ews/aqs.hpp"
#undef assert
#define assert(x) do { \
	if (!(x)) { \
		fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #x); \
		return EXIT_FAILURE; \
	} \
} while (false)

using namespace gromox;
using namespace gromox::EWS;

/* The tests resolve the named property Keywords to this ID. */
static constexpr propid_t kw_propid = 0x8123;
/* This is 2026-03-04 00:00 UTC. */
static constexpr time_t mar4 = 1772582400;
static constexpr time_t day = 86400;
static alloc_context g_alloc_mgr;

static const SRestriction *parse(const char *s, propid_t keywords = kw_propid,
    const char *locale = nullptr)
{
	AQS::Env env;
	env.alloc = [](size_t z) { return g_alloc_mgr.alloc(z); };
	env.getId = [=](const PROPERTY_NAME &) { return keywords; };
	env.locale = locale;
	return AQS::build(s, env);
}

static std::string q(const char *s, propid_t keywords = kw_propid)
{
	auto r = parse(s, keywords);
	return r == nullptr ? "(null)" : r->repr();
}

static bool fails(const char *s, const char *locale = nullptr) try
{
	parse(s, kw_propid, locale);
	return false;
} catch (const AQS::parse_error &) {
	return true;
}

static bool is_content(const SRestriction *r, proptag_t tag, const char *text)
{
	if (r == nullptr || r->rt != RES_CONTENT || r->cont->proptag != tag ||
	    PROP_TYPE(r->cont->propval.proptag) != PT_UNICODE ||
	    r->cont->fuzzy_level !=
	    (FL_SUBSTRING | FL_IGNORECASE | FL_IGNORENONSPACE))
		return false;
	auto v = static_cast<const char *>(r->cont->propval.pvalue);
	return strcmp(v, text) == 0;
}

static bool is_time(const SRestriction *r, relop op, proptag_t tag, time_t t)
{
	if (r == nullptr || r->rt != RES_PROPERTY || r->prop->relop != op ||
	    r->prop->proptag != tag || r->prop->propval.proptag != tag)
		return false;
	auto v = static_cast<const uint64_t *>(r->prop->propval.pvalue);
	return *v == rop_util_unix_to_nttime(t);
}

static bool is_range(const SRestriction *r, proptag_t tag, time_t from,
    time_t to)
{
	return r != nullptr && r->rt == RES_AND && r->andor->count == 2 &&
	       is_time(&r->andor->pres[0], RELOP_GE, tag, from) &&
	       is_time(&r->andor->pres[1], RELOP_LT, tag, to);
}

static int t_empty()
{
	assert(parse("") == nullptr);
	assert(parse("   ") == nullptr);
	return EXIT_SUCCESS;
}

static int t_freetext()
{
	assert(is_content(parse("budget"),
	       PR_SEARCH_ALL_INDEXED_PROPS, "budget"));
	assert(q("budget report").starts_with("RES_AND["));
	assert(q("budget OR report").starts_with("RES_OR["));
	/* A phrase stays one term. */
	assert(is_content(parse("\"budget report\""),
	       PR_SEARCH_ALL_INDEXED_PROPS, "budget report"));
	/* A term with an unknown field name is searched for as it is. */
	assert(is_content(parse("foo:bar"),
	       PR_SEARCH_ALL_INDEXED_PROPS, "foo:bar"));
	return EXIT_SUCCESS;
}

static int t_precedence()
{
	/* AND binds tighter than OR. */
	assert(q("a b OR c").starts_with("RES_OR[2]{RES_AND["));
	assert(q("a AND (b OR c)").starts_with("RES_AND[") &&
	       q("a AND (b OR c)").find("RES_OR[") != std::string::npos);
	/* Operators are written in upper case. */
	assert(q("a and b").starts_with("RES_AND[3]"));
	/* Tab, CR and LF separate terms like a space does. */
	assert(q("a\tb\rc\nd").starts_with("RES_AND[4]"));
	return EXIT_SUCCESS;
}

static int t_negation()
{
	assert(q("-spam").starts_with("RES_NOT{"));
	assert(q("NOT spam").starts_with("RES_NOT{"));
	auto r = parse("-subject:spam");
	assert(r != nullptr && r->rt == RES_NOT);
	assert(is_content(&r->xnot->res, PR_SUBJECT, "spam"));
	r = parse("a NOT b");
	assert(r != nullptr && r->rt == RES_AND && r->andor->count == 2);
	assert(r->andor->pres[1].rt == RES_NOT);
	assert(q("-(a OR b)").starts_with("RES_NOT{RES_OR["));
	return EXIT_SUCCESS;
}

static int t_fields()
{
	assert(is_content(parse("subject:x"), PR_SUBJECT, "x"));
	assert(is_content(parse("body:x"), PR_BODY, "x"));
	assert(is_content(parse("to:x"), PR_DISPLAY_TO, "x"));
	assert(is_content(parse("cc:x"), PR_DISPLAY_CC, "x"));
	assert(is_content(parse("bcc:x"), PR_DISPLAY_BCC, "x"));
	auto r = parse("from:x");
	assert(r != nullptr && r->rt == RES_OR && r->andor->count == 4);
	assert(is_content(&r->andor->pres[0], PR_SENDER_NAME, "x"));
	assert(is_content(&r->andor->pres[3],
	       PR_SENT_REPRESENTING_SMTP_ADDRESS, "x"));
	r = parse("participants:x");
	assert(r != nullptr && r->rt == RES_OR && r->andor->count == 5);
	assert(is_content(&r->andor->pres[0], PR_SENDER_NAME, "x"));
	assert(is_content(&r->andor->pres[3],
	       PR_SENT_REPRESENTING_SMTP_ADDRESS, "x"));
	r = &r->andor->pres[4];
	assert(r->rt == RES_SUBRESTRICTION);
	assert(r->sub->subobject == PR_MESSAGE_RECIPIENTS);
	assert(r->sub->res.rt == RES_OR && r->sub->res.andor->count == 3);
	assert(is_content(&r->sub->res.andor->pres[1], PR_SMTP_ADDRESS, "x"));
	r = parse("attachment:x");
	assert(r != nullptr && r->rt == RES_SUBRESTRICTION);
	assert(r->sub->subobject == PR_MESSAGE_ATTACHMENTS);
	assert(r->sub->res.rt == RES_OR && r->sub->res.andor->count == 2);
	assert(is_content(&r->sub->res.andor->pres[0],
	       PR_ATTACH_LONG_FILENAME, "x"));
	assert(is_content(parse("category:red"),
	       PROP_TAG(PT_MV_UNICODE, kw_propid), "red"));
	/* Without the named property, a category matches nothing. */
	r = parse("category:red", 0);
	assert(r != nullptr && r->rt == RES_AND && r->andor->count == 2);
	assert(r->andor->pres[0].rt == RES_EXIST);
	assert(r->andor->pres[1].rt == RES_NOT);
	assert(r->andor->pres[1].xnot->res.rt == RES_EXIST);
	assert(r->andor->pres[1].xnot->res.exist->proptag ==
	       r->andor->pres[0].exist->proptag);
	/* The same holds when the caller has no lookup function. */
	AQS::Env env;
	env.alloc = [](size_t z) { return g_alloc_mgr.alloc(z); };
	r = AQS::build("category:red", env);
	assert(r != nullptr && r->rt == RES_AND && r->andor->count == 2);
	for (auto [text, value] : {std::pair{"hasattachment:yes", 1},
	     std::pair{"hasattachments:No", 0}}) {
		r = parse(text);
		assert(r != nullptr && r->rt == RES_PROPERTY);
		assert(r->prop->proptag == PR_HASATTACH);
		assert(r->prop->relop == RELOP_EQ);
		auto v = static_cast<const uint8_t *>(r->prop->propval.pvalue);
		assert(*v == value);
	}
	for (auto [text, op] : {std::pair{"isread:yes", BMR_NEZ},
	     std::pair{"read:no", BMR_EQZ}}) {
		r = parse(text);
		assert(r != nullptr && r->rt == RES_BITMASK);
		assert(r->bm->proptag == PR_MESSAGE_FLAGS);
		assert(r->bm->mask == MSGFLAG_READ);
		assert(r->bm->bitmask_relop == op);
	}
	assert(fails("hasattachment:maybe"));
	assert(fails("hasattachment:yesterday"));
	assert(fails("isread:maybe"));
	assert(fails("isread:yesterday"));
	return EXIT_SUCCESS;
}

static int t_locales()
{
	assert(is_content(parse("betreff:x", kw_propid, "de-DE"), PR_SUBJECT, "x"));
	assert(is_content(parse("subject:x", kw_propid, "de-DE"), PR_SUBJECT, "x"));
	assert(is_content(parse("OBJET:x", kw_propid, "fr-CA"), PR_SUBJECT, "x"));
	assert(is_content(parse("betreff:x"), PR_SEARCH_ALL_INDEXED_PROPS,
	       "betreff:x"));
	auto r = parse("hatanlagen:ja", kw_propid, "de-AT");
	assert(r != nullptr && r->rt == RES_PROPERTY);
	assert(r->prop->proptag == PR_HASATTACH);
	assert(*static_cast<const uint8_t *>(r->prop->propval.pvalue) == 1);
	r = parse("lesestatus:nein", kw_propid, "de-DE");
	assert(r != nullptr && r->rt == RES_BITMASK);
	assert(r->bm->bitmask_relop == BMR_EQZ);
	assert(fails("hatanlagen:oui", "de-DE"));
	return EXIT_SUCCESS;
}

static int t_dates()
{
	auto recv = PR_MESSAGE_DELIVERY_TIME;
	/* A day lasts from 00:00 UTC to 00:00 UTC of the next day. */
	assert(is_range(parse("received:2026-03-04"), recv, mar4, mar4 + day));
	assert(is_range(parse("received:=2026-03-04"), recv, mar4, mar4 + day));
	assert(is_time(parse("received:>=2026-03-04"), RELOP_GE, recv, mar4));
	assert(is_time(parse("received:>2026-03-04"), RELOP_GE, recv,
	       mar4 + day));
	assert(is_time(parse("received:<2026-03-04"), RELOP_LT, recv, mar4));
	assert(is_time(parse("received:<=2026-03-04"), RELOP_LT, recv,
	       mar4 + day));
	assert(is_range(parse("sent:2026-03-04..2026-03-05"),
	       PR_CLIENT_SUBMIT_TIME, mar4, mar4 + 2 * day));
	assert(fails("received:yesterday"));
	assert(fails("received:1600-12-31"));
	assert(fails("received:-001-01-01"));
	assert(fails("received:2026-+1-+1"));
	assert(fails("received:2026-13-01"));
	/* The month has to have the day. */
	assert(fails("received:2026-02-31"));
	assert(fails("received:2026-02-29"));
	assert(!fails("received:2024-02-29"));
	assert(fails("sent:2026-01-01..2026-04-31"));
	return EXIT_SUCCESS;
}

static int t_syntax()
{
	assert(fails("(a OR b"));
	assert(fails("a OR"));
	assert(fails("a )"));
	assert(fails("AND"));
	assert(fails("\"\""));
	assert(fails("subject:"));
	assert(fails("subject:(a b)"));
	/* A word with a quote in it does not name a field. */
	auto r = parse("a\"b:\"c d\"");
	assert(r != nullptr && r->rt == RES_AND && r->andor->count == 2);
	/* Parentheses nest up to a limit. */
	std::string open(32, '('), close(32, ')');
	assert(!fails((open + "a" + close).c_str()));
	assert(fails(("(" + open + "a" + close + ")").c_str()));
	return EXIT_SUCCESS;
}

int main() try
{
	/* A date that is taken as local time shows in this time zone. */
	setenv("TZ", "XXX-2", 1);
	textmaps_init(getenv("TEST_PATH"));
	using fn = int (*)();
	for (auto f : std::initializer_list<fn>{t_empty, t_freetext,
	     t_precedence, t_negation, t_fields, t_locales, t_dates, t_syntax}) {
		auto ret = f();
		if (ret != EXIT_SUCCESS) {
			printf("FAILED\n");
			return ret;
		}
	}
	return EXIT_SUCCESS;
} catch (const std::exception &e) {
	fprintf(stderr, "exception: %s\n", e.what());
	return EXIT_FAILURE;
}
