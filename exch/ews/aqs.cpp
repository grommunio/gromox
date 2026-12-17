// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
/* AQS: Advanced Query Syntax (precursor to KQL/KeyQL) */
#include <cstdio>
#include <cstring>
#include <ctime>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <strings.h>
#include <gromox/ical.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mapitags.hpp>
#include <gromox/namedtags.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>
#include "../wsbase/resbuild.hpp"
#include "aqs.hpp"

namespace gromox::EWS::AQS {

namespace {

struct token {
	enum kind_t {
		TERM, LPAREN, RPAREN, AND, OR, NOT, END,
	} kind = END;
	std::string field, text;
	bool negated = false; /* The term has a leading '-'. */
};

class parser : private wsbase::resbuild<const Env> {
	public:
	parser(std::string_view q, const Env &e) : resbuild(e) { lex(q); }
	SRestriction *parse();

	private:
	void lex(std::string_view);
	const token &peek() const { return m_tok[m_pos]; }
	const token &next()
	{
		return m_tok[m_pos < m_tok.size() - 1 ? m_pos++ : m_pos];
	}
	SRestriction expr(unsigned int depth);
	SRestriction and_expr(unsigned int depth);
	SRestriction unary(unsigned int depth);
	SRestriction term(const token &);
	SRestriction contains(proptag_t, const std::string &);
	SRestriction never();
	SRestriction date(proptag_t, std::string_view);

	std::vector<token> m_tok;
	size_t m_pos = 0;
};

}

static bool is_blank(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool is_sep(char c)
{
	return is_blank(c) || c == '(' || c == ')';
}

void parser::lex(std::string_view q)
{
	size_t i = 0;
	auto read_phrase = [&]() {
		/* The position is at the opening quote. */
		auto end = q.find('"', i + 1);
		auto len = end == q.npos ? q.npos : end - i - 1;
		std::string s(q.substr(i + 1, len));
		i = end == q.npos ? q.size() : end + 1;
		return s;
	};
	while (i < q.size()) {
		char c = q[i];
		if (is_blank(c)) {
			++i;
			continue;
		}
		token t;
		if (c == '(' || c == ')') {
			t.kind = c == '(' ? token::LPAREN : token::RPAREN;
			++i;
			m_tok.push_back(std::move(t));
			continue;
		}
		if (c == '-' && i + 1 < q.size() && q[i+1] == '(') {
			t.kind = token::NOT;
			++i;
			m_tok.push_back(std::move(t));
			continue;
		}
		if (c == '-' && i + 1 < q.size() && !is_sep(q[i+1])) {
			t.negated = true;
			c = q[++i];
		}
		if (c == '"') {
			t.kind = token::TERM;
			t.text = read_phrase();
			m_tok.push_back(std::move(t));
			continue;
		}
		size_t start = i;
		while (i < q.size() && !is_sep(q[i]) && q[i] != ':' &&
		       q[i] != '"')
			++i;
		std::string word(q.substr(start, i - start));
		if (i < q.size() && q[i] == ':' && !word.empty()) {
			/* The word names a field. Its value follows. */
			++i;
			t.kind  = token::TERM;
			t.field = std::move(word);
			if (i < q.size() && q[i] == '"') {
				t.text = read_phrase();
			} else {
				size_t vs = i;
				while (i < q.size() && !is_sep(q[i]))
					++i;
				t.text = q.substr(vs, i - vs);
			}
			m_tok.push_back(std::move(t));
			continue;
		}
		/* A stray ':' or '"' inside a word stays part of the word. */
		while (i < q.size() && !is_sep(q[i]))
			++i;
		word = q.substr(start, i - start);
		if (!t.negated && word == "AND")
			t.kind = token::AND;
		else if (!t.negated && word == "OR")
			t.kind = token::OR;
		else if (!t.negated && word == "NOT")
			t.kind = token::NOT;
		else {
			t.kind = token::TERM;
			t.text = std::move(word);
		}
		m_tok.push_back(std::move(t));
	}
	/* The list ends with an END token. */
	m_tok.emplace_back();
}

SRestriction parser::contains(proptag_t tag, const std::string &s)
{
	if (s.empty())
		throw parse_error("empty search term");
	return content(tag, FL_SUBSTRING | FL_IGNORECASE | FL_IGNORENONSPACE,
	       s);
}

/* Build a restriction that is never true. The content index recognizes it. */
SRestriction parser::never()
{
	auto e = mk<SExistRestriction>();
	e->proptag = PR_SUBJECT;
	auto e2 = mk<SExistRestriction>();
	e2->proptag = PR_SUBJECT;
	return list(RES_AND, {res(RES_EXIST, e), xnot(res(RES_EXIST, e2))});
}

/**
 * Parse a date of the form YYYY-MM-DD
 *
 * @s: Text of the date
 *
 * Returns the NT time of 00:00 UTC on that day, or nullopt if the text is
 * not a valid date.
 */
static std::optional<uint64_t> parse_day(std::string_view s)
{
	unsigned int y, m, d;
	char rest;
	std::string str(s);
	if (s.find_first_not_of("0123456789-") != s.npos ||
	    sscanf(str.c_str(), "%4u-%2u-%2u%c", &y, &m, &d, &rest) != 3 ||
	    y < 1601 || y > 9999 || m < 1 || m > 12 || d < 1 ||
	    d > ical_get_monthdays(y, m))
		return std::nullopt;
	struct tm tm{};
	tm.tm_year = y - 1900;
	tm.tm_mon  = m - 1;
	tm.tm_mday = d;
	return rop_util_unix_to_nttime(timegm(&tm));
}

static constexpr uint64_t NT_DAY = 86400ULL * 10000000ULL;

static parse_error bad_date(std::string_view v)
{
	return parse_error("invalid date \"" + std::string(v) +
	       "\", expected YYYY-MM-DD");
}

SRestriction parser::date(proptag_t tag, std::string_view v)
{
	auto at = [&](relop op, uint64_t nt) {
		return prop(op, tag, num<uint64_t>(nt));
	};
	if (auto dots = v.find(".."); dots != v.npos) {
		auto a = parse_day(v.substr(0, dots));
		auto b = parse_day(v.substr(dots + 2));
		if (!a || !b)
			throw bad_date(v);
		return list(RES_AND, {at(RELOP_GE, *a),
		       at(RELOP_LT, *b + NT_DAY)});
	}
	static constexpr struct {
		const char *text;
		relop op;
	} ops[] = {
		{">=", RELOP_GE}, {"<=", RELOP_LE}, {">", RELOP_GT},
		{"<", RELOP_LT}, {"=", RELOP_EQ},
	};
	relop op    = RELOP_EQ;
	size_t skip = 0;
	for (const auto &o : ops) {
		if (!v.starts_with(o.text))
			continue;
		op   = o.op;
		skip = strlen(o.text);
		break;
	}
	auto day = parse_day(v.substr(skip));
	if (!day)
		throw bad_date(v);
	/* A day is a range. Compare against its start or its end. */
	switch (op) {
	case RELOP_GE: return at(RELOP_GE, *day);
	case RELOP_GT: return at(RELOP_GE, *day + NT_DAY);
	case RELOP_LT: return at(RELOP_LT, *day);
	case RELOP_LE: return at(RELOP_LT, *day + NT_DAY);
	default:
		return list(RES_AND, {at(RELOP_GE, *day),
		       at(RELOP_LT, *day + NT_DAY)});
	}
}

static parse_error bad_value(const char *field, const std::string &v)
{
	return parse_error(std::string("invalid value for ") + field +
	       ": \"" + v + "\"");
}

static bool field_is(const char *f, std::initializer_list<const char *> names)
{
	for (auto n : names)
		if (strcasecmp(f, n) == 0)
			return true;
	return false;
}

/* @v in English or in the language of @locale */
static std::optional<bool> bool_value(const std::string &v, const char *locale)
{
	auto b = parse_bool_strict(v.c_str());
	return b ? b : parse_bool_strict(search_keyword(locale, v));
}

SRestriction parser::term(const token &t)
{
	const auto &v = t.text;
	/* XXX: Missing translation from BCP-47 to XPG. */
	auto field = search_keyword(env.locale, t.field);
	if (field == nullptr)
		field = t.field.c_str();
	SRestriction r;
	if (t.field.empty()) {
		r = contains(PR_SEARCH_ALL_INDEXED_PROPS, v);
	} else if (field_is(field, {"subject", "title"})) {
		r = contains(PR_SUBJECT, v);
	} else if (field_is(field, {"body", "content"})) {
		r = contains(PR_BODY, v);
	} else if (field_is(field, {"from"})) {
		r = list(RES_OR, {contains(PR_SENDER_NAME, v),
		    contains(PR_SENDER_SMTP_ADDRESS, v),
		    contains(PR_SENT_REPRESENTING_NAME, v),
		    contains(PR_SENT_REPRESENTING_SMTP_ADDRESS, v)});
	} else if (field_is(field, {"to"})) {
		r = contains(PR_DISPLAY_TO, v);
	} else if (field_is(field, {"cc"})) {
		r = contains(PR_DISPLAY_CC, v);
	} else if (field_is(field, {"bcc"})) {
		r = contains(PR_DISPLAY_BCC, v);
	} else if (field_is(field, {"participants", "recipients"})) {
		r = list(RES_OR, {contains(PR_SENDER_NAME, v),
		    contains(PR_SENDER_SMTP_ADDRESS, v),
		    contains(PR_SENT_REPRESENTING_NAME, v),
		    contains(PR_SENT_REPRESENTING_SMTP_ADDRESS, v),
		    sub(PR_MESSAGE_RECIPIENTS, list(RES_OR, {
		        contains(PR_DISPLAY_NAME, v),
		        contains(PR_SMTP_ADDRESS, v),
		        contains(PR_EMAIL_ADDRESS, v)}))});
	} else if (field_is(field, {"attachment", "attachments",
	    "attachmentnames"})) {
		r = sub(PR_MESSAGE_ATTACHMENTS, list(RES_OR, {
		    contains(PR_ATTACH_LONG_FILENAME, v),
		    contains(PR_ATTACH_FILENAME, v)}));
	} else if (field_is(field, {"category", "categories", "keywords"})) {
		auto id = env.getId ? env.getId(NtCategories) : 0;
		r = id == 0 ? never() :
		    contains(PROP_TAG(PT_MV_UNICODE, id), v);
	} else if (field_is(field, {"hasattachment", "hasattachments"})) {
		auto b = bool_value(v, env.locale);
		if (!b)
			throw bad_value("hasattachment", v);
		r = eq_bool(PR_HASATTACH, *b);
	} else if (field_is(field, {"isread", "read"})) {
		auto b = bool_value(v, env.locale);
		if (!b)
			throw bad_value("isread", v);
		auto bm = mk<SBitMaskRestriction>();
		bm->bitmask_relop = *b ? BMR_NEZ : BMR_EQZ;
		bm->proptag = PR_MESSAGE_FLAGS;
		bm->mask = MSGFLAG_READ;
		r = res(RES_BITMASK, bm);
	} else if (field_is(field, {"received", "datereceived"})) {
		r = date(PR_MESSAGE_DELIVERY_TIME, v);
	} else if (field_is(field, {"sent", "datesent"})) {
		r = date(PR_CLIENT_SUBMIT_TIME, v);
	} else {
		/* The field is unknown. Search for the literal text. */
		r = contains(PR_SEARCH_ALL_INDEXED_PROPS, t.field + ":" + v);
	}
	return t.negated ? xnot(r) : r;
}

static constexpr unsigned int max_depth = 32;

SRestriction parser::unary(unsigned int depth)
{
	if (depth > max_depth)
		throw parse_error("query nested too deeply");
	const auto &t = next();
	switch (t.kind) {
	case token::NOT:
		return xnot(unary(depth + 1));
	case token::LPAREN: {
		auto r = expr(depth + 1);
		if (next().kind != token::RPAREN)
			throw parse_error("missing \")\"");
		return r;
	}
	case token::TERM:
		return term(t);
	case token::END:
		throw parse_error("unexpected end of query");
	default:
		throw parse_error("unexpected operator or \")\"");
	}
}

SRestriction parser::and_expr(unsigned int depth)
{
	std::vector<SRestriction> v{unary(depth)};
	for (;;) {
		auto k = peek().kind;
		if (k == token::AND) {
			next();
			v.push_back(unary(depth));
		} else if (k == token::TERM || k == token::LPAREN ||
		    k == token::NOT) {
			/* Terms without an operator between them are ANDed. */
			v.push_back(unary(depth));
		} else {
			break;
		}
	}
	return all(v);
}

SRestriction parser::expr(unsigned int depth)
{
	std::vector<SRestriction> v{and_expr(depth)};
	while (peek().kind == token::OR) {
		next();
		v.push_back(and_expr(depth));
	}
	return any(v);
}

SRestriction *parser::parse()
{
	if (peek().kind == token::END)
		return nullptr;
	auto r = expr(0);
	if (peek().kind != token::END)
		throw parse_error("unexpected \")\"");
	auto top = mk<SRestriction>();
	*top = r;
	return top;
}

/**
 * Translate an AQS query into a restriction
 *
 * @query: Text of the query in UTF-8
 * @env:   Allocator and named property lookup of the caller
 *
 * FindItem has such a query in QueryString. Text without a field name is
 * matched against PR_SEARCH_ALL_INDEXED_PROPS. A date stands for the day in
 * UTC. Returns nullptr for an empty query. Throws parse_error if the query
 * is malformed.
 */
SRestriction *build(std::string_view query, const Env &env)
{
	if (query.find('\0') != query.npos)
		throw parse_error("invalid character");
	parser p(query, env);
	return p.parse();
}

}
