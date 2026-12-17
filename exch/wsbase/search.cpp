// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <strings.h>
#include <libHX/ctype_helper.h>
#include <libHX/string.h>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>
#include "search.hpp"

using namespace gromox::wsbase::Search;

namespace {

/**
 * @group: The token is a keyword in front of a parenthesis
 */
struct Token {
	enum class Kind : uint8_t { word, lparen, rparen, op_and, op_or, op_not, end };

	Kind kind = Kind::end;
	Field field = Field::any;
	bool group = false;
	std::string text;
	int64_t from = INT64_MIN, until = INT64_MAX;
};

struct Keyword {
	const char *name;
	Field field;
};

static constexpr Keyword keywords[] = {
	{"subject", Field::subject}, {"body", Field::body},
	{"from", Field::from}, {"to", Field::to}, {"cc", Field::cc},
	{"participants", Field::participants},
	{"attachment", Field::attachment}, {"category", Field::category},
	{"hasattachment", Field::hasattachment}, {"isread", Field::isread},
};

/* Keywords that compare a date */
static constexpr Keyword date_keywords[] = {
	{"received", Field::received}, {"sent", Field::sent},
};

/**
 * @name:   name in English or in the language of @locale
 * @locale: BCP-47 identifier
 */
static std::optional<Field> find_keyword(std::span<const Keyword> table,
    std::string_view name, const char *locale)
{
	/*
	 * XXX: Missing translation from BCP-47 to XPG. It is mostly
	 * compatible, because lib/textmaps.cpp substitutes s/-/_/, but that
	 * won't work for sr-Cyrl-RS <=> sr_RS / sr-Latn-RS <=> sr_RS@latin.
	 */
	auto en = gromox::search_keyword(locale, name);
	if (en != nullptr)
		name = en;
	for (const auto &kw : table)
		if (name.size() == strlen(kw.name) &&
		    strncasecmp(name.data(), kw.name, name.size()) == 0)
			return kw.field;
	return std::nullopt;
}

/**
 * Parse a date or a time in UTC, in a form that EXC accepts. Returns the
 * start and the length of the span the value stands for.
 */
static std::optional<std::pair<int64_t, int64_t>>
date_value(const std::string &s)
{
	static constexpr struct {
		const char *fmt;
		int64_t span;
	} forms[] = {
		{"%Y-%m-%dT%H:%M:%S", 1}, {"%Y-%m-%d %H:%M:%S", 1},
		{"%Y-%m-%dT%H:%M", 60}, {"%Y-%m-%d %H:%M", 60},
		{"%Y-%m-%d", 86400}, {"%d.%m.%Y", 86400}, {"%m/%d/%Y", 86400},
	};
	for (const auto &f : forms) {
		struct tm tm{};
		auto end = strptime(s.c_str(), f.fmt, &tm);
		if (end == nullptr)
			continue;
		if (f.span == 1 && *end == '.')
			end += 1 + strspn(end + 1, "0123456789");
		if (f.span < 86400 && *end == 'Z')
			++end;
		if (*end != '\0')
			continue;
		auto mday = tm.tm_mday;
		auto t = timegm(&tm);
		/*
		 * timegm can normalize e.g. 31 April into 1 May.
		 * Reject such odd input strings.
		 */
		if (tm.tm_mday == mday)
			return std::pair<int64_t, int64_t>{t, f.span};
	}
	return std::nullopt;
}

class Lexer {
	public:
	Lexer(std::string_view s, const char *locale) :
		m_in(s), m_locale(locale) { advance(); }
	const Token &peek() const { return m_cur; }
	Token take();

	private:
	std::string quoted(bool *closed = nullptr);
	std::string bare();
	bool comparison();
	void advance();

	std::string_view m_in;
	const char *m_locale = nullptr;
	size_t m_pos = 0;
	Token m_cur;
};

class Parser {
	public:
	Parser(std::string_view s, Query &q, const char *locale) :
		m_lex(s, locale), m_query(q), m_locale(locale) {}

	std::optional<Node> expression(size_t depth);
	bool atEnd();

	private:
	static std::optional<Node> group(Node::Kind, std::vector<Node> &&);
	std::optional<Node> conjunction(size_t depth);
	std::optional<Node> unary(size_t depth);
	static void assign(Node &, Field);
	std::optional<Node> term(Token &&);

	Lexer m_lex;
	Query &m_query;
	const char *m_locale = nullptr;
	size_t m_terms = 0;
};

Token Lexer::take()
{
	Token t = std::move(m_cur);
	advance();
	return t;
}

std::string Lexer::quoted(bool *closed)
{
	/* A missing closing quote is tolerated */
	auto end = m_in.find('"', ++m_pos);
	if (closed != nullptr)
		*closed = end != m_in.npos;
	if (end == m_in.npos)
		end = m_in.size();
	std::string text(m_in.substr(m_pos, end - m_pos));
	m_pos = std::min(end + 1, m_in.size());
	return text;
}

std::string Lexer::bare()
{
	auto start = m_pos;
	while (m_pos < m_in.size() && !HX_isspace(m_in[m_pos]) &&
	       m_in[m_pos] != '(' && m_in[m_pos] != ')')
		++m_pos;
	std::string text(m_in.substr(start, m_pos - start));
	text.erase(std::remove(text.begin(), text.end(), '"'), text.end());
	return text;
}

/* `received` or `sent` with an operator and a date, else nothing */
bool Lexer::comparison()
{
	/* Ends of the range in spans after the date, -1 for an open end */
	static constexpr struct {
		std::string_view op;
		int from, until;
	} ops[] = {
		{"<=", -1, 1}, {">=", 0, -1}, {"<", -1, 0}, {">", 1, -1},
		{"=", 0, 1}, {":", 0, 1},
	};
	auto len = m_in.find_first_of(" \t\r\n\v\f()\"<>=:", m_pos);
	if (len == m_in.npos || len == m_pos)
		return false;
	len -= m_pos;
	auto field = find_keyword(date_keywords, m_in.substr(m_pos, len),
	             m_locale);
	if (!field)
		return false;
	auto tail = m_in.substr(m_pos + len);
	auto o = std::find_if(std::begin(ops), std::end(ops),
	         [&](const auto &x) { return tail.starts_with(x.op); });
	if (o == std::end(ops))
		return false;
	auto start = m_pos;
	m_pos += len + o->op.size();
	while (m_pos < m_in.size() && HX_isspace(m_in[m_pos]))
		++m_pos;
	auto value = date_value(m_pos < m_in.size() && m_in[m_pos] == '"' ?
	             quoted() : bare());
	if (!value) {
		m_pos = start;
		return false;
	}
	auto [t, span] = *value;
	m_cur.kind  = Token::Kind::word;
	m_cur.field = *field;
	if (o->from >= 0)
		m_cur.from = t + o->from * span;
	if (o->until >= 0)
		m_cur.until = t + o->until * span;
	return true;
}

void Lexer::advance()
{
	m_cur = {};
	while (m_pos < m_in.size() && HX_isspace(m_in[m_pos]))
		++m_pos;
	if (m_pos >= m_in.size())
		return;
	char c = m_in[m_pos];
	if (c == '(' || c == ')') {
		m_cur.kind = c == '(' ? Token::Kind::lparen : Token::Kind::rparen;
		++m_pos;
		return;
	}
	if (c == '-' && m_pos + 1 < m_in.size() && !HX_isspace(m_in[m_pos+1])) {
		m_cur.kind = Token::Kind::op_not;
		++m_pos;
		return;
	}
	m_cur.kind = Token::Kind::word;
	if (c == '"') {
		bool closed = false;
		m_cur.text = quoted(&closed);
		/* A lone quote at the end does not start a phrase */
		if (m_cur.text.empty() && !closed)
			m_cur.kind = Token::Kind::end;
		return;
	}
	if (comparison())
		return;
	auto colon = m_pos;
	while (colon < m_in.size() && !HX_isspace(m_in[colon]) &&
	       m_in[colon] != '(' && m_in[colon] != ')' &&
	       m_in[colon] != '"' && m_in[colon] != ':')
		++colon;
	if (colon < m_in.size() && m_in[colon] == ':')
		if (auto field = find_keyword(keywords,
		    m_in.substr(m_pos, colon - m_pos), m_locale)) {
			m_cur.field = *field;
			m_pos = colon + 1;
			/* Whitespace may separate the value from the keyword */
			while (m_pos < m_in.size() && HX_isspace(m_in[m_pos]))
				++m_pos;
			if (m_pos < m_in.size() && m_in[m_pos] == '(')
				m_cur.group = true;
			else if (m_pos < m_in.size() && m_in[m_pos] == '"')
				m_cur.text = quoted();
			else
				m_cur.text = bare();
			return;
		}
	m_cur.text = bare();
	if (m_cur.text == "AND")
		m_cur.kind = Token::Kind::op_and;
	else if (m_cur.text == "OR")
		m_cur.kind = Token::Kind::op_or;
	else if (m_cur.text == "NOT")
		m_cur.kind = Token::Kind::op_not;
}

std::optional<Node> Parser::expression(size_t depth)
{
	if (depth > Query::MAX_DEPTH) {
		m_query.tooComplex = true;
		return std::nullopt;
	}
	std::vector<Node> alts;
	for (;;) {
		if (auto n = conjunction(depth))
			alts.emplace_back(std::move(*n));
		if (m_query.tooComplex || m_lex.peek().kind != Token::Kind::op_or)
			break;
		m_lex.take();
	}
	return group(Node::Kind::any, std::move(alts));
}

/* Skip closing parentheses that have no opening one */
bool Parser::atEnd()
{
	while (m_lex.peek().kind == Token::Kind::rparen)
		m_lex.take();
	return m_lex.peek().kind == Token::Kind::end;
}

std::optional<Node> Parser::group(Node::Kind kind, std::vector<Node> &&nodes)
{
	if (nodes.empty())
		return std::nullopt;
	if (nodes.size() == 1)
		return std::move(nodes.front());
	Node n;
	n.kind = kind;
	n.children = std::move(nodes);
	return n;
}

std::optional<Node> Parser::conjunction(size_t depth)
{
	std::vector<Node> parts;
	while (!m_query.tooComplex) {
		auto kind = m_lex.peek().kind;
		if (kind == Token::Kind::end || kind == Token::Kind::rparen ||
		    kind == Token::Kind::op_or)
			break;
		if (kind == Token::Kind::op_and) {
			m_lex.take();
			continue;
		}
		if (auto n = unary(depth))
			parts.emplace_back(std::move(*n));
	}
	return group(Node::Kind::all, std::move(parts));
}

std::optional<Node> Parser::unary(size_t depth)
{
	if (depth > Query::MAX_DEPTH) {
		m_query.tooComplex = true;
		return std::nullopt;
	}
	Token tok = m_lex.take();
	if (tok.kind == Token::Kind::op_not) {
		auto kind = m_lex.peek().kind;
		if (kind != Token::Kind::word && kind != Token::Kind::lparen &&
		    kind != Token::Kind::op_not)
			return std::nullopt;
		auto child = unary(depth + 1);
		if (!child)
			return std::nullopt;
		Node n;
		n.kind = Node::Kind::negate;
		n.children.emplace_back(std::move(*child));
		return n;
	}
	if (tok.kind == Token::Kind::lparen) {
		auto n = expression(depth + 1);
		if (m_lex.peek().kind == Token::Kind::rparen)
			m_lex.take();
		return n;
	}
	if (tok.group) {
		m_lex.take();
		auto n = expression(depth + 1);
		if (m_lex.peek().kind == Token::Kind::rparen)
			m_lex.take();
		if (n)
			assign(*n, tok.field);
		return n;
	}
	return term(std::move(tok));
}

/* Limit the terms of a group to the field of the keyword before it */
void Parser::assign(Node &n, Field field)
{
	if (n.kind == Node::Kind::term && n.field == Field::any)
		n.field = field;
	for (auto &child : n.children)
		assign(child, field);
}

std::optional<Node> Parser::term(Token &&tok)
{
	/* A lone hyphen separates words and is not a term itself */
	if (tok.field == Field::any && !tok.text.empty() &&
	    tok.text.find_first_not_of('-') == tok.text.npos)
		return std::nullopt;
	if (++m_terms > Query::MAX_TERMS) {
		m_query.tooComplex = true;
		return std::nullopt;
	}
	Node n;
	n.field = tok.field;
	if (tok.field == Field::received || tok.field == Field::sent) {
		/* A date is no search term */
		n.kind  = Node::Kind::term;
		n.from  = tok.from;
		n.until = tok.until;
		return n;
	}
	if (tok.field == Field::hasattachment || tok.field == Field::isread) {
		auto v = gromox::parse_bool_strict(tok.text.c_str());
		if (!v)
			v = gromox::parse_bool_strict(
			    gromox::search_keyword(m_locale, tok.text));
		if (v) {
			n.kind = Node::Kind::term;
			n.text = *v ? "true" : "false";
		}
		return n;
	}

	/* A trailing wildcard adds nothing to a substring match */
	while (!tok.text.empty() && tok.text.back() == '*')
		tok.text.pop_back();
	auto first = tok.text.find_first_not_of(" \t\r\n");
	if (first == tok.text.npos)
		return n;
	auto last = tok.text.find_last_not_of(" \t\r\n");
	n.kind = Node::Kind::term;
	n.text = tok.text.substr(first, last - first + 1);

	for (auto &&word : gromox::gx_split_ws(n.text)) {
		HX_strlower(word.data());
		if (std::find(m_query.terms.begin(), m_query.terms.end(), word) == m_query.terms.end())
			m_query.terms.emplace_back(std::move(word));
	}
	return n;
}

}

namespace gromox::wsbase::Search {

/**
 * Parse the query text of a search
 *
 * Terms are combined with AND unless `OR` is written between them. `NOT` and a
 * leading minus signifies exclusion, parentheses do group, and quotes keep
 * words together. Operators are only recognized in upper case. A term may be
 * limited to a field with a keyword prefix such as `subject:` or `from:`, any
 * other prefix is part of the term. `received` and `sent` compare with `:`,
 * `=`, `<`, `<=`, `>` or `>=` against a date or a time in UTC. Keywords and
 * yes/no values may be in English or in the language of @locale.
 */
Query parse(std::string_view text, const char *locale)
{
	Query q;
	if (text.size() > Query::MAX_LENGTH) {
		q.tooComplex = true;
		return q;
	}
	Parser parser(text, q, locale);
	std::vector<Node> parts;
	while (!q.tooComplex && !parser.atEnd())
		if (auto n = parser.expression(0))
			parts.emplace_back(std::move(*n));
	if (q.tooComplex) {
		q.terms.clear();
		return q;
	}
	if (parts.empty())
		return q;
	q.empty = false;
	if (parts.size() == 1) {
		q.root = std::move(parts.front());
	} else {
		q.root.kind = Node::Kind::all;
		q.root.children = std::move(parts);
	}
	return q;
}

}
