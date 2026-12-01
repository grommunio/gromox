// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <strings.h>
#include <libHX/ctype_helper.h>
#include <libHX/string.h>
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

static std::optional<Field> find_keyword(std::string_view name)
{
	for (const auto &kw : keywords)
		if (name.size() == strlen(kw.name) &&
		    strncasecmp(name.data(), kw.name, name.size()) == 0)
			return kw.field;
	return std::nullopt;
}

class Lexer {
	public:
	explicit Lexer(std::string_view s) : m_in(s) { advance(); }
	const Token &peek() const { return m_cur; }
	Token take();

	private:
	std::string quoted(bool *closed = nullptr);
	std::string bare();
	void advance();

	std::string_view m_in;
	size_t m_pos = 0;
	Token m_cur;
};

class Parser {
	public:
	Parser(std::string_view s, Query &q) : m_lex(s), m_query(q) {}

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
	auto colon = m_pos;
	while (colon < m_in.size() && !HX_isspace(m_in[colon]) &&
	       m_in[colon] != '(' && m_in[colon] != ')' &&
	       m_in[colon] != '"' && m_in[colon] != ':')
		++colon;
	if (colon < m_in.size() && m_in[colon] == ':')
		if (auto field = find_keyword(m_in.substr(m_pos, colon - m_pos))) {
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
	if (tok.field == Field::hasattachment || tok.field == Field::isread) {
		auto v = gromox::parse_bool_strict(tok.text.c_str());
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
 * other prefix is part of the term.
 */
Query parse(std::string_view text)
{
	Query q;
	if (text.size() > Query::MAX_LENGTH) {
		q.tooComplex = true;
		return q;
	}
	Parser parser(text, q);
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
