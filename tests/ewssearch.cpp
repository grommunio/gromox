// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include <gromox/textmaps.hpp>
#include "../exch/wsbase/search.hpp"

using namespace gromox::wsbase::Search;
using K = Node::Kind;

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); return EXIT_FAILURE; } } while (false)

/* Compact rendering of a tree, to compare against */
static std::string dump(const Node &n)
{
	static constexpr const char *fields[] = {"", "subject:", "body:", "from:",
		"to:", "cc:", "participants:", "attachment:", "category:",
		"hasattachment:", "isread:"};
	switch (n.kind) {
	case K::term:
		if (n.field == Field::received || n.field == Field::sent) {
			auto edge = [](int64_t v, int64_t open) {
				return v == open ? std::string("*") : std::to_string(v);
			};
			return std::string(n.field == Field::received ? "received" : "sent") +
			       "[" + edge(n.from, INT64_MIN) + "," + edge(n.until, INT64_MAX) + ")";
		}
		return std::string(fields[static_cast<size_t>(n.field)]) + "[" + n.text + "]";
	case K::none:
		return "none";
	case K::negate:
		return "!" + dump(n.children.front());
	default: {
		std::string out = n.kind == K::all ? "all(" : "any(";
		for (size_t i = 0; i < n.children.size(); ++i)
			out += (i ? "," : "") + dump(n.children[i]);
		return out + ")";
	}
	}
}

static std::string p(const char *text, const char *locale = nullptr)
{
	auto q = parse(text, locale);
	if (q.tooComplex)
		return "complex";
	return q.empty ? "empty" : dump(q.root);
}

static int t_terms()
{
	CHECK(p("") == "empty");
	CHECK(p("  \t ") == "empty");
	CHECK(p("seed") == "[seed]");
	CHECK(p("alpha beta") == "all([alpha],[beta])");
	CHECK(p("alpha AND beta") == "all([alpha],[beta])");
	CHECK(p("alpha OR beta") == "any([alpha],[beta])");
	/* Operators are upper case only */
	CHECK(p("alpha or beta") == "all([alpha],[or],[beta])");
	CHECK(p("a b OR c d") == "any(all([a],[b]),all([c],[d]))");
	CHECK(p("alpha NOT beta") == "all([alpha],![beta])");
	CHECK(p("alpha -beta") == "all([alpha],![beta])");
	CHECK(p("alpha - beta") == "all([alpha],[beta])");
	CHECK(p("alpha -") == "[alpha]");
	CHECK(p("pre-fix") == "[pre-fix]");
	CHECK(p("x (a OR b)") == "all([x],any([a],[b]))");
	CHECK(p("\"alpha beta\" gamma") == "all([alpha beta],[gamma])");
	CHECK(p("gamma*") == "[gamma]");
	CHECK(p("*") == "none");
	return EXIT_SUCCESS;
}

static int t_fields()
{
	CHECK(p("subject:gamma") == "subject:[gamma]");
	CHECK(p("Subject:gamma") == "subject:[gamma]");
	CHECK(p("from:\"Zeb Quartz\"") == "from:[Zeb Quartz]");
	CHECK(p("to:a cc:b participants:c") == "all(to:[a],cc:[b],participants:[c])");
	CHECK(p("body:x attachment:y category:z") == "all(body:[x],attachment:[y],category:[z])");
	CHECK(p("hasattachment:true") == "hasattachment:[true]");
	CHECK(p("hasattachment:No") == "hasattachment:[false]");
	CHECK(p("isread:false") == "isread:[false]");
	CHECK(p("isread:maybe") == "none");
	CHECK(p("subject:") == "none");
	/* Not a keyword, so one literal term */
	CHECK(p("nosuchkw:foo") == "[nosuchkw:foo]");
	CHECK(p("http://example.com/x") == "[http://example.com/x]");
	CHECK(p("-from:bob") == "!from:[bob]");
	CHECK(p("subject: gamma") == "subject:[gamma]");
	CHECK(p("from: bob gamma") == "all(from:[bob],[gamma])");
	CHECK(p("subject:(a OR b)") == "any(subject:[a],subject:[b])");
	CHECK(p("x NOT subject:(a)") == "all([x],!subject:[a])");
	CHECK(p("subject:(a from:b)") == "all(subject:[a],from:[b])");
	CHECK(p("x subject:") == "all([x],none)");
	/* Excluding nothing leaves everything */
	CHECK(p("x -subject:") == "all([x],!none)");
	return EXIT_SUCCESS;
}

static int t_tolerance()
{
	CHECK(p("\"open phrase") == "[open phrase]");
	CHECK(p("(a b") == "all([a],[b])");
	CHECK(p("a) b") == "all([a],[b])");
	CHECK(p("OR a") == "[a]");
	CHECK(p("a OR") == "[a]");
	CHECK(p("NOT") == "empty");
	CHECK(p("a NOT") == "[a]");
	CHECK(p("()") == "empty");
	CHECK(p("a \"") == "[a]");
	CHECK(p("a \"\"") == "all([a],none)");
	return EXIT_SUCCESS;
}

static int t_limits()
{
	std::string many, deep;
	for (size_t i = 0; i < Query::MAX_TERMS; ++i)
		many += "w ";
	CHECK(!parse(many).tooComplex);
	CHECK(parse(many + "w").tooComplex);
	for (size_t i = 0; i < Query::MAX_DEPTH; ++i)
		deep += "(";
	CHECK(!parse(deep + "x").tooComplex);
	CHECK(parse("((" + deep + "x").tooComplex);
	CHECK(!parse("\"" + std::string(Query::MAX_LENGTH - 2, 'w') + "\"").tooComplex);
	CHECK(parse("\"" + std::string(Query::MAX_LENGTH, 'w') + "\"").tooComplex);
	return EXIT_SUCCESS;
}

/* Times in UTC, as EXC reads them */
static int t_dates()
{
	/* Outlook asks for the results older than the last one it shows */
	CHECK(p("report received<2025-05-22T12:52:37") == "all([report],received[*,1747918357))");
	CHECK(p("received<=2026-12-16T14:47:34") == "received[*,1797432455)");
	CHECK(p("received>2026-12-16T14:47:34") == "received[1797432455,*)");
	CHECK(p("received>=2026-12-16T14:47:34") == "received[1797432454,*)");
	CHECK(p("received=2026-12-16T14:47:34") == "received[1797432454,1797432455)");
	CHECK(p("received:2026-12-16T14:47:34") == "received[1797432454,1797432455)");
	/* A date is a day, a time without seconds a minute */
	CHECK(p("received:2026-12-16") == "received[1797379200,1797465600)");
	CHECK(p("received: 2026-12-16") == "received[1797379200,1797465600)");
	CHECK(p("received<=2026-12-16") == "received[*,1797465600)");
	CHECK(p("received=2026-12-16T14:47") == "received[1797432420,1797432480)");
	CHECK(p("received<2026-12-16T14:47:34Z") == "received[*,1797432454)");
	CHECK(p("received>2026-12-16T14:47:34.5") == "received[1797432455,*)");
	CHECK(p("received<\"2026-12-16 14:47:34\"") == "received[*,1797432454)");
	CHECK(p("received<16.12.2026") == "received[*,1797379200)");
	CHECK(p("received<12/16/2026") == "received[*,1797379200)");
	CHECK(p("RECEIVED<2026-12-16") == "received[*,1797379200)");
	CHECK(p("sent>=2026-12-16") == "sent[1797379200,*)");
	CHECK(p("NOT received<2026-12-16") == "!received[*,1797379200)");
	CHECK(p("a received<2026-12-16 OR b") == "any(all([a],received[*,1797379200)),[b])");
	/* What is no date stays a word */
	CHECK(p("received<foo") == "[received<foo]");
	CHECK(p("received<2026-13-45") == "[received<2026-13-45]");
	CHECK(p("received<2026-04-31") == "[received<2026-04-31]");
	CHECK(p("received:2026-12-16T14") == "[received:2026-12-16T14]");
	CHECK(p("received") == "[received]");
	CHECK(p("receivedx<2026-12-16") == "[receivedx<2026-12-16]");
	CHECK(p("received=<2026-12-16") == "[received=<2026-12-16]");
	CHECK(parse("report received<2026-12-16").terms == std::vector<std::string>{"report"});
	return EXIT_SUCCESS;
}

static int t_searchterms()
{
	auto q = parse("subject:Gamma \"Alpha Beta\" gamma hasattachment:true -Delta");
	CHECK(q.terms == (std::vector<std::string>{"gamma", "alpha", "beta", "delta"}));
	CHECK(parse("").terms.empty());
	return EXIT_SUCCESS;
}

static int t_locales()
{
	CHECK(p("betreff:report von:anna", "de-DE") == "all(subject:[report],from:[anna])");
	CHECK(p("Betreff:report", "de-de") == "subject:[report]");
	CHECK(p("betreff:report", "de-AT") == "subject:[report]");
	CHECK(p("subject:report", "de-DE") == "subject:[report]");
	CHECK(p("betreff:report", "en-US") == "[betreff:report]");
	CHECK(p("betreff:report") == "[betreff:report]");
	CHECK(p("hatanlagen:ja", "de-DE") == "hasattachment:[true]");
	CHECK(p("hatanlagen:falsch", "de-DE") == "hasattachment:[false]");
	CHECK(p("isread:yes", "de-DE") == "isread:[true]");
	CHECK(p("empfangen<2026-12-16", "de-DE") == "received[*,1797379200)");
	CHECK(p("gesendet:16.12.2026", "de-DE") == "sent[1797379200,1797465600)");
	CHECK(p("empfangen<2026-12-16", "fr-FR") == "[empfangen<2026-12-16]");
	CHECK(p("objet:report", "fr-CA") == "subject:[report]");
	/* Case folds beyond ASCII */
	CHECK(p("ТЕМА:report", "ru-RU") == "subject:[report]");
	CHECK(p("主旨:report", "zh-TW") == "subject:[report]");
	CHECK(p("主旨:report", "zh-hk") == "subject:[report]");
	CHECK(p("主题:report", "zh-CN") == "subject:[report]");
	CHECK(p("тема:report", "sr_RS") == "subject:[report]");
	CHECK(p("tema:report", "sr_RS@latin") == "subject:[report]");
	return EXIT_SUCCESS;
}

int main()
{
	gromox::textmaps_init(getenv("TEST_PATH"));
	for (auto fn : {t_terms, t_fields, t_tolerance, t_limits, t_dates,
	     t_searchterms, t_locales})
		if (fn() != EXIT_SUCCESS)
			return EXIT_FAILURE;
	return EXIT_SUCCESS;
}
