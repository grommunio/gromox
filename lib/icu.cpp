// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>
#ifdef __OpenBSD__
	/* they broke the ability for users to set U_DEFINE_FALSE_AND_TRUE */
#else
#	define U_DEFINE_FALSE_AND_TRUE 0
#endif
#include <unicode/uchar.h>
#include <unicode/unorm2.h>
#include <unicode/uscript.h>
#include <unicode/utf16.h>
#include <unicode/utf8.h>
#if defined(U_DEFINE_FALSE_AND_TRUE) && U_DEFINE_FALSE_AND_TRUE
#	undef FALSE
#	undef TRUE
#endif
#include <gromox/util.hpp>
#undef FALSE
#undef TRUE

namespace gromox {

/* Raise this with every change of what utf8_fold returns for some text. */
static constexpr uint8_t FOLD_REVISION = 0;

/* Whether @c is from a block of diacritics that no script has for itself */
static bool general_mark(UChar32 c)
{
	switch (ublock_getCode(c)) {
	case UBLOCK_COMBINING_DIACRITICAL_MARKS:
	case UBLOCK_COMBINING_DIACRITICAL_MARKS_EXTENDED:
	case UBLOCK_COMBINING_DIACRITICAL_MARKS_SUPPLEMENT:
	case UBLOCK_COMBINING_MARKS_FOR_SYMBOLS:
	case UBLOCK_COMBINING_HALF_MARKS:
		return true;
	default:
		return false;
	}
}

/**
 * Remove the diacritics of one code point.
 * @c:   code point
 * @nfd: canonical decomposition
 *
 * Only Latin, Greek and Cyrillic letters lose their marks. In other scripts
 * a mark is often a letter of its own. U+0345 stays because it has a case
 * folding. Folding the case first makes a letter of it, which text that is
 * folded in both ways has to keep. Greek letters that are precomposed with
 * U+0345 lose it all the same, and their decomposed spelling then folds to
 * something else.
 *
 * Returns the base letter, @c if there is nothing to remove, or U_SENTINEL
 * if @c is a diacritic itself.
 */
static UChar32 strip_diacritics(UChar32 c, const UNormalizer2 *nfd)
{
	if (u_charType(c) == U_NON_SPACING_MARK)
		return general_mark(c) &&
		       u_foldCase(c, U_FOLD_CASE_DEFAULT) == c ? U_SENTINEL : c;
	UErrorCode err = U_ZERO_ERROR;
	auto script = uscript_getScript(c, &err);
	if (U_FAILURE(err) || (script != USCRIPT_LATIN &&
	    script != USCRIPT_GREEK && script != USCRIPT_CYRILLIC))
		return c;
	UChar dec[8];
	auto len = unorm2_getDecomposition(nfd, c, dec, std::size(dec), &err);
	if (U_FAILURE(err) || len <= 0)
		return c;
	int32_t i = 0;
	UChar32 base, mark;
	U16_NEXT(dec, i, len, base);
	while (i < len) {
		U16_NEXT(dec, i, len, mark);
		if (u_charType(mark) != U_NON_SPACING_MARK)
			return c;
	}
	return base;
}

int icu_available()
{
	/* Need not be ICU, just a potent-enough library. */
	return 1;
}

/**
 * Fold the case of text and/or remove its diacritics.
 * @s:     UTF-8 text
 * @flags: UTF8FOLD_CASE, UTF8FOLD_NONSPACE or both
 *
 * Every code point is mapped on its own and to one code point at most. A
 * substring of well-formed text is hence still a substring after folding.
 * Bytes that are not UTF-8 are copied. They can form a new character where
 * a mark between them is removed, and folding again changes the result then.
 *
 * Returns the folded text.
 */
std::string utf8_fold(std::string_view s, unsigned int flags)
{
	std::string out;
	out.reserve(s.size());
	UErrorCode err = U_ZERO_ERROR;
	auto nfd = flags & UTF8FOLD_NONSPACE ? unorm2_getNFDInstance(&err) : nullptr;
	if (U_FAILURE(err))
		nfd = nullptr;
	auto src = s.data();
	int32_t len = s.size();
	for (int32_t i = 0; i < len; ) {
		auto start = i;
		UChar32 c;
		U8_NEXT(src, i, len, c);
		if (c < 0) {
			out.append(&src[start], i - start);
			continue;
		}
		if (c < 0x80) {
			/* ASCII has no marks, and only A to Z fold. */
			if ((flags & UTF8FOLD_CASE) && c >= 'A' && c <= 'Z')
				c += 'a' - 'A';
			out += static_cast<char>(c);
			continue;
		}
		auto f = c;
		/*
		 * Fold the case, remove the diacritics and fold the case once
		 * more. U+0130 has no case folding, becomes I without its dot,
		 * and that folds to i.
		 */
		if (flags & UTF8FOLD_CASE)
			f = u_foldCase(f, U_FOLD_CASE_DEFAULT);
		if (nfd != nullptr) {
			f = strip_diacritics(f, nfd);
			if (f < 0)
				continue;
			if (flags & UTF8FOLD_CASE)
				f = u_foldCase(f, U_FOLD_CASE_DEFAULT);
		}
		if (f == c) {
			out.append(&src[start], i - start);
			continue;
		}
		char enc[U8_MAX_LENGTH];
		int32_t n = 0;
		U8_APPEND_UNSAFE(enc, n, f);
		out.append(enc, n);
	}
	return out;
}

/**
 * Tell which rules and which Unicode data utf8_fold works with.
 *
 * Returns a number that changes when utf8_fold may give another result for
 * the same text. Folded text that was stored before is to be made anew then.
 */
unsigned int utf8_fold_version()
{
	UVersionInfo v;
	u_getUnicodeVersion(v);
	/* A Unicode version has three fields. ICU leaves v[3] at 0. */
	return v[0] << 24 | v[1] << 16 | v[2] << 8 | FOLD_REVISION;
}

/**
 * A byte that is not UTF-8 counts as a letter. Han, kana, Thai and similar
 * text has no spaces between its words. Its characters are recognized by
 * their line breaking class, and a word may start and end at each of them.
 */
static inline bool is_word_char(UChar32 c)
{
	if (c < 0)
		return true;
	switch (u_getIntPropertyValue(c, UCHAR_LINE_BREAK)) {
	case U_LB_IDEOGRAPHIC:
	case U_LB_CONDITIONAL_JAPANESE_STARTER:
	case U_LB_COMPLEX_CONTEXT:
		return false;
	default:
		return c == '_' || u_isalnum(c) ||
		       (U_GET_GC_MASK(c) & U_GC_M_MASK);
	}
}

/* Returns whether offset @pos of @s is not inside a word. */
static bool word_boundary(const char *s, int32_t len, int32_t pos)
{
	if (pos == 0 || pos == len)
		return true;
	UChar32 before, after;
	auto i = pos;
	U8_PREV(s, 0, i, before);
	U8_NEXT(s, pos, len, after);
	return !is_word_char(before) || !is_word_char(after);
}

/**
 * Search @rhs in @lhs where it does not start inside a word.
 * @whole_words: it must not end inside a word either
 *
 * A word consists of letters, digits, combining marks and '_'.
 */
bool content_word_match(const char *lhs, const char *rhs, bool icase,
    bool whole_words)
{
	int32_t nlen = strlen(rhs), hlen = strlen(lhs);
	if (nlen == 0)
		return true;
	for (auto p = lhs; *p != '\0'; ) {
		auto hit = icase ? strcasestr(p, rhs) : strstr(p, rhs);
		if (hit == nullptr)
			return false;
		int32_t start = hit - lhs;
		if (word_boundary(lhs, hlen, start) &&
		    (!whole_words || word_boundary(lhs, hlen, start + nlen)))
			return true;
		p = hit + 1;
	}
	return false;
}

int calc_subject_prefix_len(const char *s)
{
	auto len = strlen(s);
	if (len > INT32_MAX)
		len = INT32_MAX;
	int32_t ofs = 0, slen = len;
	for (unsigned int i = 0; i <= 3 && ofs < slen; ++i) {
		UChar32 c;
		U8_NEXT(s, ofs, slen, c);
		if (c < 0)
			return -1;
		if (i > 0 && c == ':') {
			if (ofs >= slen)
				return 0;
			U8_NEXT(s, ofs, slen, c);
			if (c < 0)
				return -1;
			return u_isWhitespace(c) ? ofs : 0;
		}
		if (i == 3 || !u_isalnum(c))
			return 0;
	}
	return 0;
}

}
