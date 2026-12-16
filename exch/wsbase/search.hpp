// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace gromox::wsbase::Search {

enum class Field : uint8_t {
	any, subject, body, from, to, cc, participants, attachment, category,
	hasattachment, isread, received, sent,
};

/**
 * @field: What a term is matched against
 * @text:  Literal "true" or "false" if @field is boolean
 * @from:  Start of the time range of a received or sent term, in UTC seconds
 * @until: End of that range, which it does not include
 */
struct Node {
	enum class Kind : uint8_t {
		term, // text is to be found in field
		all, // every child matches
		any, // at least one child matches
		negate, // the only child does not match
		none, // matches no item
	};

	Kind kind = Kind::none;
	Field field = Field::any;
	std::string text;
	int64_t from = INT64_MIN, until = INT64_MAX;
	std::vector<Node> children;
};

/**
 * @empty: Nothing to search for, root is unset
 * @tooComplex: A limit was exceeded, root is unset
 * @terms: Lower-case words for SearchTerms
 */
struct Query {
	/* Limits past which a query is refused */
	static constexpr size_t MAX_TERMS = 64, MAX_DEPTH = 16, MAX_LENGTH = 4096;

	bool empty = true, tooComplex = false;
	Node root;
	std::vector<std::string> terms;
};

extern Query parse(std::string_view, const char *locale = nullptr);

}
