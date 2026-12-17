// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <cstddef>
#include <functional>
#include <stdexcept>
#include <string_view>
#include <gromox/mapi_types.hpp>
#include <gromox/mapidefs.h>

namespace gromox::EWS::AQS {

/**
 * Services that build() takes from its caller
 *
 * @alloc:  Allocate memory that lives as long as the restriction
 * @getId:  Resolve a named property, 0 if it does not exist
 * @locale: Language of field names and yes/no values besides English
 */
struct Env {
	std::function<void *(size_t)> alloc;
	std::function<gromox::propid_t(const PROPERTY_NAME &)> getId;
	const char *locale = nullptr;
};

struct parse_error : public std::runtime_error {
	using std::runtime_error::runtime_error;
};

extern RESTRICTION *build(std::string_view query, const Env &);

}
