// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <vector>
#include "../wsbase/rules.hpp"

namespace tinyxml2 {
class XMLElement;
}

/* XML I/O of the inbox rules, MS-OXWSRULES v9.0 */
namespace gromox::EWS::Rules {

using namespace wsbase::Rules;

extern Rule parse_rule(const tinyxml2::XMLElement *);
extern std::vector<Operation> parse_operations(const tinyxml2::XMLElement *);
extern void write_rule(tinyxml2::XMLElement *parent, const Rule &);
extern void write_errors(tinyxml2::XMLElement *parent, const std::vector<OperationError> &);

}
