// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <cstdint>
#include <gromox/mapi_types.hpp>

struct db_conn;

extern bool fts_eval_all_indexed(const db_conn &, uint64_t msgid, const SContentRestriction &);
