// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <sqlite3.h>
#include <gromox/defs.h>

namespace gromox {

/* Call in a write transaction after dbop_sqlite_create and textmaps_init. */
extern GX_EXPORT errno_t mkstore_private(sqlite3 *, unsigned int user_id, const char *lang, const char *datadir, unsigned int dbop_flags);
extern GX_EXPORT errno_t mkstore_public(sqlite3 *, unsigned int domain_id, const char *datadir, unsigned int dbop_flags);

}
