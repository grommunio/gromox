#pragma once
#include <string>
#include <gromox/dbop.h>

extern void adjust_rights(int fd);
extern void adjust_rights(const char *);
extern bool make_mailbox_hierarchy(const std::string &basedir);
extern int mbop_truncate_chown(const char *, const char *, bool);
extern int mbop_slurp(const char *, const char *, std::string &);
extern int mbop_upgrade(const char *, gromox::sqlite_kind, unsigned int dbop_flags);
