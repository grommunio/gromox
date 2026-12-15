// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <cerrno>
#include <climits>
#include <cstdio>
#include <memory>
#include <fmt/format.h>
#include <gromox/database.h>
#include <gromox/dbop.h>
#include <gromox/util.hpp>

/*
 * INDEX names should be suffixed by the schema number, to facilitate
 * dbop_sqlite_upgrade (old table+index exists simultaneously with new table).
 *
 * If you add a new index name, add it to mbck.cpp:ck_indices_present too.
 */
#define TABLE_END {}

namespace gromox {

namespace {

struct tbl_init {
	const char *name, *command;
};

/**
 * @command and {@tbl_name, @q_create, @q_move} are mutually exclusive,
 * one must be nullptr then the other must be a valid string.
 * @nozero: @command frees pages without content that needs to be wiped
 */
struct tblite_upgradefn {
	unsigned int v;
	const char *command, *tbl_name, *q_create, *q_move;
	bool nozero;
};

}

static constexpr char tbl_config_0[] =
"CREATE TABLE configurations ("
"  config_id INTEGER PRIMARY KEY,"
"  config_value NONE NOT NULL)";

static constexpr char tbl_config_1[] =
"CREATE TABLE configurations ("
"  config_id INTEGER PRIMARY KEY,"
"  config_value BLOB NOT NULL)";

static constexpr char tbl_config_move1[] =
"INSERT INTO configurations SELECT config_id, config_value FROM u0";

static constexpr char tbl_alloc_eids_0[] =
"CREATE TABLE allocated_eids ("
"  range_begin INTEGER NOT NULL,"
"  range_end INTEGER NOT NULL,"
"  allocate_time INTEGER NOT NULL,"
"  is_system INTEGER DEFAULT NULL);"
"CREATE INDEX time_index ON allocated_eids(allocate_time);";

static constexpr char tbl_namedprops_0[] =
"CREATE TABLE named_properties ("
"  propid INTEGER PRIMARY KEY AUTOINCREMENT,"
"  name_string TEXT COLLATE NOCASE NOT NULL)";

static constexpr char tbl_namedprops_12[] =
"CREATE TABLE named_properties ("
"  propid INTEGER PRIMARY KEY AUTOINCREMENT,"
"  name_string TEXT COLLATE NOCASE NOT NULL);"
"CREATE UNIQUE INDEX namedprop_unique ON named_properties(name_string);";

static constexpr char tbl_storeprops_0[] =
"CREATE TABLE store_properties ("
"  proptag INTEGER UNIQUE NOT NULL,"
"  propval NONE NOT NULL)";

static constexpr char tbl_storeprops_2[] =
"CREATE TABLE store_properties ("
"  proptag INTEGER UNIQUE NOT NULL,"
"  propval BLOB NOT NULL)";

static constexpr char tbl_storeprops_move2[] =
"INSERT INTO store_properties SELECT proptag, propval FROM u0";

static constexpr char tbl_fldprops_0[] =
"CREATE TABLE folder_properties ("
"  folder_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval NONE NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX fid_properties_index ON folder_properties(folder_id);"
"CREATE UNIQUE INDEX folder_property_index ON folder_properties(folder_id, proptag);";

static constexpr char tbl_fldprops_3[] =
"CREATE TABLE folder_properties ("
"  folder_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval BLOB NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX fid_properties_index3 ON folder_properties(folder_id);"
"CREATE UNIQUE INDEX folder_property_index3 ON folder_properties(folder_id, proptag);";

static constexpr char tbl_fldprops_move3[] =
"INSERT INTO folder_properties SELECT folder_id, proptag, propval FROM u0";

static constexpr char tbl_fldprops_35[] =
"CREATE TABLE folder_properties ("
"  folder_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval BLOB NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE UNIQUE INDEX folder_property_index3 ON folder_properties(folder_id, proptag);";

static constexpr char tbl_perms_0[] =
"CREATE TABLE permissions ("
"  member_id INTEGER PRIMARY KEY AUTOINCREMENT,"
"  folder_id INTEGER NOT NULL,"
"  username TEXT COLLATE NOCASE NOT NULL,"
"  permission INTEGER NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX fid_permissions_index ON permissions(folder_id);"
"CREATE UNIQUE INDEX folder_username_index ON permissions(folder_id, username);";

static constexpr char tbl_perms_24[] =
"CREATE TABLE permissions ("
"  member_id INTEGER PRIMARY KEY AUTOINCREMENT,"
"  folder_id INTEGER NOT NULL,"
"  username TEXT COLLATE NOCASE NOT NULL,"
"  permission INTEGER NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX fid_permissions_index ON permissions(folder_id);"
"CREATE UNIQUE INDEX folder_username_index ON permissions(folder_id, username);"
"CREATE UNIQUE INDEX folder_username_index2 ON permissions(username, folder_id);";

static constexpr char tbl_rules_0[] =
"CREATE TABLE rules ("
"  rule_id INTEGER PRIMARY KEY AUTOINCREMENT,"
"  name TEXT COLLATE NOCASE,"
"  provider TEXT COLLATE NOCASE NOT NULL,"
"  sequence INTEGER NOT NULL,"
"  state INTEGER NOT NULL,"
"  level INTEGER,"
"  user_flags INTEGER,"
"  provider_data BLOB,"
"  condition BLOB NOT NULL,"
"  actions BLOB NOT NULL,"
"  folder_id INTEGER NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX fid_rules_index on rules(folder_id);";

static constexpr char tbl_msgprops_0[] =
"CREATE TABLE message_properties ("
"  message_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval NONE NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX mid_properties_index ON message_properties(message_id);"
"CREATE UNIQUE INDEX message_property_index ON message_properties(message_id, proptag);"
"CREATE INDEX proptag_propval_index ON message_properties(proptag, propval);";

static constexpr char tbl_msgprops_4[] =
"CREATE TABLE message_properties ("
"  message_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval BLOB NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX mid_properties_index4 ON message_properties(message_id);"
"CREATE UNIQUE INDEX message_property_index4 ON message_properties(message_id, proptag);"
"CREATE INDEX proptag_propval_index4 ON message_properties(proptag, propval);";

static constexpr char tbl_msgprops_move4[] =
"INSERT INTO message_properties SELECT message_id, proptag, propval FROM u0";

static constexpr char tbl_msgprops_35[] =
"CREATE TABLE message_properties ("
"  message_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval BLOB NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE UNIQUE INDEX message_property_index4 ON message_properties(message_id, proptag);"
"CREATE INDEX conv_id_index ON message_properties(propval) WHERE proptag = 806551810;"; /* PR_CONVERSATION_ID */

static constexpr char tbl_msgchgs_0[] =
"CREATE TABLE message_changes ("
"  message_id INTEGER NOT NULL,"
"  change_number INTEGER NOT NULL,"
"  indices BLOB NOT NULL,"
"  proptags BLOB NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX mid_changes_index ON message_changes(message_id);";

static constexpr char tbl_rcpts_0[] =
"CREATE TABLE recipients ("
"  recipient_id INTEGER PRIMARY KEY AUTOINCREMENT,"
"  message_id INTEGER NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX mid_recipients_index ON recipients(message_id);";

static constexpr char tbl_rcptprops_0[] =
"CREATE TABLE recipients_properties ("
"  recipient_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval NONE NOT NULL,"
"  FOREIGN KEY (recipient_id) REFERENCES recipients (recipient_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX rid_properties_index ON recipients_properties(recipient_id);"
"CREATE UNIQUE INDEX recipient_property_index ON recipients_properties(recipient_id, proptag);";

static constexpr char tbl_rcptprops_5[] =
"CREATE TABLE recipients_properties ("
"  recipient_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval BLOB NOT NULL,"
"  FOREIGN KEY (recipient_id) REFERENCES recipients (recipient_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX rid_properties_index5 ON recipients_properties(recipient_id);"
"CREATE UNIQUE INDEX recipient_property_index5 ON recipients_properties(recipient_id, proptag);";

static constexpr char tbl_rcptprops_move5[] =
"INSERT INTO recipients_properties SELECT recipient_id, proptag, propval FROM u0";

static constexpr char tbl_rcptprops_35[] =
"CREATE TABLE recipients_properties ("
"  recipient_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval BLOB NOT NULL,"
"  FOREIGN KEY (recipient_id) REFERENCES recipients (recipient_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE UNIQUE INDEX recipient_property_index5 ON recipients_properties(recipient_id, proptag);";

static constexpr char tbl_attach_0[] =
"CREATE TABLE attachments ("
"  attachment_id INTEGER PRIMARY KEY AUTOINCREMENT,"
"  message_id INTEGER NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX mid_attachments_index ON attachments(message_id);";

static constexpr char tbl_atxprops_0[] =
"CREATE TABLE attachment_properties ("
"  attachment_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval NONE NOT NULL,"
"  FOREIGN KEY (attachment_id) REFERENCES attachments (attachment_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX attid_properties_index ON attachment_properties(attachment_id);"
"CREATE UNIQUE INDEX attachment_property_index ON attachment_properties(attachment_id, proptag);";

static constexpr char tbl_atxprops_6[] =
"CREATE TABLE attachment_properties ("
"  attachment_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval BLOB NOT NULL,"
"  FOREIGN KEY (attachment_id) REFERENCES attachments (attachment_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX attid_properties_index6 ON attachment_properties(attachment_id);"
"CREATE UNIQUE INDEX attachment_property_index6 ON attachment_properties(attachment_id, proptag);";

static constexpr char tbl_atxprops_move6[] =
"INSERT INTO attachment_properties SELECT attachment_id, proptag, propval FROM u0";

static constexpr char tbl_atxprops_35[] =
"CREATE TABLE attachment_properties ("
"  attachment_id INTEGER NOT NULL,"
"  proptag INTEGER NOT NULL,"
"  propval BLOB NOT NULL,"
"  FOREIGN KEY (attachment_id) REFERENCES attachments (attachment_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE UNIQUE INDEX attachment_property_index6 ON attachment_properties(attachment_id, proptag);";

static constexpr char tbl_pvt_folders_0[] =
"CREATE TABLE folders ("
"  folder_id INTEGER PRIMARY KEY,"
"  parent_id INTEGER,"
"  change_number INTEGER UNIQUE NOT NULL,"
"  is_search INTEGER DEFAULT 0,"
"  search_flags INTEGER DEFAULT NULL,"
"  search_criteria BLOB DEFAULT NULL,"
"  cur_eid INTEGER NOT NULL,"
"  max_eid INTEGER NOT NULL,"
"  FOREIGN KEY (parent_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX search_index ON folders(is_search);";

static constexpr char tbl_pvt_folders_10[] =
"CREATE TABLE folders ("
"  folder_id INTEGER PRIMARY KEY,"
"  parent_id INTEGER,"
"  change_number INTEGER UNIQUE NOT NULL,"
"  is_search INTEGER DEFAULT 0,"
"  search_flags INTEGER DEFAULT NULL,"
"  search_criteria BLOB DEFAULT NULL,"
"  cur_eid INTEGER NOT NULL,"
"  max_eid INTEGER NOT NULL,"
"  `is_deleted` INTEGER DEFAULT 0,"
"  FOREIGN KEY (parent_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX search_index10 ON folders(is_search);";

static constexpr char tbl_pvt_folders_move10[] =
"INSERT INTO folders SELECT folder_id, parent_id, change_number, is_search, search_flags, search_criteria, cur_eid, max_eid, 0 AS is_deleted FROM u0";

static constexpr char tbl_pvt_folders_33[] =
"CREATE TABLE folders ("
"  folder_id INTEGER PRIMARY KEY,"
"  parent_id INTEGER,"
"  change_number INTEGER UNIQUE NOT NULL,"
"  is_search INTEGER DEFAULT 0,"
"  search_flags INTEGER DEFAULT NULL,"
"  search_criteria BLOB DEFAULT NULL,"
"  cur_eid INTEGER NOT NULL,"
"  max_eid INTEGER NOT NULL,"
"  `is_deleted` INTEGER DEFAULT 0,"
"  FOREIGN KEY (parent_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX search_index10 ON folders(is_search);"
"CREATE INDEX folder_parent_index33 ON folders(parent_id, folder_id, is_deleted);";

static constexpr char tbl_pvt_folderparentindex_33[] =
"CREATE INDEX IF NOT EXISTS folder_parent_index33 ON folders(parent_id, folder_id, is_deleted)";

static constexpr char tbl_pvt_msgs_0[] =
"CREATE TABLE messages ("
"  message_id INTEGER PRIMARY KEY,"
"  parent_fid INTEGER,"
"  parent_attid INTEGER,"
"  is_associated INTEGER,"
"  change_number INTEGER UNIQUE NOT NULL,"
"  read_cn INTEGER UNIQUE DEFAULT NULL,"
"  read_state INTEGER DEFAULT 0,"
"  message_size INTEGER NOT NULL,"
"  group_id INTEGER DEFAULT NULL,"
"  timer_id INTEGER DEFAULT NULL,"
"  mid_string TEXT DEFAULT NULL,"
"  FOREIGN KEY (parent_fid) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (parent_attid) REFERENCES attachments (attachment_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX pid_messages_index ON messages(parent_fid);"
"CREATE INDEX attid_messages_index ON messages(parent_attid);"
"CREATE INDEX assoc_index ON messages(is_associated);"
"CREATE INDEX parent_assoc_index ON messages(parent_fid, is_associated);"
"CREATE INDEX parent_read_assoc_index ON messages(parent_fid, read_state, is_associated);";

static constexpr char tbl_pvt_msgs_8[] =
"CREATE TABLE messages ("
"  message_id INTEGER PRIMARY KEY,"
"  parent_fid INTEGER,"
"  parent_attid INTEGER,"
"  is_deleted INTEGER DEFAULT 0,"
"  is_associated INTEGER,"
"  change_number INTEGER UNIQUE NOT NULL,"
"  read_cn INTEGER UNIQUE DEFAULT NULL,"
"  read_state INTEGER DEFAULT 0,"
"  message_size INTEGER NOT NULL,"
"  group_id INTEGER DEFAULT NULL,"
"  timer_id INTEGER DEFAULT NULL,"
"  mid_string TEXT DEFAULT NULL,"
"  FOREIGN KEY (parent_fid) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (parent_attid) REFERENCES attachments (attachment_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX pid_messages_index8 ON messages(parent_fid);"
"CREATE INDEX attid_messages_index8 ON messages(parent_attid);"
"CREATE INDEX assoc_index8 ON messages(is_associated);"
"CREATE INDEX parent_assoc_index8 ON messages(parent_fid, is_associated);"
"CREATE INDEX parent_read_assoc_index8 ON messages(parent_fid, read_state, is_associated);";

static constexpr char tbl_pvt_msgs_move8[] =
"INSERT INTO messages SELECT message_id, parent_fid, parent_attid, 0 AS is_deleted, is_associated, change_number, read_cn, read_state, message_size, group_id, timer_id, mid_string FROM u0";

static constexpr char tbl_pvt_msgs_34[] =
"CREATE TABLE messages ("
"  message_id INTEGER PRIMARY KEY,"
"  parent_fid INTEGER,"
"  parent_attid INTEGER,"
"  is_deleted INTEGER DEFAULT 0,"
"  is_associated INTEGER,"
"  change_number INTEGER UNIQUE NOT NULL,"
"  read_cn INTEGER UNIQUE DEFAULT NULL,"
"  read_state INTEGER DEFAULT 0,"
"  message_size INTEGER NOT NULL,"
"  group_id INTEGER DEFAULT NULL,"
"  timer_id INTEGER DEFAULT NULL,"
"  mid_string TEXT DEFAULT NULL,"
"  FOREIGN KEY (parent_fid) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (parent_attid) REFERENCES attachments (attachment_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX pid_messages_index8 ON messages(parent_fid);"
"CREATE INDEX attid_messages_index8 ON messages(parent_attid);"
"CREATE INDEX assoc_index8 ON messages(is_associated);"
"CREATE INDEX parent_assoc_index34 ON messages(parent_fid, is_associated, message_id, is_deleted, message_size);"
"CREATE INDEX parent_read_assoc_index34 ON messages(parent_fid, read_state, is_associated, message_id, is_deleted);";

/* Creation order of indices matters. The query planner uses it as a tiebreaker. */
static constexpr char tbl_pvt_msgindex_34[] =
"DROP INDEX IF EXISTS parent_assoc_index8;"
"DROP INDEX IF EXISTS parent_read_assoc_index8;"
"CREATE INDEX IF NOT EXISTS parent_assoc_index34 ON messages(parent_fid, is_associated, message_id, is_deleted, message_size);"
"CREATE INDEX IF NOT EXISTS parent_read_assoc_index34 ON messages(parent_fid, read_state, is_associated, message_id, is_deleted);";

static constexpr char tbl_pvt_recvfld_0[] =
"CREATE TABLE receive_table ("
"  class TEXT COLLATE NOCASE UNIQUE NOT NULL,"
"  folder_id INTEGER NOT NULL,"
"  modified_time INTEGER NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX fid_receive_index ON receive_table(folder_id);";

static constexpr char tbl_pvt_searchscopes_0[] =
"CREATE TABLE search_scopes ("
"  folder_id INTEGER NOT NULL,"
"  included_fid INTEGER NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (included_fid) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX fid_scope_index ON search_scopes(folder_id);"
"CREATE INDEX included_scope_index ON search_scopes(included_fid);";

static constexpr char tbl_pvt_searchresult_0[] =
"CREATE TABLE search_result ("
"  folder_id INTEGER NOT NULL,"
"  message_id INTEGER NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX fid_result_index ON search_result(folder_id);"
"CREATE INDEX mid_result_index ON search_result(message_id);"
"CREATE UNIQUE INDEX search_message_index ON search_result(folder_id, message_id);";

static constexpr char tbl_pvt_searchresult_35[] =
"CREATE TABLE search_result ("
"  folder_id INTEGER NOT NULL,"
"  message_id INTEGER NOT NULL,"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX mid_result_index ON search_result(message_id);"
"CREATE UNIQUE INDEX search_message_index ON search_result(folder_id, message_id);";

static constexpr char tbl_pvt_autoreply_ts_11[] =
"CREATE TABLE `autoreply_ts` ("
"	`peer` VARCHAR(320) PRIMARY KEY,"
"	`ts` INTEGER)";

static constexpr char tbl_replguidmap_14[] =
"CREATE TABLE IF NOT EXISTS `replguidmap` ("
"	`replid` INTEGER PRIMARY KEY AUTOINCREMENT,"
"	`replguid` VARCHAR(40));"
"CREATE UNIQUE INDEX IF NOT EXISTS replguidmap_guid ON replguidmap(replguid);"
/* bump autoincrement such that next entry is 6 */
"REPLACE INTO replguidmap (replid) VALUES (5);"
"DELETE FROM replguidmap WHERE replid=5;";

static constexpr char tbl_fixsyseidalloc_15[] =
"INSERT INTO allocated_eids (range_begin,range_end,allocate_time,is_system) "
"VALUES ((SELECT MAX(range_end)+1 FROM allocated_eids), "
"(SELECT MAX(range_end)+0x10000 FROM allocated_eids),0,1)";

static constexpr char tbl_fixsyseidalloc_16[] =
"UPDATE configurations SET config_value=(SELECT MAX(range_begin) FROM allocated_eids) WHERE config_id=2"; // CONIFG_ID_CURRENT_EID

static constexpr char tbl_fixsyseidalloc_17[] =
"UPDATE configurations SET config_value=(SELECT MAX(range_end) FROM allocated_eids) WHERE config_id=3"; // CONIFG_ID_MAXIMUM_EID

static constexpr char tbl_addmappingsig_18[] =
"INSERT INTO configurations VALUES (11, (SELECT config_value FROM configurations WHERE config_id=1))";

static constexpr char tbl_mtimeindex_19[] =
"CREATE TABLE mtime_index (ignore INTEGER)",
tbl_mtimeindex_21[] =
"DROP TABLE mtime_index",
tbl_msgtimeindex_22[] =
"CREATE TABLE msgtime_index ("
"  folder_id INTEGER NOT NULL,"
"  message_id INTEGER NOT NULL,"
"  mtime INTEGER,"
"  rcvtime INTEGER,"
"  sndtime INTEGER,"
"  PRIMARY KEY (folder_id, message_id),"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE UNIQUE INDEX msgtime_mt_idx ON msgtime_index (folder_id, mtime, message_id);"
"CREATE UNIQUE INDEX msgtime_rt_idx ON msgtime_index (folder_id, rcvtime, message_id);"
"CREATE UNIQUE INDEX msgtime_st_idx ON msgtime_index (folder_id, sndtime, message_id);",
tbl_msgtimeindex_30[] =
"CREATE TABLE msgtime_index ("
"  folder_id INTEGER NOT NULL,"
"  message_id INTEGER NOT NULL,"
"  mtime INTEGER,"
"  rcvtime INTEGER,"
"  sndtime INTEGER,"
"  PRIMARY KEY (folder_id, message_id),"
"  FOREIGN KEY (folder_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE UNIQUE INDEX msgtime_mt_idx ON msgtime_index (folder_id, mtime, message_id);"
"CREATE UNIQUE INDEX msgtime_rt_idx ON msgtime_index (folder_id, rcvtime, message_id);"
"CREATE UNIQUE INDEX msgtime_st_idx ON msgtime_index (folder_id, sndtime, message_id);"
"CREATE INDEX msgtime_mid_idx ON msgtime_index (message_id);",
tbl_rebuildmsgtimeindex_28[] =
"DELETE FROM msgtime_index;"
"INSERT INTO msgtime_index "
"SELECT m.parent_fid, m.message_id, mt.propval, rt.propval, st.propval FROM messages AS m "
"LEFT JOIN message_properties AS mt ON m.message_id=mt.message_id AND mt.proptag=0x30080040 " /* PR_LAST_MODIFICATION_TIME */
"LEFT JOIN message_properties AS rt ON m.message_id=rt.message_id AND rt.proptag=0xe060040 " /* PR_MESSAGE_DELIVERY_TIME */
"LEFT JOIN message_properties AS st ON m.message_id=st.message_id AND st.proptag=0x390040 " /* PR_CLIENT_SUBMIT_TIME */
"WHERE m.parent_fid IS NOT NULL AND m.is_associated=0 AND m.is_deleted=0";
static constexpr char tbl_mboxpermissionindex_24[] =
/* this helps determining mbox perm (bitwise-OR of all folders) */
"CREATE UNIQUE INDEX folder_username_index2 ON permissions(username, folder_id);";
static constexpr char tbl_droppropvalindex_25[] =
"DROP INDEX proptag_propval_index4";

static constexpr char tbl_convidindex_27[] =
"CREATE INDEX conv_id_index ON message_properties(propval) "
"WHERE proptag = 806551810"; /* PR_CONVERSATION_ID */

static constexpr char tbl_fixupperms_29[] =
"UPDATE permissions SET permission=(permission & ~0x2000) | 0x100 WHERE folder_id=9 AND (permission & 0x2000) <> 0";

static constexpr char tbl_msgtimemidindex_30[] =
"CREATE INDEX IF NOT EXISTS msgtime_mid_idx ON msgtime_index (message_id)";

static constexpr char tbl_deferredsends_31[] =
"CREATE TABLE deferred_sends ("
"  message_id INTEGER PRIMARY KEY,"
"  due_time INTEGER NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX deferred_sends_time_index ON deferred_sends(due_time);";

/* Source keys are derived from object IDs; persisted ones were client supplied. */
static constexpr char tbl_dropsourcekeys_32[] =
"DELETE FROM folder_properties WHERE proptag IN (0x65e00102,0x65e10102);" /* PR_SOURCE_KEY, PR_PARENT_SOURCE_KEY */
"DELETE FROM message_properties WHERE proptag IN (0x65e00102,0x65e10102);";

/* fid_permissions_index stays, copying an ACL reads members in its order. */
static constexpr char tbl_dropprefixindex_35[] =
"DROP INDEX IF EXISTS fid_properties_index3;"
"DROP INDEX IF EXISTS mid_properties_index4;"
"DROP INDEX IF EXISTS rid_properties_index5;"
"DROP INDEX IF EXISTS attid_properties_index6;"
"DROP INDEX IF EXISTS fid_result_index;"
"DROP INDEX IF EXISTS mid_states_index;"
"DROP INDEX IF EXISTS mid_readcn_index;";

static constexpr char tbl_pub_folders_0[] =
"CREATE TABLE folders ("
"  folder_id INTEGER PRIMARY KEY,"
"  parent_id INTEGER,"
"  change_number INTEGER UNIQUE NOT NULL,"
"  is_deleted INTEGER DEFAULT 0,"
"  cur_eid INTEGER NOT NULL,"
"  max_eid INTEGER NOT NULL,"
"  FOREIGN KEY (parent_id) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX folder_delete_index ON folders(parent_id, is_deleted);";

static constexpr char tbl_pub_msgs_0[] =
"CREATE TABLE messages ("
"  message_id INTEGER PRIMARY KEY,"
"  parent_fid INTEGER,"
"  parent_attid INTEGER,"
"  is_deleted INTEGER DEFAULT 0,"
"  is_associated INTEGER,"
"  change_number INTEGER UNIQUE NOT NULL,"
"  message_size INTEGER NOT NULL,"
"  group_id INTEGER DEFAULT NULL,"
"  FOREIGN KEY (parent_fid) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (parent_attid) REFERENCES attachments (attachment_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX pid_messages_index ON messages(parent_fid);"
"CREATE INDEX attid_messages_index ON messages(parent_attid);"
"CREATE INDEX assoc_index ON messages(is_associated);"
"CREATE INDEX parent_assoc_delete_index ON messages(parent_fid, is_associated, is_deleted);";

static constexpr char tbl_pub_msgs_26[] =
"CREATE TABLE messages ("
"  message_id INTEGER PRIMARY KEY,"
"  parent_fid INTEGER,"
"  parent_attid INTEGER,"
"  is_deleted INTEGER DEFAULT 0,"
"  is_associated INTEGER,"
"  change_number INTEGER UNIQUE NOT NULL,"
"  message_size INTEGER NOT NULL,"
"  group_id INTEGER DEFAULT NULL,"
"  mid_string TEXT DEFAULT NULL,"
"  FOREIGN KEY (parent_fid) REFERENCES folders (folder_id) ON DELETE CASCADE ON UPDATE CASCADE,"
"  FOREIGN KEY (parent_attid) REFERENCES attachments (attachment_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX pid_messages_index ON messages(parent_fid);"
"CREATE INDEX attid_messages_index ON messages(parent_attid);"
"CREATE INDEX assoc_index ON messages(is_associated);"
"CREATE INDEX parent_assoc_delete_index ON messages(parent_fid, is_associated, is_deleted);";

static constexpr char tbl_pub_msgs_upgrade26[] =
"ALTER TABLE messages ADD COLUMN mid_string TEXT DEFAULT NULL";

static constexpr char tbl_pub_readst_0[] =
"CREATE TABLE read_states ("
"  message_id INTEGER NOT NULL,"
"  username TEXT COLLATE NOCASE NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX mid_states_index ON read_states(message_id);"
"CREATE UNIQUE INDEX state_username_index ON read_states(message_id, username);";

static constexpr char tbl_pub_readst_35[] =
"CREATE TABLE read_states ("
"  message_id INTEGER NOT NULL,"
"  username TEXT COLLATE NOCASE NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE UNIQUE INDEX state_username_index ON read_states(message_id, username);";

static constexpr char tbl_pub_readcn_0[] =
"CREATE TABLE read_cns ("
"  message_id INTEGER NOT NULL,"
"  username TEXT COLLATE NOCASE NOT NULL,"
"  read_cn INTEGER UNIQUE NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE INDEX mid_readcn_index ON read_cns(message_id);"
"CREATE UNIQUE INDEX readcn_username_index ON read_cns(message_id, username);";

static constexpr char tbl_pub_readcn_35[] =
"CREATE TABLE read_cns ("
"  message_id INTEGER NOT NULL,"
"  username TEXT COLLATE NOCASE NOT NULL,"
"  read_cn INTEGER UNIQUE NOT NULL,"
"  FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE);"
"CREATE UNIQUE INDEX readcn_username_index ON read_cns(message_id, username);";

static constexpr char tbl_pub_replmap_0[] =
"CREATE TABLE replca_mapping ("
"  replid INTEGER PRIMARY KEY AUTOINCREMENT,"
"  replguid TEXT COLLATE NOCASE UNIQUE NOT NULL)";

static constexpr tbl_init tbl_pvt_init_0[] = {
	{"configurations", tbl_config_0},
	{"allocated_eids", tbl_alloc_eids_0},
	{"named_properties", tbl_namedprops_0},
	{"store_properties", tbl_storeprops_0},
	{"folder_properties", tbl_fldprops_0},
	{"permissions", tbl_perms_0},
	{"rules", tbl_rules_0},
	{"message_properties", tbl_msgprops_0},
	{"message_changes", tbl_msgchgs_0},
	{"recipients", tbl_rcpts_0},
	{"recipients_properties", tbl_rcptprops_0},
	{"attachments", tbl_attach_0},
	{"attachment_properties", tbl_atxprops_0},
	{"folders", tbl_pvt_folders_0},
	{"messages", tbl_pvt_msgs_0},
	{"receive_table", tbl_pvt_recvfld_0},
	{"search_scopes", tbl_pvt_searchscopes_0},
	{"search_result", tbl_pvt_searchresult_0},
	TABLE_END,
};

static constexpr tbl_init tbl_pvt_init_top[] = {
	{"configurations", tbl_config_1},
	{"allocated_eids", tbl_alloc_eids_0},
	{"named_properties", tbl_namedprops_12},
	{"store_properties", tbl_storeprops_2},
	{"folder_properties", tbl_fldprops_35},
	{"permissions", tbl_perms_24},
	{"rules", tbl_rules_0},
	{"message_properties", tbl_msgprops_35},
	{"message_changes", tbl_msgchgs_0},
	{"recipients", tbl_rcpts_0},
	{"recipients_properties", tbl_rcptprops_35},
	{"replguidmap", tbl_replguidmap_14},
	{"attachments", tbl_attach_0},
	{"attachment_properties", tbl_atxprops_35},
	{"folders", tbl_pvt_folders_33},
	{"messages", tbl_pvt_msgs_34},
	{"receive_table", tbl_pvt_recvfld_0},
	{"search_scopes", tbl_pvt_searchscopes_0},
	{"search_result", tbl_pvt_searchresult_35},
	{"autoreply_ts", tbl_pvt_autoreply_ts_11},
	{"msgtime_index", tbl_msgtimeindex_30},
	{"deferred_sends", tbl_deferredsends_31},
	TABLE_END,
};

static constexpr tbl_init tbl_pub_init_0[] = {
	{"configurations", tbl_config_0},
	{"allocated_eids", tbl_alloc_eids_0},
	{"named_properties", tbl_namedprops_0},
	{"store_properties", tbl_storeprops_0},
	{"folder_properties", tbl_fldprops_0},
	{"permissions", tbl_perms_0},
	{"rules", tbl_rules_0},
	{"message_properties", tbl_msgprops_0},
	{"message_changes", tbl_msgchgs_0},
	{"recipients", tbl_rcpts_0},
	{"recipients_properties", tbl_rcptprops_0},
	{"attachments", tbl_attach_0},
	{"attachment_properties", tbl_atxprops_0},
	{"folders", tbl_pub_folders_0},
	{"messages", tbl_pub_msgs_0},
	{"read_states", tbl_pub_readst_0},
	{"read_cns", tbl_pub_readcn_0},
	{"replca_mapping", tbl_pub_replmap_0},
	TABLE_END,
};

static constexpr tbl_init tbl_pub_init_top[] = {
	{"configurations", tbl_config_1},
	{"allocated_eids", tbl_alloc_eids_0},
	{"named_properties", tbl_namedprops_0},
	{"store_properties", tbl_storeprops_2},
	{"folder_properties", tbl_fldprops_35},
	{"permissions", tbl_perms_24},
	{"rules", tbl_rules_0},
	{"message_properties", tbl_msgprops_35},
	{"message_changes", tbl_msgchgs_0},
	{"recipients", tbl_rcpts_0},
	{"recipients_properties", tbl_rcptprops_35},
	{"attachments", tbl_attach_0},
	{"attachment_properties", tbl_atxprops_35},
	{"folders", tbl_pub_folders_0},
	{"messages", tbl_pub_msgs_26},
	{"read_states", tbl_pub_readst_35},
	{"read_cns", tbl_pub_readcn_35},
	{"replguidmap", tbl_replguidmap_14},
	{"msgtime_index", tbl_msgtimeindex_30},
	TABLE_END,
};

static constexpr char tbl_midb_folders_0[] =
"CREATE TABLE folders ("
"  folder_id INTEGER PRIMARY KEY,"
"  parent_fid INTEGER NOT NULL,"
"  commit_max INTEGER NOT NULL,"
"  name TEXT NOT NULL UNIQUE,"
"  uidnext INTEGER DEFAULT 0,"
"  unsub INTEGER DEFAULT 0,"
"  sort_field INTEGER DEFAULT 0);"
"CREATE INDEX parent_fid_index ON folders(parent_fid);";

static constexpr char tbl_midb_folders_2[] =
"CREATE TABLE folders ("
"  folder_id INTEGER PRIMARY KEY,"
"  parent_fid INTEGER NOT NULL,"
"  commit_max INTEGER NOT NULL,"
"  name TEXT NOT NULL COLLATE NOCASE UNIQUE,"
"  uidnext INTEGER DEFAULT 0,"
"  unsub INTEGER DEFAULT 0,"
"  sort_field INTEGER DEFAULT 0);"
"CREATE INDEX parent_fid_index2 ON folders(parent_fid);";

static constexpr char tbl_midb_folders_3[] =
"CREATE TABLE folders ("
"  folder_id INTEGER PRIMARY KEY,"
"  parent_fid INTEGER NOT NULL,"
"  commit_max INTEGER NOT NULL,"
"  name TEXT COLLATE NOCASE UNIQUE,"
"  uidnext INTEGER DEFAULT 0,"
"  unsub INTEGER DEFAULT 0,"
"  sort_field INTEGER DEFAULT 0);"
"CREATE INDEX parent_fid_index3 ON folders(parent_fid);";

static constexpr char tbl_midb_folders_move2_3[] =
"INSERT INTO folders SELECT folder_id, parent_fid, commit_max, name, uidnext, unsub, sort_field FROM u0";

static constexpr char tbl_midb_msgs_upgrade4[] =
"ALTER TABLE messages ADD COLUMN keywords TEXT DEFAULT NULL";

/*
 * IMAP subscription is opt-in (RFC 3501 6.3.6): a folder is not subscribed
 * until an explicit SUBSCRIBE. The unsub column therefore defaults to 1
 * (unsubscribed); the folder insert paths set unsub=0 only for INBOX. The
 * move carries existing unsub values over, so upgraded stores keep whatever
 * was already subscribed -- only the default for newly inserted folders flips.
 */
static constexpr char tbl_midb_folders_5[] =
"CREATE TABLE folders ("
"  folder_id INTEGER PRIMARY KEY,"
"  parent_fid INTEGER NOT NULL,"
"  commit_max INTEGER NOT NULL,"
"  name TEXT COLLATE NOCASE UNIQUE,"
"  uidnext INTEGER DEFAULT 0,"
"  unsub INTEGER DEFAULT 1,"
"  sort_field INTEGER DEFAULT 0);"
"CREATE INDEX parent_fid_index5 ON folders(parent_fid);";

static constexpr char tbl_midb_folders_move5[] =
"INSERT INTO folders SELECT folder_id, parent_fid, commit_max, name, uidnext, unsub, sort_field FROM u0";

static constexpr char tbl_midb_msgs_0[] =
"CREATE TABLE messages ("
"  message_id INTEGER PRIMARY KEY,"
"  folder_id INTEGER NOT NULL,"
"  mid_string TEXT NOT NULL UNIQUE,"
"  idx INTEGER DEFAULT NULL,"
"  mod_time INTEGER DEFAULT 0,"
"  uid INTEGER NOT NULL,"
"  unsent INTEGER DEFAULT 0,"
"  recent INTEGER DEFAULT 1,"
"  read INTEGER DEFAULT 0,"
"  flagged INTEGER DEFAULT 0,"
"  replied INTEGER DEFAULT 0,"
"  forwarded INTEGER DEFAULT 0,"
"  deleted INTEGER DEFAULT 0,"
"  subject TEXT NOT NULL,"
"  sender TEXT NOT NULL,"
"  rcpt TEXT NOT NULL,"
"  size INTEGER NOT NULL,"
"  ext TEXT DEFAULT NULL," /* unused */
"  received INTEGER NOT NULL,"
"  FOREIGN KEY (folder_id)"
"  	REFERENCES folders (folder_id)"
"  	ON DELETE CASCADE"
"  	ON UPDATE CASCADE);"
"CREATE INDEX folder_id_index ON messages(folder_id);"
"CREATE INDEX fid_idx_index ON messages(folder_id, idx);"
"CREATE INDEX fid_recent_index ON messages(folder_id, recent);"
"CREATE INDEX fid_read_index ON messages(folder_id, read);"
"CREATE INDEX fid_received_index ON messages(folder_id, received);"
"CREATE INDEX fid_uid_index ON messages(folder_id, uid);"
"CREATE INDEX fid_flagged_index ON messages(folder_id, flagged);"
"CREATE INDEX fid_subject_index ON messages(folder_id, subject);"
"CREATE INDEX fid_from_index ON messages(folder_id, sender);"
"CREATE INDEX fid_rcpt_index ON messages(folder_id, rcpt);"
"CREATE INDEX fid_size_index ON messages(folder_id, size);";

static constexpr char tbl_midb_msgs_4[] =
"CREATE TABLE messages ("
"  message_id INTEGER PRIMARY KEY,"
"  folder_id INTEGER NOT NULL,"
"  mid_string TEXT NOT NULL UNIQUE,"
"  idx INTEGER DEFAULT NULL,"
"  mod_time INTEGER DEFAULT 0,"
"  uid INTEGER NOT NULL,"
"  unsent INTEGER DEFAULT 0,"
"  recent INTEGER DEFAULT 1,"
"  read INTEGER DEFAULT 0,"
"  flagged INTEGER DEFAULT 0,"
"  replied INTEGER DEFAULT 0,"
"  forwarded INTEGER DEFAULT 0,"
"  deleted INTEGER DEFAULT 0,"
"  subject TEXT NOT NULL,"
"  sender TEXT NOT NULL,"
"  rcpt TEXT NOT NULL,"
"  size INTEGER NOT NULL,"
"  ext TEXT DEFAULT NULL," /* unused */
"  received INTEGER NOT NULL,"
"  keywords TEXT DEFAULT NULL,"
"  FOREIGN KEY (folder_id)"
"  	REFERENCES folders (folder_id)"
"  	ON DELETE CASCADE"
"  	ON UPDATE CASCADE);"
"CREATE INDEX folder_id_index ON messages(folder_id);"
"CREATE INDEX fid_idx_index ON messages(folder_id, idx);"
"CREATE INDEX fid_recent_index ON messages(folder_id, recent);"
"CREATE INDEX fid_read_index ON messages(folder_id, read);"
"CREATE INDEX fid_received_index ON messages(folder_id, received);"
"CREATE INDEX fid_uid_index ON messages(folder_id, uid);"
"CREATE INDEX fid_flagged_index ON messages(folder_id, flagged);"
"CREATE INDEX fid_subject_index ON messages(folder_id, subject);"
"CREATE INDEX fid_from_index ON messages(folder_id, sender);"
"CREATE INDEX fid_rcpt_index ON messages(folder_id, rcpt);"
"CREATE INDEX fid_size_index ON messages(folder_id, size);";

static constexpr char tbl_midb_mapping_0[] =
"CREATE TABLE mapping ("
"  message_id INTEGER PRIMARY KEY,"
"  mid_string TEXT NOT NULL,"
"  flag_string TEXT)";

static constexpr tbl_init tbl_midb_init_0[] = {
	{"configurations", tbl_config_0},
	{"folders", tbl_midb_folders_0},
	{"messages", tbl_midb_msgs_0},
	{"mapping", tbl_midb_mapping_0},
	TABLE_END,
};

static constexpr tbl_init tbl_midb_init_top[] = {
	{"configurations", tbl_config_1},
	{"folders", tbl_midb_folders_5},
	{"messages", tbl_midb_msgs_4},
	{"mapping", tbl_midb_mapping_0},
	TABLE_END,
};

/*
 * Because sqlite does not support ALTER TABLE CHANGE COLUMN statements, we are
 * but left with recreating the entire table and issuing a move(copy) command.
 */
static constexpr tblite_upgradefn tbl_pvt_upgrade_list[] = {
	{1, nullptr, "configurations", tbl_config_1, tbl_config_move1},
	{2, nullptr, "store_properties", tbl_storeprops_2, tbl_storeprops_move2},
	{3, nullptr, "folder_properties", tbl_fldprops_3, tbl_fldprops_move3},
	{4, nullptr, "message_properties", tbl_msgprops_4, tbl_msgprops_move4},
	{5, nullptr, "recipients_properties", tbl_rcptprops_5, tbl_rcptprops_move5},
	{6, nullptr, "attachment_properties", tbl_atxprops_6, tbl_atxprops_move6},
	/*
	 * Some AAPI versions generated schema 0 databases with a
	 * messages.is_deleted and/or folders.is_deleted column. Some
	 * dbop_sqlite versions generated schema 7 databases without a
	 * messages.is_deleted column. Make it right.
	 */
	{8, nullptr, "messages", tbl_pvt_msgs_8, tbl_pvt_msgs_move8},
	{10, nullptr, "folders", tbl_pvt_folders_10, tbl_pvt_folders_move10},
	{11, tbl_pvt_autoreply_ts_11},
	{12, "CREATE UNIQUE INDEX namedprop_unique ON named_properties(name_string)"},
	{14, tbl_replguidmap_14},
	{15, tbl_fixsyseidalloc_15},
	{16, tbl_fixsyseidalloc_16},
	{17, tbl_fixsyseidalloc_17},
	{18, tbl_addmappingsig_18},
	{19, tbl_mtimeindex_19},
	{21, tbl_mtimeindex_21},
	{22, tbl_msgtimeindex_22},
	{24, tbl_mboxpermissionindex_24},
	{25, tbl_droppropvalindex_25},
	{27, tbl_convidindex_27},
	{28, tbl_rebuildmsgtimeindex_28},
	{29, tbl_fixupperms_29},
	{30, tbl_msgtimemidindex_30},
	{31, tbl_deferredsends_31},
	{32, tbl_dropsourcekeys_32},
	{33, tbl_pvt_folderparentindex_33},
	{34, tbl_pvt_msgindex_34},
	{35, tbl_dropprefixindex_35, nullptr, nullptr, nullptr, true},
	/* advance schema numbers in lockstep with public stores */
	TABLE_END,
};

static constexpr tblite_upgradefn tbl_pub_upgrade_list[] = {
	{1, nullptr, "configurations", tbl_config_1, tbl_config_move1},
	{2, nullptr, "store_properties", tbl_storeprops_2, tbl_storeprops_move2},
	{3, nullptr, "folder_properties", tbl_fldprops_3, tbl_fldprops_move3},
	{4, nullptr, "message_properties", tbl_msgprops_4, tbl_msgprops_move4},
	{5, nullptr, "recipients_properties", tbl_rcptprops_5, tbl_rcptprops_move5},
	{6, nullptr, "attachment_properties", tbl_atxprops_6, tbl_atxprops_move6},
	{14, tbl_replguidmap_14},
	{15, tbl_fixsyseidalloc_15},
	{16, tbl_fixsyseidalloc_16},
	{17, tbl_fixsyseidalloc_17},
	{18, tbl_addmappingsig_18},
	{19, tbl_mtimeindex_19},
	{21, tbl_mtimeindex_21},
	{22, tbl_msgtimeindex_22},
	{24, tbl_mboxpermissionindex_24},
	{25, tbl_droppropvalindex_25},
	{26, tbl_pub_msgs_upgrade26},
	{27, tbl_convidindex_27},
	{28, tbl_rebuildmsgtimeindex_28},
	{30, tbl_msgtimemidindex_30},
	{32, tbl_dropsourcekeys_32},
	{35, tbl_dropprefixindex_35, nullptr, nullptr, nullptr, true},
	/* advance schema numbers in lockstep with private stores */
	TABLE_END,
};

static constexpr tblite_upgradefn tbl_midb_upgrade_list[] = {
	{1, nullptr, "configurations", tbl_config_1, tbl_config_move1},
	{2, nullptr, "folders", tbl_midb_folders_2, tbl_midb_folders_move2_3},
	{3, nullptr, "folders", tbl_midb_folders_3, tbl_midb_folders_move2_3},
	{4, tbl_midb_msgs_upgrade4},
	{5, nullptr, "folders", tbl_midb_folders_5, tbl_midb_folders_move5},
	TABLE_END,
};

static char kind_to_char(sqlite_kind k)
{
	switch (k) {
	case sqlite_kind::pvt: return 'V';
	case sqlite_kind::pub: return 'B';
	case sqlite_kind::midb: return 'M';
	default: return 0;
	}
}

static int dbop_sqlite_bump(sqlite3 *db, unsigned int version) try
{
	auto qstr = fmt::format("REPLACE INTO `configurations` "
	            "(`config_id`,`config_value`) VALUES (10,{})", version);
	return gx_sql_exec(db, qstr.c_str()) == SQLITE_OK ? 0 : -EINVAL;
} catch (const std::bad_alloc &) {
	return -ENOMEM;
}

static int dbop_sqlite_create_int(sqlite3 *db, const struct tbl_init *entry,
    unsigned int flags)
{
	for (; entry->name != nullptr; ++entry) {
		if (flags & DBOP_VERBOSE)
			mlog(LV_NOTICE, "dbop_sqlite: Creating table \"%s\"", entry->name);
		auto ret = gx_sql_exec(db, entry->command);
		if (ret != SQLITE_OK)
			return -1;
	}
	return 0;
}

int dbop_sqlite_create(sqlite3 *db, sqlite_kind k, unsigned int flags)
{
	bool s0 = flags & DBOP_SCHEMA_0;
	const tbl_init *tbl = nullptr;
	switch (k) {
	case sqlite_kind::pvt:
		tbl = s0 ? tbl_pvt_init_0 : tbl_pvt_init_top;
		break;
	case sqlite_kind::pub:
		tbl = s0 ? tbl_pub_init_0 : tbl_pub_init_top;
		break;
	case sqlite_kind::midb:
		tbl = s0 ? tbl_midb_init_0 : tbl_midb_init_top;
		break;
	default:
		return -EINVAL;
	}
	auto ret = dbop_sqlite_create_int(db, tbl, flags);
	if (ret != 0)
		return ret;
	return dbop_sqlite_bump(db, s0 ? 0 : dbop_sqlite_recentversion(k));
}

int dbop_sqlite_recentversion(sqlite_kind k)
{
	switch (k) {
	case sqlite_kind::pvt: return tbl_pvt_upgrade_list[std::size(tbl_pvt_upgrade_list)-2].v;
	case sqlite_kind::pub: return tbl_pub_upgrade_list[std::size(tbl_pub_upgrade_list)-2].v;
	case sqlite_kind::midb: return tbl_midb_upgrade_list[std::size(tbl_midb_upgrade_list)-2].v;
	default: return 0;
	}
}

int dbop_sqlite_schemaversion(sqlite3 *db, sqlite_kind)
{
	const char q[] = "SELECT `config_value` FROM `configurations` "
	                 "WHERE `config_id`=10"; /* CONFIG_ID_SCHEMAVERSION */
	auto stm = gx_sql_prep(db, q);
	if (stm == nullptr)
		return -1;
	auto ret = stm.step();
	if (ret == SQLITE_DONE)
		return 0; /* first version */
	else if (ret != SQLITE_ROW)
		return -1;
	return stm.col_uint64(0);
}

static int dbop_sqlite_chcol(sqlite3 *db, const tblite_upgradefn *entry)
{
	auto qstr = fmt::format("ALTER TABLE `{}` RENAME TO `u0`", entry->tbl_name);
	if (gx_sql_exec(db, qstr.c_str()) != SQLITE_OK ||
	    gx_sql_exec(db, entry->q_create) != SQLITE_OK ||
	    gx_sql_exec(db, entry->q_move) != SQLITE_OK ||
	    gx_sql_exec(db, "DROP TABLE `u0`") != SQLITE_OK)
		return -EIO;
	return 0;
}

/*
 * SQLite builds with SECURE_DELETE zero every freed page and so send a
 * dropped index through the WAL in its entirety. FAST leaves freelist pages
 * as they are. The handle gets reused, hence the old mode is put back.
 */
static int dbop_sqlite_exec_nozero(sqlite3 *db, const char *command)
{
	bool zeroing = false;
	{
		auto stm = gx_sql_prep(db, "PRAGMA main.secure_delete");
		zeroing = stm != nullptr && stm.step() == SQLITE_ROW &&
		          stm.col_int64(0) == 1;
	}
	if (!zeroing ||
	    gx_sql_exec(db, "PRAGMA main.secure_delete=FAST") != SQLITE_OK)
		return gx_sql_exec(db, command);
	auto ret = gx_sql_exec(db, command);
	if (gx_sql_exec(db, "PRAGMA main.secure_delete=ON") != SQLITE_OK)
		return SQLITE_ERROR;
	return ret;
}

ssize_t dbop_sqlite_integcheck(sqlite3 *db, int loglevel)
{
	auto stm = gx_sql_prep(db, "PRAGMA integrity_check");
	if (stm == nullptr)
		return -1;
	ssize_t errors = 0;
	int ret;
	while ((ret = stm.step()) == SQLITE_ROW) {
		if (errors < SSIZE_MAX)
			++errors;
		if (errors == 1 && strcmp(stm.col_text(0), "ok") == 0)
			errors = 0;
		else if (loglevel >= 0)
			mlog(loglevel, "%s", stm.col_text(0));
	}
	if (ret != SQLITE_DONE) {
		mlog(loglevel, "dbop_sqlite_integcheck: step: %s", sqlite3_errstr(ret));
		++errors;
	}
	return errors;
}

int dbop_sqlite_upgrade(sqlite3 *db, const char *filedesc,
    sqlite_kind kind, unsigned int flags)
{
	bool did_chcol = false;
	auto current = dbop_sqlite_schemaversion(db, kind);
	if (current < 0)
		return -EIO;
	const tblite_upgradefn *entry = nullptr;
	switch (kind) {
	case sqlite_kind::pub: entry = tbl_pub_upgrade_list; break;
	case sqlite_kind::pvt: entry = tbl_pvt_upgrade_list; break;
	case sqlite_kind::midb: entry = tbl_midb_upgrade_list; break;
	default: return -EINVAL;
	}
	while (entry->v <= static_cast<unsigned int>(current) && entry->v != 0)
		++entry;
	if (entry->v == 0)
		/* Already recent */
		return 0;
	if (flags & DBOP_INTEGCHECK) {
		if (flags & DBOP_VERBOSE)
			mlog(LV_NOTICE, "dbop_sqlite: integrity check on %s", filedesc);
		auto errors = dbop_sqlite_integcheck(db, LV_ERR);
		if (errors != 0) {
			mlog(LV_ERR, "Upgrade of %s not started because of %zd integrity problems"
				" <https://docs.grommunio.com/kb/sqlite.html>",
				filedesc, errors);
			return -EIO;
		}
	}

	if (gx_sql_exec(db, "PRAGMA foreign_keys=OFF") != SQLITE_OK ||
	    gx_sql_exec(db, "PRAGMA legacy_alter_table=ON") != SQLITE_OK)
		return -EIO;
	for (; entry->v != 0; ++entry) {
		if (flags & DBOP_VERBOSE)
			mlog(LV_NOTICE, "dbop_sqlite: upgrading %s to schema E%c-%u",
			        filedesc, kind_to_char(kind), entry->v);
		auto tx = gx_sql_begin(db, txn_mode::write);
		if (!tx)
			return -EIO;
		if (entry->command != nullptr && entry->tbl_name == nullptr &&
		    entry->q_create == nullptr && entry->q_move == nullptr) {
			auto ret = entry->nozero ?
			           dbop_sqlite_exec_nozero(db, entry->command) :
			           gx_sql_exec(db, entry->command);
			if (ret != SQLITE_OK)
				return -EIO;
		} else if (entry->command == nullptr &&
		    entry->tbl_name != nullptr && entry->q_create != nullptr &&
		    entry->q_move != nullptr) {
			auto ret = dbop_sqlite_chcol(db, entry);
			if (ret < 0)
				return ret;
			did_chcol = true;
		} else {
			mlog(LV_ERR, "dbop_sqlite: malformed entry in upgrade table, sv %u", entry->v);
			return -EINVAL;
		}
		if (dbop_sqlite_bump(db, entry->v) != 0 || tx.commit() != SQLITE_OK)
			return -EIO;
	}
	/* Reclaim some diskspace */
	if (did_chcol && gx_sql_exec(db, "VACUUM") != SQLITE_OK)
		/* ignore */;

	if (gx_sql_exec(db, "PRAGMA foreign_keys=ON") != SQLITE_OK ||
	    gx_sql_exec(db, "PRAGMA legacy_alter_table=OFF") != SQLITE_OK)
		return -EIO;
	return 0;
}

}
