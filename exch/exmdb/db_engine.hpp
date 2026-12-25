#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <sqlite3.h>
#include <string>
#include <unordered_map>
#include <vector>
#include <gromox/clock.hpp>
#include <gromox/database.h>
#include <gromox/element_data.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/mapierr.hpp>
#define CONTENT_ROW_HEADER						1
#define CONTENT_ROW_MESSAGE						2

enum {
	EXMDB_UPGRADE_NO = 0,
	EXMDB_UPGRADE_YES,
	EXMDB_UPGRADE_AUTO,
};

enum class dynamic_event {
	new_msg, modify_msg, del_msg, move_folder,
};

struct dynamic_node {
	dynamic_node() = default;
	dynamic_node(dynamic_node &&) noexcept;
	~dynamic_node();
	dynamic_node &operator=(dynamic_node &&) noexcept;

	uint64_t folder_id = 0; /* search folder ID */
	uint32_t search_flags = 0;
	RESTRICTION *prestriction = nullptr;
	std::vector<uint64_t> scope_list; /* source folder IDs */
};

enum class table_type : uint8_t {
	hierarchy, content, permission, rule,
};

enum class instance_type {
	message, attachment,
};

struct table_node {
	struct clone_t {};

	table_node() = default;
	table_node(const table_node &, clone_t);
	~table_node();
	NOMOVE(table_node);

	uint32_t table_id = 0, table_flags = 0;
	cpid_t cpid = CP_ACP;
	enum table_type type = table_type::hierarchy;
	bool cloned = false;
	char *remote_id = nullptr, *username = nullptr;
	uint64_t folder_id = 0;
	GUID handle_guid{};
	RESTRICTION *prestriction = nullptr;
	SORTORDER_SET *psorts = nullptr;
	uint32_t instance_tag = 0, extremum_tag = 0, header_id = 0;
	/*
	 * accel/msgtime_index-sorted content tables leave psorts null (the
	 * fast load path in table.cpp), but remember the single sort key here
	 * so live row-insert notifications can position new rows instead of
	 * appending them at the bottom. accel_dir==0 means "not accel-sorted".
	 */
	gromox::proptag_t accel_tag{};
	int accel_dir = 0;
	BOOL b_search = false;
	BOOL b_hint = false; /* is table touched in batch-mode */
	/*
	 * a content table its client released (unload_table) stays
	 * here as a snapshot and is handed to the next load_content_table with
	 * identical parameters instead of being built again (table.cpp). Any
	 * change to its folder marks it stale (no maintenance cost for tables
	 * nobody looks at; a stale one is dropped, never reused). Parked tables
	 * notify no one. @park_rkey: the serialized restriction, for comparing.
	 */
	bool parked = false;
	/* a change reached the folder since parking: never handed out again */
	mutable bool park_stale = false;
	gromox::time_point parked_since{};
	std::string park_rkey;
};

struct nsub_node {
	std::optional<std::string> remote_id;
	uint32_t sub_id = 0;
	uint8_t notification_type = 0;
	BOOL b_whole = false;
	uint64_t folder_id = 0, message_id = 0;
};

#define CHANGE_MASK_HTML						0x01
#define CHANGE_MASK_BODY						0x02
#define CHANGE_MASK_RTF						0x04

struct instance_node {
	instance_node() = default;
	instance_node(instance_node &&) noexcept;
	~instance_node() { release(); }
	instance_node &operator=(instance_node &&) noexcept;
	void release();

	uint32_t instance_id = 0, parent_id = 0, folder_id = 0, last_id = 0;
	cpid_t cpid = CP_ACP;
	uint64_t orig_msg_gcv = 0; /* for debug printing only */
	enum instance_type type = instance_type::message;
	BOOL b_new = false;
	uint8_t change_mask{};
	std::string username;
	void *pcontent = nullptr;
};

/**
 * Statements kept between begin_optim and end_optim. Each one is prepared
 * when it is first asked for.
 */
struct prepared_statements {
	gromox::xstmt msg_norm, msg_str, rcpt_norm, rcpt_str, msg_read,
		msg_atx, msg_fai, msg_parent, msg_size, msg_cn, msg_midstr,
		msg_rcpts, fld_children, fld_name_parent;
};

struct db_close {
	STATIC_IN_CXX23 void operator()(sqlite3 *x) CONST_BEFORE_CXX23;
};

using db_handle = std::unique_ptr<sqlite3, db_close>;

/**
 * Per-mailbox state shared across multiple (and basically independent of)
 * db_conn.
 *
 * @reference: client reference count, db_base can be destroyed when count is 0
 * @mx_sqlite: cached sqlite handles for exchange.sqlite3
 * @mx_sqlite_eph: cached sqlite handles for tables.sqlite3
 */
struct db_base {
	enum DB_TYPE : uint8_t { DB_MAIN = 0, DB_EPH = 1 };

	db_base();
	~db_base();

	mutable std::shared_mutex giant_lock;
	std::atomic<int> reference;
	gromox::time_point last_time{};
	/* the Message-ID index (msgid_index) is complete, see db_engine.cpp */
	std::atomic<bool> msgid_index_done{false};
	/* opened as a private store; for the backfill thread's environment */
	bool msgid_private = false;
	/* memory database for holding rop table objects instance */
	struct {
		bool b_batch = false; /* message database is in batch-mode */
		std::list<table_node> table_list;
	} tables;
	std::vector<nsub_node> nsub_list;
	std::vector<dynamic_node> dynamic_list; /* dynamic searches */
	/* search folder => CI_TOTALLY or TWIR_TOTALLY of the last population */
	std::unordered_map<uint64_t, uint32_t> search_method;
	std::vector<instance_node> instance_list;
	std::atomic<bool> timeindex_seen{false};
	std::mutex hid_lock; /* protects hid_first, hid_next, hid_spent */
	uint64_t hid_first = 0; /* first generation of this db_base */
	uint32_t hid_next = 0;
	bool hid_spent = false; /* hid_first is 2^24 generations back */
	std::atomic<unsigned int> hid_fails{0}; /* number of failed draws */

	instance_node *get_instance(uint32_t);
	inline const instance_node *get_instance_c(uint32_t id) const { return const_cast<db_base *>(this)->get_instance(id); }
	const table_node *find_table(uint32_t) const;
	void handle_spares(sqlite3 *, sqlite3 *);

	void ctor2_and_open(const char *dir);
	void drop_all();
	void get_dbs(const char *dir, sqlite3 *&main, sqlite3 *&eph);

	private:
	db_handle get_db(const char *dir, DB_TYPE);

	std::mutex sqlite_lock;
	std::vector<db_handle> mx_sqlite, mx_sqlite_eph;
};

class db_base_rd_ptr {
	public:
	constexpr db_base_rd_ptr(db_base *x) : m_base(x) {}
	~db_base_rd_ptr() { reset(); }
	NOMOVE(db_base_rd_ptr);

	constexpr db_base *get() { return m_base; }
	constexpr db_base *operator->() { return m_base; }
	constexpr db_base &operator*() { return *m_base; }
	void reset() { if (m_base != nullptr) { m_base->giant_lock.unlock_shared(); m_base = nullptr; } }

	private:
	db_base *m_base = nullptr;
};

class db_base_wr_ptr {
	public:
	constexpr db_base_wr_ptr(db_base *x) : m_base(x) {}
	~db_base_wr_ptr() { reset(); }
	NOMOVE(db_base_wr_ptr);

	constexpr db_base *get() { return m_base; }
	constexpr db_base *operator->() { return m_base; }
	constexpr db_base &operator*() { return *m_base; }
	void reset() { if (m_base != nullptr) { m_base->giant_lock.unlock(); m_base = nullptr; } }

	private:
	db_base *m_base = nullptr;
};

class db_item_deleter;
struct db_conn {
	struct xless {
		STATIC_IN_CXX23 bool operator()(const char *a, const char *b) CONST_BEFORE_CXX23
		{
			return b == nullptr ? false : a == nullptr ? true :
			       strcasecmp(a, b) < 0;
		}
	};
	/* remote_id => subscription ids */
	class ID_ARRAYS : public std::map<const char *, std::vector<uint32_t>, xless> {
		using std::map<const char *, std::vector<uint32_t>, xless>::map;
	};
	/* As long as any NOTIFQ object is alive, dbase should be held at least read-locked. */
	class NOTIFQ : public std::vector<std::pair<DB_NOTIFY_DATAGRAM, ID_ARRAYS>> {};

	db_conn(db_base &);
	~db_conn();
	db_conn(db_conn &&) noexcept;
	db_conn &operator=(db_conn &&) noexcept;

	bool open(const char *dir);
	db_base_rd_ptr lock_base_rd() const;
	db_base_wr_ptr lock_base_wr();
	void update_dynamic(uint64_t folder_id, uint32_t search_flags, const RESTRICTION *, const std::vector<uint64_t> &scope_list, db_base &);
	void delete_dynamic(uint64_t folder_id, db_base *);
	void proc_dynamic_event(cpid_t, enum dynamic_event, uint64_t id1, uint64_t id2, uint64_t id3, db_base &, NOTIFQ &);
	void notify_new_mail(uint64_t folder_id, uint64_t msg_id, db_base &, NOTIFQ &);
	void notify_message_creation(uint64_t folder_id, uint64_t msg_id, db_base &, NOTIFQ &);
	void notify_link_creation(uint64_t parent_id, uint64_t msg_id, db_base &, NOTIFQ &, bool b_count = true);
	void notify_folder_creation(uint64_t parent_id, uint64_t folder_id, const db_base &, NOTIFQ &);
	void notify_message_deletion(uint64_t folder_id, uint64_t msg_id, db_base &, NOTIFQ &);
	void notify_link_deletion(uint64_t parent_id, uint64_t msg_id, db_base &, NOTIFQ &);
	void notify_folder_deletion(uint64_t parent_id, uint64_t folder_id, const db_base &, NOTIFQ &);
	void notify_message_modification(uint64_t folder_id, uint64_t msg_id, db_base &, NOTIFQ &);
	void notify_folder_modification(uint64_t parent_id, uint64_t folder_id, const db_base &, NOTIFQ &);
	void notify_message_movecopy(BOOL b_copy, uint64_t folder_id, uint64_t msg_id, uint64_t old_fid, uint64_t old_mid, db_base &, NOTIFQ &);
	void notify_folder_movecopy(BOOL b_copy, uint64_t parent_id, uint64_t folder_id, uint64_t old_pid, uint64_t old_fid, const db_base &, NOTIFQ &);
	void notify_cttbl_reload(uint32_t table_id, const db_base &, NOTIFQ &);
	void transport_new_mail(uint64_t folder_id, uint64_t msg_id, uint32_t msg_flags, const char *klass, const db_base &, NOTIFQ &);
	void begin_batch_mode(db_base &);
	/* pdb will also be put */
	static void commit_batch_mode_release(std::optional<db_conn> &&pdb, db_base_wr_ptr &&base);
	void cancel_batch_mode(db_base &);
	bool begin_optim();
	void end_optim() { m_prepstm.reset(); }
	bool timeindex_present() const;

	gromox::xstmt prep(const char *q) const { return gromox::gx_sql_prep(psqlite, q); }
	gromox::xstmt prep(const std::string &q) const { return gromox::gx_sql_prep(psqlite, q.c_str()); }
	int exec(const char *q, unsigned int fl = 0) const { return gromox::gx_sql_exec(psqlite, q, fl); }
	int exec(const std::string &q, unsigned int fl = 0) const { return gromox::gx_sql_exec(psqlite, q.c_str(), fl); }
	gromox::xstmt eph_prep(const char *q) const { return gromox::gx_sql_prep(m_sqlite_eph, q); }
	gromox::xstmt eph_prep(const std::string &q) const { return gromox::gx_sql_prep(m_sqlite_eph, q.c_str()); }
	int eph_exec(const char *q) const { return gromox::gx_sql_exec(m_sqlite_eph, q); }
	int eph_exec(const std::string &q) const { return gromox::gx_sql_exec(m_sqlite_eph, q.c_str()); }
	uint32_t alloc_handle_id();

	sqlite3 *psqlite = nullptr, *m_sqlite_eph = nullptr;
	std::unique_ptr<prepared_statements> m_prepstm;

	private:
	db_base *m_base = nullptr;
};

extern void db_engine_init(size_t table_size, int cache_interval, unsigned int sfpop_max, unsigned int par_upg, unsigned int par_shut);
extern int db_engine_run();
extern void db_engine_stop();

/* Deferred ("send later") message submission, see deferred.cpp */
enum class defer_role { executor, director, worker };
extern int deferred_run(defer_role);
extern void deferred_stop();
extern void deferred_sched_arm(const char *dir, uint64_t mid_val, time_t due);
extern void deferred_sched_cancel(const char *dir, uint64_t mid_val);
/* Read a store's deferred_sends table and arm the scheduler for each row. */
extern void deferred_arm_store(const char *dir);
/* Drop the queued sends of a store that is being removed. */
extern void deferred_cancel_store(const char *dir);
/* Whether any deferred send is queued (keeps a split-mode worker alive). */
extern bool deferred_pending();
/* Implemented in message.cpp (it needs that file's static send helpers). */
extern ec_error_t exmdb_execute_deferred_send(const char *dir, uint64_t mid_val);

extern bool db_engine_set_maint(const char *path, enum db_maint_mode);
extern std::optional<db_conn> db_engine_get_db(const char *dir);
extern BOOL db_engine_vacuum(const char *path);
extern BOOL db_engine_cgkreset(const char *dir, uint32_t flags);
BOOL db_engine_unload_db(const char *path);
extern bool db_engine_claim(const char *path);
extern void db_engine_release(const char *path);
extern bool db_engine_enqueue_populating_criteria(const char *dir, cpid_t, uint64_t folder_id, uint32_t search_flags, const RESTRICTION *, std::vector<uint64_t> &&scope_list);
extern void db_engine_cancel_populating(const char *dir, uint64_t folder_id);
extern bool db_engine_check_populating(const char *dir, uint64_t folder_id);
extern void dg_notify(db_conn::NOTIFQ &&);

extern std::atomic<unsigned int> g_exmdb_schema_upgrades, g_exmdb_search_nice;
extern std::atomic<unsigned long long> g_exmdb_lock_timeout;
extern std::atomic<unsigned int> g_exmdb_pvt_folder_softdel;
extern std::string g_exmdb_ics_log_file, exmdb_eph_prefix;
/* Max number of cached DB connections per store, 0 = unlimited */
extern std::atomic<unsigned int> g_exmdb_max_sqlite_spares;
extern std::atomic<unsigned long long> g_sqlite_busy_timeout_ns;
/* Message-ID index backfill, messages per step and pause (ms) between steps; 0 = off */
extern std::atomic<unsigned int> g_exmdb_msgid_index_batch, g_exmdb_msgid_index_pause_ms;
/* the normalised Message-ID (no blanks, CR/LF/tab or angle brackets at either end, ASCII lower case) */
#define MSGID_NORM_SQL(x) "lower(trim(CAST(" x " AS TEXT), ' <>' || char(9,10,13)))"
extern unsigned int g_exmdb_par_shutdown;
