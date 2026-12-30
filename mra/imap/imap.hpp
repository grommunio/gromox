#pragma once
#include <atomic>
#include <cstdint>
#include <ctime>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_set>
#include <vector>
#include <gromox/atomic.hpp>
#include <gromox/authmgr.hpp>
#include <gromox/clock.hpp>
#include <gromox/common_types.hpp>
#include <gromox/config_file.hpp>
#include <gromox/contexts_pool.hpp>
#include <gromox/generic_connection.hpp>
#include <gromox/mjson.hpp>
#include <gromox/range_set.hpp>
#include <gromox/simple_tree.hpp>
#include <gromox/stream.hpp>
#include <gromox/threads_pool.hpp>
#include <gromox/util.hpp>
#include <gromox/xarray2.hpp>
#define MAX_LINE_LENGTH (64 * 1024)

struct MITEM;

/* enumeration for the return value of imap_parser_dispatch_cmd */
enum {
	DISPATCH_CONTINUE,
	DISPATCH_SHOULD_CLOSE = 1U << 24,
	DISPATCH_BREAK = 1U << 25,

	DISPATCH_VALMASK = 0x0000FFFFU,
	DISPATCH_MIDB    = 0x00400000U,
	DISPATCH_TAG     = 0x00800000U,
	DISPATCH_ACTMASK = 0xFF000000U,
};

enum {
	M_UNSPECIFIED_CONN, M_UNENCRYPTED_CONN, M_TLS_CONN,
};

enum class iproto_stat {
	none = 0, noauth, username, password, xoauth2, xoauth2_error, auth, select,
};

enum class isched_stat {
	none = 0, rdcmd, appending, appended, stls, wrlst, wrdat, idling,
	notifying, autologout, disconnected,
};

/* For use in report_what, imap_context::async_change_flags */
enum {
	REPORT_NEWMAIL = 0x01,
	REPORT_FLAGS   = 0x02,
	REPORT_EXPUNGE = 0x04,
	REPORT_ALL     = ~0U,
};

enum {
	IMAP_RETRIEVE_TERM,
	IMAP_RETRIEVE_OK,
	IMAP_RETRIEVE_ERROR
};

struct MJSON_MIME;
struct XARRAY;
struct XARRAY_UNIT;

struct imap_context;
struct content_array final : public XARRAY {
	using XARRAY::XARRAY;
	using XARRAY::operator=;
	int refresh(imap_context &, const std::string &folder, bool with_expunges = false);
	inline size_t n_exists() const { return m_vec.size(); }
	unsigned int n_recent = 0, firstunseen = -1;
};

/**
 * Continuation state of a streamed metadata FETCH.
 */
struct fetch_stream_state {
	bool active = false, detail = false;
	bool use_trivial = false, uid_cmd = false;
	bool mid_range = false; /* next_idx is a resume point inside the range */
	size_t range_idx = 0, next_idx = 0;
	gromox::imap_seq_list ranges;
	std::vector<std::string> items;
	std::string tag;
	void reset() { *this = {}; }
};

/**
 * @mid:        midstr
 * @b_modify:	flag indicating that other clients concurrently modified the mailbox
 * 		(@f_flags, @f_expunged_uids is filled with changes)
 * @contents:	current mapping of seqid -> mid/uid for the currently selected folder
 * @f_flags:    imapuids that were asynchronously reflagged by another thread
 *              and which needs to be conveyed to the client
 * @f_expunged_uids: imapuids that were asynchronously deleted by another thread
 *                   and which needs to be conveyed to the client
 *
 * Adding a field here generally requires adding logic to clear().
 */
struct imap_context final : public schedule_context {
	imap_context();
	NOMOVE(imap_context);
	/* a.k.a. is_login in pop3 */
	inline bool is_authed() const { return proto_stat >= iproto_stat::auth; }
	void clear();

	GENERIC_CONNECTION connection;
	std::string mid, append_folder, append_flags;
	time_t append_time = 0;
	iproto_stat proto_stat = iproto_stat::none;
	isched_stat sched_stat = isched_stat::none;
	char *write_buff = nullptr;
	size_t write_length = 0, write_offset = 0;
	size_t wrdat_offset = 0;
	gromox::time_point selected_time{};
	std::string selected_folder;
	content_array contents;
	std::optional<std::string> wrdat_backing;
	const std::string *wrdat_content = nullptr;
	bool b_readonly = false; /* is selected folder read only, this is for the examine command */
	std::atomic<unsigned int> async_change_mask{0};
	/*
	 * Because one mail can get repeatedly re-flagged, f_flags is modeled
	 * with unordered_set (to squash duplicates outright). But a mail can
	 * only be expunged once, so f_expunged_uids is just a vector.
	 */
	std::unordered_set<uint32_t> f_flags;
	std::vector<uint32_t> f_expunged_uids;
	/*
	 * Custom keyword atoms already advertised to this session via an
	 * untagged `* FLAGS` since the most-recent SELECT/EXAMINE. It is reset
	 * on (re)select and cleared on close.
	 */
	std::vector<std::string> announced_keywords;
	std::vector<uint32_t> saved_uids; /* UIDs saved by SEARCH/UID SEARCH RETURN */
	fetch_stream_state fstream;
	char tag_string[32]{};
	int command_len = 0;
	/* not value-initialized: the constructor zeroes them with imap_scrub_buffer */
	char command_buffer[64*1024];
	int read_offset = 0;
	char read_buffer[64*1024];
	char *literal_ptr = nullptr;
	int literal_len = 0, current_len = 0;
	STREAM stream; /* stream for writing to imap client */
	STREAM append_stream;
	mjson_io io_actor;
	int auth_times = 0;
	char authenticated_actor[UADDR_SIZE]{};
	char username[UADDR_SIZE]{}, maildir[256]{}, defcharset[32]{};
	bool synchronizing_literal = true;
	/* client sent ENABLE IMAP4rev2 (RFC 9051); gates rev2-only behavior. */
	bool enabled_rev2 = false;
};

extern void imap_parser_init(int context_num, gromox::time_duration timeout, gromox::time_duration autologout_time, int max_auth_times, int block_auth_fail, bool support_tls, bool force_tls, const char *certificate_path, const char *cb_passwd, const char *key_path);
extern int imap_parser_run();
extern tproc_status imap_parser_process(schedule_context *);
extern void imap_parser_stop();
extern int imap_parser_get_context_socket(const schedule_context *);
extern gromox::time_point imap_parser_get_context_timestamp(const schedule_context *);
extern SCHEDULE_CONTEXT **imap_parser_get_contexts_list();
extern int imap_parser_threads_event_proc(int action);
extern void imap_parser_bcast_touch(const imap_context *, const char *user, const std::string &fld);
enum class echomod : bool { normal = false, suppress_expunge = true };
extern void imap_parser_echo_modify(imap_context *, STREAM *, echomod sup_expu = echomod::normal);
enum class bcastfl : bool { exclude_self = false, include_self = true };
extern void imap_parser_bcast_flags(const imap_context &, uint32_t uid, bcastfl = bcastfl::exclude_self);
extern void imap_parser_add_select(imap_context *);
extern void imap_parser_bcast_expunge(const imap_context &, const std::vector<MITEM *> &, const std::string &folder);
extern void imap_parser_remove_select(imap_context *);
extern  void imap_parser_safe_write(imap_context *, const void *pbuff, size_t count);
extern void imap_parser_log_info(imap_context *, int level, const char *format, ...) __attribute__((format(printf, 3, 4)));

extern void icp_clsfld(imap_context &);
extern int icp_fetch_stream_continue(imap_context &);
extern std::string icp_make_kwannounce_line(imap_context &, std::string_view);
extern int icp_capability(std::span<std::string>, imap_context &);
extern int icp_enable(std::span<std::string>, imap_context &);
extern int icp_namespace(std::span<std::string>, imap_context &);
extern int icp_id(std::span<std::string>, imap_context &);
extern int icp_noop(std::span<std::string>, imap_context &);
extern int icp_logout(std::span<std::string>, imap_context &);
extern int icp_starttls(std::span<std::string>, imap_context &);
extern int icp_authenticate(std::span<std::string>, imap_context &);
extern int icp_username(const char *cmdbuf, imap_context &);
extern int icp_password(const char *cmdbuf, imap_context &);
extern int icp_xoauth2_response(const char *cmdbuf, imap_context &);
extern int icp_login(std::span<std::string> argv, imap_context &);
extern int icp_idle(std::span<std::string> argv, imap_context &);
extern int icp_select(std::span<std::string> argv, imap_context &);
extern int icp_examine(std::span<std::string> argv, imap_context &);
extern int icp_create(std::span<std::string> argv, imap_context &);
extern int icp_delete(std::span<std::string> argv, imap_context &);
extern int icp_rename(std::span<std::string> argv, imap_context &);
extern int icp_subscribe(std::span<std::string> argv, imap_context &);
extern int icp_unsubscribe(std::span<std::string> argv, imap_context &);
extern int icp_list(std::span<std::string> argv, imap_context &);
extern int icp_xlist(std::span<std::string> argv, imap_context &);
extern int icp_lsub(std::span<std::string> argv, imap_context &);
extern int icp_status(std::span<std::string> argv, imap_context &);
extern int icp_append(std::span<std::string> argv, imap_context &);
extern int icp_long_append_begin(std::span<std::string> argv, imap_context &);
extern int icp_long_append_end(std::span<std::string> argv, imap_context &);
extern int icp_check(std::span<std::string> argv, imap_context &);
extern int icp_close(std::span<std::string> argv, imap_context &);
extern int icp_expunge(std::span<std::string> argv, imap_context &);
extern int icp_unselect(std::span<std::string> argv, imap_context &);
extern int icp_search(std::span<std::string> argv, imap_context &);
extern int icp_fetch(std::span<std::string> argv, imap_context &);
extern int icp_store(std::span<std::string> argv, imap_context &);
extern int icp_copy(std::span<std::string> argv, imap_context &);
extern int icp_move(std::span<std::string> argv, imap_context &);
extern int icp_uid_move(std::span<std::string> argv, imap_context &);
extern int icp_uid_search(std::span<std::string> argv, imap_context &);
extern int icp_uid_fetch(std::span<std::string> argv, imap_context &);
extern int icp_uid_store(std::span<std::string> argv, imap_context &);
extern int icp_uid_copy(std::span<std::string> argv, imap_context &);
extern int icp_uid_expunge(std::span<std::string> argv, imap_context &);
extern int icp_dval(const char *tag, imap_context &, unsigned int res);
extern bool imap_binary_decode(char enc, std::string_view raw, std::string &out);

extern std::string capability_list(const imap_context *);

extern int resource_run();
extern void resource_stop();
extern const char *resource_get_imap_code(unsigned int code_type, unsigned int n, size_t *len = nullptr);
extern const char *resource_get_default_charset(const char *lang);
extern const char *resource_get_error_string(unsigned int);
extern void imap_parser_event_expunge(const char *user, const char *folder, unsigned int uid);

extern void imrpc_build_env();
extern void imrpc_free_env();

extern bool (*system_services_judge_addr)(const char *host, std::string &reason);
extern bool (*system_services_judge_user)(const char *);
extern void (*system_services_ban_user)(const char *, int);
extern authmgr_login_t system_services_auth_login;
extern authmgr_login_t2 system_services_auth_login_oidc;
extern void (*system_services_install_event_stub)(void (*)(char *));
extern void (*system_services_broadcast_event)(const char *);
extern void (*system_services_broadcast_select)(const char *, const std::string &fld);
extern void (*system_services_broadcast_unselect)(const char *, const std::string &fld);

extern std::shared_ptr<config_file> g_config_file;
extern unsigned int g_imapcmd_debug;
extern int g_max_auth_times, g_block_auth_fail;
extern bool g_support_tls, g_force_tls, g_rfc9051_enable, g_expunge_on_delete, g_imap_auth_oidc;
