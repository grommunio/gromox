#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <string>
#include <utility>
#include <gromox/atomic.hpp>
#include <gromox/common_types.hpp>
#include <gromox/generic_connection.hpp>

class config_file;

class parser_thread : public generic_connection {
	public:
	parser_thread(parser_thread &&);
	parser_thread(generic_connection &&);
	~parser_thread();
	void signal_stop();
	void close_fd();
	void join();

	gromox::atomic_bool b_stop{false};
	pthread_t thr_id{};
	std::mutex thr_lock; /* protects thr_id */
	std::mutex fd_lock; /* protects generic_connection::* */
	std::string remote_id;
};

/* Represents a connection from an exmdb_client */
class exmdb_connection final : public parser_thread {
	public:
	exmdb_connection(generic_connection &&co) : parser_thread(std::move(co)) {}
};

/**
 * Represents a connection from an exmdb_client which has been switched to
 * notification listening mode.
 */
struct router_connection final : public parser_thread {
	struct xbinary {
		std::unique_ptr<uint8_t[], gromox::stdlib_delete> pb;
		size_t cb = 0;
	};

	router_connection(parser_thread &&, std::string_view);
	void push_and_wake(BINARY &&);
	void signal_stop();

	time_t last_time = 0;
	std::mutex dg_lock; /* protects datagram_list */
	std::condition_variable waken_cond;
	std::list<xbinary> datagram_list;
};

extern void exmdb_parser_init(size_t max_threads, size_t max_routers);
extern void exmdb_parser_stop();
extern bool exmdb_parser_insert_conn(std::shared_ptr<exmdb_connection>);
extern std::shared_ptr<router_connection> exmdb_parser_get_router(const char *remote_id);
extern BOOL exmdb_parser_erase_router(const std::shared_ptr<router_connection> &);
extern int exmdb_pickup(int control_fd);
extern int exmdb_listener_init(const config_file &gxcfg, const config_file &oldcfg);
extern int exmdb_listener_run(const char *config_path, const config_file &gxcfg);
extern void exmdb_listener_stop();
extern int exmdb_wake_worker(const char *dir);
extern gromox::errno_t exmdb_parser_is_local(const char *prefix, bool *pvt);
extern int exmdb_pickup_run(int fd);
extern bool exmdb_pickup_running();
extern void exmdb_pickup_stop();

extern std::mutex g_exmdbpickup_tlock;
extern pthread_t g_exmdbpickup_tid;
extern std::atomic<unsigned int> g_exrpc_debug, g_enable_dam, g_istore_standalone;
/*
 * slow-call log. Calls taking at least exrpc_slow_ms (exmdb_provider.cfg,
 * 0 = off) are logged with what they worked on; the table functions fill
 * g_exrpc_note for that, since e.g. query_table only names a table id.
 */
extern std::atomic<unsigned int> g_exrpc_slow_ms;
/* table reuse (table.cpp); 0 = off */
extern std::atomic<unsigned int> g_table_park_max, g_table_park_seconds;
struct exrpc_note {
	uint64_t folder_id = 0;
	int type = -1; /* enum table_type, -1: not a table call */
	unsigned int flags = 0, nsorts = 0;
	uint32_t sort_tags[3]{};
	bool sort_desc[3]{}, restricted = false, accel = false, window = false;
	/* Message-ID index: -1 not used, -2 not complete yet, else candidates */
	int msgid = -1;
};
extern thread_local exrpc_note g_exrpc_note;
extern std::atomic<unsigned int> g_dbengine_wanttoend;
extern std::string g_host_id;
