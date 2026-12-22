// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <unordered_map>
#include <libHX/io.h>
#include <libHX/scope.hpp>
#include <libHX/socket.h>
#include <gromox/atomic.hpp>
#include <gromox/clock.hpp>
#include <gromox/config_file.hpp>
#include <gromox/defs.h>
#include <gromox/exmdb_client.hpp>
#include <gromox/exmdb_rpc.hpp>
#include <gromox/fileio.h>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/paths.h>
#include <gromox/plugin.hpp>
#include <gromox/process.hpp>
#include <gromox/svc_loader.hpp>
#include <gromox/util.hpp>

using namespace gromox;

namespace {

enum class srv_type : uint8_t {
	undef, xprivate, xpublic,
};

/**
 * "Unique key" for a server, i.e. if any paramter is
 * different, it constitutes a different server logically, and needs its own
 * set of file descriptors.
 *
 * The member order does not matter. @port and @type are fine where they are,
 * as we expect the overwhelming amount of srv_ident instances to have the same
 * @port and @type (5000/private), so that comparing port/type ahead of host
 * would not buy much.
 */
struct srv_ident {
	std::string host, dir;
	uint16_t port = 0;
	srv_type type = srv_type::undef;
	auto operator<=>(const srv_ident &o) const = default;
};

/* Augmented wrapfd with logging */
class srv_conn {
	public:
	~srv_conn();
	wrapfd m_fd;
	exmdb_client_impl::locator *m_locator = nullptr;
	srv_ident m_ident;
};

class srv_entry;

/**
 * @m_pool: where to return the fd to as the ref gets destroyed
 *
 * The class is designed such that connections do not implicitly get returned
 * to pools when an exception occurs somewhere. Putback to the pool is
 * explicit, and needs to be invoked with `ref.reset()`.
 *
 * Because srv_entry::conn_list is a std::list<>, it makes sense to also use
 * std::list in srv_conn_ref, so that, on putback, there is no memory
 * allocation. (There would be one if srv_conn_ref was based on a pure srv_conn
 * and we were to use m_pool.conn_list.emplace_back(std::move(*this)).)
 */
class srv_conn_ref {
	public:
	srv_conn_ref() = default;
	srv_conn_ref(srv_conn_ref &&o) noexcept = default;
	srv_conn_ref(gromox::wrapfd &&, std::shared_ptr<srv_entry> &, exmdb_client_impl::locator *);
	srv_conn_ref &operator=(srv_conn_ref &&o) noexcept = default;
	srv_conn *operator->() { return m_hold.size() != 0 ? &m_hold.front() : nullptr; }
	operator bool() const { return m_hold.size() != 0; }
	bool operator==(std::nullptr_t) const { return m_hold.size() == 0; }
	void putback();
	void splice_one_from_back(std::list<srv_conn> &);

	std::list<srv_conn> m_hold;
	std::weak_ptr<srv_entry> m_pool;
};

/**
 * Async notification listener.
 * @m_thr_id:     pthread internal identifier
 * @startup_wait: means to wait for the pthread being up
 * @startup_cv:   means to wait for the pthread being up
 * @m_ident:      connection parameter(s); it's a copy so we do not need to rely
 *                on srv_entry being around
 * @m_gone:       the store was deleted, so the thread ended
 */
struct async_listener {
	async_listener() = default;
	async_listener(const srv_ident &ident, exmdb_client_remote *bp_client, const char *dir) :
		m_ident(ident), m_client(bp_client), m_dir(dir) {}
	NOMOVE(async_listener);
	~async_listener();
	errno_t launch();
	bool gone() const { return m_gone; }
	static void *thread_entry(void *);

	private:
	int process_packet(wrapfd &, pollfd &, std::string &, size_t &);
	void connect_and_listen();
	void backoff();
	bool store_deleted() const;

	pthread_t m_thr_id{};
	atomic_bool startup_wait{false}, m_stop{false}, m_gone{false};
	std::condition_variable startup_cv;
	std::mutex startup_mtx;
	srv_ident m_ident;
	exmdb_client_remote *m_client = nullptr;
	std::string m_dir;
	std::chrono::seconds m_reconnect_delay = m_reconnect_init;
	bool m_second_connect = false;
	bool m_first_attempt = true;
	static constexpr std::chrono::seconds m_reconnect_init{1}, m_reconnect_cap{32};
	static constexpr std::chrono::minutes m_stable_time{1};
};

/**
 * Connection pool for one server
 *
 * @ident:     (re-)provided so we have something for logging
 * @conn_list: connections that are still open and can be re-used
 *             (older ones to the front, newer ones to the back)
 * @conn_lock: protects conn_list
 * @m_async:   notification listener thread (manages connections individually)
 */
class srv_entry {
	public:
	srv_conn_ref extract_one_connection();
	bool drop_one_connection();
	bool purgable() const;
	void launch_notify_listener(exmdb_client_remote *, const char *dir);

	/*
	 * Repeat the identifier so we have all the connection info even if the
	 * unordered_map entry is going away.
	 */
	srv_ident ident;
	std::list<srv_conn> conn_list;
	std::mutex conn_lock; /* protects conn_list & m_async */
	std::shared_ptr<async_listener> m_async;
};

} /* anon-ns */

namespace exmdb_client_impl {

/**
 * Connection tree helper class
 *
 * @dir_to_srv:   speedy direct map from directory to connection pool
 *                (meant for recently-used userdirs)
 * @name_to_srv:  semi-speedy map from homeserver to connection pool
 *                (meant for recently-used homeservers, but newly-seen userdirs)
 * @dts_lock:     protects dir_to_srv
 * @nts_lock:     protects name_to_srv
 * @maker_lock:   exclusion to wanting to increase m_active
 * @m_active:     current global connections
 * @m_maxconn:    maximum global connections
 */
class locator {
	public:
	locator(size_t maxconn, exmdb_client_remote *client) : m_maxconn(maxconn), m_client(client) {}
	srv_conn_ref get_connection(const char *dir);
	void expire_dir(const char *dir, const srv_ident &, srv_entry *);
	void stop_async_listeners();
	size_t bump_active_count() { return ++m_active; }
	size_t drop_active_count();
	bool may_connect(const srv_ident &);
	void mark_down(const srv_ident &);
	void mark_up(const srv_ident &);

	private:
	srv_ident try_emplace_dir(const char *, bool sharable = false);
	std::shared_ptr<srv_entry> try_emplace_server(const srv_ident &);
	bool clean_some_connection(const srv_ident &dontclean);
	void cleanup_dts();
	void cleanup_nts();

	std::atomic<size_t> m_active{0};
	size_t m_maxconn = 0;
	exmdb_client_remote *m_client = nullptr;
	std::map<srv_ident, std::shared_ptr<srv_entry>> name_to_srv;
	std::unordered_map<std::string, std::pair<srv_ident, gromox::time_point>> dir_to_srv;
	std::mutex dts_lock, nts_lock, maker_lock;
	/* Fail-fast state per host:port; srv_ident is per mailbox directory */
	std::mutex down_lock;
	std::map<std::pair<std::string, uint16_t>, gromox::time_point> m_down;
	std::atomic<size_t> m_down_num{0};
	gromox::time_point m_last_dts_purge{}, m_last_nts_purge{};

	/* time after which mysql_adaptor_get_homeserver() should be called again */
	static constexpr std::chrono::seconds dts_refresh_time{60};
	/* time after which a dir_to_srv entry may be removed entirely */
	static constexpr std::chrono::seconds dts_purge_time{120};
	/* time after a failed exchange until the next homeserver lookup */
	static constexpr std::chrono::seconds dts_retry_time{5};
};

}

using namespace exmdb_client_impl;

static constexpr cfg_directive exmdb_client_dflt[] = {
	{"exmdb_client_connect_timeout", "5s", CFG_TIME, "0", "1h"},
	{"exmdb_client_dead_peer_timeout", "10s", CFG_TIME, "0", "1h"},
	{"exmdb_client_rpc_timeout", "0", CFG_TIME, "0"},
	CFG_TABLE_END,
};

namespace gromox {
std::optional<exmdb_client_remote> exmdb_client;
}

/**
 * Connect to @host:@port, waiting at most @timeout_ms (<= 0: blocking connect,
 * as before). @dead_ms > 0 arms keepalive and TCP_USER_TIMEOUT, so that a
 * connection whose peer went mute (powered off, no RST) fails after about
 * @dead_ms; a peer that is only busy keeps ACKing.
 *
 * Returns the fd, or -errno.
 */
static int exmdb_connect_bounded(const char *host, uint16_t port,
    int timeout_ms, int dead_ms)
{
	wrapfd fd = HX_inet_connect(host, port, timeout_ms > 0 ? O_NONBLOCK : 0);
	if (fd.get() < 0)
		return fd.get();
	if (timeout_ms > 0) {
		struct pollfd pfd = {fd.get(), POLLOUT};
		int err = 0;
		socklen_t sl = sizeof(err);
		auto r = poll(&pfd, 1, timeout_ms);
		if (r == 0)
			return -ETIMEDOUT;
		if (r < 0 || getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &err, &sl) != 0)
			return -errno;
		if (err != 0)
			return -err;
		fcntl(fd.get(), F_SETFL, fcntl(fd.get(), F_GETFL) & ~O_NONBLOCK);
	}
	if (dead_ms > 0) {
		/* The BSDs lack some of these and keep their defaults */
		int on = 1;
		setsockopt(fd.get(), SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
#ifdef TCP_USER_TIMEOUT
		unsigned int ut = dead_ms;
		setsockopt(fd.get(), IPPROTO_TCP, TCP_USER_TIMEOUT, &ut, sizeof(ut));
#endif
#if defined(TCP_KEEPIDLE) && defined(TCP_KEEPINTVL)
		int ka = std::max(1, dead_ms / 3000);
		setsockopt(fd.get(), IPPROTO_TCP, TCP_KEEPIDLE, &ka, sizeof(ka));
		setsockopt(fd.get(), IPPROTO_TCP, TCP_KEEPINTVL, &ka, sizeof(ka));
#endif
	}
	return fd.release();
}

/**
 * Lower-level connection establisher
 *
 * @srv:      where to connect
 * @dir:      mailbox store
 * @b_listen: true if the connection should switch into becoming
 *            an async notify listener
 *
 * Returns the file descriptor number, or -2 on connection problems
 * (including a mute or failing handshake), or -1 on protocol problems.
 */
static wrapfd make_exmdb_connection(const srv_ident &ident, const char *dir,
    bool b_listen, exmdb_client_remote *bp_client)
{
	wrapfd fd = exmdb_connect_bounded(ident.host.c_str(), ident.port,
	            bp_client->m_connect_timeout, bp_client->m_dead_peer_timeout);
	if (fd.get() < 0) {
		static std::atomic<decltype(tp_now())> mdcl_lastwarn_time;
		auto prev = mdcl_lastwarn_time.load();
		auto next = prev + std::chrono::minutes(1);
		auto now = tp_now();
		if (next <= now && mdcl_lastwarn_time.compare_exchange_strong(prev, now))
			mlog(LV_ERR, "exmdb_client: connect to [%s]:%hu: %s",
				ident.host.c_str(), ident.port, strerror(-fd.get()));
		return -2;
	}

	BINARY bin;
	if (b_listen) {
		exreq_listen_notification::view_t rql;
		rql.call_id   = exmdb_callid::listen_notification;
		rql.dir       = deconst(dir);
		rql.remote_id = deconst(bp_client->m_client_id.c_str());
		if (exmdb_ext_push_request(rql, &bin) != pack_result::ok)
			return -1;
	} else {
		exreq_connect::view_t rqc;
		rqc.call_id   = exmdb_callid::connect;
		rqc.dir       = deconst(dir);
		rqc.remote_id = deconst(bp_client->m_client_id.c_str());
		rqc.b_private = ident.type == srv_type::xprivate ? TRUE : false;
		if (exmdb_ext_push_request(rqc, &bin) != pack_result::ok)
			return -1;
	}
	/* Bounded handshake: a mute server must not park the caller */
	long hs_timeout = bp_client->m_connect_timeout > 0 ?
	                  bp_client->m_connect_timeout : SOCKET_TIMEOUT * 1000;
	if (!exmdb_client_write_socket(fd.get(), bin, hs_timeout)) {
		free(bin.pb);
		return -2;
	}
	free(bin.pb);
	bin.pb = nullptr;

	std::string rsp_bin;
	if (!exmdb_client_read_socket(fd.get(), rsp_bin, hs_timeout) ||
	    rsp_bin.empty())
		return -2;
	auto response_code = static_cast<exmdb_response>(rsp_bin[0]);
	if (response_code != exmdb_response::success) {
		mlog(LV_ERR, "exmdb_client: Failed to connect to [%s]:%hu: %s",
		       ident.host.c_str(), ident.port,
		       exmdb_rpc_strerror(response_code));
		return -1;
	} else if (rsp_bin.size() != 5) {
		mlog(LV_ERR, "exmdb_client: response format error "
		       "during connect to [%s]:%hu",
		       ident.host.c_str(), ident.port);
		return -1;
	}
	return fd;
}

errno_t async_listener::launch() try
{
	startup_wait = true; /* self-synchronizing primitive (because std::atomic) */
	{
		/* This lone line ensures access to cv is reasonably serialized */
		std::lock_guard lk(startup_mtx);
	}
	if (!pthread_equal(m_thr_id, {})) {
		mlog(LV_ERR, "%s:%u: assertion failed m_thr_id==null", __FILE__, __LINE__);
		return EINVAL;
	}
	auto procname = std::string("mcn") + m_client->m_client_id;
	auto ret = pthread_create4(&m_thr_id, nullptr, thread_entry, this);
	if (ret != 0) {
		m_thr_id = {};
		mlog(LV_ERR, "E-1449: pthread_create: %s", strerror(ret));
		return ret;
	}
	ret = pthread_setname_np(m_thr_id, procname.c_str());
#ifdef __GLIBC__
	/* prctl truncates the name. Why can't you do the same, glibc? */
	if (ret != 0) {
		procname.resize(15);
		ret = pthread_setname_np(m_thr_id, procname.c_str());
	}
#endif
	if (ret != 0)
		mlog(LV_ERR, "pthread_setname_np: %s", strerror(ret));
	/*
	 * Wait for the notify thread to be up before allowing
	 * current thread to send any commands.
	 */
	std::unique_lock lk(startup_mtx);
	if (!startup_cv.wait_for(lk, std::chrono::seconds(1),
	    [&]() { return !startup_wait; }))
		mlog(LV_WARN, "exmdb_client: notify thread for "
			"[%s]:%hu is a little slow in connecting",
			m_ident.host.c_str(), m_ident.port);
	return 0;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return ENOMEM;
}

async_listener::~async_listener()
{
	m_stop = true;
	if (!pthread_equal(m_thr_id, {})) {
		pthread_kill(m_thr_id, SIGALRM);
		pthread_join(m_thr_id, nullptr);
	}
}

/**
 * Reads some bytes off the network and, if a complete EXRPC packet is formed,
 * processes it.
 *
 * Returns 0 on "success" or when waiting for more data.
 * Returns <0 when it has been determined that the current notify channel should
 * be recreated. (timeout, read errors, etc.)
 */
int async_listener::process_packet(wrapfd &fd, pollfd &pfd,
    std::string &buff, size_t &offset)
{
	/* Tolerate one late ping, cf. notification_agent_thread_work */
	if (poll(&pfd, 1, 2 * SOCKET_TIMEOUT * 1000) != 1)
		return -1;
	if (buff.size() == 0) {
		uint32_t buff_len = 0;
		if (HXio_fullread(fd.get(), &buff_len, sizeof(buff_len)) != sizeof(buff_len))
			return -1;
		/* ping packet */
		if (buff_len == 0) {
			auto resp_code = exmdb_response::success;
			if (write(fd.get(), &resp_code, 1) != 1)
				return -1;
			return 0;
		} else if (buff_len > 532*1024) {
			/*
			 * Datagram production is in function
			 * exmdb_ext_push_db_notify2. 532 KB was chosen based
			 * on an excessive notification packet for 64K object
			 * subscriptions with 65536 proptag as payload.
			 */
			mlog(LV_ERR, "exmdb_client: notify packet size is Too Damn High (%u bytes)", buff_len);
			return -1;
		}
		try {
			buff.resize(buff_len);
		} catch (const std::bad_alloc &) {
			mlog(LV_ERR, "exmdb_client: notify alloc "
				"failed (%u bytes)", buff_len);
			return -1;
		}
		offset = 0;
		return 0;
	}
	auto read_len = read(fd.get(), &buff.data()[offset], buff.size() - offset);
	if (read_len <= 0)
		return -1;
	offset += read_len;
	if (offset != buff.size())
		return 0;

	/* packet complete */
	BINARY bin;
	bin.cb = buff.size();
	bin.pc = buff.data();
	if (m_client->m_build_env != nullptr)
		m_client->m_build_env(m_ident.type == srv_type::xprivate);
	auto lo_client = m_client;
	auto cl_0 = HX::make_scope_exit([lo_client]() {
		if (lo_client->m_free_env != nullptr)
			lo_client->m_free_env();
	});
	DB_NOTIFY_DATAGRAM notify;
	auto pr = exmdb_ext_pull_db_notify(bin, &notify);
	auto resp_code = pr == pack_result::ok ?
	                 exmdb_response::success : exmdb_response::pull_error;
	if (resp_code != exmdb_response::success)
		mlog(LV_WARN, "W-2460: async_listener: pull_db_notify failed (%d), notification dropped (len=%u)",
			static_cast<int>(pr), bin.cb);
	if (write(fd.get(), &resp_code, 1) != 1)
		return -1;
	if (resp_code == exmdb_response::success) {
		auto proc = m_client->m_event_proc.load(std::memory_order_relaxed);
		if (proc != nullptr)
			for (size_t i = 0; i < notify.id_array.size(); ++i)
				proc(notify.dir, notify.b_table,
					notify.id_array[i], &notify.db_notify);
	}
	buff.clear();
	offset = 0;
	return 0;
}

/**
 * Pace connect attempts. Runs before the attempt, so no fd (dead or new) is
 * held during the sleep. Every disconnect doubles the delay up to
 * reconnect_cap. It is reset only after a connection that stayed up for
 * m_stable_time, so a peer that accepts and drops connections in quick
 * succession cannot force a fast retry loop. On teardown, m_stop is set before
 * SIGALRM is sent. The flag skips a sleep not yet entered, the signal
 * interrupts one in progress, and a signal landing between check and sleep
 * costs at most one capped delay.
 */
void async_listener::backoff()
{
	if (!m_stop)
		sleep(std::chrono::duration_cast<std::chrono::seconds>(m_reconnect_delay).count());
	m_reconnect_delay = std::min(m_reconnect_delay * 2, m_reconnect_cap);
}

/**
 * Returns whether no user or domain has @m_dir anymore. A failed lookup
 * counts as the store being there.
 */
bool async_listener::store_deleted() const
{
	bool pvt = false;
	std::string host;
	return mysql_adaptor_get_homeserver_for_dir(m_dir.c_str(), &pvt,
	       host) == ENOENT;
}

void async_listener::connect_and_listen()
{
	if (m_first_attempt) {
		m_first_attempt = false;
	} else {
		backoff();
		if (!m_stop && store_deleted()) {
			mlog(LV_NOTICE, "exmdb_client: store %s is gone, "
				"ending its notify listener", m_dir.c_str());
			/* As after a reconnect, so that sessions let go */
			auto rearm = m_client->m_async_rearm.load(
			             std::memory_order_acquire);
			if (m_second_connect && !m_stop && rearm != nullptr)
				rearm(m_dir.c_str());
			m_gone = true;
			return;
		}
	}
	auto fd = make_exmdb_connection(m_ident, m_dir.c_str(), true, m_client);
	if (fd.get() < 0)
		return;
	if (m_second_connect) {
		/*
		 * This is the second time this async_listener made a
		 * connection. The server may have rebooted, so rearm all
		 * subscriptions. Throttle the log (a mass restart reconnects
		 * every listener at once). The callback fires per dir and must
		 * only flag/enqueue work, since an RPC here would block the
		 * read loop.
		 */
		static std::atomic<time_point> last_log;
		auto prev = last_log.load();
		auto now = tp_now();
		bool do_log = prev + std::chrono::minutes(1) <= now &&
		              last_log.compare_exchange_strong(prev, now);
		auto rearm = m_client->m_async_rearm.load(std::memory_order_acquire);
		if (rearm == nullptr) {
			/* quiesced by stop_async_listeners; no rearm during teardown */
			if (do_log && !m_stop)
				mlog(LV_NOTICE, "exmdb_client: Notify channel re-established after a drop. "
					"Subscriptions may be stale until clients reconnect "
					"(no re-arm handler registered for this daemon).");
		} else if (rearm != nullptr) {
			if (do_log)
				mlog(LV_DEBUG, "exmdb_client: Notify channel re-established after a drop. "
					"Re-subscribing affected stores.");
			rearm(m_dir.c_str());
		}
	}
	m_second_connect = true;
	startup_wait = false;
	startup_cv.notify_one();
	struct pollfd pfd = {fd.get(), POLLIN | POLLPRI};
	size_t offset = 0;
	std::string buff;
	auto up_since = tp_now();
	while (!m_stop && process_packet(fd, pfd, buff, offset) == 0)
		/* */;
	if (tp_now() - up_since >= m_stable_time)
		m_reconnect_delay = m_reconnect_init;
	/* Return closes @fd right away; the next call paces the reconnect. */
}

void *async_listener::thread_entry(void *vargs)
{
	auto asl = static_cast<async_listener *>(vargs);
	while (!asl->m_stop && !asl->m_gone)
		asl->connect_and_listen();
	return nullptr;
}

srv_conn::~srv_conn()
{
	auto ofd = m_fd.get();
	if (ofd < 0)
		return; /* nothing interesting to log */
	m_fd.close_rd(); /* Ditch the fd before changing m_active */
	auto h_new = m_locator->drop_active_count();
	mlog(LV_DEBUG, "exmdb_client: disconnected from [%s]:%hu (fd %d), hnew=%zu",
		m_ident.host.c_str(), m_ident.port, ofd, h_new);
}

srv_conn_ref::srv_conn_ref(wrapfd &&fd, std::shared_ptr<srv_entry> &srv,
    exmdb_client_impl::locator *locator) :
	m_pool(srv)
{
	m_hold.emplace_back(std::move(fd), locator, srv->ident);
}

void srv_conn_ref::putback()
{
	if (m_hold.empty())
		return;
	auto &conn = m_hold.front();
	if (conn.m_fd.get() < 0) {
		m_hold.clear();
		return;
	}
	auto srv = m_pool.lock();
	if (srv == nullptr) {
		m_hold.clear();
		return;
	}
	std::lock_guard conn_guard(srv->conn_lock);
	srv->conn_list.splice(srv->conn_list.end(), m_hold, m_hold.begin());
}

void srv_conn_ref::splice_one_from_back(std::list<srv_conn> &pool)
{
	m_hold.splice(m_hold.end(), pool, std::prev(pool.end()));
}

/**
 * Drops any one connection (preferably the oldest).
 * The caller is in charge of acquiring srv_entry.conn_lock
 * (because they generally want to do more operations in a chain).
 *
 * Returns a bool indicating whether some cleanup happened.
 */
bool srv_entry::drop_one_connection()
{
	if (conn_list.empty())
		return false;
	/* Pick an old one (in the front) */
	mlog(LV_DEBUG, "exmdb_client: reducing keepalives, closing [%s]:%hu (fd %d)",
		ident.host.c_str(), ident.port, conn_list.front().m_fd.get());
	conn_list.pop_front();
	return true;
}

/**
 * Returns an indicator whether this srv_entry has nothing in it and could be
 * removed from data structures it might be embedded in.
 *
 * The caller is in charge of acquiring srv_entry.conn_lock.
 */
bool srv_entry::purgable() const
{
	return conn_list.empty() && (m_async == nullptr || m_async->gone());
}

static bool sock_is_idle(int fd)
{
	struct pollfd pfd = {fd, POLLIN};
	/* No unexpected input (error/EOF) must be pending */
	return poll(&pfd, 1, 0) == 0;
}

srv_conn_ref srv_entry::extract_one_connection()
{
	srv_conn_ref fc;
	std::lock_guard hold(conn_lock);
	while (conn_list.size() > 0) {
		/* Try reusing the most recent one (in the back) */
		/* Server may have closed the connection due to our idling, though. */
		if (sock_is_idle(conn_list.back().m_fd.get())) {
			fc.splice_one_from_back(conn_list);
			break;
		}
		conn_list.pop_back();
	}
	return fc;
}

/**
 * Fail-fast gate. While the server of @id is marked down, return false, except
 * for one caller per connect timeout, which gets to probe the server.
 */
bool locator::may_connect(const srv_ident &id)
{
	if (m_down_num == 0)
		return true;
	std::lock_guard hold(down_lock);
	auto it = m_down.find({id.host, id.port});
	if (it == m_down.end())
		return true;
	auto now = tp_now();
	if (now < it->second)
		return false;
	/* covers the probe's own connect timeout, keeping it the only one */
	it->second = now + 2 * std::chrono::milliseconds(m_client->m_connect_timeout);
	return true;
}

/**
 * Record a transport failure: callers fail fast for the connect timeout.
 */
void locator::mark_down(const srv_ident &id)
{
	std::chrono::milliseconds hold(m_client->m_connect_timeout);
	if (hold.count() <= 0)
		return;
	{
		std::lock_guard dhold(down_lock);
		auto [it, added] = m_down.insert_or_assign({id.host, id.port}, tp_now() + hold);
		if (!added)
			return;
		++m_down_num;
	}
	mlog(LV_WARN, "exmdb_client: [%s]:%hu unreachable, failing fast for %lld ms between probes",
		id.host.c_str(), id.port, static_cast<long long>(hold.count()));
}

void locator::mark_up(const srv_ident &id)
{
	if (m_down_num == 0)
		return;
	{
		std::lock_guard hold(down_lock);
		if (m_down.erase({id.host, id.port}) == 0)
			return;
		--m_down_num;
	}
	mlog(LV_NOTICE, "exmdb_client: [%s]:%hu reachable again", id.host.c_str(), id.port);
}

/**
 * Launch an async notification listening thread for this srv_entry,
 * provided notifications are not globally disabled.
 *
 * conn_lock is acquired internally for the check+emplace of m_async,
 * but released before the potentially blocking launch() call.
 */
void srv_entry::launch_notify_listener(exmdb_client_remote *bp_client,
    const char *dir) try
{
	std::shared_ptr<async_listener> asl;
	{
		std::lock_guard hold(conn_lock);
		if (m_async != nullptr && !m_async->gone())
			/* this srv_entry already has a listener */
			return;
		if (bp_client->m_event_proc.load(std::memory_order_acquire) == nullptr)
			/* stop_async_listeners was invoked */
			return;
		asl = m_async = std::make_shared<async_listener>(ident, bp_client, dir);
	}
	if (asl->launch() != 0) {
		std::lock_guard hold(conn_lock);
		m_async.reset();
	}
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
}

/**
 * Erase dir_to_srv entries that have not been used for a while. The caller
 * must hold dts_lock. Throttled so it does not run too often.
 */
void locator::cleanup_dts()
{
	auto now = tp_now();
	if (now - m_last_dts_purge < dts_purge_time)
		return;
	m_last_dts_purge = now;
	std::erase_if(dir_to_srv, [now](const decltype(dir_to_srv)::value_type &entry) {
		return now - entry.second.second >= dts_purge_time;
	});
}

/**
 * Erase name_to_srv entries with no pooled connections and no running async
 * listener. The caller must hold nts_lock. Throttled.
 */
void locator::cleanup_nts()
{
	auto now = tp_now();
	if (now - m_last_nts_purge < dts_purge_time)
		return;
	m_last_nts_purge = now;
	std::erase_if(name_to_srv, [](const decltype(name_to_srv)::value_type &entry) STATIC_IN_CXX23 {
		std::lock_guard hold2(entry.second->conn_lock);
		return entry.second->purgable();
	});
}

srv_ident locator::try_emplace_dir(const char *dir, bool sharable)
{
	auto now = tp_now();
	srv_ident srv;
	do {
		std::lock_guard hold(dts_lock);
		auto iter = dir_to_srv.find(dir);
		if (iter == dir_to_srv.end() ||
		    iter->second.first.type == srv_type::undef)
			break;
		srv = iter->second.first;
		if (now - iter->second.second < dts_refresh_time)
			return srv;
	} while (false);

	if (!sharable)
		srv.dir = dir;
	srv.port = 5000; /* XXX: hardcoded port number */
	bool is_pvt = false;
	auto err = mysql_adaptor_get_homeserver_for_dir(dir, &is_pvt, srv.host);
	if (err != 0) {
		mlog(LV_ERR, "exmdb_client: cannot find homeserver for %s", dir);
		return {};
	}
	if (srv.host.empty())
		srv.host = "localhost";
	srv.type = is_pvt ? srv_type::xprivate : srv_type::xpublic;

	now = tp_now();
	std::lock_guard hold(dts_lock);
	cleanup_dts();
	auto [dts_iter, added] = dir_to_srv.try_emplace(dir, srv, now);
	if (added)
		return srv;
	/* Update an existing DTS entry if we are the one with newer info */
	if (now > dts_iter->second.second)
		dts_iter->second = {srv, now};
	else
		srv = dts_iter->second.first;
	return srv;
}

/**
 * Let the cached homeserver @ident of @dir expire soon and close the idle
 * connections of @srv.
 */
void locator::expire_dir(const char *dir, const srv_ident &ident,
    srv_entry *srv)
{
	{
		std::lock_guard hold(dts_lock);
		auto iter = dir_to_srv.find(dir);
		/* Another thread may have already put in newer info */
		if (iter != dir_to_srv.end() && iter->second.first == ident) {
			auto t = tp_now() - dts_refresh_time + dts_retry_time;
			iter->second.second = std::min(iter->second.second, t);
		}
	}
	if (srv == nullptr)
		return;
	std::list<srv_conn> graveyard;
	std::lock_guard hold(srv->conn_lock);
	graveyard.splice(graveyard.end(), srv->conn_list);
}

std::shared_ptr<srv_entry> locator::try_emplace_server(const srv_ident &ident)
{
	std::lock_guard hold(nts_lock);
	auto it = name_to_srv.find(ident);
	if (it != name_to_srv.end())
		return it->second;
	cleanup_nts();
	auto [iter, added] = name_to_srv.emplace(ident, std::make_shared<srv_entry>(ident));
	return iter->second;
}

size_t locator::drop_active_count()
{
	while (true) {
		auto h_old = m_active.load();
		if (h_old == 0)
			return 0;
		auto h_new = h_old - 1;
		if (m_active.compare_exchange_weak(h_old, h_new))
			return h_new;
	}
}

/**
 * @dk:	the srv_entry for which we want to make a connection (dontkill)
 *
 * Evaluate whether the connection limits have been reached, and if so,
 * remove one connection (ideally the oldest one, but that is not guaranteed).
 *
 * The caller should have taken maker_lock before calling this function, to
 * guarantee that no other thread snatches a connection while this thread tries
 * to make room.
 *
 * Returns true if there is room / room has been made for a new connection.
 */
bool locator::clean_some_connection(const srv_ident &dk)
{
	if (m_active < m_maxconn)
		return true;

	std::lock_guard hold(nts_lock);
	for (auto iter = name_to_srv.begin(); iter != name_to_srv.end(); ) {
		if (iter->first == dk) {
			++iter;
			continue;
		}
		auto &srv = *iter->second;
		bool dropped, purgable;
		{
			std::lock_guard hold2(srv.conn_lock);
			dropped  = srv.drop_one_connection();
			purgable = srv.purgable();
			// (obviously need to release conn_lock before killing off srv)
		}
		if (dropped) {
			if (purgable)
				name_to_srv.erase(iter);
			return true;
		}
		/*
		 * Keep on clearing name_to_srv entries (only) for as long as
		 * no reusable fd was found.
		 */
		if (purgable)
			iter = name_to_srv.erase(iter);
		else
			++iter;
	}
	return false; /* found no connection for teardown */
}

/**
 * Get a connection file descriptor for the given homedir.
 * If necessary, vivify a srv_entry entry and/or sockets.
 *
 * This function always produces a socket: If you want to do LPC call
 * exmdb_client_is_local instead (and if LPC is available, don't use
 * get_connection).
 */
srv_conn_ref locator::get_connection(const char *dir) try
{
	auto ident = try_emplace_dir(dir);
	if (ident.type == srv_type::undef)
		return {};
	if (!may_connect(ident))
		return {};
	auto srv = try_emplace_server(ident);
	if (srv == nullptr)
		return {};
	auto cref = srv->extract_one_connection();
	if (cref != nullptr) {
		cref.m_pool = srv;
		return cref;
	}
	{
		/*
		 * Reserve the slot under the lock, but do the connect and
		 * handshake I/O outside of it.
		 */
		std::lock_guard maker_hold(maker_lock);
		if (!clean_some_connection(ident)) {
			mlog(LV_ERR, "exmdb_client: reached global maximum connections (max:%zu)", m_maxconn);
			return {};
		}
		bump_active_count();
	}
	auto cl_slot = HX::make_scope_exit([this]() { drop_active_count(); });
	cref = srv_conn_ref{make_exmdb_connection(ident, dir, false, m_client), srv, this};
	if (cref->m_fd.get() == -1)
		mlog(LV_ERR, "exmdb_client: protocol error connecting to [%s]:%hu/%s",
		        ident.host.c_str(), ident.port, dir);
	if (cref->m_fd.get() < 0) {
		if (cref->m_fd.get() == -2)
			mark_down(ident);
		expire_dir(dir, ident, srv.get());
		return {};
	}
	cl_slot.release();
	mlog(LV_DEBUG, "exmdb_client: connected to [%s]:%hu (fd %d), hnew=%zu",
		ident.host.c_str(), ident.port, cref->m_fd.get(),
		m_active.load());

	srv->launch_notify_listener(m_client, dir);
	return cref;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return {};
}

/**
 * Stop all async notification listeners.
 *
 * The caller has already set m_event_proc=nullptr. No new m_async values will
 * be assigned to any srv_entry::m_async. Thus, the number of async_listener
 * pointers is bound, even if name_to_srv itself were to grow after calling
 * .size(). All m_async can be collected at once.
 */
void locator::stop_async_listeners()
{
	std::vector<std::shared_ptr<async_listener>> graveyard;
	size_t z;
	{
		std::lock_guard hold(nts_lock);
		z = name_to_srv.size();
	}
	graveyard.reserve(z);
	std::lock_guard hold(nts_lock);
	for (auto &e : name_to_srv) {
		std::lock_guard hold2(e.second->conn_lock);
		if (e.second->m_async == nullptr)
			continue;
		graveyard.emplace_back(std::move(e.second->m_async));
		if (graveyard.size() >= graveyard.capacity())
			break; /* should never happen */
	}
}

exmdb_client_remote::exmdb_client_remote(unsigned int conn_max)
{
	auto cfg = config_file_initd("gromox.cfg", PKGSYSCONFDIR, exmdb_client_dflt);
	if (cfg == nullptr) {
		mlog(LV_ERR, "exmdb_provider: config_file_initd gromox.cfg: %s",
			strerror(errno));
	} else {
		m_connect_timeout   = cfg->get_ll("exmdb_client_connect_timeout") * 1000;
		m_dead_peer_timeout = cfg->get_ll("exmdb_client_dead_peer_timeout") * 1000;
		m_rpc_timeout = cfg->get_ll("exmdb_client_rpc_timeout");
		if (m_rpc_timeout <= 0)
			m_rpc_timeout = -1; /* explicitly disabled */
		if (m_rpc_timeout > 0)
			m_rpc_timeout *= 1000;
	}
	setup_signal_defaults();
	char txt[GUIDSTR_SIZE];
	GUID::machine_id().to_str(txt, std::size(txt), 32);
	m_client_id = std::to_string(getpid()) + txt;
	m_locator = std::make_unique<exmdb_client_impl::locator>(conn_max, this);
}

void exmdb_client_remote::stop_async_listeners()
{
	set_async_notif(nullptr);
	set_async_rearm(nullptr);
	/* No new m_async assignements from now on */
	m_locator->stop_async_listeners();
}

exmdb_client_remote::~exmdb_client_remote()
{
	/*
	 * Careful: When `exmdb_client.reset()` is called, the std::optional
	 * may be marked disengaged before ~exmdb_client_remote and inner
	 * destructors like ~locator are run. Thus, access from member
	 * functions of exmdb_client_remote or other subordinate classes should
	 * only ever be done with "m_client"-style backpointers.
	 */
	set_async_notif(nullptr);
}

namespace gromox {

int exmdb_client_run(const char *cfgdir, void (*build_env)(bool), void (*free_env)())
{
	if (service_run_library({"libgxs_mysql_adaptor.so", SVC_mysql_adaptor}) != PLUGIN_LOAD_OK)
		return -1;
	exmdb_client->m_build_env = build_env;
	exmdb_client->m_free_env = free_env;
	return 0;
}

/**
 * Indicate whether this host is responsible for serving a mailbox
 * and whether we can actually exercise it (usually only in the
 * specific setup when exchange_emsmdb is in the same process image
 * as exmdb_provider).
 *
 * @prefix:  a mailbox directory
 * @ourhost: caller's hostname
 * @pvt:     returns whether the directory refers to a private or public store
 *
 * A similar function body is located in exmdb_parser_is_local().
 */
bool exmdb_client_can_use_lpc(const char *prefix, const char *ourhost,
    bool *is_pvt)
{
	if (!exmdb_client->m_allow_lpc)
		return false;
	if (*prefix == '\0')
		return true;
	std::string remotehost;
	auto err = mysql_adaptor_get_homeserver_for_dir(prefix, is_pvt, remotehost);
	if (err == 0)
		return remotehost.empty() || remotehost == znul(ourhost);
	else if (err == ENOENT)
		return false;
	mlog(LV_ERR, "%s: %s: %s", __func__, prefix, strerror(err));
	return false;
}

/*
 * A pooled connection whose peer went mute fails with ETIMEDOUT (dead-peer
 * timeout) or EHOSTUNREACH: treat the whole server as down. A poll timeout
 * (busy server) or a reset (restarting server) leaves it up.
 */
static void rpc_transport_failed(locator *loc, const srv_ident &id, int err)
{
	if (err == ETIMEDOUT || err == EHOSTUNREACH || err == ENETUNREACH)
		loc->mark_down(id);
}

bool exmdb_client_do_rpc(const exreq &req, exresp *rsp)
{
	BINARY bin;

	if (exmdb_ext_push_request(req, &bin) != pack_result::ok)
		return false;
	auto loc = exmdb_client->locator();
	auto cref = loc->get_connection(req.dir);
	if (cref == nullptr) {
		free(bin.pb);
		return false;
	}
	auto cl_0 = HX::make_scope_exit([&]() {
		auto srv = cref.m_pool.lock();
		loc->expire_dir(req.dir, cref->m_ident, srv.get());
	});
	errno = 0;
	if (!exmdb_client_write_socket(cref->m_fd.get(), bin,
	    SOCKET_TIMEOUT * 1000)) {
		rpc_transport_failed(loc, cref->m_ident, errno);
		free(bin.pb);
		return false;
	}
	free(bin.pb);
	bin.pb = nullptr;

	std::string rsp_bin;
	errno = 0;
	if (!exmdb_client_read_socket(cref->m_fd.get(), rsp_bin, exmdb_client->m_rpc_timeout)) {
		rpc_transport_failed(loc, cref->m_ident, errno);
		return false;
	}
	if (rsp_bin.empty())
		return false;
	cl_0.release();
	loc->mark_up(cref->m_ident);
	if (rsp_bin.size() == 1) {
		/* Connection is still good in principle. */
		cref.putback();
		return false;
	}
	if (rsp_bin.size() < 5) {
		/*
		 * Malformed packet? Let connection die
		 * (~exmdb_connection_ref), lest the next response might pick
		 * up garbage from the current response.
		 */
		return false;
	}
	cref.putback();
	rsp->call_id = req.call_id;
	std::string_view rsp_sv(rsp_bin);
	rsp_sv.remove_prefix(5);
	auto ret = exmdb_ext_pull_response(rsp_sv, rsp);
	return ret == pack_result::ok;
}

} /* namespace gromox */
