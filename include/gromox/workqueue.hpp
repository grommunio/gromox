#pragma once
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <set>
#include <utility>
#include <gromox/clock.hpp>
#include <gromox/defs.h>

namespace gromox {

/**
 * A class for run periodic tasks on a background thread.
 *
 * @m_worker_cv:     Wakes the worker (schedule changed)
 * @m_done_cv:       A run finished / worker exited
 * @m_tasklist:      All task IDs that are allocated (scheduled or not)
 * @m_schedule:      (next run, id) for tasks that are due to run
 * @m_running_id:    ID of task currently executing (0=none)
 * @m_joinable:      m_thrid was created and not yet joined
 * @m_worker_active: Worker loop is (still) running
 *
 * Semantics:
 *
 * - A task first runs `initial_delay` after insertion (default: immediately;
 *   pass the period again to start after one period). After each run finishes,
 *   it runs again no earlier than `period` later (fixed delay, measured on
 *   std::chrono::steady_clock from the end of the previous run).
 *   insert_oneshot_task() instead runs a task once; afterwards, the task
 *   is merely taken off the schedule.
 * - Task IDs behave like file descriptors: an ID stays valid (and is not
 *   handed out again) until delete_task() is called on it, even for one-shot
 *   tasks that have already run. Only after delete_task() may the ID be
 *   re-used by a subsequent insert.
 * - All tasks run serially on the single worker thread, so a long-running task
 *   can delay the start of others beyond their due time.
 * - The worker thread exits when the schedule becomes empty, and is started
 *   again by the next insert. (It is joined by the next insert, by
 *   delete_task(), or by the destructor.)
 * - The worker thread does not block signals; handlers may run on it.
 * - Exceptions thrown by a task are caught and ignored.
 * - delete_task(id) waits for an in-progress task. Once the function returns,
 *   the task is not running and will never run again. Calling delete_task from
 *   inside a task (including for itself) is allowed and does not block.
 * - Thread-safe, except destruction of the workqueue from inside
 *   one of its own tasks is not allowed.
 */
class GX_EXPORT workqueue {
	public:
	using clock = std::chrono::steady_clock;
	using func_t = std::function<void()>;
	using taskid_t = long;

	workqueue() = default;
	~workqueue();
	workqueue(const workqueue &) = delete;
	workqueue &operator=(const workqueue &) = delete;
	taskid_t insert_task(std::string_view name, func_t fn, time_duration period, time_duration initial_delay = time_duration::zero());
	taskid_t insert_oneshot_task(std::string_view name, func_t, time_duration delay = time_duration::zero());
	int delete_task(taskid_t);
	int resched_task(taskid_t, clock::duration delay);

	protected:
	struct wq_task {
		func_t func;
		time_duration period; /* zero = one-shot */
		time_point next;
		std::string name;
	};

	taskid_t insert_task_2(std::string_view, func_t fn, time_duration period, time_duration initial_delay);
	taskid_t alloc_id_locked();
	errno_t start_locked();
	void reap_locked();
	bool on_worker_thread_locked() const;
	void run();
	static void *trampoline(void *self);

	std::mutex m_mutex;
	std::condition_variable m_worker_cv, m_done_cv;
	std::map<taskid_t, std::shared_ptr<wq_task>> m_tasklist;
	std::set<std::pair<time_point, taskid_t>> m_schedule;
	taskid_t m_next_id = 1, m_running_id = 0;
	pthread_t m_thrid{};
	bool m_joinable = false, m_worker_active = false;
};

extern GX_EXPORT workqueue global_workqueue;

}
