#pragma once
#include <any>
#include <chrono>
#include <condition_variable>
#include <pthread.h>
#include <string>
#include <vector>
#include <gromox/atomic.hpp>
#include <gromox/clock.hpp>
#include <gromox/defs.h>

namespace gromox {

struct GX_EXPORT workqueue {
	public:
	using taskid_t = long;

	~workqueue();
	taskid_t insert_task(std::string_view name, std::chrono::nanoseconds, void (*)(std::any &), std::any && = {}) __attribute__((nonnull(4)));
	void delete_task(taskid_t);

	protected:
	struct wq_task {
		auto operator<=>(const wq_task &o) const { return start_time <=> o.start_time; }
		gromox::time_point start_time;
		std::chrono::nanoseconds period;
		std::any obj;
		void (*func)(std::any &);
		taskid_t id{};
		std::string name; /* only for diagnostics */
	};

	struct task_id_eq {
		taskid_t m_id;
		bool operator()(const struct wq_task &task) const { return task.id == m_id; }
	};

	void mainloop();
	errno_t launch_ondemand();

	std::vector<wq_task> m_tasklist;
	pthread_t m_thrid{};
	gromox::atomic_bool m_stop{false};
	std::condition_variable m_cv;
	std::condition_variable m_done_cv; /* signalled when func() returns */
	taskid_t m_running = 0, m_next_id = 0;
	std::mutex m_tasklock; /* protects m_tasklist, m_running, m_next_id */
	std::mutex m_thrlock; /* protects m_thrid */
};

extern GX_EXPORT workqueue global_workqueue;

}
