#pragma once
#include <any>
#include <chrono>
#include <condition_variable>
#include <optional>
#include <pthread.h>
#include <string>
#include <vector>
#include <gromox/atomic.hpp>
#include <gromox/clock.hpp>
#include <gromox/defs.h>

namespace gromox {

struct GX_EXPORT workqueue {
	public:
	~workqueue();
	errno_t insert_task(std::string_view name, std::chrono::nanoseconds, void (*)(std::any &), std::any && = {}) __attribute__((nonnull(4)));
	void delete_task(std::string_view);

	protected:
	struct wq_task {
		auto operator<=>(const wq_task &o) const { return start_time <=> o.start_time; }
		gromox::time_point start_time;
		std::chrono::nanoseconds period;
		std::any obj;
		void (*func)(std::any &);
		std::string name;
	};

	struct task_name_eq {
		std::string_view m_name;
		bool operator()(const struct wq_task &task) { return task.name == m_name; }
	};

	bool task_exists(std::string_view) const;
	void mainloop();
	void stop();
	errno_t launch_ondemand();

	std::vector<wq_task> m_tasklist;
	pthread_t m_thrid{};
	gromox::atomic_bool m_stop{false};
	std::condition_variable m_cv;
	std::condition_variable m_done_cv; /* signalled when func() returns */
	std::optional<std::string> m_running; /* name of task currently executing */
	std::mutex m_tasklock; /* protects m_tasks, m_running */
	std::mutex m_thrlock; /* protects m_thrid */
};

extern GX_EXPORT workqueue global_workqueue;

}
