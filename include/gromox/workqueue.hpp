#pragma once
#include <any>
#include <chrono>
#include <condition_variable>
#include <cstring>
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
	errno_t insert_task(const char *name, std::chrono::nanoseconds, void (*)(std::any &), std::any && = {}) __attribute__((nonnull(2, 4)));
	void delete_task(const char *) __attribute__((nonnull(2)));

	protected:
	struct wq_task {
		auto operator<=>(const wq_task &o) const { return start_time <=> o.start_time; }
		gromox::time_point start_time;
		std::chrono::nanoseconds period;
		std::any obj;
		void (*func)(std::any &);
		const char *name = nullptr;
	};

	struct task_name_eq {
		const char *m_name = nullptr;
		bool operator()(const struct wq_task &task) { return strcmp(task.name, m_name) == 0; };
	};

	bool task_exists(const char *) const __attribute__((nonnull(2)));
	void mainloop();
	void stop();
	errno_t launch_ondemand();

	std::vector<wq_task> m_tasklist;
	pthread_t m_thrid{};
	gromox::atomic_bool m_stop{false};
	std::condition_variable m_cv;
	std::mutex m_tasklock; /* protects m_tasks */
	std::mutex m_thrlock; /* protects m_thrid */
};

extern GX_EXPORT workqueue global_workqueue;

}
