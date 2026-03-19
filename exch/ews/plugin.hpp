#pragma once
#include <cstdint>
#include <list>
#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>
#include <gromox/clock.hpp>
#include <gromox/element_data.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/hpm_common.h>
#include <gromox/http.hpp>
#include <gromox/mapi_types.hpp>
#include <include/gromox/pcl.hpp>
#include "../wsbase/backend.hpp"
#include "../wsbase/context.hpp"
#include "../wsbase/exceptions.hpp"
#include "soaputil.hpp"
#include "../wsbase/structures.hpp"

namespace gromox::EWS {

/* The names of the mailbox core, as the SOAP code spells them */
namespace Structures = wsbase::Structures;
namespace detail { using namespace wsbase::detail; }
namespace Rules { using namespace wsbase::Rules; }
using wsbase::backend;
using wsbase::clock;
using wsbase::context;
using wsbase::context_opts;
using wsbase::identity;
using wsbase::time_point;

class EWSContext;

/**
 * Aggregation of plugin data and functions
 */
class EWSPlugin : public backend {
	public:
	using Handler = void (*)(const tinyxml2::XMLElement *, tinyxml2::XMLElement *, EWSContext &);

	EWSPlugin();
	~EWSPlugin();
	http_status proc(detail::ContextKey, const void*, uint64_t);
	static bool preproc(detail::ContextKey);
	bool logEnabled(const std::string_view) const;

	inline const SOAP::VersionInfo& server_version() const {return m_server_version;}

	int request_logging = 0; ///< 0 = none, 1 = request names, 2 = request data
	int response_logging = 0; ///< 0 = none, 1 = response names, 2 = response data
	int pretty_response = 0; ///< 0 = compact output, 1 = pretty printed response
	size_t max_user_photo_size = 5 << 20; ///< Maximum user photo file size (5 MiB)
	gromox::time_duration event_stream_interval = std::chrono::seconds(45); ///< How often to send updates for GetStreamingEvents

	int retr(detail::ContextKey);
	void term(detail::ContextKey);

	protected:
	void waiter_wake(int) const override;
	bool waiter_drop(int) const override;

	private:
	struct DebugCtx;

	static const std::unordered_map<std::string, Handler> requestMap;

	static http_status fault(detail::ContextKey, http_status, const std::string_view);

	std::vector<std::unique_ptr<EWSContext>> contexts;

	std::unique_ptr<DebugCtx> debug;
	std::vector<std::string> logFilters;
	SOAP::VersionInfo m_server_version;
	bool invertFilter = true;

	http_status dispatch(detail::ContextKey, HTTP_AUTH_INFO &, const void *, uint64_t);
	void loadConfig();
};

namespace detail {

/**
 * Request and response envelope of a SOAP call
 *
 * This is the first base of EWSContext, so the request is parsed before the
 * mailbox context is set up from it.
 */
struct envelopes {
	envelopes(const char *data, uint64_t length, const SOAP::VersionInfo &v) :
		m_request(data, length), m_response(v)
	{}

	SOAP::Envelope m_request, m_response;
};

}

/**
 * @brief      EWS request context
 */
class EWSContext : private detail::envelopes, public context {
	public:
	enum State : uint8_t { S_DEFAULT, S_WRITE, S_DONE, S_STREAM_NOTIFY };

	EWSContext(detail::ContextKey, const HTTP_AUTH_INFO &, const char *, uint64_t, EWSPlugin &);
	~EWSContext();
	NOMOVE(EWSContext);

	void disableEventStream();
	void enableEventStream(int);
	int notify();
	bool streamEvents(const Structures::tSubscriptionId&) const;

	gromox::time_duration age() const { return tp_now() - m_created; }

	inline const EWSPlugin &plugin() const { return static_cast<const EWSPlugin &>(be()); }
	inline const SOAP::Envelope& request() const {return m_request;}
	inline SOAP::Envelope& response() {return m_response;}

	inline http_status code() const {return m_code;}
	inline void code(http_status c) {m_code = c;}
	inline bool log() const {return m_log;}
	inline void log(bool l) {m_log = l;}
	inline State state() const {return m_state;}
	inline void state(State s) {m_state = s;}

	private:
	struct NotificationContext {
		enum State : uint8_t {
			S_INIT, ///< Just initialized, flush data and wait
			S_SLEEP, ///< Waiting for next wakeup
			S_WRITE, ///< Just wrote data, proceed with sleeping
			S_CLOSING, ///< All subscriptions died so we might as well
			S_CLOSED ///< isded
		};

		inline explicit NotificationContext(gromox::time_point e) : state(S_INIT), expire(e) {}

		State state;
		std::vector<Structures::tSubscriptionId> nct_subs;
		gromox::time_point expire;
	};

	void impersonate(const char*, const char*);

	http_status m_code = http_status::ok;
	State m_state = S_DEFAULT;
	bool m_log = false;
	gromox::time_point m_created{};
	std::unique_ptr<NotificationContext> m_notify;
};

}
