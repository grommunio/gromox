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
#include "context.hpp"
#include "ews.hpp"
#include "exceptions.hpp"
#include "soaputil.hpp"
#include "structures.hpp"

namespace gromox::EWS {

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
