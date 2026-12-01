#pragma once

/**
 * Mnemonics for HTTP status codes (with internal extensions)
 *
 * Negative codes indicate the server shall close the HTTP connection, hence
 * the _CL suffix. This is used when it does not make sense to continue the
 * connection, or when we want to stop the client uploading a (potentially
 * large) request body, or when we are unsure of our own state.
 *
 * Codes >= 1000 (after normalization to positive number) are divided by 10;
 * this hack is used to send different error strings for different situations,
 * but with the same HTTP code.
 */
enum class http_status {
	none = 0,
	ok = 200,
	not_modified = 304,
	bad_request = 400,
	bad_request_CL = -400,
	unauthorized = 401,
	forbidden = 403,
	not_found = 404,
	method_not_allowed = 405,
	timeout = 408,
	payload_too_large = 413,
	payload_too_large_CL = -413,
	uri_too_long = 414,
	uri_too_long_CL = -414,
	range_insatisfiable = 416,
	too_many_ranges = 4162,
	server_error = 500,
	not_impl = 501,
	bad_gateway = 502,
	service_unavailable = 503,
	resources_exhausted = 5032,
	enomem_CL = -5032,
	gateway_timeout = 504,
};
