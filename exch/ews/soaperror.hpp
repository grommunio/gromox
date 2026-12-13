#pragma once
#include <stdexcept>
#include "../wsbase/exceptions.hpp"

namespace gromox::EWS::Exceptions {

using namespace wsbase::Exceptions;
using EWSError = wsbase::Exceptions::mb_error;

/**
 * @brief      SOAP protocol error
 */
class SOAPError : public InputError {
	using InputError::InputError;
};

/**
 * @brief      Unknown request (no handler defined)
 */
class UnknownRequestError : public std::runtime_error {
	using std::runtime_error::runtime_error;
};

}
