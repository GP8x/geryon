#pragma once

#include <cstdint>
#include <string_view>

namespace geryon::ai {

/// What a failed request came to, read from its raw message ("HTTP 401: …", libcurl's words, a
/// server's own), so it can be said in plain words with what helps.
enum class FailureKind : std::uint8_t {
  Other,        ///< its message says it
  KeyRefused,   ///< the endpoint refused the key, or wants one
  NoModel,      ///< the endpoint has no model of that name
  RateLimited,  ///< asked too often, or out of quota
  Unreachable,  ///< nothing answered there: no such host, refused, timed out
  TooLong,      ///< more than the model's context takes
  CutOff,       ///< the answer was cut off at its limit before it was whole
  Unavailable,  ///< the server failed (5xx)
};
[[nodiscard]] FailureKind failure_kind(std::string_view message);

}  // namespace geryon::ai
