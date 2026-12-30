#pragma once

#include <expected>
#include <string>
#include <string_view>

namespace geryon {

/// Broad error categories. The message carries the detail.
enum class Errc {
  NotFound,
  InvalidArgument,
  Parse,
  Io,
  Unsupported,
  PermissionDenied,
  Locked,
  Internal,
  Canceled,  ///< stopped as asked: by a user, a timeout, a master switch turned off
};

[[nodiscard]] std::string_view errc_name(Errc code);

struct Error {
  Errc code;
  std::string message;

  /// "<category>: <message>"
  [[nodiscard]] std::string to_string() const;
};

/// Result of an operation that can fail. Exceptions never cross Geryon module boundaries.
template <class T>
using Result = std::expected<T, Error>;

[[nodiscard]] inline std::unexpected<Error> fail(Errc code, std::string message) {
  return std::unexpected<Error>(Error{code, std::move(message)});
}

}  // namespace geryon
