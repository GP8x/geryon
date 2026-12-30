#pragma once

#include <string>
#include <utility>

#include "geryon/base/error.hh"

namespace geryon::script::detail {

/// Raises one of the package's exceptions (geryon._errors), by its class's name.
[[noreturn]] void raise_error(const char* type, const std::string& message);
/// Raises what an Error's category maps to: NotFound, ValueError, OSError, ReadOnly or Error.
[[noreturn]] void raise(const Error& error);

/// A line on Python's stderr, which is where a script's own output goes. With Python's lock held.
void warn(const std::string& message);

/// A Result's value, or its error raised.
template <class T>
[[nodiscard]] T unwrap(Result<T> result) {
  if (!result) raise(result.error());
  return std::move(*result);
}
inline void unwrap(Result<void> result) {
  if (!result) raise(result.error());
}

}  // namespace geryon::script::detail
