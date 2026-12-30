#pragma once

#include <cstddef>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <utility>

namespace geryon {

enum class LogLevel { Trace, Debug, Info, Warn, Error, Off };

[[nodiscard]] std::string_view log_level_name(LogLevel level);
[[nodiscard]] std::optional<LogLevel> parse_log_level(std::string_view name);

/// Minimum level written. Thread-safe.
void set_log_level(LogLevel level);
[[nodiscard]] LogLevel log_level();

/// Writes one line to stderr: "<time> <LEVEL> [<module>] <message>", and keeps it among the
/// last lines written (log.kept_lines). Thread-safe.
void log_write(LogLevel level, std::string_view module, std::string_view message);

/// How many of the last lines written are kept, for the application's log view (Help > Log).
/// 0 keeps none. Thread-safe.
void set_log_kept(std::size_t lines);
/// The lines kept, the oldest first, without their new lines. Thread-safe.
[[nodiscard]] std::vector<std::string> kept_log();
void clear_kept_log();

template <class... Args>
void log(LogLevel level, std::string_view module, std::format_string<Args...> fmt,
         Args&&... args) {
  if (level < log_level()) return;
  log_write(level, module, std::format(fmt, std::forward<Args>(args)...));
}

template <class... Args>
void log_debug(std::string_view module, std::format_string<Args...> fmt, Args&&... args) {
  log(LogLevel::Debug, module, fmt, std::forward<Args>(args)...);
}
template <class... Args>
void log_info(std::string_view module, std::format_string<Args...> fmt, Args&&... args) {
  log(LogLevel::Info, module, fmt, std::forward<Args>(args)...);
}
template <class... Args>
void log_warn(std::string_view module, std::format_string<Args...> fmt, Args&&... args) {
  log(LogLevel::Warn, module, fmt, std::forward<Args>(args)...);
}
template <class... Args>
void log_error(std::string_view module, std::format_string<Args...> fmt, Args&&... args) {
  log(LogLevel::Error, module, fmt, std::forward<Args>(args)...);
}

}  // namespace geryon
