#include "geryon/base/log.hh"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <deque>
#include <mutex>

#include "geryon/base/strings.hh"

namespace geryon {

namespace {

std::atomic<LogLevel> g_level{LogLevel::Warn};
std::mutex g_write_mutex;
std::size_t g_kept_most = 2000;  // guarded by g_write_mutex, as g_kept is
std::deque<std::string> g_kept;

}  // namespace

std::string_view log_level_name(LogLevel level) {
  switch (level) {
    case LogLevel::Trace: return "trace";
    case LogLevel::Debug: return "debug";
    case LogLevel::Info: return "info";
    case LogLevel::Warn: return "warn";
    case LogLevel::Error: return "error";
    case LogLevel::Off: return "off";
  }
  return "?";
}

std::optional<LogLevel> parse_log_level(std::string_view name) {
  const std::string n = to_lower(trim(name));
  for (LogLevel l : {LogLevel::Trace, LogLevel::Debug, LogLevel::Info, LogLevel::Warn,
                     LogLevel::Error, LogLevel::Off}) {
    if (n == log_level_name(l)) return l;
  }
  return std::nullopt;
}

void set_log_level(LogLevel level) { g_level.store(level, std::memory_order_relaxed); }
LogLevel log_level() { return g_level.load(std::memory_order_relaxed); }

void log_write(LogLevel level, std::string_view module, std::string_view message) {
  if (level < log_level() || level == LogLevel::Off) return;
  const auto now = std::chrono::floor<std::chrono::milliseconds>(std::chrono::system_clock::now());
  std::string line = std::format("{:%FT%T}Z {:5} [{}] {}\n", now, log_level_name(level), module,
                                 message);
  const std::lock_guard lock(g_write_mutex);
  std::fwrite(line.data(), 1, line.size(), stderr);
  if (g_kept_most == 0) return;
  line.pop_back();  // its new line
  g_kept.push_back(std::move(line));
  while (g_kept.size() > g_kept_most) g_kept.pop_front();
}

void set_log_kept(std::size_t lines) {
  const std::lock_guard lock(g_write_mutex);
  g_kept_most = lines;
  while (g_kept.size() > g_kept_most) g_kept.pop_front();
}

std::vector<std::string> kept_log() {
  const std::lock_guard lock(g_write_mutex);
  return {g_kept.begin(), g_kept.end()};
}

void clear_kept_log() {
  const std::lock_guard lock(g_write_mutex);
  g_kept.clear();
}

}  // namespace geryon
