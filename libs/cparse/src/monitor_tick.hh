#pragma once

// What both parsers call where a ParseMonitor looks in: a cheap count, a look at Cancel and the
// progress callback every so often, and the exception that unwinds a canceled parse.

#include <cstdint>

#include "geryon/cparse/monitor.hh"

namespace geryon::cparse {

/// Thrown out of a parse that's been canceled; caught where the parse's Result is made. No Java
/// handler catches it.
struct ParseCanceled {};

class MonitorTick {
 public:
  /// Every `period` ticks the monitor is looked at.
  explicit MonitorTick(std::uint32_t period = 1024) : period_(period) {}
  void set(const ParseMonitor* monitor) { monitor_ = monitor; }
  [[nodiscard]] const ParseMonitor* monitor() const { return monitor_; }
  /// Counts one; every period, throws ParseCanceled if canceled, else reports `where()`.
  template <typename Where>
  void tick(Where&& where) {
    if (monitor_ == nullptr || ++count_ % period_ != 0) return;
    if (monitor_->cancel != nullptr && monitor_->cancel->load(std::memory_order_relaxed)) throw ParseCanceled{};
    if (monitor_->progress) monitor_->progress(where());
  }

 private:
  const ParseMonitor* monitor_ = nullptr;
  std::uint32_t period_;
  std::uint64_t count_ = 0;
};

}  // namespace geryon::cparse
