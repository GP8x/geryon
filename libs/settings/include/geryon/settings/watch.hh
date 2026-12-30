#pragma once

#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::settings {

/// Watches configuration directories (and their conf.d) with inotify and calls `on_change`
/// on a background thread once changes have been quiet for `debounce`. Directories that
/// don't exist are skipped. Destruction stops the thread.
class ConfigWatcher {
 public:
  using Callback = std::function<void()>;

  [[nodiscard]] static Result<std::unique_ptr<ConfigWatcher>> start(
      std::vector<std::filesystem::path> dirs, std::chrono::milliseconds debounce,
      Callback on_change);

  ~ConfigWatcher();
  ConfigWatcher(const ConfigWatcher&) = delete;
  ConfigWatcher& operator=(const ConfigWatcher&) = delete;

 private:
  struct Impl;
  explicit ConfigWatcher(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace geryon::settings
