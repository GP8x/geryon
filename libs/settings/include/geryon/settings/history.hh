#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "geryon/settings/store.hh"

namespace geryon::settings {

/// The last changes to your settings and the open project's, whichever way they were made (the
/// settings window, the palette, an Undo, the command line, your settings file edited while it
/// runs), each with its old and new value and when, kept in a file. Repeated changes to one
/// setting close together (a slider dragged) are one change.
class History {
 public:
  struct Entry {
    std::string key;
    Scope scope = Scope::User;
    std::optional<Value> was;  ///< none: not set there
    std::optional<Value> now;
    std::int64_t when = 0;  ///< seconds since the epoch
  };

  /// Reads `file` (a missing or broken one is an empty history; a value in it that its setting
  /// doesn't take any more goes, with its change) and hears `store`'s writes until it's destroyed.
  History(Store& store, std::filesystem::path file, std::size_t keep = 20);
  ~History();
  History(const History&) = delete;
  History& operator=(const History&) = delete;

  /// Newest first; those of settings nobody declared (yet: a script's own) left out.
  [[nodiscard]] std::vector<Entry> entries() const;

  /// For tests: the clock, in seconds since the epoch.
  void set_clock(std::int64_t (*now)()) { clock_ = now; }

 private:
  /// A change as the file has it, the values as TOML text: written back as they were read, whether
  /// their setting is known or not.
  struct Line {
    std::string key;
    Scope scope = Scope::User;
    std::optional<std::string> was;
    std::optional<std::string> now;
    std::int64_t when = 0;
  };
  void heard(const std::vector<Store::Write>& writes);
  void save() const;

  Store& store_;
  std::filesystem::path file_;
  std::size_t keep_;
  std::int64_t (*clock_)();
  mutable std::mutex mutex_;
  std::deque<Line> lines_;  ///< newest first
};

}  // namespace geryon::settings
