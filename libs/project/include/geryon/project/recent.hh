#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/project/project.hh"

namespace geryon::project {

/// Ghidra's per-user settings directory for a release
/// (ApplicationUtilities.getDefaultUserSettingsDir): $XDG_CONFIG_HOME or ~/.config, then
/// "<app>/<app>_<version>_<release>", with "<user>-<app>" when the config home lies outside
/// the home directory. `app` is application.name lower-cased without spaces ("ghidra").
[[nodiscard]] std::filesystem::path ghidra_settings_dir(std::string_view app, std::string_view version,
                                                        std::string_view release);

/// The projects Ghidra opened recently: "RecentProjects" in its preferences, ';'-separated
/// project paths without extension, existing ones only, at most six (as Ghidra keeps). Never
/// modifies Ghidra's files.
[[nodiscard]] std::vector<Locator> ghidra_recent_projects(const std::filesystem::path& preferences);

/// Geryon's own recent-projects list, newest first, in
/// <state dir>/recent-projects: one "<unix ms>\t<project marker path>" line per project.
class RecentProjects {
 public:
  struct Entry {
    Locator locator;
    std::int64_t opened_ms = 0;
  };

  explicit RecentProjects(std::filesystem::path file, std::size_t limit = 20);
  /// Reads the list; a missing or unreadable file is an empty list.
  void load();
  /// Moves (or adds) a project to the front, trims to the limit and saves.
  [[nodiscard]] Result<void> remember(const Locator& locator, std::int64_t now_ms);
  [[nodiscard]] Result<void> forget(const Locator& locator);
  [[nodiscard]] const std::vector<Entry>& entries() const { return entries_; }

 private:
  [[nodiscard]] Result<void> save() const;
  std::filesystem::path file_;
  std::size_t limit_;
  std::vector<Entry> entries_;
};

/// A project in the combined recent list: Geryon's own, then Ghidra's that Geryon's lacks.
struct RecentProject {
  Locator locator;
  bool from_ghidra = false;  ///< only in Ghidra's list
  bool exists = true;
};

}  // namespace geryon::project
