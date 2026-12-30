#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace geryon::project {

/// Ghidra's user preferences (ghidra.framework.preferences.Preferences), read only: its
/// release's own file, and for a historical lookup the one a previous install of the same release
/// wrote (GenericRunInfo.getPreviousApplicationSettingsFile). Never written.
class GhidraPreferences {
 public:
  GhidraPreferences() = default;
  /// The preferences in `settings_dir` (ghidra_settings_dir's), and the previous ones: of the
  /// settings directories beside it and under ~/.<app> (the legacy ones), named
  /// "<app>_<version>_<release>" for the same release, not "-Test", the one whose preferences
  /// file was written last. Missing or unreadable files read as empty.
  [[nodiscard]] static GhidraPreferences load(const std::filesystem::path& settings_dir, std::string_view app = "ghidra");
  /// Preferences.getProperty(name, null, historical): the file's value, else the previous one's.
  [[nodiscard]] std::optional<std::string> get(std::string_view name, bool historical = true) const;
  [[nodiscard]] const std::filesystem::path& file() const { return file_; }
  [[nodiscard]] const std::optional<std::filesystem::path>& previous_file() const { return previous_file_; }

 private:
  std::filesystem::path file_;
  std::optional<std::filesystem::path> previous_file_;
  std::map<std::string, std::string, std::less<>> current_, previous_;
};

}  // namespace geryon::project
