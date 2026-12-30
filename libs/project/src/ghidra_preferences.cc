#include "geryon/project/ghidra_preferences.hh"

#include <algorithm>
#include <cctype>
#include <system_error>
#include <vector>

#include "geryon/base/paths.hh"
#include "geryon/project/properties.hh"

namespace geryon::project {

namespace fs = std::filesystem;

namespace {

constexpr std::string_view kPreferences = "preferences";  // Preferences.APPLICATION_PREFERENCES_FILENAME

/// ApplicationIdentifier's release name, where the name is an identifier ("ghidra_12.2_PUBLIC"):
/// at least three parts, a version of two or three numbers (a "-tag" after it dropped).
std::optional<std::string> release_of(std::string_view name) {
  std::vector<std::string_view> parts;
  for (std::size_t at = 0;;) {
    const std::size_t underscore = name.find('_', at);
    parts.push_back(name.substr(at, underscore == std::string_view::npos ? std::string_view::npos : underscore - at));
    if (underscore == std::string_view::npos) break;
    at = underscore + 1;
  }
  if (parts.size() < 3) return std::nullopt;
  std::string_view version = parts[1].substr(0, parts[1].find('-'));
  int numbers = 0;
  for (std::size_t at = 0;; ++numbers) {
    const std::size_t dot = version.find('.', at);
    const std::string_view number = version.substr(at, dot == std::string_view::npos ? std::string_view::npos : dot - at);
    if (number.empty() || !std::ranges::all_of(number, [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; })) return std::nullopt;
    if (dot == std::string_view::npos) break;
    at = dot + 1;
  }
  if (numbers + 1 != 2 && numbers + 1 != 3) return std::nullopt;
  std::string release;
  for (const char c : parts[2]) {
    if (std::isspace(static_cast<unsigned char>(c)) == 0) release += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return release;
}

/// collectAllApplicationDirectories: the directories in `parent` named for the application.
std::vector<fs::path> settings_dirs(const fs::path& parent, std::string_view prefix) {
  std::vector<fs::path> out;
  std::error_code ec;
  for (fs::directory_iterator it(parent, ec), end; !ec && it != end; it.increment(ec)) {
    const std::string name = it->path().filename().string();
    if (it->is_directory(ec) && name.starts_with(prefix) && !name.ends_with("-Test")) out.push_back(it->path());
  }
  return out;
}

}  // namespace

GhidraPreferences GhidraPreferences::load(const fs::path& settings_dir, std::string_view app) {
  GhidraPreferences out;
  out.file_ = settings_dir / kPreferences;
  if (auto props = read_java_properties(out.file_)) out.current_.insert(props->begin(), props->end());

  // getPreviousApplicationSettingsDirsByTime: the others of this release, the preferences
  // written last first (one with none after those that have one), then by name.
  const auto mine = release_of(settings_dir.filename().string());
  std::vector<fs::path> dirs = settings_dirs(settings_dir.parent_path(), app);
  for (fs::path& legacy : settings_dirs(paths::home() / ("." + std::string(app)), "." + std::string(app))) dirs.push_back(std::move(legacy));
  struct Candidate {
    fs::path dir;
    std::optional<fs::file_time_type> written;
  };
  std::vector<Candidate> candidates;
  for (fs::path& dir : dirs) {
    std::string name = dir.filename().string();
    if (name == settings_dir.filename().string()) continue;
    if (name.starts_with('.')) name.erase(0, 1);
    const auto release = release_of(name);
    if (!release || !mine || *release != *mine) continue;
    std::error_code ec;
    const auto written = fs::last_write_time(dir / kPreferences, ec);
    candidates.push_back({std::move(dir), ec ? std::nullopt : std::optional(written)});
  }
  std::ranges::stable_sort(candidates, [](const Candidate& a, const Candidate& b) {
    if (a.written.has_value() != b.written.has_value()) return a.written.has_value();
    if (a.written && *a.written != *b.written) return *a.written > *b.written;
    return a.dir.filename().string() < b.dir.filename().string();
  });
  for (const Candidate& c : candidates) {
    if (!c.written || c.dir.string().ends_with("Test")) continue;
    out.previous_file_ = c.dir / kPreferences;
    if (auto props = read_java_properties(*out.previous_file_)) out.previous_.insert(props->begin(), props->end());
    break;
  }
  return out;
}

std::optional<std::string> GhidraPreferences::get(std::string_view name, bool historical) const {
  if (const auto it = current_.find(name); it != current_.end()) return it->second;
  if (!historical) return std::nullopt;
  if (const auto it = previous_.find(name); it != previous_.end()) return it->second;
  return std::nullopt;
}

}  // namespace geryon::project
