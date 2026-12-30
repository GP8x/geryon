#include "geryon/project/recent.hh"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <fstream>
#include <sstream>

#include "geryon/base/file.hh"
#include "geryon/base/paths.hh"
#include "geryon/project/archive.hh"
#include "geryon/project/properties.hh"

namespace geryon::project {

namespace fs = std::filesystem;

namespace {
constexpr std::size_t kGhidraRecentLimit = 6;  // DefaultProjectManager.RECENT_PROJECTS_LIMIT

bool same_project(const Locator& a, const Locator& b) { return a.dir == b.dir && a.name == b.name; }
}  // namespace

fs::path ghidra_settings_dir(std::string_view app, std::string_view version, std::string_view release) {
  const std::string versioned = std::string(app) + "_" + std::string(version) + "_" + std::string(release);
  const char* xdg = std::getenv("XDG_CONFIG_HOME");
  if (xdg != nullptr && *xdg != '\0' && fs::path(xdg).is_absolute()) {
    const fs::path config(xdg);
    const fs::path home = paths::home();
    const auto rel = config.lexically_normal().lexically_relative(home.lexically_normal());
    const bool inside_home = !rel.empty() && *rel.begin() != "..";
    const std::string dir = inside_home ? std::string(app) : current_user_name() + "-" + std::string(app);
    return config / dir / versioned;
  }
  return paths::home() / ".config" / std::string(app) / versioned;
}

std::vector<Locator> ghidra_recent_projects(const fs::path& preferences) {
  std::vector<Locator> out;
  auto props = read_java_properties(preferences);
  if (!props) return out;
  auto it = props->find("RecentProjects");
  if (it == props->end()) return out;
  std::string_view list = it->second;
  std::size_t pos = 0;
  while (pos <= list.size() && out.size() < kGhidraRecentLimit) {
    std::size_t end = list.find(';', pos);
    if (end == std::string_view::npos) end = list.size();
    const std::string_view path = list.substr(pos, end - pos);
    pos = end + 1;
    // StringTokenizer skips empty tokens; GhidraURL wants an absolute path without extension.
    if (path.empty() || !path.starts_with('/') || path.ends_with(".gpr") || path.ends_with(".rep")) continue;
    const fs::path p(path);
    Locator l{p.parent_path(), p.filename().string()};
    if (!l.name.empty() && l.exists()) out.push_back(std::move(l));
  }
  return out;
}

RecentProjects::RecentProjects(fs::path file, std::size_t limit) : file_(std::move(file)), limit_(std::max<std::size_t>(limit, 1)) {}

void RecentProjects::load() {
  entries_.clear();
  std::ifstream in(file_);
  std::string line;
  while (std::getline(in, line) && entries_.size() < limit_) {
    const std::size_t tab = line.find('\t');
    if (tab == std::string::npos) continue;
    std::int64_t ms = 0;
    if (std::from_chars(line.data(), line.data() + tab, ms).ec != std::errc{}) continue;
    const fs::path marker(line.substr(tab + 1));
    if (!marker.is_absolute() || marker.extension() != ".gpr") continue;
    Locator l{marker.parent_path(), marker.stem().string()};
    if (std::ranges::none_of(entries_, [&](const Entry& e) { return same_project(e.locator, l); })) {
      entries_.push_back({std::move(l), ms});
    }
  }
}

Result<void> RecentProjects::remember(const Locator& locator, std::int64_t now_ms) {
  std::erase_if(entries_, [&](const Entry& e) { return same_project(e.locator, locator); });
  entries_.insert(entries_.begin(), Entry{locator, now_ms});
  if (entries_.size() > limit_) entries_.resize(limit_);
  return save();
}

Result<void> RecentProjects::forget(const Locator& locator) {
  std::erase_if(entries_, [&](const Entry& e) { return same_project(e.locator, locator); });
  return save();
}

Result<void> RecentProjects::save() const {
  std::ostringstream out;
  for (const auto& e : entries_) out << e.opened_ms << '\t' << e.locator.marker().string() << '\n';
  std::error_code ec;
  fs::create_directories(file_.parent_path(), ec);
  return write_file_atomic(file_, out.str());
}

}  // namespace geryon::project
