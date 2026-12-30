#include "geryon/app/recent_projects.hh"

#include <algorithm>
#include <chrono>

#include "geryon/app/ghidra_preferences.hh"
#include "geryon/base/paths.hh"
#include "geryon/project/project_settings.hh"

namespace geryon::app {

namespace {

project::RecentProjects mine(const settings::Store& store) {
  project::RecentProjects list(paths::user_state_dir() / "recent-projects",
                               static_cast<std::size_t>(store.get(project::keys::recent_limit)));
  list.load();
  return list;
}

/// Ghidra's preferences file for the Ghidra install Geryon uses, if any.
std::optional<std::filesystem::path> ghidra_preferences(const settings::Store& store) {
  const auto dir = ghidra_settings_dir(store);
  if (!dir) return std::nullopt;
  return *dir / "preferences";
}

}  // namespace

std::vector<project::RecentProject> recent_projects(const settings::Store& store) {
  std::vector<project::RecentProject> out;
  // Held here: GCC 13 ends a range-for's temporaries before the loop, and entries() is a reference into it.
  const project::RecentProjects recent = mine(store);
  for (const auto& e : recent.entries()) out.push_back({e.locator, false, e.locator.exists()});
  if (!store.get(project::keys::show_ghidra_recent)) return out;
  const auto prefs = ghidra_preferences(store);
  if (!prefs) return out;
  for (const auto& l : project::ghidra_recent_projects(*prefs)) {
    const bool known = std::ranges::any_of(out, [&](const auto& r) { return r.locator.dir == l.dir && r.locator.name == l.name; });
    if (!known) out.push_back({l, true, true});
  }
  return out;
}

Result<void> remember_project(const settings::Store& store, const project::Locator& locator) {
  const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch());
  return mine(store).remember(locator, now.count());
}

Result<void> forget_project(const settings::Store& store, const project::Locator& locator) {
  return mine(store).forget(locator);
}

}  // namespace geryon::app
