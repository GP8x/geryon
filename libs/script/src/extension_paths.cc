#include "geryon/script/extension_paths.hh"

#include <algorithm>
#include <iterator>
#include <string>
#include <system_error>

#include "geryon/base/paths.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::script {

namespace fs = std::filesystem;
namespace keys = ui::keys;

std::vector<fs::path> extension_folders(const settings::Store& store, const fs::path& project_marker, const fs::path& project_sidecar) {
  std::vector<fs::path> out;
  out.push_back(paths::user_config_dir() / "extensions");
  for (const std::string& dir : store.get(keys::extension_directories)) out.push_back(paths::expand_user(dir));
  if (!project_marker.empty()) {
    const settings::StringList trusted = store.get(keys::trusted_projects);
    if (std::ranges::find(trusted, project_marker.string()) != trusted.end()) out.push_back(project_sidecar / "extensions");
  }
  return out;
}

std::vector<fs::path> extension_paths(const settings::Store& store, const fs::path& project_marker, const fs::path& project_sidecar) {
  std::vector<fs::path> out;
  if (!store.get(keys::extensions_enabled)) return out;
  const settings::StringList disabled = store.get(keys::extensions_disabled);
  const auto is_disabled = [&](const fs::path& path) {
    return std::ranges::any_of(disabled, [&](const std::string& name) {
      return name == path.filename().string() || name == path.stem().string() || paths::expand_user(name) == path;
    });
  };
  for (const fs::path& folder : extension_folders(store, project_marker, project_sidecar)) {
    std::vector<fs::path> here;
    std::error_code ec;
    for (const fs::directory_entry& entry : fs::directory_iterator(folder, ec)) {
      const fs::path& path = entry.path();
      const std::string name = path.filename().string();
      if (name.starts_with('.') || name.starts_with('_')) continue;  // hidden, and __pycache__ and the like
      const bool module = entry.is_regular_file(ec) && path.extension() == ".py";
      const bool package = entry.is_directory(ec) && fs::is_regular_file(path / "__init__.py", ec);
      if ((module || package) && !is_disabled(path)) here.push_back(path);
    }
    std::ranges::sort(here);
    std::ranges::move(here, std::back_inserter(out));
  }
  return out;
}

}  // namespace geryon::script
