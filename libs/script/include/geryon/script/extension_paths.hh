#pragma once

#include <filesystem>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::script {

/// The folders extensions are imported from: Geryon's own (`~/.config/geryon/extensions`),
/// those `scripting.extension_directories` names, and a project's own (its sidecar's
/// `extensions`) when `scripting.trusted_projects` names its marker. `project_marker` empty: none.
[[nodiscard]] std::vector<std::filesystem::path> extension_folders(const settings::Store& store, const std::filesystem::path& project_marker,
                                                                  const std::filesystem::path& project_sidecar);

/// The extensions in them: each `.py` file and package (a folder with `__init__.py`), folder by
/// folder, each's sorted; none hidden or starting with `_`, none `scripting.extensions.disabled`
/// names (by file name, stem or path), and none at all with `scripting.extensions.enabled` off.
/// The application and `geryon-cli` import the same ones.
[[nodiscard]] std::vector<std::filesystem::path> extension_paths(const settings::Store& store, const std::filesystem::path& project_marker,
                                                                const std::filesystem::path& project_sidecar);

}  // namespace geryon::script
