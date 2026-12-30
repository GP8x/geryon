#pragma once

#include <filesystem>
#include <string_view>

namespace geryon::paths {

/// $HOME, falling back to the passwd entry.
[[nodiscard]] std::filesystem::path home();

/// Expands a leading "~" or "~/" to home(). Other paths are returned unchanged.
[[nodiscard]] std::filesystem::path expand_user(std::string_view path);

// XDG base directories, with the spec's defaults when the variables are unset or relative.
[[nodiscard]] std::filesystem::path config_home();  // $XDG_CONFIG_HOME or ~/.config
[[nodiscard]] std::filesystem::path data_home();    // $XDG_DATA_HOME or ~/.local/share
[[nodiscard]] std::filesystem::path state_home();   // $XDG_STATE_HOME or ~/.local/state
[[nodiscard]] std::filesystem::path cache_home();   // $XDG_CACHE_HOME or ~/.cache

// Geryon's own directories.
[[nodiscard]] std::filesystem::path user_config_dir();  // config_home()/geryon
[[nodiscard]] std::filesystem::path user_data_dir();    // data_home()/geryon
[[nodiscard]] std::filesystem::path user_state_dir();   // state_home()/geryon
[[nodiscard]] std::filesystem::path user_cache_dir();   // cache_home()/geryon

/// /etc/geryon, or $GERYON_SYSTEM_CONFIG_DIR (used by tests and packaging).
[[nodiscard]] std::filesystem::path system_config_dir();

}  // namespace geryon::paths
