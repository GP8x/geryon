#pragma once

#include <filesystem>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"

namespace geryon::settings {

/// Name of the file Geryon writes in each configuration directory.
inline constexpr std::string_view kManagedFileName = "settings.toml";
/// Directory of hand-written fragments, read in lexical order and never rewritten.
inline constexpr std::string_view kFragmentDirName = "conf.d";

struct ParsedLayer {
  Layer layer;
  std::set<std::string, std::less<>> locks;  ///< from a top-level `locked = [...]` (system only)
  std::vector<Diagnostic> diagnostics;
};

/// Parses TOML text into a layer. Invalid values and keys not allowed at `scope` become
/// diagnostics and are skipped; unknown keys are kept verbatim in Layer::unknown.
/// `allow_locks` permits the top-level `locked` array (system configuration only).
[[nodiscard]] ParsedLayer parse_layer(std::string_view toml_text, std::string source, Scope scope,
                                      const Registry& registry, bool allow_locks);

struct LoadedScope {
  std::vector<Layer> layers;  ///< conf.d fragments first, then the managed file (writable)
  std::set<std::string, std::less<>> locks;
  std::vector<Diagnostic> diagnostics;
};

/// Loads <dir>/conf.d/*.toml and <dir>/settings.toml. Missing files are fine; the managed
/// layer is always present (possibly empty) so set() writes to it.
[[nodiscard]] LoadedScope load_scope_dir(const std::filesystem::path& dir, Scope scope,
                                         const Registry& registry, bool allow_locks);

/// Deterministic TOML for a managed layer: keys grouped into tables, each preceded by its
/// documentation and default; unknown keys preserved.
[[nodiscard]] std::string render_managed(const Layer& layer, const Registry& registry);

/// A value as the settings file writes it: `true`, `"1500ms"`, `["a", "b"]`.
[[nodiscard]] std::string toml_text(const Spec& spec, const Value& value);

/// A value as a settings file writes one (TOML: `true`, `3`, `"text"`, `["a", "b"]`), if it has a
/// shape a setting can have.
[[nodiscard]] std::optional<Value> value_of_toml(std::string_view text);

/// Writes the store's writable layer for `scope` to <dir>/settings.toml (atomically).
[[nodiscard]] Result<void> save_scope(const Store& store, Scope scope,
                                      const std::filesystem::path& dir,
                                      std::string_view context_id = {});

/// The system and user configuration directories (paths::system_config_dir / user_config_dir).
struct StandardDirs {
  std::filesystem::path system;
  std::filesystem::path user;
};
[[nodiscard]] StandardDirs standard_dirs();

/// Loads system (with locks) and user scopes into `store`. Returns all diagnostics.
std::vector<Diagnostic> load_standard(Store& store, const StandardDirs& dirs);

}  // namespace geryon::settings
