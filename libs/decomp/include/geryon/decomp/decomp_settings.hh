#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::decomp {

namespace keys {
inline constexpr settings::Key<std::int64_t> processes{"decompiler.processes"};
inline constexpr settings::Key<std::chrono::milliseconds> timeout{"decompiler.timeout"};
inline constexpr settings::Key<std::int64_t> max_payload{"decompiler.max_payload"};
inline constexpr settings::Key<std::int64_t> memory_limit{"decompiler.memory_limit"};
inline constexpr settings::Key<std::int64_t> cached_functions{"decompiler.cache.functions"};
inline constexpr settings::Key<std::int64_t> cached_styles{"decompiler.cache.styles"};
inline constexpr settings::Key<std::int64_t> cache_size{"decompiler.cache.size"};
inline constexpr settings::Key<std::int64_t> prefetch{"decompiler.prefetch.functions"};
inline constexpr settings::Key<std::string> sandbox{"security.sandbox"};
inline constexpr settings::Key<std::chrono::milliseconds> bisect_timeout{"decompiler.bisect.timeout"};
}  // namespace keys

[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

/// The Analysis, Display and Expert settings as DecompileOptions.encode sends them, at a scope:
/// what differs from the defaults, and what it always sends.
[[nodiscard]] std::vector<DecompileOption> decompile_options(const settings::Store& store, const settings::Context& context = {});

/// new DecompileOptions(), as analyzers use them whatever's been set for the listing: all the
/// defaults but `unreachable`, for code that a switch may be in.
[[nodiscard]] std::vector<DecompileOption> analysis_decompile_options(bool unreachable, std::string_view style = "decompile");

/// What's been set away from the default for output at a scope, and where.
struct CustomOption {
  std::string key;
  std::string value;
  settings::Scope scope = settings::Scope::Default;
  std::string source;
};
[[nodiscard]] std::vector<CustomOption> custom_options(const settings::Store& store, const settings::Context& context);

/// What the settings ask of a pool.
[[nodiscard]] DecompilerPool::Options pool_options(const settings::Store& store, const settings::Context& context = {});

/// Where a program's own settings and those of its functions are kept, and what the store knows
/// them by: the Program and Function scopes, in the project's sidecar. The application's
/// windows and scripts both find them here.
struct ProgramScopes {
  std::filesystem::path dir;  ///< <sidecar>/programs/<key>; empty with no project to keep them in
  settings::Context context;  ///< the project's and the program's
  /// Names a function, in the sidecar and everywhere else that keeps something by function.
  [[nodiscard]] static std::string address_key(program::Address a);
  /// Where the settings of one of its functions resolve.
  [[nodiscard]] settings::Context of(const std::string& key) const;
  [[nodiscard]] settings::Context of(program::Address function) const { return of(address_key(function)); }
  [[nodiscard]] std::filesystem::path function_dir(const std::string& key) const { return dir / "functions" / key; }
  /// Reads the program's layers and each function's into a store, and gives the functions that
  /// have settings of their own, by key.
  std::set<std::string> load(settings::Store& store) const;
  /// Takes them out of the store again.
  void unload(settings::Store& store, const std::set<std::string>& functions) const;
};
/// The options set for single functions, as a program keeps them: the "Geryon Decompiler
/// Options" string property map, a function's settings as a settings file writes them (TOML), at
/// its entry. A whole program's stay in the sidecar.
inline constexpr std::string_view kFunctionOptionsMap = "Geryon Decompiler Options";
inline constexpr std::string_view kFunctionOptionsTable = "Property Map - Geryon Decompiler Options";
/// Reads the program's into a store, over what a sidecar had for the same functions: the
/// functions that have options of their own, by address_key.
[[nodiscard]] std::set<std::string> load_program_function_options(settings::Store& store, const ProgramScopes& scopes, const program::Program& program);
/// A function's options as the program keeps them: the store's layer for it, as TOML; empty when
/// it has none.
[[nodiscard]] std::string function_options_text(const settings::Store& store, const ProgramScopes& scopes, program::Address function);

/// `project_id` is what the store knows the project by (its .gpr path), `sidecar` the project's
/// own, or empty where there is no project to keep settings in.
[[nodiscard]] ProgramScopes program_scopes(const std::filesystem::path& sidecar, const std::string& project_id, const std::string& program_path);
/// Reads a project's own layers (the Project scope) from its sidecar into a store.
void load_project_scope(settings::Store& store, const std::filesystem::path& sidecar, const std::string& project_id);

/// The decompiler's catalog as the settings carry it, for what lists it.
namespace catalog {
/// The groups of its actions and rules, sorted.
[[nodiscard]] const std::vector<std::string>& groups();
/// The setting that turns a rule, or a group, on or off: "default", "on" or "off".
[[nodiscard]] std::string rule_setting(std::string_view rule);
[[nodiscard]] std::string group_setting(std::string_view group);
/// The setting that picks the root action: the simplification style.
inline constexpr std::string_view kRootActionSetting = "decompiler.expert.root_action";
/// The settings that send one of the decompiler's options, by the option's own name; none for
/// one that is always sent the same, or that rules and groups have settings of their own for.
[[nodiscard]] std::vector<std::string> option_settings(std::string_view option);
}  // namespace catalog

/// What one decompile is asked to do differently: nothing of it is stored.
struct DecompileOverrides {
  std::optional<std::string> style;                           ///< the root action
  std::vector<DecompileOption> options;                       ///< sent after the settings', so they win
  std::vector<std::pair<std::string, bool>> rules, groups;   ///< on or off; a rule by its name or its class
  [[nodiscard]] bool empty() const { return !style && options.empty() && rules.empty() && groups.empty(); }
};
/// Puts a call's overrides on a setup that has the settings' options. A style, an option, a rule
/// or a group the catalog doesn't have is InvalidArgument: the decompiler itself says nothing
/// of a rule it can't find.
[[nodiscard]] Result<void> apply_overrides(DecompileSetup& setup, const DecompileOverrides& overrides);

}  // namespace geryon::decomp
