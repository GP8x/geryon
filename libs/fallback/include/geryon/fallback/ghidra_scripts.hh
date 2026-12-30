#pragma once

// Legacy Ghidra scripts: Ghidra's own GhidraScripts, Java or Python, found
// in the user's Ghidra script folders and, read-only, in the install's ghidra_scripts, read by
// their header tags, and run in place by headless Ghidra through the fallback.

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/fallback/fallback.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/project/project.hh"

namespace geryon::fallback {

/// A Ghidra script as Ghidra's ScriptInfo reads it: the comment lines at its top, @-tags and the
/// description from the others.
struct GhidraScript {
  enum class Kind : std::uint8_t { Java, Python };
  std::filesystem::path file;
  Kind kind = Kind::Java;
  std::string name;         ///< the file's name without its extension
  std::string category;     ///< @category, '.' between levels; "" uncategorized
  std::string description;  ///< the other header lines, joined
  std::string author, menupath, keybinding, toolbar, runtime;
  bool read_only = false;   ///< one of the install's
};

/// A script's header (ScriptInfo.parseHeader): none where the file can't be read.
[[nodiscard]] std::optional<GhidraScript> read_ghidra_script(const std::filesystem::path& file);
/// Whether a .py file is a Ghidra script, not one of Geryon's: Ghidra's header tags or
/// @runtime, or it uses currentProgram without importing geryon.
[[nodiscard]] bool is_ghidra_python(const std::filesystem::path& file);
/// The scripts in `user_dirs` (scripting.ghidra_directories), then, read-only, the install's own
/// (Ghidra/*/*/ghidra_scripts), by name within each.
[[nodiscard]] std::vector<GhidraScript> find_ghidra_scripts(const std::vector<std::filesystem::path>& user_dirs,
                                                            const std::optional<std::filesystem::path>& install_root);

/// A run of one script on one program.
struct ScriptRun {
  project::Locator project;
  std::string program;              ///< its path in the project
  std::filesystem::path script;     ///< the .java or .py
  std::vector<std::string> args;    ///< getScriptArgs
  /// For ask*(): <Script>.properties' keys and values, written into `properties_dir`. Headless,
  /// an ask*() takes the next of `args` first, as Ghidra's does.
  std::vector<std::pair<std::string, std::string>> properties;
  std::filesystem::path properties_dir;
  bool read_only = false;  ///< -readOnly: what it changes isn't saved
  /// What the window had (GeryonState sets them for the script): the cursor, the selection and
  /// the highlight, as Ghidra writes addresses ("ram:00401000"), ranges "first-last".
  std::optional<std::string> address;
  std::vector<std::pair<std::string, std::string>> selection, highlight;
};
/// analyzeHeadless on the program with no analysis: GeryonState (from `state_dir`) first, then the
/// script from its own folder, its log in `script_log`.
[[nodiscard]] Result<Command> script_command(const ghidra_env::Install& install, const ScriptRun& run, const std::filesystem::path& state_dir,
                                             std::int64_t heap_mib, const std::filesystem::path& log_file, const std::filesystem::path& script_log,
                                             const std::optional<std::filesystem::path>& java_home = std::nullopt);
/// Writes GeryonState.java, which sets currentAddress, currentSelection and currentHighlight.
[[nodiscard]] Result<void> write_state_script(const std::filesystem::path& dir);
/// Writes <Script>.properties into `dir` for ask*().
[[nodiscard]] Result<void> write_properties(const std::filesystem::path& dir, const std::filesystem::path& script,
                                            const std::vector<std::pair<std::string, std::string>>& properties);
/// A -scriptlog line as the Script Output shows it: Ghidra's "<Script>.java> " prefix taken off.
/// The .properties keys its ask*() calls look up, as far as the script's text shows them: an
/// ask's title and its message (or button text) as GhidraScript.join makes them, the title alone
/// for askProgram, askDomainFile and askProjectFolder. Only calls whose strings are literals; in
/// the order they're first seen.
[[nodiscard]] std::vector<std::string> ghidra_script_asks(const std::filesystem::path& file);

[[nodiscard]] std::string script_log_line(std::string_view line, std::string_view script_name);

}  // namespace geryon::fallback
