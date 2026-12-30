#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

/// The Java fallback: headless Ghidra doing what Geryon can't natively yet. The
/// project is handed over by releasing and re-taking its lock. This library builds
/// the commands and reads their output; the GUI runs them (one at a time).
namespace geryon::fallback {

namespace keys {
inline constexpr settings::Key<bool> analyze{"fallback.analyze"};
inline constexpr settings::Key<std::int64_t> max_jobs{"fallback.max_jobs"};
/// MiB per job; 0 = automatic (a quarter of available memory, 1 to 8 GiB).
inline constexpr settings::Key<std::int64_t> heap{"fallback.heap"};
}  // namespace keys

[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

/// An import into a project: Ghidra picks loader and language unless overridden.
struct ImportRequest {
  project::Locator project;
  std::string folder = "/";  ///< the project folder the programs go into
  std::vector<std::filesystem::path> files;
  bool analyze = true;
  std::string language;       ///< a language id to use instead of Ghidra's choice, or empty
  std::string compiler_spec;  ///< with `language`: a compiler spec id, or empty for its default
  std::string loader;         ///< a loader class name ("ElfLoader") instead of Ghidra's choice, or empty
};

/// A process to run.
struct Command {
  std::filesystem::path program;
  std::vector<std::string> args;
  std::vector<std::pair<std::string, std::string>> env;  ///< added to the environment
};

/// analyzeHeadless for an import, logging to `log_file`.
[[nodiscard]] Result<Command> import_command(const ghidra_env::Install& install, const ImportRequest& request,
                                             std::int64_t heap_mib, const std::filesystem::path& log_file,
                                             const std::optional<std::filesystem::path>& java_home = std::nullopt);

/// analyzeHeadless opening `path` in `project`, without analyzing. Ghidra upgrades a program
/// from an older release as it opens it, and saves it (the project handed over by its lock).
[[nodiscard]] Result<Command> upgrade_command(const ghidra_env::Install& install, const project::Locator& project,
                                              std::string_view path, std::int64_t heap_mib, const std::filesystem::path& log_file,
                                              const std::optional<std::filesystem::path>& java_home = std::nullopt);

/// analyzeHeadless analyzing `path` in `project` with the analyzers named in `off_file` turned off,
/// by way of the script in `script_dir` that write_analyzers_script puts there. It saves it.
[[nodiscard]] Result<Command> analyze_command(const ghidra_env::Install& install, const project::Locator& project, std::string_view path,
                                              const std::filesystem::path& script_dir, const std::filesystem::path& off_file, std::int64_t heap_mib,
                                              const std::filesystem::path& log_file, const std::optional<std::filesystem::path>& java_home = std::nullopt);
/// Writes the Java script that turns analyzers off.
[[nodiscard]] Result<void> write_analyzers_script(const std::filesystem::path& dir);
/// analyzeHeadless opening `path` in `project` and setting its language and compiler spec with
/// Ghidra's own ProgramDB.setLanguage (so the translation is Ghidra's), by way of the script
/// write_language_script puts in `script_dir`. It saves it.
[[nodiscard]] Result<Command> language_command(const ghidra_env::Install& install, const project::Locator& project, std::string_view path,
                                               const std::filesystem::path& script_dir, std::string_view language, std::string_view compiler,
                                               std::int64_t heap_mib, const std::filesystem::path& log_file,
                                               const std::optional<std::filesystem::path>& java_home = std::nullopt);
/// Writes the Java script Set Language runs.
[[nodiscard]] Result<void> write_language_script(const std::filesystem::path& dir);

/// The heap for one job: fallback.heap, else a quarter of `available_mib` within 1–8 GiB.
[[nodiscard]] std::int64_t heap_mib(const settings::Store& store, std::int64_t available_mib);
/// MemAvailable from /proc/meminfo, in MiB (0 if unknown).
[[nodiscard]] std::int64_t available_memory_mib();

/// What a line of headless output says, for the progress display and the outcome.
struct OutputLine {
  enum class Kind { Other, Importing, Analyzing, Saved, Failed, Error };
  Kind kind = Kind::Other;
  std::string subject;  ///< the file or program the line is about
};
[[nodiscard]] OutputLine classify(std::string_view line);

}  // namespace geryon::fallback
