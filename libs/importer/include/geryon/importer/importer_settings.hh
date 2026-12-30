#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/importer/importer.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::importer {

namespace keys {
/// The library search paths for a project that keeps none of its own.
inline constexpr settings::Key<settings::StringList> library_search_paths{"import.library_search_paths"};
/// Where the .exports files PE ordinal lookup makes go: "geryon" (Geryon's data
/// directory) or "ghidra" (Ghidra's user symbols directory).
inline constexpr settings::Key<std::string> exports_files{"import.exports_files"};
/// How many libraries load at once; 0 for the host's threads, at most four.
inline constexpr settings::Key<std::int64_t> library_jobs{"import.library_jobs"};
/// Which importer the dialog uses: "native_first" (Ghidra's headless import for what has
/// no native loader), "native" or "ghidra".
inline constexpr settings::Key<std::string> engine{"import.engine"};
/// After an import, analysis is "ask"ed about (as "Should Ask To Analyze" says), "always"
/// run, or "never".
inline constexpr settings::Key<std::string> analyze{"import.analyze"};
/// Add to Program's Analyze box, as it was last left (AddToProgramDialog's last choice).
inline constexpr settings::Key<bool> add_to_program_analyze{"import.add_to_program_analyze"};
/// Where a .dbg's parent PE is read from: "disk" (the program's Executable Location, as
/// Ghidra does) or "disk_then_program" (the file bytes the program's import kept, when it's gone).
inline constexpr settings::Key<std::string> dbg_parent{"import.dbg_parent"};
/// What the import dialog does with a file whose name the project has: "ask" once before
/// importing (Skip, Replace, Keep both), or "skip", "replace" or "keep_both" without asking.
inline constexpr settings::Key<std::string> on_conflict{"import.on_conflict"};
/// Whether a .dbg's comments (source files, line numbers, auxiliary records, demangled
/// names) are written, which Ghidra's DbgLoader works out and drops.
inline constexpr settings::Key<bool> dbg_comments{"import.dbg_comments"};
/// How many containers deep the import dialog's batch import of a container goes.
inline constexpr settings::Key<std::int64_t> container_depth{"import.container_depth"};
/// The most the unpack cache keeps, in MiB (0: none, compressed archives unpacked in
/// memory up to loaders::kMaxInMemoryUnpack), and how many days an unused file stays.
inline constexpr settings::Key<std::int64_t> container_cache_size{"container.cache.size"};
inline constexpr settings::Key<std::int64_t> container_cache_days{"container.cache.days"};
}  // namespace keys

/// Containers set up from the settings, as geryon, geryon-cli and gy do at their start:
/// the unpack cache under the user cache folder, and debug file searches looking beside a program
/// in the container it came from (analysis::beside_in_container), its files written there.
void setup_containers(const settings::Store& store);

/// LibrarySearchPathManager.loadDefaultPaths: ".", Linux's library directories, then those of
/// the JDK's java.library.path (Debian's, for either host), without repeats.
[[nodiscard]] std::vector<std::string> ghidra_default_search_paths();

/// What an import takes from the settings: the search paths for a project with none, how
/// many libraries load at once, and where PE ordinal lookup's tables are: those Ghidra ships at
/// `ghidra_root`, its user ones (for `version` and `release`, application.properties'
/// application.version and application.release.name) and Geryon's own.
void apply_settings(ImportRequest& request, const settings::Store& store, const settings::Context& context, const std::filesystem::path& ghidra_root,
                    const std::string& version, const std::string& release);

[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

}  // namespace geryon::importer
