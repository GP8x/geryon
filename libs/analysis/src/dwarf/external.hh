#pragma once

// External debug files, from local locations only: ExternalDebugInfo.fromProgram (the
// program's GNU build-id and debug link), the providers ExternalDebugFilesService asks in turn
// (the program's import location, build-id and debug-link trees, debuginfod cache directories),
// DSymSectionProvider's Mach-O dSYM bundle, and ExternalDebugFileSymbolImporter. Servers are kept
// in the search list as Ghidra keeps them, but never asked.

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "sections.hh"

namespace geryon::analysis::dwarf {

/// BuildIdDebugInfo: a GNU build-id of at least 20 bytes.
struct BuildId {
  std::vector<std::uint8_t> id;
  /// getBuildIdHexString.
  [[nodiscard]] std::string hex() const;
};

/// DebugLinkDebugInfo: a .gnu_debuglink's file name and CRC-32.
struct DebugLink {
  std::string filename;
  std::uint32_t crc = 0;
};

using ExternalDebugInfo = std::variant<BuildId, DebugLink>;

/// ExternalDebugInfo.fromProgram: the build-id first, then the debug link, each where its section
/// reads (NoteGnuBuildId.fromProgram, GnuDebugLink.fromProgram).
[[nodiscard]] std::vector<ExternalDebugInfo> external_debug_infos(const program::Program& program);

/// Where to look, as ExternalDebugFilesService.fromPrefs makes it from Ghidra's names: the storage
/// (a debuginfod directory, searched first), then each provider. `program_dir` is the program's
/// import location; `cache_home` is $XDG_CACHE_HOME or ~/.cache, `geryon_cache` Geryon's cache
/// directory, which $DEFAULT's debuginfo-cache is in.
struct DebugFileSearch {
  std::vector<std::string> providers;
  std::string storage;
  std::optional<std::filesystem::path> program_dir;
  std::filesystem::path cache_home, geryon_cache;
};

/// ExternalDebugFilesService.find: the first info any provider finds a file for, asking each
/// provider in turn for each info. An IOException a provider throws (a debug link that names
/// another directory, a symlink beside the program, a bad build-id) ends the search with none,
/// as createExternalSectionProviderFor catches it; that message is the error.
[[nodiscard]] Result<std::optional<std::filesystem::path>> find_debug_file(const std::vector<ExternalDebugInfo>& infos, const DebugFileSearch& search);

/// LocalDirDebugLinkProvider.calcCRC: java.util.zip.CRC32 of the whole file.
[[nodiscard]] Result<std::uint32_t> file_crc(const std::filesystem::path& file);

/// DSymSectionProvider.getDSYMForProgram: <name>.dSYM/Contents/Resources/DWARF/<name> beside the
/// executable, if it's a file.
[[nodiscard]] std::optional<std::filesystem::path> dsym_for(const program::Program& program);

/// DSymSectionProvider: the Mach-O file's sections by name, leading underscores dropped, a name
/// longer than 14 looked for by its first 14 characters; none where the file isn't one MachHeader
/// parses or it hasn't debug_info and debug_abbrev.
[[nodiscard]] std::optional<SectionSet> dsym_sections(const std::filesystem::path& file);

/// ExternalDebugFileSymbolImporter.importSymbols: the external program's primary symbols outside
/// libraries copied in, a function as a function where none is, the rest as labels (undefined data
/// first, over undefined bytes, where the external one's data is undefined); nothing where the
/// executable blocks differ. Inside the caller's step. A message for the log, if Java logs one.
[[nodiscard]] Result<std::optional<std::string>> copy_external_symbols(edit::Editor& editor, listing::ListingModel& model, const listing::ListingModel& external);

/// FSRL.toString of a local file, as ExternalDebugFileSectionProvider keeps it in Program
/// Information ("DWARF External Debug File").
[[nodiscard]] std::string local_fsrl(const std::filesystem::path& file);

}  // namespace geryon::analysis::dwarf
