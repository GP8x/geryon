#pragma once

// Finding a program's PDB: SymbolFileInfo from the program's information, and
// PdbPlugin.findPdb's search through the symbol store and the symbol servers Ghidra's
// preferences name, local ones only (http and https are kept but never asked).

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/formats/pdb/msf.hh"

namespace geryon::program {
class Program;
}

namespace geryon::analysis::pdb {

/// PdbIdentifiers: what names one PDB.
struct PdbIdentifiers {
  std::int32_t version = 0, signature = 0, age = 0;
  std::optional<formats::pdb::PdbByteReader::Guid> guid;
};

/// GUID(String): with or without braces, dashed or 32 digits; none for anything else.
[[nodiscard]] std::optional<formats::pdb::PdbByteReader::Guid> parse_guid(const std::string& text);

/// SymbolFileInfo: a PDB's path (as the program records it) and identifiers.
struct SymbolFileInfo {
  std::string path;
  PdbIdentifiers ids;

  /// FilenameUtils.getName: after the last '/' or '\'.
  [[nodiscard]] std::string name() const;
  /// The GUID's 32 hex digits, upper case, else the signature's 8.
  [[nodiscard]] std::string unique_name() const;
  /// unique_name and the age in lower-case hex: a symbol store's subdirectory.
  [[nodiscard]] std::string unique_dir_name() const;
  [[nodiscard]] bool exact_match(const SymbolFileInfo& other) const;
};

/// SymbolFileInfo.fromProgramInfo: the "PDB Signature", "PDB GUID", "PDB Age" and "PDB File"
/// the loader recorded; none where there's no signature, GUID or file.
[[nodiscard]] std::optional<SymbolFileInfo> symbol_file_info(const program::Program& program);

/// PdbUtils.getPdbIdentifiers: a .pdb's (the DBI's age where it has one), or a .xml's `pdb`
/// element's guid and age; none for anything else, or where reading fails.
[[nodiscard]] std::optional<PdbIdentifiers> pdb_identifiers(const std::filesystem::path& file);

/// Where to look, as Ghidra's preferences name the places (analysis.pdb.symbol_storage and
/// .symbol_search) and the program's import location.
struct SymbolSearch {
  std::string storage;              ///< empty: the program's import location
  std::vector<std::string> search;  ///< in order
  bool allow_untrusted = false;     ///< "Search untrusted symbol servers"
  std::filesystem::path program_dir;
  std::string program_name;
};

/// The search for a program: its executable's directory and name.
/// A program imported from inside a container is searched for beside it there: its PDB
/// by `pdb_name` (the debug directory's) and by the program's name.
[[nodiscard]] SymbolSearch symbol_search(const program::Program& program, std::string storage, std::vector<std::string> search, bool allow_untrusted,
                                         const std::string& pdb_name = {});

/// SymbolStore.isCompressedFilename: a store's `.pd_` (a CAB), its name ending in '_'.
[[nodiscard]] bool is_compressed(const std::string& path);
/// What unpacks a compressed symbol file (the container cache's unpack_singleton_cab, which the
/// importer sets); none, and compressed files are refused.
void set_cab_unpacker(std::function<Result<std::filesystem::path>(const std::filesystem::path&)> unpacker);
/// SymbolServerService.ensureLocalUncompressedFile's unpacking, into Geryon's cache rather than the
/// store: the file a compressed one holds, which must be the one its name is the compressed name of
/// ("x.pd_" holds "x.pdb", ignoring case). A file that isn't compressed is itself.
[[nodiscard]] Result<std::filesystem::path> uncompressed(const std::filesystem::path& file);

/// PdbPlugin.findPdb with ONLY_FIRST_RESULT: the first match of the store, then of each server,
/// a compressed one (a CAB, `.pd_`) unpacked; none, with `why` set, where that fails.
[[nodiscard]] std::optional<std::filesystem::path> find_pdb(const SymbolFileInfo& info, const SymbolSearch& search, std::string* why = nullptr);

/// One file Load PDB's search found, and how near it is to what the program records.
struct PdbCandidate {
  enum class Match { Exact, AgeDiffers, GuidDiffers };
  std::filesystem::path file;
  std::string location;  ///< the store or search location it was found in ("." for beside the program)
  PdbIdentifiers ids;
  Match match = Match::Exact;
  bool compressed = false;  ///< a CAB or .pd_, unpacked when it's loaded
};
[[nodiscard]] std::string_view match_name(PdbCandidate::Match match);
/// PdbPlugin.findPdb without ONLY_FIRST_RESULT (the dialog's Search All): every match of the
/// store, then of each location, in order; with `any_age` those of the GUID (or signature) at
/// another age too (FindOption.ANY_AGE), with `any_id` any file of the name (ANY_ID). Untrusted
/// locations only with the search's allow_untrusted. `local_only` is Search Local: the store and
/// local directories, no servers.
[[nodiscard]] std::vector<PdbCandidate> find_pdbs(const SymbolFileInfo& info, const SymbolSearch& search, bool any_age, bool any_id, bool local_only = false);

}  // namespace geryon::analysis::pdb
