#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::program {
class Program;
}

namespace geryon::analysis {

class Manager;

/// Load PDB (PdbPlugin's Load PDB File): what the program says of its PDB, the files a search
/// finds for it, and the load itself, as LoadPdbTask does it.

/// The PDB the program names (SymbolFileInfo.fromProgramInfo), and where it stands.
struct PdbIdentity {
  std::string file;        ///< "PDB File", as the loader recorded it
  std::string unique_id;   ///< the GUID's 32 hex digits, else the signature's 8
  std::int32_t age = 0;
  bool loaded = false;     ///< "PDB Loaded": a load applies it again
  bool analyzed = false;   ///< "Analyzed": loading after analysis may give poor results
};
[[nodiscard]] std::optional<PdbIdentity> pdb_identity(const program::Program& program);

/// A file the search found, and how near it is: "exact", "age differs" or "GUID differs".
struct PdbFound {
  std::filesystem::path file;
  std::string location;
  std::string unique_id;
  std::int32_t age = 0;
  std::string match;
  bool compressed = false;  ///< a CAB or .pd_, unpacked when it's loaded
};
/// The dialog's search: the store (analysis.pdb.symbol_storage), then each search location, every
/// match, with Ignore Age and Ignore GUID; `local_only` is Search Local.
[[nodiscard]] std::vector<PdbFound> find_pdb_files(const program::Program& program, const std::string& storage, const std::vector<std::string>& search,
                                                   bool allow_untrusted, bool ignore_age, bool ignore_guid, bool local_only);
/// A file's own identifiers (PdbUtils.getPdbIdentifiers), for one chosen by Browse.
[[nodiscard]] std::optional<PdbFound> pdb_file_identity(const std::filesystem::path& file);

/// What unpacks a symbol store's compressed file (a `.pd_`, a CAB holding one file): the importer
/// sets the container cache's. Without one, compressed files are refused. A compressed file
/// a load or the search is given is unpacked first, and the file it holds is what's read.
void set_cab_unpacker(std::function<Result<std::filesystem::path>(const std::filesystem::path&)> unpacker);

/// PdbApplicatorControl: what the load applies.
enum class PdbControl { All, DataTypesOnly, PublicSymbolsOnly };

/// What a load applies: Ghidra's dialog's defaults unless changed.
struct PdbLoadOptions {
  PdbControl control = PdbControl::All;
  bool source_lines = true;  ///< PDB Universal's Import Source Line Info
  bool record = false;       ///< the file kept in the program's "PDB Universal.PDB File" option
};

/// LoadPdbTask's worker: `file` applied with Ghidra's default applicator options as `options` change
/// them (PdbUniversalAnalyzer.doAnalysis, whatever "PDB Loaded" says), Function Internals scheduled,
/// then Disassemble Entry Points (for All) and Demangler Microsoft (but for Data Types Only) once
/// each, where the program has them on. False, with the log, where the file can't be applied.
[[nodiscard]] Result<bool> load_pdb(Manager& manager, const std::filesystem::path& file, const PdbLoadOptions& options = {});
/// load_pdb as a worker runs it (the window's, a script's): a load that fails is an error, "Load
/// PDB failed: " and why, as the load logged it (LoadPdbTask's "Load PDB Failed").
[[nodiscard]] Result<void> run_load_pdb(Manager& manager, const std::filesystem::path& file, const PdbLoadOptions& options = {});
/// The search's choice when none is given (`geryon-cli analyze --load-pdb`, gy's p.load_pdb()):
/// the first exact match, else with `ignore_age` or `ignore_guid` the first.
[[nodiscard]] const PdbFound* first_loadable(const std::vector<PdbFound>& found, bool ignore_age, bool ignore_guid);

}  // namespace geryon::analysis
