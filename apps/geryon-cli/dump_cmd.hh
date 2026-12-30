#pragma once

#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"

namespace geryon::cli {

struct DumpArgs {
  std::string target;   ///< a project (.gpr, .rep, <dir>/<name>), an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it, e.g. "/O2g/hello"
  std::string output;
  bool extended = false;  ///< layouts: every field, and all data open
  std::string phase = "analyzed";
  std::vector<std::string> kinds;
  bool label_history = false;  ///< the label history too (Add to Program's snapshots)
  bool first_screen_only = false;  ///< bench-listing: stop after the first screen
  std::string dwarf = "names";     ///< `dwarf`: what to write (analysis::dump_dwarf), or "types"
  bool save = false;               ///< `dwarf --what types`: keep what was imported
  std::vector<std::string> listing_options;  ///< layouts: "Name=value" or "Name/Entry=value" over the defaults
};

/// The item's database directory and name: from a project and a program path, or from an
/// item directory (~NNNNNNNN.db, whose NNNNNNNN.prp gives the name), or a packed file.
[[nodiscard]] Result<std::pair<std::filesystem::path, std::string>> locate_program(const DumpArgs& args);

/// `geryon-cli dump`: a program in the oracle's canonical JSON lines.
int run_dump(const settings::Store& store, const DumpArgs& args);

/// `geryon-cli dwarf`: what Geryon's DWARF reading makes of a program, beside Ghidra's.
int run_dwarf(const settings::Store& store, const DumpArgs& args);

/// `geryon-cli pdb`: what Geryon's PDB reader makes of a .pdb file, as JSON lines: the
/// header, the parameters and the name table so far.
int run_pdb(const std::string& file, const std::string& output);

/// `geryon-cli bench-listing`: how long the listing takes to open, to lay out its first
/// screen, and per layout over the program (the first-paint and scrolling performance targets).
int run_bench_listing(const settings::Store& store, const DumpArgs& args);

/// `geryon-cli check-flows`: the flow selections of tools/oracle/flow-check.py's cases
/// (OracleFlow.java's records: an address and a kind), one JSON line per case, in order.
int run_check_flows(const settings::Store& store, const DumpArgs& args, const std::string& cases);

/// `geryon-cli check-strings`: renders the byte strings of tools/oracle/string-check.py's
/// cases as StringDataInstance would, one JSON line per case.
int run_check_strings(const std::string& input, const std::string& output);
/// Encodes values over bare bytes for tools/oracle/value-check.py (Edit Value).
int run_check_values(const std::string& input, const std::string& output);

}  // namespace geryon::cli
