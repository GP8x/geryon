#pragma once

// DefaultPdbApplicator: what a PDB gives a program — its types, then its symbols (functions,
// data, labels), and later each function's internals and the source lines.

#include <memory>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/formats/pdb/pdb.hh"

namespace geryon::analysis {
class Manager;
}

namespace geryon::analysis::pdb {

/// PdbApplicatorOptions. Outside Ghidra's developer mode only the source lines are an
/// analyzer option; the rest keep their defaults.
struct ApplicatorOptions {
  enum class Control { All, DataTypesOnly, PublicSymbolsOnly };
  enum class Layout { MembersOnly, ClassHierarchy, ClassHierarchySpeculative };
  Control control = Control::All;
  bool apply_source_lines = true;
  bool apply_code_scope_block_comments = false;
  bool apply_instruction_labels = false;
  std::string exclude_instruction_labels = "$a";  ///< never matches
  bool remap_addresses = false;
  bool allow_demote_mangled_primary = true;
  bool apply_function_variables = false;
  Layout composite_layout = Layout::MembersOnly;
};

/// PdbUniversalAnalysisState: what the analysis's first pass leaves for the second (the types
/// made, the class types, the type mapping, the address manager), for this analysis session only.
struct AnalysisState;
[[nodiscard]] std::shared_ptr<AnalysisState> new_analysis_state();

/// applyDataTypesAndMainSymbolsAnalysis: the types and the main symbols, then "PDB Loaded".
/// `pdb` has been deserialized; `pdb_path` is the file it came from. False, with the log, for a
/// PdbException; a RuntimeException is thrown.
[[nodiscard]] Result<bool> apply_types_and_main_symbols(Manager& manager, const formats::pdb::Pdb& pdb, const std::string& pdb_path,
                                                        const ApplicatorOptions& options, AnalysisState& state);

/// applyFunctionInternalsAnalysis: what was deferred of the symbols, and the source lines.
[[nodiscard]] Result<bool> apply_function_internals(Manager& manager, const formats::pdb::Pdb& pdb, const std::string& pdb_path,
                                                    const ApplicatorOptions& options, AnalysisState& state);

}  // namespace geryon::analysis::pdb
