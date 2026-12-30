#pragma once

#include <optional>
#include <string>
#include <vector>

#include "geryon/settings/store.hh"

namespace geryon::cli {

struct AnalyzeArgs {
  std::string project;
  std::string program;
  std::vector<std::string> only;     ///< just these analyzers
  std::vector<std::string> disable;  ///< all but these
  /// One analyzer run once over memory (scheduleOneTimeAnalysis), in place of auto-analysis.
  std::string one_shot;
  bool list = false;                 ///< says which there are, and goes no further
  bool save = false;
  /// Where DWARF looks for external debug files, in Ghidra's names, in place of
  /// analysis.debug_files.search.
  std::vector<std::string> debug_file_search;
  std::string pdb_file;  ///< PDB Universal's "PDB File" option, set before analysis
  bool developer_options = false;    ///< over analysis.developer_options, where set
  std::vector<std::string> options;  ///< "Analyzer.Option=value", set before analysis
  std::optional<std::string> pdb_symbol_storage;    ///< in place of analysis.pdb.symbol_storage
  std::vector<std::string> pdb_symbol_search;       ///< in place of analysis.pdb.symbol_search, where given
  bool pdb_symbol_search_given = false;
  /// In place of analysis.function_id.added and .inactive, where given.
  std::vector<std::string> function_id_added, function_id_inactive;
  bool function_id_added_given = false, function_id_inactive_given = false;
  /// Load PDB in place of analysis: this file, or with "" the first exact match the search
  /// finds, applied as LoadPdbTask applies it.
  std::optional<std::string> load_pdb;
  std::string pdb_control = "all";  ///< all, types or publics
  bool pdb_record = false;          ///< kept in the PDB File option too
  bool list_pdbs = false;           ///< say what the search finds, and go no further
  bool ignore_age = false, ignore_guid = false;
  /// Recover Classes in place of analysis: every class not recovered yet, or with
  /// `class_hierarchy` (a class's path) that class's hierarchy; `class_off` turns the command's
  /// options off ("fixup", "members", "signatures", "thiscalls", "bookmarks", "short-template-names").
  bool recover_classes = false;
  std::string class_hierarchy;
  std::vector<std::string> class_off;
  /// Print the classes the program keeps records of, a JSON object a line, and go no further.
  bool list_classes = false;
  /// Write the recovered classes as a C++ header to this file, and go no further: every
  /// class, or with `class_hierarchy` that class and its ancestors.
  std::string class_header;
};

/// Runs the program's auto-analysis. Returns the exit code.
int run_analyze(const settings::Store& store, const AnalyzeArgs& args);

}  // namespace geryon::cli
