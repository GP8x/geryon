#pragma once

#include <memory>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/settings/store.hh"

namespace geryon::cli {

struct CompareArgs {
  std::string action;    ///< correlate, pin, diff, variables, graph
  std::string target;    ///< a project (.gpr)
  std::string a, b;      ///< the programs' paths in it
  std::string b_target;  ///< b's project or .gzf, where it isn't `target`'s
  std::string pairs;   ///< a file of "<a entry> <b entry>" lines
  std::string output;  ///< JSON lines; stdout without
  std::string svg;     ///< graph: a folder for each pair's drawing, <a>_<b>.svg
  // diff and graph: what an identical instruction may differ in (the Listing view's ignores).
  bool ignore_bytes = false, ignore_constants = false, ignore_registers = false;
  bool no_structural = false;  ///< graph: blocks matched by the correlation alone
  int fold_min = 2;            ///< graph: the fewest identical blocks a region folds with
};

/// A program of a project, or a .gzf's, read, with its listing: what compare and diff read.
struct ComparedProgram {
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
};
/// Which state of a program: as it is, an older version of a versioned file, or one a
/// Save kept.
struct ProgramState {
  int version = -1;  ///< a versioned file's version, read from its version files
  int backup = -1;   ///< the version a Save kept in the sidecar
};
/// `path` in the project `target` (or the .gzf `target`, `path` empty), as `state` says.
[[nodiscard]] Result<ComparedProgram> open_compared(const settings::Store& store, const std::string& target, const std::string& path,
                                                    const lang::LanguageRegistry& languages, const compat::Profile& profile, const program::GuidNames& guids,
                                                    const ProgramState& state = {});

/// A decompiler pool for a program of the install, with syntax trees, and one function decompiled
/// with it and read: what compare's pin and variables, and match's --port-variables, use.
[[nodiscard]] Result<std::unique_ptr<decomp::DecompilerPool>> open_decompiler(const settings::Store& store, const ghidra_env::Install& install,
                                                                               listing::ListingModel& model);
[[nodiscard]] Result<decomp::DecodedFunction> decompile_function(decomp::DecompilerPool& pool, const program::Program& program, const program::Function& f,
                                                                 const decomp::Ids& ids);

/// `geryon-cli compare`: functions of two programs compared.
[[nodiscard]] int run_compare(const settings::Store& store, const CompareArgs& args);

}  // namespace geryon::cli
