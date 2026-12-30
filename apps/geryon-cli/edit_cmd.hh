#pragma once

#include <functional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/settings/store.hh"

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class Program;
}

namespace geryon::cli {

struct EditArgs {
  std::string project;
  std::string program;  ///< the program's path in the project
  std::string ops;      ///< JSON lines, as tools/oracle/edit-check.py writes them
  bool keep_going = false;
  bool check_model = false;
  /// A program the items may take from (function_apply's `from`), by its name or this path: a
  /// .gzf, or a project and the program's path in it, read as it's stored.
  std::vector<std::string> from_program;
  /// `geryon-cli changeset apply`: one step of undo, all or nothing, no undo or redo items.
  bool one_step = false;
  /// In place of `ops`: the ChangeSet made once the program is open (`geryon-cli patch apply`'s
  /// from a patch file, whose addresses need the program).
  std::function<Result<changeset::ChangeSet>(const program::Program&, const listing::ListingModel&)> make;
};

struct SetLanguageArgs {
  std::string project;
  std::string program;   ///< the program's path in the project
  std::string language;  ///< empty: the one it has (a compiler spec change)
  std::string compiler;  ///< empty: the translator's pick
  bool preview = false;  ///< say what it would do, and change nothing
};

/// `geryon-cli project set-language`: another compiler spec natively, as the compiler_spec
/// op does; another language natively too, as Ghidra's setLanguage translates it, on the closed
/// program. With --preview, what it would do and lose.
int run_set_language(settings::Store& store, const SetLanguageArgs& args);

/// `geryon-cli edit`: applies a list of edits to a program and saves it, for the edit oracle.
/// The edits are a ChangeSet, in either encoding.
int run_edit(const settings::Store& store, const EditArgs& args);

}  // namespace geryon::cli
