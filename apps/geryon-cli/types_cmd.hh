#pragma once

#include <string>
#include <vector>

#include "geryon/settings/store.hh"

namespace geryon::cli {

struct TypesArgs {
  std::string action;  ///< dump, new
  std::vector<std::string> paths;
  std::string archive;   ///< apply: the archive
  std::string changes;   ///< apply: the ChangeSet (JSON, or JSON lines)
  std::string in;        ///< apply, to a project: the archive's path in it
  bool each = false;     ///< apply: a step of undo an item, not one for the set
  bool keep_going = false;  ///< apply, with each: a failed item is reported and the rest go on
  std::string report;       ///< apply: write each item's outcome here, {"i", "ok", "error"} a line
  std::vector<std::string> from_program;  ///< apply: a program (a .gzf, or a project and its path) function_capture may name as `from`
  std::string language;  ///< new, parse: the architecture's language id, if any
  std::string compiler;  ///< new, parse: its compiler spec id
  std::string output;   ///< dump: a file to write instead of stdout
  std::string builtins;  ///< export-c: built-ins ("byte,dword") the program has, for the preamble
  bool compilable = false;  ///< export-c: a header a compiler takes
  std::string reserved_prefix = "g";  ///< export-c: the prefix for names C reserves for the implementation
  std::vector<std::string> isf_types;  ///< export-isf: the types by path; none for every type
  bool isf_symbols = true;             ///< export-isf: the program's symbols too
  std::string profile;  ///< the Ghidra version whose layouts and built-ins apply
  // parse:
  std::string prf;                    ///< a parser profile (.prf)
  std::vector<std::string> map;       ///< FROM=TO: a prefix of the include paths and files replaced
  std::vector<std::string> files;     ///< more header files
  std::vector<std::string> includes;  ///< more include paths
  std::vector<std::string> options;   ///< more option lines
  std::string cwd;                    ///< Java's user.dir (default: the current directory)
  bool preprocess_only = false;       ///< write the preprocessor's output only
  bool syntax_only = false;           ///< parse, standards mode: check the files, make no types
  std::string messages;               ///< write the preprocessor's messages here
  std::string result;                 ///< write the outcome here as the oracle does ({ok, cpp, c, error, count})
  bool no_architecture = false;       ///< parse without the profile's architecture
  std::string mode;                   ///< parse: ghidra or standard; ghidra where not given
  std::string predefined;             ///< parse, standards mode: a predefined macro set's id, or none
  int error_limit = 100;              ///< parse, standards mode: errors before it stops, 0 for none
  std::string sizes = "compiler";     ///< parse, standards mode: basic types' sizes, "compiler" or "archive"
  bool ghidra_layouts = false;        ///< parse, standards mode: structures packed regardless
  bool nothing_if_errors = false;     ///< parse, standards mode: apply nothing where there were errors
  bool no_categories = false;         ///< parse, standards mode: every type in the root, not its header's
  bool no_functions_category = false; ///< parse, standards mode: function definitions beside the header's types
  bool no_defines = false;            ///< parse, standards mode: no define_NAME enums
  bool func_n_objects = false;        ///< parse, standards mode: parameters' and variables' function definitions _func_N
  bool rename_typedef_enums = false;  ///< parse, standards mode: a typedef of an anonymous enum renames it
  std::string includes_case = "msvc";  ///< parse, standards mode: headers looked for case-insensitively
};

/// `geryon-cli types …`: data type archives. `dump` writes an archive's categories and
/// types as the type oracle does (tools/oracle/java/OracleTypes.java); `new` makes an
/// empty one as FileDataTypeManager.createFileArchive does; `apply` applies a ChangeSet
/// of type ops to one and saves it; `parse` parses C headers as a parser profile names
/// them, in the Ghidra-compatible mode, writing <archive>_CParser.out.
int run_types(const settings::Store& store, const TypesArgs& args);

}  // namespace geryon::cli
