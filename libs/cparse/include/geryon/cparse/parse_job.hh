#pragma once

// A header parse as the Parse C Source dialog, `geryon-cli types parse` and p.types.parse() run
// it: a parser profile, the path maps over it, its mode, parsed as one step into an
// archive's or a program's types.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/cparse/monitor.hh"
#include "geryon/cparse/parse_front.hh"

namespace geryon::edit {
class Editor;
}
namespace geryon::program {
class DataTypeManager;
}

namespace geryon::cparse {

/// Which parser a parse runs: Ghidra's, quirks and all, or the standards one.
enum class ParseMode : std::uint8_t { Ghidra, Standard };
[[nodiscard]] std::string_view mode_name(ParseMode mode);  ///< "ghidra", "standard"
[[nodiscard]] std::optional<ParseMode> mode_named(std::string_view name);

/// A path prefix and what it maps to: a profile's file, include path or -I option that
/// starts with `from` starts with `to` instead.
struct PathMap {
  std::string from;
  std::string to;
  friend bool operator==(const PathMap&, const PathMap&) = default;
};
/// "FROM=TO".
[[nodiscard]] Result<PathMap> path_map(std::string_view text);
/// `path` with the first map whose `from` starts it applied.
[[nodiscard]] std::string remap(const std::vector<PathMap>& maps, std::string_view path);

/// The standards mode's settings.
struct StandardSettings {
  /// A predefined macro set's id, "none", or empty for the target's architecture's.
  std::string predefined;
  /// The basic types' sizes and alignments the set's compiler's ("compiler"), fixed-size built-ins
  /// standing in where the target measures them otherwise; or the target's data organization's
  /// ("archive"), the layout rules (bit-fields, enums, char's sign) the compiler's.
  std::string sizes = "compiler";
  int error_limit = 100;             ///< errors before the parse stops; 0 for no limit
  bool apply_with_errors = true;     ///< what parsed is applied though there were errors
  bool compiler_layouts = true;      ///< structures Ghidra's packing can't lay out made at the compiler's offsets
  bool categories_by_header = true;  ///< each header's types in a category of its name
  bool functions_category = true;    ///< function definitions in its "functions"
  bool defines = true;               ///< macros that are integer constants as define_NAME enums
  /// A function declarator's definition named after a parameter or variable it declares (Ghidra's),
  /// else _func_N; a function's and a typedef's are named after them either way.
  bool name_function_objects = true;
  /// A typedef of an anonymous enum renames it, as one of a structure does (Ghidra's doesn't:
  /// enum_N and the typedef).
  bool rename_typedef_enums = false;
  bool write_output = true;          ///< the preprocessed text kept, with line markers
  /// Headers not found as named looked for case-insensitively: "msvc" (under MSVC's sets, as on
  /// Windows), "always" or "never".
  std::string includes_case = "msvc";
};

/// What a parse is given.
struct ParseJob {
  ParserProfile profile;
  std::vector<PathMap> maps;
  /// After the profile's: more files, include paths and option lines (unmapped).
  std::vector<std::string> more_files;
  std::vector<std::string> more_include_paths;
  std::vector<std::string> more_options;
  /// Java's user.dir: where `#include "x"` looks first, and what relative paths are against.
  std::filesystem::path working_dir;
  ParseMode mode = ParseMode::Ghidra;
  StandardSettings standard;
};

/// The files, include paths and options text the job comes to, its maps applied (to -I options
/// too, which the Mac profiles give their include paths as).
struct ResolvedJob {
  std::vector<std::string> files;
  std::vector<std::string> include_paths;
  std::string options;
};
[[nodiscard]] ResolvedJob resolve(const ParseJob& job);

/// A path the job names that isn't there once mapped: a file (looked for as the preprocessor
/// looks: as given, against the working directory, then in each include path) or an include path.
struct MissingPath {
  bool include_path = false;
  std::string given;
  std::string mapped;
};
[[nodiscard]] std::vector<MissingPath> missing_paths(const ParseJob& job);

/// A manager's stored types by kind: "structure", "union", "enum", "typedef", "function
/// definition", "pointer", "array", "built-in".
[[nodiscard]] std::map<std::string, std::size_t> count_types(const program::DataTypeManager& types);

/// What a parse left.
struct ParseOutcome {
  ParseMode mode = ParseMode::Ghidra;
  /// CParseResults.successful(): the preprocessor and the C parser both got through.
  bool ok = false;
  /// Whether the preprocessor got through, so the C parser ran.
  bool preprocessed = false;
  std::string cpp_messages;
  std::string c_messages;
  /// What the C parser threw, as "class: message"; none where it returned.
  std::optional<std::string> thrown;
  /// The preprocessed text, as <name>_CParser.out holds it.
  std::string output;
  /// What the parse added, by kind (count_types after less before), and the types listed after.
  std::map<std::string, std::size_t> made;
  std::size_t count = 0;
  // The standards mode's.
  int errors = 0;
  int warnings = 0;
  int skipped = 0;          ///< declarations an error skipped
  bool applied = true;      ///< false where errors kept anything from being applied
  std::string predefined;   ///< the predefined set taken ("none" for none)
  /// The structures laid out at the compiler's offsets, and those whose Ghidra layout differs from
  /// the compiler's though packed, each "path: why".
  std::vector<std::string> laid_out;
  std::vector<std::string> differ;
  /// What couldn't be made as declared, each "name: why".
  std::vector<std::string> problems;
};

/// The parse into `editor`'s types inside the caller's step (a ChangeSet's type_parse): what
/// parse_into gives but `made` and `count`, which only the step's end can say.
[[nodiscard]] Result<ParseOutcome> parse_in_step(edit::Editor& editor, const ParseJob& job, std::string_view name,
                                                const ParseMonitor* monitor = nullptr);

/// The parse into `editor`'s types (an archive's or a program's) as one step of undo, "Parse C
/// Source"; `name` is what the C parser's messages call the target (dtMgr.getName()). What the C
/// parser makes is kept where it stops part way, as Ghidra keeps it. Fails where the store does,
/// the mode isn't available, or `monitor` cancels: the step is then undone.
[[nodiscard]] Result<ParseOutcome> parse_into(edit::Editor& editor, const ParseJob& job, std::string_view name,
                                             const ParseMonitor* monitor = nullptr);

}  // namespace geryon::cparse
