#pragma once

// The standards mode's types in Ghidra's terms: what the parser declared, made through
// edit's TypeMaker as Ghidra's own parser makes its types (each header's in a category of its file
// name, function definitions in its "functions", a typedef of an anonymous structure naming it,
// each made type resolved replacing one of its path), with the compiler's layouts kept: a structure
// is packed where Ghidra's packing lays it out as the compiler does, and otherwise made not packed
// at the compiler's offsets.

#include <cstddef>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "parser.hh"

namespace geryon::edit {
class TypeMaker;
}

namespace geryon::cparse::c17 {

struct BuildOptions {
  /// Each header's types in a category of its file name (Ghidra's), else the root.
  bool categories_by_header = true;
  /// Function definitions in a "functions" category under their header's (Ghidra's).
  bool functions_category = true;
  /// A structure Ghidra's packing can't lay out as the compiler does is made not packed at the
  /// compiler's offsets; off, it's packed regardless (Ghidra's layout).
  bool compiler_layouts = true;
};

/// What the build made.
struct Built {
  std::size_t structures = 0, unions = 0, enums = 0, typedefs = 0, functions = 0;
  /// The structures made not packed at the compiler's offsets, each "path: why".
  std::vector<std::string> laid_out;
  /// Structures left packed although Ghidra's layout differs (compiler_layouts off, or a union
  /// Ghidra can't lay out so), each "path: why".
  std::vector<std::string> differ;
  /// What couldn't be made as declared, each "path: why".
  std::vector<std::string> problems;
};

/// The unit's types made in the archive or program the maker edits, in the order the parse met
/// them, inside the caller's step. `files` are the preprocessor's (the categories' names); `target`
/// the layouts the parser had. Fails only where the store does.
[[nodiscard]] Result<Built> build_types(edit::TypeMaker& maker, const Unit& unit, const std::vector<std::string>& files, const Target& target,
                                        const BuildOptions& options);

/// A header's category name: its path's file name, as Ghidra's parser takes it from a #line.
[[nodiscard]] std::string header_name(std::string_view path);

}  // namespace geryon::cparse::c17
