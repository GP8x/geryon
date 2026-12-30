#pragma once

// DWARFImporter.performImport: the types, then the functions and variables, the types moved into a
// category per source file, and the line tables made the program's source map, as Ghidra 12.2
// imports a program's DWARF.

#include "geryon/base/error.hh"
#include "program.hh"
#include "types.hh"

namespace geryon::analysis {
class Manager;
}

namespace geryon::analysis::dwarf {

/// performImport. What Java would have logged goes to `types.messages()`.
[[nodiscard]] Result<void> perform_import(DwarfProgram& program, TypeManager& types, Manager& manager);

/// SourceFileUtils.normalizeDwarfPath: a line table's path made absolute, relative ones under
/// `/<base_dir>` (with `_<n>` for each `..` that climbs above it). Java's IllegalArgumentException
/// where the path isn't one.
[[nodiscard]] Result<std::string> normalize_dwarf_path(std::string path, const std::string& base_dir);

}  // namespace geryon::analysis::dwarf
