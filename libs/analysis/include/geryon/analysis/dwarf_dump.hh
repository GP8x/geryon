#pragma once

// What Geryon's DWARF reading makes of a program, as text to set beside Ghidra's (the oracle's
// DWARF probes): one line per DIE aggregate.

#include <cstdio>
#include <string_view>

#include "geryon/program/program.hh"

namespace geryon::edit {
class Editor;
}
namespace geryon::analysis {
class Manager;
}

namespace geryon::analysis {

/// `what` is "names": each aggregate's offset, tag, DWARFProgram.getName's category path (its
/// parts' slashes escaped as CategoryPath escapes them) and original name ("null" for none).
/// 0 when it's written; 1 with the error on `out` where the DWARF can't be read.
int dump_dwarf(const program::Program& program, std::string_view what, std::FILE* out);

/// DWARFDataTypeManager.importAllDataTypes in `editor`'s program, each type DIE a step of its
/// own, then each DIE offset's type path written to `out` ("%llx %s", by offset), and what Java
/// would have logged to `log`. 0 when it's done; 1 with the error on `out` otherwise.
int import_dwarf_types(edit::Editor& editor, const program::Program& program, std::FILE* out, std::FILE* log);

/// DWARFImporter.performImport through `manager`'s steps, with the default import options, then
/// what Java would have logged written to `log`. 0 when it's done; 1 with the error on `out`.
int import_dwarf(Manager& manager, std::FILE* out, std::FILE* log);

}  // namespace geryon::analysis
