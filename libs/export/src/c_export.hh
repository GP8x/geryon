#pragma once

// C export: every function decompiled, in a .c, with a .h beside it of the program's
// types and equates, what the decompiler writes that C doesn't define, and the functions'
// prototypes. Geryon's own layout rather than Ghidra's CppExporter's file.

#include "geryon/export/export.hh"

namespace geryon::exporting::detail {

[[nodiscard]] Result<Report> c_export(const Source& source, const Request& request);

}  // namespace geryon::exporting::detail
