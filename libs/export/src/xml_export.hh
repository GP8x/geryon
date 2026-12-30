#pragma once

// Ghidra's XML export: what File > Export > XML writes (ProgramXmlMgr), the same
// byte for byte, with the memory's bytes in a .bytes file beside it.

#include "geryon/export/export.hh"

namespace geryon::exporting::detail {

[[nodiscard]] Result<Report> xml_export(const Source& source, const Request& request);

}  // namespace geryon::exporting::detail
