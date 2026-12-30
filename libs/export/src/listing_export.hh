#pragma once

// The listing as it shows, as text or HTML.

#include "common.hh"
#include "geryon/export/export.hh"

namespace geryon::exporting::detail {

[[nodiscard]] Result<Report> listing_export(const Source& s, const Request& r, bool html);

}  // namespace geryon::exporting::detail
