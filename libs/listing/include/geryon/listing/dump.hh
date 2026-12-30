#pragma once

#include <cstdio>

namespace geryon::listing {

class ListingModel;

/// Writes every layout in address order as the oracle's "layout" records
/// (tools/oracle/java/OracleListing.java): {"t":"layout","a":…,"f":[[field, row, x, width,
/// text], …]}. Returns the number of layouts written. `extended` lays them out as
/// fields-check.py's oracle does, which changes the model's formats and opens its data.
long dump_layouts(ListingModel& model, std::FILE* out, bool extended = false);

}  // namespace geryon::listing
