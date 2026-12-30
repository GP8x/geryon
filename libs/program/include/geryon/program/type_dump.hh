#pragma once

#include <cstdio>

#include "geryon/program/data_types.hh"

namespace geryon::program {

/// Writes a data type manager as tools/oracle/java/OracleTypes.java does: an "archive"
/// record (its name and the architecture it names), an "org" record (its data organization),
/// a "category" record for each category reachable from the root, then a "type" record for each
/// type listed(), with what its kind holds (packing and minimum alignment, members with their
/// bit-fields, enum values and comments, a typedef's settings, a function definition's
/// parameters and convention). Records come in path order.
void dump_type_records(const DataTypeManager& types, std::FILE* out);

}  // namespace geryon::program
