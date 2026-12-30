#pragma once

#include <cstdio>
#include <string>
#include <vector>

#include "geryon/db/database.hh"

namespace geryon::db {

struct DumpOptions {
  bool records = true;       ///< false: the header and table entries only
  bool full_binary = false;  ///< hex every binary value; by default those over 64 bytes are hashed
  std::vector<std::string> tables;  ///< only tables with these names (indexes included); empty: all
  bool chained = true;  ///< list every chained buffer (id, length, SHA-256); skipped with `tables`
};

/// Writes `db` as JSON lines, the format shared with the Java oracle
/// (tools/oracle/db/README.md). A table that fails to read gets an "error" line and the
/// dump goes on. Returns the number of error lines written.
int dump_jsonl(const Database& db, std::FILE* out, const DumpOptions& options);

/// True if `bytes` is well-formed UTF-8 (no overlongs, surrogates or values past U+10FFFF),
/// the same test Java's strict UTF-8 decoder applies.
[[nodiscard]] bool is_valid_utf8(std::string_view bytes);

}  // namespace geryon::db
