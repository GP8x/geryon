#pragma once

#include <cstdio>
#include <set>
#include <string>

#include "geryon/program/data.hh"
#include "geryon/program/program.hh"

namespace geryon::program {

struct DumpOptions {
  std::string phase = "analyzed";  ///< the program record's phase ("import", "analyzed" or "reopen")
  /// Record kinds to write; empty: every kind Geryon reads so far.
  std::set<std::string> kinds;
  /// Names for well-known GUIDs in data values (from the Ghidra install); none: unnamed.
  const GuidNames* guid_names = nullptr;
  /// The label history too ("labelhist"), which only Add to Program's snapshots have.
  bool label_history = false;
};

/// Writes a program in the oracle's canonical JSON lines (tools/oracle/README.md), section
/// by section in the oracle's order. A section that fails gets an "error" record and the
/// dump goes on. Returns the number of error records.
int dump_jsonl(const Program& program, std::FILE* out, const DumpOptions& options = {});

/// The record kinds dump_jsonl() writes so far.
[[nodiscard]] const std::set<std::string>& implemented_kinds();

}  // namespace geryon::program
