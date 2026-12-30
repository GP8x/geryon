#pragma once

// The Search panel's Instructions mode, assembly with wildcards: each line assembled by the
// wildcard assembler into every encoding it has, each a masked byte pattern, and memory searched
// for the lines' encodings one after another. Ghidra's WildcardAssembler is for scripts only
// (FindInstructionWithWildcard); Geryon searches with it.

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/search/bytes.hh"
#include "geryon/search/search.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::search {

/// Lines of assembly, an instruction each, with wildcards in backticks: `Q1` for an operand
/// (`Q1[0x10..0x20]` a number in a range, `Q1/R.X` a register whose name matches), `!Q1` for an
/// operand in any of its forms. Lines with the same wildcard needn't give it the same value.
struct AssemblyQuery {
  std::vector<std::string> lines;
  /// Where the lines are assembled as if at: what a branch target's distance is from. None: the
  /// scope's first address.
  std::optional<program::Address> at;
  /// Only where each line's instruction starts, as disassembled; else in any bytes (code not
  /// disassembled yet).
  bool code_only = false;
};

/// A line's encodings: each its bytes and mask, and its wildcards' values where chosen.
struct LineEncoding {
  BytePattern pattern;
  std::vector<std::pair<std::string, std::string>> choices;
};

/// The lines' encodings, each line's once, in the assembler's order (waiting for the language's
/// wildcard assembler, built once in the process). `stop` set from another thread: it gives up
/// soon after. Fails saying which line doesn't assemble and why.
[[nodiscard]] Result<std::vector<std::vector<LineEncoding>>> assemble_lines(const listing::ListingModel& model, const AssemblyQuery& query,
                                                                            const std::atomic<bool>* stop = nullptr);

/// The search: the lines are assembled on a thread of their own, then memory is looked through,
/// each match where the program's context agrees with the context each encoding needs (an ARM
/// region doesn't match Thumb's). A match is the first line's address; its length runs to the
/// last line's end; its text the instructions there as the listing shows them, or (where they
/// aren't disassembled) the lines with their wildcards' values put in.
[[nodiscard]] Result<std::unique_ptr<Search>> find_assembly(listing::ListingModel& model, const AssemblyQuery& query, const Scope& scope, std::size_t max);

/// A line with its wildcards' values put in where they're chosen: "PUSH `Q1`" with Q1 = RBP is
/// "PUSH RBP".
[[nodiscard]] std::string with_choices(std::string_view line, const std::vector<std::pair<std::string, std::string>>& choices);

}  // namespace geryon::search
