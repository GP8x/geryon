#pragma once

// Comparison: two functions' instructions side by side, a row each, as the Compare
// tab's listing view and the CLI show them. Rows follow A's instructions in address order, each
// matched one with its partner beside it (the correlation's), and B's unmatched instructions
// where they fall between B's matched ones. A matched pair differs as Ghidra's ListingDiff says
// two code units differ: the mnemonic, the operand count, or an operand's registers, constants
// or addresses, each of the last two ignorable; the bytes are a difference of their own.

#include <functional>
#include <optional>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compare/correlation.hh"
#include "geryon/program/address.hh"

namespace geryon::compare {

struct DiffOptions {
  bool ignore_bytes = false;      ///< compare.listing.ignore_bytes
  bool ignore_constants = false;  ///< compare.listing.ignore_constants: scalars and addresses
  bool ignore_registers = false;  ///< compare.listing.ignore_registers: of the same width
};

struct DiffRow {
  enum class Status { Same, Changed, OnlyA, OnlyB };
  std::optional<program::Address> a, b;
  Status status = Status::Same;
  bool bytes_differ = false;  ///< a matched pair whose bytes differ (unless ignored)
};

struct FunctionDiff {
  Correlation correlation;
  std::vector<DiffRow> rows;
  int same = 0, changed = 0, only_a = 0, only_b = 0;
  /// Matched instructions over all of both functions' instructions, 0 to 1.
  [[nodiscard]] double similarity() const;
};

/// The rows of `a` and `b` compared; `stop` as correlate's.
[[nodiscard]] Result<FunctionDiff> diff_functions(const Side& a, const Side& b, const DiffOptions& options = {}, const std::function<bool()>& stop = {});

}  // namespace geryon::compare
