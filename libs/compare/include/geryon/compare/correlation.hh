#pragma once

// Comparison: which instructions of one function are which of another's. A port of
// Ghidra 12.2's HashedFunctionAddressCorrelation: n-grams of mnemonics within basic blocks,
// matched where a hash is unique on both sides, then told apart by matched parents, children,
// bytes and the order among siblings, the matched blocks' hashes mixed into what's left.

#include <functional>
#include <map>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Function;
}

namespace geryon::compare {

/// One side: a function and the listing it's in (each side may be another program's).
struct Side {
  listing::ListingModel* model = nullptr;
  const program::Function* function = nullptr;
};

/// What the correlation found.
struct Correlation {
  std::map<program::Address, program::Address> a_to_b;  ///< srcToDest: an instruction of A, its partner in B
  std::map<program::Address, program::Address> b_to_a;  ///< destToSrc
  int total_a = 0, total_b = 0;      ///< instructions in each function's body
  int matched_a = 0, matched_b = 0;
  std::vector<program::Address> unmatched_a, unmatched_b;  ///< in block order, then address order
};

/// HashedFunctionAddressCorrelation of `a` (the left, Ghidra's source) and `b`. `stop`, asked now
/// and then, gives up with Errc::Canceled.
[[nodiscard]] Result<Correlation> correlate(const Side& a, const Side& b, const std::function<bool()>& stop = {});

}  // namespace geryon::compare
