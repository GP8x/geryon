#pragma once

// The Search panel's Scalars mode: constants in instructions' operands and in data,
// ScalarSearchPlugin's.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/search/search.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::search {

/// What a Scalars search looks for: values and ranges. A scalar matches when its signed or its
/// unsigned reading is one of them (Ghidra reads each one way only, so -1 misses an unsigned
/// 0xffffffff, and its default range drops unsigned 32-bit values from 0x80000000).
struct ScalarQuery {
  /// Inclusive ranges, a value a range of one; wide enough for both readings of 64 bits.
  __extension__ typedef __int128 Wide;
  std::vector<std::pair<Wide, Wide>> ranges;
  bool instructions = true, data = true;
  /// Operands with a reference are skipped, as Ghidra skips them (most of them are addresses).
  bool include_referenced = false;
};

/// "0x1000", "-1", "0x10..0xff", "1, 2, 0x40": values, decimal or hex, and ranges, by commas.
[[nodiscard]] Result<ScalarQuery> parse_scalars(std::string_view text);

/// A Scalars search over the scope, in address order: each operand's scalars (an operand a row a
/// scalar), and each data item's own or its leaf components'. A match's value, bits and sign are
/// the scalar's; its text the code unit as the listing shows it; its field "Operand N" (which
/// operand) or "Data".
[[nodiscard]] Result<std::unique_ptr<Search>> find_scalars(listing::ListingModel& model, const ScalarQuery& query, const Scope& scope, std::size_t max);

}  // namespace geryon::search
