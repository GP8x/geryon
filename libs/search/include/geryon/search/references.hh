#pragma once

// The Search panel's References to mode: where memory holds a pointer to a place, or a
// 32-bit offset from the image base to it (a PE RVA), whether or not a reference is stored there
// (FindPossibleReferencesPlugin, with image-relative values added).

#include <cstddef>
#include <cstdint>
#include <memory>

#include "geryon/base/error.hh"
#include "geryon/program/address_set.hh"
#include "geryon/search/search.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::search {

struct ReferenceQuery {
  /// What's pointed to: an address, a code unit's addresses, a selection.
  program::AddressSet targets;
  /// Only from addresses that are a multiple of this; 0 is the language's instruction alignment.
  std::uint64_t alignment = 0;
  bool pointers = true;
  /// 32-bit offsets from the image base (Ghidra's ibo32).
  bool image_relative = false;
};

/// A References to search over the scope's memory: every aligned address read as a pointer the
/// size of the targets' space, in the program's byte order (and as a 32-bit image-base offset).
/// A match is where the value is; its `to` what it points to, its value 1 when a reference from
/// there to there is stored already, its field "Pointer" or "Image-relative".
[[nodiscard]] Result<std::unique_ptr<Search>> find_references(const listing::ListingModel& model, const ReferenceQuery& query, const Scope& scope,
                                                              std::size_t max);

}  // namespace geryon::search
