#pragma once

#include <cstddef>
#include <cstdint>

#include "geryon/program/address_set.hh"
#include "geryon/ui/table_panel.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::ui {

/// Address tables of a selection (CodeBrowserSelectionPlugin's Create Table From Selection and
/// From Ranges), as Search panel tabs.

/// The code units of `set`: address, label, the code unit, its bytes and function; at most
/// `most`, `left_out` saying how many more there were.
[[nodiscard]] TableRows selection_unit_rows(listing::ListingModel& model, const program::AddressSet& set, std::size_t most, std::size_t& left_out);
/// Its ranges at least `min_length` long: start, end, length, whether every byte is the same,
/// references to the start and from the range's code units, the block and the first code unit.
[[nodiscard]] TableRows selection_range_rows(listing::ListingModel& model, const program::AddressSet& set, std::uint64_t min_length, std::size_t most,
                                             std::size_t& left_out);

}  // namespace geryon::ui
