#pragma once

// The listing's field options as settings: each of Ghidra's Listing Fields options, or an
// entry of one of its custom options, a setting of Geryon's at user, project and program scope,
// by field ("listing.address.show_block_name"), its ghidra_option naming what it is in Ghidra
// ("Address Field.Address Display Options/ShowBlockName"). The program's document applies them to
// its listing as they're set.

#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::ui {

struct ListingOption {
  enum class Kind : std::uint8_t { Bool, Int, Text, Choice };
  std::string_view key;     ///< "listing.xrefs.max"
  std::string_view ghidra;  ///< "XREFs Field.Maximum Number of XREFs to Display", or "Option/Entry"
  Kind kind = Kind::Bool;
  std::string_view fallback;  ///< the CodeBrowser's default, as the setting has it
  /// A choice's values: Geryon's (the setting's) and Ghidra's.
  std::vector<std::pair<std::string_view, std::string_view>> choices = {};
  bool advanced = false;
  std::string_view doc = {};
  int min = 0, max = 0;  ///< an Int's bounds; both 0 for none
};

/// Every listing option there's a setting for, in Ghidra's order.
[[nodiscard]] const std::vector<ListingOption>& listing_options();
/// Registers them (category "Listing Fields").
[[nodiscard]] Result<void> register_listing_options(settings::Registry& registry);
/// The settings of a listing field, by the field's name ("Operands", "EOL Comment"): their keys'
/// prefix ("listing.operands."), for Field Settings…; "listing." for a field with none of its own.
[[nodiscard]] std::string_view listing_field_settings(std::string_view field);
/// What an option is set to, as Ghidra's options write it ("true", "8", "hex"), where the program
/// in `context` resolves it.
[[nodiscard]] std::string listing_option_value(const ListingOption& option, const settings::Store& store, const settings::Context& context);

}  // namespace geryon::ui
