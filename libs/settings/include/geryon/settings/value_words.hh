#pragma once

#include <string>
#include <string_view>

#include "geryon/settings/spec.hh"

namespace geryon::settings {

/// The name a choice's value has by a table of its own ("cplusplus" is "C++", "alt_click"
/// "Alt+click"); empty for one that reads well as it is.
[[nodiscard]] std::string_view named_choice(std::string_view value);

/// A choice's value as a person reads it: its own name, or its words with a capital and spaces
/// ("single_click" is "Single click").
[[nodiscard]] std::string choice_title(std::string_view value);

/// What a number of `key` counts, as it stands after the number, with the space where there's one
/// (" MiB", " px", "%"); empty if it has no unit.
[[nodiscard]] std::string unit_suffix(std::string_view key);

/// The word for a number of `key` that isn't one: 0 processes is "Automatic", 0 as a limit
/// "No limit". Empty where 0 is a number as any other.
[[nodiscard]] std::string_view zero_word(std::string_view key);

/// How many decimals a number of `spec` shows.
[[nodiscard]] int decimals(const Spec& spec);

/// An item of `spec`'s list as a person reads it: words where the setting declares what its items
/// can be, in enum_values ("sha3_256" is "SHA3-256"), else the item as it is.
[[nodiscard]] std::string item_title(const Spec& spec, std::string_view item);

/// A value as the setting's control shows it: "On", "Alt+click", "64 MiB", "500 ms", "No limit"; a
/// list's items after each other, "None" with none.
[[nodiscard]] std::string value_in_words(const Spec& spec, const Value& value);

}  // namespace geryon::settings
