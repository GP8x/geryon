#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "geryon/program/address.hh"
#include "geryon/program/provenance.hh"

namespace geryon::listing {

class ListingModel;

/// What a provenance record is about, as the program has it now, which a record's
/// hash is of: a symbol's stored name ("name:<id>"), a function's signature as
/// Function.getPrototypeString has it ("signature", at its entry), a variable's name
/// ("var:<storage>") or type ("vartype:<storage>") at its function's entry, or by its name
/// ("var:@name"), a comment's text
/// ("comment:eol" … "comment:repeatable"), the data type of the data defined there ("data"). None
/// where there's no such thing now.
[[nodiscard]] std::optional<std::string> provenance_content(const ListingModel& model, program::Address at, std::string_view about);

/// What a record's about, as its key: a variable named by its name ("var:@size_word",
/// "vartype:@size_word") as its storage names it now ("var:Stack[-0x10]"); the rest as they are.
/// None where the function at `at` has no stored variable of that name.
[[nodiscard]] std::optional<std::string> resolve_about(const ListingModel& model, program::Address at, std::string_view about);

/// An item's state by its record: AI, reviewed or not, while the item is as the AI left it. None
/// with no record, or one the item has since moved on from (someone edited it: it's theirs).
[[nodiscard]] std::optional<program::Provenance> recorded_provenance(const ListingModel& model, program::Address at, std::string_view about);

/// A variable's record name for its storage ("var:Stack[-0x10]"), and its type's.
[[nodiscard]] std::string about_variable_type(std::string_view storage);

}  // namespace geryon::listing
