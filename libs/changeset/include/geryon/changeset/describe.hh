#pragma once

#include <string>
#include <vector>

#include "geryon/changeset/changeset.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::changeset {

/// One line for an item: the op, what it's about, and what it changes. With a model, what's
/// there now too, so a reader sees before and after.
[[nodiscard]] std::string describe(const Item& item, const program::Program* program = nullptr, const listing::ListingModel* model = nullptr);
/// Every item a line, numbered, under the label and origin.
[[nodiscard]] std::string describe(const ChangeSet& changes, const program::Program* program = nullptr, const listing::ListingModel* model = nullptr);

/// How two ChangeSets differ, items matched by op and what they're about.
struct Difference {
  enum class Kind { Added, Removed, Changed } kind;
  std::size_t before = 0, after = 0;  ///< indexes into each; only the side it's on for Added and Removed
};
[[nodiscard]] std::vector<Difference> diff(const ChangeSet& before, const ChangeSet& after);
/// The differences a line each: + added, - removed, ~ changed.
[[nodiscard]] std::string describe_diff(const ChangeSet& before, const ChangeSet& after);

}  // namespace geryon::changeset
