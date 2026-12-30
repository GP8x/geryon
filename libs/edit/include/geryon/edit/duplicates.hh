#pragma once

// The Duplicates view's engine: a manager's types that have copies (the
// .conflict names Ghidra gives a type whose place was taken, and by a setting the same name in
// other categories), whether each copy is equivalent to the first, and what a merge keeps.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/data_types.hh"

namespace geryon::edit {

class Editor;

/// A type and its copies.
struct DuplicateGroup {
  std::string name;                ///< the name without its .conflict suffix
  std::vector<std::int64_t> types;  ///< the one of that very name first where there is one, then by path
  std::vector<bool> equivalent;     ///< by type: equivalent to the first (DataTypeDB.isEquivalent)
  [[nodiscard]] bool all_equivalent() const;
};

/// The groups of copies among the types under `category` ("/" for all): the .conflict names of a
/// name in a category, and with `across_categories` every type of that name wherever it is.
/// Built-ins, pointers and arrays aren't copies of anything here.
[[nodiscard]] Result<std::vector<DuplicateGroup>> find_duplicates(Editor& ed, const std::string& category, bool across_categories);

/// What the type kept takes from the others before they go: a member's name where its own is a
/// default (none), and its comment where it has none, from another's member at the same offset
/// and of the same length (a union's: the same ordinal and length).
struct MemberText {
  int ordinal = 0;
  std::optional<std::string> name, comment;  ///< none: left as it is
};
[[nodiscard]] Result<std::vector<MemberText>> names_to_take(Editor& ed, std::int64_t kept, const std::vector<std::int64_t>& others);

/// The plain name a .conflict type kept by a merge takes: its name without the suffix, when the
/// type of that name in its category is one of `others` (so the merge frees the name).
[[nodiscard]] std::optional<std::string> plain_name_after_merge(const program::DataTypeManager& types, std::int64_t kept,
                                                                const std::vector<std::int64_t>& others);

/// A type's copies in a manager: its .conflict copies (or the type they're copies of) in its
/// category, by id, the type itself left out.
[[nodiscard]] std::vector<std::int64_t> conflict_copies(const program::DataTypeManager& types, std::int64_t id);
/// The same type in another manager, by its universal id and kind; none if it isn't there.
[[nodiscard]] std::optional<std::int64_t> same_type_in(const program::DataTypeManager& types, std::int64_t universal_id, program::TypeKind kind);

}  // namespace geryon::edit
