#pragma once

// Search and replace: what a find-and-replace over the program's names and comments
// would change, a row a thing, each with the ChangeSet items that make the change, checked for
// conflicts before anything is applied (SearchAndReplacePlugin's kinds and rules).

#include <cstddef>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/program/address.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::changeset {

/// What's searched, Ghidra's SearchType kinds (alphabetical, as its dialog lists them).
enum class ReplaceKind {
  Classes,
  Comments,
  DatatypeCategories,
  DatatypeComments,
  DatatypeFields,
  Datatypes,
  EnumValues,
  Functions,
  Labels,
  LocalVariables,
  MemoryBlocks,
  Namespaces,
  Parameters,
  ProgramTrees,
};
[[nodiscard]] std::string_view replace_kind_name(ReplaceKind kind);
[[nodiscard]] std::optional<ReplaceKind> replace_kind_named(std::string_view name);
[[nodiscard]] const std::vector<ReplaceKind>& all_replace_kinds();

struct ReplaceQuery {
  std::string find, replace;  ///< both trimmed, as Ghidra trims them
  /// A regular expression, its groups $1 and ${name} in the replacement; otherwise both are text
  /// as it is (Ghidra still reads $ and \ in a literal replacement, and fails on them).
  bool regex = false;
  bool case_sensitive = false;
  /// Not inside a longer word (Ghidra's \b, which its help calls "whole name").
  bool whole_word = false;
  std::set<ReplaceKind> kinds;
};

struct ReplaceRow {
  ReplaceKind kind = ReplaceKind::Labels;
  std::string type;    ///< Ghidra's Type column: "Label", "Function", "Datatype", "Field Name" …
  std::string action;  ///< "Rename" or "Update"
  std::string original, preview;
  std::string path;  ///< where it is: a namespace, a category, a type, a tree path
  std::optional<program::Address> address;
  enum class Status { Ok, Warning, Error };
  Status status = Status::Ok;
  std::string message;  ///< why it's a warning or an error
  /// What makes the change; none for an error.
  std::vector<Item> items;
};

/// Every replacement over the kinds asked for, kind by kind in that order, each kind's in its own
/// order (symbols by id, types as the Data Types panel sorts them, comments and blocks by address),
/// at most `max` (with `more` saying there were others). A row whose change would fail (a name
/// that's taken where names are unique, an invalid name, a built-in type) is an error; a name
/// shared where sharing is allowed (labels, functions) a warning; two rows giving the same name
/// where it must be unique, each an error.
struct Replacements {
  std::vector<ReplaceRow> rows;
  bool more = false;
};
[[nodiscard]] Result<Replacements> find_replacements(listing::ListingModel& model, const ReplaceQuery& query, std::size_t max);

/// The rows that aren't errors, as one ChangeSet labeled `label`.
[[nodiscard]] ChangeSet replacement_changeset(const std::vector<ReplaceRow>& rows, std::string label);

}  // namespace geryon::changeset
