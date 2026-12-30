#pragma once

// Program Diff's Apply: ProgramMergeManager.merge, with ProgramMerge, SymbolMerge
// and FunctionMerge behind it, writing what the other program has where the two differ, kind by
// kind as the apply settings say. The changeset op diff_apply runs it.

#include <cstdint>
#include <functional>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/diff/program_diff.hh"
#include "geryon/program/address_set.hh"

namespace geryon::edit {
class Editor;
}
namespace geryon::listing {
class ListingModel;
}

namespace geryon::changeset::detail {

/// ProgramMergeFilter's IGNORE, REPLACE and MERGE.
enum class MergeChoice : std::uint8_t { Ignore, Replace, Merge };

/// ProgramMergeFilter's settings, as the Diff window's Apply Settings give them (their defaults
/// DiffApplySettingsOptionManager's).
struct MergeChoices {
  MergeChoice program_context = MergeChoice::Replace;
  MergeChoice bytes = MergeChoice::Replace;
  MergeChoice code_units = MergeChoice::Replace;  ///< INSTRUCTIONS and DATA
  MergeChoice references = MergeChoice::Replace;
  MergeChoice plate_comments = MergeChoice::Merge;
  MergeChoice pre_comments = MergeChoice::Merge;
  MergeChoice eol_comments = MergeChoice::Merge;
  MergeChoice repeatable_comments = MergeChoice::Merge;
  MergeChoice post_comments = MergeChoice::Merge;
  MergeChoice labels = MergeChoice::Merge;  ///< SYMBOLS
  bool primary_label = true;                ///< PRIMARY_SYMBOL: "Merge & Set Primary"
  MergeChoice bookmarks = MergeChoice::Replace;
  MergeChoice properties = MergeChoice::Replace;
  MergeChoice functions = MergeChoice::Replace;
  MergeChoice function_tags = MergeChoice::Merge;
  MergeChoice source_map = MergeChoice::Ignore;
};

/// A part of the merge run as a step of its own, joined to the item's, after which the result's
/// model is brought up to date: what comes next reads what it did.
using MergeStep = std::function<Result<void>(const std::function<Result<void>()>& body)>;

/// ProgramMergeManager.merge(p1MergeSet, filter): `origin`'s where `result` differs from it, the
/// differences `diff` found (result as a, origin as b), within `merge_set` (result's addresses).
/// Gives Ghidra's error and information messages, together, empty where there are none.
[[nodiscard]] Result<std::string> merge_differences(edit::Editor& editor, listing::ListingModel& result, listing::ListingModel& origin,
                                                    const diff::AddressMap& map, const diff::ProgramDiff& diff, const program::AddressSet& merge_set,
                                                    const MergeChoices& choices, const MergeStep& step);

}  // namespace geryon::changeset::detail
