#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace geryon::edit::detail {

/// One entry of a comment's history (StringDiff): text put in at `start`, text taken out from
/// `start` to `end`, or everything replaced, with both -1. Positions count UTF-16 units.
struct CommentDiff {
  int start = -1;
  int end = -1;
  bool has_text = false;
  std::string text;
};

/// StringDiffUtils.getLineDiffs: how to get from `to` back to `from`, a line at a time for long
/// comments. Short ones are kept whole.
[[nodiscard]] std::vector<CommentDiff> line_diffs(std::string_view to, std::string_view from);

}  // namespace geryon::edit::detail
