#pragma once

#include <string>

namespace geryon::cli {

struct ChangeSetArgs {
  std::string input, other, output;
  std::string to = "json";  ///< json, lines or binary
  bool pretty = false;
};

/// `geryon-cli changeset reference`: the op table as Markdown (docs/reference/changeset.md).
int run_changeset_reference();
/// `geryon-cli changeset check`: whether a ChangeSet reads and fits the op table.
int run_changeset_check(const ChangeSetArgs& args);
/// `geryon-cli changeset show`: every item a line.
int run_changeset_show(const ChangeSetArgs& args);
/// `geryon-cli changeset convert`: between JSON, JSON Lines and the binary encoding.
int run_changeset_convert(const ChangeSetArgs& args);
/// `geryon-cli changeset diff`: what one has that the other doesn't, and what changed.
int run_changeset_diff(const ChangeSetArgs& args);

}  // namespace geryon::cli
