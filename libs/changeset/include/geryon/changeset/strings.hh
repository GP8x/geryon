#pragma once

// Make String on the Strings panel's candidates, as ChangeSet items.

#include <string>
#include <vector>

#include "geryon/changeset/changeset.hh"
#include "geryon/search/search.hh"

namespace geryon::changeset {

/// Make String's options (StringTableProvider's): characters to skip, the search's alignment,
/// and MakeStringsTask's flags.
struct MakeStringOptions {
  int offset = 0;
  int alignment = 1;
  bool auto_label = false, alignment_nulls = false, truncate = false;
  bool char_array = false;  ///< Make Char Array
};

/// Make String on string candidates (search::find_strings' matches): String Search's, ASCII and
/// Pascal, each a make_string (MakeStringsTask); a charset's as Encoded Strings makes them, a
/// `string` with that "charset" setting (or the charset's own type), conflicting undefined data
/// cleared.
[[nodiscard]] ChangeSet make_strings(const std::vector<search::Match>& candidates, std::string label, const MakeStringOptions& options = {});

}  // namespace geryon::changeset
