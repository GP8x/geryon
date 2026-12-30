#pragma once

#include <string_view>

#include "geryon/search/text.hh"
#include "regex.hh"

namespace geryon::search::detail {

/// A text pattern as a regular expression over UTF-8 lines. `whole_glob`: a glob is the whole text.
[[nodiscard]] Result<Regex> compile_text(std::string_view text, TextMatch match, bool case_sensitive, bool whole_word, bool whole_glob);

}  // namespace geryon::search::detail
