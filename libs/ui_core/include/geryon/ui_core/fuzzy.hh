#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace geryon::ui {

/// A match of what was typed in a text: higher scores are better; `positions` are the matched
/// bytes of the text.
struct FuzzyMatch {
  /// How it was found, the worst first. A better one always scores higher.
  enum class Fit : std::uint8_t {
    Loose,    ///< its letters strewn through the text: worth showing only when nothing fits better
    Letters,  ///< the beginnings of words, in order ("cp" in Command Palette)
    Inside,   ///< all together, inside a word
    Word,     ///< all together, from a word's start
    Start,    ///< the text starts with it, or a name's own part does (own_part())
    Whole,    ///< it's the whole text, or a name's own part
  };
  Fit fit = Fit::Letters;
  int score = 0;
  std::vector<int> positions;
};

/// Matches `pattern`'s characters in order anywhere in `text`, ignoring ASCII case, as every list
/// that is searched by typing does (Go to anything, the quick picks, the Assistant's @ list): the
/// whole name first, then what starts with it, then a match at a word's start, then one inside a
/// word, then letters that begin words. Within one of those, an early match in a short text comes
/// first. Words start after a space or punctuation, or at a lower-to-upper change. Spaces in the
/// pattern are ignored. No match: nullopt. An empty pattern matches everything with score 0.
[[nodiscard]] std::optional<FuzzyMatch> fuzzy_match(std::string_view pattern, std::string_view text);

/// Where a name's own part starts: after its last "::" outside a template's or a function's
/// brackets ("push_back" in std::vector<zoo::Animal*>::push_back). 0 for a name with no namespace.
[[nodiscard]] std::size_t own_part(std::string_view name);

}  // namespace geryon::ui
