#pragma once

// A layout as lines of text in character cells: the listing as it shows, for
// exporting it as text or HTML. Each field starts at the column its Ghidra x gives (6.5 Ghidra
// pixels a character, as the window's listing font measures them), its elements on lines as the
// window lays them out (one line, packed by width, or a line each), a plate's box drawn in '*'s.
// Nothing is clipped: a field running into the next pushes it along by a space, as copying a
// selection does.

#include <string>
#include <vector>

#include "geryon/listing/layout.hh"

namespace geryon::listing {

/// A CodeBrowser character's width in Ghidra pixels, the unit of field widths and positions.
inline constexpr double kGhidraCharWidth = 6.5;

/// A piece of a line: its text, its style and where it leads. Spacing between fields is a piece
/// in the default style.
struct TextPiece {
  std::string text;
  Style style = Style::Default;
  program::Address link;
};
using TextLine = std::vector<TextPiece>;

/// The layout's lines, trailing spaces taken off.
[[nodiscard]] std::vector<TextLine> text_lines(const Layout& layout);
/// A line's text.
[[nodiscard]] std::string line_string(const TextLine& line);
/// Characters in UTF-8 text (code points).
[[nodiscard]] int text_width(std::string_view utf8);

}  // namespace geryon::listing
