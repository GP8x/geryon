#pragma once

// Which charset some bytes are in (the charset picker): the bytes read in each candidate charset
// and ranked by how readable each reading is, side by side as hex editors' "decode as" panes show
// them. Geryon's own heuristic: Ghidra's Charsets dialog lists only what each charset can encode.

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace geryon::search {

/// One charset's reading of the bytes, and why it scores as it does. Every share runs from 0 to 1.
struct CharsetReading {
  std::string charset;
  std::string text;                  ///< as UTF-8, U+FFFD where bytes don't decode; trailing NULs dropped
  std::size_t characters = 0;        ///< in `text`
  std::size_t unreadable = 0;        ///< U+FFFD, code points Java doesn't define, controls other than tab, CR and LF
  std::vector<std::string> scripts;  ///< the letters' scripts (UnicodeScript names), the most used first
  double readable = 0;               ///< the characters that aren't unreadable
  double plain = 1;                  ///< the characters that aren't symbols past ASCII text has few of (box drawing, maths, ©)
  double script = 1;                 ///< the letters in the main script
  double words = 1;                  ///< the letters in words that look like words: no case flip as in "оПХБЕР", no symbol between letters
  double own_bytes = 1;              ///< the bytes that aren't another encoding's: ASCII read two or four at a time, UTF-8 read one at a time
  /// Its Cyrillic, Greek, Arabic and Hebrew letters that are among those their main language uses
  /// most, and a CJK charset's characters that are in the block it keeps its most used ones in
  /// (1 with none of either): what tells apart readings that are each well formed in their script.
  double common = 1;
  double score = 0;                  ///< readable × plain × script × own_bytes × (3 + words) / 4 × (1 + common) / 2
};

/// The bytes read in each charset (UTF-16 and UTF-32 in `big_endian` order where the name doesn't
/// say), best first; equal scores keep the order given.
[[nodiscard]] std::vector<CharsetReading> rank_charsets(std::span<const std::uint8_t> bytes, const std::vector<std::string>& charsets, bool big_endian);

}  // namespace geryon::search
