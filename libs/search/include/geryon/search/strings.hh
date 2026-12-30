#pragma once

// String candidates for the Strings panel: what Ghidra's String Search and Encoded Strings
// find, each with its status against what's defined, and what Make String makes of them.

#include <cstddef>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/search/search.hh"
#include "geryon/search/string_model.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::search {

struct StringQuery {
  int min_length = 5;  ///< characters, the terminator not counted; 2 or more
  int alignment = 1;   ///< of a string's start, in bytes
  bool null_terminated = true;
  /// Ghidra's String Search: printable ASCII (and tab, CR, LF) in 1-, 2- and 4-byte units, in the
  /// program's byte order.
  bool ascii = true;
  /// Other charsets (Encoded Strings): each one's runs of printable characters that
  /// ASCII doesn't find, a charset at a time.
  std::vector<std::string> charsets;
  /// Pascal Strings (PascalStringSearcher in place of StringSearcher): ASCII runs in 1-byte
  /// units, and 2-byte ones where the program's wchar_t is 2 bytes, that a 1- or 2-byte length
  /// before or at their start counts; made as PascalString255, PascalString or PascalUnicode.
  /// `null_terminated` doesn't apply to them.
  bool pascal = false;
  /// The word model: each match's `word` says whether it takes the string for text (Is Word);
  /// with `words_only`, only those come back.
  std::shared_ptr<const StringModel> words;
  bool words_only = false;
  /// Encoded Strings' options, for the charsets: each run between NULs in what's undefined, from
  /// a start aligned to its characters (`align_start`, the data organization's), cut short at
  /// the next address referred to (`break_on_ref`), then filtered: codec errors, control
  /// characters other than tab, CR and LF, a script it must have (Java's UnicodeScript name;
  /// empty for none) and the others it may (Latin, Common, every other), and with `valid` a
  /// trigram model's verdict. A charset's run that's all ASCII is left to String Search's (`ascii`).
  bool align_start = true, break_on_ref = true;
  bool exclude_codec_errors = true, exclude_control = true;
  std::string required_script;
  bool allow_latin = true, allow_common = true, allow_other = true;
  std::shared_ptr<const TrigramModel> valid;
  bool require_valid = false;
  /// Which candidates come back: a defined string found again, one not defined, one overlapping
  /// a defined string, one starting inside code or other data.
  bool defined = false, undefined = true, partial = true, conflicts = true;
};

/// A candidate's status (Ghidra's StringTableModel Defined column).
enum class StringStatus { Defined, Undefined, Partial, Conflict };
[[nodiscard]] std::string_view status_name(StringStatus status);

/// StringInfo.fromString: a string's scripts (UnicodeScript.of, UNKNOWN left out), and whether it
/// has a codec error (U+FFFD or a code point of no script) or a non-standard control character
/// (below a space other than tab, CR and LF, or one Java doesn't define).
struct StringInfo {
  std::vector<std::string> scripts;  ///< by name
  bool codec_error = false, control = false;
};
[[nodiscard]] StringInfo string_info(std::u32string_view text);

/// EncodedStringsFilterStats: of the charsets' strings, how many each filter left out, in the
/// order they're tried, and how many strings had each script.
struct EncodedStats {
  std::size_t total = 0, length = 0, codec_errors = 0, control = 0, required_script = 0, other_scripts = 0, latin = 0, common = 0, invalid = 0;
  std::map<std::string, std::size_t> scripts;
  [[nodiscard]] std::size_t excluded() const { return length + codec_errors + control + required_script + other_scripts + latin + common + invalid; }
};
/// A find_strings search's stats so far; null for another search.
[[nodiscard]] const EncodedStats* encoded_stats(const Search& search);

/// A Strings search over the scope's initialized memory, in address order. A match is a string:
/// its length in bytes (with its terminator), its text decoded, its field the type it would be
/// made as ("string", "unicode", "unicode32", a Pascal type, or a charset's name), its value its
/// StringStatus, and with a word model, its `word`.
[[nodiscard]] Result<std::unique_ptr<Search>> find_strings(listing::ListingModel& model, const StringQuery& query, const Scope& scope, std::size_t max);

}  // namespace geryon::search
