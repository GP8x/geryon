#pragma once

// The Search panel's Bytes mode: Ghidra's memory search, its formats and filters, with hex
// read as bytes as written and a Value format for numbers.

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/search/search.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::search {

enum class ByteFormat {
  Hex,     ///< bytes as written, "?" or "." for any nibble, [bits] for a byte with masked bits
  Binary,  ///< a byte a group, up to eight bits, "x", "?" or "." for any bit
  Value,   ///< integers of a size, signed or unsigned, in an endianness
  Float,
  Double,
  String,  ///< text in a charset
  Regex,   ///< a regular expression over the bytes, each byte a Latin-1 character
};
[[nodiscard]] std::string_view format_name(ByteFormat format);
[[nodiscard]] std::optional<ByteFormat> format_named(std::string_view name);

/// What a Bytes search looks for.
struct ByteQuery {
  ByteFormat format = ByteFormat::Hex;
  std::string text;
  int size = 4;            ///< Value: 1 to 8, or 16, bytes
  bool is_signed = true;   ///< Value
  /// Value, Float, Double, UTF-16 and UTF-32: big-endian; the program's when unset.
  std::optional<bool> big_endian;
  std::string charset = "US-ASCII";  ///< String: any of program::charset_names()
  bool case_sensitive = false;       ///< String and Regex; folding is of ASCII letters only
  bool escapes = false;              ///< String: \n, \t, \xHH, \uHHHH …
  /// Only matches whose address is a multiple of this (in its space, as Ghidra's alignment).
  std::uint64_t alignment = 1;
  /// Only matches whose first byte is in an instruction, defined data, or undefined bytes.
  bool instructions = true, defined_data = true, undefined_data = true;
};

/// A query read into what's looked for: each byte a value and a mask (a byte matches where
/// (memory & mask) == value), or a regular expression.
struct BytePattern {
  std::vector<std::uint8_t> value, mask;
  std::string regex;  ///< a Regex query's expression
  bool case_sensitive = true;

  [[nodiscard]] bool is_regex() const { return value.empty(); }
  /// The bytes as the preview shows them: "48 8b .. 24", a byte with masked bits as [0100..11],
  /// a regular expression as itself.
  [[nodiscard]] std::string text() const;
};

/// Reads a query. Fails with Errc::InvalidArgument for text that's fine so far but can't be
/// searched yet ("-", "1e"), and Errc::Parse for text that's wrong, each saying why.
[[nodiscard]] Result<BytePattern> parse(const ByteQuery& query, bool program_big_endian);

/// A match's bytes as its query's format reads them: Value's numbers ("-1, 5"), Float's and
/// Double's as Java writes them, String's text in its charset, Regex's as Latin-1; empty for Hex
/// and Binary.
[[nodiscard]] std::string match_value(const ByteQuery& query, std::span<const std::uint8_t> bytes, bool program_big_endian);

/// Java's Double.toString (JDK 19 on): what Float and Double show.
[[nodiscard]] std::string java_double(double value);

/// A Bytes search over the scope. `model` is what the code-unit filters read; without one they
/// must all be on. Stops after `max` matches, saying whether there were more.
[[nodiscard]] Result<std::unique_ptr<Search>> find_bytes(const program::Program& program, const listing::ListingModel* model, const ByteQuery& query,
                                                         const Scope& scope, std::size_t max);

/// The first match from `from` on, or the last one at or before it (Ghidra's Next and Previous:
/// from the address itself, no wrap), with the query's filters.
[[nodiscard]] Result<std::optional<Match>> find_next(const program::Program& program, const listing::ListingModel* model, const ByteQuery& query,
                                                     const Scope& scope, program::Address from, bool forward);

}  // namespace geryon::search
