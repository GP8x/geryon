#pragma once

// Java's java.lang.Character classes for the code points Geryon's emulation of Ghidra
// needs, from tables generated off the JDK (tools/base/UnicodeTables.java), so that
// Geryon applies exactly Java's rules rather than another library's.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::java_char {

/// Character.isLetterOrDigit.
[[nodiscard]] bool is_letter_or_digit(char32_t cp);
/// Character.isUpperCase on a UTF-16 char (false above U+FFFF).
[[nodiscard]] bool is_upper_case(char32_t cp);
/// Character.toLowerCase / toUpperCase on a UTF-16 char (unchanged above U+FFFF).
[[nodiscard]] char32_t to_lower(char32_t cp);
[[nodiscard]] char32_t to_upper(char32_t cp);
/// Character.isJavaIdentifierStart / isJavaIdentifierPart on a UTF-16 char.
[[nodiscard]] bool is_java_identifier_start(char16_t c);
[[nodiscard]] bool is_java_identifier_part(char16_t c);
/// Character.isDefined: assigned in Java's Unicode version.
[[nodiscard]] bool is_defined(char32_t cp);
/// Character.UnicodeScript.of(cp).name(): "LATIN", "HAN", "COMMON", "UNKNOWN" …
[[nodiscard]] std::string_view unicode_script(char32_t cp);
/// Character.isISOControl: U+0000–U+001F and U+007F–U+009F.
[[nodiscard]] constexpr bool is_iso_control(char32_t cp) { return cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f); }
/// Character.isSpaceChar: the space, line and paragraph separators (Zs, Zl, Zp).
[[nodiscard]] constexpr bool is_space_char(char32_t cp) {
  return cp == 0x20 || cp == 0xa0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200a) || cp == 0x2028 || cp == 0x2029 || cp == 0x202f || cp == 0x205f ||
         cp == 0x3000;
}
/// Character.isWhitespace: the separators that don't keep words together, and the ASCII controls
/// that space text (tab to carriage return, and the file to unit separators).
[[nodiscard]] constexpr bool is_whitespace(char32_t cp) {
  if ((cp >= 0x09 && cp <= 0x0d) || (cp >= 0x1c && cp <= 0x1f)) return true;
  return is_space_char(cp) && cp != 0xa0 && cp != 0x2007 && cp != 0x202f;
}
/// StringUtils.isBlank of UTF-8 text: empty, or whitespace throughout.
[[nodiscard]] bool is_blank(std::string_view utf8);
/// String.hashCode of UTF-8 text, over its UTF-16 units.
[[nodiscard]] std::int32_t string_hash(std::string_view utf8);
/// String.length of UTF-8 text: its UTF-16 units.
[[nodiscard]] std::size_t utf16_length(std::string_view utf8);
/// UTF-8 text as a Java String's UTF-16 chars: a code point above U+FFFF as its surrogates, a byte
/// that starts no sequence as U+FFFD.
[[nodiscard]] std::u16string utf16(std::string_view utf8);
/// Character.digit(c, radix) on a UTF-16 char: a decimal digit's value in any of the BMP's scripts,
/// or a Latin letter's (fullwidth too); -1 if it isn't one below `radix`.
[[nodiscard]] int digit(char16_t c, int radix);
/// Integer.parseInt(s, radix) (`wide` false) or Long.parseLong (true): an optional sign, then what
/// digit() takes, in range; none where Java throws NumberFormatException.
[[nodiscard]] std::optional<std::int64_t> parse_integer(std::u16string_view s, int radix, bool wide);

/// A BigInteger: its sign and magnitude (big-endian, no leading zero bytes; empty for zero).
struct BigInteger {
  bool negative = false;
  std::vector<std::uint8_t> magnitude;
  /// More than parse_big_integer's `max_bytes` long: the magnitude isn't kept.
  bool huge = false;
};
/// new BigInteger(s, radix): an optional sign at the start alone, then one or more of what digit()
/// takes; none where Java throws NumberFormatException. A magnitude longer than `max_bytes` is
/// only flagged.
[[nodiscard]] std::optional<BigInteger> parse_big_integer(std::u16string_view s, int radix, std::size_t max_bytes = 64);
/// Double.parseDouble: trimmed of chars up to U+0020 at both ends, an optional sign, then NaN,
/// Infinity, a decimal (ASCII digits, a point, an exponent) or a hex float (0x…p…), with an
/// optional f, F, d or D; rounded to nearest. None where Java throws NumberFormatException.
[[nodiscard]] std::optional<double> parse_double(std::u16string_view s);

}  // namespace geryon::java_char
