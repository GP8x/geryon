#pragma once

// Text to and from the charsets Geryon decodes, for String patterns and their values, and
// the Hex tab's text column.

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace geryon::search::detail {

/// "UTF-16" and "UTF-32" (no byte order mark) in an endianness; any other name as it is.
[[nodiscard]] std::string with_endian(std::string_view charset, bool big_endian);
/// A code point's bytes in a charset ("US-ASCII", "UTF-16LE", "Shift_JIS" …); none where the
/// charset has no bytes for it (or no such charset).
[[nodiscard]] std::optional<std::vector<std::uint8_t>> encode(std::string_view charset, char32_t c);
/// Whether a charset is one iconv (or Geryon itself) can encode.
[[nodiscard]] bool known_charset(std::string_view charset);
/// Bytes in a charset as UTF-8, U+FFFD for each that doesn't decode.
[[nodiscard]] std::string decode(std::string_view charset, std::span<const std::uint8_t> bytes);

/// The first character of `bytes` in a charset and how many bytes it takes; none where they
/// don't start one.
[[nodiscard]] std::optional<std::pair<char32_t, std::size_t>> decode_one(std::string_view charset, std::span<const std::uint8_t> bytes);

/// UTF-8 as code points, U+FFFD for a byte that isn't part of a character.
[[nodiscard]] std::u32string code_points(std::string_view utf8);
void append_utf8(std::string& out, char32_t c);

}  // namespace geryon::search::detail

/// The same, for what isn't the search library: the Hex tab's text column.
namespace geryon::search::charsets {
using detail::append_utf8;
using detail::code_points;
using detail::decode;
using detail::decode_one;
using detail::encode;
using detail::known_charset;
using detail::with_endian;
}  // namespace geryon::search::charsets
