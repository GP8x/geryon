#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::loaders::detail {

/// What a Java Reader over the bytes reads: InputStreamReader's UTF-8, malformed runs as U+FFFD,
/// as UTF-16 code units. At most `limit` bytes are decoded.
[[nodiscard]] std::u16string java_chars(std::span<const std::byte> bytes, std::size_t limit = ~std::size_t{0});
/// BufferedReader.readLine over all of it: lines end at \n, \r or \r\n, which they don't include.
[[nodiscard]] std::vector<std::u16string> java_lines(const std::u16string& text);
/// BoundedBufferedReader.readLine's lines: as BufferedReader's, but a line that doesn't end within
/// the 8192 characters a fill reads comes back empty, and what's left of it is read as more lines.
[[nodiscard]] std::vector<std::u16string> bounded_lines(const std::u16string& text, std::size_t most);
/// String.trim: without the characters up to U+0020 at either end.
[[nodiscard]] std::u16string java_trim(std::u16string_view s);
/// String.isBlank.
[[nodiscard]] bool java_blank(std::u16string_view s);
/// Integer.parseInt(s, 16): an optional sign and hex digits; nothing where Java throws.
[[nodiscard]] std::optional<std::int64_t> java_parse_hex_int(std::u16string_view s);
/// Character.digit(c, radix): a Latin letter's (fullwidth too) or a decimal digit's value in any
/// of the BMP's scripts, -1 if it isn't one below `radix`.
[[nodiscard]] int java_digit(char16_t c, int radix);
/// Integer.parseInt (`wide` false) or Long.parseLong (true) in `radix`: an optional sign, then
/// digits Character.digit takes, in range; nothing where Java throws NumberFormatException.
[[nodiscard]] std::optional<std::int64_t> java_parse(std::u16string_view s, int radix, bool wide);
/// NumberFormatException.forInputString's message, for `s` read in `radix`.
[[nodiscard]] std::string java_number_format_message(std::u16string_view s, int radix);
/// StringTokenizer(s)'s tokens: split at its default delimiters, " \t\n\r\f".
[[nodiscard]] std::vector<std::u16string> java_tokens(std::u16string_view s);
/// What a UTF-16 string is in UTF-8, for messages.
[[nodiscard]] std::string utf8(std::u16string_view s);

}  // namespace geryon::loaders::detail
