#include "text.hh"

#include "geryon/base/java_char.hh"
#include "geryon/program/data.hh"

namespace geryon::loaders::detail {

std::u16string java_chars(std::span<const std::byte> bytes, std::size_t limit) {
  const auto part = bytes.first(std::min(bytes.size(), limit));
  const std::string text =
      program::java_string(std::span(reinterpret_cast<const std::uint8_t*>(part.data()), part.size()), "UTF-8").value_or(std::string());
  std::u16string out;
  out.reserve(text.size());
  for (std::size_t i = 0; i < text.size();) {
    const auto c = static_cast<unsigned char>(text[i]);
    char32_t cp = c;
    std::size_t n = 1;
    if (c >= 0xf0) {
      cp = c & 0x07;
      n = 4;
    } else if (c >= 0xe0) {
      cp = c & 0x0f;
      n = 3;
    } else if (c >= 0xc0) {
      cp = c & 0x1f;
      n = 2;
    }
    for (std::size_t k = 1; k < n && i + k < text.size(); ++k) cp = (cp << 6) | (static_cast<unsigned char>(text[i + k]) & 0x3f);
    i += n;
    if (cp >= 0x10000) {
      cp -= 0x10000;
      out.push_back(static_cast<char16_t>(0xd800 + (cp >> 10)));
      out.push_back(static_cast<char16_t>(0xdc00 + (cp & 0x3ff)));
    } else {
      out.push_back(static_cast<char16_t>(cp));
    }
  }
  return out;
}

std::vector<std::u16string> java_lines(const std::u16string& text) {
  std::vector<std::u16string> lines;
  std::size_t start = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] != u'\n' && text[i] != u'\r') continue;
    lines.emplace_back(text, start, i - start);
    if (text[i] == u'\r' && i + 1 < text.size() && text[i + 1] == u'\n') ++i;
    start = i + 1;
  }
  if (start < text.size()) lines.emplace_back(text, start, text.size() - start);
  return lines;
}

std::vector<std::u16string> bounded_lines(const std::u16string& text, std::size_t most) {
  constexpr std::size_t kBuffer = 8192;  // BoundedBufferedReader's defaultCharBufferSize
  std::vector<std::u16string> lines;
  std::size_t next = 0, filled = 0;  // the buffer holds text[next, filled)
  bool skip_lf = false;
  while (lines.size() < most) {
    if (next >= filled) {
      if (filled >= text.size()) break;  // EOF
      filled = std::min(text.size(), filled + kBuffer);
    }
    if (skip_lf && text[next] == u'\n') ++next;
    skip_lf = false;
    std::size_t i = next;
    while (i < filled && text[i] != u'\n' && text[i] != u'\r') ++i;
    if (i < filled) {
      lines.emplace_back(text, next, i - next);
      skip_lf = text[i] == u'\r';
      next = i + 1;
      continue;
    }
    // No end in what the buffer holds, even at the end of the file: the line is "", and the
    // next starts with the next fill.
    lines.emplace_back();
    next = filled;
  }
  return lines;
}

std::u16string java_trim(std::u16string_view s) {
  std::size_t a = 0, b = s.size();
  while (a < b && s[a] <= u' ') ++a;
  while (b > a && s[b - 1] <= u' ') --b;
  return std::u16string(s.substr(a, b - a));
}

bool java_blank(std::u16string_view s) {
  for (const char16_t c : s) {
    // Character.isWhitespace.
    const bool space = c == u' ' || (c >= 0x09 && c <= 0x0d) || (c >= 0x1c && c <= 0x1f) || c == 0x1680 || (c >= 0x2000 && c <= 0x2006) ||
                       (c >= 0x2008 && c <= 0x200a) || c == 0x2028 || c == 0x2029 || c == 0x205f || c == 0x3000;
    if (!space) return false;
  }
  return true;
}

int java_digit(char16_t c, int radix) { return java_char::digit(c, radix); }

std::optional<std::int64_t> java_parse(std::u16string_view s, int radix, bool wide) { return java_char::parse_integer(s, radix, wide); }

std::optional<std::int64_t> java_parse_hex_int(std::u16string_view s) { return java_parse(s, 16, false); }

std::string java_number_format_message(std::u16string_view s, int radix) {
  return "For input string: \"" + utf8(s) + "\"" + (radix == 10 ? std::string() : " under radix " + std::to_string(radix));
}

std::vector<std::u16string> java_tokens(std::u16string_view s) {
  const auto delimiter = [](char16_t c) { return c == u' ' || c == u'\t' || c == u'\n' || c == u'\r' || c == u'\f'; };
  std::vector<std::u16string> out;
  std::size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && delimiter(s[i])) ++i;
    const std::size_t start = i;
    while (i < s.size() && !delimiter(s[i])) ++i;
    if (i > start) out.emplace_back(s.substr(start, i - start));
  }
  return out;
}

std::string utf8(std::u16string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    char32_t cp = s[i];
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] <= 0xdfff) {
      cp = 0x10000 + ((cp - 0xd800) << 10) + (s[i + 1] - 0xdc00);
      ++i;
    }
    if (cp < 0x80) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
      out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else if (cp < 0x10000) {
      out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else {
      out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
  }
  return out;
}

}  // namespace geryon::loaders::detail
