#include "geryon/base/java_char.hh"

#include <string_view>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <limits>
#include <span>

namespace geryon::java_char {

namespace {

struct CodeRange {
  char32_t first;
  char32_t last;
};
struct CodeMap {
  char16_t from;
  char16_t to;
};
struct ScriptRange {
  char32_t first;
  char32_t last;
  int script;
};

#include "unicode_tables.inc"

bool in_ranges(std::span<const CodeRange> table, char32_t cp) {
  auto it = std::ranges::upper_bound(table, cp, {}, &CodeRange::first);
  return it != table.begin() && cp <= std::prev(it)->last;
}

char32_t mapped(std::span<const CodeMap> table, char32_t cp) {
  if (cp > 0xffff) return cp;
  auto it = std::ranges::lower_bound(table, static_cast<char16_t>(cp), {}, &CodeMap::from);
  return it != table.end() && static_cast<char32_t>(it->from) == cp ? static_cast<char32_t>(it->to) : cp;
}

}  // namespace

bool is_letter_or_digit(char32_t cp) { return in_ranges(kLetterOrDigit, cp); }
bool is_upper_case(char32_t cp) { return cp <= 0xffff && in_ranges(kUpperCase, cp); }
char32_t to_lower(char32_t cp) { return mapped(kToLower, cp); }
char32_t to_upper(char32_t cp) { return mapped(kToUpper, cp); }
bool is_defined(char32_t cp) { return in_ranges(kDefined, cp); }
bool is_java_identifier_start(char16_t c) { return in_ranges(kJavaIdentifierStart, c); }
bool is_java_identifier_part(char16_t c) { return in_ranges(kJavaIdentifierPart, c); }

std::string_view unicode_script(char32_t cp) {
  if (cp > 0x10ffff) return "UNKNOWN";
  auto it = std::ranges::upper_bound(kScripts, cp, {}, &ScriptRange::first);
  if (it == std::begin(kScripts)) return "UNKNOWN";
  --it;
  return cp <= it->last ? kScriptNames[it->script] : std::string_view("UNKNOWN");
}

bool is_blank(std::string_view utf8) {
  for (std::size_t i = 0; i < utf8.size();) {
    // Whitespace is all below U+10000; a byte that doesn't start a sequence isn't any.
    const auto b = static_cast<unsigned char>(utf8[i]);
    const std::size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : 0;
    if (n == 0 || i + n > utf8.size()) return false;
    char32_t cp = n == 1 ? b : n == 2 ? (b & 0x1f) : (b & 0x0f);
    for (std::size_t k = 1; k < n; ++k) cp = (cp << 6) | (static_cast<unsigned char>(utf8[i + k]) & 0x3f);
    if (!is_whitespace(cp)) return false;
    i += n;
  }
  return true;
}

std::size_t utf16_length(std::string_view s) {
  // A lead byte starts a code point; four-byte ones are two units.
  std::size_t n = 0;
  for (const char c : s) {
    const auto b = static_cast<unsigned char>(c);
    if ((b & 0xc0) != 0x80) n += b >= 0xf0 ? 2 : 1;
  }
  return n;
}

std::int32_t string_hash(std::string_view s) {
  std::uint32_t h = 0;
  for (std::size_t i = 0; i < s.size();) {
    const auto b = static_cast<unsigned char>(s[i]);
    std::uint32_t cp = b;
    std::size_t n = 1;
    if (b >= 0xf0 && i + 3 < s.size()) {
      cp = ((b & 0x07U) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3fU) << 12) | ((static_cast<unsigned char>(s[i + 2]) & 0x3fU) << 6) |
           (static_cast<unsigned char>(s[i + 3]) & 0x3fU);
      n = 4;
    } else if (b >= 0xe0 && i + 2 < s.size()) {
      cp = ((b & 0x0fU) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3fU) << 6) | (static_cast<unsigned char>(s[i + 2]) & 0x3fU);
      n = 3;
    } else if (b >= 0xc0 && i + 1 < s.size()) {
      cp = ((b & 0x1fU) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3fU);
      n = 2;
    }
    if (cp >= 0x10000) {
      h = 31 * h + (0xd800 + ((cp - 0x10000) >> 10));
      h = 31 * h + (0xdc00 + ((cp - 0x10000) & 0x3ff));
    } else {
      h = 31 * h + cp;
    }
    i += n;
  }
  return static_cast<std::int32_t>(h);
}

std::u16string utf16(std::string_view s) {
  std::u16string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size();) {
    const auto b = static_cast<unsigned char>(s[i]);
    const std::size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 0;
    if (n == 0 || i + n > s.size()) {
      out += u'\ufffd';
      ++i;
      continue;
    }
    char32_t cp = n == 1 ? b : n == 2 ? (b & 0x1fU) : n == 3 ? (b & 0x0fU) : (b & 0x07U);
    for (std::size_t k = 1; k < n; ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3fU);
    if (cp >= 0x10000) {
      out += static_cast<char16_t>(0xd800 + ((cp - 0x10000) >> 10));
      out += static_cast<char16_t>(0xdc00 + ((cp - 0x10000) & 0x3ff));
    } else {
      out += static_cast<char16_t>(cp);
    }
    i += n;
  }
  return out;
}

int digit(char16_t c, int radix) {
  if (radix < 2 || radix > 36) return -1;
  // The zero of each block of ten decimal digits (Nd) in the BMP.
  static constexpr char16_t kZeros[] = {0x0030, 0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66,
                                        0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90, 0x1B50,
                                        0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10};
  int value = -1;
  for (const char16_t zero : kZeros) {
    if (c >= zero && c < zero + 10) value = c - zero;
  }
  if (c >= u'A' && c <= u'Z') value = c - u'A' + 10;
  if (c >= u'a' && c <= u'z') value = c - u'a' + 10;
  if (c >= 0xFF21 && c <= 0xFF3A) value = c - 0xFF21 + 10;  // fullwidth Latin capitals
  if (c >= 0xFF41 && c <= 0xFF5A) value = c - 0xFF41 + 10;  // and small letters
  return value < radix ? value : -1;
}

std::optional<std::int64_t> parse_integer(std::u16string_view s, int radix, bool wide) {
  if (s.empty()) return std::nullopt;
  bool negative = false;
  std::size_t i = 0;
  if (s[0] == u'-' || s[0] == u'+') {
    negative = s[0] == u'-';
    if (s.size() == 1) return std::nullopt;
    i = 1;
  }
  // As the magnitude, at most 2^31 (2^63) for a negative number and one less otherwise.
  const std::uint64_t most = (std::uint64_t{1} << (wide ? 63 : 31)) - (negative ? 0 : 1);
  std::uint64_t v = 0;
  for (; i < s.size(); ++i) {
    const int d = digit(s[i], radix);
    if (d < 0 || v > (most - static_cast<std::uint64_t>(d)) / static_cast<std::uint64_t>(radix)) return std::nullopt;
    v = v * static_cast<std::uint64_t>(radix) + static_cast<std::uint64_t>(d);
  }
  return static_cast<std::int64_t>(negative ? 0 - v : v);
}

std::optional<BigInteger> parse_big_integer(std::u16string_view s, int radix, std::size_t max_bytes) {
  if (radix < 2 || radix > 36 || s.empty()) return std::nullopt;
  // A sign only at the start, and only one of them.
  const std::size_t minus = s.rfind(u'-'), plus = s.rfind(u'+');
  BigInteger out;
  std::size_t i = 0;
  if (minus != std::u16string_view::npos) {
    if (minus != 0 || plus != std::u16string_view::npos) return std::nullopt;
    out.negative = true;
    i = 1;
  } else if (plus != std::u16string_view::npos) {
    if (plus != 0) return std::nullopt;
    i = 1;
  }
  if (i == s.size()) return std::nullopt;
  // The magnitude, little-endian while it's built.
  std::vector<std::uint8_t> mag;
  for (; i < s.size(); ++i) {
    const int d = digit(s[i], radix);
    if (d < 0) return std::nullopt;
    if (out.huge) continue;
    unsigned carry = static_cast<unsigned>(d);
    for (std::uint8_t& b : mag) {
      const unsigned cur = static_cast<unsigned>(b) * static_cast<unsigned>(radix) + carry;
      b = static_cast<std::uint8_t>(cur & 0xff);
      carry = cur >> 8;
    }
    for (; carry != 0; carry >>= 8) mag.push_back(static_cast<std::uint8_t>(carry & 0xff));
    if (mag.size() > max_bytes) out.huge = true;
  }
  if (!out.huge) out.magnitude.assign(mag.rbegin(), mag.rend());
  if (!out.huge && out.magnitude.empty()) out.negative = false;  // BigInteger.ZERO has no sign
  return out;
}

std::optional<double> parse_double(std::u16string_view s) {
  // String.trim: chars up to U+0020 off both ends.
  while (!s.empty() && s.front() <= u' ') s.remove_prefix(1);
  while (!s.empty() && s.back() <= u' ') s.remove_suffix(1);
  if (s.empty()) return std::nullopt;
  std::size_t k = 0;
  bool negative = false;
  if (s[0] == u'-' || s[0] == u'+') {
    negative = s[0] == u'-';
    ++k;
  }
  if (k == s.size()) return std::nullopt;
  const std::u16string_view rest = s.substr(k);
  if (rest[0] == u'N') {
    if (rest == u"NaN") return std::numeric_limits<double>::quiet_NaN();
    return std::nullopt;
  }
  if (rest[0] == u'I') {
    if (rest == u"Infinity") return negative ? -std::numeric_limits<double>::infinity() : std::numeric_limits<double>::infinity();
    return std::nullopt;
  }
  const bool hex = rest.size() > 1 && rest[0] == u'0' && (rest[1] == u'x' || rest[1] == u'X');
  const auto is_digit = [&](char16_t c) {
    return (c >= u'0' && c <= u'9') || (hex && ((c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F')));
  };
  // The mantissa: digits, at most one point, at least one digit (the regex's two forms for hex).
  std::string text;  // what from_chars reads: no sign, 0x or suffix
  std::size_t i = hex ? 2 : 0, digits = 0;
  long long lead = 0;  // the first significant digit's place, in digits: >0 left of the point
  bool point = false, nonzero = false;
  long long left = 0, zeros_after_point = 0;
  for (; i < rest.size(); ++i) {
    const char16_t c = rest[i];
    if (is_digit(c)) {
      ++digits;
      if (c != u'0') nonzero = true;
      if (!point && nonzero) ++left;
      if (point && !nonzero) ++zeros_after_point;
      text += static_cast<char>(c);
    } else if (c == u'.' && !point) {
      point = true;
      text += '.';
    } else {
      break;
    }
  }
  if (digits == 0) return std::nullopt;
  lead = left > 0 ? left : -zeros_after_point;
  // The exponent: e for a decimal, p (required) for hex, then ASCII digits.
  long long exponent = 0;
  const bool has_exponent = i < rest.size() && (hex ? (rest[i] == u'p' || rest[i] == u'P') : (rest[i] == u'e' || rest[i] == u'E'));
  if (hex && !has_exponent) return std::nullopt;
  if (has_exponent) {
    text += hex ? 'p' : 'e';
    ++i;
    bool neg = false;
    if (i < rest.size() && (rest[i] == u'-' || rest[i] == u'+')) {
      neg = rest[i] == u'-';
      text += static_cast<char>(rest[i++]);
    }
    const std::size_t at = i;
    for (; i < rest.size() && rest[i] >= u'0' && rest[i] <= u'9'; ++i) {
      text += static_cast<char>(rest[i]);
      if (exponent < 1'000'000'000) exponent = exponent * 10 + (rest[i] - u'0');
    }
    if (i == at) return std::nullopt;
    if (neg) exponent = -exponent;
  }
  if (i < rest.size() && (rest[i] == u'f' || rest[i] == u'F' || rest[i] == u'd' || rest[i] == u'D')) ++i;
  if (i != rest.size()) return std::nullopt;
  if (!nonzero) return negative ? -0.0 : 0.0;
  double v = 0;
  const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v, hex ? std::chars_format::hex : std::chars_format::general);
  if (end != text.data() + text.size()) return std::nullopt;
  if (ec == std::errc::result_out_of_range) {
    // Too far from 1 either way: an infinity above, a zero below.
    const long long scale = hex ? 4 * lead + exponent : lead + exponent;
    v = scale > 0 ? std::numeric_limits<double>::infinity() : 0.0;
  } else if (ec != std::errc{}) {
    return std::nullopt;
  }
  return negative ? -v : v;
}

}  // namespace geryon::java_char
