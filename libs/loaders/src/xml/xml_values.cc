#include "xml_values.hh"

#include <algorithm>

namespace geryon::loaders::xml {

namespace {

[[noreturn]] void nfe(const std::string& message) { throw JavaError("java.lang.NumberFormatException", message); }

int digit(char c, int radix) {
  int d = -1;
  if (c >= '0' && c <= '9') d = c - '0';
  if (c >= 'a' && c <= 'z') d = c - 'a' + 10;
  if (c >= 'A' && c <= 'Z') d = c - 'A' + 10;
  return d >= 0 && d < radix ? d : -1;
}

}  // namespace

std::int64_t numeric_parse(std::string_view orig, bool hex) {
  // trim(): every char at or below U+0020 off both ends.
  std::string_view s = orig;
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= 0x20) s.remove_prefix(1);
  while (!s.empty() && static_cast<unsigned char>(s.back()) <= 0x20) s.remove_suffix(1);
  if (s.empty()) nfe("String to parse is empty");
  bool negative = false;
  if (s.front() == '-' || s.front() == '+') {
    negative = s.front() == '-';
    s.remove_prefix(1);
  }
  const bool prefix = s.starts_with("0x") || s.starts_with("0X");
  const int radix = hex || prefix ? 16 : 10;
  if (prefix) s.remove_prefix(2);
  const std::string cannot = "Cannot parse " + std::string(orig);
  if (!s.empty() && (s.front() == '-' || s.front() == '+')) nfe(cannot);
  // new BigInteger(s, radix): digits only (its own leading sign was refused above), its magnitude
  // at most 0xFFFFFFFFFFFFFFFF; then its long value, wrapping.
  if (s.empty()) nfe(cannot);
  std::uint64_t value = 0;
  for (const char c : s) {
    const int d = digit(c, radix);
    if (d < 0) nfe(cannot);
    // Past 0xFFFFFFFFFFFFFFFF "exceeds maximum data type size", rethrown as "Cannot parse".
    if (value > (UINT64_MAX - static_cast<unsigned>(d)) / static_cast<unsigned>(radix)) nfe(cannot);
    value = value * static_cast<unsigned>(radix) + static_cast<unsigned>(d);
  }
  return static_cast<std::int64_t>(negative ? ~value + 1 : value);
}

std::int64_t parse_long(const std::string* s) {
  if (s == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"String.startsWith(String)\" because \"longStr\" is null");
  std::string_view v = *s;
  const bool negative = v.starts_with("-");
  if (negative) v.remove_prefix(1);
  const bool hex = v.starts_with("0x");
  if (hex) v.remove_prefix(2);
  // NumericUtilities names the string it was given: what's left after the sign and prefix.
  const std::int64_t value = numeric_parse(v, hex);
  return negative ? static_cast<std::int64_t>(~static_cast<std::uint64_t>(value) + 1) : value;
}

std::int32_t parse_int(const std::string* s) { return static_cast<std::int32_t>(parse_long(s)); }

bool parse_boolean(const std::string* s) {
  if (s == nullptr) return false;
  if (!equals_ignore_case(*s, "y") && !equals_ignore_case(*s, "n") && !equals_ignore_case(*s, "true") && !equals_ignore_case(*s, "false")) {
    throw JavaError("ghidra.util.xml.XmlAttributeException", *s + " is not a valid boolean (y|n)");
  }
  return equals_ignore_case(*s, "y") || equals_ignore_case(*s, "true");
}

std::optional<std::string> parse_overlay_name(const std::string& s) {
  const std::size_t i = s.find("::");
  if (i != std::string::npos && i > 0) return s.substr(0, i);
  return std::nullopt;
}

std::optional<std::int32_t> java_parse_int(std::string_view s) {
  if (s.empty()) return std::nullopt;
  bool negative = false;
  if (s.front() == '-' || s.front() == '+') {
    negative = s.front() == '-';
    s.remove_prefix(1);
    if (s.empty()) return std::nullopt;
  }
  std::int64_t value = 0;
  for (const char c : s) {
    if (c < '0' || c > '9') return std::nullopt;
    value = value * 10 + (c - '0');
    if (value > 2147483648LL) return std::nullopt;
  }
  if (negative) value = -value;
  if (value > 2147483647LL || value < -2147483648LL) return std::nullopt;
  return static_cast<std::int32_t>(value);
}

bool equals_ignore_case(std::string_view a, std::string_view b) { return a.size() == b.size() && to_upper(a) == to_upper(b); }

std::string to_upper(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
  }
  return out;
}

std::string to_lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

}  // namespace geryon::loaders::xml
