#include "java_numbers.hh"

#include <cctype>
#include <charconv>
#include <cmath>
#include <limits>

#include "geryon/search/bytes.hh"

namespace geryon::search {

namespace {

bool digit(char c) { return c >= '0' && c <= '9'; }
bool hex_digit(char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; }

/// The shortest decimal that reads back as `value` and its exponent: digits "d1d2…" for
/// 0.d1d2… × 10^(exponent).
struct Decimal {
  std::string digits;
  int exponent = 0;
};

std::optional<Decimal> decimal_of(double value, int precision) {
  char buf[64];
  const auto r = precision < 0 ? std::to_chars(buf, buf + sizeof buf, value, std::chars_format::scientific)
                               : std::to_chars(buf, buf + sizeof buf, value, std::chars_format::scientific, precision);
  if (r.ec != std::errc{}) return std::nullopt;
  const std::string_view s(buf, static_cast<std::size_t>(r.ptr - buf));
  const std::size_t e = s.find('e');
  if (e == std::string_view::npos) return std::nullopt;
  Decimal d;
  for (char c : s.substr(0, e)) {
    if (digit(c)) d.digits += c;
  }
  int exp = 0;
  std::string_view rest = s.substr(e + 1);
  if (rest.starts_with('+')) rest.remove_prefix(1);
  std::from_chars(rest.data(), rest.data() + rest.size(), exp);
  d.exponent = exp + 1;
  while (d.digits.size() > 1 && d.digits.back() == '0') d.digits.pop_back();
  return d;
}

}  // namespace

std::string java_double(double value) {
  if (std::isnan(value)) return "NaN";
  if (std::isinf(value)) return value > 0 ? "Infinity" : "-Infinity";
  if (value == 0) return std::signbit(value) ? "-0.0" : "0.0";
  const bool negative = value < 0;
  const double magnitude = std::fabs(value);
  std::optional<Decimal> d = decimal_of(magnitude, -1);
  if (!d) return {};
  // Double.toString: of the shortest decimals that read back as the value, the closest; where
  // the shortest is a single digit, the closest of one or two digits (4.9E-324, not 5E-324).
  if (d->digits.size() == 1) {
    if (std::optional<Decimal> two = decimal_of(magnitude, 1)) {
      const std::string text = two->digits.substr(0, 1) + "." + (two->digits.size() > 1 ? two->digits.substr(1) : "0") + "e" + std::to_string(two->exponent - 1);
      double back = 0;
      const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), back);
      if (ec == std::errc{} && back == magnitude) d = two;
    }
  }
  std::string out = negative ? "-" : "";
  const std::string& digits = d->digits;
  const int point = d->exponent;
  if (magnitude >= 1e-3 && magnitude < 1e7) {
    if (point <= 0) {
      out += "0." + std::string(static_cast<std::size_t>(-point), '0') + digits;
    } else if (static_cast<std::size_t>(point) >= digits.size()) {
      out += digits + std::string(static_cast<std::size_t>(point) - digits.size(), '0') + ".0";
    } else {
      out += digits.substr(0, static_cast<std::size_t>(point)) + "." + digits.substr(static_cast<std::size_t>(point));
    }
    return out;
  }
  out += digits.substr(0, 1) + "." + (digits.size() > 1 ? digits.substr(1) : std::string("0")) + "E" + std::to_string(point - 1);
  return out;
}

namespace detail {

std::optional<JavaFloat> parse_java_float(std::string_view text) {
  // String.trim: every char up to and including a space.
  while (!text.empty() && static_cast<unsigned char>(text.front()) <= ' ') text.remove_prefix(1);
  while (!text.empty() && static_cast<unsigned char>(text.back()) <= ' ') text.remove_suffix(1);
  if (text.empty()) return std::nullopt;
  std::string_view body = text;
  bool negative = false;
  if (body.front() == '+' || body.front() == '-') {
    negative = body.front() == '-';
    body.remove_prefix(1);
  }
  if (body == "NaN") return JavaFloat{std::numeric_limits<double>::quiet_NaN(), std::numeric_limits<float>::quiet_NaN()};
  if (body == "Infinity") {
    const double inf = negative ? -std::numeric_limits<double>::infinity() : std::numeric_limits<double>::infinity();
    return JavaFloat{inf, static_cast<float>(inf)};
  }
  // An f/F/d/D suffix says nothing about the value.
  if (!body.empty() && (body.back() == 'f' || body.back() == 'F' || body.back() == 'd' || body.back() == 'D')) body.remove_suffix(1);
  if (body.empty()) return std::nullopt;
  std::size_t i = 0;
  if (body.size() > 1 && body[0] == '0' && (body[1] == 'x' || body[1] == 'X')) {
    // HexSignificand BinaryExponent: hex digits with a point somewhere, then p and a signed integer.
    i = 2;
    std::size_t before = 0, after = 0;
    while (i < body.size() && hex_digit(body[i])) ++i, ++before;
    if (i < body.size() && body[i] == '.') {
      ++i;
      while (i < body.size() && hex_digit(body[i])) ++i, ++after;
    }
    if (before + after == 0 || i >= body.size() || (body[i] != 'p' && body[i] != 'P')) return std::nullopt;
    ++i;
    if (i < body.size() && (body[i] == '+' || body[i] == '-')) ++i;
    const std::size_t exp_start = i;
    while (i < body.size() && digit(body[i])) ++i;
    if (i == exp_start || i != body.size()) return std::nullopt;
  } else {
    std::size_t before = 0, after = 0;
    while (i < body.size() && digit(body[i])) ++i, ++before;
    if (i < body.size() && body[i] == '.') {
      ++i;
      while (i < body.size() && digit(body[i])) ++i, ++after;
    }
    if (before + after == 0) return std::nullopt;
    if (i < body.size() && (body[i] == 'e' || body[i] == 'E')) {
      ++i;
      if (i < body.size() && (body[i] == '+' || body[i] == '-')) ++i;
      const std::size_t exp_start = i;
      while (i < body.size() && digit(body[i])) ++i;
      if (i == exp_start) return std::nullopt;
    }
    if (i != body.size()) return std::nullopt;
  }
  // from_chars, not strtod: the locale's decimal point mustn't matter.
  const bool hex = body.size() > 1 && body[0] == '0' && (body[1] == 'x' || body[1] == 'X');
  const std::string_view digits = hex ? body.substr(2) : body;
  const std::chars_format format = hex ? std::chars_format::hex : std::chars_format::general;
  JavaFloat out;
  const auto d = std::from_chars(digits.data(), digits.data() + digits.size(), out.as_double, format);
  const auto f = std::from_chars(digits.data(), digits.data() + digits.size(), out.as_float, format);
  // Out of range, from_chars leaves the value alone: Java gives zero for a tiny exponent and
  // infinity for a huge one.
  const std::size_t exponent = digits.find_first_of(hex ? "pP" : "eE");
  const bool tiny = exponent != std::string_view::npos && exponent + 1 < digits.size() && digits[exponent + 1] == '-';
  if (d.ec == std::errc::result_out_of_range) out.as_double = tiny ? 0.0 : std::numeric_limits<double>::infinity();
  if (f.ec == std::errc::result_out_of_range) out.as_float = tiny ? 0.0F : std::numeric_limits<float>::infinity();
  if ((d.ec != std::errc{} && d.ec != std::errc::result_out_of_range) || (f.ec != std::errc{} && f.ec != std::errc::result_out_of_range)) return std::nullopt;
  if (negative) {
    out.as_double = -out.as_double;
    out.as_float = -out.as_float;
  }
  return out;
}

}  // namespace detail

}  // namespace geryon::search
