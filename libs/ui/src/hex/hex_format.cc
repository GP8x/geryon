#include "hex_format.hh"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "geryon/search/charsets.hh"

namespace geryon::ui::hex {

namespace {

__extension__ using U128 = unsigned __int128;

std::string lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
  return out;
}

int hex_digit(char32_t c) {
  if (c >= '0' && c <= '9') return static_cast<int>(c - '0');
  if (c >= 'a' && c <= 'f') return static_cast<int>(c - 'a' + 10);
  if (c >= 'A' && c <= 'F') return static_cast<int>(c - 'A' + 10);
  return -1;
}

/// The cell's bytes as an unsigned number, read most significant first or last.
U128 value_of(std::span<const std::byte> bytes, bool big) {
  U128 v = 0;
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    const std::byte b = big ? bytes[i] : bytes[bytes.size() - 1 - i];
    v = (v << 8) | static_cast<unsigned>(b);
  }
  return v;
}

std::vector<std::byte> bytes_of(U128 v, int size, bool big) {
  std::vector<std::byte> out(static_cast<std::size_t>(size));
  for (int i = 0; i < size; ++i) {
    const auto b = static_cast<std::byte>(static_cast<unsigned>(v & 0xff));
    v >>= 8;
    out[static_cast<std::size_t>(big ? size - 1 - i : i)] = b;
  }
  return out;
}

std::string digits(U128 v, unsigned base) {
  if (v == 0) return "0";
  std::string out;
  while (v != 0) {
    const auto d = static_cast<unsigned>(v % base);
    out += static_cast<char>(d < 10 ? '0' + d : 'a' + d - 10);
    v /= base;
  }
  std::ranges::reverse(out);
  return out;
}

std::string pad_left(std::string s, int width) {
  if (static_cast<int>(s.size()) < width) s.insert(0, static_cast<std::size_t>(width) - s.size(), ' ');
  return s;
}

U128 mask_of(int group) { return group >= 16 ? ~U128{0} : (U128{1} << (8 * group)) - 1; }

std::string charset_of(const Column& c, bool program_big) { return search::charsets::with_endian(c.charset.empty() ? "US-ASCII" : c.charset, program_big); }

}  // namespace

Result<Column> parse_spec(std::string_view spec) {
  Column c;
  std::string_view head = spec, rest;
  if (const std::size_t colon = spec.find(':'); colon != std::string_view::npos) {
    head = spec.substr(0, colon);
    rest = spec.substr(colon + 1);
  }
  std::size_t digits_at = head.size();
  while (digits_at > 0 && head[digits_at - 1] >= '0' && head[digits_at - 1] <= '9') --digits_at;
  const std::string kind = lower(head.substr(0, digits_at));
  const std::string_view size = head.substr(digits_at);
  if (kind == "hex") c.kind = Kind::Hex;
  else if (kind == "dec") c.kind = Kind::Decimal;
  else if (kind == "oct") c.kind = Kind::Octal;
  else if (kind == "bin") c.kind = Kind::Binary;
  else if (kind == "float") c.kind = Kind::Float;
  else if (kind == "text") c.kind = Kind::Text;
  else return fail(Errc::Parse, "a hex column is hex, dec, oct, bin, float or text, with its size: " + std::string(spec));
  if (c.kind == Kind::Decimal) {
    c.order = Order::Program;
    c.is_signed = true;
  }
  if (c.kind == Kind::Float) {
    c.order = Order::Program;
    c.group = 4;
  }
  if (!size.empty()) {
    if (c.kind == Kind::Text) return fail(Errc::Parse, "a text column has no size: " + std::string(spec));
    const int n = std::atoi(std::string(size).c_str());
    const bool ok = c.kind == Kind::Float ? (n == 4 || n == 8) : (n == 1 || n == 2 || n == 4 || n == 8 || n == 16);
    if (!ok) return fail(Errc::Parse, std::string(c.kind == Kind::Float ? "a float is 4 or 8 bytes: " : "a cell is 1, 2, 4, 8 or 16 bytes: ") + std::string(spec));
    c.group = n;
  }
  if (c.kind == Kind::Text) {
    if (!rest.empty()) {
      c.charset = std::string(rest);
      if (!search::charsets::known_charset(c.charset)) return fail(Errc::Parse, "no such charset: " + c.charset);
    }
    return c;
  }
  // Options, by commas: le, be, program, mem; u, s; upper.
  while (!rest.empty()) {
    const std::size_t comma = rest.find(',');
    const std::string o = lower(rest.substr(0, comma));
    rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
    if (o == "le") c.order = Order::Little;
    else if (o == "be") c.order = Order::Big;
    else if (o == "program") c.order = Order::Program;
    else if (o == "mem" && c.kind != Kind::Float) c.order = Order::Memory;
    else if (o == "u" && c.kind == Kind::Decimal) c.is_signed = false;
    else if (o == "s" && c.kind == Kind::Decimal) c.is_signed = true;
    else if (o == "upper" && c.kind == Kind::Hex) c.uppercase = true;
    else if (!o.empty()) return fail(Errc::Parse, "not an option of this column: " + o + " in " + std::string(spec));
  }
  return c;
}

std::string spec_of(const Column& c) {
  static constexpr const char* kNames[] = {"hex", "dec", "oct", "bin", "float", "text"};
  std::string out = kNames[static_cast<int>(c.kind)];
  if (c.kind == Kind::Text) return c.charset.empty() || c.charset == "US-ASCII" ? out : out + ":" + c.charset;
  const bool default_size = c.kind == Kind::Float ? c.group == 4 : c.group == 1;
  if (!default_size) out += std::to_string(c.group);
  std::vector<std::string> options;
  const Order default_order = c.kind == Kind::Hex || c.kind == Kind::Octal || c.kind == Kind::Binary ? Order::Memory : Order::Program;
  if (c.order != default_order) options.push_back(c.order == Order::Little ? "le" : c.order == Order::Big ? "be" : c.order == Order::Program ? "program" : "mem");
  if (c.kind == Kind::Decimal && !c.is_signed) options.push_back("u");
  if (c.kind == Kind::Hex && c.uppercase) options.push_back("upper");
  for (std::size_t i = 0; i < options.size(); ++i) out += (i == 0 ? ":" : ",") + options[i];
  return out;
}

std::string title_of(const Column& c) {
  static constexpr const char* kNames[] = {"Hex", "Decimal", "Octal", "Binary", "Float", "Text"};
  std::string out = kNames[static_cast<int>(c.kind)];
  if (c.kind == Kind::Text) return c.charset.empty() || c.charset == "US-ASCII" ? out : out + " (" + c.charset + ")";
  if (c.group > 1) out += " ×" + std::to_string(c.group);
  if (c.group > 1 && c.order == Order::Little) out += " LE";
  if (c.group > 1 && c.order == Order::Big) out += " BE";
  if (c.kind == Kind::Decimal && !c.is_signed) out += " unsigned";
  return out;
}

bool big_first(const Column& c, bool program_big) {
  switch (c.order) {
    case Order::Memory: return c.kind == Kind::Float || c.kind == Kind::Decimal ? program_big : true;
    case Order::Program: return program_big;
    case Order::Little: return false;
    case Order::Big: return true;
  }
  return true;
}

int width(const Column& c) {
  switch (c.kind) {
    case Kind::Hex: return 2 * c.group;
    case Kind::Binary: return 8 * c.group;
    case Kind::Octal: return (8 * c.group + 2) / 3;
    case Kind::Float: return c.group == 4 ? 15 : 24;
    case Kind::Text: return 1;
    case Kind::Decimal: {
      const U128 max = mask_of(c.group);
      const int unsigned_digits = static_cast<int>(digits(max, 10).size());
      return c.is_signed ? static_cast<int>(digits(max >> 1, 10).size()) + 1 : unsigned_digits;
    }
  }
  return 2;
}

std::string text(const Column& c, std::span<const std::byte> bytes, bool program_big) {
  const int w = width(c);
  if (c.kind == Kind::Text) {
    const std::vector<std::string> cells = text_cells(c, bytes, program_big);
    std::string out;
    for (const std::string& s : cells) out += s.empty() ? std::string() : s;
    return out;
  }
  if (static_cast<int>(bytes.size()) < c.group) return std::string(static_cast<std::size_t>(w), ' ');
  const auto cell = bytes.first(static_cast<std::size_t>(c.group));
  const bool big = big_first(c, program_big);
  switch (c.kind) {
    case Kind::Hex: {
      std::string out;
      const char* d = c.uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
      for (int i = 0; i < c.group; ++i) {
        const auto b = static_cast<unsigned>(cell[static_cast<std::size_t>(big ? i : c.group - 1 - i)]);
        out += d[b >> 4];
        out += d[b & 15];
      }
      return out;
    }
    case Kind::Binary: {
      std::string out;
      for (int i = 0; i < c.group; ++i) {
        const auto b = static_cast<unsigned>(cell[static_cast<std::size_t>(big ? i : c.group - 1 - i)]);
        for (int bit = 7; bit >= 0; --bit) out += ((b >> bit) & 1) != 0 ? '1' : '0';
      }
      return out;
    }
    case Kind::Octal: return pad_left(digits(value_of(cell, big), 8), w);
    case Kind::Decimal: {
      const U128 v = value_of(cell, big);
      const bool negative = c.is_signed && ((v >> (8 * c.group - 1)) & 1) != 0;
      if (!negative) return pad_left(digits(v, 10), w);
      return pad_left("-" + digits((~v + 1) & mask_of(c.group), 10), w);
    }
    case Kind::Float: {
      char buf[48];
      const U128 v = value_of(cell, big);
      if (c.group == 4) {
        float f = 0;
        const auto raw = static_cast<std::uint32_t>(v);
        std::memcpy(&f, &raw, 4);
        std::snprintf(buf, sizeof buf, "%.9g", static_cast<double>(f));
      } else {
        double d = 0;
        const auto raw = static_cast<std::uint64_t>(v);
        std::memcpy(&d, &raw, 8);
        std::snprintf(buf, sizeof buf, "%.17g", d);
      }
      return pad_left(buf, w);
    }
    case Kind::Text: break;
  }
  return std::string(static_cast<std::size_t>(w), ' ');
}

bool digit_wise(const Column& c) { return c.kind == Kind::Hex || c.kind == Kind::Binary; }

std::optional<std::vector<std::byte>> type_digit(const Column& c, std::span<const std::byte> bytes, int position, char32_t ch, bool program_big) {
  if (static_cast<int>(bytes.size()) < c.group || position < 0 || position >= width(c)) return std::nullopt;
  std::vector<std::byte> out(bytes.begin(), bytes.begin() + c.group);
  const bool big = big_first(c, program_big);
  if (c.kind == Kind::Hex) {
    const int d = hex_digit(ch);
    if (d < 0) return std::nullopt;
    const int shown = position / 2;
    const auto at = static_cast<std::size_t>(big ? shown : c.group - 1 - shown);
    auto b = static_cast<unsigned>(out[at]);
    b = position % 2 == 0 ? ((b & 0x0f) | (static_cast<unsigned>(d) << 4)) : ((b & 0xf0) | static_cast<unsigned>(d));
    out[at] = static_cast<std::byte>(b);
    return out;
  }
  if (c.kind == Kind::Binary) {
    if (ch != '0' && ch != '1') return std::nullopt;
    const int shown = position / 8;
    const auto at = static_cast<std::size_t>(big ? shown : c.group - 1 - shown);
    const unsigned bit = 7 - static_cast<unsigned>(position % 8);
    auto b = static_cast<unsigned>(out[at]);
    b = ch == '1' ? (b | (1u << bit)) : (b & ~(1u << bit));
    out[at] = static_cast<std::byte>(b);
    return out;
  }
  return std::nullopt;
}

Result<std::vector<std::byte>> parse(const Column& c, std::string_view given, bool program_big) {
  std::string t(given);
  while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.erase(0, 1);
  while (!t.empty() && (t.back() == ' ' || t.back() == '\t')) t.pop_back();
  if (t.empty()) return fail(Errc::InvalidArgument, "Enter a value");
  const bool big = big_first(c, program_big);
  const auto too_big = [&] { return fail(Errc::InvalidArgument, "That doesn't fit in " + std::to_string(c.group) + (c.group == 1 ? " byte" : " bytes")); };
  switch (c.kind) {
    case Kind::Text: {
      std::vector<std::byte> out;
      for (const char32_t ch : search::charsets::code_points(t)) {
        auto b = encode_char(c, ch, program_big);
        if (!b) return fail(Errc::InvalidArgument, "The charset has no bytes for a character in it");
        out.insert(out.end(), b->begin(), b->end());
      }
      return out;
    }
    case Kind::Float: {
      errno = 0;
      char* end = nullptr;
      const double d = std::strtod(t.c_str(), &end);
      if (end == t.c_str() || *end != '\0') return fail(Errc::InvalidArgument, "Not a number: " + t);
      if (c.group == 4) {
        const auto f = static_cast<float>(d);
        std::uint32_t raw = 0;
        std::memcpy(&raw, &f, 4);
        return bytes_of(raw, 4, big);
      }
      std::uint64_t raw = 0;
      std::memcpy(&raw, &d, 8);
      return bytes_of(raw, 8, big);
    }
    case Kind::Hex:
    case Kind::Octal:
    case Kind::Binary:
    case Kind::Decimal: {
      bool negative = false;
      std::string_view s = t;
      if (c.kind == Kind::Decimal && (s.front() == '-' || s.front() == '+')) {
        negative = s.front() == '-';
        s.remove_prefix(1);
      }
      unsigned base = c.kind == Kind::Hex ? 16 : c.kind == Kind::Octal ? 8 : c.kind == Kind::Binary ? 2 : 10;
      if (c.kind == Kind::Hex && s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s.remove_prefix(2);
      if (s.empty()) return fail(Errc::InvalidArgument, "Not a number: " + t);
      U128 v = 0;
      const U128 limit = ~U128{0} / base;
      for (const char ch : s) {
        const int d = hex_digit(static_cast<char32_t>(ch));
        if (d < 0 || static_cast<unsigned>(d) >= base) return fail(Errc::InvalidArgument, "Not a number: " + t);
        if (v > limit) return too_big();
        v = v * base + static_cast<unsigned>(d);
      }
      const U128 mask = mask_of(c.group);
      if (c.kind == Kind::Decimal && c.is_signed) {
        // From -2^(n-1) to 2^(n-1)-1, or an unsigned value that fits.
        const U128 half = c.group >= 16 ? (U128{1} << 127) : (U128{1} << (8 * c.group - 1));
        if (negative) {
          if (v > half) return too_big();
          v = (~v + 1) & mask;
        } else if (v > mask) {
          return too_big();
        }
      } else {
        if (negative) return fail(Errc::InvalidArgument, "This column is unsigned");
        if (v > mask) return too_big();
      }
      return bytes_of(v, c.group, big);
    }
  }
  return fail(Errc::InvalidArgument, "Not a value");
}

std::optional<std::vector<std::byte>> encode_char(const Column& c, char32_t ch, bool program_big) {
  auto bytes = search::charsets::encode(charset_of(c, program_big), ch);
  if (!bytes) return std::nullopt;
  std::vector<std::byte> out;
  for (const std::uint8_t b : *bytes) out.push_back(static_cast<std::byte>(b));
  return out;
}

std::vector<std::string> text_cells(const Column& c, std::span<const std::byte> bytes, bool program_big) {
  std::vector<std::string> out(bytes.size());
  const std::string charset = charset_of(c, program_big);
  const bool ascii = charset == "US-ASCII";
  const auto raw = std::span(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size());
  std::size_t i = 0;
  while (i < bytes.size()) {
    if (ascii) {
      const std::uint8_t b = raw[i];
      out[i] = b >= 0x20 && b < 0x7f ? std::string(1, static_cast<char>(b)) : std::string(".");
      ++i;
      continue;
    }
    const auto one = search::charsets::decode_one(charset, raw.subspan(i));
    if (!one || one->second == 0) {
      out[i] = ".";
      ++i;
      continue;
    }
    const char32_t ch = one->first;
    const bool shows = ch >= 0x20 && ch != 0x7f && !(ch >= 0x80 && ch < 0xa0) && ch != 0xfffd && ch < 0x110000;
    if (shows) {
      search::charsets::append_utf8(out[i], ch);
    } else {
      out[i] = ".";
    }
    // A wider character's other bytes show nothing of their own.
    i += std::min(one->second, bytes.size() - i);
  }
  return out;
}

}  // namespace geryon::ui::hex
