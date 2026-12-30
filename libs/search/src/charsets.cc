#include "geryon/search/charsets.hh"

#include <iconv.h>

#include <cerrno>
#include <algorithm>
#include <map>

namespace geryon::search::detail {

namespace {

constexpr char32_t kReplacement = 0xFFFD;

bool equals_ignoring_case(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    char x = a[i], y = b[i];
    if (x >= 'a' && x <= 'z') x = static_cast<char>(x - 32);
    if (y >= 'a' && y <= 'z') y = static_cast<char>(y - 32);
    if (x != y) return false;
  }
  return true;
}

enum class Kind { Ascii, Latin1, Utf8, Utf16Le, Utf16Be, Utf32Le, Utf32Be, Other };

Kind kind_of(std::string_view charset) {
  if (equals_ignoring_case(charset, "US-ASCII") || equals_ignoring_case(charset, "ASCII")) return Kind::Ascii;
  if (equals_ignoring_case(charset, "ISO-8859-1")) return Kind::Latin1;
  if (equals_ignoring_case(charset, "UTF-8")) return Kind::Utf8;
  if (equals_ignoring_case(charset, "UTF-16LE")) return Kind::Utf16Le;
  if (equals_ignoring_case(charset, "UTF-16BE") || equals_ignoring_case(charset, "UTF-16")) return Kind::Utf16Be;
  if (equals_ignoring_case(charset, "UTF-32LE")) return Kind::Utf32Le;
  if (equals_ignoring_case(charset, "UTF-32BE") || equals_ignoring_case(charset, "UTF-32")) return Kind::Utf32Be;
  return Kind::Other;
}

/// iconv converters a thread keeps open, by charset: to and from UTF-32LE.
struct Converter {
  iconv_t to = reinterpret_cast<iconv_t>(-1);    // UTF-32LE to the charset
  iconv_t from = reinterpret_cast<iconv_t>(-1);  // the charset to UTF-32LE
  Converter() = default;
  Converter(const Converter&) = delete;
  Converter& operator=(const Converter&) = delete;
  ~Converter() {
    if (to != reinterpret_cast<iconv_t>(-1)) iconv_close(to);
    if (from != reinterpret_cast<iconv_t>(-1)) iconv_close(from);
  }
};

Converter& converter(std::string_view charset) {
  thread_local std::map<std::string, Converter, std::less<>> open;
  auto it = open.find(charset);
  if (it == open.end()) {
    it = open.try_emplace(std::string(charset)).first;
    it->second.to = iconv_open(it->first.c_str(), "UTF-32LE");
    it->second.from = iconv_open("UTF-32LE", it->first.c_str());
  }
  return it->second;
}

void put32(std::vector<std::uint8_t>& out, char32_t c, bool big) {
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(c >> (big ? 24 - 8 * i : 8 * i)));
}

}  // namespace

std::string with_endian(std::string_view charset, bool big_endian) {
  if (equals_ignoring_case(charset, "UTF-16")) return big_endian ? "UTF-16BE" : "UTF-16LE";
  if (equals_ignoring_case(charset, "UTF-32")) return big_endian ? "UTF-32BE" : "UTF-32LE";
  return std::string(charset);
}

bool known_charset(std::string_view charset) {
  if (kind_of(charset) != Kind::Other) return true;
  return converter(charset).to != reinterpret_cast<iconv_t>(-1);
}

std::optional<std::vector<std::uint8_t>> encode(std::string_view charset, char32_t c) {
  const bool surrogate = c >= 0xD800 && c <= 0xDFFF;
  if (c > 0x10FFFF || surrogate) return std::nullopt;
  std::vector<std::uint8_t> out;
  switch (kind_of(charset)) {
    case Kind::Ascii:
      if (c >= 0x80) return std::nullopt;
      out.push_back(static_cast<std::uint8_t>(c));
      return out;
    case Kind::Latin1:
      if (c >= 0x100) return std::nullopt;
      out.push_back(static_cast<std::uint8_t>(c));
      return out;
    case Kind::Utf8: {
      std::string s;
      append_utf8(s, c);
      return std::vector<std::uint8_t>(s.begin(), s.end());
    }
    case Kind::Utf16Le:
    case Kind::Utf16Be: {
      const bool big = kind_of(charset) == Kind::Utf16Be;
      const auto unit = [&](char16_t u) {
        out.push_back(static_cast<std::uint8_t>(big ? u >> 8 : u & 0xff));
        out.push_back(static_cast<std::uint8_t>(big ? u & 0xff : u >> 8));
      };
      if (c >= 0x10000) {
        const char32_t v = c - 0x10000;
        unit(static_cast<char16_t>(0xD800 + (v >> 10)));
        unit(static_cast<char16_t>(0xDC00 + (v & 0x3ff)));
      } else {
        unit(static_cast<char16_t>(c));
      }
      return out;
    }
    case Kind::Utf32Le:
    case Kind::Utf32Be:
      put32(out, c, kind_of(charset) == Kind::Utf32Be);
      return out;
    case Kind::Other: break;
  }
  Converter& conv = converter(charset);
  if (conv.to == reinterpret_cast<iconv_t>(-1)) return std::nullopt;
  iconv(conv.to, nullptr, nullptr, nullptr, nullptr);
  std::vector<std::uint8_t> in;
  put32(in, c, false);
  char* in_ptr = reinterpret_cast<char*>(in.data());
  std::size_t in_left = in.size();
  char buf[16];
  char* out_ptr = buf;
  std::size_t out_left = sizeof buf;
  if (iconv(conv.to, &in_ptr, &in_left, &out_ptr, &out_left) == static_cast<std::size_t>(-1)) return std::nullopt;
  // A stateful charset's shift back to its start.
  if (iconv(conv.to, nullptr, nullptr, &out_ptr, &out_left) == static_cast<std::size_t>(-1)) return std::nullopt;
  out.assign(reinterpret_cast<std::uint8_t*>(buf), reinterpret_cast<std::uint8_t*>(out_ptr));
  return out;
}

std::string decode(std::string_view charset, std::span<const std::uint8_t> bytes) {
  std::string out;
  switch (kind_of(charset)) {
    case Kind::Ascii:
      for (std::uint8_t b : bytes) append_utf8(out, b < 0x80 ? b : kReplacement);
      return out;
    case Kind::Latin1:
      for (std::uint8_t b : bytes) append_utf8(out, b);
      return out;
    case Kind::Utf8:
      for (char32_t c : code_points(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()))) append_utf8(out, c);
      return out;
    case Kind::Utf16Le:
    case Kind::Utf16Be: {
      const bool big = kind_of(charset) == Kind::Utf16Be;
      for (std::size_t i = 0; i + 1 < bytes.size();) {
        const auto unit = [&](std::size_t at) { return static_cast<char16_t>(big ? (bytes[at] << 8) | bytes[at + 1] : (bytes[at + 1] << 8) | bytes[at]); };
        const char16_t u = unit(i);
        i += 2;
        if (u >= 0xD800 && u <= 0xDBFF && i + 1 < bytes.size()) {
          const char16_t low = unit(i);
          if (low >= 0xDC00 && low <= 0xDFFF) {
            append_utf8(out, 0x10000 + ((static_cast<char32_t>(u) - 0xD800) << 10) + (low - 0xDC00));
            i += 2;
            continue;
          }
        }
        append_utf8(out, u >= 0xD800 && u <= 0xDFFF ? kReplacement : u);
      }
      if (bytes.size() % 2 != 0) append_utf8(out, kReplacement);
      return out;
    }
    case Kind::Utf32Le:
    case Kind::Utf32Be: {
      const bool big = kind_of(charset) == Kind::Utf32Be;
      for (std::size_t i = 0; i + 3 < bytes.size(); i += 4) {
        char32_t c = 0;
        for (int k = 0; k < 4; ++k) c |= static_cast<char32_t>(bytes[i + static_cast<std::size_t>(k)]) << (big ? 24 - 8 * k : 8 * k);
        append_utf8(out, c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF) ? kReplacement : c);
      }
      if (bytes.size() % 4 != 0) append_utf8(out, kReplacement);
      return out;
    }
    case Kind::Other: break;
  }
  Converter& conv = converter(charset);
  if (conv.from == reinterpret_cast<iconv_t>(-1)) return {};
  // glibc's windows-1255 and windows-1258 hold a letter back to compose it with the mark after it;
  // Java's (sun.nio.cs MS1255, MS1258) give each byte its own character, so each is read alone.
  if (equals_ignoring_case(charset, "windows-1255") || equals_ignoring_case(charset, "windows-1258")) {
    for (std::size_t i = 0; i < bytes.size(); ++i) {
      const auto one = decode_one(charset, bytes.subspan(i, 1));
      append_utf8(out, one ? one->first : kReplacement);
    }
    return out;
  }
  iconv(conv.from, nullptr, nullptr, nullptr, nullptr);
  char* in_ptr = const_cast<char*>(reinterpret_cast<const char*>(bytes.data()));
  std::size_t in_left = bytes.size();
  while (in_left > 0) {
    char32_t c[64];
    char* out_ptr = reinterpret_cast<char*>(c);
    std::size_t out_left = sizeof c;
    const std::size_t r = iconv(conv.from, &in_ptr, &in_left, &out_ptr, &out_left);
    const std::size_t n = (sizeof c - out_left) / 4;
    for (std::size_t i = 0; i < n; ++i) append_utf8(out, c[i]);
    if (r == static_cast<std::size_t>(-1) && errno != E2BIG) {
      // A byte that isn't the start of a character, or a cut-off one at the end.
      append_utf8(out, kReplacement);
      ++in_ptr;
      --in_left;
      iconv(conv.from, nullptr, nullptr, nullptr, nullptr);
    }
  }
  // What a stateful converter still holds.
  char32_t rest[8];
  char* rest_ptr = reinterpret_cast<char*>(rest);
  std::size_t rest_left = sizeof rest;
  iconv(conv.from, nullptr, nullptr, &rest_ptr, &rest_left);
  for (std::size_t i = 0; i < (sizeof rest - rest_left) / 4; ++i) append_utf8(out, rest[i]);
  return out;
}

std::optional<std::pair<char32_t, std::size_t>> decode_one(std::string_view charset, std::span<const std::uint8_t> bytes) {
  if (bytes.empty()) return std::nullopt;
  switch (kind_of(charset)) {
    case Kind::Ascii:
      if (bytes[0] >= 0x80) return std::nullopt;
      return std::pair{static_cast<char32_t>(bytes[0]), std::size_t{1}};
    case Kind::Latin1: return std::pair{static_cast<char32_t>(bytes[0]), std::size_t{1}};
    case Kind::Utf8: {
      const std::u32string c = code_points(std::string_view(reinterpret_cast<const char*>(bytes.data()), std::min<std::size_t>(bytes.size(), 4)));
      if (c.empty() || c[0] == kReplacement) return std::nullopt;
      std::string back;
      append_utf8(back, c[0]);
      return std::pair{c[0], back.size()};
    }
    case Kind::Utf16Le:
    case Kind::Utf16Be: {
      if (bytes.size() < 2) return std::nullopt;
      const bool big = kind_of(charset) == Kind::Utf16Be;
      const auto unit = [&](std::size_t at) { return static_cast<char16_t>(big ? (bytes[at] << 8) | bytes[at + 1] : (bytes[at + 1] << 8) | bytes[at]); };
      const char16_t u = unit(0);
      if (u >= 0xD800 && u <= 0xDBFF) {
        if (bytes.size() < 4) return std::nullopt;
        const char16_t low = unit(2);
        if (low < 0xDC00 || low > 0xDFFF) return std::nullopt;
        return std::pair{static_cast<char32_t>(0x10000 + ((static_cast<char32_t>(u) - 0xD800) << 10) + (low - 0xDC00)), std::size_t{4}};
      }
      if (u >= 0xDC00 && u <= 0xDFFF) return std::nullopt;
      return std::pair{static_cast<char32_t>(u), std::size_t{2}};
    }
    case Kind::Utf32Le:
    case Kind::Utf32Be: {
      if (bytes.size() < 4) return std::nullopt;
      const bool big = kind_of(charset) == Kind::Utf32Be;
      char32_t c = 0;
      for (int k = 0; k < 4; ++k) c |= static_cast<char32_t>(bytes[static_cast<std::size_t>(k)]) << (big ? 24 - 8 * k : 8 * k);
      if (c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return std::nullopt;
      return std::pair{c, std::size_t{4}};
    }
    case Kind::Other: break;
  }
  Converter& conv = converter(charset);
  if (conv.from == reinterpret_cast<iconv_t>(-1)) return std::nullopt;
  for (std::size_t n = 1; n <= std::min<std::size_t>(bytes.size(), 4); ++n) {
    iconv(conv.from, nullptr, nullptr, nullptr, nullptr);
    char* in_ptr = const_cast<char*>(reinterpret_cast<const char*>(bytes.data()));
    std::size_t in_left = n;
    char32_t c[2];
    char* out_ptr = reinterpret_cast<char*>(c);
    std::size_t out_left = sizeof c;
    const std::size_t r = iconv(conv.from, &in_ptr, &in_left, &out_ptr, &out_left);
    // A letter a converter holds back (to compose it with a mark after it) comes out on a flush.
    if (r != static_cast<std::size_t>(-1) && in_left == 0 && out_left == sizeof c) iconv(conv.from, nullptr, nullptr, &out_ptr, &out_left);
    if (r != static_cast<std::size_t>(-1) && out_left == sizeof c - 4 && in_left == 0) return std::pair{c[0], n};
    if (r == static_cast<std::size_t>(-1) && errno == EILSEQ) return std::nullopt;  // not a character's start
  }
  return std::nullopt;
}

std::u32string code_points(std::string_view s) {
  std::u32string out;
  for (std::size_t i = 0; i < s.size();) {
    const auto b = static_cast<unsigned char>(s[i]);
    int n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 0;
    if (n == 0 || i + static_cast<std::size_t>(n) > s.size()) {
      out.push_back(kReplacement);
      ++i;
      continue;
    }
    char32_t c = n == 1 ? b : n == 2 ? b & 0x1f : n == 3 ? b & 0x0f : b & 0x07;
    bool ok = true;
    for (int k = 1; k < n; ++k) {
      const auto t = static_cast<unsigned char>(s[i + static_cast<std::size_t>(k)]);
      if ((t >> 6) != 2) ok = false;
      c = (c << 6) | (t & 0x3f);
    }
    // Overlong forms, surrogates and what's past Unicode aren't characters.
    const char32_t least = n == 2 ? 0x80 : n == 3 ? 0x800 : n == 4 ? 0x10000 : 0;
    if (!ok || c < least || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) {
      out.push_back(kReplacement);
      ++i;
      continue;
    }
    out.push_back(c);
    i += static_cast<std::size_t>(n);
  }
  return out;
}

void append_utf8(std::string& out, char32_t c) {
  if (c < 0x80) {
    out += static_cast<char>(c);
  } else if (c < 0x800) {
    out += static_cast<char>(0xC0 | (c >> 6));
    out += static_cast<char>(0x80 | (c & 0x3f));
  } else if (c < 0x10000) {
    out += static_cast<char>(0xE0 | (c >> 12));
    out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
    out += static_cast<char>(0x80 | (c & 0x3f));
  } else {
    out += static_cast<char>(0xF0 | (c >> 18));
    out += static_cast<char>(0x80 | ((c >> 12) & 0x3f));
    out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
    out += static_cast<char>(0x80 | (c & 0x3f));
  }
}

}  // namespace geryon::search::detail
