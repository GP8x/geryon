// RustDemangler, RustDemanglerLegacy, RustDemanglerV0 and RustDemanglerParser of Ghidra 12.2
// (Features/Rust). Each works on Java Strings, so this does too (UTF-16 units, Java's int and long
// arithmetic, its indexes), and where Java throws an unchecked exception this throws ParseError
// with that exception's message, which AbstractDemanglerAnalyzer logs. RustDemanglerV0 is itself a
// port of rustc-demangle (https://github.com/rust-lang/rustc-demangle), Copyright (c) 2014 Alex
// Crichton, licensed under Apache-2.0 or MIT: see NOTICE.

#include "geryon/demangle/rust.hh"

#include <algorithm>
#include <cstdio>
#include <functional>
#include <utility>
#include <vector>

#include "geryon/base/java_char.hh"

namespace geryon::demangle {

namespace {

using JString = std::u16string;
using JView = std::u16string_view;

// --- Java's String operations, with their exceptions ------------------------------------------

/// What String.charAt throws (StringIndexOutOfBoundsException).
[[noreturn]] void index_error(std::int64_t index, std::size_t length) {
  throw ParseError("Index " + std::to_string(index) + " out of bounds for length " + std::to_string(length));
}

/// What String.substring throws (Preconditions.checkFromToIndex, as Ghidra 12.2's JDK words it).
[[noreturn]] void range_error(std::int64_t begin, std::int64_t end, std::size_t length) {
  throw ParseError("Range [" + std::to_string(begin) + ", " + std::to_string(end) + ") out of bounds for length " + std::to_string(length));
}

char16_t char_at(JView s, std::int64_t i) {
  if (i < 0 || i >= static_cast<std::int64_t>(s.size())) index_error(i, s.size());
  return s[static_cast<std::size_t>(i)];
}

JString substring(JView s, std::int64_t begin, std::int64_t end) {
  if (begin < 0 || begin > end || end > static_cast<std::int64_t>(s.size())) range_error(begin, end, s.size());
  return JString(s.substr(static_cast<std::size_t>(begin), static_cast<std::size_t>(end - begin)));
}

JString ascii16(std::string_view s) { return JString(s.begin(), s.end()); }

/// String.replace(CharSequence, CharSequence): each occurrence, left to right.
JString replace_all(JView s, JView target, JView with) {
  JString out;
  std::size_t at = 0;
  for (std::size_t found = s.find(target); found != JView::npos; found = s.find(target, at)) {
    out.append(s.substr(at, found - at));
    out.append(with);
    at = found + target.size();
  }
  out.append(s.substr(at));
  return out;
}

/// String.trim: without the units up to U+0020 at either end.
JView trim(JView s) {
  while (!s.empty() && s.front() <= u' ') s.remove_prefix(1);
  while (!s.empty() && s.back() <= u' ') s.remove_suffix(1);
  return s;
}

/// StringBuilder.appendCodePoint.
void append_code_point(JString& out, std::uint32_t cp) {
  if (cp >= 0x10000) {
    out += static_cast<char16_t>(0xd800 + ((cp - 0x10000) >> 10));
    out += static_cast<char16_t>(0xdc00 + ((cp - 0x10000) & 0x3ff));
  } else {
    out += static_cast<char16_t>(cp);
  }
}

/// String.codePoints: a surrogate pair is one, a lone surrogate itself.
std::vector<std::uint32_t> code_points(JView s) {
  std::vector<std::uint32_t> out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char16_t c = s[i];
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] <= 0xdfff) {
      out.push_back(0x10000 + ((static_cast<std::uint32_t>(c) - 0xd800) << 10) + (static_cast<std::uint32_t>(s[i + 1]) - 0xdc00));
      ++i;
    } else {
      out.push_back(c);
    }
  }
  return out;
}

/// Java's int and long arithmetic, which wraps.
std::int32_t wrap32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
std::int64_t add64(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) + static_cast<std::uint64_t>(b)); }
std::int64_t sub64(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) - static_cast<std::uint64_t>(b)); }
std::int64_t mul64(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) * static_cast<std::uint64_t>(b)); }
/// Java's long division and remainder, which truncate (and throw ArithmeticException for zero).
std::int64_t div64(std::int64_t a, std::int64_t b) {
  if (b == 0) throw ParseError("/ by zero");
  if (b == -1) return sub64(0, a);  // Long.MIN_VALUE / -1 is Long.MIN_VALUE
  return a / b;
}
std::int64_t rem64(std::int64_t a, std::int64_t b) {
  if (b == 0) throw ParseError("/ by zero");
  if (b == -1) return 0;
  return a % b;
}

std::string to_hex(std::uint64_t v) {
  char buffer[24];
  std::snprintf(buffer, sizeof buffer, "%llx", static_cast<unsigned long long>(v));
  return buffer;
}

// --- RustDemanglerLegacy ----------------------------------------------------------------------

/// RUST_LEGACY_HASHID_PATTERN: "h[0-9a-f]{16}", the whole trimmed element.
bool is_uid(JView element) {
  const JView s = trim(element);
  if (s.size() != 17 || s[0] != u'h') return false;
  return std::all_of(s.begin() + 1, s.end(), [](char16_t c) { return (c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'); });
}

}  // namespace

std::optional<std::u16string> rust_legacy(std::string_view in) {
  std::string_view rest;
  if (in.starts_with("_ZN")) {  // expected
    rest = in.substr(3);
  } else if (in.starts_with("ZN")) {  // on Windows, dbghelp may strip the leading underscore
    rest = in.substr(2);
  } else if (in.starts_with("__ZN")) {  // on macOS, symbols get an extra one
    rest = in.substr(4);
  } else {
    return std::nullopt;
  }
  // "\A\p{ASCII}*\z". (A name's UTF-8 bytes past 0x7f are exactly its non-ASCII characters'.)
  if (std::ranges::any_of(rest, [](char c) { return static_cast<unsigned char>(c) >= 0x80; })) return std::nullopt;
  const JString symbol = ascii16(rest);
  const auto length = static_cast<std::int32_t>(symbol.size());

  std::vector<JString> elements;
  std::int32_t i = 0;
  while (i < length && symbol[static_cast<std::size_t>(i)] != u'E') {
    const char16_t c = symbol[static_cast<std::size_t>(i)];
    if (c < u'0' || c > u'9') return std::nullopt;
    const std::int32_t start = i;
    while (i < length && symbol[static_cast<std::size_t>(i)] >= u'0' && symbol[static_cast<std::size_t>(i)] <= u'9') ++i;
    if (i >= length) return std::nullopt;  // missing element after length prefix
    // Integer.parseInt: digits only, so a NumberFormatException (caught) is an overflow.
    const auto parsed = java_char::parse_integer(JView(symbol).substr(static_cast<std::size_t>(start), static_cast<std::size_t>(i - start)), 10, false);
    if (!parsed) return std::nullopt;
    const auto element_length = static_cast<std::int32_t>(*parsed);
    // Java's int sum can wrap negative, which passes the check and fails in substring.
    const std::int32_t end = wrap32(std::int64_t{i} + element_length);
    if (element_length < 0 || end > length) return std::nullopt;
    JString element = substring(symbol, i, end);
    if (element.starts_with(u"_$")) element = element.substr(1);
    elements.push_back(std::move(element));
    i = end;
  }
  if (i >= length || symbol[static_cast<std::size_t>(i)] != u'E') return std::nullopt;

  for (JString& element : elements) {
    static constexpr std::pair<JView, JView> kEscapes[] = {{u"$SP$", u"@"}, {u"$BP$", u"*"}, {u"$RF$", u"&"}, {u"$LT$", u"<"}, {u"$GT$", u">"},
                                                           {u"$LP$", u"("}, {u"$RP$", u")"}, {u"$C$", u","},  {u"..", u"::"}};  // Ghidra's separator
    for (const auto& [from, to] : kEscapes) element = replace_all(element, from, to);
    // The $u..$ escapes. Java reads to the next '$' without looking for the end, and parses the
    // hex with Integer.parseInt (a sign allowed), cutting the value to a char; another escape
    // leaves its closing '$' to be read as an opening one.
    for (std::int64_t k = 0; k < static_cast<std::int64_t>(element.size()); ++k) {
      if (element[static_cast<std::size_t>(k)] != u'$') continue;
      std::int64_t l = k + 1;
      while (char_at(element, l) != u'$') ++l;
      ++l;
      const JString inner = substring(element, k, l);
      if (!inner.starts_with(u"$u")) continue;
      const JString hex = substring(element, k + 2, l - 1);
      const auto num = java_char::parse_integer(hex, 16, false);
      if (!num) throw ParseError("For input string: \"" + java_utf8(hex) + "\" under radix 16");
      const auto replacement = static_cast<char16_t>(static_cast<std::uint32_t>(*num));
      element = substring(element, 0, k) + replacement + substring(element, l, static_cast<std::int64_t>(element.size()));
    }
  }
  // The last element goes if it's the hash.
  if (elements.size() > 1 && is_uid(elements.back())) elements.pop_back();
  JString out;
  for (std::size_t e = 0; e < elements.size(); ++e) {
    if (e != 0) out += u"::";
    out += elements[e];
  }
  return out;
}

namespace {

// --- RustDemanglerV0 --------------------------------------------------------------------------

constexpr std::u16string_view kRecursionLimit = u"{recursion limit reached}";  // RECURSION_LIMIT_MESSAGE
constexpr std::int32_t kMaxDepth = 500;
/// Where Geryon stops a printing that Java would carry on with until it ran out of memory (an
/// exponential run of backrefs, or a huge binder count): Java's OutOfMemoryError's message, which
/// the analyzer's catch of Throwable logs.
constexpr std::size_t kMaxOutput = std::size_t{1} << 24;

/// ParseException, which demangleInternal catches.
struct V0Error {
  bool recursed = false;  ///< RECURSED_TOO_DEEP; otherwise INVALID
};
[[noreturn]] void invalid() { throw V0Error{}; }

/// The checked arithmetic, on longs taken as unsigned.
std::int64_t multiply_exact(std::int64_t a, std::int64_t b) {
  if (a == 0 || b == 0) return 0;
  const std::int64_t result = mul64(a, b);
  if (static_cast<std::uint64_t>(result) / static_cast<std::uint64_t>(a) != static_cast<std::uint64_t>(b)) invalid();
  return result;
}
std::int64_t add_exact(std::int64_t a, std::int64_t b) {
  const std::int64_t result = add64(a, b);
  if (static_cast<std::uint64_t>(result) < static_cast<std::uint64_t>(a)) invalid();
  return result;
}
/// And on ints, Math's.
std::int32_t multiply_exact32(std::int32_t a, std::int32_t b) {
  const std::int64_t r = std::int64_t{a} * b;
  if (r != static_cast<std::int32_t>(r)) invalid();
  return static_cast<std::int32_t>(r);
}
std::int32_t add_exact32(std::int32_t a, std::int32_t b) {
  const std::int64_t r = std::int64_t{a} + b;
  if (r != static_cast<std::int32_t>(r)) invalid();
  return static_cast<std::int32_t>(r);
}

bool is_hex_digit(char16_t c) { return (c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F'); }
int hex_value(char16_t c) {
  if (c >= u'0' && c <= u'9') return c - u'0';
  if (c >= u'a' && c <= u'f') return 10 + (c - u'a');
  return 10 + (c - u'A');  // the nibbles were checked
}

/// basicType.
std::u16string_view basic_type(char16_t tag) {
  switch (tag) {
    case u'a': return u"i8";
    case u'b': return u"bool";
    case u'c': return u"char";
    case u'd': return u"f64";
    case u'e': return u"str";
    case u'f': return u"f32";
    case u'h': return u"u8";
    case u'i': return u"isize";
    case u'j': return u"usize";
    case u'l': return u"i32";
    case u'm': return u"u32";
    case u'n': return u"i128";
    case u'o': return u"u128";
    case u'p': return u"_";
    case u's': return u"i16";
    case u't': return u"u16";
    case u'u': return u"()";
    case u'v': return u"...";
    case u'x': return u"i64";
    case u'y': return u"u64";
    case u'z': return u"!";
    default: return {};
  }
}

/// String.split("_"): the parts between underscores, the empty ones at the end dropped.
std::vector<JString> split_underscores(JView s) {
  std::vector<JString> out;
  std::size_t at = 0;
  for (std::size_t found = s.find(u'_'); found != JView::npos; found = s.find(u'_', at)) {
    out.emplace_back(s.substr(at, found - at));
    at = found + 1;
  }
  out.emplace_back(s.substr(at));
  while (!out.empty() && out.back().empty()) out.pop_back();
  return out;
}

/// HexNibbles.
struct HexNibbles {
  JString nibbles;

  /// tryParseUInt: at most 16 nibbles past the leading zeros, as a (signed) long.
  [[nodiscard]] std::optional<std::int64_t> uint() const {
    std::size_t i = 0;
    while (i < nibbles.size() && nibbles[i] == u'0') ++i;
    if (nibbles.size() - i > 16) return std::nullopt;
    std::uint64_t value = 0;
    for (; i < nibbles.size(); ++i) value = (value << 4) | static_cast<std::uint64_t>(hex_value(nibbles[i]));
    return static_cast<std::int64_t>(value);
  }

  /// tryParseStr: the bytes as strict UTF-8 (CharsetDecoder's REPORT), none if they aren't.
  [[nodiscard]] std::optional<JString> str() const {
    if ((nibbles.size() & 1) != 0) return std::nullopt;
    std::vector<std::uint8_t> bytes(nibbles.size() / 2);
    for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<std::uint8_t>((hex_value(nibbles[2 * i]) << 4) | hex_value(nibbles[2 * i + 1]));
    JString out;
    for (std::size_t i = 0; i < bytes.size();) {
      const std::uint8_t b = bytes[i];
      if (b < 0x80) {
        out += static_cast<char16_t>(b);
        ++i;
        continue;
      }
      std::size_t n = 0;
      std::uint32_t cp = 0, least = 0;
      if (b >= 0xc2 && b <= 0xdf) {
        n = 2, cp = b & 0x1fU, least = 0x80;
      } else if (b >= 0xe0 && b <= 0xef) {
        n = 3, cp = b & 0x0fU, least = 0x800;
      } else if (b >= 0xf0 && b <= 0xf4) {
        n = 4, cp = b & 0x07U, least = 0x10000;
      } else {
        return std::nullopt;
      }
      if (i + n > bytes.size()) return std::nullopt;
      for (std::size_t k = 1; k < n; ++k) {
        if ((bytes[i + k] & 0xc0) != 0x80) return std::nullopt;
        cp = (cp << 6) | (bytes[i + k] & 0x3fU);
      }
      if (cp < least || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return std::nullopt;
      append_code_point(out, cp);
      i += n;
    }
    return out;
  }
};

/// Ident: an identifier's ASCII part and its punycode.
struct Ident {
  JString ascii, punycode;

  [[nodiscard]] bool empty() const { return ascii.empty() && punycode.empty(); }

  [[nodiscard]] JString render() const {
    if (punycode.empty()) return ascii;
    const std::optional<std::vector<std::int32_t>> decoded = decode_punycode();
    if (!decoded) {
      JString out = u"punycode{";
      if (!ascii.empty()) out += ascii + u'-';
      return out + punycode + u'}';
    }
    JString out;
    for (const std::int32_t cp : *decoded) append_code_point(out, static_cast<std::uint32_t>(cp));
    return out;
  }

  /// decodePunycode, with Java's longs: what's malformed or overflows gives none, but a value
  /// that only Java's signed arithmetic makes negative goes on (to an IndexOutOfBoundsException,
  /// or ArithmeticException), as Java's does.
  [[nodiscard]] std::optional<std::vector<std::int32_t>> decode_punycode() const {
    if (punycode.empty()) return std::nullopt;
    std::vector<std::int32_t> output(ascii.begin(), ascii.end());
    constexpr std::int32_t kBase = 36, kTMin = 1, kTMax = 26, kSkew = 38;
    std::int32_t damp = 700, bias = 72;
    std::int64_t i = 0, n = 0x80;
    std::size_t index = 0;
    try {
      while (index < punycode.size()) {
        std::int64_t delta = 0, w = 1;
        std::int32_t k = kBase;
        while (true) {
          if (index >= punycode.size()) return std::nullopt;
          const char16_t c = punycode[index++];
          std::int32_t digit = 0;
          if (c >= u'a' && c <= u'z') {
            digit = c - u'a';
          } else if (c >= u'0' && c <= u'9') {
            digit = 26 + (c - u'0');
          } else {
            return std::nullopt;
          }
          delta = add_exact(delta, multiply_exact(w, digit));
          const std::int32_t t = std::clamp(wrap32(std::int64_t{k} - bias), kTMin, kTMax);
          if (digit < t) break;
          w = multiply_exact(w, kBase - t);
          k = wrap32(std::int64_t{k} + kBase);
        }
        const auto out_len = static_cast<std::int32_t>(output.size() + 1);
        i = add_exact(i, delta);
        n = add_exact(n, div64(i, out_len));
        i = rem64(i, out_len);
        const std::int32_t point = wrap32(n);
        if (point < 0 || point > 0x10ffff || i > 0x7fffffff) return std::nullopt;  // !Character.isValidCodePoint((int) n)
        const std::int32_t at = wrap32(i);
        if (at < 0 || at > static_cast<std::int32_t>(output.size())) {  // ArrayList.add's IndexOutOfBoundsException
          throw ParseError("Index: " + std::to_string(at) + ", Size: " + std::to_string(output.size()));
        }
        output.insert(output.begin() + at, point);
        ++i;
        delta = div64(delta, damp);
        damp = 2;
        delta = add64(delta, div64(delta, out_len));
        std::int32_t k_adjust = 0;
        while (delta > (std::int64_t{kBase - kTMin} * kTMax) / 2) {
          delta = div64(delta, kBase - kTMin);
          k_adjust = wrap32(std::int64_t{k_adjust} + kBase);
        }
        bias = wrap32(std::int64_t{k_adjust} + wrap32(div64(mul64(kBase - kTMin + 1, delta), add64(delta, kSkew))));
      }
    } catch (const V0Error&) {
      return std::nullopt;
    }
    return output;
  }
};

/// Parser: a cursor over the mangled symbol (after its prefix, all ASCII), with its depth.
struct Parser {
  const JString* sym = nullptr;
  std::int32_t next = 0;
  std::int32_t depth = 0;

  [[nodiscard]] std::int32_t length() const { return static_cast<std::int32_t>(sym->size()); }
  /// The next unit, or -1 at the end. A backref's cursor can be negative, where charAt throws.
  [[nodiscard]] int peek() const {
    if (next >= length()) return -1;
    return char_at(*sym, next);
  }
  bool eat(char16_t expected) {
    if (peek() == expected) {
      ++next;
      return true;
    }
    return false;
  }
  char16_t take() {
    if (next >= length()) invalid();
    const std::int32_t at = next++;
    return char_at(*sym, at);
  }
  void push_depth() {
    ++depth;
    if (depth > kMaxDepth) throw V0Error{true};
  }
  void pop_depth() { --depth; }
  [[nodiscard]] JString remaining() const { return substring(*sym, next, length()); }

  HexNibbles hex_nibbles() {
    const std::int32_t start = next;
    while (true) {
      const char16_t c = take();
      if (is_hex_digit(c)) continue;
      if (c == u'_') break;
      invalid();
    }
    return HexNibbles{substring(*sym, start, std::int64_t{next} - 1)};
  }
  std::int32_t digit10() {
    const int p = peek();
    if (p >= '0' && p <= '9') {
      ++next;
      return p - '0';
    }
    invalid();
  }
  std::int32_t digit62() {
    const int p = peek();
    if (p >= '0' && p <= '9') {
      ++next;
      return p - '0';
    }
    if (p >= 'a' && p <= 'z') {
      ++next;
      return 10 + (p - 'a');
    }
    if (p >= 'A' && p <= 'Z') {
      ++next;
      return 36 + (p - 'A');
    }
    invalid();
  }
  std::int64_t integer62() {
    if (eat(u'_')) return 0;
    std::int64_t value = 0;
    while (!eat(u'_')) {
      const std::int32_t digit = digit62();
      value = add_exact(multiply_exact(value, 62), digit);
    }
    return add_exact(value, 1);
  }
  std::int64_t opt_integer62(char16_t tag) {
    if (!eat(tag)) return 0;
    return add_exact(integer62(), 1);
  }
  std::int64_t disambiguator() { return opt_integer62(u's'); }
  /// namespace: an upper-case letter's own, none for a lower-case one.
  std::optional<char16_t> name_space() {
    const char16_t c = take();
    if (c >= u'A' && c <= u'Z') return c;
    if (c >= u'a' && c <= u'z') return std::nullopt;
    invalid();
  }
  /// backref: a cursor at the offset. Java compares the offset as a signed long and then cuts it
  /// to an int, so an offset of 2^63 or more passes and lands wherever its low 32 bits say.
  Parser backref() {
    const std::int32_t start = next - 1;
    const std::int64_t offset = integer62();
    if (offset >= start) invalid();
    Parser p{sym, wrap32(offset), depth};
    p.push_depth();
    return p;
  }
  Ident ident() {
    const bool is_punycode = eat(u'u');
    std::int32_t len = digit10();
    if (len != 0) {
      while (true) {
        const int p = peek();
        if (p < '0' || p > '9') break;
        ++next;
        len = multiply_exact32(len, 10);
        len = add_exact32(len, p - '0');
      }
    }
    eat(u'_');
    // As in the legacy demangler, Java's int sum can wrap past the check into substring.
    const std::int32_t end = wrap32(std::int64_t{next} + len);
    if (len < 0 || end > length()) invalid();
    const JString raw = substring(*sym, next, end);
    next = end;
    if (!is_punycode) return Ident{raw, {}};
    const std::size_t sep = raw.rfind(u'_');
    Ident out;
    if (sep != JString::npos) {
      out.ascii = raw.substr(0, sep);
      out.punycode = raw.substr(sep + 1);
    } else {
      out.punycode = raw;
    }
    if (out.punycode.empty()) invalid();
    return out;
  }
};

/// Printer: rustc-demangle's formatter, which a dry run (no output) uses to parse.
class Printer {
 public:
  Printer(Parser parser, JString* out, bool alternate) : parser_(parser), out_(out), alternate_(alternate) {}

  static Parser dry_run_parse_path(Parser parser, bool in_value, bool alternate) {
    Printer printer(parser, nullptr, alternate);
    printer.print_path(in_value);
    return printer.parser_;
  }

  [[nodiscard]] JString remaining() const { return parser_.remaining(); }

  void print_path(bool in_value) {
    parser_.push_depth();
    const char16_t tag = parser_.take();
    switch (tag) {
      case u'C': {  // crate root
        const std::int64_t dis = parser_.disambiguator();
        const Ident name = parser_.ident();
        print(name.render());
        if (dis != 0 && !alternate_) {
          print(u'[');
          print(ascii16(to_hex(static_cast<std::uint64_t>(dis))));
          print(u']');
        }
        break;
      }
      case u'N': {  // nested path
        const std::optional<char16_t> ns = parser_.name_space();
        print_path(in_value);
        const std::int64_t dis = parser_.disambiguator();
        const Ident name = parser_.ident();
        if (ns) {
          print(u"::{");
          if (*ns == u'C') {
            print(u"closure");
          } else if (*ns == u'S') {
            print(u"shim");
          } else {
            print(*ns);
          }
          if (!name.empty()) {
            print(u':');
            print(name.render());
          }
          print(u'#');
          print_long(dis);  // as a signed long
          print(u'}');
        } else if (!name.empty()) {
          print(u"::");
          print(name.render());
        }
        break;
      }
      case u'M':    // inherent impl
      case u'X':    // trait impl
      case u'Y': {  // trait definition
        if (tag != u'Y') {
          parser_.disambiguator();
          skipping_printing([&] { print_path(false); });
        }
        print(u'<');
        print_type();
        if (tag != u'M') {
          print(u" as ");
          print_path(false);
        }
        print(u'>');
        break;
      }
      case u'I': {  // generic arguments
        print_path(in_value);
        if (in_value) print(u"::");
        print(u'<');
        print_sep_list([&] { print_generic_arg(); }, u", ");
        print(u'>');
        break;
      }
      case u'B': print_backref([&] { print_path(in_value); }); break;
      default: invalid();
    }
    parser_.pop_depth();
  }

 private:
  void print_generic_arg() {
    if (parser_.eat(u'L')) {
      print_lifetime(parser_.integer62());
    } else if (parser_.eat(u'K')) {
      print_const(false);
    } else {
      print_type();
    }
  }

  void print_type() {
    const char16_t tag = parser_.take();
    if (const std::u16string_view basic = basic_type(tag); !basic.empty()) {
      print(basic);
      return;
    }
    parser_.push_depth();
    switch (tag) {
      case u'R':    // &T
      case u'Q': {  // &mut T
        print(u'&');
        if (parser_.eat(u'L')) {
          const std::int64_t lt = parser_.integer62();
          if (lt != 0) {
            print_lifetime(lt);
            print(u' ');
          }
        }
        if (tag != u'R') print(u"mut ");
        print_type();
        break;
      }
      case u'P':    // *const T
      case u'O': {  // *mut T
        print(u'*');
        print(tag == u'P' ? u"const " : u"mut ");
        print_type();
        break;
      }
      case u'A':    // [T; N]
      case u'S': {  // [T]
        print(u'[');
        print_type();
        if (tag == u'A') {
          print(u"; ");
          print_const(true);
        }
        print(u']');
        break;
      }
      case u'T': {  // tuple
        print(u'(');
        const int count = print_sep_list([&] { print_type(); }, u", ");
        if (count == 1) print(u',');
        print(u')');
        break;
      }
      case u'F': {  // fn(...) -> ...
        in_binder([&] {
          const bool is_unsafe = parser_.eat(u'U');
          std::optional<JString> abi;
          if (parser_.eat(u'K')) {
            if (parser_.eat(u'C')) {
              abi = u"C";
            } else {
              const Ident ident = parser_.ident();
              if (!ident.punycode.empty() || ident.ascii.empty()) invalid();
              abi = ident.ascii;
            }
          }
          if (is_unsafe) print(u"unsafe ");
          if (abi) {
            print(u"extern \"");
            const std::vector<JString> parts = split_underscores(*abi);
            for (std::size_t i = 0; i < parts.size(); ++i) {
              if (i != 0) print(u'-');
              print(parts[i]);
            }
            print(u"\" ");
          }
          print(u"fn(");
          print_sep_list([&] { print_type(); }, u", ");
          print(u')');
          if (!parser_.eat(u'u')) {
            print(u" -> ");
            print_type();
          }
        });
        break;
      }
      case u'D': {  // dyn Trait + bounds
        print(u"dyn ");
        in_binder([&] { print_sep_list([&] { print_dyn_trait(); }, u" + "); });
        if (!parser_.eat(u'L')) invalid();
        const std::int64_t lt = parser_.integer62();
        if (lt != 0) {
          print(u" + ");
          print_lifetime(lt);
        }
        break;
      }
      case u'B': print_backref([&] { print_type(); }); break;
      case u'W': {  // pattern type
        print_type();
        print(u" is ");
        print_pat();
        break;
      }
      default:
        --parser_.next;  // a path
        print_path(false);
        break;
    }
    parser_.pop_depth();
  }

  bool print_path_maybe_open_generics() {
    if (parser_.eat(u'B')) {
      bool open = false;
      print_backref([&] { open = print_path_maybe_open_generics(); });
      return open;
    }
    if (parser_.eat(u'I')) {
      print_path(false);
      print(u'<');
      print_sep_list([&] { print_generic_arg(); }, u", ");
      return true;
    }
    print_path(false);
    return false;
  }

  void print_dyn_trait() {
    bool open = print_path_maybe_open_generics();
    while (parser_.eat(u'p')) {
      if (!open) {
        print(u'<');
        open = true;
      } else {
        print(u", ");
      }
      const Ident name = parser_.ident();
      print(name.render());
      print(u" = ");
      print_type();
    }
    if (open) print(u'>');
  }

  void print_pat() {
    const char16_t tag = parser_.take();
    switch (tag) {
      case u'R':
        print_const(false);
        print(u"..=");
        print_const(false);
        break;
      case u'O':
        parser_.push_depth();
        print_pat();
        while (!parser_.eat(u'E')) {
          print(u" | ");
          print_pat();
        }
        parser_.pop_depth();
        break;
      case u'N': print(u"!null"); break;
      default: invalid();
    }
  }

  void print_const(bool in_value) {
    const char16_t tag = parser_.take();
    parser_.push_depth();
    bool opened_brace = false;
    const bool require_wrap = !in_value;
    const auto open_brace = [&] {
      if (require_wrap) {
        opened_brace = true;
        print(u'{');
      }
    };
    switch (tag) {
      case u'p': print(u'_'); break;
      case u'h':
      case u't':
      case u'm':
      case u'y':
      case u'o':
      case u'j': print_const_uint(tag); break;
      case u'a':
      case u's':
      case u'l':
      case u'x':
      case u'n':
      case u'i':
        if (parser_.eat(u'n')) print(u'-');
        print_const_uint(tag);
        break;
      case u'b': {
        const std::optional<std::int64_t> v = parser_.hex_nibbles().uint();
        if (!v) invalid();
        if (*v == 0) {
          print(u"false");
        } else if (*v == 1) {
          print(u"true");
        } else {
          invalid();
        }
        break;
      }
      case u'c': {
        const std::optional<std::int64_t> value = parser_.hex_nibbles().uint();
        if (!value || *value < 0 || *value > 0x10ffff) invalid();
        // Character.toChars: a surrogate's value is that one unit.
        JString data;
        append_code_point(data, static_cast<std::uint32_t>(*value));
        print_quoted(u'\'', data);
        break;
      }
      case u'e':
        open_brace();
        print(u'*');
        print_const_str();
        break;
      case u'R':
      case u'Q':
        if (tag == u'R' && parser_.eat(u'e')) {
          print_const_str();
        } else {
          open_brace();
          print(u'&');
          if (tag != u'R') print(u"mut ");
          print_const(true);
        }
        break;
      case u'A':
        open_brace();
        print(u'[');
        print_sep_list([&] { print_const(true); }, u", ");
        print(u']');
        break;
      case u'T': {
        open_brace();
        print(u'(');
        const int count = print_sep_list([&] { print_const(true); }, u", ");
        if (count == 1) print(u',');
        print(u')');
        break;
      }
      case u'V': {
        open_brace();
        print_path(true);
        const char16_t variant = parser_.take();
        switch (variant) {
          case u'U': break;
          case u'T':
            print(u'(');
            print_sep_list([&] { print_const(true); }, u", ");
            print(u')');
            break;
          case u'S':
            print(u" { ");
            print_sep_list(
                [&] {
                  parser_.disambiguator();
                  const Ident name = parser_.ident();
                  print(name.render());
                  print(u": ");
                  print_const(true);
                },
                u", ");
            print(u" }");
            break;
          default: invalid();
        }
        break;
      }
      case u'B': print_backref([&] { print_const(in_value); }); break;
      default: invalid();
    }
    if (opened_brace) print(u'}');
    parser_.pop_depth();
  }

  /// printConstStrLiteral, bare or not: Java's two branches print the same.
  void print_const_str() {
    const std::optional<JString> decoded = parser_.hex_nibbles().str();
    if (!decoded) invalid();
    print_quoted(u'"', *decoded);
  }

  void print_const_uint(char16_t type_tag) {
    const HexNibbles hex = parser_.hex_nibbles();
    if (const std::optional<std::int64_t> value = hex.uint()) {
      print_long(*value);  // a value of 2^63 or more prints negative, as Java's long does
    } else {
      print(u"0x");
      print(hex.nibbles);
    }
    if (const std::u16string_view type = basic_type(type_tag); !type.empty() && !alternate_) print(type);
  }

  /// printBackref: a dry run checks the offset but doesn't follow it.
  void print_backref(const std::function<void()>& consumer) {
    const Parser backref = parser_.backref();
    if (out_ == nullptr) return;
    const Parser saved = parser_;
    parser_ = backref;
    consumer();
    parser_ = saved;
  }

  /// inBinder: for<'a, ...>. Java's loop counts an int up to a (signed) long, which only the
  /// output limit stops for a huge count.
  void in_binder(const std::function<void()>& consumer) {
    const std::int64_t count = parser_.opt_integer62(u'G');
    if (out_ == nullptr) {
      consumer();
      return;
    }
    if (count > 0) {
      print(u"for<");
      for (std::int32_t i = 0; i < count; i = wrap32(std::int64_t{i} + 1)) {
        if (i != 0) print(u", ");
        bound_lifetime_depth_ = wrap32(std::int64_t{bound_lifetime_depth_} + 1);
        print_lifetime(1);
      }
      print(u"> ");
    }
    consumer();
    bound_lifetime_depth_ = wrap32(std::int64_t{bound_lifetime_depth_} - wrap32(count));
  }

  int print_sep_list(const std::function<void()>& consumer, std::u16string_view sep) {
    int count = 0;
    while (!parser_.eat(u'E')) {
      if (count != 0) print(sep);
      consumer();
      ++count;
    }
    return count;
  }

  void print_lifetime(std::int64_t lt) {
    if (out_ == nullptr) return;
    print(u'\'');
    if (lt == 0) {
      print(u'_');
      return;
    }
    const std::int64_t depth = sub64(bound_lifetime_depth_, lt);
    if (depth < 0) invalid();
    if (depth < 26) {
      print(static_cast<char16_t>(u'a' + depth));
    } else {
      print(u'_');
      print_long(depth);
    }
  }

  void skipping_printing(const std::function<void()>& consumer) {
    JString* original = out_;
    out_ = nullptr;
    consumer();
    out_ = original;
  }

  void grew() {
    if (out_->size() > kMaxOutput) throw ParseError("Java heap space");
  }
  void print(std::u16string_view text) {
    if (out_ == nullptr) return;
    out_->append(text);
    grew();
  }
  void print(char16_t c) {
    if (out_ == nullptr) return;
    *out_ += c;
    grew();
  }
  void print_long(std::int64_t value) {
    if (out_ != nullptr) print(ascii16(std::to_string(value)));
  }

  void print_quoted(char16_t quote, JView data) {
    if (out_ == nullptr) return;
    *out_ += quote;
    for (const std::uint32_t cp : code_points(data)) {
      if ((quote == u'\'' && cp == '"') || (quote == u'"' && cp == '\'')) {
        append_code_point(*out_, cp);
        continue;
      }
      switch (cp) {
        case '\\': *out_ += u"\\\\"; break;
        case '\n': *out_ += u"\\n"; break;
        case '\r': *out_ += u"\\r"; break;
        case '\t': *out_ += u"\\t"; break;
        case '\0': *out_ += u"\\0"; break;
        case '"': *out_ += quote == u'"' ? u"\\\"" : u"\""; break;
        case '\'': *out_ += quote == u'\'' ? u"\\'" : u"'"; break;
        default:
          if (cp < 0x20 || cp == 0x7f) {
            char buffer[8];
            std::snprintf(buffer, sizeof buffer, "\\x%02x", static_cast<unsigned>(cp));
            *out_ += ascii16(buffer);
          } else {
            append_code_point(*out_, cp);
          }
      }
    }
    *out_ += quote;
    grew();
  }

  Parser parser_;
  JString* out_;
  std::int32_t bound_lifetime_depth_ = 0;
  bool alternate_;
};

/// stripPrefix.
std::optional<std::string_view> strip_prefix(std::string_view symbol) {
  if (symbol.size() > 2 && symbol.starts_with("_R")) return symbol.substr(2);
  if (symbol.size() > 1 && symbol.starts_with("R")) return symbol.substr(1);
  if (symbol.size() > 3 && symbol.starts_with("__R")) return symbol.substr(3);
  return std::nullopt;
}

bool upper(int c) { return c >= 'A' && c <= 'Z'; }

}  // namespace

std::optional<std::u16string> rust_v0(std::string_view symbol, bool alternate) {
  if (symbol.empty()) return std::nullopt;
  const std::optional<std::string_view> stripped = strip_prefix(symbol);
  if (!stripped || stripped->empty()) return std::nullopt;
  if (std::ranges::any_of(*stripped, [](char c) { return static_cast<unsigned char>(c) >= 0x80; })) return std::nullopt;  // isAscii
  if (!upper(stripped->front())) return std::nullopt;
  const JString inner = ascii16(*stripped);
  try {
    const Parser parser{&inner, 0, 0};
    try {
      const Parser after_first = Printer::dry_run_parse_path(parser, false, alternate);
      if (upper(after_first.peek())) Printer::dry_run_parse_path(after_first, false, alternate);
    } catch (const V0Error&) {
      return std::nullopt;
    }
    JString out;
    Printer printer(parser, &out, alternate);
    printer.print_path(true);
    const JString suffix = printer.remaining();
    // A suffix that isn't LLVM's or a version's is kept (".0.0" from a static's promotion).
    if (!suffix.empty() && suffix.starts_with(u".") && !suffix.starts_with(u".llvm") && !suffix.starts_with(u"@@")) out += suffix;
    return out;
  } catch (const V0Error& e) {
    if (e.recursed) return JString(kRecursionLimit);
    return std::nullopt;
  }
}

namespace {

// --- RustDemanglerParser ----------------------------------------------------------------------

/// CondensedString.convertGenericSpace: inside <> and (), a space between two letters or digits
/// becomes '_' and any other goes; then trimmed.
JString remove_bad_spaces(JView name) {
  JString out;
  int depth = 0;
  char16_t last = 0;  // NULL_CHAR
  for (std::size_t i = 0; i < name.size(); ++i) {
    const char16_t ch = name[i];
    if (ch == u'<' || ch == u'(') {
      ++depth;
    } else if ((ch == u'>' || ch == u')') && depth != 0) {
      --depth;
    }
    if (depth > 0 && ch == u' ') {
      const char16_t next = i + 1 < name.size() ? name[i + 1] : char16_t{0};
      // isSurroundedByCharacters: Character.isLetterOrDigit of each unit (a surrogate isn't).
      if (last != 0 && next != 0 && java_char::is_letter_or_digit(last) && java_char::is_letter_or_digit(next)) out += u'_';
    } else {
      out += ch;
    }
    last = ch;
  }
  return JString(trim(out));
}

}  // namespace

std::string java_utf8(std::u16string_view s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    std::uint32_t cp = s[i];
    if (cp >= 0xd800 && cp <= 0xdfff) {
      if (cp <= 0xdbff && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (static_cast<std::uint32_t>(s[i + 1]) - 0xdc00);
        ++i;
      } else {
        out += '?';
        continue;
      }
    }
    if (cp < 0x80) {
      out += static_cast<char>(cp);
    } else if (cp < 0x800) {
      out += static_cast<char>(0xc0 | (cp >> 6));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      out += static_cast<char>(0xe0 | (cp >> 12));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    } else {
      out += static_cast<char>(0xf0 | (cp >> 18));
      out += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    }
  }
  return out;
}

bool rust_format_available(RustFormat format, bool deprecated) { return format != RustFormat::V0 || !deprecated; }

std::string_view rust_format_name(RustFormat format) {
  switch (format) {
    case RustFormat::Legacy: return "LEGACY";
    case RustFormat::V0: return "V0";
    case RustFormat::Auto: break;
  }
  return "AUTO";
}

std::optional<RustFormat> rust_format(std::string_view name) {
  if (name == "AUTO") return RustFormat::Auto;
  if (name == "LEGACY") return RustFormat::Legacy;
  if (name == "V0") return RustFormat::V0;
  return std::nullopt;
}

bool is_rust_mangled(std::string_view name) {
  return name.starts_with("_ZN") || name.starts_with("__ZN") || name.starts_with("_R") || name.starts_with("__R");
}

NodePtr demangle_rust(std::string_view mangled, const RustOptions& options) {
  if (options.only_known_patterns && !is_rust_mangled(mangled)) return nullptr;  // skip
  std::optional<JString> demangled;
  if (options.format == RustFormat::Legacy || options.format == RustFormat::Auto) demangled = rust_legacy(mangled);
  if (options.format == RustFormat::V0 || (options.format == RustFormat::Auto && !demangled)) demangled = rust_v0(mangled);
  if (!demangled) return nullptr;

  // RustDemanglerParser.parse: a DemangledFunction, its name and namespaces from the condensed
  // text (SymbolPathParser.parse(name, false)), each namespace condensed again.
  const std::string original = java_utf8(*demangled);
  const std::string name = java_utf8(remove_bad_spaces(*demangled));
  NodePtr function = make_node(Kind::Function, mangled, original, std::nullopt);
  const std::vector<std::string> names = parse_symbol_path(name, false);
  NodePtr ns;
  if (names.size() > 1) {
    // convertToNamespaces: the innermost made first.
    NodePtr inner;
    for (std::size_t i = names.size() - 1; i-- > 0;) {
      NodePtr part = make_node(Kind::Type, mangled, original, java_utf8(remove_bad_spaces(java_char::utf16(names[i]))));
      if (inner == nullptr) {
        ns = part;
      } else {
        inner->ns = part;
      }
      inner = part;
    }
  }
  function->set_name(names.back());
  function->ns = ns;
  function->signature_source_default = true;  // restricted to the name, namespace and calling convention
  if (options.apply_calling_convention) function->convention = std::string(kRustCall);
  return function;
}

}  // namespace geryon::demangle
