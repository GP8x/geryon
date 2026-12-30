// Defined data and its value representation (DataDB.getDefaultValueRepresentation), with
// each built-in's rendering following the Java class it inherits getRepresentation from.

#include "geryon/program/data.hh"

#include "big_float.hh"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <iconv.h>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <set>

#include "geryon/base/java_char.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/writer.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/resource_types.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/symbols.hh"

namespace geryon::program {

namespace {

constexpr const char* kUnknown = "??";
constexpr const char* kUnknownDots = "??...";
constexpr int kMaxStringLength = 16 * 1024;  // StringDataInstance.MAX_STRING_LENGTH
constexpr int kMaxDepth = 64;

template <class F>
Result<void> scan(const db::Database& d, std::string_view table, F&& f) {
  const db::TableInfo* t = d.find_table(table);
  if (t == nullptr) return {};
  return d.scan(*t, [&](const db::Record& rec) {
    f(rec);
    return true;
  });
}

/// A UTF-8 string's code points (a Java String's, by its surrogate pairs).
std::u32string code_points(std::string_view utf8) {
  const std::u16string u = java_char::utf16(utf8);
  std::u32string out;
  for (std::size_t i = 0; i < u.size(); ++i) {
    const char16_t c = u[i];
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < u.size() && u[i + 1] >= 0xdc00 && u[i + 1] < 0xe000) {
      out.push_back(0x10000 + ((static_cast<char32_t>(c) - 0xd800) << 10) + (static_cast<char32_t>(u[i + 1]) - 0xdc00));
      ++i;
    } else {
      out.push_back(c);
    }
  }
  return out;
}

/// StringDataInstance.getTranslatedStringRepresentation: the translation in » «.
std::string translated_representation(std::string_view translated) { return "\u00bb" + std::string(translated) + "\u00ab"; }

// --- memory ----------------------------------------------------------------------------

/// Memory at a code unit's address, as DataDB serves it (MemBuffer).
class MemBuf {
 public:
  MemBuf(const Program& p, Address a) : p_(&p), a_(a) {}
  /// Just these bytes (ByteMemBufferImpl), big-endian or not.
  MemBuf(std::vector<std::uint8_t> bytes, bool big_endian) : bytes_(std::move(bytes)), big_(big_endian) {}

  /// Memory.getBytes through consecutive blocks, a mapped one read through to what it maps; an
  /// uninitialized block makes the whole read fail (MemoryAccessException), which CodeUnitDB
  /// reports as 0 bytes.
  std::size_t read(std::uint64_t offset, std::span<std::uint8_t> out) const {
    if (p_ == nullptr) {
      if (offset >= bytes_.size()) return 0;
      const std::size_t n = std::min<std::size_t>(out.size(), bytes_.size() - static_cast<std::size_t>(offset));
      std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset), n, out.begin());
      return n;
    }
    std::size_t n = 0;
    const AddressSpace* space = a_.space;
    while (n < out.size()) {
      const std::uint64_t at = a_.offset + offset + n;
      if (at < a_.offset || at > space->max_offset()) break;
      const MemoryBlock* b = p_->block_at(Address{space, at});
      if (b == nullptr) break;
      if (!b->initialized() && !b->mapped()) return 0;
      const std::uint64_t in_block = b->end().offset - at + 1;
      const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(in_block, out.size() - n));
      auto part = std::as_writable_bytes(out.subspan(n, chunk));
      if (!p_->read_block(*b, at - b->start.offset, part)) return 0;
      n += chunk;
    }
    return n;
  }
  bool read_all(std::uint64_t offset, std::span<std::uint8_t> out) const { return read(offset, out) == out.size(); }
  /// MemBuffer.isInitializedMemory: whether byte 0 can be read (the block at the address holds
  /// bytes, or maps memory that does; a bare byte buffer isn't empty).
  bool initialized() const {
    if (p_ == nullptr) return !bytes_.empty();
    const MemoryBlock* b = p_->block_at(a_);
    if (b == nullptr) return false;
    if (b->initialized()) return true;
    std::array<std::byte, 1> one{};
    return b->mapped() && p_->read_block(*b, a_.offset - b->start.offset, one).has_value();
  }
  bool big_endian() const { return p_ == nullptr ? big_ : p_->big_endian(); }
  Address address() const { return a_; }

 private:
  const Program* p_ = nullptr;
  Address a_;
  std::vector<std::uint8_t> bytes_;
  bool big_ = true;
};

/// Bytes in memory order to a value, big-endian or not.
std::uint64_t to_u64(std::span<const std::uint8_t> b, bool big_endian) {
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < b.size() && i < 8; ++i) {
    const std::uint8_t x = big_endian ? b[i] : b[b.size() - 1 - i];
    v = (v << 8) | x;
  }
  return v;
}

std::string upper_hex(std::uint64_t v) {
  char buf[20];
  std::snprintf(buf, sizeof buf, "%llX", static_cast<unsigned long long>(v));
  return buf;
}

/// Unsigned big-endian magnitude to digits in `radix` (BigInteger.toString), upper case.
std::string big_to_string(std::vector<std::uint8_t> mag, int radix) {
  std::string out;
  auto zero = [&] { return std::ranges::all_of(mag, [](std::uint8_t b) { return b == 0; }); };
  if (zero()) return "0";
  while (!zero()) {
    unsigned rem = 0;
    for (auto& byte : mag) {
      const unsigned cur = (rem << 8) | byte;
      byte = static_cast<std::uint8_t>(cur / static_cast<unsigned>(radix));
      rem = cur % static_cast<unsigned>(radix);
    }
    out.push_back("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[rem]);
  }
  std::ranges::reverse(out);
  return out;
}

// --- settings --------------------------------------------------------------------------

struct Lookup {
  const DataTypeManager* types;
  const DataSettings* settings;
  Address at;  ///< where the instance settings are
  std::int64_t type;  ///< the data's own type (its defaults apply)
  bool instance = true;
  std::int64_t component_key = 0;  ///< its component's default settings', or none
  /// Instead of all that: just these (a check against Java over bare bytes).
  const std::map<std::string, DataSettings::Value, std::less<>>* fixed = nullptr;

  const DataSettings::Value* get(std::string_view name) const {
    if (fixed != nullptr) {
      const auto it = fixed->find(name);
      return it != fixed->end() ? &it->second : nullptr;
    }
    return instance ? settings->find(*types, at, type, name, component_key) : settings->find_default(*types, type, name);
  }
  std::optional<std::int64_t> number(std::string_view name) const {
    const auto* v = get(name);
    return v != nullptr ? v->number : std::nullopt;
  }
  std::optional<std::string> text(std::string_view name) const {
    const auto* v = get(name);
    return v != nullptr ? v->text : std::nullopt;
  }
};

/// RenderUnicodeSettingsDefinition.getEnumValue: the stored ordinal, all where it's out of range.
int render_setting(const Lookup& s) {
  const std::int64_t v = s.number("renderUnicode").value_or(0);
  return v >= 0 && v <= 2 ? static_cast<int>(v) : 0;
}

/// EndianSettingsDefinition: 0 default (the memory's), 1 little, 2 big.
bool endian_big(const Lookup& s, const MemBuf& buf) {
  const auto e = s.number("endian").value_or(0);
  return e == 1 ? false : e == 2 ? true : buf.big_endian();
}
std::optional<bool> endian_setting(const Lookup& s) {
  const auto e = s.number("endian").value_or(0);
  if (e == 1) return false;
  if (e == 2) return true;
  return std::nullopt;
}

// --- strings ---------------------------------------------------------------------------

enum class Layout { FixedLen, CharSeq, NullTerminatedUnbounded, NullTerminatedBounded, Pascal255, Pascal64k };

Layout layout_named(std::string_view n) {
  if (n == "CHAR_SEQ") return Layout::CharSeq;
  if (n == "NULL_TERMINATED_UNBOUNDED") return Layout::NullTerminatedUnbounded;
  if (n == "NULL_TERMINATED_BOUNDED") return Layout::NullTerminatedBounded;
  if (n == "PASCAL_255") return Layout::Pascal255;
  if (n == "PASCAL_64k") return Layout::Pascal64k;
  return Layout::FixedLen;
}
bool is_pascal(Layout l) { return l == Layout::Pascal255 || l == Layout::Pascal64k; }
bool is_null_terminated(Layout l) { return l == Layout::NullTerminatedUnbounded || l == Layout::NullTerminatedBounded; }
bool trims_nulls(Layout l) { return is_null_terminated(l) || l == Layout::FixedLen; }
bool is_fixed_len(Layout l) { return l == Layout::FixedLen || l == Layout::CharSeq; }

/// The charsets Geryon decodes: Ghidra's standard ones natively, and from kLegacy on the legacy
/// common ones through iconv, by their place after the nine in charset_names().
enum class Cs : int { Ascii, Latin1, Utf8, Utf16LE, Utf16BE, Utf32LE, Utf32BE, Legacy = 100 };
constexpr std::size_t kStandardCharsets = 9;

std::optional<Cs> charset_named(std::string_view n) {
  if (n == "US-ASCII") return Cs::Ascii;
  if (n == "ISO-8859-1") return Cs::Latin1;
  if (n == "UTF-8") return Cs::Utf8;
  if (n == "UTF-16LE") return Cs::Utf16LE;
  if (n == "UTF-16BE") return Cs::Utf16BE;
  if (n == "UTF-32LE") return Cs::Utf32LE;
  if (n == "UTF-32BE") return Cs::Utf32BE;
  const std::vector<std::string>& all = charset_names();
  for (std::size_t i = kStandardCharsets; i < all.size(); ++i) {
    if (all[i] == n) return static_cast<Cs>(static_cast<int>(Cs::Legacy) + static_cast<int>(i - kStandardCharsets));
  }
  return std::nullopt;
}

/// A legacy charset's iconv converters, to UTF-32LE and back, opened once a thread and closed
/// with it.
struct Iconv {
  iconv_t to = reinterpret_cast<iconv_t>(-1), from = reinterpret_cast<iconv_t>(-1);
  Iconv() = default;
  Iconv(const Iconv&) = delete;
  Iconv& operator=(const Iconv&) = delete;
  ~Iconv() {
    if (to != reinterpret_cast<iconv_t>(-1)) iconv_close(to);
    if (from != reinterpret_cast<iconv_t>(-1)) iconv_close(from);
  }
};
Iconv& legacy_converter(Cs cs) {
  thread_local std::map<int, Iconv> open;
  const int index = static_cast<int>(cs) - static_cast<int>(Cs::Legacy);
  auto [it, made] = open.try_emplace(index);
  if (made) {
    std::string name = charset_names()[kStandardCharsets + static_cast<std::size_t>(index)];
    std::ranges::transform(name, name.begin(), [](char ch) { return static_cast<char>(std::toupper(static_cast<unsigned char>(ch))); });
    it->second.to = iconv_open("UTF-32LE", name.c_str());
    it->second.from = iconv_open(name.c_str(), "UTF-32LE");
  }
  return it->second;
}

/// One character of a legacy charset: the fewest bytes (up to four) that make one; a byte that
/// starts none is malformed, as Java's decoders replace it.
struct Step;
Step decode_legacy(Cs cs, std::span<const std::uint8_t> b, std::size_t pos);

/// CharsetInfoManager.getCharsetCharSize for the charsets Geryon decodes.
int charset_char_size(std::string_view n) {
  if (n.starts_with("UTF-16")) return 2;
  if (n.starts_with("UTF-32")) return 4;
  return 1;
}

/// One step of a Java CharsetDecoder with REPORT actions over the whole input
/// (endOfInput=true): a code point and the bytes it used, or a malformed run.
struct Step {
  bool error = false;
  char32_t cp = 0;
  std::size_t length = 0;
};

Step decode_one(Cs cs, std::span<const std::uint8_t> b, std::size_t pos) {
  const std::size_t left = b.size() - pos;
  auto at = [&](std::size_t i) { return b[pos + i]; };
  auto cont = [](std::uint8_t x) { return (x & 0xc0) == 0x80; };
  switch (cs) {
    case Cs::Ascii:
      return at(0) < 0x80 ? Step{false, at(0), 1} : Step{true, 0, 1};
    case Cs::Latin1:
      return {false, at(0), 1};
    case Cs::Utf8: {
      // sun.nio.cs.UTF_8.Decoder: the malformed lengths it reports.
      const std::uint8_t b1 = at(0);
      if (b1 < 0x80) return {false, b1, 1};
      if ((b1 & 0xe0) == 0xc0 && (b1 & 0x1e) != 0) {
        if (left < 2) return {true, 0, left};
        if (!cont(at(1))) return {true, 0, 1};
        return {false, static_cast<char32_t>(((b1 & 0x1f) << 6) | (at(1) & 0x3f)), 2};
      }
      if ((b1 & 0xf0) == 0xe0) {
        const auto bad2 = [&](std::uint8_t b2) { return (b1 == 0xe0 && (b2 & 0xe0) == 0x80) || !cont(b2); };
        if (left < 3) {
          if (left > 1 && bad2(at(1))) return {true, 0, 1};
          return {true, 0, left};
        }
        if (bad2(at(1))) return {true, 0, 1};
        if (!cont(at(2))) return {true, 0, 2};
        const char32_t c = ((b1 & 0x0f) << 12) | ((at(1) & 0x3f) << 6) | (at(2) & 0x3f);
        if (c >= 0xd800 && c <= 0xdfff) return {true, 0, 3};
        return {false, c, 3};
      }
      if ((b1 & 0xf8) == 0xf0) {
        const auto bad2 = [&](std::uint8_t b2) {
          return b1 > 0xf4 || (b1 == 0xf0 && (b2 < 0x90 || b2 > 0xbf)) || (b1 == 0xf4 && (b2 & 0xf0) != 0x80) || !cont(b2);
        };
        if (left < 4) {
          if (left > 1 && bad2(at(1))) return {true, 0, 1};
          if (left > 2 && !cont(at(2))) return {true, 0, 2};
          return {true, 0, left};
        }
        const char32_t c = ((b1 & 0x07) << 18) | ((at(1) & 0x3f) << 12) | ((at(2) & 0x3f) << 6) | (at(3) & 0x3f);
        if (!cont(at(1)) || !cont(at(2)) || !cont(at(3)) || c < 0x10000 || c > 0x10ffff) {
          if (bad2(at(1))) return {true, 0, 1};
          if (!cont(at(2))) return {true, 0, 2};
          return {true, 0, 3};
        }
        return {false, c, 4};
      }
      return {true, 0, 1};
    }
    case Cs::Utf16LE:
    case Cs::Utf16BE: {
      // sun.nio.cs.UnicodeDecoder.
      const bool be = cs == Cs::Utf16BE;
      auto unit = [&](std::size_t i) -> char32_t { return be ? (at(i) << 8) | at(i + 1) : (at(i + 1) << 8) | at(i); };
      if (left < 2) return {true, 0, left};
      const char32_t c = unit(0);
      if (c >= 0xd800 && c <= 0xdbff) {
        if (left < 4) return {true, 0, left};
        const char32_t c2 = unit(2);
        if (c2 < 0xdc00 || c2 > 0xdfff) return {true, 0, 4};
        return {false, 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00), 4};
      }
      if (c >= 0xdc00 && c <= 0xdfff) return {true, 0, 2};
      return {false, c, 2};
    }
    case Cs::Utf32LE:
    case Cs::Utf32BE: {
      if (left < 4) return {true, 0, left};
      const char32_t c = cs == Cs::Utf32BE ? (at(0) << 24) | (at(1) << 16) | (at(2) << 8) | at(3)
                                           : (at(3) << 24) | (at(2) << 16) | (at(1) << 8) | at(0);
      if (c > 0x10ffff) return {true, 0, 4};
      return {false, c, 4};
    }
    case Cs::Legacy: break;
  }
  if (static_cast<int>(cs) >= static_cast<int>(Cs::Legacy)) return decode_legacy(cs, b, pos);
  return {true, 0, 1};
}

Step decode_legacy(Cs cs, std::span<const std::uint8_t> b, std::size_t pos) {
  Iconv& conv = legacy_converter(cs);
  if (conv.to == reinterpret_cast<iconv_t>(-1)) return {true, 0, 1};
  const std::string& name = charset_names()[kStandardCharsets + static_cast<std::size_t>(static_cast<int>(cs) - static_cast<int>(Cs::Legacy))];
  // Java's Shift_JIS (sun.nio.cs.SJIS) is ASCII below 0x80, where glibc's has a yen sign and an
  // overline for 0x5C and 0x7E.
  if (name == "Shift_JIS" && b[pos] < 0x80) return {false, b[pos], 1};
  // The bytes from `pos` through iconv: a code point, an error, or none for an incomplete start.
  enum class Got : std::uint8_t { Char, Bad, Incomplete };
  const auto convert = [&](std::span<const std::uint8_t> bytes, char32_t& cp) {
    iconv(conv.to, nullptr, nullptr, nullptr, nullptr);
    std::array<char, 4> in{};
    std::memcpy(in.data(), bytes.data(), bytes.size());
    std::array<char, 16> out{};
    char* ip = in.data();
    char* op = out.data();
    std::size_t il = bytes.size(), ol = out.size();
    const std::size_t r = iconv(conv.to, &ip, &il, &op, &ol);
    if (r == static_cast<std::size_t>(-1) && errno == EILSEQ) return Got::Bad;
    if (r == static_cast<std::size_t>(-1) && errno == EINVAL) return Got::Incomplete;  // more bytes to come
    iconv(conv.to, nullptr, nullptr, &op, &ol);                                     // what it held back
    if (out.size() - ol < 4) return Got::Incomplete;
    const auto u = [&](std::size_t i) { return static_cast<char32_t>(static_cast<unsigned char>(out[i])); };
    cp = u(0) | (u(1) << 8) | (u(2) << 16) | (u(3) << 24);
    return Got::Char;
  };
  // DoubleByte.Decoder's charsets: a lead byte and a second that doesn't make a character are
  // one unmappable pair unless the second is a lead or a character itself
  // (crMalformedOrUnmappable), else the lead alone is malformed.
  const bool double_byte = name == "Shift_JIS" || name == "GBK" || name == "Big5" || name == "EUC-KR";
  // Their single bytes: ASCII, and Shift_JIS's half-width katakana (glibc's GBK takes 0x80 for
  // the euro sign, and its Big5 and EUC-KR pass C1 controls through, which Java's don't).
  const auto single = [&](std::uint8_t x) { return x < 0x80 || (name == "Shift_JIS" && x >= 0xa1 && x <= 0xdf); };
  const std::size_t left = b.size() - pos;
  for (std::size_t n = 1; n <= std::min<std::size_t>(4, left); ++n) {
    char32_t cp = 0;
    const Got got = convert(b.subspan(pos, n), cp);
    if (got == Got::Char && double_byte && n == 1 && !single(b[pos])) return {true, 0, 1};
    if (got == Got::Char) return {false, cp, n};
    if (got == Got::Incomplete) continue;
    if (double_byte && n == 2) {
      char32_t unused = 0;
      if (!single(b[pos + 1]) && convert(b.subspan(pos + 1, 1), unused) != Got::Incomplete) return {true, 0, 2};
    }
    return {true, 0, 1};
  }
  return {true, 0, 1};
}

/// Where the text starts for a fresh decoder: sun.nio.cs.UTF_32Coder skips a byte-order mark
/// of its own order in the first four bytes (UTF-16BE and UTF-16LE decoders never do).
std::size_t decoder_start(Cs cs, std::span<const std::uint8_t> b, std::size_t pos) {
  if ((cs != Cs::Utf32BE && cs != Cs::Utf32LE) || b.size() - pos < 4) return pos;
  const std::uint32_t v = (std::uint32_t{b[pos]} << 24) | (std::uint32_t{b[pos + 1]} << 16) | (std::uint32_t{b[pos + 2]} << 8) | b[pos + 3];
  return v == (cs == Cs::Utf32BE ? 0xfeffU : 0xfffe0000U) ? pos + 4 : pos;
}

/// Appends a code point as Java's String would hold it: a high surrogate followed by a low
/// one (each decoded on its own, as UTF-32 allows) is one supplementary character.
void append_java(std::u32string& s, char32_t cp) {
  if (cp >= 0xdc00 && cp <= 0xdfff && !s.empty() && s.back() >= 0xd800 && s.back() <= 0xdbff) {
    s.back() = 0x10000 + ((s.back() - 0xd800) << 10) + (cp - 0xdc00);
  } else {
    s.push_back(cp);
  }
}

/// Charset.encode with REPLACE: the bytes of one code point.
std::vector<std::uint8_t> encode_one(Cs cs, char32_t cp) {
  if (static_cast<int>(cs) >= static_cast<int>(Cs::Legacy)) {
    // A legacy charset's bytes for it, or its replacement '?'.
    Iconv& conv = legacy_converter(cs);
    if (conv.from != reinterpret_cast<iconv_t>(-1)) {
      iconv(conv.from, nullptr, nullptr, nullptr, nullptr);
      std::array<char, 4> in{static_cast<char>(cp & 0xff), static_cast<char>((cp >> 8) & 0xff), static_cast<char>((cp >> 16) & 0xff),
                             static_cast<char>((cp >> 24) & 0xff)};
      std::array<char, 8> out{};
      char* ip = in.data();
      char* op = out.data();
      std::size_t il = in.size(), ol = out.size();
      if (iconv(conv.from, &ip, &il, &op, &ol) != static_cast<std::size_t>(-1)) {
        iconv(conv.from, nullptr, nullptr, &op, &ol);
        return {reinterpret_cast<const std::uint8_t*>(out.data()), reinterpret_cast<const std::uint8_t*>(out.data()) + (out.size() - ol)};
      }
    }
    return {static_cast<std::uint8_t>('?')};
  }
  switch (cs) {
    case Cs::Ascii: return {static_cast<std::uint8_t>(cp < 0x80 ? cp : '?')};
    case Cs::Latin1: return {static_cast<std::uint8_t>(cp < 0x100 ? cp : '?')};
    case Cs::Utf8: {
      if (cp < 0x80) return {static_cast<std::uint8_t>(cp)};
      if (cp < 0x800) return {static_cast<std::uint8_t>(0xc0 | (cp >> 6)), static_cast<std::uint8_t>(0x80 | (cp & 0x3f))};
      if (cp >= 0xd800 && cp <= 0xdfff) return {'?'};
      if (cp < 0x10000) {
        return {static_cast<std::uint8_t>(0xe0 | (cp >> 12)), static_cast<std::uint8_t>(0x80 | ((cp >> 6) & 0x3f)),
                static_cast<std::uint8_t>(0x80 | (cp & 0x3f))};
      }
      return {static_cast<std::uint8_t>(0xf0 | (cp >> 18)), static_cast<std::uint8_t>(0x80 | ((cp >> 12) & 0x3f)),
              static_cast<std::uint8_t>(0x80 | ((cp >> 6) & 0x3f)), static_cast<std::uint8_t>(0x80 | (cp & 0x3f))};
    }
    case Cs::Utf16LE:
    case Cs::Utf16BE: {
      std::vector<char32_t> units;
      if (cp >= 0x10000) {
        units = {0xd800 + ((cp - 0x10000) >> 10), 0xdc00 + ((cp - 0x10000) & 0x3ff)};
      } else {
        units = {cp};
      }
      std::vector<std::uint8_t> out;
      for (char32_t u : units) {
        const auto hi = static_cast<std::uint8_t>(u >> 8), lo = static_cast<std::uint8_t>(u & 0xff);
        if (cs == Cs::Utf16BE) {
          out.push_back(hi);
          out.push_back(lo);
        } else {
          out.push_back(lo);
          out.push_back(hi);
        }
      }
      return out;
    }
    case Cs::Utf32LE:
    case Cs::Utf32BE: {
      std::vector<std::uint8_t> out(4);
      for (int i = 0; i < 4; ++i) out[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(cp >> (8 * (cs == Cs::Utf32BE ? 3 - i : i)));
      return out;
    }
    case Cs::Legacy: break;
  }
  return {};
}

void append_utf8(std::string& s, char32_t cp) {
  for (std::uint8_t b : encode_one(Cs::Utf8, cp)) s.push_back(static_cast<char>(b));
}

/// StringRenderBuilder: quoted runs of text and comma-separated "XXh" bytes.
class Renderer {
 public:
  Renderer(Cs cs, bool utf, int char_size, char quote, int render = 0) : cs_(cs), utf_(utf), char_size_(char_size), quote_(quote), render_(render) {}

  void decode(std::span<const std::uint8_t> bytes, bool trim_trailing_nulls) {
    std::size_t pos = 0;
    while (pos < bytes.size()) {
      std::u32string chars;
      Step step;
      while (pos < bytes.size()) {
        step = decode_one(cs_, bytes, pos);
        if (step.error) break;
        append_java(chars, step.cp);
        pos += step.length;
      }
      if (pos == bytes.size() && trim_trailing_nulls) {
        while (!chars.empty() && chars.back() == 0) chars.pop_back();
      }
      render(chars);
      if (pos < bytes.size() && step.error) {
        for (std::size_t i = 0; i < step.length; ++i) add_byte(bytes[pos + i]);
        pos += step.length;
      }
    }
  }

  std::string build() const {
    std::string s = sb_.empty() ? std::string{quote_, quote_} : (byte_mode_ ? sb_ : sb_ + quote_);
    std::string prefix;
    if (utf_ && !s.empty() && s[0] == quote_) prefix = char_size_ == 1 ? "u8" : char_size_ == 2 ? "u" : char_size_ == 4 ? "U" : "";
    return prefix + s;
  }

 private:
  void render(const std::u32string& chars) {
    for (char32_t cp : chars) {
      const char* esc = nullptr;
      switch (cp) {
        case '\t': esc = "\\t"; break;
        case '\b': esc = "\\b"; break;
        case '\r': esc = "\\r"; break;
        case '\n': esc = "\\n"; break;
        case '\f': esc = "\\f"; break;
        case '\\': esc = "\\\\"; break;
        case 0x0b: esc = "\\v"; break;
        case 0x07: esc = "\\a"; break;
        default: break;
      }
      if (esc != nullptr) {
        text_mode();
        sb_ += esc;
      } else if (cp == 0) {
        if (byte_mode_) {
          for (std::uint8_t b : encode_one(cs_, 0)) add_byte(b);  // addByteSeq(int): through the charset
        } else {
          text_mode();
          sb_ += "\\0";
        }
      } else if (java_char::is_iso_control(cp) || !java_char::is_defined(cp)) {
        for (std::uint8_t b : encode_one(cs_, cp)) add_byte(b);
      } else if (cp >= 0x20 && cp < 0x7f) {
        text_mode();
        if (cp == static_cast<char32_t>(quote_)) sb_ += '\\';
        sb_ += static_cast<char>(cp);
      } else if (cp == 0xfeff) {
        text_mode();
        char buf[16];
        std::snprintf(buf, sizeof buf, "\\u%04X", static_cast<unsigned>(cp));
        sb_ += buf;
      } else if (render_ == 1) {
        for (std::uint8_t b : encode_one(cs_, cp)) add_byte(b);  // BYTE_SEQ
      } else if (render_ == 2) {
        // ESC_SEQ (addEscapedCodePoint): \xNN below 0x80, \uNNNN in the BMP, \UNNNNNNNN past it.
        text_mode();
        char buf[16];
        if (cp < 0x80) {
          std::snprintf(buf, sizeof buf, "\\x%02X", static_cast<unsigned>(cp));
        } else if (cp < 0x10000) {
          std::snprintf(buf, sizeof buf, "\\u%04X", static_cast<unsigned>(cp));
        } else {
          std::snprintf(buf, sizeof buf, "\\U%08X", static_cast<unsigned>(cp));
        }
        sb_ += buf;
      } else {
        text_mode();  // ALL
        append_utf8(sb_, cp);
      }
    }
  }
  void add_byte(std::uint8_t b) {
    if (!byte_mode_) sb_ += quote_;
    if (!sb_.empty()) sb_ += ',';
    byte_mode_ = true;
    char buf[8];
    std::snprintf(buf, sizeof buf, "%02Xh", b);
    sb_ += buf;
  }
  void text_mode() {
    if (sb_.empty()) {
      sb_ += quote_;
    } else if (byte_mode_) {
      sb_ += ',';
      sb_ += quote_;
    }
    byte_mode_ = false;
  }

  Cs cs_;
  bool utf_;
  int char_size_;
  char quote_;
  int render_ = 0;
  std::string sb_;
  bool byte_mode_ = true;
};

/// StringDataInstance: a string's bytes in memory and how they render.
struct StringInstance {
  const MemBuf* buf = nullptr;
  std::string charset;
  int char_size = 1;
  int padded_char_size = 1;
  Layout layout = Layout::FixedLen;
  int length = 0;
  std::optional<bool> endian_big;  ///< the endian setting, when one is made
  int render_mode = 0;  ///< RenderUnicodeSettingsDefinition: 0 all, 1 byte sequence, 2 escape sequence

  bool bad_char_size() const {
    return padded_char_size < 1 || padded_char_size > 8 || !(char_size == 1 || char_size == 2 || char_size == 4) ||
           padded_char_size < char_size;
  }

  int null_terminated_length() const {
    int len = length;
    bool nt = is_null_terminated(layout);
    if (length == -1 || layout == Layout::NullTerminatedUnbounded) {
      len = kMaxStringLength;
      nt = true;
    }
    const int internal = buf->big_endian() ? padded_char_size - char_size : 0;
    std::vector<std::uint8_t> ch(static_cast<std::size_t>(char_size));
    for (int off = 0; off < len; off += padded_char_size) {
      if (!buf->read_all(static_cast<std::uint64_t>(off + internal), ch)) break;
      if (nt && std::ranges::all_of(ch, [](std::uint8_t b) { return b == 0; })) return off + padded_char_size;
    }
    return layout == Layout::NullTerminatedUnbounded ? -1 : length;
  }

  int string_length() const {
    if (is_pascal(layout)) return -1;  // handled by pascal_bytes
    if (bad_char_size() || (length >= 0 && is_fixed_len(layout))) return length;
    return null_terminated_length();
  }

  std::optional<std::vector<std::uint8_t>> bytes_from(std::uint64_t offset, int count) const {
    const int n = (count / padded_char_size) * padded_char_size;
    std::vector<std::uint8_t> out(static_cast<std::size_t>(std::max(0, n)));
    if (!buf->read_all(offset, out)) return std::nullopt;
    return out;
  }

  std::optional<std::vector<std::uint8_t>> string_bytes() const {
    if (is_pascal(layout)) {
      std::uint8_t head[2] = {};
      const int field = layout == Layout::Pascal255 ? 1 : 2;
      if (!buf->read_all(0, std::span(head, static_cast<std::size_t>(field)))) return std::nullopt;
      const int count = field == 1 ? head[0] : static_cast<int>(to_u64(std::span(head, 2), buf->big_endian()));
      return bytes_from(static_cast<std::uint64_t>(field), count * padded_char_size);
    }
    const int len = string_length();
    return bytes_from(0, len >= 0 ? len : length);
  }

  std::vector<std::uint8_t> unpadded(std::vector<std::uint8_t> padded) const {
    if (padded_char_size == char_size) return padded;
    std::vector<std::uint8_t> out;
    for (std::size_t src = buf->big_endian() ? static_cast<std::size_t>(padded_char_size - char_size) : 0; src < padded.size();
         src += static_cast<std::size_t>(padded_char_size)) {
      for (int k = 0; k < char_size && src + static_cast<std::size_t>(k) < padded.size(); ++k) out.push_back(padded[src + static_cast<std::size_t>(k)]);
    }
    return out;
  }

  /// getAdjustedCharsetInfo: UTF-16 and UTF-32 made BE or LE (a byte-order mark, else the
  /// setting, else the memory's), and where the text starts after a mark.
  std::pair<std::string, std::size_t> adjusted_charset(const std::vector<std::uint8_t>& bytes) const {
    std::string name = charset;
    std::size_t start = 0;
    if (name == "UTF-16" || name == "UTF-32") {
      std::optional<bool> big;
      if (bytes.size() >= static_cast<std::size_t>(char_size)) {
        std::uint64_t v = 0;
        for (int i = 0; i < char_size; ++i) v = (v << 8) | bytes[static_cast<std::size_t>(i)];
        if (v == 0xfeff) big = true;
        if (v == 0xfffe || v == 0xfffe0000) big = false;
        if (big) start = static_cast<std::size_t>(char_size);
      }
      if (!big) big = endian_big;
      if (!big) big = buf->big_endian();
      name += *big ? "BE" : "LE";
    }
    return {name, start};
  }

  /// getStringValue: the decoded text, with U+FFFD for bytes that don't decode and nulls
  /// trimmed where the layout trims them; "??..." when the bytes can't be read.
  std::optional<std::u32string> value() const {
    if (length == -1 || bad_char_size() || !buf->initialized()) return std::nullopt;
    auto raw = string_bytes();
    if (!raw) return std::u32string(U"??...");
    const std::vector<std::uint8_t> bytes = unpadded(std::move(*raw));
    const auto [name, start] = adjusted_charset(bytes);
    const auto cs = charset_named(name);
    if (!cs) return std::nullopt;
    std::u32string out;
    for (std::size_t pos = decoder_start(*cs, bytes, start); pos < bytes.size();) {
      const Step st = decode_one(*cs, bytes, pos);
      append_java(out, st.error ? U'\uFFFD' : st.cp);
      pos += std::max<std::size_t>(st.length, 1);
    }
    if (trims_nulls(layout)) {
      while (!out.empty() && out.back() == 0) out.pop_back();
    }
    return out;
  }

  Result<std::string> render(char quote) const {
    if (length == -1 || bad_char_size() || !buf->initialized()) return std::string(kUnknown);
    auto raw = string_bytes();
    if (!raw) return std::string(kUnknownDots);
    const std::vector<std::uint8_t> bytes = unpadded(std::move(*raw));
    const auto [name, start] = adjusted_charset(bytes);
    const auto cs = charset_named(name);
    if (!cs) return fail(Errc::Unsupported, "charset " + name);
    Renderer r(*cs, name.starts_with("UTF"), char_size, quote, render_mode);
    r.decode(std::span(bytes).subspan(decoder_start(*cs, bytes, start)), trims_nulls(layout));
    return r.build();
  }
};

// --- floats ----------------------------------------------------------------------------

/// BigFloat.toString(FloatFormat, compact): the exact value rounded half-even to the
/// format's display precision (FloatFormat's displayContext: 8 digits for 4 bytes, 16 for
/// 8), printed as BigDecimal would, then shortened digit by digit while it still encodes
/// the same value, without trailing zeros and with a decimal point.
template <class T>
std::string float_string(T value, int precision) {
  if (std::isnan(value)) return "NaN";
  if (std::isinf(value)) return value < 0 ? "-Infinity" : "+Infinity";  // BigFloat.POSITIVE_INFINITY
  if (value == 0) return std::signbit(value) ? "-0.0" : "0.0";
  char buf[64];
  std::snprintf(buf, sizeof buf, "%.*e", precision - 1, static_cast<double>(value));
  // buf: [-]d.ddddde[+-]xx -> unscaled digits and a decimal exponent.
  std::string s = buf;
  const bool neg = s[0] == '-';
  if (neg) s.erase(0, 1);
  const std::size_t e = s.find('e');
  const int exp10 = std::stoi(s.substr(e + 1));
  std::string digits = s.substr(0, 1) + (e > 2 ? s.substr(2, e - 2) : std::string());
  // Exact values with fewer digits keep only those (BigDecimal doesn't pad): strip zeros
  // that the exact expansion wouldn't have, i.e. while the value still round-trips.
  const auto to_bigdecimal_string = [&](const std::string& d) {
    const int scale = static_cast<int>(d.size()) - 1 - exp10;
    const int adjusted = exp10;
    std::string out;
    if (scale >= 0 && adjusted >= -6) {
      if (static_cast<int>(d.size()) > scale) {
        out = d.substr(0, d.size() - static_cast<std::size_t>(scale));
        if (scale > 0) out += "." + d.substr(d.size() - static_cast<std::size_t>(scale));
      } else {
        out = "0." + std::string(static_cast<std::size_t>(scale) - d.size(), '0') + d;
      }
    } else {
      out = d.substr(0, 1);
      if (d.size() > 1) out += "." + d.substr(1);
      out += "E";
      out += adjusted >= 0 ? "+" : "-";
      out += std::to_string(std::abs(adjusted));
    }
    return out;
  };
  // The digits, with the value's sign, read back as the same value.
  const auto parse_same = [&](const std::string& str) {
    const std::string signed_str = (neg ? "-" : "") + str;
    if constexpr (std::is_same_v<T, float>) return std::strtof(signed_str.c_str(), nullptr) == value;
    return std::strtod(signed_str.c_str(), nullptr) == value;
  };
  std::string str = to_bigdecimal_string(digits);
  // removeFractionalDigit: drop the last mantissa digit while a fractional digit remains.
  const auto drop = [](const std::string& in, bool zero_only) -> std::optional<std::string> {
    const std::size_t dot = in.find('.');
    if (dot == std::string::npos) return std::nullopt;
    const std::size_t ex = in.find('E');
    std::string mant = ex == std::string::npos ? in : in.substr(0, ex);
    const std::string tail = ex == std::string::npos ? std::string() : in.substr(ex);
    if (mant.size() - dot - 1 <= 1) return std::nullopt;
    if (zero_only && mant.back() != '0') return std::nullopt;
    mant.pop_back();
    return mant + tail;
  };
  if (static_cast<int>(digits.size()) > 2) {
    for (auto next = drop(str, false); next; next = drop(*next, false)) {
      if (!parse_same(*next)) break;
      str = *next;
    }
  }
  for (auto next = drop(str, true); next; next = drop(*next, true)) str = *next;
  if (str.find('.') == std::string::npos) str += ".0";
  return (neg ? "-" : "") + str;
}

}  // namespace

Result<std::string> float_representation(std::span<const std::uint8_t> bytes, bool big_endian) {
  const int size = static_cast<int>(bytes.size());
  if (size == 4 || size == 8) {
    const std::uint64_t bits = to_u64(bytes, big_endian);
    if (size == 4) {
      float f;
      const auto u = static_cast<std::uint32_t>(bits);
      std::memcpy(&f, &u, 4);
      return float_string(f, 8);
    }
    double d;
    std::memcpy(&d, &bits, 8);
    return float_string(d, 16);
  }
  // BigFloat's own arithmetic for the rest; "??" where FloatFormat has no format.
  auto text = detail::big_float_string(bytes, big_endian);
  if (!text) return std::unexpected(text.error());
  return text->value_or(std::string(kUnknown));
}

std::optional<std::string> float_round_text(std::uint64_t bits, int bytes) {
  double value = 0;
  int precision = 16;
  if (bytes == 4) {
    const auto low = static_cast<std::uint32_t>(bits);
    float f = 0;
    std::memcpy(&f, &low, sizeof f);
    value = f;
    precision = 8;
  } else if (bytes == 8) {
    std::memcpy(&value, &bits, sizeof value);
  } else {
    return std::nullopt;
  }
  if (!std::isfinite(value)) return std::nullopt;
  // BigFloat.toBigDecimal: zero is BigDecimal.ZERO, its sign gone.
  if (value == 0) return std::string("0");
  const bool negative = value < 0;
  // The exact decimal expansion (a binary fraction ends), and BigDecimal.round: rounded only where
  // it has more digits than the precision, half-even, trailing zeros kept.
  const auto mantissa_of = [](double v, int digits, int& exp10) {
    std::vector<char> buf(static_cast<std::size_t>(digits) + 32);
    std::snprintf(buf.data(), buf.size(), "%.*e", digits - 1, std::fabs(v));
    std::string s = buf.data();
    const std::size_t e = s.find('e');
    exp10 = std::stoi(s.substr(e + 1));
    return s.substr(0, 1) + (e > 2 ? s.substr(2, e - 2) : std::string());
  };
  // BigFloat.toBigDecimal: an integer is its digits at scale 0; a fraction its exact digits, its
  // scale how many follow the point.
  int exp10 = 0;
  std::string digits = mantissa_of(value, 1100, exp10);
  while (digits.size() > 1 && digits.back() == '0') digits.pop_back();
  int scale = 0;
  if (std::floor(std::fabs(value)) == std::fabs(value)) {
    digits.append(static_cast<std::size_t>(std::max(0, exp10 + 1 - static_cast<int>(digits.size()))), '0');
  } else {
    scale = static_cast<int>(digits.size()) - 1 - exp10;
  }
  // BigDecimal.round(MathContext(precision, HALF_EVEN)): only where it has more digits.
  if (static_cast<int>(digits.size()) > precision) {
    digits = mantissa_of(value, precision, exp10);
    scale = precision - 1 - exp10;
  }
  // BigDecimal.toString: plain where the scale isn't negative and the adjusted exponent is -6 or
  // more, else d.dddE+n.
  const int adjusted = static_cast<int>(digits.size()) - 1 - scale;
  std::string out;
  if (scale >= 0 && adjusted >= -6) {
    if (static_cast<int>(digits.size()) > scale) {
      out = digits.substr(0, digits.size() - static_cast<std::size_t>(scale));
      if (scale > 0) out += "." + digits.substr(digits.size() - static_cast<std::size_t>(scale));
    } else {
      out = "0." + std::string(static_cast<std::size_t>(scale) - digits.size(), '0') + digits;
    }
  } else {
    out = digits.substr(0, 1);
    if (digits.size() > 1) out += "." + digits.substr(1);
    out += adjusted >= 0 ? "E+" : "E-";
    out += std::to_string(std::abs(adjusted));
  }
  return (negative ? "-" : "") + out;
}

namespace {

// --- representation --------------------------------------------------------------------

struct Ctx {
  const Program& p;
  const DataTypeManager& types;
  const DataSettings& settings;
  const GuidNames* guids;
};

/// AbstractIntegerDataType.getRepresentation(BigInteger, …).
std::string integer_string(std::span<const std::uint8_t> mem, bool big_endian, bool is_signed, int format, bool padded,
                           int bit_length) {
  std::vector<std::uint8_t> be(mem.begin(), mem.end());
  if (!big_endian) std::ranges::reverse(be);
  const bool negative = !be.empty() && (be[0] & 0x80) != 0;
  std::vector<std::uint8_t> mag = be;  // the unsigned value of the bytes
  std::string sign;
  if (negative && is_signed && format == 1) {
    // two's complement negation for the magnitude
    for (auto& b : mag) b = static_cast<std::uint8_t>(~b);
    for (auto it = mag.rbegin(); it != mag.rend(); ++it) {
      if (++*it != 0) break;
    }
    sign = "-";
  } else if (negative && bit_length > 8 * static_cast<int>(be.size())) {
    // value + 2^bitLength: the bytes sign-extended to bitLength bits
    const std::size_t extra = static_cast<std::size_t>((bit_length + 7) / 8) - be.size();
    mag.insert(mag.begin(), extra, 0xff);
    if (bit_length % 8 != 0) mag[0] &= static_cast<std::uint8_t>((1u << (bit_length % 8)) - 1);
  }
  std::string v;
  int nominal = 0;
  switch (format) {
    case 1: return sign + big_to_string(mag, 10);
    case 2:
      v = big_to_string(mag, 2) + "b";
      nominal = bit_length;
      break;
    case 3:
      v = big_to_string(mag, 8) + "o";
      nominal = (bit_length + 2) / 3;
      break;
    default:
      v = big_to_string(mag, 16) + "h";
      nominal = (bit_length + 3) / 4;
      break;
  }
  if (padded && static_cast<int>(v.size()) < nominal + 1) v.insert(0, static_cast<std::size_t>(nominal + 1) - v.size(), '0');
  return v;
}

Result<std::string> representation(const Ctx& c, const MemBuf& buf, const Lookup& s, std::int64_t id, int length, int depth);

/// PointerDataType.getAddressValue: the address a pointer holds; none when it holds none
/// (NaP), with getAddressValue's error message when it reports one.
struct PointerTarget {
  std::optional<Address> address;
  std::optional<std::string> error;
};

PointerTarget pointer_at(const Program& p, Address at, std::uint64_t offset, int size, bool image_base_relative) {
  const AddressSpace* space = at.space;
  if (image_base_relative) {
    if (offset == 0) return PointerTarget{};
    space = p.image_base().space;
    std::uint64_t target = p.image_base().offset + offset * space->word_size;
    if (space->bits < 64) target &= space->max_offset();
    return PointerTarget{Address{space, target}, std::nullopt};
  }
  if (space->type == SpaceType::Register) space = p.addresses().default_space();
  if (space->segmented) {
    // getSegmentedAddressValue: a near pointer stays in its own segment, and a far one says which.
    if (size != 2 && size != 4) return PointerTarget{};
    const MemoryBlock* here = p.block_at(at);
    const std::uint64_t segment = size == 4 ? (offset >> 16) & 0xffff : here != nullptr ? here->segment : 0;
    return PointerTarget{Address{space, segmented_flat(*space, static_cast<std::uint32_t>(segment), offset & 0xffff)}, std::nullopt};
  }
  // getAddress(offset, true): what's stored counts addressable units.
  std::uint64_t target = offset * space->word_size;
  if (space->bits < 64 && target > space->max_offset()) {
    // AbstractAddressSpace.makeValidOffset: a sign-extended offset is recovered, anything
    // else out of the space is an AddressOutOfBoundsException.
    const auto as_signed = static_cast<std::int64_t>(target);
    const auto max = static_cast<std::int64_t>(space->max_offset());
    if (as_signed < 0 && as_signed >= -max - 1) {
      target += space->max_offset() + 1;
    } else {
      char text[160];
      std::snprintf(text, sizeof text,
                    "ghidra.program.model.address.AddressOutOfBoundsException: Offset must be between 0x0 and 0x%llx, "
                    "got 0x%llx instead!",
                    static_cast<unsigned long long>(space->max_offset()), static_cast<unsigned long long>(target));
      return PointerTarget{std::nullopt, std::string(text)};
    }
  }
  // OverlayAddressSpace.getAddress: only what the overlay's blocks cover is in the overlay.
  if (space->is_overlay() && p.block_at(Address{space, target}) == nullptr) space = space->overlay_base;
  return PointerTarget{Address{space, target}, std::nullopt};
}

Result<PointerTarget> pointer_target(const Ctx& c, const MemBuf& buf, int size, bool image_base_relative) {
  if (size <= 0 || size > 8) return PointerTarget{};
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  if (!buf.read_all(0, bytes)) return PointerTarget{};
  return pointer_at(c.p, buf.address(), to_u64(bytes, buf.big_endian()), size, image_base_relative);
}

Result<std::string> pointer_representation(const Ctx& c, const MemBuf& buf, int size, bool image_base_relative) {
  auto t = pointer_target(c, buf, size, image_base_relative);
  if (!t) return std::unexpected(t.error());
  if (!t->address) return std::string("NaP");
  return ghidra_address_string(*t->address);
}

std::string enum_representation(const DataTypeRecord& t, std::uint64_t value) {
  const auto v = static_cast<std::int64_t>(value);
  // EnumValues: names by value in record order; the first one names it.
  auto name_of = [&](std::int64_t x) -> const std::string* {
    for (const auto& [n, val] : t.values) {
      if (val == x) return &n;
    }
    return nullptr;
  };
  if (const std::string* n = name_of(v)) return *n;
  if (v == 0) return "0";
  // EnumValuePartitioner: values in ascending order, merged into groups of shared bits,
  // then the unused bits.
  std::vector<std::int64_t> values;
  for (const auto& [n, val] : t.values) values.push_back(val);
  std::ranges::sort(values);
  values.erase(std::unique(values.begin(), values.end()), values.end());
  std::vector<std::int64_t> groups;
  std::uint64_t used = 0;
  for (std::int64_t val : values) {
    used |= static_cast<std::uint64_t>(val);
    auto mask = static_cast<std::uint64_t>(val);
    std::vector<std::int64_t> keep;
    for (std::int64_t g : groups) {
      if ((static_cast<std::uint64_t>(g) & mask) != 0) {
        mask |= static_cast<std::uint64_t>(g);
      } else {
        keep.push_back(g);
      }
    }
    keep.push_back(static_cast<std::int64_t>(mask));
    groups = std::move(keep);
  }
  const int bits = t.length * 8;
  const std::uint64_t all = bits >= 64 ? ~std::uint64_t{0} : ~(~std::uint64_t{0} << bits);
  groups.push_back(static_cast<std::int64_t>(~used & all));
  std::string out;
  for (std::int64_t g : groups) {
    const std::uint64_t sub = static_cast<std::uint64_t>(g) & value;
    if (sub == 0) continue;
    const std::string* n = name_of(static_cast<std::int64_t>(sub));
    const std::string part = n != nullptr ? *n : upper_hex(sub) + "h";
    if (!out.empty()) out += " | ";
    out += part;
  }
  return out;
}
std::string enum_representation(const DataTypeRecord& t, const MemBuf& buf) {
  std::uint64_t value = 0;
  if (t.length == 1 || t.length == 2 || t.length == 4 || t.length == 8) {
    std::vector<std::uint8_t> b(static_cast<std::size_t>(t.length));
    if (!buf.read_all(0, b)) return kUnknown;
    value = to_u64(b, buf.big_endian());
  }
  return enum_representation(t, value);
}

std::string dwarf_encoding(std::uint8_t mode) {
  static constexpr std::pair<int, const char*> kFormats[] = {
      {0x00, "DW_EH_PE_absptr"}, {0x01, "DW_EH_PE_uleb128"}, {0x02, "DW_EH_PE_udata2"}, {0x03, "DW_EH_PE_udata4"},
      {0x04, "DW_EH_PE_udata8"}, {0x08, "DW_EH_PE_signed"},  {0x09, "DW_EH_PE_sleb128"}, {0x0a, "DW_EH_PE_sdata2"},
      {0x0b, "DW_EH_PE_sdata4"}, {0x0c, "DW_EH_PE_sdata8"},  {0x0f, "DW_EH_PE_omit"}};
  static constexpr std::pair<int, const char*> kModes[] = {
      {0x00, "DW_EH_PE_absptr"},  {0x10, "DW_EH_PE_pcrel"},   {0x20, "DW_EH_PE_texrel"}, {0x30, "DW_EH_PE_datarel"},
      {0x40, "DW_EH_PE_funcrel"}, {0x50, "DW_EH_PE_aligned"}, {0x80, "DW_EH_PE_indirect"}, {0xf0, "DW_EH_PE_omit"}};
  if (mode == 0xff) return "DW_EH_PE_omit | DW_EH_PE_omit";
  // DwarfDecoderFactory: an unknown format decodes as omit; an unknown application mode
  // prints as Java's "null".
  const char* format = "DW_EH_PE_omit";
  for (const auto& [code, n] : kFormats) {
    if (code == (mode & 0x0f)) format = n;
  }
  const char* appl = "null";
  for (const auto& [code, n] : kModes) {
    if (code == (mode & 0x70)) appl = n;
  }
  std::string out = std::string(format) + " | " + appl;
  if ((mode & 0x80) != 0) out += " | DW_EH_PE_indirect";
  return out;
}

Result<std::string> guid_representation(const Ctx& c, const MemBuf& buf, const Lookup& s) {
  std::uint8_t b[16];
  if (!buf.read_all(0, b)) return std::string(kUnknown);
  const bool big = endian_big(s, buf);
  std::uint32_t d[4];
  for (int i = 0; i < 4; ++i) d[i] = static_cast<std::uint32_t>(to_u64(std::span(b + 4 * i, 4), big));
  char out[64];
  int n = std::snprintf(out, sizeof out, "%08x-%04x-%04x-", d[0], d[1] & 0xffff, d[1] >> 16);
  for (int i = 0; i < 4; ++i) {
    n += std::snprintf(out + n, sizeof out - static_cast<std::size_t>(n), "%02x", (d[2] >> (8 * i)) & 0xff);
    if (i == 1) out[n++] = '-';
  }
  for (int i = 0; i < 4; ++i) n += std::snprintf(out + n, sizeof out - static_cast<std::size_t>(n), "%02x", (d[3] >> (8 * i)) & 0xff);
  std::string guid(out, static_cast<std::size_t>(n));
  if (c.guids != nullptr) {
    std::string key = guid;
    for (char& ch : key) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    if (const std::string* name = c.guids->find(key)) return *name + " " + guid;
  }
  return guid;
}

Result<std::string> leb128_representation(const MemBuf& buf, int max_length, bool is_signed) {
  if (max_length < 0) max_length = 10;
  std::vector<std::uint8_t> b;
  for (int i = 0; i < std::min(max_length, 10); ++i) {
    std::uint8_t x = 0;
    if (buf.read(static_cast<std::uint64_t>(i), std::span(&x, 1)) != 1) return std::string(kUnknown);
    b.push_back(x);
    if ((x & 0x80) == 0) break;
  }
  if (b.empty() || (b.back() & 0x80) != 0) return std::string(kUnknown);
  std::uint64_t v = 0;
  int shift = 0;
  for (std::uint8_t x : b) {
    if (shift < 64) v |= static_cast<std::uint64_t>(x & 0x7f) << shift;
    shift += 7;
  }
  if (is_signed && shift < 64 && (b.back() & 0x40) != 0) v |= ~std::uint64_t{0} << shift;
  // Scalar(bitLength, v, signed) with bitLength = min(64, 7·len) rounded up to bytes.
  int bits = std::min(64, static_cast<int>(b.size()) * 7);
  if (bits % 8 != 0) bits += 8 - bits % 8;
  const std::uint64_t mask = bits >= 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << bits) - 1;
  std::uint64_t u = v & mask;
  if (is_signed) {
    const bool neg = bits < 64 ? ((u >> (bits - 1)) & 1) != 0 : static_cast<std::int64_t>(u) < 0;
    if (neg) {
      const std::uint64_t ext = bits >= 64 ? u : (u | ~mask);
      return "-" + upper_hex(~ext + 1) + "h";
    }
  }
  return upper_hex(u) + "h";
}

/// UndefinedNDataType.getValue, including Java's arithmetic: the odd sizes shift a 32-bit
/// int before widening it, and Undefined7 keeps only 48 bits.
std::uint64_t undefined_value(std::span<const std::uint8_t> b, bool big) {
  const auto u8 = [&](std::size_t at) { return static_cast<std::uint64_t>(b[at]); };
  const auto u16 = [&](std::size_t at) { return to_u64(b.subspan(at, 2), big); };
  const auto i32 = [&](std::size_t at) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(to_u64(b.subspan(at, 4), big))); };
  const auto shl = [](std::int32_t v, int n) {  // Java int << n, then widened
    return static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << n)));
  };
  switch (b.size()) {
    case 3: {
      const auto s16 = static_cast<std::int32_t>(static_cast<std::int16_t>(static_cast<std::uint16_t>(u16(0))));
      return (shl(s16, 8) + u8(2)) & 0xffffff;
    }
    case 5: return (shl(i32(0), 8) + u8(4)) & 0xffffffffff;
    case 6: return (shl(i32(0), 16) + u16(4)) & 0xffffffffffff;
    case 7: return (shl(i32(0), 24) + (u16(4) << 8) + u8(6)) & 0xffffffffffff;
    default: return to_u64(b, big);
  }
}

/// HTMLResourceDataType.getRepresentation: the page's text as HTMLUtilities.fromHTML gives it.
/// Java lays the page out in a Swing label and reads back what it paints; this takes the text
/// runs instead, a line for each block, which is the same for simple pages but not every one.
std::string html_representation(const MemBuf& buf, int length) {
  if (length <= 0) return "??";
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(length));
  if (!buf.read_all(0, bytes)) return "<HTML-Resource>";
  std::string text = java_string(bytes, "UTF-8").value_or("");
  // BasicHTML.isHTMLString: "<html>" at the start, in any case.
  const auto is_html = [](const std::string& s) {
    if (s.size() < 6 || s[0] != '<' || s[5] != '>') return false;
    std::string tag = s.substr(1, 4);
    for (char& ch : tag) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return tag == "html";
  };
  if (is_html(text)) {
    static const std::set<std::string> kBlocks = {"p", "div", "br", "h1", "h2", "h3", "h4", "h5", "h6", "li", "tr", "table", "ul", "ol", "pre", "hr", "dt", "dd", "blockquote"};
    std::vector<std::string> lines(1);
    bool skipping = false;
    for (std::size_t i = 0; i < text.size();) {
      if (text[i] == '<') {
        const std::size_t end = text.find('>', i);
        if (end == std::string::npos) break;
        std::string tag = text.substr(i + 1, end - i - 1);
        const bool closing = !tag.empty() && tag[0] == '/';
        if (closing) tag.erase(0, 1);
        tag = tag.substr(0, tag.find_first_of(" \t\r\n/"));
        for (char& ch : tag) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        if (tag == "head" || tag == "script" || tag == "style" || tag == "title") skipping = !closing;
        if (kBlocks.contains(tag) && !lines.back().empty()) lines.emplace_back();
        i = end + 1;
        continue;
      }
      std::size_t next = text.find('<', i);
      if (next == std::string::npos) next = text.size();
      if (!skipping) {
        std::string run = text.substr(i, next - i);
        // The entities Swing's parser knows best.
        static const std::pair<const char*, const char*> kEntities[] = {{"&lt;", "<"}, {"&gt;", ">"}, {"&quot;", "\""}, {"&nbsp;", " "}, {"&#39;", "'"}, {"&amp;", "&"}};
        for (const auto& [from, to] : kEntities) {
          for (std::size_t at = run.find(from); at != std::string::npos; at = run.find(from, at + std::strlen(to))) run.replace(at, std::strlen(from), to);
        }
        for (const char ch : run) {
          const bool space = std::isspace(static_cast<unsigned char>(ch)) != 0;
          std::string& line = lines.back();
          if (space) {
            if (!line.empty() && line.back() != ' ') line += ' ';
          } else {
            line += ch;
          }
        }
      }
      i = next;
    }
    std::string out;
    for (std::string& line : lines) {
      while (!line.empty() && line.back() == ' ') line.pop_back();
      if (line.empty()) continue;
      if (!out.empty()) out += '\n';
      out += line;
    }
    text = std::move(out);
  }
  text.erase(std::remove(text.begin(), text.end(), '\0'), text.end());
  return text;
}

/// StringDataInstance's charset for a char or a char-format integer
/// (getCharsetNameFromDataTypeOrSettings): CharDataType's setting, or by its size, UTF-16 or
/// UTF-32; an integer isn't DataTypeWithCharset, so always US-ASCII.
std::string char_charset(const compat::BuiltinType& b, int size, const Lookup& s) {
  const std::string_view cls = b.class_name;
  const bool is_char = cls == "ghidra.program.model.data.CharDataType" || cls == "ghidra.program.model.data.SignedCharDataType" ||
                       cls == "ghidra.program.model.data.UnsignedCharDataType";
  if (!is_char) return "US-ASCII";
  if (size == 2) return "UTF-16";
  if (size == 4) return "UTF-32";
  if (size != 1) return "US-ASCII";
  return s.text("charset").value_or("US-ASCII");
}

/// StringDataInstance.getCharRepresentation: the raw bytes, cut to their low byte when that holds a
/// lone ASCII value, in a big-endian buffer of their own, as a char sequence ('x' for one char,
/// "xy" for more).
Result<std::string> char_representation(const compat::BuiltinType& b, int size, std::vector<std::uint8_t> v, const Lookup& s) {
  if (v.size() != 1 && v.back() < 0x80 && std::all_of(v.begin(), v.end() - 1, [](std::uint8_t x) { return x == 0; })) {
    v = {v.back()};
  }
  StringInstance si;
  const MemBuf vb(v, true);
  si.buf = &vb;
  si.charset = char_charset(b, size, s);
  si.char_size = charset_char_size(si.charset);
  si.padded_char_size = si.char_size;
  si.layout = Layout::CharSeq;
  si.render_mode = render_setting(s);
  si.length = static_cast<int>(v.size());
  si.endian_big = endian_setting(s);
  if (si.length < si.char_size) return std::string(kUnknownDots);
  return si.render(si.length == si.char_size ? '\'' : '"');
}

/// BitFieldDataType.getRepresentation: its bits of the `storage` bytes they lie in, as its base
/// (int where it has none) writes a value of that many bits.
Result<std::string> bitfield_representation(const Ctx& c, const MemBuf& buf, const Lookup& s, const DataTypeManager::BitFieldType& field, int storage) {
  if (field.bit_size == 0) return std::string();
  const DataTypeRecord* base = field.base ? c.types.find(*field.base) : nullptr;
  for (int i = 0; i < kMaxDepth && base != nullptr && base->kind == TypeKind::Typedef; ++i) base = c.types.find(base->target);
  const compat::BuiltinType* b = base != nullptr ? base->builtin : nullptr;
  const int base_size = base != nullptr ? c.types.length(base->id) : c.types.organization().int_size;
  const int bits = std::min(field.bit_size, 8 * base_size);
  std::vector<std::uint8_t> raw(static_cast<std::size_t>(std::max(storage, 1)));
  if (bits <= 0 || !buf.read_all(0, raw)) return std::string(kUnknown);
  if (!buf.big_endian()) std::ranges::reverse(raw);  // most significant first from here
  // Its bits moved down to the end, what's above them cleared (or, of a negative number, set).
  const auto bit = [&](int i) {
    const std::size_t at = static_cast<std::size_t>(i) / 8;
    return at < raw.size() && ((raw[raw.size() - 1 - at] >> (i % 8)) & 1) != 0;
  };
  const int format = b != nullptr ? static_cast<int>(s.number("format").value_or(b->format)) : static_cast<int>(s.number("format").value_or(0));
  const bool is_signed = base == nullptr || (b != nullptr && b->is_signed == 1);
  const bool negative = is_signed && format == 1 && bit(field.bit_offset + bits - 1);
  std::vector<std::uint8_t> value(static_cast<std::size_t>((bits + 7) / 8), 0);
  for (int i = 0; i < 8 * static_cast<int>(value.size()); ++i) {
    if (i < bits ? bit(field.bit_offset + i) : negative) value[value.size() - 1 - static_cast<std::size_t>(i / 8)] |= static_cast<std::uint8_t>(1U << (i % 8));
  }
  if (base != nullptr && base->kind == TypeKind::Enum) return enum_representation(*base, to_u64(value, true));
  if (b != nullptr && b->repr == "BooleanDataType") {
    return std::string(std::ranges::all_of(value, [](std::uint8_t x) { return x == 0; }) ? "FALSE" : "TRUE");
  }
  if (format == 4 && b != nullptr) {
    if (!buf.big_endian()) std::ranges::reverse(value);
    return char_representation(*b, base_size, std::move(value), s);
  }
  return integer_string(value, true, is_signed, format, s.number("padded").value_or(0) == 1, bits);
}

Result<std::string> builtin_representation(const Ctx& c, const MemBuf& buf, const Lookup& s, const DataTypeRecord& t,
                                           int length) {
  const compat::BuiltinType* b = t.builtin;
  if (b == nullptr) return fail(Errc::Unsupported, "value of unknown built-in " + t.name);
  const std::string_view repr = b->repr;
  const int size = c.types.length(t.id);
  if (repr == "AbstractIntegerDataType") {
    int sz = size;
    if (sz <= 0) sz = length;
    if (sz <= 0) return std::string(kUnknown);
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(sz));
    if (!buf.read_all(0, bytes)) return std::string(kUnknown);
    const int format = static_cast<int>(s.number("format").value_or(b->format));
    if (format == 4) return char_representation(*b, size, std::move(bytes), s);
    const bool padded = s.number("padded").value_or(0) == 1;
    return integer_string(bytes, endian_big(s, buf), b->is_signed == 1, format, padded, 8 * length);
  }
  if (repr.starts_with("Undefined") && repr.ends_with("DataType")) {
    if (size <= 0 || size > 8) return std::string(kUnknown);
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    if (!buf.read_all(0, bytes)) return std::string(kUnknown);
    std::string v = upper_hex(undefined_value(bytes, buf.big_endian()));
    if (static_cast<int>(v.size()) < 2 * size) v.insert(0, static_cast<std::size_t>(2 * size) - v.size(), '0');
    return v + "h";
  }
  if (repr == "AbstractStringDataType") {
    StringInstance si;
    si.buf = &buf;
    si.charset = s.text("charset").value_or(std::string(b->charset));
    si.char_size = charset_char_size(si.charset);
    si.padded_char_size = si.char_size;
    si.layout = layout_named(b->string_layout);
    si.render_mode = render_setting(s);
    si.length = length;
    si.endian_big = endian_setting(s);
    return si.render('"');
  }
  if (repr == "WideCharDataType" || repr == "WideChar16DataType" || repr == "WideChar32DataType") {
    // StringDataInstance(this, settings, buf, getLength()).getCharRepresentation: the one
    // char as a char sequence in getCharsetName's charset, wchar_t's by its size.
    StringInstance si;
    si.buf = &buf;
    si.charset = repr != "WideCharDataType" ? std::string(b->charset) : size == 2 ? "UTF-16" : size == 4 ? "UTF-32" : "US-ASCII";
    si.render_mode = render_setting(s);
    si.char_size = charset_char_size(si.charset);
    si.padded_char_size = si.char_size == 1 ? c.types.organization().char_size : si.char_size;
    si.layout = Layout::CharSeq;
    si.length = size;
    si.endian_big = endian_setting(s);
    if (si.length < si.char_size) return std::string(kUnknownDots);
    return si.render(si.length == si.char_size ? '\'' : '"');
  }
  if (repr == "PointerDataType") return pointer_representation(c, buf, size, false);
  if (repr == "AbstractPointerTypedefBuiltIn") return pointer_representation(c, buf, size, true);
  if (repr == "AbstractLeb128DataType") return leb128_representation(buf, length, b->is_signed == 1);
  if (repr == "BooleanDataType") {
    std::uint8_t x = 0;
    if (buf.read(0, std::span(&x, 1)) != 1) return std::string(kUnknown);
    return std::string(x != 0 ? "TRUE" : "FALSE");
  }
  if (repr == "DwarfEncodingModeDataType") {
    std::uint8_t x = 0;
    if (buf.read(0, std::span(&x, 1)) != 1) return std::string(kUnknown);
    return dwarf_encoding(x);
  }
  if (repr == "GuidDataType") return guid_representation(c, buf, s);
  if (repr == "AbstractFloatDataType") {
    if (size <= 0) return std::string(kUnknown);
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    if (!buf.read_all(0, bytes)) return std::string(kUnknown);
    return float_representation(bytes, endian_big(s, buf));
  }
  if (repr == "PEx64UnwindInfoDataType" || repr == "AndroidElfRelocationTableDataType" || repr == "PERichTableDataType") return std::string();
  // The resource types' fixed representations.
  static const std::map<std::string_view, std::string_view> kResources = {
      {"PngDataType", "<PNG-Image>"},          {"GifDataType", "<GIF-Image>"},
      {"WAVEDataType", "<WAVE-Resource>"},     {"MIDIDataType", "<MIDI-Resource>"},
      {"BitmapResourceDataType", "<Bitmap-Image>"}, {"IconResourceDataType", "<Icon-Image>"},
      {"MenuResourceDataType", "<Menu-Resource>"},  {"DialogResourceDataType", "<Dialog-Resource>"},
      {"GroupIconResourceDataType", "<GroupIcon-Resource>"}, {"WEVTResourceDataType", "<WEVT-Resource>"},
      {"MUIResourceDataType", "<MUI-Resource>"}};
  if (const auto it = kResources.find(repr); it != kResources.end()) return std::string(it->second);
  if (repr == "HTMLResourceDataType") return html_representation(buf, length);
  if (repr == "AlignmentDataType") return "align(" + std::to_string(length) + ")";  // Dynamic: its own length
  return fail(Errc::Unsupported, "value representation of " + std::string(b->class_name) + " (" + std::string(repr) + ")");
}

Result<std::string> representation(const Ctx& c, const MemBuf& buf, const Lookup& s, std::int64_t id, int length, int depth) {
  if (depth > kMaxDepth) return fail(Errc::Parse, "data type nesting too deep");
  if (const auto bits = c.types.bitfield(id)) return bitfield_representation(c, buf, s, *bits, c.types.length(id));
  const DataTypeRecord* t = c.types.find(id);
  if (t == nullptr) return fail(Errc::Unsupported, "value of data type " + c.types.path(id));
  switch (t->kind) {
    case TypeKind::Builtin: return builtin_representation(c, buf, s, *t, length);
    case TypeKind::Typedef: return representation(c, buf, s, t->target, length, depth + 1);
    case TypeKind::Pointer: return pointer_representation(c, buf, c.types.length(id), false);
    case TypeKind::Composite:
      // isNotYetDefined. A union's components aren't counted in its record.
      if ((t->is_union ? t->components.empty() : t->num_components == 0) && t->packing < 0) {
        return std::string(t->is_union ? "<Empty-Union>" : "<Empty-Structure>");
      }
      return std::string();
    case TypeKind::Enum: return enum_representation(*t, buf);
    case TypeKind::Array: {
      if (t->count == 0) return std::string();
      if (!buf.initialized()) return std::string(kUnknown);
      // ArrayStringable.getArrayStringable: the element with typedefs resolved.
      std::int64_t el = t->target;
      for (int i = 0; i < kMaxDepth; ++i) {
        const DataTypeRecord* e = c.types.find(el);
        if (e == nullptr || e->kind != TypeKind::Typedef) break;
        el = e->target;
      }
      const DataTypeRecord* e = c.types.find(el);
      if (e == nullptr || e->builtin == nullptr || e->builtin->array_string < 0) return std::string();
      const bool stringable = e->builtin->repr == "AbstractIntegerDataType"
                                  ? s.number("format").value_or(e->builtin->format) == 4
                                  : e->builtin->array_string == 1;
      if (!stringable) return std::string();
      StringInstance si;
      si.buf = &buf;
      si.charset = s.text("charset").value_or(std::string(e->builtin->charset.empty() ? "US-ASCII" : e->builtin->charset));
      si.char_size = charset_char_size(si.charset);
      si.padded_char_size = si.char_size == 1 ? c.types.organization().char_size : si.char_size;
      si.layout = Layout::NullTerminatedBounded;
      si.render_mode = render_setting(s);
      si.length = length;
      si.endian_big = endian_setting(s);
      return si.render('"');
    }
    default: return fail(Errc::Unsupported, "value of " + c.types.path(id));
  }
}

}  // namespace

// --- defined data ----------------------------------------------------------------------

Result<std::vector<DefinedData>> read_defined_data(const Program& program, const DataTypeManager& types) {
  std::vector<Address> starts;
  auto r = scan(program.db(), "Instructions", [&](const db::Record& rec) {
    const Address a = program.decode(rec.key.integer);
    if (a.valid()) starts.push_back(a);
  });
  if (!r) return std::unexpected(r.error());
  std::ranges::sort(starts);
  return read_defined_data(program, types, std::move(starts));
}

Result<std::vector<DefinedData>> read_defined_data(const Program& program, const DataTypeManager& types, std::vector<Address> starts) {
  const db::Database& d = program.db();
  std::vector<DefinedData> out;
  auto r = scan(d, "Data", [&](const db::Record& rec) {
    const Address a = program.decode(rec.key.integer);
    if (a.valid()) out.push_back({a, rec.values.at(0).integer, 1});
  });
  if (!r) return std::unexpected(r.error());
  std::map<Address, int> lengths;  // CodeManager's "Lengths" map, for dynamic types
  r = scan(d, "Property Map - Lengths", [&](const db::Record& rec) {
    const Address a = program.decode(rec.key.integer);
    if (a.valid()) lengths[a] = static_cast<int>(rec.values.at(0).integer);
  });
  if (!r) return std::unexpected(r.error());
  std::ranges::stable_sort(out, {}, &DefinedData::address);
  // Every defined code unit, for DataDB's length cut.
  const auto instructions_end = static_cast<std::ptrdiff_t>(starts.size());
  starts.reserve(starts.size() + out.size());
  for (const auto& x : out) starts.push_back(x.address);
  std::ranges::inplace_merge(starts, starts.begin() + instructions_end);

  for (DefinedData& x : out) {
    const auto stored = lengths.find(x.address);
    const auto next = std::ranges::upper_bound(starts, x.address);
    x.length = defined_data_length(program, types, x.address, x.type, stored != lengths.end() ? std::optional(stored->second) : std::nullopt,
                                   next != starts.end() ? std::optional(*next) : std::nullopt);
  }
  return out;
}

bool is_undefined_type(const DataTypeManager& types, std::int64_t type) {
  const auto plain = [&](std::int64_t id) {
    if (id == 0) return true;
    const DataTypeRecord* t = types.find(id);
    return t != nullptr && t->builtin != nullptr && t->builtin->repr.starts_with("Undefined") && t->builtin->repr.ends_with("DataType");
  };
  if (plain(type)) return true;
  const DataTypeRecord* t = types.find(type);
  return t != nullptr && t->kind == TypeKind::Array && plain(t->target);
}

int defined_data_length(const Program& program, const DataTypeManager& types, Address at, std::int64_t type, std::optional<int> stored,
                        std::optional<Address> next) {
  int len = types.length(type);
  const DataTypeRecord* t = types.find(type);
  const bool undefined = type == 0 || (t != nullptr && t->builtin != nullptr && t->builtin->repr.starts_with("Undefined") &&
                                       t->builtin->repr.ends_with("DataType"));
  if (undefined) return len;
  if (len < 1) len = stored.value_or(-1);
  if (len <= 0) len = 1;
  if (len > 1 && at.space->type != SpaceType::External) {
    const AddressSpace* sp = at.space;
    std::uint64_t end = at.offset + static_cast<std::uint64_t>(len - 1);
    const bool overflow = end < at.offset || end > sp->max_offset();
    // Memory.contains(start, end): every address in between lies in some block.
    bool contained = !overflow;
    for (std::uint64_t from = at.offset; contained && from <= end;) {
      const MemoryBlock* b = program.block_at(Address{sp, from});
      if (b == nullptr) {
        contained = false;
        break;
      }
      if (b->end().offset >= end) break;
      from = b->end().offset + 1;
    }
    if (!contained) {
      if (const MemoryBlock* b = program.block_at(at)) {
        end = b->end().offset;
        len = static_cast<int>(end - at.offset + 1);
      } else {
        len = 1;
      }
    }
    if (len > 1 && next && next->space == sp && next->offset <= end) len = static_cast<int>(next->offset - at.offset);
  }
  return len;
}

// --- settings --------------------------------------------------------------------------

Result<DataSettings> DataSettings::load_defaults(const db::Database& d) {
  DataSettings s;
  std::map<std::int64_t, std::string> names;
  auto r = scan(d, "Default Settings Names", [&](const db::Record& rec) { names[rec.key.integer] = rec.values.at(0).bytes; });
  if (!r) return std::unexpected(r.error());
  r = scan(d, "Default Settings", [&](const db::Record& rec) {
    auto n = names.find(rec.values.at(1).integer);
    if (n == names.end()) return;
    Value v;
    if (!rec.values.at(2).null) v.number = rec.values[2].integer;
    if (!rec.values.at(3).null) v.text = rec.values[3].bytes;
    s.defaults_[rec.values.at(0).integer][n->second] = std::move(v);
  });
  if (!r) return std::unexpected(r.error());
  return s;
}

Result<DataSettings> DataSettings::load(const Program& program) {
  DataSettings s;
  const db::Database& d = program.db();
  for (const bool instance : {true, false}) {
    const std::string table = instance ? "Instance Settings" : "Default Settings";
    std::map<std::int64_t, std::string>& names = instance ? s.instance_names_ : s.default_names_;
    auto r = scan(d, table + " Names", [&](const db::Record& rec) { names[rec.key.integer] = rec.values.at(0).bytes; });
    if (!r) return std::unexpected(r.error());
    // V1: association (address key or data type id), name index, long value, string value.
    r = scan(d, table, [&](const db::Record& rec) {
      auto n = names.find(rec.values.at(1).integer);
      if (n == names.end()) return;
      Value v;
      if (!rec.values.at(2).null) v.number = rec.values[2].integer;
      if (!rec.values.at(3).null) v.text = rec.values[3].bytes;
      if (instance) {
        const Address a = program.decode(rec.values.at(0).integer);
        if (a.valid()) s.instance_[{a.space, a.offset}][n->second] = std::move(v);
      } else {
        s.defaults_[rec.values.at(0).integer][n->second] = std::move(v);
      }
    });
    if (!r) return std::unexpected(r.error());
  }
  // The strings' translations (TranslationSettingsDefinition.TRANSLATION_PROPERTY_MAP_NAME).
  auto r = scan(d, "Property Map - StringTranslations", [&](const db::Record& rec) {
    const Address a = program.decode(rec.key.integer);
    if (a.valid() && !rec.values.empty() && !rec.values[0].null) s.translations_[{a.space, a.offset}] = rec.values[0].bytes;
  });
  if (!r) return std::unexpected(r.error());
  return s;
}

bool DataSettings::apply(const Program& program, const db::Changes& changes) {
  static constexpr std::string_view kTables[] = {"Instance Settings", "Instance Settings Names", "Default Settings", "Default Settings Names",
                                                 "Property Map - StringTranslations"};
  if (std::ranges::any_of(kTables, [&](std::string_view t) { return changes.unlisted_table(t); })) return false;
  // A setting's record names it by its index in its Names table: names come before the settings
  // that use them, and go after the settings that used them.
  const auto names_of = [&](const db::RecordChange& c) -> std::map<std::int64_t, std::string>* {
    if (c.table == "Instance Settings Names") return &instance_names_;
    if (c.table == "Default Settings Names") return &default_names_;
    return nullptr;
  };
  for (const db::RecordChange& c : changes.records) {
    std::map<std::int64_t, std::string>* names = names_of(c);
    if (names == nullptr || !c.after) continue;
    // A name renamed in place would rename every setting under it.
    if (c.before && c.before->values.at(0).bytes != c.after->values.at(0).bytes) return false;
    (*names)[c.key.integer] = c.after->values.at(0).bytes;
  }
  // V1: association (address key or data type id), name index, long value, string value.
  const auto take = [&](bool instance, const db::Record& rec, bool add) {
    const std::map<std::int64_t, std::string>& names = instance ? instance_names_ : default_names_;
    const auto n = names.find(rec.values.at(1).integer);
    if (n == names.end()) return !add;  // gone with its name; added without one: read again
    if (instance) {
      const Address a = program.decode(rec.values.at(0).integer);
      if (!a.valid()) return true;
      const std::pair<const AddressSpace*, std::uint64_t> key{a.space, a.offset};
      if (!add) {
        if (auto it = instance_.find(key); it != instance_.end()) {
          it->second.erase(n->second);
          if (it->second.empty()) instance_.erase(it);
        }
        return true;
      }
      Value v;
      if (!rec.values.at(2).null) v.number = rec.values[2].integer;
      if (!rec.values.at(3).null) v.text = rec.values[3].bytes;
      instance_[key][n->second] = std::move(v);
      return true;
    }
    const std::int64_t type = rec.values.at(0).integer;
    if (!add) {
      if (auto it = defaults_.find(type); it != defaults_.end()) {
        it->second.erase(n->second);
        if (it->second.empty()) defaults_.erase(it);
      }
      return true;
    }
    Value v;
    if (!rec.values.at(2).null) v.number = rec.values[2].integer;
    if (!rec.values.at(3).null) v.text = rec.values[3].bytes;
    defaults_[type][n->second] = std::move(v);
    return true;
  };
  for (const db::RecordChange& c : changes.records) {
    const bool instance = c.table == "Instance Settings";
    if (instance || c.table == "Default Settings") {
      if (c.before && !take(instance, *c.before, false)) return false;
      if (c.after && !take(instance, *c.after, true)) return false;
    } else if (c.table == "Property Map - StringTranslations") {
      const Address a = program.decode(c.key.integer);
      if (!a.valid()) continue;
      if (c.after && !c.after->values.empty() && !c.after->values[0].null) {
        translations_[{a.space, a.offset}] = c.after->values[0].bytes;
      } else {
        translations_.erase({a.space, a.offset});
      }
    }
  }
  for (const db::RecordChange& c : changes.records) {
    if (std::map<std::int64_t, std::string>* names = names_of(c); names != nullptr && !c.after) names->erase(c.key.integer);
  }
  return true;
}

const std::string* DataSettings::translation(Address at) const {
  if (const auto it = translations_.find({at.space, at.offset}); it != translations_.end()) return &it->second;
  if (const auto it = instance_.find({at.space, at.offset}); it != instance_.end()) {
    if (const auto t = it->second.find("translation"); t != it->second.end() && t->second.text) return &*t->second.text;
  }
  return nullptr;
}

std::vector<std::string> DataSettings::instance_names(Address at) const {
  std::vector<std::string> out;
  if (const auto it = instance_.find({at.space, at.offset}); it != instance_.end()) {
    for (const auto& [name, value] : it->second) out.push_back(name);
  }
  return out;
}

const DataSettings::Value* DataSettings::find_default(const DataTypeManager& types, std::int64_t type, std::string_view name) const {
  for (int depth = 0; depth < kMaxDepth; ++depth) {
    if (auto t = defaults_.find(type); t != defaults_.end()) {
      if (auto v = t->second.find(name); v != t->second.end()) return &v->second;
    }
    const DataTypeRecord* r = types.find(type);
    if (r == nullptr || (r->kind != TypeKind::Typedef && r->kind != TypeKind::Array)) return nullptr;
    type = r->target;
  }
  return nullptr;
}

DataSettings::Traced DataSettings::trace(const DataTypeManager& types, Level from, Address at, std::int64_t component_key, std::int64_t type,
                                         std::string_view name) const {
  if (from == Level::Instance) {
    if (auto i = instance_.find({at.space, at.offset}); i != instance_.end()) {
      if (auto v = i->second.find(name); v != i->second.end()) return {&v->second, Level::Instance};
    }
  }
  if ((from == Level::Instance || from == Level::Component) && component_key != 0) {
    if (auto t = defaults_.find(component_key); t != defaults_.end()) {
      if (auto v = t->second.find(name); v != t->second.end()) return {&v->second, Level::Component};
    }
  }
  // The type's own (through arrays, whose are their element's), then each typedef's base's.
  bool base = false;
  for (int depth = 0; depth < kMaxDepth; ++depth) {
    const DataTypeRecord* r = types.find(type);
    if (r != nullptr && r->kind == TypeKind::Array) {
      type = r->target;
      continue;
    }
    if (auto t = defaults_.find(type); t != defaults_.end()) {
      if (auto v = t->second.find(name); v != t->second.end()) return {&v->second, base ? Level::Base : Level::Type};
    }
    if (r == nullptr || r->kind != TypeKind::Typedef) break;
    type = r->target;
    base = true;
  }
  return {};
}

DataSettings DataSettings::of_types(const DataTypeManager& types) {
  DataSettings s;
  for (const DataTypeRecord& t : types.all()) {
    for (const auto& [name, value] : t.settings) {
      Value v;
      if (const auto* n = std::get_if<std::int64_t>(&value)) {
        v.number = *n;
      } else {
        v.text = std::get<std::string>(value);
      }
      s.defaults_[t.id][name] = std::move(v);
    }
  }
  return s;
}

const DataSettings::Value* DataSettings::find(const DataTypeManager& types, Address at, std::int64_t type, std::string_view name,
                                              std::int64_t component_key) const {
  if (auto i = instance_.find({at.space, at.offset}); i != instance_.end()) {
    if (auto v = i->second.find(name); v != i->second.end()) return &v->second;
  }
  if (component_key != 0) {
    if (auto t = defaults_.find(component_key); t != defaults_.end()) {
      if (auto v = t->second.find(name); v != t->second.end()) return &v->second;
    }
  }
  return find_default(types, type, name);
}

// --- GUID names ------------------------------------------------------------------------

Result<GuidNames> GuidNames::load(const std::filesystem::path& install) {
  GuidNames g;
  const auto dir = install / "Ghidra" / "Features" / "Base" / "data" / "typeinfo" / "win32" / "msvcrt";
  for (const char* file : {"clsids.txt", "iids.txt", "guids.txt"}) {
    auto& table = g.tables_.emplace_back();
    std::ifstream in(dir / file);
    if (!in) continue;
    std::string line;
    while (std::getline(in, line)) {
      // GuidUtil.readGuidFile/parseLine: "<guid> <name>", tabs as spaces.
      if (line.starts_with("#") || line.size() < 36) continue;
      std::ranges::replace(line, '\t', ' ');
      const std::size_t sp = line.find(' ');
      if (sp == std::string::npos) continue;
      std::string guid = line.substr(0, sp);
      std::string stripped;
      for (char ch : guid) {
        if (ch != '-') stripped += ch;
      }
      if (stripped.size() != 32) continue;
      const std::string left = line.substr(36);
      const std::size_t name_at = left.find(' ');
      table[guid] = name_at == std::string::npos ? left : left.substr(name_at + 1);
    }
  }
  return g;
}

const std::string* GuidNames::find(std::string_view guid) const {
  for (const auto& t : tables_) {
    if (auto it = t.find(guid); it != t.end()) return &it->second;
  }
  return nullptr;
}

std::string java_decimal(double v, bool single) {
  if (std::isnan(v)) return "NaN";
  if (std::isinf(v)) return v < 0 ? "-Infinity" : "Infinity";
  if (v == 0) return std::signbit(v) ? "-0.0" : "0.0";
  char buf[64];
  const auto r = single ? std::to_chars(buf, buf + sizeof buf, static_cast<float>(v), std::chars_format::scientific)
                        : std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
  std::string sci(buf, r.ptr);
  std::string sign;
  if (sci.front() == '-') {
    sign = "-";
    sci.erase(0, 1);
  }
  const std::size_t e = sci.find('e');
  std::string digits = sci.substr(0, e);
  const int exponent = std::stoi(sci.substr(e + 1));
  digits.erase(std::remove(digits.begin(), digits.end(), '.'), digits.end());
  const double magnitude = std::fabs(v);
  if (magnitude >= 1e-3 && magnitude < 1e7) {
    std::string out;
    if (exponent >= 0) {
      const auto whole = static_cast<std::size_t>(exponent + 1);
      if (digits.size() <= whole) digits.append(whole - digits.size(), '0');
      out = digits.substr(0, whole) + "." + (digits.size() > whole ? digits.substr(whole) : "0");
    } else {
      out = "0." + std::string(static_cast<std::size_t>(-exponent - 1), '0') + digits;
    }
    return sign + out;
  }
  return sign + digits.substr(0, 1) + "." + (digits.size() > 1 ? digits.substr(1) : "0") + "E" + std::to_string(exponent);
}

std::optional<std::string> java_string(std::span<const std::uint8_t> bytes, std::string_view charset) {
  const std::optional<Cs> cs = charset_named(charset);
  if (!cs) return std::nullopt;
  std::string out;
  for (std::size_t pos = 0; pos < bytes.size();) {
    const Step step = decode_one(*cs, bytes, pos);
    append_utf8(out, step.error ? U'\uFFFD' : step.cp);
    pos += std::max<std::size_t>(step.length, 1);
  }
  return out;
}

Result<RenderedString> render_string_bytes(std::span<const std::uint8_t> bytes, std::string_view charset, std::string_view layout,
                                           bool big_endian) {
  const MemBuf buf(std::vector<std::uint8_t>(bytes.begin(), bytes.end()), big_endian);
  StringInstance si;
  si.buf = &buf;
  si.charset = std::string(charset);
  si.char_size = charset_char_size(si.charset);
  si.padded_char_size = si.char_size;
  si.layout = layout_named(layout);
  si.length = static_cast<int>(bytes.size());
  auto repr = si.render('"');
  if (!repr) return std::unexpected(repr.error());
  return RenderedString{std::move(*repr), si.value()};
}

std::optional<std::u32string> terminated_string(const Program& program, Address a, int char_size, int max_bytes) {
  const MemBuf buf(program, a);
  StringInstance si;
  si.buf = &buf;
  si.charset = char_size == 2 ? "UTF-16" : char_size == 4 ? "UTF-32" : "US-ASCII";
  si.char_size = char_size == 2 || char_size == 4 ? char_size : 1;
  si.padded_char_size = si.char_size;
  si.layout = Layout::NullTerminatedUnbounded;
  si.length = max_bytes;
  const int length = si.string_length();
  if (length < 0 || length > max_bytes) return std::nullopt;
  return si.value();
}

std::optional<std::u32string> probed_string(const Program& program, const DataTypeManager& types, const DataSettings& settings, Address a,
                                            std::int64_t element) {
  const DataTypeRecord* t = types.find(element);
  if (t == nullptr || t->kind != TypeKind::Builtin || t->builtin == nullptr) return std::nullopt;
  const compat::BuiltinType& b = *t->builtin;
  const Lookup s{&types, &settings, a, element, false};  // getDefaultSettings
  const MemBuf buf(program, a);
  StringInstance si;
  si.buf = &buf;
  if (b.repr == "AbstractStringDataType") {
    // AbstractStringDataType.getStringDataInstance: its own charset and layout, no padding.
    si.charset = s.text("charset").value_or(std::string(b.charset));
    si.char_size = charset_char_size(si.charset);
    si.padded_char_size = si.char_size;
    si.layout = layout_named(b.string_layout);
  } else if (b.array_string >= 0) {
    // An ArrayStringable with a string value (a char, or an integer shown as one) in initialized memory.
    const bool integer = b.repr == "AbstractIntegerDataType";
    const bool stringable = integer ? s.number("format").value_or(b.format) == 4 : b.array_string == 1;
    if (!stringable || !buf.initialized()) return std::nullopt;
    // getCharsetName: wchar_t's by its size, wchar16's and wchar32's fixed, the rest the setting's.
    if (b.class_name.ends_with(".WideCharDataType")) {
      const int size = types.length(element);
      si.charset = size == 2 ? "UTF-16" : size == 4 ? "UTF-32" : "US-ASCII";
    } else if (b.class_name.ends_with(".WideChar16DataType") || b.class_name.ends_with(".WideChar32DataType")) {
      si.charset = std::string(b.charset);
    } else {
      si.charset = s.text("charset").value_or(std::string(b.charset.empty() ? "US-ASCII" : b.charset));
    }
    si.char_size = charset_char_size(si.charset);
    si.padded_char_size = si.char_size == 1 ? types.organization().char_size : si.char_size;
    // getLayoutFromDataType: an integer type's a char sequence.
    si.layout = integer ? Layout::CharSeq : Layout::NullTerminatedBounded;
  } else {
    return std::nullopt;
  }
  si.endian_big = endian_setting(s);
  si.length = -1;  // a probe
  const int length = si.string_length();
  if (length == -1) return std::nullopt;
  // new StringDataInstance(type, settings, buf, length, true): an array element's layout.
  si.layout = Layout::NullTerminatedBounded;
  si.length = length;
  return si.value();
}

StringData string_data(const Program& program, const DataTypeManager& types, const DataSettings& settings,
                       const DefinedData& data, int byte_offset) {
  StringData out;
  const Lookup s{&types, &settings, data.settings_at.value_or(data.address), data.type, true, data.component_key};
  StringInstance si;
  const DataTypeRecord* t = types.find(types.typedef_base(data.type));
  if (t == nullptr) return out;
  const DataTypeRecord* el = nullptr;
  if (t->kind == TypeKind::Builtin && t->builtin != nullptr && t->builtin->repr == "AbstractStringDataType") {
    si.charset = s.text("charset").value_or(std::string(t->builtin->charset));
    si.char_size = charset_char_size(si.charset);
    si.padded_char_size = si.char_size;
    si.layout = layout_named(t->builtin->string_layout);
    out.abbrev_prefix = std::string(t->builtin->abbrev_prefix) + "_";
    out.label_prefix = std::string(t->builtin->label_prefix);
    out.default_label = std::string(t->builtin->default_label);
  } else if (t->kind == TypeKind::Array && t->count >= 0) {  // ArrayStringable.hasStringValue: of no element too
    el = types.find(types.typedef_base(t->target));
    if (el == nullptr || el->builtin == nullptr || el->builtin->array_string < 0) return out;
    const bool stringable = el->builtin->repr == "AbstractIntegerDataType" ? s.number("format").value_or(el->builtin->format) == 4
                                                                           : el->builtin->array_string == 1;
    if (!stringable) return out;
    si.charset = s.text("charset").value_or(std::string(el->builtin->charset.empty() ? "US-ASCII" : el->builtin->charset));
    si.char_size = charset_char_size(si.charset);
    si.padded_char_size = si.char_size == 1 ? types.organization().char_size : si.char_size;
    si.layout = Layout::NullTerminatedBounded;
    // WideChar*DataType label wide-char arrays as unicode; integer chars as strings.
    const bool wide = el->builtin->class_name.find("WideChar") != std::string_view::npos;
    out.abbrev_prefix = wide ? "u_" : "s_";
    out.label_prefix = wide ? "UNI" : "STR";
    out.default_label = wide ? "UNICODE" : "STRING";
  } else {
    return out;
  }
  out.has_string_value = true;
  out.charset = si.charset;
  const MemBuf whole(program, data.address);
  if (el != nullptr && !whole.initialized()) return out;  // getArrayDefaultLabelPrefix wants initialized memory
  out.is_string = true;
  si.length = data.length;
  si.endian_big = endian_setting(s);
  if (byte_offset == 0) {
    si.buf = &whole;
    out.value = si.value();
    if (auto r = si.render('"')) out.representation = std::move(*r);
    // Its translation, which an offcut never carries (StringDataInstance's copies drop it).
    if (const std::string* t = settings.translation(data.address)) {
      out.translated = code_points(*t);
      out.show_translated = s.number("translated").value_or(0) == 1;
      if (out.show_translated) out.representation = translated_representation(*t);
    }
    return out;
  }
  // getByteOffcut: the rest of the string, a Pascal string's rest as fixed-length text.
  const int min_valid = 0;  // StringDataInstance.isValidOffcutOffset's switch falls through to 0
  if (si.bad_char_size() || byte_offset < min_valid || byte_offset >= si.length) {
    out.offcut_invalid = true;
    return out;
  }
  const MemBuf part(program, Address{data.address.space, data.address.offset + static_cast<std::uint64_t>(byte_offset)});
  si.buf = &part;
  if (is_pascal(si.layout)) si.layout = Layout::FixedLen;
  si.length = std::max(0, si.length - byte_offset);
  out.value = si.value();
  if (auto r = si.render('"')) out.representation = std::move(*r);
  return out;
}

Result<std::string> value_representation(const Program& program, const DataTypeManager& types, const DataSettings& settings,
                                         const GuidNames* guids, const DefinedData& data) {
  const Ctx c{program, types, settings, guids};
  const MemBuf buf(program, data.address);
  const Lookup s{&types, &settings, data.settings_at.value_or(data.address), data.type, true, data.component_key};
  // A string showing its translation: getStringRepresentation's translated form.
  if (const std::string* t = settings.translation(data.address); t != nullptr && s.number("translated").value_or(0) == 1) {
    if (string_data(program, types, settings, data).has_string_value) return translated_representation(*t);
  }
  return representation(c, buf, s, data.type, data.length, 0);
}

// --- encoding (Edit Value) ---------------------------------------------------------------------

namespace {

/// What a Java CharsetEncoder with REPORT actions does with one buffered char or surrogate pair
/// when more input may follow (encode(in, out, false)).
enum class Encoded { Ok, Dropped, Malformed, Unmappable, Unsupported };

Encoded encode_units(Cs cs, std::u16string_view u, std::vector<std::uint8_t>& out) {
  const char16_t c = u[0];
  char32_t cp = c;
  bool pair = false;
  if (c >= 0xd800 && c <= 0xdbff) {
    // Surrogate.Parser: a high surrogate at the end waits for its low one (UNDERFLOW, nothing
    // written, and the buffer is cleared before the next char comes).
    if (u.size() < 2) return Encoded::Dropped;
    if (u[1] < 0xdc00 || u[1] > 0xdfff) return Encoded::Malformed;
    cp = 0x10000 + ((static_cast<char32_t>(c) - 0xd800) << 10) + (static_cast<char32_t>(u[1]) - 0xdc00);
    pair = true;
  } else if (c >= 0xdc00 && c <= 0xdfff) {
    return Encoded::Malformed;
  }
  const auto put = [&](std::uint64_t v, int n, bool big) {
    for (int i = 0; i < n; ++i) out.push_back(static_cast<std::uint8_t>(v >> (8 * (big ? n - 1 - i : i))));
  };
  switch (cs) {
    case Cs::Ascii:
      if (cp >= 0x80) return Encoded::Unmappable;
      out.push_back(static_cast<std::uint8_t>(cp));
      return Encoded::Ok;
    case Cs::Latin1:
      if (cp >= 0x100) return Encoded::Unmappable;
      out.push_back(static_cast<std::uint8_t>(cp));
      return Encoded::Ok;
    case Cs::Utf8:
      if (cp < 0x80) {
        out.push_back(static_cast<std::uint8_t>(cp));
      } else if (cp < 0x800) {
        out.push_back(static_cast<std::uint8_t>(0xc0 | (cp >> 6)));
        out.push_back(static_cast<std::uint8_t>(0x80 | (cp & 0x3f)));
      } else if (cp < 0x10000) {
        out.push_back(static_cast<std::uint8_t>(0xe0 | (cp >> 12)));
        out.push_back(static_cast<std::uint8_t>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<std::uint8_t>(0x80 | (cp & 0x3f)));
      } else {
        out.push_back(static_cast<std::uint8_t>(0xf0 | (cp >> 18)));
        out.push_back(static_cast<std::uint8_t>(0x80 | ((cp >> 12) & 0x3f)));
        out.push_back(static_cast<std::uint8_t>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<std::uint8_t>(0x80 | (cp & 0x3f)));
      }
      return Encoded::Ok;
    case Cs::Utf16LE:
    case Cs::Utf16BE:
      put(c, 2, cs == Cs::Utf16BE);
      if (pair) put(u[1], 2, cs == Cs::Utf16BE);
      return Encoded::Ok;
    case Cs::Utf32LE:
    case Cs::Utf32BE:
      put(cp, 4, cs == Cs::Utf32BE);
      return Encoded::Ok;
    default: {
      // A legacy charset, through iconv: a pair is unmappable in Java's single- and double-byte
      // encoders whatever it is.
      if (pair) return Encoded::Unmappable;
      Iconv& conv = legacy_converter(cs);
      if (conv.from == reinterpret_cast<iconv_t>(-1)) return Encoded::Unsupported;
      iconv(conv.from, nullptr, nullptr, nullptr, nullptr);
      std::array<char, 4> in{};
      for (int i = 0; i < 4; ++i) in[static_cast<std::size_t>(i)] = static_cast<char>((cp >> (8 * i)) & 0xff);
      std::array<char, 16> got{};
      char* ip = in.data();
      char* op = got.data();
      std::size_t il = in.size(), ol = got.size();
      if (iconv(conv.from, &ip, &il, &op, &ol) == static_cast<std::size_t>(-1)) return Encoded::Unmappable;
      // A stateful charset's shift back to its initial state.
      if (iconv(conv.from, nullptr, nullptr, &op, &ol) == static_cast<std::size_t>(-1)) return Encoded::Unmappable;
      out.insert(out.end(), got.data(), op);
      return Encoded::Ok;
    }
  }
}

std::string shown_char(std::u16string_view u) {
  char32_t cp = u[0];
  if (u.size() == 2) cp = 0x10000 + ((static_cast<char32_t>(u[0]) - 0xd800) << 10) + (static_cast<char32_t>(u[1]) - 0xdc00);
  if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0) || (cp >= 0xd800 && cp <= 0xdfff)) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "U+%04X", static_cast<unsigned>(cp));
    return buf;
  }
  std::string s = "‘";
  append_utf8(s, cp);
  return s + "’";
}

/// StringRenderParser.parse: Ghidra's string and char representations read back to bytes, in
/// `charset` (the data's, made BE or LE), with a byte-order mark first when the data has one.
/// The quote is the representation's: '"' for strings, '\'' for chars.
Result<std::vector<std::uint8_t>> parse_rendered(std::u16string_view in, char16_t quote, bool big_endian, const std::string& charset, bool include_bom) {
  enum class St { Init, Prefix, Unit, Str, Byte, ByteSuffix, Comma, Escape, CodePoint, Bad };
  const auto hex = [](char16_t c) { return (c >= u'0' && c <= u'9') || (c >= u'A' && c <= u'F') || (c >= u'a' && c <= u'f'); };
  const auto hex_value = [](char16_t c) { return c <= u'9' ? c - u'0' : c <= u'F' ? c - u'A' + 10 : c - u'a' + 10; };
  const auto accepts = [&](St st, char16_t c) {
    switch (st) {
      case St::Init: return c == u'u' || c == u'U' || c == u'\'' || c == u'"' || hex(c);
      case St::Prefix: return c == u'8' || c == u'\'' || c == u'"' || hex(c);
      case St::Unit: return c == u'\'' || c == u'"' || hex(c);
      case St::Str: return true;
      case St::Byte: return hex(c);
      case St::ByteSuffix: return c == u'h';
      case St::Comma: return c == u',';
      case St::Escape: return std::u16string_view(u"0abtnvfr\\\"'xuU").find(c) != std::u16string_view::npos;
      case St::CodePoint: return hex(c);
      case St::Bad: return false;
    }
    return false;
  };
  std::vector<std::uint8_t> out;
  std::optional<Cs> cs;
  std::int32_t val = 0;
  int code_digits = 0;
  St st = St::Init;
  const auto init_charset = [&]() -> Result<void> {
    cs = charset_named(charset);
    if (!cs) return fail(Errc::Unsupported, "Geryon can't encode " + charset + " yet");
    if (include_bom) {
      const int size = charset_char_size(charset);
      if (size == 2 || size == 4) {
        for (int i = 0; i < size; ++i) out.push_back(static_cast<std::uint8_t>(0xfeffU >> (8 * (big_endian ? size - 1 - i : i))));
      }
    }
    return {};
  };
  const auto encode = [&](std::u16string_view units, std::size_t pos) -> Result<void> {
    switch (encode_units(*cs, units, out)) {
      case Encoded::Ok:
      case Encoded::Dropped: return {};
      case Encoded::Malformed: return fail(Errc::Parse, shown_char(units) + " at character " + std::to_string(pos + 1) + " isn't a whole character");
      case Encoded::Unmappable: return fail(Errc::Parse, shown_char(units) + " at character " + std::to_string(pos + 1) + " isn't in " + charset);
      case Encoded::Unsupported: return fail(Errc::Unsupported, "Geryon can't encode " + charset + " yet");
    }
    return {};
  };
  const auto encode_code_point = [&](std::int32_t v, std::size_t pos) -> Result<void> {
    if (v < 0x10000 || v > 0x10ffff) {
      const char16_t one = static_cast<char16_t>(static_cast<std::uint32_t>(v) & 0xffff);
      return encode(std::u16string_view(&one, 1), pos);
    }
    const std::uint32_t x = static_cast<std::uint32_t>(v) - 0x10000;
    const char16_t two[2] = {static_cast<char16_t>(0xd800 + (x >> 10)), static_cast<char16_t>(0xdc00 + (x & 0x3ff))};
    return encode(std::u16string_view(two, 2), pos);
  };
  const auto unit = [&](char16_t c) -> St {
    if (hex(c)) {
      val = hex_value(c);
      return St::Byte;
    }
    return c == quote ? St::Str : St::Bad;  // Java's AssertionError: the other quote
  };
  for (std::size_t pos = 0; pos < in.size(); ++pos) {
    const char16_t c = in[pos];
    if (!accepts(st, c)) {
      return fail(Errc::Parse, "Unexpected " + shown_char(std::u16string_view(&in[pos], 1)) + " at character " + std::to_string(pos + 1));
    }
    St next = st;
    switch (st) {
      case St::Init:
        if (c == u'u') {
          next = St::Prefix;
          break;
        }
        if (auto r = init_charset(); !r) return std::unexpected(r.error());
        if (c == u'U') {
          next = St::Unit;
          break;
        }
        next = unit(c);
        break;
      case St::Prefix:
        if (auto r = init_charset(); !r) return std::unexpected(r.error());
        next = c == u'8' ? St::Unit : unit(c);
        break;
      case St::Unit: next = unit(c); break;
      case St::Str:
        if (c == quote) {
          next = St::Comma;
        } else if (c == u'\\') {
          next = St::Escape;
        } else {
          // One char at a time, as Java hands them to the encoder: a pair typed as itself is split.
          if (auto r = encode(std::u16string_view(&in[pos], 1), pos); !r) return std::unexpected(r.error());
        }
        break;
      case St::Byte:
        val = static_cast<std::int32_t>(static_cast<std::uint32_t>(val) << 4) + hex_value(c);
        next = St::ByteSuffix;
        break;
      case St::ByteSuffix:
        out.push_back(static_cast<std::uint8_t>(val));
        val = 0;
        next = St::Comma;
        break;
      case St::Comma: next = St::Unit; break;
      case St::Escape: {
        static constexpr std::pair<char16_t, char16_t> kSimple[] = {{u'0', 0},     {u'a', 7},     {u'b', u'\b'}, {u't', u'\t'},
                                                                    {u'n', u'\n'}, {u'v', 11},    {u'f', u'\f'}, {u'r', u'\r'},
                                                                    {u'\\', u'\\'}, {u'"', u'"'}, {u'\'', u'\''}};
        next = St::Str;
        if (c == u'x' || c == u'u' || c == u'U') {
          code_digits = c == u'x' ? 2 : c == u'u' ? 4 : 8;
          next = St::CodePoint;
          break;
        }
        for (const auto& [e, ch] : kSimple) {
          if (e == c) {
            if (auto r = encode(std::u16string_view(&ch, 1), pos); !r) return std::unexpected(r.error());
          }
        }
        break;
      }
      case St::Bad: break;
      case St::CodePoint:
        // val isn't reset for an escape: Java's carries on from whatever the last one left.
        val = static_cast<std::int32_t>((static_cast<std::uint32_t>(val) << 4) + static_cast<std::uint32_t>(hex_value(c)));
        if (--code_digits == 0) {
          if (auto r = encode_code_point(val, pos); !r) return std::unexpected(r.error());
          next = St::Str;
        }
        break;
    }
    if (next == St::Bad) {
      return fail(Errc::Parse, std::string(quote == u'"' ? "A string is in double quotes" : "A char is in single quotes") + ", not " +
                                   shown_char(std::u16string_view(&c, 1)));
    }
    st = next;
  }
  switch (st) {
    case St::Init:
    case St::Unit:
    case St::Comma: return out;
    case St::Str: return fail(Errc::Parse, "The closing quote is missing");
    case St::Byte:
    case St::ByteSuffix: return fail(Errc::Parse, "A byte is two hex digits and h, as 41h");
    case St::Escape:
    case St::CodePoint: return fail(Errc::Parse, "The text ends inside an escape");
    case St::Prefix: return fail(Errc::Parse, "A quote is missing after the u");
    case St::Bad: break;
  }
  return out;
}

/// StringDataInstance's getAdjustedCharsetInfo, for encoding: the charset made BE or LE, its
/// byte order, and whether the data starts with a byte-order mark.
struct Adjusted {
  std::string charset;
  bool big_endian = false;
  bool bom = false;
};
Adjusted adjusted_for_encoding(const StringInstance& si) {
  std::vector<std::uint8_t> bytes;
  if (auto raw = si.string_bytes()) bytes = si.unpadded(std::move(*raw));
  const auto [name, start] = si.adjusted_charset(bytes);
  Adjusted a;
  a.charset = name;
  a.bom = start != 0;
  a.big_endian = name != si.charset ? name.ends_with("BE") : si.buf->big_endian();
  return a;
}

/// encodeReplacementFromCharRepresentation.
Result<std::vector<std::uint8_t>> encode_char_representation(const StringInstance& si, std::u16string_view repr) {
  const Adjusted a = adjusted_for_encoding(si);
  return parse_rendered(repr, u'\'', a.big_endian, a.charset, a.bom);
}

/// encodeReplacementFromStringRepresentation: the bytes laid out as the string's layout wants
/// them (checkAndEncodeLayout), padded as its chars are.
Result<std::vector<std::uint8_t>> encode_string_representation(const StringInstance& si, std::u16string_view repr) {
  const Adjusted a = adjusted_for_encoding(si);
  auto parsed = parse_rendered(repr, u'"', a.big_endian, a.charset, a.bom);
  if (!parsed) return std::unexpected(parsed.error());
  std::vector<std::uint8_t> enc = std::move(*parsed);
  const auto too_long = [&](std::size_t needs) {
    return fail(Errc::Parse, "Too long: there's room for " + std::to_string(si.length) + " bytes, and this needs " + std::to_string(needs));
  };
  const std::size_t n = enc.size();
  std::vector<std::uint8_t> laid;
  switch (si.layout) {
    case Layout::CharSeq:
    case Layout::FixedLen:
      if (si.length != -1 && n > static_cast<std::size_t>(si.length)) return too_long(n);
      laid.assign(si.length != -1 ? static_cast<std::size_t>(si.length) : n, 0);
      std::ranges::copy(enc, laid.begin());
      break;
    case Layout::NullTerminatedBounded:
      if (si.length != -1 && n + static_cast<std::size_t>(si.char_size) > static_cast<std::size_t>(si.length)) {
        return too_long(n + static_cast<std::size_t>(si.char_size));
      }
      [[fallthrough]];
    case Layout::NullTerminatedUnbounded:
      laid = enc;
      laid.resize(n + static_cast<std::size_t>(si.char_size), 0);
      break;
    case Layout::Pascal255:
      // The length field counts bytes, not chars, as Java writes it.
      if (n >= 0x100) return fail(Errc::Parse, "Too long: a Pascal string holds at most 255 bytes");
      laid.push_back(static_cast<std::uint8_t>(n));
      laid.insert(laid.end(), enc.begin(), enc.end());
      break;
    case Layout::Pascal64k:
      if (n >= 0x10000) return fail(Errc::Parse, "Too long: a Pascal string holds at most 65535 bytes");
      if (si.buf->big_endian()) {
        laid = {static_cast<std::uint8_t>(n >> 8), static_cast<std::uint8_t>(n)};
      } else {
        laid = {static_cast<std::uint8_t>(n), static_cast<std::uint8_t>(n >> 8)};
      }
      laid.insert(laid.end(), enc.begin(), enc.end());
      break;
  }
  // convertUnpaddedToPadded.
  if (si.padded_char_size == si.char_size) return laid;
  std::vector<std::uint8_t> padded((laid.size() / static_cast<std::size_t>(si.char_size)) * static_cast<std::size_t>(si.padded_char_size), 0);
  std::size_t dest = si.buf->big_endian() ? static_cast<std::size_t>(si.padded_char_size - si.char_size) : 0;
  for (std::size_t src = 0; src + static_cast<std::size_t>(si.char_size) <= laid.size(); src += static_cast<std::size_t>(si.char_size)) {
    std::copy_n(laid.begin() + static_cast<std::ptrdiff_t>(src), si.char_size, padded.begin() + static_cast<std::ptrdiff_t>(dest));
    dest += static_cast<std::size_t>(si.padded_char_size);
  }
  return padded;
}

/// FloatFormat(4 or 8).getEncoding(double): Ghidra's own rounding of a double into the format
/// (ties to even), its NaN the format's quiet one.
std::uint64_t float_encoding(double host, int size) {
  const int frac_size = size == 4 ? 23 : 52, exp_pos = frac_size, bias = size == 4 ? 127 : 1023;
  const int max_exponent = size == 4 ? 0xff : 0x7ff, sign_pos = size == 4 ? 31 : 63;
  std::uint64_t bits = 0;
  std::memcpy(&bits, &host, 8);
  const bool sign = (bits >> 63) != 0;
  const int dexp = static_cast<int>((bits >> 52) & 0x7ff);
  const std::uint64_t dfrac = bits & ((std::uint64_t{1} << 52) - 1);
  const auto signed_bits = [&](std::uint64_t r) { return sign ? r | (std::uint64_t{1} << sign_pos) : r; };
  const std::uint64_t infinity = static_cast<std::uint64_t>(max_exponent) << exp_pos;
  if (dexp == 0x7ff) {
    if (dfrac == 0) return signed_bits(infinity);
    return signed_bits(infinity | (std::uint64_t{1} << (frac_size - 1)));  // getNaNEncoding
  }
  // JAVA_DOUBLE_FORMAT.getSmallFloatData: 53 fraction bits with the implied one.
  const int fracbits = 53;
  const int scale = dexp == 0 ? -1022 : dexp - 1023;
  const std::uint64_t unscaled = dexp == 0 ? dfrac : dfrac | (std::uint64_t{1} << 52);
  if (unscaled == 0) return signed_bits(0);
  const auto lead_bit = [](std::uint64_t v) { return 63 - std::countl_zero(v); };
  const auto round_to_lead_bit = [&](std::uint64_t i, int new_lead) -> std::uint64_t {
    const int amt = lead_bit(i) - new_lead;
    if (amt == 0) return i;
    if (amt < 0) return i << (-amt & 63);
    const std::uint64_t mid = std::uint64_t{1} << ((amt - 1) & 63);
    const bool midset = (i & mid) != 0, eps = ((mid - 1) & i) != 0;
    i >>= (amt & 63);
    if (midset && (eps || (i & 1) != 0)) i += 1;
    return i;
  };
  const int lb = lead_bit(unscaled);
  int exp = 0;
  std::uint64_t fraction = 0;
  if (scale - fracbits + lb >= -bias) {
    exp = scale - fracbits + 1 + lb + bias;
    fraction = round_to_lead_bit(unscaled, frac_size);
    if (lead_bit(fraction) > frac_size) {
      fraction >>= 1;
      exp += 1;
    }
    fraction &= (std::uint64_t{1} << frac_size) - 1;
  } else {
    const int n = scale - fracbits + lb + bias + frac_size;
    if (n < 0) return signed_bits(0);
    fraction = round_to_lead_bit(unscaled, n);
  }
  if (exp >= max_exponent) return signed_bits(infinity);
  return signed_bits((static_cast<std::uint64_t>(static_cast<std::uint32_t>(exp)) << exp_pos) | fraction);
}

/// What an integer of `bytes` bytes holds, for messages.
std::string integer_range(int bytes, bool is_signed) {
  if (is_signed) return "from -2^" + std::to_string(8 * bytes - 1) + " to 2^" + std::to_string(8 * bytes - 1) + "-1";
  return "from 0 to 2^" + std::to_string(8 * bytes) + "-1";
}

/// The Java class a built-in encodes as.
enum class Encoder { None, Integer, Char, WideChar, Float, String };
Encoder encoder_of(const compat::BuiltinType& b) {
  const std::string_view cls = b.class_name;
  if (cls == "ghidra.program.model.data.CharDataType" || cls == "ghidra.program.model.data.SignedCharDataType" ||
      cls == "ghidra.program.model.data.UnsignedCharDataType") {
    return Encoder::Char;
  }
  if (b.repr == "WideCharDataType" || b.repr == "WideChar16DataType" || b.repr == "WideChar32DataType") return Encoder::WideChar;
  if (compat::is_integer(b)) return Encoder::Integer;
  if (b.repr == "AbstractFloatDataType") return Encoder::Float;
  if (b.repr == "AbstractStringDataType") return Encoder::String;
  return Encoder::None;
}

/// FloatFormatFactory's sizes: the floats isEncodable says yes to.
bool float_format_size(int size) { return size == 2 || size == 4 || size == 8 || size == 10 || size == 16; }

/// encodeRepresentation for a built-in, `size` its getLength and `length` the data's.
Result<std::vector<std::uint8_t>> encode_builtin(const MemBuf& buf, const Lookup& s, const compat::BuiltinType& b, int size, int length, int org_char_size,
                                                 std::u16string_view text) {
  const std::string name(b.name);
  switch (encoder_of(b)) {
    case Encoder::None: return fail(Errc::Unsupported, "Ghidra can't encode a value of " + name);
    case Encoder::Char:
    case Encoder::WideChar: {
      // encodeCharacterRepresentation: new StringDataInstance(this, settings, buf, getLength()).
      StringInstance si;
      si.buf = &buf;
      if (encoder_of(b) == Encoder::Char) {
        si.charset = char_charset(b, size, s);
        si.layout = Layout::CharSeq;
      } else {
        si.charset = b.repr != "WideCharDataType" ? std::string(b.charset) : size == 2 ? "UTF-16" : size == 4 ? "UTF-32" : "US-ASCII";
        si.layout = Layout::NullTerminatedBounded;
      }
      si.char_size = charset_char_size(si.charset);
      si.padded_char_size = si.char_size == 1 ? org_char_size : si.char_size;
      si.length = size;
      si.endian_big = endian_setting(s);
      return encode_char_representation(si, text);
    }
    case Encoder::Integer: {
      std::int64_t format = s.number("format").value_or(b.format);
      if (format < 0 || format > 4) format = 0;
      if (format == 4) {
        // StringDataInstance.getStringDataInstance(this, buf, settings, getLength()): an
        // ArrayStringable with a string value, its chars a sequence.
        StringInstance si;
        si.buf = &buf;
        si.charset = char_charset(b, size, s);
        si.char_size = charset_char_size(si.charset);
        si.padded_char_size = si.char_size == 1 ? org_char_size : si.char_size;
        si.layout = Layout::CharSeq;
        si.length = size;
        si.endian_big = endian_setting(s);
        return encode_char_representation(si, text);
      }
      static constexpr int kRadix[] = {16, 10, 2, 8};
      static constexpr std::u16string_view kSuffix[] = {u"h", u"", u"b", u"o"};
      static constexpr const char* kFormatName[] = {"Hex", "Decimal", "Binary", "Octal"};
      const int radix = kRadix[format];
      const std::u16string_view suffix = kSuffix[format];
      if (!text.ends_with(suffix)) {
        return fail(Errc::Parse, std::string(kFormatName[format]) + " values end in " + std::string(suffix.begin(), suffix.end()) +
                                     (format == 0 ? ", as 2Ah" : format == 2 ? ", as 101b" : ", as 17o"));
      }
      const std::size_t max_bytes = static_cast<std::size_t>(std::max(length, 1)) + 2;
      auto value = java_char::parse_big_integer(text.substr(0, text.size() - suffix.size()), radix, max_bytes);
      if (!value) {
        static constexpr const char* kDigits[] = {"hex digits", "decimal digits", "binary digits (0 and 1)", "octal digits (0 to 7)"};
        return fail(Errc::Parse, std::string("Not a number: ") + (format == 1 ? "" : "before the " + std::string(suffix.begin(), suffix.end()) + " ") +
                                     "there should be " + kDigits[format] + ", with a sign first if any");
      }
      const bool is_signed = b.is_signed == 1;
      if (length != size) return fail(Errc::Parse, "The data's length (" + std::to_string(length) + ") isn't its type's (" + std::to_string(size) + ")");
      const auto range = [&](const char* what) { return fail(Errc::Parse, std::string(what) + ": " + name + " holds values " + integer_range(length, is_signed)); };
      if (value->huge) return range(value->negative ? "Too small" : "Too large");
      // Two's complement in length bytes, big-endian while it's worked out.
      std::vector<std::uint8_t> mag = value->magnitude;
      bool negative = value->negative;
      const auto L = static_cast<std::size_t>(length);
      // Hex, binary and octal ignore the sign of a signed type: the upper half reads as negative.
      if (format != 1 && is_signed && !negative && mag.size() == L && (mag[0] & 0x80) != 0) {
        // value - 2^(8L): the same bytes, as a negative number.
        negative = true;
        for (auto& x : mag) x = static_cast<std::uint8_t>(~x);
        for (auto it = mag.rbegin(); it != mag.rend(); ++it) {
          if (++*it != 0) break;
        }
        while (!mag.empty() && mag[0] == 0) mag.erase(mag.begin());
      }
      if (negative && !is_signed) return fail(Errc::Parse, "Negative values don't fit " + name + ": it holds values " + integer_range(length, false));
      // Range: unsigned below 2^(8L); signed from -2^(8L-1) to 2^(8L-1)-1.
      const auto bits = [&](const std::vector<std::uint8_t>& m) {
        return m.empty() ? 0 : static_cast<std::size_t>(8 * (m.size() - 1) + static_cast<std::size_t>(std::bit_width(static_cast<unsigned>(m[0]))));
      };
      const std::size_t nbits = bits(mag);
      if (!is_signed && nbits > 8 * L) return range("Too large");
      if (is_signed && !negative && nbits > 8 * L - 1) return range("Too large");
      if (is_signed && negative) {
        // At most 2^(8L-1): fewer bits, or exactly that power of two.
        const bool power = nbits == 8 * L && mag[0] == 0x80 && std::all_of(mag.begin() + 1, mag.end(), [](std::uint8_t x) { return x == 0; });
        if (nbits > 8 * L - 1 && !power) return range("Too small");
      }
      std::vector<std::uint8_t> out(L, 0);
      std::copy(mag.begin(), mag.end(), out.end() - static_cast<std::ptrdiff_t>(mag.size()));
      if (negative) {
        for (auto& x : out) x = static_cast<std::uint8_t>(~x);
        for (auto it = out.rbegin(); it != out.rend(); ++it) {
          if (++*it != 0) break;
        }
      }
      if (!endian_big(s, buf)) std::ranges::reverse(out);
      return out;
    }
    case Encoder::Float: {
      if (!float_format_size(size)) return fail(Errc::Unsupported, "Ghidra can't encode a " + std::to_string(size) + "-byte float");
      // Through BigFloat where the data isn't 4 or 8 bytes (encodeRepresentation's test).
      if (length != 4 && length != 8) return detail::big_float_encode(text, size, buf.big_endian());
      const auto v = java_char::parse_double(text);
      if (!v) return fail(Errc::Parse, "Not a number: write it as 1.5, -2e10, 0x1.8p3, NaN or Infinity");
      if (size != length) return fail(Errc::Parse, "The data's length (" + std::to_string(length) + ") isn't its type's (" + std::to_string(size) + ")");
      const std::uint64_t enc = float_encoding(*v, size);
      std::vector<std::uint8_t> out(static_cast<std::size_t>(size));
      for (int i = 0; i < size; ++i) out[static_cast<std::size_t>(buf.big_endian() ? size - 1 - i : i)] = static_cast<std::uint8_t>(enc >> (8 * i));
      return out;
    }
    case Encoder::String: {
      StringInstance si;
      si.buf = &buf;
      si.charset = s.text("charset").value_or(std::string(b.charset));
      si.char_size = charset_char_size(si.charset);
      si.padded_char_size = si.char_size;
      si.layout = layout_named(b.string_layout);
      si.length = length;
      si.endian_big = endian_setting(s);
      return encode_string_representation(si, text);
    }
  }
  return fail(Errc::Unsupported, "Ghidra can't encode a value of " + name);
}

/// The built-in behind typedefs, if the type is one.
const DataTypeRecord* builtin_behind(const DataTypeManager& types, std::int64_t type) {
  for (int depth = 0; depth < kMaxDepth; ++depth) {
    const DataTypeRecord* t = types.find(type);
    if (t == nullptr) return nullptr;
    if (t->kind == TypeKind::Typedef) {
      type = t->target;
      continue;
    }
    return t->kind == TypeKind::Builtin && t->builtin != nullptr ? t : nullptr;
  }
  return nullptr;
}

}  // namespace

bool value_encodable(const DataTypeManager& types, std::int64_t type) {
  const DataTypeRecord* t = builtin_behind(types, type);
  if (t == nullptr) return false;
  const Encoder e = encoder_of(*t->builtin);
  if (e == Encoder::Float) return float_format_size(types.length(t->id));
  return e != Encoder::None;
}

Result<std::vector<std::uint8_t>> encode_value(const Program& program, const DataTypeManager& types, const DataSettings& settings, const DefinedData& data,
                                               std::string_view text) {
  const DataTypeRecord* t = builtin_behind(types, data.type);
  if (t == nullptr || !value_encodable(types, data.type)) return fail(Errc::Unsupported, "Ghidra can't encode a value of " + types.path(data.type));
  const MemBuf buf(program, data.address);
  if (!buf.initialized()) return fail(Errc::Unsupported, "The data's memory holds no bytes to write over");
  const Lookup s{&types, &settings, data.settings_at.value_or(data.address), data.type, true, data.component_key};
  return encode_builtin(buf, s, *t->builtin, types.length(t->id), data.length, types.organization().char_size, java_char::utf16(text));
}

Result<std::vector<std::uint8_t>> encode_value_bytes(std::string_view builtin_name, int type_length, int length,
                                                     const std::map<std::string, DataSettings::Value, std::less<>>& settings,
                                                     std::span<const std::uint8_t> bytes, bool big_endian, int char_size, std::string_view text) {
  const compat::BuiltinType* b = nullptr;
  for (const compat::BuiltinType& x : compat::newest_profile().builtins) {
    if (x.name == builtin_name) b = &x;
  }
  if (b == nullptr) return fail(Errc::NotFound, "no built-in named " + std::string(builtin_name));
  const MemBuf buf(std::vector<std::uint8_t>(bytes.begin(), bytes.end()), big_endian);
  Lookup s{};
  s.fixed = &settings;
  return encode_builtin(buf, s, *b, type_length, length, char_size, java_char::utf16(text));
}

namespace {

/// A pointer's type behind typedefs, and whether it is relative to the image base.
struct PointerType {
  std::int64_t id = 0;
  bool image_base_relative = false;
};

std::optional<PointerType> pointer_type(const DataTypeManager& types, std::int64_t id) {
  for (int depth = 0; depth < kMaxDepth; ++depth) {
    const DataTypeRecord* t = types.find(id);
    if (t == nullptr) return std::nullopt;
    if (t->kind == TypeKind::Typedef) {
      id = t->target;
      continue;
    }
    if (t->kind == TypeKind::Pointer) return PointerType{id, false};
    if (t->kind != TypeKind::Builtin || t->builtin == nullptr) return std::nullopt;
    if (t->builtin->repr == "PointerDataType") return PointerType{id, false};
    if (t->builtin->repr == "AbstractPointerTypedefBuiltIn") return PointerType{id, true};
    return std::nullopt;
  }
  return std::nullopt;
}

}  // namespace

bool is_pointer(const DataTypeManager& types, std::int64_t type) { return pointer_type(types, type).has_value(); }

bool is_image_base_offset(const DataTypeManager& types, std::int64_t type) {
  const auto p = pointer_type(types, type);
  return p && p->image_base_relative;
}

std::optional<Address> pointer_value(const Program& program, const DataTypeManager& types, const DataSettings& settings,
                                     const DefinedData& data) {
  const auto type = pointer_type(types, data.type);
  if (!type) return std::nullopt;
  const Ctx c{program, types, settings, nullptr};
  const MemBuf buf(program, data.address);
  auto target = pointer_target(c, buf, types.length(type->id), type->image_base_relative);
  return target ? target->address : std::nullopt;
}

std::optional<Address> pointer_address(const Program& program, Address at, std::uint64_t stored, int size, bool image_base_relative) {
  return pointer_at(program, at, stored, size, image_base_relative).address;
}

std::optional<std::string> pointer_error(const Program& program, const DataTypeManager& types, const DataSettings& settings,
                                         const DefinedData& data) {
  // getDataValueRepresentation renders the pointer error of a pointer (behind typedefs)
  // without a value.
  const DataTypeRecord* t = types.find(types.typedef_base(data.type));
  if (t == nullptr || t->kind != TypeKind::Pointer) return std::nullopt;
  const Ctx c{program, types, settings, nullptr};
  const MemBuf buf(program, data.address);
  auto target = pointer_target(c, buf, types.length(t->id), false);
  if (!target) return std::nullopt;
  return target->error;
}

std::optional<std::vector<DynamicComponent>> dynamic_components(const Program& program, const DataTypeManager& types,
                                                             const DefinedData& data) {
  const DataTypeRecord* t = types.find(types.typedef_base(data.type));
  if (t == nullptr || t->builtin == nullptr) return std::nullopt;
  // The PE resource types (resource_types.hh), over memory from the data.
  const std::string_view cls = t->builtin->class_name;
  const ByteAt bytes = [&program, at = data.address](std::uint64_t offset) -> std::optional<std::uint8_t> {
    const MemBuf one(program, Address{at.space, at.offset + offset});
    std::array<std::uint8_t, 1> b{};
    if (!one.read_all(0, b)) return std::nullopt;
    return b[0];
  };
  const bool big = program.big_endian();
  if (cls == "ghidra.program.model.data.BitmapResourceDataType") return bitmap_components(bytes, false, big);
  if (cls == "ghidra.program.model.data.IconResourceDataType") return bitmap_components(bytes, true, big);
  if (cls == "ghidra.app.util.datatype.microsoft.GroupIconResourceDataType") return group_icon_components(bytes, big);
  if (cls == "ghidra.program.model.data.MenuResourceDataType") return menu_components(bytes, big);
  if (cls == "ghidra.program.model.data.DialogResourceDataType") return dialog_components(bytes, data.address.offset, big);
  if (cls == "ghidra.app.util.bin.format.pe.rich.PERichTableDataType") return rich_table_components(bytes, big);
  if (cls == "ghidra.app.util.datatype.microsoft.WEVTResourceDataType") {
    return wevt_components(bytes, data.address.offset, data.address.space->max_offset(), big).components;
  }
  if (cls == "ghidra.app.util.datatype.microsoft.MUIResourceDataType") {
    return mui_components(bytes, data.address.offset, data.address.space->max_offset(), big).components;
  }
  if (cls != "ghidra.app.util.bin.format.pe.PEx64UnwindInfoDataType") return std::nullopt;
  // PEx64UnwindInfoDataType.getStructure: a packed UNWIND_INFO from the header's flags and
  // unwind-code count.
  const MemBuf buf(program, data.address);
  std::array<std::uint8_t, 3> head{};
  if (!buf.read_all(0, head)) return std::nullopt;
  const int flags = static_cast<std::int8_t>(head[0]) >> 3;
  const int codes = static_cast<std::int8_t>(head[2]);
  std::vector<DynamicComponent> out;
  const auto add = [&](int offset, int length, std::string name, std::string type, bool bitfield = false) {
    out.push_back({static_cast<int>(out.size()), offset, length, std::move(name), std::move(type), bitfield});
  };
  add(0, 1, "Version", "byte:3", true);
  add(0, 1, "Flags", "UNW_FLAGS:5", true);
  add(1, 1, "SizeOfProlog", "byte");
  add(2, 1, "CountOfUnwindCodes", "byte");
  add(3, 1, "FrameRegister", "byte:4", true);
  add(3, 1, "FrameOffset", "byte:4", true);
  int end = 4;
  if (codes > 0) {
    add(4, 2 * codes, "UnwindCodes", "UnwindCode[" + std::to_string(codes) + "]");
    end = 4 + 2 * codes;
  }
  constexpr int kEHandler = 1, kUHandler = 2, kChainInfo = 4;  // PEx64UnwindInfo.UNW_FLAG_*
  const auto aligned = [](int at) { return (at + 3) & ~3; };   // IBO32 and ulong: 4-aligned
  if ((flags & kEHandler) != 0 || (flags & kUHandler) != 0) {
    end = aligned(end);
    add(end, 4, "ExceptionHandler", "ImageBaseOffset32");
    end += 4;
    if ((flags & kUHandler) != 0) add(end, 0, "ExceptionData", "ulong[0]");
  } else if ((flags & kChainInfo) != 0) {
    end = aligned(end);
    add(end, 4, "FunctionStartAddress", "ImageBaseOffset32");
    add(end + 4, 4, "FunctionEndAddress", "ImageBaseOffset32");
    add(end + 8, 4, "FunctionUnwindInfoAddress", "ImageBaseOffset32");
  }
  return out;
}

}  // namespace geryon::program
