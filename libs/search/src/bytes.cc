#include "geryon/search/bytes.hh"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstring>
#include <functional>
#include <utility>

#include "geryon/search/charsets.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/search.hh"
#include "java_numbers.hh"
#include "memory.hh"
#include "regex.hh"

namespace geryon::search {

using program::Address;
using program::AddressSet;

namespace {

constexpr char kHex[] = "0123456789abcdef";

Error incomplete(std::string message) { return Error{Errc::InvalidArgument, std::move(message)}; }
Error wrong(std::string message) { return Error{Errc::Parse, std::move(message)}; }

bool separator(char c, bool commas) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' || (commas && c == ','); }

/// The text's groups, split at whitespace (and commas).
std::vector<std::string_view> groups(std::string_view text, bool commas = true) {
  std::vector<std::string_view> out;
  std::size_t i = 0;
  while (i < text.size()) {
    while (i < text.size() && separator(text[i], commas)) ++i;
    const std::size_t start = i;
    while (i < text.size() && !separator(text[i], commas)) ++i;
    if (i > start) out.push_back(text.substr(start, i - start));
  }
  return out;
}

int nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool wild(char c) { return c == '?' || c == '.'; }
bool wild_bit(char c) { return c == '?' || c == '.' || c == 'x' || c == 'X'; }

std::string quoted(char c) { return std::string("'") + c + "'"; }

void add(BytePattern& p, std::uint8_t value, std::uint8_t mask) {
  p.value.push_back(value & mask);
  p.mask.push_back(mask);
}

/// A byte of bits, high bit first, as [0100..11] writes one: its value and mask.
Result<std::pair<std::uint8_t, std::uint8_t>> bits_byte(std::string_view bits) {
  std::uint8_t value = 0, mask = 0;
  for (std::size_t i = 0; i < bits.size(); ++i) {
    const char c = bits[i];
    const int bit = static_cast<int>(bits.size() - 1 - i);
    if (c == '1') value |= static_cast<std::uint8_t>(1 << bit);
    if (c == '0' || c == '1') {
      mask |= static_cast<std::uint8_t>(1 << bit);
    } else if (!wild_bit(c)) {
      return std::unexpected(wrong(quoted(c) + " isn't a bit"));
    }
  }
  // Bits not given, the high ones, are 0.
  for (std::size_t bit = bits.size(); bit < 8; ++bit) mask |= static_cast<std::uint8_t>(1 << bit);
  return std::pair{value, mask};
}

Result<BytePattern> parse_hex(std::string_view text) {
  BytePattern p;
  for (std::string_view group : groups(text)) {
    // A pasted number's marks: 0x12, $12, 12h.
    if (group.find('[') == std::string_view::npos) {
      if (group.size() > 2 && (group.starts_with("0x") || group.starts_with("0X"))) group.remove_prefix(2);
      else if (group.size() > 1 && group.starts_with('$')) group.remove_prefix(1);
      else if (group.size() > 1 && (group.ends_with('h') || group.ends_with('H'))) group.remove_suffix(1);
    }
    if (group.size() == 1 && wild(group[0])) {
      add(p, 0, 0);  // a lone wildcard is any byte
      continue;
    }
    std::string run;  // nibbles waiting to be paired
    const auto flush = [&] {
      if (run.size() % 2 != 0) run.insert(run.begin(), '0');
      for (std::size_t i = 0; i < run.size(); i += 2) {
        const int hi = nibble(run[i]), lo = nibble(run[i + 1]);
        add(p, static_cast<std::uint8_t>(((hi < 0 ? 0 : hi) << 4) | (lo < 0 ? 0 : lo)), static_cast<std::uint8_t>((hi < 0 ? 0 : 0xF0) | (lo < 0 ? 0 : 0x0F)));
      }
      run.clear();
    };
    for (std::size_t i = 0; i < group.size(); ++i) {
      const char c = group[i];
      if (c == '[') {
        flush();
        const std::size_t close = group.find(']', i);
        if (close == std::string_view::npos) return std::unexpected(incomplete("a [bits] byte needs its ]"));
        const std::string_view bits = group.substr(i + 1, close - i - 1);
        if (bits.empty() || bits.size() > 8) return std::unexpected(wrong("a [bits] byte has one to eight bits: [" + std::string(bits) + "]"));
        auto b = bits_byte(bits);
        if (!b) return std::unexpected(b.error());
        add(p, b->first, b->second);
        i = close;
      } else if (nibble(c) >= 0 || wild(c)) {
        run += c;
      } else {
        return std::unexpected(wrong(quoted(c) + " isn't a hex digit"));
      }
    }
    flush();
  }
  return p;
}

Result<BytePattern> parse_binary(std::string_view text) {
  BytePattern p;
  for (std::string_view group : groups(text)) {
    if (group.size() > 2 && (group.starts_with("0b") || group.starts_with("0B"))) group.remove_prefix(2);
    if (group.size() > 8) return std::unexpected(wrong("a byte has eight bits at most: " + std::string(group)));
    auto b = bits_byte(group);
    if (!b) return std::unexpected(b.error());
    add(p, b->first, b->second);
  }
  return p;
}

__extension__ typedef unsigned __int128 u128;

std::string decimal(u128 v) {
  if (v == 0) return "0";
  std::string out;
  while (v != 0) {
    out.insert(out.begin(), static_cast<char>('0' + static_cast<int>(v % 10)));
    v /= 10;
  }
  return out;
}

std::string signed_decimal(u128 bits, int size) {
  // The two's complement of `size` bytes.
  const int width = size * 8;
  const bool negative = ((bits >> (width - 1)) & 1) != 0;
  if (!negative) return decimal(bits);
  const u128 all = width == 128 ? ~static_cast<u128>(0) : (static_cast<u128>(1) << width) - 1;
  return "-" + decimal(((~bits) & all) + 1);
}

Result<BytePattern> parse_value(const ByteQuery& q, bool big) {
  const int n = q.size;
  if (!((n >= 1 && n <= 8) || n == 16)) return std::unexpected(wrong("a value is 1 to 8 or 16 bytes, not " + std::to_string(n)));
  const int width = n * 8;
  const u128 limit = width == 128 ? ~static_cast<u128>(0) : (static_cast<u128>(1) << width) - 1;  // the largest unsigned
  const u128 half = static_cast<u128>(1) << (width - 1);
  const std::string range = q.is_signed ? "[-" + decimal(half) + ", " + decimal(half - 1) + "]" : "[0, " + decimal(limit) + "]";
  BytePattern p;
  for (std::string_view token : groups(q.text)) {
    std::string_view t = token;
    bool negative = false;
    if (t.starts_with('+') || t.starts_with('-')) {
      negative = t.front() == '-';
      t.remove_prefix(1);
    }
    if (negative && !q.is_signed) return std::unexpected(wrong("Negative numbers not allowed for unsigned values"));
    const bool hex = t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X');
    if (hex) t.remove_prefix(2);
    if (t.empty()) return std::unexpected(incomplete("Incomplete number: " + std::string(token)));
    u128 magnitude = 0;
    bool over = false;
    for (char c : t) {
      const int d = hex ? nibble(c) : (c >= '0' && c <= '9' ? c - '0' : -1);
      if (d < 0) return std::unexpected(wrong("'" + std::string(token) + "' isn't a number"));
      const u128 base = hex ? 16 : 10;
      if (magnitude > (~static_cast<u128>(0) - static_cast<u128>(d)) / base) over = true;
      magnitude = magnitude * base + static_cast<u128>(d);
    }
    const bool fits = !over && (q.is_signed ? (negative ? magnitude <= half : magnitude < half) : magnitude <= limit);
    if (!fits) return std::unexpected(wrong("Number must be in the range " + range));
    const u128 bits = (negative ? (~magnitude + 1) : magnitude) & limit;
    std::vector<std::uint8_t> bytes;
    for (int i = 0; i < n; ++i) bytes.push_back(static_cast<std::uint8_t>(bits >> (8 * i)));
    if (big) std::ranges::reverse(bytes);
    for (std::uint8_t b : bytes) add(p, b, 0xff);
  }
  return p;
}

Result<BytePattern> parse_float(const ByteQuery& q, bool big, bool is_double) {
  BytePattern p;
  for (std::string_view token : groups(q.text)) {
    if (token == "-" || token == "+" || token == "-." || token == "+." || token == ".") return std::unexpected(incomplete("Incomplete floating point number"));
    if (token.ends_with('e') || token.ends_with('E') || token.ends_with("e-") || token.ends_with("E-") || token.ends_with("e+") || token.ends_with("E+")) {
      return std::unexpected(incomplete("Incomplete floating point number"));
    }
    const std::optional<detail::JavaFloat> f = detail::parse_java_float(token);
    if (!f) return std::unexpected(wrong("'" + std::string(token) + "' isn't a floating point number"));
    std::vector<std::uint8_t> bytes;
    if (is_double) {
      const auto bits = std::bit_cast<std::uint64_t>(f->as_double);
      for (int i = 0; i < 8; ++i) bytes.push_back(static_cast<std::uint8_t>(bits >> (8 * i)));
    } else {
      const auto bits = std::bit_cast<std::uint32_t>(f->as_float);
      for (int i = 0; i < 4; ++i) bytes.push_back(static_cast<std::uint8_t>(bits >> (8 * i)));
    }
    if (big) std::ranges::reverse(bytes);
    for (std::uint8_t b : bytes) add(p, b, 0xff);
  }
  return p;
}

/// StringUtilities.convertEscapeSequences, its \U taking any code point.
std::u32string unescape(std::u32string_view in) {
  std::u32string out;
  const auto hex_run = [&](std::size_t at, std::size_t n) -> std::optional<char32_t> {
    if (at + n > in.size()) return std::nullopt;
    char32_t v = 0;
    for (std::size_t k = 0; k < n; ++k) {
      const char32_t c = in[at + k];
      const int d = c < 0x80 ? nibble(static_cast<char>(c)) : -1;
      if (d < 0) return std::nullopt;
      v = (v << 4) | static_cast<char32_t>(d);
    }
    return v;
  };
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] != U'\\' || i + 1 >= in.size()) {
      out += in[i];
      continue;
    }
    const char32_t e = in[i + 1];
    const char32_t simple = e == U't' ? U'\t' : e == U'b' ? U'\b' : e == U'r' ? U'\r' : e == U'n' ? U'\n' : e == U'f' ? U'\f' : e == U'\\' ? U'\\'
                          : e == U'v' ? U'\v' : e == U'a' ? U'\a' : e == U'0' ? U'\0' : 0xFFFFFFFF;
    if (simple != 0xFFFFFFFF) {
      out += simple;
      ++i;
      continue;
    }
    const std::size_t digits = e == U'x' ? 2 : e == U'u' ? 4 : e == U'U' ? 8 : 0;
    if (digits != 0) {
      if (const auto v = hex_run(i + 2, digits); v && *v <= 0x10FFFF) {
        out += *v;
        i += 1 + digits;
        continue;
      }
    }
    out += in[i];  // not an escape: the backslash as it is
  }
  return out;
}

Result<BytePattern> parse_string(const ByteQuery& q, bool big) {
  if (q.text.empty()) return std::unexpected(incomplete(""));
  const std::string charset = detail::with_endian(q.charset, big);
  if (!detail::known_charset(charset)) return std::unexpected(wrong("no charset named " + q.charset));
  std::u32string chars = detail::code_points(q.text);
  if (q.escapes) chars = unescape(chars);
  BytePattern p;
  for (const char32_t c : chars) {
    // String.getBytes: what a charset can't write is its "?".
    std::optional<std::vector<std::uint8_t>> bytes = detail::encode(charset, c);
    if (!bytes) bytes = detail::encode(charset, U'?');
    if (!bytes) bytes = std::vector<std::uint8_t>{'?'};
    const bool letter = (c >= U'a' && c <= U'z') || (c >= U'A' && c <= U'Z');
    // Ghidra's case folding: an ASCII letter written as its one byte (beside zeros, in UTF-16 and
    // UTF-32) matches either case through a 0xDF mask.
    std::size_t at = bytes->size();
    if (!q.case_sensitive && letter) {
      for (std::size_t i = 0; i < bytes->size(); ++i) {
        if ((*bytes)[i] == c) {
          at = at == bytes->size() ? i : bytes->size() + 1;
        } else if ((*bytes)[i] != 0) {
          at = bytes->size() + 1;
        }
      }
    }
    for (std::size_t i = 0; i < bytes->size(); ++i) add(p, (*bytes)[i], i == at ? 0xDF : 0xFF);
  }
  return p;
}

}  // namespace

std::string_view format_name(ByteFormat format) {
  switch (format) {
    case ByteFormat::Hex: return "hex";
    case ByteFormat::Binary: return "binary";
    case ByteFormat::Value: return "value";
    case ByteFormat::Float: return "float";
    case ByteFormat::Double: return "double";
    case ByteFormat::String: return "string";
    case ByteFormat::Regex: return "regex";
  }
  return "?";
}

std::optional<ByteFormat> format_named(std::string_view name) {
  for (ByteFormat f : {ByteFormat::Hex, ByteFormat::Binary, ByteFormat::Value, ByteFormat::Float, ByteFormat::Double, ByteFormat::String, ByteFormat::Regex}) {
    if (format_name(f) == name) return f;
  }
  return std::nullopt;
}

std::string BytePattern::text() const {
  if (is_regex()) return regex;
  std::string out;
  for (std::size_t i = 0; i < value.size(); ++i) {
    if (i != 0) out += ' ';
    const std::uint8_t v = value[i], m = mask[i];
    const std::uint8_t high = m & 0xF0, low = m & 0x0F;
    if ((high != 0xF0 && high != 0) || (low != 0x0F && low != 0)) {  // masked bits in a nibble
      out += '[';
      for (int bit = 7; bit >= 0; --bit) out += ((m >> bit) & 1) == 0 ? '.' : ((v >> bit) & 1) != 0 ? '1' : '0';
      out += ']';
      continue;
    }
    out += (m & 0xF0) != 0 ? kHex[v >> 4] : '.';
    out += (m & 0x0F) != 0 ? kHex[v & 0x0F] : '.';
  }
  return out;
}

Result<BytePattern> parse(const ByteQuery& query, bool program_big_endian) {
  const bool big = query.big_endian.value_or(program_big_endian);
  Result<BytePattern> p = std::unexpected(incomplete(""));
  switch (query.format) {
    case ByteFormat::Hex: p = parse_hex(query.text); break;
    case ByteFormat::Binary: p = parse_binary(query.text); break;
    case ByteFormat::Value: p = parse_value(query, big); break;
    case ByteFormat::Float: p = parse_float(query, big, false); break;
    case ByteFormat::Double: p = parse_float(query, big, true); break;
    case ByteFormat::String: p = parse_string(query, big); break;
    case ByteFormat::Regex: {
      if (query.text.empty()) return std::unexpected(incomplete(""));
      auto re = detail::Regex::compile(query.text, query.case_sensitive, detail::Regex::Subject::Bytes);
      if (!re) return std::unexpected(re.error());
      BytePattern r;
      r.regex = query.text;
      r.case_sensitive = query.case_sensitive;
      return r;
    }
  }
  if (!p) return p;
  if (p->value.empty()) return std::unexpected(incomplete(""));
  if (std::ranges::all_of(p->mask, [](std::uint8_t m) { return m == 0; })) return std::unexpected(wrong("every bit is a wildcard: that's every byte"));
  return p;
}

std::string match_value(const ByteQuery& query, std::span<const std::uint8_t> bytes, bool program_big_endian) {
  const bool big = query.big_endian.value_or(program_big_endian);
  const auto read = [&](std::size_t at, int n) {
    u128 v = 0;
    for (int i = 0; i < n; ++i) {
      const std::uint8_t b = bytes[at + static_cast<std::size_t>(big ? i : n - 1 - i)];
      v = (v << 8) | b;
    }
    return v;
  };
  std::string out;
  const auto next = [&] {
    if (!out.empty()) out += ", ";
  };
  switch (query.format) {
    case ByteFormat::Hex:
    case ByteFormat::Binary: return {};
    case ByteFormat::Value: {
      const int n = query.size;
      if (n <= 0) return {};
      for (std::size_t at = 0; at + static_cast<std::size_t>(n) <= bytes.size(); at += static_cast<std::size_t>(n)) {
        next();
        const u128 v = read(at, n);
        out += query.is_signed ? signed_decimal(v, n) : decimal(v);
      }
      return out;
    }
    case ByteFormat::Float:
      for (std::size_t at = 0; at + 4 <= bytes.size(); at += 4) {
        next();
        out += java_double(static_cast<double>(std::bit_cast<float>(static_cast<std::uint32_t>(read(at, 4)))));
      }
      return out;
    case ByteFormat::Double:
      for (std::size_t at = 0; at + 8 <= bytes.size(); at += 8) {
        next();
        out += java_double(std::bit_cast<double>(static_cast<std::uint64_t>(read(at, 8))));
      }
      return out;
    case ByteFormat::String: return detail::decode(detail::with_endian(query.charset, big), bytes);
    case ByteFormat::Regex: return detail::decode("ISO-8859-1", bytes);
  }
  return {};
}

namespace {

constexpr std::uint64_t kChunk = 4 << 20;
/// Bytes read past a chunk, so a match starting in it can run on; and, for a regular expression,
/// bytes before it, for what looks behind.
constexpr std::uint64_t kOverlap = 4096;

using detail::read_memory;

/// What finds a query's matches in a range of memory, a window of it at a time.
class Scanner {
 public:
  Scanner(const program::Program& program, const listing::ListingModel* model, ByteQuery query, BytePattern pattern, std::optional<detail::Regex> regex)
      : program_(program), model_(model), query_(std::move(query)), pattern_(std::move(pattern)), regex_(std::move(regex)) {
    masked_.value = pattern_.value;
    masked_.mask = pattern_.mask;
  }

  /// The matches starting in [offset, offset + count) of the range, in address order, each the
  /// filters take given to `found`, which returns false to stop. `resume`: where a regular
  /// expression goes on from (past its last match), an offset in the range. False if a read
  /// failed.
  bool scan(const AddressSet::Range& range, std::uint64_t offset, std::uint64_t count, std::uint64_t& resume, const std::function<bool(Match&&)>& found) {
    const std::uint64_t length = range.last.offset - range.first.offset + 1;
    const std::uint64_t pre = regex_ ? std::min(kOverlap, offset) : 0;
    const std::uint64_t post = std::min(kOverlap, length - offset - count);
    buf_.resize(static_cast<std::size_t>(pre + count + post));
    if (!read_memory(program_, Address{range.first.space, range.first.offset + offset - pre}, buf_)) return false;
    const auto at_address = [&](std::size_t i) { return Address{range.first.space, range.first.offset + offset - pre + i}; };
    const std::size_t own_end = static_cast<std::size_t>(pre + count);
    if (regex_) {
      std::size_t from = static_cast<std::size_t>(pre);
      if (resume > offset) from = static_cast<std::size_t>(pre + std::min(resume - offset, count));
      const bool at_end = offset + count + post == length;
      while (from < own_end) {
        const auto m = regex_->find(buf_, from, at_end);
        if (!m || m->first >= own_end) break;
        from = m->first + m->second;
        resume = offset - pre + from;
        const Address a = at_address(m->first);
        if (!accepts(a)) continue;
        if (!found(match(a, std::span(buf_).subspan(m->first, m->second)))) return true;
      }
      return true;
    }
    for (std::size_t from = 0;;) {
      const auto at = masked_.find(buf_, from);
      if (!at || *at >= own_end) break;
      from = *at + 1;  // matches overlap, as Ghidra's do
      const Address a = at_address(*at);
      if (!accepts(a)) continue;
      if (!found(match(a, std::span(buf_).subspan(*at, masked_.size())))) return true;
    }
    return true;
  }

  [[nodiscard]] const ByteQuery& query() const { return query_; }

 private:
  Match match(Address a, std::span<const std::uint8_t> bytes) const {
    Match m;
    m.address = a;
    m.length = bytes.size();
    m.bytes.assign(bytes.begin(), bytes.end());
    m.text = match_value(query_, bytes, program_.big_endian());
    return m;
  }

  /// Ghidra's AlignmentFilter and CodeUnitFilter: the address a multiple of the alignment, and the
  /// code unit holding it of a kind asked for.
  [[nodiscard]] bool accepts(Address a) const {
    if (query_.alignment > 1 && a.offset % query_.alignment != 0) return false;
    if (query_.instructions && query_.defined_data && query_.undefined_data) return true;
    if (model_ == nullptr) return false;
    const std::optional<Address> unit = model_->containing(a);
    if (!unit) return false;
    if (model_->is_instruction(*unit)) return query_.instructions;
    if (model_->defined_data_containing(a) != nullptr) return query_.defined_data;
    return query_.undefined_data;
  }

  const program::Program& program_;
  const listing::ListingModel* model_;
  ByteQuery query_;
  BytePattern pattern_;
  program::BytePattern masked_;
  std::optional<detail::Regex> regex_;
  std::vector<std::uint8_t> buf_;
};

class ByteSearch final : public Search {
 public:
  ByteSearch(Scanner scanner, const AddressSet& set, std::size_t max) : scanner_(std::move(scanner)), ranges_(set.ranges()), max_(max) {
    for (const AddressSet::Range& r : ranges_) total_ += r.last.offset - r.first.offset + 1;
  }

  bool step(std::chrono::milliseconds budget) override {
    const auto until = std::chrono::steady_clock::now() + budget;
    while (range_ < ranges_.size()) {
      const AddressSet::Range& r = ranges_[range_];
      const std::uint64_t length = r.last.offset - r.first.offset + 1;
      const std::uint64_t count = std::min(kChunk, length - offset_);
      bool stop = false;
      const bool read = scanner_.scan(r, offset_, count, resume_, [&](Match&& m) {
        if (results_.matches.size() >= max_) {
          results_.more = true;
          stop = true;
          return false;
        }
        results_.matches.push_back(std::move(m));
        return true;
      });
      if (!read) {
        results_.problem = "couldn't read memory at " + Address{r.first.space, r.first.offset + offset_}.str();
        return false;
      }
      if (stop) {
        percent_ = 100;
        return false;
      }
      done_ += count;
      offset_ += count;
      if (offset_ >= length) {
        ++range_;
        offset_ = 0;
        resume_ = 0;
      }
      percent_ = total_ == 0 ? 100 : static_cast<int>(100 * static_cast<double>(done_) / static_cast<double>(total_));
      if (std::chrono::steady_clock::now() >= until) return range_ < ranges_.size();
    }
    percent_ = 100;
    return false;
  }

 private:
  Scanner scanner_;
  std::vector<AddressSet::Range> ranges_;
  std::size_t max_;
  std::size_t range_ = 0;
  std::uint64_t offset_ = 0, resume_ = 0, total_ = 0, done_ = 0;
};

Result<Scanner> scanner_for(const program::Program& program, const listing::ListingModel* model, const ByteQuery& query) {
  if (!(query.instructions || query.defined_data || query.undefined_data)) {
    return fail(Errc::InvalidArgument, "choose at least one of instructions, defined data and undefined data");
  }
  if (model == nullptr && !(query.instructions && query.defined_data && query.undefined_data)) {
    return fail(Errc::InvalidArgument, "the code unit filters need the program's listing");
  }
  if (query.alignment == 0) return fail(Errc::InvalidArgument, "the alignment is 1 or more");
  auto pattern = parse(query, program.big_endian());
  if (!pattern) return std::unexpected(pattern.error());
  std::optional<detail::Regex> regex;
  if (pattern->is_regex()) {
    auto re = detail::Regex::compile(pattern->regex, pattern->case_sensitive, detail::Regex::Subject::Bytes);
    if (!re) return std::unexpected(re.error());
    regex = std::move(*re);
  }
  return Scanner(program, model, query, std::move(*pattern), std::move(regex));
}

}  // namespace

Result<std::unique_ptr<Search>> find_bytes(const program::Program& program, const listing::ListingModel* model, const ByteQuery& query, const Scope& scope,
                                           std::size_t max) {
  auto scanner = scanner_for(program, model, query);
  if (!scanner) return std::unexpected(scanner.error());
  return std::make_unique<ByteSearch>(std::move(*scanner), memory_in(program, scope), max);
}

Result<std::optional<Match>> find_next(const program::Program& program, const listing::ListingModel* model, const ByteQuery& query, const Scope& scope,
                                       Address from, bool forward) {
  auto scanner = scanner_for(program, model, query);
  if (!scanner) return std::unexpected(scanner.error());
  const std::vector<AddressSet::Range> ranges = memory_in(program, scope).ranges();
  if (forward) {
    for (const AddressSet::Range& r : ranges) {
      if (r.last < from) continue;
      const std::uint64_t length = r.last.offset - r.first.offset + 1;
      std::uint64_t offset = r.first < from ? from.offset - r.first.offset : 0, resume = 0;
      while (offset < length) {
        const std::uint64_t count = std::min(kChunk, length - offset);
        std::optional<Match> hit;
        if (!scanner->scan(r, offset, count, resume, [&](Match&& m) {
              hit = std::move(m);
              return false;
            })) {
          return fail(Errc::Io, "couldn't read memory at " + Address{r.first.space, r.first.offset + offset}.str());
        }
        if (hit) return hit;
        offset += count;
      }
    }
    return std::optional<Match>{};
  }
  // Back from `from`, a chunk at a time: the last match of the first chunk that has one; a match
  // may start at or before `from` and run past it.
  for (auto it = ranges.rbegin(); it != ranges.rend(); ++it) {
    const AddressSet::Range& r = *it;
    if (r.first > from) continue;
    std::uint64_t end = (r.last < from ? r.last.offset : from.offset) - r.first.offset + 1;  // starts below this
    while (end > 0) {
      const std::uint64_t offset = end > kChunk ? end - kChunk : 0;
      std::uint64_t resume = 0;
      std::optional<Match> last;
      if (!scanner->scan(r, offset, end - offset, resume, [&](Match&& m) {
            last = std::move(m);
            return true;
          })) {
        return fail(Errc::Io, "couldn't read memory at " + Address{r.first.space, r.first.offset + offset}.str());
      }
      if (last) return last;
      end = offset;
    }
  }
  return std::optional<Match>{};
}

namespace detail {

bool read_memory(const program::Program& program, Address at, std::span<std::uint8_t> out) {
  std::size_t done = 0;
  while (done < out.size()) {
    const Address here{at.space, at.offset + done};
    const program::MemoryBlock* b = program.block_at(here);
    if (b == nullptr) return false;
    const std::uint64_t in_block = b->end().offset - here.offset + 1;
    const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(in_block, out.size() - done));
    if (!program.read_block(*b, here.offset - b->start.offset, std::as_writable_bytes(out.subspan(done, n)))) return false;
    done += n;
  }
  return true;
}

}  // namespace detail

}  // namespace geryon::search
