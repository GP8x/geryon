#include "jlang.hh"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <limits>

#include "geryon/base/java_char.hh"
#include "javacc.hh"

namespace geryon::cparse::jlang {

jstring from_utf8(std::string_view s) { return java_decode_utf8(s); }
std::string to_utf8(jview s) { return java_encode_utf8(s); }

jstring trim(jview s) {
  std::size_t b = 0;
  std::size_t e = s.size();
  while (b < e && s[b] <= u' ') ++b;
  while (e > b && s[e - 1] <= u' ') --e;
  return jstring(s.substr(b, e - b));
}

bool is_whitespace(char16_t c) { return java_char::is_whitespace(c); }

jstring strip(jview s) {
  std::size_t b = 0;
  std::size_t e = s.size();
  while (b < e && is_whitespace(s[b])) ++b;
  while (e > b && is_whitespace(s[e - 1])) --e;
  return jstring(s.substr(b, e - b));
}

std::ptrdiff_t index_of(jview s, jview what, std::ptrdiff_t from) {
  if (from < 0) from = 0;
  if (static_cast<std::size_t>(from) > s.size()) return what.empty() ? static_cast<std::ptrdiff_t>(s.size()) : -1;
  const auto p = s.find(what, static_cast<std::size_t>(from));
  return p == jview::npos ? -1 : static_cast<std::ptrdiff_t>(p);
}

std::ptrdiff_t index_of(jview s, char16_t c, std::ptrdiff_t from) {
  if (from < 0) from = 0;
  if (static_cast<std::size_t>(from) >= s.size()) return -1;
  const auto p = s.find(c, static_cast<std::size_t>(from));
  return p == jview::npos ? -1 : static_cast<std::ptrdiff_t>(p);
}

std::ptrdiff_t last_index_of(jview s, jview what, std::ptrdiff_t from) {
  // String.lastIndexOf(str, fromIndex): the rightmost start <= fromIndex.
  const auto right = static_cast<std::ptrdiff_t>(s.size()) - static_cast<std::ptrdiff_t>(what.size());
  if (from > right) from = right;
  if (from < 0) return -1;
  const auto p = s.rfind(what, static_cast<std::size_t>(from));
  return p == jview::npos ? -1 : static_cast<std::ptrdiff_t>(p);
}

std::ptrdiff_t last_index_of(jview s, jview what) {
  return last_index_of(s, what, static_cast<std::ptrdiff_t>(s.size()));
}

std::ptrdiff_t last_index_of(jview s, char16_t c) {
  const auto p = s.rfind(c);
  return p == jview::npos ? -1 : static_cast<std::ptrdiff_t>(p);
}

jstring substring(jview s, std::ptrdiff_t begin, std::ptrdiff_t end) {
  return jstring(s.substr(static_cast<std::size_t>(begin), static_cast<std::size_t>(end - begin)));
}

jstring substring(jview s, std::ptrdiff_t begin) { return jstring(s.substr(static_cast<std::size_t>(begin))); }

jstring replace(jview s, jview target, jview replacement) {
  jstring out;
  if (target.empty()) {
    // Java inserts the replacement before every char and at the end.
    for (const char16_t c : s) {
      out.append(replacement);
      out.push_back(c);
    }
    out.append(replacement);
    return out;
  }
  std::size_t pos = 0;
  for (;;) {
    const auto hit = s.find(target, pos);
    if (hit == jview::npos) break;
    out.append(s.substr(pos, hit - pos));
    out.append(replacement);
    pos = hit + target.size();
  }
  out.append(s.substr(pos));
  return out;
}

jstring to_lower(jview s) {
  jstring out;
  out.reserve(s.size());
  for (const char16_t c : s) {
    if (c == 0x130) {  // LATIN CAPITAL LETTER I WITH DOT ABOVE: "i̇"
      out.push_back(u'i');
      out.push_back(0x307);
      continue;
    }
    out.push_back(static_cast<char16_t>(java_char::to_lower(c)));
  }
  // Not done: Greek capital sigma ending a word becomes ς in Java; file names here don't have it.
  return out;
}

jstring to_upper(jview s) {
  jstring out;
  out.reserve(s.size());
  for (const char16_t c : s) {
    if (c == 0xdf) {  // ß → SS
      out += u"SS";
      continue;
    }
    out.push_back(static_cast<char16_t>(java_char::to_upper(c)));
  }
  return out;
}

int compare_to_ignore_case(jview a, jview b) {
  const std::size_t n = std::min(a.size(), b.size());
  for (std::size_t i = 0; i < n; ++i) {
    char16_t c1 = a[i];
    char16_t c2 = b[i];
    if (c1 != c2) {
      c1 = static_cast<char16_t>(java_char::to_upper(c1));
      c2 = static_cast<char16_t>(java_char::to_upper(c2));
      if (c1 != c2) {
        c1 = static_cast<char16_t>(java_char::to_lower(c1));
        c2 = static_cast<char16_t>(java_char::to_lower(c2));
        if (c1 != c2) return static_cast<int>(c1) - static_cast<int>(c2);
      }
    }
  }
  return static_cast<int>(a.size()) - static_cast<int>(b.size());
}

int compare_to(jview a, jview b) {
  const std::size_t n = std::min(a.size(), b.size());
  for (std::size_t i = 0; i < n; ++i) {
    if (a[i] != b[i]) return static_cast<int>(a[i]) - static_cast<int>(b[i]);
  }
  return static_cast<int>(a.size()) - static_cast<int>(b.size());
}

std::int32_t hash_code(jview s) {
  std::uint32_t h = 0;
  for (const char16_t c : s) h = 31 * h + c;
  return static_cast<std::int32_t>(h);
}

std::optional<std::int32_t> parse_int(jview s, int radix) {
  const auto v = java_char::parse_integer(s, radix, false);
  if (!v) return std::nullopt;
  return static_cast<std::int32_t>(*v);
}

std::optional<std::int64_t> parse_long(jview s, int radix) { return java_char::parse_integer(s, radix, true); }

std::optional<double> parse_double(jview in) {
  // FloatingDecimal.readJavaFormatString's grammar; the value from strtod over the ASCII
  // spelling, which rounds correctly as Java does.
  const jstring s = trim(in);
  std::size_t i = 0;
  const std::size_t n = s.size();
  if (n == 0) return std::nullopt;
  bool negative = false;
  if (s[i] == u'-' || s[i] == u'+') {
    negative = s[i] == u'-';
    ++i;
  }
  const jview rest = jview(s).substr(i);
  if (rest == u"NaN") return std::numeric_limits<double>::quiet_NaN();
  if (rest == u"Infinity") return negative ? -std::numeric_limits<double>::infinity() : std::numeric_limits<double>::infinity();
  auto is_dec = [](char16_t c) { return c >= u'0' && c <= u'9'; };
  auto is_hex = [&](char16_t c) { return is_dec(c) || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F'); };
  std::string ascii = negative ? "-" : "";
  if (i + 1 < n && s[i] == u'0' && (s[i + 1] == u'x' || s[i + 1] == u'X')) {
    ascii += "0x";
    i += 2;
    std::size_t digits = 0;
    while (i < n && is_hex(s[i])) ascii.push_back(static_cast<char>(s[i++])), ++digits;
    if (i < n && s[i] == u'.') {
      ascii.push_back('.');
      ++i;
      while (i < n && is_hex(s[i])) ascii.push_back(static_cast<char>(s[i++])), ++digits;
    }
    if (digits == 0 || i >= n || (s[i] != u'p' && s[i] != u'P')) return std::nullopt;
    ascii.push_back('p');
    ++i;
    if (i < n && (s[i] == u'+' || s[i] == u'-')) ascii.push_back(static_cast<char>(s[i++]));
    std::size_t exp_digits = 0;
    while (i < n && is_dec(s[i])) ascii.push_back(static_cast<char>(s[i++])), ++exp_digits;
    if (exp_digits == 0) return std::nullopt;
  } else {
    std::size_t digits = 0;
    while (i < n && is_dec(s[i])) ascii.push_back(static_cast<char>(s[i++])), ++digits;
    if (i < n && s[i] == u'.') {
      ascii.push_back('.');
      ++i;
      while (i < n && is_dec(s[i])) ascii.push_back(static_cast<char>(s[i++])), ++digits;
    }
    if (digits == 0) return std::nullopt;
    if (i < n && (s[i] == u'e' || s[i] == u'E')) {
      ascii.push_back('e');
      ++i;
      if (i < n && (s[i] == u'+' || s[i] == u'-')) ascii.push_back(static_cast<char>(s[i++]));
      std::size_t exp_digits = 0;
      while (i < n && is_dec(s[i])) ascii.push_back(static_cast<char>(s[i++])), ++exp_digits;
      if (exp_digits == 0) return std::nullopt;
    }
  }
  if (i < n && (s[i] == u'f' || s[i] == u'F' || s[i] == u'd' || s[i] == u'D')) ++i;
  if (i != n) return std::nullopt;
  // A float suffix still parses as a double here: parseDouble ignores what kind it names.
  return std::strtod(ascii.c_str(), nullptr);
}

int double_compare(double a, double b) {
  if (a < b) return -1;
  if (a > b) return 1;
  const auto bits = [](double d) {
    if (std::isnan(d)) return std::int64_t{0x7ff8000000000000};
    std::int64_t v;
    static_assert(sizeof v == sizeof d);
    __builtin_memcpy(&v, &d, sizeof v);
    return v;
  };
  const auto x = bits(a);
  const auto y = bits(b);
  return x == y ? 0 : (x < y ? -1 : 1);
}

// --- BigInteger -------------------------------------------------------------------------------

void BigInteger::normalize() {
  while (!mag_.empty() && mag_.back() == 0) mag_.pop_back();
  if (mag_.empty()) neg_ = false;
}

BigInteger BigInteger::of(std::int64_t v) {
  BigInteger b;
  b.neg_ = v < 0;
  auto u = b.neg_ ? 0 - static_cast<std::uint64_t>(v) : static_cast<std::uint64_t>(v);
  while (u != 0) {
    b.mag_.push_back(static_cast<std::uint32_t>(u));
    u >>= 32;
  }
  return b;
}

std::optional<BigInteger> BigInteger::parse(jview s, int radix) {
  // new BigInteger(val, radix): one leading sign, then at least one digit (Character.digit).
  if (s.empty()) return std::nullopt;
  std::size_t i = 0;
  bool neg = false;
  const auto minus = s.rfind(u'-');
  const auto plus = s.rfind(u'+');
  if (minus != jview::npos) {
    if (minus != 0 || plus != jview::npos) return std::nullopt;
    neg = true;
    i = 1;
  } else if (plus != jview::npos) {
    if (plus != 0) return std::nullopt;
    i = 1;
  }
  if (i == s.size()) return std::nullopt;
  BigInteger b;
  for (; i < s.size(); ++i) {
    const int d = java_char::digit(s[i], radix);
    if (d < 0) return std::nullopt;
    std::uint64_t carry = static_cast<std::uint64_t>(d);
    for (auto& w : b.mag_) {
      const std::uint64_t t = static_cast<std::uint64_t>(w) * static_cast<std::uint64_t>(radix) + carry;
      w = static_cast<std::uint32_t>(t);
      carry = t >> 32;
    }
    if (carry != 0) b.mag_.push_back(static_cast<std::uint32_t>(carry));
  }
  b.neg_ = neg;
  b.normalize();
  return b;
}

namespace {
int cmp_mag(const std::vector<std::uint32_t>& a, const std::vector<std::uint32_t>& b) {
  if (a.size() != b.size()) return a.size() < b.size() ? -1 : 1;
  for (std::size_t i = a.size(); i-- > 0;) {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}
std::vector<std::uint32_t> add_mag(const std::vector<std::uint32_t>& a, const std::vector<std::uint32_t>& b) {
  std::vector<std::uint32_t> out(std::max(a.size(), b.size()) + 1, 0);
  std::uint64_t carry = 0;
  for (std::size_t i = 0; i < out.size(); ++i) {
    const std::uint64_t t = carry + (i < a.size() ? a[i] : 0) + (i < b.size() ? b[i] : 0);
    out[i] = static_cast<std::uint32_t>(t);
    carry = t >> 32;
  }
  return out;
}
// a - b with |a| >= |b|.
std::vector<std::uint32_t> sub_mag(const std::vector<std::uint32_t>& a, const std::vector<std::uint32_t>& b) {
  std::vector<std::uint32_t> out(a.size(), 0);
  std::int64_t borrow = 0;
  for (std::size_t i = 0; i < a.size(); ++i) {
    std::int64_t t = static_cast<std::int64_t>(a[i]) - (i < b.size() ? b[i] : 0) - borrow;
    borrow = t < 0 ? 1 : 0;
    if (t < 0) t += std::int64_t{1} << 32;
    out[i] = static_cast<std::uint32_t>(t);
  }
  return out;
}
}  // namespace

BigInteger BigInteger::add(const BigInteger& o) const {
  BigInteger r;
  if (neg_ == o.neg_) {
    r.mag_ = add_mag(mag_, o.mag_);
    r.neg_ = neg_;
  } else if (cmp_mag(mag_, o.mag_) >= 0) {
    r.mag_ = sub_mag(mag_, o.mag_);
    r.neg_ = neg_;
  } else {
    r.mag_ = sub_mag(o.mag_, mag_);
    r.neg_ = o.neg_;
  }
  r.normalize();
  return r;
}

BigInteger BigInteger::multiply(const BigInteger& o) const {
  BigInteger r;
  if (mag_.empty() || o.mag_.empty()) return r;
  r.mag_.assign(mag_.size() + o.mag_.size(), 0);
  for (std::size_t i = 0; i < mag_.size(); ++i) {
    std::uint64_t carry = 0;
    for (std::size_t j = 0; j < o.mag_.size(); ++j) {
      const std::uint64_t t = static_cast<std::uint64_t>(mag_[i]) * o.mag_[j] + r.mag_[i + j] + carry;
      r.mag_[i + j] = static_cast<std::uint32_t>(t);
      carry = t >> 32;
    }
    r.mag_[i + o.mag_.size()] = static_cast<std::uint32_t>(carry);
  }
  r.neg_ = neg_ != o.neg_;
  r.normalize();
  return r;
}

BigInteger BigInteger::negate() const {
  BigInteger r = *this;
  if (!r.mag_.empty()) r.neg_ = !r.neg_;
  return r;
}

std::vector<std::uint32_t> BigInteger::twos(std::size_t words) const {
  std::vector<std::uint32_t> w(words, 0);
  std::copy(mag_.begin(), mag_.end(), w.begin());
  if (neg_) {
    std::uint64_t carry = 1;
    for (auto& x : w) {
      const std::uint64_t t = static_cast<std::uint64_t>(~x) + carry;
      x = static_cast<std::uint32_t>(t);
      carry = t >> 32;
    }
  }
  return w;
}

BigInteger BigInteger::from_twos(std::vector<std::uint32_t> w) {
  BigInteger r;
  if (!w.empty() && (w.back() & 0x80000000U) != 0) {
    std::uint64_t carry = 1;
    for (auto& x : w) {
      const std::uint64_t t = static_cast<std::uint64_t>(~x) + carry;
      x = static_cast<std::uint32_t>(t);
      carry = t >> 32;
    }
    r.neg_ = true;
  }
  r.mag_ = std::move(w);
  r.normalize();
  return r;
}

BigInteger BigInteger::and_(const BigInteger& o) const {
  const std::size_t n = std::max(mag_.size(), o.mag_.size()) + 1;
  auto a = twos(n);
  const auto b = o.twos(n);
  for (std::size_t i = 0; i < n; ++i) a[i] &= b[i];
  return from_twos(std::move(a));
}

BigInteger BigInteger::or_(const BigInteger& o) const {
  const std::size_t n = std::max(mag_.size(), o.mag_.size()) + 1;
  auto a = twos(n);
  const auto b = o.twos(n);
  for (std::size_t i = 0; i < n; ++i) a[i] |= b[i];
  return from_twos(std::move(a));
}

BigInteger BigInteger::xor_(const BigInteger& o) const {
  const std::size_t n = std::max(mag_.size(), o.mag_.size()) + 1;
  auto a = twos(n);
  const auto b = o.twos(n);
  for (std::size_t i = 0; i < n; ++i) a[i] ^= b[i];
  return from_twos(std::move(a));
}

BigInteger BigInteger::divide(const BigInteger& o) const {
  if (o.mag_.empty()) throw ArithmeticException{{u"BigInteger divide by zero"}};
  // Schoolbook long division of the magnitudes, bit by bit (the values here are small).
  BigInteger q;
  BigInteger r;
  BigInteger d = o;
  d.neg_ = false;
  for (std::size_t k = bit_length_mag(); k-- > 0;) {
    r = r.shift_left(1);
    if (((mag_[k / 32] >> (k % 32)) & 1U) != 0) r = r.add(of(1));
    if (r.compare_to(d) >= 0) {
      r = r.subtract(d);
      if (q.mag_.size() <= k / 32) q.mag_.resize(k / 32 + 1, 0);
      q.mag_[k / 32] |= 1U << (k % 32);
    }
  }
  q.neg_ = neg_ != o.neg_;
  q.normalize();
  return q;
}

BigInteger BigInteger::shift_left(std::int32_t n) const {
  if (n < 0) return shift_right(-n);
  if (mag_.empty() || n == 0) return *this;
  const std::size_t words = static_cast<std::size_t>(n) / 32;
  const unsigned bits = static_cast<unsigned>(n) % 32;
  BigInteger r;
  r.neg_ = neg_;
  r.mag_.assign(words + mag_.size() + 1, 0);
  for (std::size_t i = 0; i < mag_.size(); ++i) {
    const std::uint64_t v = static_cast<std::uint64_t>(mag_[i]) << bits;
    r.mag_[i + words] |= static_cast<std::uint32_t>(v);
    r.mag_[i + words + 1] |= static_cast<std::uint32_t>(v >> 32);
  }
  r.normalize();
  return r;
}

BigInteger BigInteger::shift_right(std::int32_t n) const {
  if (n < 0) return shift_left(-n);
  if (mag_.empty() || n == 0) return *this;
  // Floor division by 2^n, as an arithmetic shift of the two's complement.
  const std::size_t words = static_cast<std::size_t>(n) / 32;
  const unsigned bits = static_cast<unsigned>(n) % 32;
  if (words >= mag_.size()) return neg_ ? of(-1) : BigInteger{};
  BigInteger r;
  r.mag_.assign(mag_.size() - words, 0);
  for (std::size_t i = words; i < mag_.size(); ++i) {
    std::uint64_t v = mag_[i];
    if (i + 1 < mag_.size()) v |= static_cast<std::uint64_t>(mag_[i + 1]) << 32;
    r.mag_[i - words] = static_cast<std::uint32_t>(v >> bits);
  }
  r.neg_ = neg_;
  r.normalize();
  if (neg_) {
    // Bits shifted out of a negative number round towards negative infinity.
    bool lost = false;
    for (std::size_t i = 0; i < words && !lost; ++i) lost = mag_[i] != 0;
    if (!lost && bits != 0) lost = (mag_[words] & ((1U << bits) - 1)) != 0;
    if (lost) r = r.subtract(of(1));
  }
  return r;
}

int BigInteger::compare_to(const BigInteger& o) const {
  if (neg_ != o.neg_) return neg_ ? -1 : 1;
  const int c = cmp_mag(mag_, o.mag_);
  return neg_ ? -c : c;
}

jstring BigInteger::to_string() const {
  if (mag_.empty()) return u"0";
  std::vector<std::uint32_t> m = mag_;
  jstring digits;
  while (!m.empty()) {
    std::uint64_t rem = 0;
    for (std::size_t i = m.size(); i-- > 0;) {
      const std::uint64_t cur = (rem << 32) | m[i];
      m[i] = static_cast<std::uint32_t>(cur / 10);
      rem = cur % 10;
    }
    digits.push_back(static_cast<char16_t>(u'0' + rem));
    while (!m.empty() && m.back() == 0) m.pop_back();
  }
  if (neg_) digits.push_back(u'-');
  std::ranges::reverse(digits);
  return digits;
}

std::size_t BigInteger::bit_length_mag() const {
  if (mag_.empty()) return 0;
  return (mag_.size() - 1) * 32 + static_cast<std::size_t>(32 - __builtin_clz(mag_.back()));
}

double BigInteger::double_value() const {
  // Correctly rounded (half to even), as BigInteger.doubleValue is.
  const std::size_t bits = bit_length_mag();
  if (bits == 0) return 0.0;
  auto bit = [&](std::size_t k) { return ((mag_[k / 32] >> (k % 32)) & 1U) != 0; };
  double out;
  if (bits <= 64) {
    std::uint64_t v = 0;
    for (std::size_t i = mag_.size(); i-- > 0;) v = (v << 32) | mag_[i];
    if (bits <= 53) {
      out = static_cast<double>(v);
    } else {
      const std::size_t shift = bits - 53;
      std::uint64_t top = v >> shift;
      const bool half = ((v >> (shift - 1)) & 1U) != 0;
      const bool sticky = (v & ((std::uint64_t{1} << (shift - 1)) - 1)) != 0;
      if (half && (sticky || (top & 1U) != 0)) ++top;
      out = std::ldexp(static_cast<double>(top), static_cast<int>(shift));
    }
  } else {
    if (bits > 1024) return neg_ ? -std::numeric_limits<double>::infinity() : std::numeric_limits<double>::infinity();
    const std::size_t shift = bits - 53;
    std::uint64_t top = 0;
    for (std::size_t k = bits; k-- > shift;) top = (top << 1) | (bit(k) ? 1U : 0U);
    const bool half = bit(shift - 1);
    bool sticky = false;
    for (std::size_t k = 0; k + 1 < shift && !sticky; ++k) sticky = bit(k);
    if (half && (sticky || (top & 1U) != 0)) ++top;
    out = std::ldexp(static_cast<double>(top), static_cast<int>(shift));
  }
  return neg_ ? -out : out;
}

std::int64_t BigInteger::long_value() const {
  const auto w = twos(std::max<std::size_t>(mag_.size(), 2) + 1);
  return static_cast<std::int64_t>((static_cast<std::uint64_t>(w[1]) << 32) | w[0]);
}

std::int32_t BigInteger::int_value() const {
  const auto w = twos(std::max<std::size_t>(mag_.size(), 1) + 1);
  return static_cast<std::int32_t>(w[0]);
}

}  // namespace geryon::cparse::jlang
