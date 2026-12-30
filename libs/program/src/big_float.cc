#include "big_float.hh"

#include <openssl/bn.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <string>
#include <utility>

#include "geryon/base/java_char.hh"

namespace geryon::program::detail {

namespace {

BN_CTX* bn_ctx() {
  thread_local struct Ctx {
    BN_CTX* c = BN_CTX_new();
    Ctx() = default;
    Ctx(const Ctx&) = delete;
    Ctx& operator=(const Ctx&) = delete;
    ~Ctx() { BN_CTX_free(c); }
  } ctx;
  return ctx.c;
}

/// A java.math.BigInteger of no sign (the signs are kept beside it, as BigFloat keeps them).
class Big {
 public:
  Big() : b_(BN_new()) {}
  explicit Big(std::uint64_t v) : Big() { BN_set_word(b_, static_cast<BN_ULONG>(v)); }
  Big(const Big& o) : b_(BN_dup(o.b_)) {}
  Big& operator=(const Big& o) {
    if (this != &o) BN_copy(b_, o.b_);
    return *this;
  }
  Big(Big&& o) noexcept : b_(std::exchange(o.b_, nullptr)) {}
  Big& operator=(Big&& o) noexcept {
    std::swap(b_, o.b_);
    return *this;
  }
  ~Big() { BN_free(b_); }

  [[nodiscard]] int bits() const { return BN_num_bits(b_); }  ///< bitLength
  [[nodiscard]] bool test(int n) const { return n >= 0 && BN_is_bit_set(b_, n) != 0; }
  [[nodiscard]] bool zero() const { return BN_is_zero(b_) != 0; }
  /// getLowestSetBit: -1 for zero.
  [[nodiscard]] int lowest() const {
    if (zero()) return -1;
    int i = 0;
    while (BN_is_bit_set(b_, i) == 0) ++i;
    return i;
  }
  /// shiftLeft, a negative count shifting right (dropping the bits).
  [[nodiscard]] Big shl(int n) const {
    Big r;
    if (n >= 0) {
      BN_lshift(r.b_, b_, n);
    } else {
      BN_rshift(r.b_, b_, -n);
    }
    return r;
  }
  [[nodiscard]] Big plus_one() const {
    Big r(*this);
    BN_add_word(r.b_, 1);
    return r;
  }
  [[nodiscard]] Big times(const Big& o) const {
    Big r;
    BN_mul(r.b_, b_, o.b_, bn_ctx());
    return r;
  }
  [[nodiscard]] std::pair<Big, Big> divmod(const Big& d) const {
    Big q, r;
    BN_div(q.b_, r.b_, b_, d.b_, bn_ctx());
    return {std::move(q), std::move(r)};
  }
  [[nodiscard]] static Big pow(std::uint64_t base, int e) {
    Big r, b(base), x(static_cast<std::uint64_t>(e));
    BN_exp(r.b_, b.b_, x.b_, bn_ctx());
    return r;
  }
  [[nodiscard]] Big with_bit(int n, bool on) const {
    Big r(*this);
    if (on) {
      BN_set_bit(r.b_, n);
    } else if (r.test(n)) {
      BN_clear_bit(r.b_, n);
    }
    return r;
  }
  [[nodiscard]] Big plus(const Big& o) const {
    Big r;
    BN_add(r.b_, b_, o.b_);
    return r;
  }
  [[nodiscard]] int cmp(const Big& o) const { return BN_cmp(b_, o.b_); }
  [[nodiscard]] bool operator==(const Big& o) const { return cmp(o) == 0; }
  [[nodiscard]] std::string decimal() const {
    char* s = BN_bn2dec(b_);
    std::string out = s != nullptr ? s : "0";
    OPENSSL_free(s);
    return out;
  }
  [[nodiscard]] static Big from_decimal(const std::string& digits) {
    Big r;
    BIGNUM* p = r.b_;
    BN_dec2bn(&p, digits.c_str());
    return r;
  }
  [[nodiscard]] static Big from_bytes(std::span<const std::uint8_t> bytes, bool big_endian) {
    Big r;
    if (big_endian) {
      BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), r.b_);
    } else {
      BN_lebin2bn(bytes.data(), static_cast<int>(bytes.size()), r.b_);
    }
    return r;
  }
  /// Utils.bigIntegerToBytes: the low `size` bytes.
  [[nodiscard]] std::vector<std::uint8_t> to_bytes(int size, bool big_endian) const {
    std::vector<std::uint8_t> out(static_cast<std::size_t>(size));
    const Big low = bits() > size * 8 ? divmod(Big(1).shl(size * 8)).second : *this;
    if (big_endian) {
      BN_bn2binpad(low.b_, out.data(), size);
    } else {
      BN_bn2lebinpad(low.b_, out.data(), size);
    }
    return out;
  }
  /// (int) of the low bits, as BigInteger.intValue then a mask.
  [[nodiscard]] int low_int(int width) const {
    int v = 0;
    for (int i = width - 1; i >= 0; --i) v = (v << 1) | (test(i) ? 1 : 0);
    return v;
  }

 private:
  BIGNUM* b_;
};

// --- java.math.BigDecimal ---------------------------------------------------------------

struct Dec {
  bool negative = false;
  Big unscaled;
  int scale = 0;
};

int precision(const Dec& d) { return d.unscaled.zero() ? 1 : static_cast<int>(d.unscaled.decimal().size()); }

/// round(new MathContext(p, HALF_EVEN)).
Dec round(Dec d, int p) {
  for (int prec = precision(d); prec > p; prec = precision(d)) {
    const int drop = prec - p;
    auto [q, r] = d.unscaled.divmod(Big::pow(10, drop));
    const int half = r.shl(1).cmp(Big::pow(10, drop));
    if (half > 0 || (half == 0 && q.test(0))) q = q.plus_one();
    d.unscaled = std::move(q);
    d.scale -= drop;
  }
  return d;
}

/// toString: plain where the scale isn't negative and the exponent is -6 or more, else
/// scientific (d.dddE+n).
std::string to_string(const Dec& d) {
  const std::string coeff = d.unscaled.decimal();
  const std::string sign = d.negative && !d.unscaled.zero() ? "-" : "";
  if (d.scale == 0) return sign + coeff;
  const long long adjusted = -static_cast<long long>(d.scale) + static_cast<long long>(coeff.size() - 1);
  std::string out;
  if (d.scale >= 0 && adjusted >= -6) {
    const long long pad = d.scale - static_cast<long long>(coeff.size());
    if (pad >= 0) {
      out = "0." + std::string(static_cast<std::size_t>(pad), '0') + coeff;
    } else {
      out = coeff.substr(0, static_cast<std::size_t>(-pad)) + "." + coeff.substr(static_cast<std::size_t>(-pad));
    }
  } else {
    out = coeff.substr(0, 1);
    if (coeff.size() > 1) out += "." + coeff.substr(1);
    if (adjusted != 0) out += "E" + std::string(adjusted > 0 ? "+" : "") + std::to_string(adjusted);
  }
  return sign + out;
}

/// new BigDecimal(String): a sign, digits (Character.isDigit's, of any script) with a point,
/// and an exponent; none where Java throws NumberFormatException.
std::optional<Dec> parse_decimal(std::u16string_view s) {
  std::size_t at = 0;
  Dec d;
  if (s.empty()) return std::nullopt;
  if (s[0] == u'-' || s[0] == u'+') {
    d.negative = s[0] == u'-';
    ++at;
  }
  std::string digits;
  bool dot = false;
  long long scale = 0;
  long long exp = 0;
  for (; at < s.size(); ++at) {
    const char16_t c = s[at];
    const int v = java_char::digit(c, 10);
    if (v >= 0 && !(c >= u'a' && c <= u'z') && !(c >= u'A' && c <= u'Z') && !(c >= 0xff21 && c <= 0xff5a)) {
      digits.push_back(static_cast<char>('0' + v));
      if (dot) ++scale;
      continue;
    }
    if (c == u'.') {
      if (dot) return std::nullopt;
      dot = true;
      continue;
    }
    if (c != u'e' && c != u'E') return std::nullopt;
    // parseExp: a sign, then digits.
    ++at;
    bool exp_negative = false;
    if (at < s.size() && (s[at] == u'-' || s[at] == u'+')) {
      exp_negative = s[at] == u'-';
      ++at;
    }
    if (at >= s.size()) return std::nullopt;
    bool any = false;
    for (; at < s.size(); ++at) {
      const int e = java_char::digit(s[at], 10);
      if (e < 0 || (s[at] >= u'a' && s[at] <= u'z') || (s[at] >= u'A' && s[at] <= u'Z')) return std::nullopt;
      any = true;
      exp = exp * 10 + e;
      if (exp > 0x7fffffffLL * 10) return std::nullopt;  // too many exponent digits
    }
    if (!any) return std::nullopt;
    if (exp_negative) exp = -exp;
    if (exp != static_cast<int>(exp)) return std::nullopt;  // exponent overflow
    break;
  }
  if (digits.empty()) return std::nullopt;
  scale -= exp;
  if (scale != static_cast<int>(scale)) return std::nullopt;
  const std::size_t first = std::min(digits.find_first_not_of('0'), digits.size() - 1);
  d.unscaled = Big::from_decimal(digits.substr(first));
  d.scale = static_cast<int>(scale);
  return d;
}

/// setScale(scale), a larger one: the same value with more digits.
Dec with_scale(Dec d, int scale) {
  if (scale > d.scale) {
    d.unscaled = d.unscaled.times(Big::pow(10, scale - d.scale));
    d.scale = scale;
  }
  return d;
}

// --- ghidra.pcode.floatformat.BigFloat ----------------------------------------------------

enum class Kind : std::uint8_t { Finite, Infinite, QuietNaN };

struct BigFloat {
  int fracbits = 0, expbits = 0, max_scale = 0, min_scale = 0;
  Kind kind = Kind::Finite;
  int sign = 1;
  Big unscaled;
  int scale = 0;

  BigFloat(int frac, int exp, Kind k, int s, Big u, int sc)
      : fracbits(frac), expbits(exp), max_scale((1 << (exp - 1)) - 1), min_scale(1 - max_scale), kind(k), sign(s), unscaled(std::move(u)), scale(sc) {}

  static BigFloat zero(int frac, int exp, int sign) { return {frac, exp, Kind::Finite, sign, Big(), 2 - (1 << (exp - 1))}; }
  static BigFloat infinity(int frac, int exp, int sign) { return {frac, exp, Kind::Infinite, sign, Big(1).shl(frac - 1), (1 << (exp - 1)) - 1}; }
  static BigFloat nan(int frac, int exp, int sign) { return {frac, exp, Kind::QuietNaN, sign, Big(), (1 << (exp - 1)) - 1}; }

  [[nodiscard]] bool is_nan() const { return kind == Kind::QuietNaN; }
  [[nodiscard]] bool is_infinite() const { return kind == Kind::Infinite; }
  [[nodiscard]] bool is_zero() const { return kind == Kind::Finite && unscaled.zero(); }
  void make_zero() {
    kind = Kind::Finite;
    unscaled = Big();
    scale = min_scale;
  }
  void upscale(int n) {
    unscaled = unscaled.shl(n);
    scale -= n;
  }
  void scale_up_to(int length) {
    const int d = length - unscaled.bits();
    if (d > 0) upscale(d);
  }

  /// internalRound: to fracbits bits, nearest even, `eps` what was already dropped.
  Result<void> internal_round(bool eps) {
    if (kind != Kind::Finite) return fail(Errc::Internal, "Rounding non-finite float");
    if (unscaled.zero()) {
      if (eps) return fail(Errc::Internal, "Rounding zero + epsilon, need bit length");
      make_zero();
      return {};
    }
    const int extra = std::max(unscaled.bits() - fracbits, min_scale - scale);
    if (extra <= 0) return fail(Errc::Internal, "Rounding with no extra bits of precision");
    const int mid = extra - 1;
    const bool mid_set = unscaled.test(mid);
    eps |= unscaled.lowest() < mid;
    unscaled = unscaled.shl(-extra);
    scale += extra;
    if (mid_set && (eps || unscaled.test(0))) {
      unscaled = unscaled.plus_one();
      if (unscaled.bits() > fracbits) {
        unscaled = unscaled.shl(-1);
        scale += 1;
      }
    }
    if (scale > max_scale) kind = Kind::Infinite;
    return {};
  }

  Result<void> div(const BigFloat& o) {
    if (is_nan() || o.is_nan()) {
      kind = Kind::QuietNaN;
      return {};
    }
    if (is_infinite()) {
      if (o.is_infinite()) {
        kind = Kind::QuietNaN;
      } else {
        sign *= o.sign;
      }
      return {};
    }
    if (o.is_infinite()) {
      make_zero();
      sign *= o.sign;
      return {};
    }
    if (o.is_zero()) {
      if (is_zero()) {
        kind = Kind::QuietNaN;
      } else {
        kind = Kind::Infinite;
        sign *= o.sign;
      }
      return {};
    }
    const int lshift = fracbits + 1 + o.unscaled.bits() - unscaled.bits();
    upscale(lshift);
    auto [q, r] = unscaled.divmod(o.unscaled);
    sign *= o.sign;
    scale -= o.scale - fracbits + 1;
    unscaled = std::move(q);
    return internal_round(!r.zero());
  }

  Result<void> mul(const BigFloat& o) {
    if (is_nan() || o.is_nan() || (is_zero() && o.is_infinite()) || (is_infinite() && o.is_zero())) {
      kind = Kind::QuietNaN;
      return {};
    }
    if (is_infinite() || o.is_infinite()) {
      kind = Kind::Infinite;
      sign *= o.sign;
      return {};
    }
    sign *= o.sign;
    unscaled = unscaled.times(o.unscaled);
    scale += o.scale - fracbits + 1;
    scale_up_to(fracbits + 1);
    return internal_round(false);
  }

  /// toBigDecimal, of a finite value.
  [[nodiscard]] Dec decimal() const {
    Dec x;
    if (is_zero()) return x;
    const int unused = std::max(unscaled.lowest(), 0);
    Big val = unscaled;
    int iscale = scale - fracbits + 1;
    if (iscale >= -unused) {
      x.unscaled = val.shl(iscale);
    } else {
      if (unused > 0) {
        val = unscaled.shl(-unused);
        iscale += unused;
      }
      x.unscaled = val.times(Big::pow(5, -iscale));
      x.scale = -iscale;
    }
    x.negative = sign < 0;
    return x;
  }
};

// --- ghidra.pcode.floatformat.FloatFormat ---------------------------------------------------

struct Format {
  int size = 0, signbit_pos = 0, exp_pos = 0, exp_size = 0, frac_pos = 0, frac_size = 0, bias = 0;
  bool jbit_implied = true;
  int display = 0;  ///< displayContext's precision
  [[nodiscard]] int effective() const { return frac_size + (jbit_implied ? 1 : 0); }
  [[nodiscard]] int max_exponent() const { return (1 << exp_size) - 1; }
};

std::optional<Format> format_of(int size) {
  switch (size) {
    case 2: return Format{2, 15, 10, 5, 0, 10, 15, true, 4};
    case 4: return Format{4, 31, 23, 8, 0, 23, 127, true, 8};
    case 8: return Format{8, 63, 52, 11, 0, 52, 1023, true, 16};
    case 10: return Format{10, 79, 64, 15, 0, 64, 16383, false, 18};
    case 16: return Format{16, 127, 112, 15, 0, 112, 16383, true, 34};
    default: return std::nullopt;
  }
}

BigFloat decode(const Format& f, const Big& encoding) {
  const int sign = encoding.test(f.signbit_pos) ? -1 : 1;
  Big frac = encoding.shl(-f.frac_pos);
  if (frac.bits() > f.frac_size) frac = frac.divmod(Big(1).shl(f.frac_size)).second;
  const int exp = encoding.shl(-f.exp_pos).low_int(f.exp_size) & f.max_exponent();
  if (exp == 0) {
    if (frac.zero()) return BigFloat::zero(f.effective(), f.exp_size, sign);
    return {f.effective(), f.exp_size, Kind::Finite, sign, frac, 1 - f.bias};
  }
  if (exp == f.max_exponent()) {
    if (frac.zero()) return BigFloat::infinity(f.effective(), f.exp_size, sign);
    return BigFloat::nan(f.effective(), f.exp_size, sign);
  }
  if (f.jbit_implied) frac = frac.with_bit(f.frac_size, true);
  return {f.effective(), f.exp_size, Kind::Finite, sign, frac, exp - f.bias};
}

/// roundToLeadBit: to a lead bit at `lead`, nearest even.
Big round_to_lead_bit(const Big& i, int lead) {
  const int amt = (i.bits() - 1) - lead;
  if (amt == 0) return i;
  if (amt < 0) return i.shl(-amt);
  const int mid = amt - 1;
  const bool mid_set = i.test(mid);
  const bool eps = i.lowest() < mid;
  Big r = i.shl(-amt);
  if (mid_set && (eps || r.test(0))) r = r.plus_one();
  return r;
}

Big encoding(const Format& f, const BigFloat& v) {
  const auto with_sign = [&](Big x, bool negative) { return negative ? x.with_bit(f.signbit_pos, true) : x; };
  if (v.is_nan()) return Big(1).shl(f.frac_pos + f.frac_size - 1).plus(Big(static_cast<std::uint64_t>(f.max_exponent())).shl(f.exp_pos));
  if (v.is_infinite()) return with_sign(Big(static_cast<std::uint64_t>(f.max_exponent())).shl(f.exp_pos), v.sign < 0);
  if (v.is_zero()) return with_sign(Big(), v.sign < 0);
  int exp = 0;
  Big fraction;
  const int lb = v.unscaled.bits() - 1;
  if (v.scale - v.fracbits + lb >= -f.bias) {
    exp = v.scale - v.fracbits + 1 + lb + f.bias;
    const int lead = f.frac_size - (f.jbit_implied ? 0 : 1);
    fraction = round_to_lead_bit(v.unscaled, lead);
    if (fraction.bits() - 1 > f.frac_size) {
      fraction = fraction.shl(-1);
      exp += 1;
    }
    if (f.jbit_implied) fraction = fraction.with_bit(f.frac_size, false);
  } else if (!f.jbit_implied) {
    return with_sign(Big(), v.sign < 0);  // subnormals are not supported
  } else {
    const int n = v.scale - v.fracbits + lb + f.bias + f.frac_size;
    if (n < 0) return with_sign(Big(), v.sign < 0);
    fraction = round_to_lead_bit(v.unscaled, n);
  }
  if (exp >= f.max_exponent()) return with_sign(Big(static_cast<std::uint64_t>(f.max_exponent())).shl(f.exp_pos), v.sign < 0);
  return with_sign(Big(static_cast<std::uint64_t>(exp)).shl(f.exp_pos).plus(fraction), v.sign < 0);
}

/// getBigFloat(BigInteger): its bits cut (not rounded) to the format's.
BigFloat from_integer(const Format& f, Big unscaled, bool negative) {
  const int sign = negative ? -1 : 1;
  const int effective = f.effective();
  int scale = effective - 1;
  const int ulen = unscaled.bits();
  if (ulen > effective) {
    const int shift = effective - ulen;
    unscaled = unscaled.shl(shift);
    scale = effective - shift - 1;
    if (scale > f.bias) return BigFloat::infinity(effective, f.exp_size, sign);
  }
  return {effective, f.exp_size, Kind::Finite, sign, std::move(unscaled), scale};
}

/// getBigFloat(BigDecimal), for the sizes that don't go through a double.
Result<BigFloat> from_decimal(const Format& f, const Dec& given) {
  // BigDecimal has no negative zero: "-0.0" is 0 with a scale of 1.
  Dec val = given;
  val.negative = val.negative && !val.unscaled.zero();
  if (val.unscaled.zero() && val.scale == 0) return BigFloat::zero(f.effective(), f.exp_size, 1);
  int scale10 = val.scale;
  // A power of ten past every format (a 16-byte float's largest is under 10^4933) isn't computed:
  // Java's 10^scale10 would take minutes and gigabytes for what's then infinite or zero anyway.
  constexpr int kBeyondEveryFormat = 10000;
  if (scale10 < -kBeyondEveryFormat) {
    // getBigFloat(scalar.multiply(unscaled)): zero for zero, else infinite.
    return from_integer(f, val.unscaled.zero() ? val.unscaled : Big::pow(10, kBeyondEveryFormat / 2), val.negative);
  }
  if (scale10 > kBeyondEveryFormat) {
    // Half of it already infinite: the zero getBigFloat returns, signed as the value is.
    return BigFloat::zero(f.effective(), f.exp_size, val.unscaled.zero() ? 0 : val.negative ? -1 : 1);
  }
  if (scale10 < 0) {
    scale10 = -scale10;
    const Big scalar = Big::pow(10, scale10);
    if (static_cast<double>(scale10) / 0.3 > f.effective()) return from_integer(f, scalar.times(val.unscaled), val.negative);
    BigFloat bf = from_integer(f, val.unscaled, val.negative);
    if (auto r = bf.mul(from_integer(f, scalar, false)); !r) return std::unexpected(r.error());
    return bf;
  }
  if (static_cast<double>(scale10) / 0.3 >= f.bias) {
    // Divided in two, so neither power of ten is infinite.
    const int s1 = scale10 / 2;
    const BigFloat bf2 = from_integer(f, Big::pow(10, scale10 - s1), false);
    if (bf2.is_infinite()) return BigFloat::zero(f.effective(), f.exp_size, val.unscaled.zero() ? 0 : val.negative ? -1 : 1);
    const BigFloat bf1 = from_integer(f, Big::pow(10, s1), false);
    BigFloat bf = from_integer(f, val.unscaled, val.negative);
    if (auto r = bf.div(bf1); !r) return std::unexpected(r.error());
    if (auto r = bf.div(bf2); !r) return std::unexpected(r.error());
    return bf;
  }
  BigFloat bf = from_integer(f, val.unscaled, val.negative);
  if (auto r = bf.div(from_integer(f, Big::pow(10, scale10), false)); !r) return std::unexpected(r.error());
  return bf;
}

/// removeFractionalDigit: the last mantissa digit gone, while more than `min_digits` follow the
/// point (only a 0 with `zero_only`).
std::optional<std::string> remove_fractional_digit(std::string s, std::size_t min_digits, bool zero_only) {
  const std::size_t dot = s.find('.');
  if (dot == std::string::npos) return std::nullopt;
  std::string exp;
  if (const std::size_t e = s.find_first_of("eE"); e != std::string::npos && e > 0) {
    exp = s.substr(e);
    s = s.substr(0, e);
  }
  if (s.size() - dot - 1 <= min_digits) return std::nullopt;
  if (zero_only && s.back() != '0') return std::nullopt;
  s.pop_back();
  return s + exp;
}

/// BigFloat.toString(FloatFormat, compact).
Result<std::string> to_text(const Format& f, const BigFloat& v, bool compact) {
  if (v.is_nan()) return std::string("NaN");
  if (v.is_infinite()) return std::string(v.sign < 0 ? "-Infinity" : "+Infinity");
  if (v.is_zero()) return std::string(v.sign < 0 ? "-0.0" : "0.0");
  Dec bd = round(v.decimal(), f.display);
  std::string str = to_string(bd);
  if (compact && precision(bd) > 2) {
    const Big wanted = encoding(f, v);
    for (std::optional<std::string> next = str; next;) {
      next = remove_fractional_digit(*next, 1, false);
      if (!next) break;
      const std::optional<Dec> parsed = parse_decimal(java_char::utf16(*next));
      if (!parsed) break;
      auto bf = from_decimal(f, with_scale(*parsed, bd.scale));
      if (!bf) return std::unexpected(bf.error());
      if (encoding(f, *bf) == wanted) {
        str = *next;
      } else {
        break;
      }
    }
  }
  // stripTrailingZeros, then a point if there's none.
  for (auto next = remove_fractional_digit(str, 1, true); next; next = remove_fractional_digit(*next, 1, true)) str = *next;
  if (str.find('.') == std::string::npos) str += ".0";
  return str;
}

}  // namespace

Result<std::optional<std::string>> big_float_string(std::span<const std::uint8_t> bytes, bool big_endian) {
  const std::optional<Format> f = format_of(static_cast<int>(bytes.size()));
  if (!f) return std::optional<std::string>{};
  auto text = to_text(*f, decode(*f, Big::from_bytes(bytes, big_endian)), true);
  if (!text) return std::unexpected(text.error());
  return std::optional<std::string>(std::move(*text));
}

Result<std::vector<std::uint8_t>> big_float_encode(std::u16string_view text, int size, bool big_endian) {
  const std::optional<Format> f = format_of(size);
  if (!f) return fail(Errc::Unsupported, "Unsupported float format (" + std::to_string(size) + " bytes)");
  // getBigFloat(String): NaN and the infinities by name, else a BigDecimal.
  // String.equalsIgnoreCase, ASCII names.
  const auto is = [&](std::string_view name) {
    return text.size() == name.size() && std::equal(text.begin(), text.end(), name.begin(), [](char16_t a, char b) {
             return a < 0x80 && std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
           });
  };
  std::optional<BigFloat> bf;
  if (is("NaN")) {
    bf = BigFloat::nan(f->effective(), f->exp_size, 1);
  } else if (is("Infinity") || is("+Infinity")) {
    bf = BigFloat::infinity(f->effective(), f->exp_size, 1);
  } else if (is("-Infinity")) {
    bf = BigFloat::infinity(f->effective(), f->exp_size, -1);
  } else {
    const std::optional<Dec> d = parse_decimal(text);
    if (!d) return fail(Errc::Parse, "Not a number: write it as 1.5, -2e10, NaN or Infinity");
    auto made = from_decimal(*f, *d);
    if (!made) return std::unexpected(made.error());
    bf = std::move(*made);
  }
  return encoding(*f, *bf).to_bytes(size, big_endian);
}

}  // namespace geryon::program::detail
