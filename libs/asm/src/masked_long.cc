#include "geryon/asm/masked_long.hh"

namespace geryon::assembler {

namespace {

constexpr std::int64_t kMin = INT64_MIN;

// doRippleCarry's two-bit codes: known << 1 | value.
std::int8_t r_and(std::int8_t r, std::int8_t l) {
  if (l == 2 || r == 2) return 2;
  if (l == 3 && r == 3) return 3;
  return 0;
}
std::int8_t r_or(std::int8_t r, std::int8_t l) {
  if (l == 3 || r == 3) return 3;
  if (l == 2 && r == 2) return 2;
  return 0;
}
std::int8_t r_xor(std::int8_t r, std::int8_t l) {
  if ((l & 2) == 0 || (r & 2) == 0) return 0;
  return static_cast<std::int8_t>((l ^ r) | 2);
}

MaskedLong ripple_carry(const MaskedLong& l, const MaskedLong& r, bool subtract) {
  std::int8_t cmv = subtract ? 3 : 2;
  std::int64_t dmsk = 0, dval = 0;
  for (std::int64_t cur = 1; cur != 0; cur = jshl(cur, 1)) {
    std::int8_t lmv = 0;
    lmv = static_cast<std::int8_t>(lmv | ((l.mask() & cur) != 0 ? 2 : 0));
    lmv = static_cast<std::int8_t>(lmv | ((l.value() & cur) != 0 ? 1 : 0));
    std::int8_t rmv = 0;
    rmv = static_cast<std::int8_t>(rmv | ((r.mask() & cur) != 0 ? 2 : 0));
    rmv = static_cast<std::int8_t>(rmv | ((((r.value() & cur) != 0) ^ subtract) ? 1 : 0));
    const std::int8_t next = r_or(r_or(r_and(cmv, lmv), r_and(cmv, rmv)), r_and(lmv, rmv));
    const std::int8_t dmv = r_xor(r_xor(cmv, lmv), rmv);
    cmv = next;
    if ((dmv & 2) != 0) {
      dmsk |= cur;
      if ((dmv & 1) != 0) dval |= cur;
    }
  }
  return MaskedLong::from_mask_and_value(dmsk, dval);
}

/// Long.divideUnsigned.
std::int64_t divide_unsigned(std::int64_t a, std::int64_t b) {
  if (b == 0) throw ArithmeticError("/ by zero");
  return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) / static_cast<std::uint64_t>(b));
}

/// A long's `/`: MIN / -1 is MIN.
std::int64_t divide_signed(std::int64_t a, std::int64_t b) {
  if (b == 0) throw ArithmeticError("/ by zero");
  if (a == kMin && b == -1) return kMin;
  return a / b;
}

}  // namespace

std::int64_t MaskedLong::byte_swap(std::int64_t val, int size) {
  std::int64_t res = 0;
  while (size > 0) {
    res = jshl(res, 8);
    res |= (val & 0xff);
    val = jsar(val, 8);
    size -= 1;
  }
  return res;
}

MaskedLong MaskedLong::sign_extend() const { return sign_extend(64 - jnlz(msk_)); }
MaskedLong MaskedLong::zero_extend() const { return zero_extend(64 - jnlz(msk_)); }
MaskedLong MaskedLong::unknown_extend(int n) const { return {zext(msk_, n), zext(val_, n)}; }
MaskedLong MaskedLong::sign_extend(int n) const { return {sext(msk_, n), sext(val_, n)}; }
MaskedLong MaskedLong::zero_extend(int n) const { return {sext(msk_, n), zext(val_, n)}; }

MaskedLong MaskedLong::combine(const MaskedLong& that) const {
  if (!agrees(that)) throw SolverError("Cannot combine masked longs that disagree");
  return {msk_ | that.msk_, val_ | that.val_};
}

MaskedLong MaskedLong::shift_circular(std::int64_t n, int size, int dir) const {
  if (dir == 1) {
    if (size == 0) throw ArithmeticError("/ by zero");
    n = jsub(size, n) % size;
  }
  if (n == 0 || size == 0) return *this;
  const std::int64_t unaffected = size == 64 ? 0 : jshl(-1, size);
  const std::int64_t umsk = unaffected & msk_, uval = unaffected & val_;
  const std::int64_t affected = ~unaffected;
  const std::int64_t amsk = affected & msk_, aval = affected & val_;
  const std::int64_t new_msk = (jshr(amsk, size - n) | jshl(amsk, n) | umsk) & affected;
  const std::int64_t new_val = jshr(aval, size - n) | jshl(aval, n) | uval;
  return {new_msk, new_val};
}

MaskedLong MaskedLong::shift_circular(const MaskedLong& n, int size, int dir) const {
  if (!n.fully_defined()) throw UnsupportedOp("Cannot circular shift by an unknown amount");
  return shift_circular(n.val_, size, dir);
}

MaskedLong MaskedLong::shift_left(std::int64_t n) const {
  if (n == 0) return *this;
  const std::int64_t at_right = ~jshl(-1, n);
  return {jshl(msk_, n) | at_right, jshl(val_, n)};
}

MaskedLong MaskedLong::shift_left(const MaskedLong& n) const {
  if (!n.fully_defined()) throw UnsupportedOp("Cannot left shift by an unknown amount");
  return shift_left(n.val_);
}

MaskedLong MaskedLong::inv_shift_left(std::int64_t n) const {
  if (n == 0) return *this;
  if ((~jshl(-1, n) & val_) != 0) throw SolverError("Cannot invert left shift where ones appear on the right");
  return shift_right_positional(n);
}

MaskedLong MaskedLong::inv_shift_left(const MaskedLong& n) const {
  if (!n.fully_defined()) throw UnsupportedOp("Cannot right shift by an unknown amount");
  return inv_shift_left(n.val_);
}

MaskedLong MaskedLong::shift_right(std::int64_t n) const {
  if (n == 0) return *this;
  return {jsar(msk_, n), jsar(val_, n)};
}

MaskedLong MaskedLong::shift_right(const MaskedLong& n) const {
  if (!n.fully_defined()) throw UnsupportedOp("Cannot right shift by an unknown amount");
  return shift_right(n.val_);
}

MaskedLong MaskedLong::inv_shift_right(std::int64_t n) const {
  if (n == 0) return *this;
  const std::int64_t check_val = jsar(kMin, n) & val_;
  const std::int64_t check_msk = jsar(kMin, n) & msk_;
  if (check_msk == 0) return {jshl(msk_, n), jshl(val_, n)};
  if (check_val == 0) return {jshl(msk_, n) | kMin, jshl(val_, n)};
  if (check_val == check_msk) return {jshl(msk_, n) | kMin, jshl(val_, n) | kMin};
  throw SolverError("Cannot invert arithmetic right shift where bits to the left disagree");
}

MaskedLong MaskedLong::inv_shift_right(const MaskedLong& n) const {
  if (!n.fully_defined()) throw UnsupportedOp("Cannot left shift by an unknown amount");
  return inv_shift_right(n.val_);
}

MaskedLong MaskedLong::shift_right_logical(std::int64_t n) const {
  if (n == 0) return *this;
  const std::int64_t at_left = jsar(kMin, n - 1);
  return {jshr(msk_, n) | at_left, jshr(val_, n)};
}

MaskedLong MaskedLong::shift_right_logical(const MaskedLong& n) const {
  if (!n.fully_defined()) throw UnsupportedOp("Cannot right logical shift by an unknown amount");
  return shift_right_logical(n.val_);
}

MaskedLong MaskedLong::shift_right_positional(std::int64_t n) const { return {jshr(msk_, n), jshr(val_, n)}; }

MaskedLong MaskedLong::inv_shift_right_logical(std::int64_t n) const {
  if (n == 0) return *this;
  if ((jsar(kMin, n - 1) & val_) != 0) throw SolverError("Cannot invert logical right shift where ones appear on the left");
  return {jshl(msk_, n), jshl(val_, n)};
}

MaskedLong MaskedLong::inv_shift_right_logical(const MaskedLong& n) const {
  if (!n.fully_defined()) throw UnsupportedOp("Cannot left shift by an unknown amount");
  return inv_shift_right_logical(n.val_);
}

MaskedLong MaskedLong::byte_swap(int n) const { return {byte_swap(msk_, n), byte_swap(val_, n)}; }

MaskedLong MaskedLong::and_(const MaskedLong& that) const {
  std::int64_t m = msk_ & that.msk_;
  const std::int64_t v = val_ & that.val_;
  m |= msk_ & ~val_;
  m |= that.msk_ & ~that.val_;
  return {m, v};
}

MaskedLong MaskedLong::inv_and(const MaskedLong& that) const {
  std::int64_t m = msk_ & that.msk_;
  if ((m & val_ & ~that.val_) != 0) throw SolverError("0 & X == 1 cannot be solved.");
  m &= that.val_;
  m |= val_;
  return {m, val_};
}

MaskedLong MaskedLong::or_(const MaskedLong& that) const {
  std::int64_t m = msk_ & that.msk_;
  const std::int64_t v = val_ | that.val_;
  m |= val_;
  m |= that.val_;
  return {m, v};
}

MaskedLong MaskedLong::inv_or(const MaskedLong& that) const {
  std::int64_t m = msk_ & that.msk_;
  if ((m & ~val_ & that.val_) != 0) throw SolverError("1 | X == 0 cannot be solved.");
  m &= ~(that.msk_ & that.val_);
  m |= (msk_ & ~val_);
  return {m, val_};
}

MaskedLong MaskedLong::xor_(const MaskedLong& that) const { return {msk_ & that.msk_, val_ ^ that.val_}; }

MaskedLong MaskedLong::negate() const {
  if (!fully_defined()) throw UnsupportedOp("Cannot negate unknown values, yet.");
  return {-1, jneg(val_)};
}

MaskedLong MaskedLong::add(const MaskedLong& that) const {
  if (!fully_defined() || !that.fully_defined()) return ripple_carry(*this, that, false);
  return {-1, jadd(val_, that.val_)};
}

MaskedLong MaskedLong::subtract(const MaskedLong& that) const {
  if (!fully_defined() || !that.fully_defined()) return ripple_carry(*this, that, true);
  return {-1, jsub(val_, that.val_)};
}

MaskedLong MaskedLong::multiply(const MaskedLong& that) const {
  if (fully_defined() && that.fully_defined()) return {-1, jmul(val_, that.val_)};
  if (that.fully_defined()) {
    if (jbitcount(that.val_) == 1) return shift_left(jntz(that.val_));
  } else if (fully_defined()) {
    if (jbitcount(val_) == 1) return that.shift_left(jntz(val_));
  }
  const int this_size = jntz(~msk_);
  const int that_size = jntz(~that.msk_);
  if (this_size + jnlz(msk_) == 64 && that_size + jnlz(that.msk_) == 64) {
    const int new_size = this_size + that_size;
    return {~jshl(-1, new_size), jmul(val_, that.val_)};
  }
  throw UnsupportedOp("Cannot multiply unknown values, yet.");
}

MaskedLong MaskedLong::divide_signed(const MaskedLong& that) const {
  if (fully_defined() && that.fully_defined()) return {-1, assembler::divide_signed(val_, that.val_)};
  if (that.fully_defined()) {
    if (jbitcount(that.val_) == 1) return shift_right(jntz(that.val_));
    if (jnlz(msk_) + jntz(~msk_) == 64) return {msk_, assembler::divide_signed(val_, that.val_)};
  }
  throw UnsupportedOp("Cannot divide unknown values, yet.");
}

MaskedLong MaskedLong::divide_unsigned(const MaskedLong& that) const {
  if (fully_defined() && that.fully_defined()) return {-1, assembler::divide_unsigned(val_, that.val_)};
  if (that.fully_defined()) {
    if (jbitcount(that.val_) == 1) return shift_right_logical(jntz(that.val_));
    if (jnlz(msk_) + jntz(~msk_) == 64) return {msk_, assembler::divide_unsigned(val_, that.val_)};
  }
  throw UnsupportedOp("Cannot divide unknown values, yet.");
}

MaskedLong MaskedLong::inv_multiply_unsigned(const MaskedLong& that) const {
  if (that.fully_defined()) {
    if (jbitcount(that.val_) == 1) return inv_shift_left(jntz(that.val_));
    if (jnlz(msk_) + jntz(~msk_) == 64) return {msk_, assembler::divide_unsigned(val_, that.val_)};
  }
  throw UnsupportedOp("Cannot divide unknown values, yet.");
}

bool MaskedLong::agrees(const MaskedLong& that) const {
  const std::int64_t both = msk_ & that.msk_;
  return (val_ & both) == (that.val_ & both);
}

bool MaskedLong::is_in_range(std::int64_t max, bool is_signed) const {
  if (max == -1) return true;
  if (is_signed) {
    max = jshr(max, 1);
    const std::int64_t min = ~max;
    const std::int64_t c = sign_extend().value();
    return min <= c && c <= max;
  }
  const std::int64_t c = zero_extend().value();
  if (max < 0) return c >= 0 || c <= max;
  return c >= 0 && c <= max;
}

int MaskedLong::compare(const MaskedLong& that) const {
  std::int64_t r = jsub(msk_, that.msk_);
  if (r < 0) return -1;
  if (r > 0) return 1;
  r = jsub(val_, that.val_);
  if (r < 0) return -1;
  if (r > 0) return 1;
  return 0;
}

std::string MaskedLong::str() const { return masked_hex(msk_, val_, 16, true, 2, ":"); }

std::string masked_hex(std::int64_t msk, std::int64_t val, int n, bool truncate, int space_every, std::string_view spacer) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string sb;
  const int shamt = n * 4 - 4;
  const std::int64_t left_nibble = jshl(0x0f, shamt);
  const std::int64_t left_bit = jshl(0x08, shamt);
  for (int i = 0; i < n; ++i) {
    if (!truncate && space_every != 0 && i != 0 && i % space_every == 0) sb += spacer;
    const std::int64_t m = msk & left_nibble;
    if (m == 0) {
      msk = jshl(msk, 4);
      val = jshl(val, 4);
      if (truncate) continue;
      sb += 'X';
    } else if (m == left_nibble) {
      sb += kHex[jshr(val & left_nibble, shamt) & 0xf];
      msk = jshl(msk, 4);
      val = jshl(val, 4);
    } else {
      sb += '[';
      for (int j = 0; j < 4; ++j) {
        if ((msk & left_bit) == 0) {
          sb += 'x';
        } else if ((val & left_bit) == 0) {
          sb += '0';
        } else {
          sb += '1';
        }
        msk = jshl(msk, 1);
        val = jshl(val, 1);
      }
      sb += ']';
    }
    truncate = false;
  }
  if (sb.empty() && n != 0) return "X";
  return sb;
}

std::string mask_hex(std::int64_t msk, int n, bool truncate, int space_every, std::string_view spacer) {
  std::string sb;
  const int shamt = n * 4 - 4;
  const std::int64_t left_nibble = jshl(0x0f, shamt);
  const std::int64_t left_bit = jshl(0x08, shamt);
  for (int i = 0; i < n; ++i) {
    if (!truncate && space_every != 0 && i != 0 && i % space_every == 0) sb += spacer;
    const std::int64_t m = msk & left_nibble;
    if (m == 0) {
      if (truncate) continue;  // Java doesn't shift here either
      sb += '0';
      msk = jshl(msk, 4);
    } else if (m == left_nibble) {
      sb += 'F';
      msk = jshl(msk, 4);
    } else {
      sb += '[';
      for (int j = 0; j < 4; ++j) {
        sb += (msk & left_bit) == 0 ? '0' : '1';
        msk = jshl(msk, 1);
      }
      sb += ']';
    }
    truncate = false;
  }
  if (sb.empty() && n != 0) return "X";
  return sb;
}

}  // namespace geryon::assembler
