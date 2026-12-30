#pragma once

// MaskedLong: a 64-bit value with unknown bits, as Ghidra's assembler solves expressions
// with it. A literal port: Java's shifts (counts modulo 64), its wrapping arithmetic and its
// exceptions (SolverError, UnsupportedOp, ArithmeticError) are kept.

#include <compare>
#include <cstdint>
#include <string>

#include "geryon/asm/java.hh"

namespace geryon::assembler {

class MaskedLong {
 public:
  constexpr MaskedLong() = default;
  /// The constructor: the value masked.
  constexpr MaskedLong(std::int64_t msk, std::int64_t val) : msk_(msk), val_(val & msk) {}

  [[nodiscard]] static constexpr MaskedLong from_mask_and_value(std::int64_t msk, std::int64_t val) { return {msk, val}; }
  [[nodiscard]] static constexpr MaskedLong from_long(std::int64_t val) { return {-1, val}; }
  static const MaskedLong ZERO, UNKS, ONES;

  [[nodiscard]] constexpr std::int64_t value() const { return val_; }
  [[nodiscard]] constexpr std::int64_t mask() const { return msk_; }
  [[nodiscard]] constexpr bool fully_defined() const { return msk_ == -1; }
  [[nodiscard]] constexpr bool fully_undefined() const { return msk_ == 0; }

  [[nodiscard]] MaskedLong mask(std::int64_t m) const { return {msk_ & m, val_}; }
  [[nodiscard]] MaskedLong sign_extend() const;
  [[nodiscard]] MaskedLong zero_extend() const;
  [[nodiscard]] MaskedLong unknown_extend(int n) const;
  [[nodiscard]] MaskedLong sign_extend(int n) const;
  [[nodiscard]] MaskedLong zero_extend(int n) const;
  /// Throws SolverError if they disagree.
  [[nodiscard]] MaskedLong combine(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong shift_circular(std::int64_t n, int size, int dir) const;
  [[nodiscard]] MaskedLong shift_circular(const MaskedLong& n, int size, int dir) const;
  [[nodiscard]] MaskedLong shift_left(std::int64_t n) const;
  [[nodiscard]] MaskedLong shift_left(const MaskedLong& n) const;
  [[nodiscard]] MaskedLong inv_shift_left(std::int64_t n) const;
  [[nodiscard]] MaskedLong inv_shift_left(const MaskedLong& n) const;
  [[nodiscard]] MaskedLong shift_right(std::int64_t n) const;
  [[nodiscard]] MaskedLong shift_right(const MaskedLong& n) const;
  [[nodiscard]] MaskedLong inv_shift_right(std::int64_t n) const;
  [[nodiscard]] MaskedLong inv_shift_right(const MaskedLong& n) const;
  [[nodiscard]] MaskedLong shift_right_logical(std::int64_t n) const;
  [[nodiscard]] MaskedLong shift_right_logical(const MaskedLong& n) const;
  [[nodiscard]] MaskedLong shift_right_positional(std::int64_t n) const;
  [[nodiscard]] MaskedLong inv_shift_right_logical(std::int64_t n) const;
  [[nodiscard]] MaskedLong inv_shift_right_logical(const MaskedLong& n) const;
  [[nodiscard]] MaskedLong byte_swap(int n) const;
  [[nodiscard]] MaskedLong and_(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong inv_and(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong or_(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong inv_or(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong xor_(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong negate() const;
  [[nodiscard]] MaskedLong not_() const { return {msk_, ~val_}; }
  [[nodiscard]] MaskedLong add(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong subtract(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong multiply(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong divide_signed(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong divide_unsigned(const MaskedLong& that) const;
  [[nodiscard]] MaskedLong inv_multiply_unsigned(const MaskedLong& that) const;
  [[nodiscard]] bool agrees(const MaskedLong& that) const;
  [[nodiscard]] bool agrees(std::int64_t that) const { return val_ == (that & msk_); }
  [[nodiscard]] bool is_in_range(std::int64_t max, bool is_signed) const;
  [[nodiscard]] MaskedLong fill_mask() const { return {-1, val_}; }
  /// compareTo: the mask's difference, then the value's (wrapping, as Java's).
  [[nodiscard]] int compare(const MaskedLong& that) const;
  [[nodiscard]] std::int32_t hash() const { return jiadd(jimul(java_hash(msk_), 31), java_hash(val_)); }
  /// NumericUtilities.convertMaskedValueToHexString(msk, val, 16, true, 2, ":").
  [[nodiscard]] std::string str() const;

  friend constexpr bool operator==(const MaskedLong&, const MaskedLong&) = default;

  /// TokenField.byteSwap.
  [[nodiscard]] static std::int64_t byte_swap(std::int64_t val, int size);
  /// MaskedLong.signExtend(long, int) and zeroExtend(long, int): Java shifts by 64 - bits.
  [[nodiscard]] static std::int64_t sext(std::int64_t val, int bits) { return jsar(jshl(val, 64 - bits), 64 - bits); }
  [[nodiscard]] static std::int64_t zext(std::int64_t val, int bits) { return jshr(jshl(val, 64 - bits), 64 - bits); }

 private:
  std::int64_t msk_ = 0, val_ = 0;
};

inline constexpr MaskedLong MaskedLong::ZERO{-1, 0};
inline constexpr MaskedLong MaskedLong::UNKS{0, 0};
inline constexpr MaskedLong MaskedLong::ONES{-1, -1};

/// NumericUtilities.convertMaskedValueToHexString.
[[nodiscard]] std::string masked_hex(std::int64_t msk, std::int64_t val, int n, bool truncate, int space_every, std::string_view spacer);
/// NumericUtilities.convertMaskToHexString.
[[nodiscard]] std::string mask_hex(std::int64_t msk, int n, bool truncate, int space_every, std::string_view spacer);

}  // namespace geryon::assembler
