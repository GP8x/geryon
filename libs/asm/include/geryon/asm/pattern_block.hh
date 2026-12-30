#pragma once

// AssemblyPatternBlock: instruction or context bytes with a mask, starting `offset` bytes
// in. A literal port, Java's quirks included: equality is semantic but the hash is the
// representation's, and writing a context op ignores the new offset (it may write the wrong bytes,
// or throw as Java's ArrayIndexOutOfBoundsException does).

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "geryon/asm/masked_long.hh"

namespace geryon::assembler {

/// A context op's place in the context (ContextOp: word index, mask, shift).
struct ContextOpPlace {
  int word = 0;
  std::int32_t mask = 0;
  int shift = 0;
};

/// A token or context field's place in the bytes, for encoding a value into it.
struct FieldPlace {
  int byte_start = 0, byte_end = 0;
  int shift = 0;
  std::int64_t max_value = -1;  ///< the field's width in ones
  bool big_endian = true;       ///< context fields: always
};

class PatternBlock {
 public:
  PatternBlock() = default;
  PatternBlock(int offset, std::vector<std::int8_t> mask, std::vector<std::int8_t> vals);
  /// `capacity` bytes, all unknown.
  PatternBlock(int offset, int capacity);

  [[nodiscard]] static PatternBlock nop() { return {}; }
  [[nodiscard]] static PatternBlock from_bytes(int offset, std::vector<std::int8_t> vals);
  [[nodiscard]] static PatternBlock from_length(int length) { return {0, length}; }
  /// fromRegisterValue: the mask and value halves of RegisterValue.toBytes().
  [[nodiscard]] static PatternBlock from_mask_and_vals(std::vector<std::int8_t> mask, std::vector<std::int8_t> vals);
  /// fromPattern over a PatternBlock as libsla holds it: nothing (null, or always true) is
  /// `min_len` unknown bytes; always false is nothing at all (the caller's null).
  struct Sla {
    int offset = 0, nonzero = 0;
    std::vector<std::uint32_t> maskvec, valvec;
    bool always_true = false, always_false = false;
  };
  [[nodiscard]] static std::optional<PatternBlock> from_pattern(const Sla* block, int min_len);
  /// fromTokenField / fromContextField (Java's AssertionError where the shift can't be inverted).
  [[nodiscard]] static PatternBlock from_field(const FieldPlace& field, MaskedLong val);

  [[nodiscard]] int offset() const { return offset_; }
  [[nodiscard]] int length() const { return offset_ + static_cast<int>(mask_.size()); }
  [[nodiscard]] const std::vector<std::int8_t>& mask() const { return mask_; }
  [[nodiscard]] const std::vector<std::int8_t>& vals() const { return vals_; }

  [[nodiscard]] PatternBlock shift(int amount) const;
  [[nodiscard]] PatternBlock truncate(int amount) const;
  /// Nothing if they conflict.
  [[nodiscard]] std::optional<PatternBlock> combine(const PatternBlock& that) const;
  [[nodiscard]] PatternBlock assign(const PatternBlock& that) const;
  /// What combine(that) would give, without building it: whether they combine, and whether the
  /// combination would equal this block, or that one.
  struct Relation {
    bool combines = false, equals_this = false, equals_that = false;
  };
  [[nodiscard]] Relation relate(const PatternBlock& that) const;
  [[nodiscard]] PatternBlock invert_mask() const;
  [[nodiscard]] PatternBlock write_context_op(const ContextOpPlace& cop, const MaskedLong& val) const;
  [[nodiscard]] MaskedLong read_context_op(const ContextOpPlace& cop) const;
  [[nodiscard]] PatternBlock write_context_commit_mask(int word, std::int32_t mask) const;
  [[nodiscard]] PatternBlock mask_out(const ContextOpPlace& cop) const;
  /// maskOut(AssemblyPatternBlock): the bits `other` defines made unknown (InputContextScraper).
  [[nodiscard]] PatternBlock mask_out(const PatternBlock& other) const;
  [[nodiscard]] PatternBlock fill_mask() const;
  [[nodiscard]] bool is_full_mask() const;
  [[nodiscard]] bool is_zero() const;
  [[nodiscard]] std::int64_t read_val_bytes(int start, int len) const;
  [[nodiscard]] std::int64_t read_mask_bytes(int start, int len) const;
  [[nodiscard]] MaskedLong read_bytes(int start, int len) const { return {read_mask_bytes(start, len), read_val_bytes(start, len)}; }
  [[nodiscard]] int specificity() const;
  /// The values with `offset` zero bytes before them (getValsAll).
  [[nodiscard]] std::vector<std::int8_t> vals_all() const;
  /// Each filling of the unknown bits in counting order, MSB first, at most `limit` of them;
  /// `take` sees the same buffer each time. Java's count is an int shift, so 32 or more unknown
  /// bits wrap (the count is what Java's would be).
  void possible_vals(std::size_t limit, const std::function<void(std::span<const std::int8_t>)>& take) const;
  [[nodiscard]] std::int32_t count_possible_vals() const;
  /// toBigInteger(n): the values as an unsigned number, cut or padded to n bytes, big-endian.
  [[nodiscard]] std::vector<std::uint8_t> to_bytes(int n) const;

  /// Semantic: the same mask and values over every byte, missing bytes 0.
  [[nodiscard]] bool equals(const PatternBlock& that) const;
  [[nodiscard]] std::int32_t hash() const;
  /// compareTo: offset, then the masks, then the values (AsmUtil.compareArrays: shorter first,
  /// then signed bytes).
  [[nodiscard]] int compare(const PatternBlock& that) const;
  [[nodiscard]] std::string str() const;

 private:
  int offset_ = 0;
  std::vector<std::int8_t> mask_, vals_;
};

/// AsmUtil.compareArrays: the shorter first, then element by element (signed).
[[nodiscard]] int compare_arrays(std::span<const std::int8_t> a, std::span<const std::int8_t> b);

}  // namespace geryon::assembler
