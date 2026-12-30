#pragma once

// How a composite's components are laid out, as StructureDataType and StructureDB lay them: field
// names and comments as components keep them, and packing (AlignedStructurePacker).

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <optional>
#include <string>

#include "geryon/compat/compat.hh"
#include "geryon/program/data_types.hh"

namespace geryon::program::layout {

/// InternalDataTypeComponent.cleanupFieldName: trimmed, none if empty, whitespace to underscores.
inline std::optional<std::string> field_name(const std::string& name) {
  std::size_t first = 0, last = name.size();
  while (first < last && std::isspace(static_cast<unsigned char>(name[first])) != 0) ++first;
  while (last > first && std::isspace(static_cast<unsigned char>(name[last - 1])) != 0) --last;
  if (first == last) return std::nullopt;
  std::string out;
  for (std::size_t i = first; i < last; ++i) {
    const auto c = static_cast<unsigned char>(name[i]);
    out += std::isspace(c) != 0 ? '_' : static_cast<char>(c);
  }
  return out;
}

/// StringUtils.isBlank: none for a comment that's only whitespace.
inline std::optional<std::string> comment_of(const std::string& text) {
  if (std::ranges::all_of(text, [](char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; })) return std::nullopt;
  return text;
}

/// DataOrganizationImpl.getAlignedOffset.
inline int aligned_offset(int alignment, int offset) {
  if (alignment <= 0) return offset;
  const int offcut = offset % alignment;
  return offcut != 0 ? offset + alignment - offcut : offset;
}

/// DataOrganizationImpl.getGreatestCommonDenominator: Euclid's as Java recurses, the sign kept (so
/// an ignored zero-length bit-field's -1 cancels out of the multiple).
inline int greatest_common_denominator(int a, int b) {
  while (b != 0) {
    const int r = a % b;
    a = b;
    b = r;
  }
  return a;
}

/// DataOrganizationImpl.getLeastCommonMultiple.
inline int least_common_multiple(int a, int b) {
  const int gcd = greatest_common_denominator(a, b);
  return gcd != 0 ? (a / gcd) * b : 0;
}

/// CompositeAlignmentHelper.getPackedAlignment.
inline int packed_alignment(int alignment, int pack) { return pack > 0 && pack < alignment ? pack : alignment; }

/// A component as AlignedComponentPacker sees it.
struct Packed {
  bool bitfield = false;
  int bits = 0;            ///< effective (getBitSize)
  int bit_offset = 0;      ///< as packed
  int base_size = 0;       ///< getBaseTypeSize
  int base_alignment = 1;  ///< the (primitive) base type's alignment
  int alignment = 1;       ///< a non-bit-field's type's
  int size = 0;            ///< a non-bit-field's aligned length
  int offset = 0, length = 0, ordinal = 0;
  [[nodiscard]] bool zero() const { return bitfield && bits == 0; }
  [[nodiscard]] int end_offset() const { return offset + length - 1; }
};

/// AlignedComponentPacker and AlignedStructurePacker.pack, for a structure: where each component
/// goes under the data organization's bit-field rules, and the length and alignment.
class Packer {
 public:
  Packer(int pack, const compat::DataOrganization& org) : pack_(pack), org_(org), ms_(org.bitfield_ms_convention) {}

  void add(Packed& c, bool is_last) {
    if (!pack_component(c)) init_group(c, is_last);
    last_ = &c;
    ++next_ordinal_;
    default_alignment_ = alignment_lcm(default_alignment_);
  }

  /// StructurePackResult's length and alignment (the default alignment type).
  [[nodiscard]] std::pair<int, int> result() const {
    int length = this->length();
    if (length != 0) length = aligned_offset(default_alignment_, length);
    return {length, default_alignment_};
  }

 private:
  [[nodiscard]] int length() const {
    if (last_ == nullptr) return 0;
    if (group_offset_ >= 0 && last_->bitfield && ms_) return group_offset_ + last_->base_size;
    int offset = last_->offset + last_->length;
    if (!ms_ && last_->zero()) offset = aligned_offset(last_->base_alignment, offset);
    return offset;
  }
  [[nodiscard]] int bitfield_alignment(const Packed& c) const {
    if (!ms_ && pack_ != 0) return 1;  // GCC always uses 1 when packing
    return packed_alignment(c.base_alignment, pack_);
  }
  [[nodiscard]] bool ignored_zero(const Packed& c) const { return c.zero() && ms_ && (last_ == nullptr || !last_->bitfield); }
  [[nodiscard]] int zero_alignment(const Packed& c, bool is_last) const {
    if (ignored_zero(c)) return -1;
    if (!org_.bitfield_type_alignment) return org_.bitfield_zero_length_boundary > 0 ? org_.bitfield_zero_length_boundary : 1;
    const int pack = !ms_ && !is_last ? -1 : pack_;
    return packed_alignment(c.base_alignment, pack);
  }
  void init_group(Packed& c, bool is_last) {
    group_offset_ = length();
    last_alignment_ = 1;
    if (c.bitfield) {
      if (c.zero()) {
        const int alignment = zero_alignment(c, is_last);
        c.bit_offset = org_.big_endian ? 7 : 0;
        if (is_last) {
          update(c, next_ordinal_, aligned_offset(c.base_alignment, group_offset_), 0, alignment > 0 ? alignment : 1);
          group_offset_ = -1;
        } else {
          zero_alignment_ = alignment;
          if (ms_) last_alignment_ = alignment;
        }
      } else {
        last_ = nullptr;
        pack_bitfield(c);
      }
    } else {
      last_ = nullptr;
      pack_other(c, group_offset_);
    }
  }
  void adjust_zero(int ordinal, int minimum) {
    const int min_offset = aligned_offset(minimum, group_offset_), zero_offset = aligned_offset(zero_alignment_, group_offset_);
    group_offset_ = min_offset >= zero_offset ? min_offset : zero_offset;
    update(*last_, ordinal, group_offset_, 0, minimum);
  }
  bool pack_component(Packed& c) {
    if (last_ == nullptr || c.zero()) return false;
    if (c.bitfield) {
      if (!last_->zero() && ms_ && (!last_->bitfield || c.base_size != last_->base_size)) return false;
      pack_bitfield(c);
      return true;
    }
    if (!last_->zero() && ms_) return false;
    pack_other(c, last_->zero() ? group_offset_ : last_->offset + last_->length);
    return true;
  }
  void pack_other(Packed& c, int min_offset) {
    const int alignment = packed_alignment(c.alignment, pack_);
    int offset = 0;
    if (last_ != nullptr && last_->zero()) {
      adjust_zero(next_ordinal_ - 1, alignment);
      offset = group_offset_;
    } else {
      offset = aligned_offset(alignment, min_offset);
      if (last_ == nullptr) group_offset_ = offset;
    }
    update(c, next_ordinal_, offset, c.size, alignment);
  }
  void pack_bitfield(Packed& c) {
    if (last_ != nullptr && last_->zero()) adjust_zero(next_ordinal_ - 1, ms_ ? bitfield_alignment(c) : zero_alignment_);
    int offset = 0, consumed = 0;
    int alignment = packed_alignment(c.base_alignment, pack_);
    last_alignment_ = std::max(alignment, last_alignment_);
    if (last_ == nullptr) {
      offset = aligned_offset(alignment, group_offset_);
      group_offset_ = offset;
    } else if (last_->zero()) {
      offset = group_offset_;
    } else {
      alignment = bitfield_alignment(c);
      const Packed* last_bitfield = nullptr;
      if (last_->bitfield) {
        last_bitfield = last_;
        offset = last_->end_offset();
        consumed = org_.big_endian ? 8 - last_->bit_offset : (last_->bits + last_->bit_offset) % 8;
        if (consumed == 8 || consumed == 0) {
          consumed = 0;
          ++offset;
        }
      } else {
        offset = last_->offset + last_->length;
      }
      const int bytes = (c.bits + consumed + 7) / 8;
      int end = offset + bytes - 1;
      if (offset % alignment != 0 || bytes > c.base_size) {
        const int aligned_base = aligned_offset(alignment, offset) - alignment;
        if (end >= aligned_base + c.base_size) {
          offset = aligned_offset(alignment, offset + 1);
          end = offset + bytes - 1;
          consumed = 0;
        }
      }
      if (group_offset_ >= 0 && last_bitfield != nullptr && end >= group_offset_ + last_bitfield->base_size) group_offset_ = ms_ ? offset : -1;
    }
    // setBitFieldDataType: filled right to left on little-endian, left to right on big.
    const int bytes = (c.bits + consumed + 7) / 8;
    c.bit_offset = org_.big_endian ? bytes * 8 - c.bits - consumed : consumed;
    update(c, next_ordinal_, offset, bytes, alignment);
  }
  void update(Packed& c, int ordinal, int offset, int length, int alignment) {
    c.ordinal = ordinal;
    c.offset = offset;
    c.length = length;
    last_alignment_ = std::max(last_alignment_, alignment);
  }
  [[nodiscard]] int alignment_lcm(int all) const {
    if (last_alignment_ == 0) return last_alignment_;
    int alignment = last_alignment_;
    if (pack_ > 0 && alignment > pack_) alignment = pack_;
    return least_common_multiple(all, alignment);
  }

  int pack_;
  const compat::DataOrganization& org_;
  bool ms_;
  Packed* last_ = nullptr;
  int next_ordinal_ = 0, zero_alignment_ = 0, last_alignment_ = 0, group_offset_ = -1, default_alignment_ = 1;
};

/// BitFieldDBDataType.getId under the BITFIELD kind: the base's index and kind, the bits.
inline std::int64_t bitfield_id(std::int64_t base, int declared, int bits, int bit_offset) {
  const program::TypeKind kind = program::type_kind(base);
  const std::uint64_t base_kind = kind == program::TypeKind::Typedef ? 1 : kind == program::TypeKind::Enum ? 2 : 3;
  const int storage = bits == 0 ? 1 : (bits + bit_offset % 8 + 7) / 8, minimum = bits == 0 ? 1 : (bits + 7) / 8;
  const std::uint64_t field = (base_kind << 5) | (storage > minimum ? 0x10U : 0U);
  std::uint64_t index = static_cast<std::uint64_t>(base) & 0x00ffffffffffffffULL;
  std::uint64_t encoded = field;
  if (index >= 0xffffffffULL) {  // "index out of range": no base kind
    index = 0xffffffffULL;
    encoded &= 0x10U;
  }
  constexpr std::uint64_t kBitField = 9;  // DataTypeManagerDB.BITFIELD
  return static_cast<std::int64_t>((kBitField << 56) | (index << 24) | (encoded << 16) | (static_cast<std::uint64_t>(bit_offset) << 8) |
                                   static_cast<std::uint64_t>(declared));
}

/// The base a BITFIELD id names, as BitFieldDBDataType.getBitFieldDataType reads it: a typedef's or
/// enum's id, or a built-in's; none when the id names none (Java then takes int).
inline std::optional<std::int64_t> bitfield_base(std::int64_t id) {
  const auto v = static_cast<std::uint64_t>(id);
  const std::uint64_t kind = (v >> 21) & 3U;
  const std::uint64_t index = (v >> 24) & 0xffffffffULL;
  if (kind == 0 || index == 0xffffffffULL) return std::nullopt;
  if (kind == 3) return static_cast<std::int64_t>(index);
  const std::uint64_t table = kind == 1 ? static_cast<std::uint64_t>(program::TypeKind::Typedef) : static_cast<std::uint64_t>(program::TypeKind::Enum);
  return static_cast<std::int64_t>((table << 56) | index);
}

}  // namespace geryon::program::layout
