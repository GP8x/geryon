#pragma once

// DefaultCompositeMember.applyDataTypeMembers: a composite rebuilt from its members' offsets
// alone, overlapping members made unions and members after them structures inside them, bit-fields
// grouped into their storage, then packed if that keeps every member where it was.

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/type_maker.hh"

namespace geryon::analysis::pdb {

/// DefaultPdbUniversalMember: a member's name, type and offset.
struct PdbMember {
  std::string name;
  edit::DataTypePtr type;
  int offset = 0;
  bool zero_length_array = false;
  std::optional<std::string> comment;
};

/// PdbBitField's offset within its base type, by the bit-field type a PDB made: -1 for unknown.
using BitOffsets = std::map<const edit::DataType*, int>;

/// applyDataTypeMembers: false where a member couldn't be placed (the caller clears the
/// composite). `warn` gets what Java hands its error consumer.
[[nodiscard]] Result<bool> apply_data_type_members(edit::TypeMaker& maker, const edit::DataTypePtr& composite, bool packing_disabled, bool is_class,
                                                   int preferred_size, const std::vector<PdbMember>& members, BitOffsets& bit_offsets,
                                                   const std::function<void(const std::string&)>& warn);

/// new PdbBitField(base, bitSize, bitOffsetWithinBase): an InvalidDataTypeException
/// (Errc::Unsupported) for a size below one or an offset below -1.
[[nodiscard]] Result<edit::DataTypePtr> pdb_bitfield(edit::TypeMaker& maker, const edit::DataTypePtr& base, int bit_size, int bit_offset_within_base,
                                                     BitOffsets& bit_offsets);

}  // namespace geryon::analysis::pdb
