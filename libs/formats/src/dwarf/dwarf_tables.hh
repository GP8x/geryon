#pragma once

// The tables constants.cc holds, generated from Ghidra's enums.

#include <cstddef>
#include <iterator>
#include <string_view>

#include "geryon/formats/dwarf/dwarf.hh"
#include "geryon/formats/dwarf/expression.hh"

namespace geryon::formats::dwarf::tables {

using Class = AttributeClass;

struct TagEntry {
  Tag tag;
  std::string_view name;
};
struct AttributeEntry {
  Attribute attribute;
  std::string_view name;
  ClassSet classes;
};
/// A form, its size code (>= 0 bytes; -1 dynamic, -2 the unit's int size, -3 a LEB128) and classes.
struct FormEntry {
  Form form;
  std::string_view name;
  int size;
  ClassSet classes;
};

/// An expression opcode and its operands' types.
struct OpCodeEntry {
  OpCode op;
  std::string_view name;
  int count;
  Operand types[3];
};

extern const TagEntry kTags[];
extern const OpCodeEntry kOpCodes[];
extern const std::size_t kOpCodeCount;
extern const AttributeEntry kAttributes[];
extern const FormEntry kForms[];
extern const std::size_t kTagCount, kAttributeCount, kFormCount;

}  // namespace geryon::formats::dwarf::tables
