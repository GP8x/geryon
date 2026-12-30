#pragma once

// DWARF's lowest layer as Ghidra 12.2 reads it (ghidra.app.util.bin.format.dwarf): what the tags,
// attributes and forms are, length values, abbreviations, attribute values and how each form
// reads, and a DIE's attributes found without reading them (DebugInfoEntry.read).

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/dwarf/constants.hh"

namespace geryon::formats::dwarf {

/// DWARFException: what a DWARF reader throws for DWARF it can't take. It's an IOException in
/// Java, so whatever catches those catches it too.
class DwarfError : public JavaIoError {
 public:
  explicit DwarfError(const std::string& message) : JavaIoError("ghidra.app.util.bin.format.dwarf.DWARFException", message) {}
};
/// DWARFLineException: a line program that can't be run.
class DwarfLineError : public JavaIoError {
 public:
  explicit DwarfLineError(const std::string& message) : JavaIoError("ghidra.app.util.bin.format.dwarf.line.DWARFLineException", message) {}
};

/// DWARFAttributeClass.
enum class AttributeClass : std::uint8_t {
  address,
  addrptr,
  block,
  constant,
  exprloc,
  flag,
  lineptr,
  loclist,
  loclistsptr,
  macptr,
  reference,
  rnglist,
  rnglistsptr,
  string,
  stroffsetsptr,
};
using ClassSet = std::uint32_t;
[[nodiscard]] constexpr ClassSet bit(AttributeClass c) { return ClassSet{1} << static_cast<unsigned>(c); }

/// DWARFTag.of: DW_TAG_UNKNOWN for an id it doesn't know.
[[nodiscard]] Tag tag_of(int id);
/// DWARFTag.name(rawTagId): the enum's name, or "DW_TAG_??? <id> (0x<id>)" for an unknown one.
[[nodiscard]] std::string tag_name(Tag tag, int raw);
[[nodiscard]] bool is_type(Tag tag);
[[nodiscard]] bool is_named_type(Tag tag);
[[nodiscard]] bool is_namespace_container(Tag tag);
[[nodiscard]] bool is_structure_type(Tag tag);
[[nodiscard]] bool is_func_def_type(Tag tag);
/// getContainerTypeName: "struct", "class" ... "unknown".
[[nodiscard]] std::string_view container_type_name(Tag tag);

/// DWARFAttributeId.of: none for an id it doesn't know (where ids repeat, the last declared).
[[nodiscard]] std::optional<Attribute> attribute_of(int id);
[[nodiscard]] std::string_view attribute_name(Attribute attribute);
[[nodiscard]] ClassSet attribute_classes(Attribute attribute);

/// DWARFForm.of: none for an id it doesn't know.
[[nodiscard]] std::optional<Form> form_of(int id);
[[nodiscard]] std::string_view form_name(Form form);
[[nodiscard]] ClassSet form_classes(Form form);
/// DWARFForm.isClass: the form's only class is `c`.
[[nodiscard]] bool form_is_class(Form form, AttributeClass c);
inline constexpr int kMaxBlock4Size = 1024 * 1024;  ///< DWARFForm.MAX_BLOCK4_SIZE

/// DWARFLengthValue: a unit's or table's length, and whether it's 32- or 64-bit DWARF.
struct LengthValue {
  std::int64_t length = 0;
  int int_size = 4;
};
/// DWARFLengthValue.read: none where the rest of the section is zeros (the reader then at its end).
[[nodiscard]] std::optional<LengthValue> read_length(BinaryReader& reader, int default_pointer_size);

/// DWARFAttributeDef (DWARFAttributeId.AttrDef): an attribute of an abbreviation.
struct AttributeDef {
  std::optional<Attribute> id;  ///< none for an id Ghidra doesn't know
  int raw_id = 0;
  Form form = Form::DW_FORM_addr;
  std::int64_t implicit_value = 0;  ///< DW_FORM_implicit_const's

  /// getAttributeName: its name, or "DW_AT_???? <id> (0x<id>)".
  [[nodiscard]] std::string name() const;
};
/// DWARFAttributeDef.read: none at the end of the list (an id and form of 0).
[[nodiscard]] std::optional<AttributeDef> read_attribute_def(BinaryReader& reader);

/// DWARFAbbreviation.
struct Abbreviation {
  int code = 0;
  Tag tag = Tag::DW_TAG_UNKNOWN;
  int raw_tag = 0;
  bool has_children = false;
  std::vector<AttributeDef> attributes;

  /// findAttribute: the first of `id`, none if it has none.
  [[nodiscard]] const AttributeDef* find(Attribute id) const;
};
/// DWARFAbbreviation.read: none at the end of the table (a code of 0).
[[nodiscard]] std::optional<Abbreviation> read_abbreviation(BinaryReader& reader);
/// readAbbreviations: by code, a later one of a code taking its place.
[[nodiscard]] std::map<int, Abbreviation> read_abbreviations(BinaryReader& reader);

/// DWARFNumericAttribute (and DWARFIndirectAttribute, an index): a Scalar of `bits` bits.
struct NumericValue {
  int bits = 64;
  std::uint64_t raw = 0;  ///< masked to `bits`
  bool is_signed = true;
  bool ambiguous = false;  ///< isAmbiguousSignedness: a data form's
  bool indirect = false;   ///< an index into a table (DW_FORM_addrx and the like)

  NumericValue() = default;
  NumericValue(int bit_length, std::int64_t value, bool signed_value, bool ambiguous_sign = false);
  /// Scalar.getValue: sign-extended where signed.
  [[nodiscard]] std::int64_t value() const;
  [[nodiscard]] std::int64_t unsigned_value() const { return static_cast<std::int64_t>(raw); }
  [[nodiscard]] std::int64_t value_with_sign_hint(bool signed_hint) const;
  [[nodiscard]] bool high_bit() const;
  /// getUnsignedIntExact (getIndex for an indirect one): an int of 0 or more, else InvalidDataException.
  [[nodiscard]] std::int32_t unsigned_int_exact() const;
};
struct StringValue {
  std::string value;
};
struct BlobValue {
  std::vector<std::uint8_t> bytes;
};
struct BooleanValue {
  bool value = false;
};
/// DWARFMissingAttributeValue: what a value that couldn't be read is.
struct MissingValue {};
using AttributeValue = std::variant<MissingValue, NumericValue, StringValue, BlobValue, BooleanValue>;

/// What reading a form needs beyond the bytes (DWARFFormContext): the unit's sizes, and a string
/// form's text (DIEContainer.getString: by offset into .debug_str or .debug_line_str, or by index
/// through .debug_str_offsets).
struct FormContext {
  BinaryReader& reader;
  int pointer_size = 8;
  int int_size = 4;
  const AttributeDef& def;
  std::string_view charset = "UTF-8";  ///< DW_FORM_string's: DWARFImportOptions.getCharset
  std::function<std::string(Form form, std::int64_t offset_or_index)> string_of;
};
/// DWARFForm.getSize: how many bytes the value takes, the reader moved over what it had to read.
[[nodiscard]] std::int64_t form_size(Form form, const FormContext& context);
/// DWARFForm.readValue.
[[nodiscard]] AttributeValue read_value(Form form, const FormContext& context);

/// A DIE's place and its attributes' offsets from it (DebugInfoEntry.read); a terminator has no
/// abbreviation.
struct DieHeader {
  std::uint64_t offset = 0;
  const Abbreviation* abbreviation = nullptr;
  std::vector<int> attribute_offsets;
};
/// DebugInfoEntry.read: the abbreviation from `abbreviations` (the unit's), each attribute sized
/// and passed over. `unit_number` and `unit_start` say where for the missing abbreviation's error.
[[nodiscard]] DieHeader read_die_header(BinaryReader& reader, const std::map<int, Abbreviation>& abbreviations, int pointer_size, int int_size,
                                        int unit_number, std::uint64_t unit_start);

}  // namespace geryon::formats::dwarf
