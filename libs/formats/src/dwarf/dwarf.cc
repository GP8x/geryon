// DWARF's lowest layer: the constants' lookups, length values, abbreviations, attribute values
// and forms, as DWARFTag, DWARFAttributeId, DWARFForm, DWARFAbbreviation and DebugInfoEntry read
// them.

#include "geryon/formats/dwarf/dwarf.hh"

#include <cstdio>
#include <unordered_map>

#include "dwarf_tables.hh"

namespace geryon::formats::dwarf {

namespace {

constexpr int kDynamic = -1, kIntSize = -2, kLeb128 = -3;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

template <class Map, class Entry, class Key>
Map index_of(const Entry* entries, std::size_t count, Key Entry::*key) {
  Map out;
  for (std::size_t i = 0; i < count; ++i) out[static_cast<int>(entries[i].*key)] = &entries[i];  // a later id takes its place
  return out;
}

const std::unordered_map<int, const tables::TagEntry*>& tags() {
  static const auto kMap = index_of<std::unordered_map<int, const tables::TagEntry*>>(tables::kTags, tables::kTagCount, &tables::TagEntry::tag);
  return kMap;
}
const std::unordered_map<int, const tables::AttributeEntry*>& attributes() {
  static const auto kMap =
      index_of<std::unordered_map<int, const tables::AttributeEntry*>>(tables::kAttributes, tables::kAttributeCount, &tables::AttributeEntry::attribute);
  return kMap;
}
const std::unordered_map<int, const tables::FormEntry*>& forms() {
  static const auto kMap = index_of<std::unordered_map<int, const tables::FormEntry*>>(tables::kForms, tables::kFormCount, &tables::FormEntry::form);
  return kMap;
}

const tables::FormEntry& form_entry(Form form) { return *forms().at(static_cast<int>(form)); }

}  // namespace

// --- Constants ---------------------------------------------------------------------------------

Tag tag_of(int id) {
  const auto it = tags().find(id);
  return it != tags().end() ? it->second->tag : Tag::DW_TAG_UNKNOWN;
}

std::string tag_name(Tag tag, int raw) {
  if (tag == Tag::DW_TAG_UNKNOWN) return "DW_TAG_??? " + std::to_string(raw) + " (0x" + hex(static_cast<std::uint32_t>(raw)) + ")";
  return std::string(tags().at(static_cast<int>(tag))->name);
}

bool is_type(Tag tag) {
  switch (tag) {
    case Tag::DW_TAG_base_type:
    case Tag::DW_TAG_array_type:
    case Tag::DW_TAG_typedef:
    case Tag::DW_TAG_class_type:
    case Tag::DW_TAG_interface_type:
    case Tag::DW_TAG_structure_type:
    case Tag::DW_TAG_union_type:
    case Tag::DW_TAG_enumeration_type:
    case Tag::DW_TAG_pointer_type:
    case Tag::DW_TAG_reference_type:
    case Tag::DW_TAG_rvalue_reference_type:
    case Tag::DW_TAG_const_type:
    case Tag::DW_TAG_volatile_type:
    case Tag::DW_TAG_ptr_to_member_type:
    case Tag::DW_TAG_unspecified_type:
    case Tag::DW_TAG_subroutine_type: return true;
    default: return false;
  }
}

bool is_named_type(Tag tag) {
  switch (tag) {
    case Tag::DW_TAG_base_type:
    case Tag::DW_TAG_typedef:
    case Tag::DW_TAG_namespace:
    case Tag::DW_TAG_subprogram:
    case Tag::DW_TAG_class_type:
    case Tag::DW_TAG_interface_type:
    case Tag::DW_TAG_structure_type:
    case Tag::DW_TAG_union_type:
    case Tag::DW_TAG_enumeration_type:
    case Tag::DW_TAG_subroutine_type:
    case Tag::DW_TAG_unspecified_type: return true;
    default: return false;
  }
}

bool is_namespace_container(Tag tag) {
  switch (tag) {
    case Tag::DW_TAG_namespace:
    case Tag::DW_TAG_subprogram:
    case Tag::DW_TAG_lexical_block:
    case Tag::DW_TAG_class_type:
    case Tag::DW_TAG_interface_type:
    case Tag::DW_TAG_structure_type:
    case Tag::DW_TAG_union_type:
    case Tag::DW_TAG_enumeration_type: return true;
    default: return false;
  }
}

bool is_structure_type(Tag tag) {
  return tag == Tag::DW_TAG_class_type || tag == Tag::DW_TAG_interface_type || tag == Tag::DW_TAG_structure_type || tag == Tag::DW_TAG_union_type;
}

bool is_func_def_type(Tag tag) { return tag == Tag::DW_TAG_subprogram || tag == Tag::DW_TAG_subroutine_type; }

std::string_view container_type_name(Tag tag) {
  switch (tag) {
    case Tag::DW_TAG_structure_type: return "struct";
    case Tag::DW_TAG_class_type: return "class";
    case Tag::DW_TAG_enumeration_type: return "enum";
    case Tag::DW_TAG_union_type: return "union";
    case Tag::DW_TAG_lexical_block: return "lexical_block";
    case Tag::DW_TAG_subprogram: return "subprogram";
    case Tag::DW_TAG_subroutine_type: return "subr";
    case Tag::DW_TAG_variable: return "var";
    default: return "unknown";
  }
}

std::optional<Attribute> attribute_of(int id) {
  const auto it = attributes().find(id);
  if (it == attributes().end()) return std::nullopt;
  return it->second->attribute;
}

std::string_view attribute_name(Attribute attribute) { return attributes().at(static_cast<int>(attribute))->name; }
ClassSet attribute_classes(Attribute attribute) { return attributes().at(static_cast<int>(attribute))->classes; }

std::optional<Form> form_of(int id) {
  const auto it = forms().find(id);
  if (it == forms().end()) return std::nullopt;
  return it->second->form;
}

std::string_view form_name(Form form) { return form_entry(form).name; }
ClassSet form_classes(Form form) { return form_entry(form).classes; }
bool form_is_class(Form form, AttributeClass c) { return form_classes(form) == bit(c); }

// --- Lengths, attribute definitions, abbreviations --------------------------------------------

std::optional<LengthValue> read_length(BinaryReader& reader, int default_pointer_size) {
  const std::uint64_t start = reader.index();
  LengthValue out;
  out.length = reader.next_u32();
  if (out.length == 0xffff'ffffLL) {
    out.length = reader.next_s64();
    out.int_size = 8;
  } else if (out.length >= 0xffff'fff0LL) {
    throw IoError("Reserved DWARF length value: " + hex(static_cast<std::uint64_t>(out.length)) + ". Unknown extension.");
  } else if (out.length == 0) {
    // isAllZerosUntilEOF.
    bool zeros = true;
    for (std::uint64_t at = reader.index(); zeros && reader.valid_index(at); ++at) zeros = reader.u8(at) == 0;
    if (zeros) {
      reader.set_index(reader.length());
      return std::nullopt;
    }
    if (!reader.little_endian() && default_pointer_size == 8) {
      out.length = reader.next_u32();
      out.int_size = 8;
    }
    if (out.length == 0) throw IoError("Invalid DWARF length 0 at 0x" + hex(start));
  }
  return out;
}

std::string AttributeDef::name() const {
  if (id) return std::string(attribute_name(*id));
  return "DW_AT_???? " + std::to_string(raw_id) + " (0x" + hex(static_cast<std::uint32_t>(raw_id)) + ")";
}

std::optional<AttributeDef> read_attribute_def(BinaryReader& reader) {
  const int attribute = reader.next_unsigned_var_int_exact(false);
  const int form = reader.next_unsigned_var_int_exact(false);
  if (attribute == 0 && form == 0) return std::nullopt;
  const auto f = form_of(form);
  if (!f) throw IoError("Unknown DWARFForm " + std::to_string(form) + " (0x" + hex(static_cast<std::uint32_t>(form)) + ")");
  AttributeDef out;
  out.id = attribute_of(attribute);
  out.raw_id = attribute;
  out.form = *f;
  if (*f == Form::DW_FORM_implicit_const) out.implicit_value = reader.next_leb128(true);
  return out;
}

const AttributeDef* Abbreviation::find(Attribute id) const {
  for (const AttributeDef& a : attributes) {
    if (a.id == id) return &a;
  }
  return nullptr;
}

std::optional<Abbreviation> read_abbreviation(BinaryReader& reader) {
  const int code = reader.next_unsigned_var_int_exact(false);
  if (code == 0) return std::nullopt;
  Abbreviation out;
  out.code = code;
  out.raw_tag = reader.next_unsigned_var_int_exact(false);
  out.tag = tag_of(out.raw_tag);
  out.has_children = reader.next_s8() == 1;  // DW_CHILDREN_yes
  // (warnIfMismatchedForms only logs.)
  while (auto def = read_attribute_def(reader)) out.attributes.push_back(std::move(*def));
  return out;
}

std::map<int, Abbreviation> read_abbreviations(BinaryReader& reader) {
  std::map<int, Abbreviation> out;
  while (auto a = read_abbreviation(reader)) {
    const int code = a->code;
    out.insert_or_assign(code, std::move(*a));
  }
  return out;
}

// --- Values ------------------------------------------------------------------------------------

NumericValue::NumericValue(int bit_length, std::int64_t value, bool signed_value, bool ambiguous_sign)
    : bits(bit_length), is_signed(signed_value), ambiguous(ambiguous_sign) {
  const std::uint64_t mask = bits >= 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << bits) - 1;
  raw = static_cast<std::uint64_t>(value) & mask;
}

std::int64_t NumericValue::value_with_sign_hint(bool signed_hint) const {
  // Scalar.getValue(signed).
  if (!signed_hint || bits >= 64 || bits <= 0) return static_cast<std::int64_t>(raw);
  const std::uint64_t sign = std::uint64_t{1} << (bits - 1);
  return static_cast<std::int64_t>((raw ^ sign) - sign);
}

std::int64_t NumericValue::value() const { return value_with_sign_hint(is_signed); }
bool NumericValue::high_bit() const { return bits > 0 && ((raw >> (bits - 1)) & 1) != 0; }

std::int32_t NumericValue::unsigned_int_exact() const {
  const auto x = static_cast<std::int64_t>(raw);
  if (x < 0 || x > INT32_MAX) {
    // The message formats the value with %d twice (its "[0x%d]" is Java's).
    throw JavaIoError("ghidra.app.util.bin.InvalidDataException",
                      "Value out of range for positive java 32 bit unsigned int: " + std::to_string(x) + " [0x" + std::to_string(x) + "]");
  }
  return static_cast<std::int32_t>(x);
}

// --- Forms ------------------------------------------------------------------------------------

std::int64_t form_size(Form form, const FormContext& c) {
  BinaryReader& r = c.reader;
  switch (form) {
    case Form::DW_FORM_addr: return c.pointer_size;
    case Form::DW_FORM_block2: return 2 + static_cast<std::int64_t>(r.next_u16());
    case Form::DW_FORM_block4: {
      // readNextUnsignedIntExact.
      const std::uint32_t n = r.next_u32();
      if (n > static_cast<std::uint32_t>(INT32_MAX)) {
        throw JavaIoError("ghidra.app.util.bin.InvalidDataException", "Value out of range for positive java 32 bit unsigned int: " + std::to_string(n));
      }
      return 4 + static_cast<std::int64_t>(n);
    }
    case Form::DW_FORM_string: {
      const std::uint64_t start = r.index();
      (void)r.next_string_in(c.charset);
      return static_cast<std::int64_t>(r.index() - start);
    }
    case Form::DW_FORM_block:
    case Form::DW_FORM_exprloc: {
      // LEB128Info.unsigned: its length plus its value (asUInt32 for a block, asInt32 for exprloc).
      const std::uint64_t start = r.index();
      const std::int64_t n = r.next_leb128(false);
      const std::int64_t length = static_cast<std::int64_t>(r.index() - start);
      if (form == Form::DW_FORM_block) {
        // asUInt32: ensureInt32u.
        if (n < 0 || n > INT32_MAX) {
          throw JavaIoError("ghidra.app.util.bin.InvalidDataException",
                            "Value out of range for positive java 32 bit unsigned int: " + std::to_string(static_cast<std::uint64_t>(n)));
        }
        return length + n;
      }
      if (n < INT32_MIN || n > INT32_MAX) throw JavaIoError("ghidra.app.util.bin.InvalidDataException", "Value out of range for java 32 bit signed int: " + std::to_string(n));
      return length + n;
    }
    case Form::DW_FORM_block1: return 1 + static_cast<std::int64_t>(r.next_u8());
    case Form::DW_FORM_indirect: {
      const std::uint64_t start = r.index();
      const int id = r.next_unsigned_var_int_exact(false);
      const std::int64_t first = static_cast<std::int64_t>(r.index() - start);
      const auto indirect = form_of(id);
      if (!indirect) throw IoError("Unknown DWARFForm " + std::to_string(id));  // a NullPointerException in Java
      AttributeDef def = c.def;
      def.form = *indirect;
      FormContext inner{r, c.pointer_size, c.int_size, def, c.charset, c.string_of};
      return first + form_size(*indirect, inner);
    }
    default: break;
  }
  const int size = form_entry(form).size;
  switch (size) {
    case kIntSize: return c.int_size;
    case kLeb128: {
      // LEB128.getLength: up to MAX_SUPPORTED_LENGTH bytes, -1 where it doesn't end within them.
      int length = 0;
      while (r.valid_index(r.index()) && length < 10) {
        const std::uint8_t b = r.next_u8();
        ++length;
        if ((b & 0x80) == 0) return length;
      }
      return -1;
    }
    case kDynamic: throw IoError("Unimplemented size for " + std::string(form_name(form)));
    default: return size;
  }
}

AttributeValue read_value(Form form, const FormContext& c) {
  BinaryReader& r = c.reader;
  const auto string_value = [&](std::int64_t offset_or_index) { return StringValue{c.string_of ? c.string_of(form, offset_or_index) : std::string()}; };
  const auto blob = [&](std::int64_t n) {
    BlobValue b;
    for (const std::byte x : r.next_bytes(static_cast<std::uint64_t>(n))) b.bytes.push_back(static_cast<std::uint8_t>(x));
    return b;
  };
  const auto indirect = [](std::int64_t index) {
    NumericValue v(64, index, true);
    v.indirect = true;
    return v;
  };
  switch (form) {
    case Form::DW_FORM_addr: return NumericValue(c.pointer_size * 8, static_cast<std::int64_t>(r.next_value(c.pointer_size)), false);
    case Form::DW_FORM_block2: return blob(r.next_u16());
    case Form::DW_FORM_block4: {
      const std::uint32_t n = r.next_u32();
      if (n > static_cast<std::uint32_t>(INT32_MAX)) {
        throw JavaIoError("ghidra.app.util.bin.InvalidDataException", "Value out of range for positive java 32 bit unsigned int: " + std::to_string(n));
      }
      if (n > static_cast<std::uint32_t>(kMaxBlock4Size)) throw IoError("Invalid/bad dw_form_block4 size: " + std::to_string(n));
      return blob(n);
    }
    case Form::DW_FORM_string: return StringValue{r.next_string_in(c.charset)};
    case Form::DW_FORM_block:
    case Form::DW_FORM_exprloc: {
      const int n = r.next_unsigned_var_int_exact(false);
      if (n > kMaxBlock4Size) throw IoError(std::string(form == Form::DW_FORM_block ? "Invalid/bad dw_form_block size: " : "Invalid/bad dw_form_exprloc size: ") + std::to_string(n));
      return blob(n);
    }
    case Form::DW_FORM_block1: return blob(r.next_u8());
    case Form::DW_FORM_flag: return BooleanValue{r.next_s8() != 0};
    case Form::DW_FORM_flag_present: return BooleanValue{true};
    case Form::DW_FORM_sdata: return NumericValue(64, r.next_leb128(true), true);
    case Form::DW_FORM_udata: return NumericValue(64, r.next_leb128(false), false);
    case Form::DW_FORM_data1:
    case Form::DW_FORM_data2:
    case Form::DW_FORM_data4:
    case Form::DW_FORM_data8: {
      const int size = form_entry(form).size;
      return NumericValue(size * 8, static_cast<std::int64_t>(r.next_value(size)), true, true);
    }
    case Form::DW_FORM_data16: return blob(16);
    case Form::DW_FORM_ref1:
    case Form::DW_FORM_ref2:
    case Form::DW_FORM_ref4:
    case Form::DW_FORM_ref8: {
      const int size = form_entry(form).size;
      return NumericValue(size * 8, static_cast<std::int64_t>(r.next_value(size)), false);
    }
    case Form::DW_FORM_ref_addr:
    case Form::DW_FORM_gnu_ref_alt: return NumericValue(c.int_size * 8, static_cast<std::int64_t>(r.next_value(c.int_size)), false);
    case Form::DW_FORM_ref_udata: return NumericValue(64, r.next_leb128(false), false);
    case Form::DW_FORM_sec_offset: return NumericValue(c.int_size * 8, static_cast<std::int64_t>(r.next_value(c.int_size)), false);
    case Form::DW_FORM_implicit_const: return NumericValue(64, c.def.implicit_value, true);
    case Form::DW_FORM_loclistx:
    case Form::DW_FORM_rnglistx: return indirect(r.next_leb128(false));
    case Form::DW_FORM_addrx1:
    case Form::DW_FORM_addrx2:
    case Form::DW_FORM_addrx3:
    case Form::DW_FORM_addrx4: return indirect(static_cast<std::int64_t>(r.next_value(form_entry(form).size)));
    case Form::DW_FORM_addrx:
    case Form::DW_FORM_gnu_addr_index: return indirect(r.next_unsigned_var_int_exact(false));
    case Form::DW_FORM_strx1:
    case Form::DW_FORM_strx2:
    case Form::DW_FORM_strx3:
    case Form::DW_FORM_strx4: return string_value(static_cast<std::int64_t>(r.next_value(form_entry(form).size)));
    case Form::DW_FORM_strp:
    case Form::DW_FORM_line_strp:
    case Form::DW_FORM_gnu_strp_alt: return string_value(static_cast<std::int64_t>(r.next_value(c.int_size)));
    case Form::DW_FORM_strx:
    case Form::DW_FORM_gnu_str_index: return string_value(r.next_unsigned_var_int_exact(false));
    case Form::DW_FORM_indirect: {
      const int id = r.next_unsigned_var_int_exact(false);
      const auto inner_form = form_of(id);
      if (!inner_form) throw IoError("Unknown DWARFForm " + std::to_string(id));  // a NullPointerException in Java
      AttributeDef def = c.def;
      def.form = *inner_form;
      FormContext inner{r, c.pointer_size, c.int_size, def, c.charset, c.string_of};
      return read_value(*inner_form, inner);
    }
    default: break;
  }
  // DW_FORM_ref_sup4, strp_sup, ref_sig8, ref_sup8: IllegalArgumentException, which reading a
  // DIE's value doesn't catch.
  throw std::invalid_argument("Unsupported DWARF Form: " + std::string(form_name(form)));
}

// --- DIEs ---------------------------------------------------------------------------------------

DieHeader read_die_header(BinaryReader& reader, const std::map<int, Abbreviation>& abbreviations, int pointer_size, int int_size, int unit_number,
                          std::uint64_t unit_start) {
  DieHeader out;
  out.offset = reader.index();
  const int code = reader.next_unsigned_var_int_exact(false);
  if (code == 0) return out;
  const auto it = abbreviations.find(code);
  if (it == abbreviations.end()) {
    throw IoError("Abbreviation code " + std::to_string(code) + " not found in compunit " + std::to_string(unit_number) + " at 0x" + hex(unit_start));
  }
  out.abbreviation = &it->second;
  std::int64_t at = static_cast<std::int64_t>(reader.index() - out.offset);
  for (const AttributeDef& def : it->second.attributes) {
    out.attribute_offsets.push_back(static_cast<int>(at));
    FormContext context{reader, pointer_size, int_size, def, "UTF-8", {}};
    const std::int64_t size = form_size(def.form, context);
    if (size < 0 || size > INT32_MAX) throw IoError("Invalid attribute value size");
    at += size;
    reader.set_index(out.offset + static_cast<std::uint64_t>(at));
  }
  return out;
}

}  // namespace geryon::formats::dwarf
