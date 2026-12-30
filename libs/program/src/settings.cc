// Data type settings definitions, as Ghidra 12.2's settings definition classes are and as each data
// type returns them (getSettingsDefinitions, getTypeDefSettingsDefinitions).

#include "geryon/program/settings.hh"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <limits>

#include "geryon/compat/compat.hh"
#include "geryon/program/data_types.hh"

namespace geryon::program {

namespace {

using Kind = SettingDefinition::Kind;

std::vector<SettingChoice> choices(std::initializer_list<const char*> names) {
  std::vector<SettingChoice> out;
  std::int64_t i = 0;
  for (const char* n : names) out.push_back({n, i++});
  return out;
}

SettingDefinition mutability() {
  // MutabilitySettingsDefinition: out of range reads as normal and clears.
  SettingDefinition d;
  d.name = "Mutability";
  d.key = "mutability";
  d.description = "Selects the data mutability";
  d.choices = choices({"normal", "volatile", "constant", "writable"});
  d.clears_out_of_range = true;
  return d;
}

SettingDefinition format(std::int64_t initial) {
  // FormatSettingsDefinition (DEF_HEX, DEF_CHAR …): out of range reads as hex and clears.
  SettingDefinition d;
  d.name = "Format";
  d.key = "format";
  d.description = "Selects the display format";
  d.choices = choices({"hex", "decimal", "binary", "octal", "char"});
  d.default_value = initial;
  d.clears_out_of_range = true;
  return d;
}

SettingDefinition padding() {
  SettingDefinition d;
  d.name = "Padding";
  d.key = "padded";
  d.description = "Selects if the data is padded or not";
  d.choices = choices({"unpadded", "padded"});
  return d;
}

SettingDefinition endian() {
  SettingDefinition d;
  d.name = "Endian";
  d.key = "endian";
  d.description = "Selects the endianness of the data";
  d.choices = choices({"default", "little", "big"});
  return d;
}

SettingDefinition mnemonic() {
  // DataTypeMnemonicSettingsDefinition: assembly is the default, not the choice named "default".
  SettingDefinition d;
  d.name = "Mnemonic-style";
  d.key = "mnemonic";
  d.description = "Selects the data-type mnemonic style";
  d.choices = choices({"default", "assembly", "C"});
  d.default_value = 1;
  d.clears_out_of_range = true;
  return d;
}

SettingDefinition charset(std::string_view initial) {
  SettingDefinition d;
  d.name = "Charset";
  d.key = "charset";
  d.description = "Character set";
  d.kind = Kind::Charset;
  std::int64_t i = 0;
  for (const std::string& n : charset_names()) d.choices.push_back({n, i++});
  d.default_text = initial.empty() ? std::string("US-ASCII") : std::string(initial);
  return d;
}

SettingDefinition render() {
  SettingDefinition d;
  d.name = "Render non-ASCII Unicode";
  d.key = "renderUnicode";
  d.description = "Selects if the unicode string should render all characters or only alphanumeric characters";
  d.choices = choices({"all", "byte sequence", "escape sequence"});
  return d;
}

SettingDefinition translation() {
  SettingDefinition d;
  d.name = "Translation";
  d.key = "translated";
  d.description = "Selects the display of translated strings";
  d.choices = choices({"show original", "show translated"});
  return d;
}

SettingDefinition pointer_type(std::int64_t initial) {
  // PointerTypeSettingsDefinition: default (or a value it doesn't know) clears.
  SettingDefinition d;
  d.name = "Pointer Type";
  d.key = "ptr_type";
  d.description = "Specifies the pointer type which affects interpretation of offset";
  d.choices = choices({"default", "image-base-relative", "relative", "file-offset"});
  d.default_value = initial;
  d.clears = {0};
  d.clears_out_of_range = true;
  d.typedef_setting = true;
  return d;
}

SettingDefinition address_space() {
  SettingDefinition d;
  d.name = "Address Space";
  d.key = "addr_space_name";
  d.description = "Identifies the referenced address space name (case-sensitive; ignored if no match)";
  d.kind = Kind::Text;
  d.blank_clears = true;
  d.typedef_setting = true;
  return d;
}

SettingDefinition offset_mask() {
  // OffsetMaskSettingsDefinition: 0 is no mask, as -1 is; either clears.
  SettingDefinition d;
  d.name = "Offset Mask";
  d.key = "offset_mask";
  d.description = "Identifies bit-mask to be applied to a stored pointer offset prior to any shift";
  d.kind = Kind::Number;
  d.default_value = -1;
  d.allow_negative = false;
  d.hex = true;
  d.max = std::numeric_limits<std::uint64_t>::max();
  d.clears = {0, -1};
  d.typedef_setting = true;
  return d;
}

SettingDefinition offset_shift() {
  SettingDefinition d;
  d.name = "Offset Shift";
  d.key = "offset_shift";
  d.description = "Identifies bit-shift to be applied to a stored pointer offset (+left/-right)";
  d.kind = Kind::Number;
  d.max = 64;
  d.clears = {0};
  d.typedef_setting = true;
  return d;
}

SettingDefinition component_offset() {
  SettingDefinition d;
  d.name = "Component Offset";
  d.key = "component_offset";
  d.description = "Identifies a component offset to be applied to a pointer reference";
  d.kind = Kind::Number;
  d.max = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
  d.clears = {0};
  d.typedef_setting = true;
  return d;
}

SettingDefinition rgb(bool wide) {
  // RGB16EncodingSettingsDefinition and RGB32's: any int stored as given (their range checks are
  // always true), 0 too.
  SettingDefinition d;
  d.name = wide ? "RGB32 Encoding" : "RGB16 Encoding";
  d.key = wide ? "rgb32" : "rgb16";
  d.description = wide ? "Specifies a 32-bit RGB Color Encoding" : "Specifies a 16-bit RGB Color Encoding";
  d.choices = wide ? choices({"ARGB_8888", "RGBA_8888", "BGRA_8888", "ABGR_8888"}) : choices({"RGB_565", "RGB_555", "ARGB_1555"});
  d.typedef_setting = true;
  return d;
}

std::vector<SettingDefinition> pointer_typedef_settings() {
  // PointerDataType.getTypeDefSettingsDefinitions, in the order auto-names take them.
  return {pointer_type(0), address_space(), offset_mask(), offset_shift(), component_offset()};
}

bool is(const compat::BuiltinType& b, std::string_view simple) {
  constexpr std::string_view kPackage = "ghidra.program.model.data.";
  return b.class_name.size() == kPackage.size() + simple.size() && b.class_name.starts_with(kPackage) && b.class_name.ends_with(simple);
}

/// BuiltIn.getSettingsDefinitions (Mutability first, then the type's own) and
/// getTypeDefSettingsDefinitions.
void builtin_settings(const compat::BuiltinType& b, int length, std::vector<SettingDefinition>& out, std::vector<SettingDefinition>& typedefs) {
  out.push_back(mutability());
  const std::string_view repr = b.repr;
  const bool character = is(b, "CharDataType") || is(b, "SignedCharDataType") || is(b, "UnsignedCharDataType");
  if (character) {
    // CharDataType: Format as char; Charset only at a length of one.
    out.push_back(format(4));
    out.push_back(padding());
    out.push_back(endian());
    out.push_back(mnemonic());
    if (length == 1) out.push_back(charset(b.charset));
    out.push_back(render());
    out.push_back(translation());
    return;
  }
  if (is(b, "WideCharDataType") || is(b, "WideChar16DataType") || is(b, "WideChar32DataType")) {
    out.push_back(endian());
    out.push_back(render());
    out.push_back(translation());
    return;
  }
  if (is(b, "StringDataType") || is(b, "TerminatedStringDataType") || is(b, "PascalStringDataType") || is(b, "PascalString255DataType")) {
    out.push_back(translation());
    out.push_back(render());
    out.push_back(charset(b.charset));
    return;
  }
  if (is(b, "StringUTF8DataType") || is(b, "UnicodeDataType") || is(b, "TerminatedUnicodeDataType") || is(b, "Unicode32DataType") ||
      is(b, "TerminatedUnicode32DataType") || is(b, "PascalUnicodeDataType")) {
    out.push_back(translation());
    out.push_back(render());
    return;
  }
  if (is(b, "BooleanDataType")) return;
  if (repr == "AbstractIntegerDataType" || repr == "AbstractColorDataType") {
    out.push_back(format(b.format >= 0 && b.format <= 4 ? b.format : 0));
    out.push_back(padding());
    out.push_back(endian());
    out.push_back(mnemonic());
    if (is(b, "RGB16ColorDataType")) typedefs.push_back(rgb(false));
    if (is(b, "RGB32ColorDataType")) typedefs.push_back(rgb(true));
    return;
  }
  if (repr == "AbstractLeb128DataType") {
    out.push_back(format(0));
    return;
  }
  if (is(b, "IBO32DataType") || is(b, "IBO64DataType")) {
    out.push_back(pointer_type(1));  // IMAGE_BASE_RELATIVE
    return;
  }
  if (b.kind == "pointer") typedefs = pointer_typedef_settings();
}

/// getSettingsDefinitions and getTypeDefSettingsDefinitions of a type in the manager.
void settings_of(const DataTypeManager& types, std::int64_t id, std::vector<SettingDefinition>& out, std::vector<SettingDefinition>& typedefs, int depth) {
  if (depth > 64 || id == 0) return;  // DEFAULT: none
  if (const auto bits = types.bitfield(id)) {
    // BitFieldDataType: its base's, Endian taken out.
    std::vector<SettingDefinition> base, unused;
    if (bits->base) {
      settings_of(types, *bits->base, base, unused, depth + 1);
    } else {
      // IntegerDataType, the base it takes where its own can't be.
      for (const compat::BuiltinType& b : types.profile().builtins) {
        if (is(b, "IntegerDataType")) builtin_settings(b, types.organization().int_size, base, unused);
      }
    }
    for (SettingDefinition& d : base) {
      if (d.key != "endian") out.push_back(std::move(d));
    }
    return;
  }
  const DataTypeRecord* t = types.find(id);
  if (t == nullptr) return;
  switch (t->kind) {
    case TypeKind::Builtin:
      if (t->builtin != nullptr) builtin_settings(*t->builtin, types.length(id), out, typedefs);
      return;
    case TypeKind::Pointer:
      out.push_back(mutability());
      typedefs = pointer_typedef_settings();
      return;
    case TypeKind::Enum: out.push_back(mutability()); return;
    case TypeKind::Array: settings_of(types, t->target, out, typedefs, depth + 1); return;
    case TypeKind::Typedef: {
      // The base's, then the base's TypeDef ones; its own TypeDef ones the base's.
      std::vector<SettingDefinition> base, base_typedefs;
      settings_of(types, t->target, base, base_typedefs, depth + 1);
      out = std::move(base);
      for (const SettingDefinition& d : base_typedefs) out.push_back(d);
      typedefs = std::move(base_typedefs);
      return;
    }
    default: return;
  }
}

}  // namespace

std::int64_t SettingDefinition::read(std::optional<std::int64_t> stored) const {
  if (!stored) return default_value;
  if (kind == Kind::Choice && (*stored < 0 || *stored >= static_cast<std::int64_t>(choices.size()))) {
    // Each class's own rule: Format reads hex, Mnemonic assembly, the rest their default.
    if (key == "format") return 0;
    if (key == "padded") return 1;  // isPadded: anything not 0
    return default_value;
  }
  return *stored;
}

std::optional<std::int64_t> SettingDefinition::stored(std::int64_t value) const {
  if (std::ranges::find(clears, value) != clears.end()) return std::nullopt;
  if (kind == Kind::Choice && clears_out_of_range && (value < 0 || value >= static_cast<std::int64_t>(choices.size()))) return std::nullopt;
  return value;
}

std::string SettingDefinition::value_text(std::int64_t value) const {
  if (kind == Kind::Choice || kind == Kind::Charset) {
    return value >= 0 && value < static_cast<std::int64_t>(choices.size()) ? choices[static_cast<std::size_t>(value)].name : std::to_string(value);
  }
  // NumberSettingsDefinition: "0x<unsigned hex>" where negatives aren't allowed, else "[-]0x<hex>".
  char buf[32];
  if (!allow_negative) {
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(value));
  } else {
    const std::uint64_t magnitude = value < 0 ? ~static_cast<std::uint64_t>(value) + 1 : static_cast<std::uint64_t>(value);
    std::snprintf(buf, sizeof buf, "%s0x%llx", value < 0 ? "-" : "", static_cast<unsigned long long>(magnitude));
  }
  return buf;
}

const std::vector<std::string>& charset_names() {
  static const std::vector<std::string> names = [] {
    std::vector<std::string> out = {"US-ASCII", "UTF-8", "UTF-16", "UTF-16BE", "UTF-16LE", "UTF-32", "UTF-32BE", "UTF-32LE", "ISO-8859-1"};
    std::vector<std::string> legacy = {"windows-1250", "windows-1251", "windows-1252", "windows-1253", "windows-1254", "windows-1255", "windows-1256",
                                       "windows-1257", "windows-1258", "ISO-8859-2",   "ISO-8859-3",   "ISO-8859-4",   "ISO-8859-5",   "ISO-8859-6",
                                       "ISO-8859-7",   "ISO-8859-8",   "ISO-8859-9",   "ISO-8859-13",  "ISO-8859-15",  "Shift_JIS",    "EUC-JP",
                                       "GBK",          "GB18030",      "Big5",         "EUC-KR",       "KOI8-R",       "IBM437",       "IBM850"};
    // Sorted ignoring case, as getCharsetNames sorts the rest.
    std::ranges::sort(legacy, [](const std::string& a, const std::string& b) {
      return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end(),
                                          [](char x, char y) { return std::tolower(static_cast<unsigned char>(x)) < std::tolower(static_cast<unsigned char>(y)); });
    });
    out.insert(out.end(), legacy.begin(), legacy.end());
    return out;
  }();
  return names;
}

std::vector<SettingDefinition> settings_definitions(const DataTypeManager& types, std::int64_t id) {
  std::vector<SettingDefinition> out, typedefs;
  settings_of(types, id, out, typedefs, 0);
  return out;
}

std::vector<SettingDefinition> instance_settings_definitions(const DataTypeManager& types, std::int64_t id) {
  // getAllowedDataInstanceSettingsDefinitions: the TypeDef ones taken out.
  std::vector<SettingDefinition> out = settings_definitions(types, id);
  std::erase_if(out, [](const SettingDefinition& d) { return d.typedef_setting; });
  return out;
}

std::vector<SettingDefinition> typedef_settings_definitions(const DataTypeManager& types, std::int64_t id) {
  std::vector<SettingDefinition> out = settings_definitions(types, id);
  std::erase_if(out, [](const SettingDefinition& d) { return !d.typedef_setting; });
  return out;
}

std::optional<SettingDefinition> setting_definition(std::string_view key) {
  for (SettingDefinition d : {mutability(), format(0), padding(), endian(), mnemonic(), charset({}), render(), translation(), pointer_type(0), address_space(),
                              offset_mask(), offset_shift(), component_offset(), rgb(false), rgb(true)}) {
    if (d.key == key) return d;
  }
  return std::nullopt;
}

}  // namespace geryon::program
