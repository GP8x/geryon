#include "type_encoder.hh"

#include <algorithm>
#include <cstdio>

#include "geryon/decomp/specs.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/prototype.hh"

namespace geryon::decomp {

namespace {

using program::DataTypeRecord;
using program::TypeKind;

constexpr std::uint64_t kDefaultId = 0xC000000000000000ULL;  // PcodeDataTypeManager's "undefined"


}  // namespace

TypeEncoder::TypeEncoder(const compat::Profile& profile, const program::DataTypeManager& types, const program::FunctionManager& functions, bool java)
    : profile_(profile), java_(java), types_(types), functions_(functions) {
  for (const DataTypeRecord& t : types_.all()) {
    if (t.kind == TypeKind::Builtin) builtin_ids_.emplace(decompiler_id(t.name), t.id);
  }
}

std::string_view TypeEncoder::shown_name(std::string_view name) const { return java_ ? java_type_name(name) : name; }

std::uint64_t TypeEncoder::decompiler_id(std::string_view name) const { return name == "undefined" ? kDefaultId : core_type_id(profile_, name); }

std::string_view TypeEncoder::java_class(const DataTypeRecord& t) const {
  if (t.builtin == nullptr) return {};
  std::string_view name = t.builtin->class_name;
  name.remove_prefix(name.rfind('.') + 1);
  return name;
}

void TypeEncoder::name_id(Encoder& e, const DataTypeRecord& t) const {
  e.string("name", t.kind == TypeKind::Builtin ? shown_name(t.name) : std::string_view(t.name));
  e.unsigned_integer("id", t.kind == TypeKind::Builtin ? decompiler_id(t.name) : static_cast<std::uint64_t>(t.id));
}

void TypeEncoder::core_reference(Encoder& e, std::string_view name) const {
  e.open("typeref");
  e.string("name", shown_name(name));
  e.unsigned_integer("id", decompiler_id(name));
  e.close("typeref");
}

void TypeEncoder::character_reference(Encoder& e, int size) const {
  const compat::DataOrganization& org = types_.organization();
  if (size == org.char_size) {
    core_reference(e, "char");
  } else if (size == org.wchar_size) {
    core_reference(e, "wchar_t");
  } else if (size == 2) {
    core_reference(e, "wchar16");
  } else if (size == 4) {
    core_reference(e, "wchar32");
  } else {
    core_reference(e, "byte");
  }
}

int TypeEncoder::length(const program::VarType& type) const {
  switch (type.kind) {
    case program::VarType::Kind::Stored: return types_.length(type.id);
    case program::VarType::Kind::Undefined: return type.size;
    case program::VarType::Kind::Void: return 0;
    case program::VarType::Kind::Pointer: return type.size != 0 ? type.size : types_.organization().pointer_size;
    case program::VarType::Kind::Placeholder: return 0;
  }
  return 0;
}

bool TypeEncoder::is_undefined(const program::VarType& type) const {
  if (type.kind == program::VarType::Kind::Undefined) return true;
  if (type.kind != program::VarType::Kind::Stored) return false;
  if (type.id == 0) return true;
  const DataTypeRecord* t = types_.find(type.id);
  if (t == nullptr) return false;
  const auto undefined_class = [&](const DataTypeRecord& r) {
    const std::string_view name = java_class(r);
    return r.kind == TypeKind::Builtin && (name == "DefaultDataType" || (name.starts_with("Undefined") && name.ends_with("DataType")));
  };
  if (undefined_class(*t)) return true;
  if (t->kind != TypeKind::Array) return false;
  if (t->target == 0) return true;
  const DataTypeRecord* base = types_.find(t->target);
  return base != nullptr && undefined_class(*base);
}

bool TypeEncoder::is_float(const program::VarType& type) const {
  if (type.kind != program::VarType::Kind::Stored) return false;
  const DataTypeRecord* t = types_.find(type.id);
  return t != nullptr && t->builtin != nullptr && t->builtin->repr == "AbstractFloatDataType";
}

int TypeEncoder::char_size(std::uint64_t id) const {
  const compat::DataOrganization& org = types_.organization();
  if (id == decompiler_id("wchar_t")) return org.wchar_size;
  if (id == decompiler_id("wchar16")) return 2;
  if (id == decompiler_id("wchar32")) return 4;
  auto stored = static_cast<std::int64_t>(id);
  if (auto it = builtin_ids_.find(id); it != builtin_ids_.end()) stored = it->second;
  const DataTypeRecord* t = stored > 0 ? types_.find(stored) : nullptr;
  if (t == nullptr) return 1;
  if (t->kind == TypeKind::Array) return types_.length(t->target);
  return types_.length(stored);
}

void TypeEncoder::reference(Encoder& e, const program::VarType& type, int size) const {
  if (referenced_ != nullptr && type.kind == program::VarType::Kind::Stored) referenced_->insert(type.id);
  switch (type.kind) {
    case program::VarType::Kind::Stored:
      reference(e, type.id, size);
      return;
    case program::VarType::Kind::Undefined:
      if (type.size >= 1 && type.size <= 8) {
        core_reference(e, "undefined" + std::to_string(type.size));
      } else {
        // An undefined1 array.
        e.open("type");
        e.string("name", "");
        e.string("metatype", "array");
        e.signed_integer("size", size);
        e.signed_integer("arraysize", size);
        core_reference(e, "undefined1");
        e.close("type");
      }
      return;
    case program::VarType::Kind::Void:
      e.open("void");
      e.close("void");
      return;
    case program::VarType::Kind::Pointer: {
      e.open("type");
      e.string("name", "");
      e.string("metatype", "ptr");
      e.signed_integer("size", length(type));
      if (type.target != nullptr) {
        reference(e, *type.target, length(*type.target));
      } else {
        core_reference(e, "undefined");
      }
      e.close("type");
      return;
    }
    case program::VarType::Kind::Placeholder:
      // A class with nothing known of it: an empty structure of its name.
      e.open("type");
      e.string("name", type.name);
      e.unsigned_integer("id", core_type_id(profile_, type.category + "/" + type.name));
      e.string("metatype", "struct");
      e.signed_integer("size", 1);
      e.signed_integer("alignment", 1);
      e.close("type");
      return;
  }
}

void TypeEncoder::placeholder(Encoder& e, std::int64_t id) const {
  const DataTypeRecord* t = types_.find(id);
  if (t == nullptr || t->kind != TypeKind::Composite) return;
  e.open("type");
  name_id(e, *t);
  e.string("metatype", t->is_union ? "union" : "struct");
  e.signed_integer("size", types_.length(id));
  e.signed_integer("alignment", types_.alignment(id));
  e.boolean("incomplete", true);
  e.close("type");
}

void TypeEncoder::reference(Encoder& e, std::int64_t id, int size) const {
  if (referenced_ != nullptr) referenced_->insert(id);
  if (id == 0) {  // DataType.DEFAULT
    e.open("typeref");
    e.string("name", "undefined");
    e.unsigned_integer("id", kDefaultId);
    e.close("typeref");
    return;
  }
  const DataTypeRecord* t = types_.find(id);
  if (t == nullptr) {
    full(e, id, size);
    return;
  }
  const std::string_view repr = t->builtin != nullptr ? t->builtin->repr : std::string_view{};
  if (t->kind == TypeKind::Pointer || t->kind == TypeKind::Array || repr == "AbstractIntegerDataType" || java_class(*t) == "VoidDataType") {
    full(e, id, size);
    return;
  }
  if (t->kind != TypeKind::FunctionDef && types_.length(id) <= 0) {
    full(e, id, size);
    return;
  }
  e.open("typeref");
  name_id(e, *t);
  if (t->kind == TypeKind::FunctionDef) e.signed_integer("size", 1);
  e.close("typeref");
}

void TypeEncoder::full(Encoder& e, std::int64_t id, int size) const {
  const DataTypeRecord* t = types_.find(id);
  if (t == nullptr) {
    e.open("void");
    e.close("void");
    return;
  }
  switch (t->kind) {
    case TypeKind::Typedef: type_def(e, *t, size); break;
    case TypeKind::Pointer: pointer(e, *t, size); break;
    case TypeKind::Array: array(e, *t, size); break;
    case TypeKind::Composite:
      if (t->is_union) {
        onion(e, *t);
      } else {
        structure(e, *t);
      }
      break;
    case TypeKind::Enum: enumeration(e, *t); break;
    case TypeKind::FunctionDef: function_definition(e, *t); break;
    case TypeKind::Builtin: builtin(e, *t, size); break;
    default: opaque(e, *t, size); break;
  }
}

bool TypeEncoder::by_id(Encoder& e, std::string_view /*name*/, std::int64_t id) const {
  const auto unsigned_id = static_cast<std::uint64_t>(id);
  if (id > 0) {
    if (types_.find(id) == nullptr) return false;
    full(e, id, types_.length(id));
    return true;
  }
  if (unsigned_id == kDefaultId) {
    e.open("type");
    e.string("name", "undefined");
    e.unsigned_integer("id", kDefaultId);
    e.string("metatype", "unknown");
    e.signed_integer("size", 1);
    e.close("type");
    return true;
  }
  auto it = builtin_ids_.find(unsigned_id);
  if (it == builtin_ids_.end()) return false;
  full(e, it->second, types_.length(it->second));
  return true;
}

void TypeEncoder::opaque(Encoder& e, const DataTypeRecord& t, int size) const {
  e.open("type");
  int sz = types_.length(t.id);
  const bool variable = sz <= 0;
  if (variable) sz = size;
  name_id(e, t);
  e.string("metatype", sz < 16 ? "unknown" : "struct");  // an "opaque" structure has no fields
  e.signed_integer("size", sz);
  if (variable) e.boolean("varlength", true);
  e.close("type");
}

void TypeEncoder::pointer(Encoder& e, const DataTypeRecord& t, int size) const {
  e.open("type");
  e.string("name", "");
  e.string("metatype", "ptr");
  int length = types_.length(t.id);
  if (length <= 0) length = size;
  e.signed_integer("size", length);
  const std::int64_t to = t.target;
  if (to < 0) {
    core_reference(e, "undefined");
  } else if (to == 0) {
    reference(e, std::int64_t{0}, 1);
  } else {
    const DataTypeRecord* target = types_.find(to);
    const std::string_view cls = target != nullptr ? java_class(*target) : std::string_view{};
    if (target != nullptr && target->builtin != nullptr && target->builtin->repr == "AbstractStringDataType") {
      // Strings' pointers are pointers to their characters.
      if (cls == "StringDataType" || cls == "TerminatedStringDataType") {
        character_reference(e, types_.organization().char_size);
      } else if (cls == "StringUTF8DataType") {
        character_reference(e, 1);
      } else if (cls == "UnicodeDataType" || cls == "TerminatedUnicodeDataType") {
        character_reference(e, 2);
      } else {
        character_reference(e, 4);
      }
    } else if (target != nullptr && target->kind == TypeKind::FunctionDef) {
      reference(e, to, types_.length(to));
    } else if (types_.length(to) < 0) {
      core_reference(e, "undefined1");
    } else {
      reference(e, to, types_.length(to));
    }
  }
  e.close("type");
}

void TypeEncoder::array(Encoder& e, const DataTypeRecord& t, int size) const {
  if (t.count == 0) {
    opaque(e, t, size);  // zero-element arrays aren't supported yet
    return;
  }
  e.open("type");
  e.string("name", "");
  int sz = types_.length(t.id);
  if (sz == 0) sz = size;
  e.string("metatype", "array");
  e.signed_integer("size", sz);
  e.signed_integer("arraysize", t.count);
  reference(e, t.target, sz / t.count);
  e.close("type");
}

void TypeEncoder::structure(Encoder& e, const DataTypeRecord& t) const {
  e.open("type");
  name_id(e, t);
  int sz = types_.length(t.id);
  e.string("metatype", "struct");
  e.signed_integer("size", sz == 0 ? 1 : sz);
  e.signed_integer("alignment", types_.alignment(t.id));
  if (sz != 0) {
    for (const program::TypeComponent& c : t.components) {
      if (c.length == 0) continue;
      char hex[24];
      std::snprintf(hex, sizeof hex, "_0x%x", static_cast<unsigned>(c.offset));
      const std::string name = c.name && !c.name->empty() ? *c.name : "field" + std::to_string(c.ordinal) + hex;
      if (auto bits = types_.bitfield(c.type)) {
        e.open("bitfield");
        e.string("name", name);
        e.signed_integer("id", c.ordinal);
        e.signed_integer("offset", c.offset);
        e.signed_integer("first", bits->bit_offset);
        e.signed_integer("size", bits->bit_size);
        if (bits->base) {
          reference(e, *bits->base, types_.length(*bits->base));
        } else {
          core_reference(e, "int");
        }
        e.close("bitfield");
      } else {
        e.open("field");
        e.string("name", name);
        e.signed_integer("offset", c.offset);
        reference(e, c.type, c.length);
        e.close("field");
      }
    }
  }
  e.close("type");
}

void TypeEncoder::onion(Encoder& e, const DataTypeRecord& t) const {
  e.open("type");
  name_id(e, t);
  e.string("metatype", "union");
  e.signed_integer("size", types_.length(t.id));
  e.signed_integer("alignment", types_.alignment(t.id));
  for (const program::TypeComponent& c : t.components) {
    if (c.length == 0) continue;
    e.open("field");
    e.string("name", c.name && !c.name->empty() ? *c.name : "field" + std::to_string(c.ordinal));
    e.signed_integer("offset", c.offset);
    e.signed_integer("id", c.ordinal);
    reference(e, c.type, c.length);
    e.close("field");
  }
  e.close("type");
}

void TypeEncoder::enumeration(Encoder& e, const DataTypeRecord& t) const {
  e.open("type");
  name_id(e, t);
  bool is_signed = false;
  for (const auto& [name, value] : t.values) is_signed = is_signed || value < 0;
  e.string("metatype", is_signed ? "enum_int" : "enum_uint");
  e.signed_integer("size", types_.length(t.id));
  for (const auto& [name, value] : t.values) {
    e.open("val");
    e.string("name", name);
    e.signed_integer("value", value);
    e.close("val");
  }
  e.close("type");
}

void TypeEncoder::type_def(Encoder& e, const DataTypeRecord& t, int size) const {
  int sz = types_.length(t.target);
  if (sz <= 0) sz = size;
  e.open("def");
  name_id(e, t);
  reference(e, t.target, sz);
  e.close("def");
}

void TypeEncoder::function_definition(Encoder& e, const DataTypeRecord& t) const {
  e.open("type");
  name_id(e, t);
  e.string("metatype", "code");
  e.signed_integer("size", 1);
  (void)prototype(e, t.id, java_, -1);
  e.close("type");
}

bool TypeEncoder::prototype(Encoder& e, std::int64_t id, bool void_locked, int first_vararg) const {
  const DataTypeRecord* found = types_.find(types_.typedef_base(id));
  if (found == nullptr || found->kind != TypeKind::FunctionDef) return false;
  const DataTypeRecord& t = *found;
  const std::string model = types_.calling_convention_name(t.calling_convention);
  const int extrapop = functions_.match_convention(model)->extrapop();
  e.open("prototype");
  if (extrapop == program::PrototypeModel::kUnknownExtrapop) {
    e.string("extrapop", "unknown");
  } else {
    e.signed_integer("extrapop", extrapop);
  }
  e.string("model", model);
  e.boolean("modellock", true);
  if ((t.flags & 1) != 0 || (!void_locked && t.params.empty())) e.boolean("dotdotdot", true);
  if (t.params.empty()) e.boolean("voidlock", true);
  if ((t.flags & 2) != 0) e.boolean("noreturn", true);
  e.open("returnsym");
  e.boolean("typelock", true);
  e.open("addr");
  e.close("addr");
  int return_size = types_.length(t.target);
  if (return_size < 0) return_size = 1;
  reference(e, t.target, return_size);
  e.close("returnsym");
  e.open("internallist");
  if (first_vararg >= 0) e.signed_integer("first", first_vararg);
  for (const program::TypeParameter& p : t.params) {
    e.open("param");
    const bool named = p.name && !p.name->empty();
    if (named) e.string("name", *p.name);
    e.boolean("typelock", true);
    e.boolean("namelock", named);
    e.open("addr");
    e.close("addr");
    int sz = types_.length(p.type);
    if (sz < 0) sz = 1;
    reference(e, p.type, sz);
    e.close("param");
  }
  e.close("internallist");
  e.close("prototype");
  return true;
}

void TypeEncoder::builtin(Encoder& e, const DataTypeRecord& t, int size) const {
  const std::string_view cls = java_class(t), repr = t.builtin != nullptr ? t.builtin->repr : std::string_view{};
  const int length = types_.length(t.id);
  const auto simple = [&](std::string_view meta) {
    e.open("type");
    name_id(e, t);
    e.string("metatype", meta);
    e.signed_integer("size", length > 0 ? length : size);
    e.close("type");
  };
  if (cls == "VoidDataType") {
    e.open("void");
    e.close("void");
  } else if (cls == "CharDataType" || cls == "SignedCharDataType" || cls == "UnsignedCharDataType") {
    e.open("type");
    name_id(e, t);
    // CharDataType.isSigned: plain char is as the data organization has it.
    const bool is_signed = cls == "CharDataType" ? types_.organization().signed_char : t.builtin->is_signed > 0;
    e.string("metatype", is_signed ? "int" : "uint");
    const int sz = length > 0 ? length : size;
    e.signed_integer("size", sz);
    e.boolean(sz == 1 ? "char" : "utf", true);
    e.close("type");
  } else if (cls == "WideCharDataType" || cls == "WideChar16DataType" || cls == "WideChar32DataType") {
    e.open("type");
    name_id(e, t);
    e.string("metatype", "int");
    e.signed_integer("size", length);
    e.boolean("utf", true);
    e.close("type");
  } else if (repr == "AbstractStringDataType") {
    const int unit = (cls == "UnicodeDataType" || cls == "TerminatedUnicodeDataType") ? 2 : (cls == "Unicode32DataType" || cls == "TerminatedUnicode32DataType") ? 4 : 1;
    e.open("type");
    e.string("name", "");
    e.string("metatype", "array");
    e.signed_integer("size", size);
    e.signed_integer("arraysize", size / unit);
    character_reference(e, unit == 1 ? (cls == "StringUTF8DataType" ? 1 : types_.organization().char_size) : unit);
    e.close("type");
  } else if (cls == "BooleanDataType") {
    simple("bool");
  } else if (repr == "AbstractIntegerDataType") {
    simple(t.builtin->is_signed > 0 ? "int" : "uint");
  } else if (repr == "AbstractFloatDataType") {
    simple("float");
  } else {
    opaque(e, t, size);
  }
}

}  // namespace geryon::decomp
