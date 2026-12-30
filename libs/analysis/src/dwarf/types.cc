// DWARFDataTypeManager, DWARFDataTypeImporter and DataTypeGraphComparator, as Ghidra 12.2 has
// them. Java's exceptions are C++ ones here, as in the reading below: an IllegalArgumentException
// from the types is a JavaRuntimeError of that class, an editor failure an EditError, which ends
// the import.

#include "types.hh"

#include <algorithm>
#include <cstdio>
#include <regex>
#include <set>

#include "geryon/edit/editor.hh"
#include "geryon/formats/bytes.hh"

namespace geryon::analysis::dwarf {

namespace {

using edit::DataType;
using edit::DataTypePtr;
using K = DataType::Kind;
using edit::TypeMaker;

constexpr int kAteAddress = 0x1, kAteBoolean = 0x2, kAteFloat = 0x4, kAteSigned = 0x5, kAteSignedChar = 0x6, kAteUnsigned = 0x7, kAteUnsignedChar = 0x8,
              kAteUtf = 0x10;
constexpr int kLangGo = 0x16;
constexpr std::string_view kMangle = "__MANGLE__";

/// What the editor couldn't do: the import stops.
class EditError : public std::runtime_error {
 public:
  explicit EditError(Error e) : std::runtime_error(e.to_string()), error(std::move(e)) {}
  Error error;
};

/// Java's exception for what the types refused.
[[noreturn]] void raise(const Error& e) {
  switch (e.code) {
    case Errc::InvalidArgument: throw JavaRuntimeError("java.lang.IllegalArgumentException", e.message);
    case Errc::Internal: throw JavaRuntimeError("ghidra.util.exception.AssertException", e.message);
    case Errc::Unsupported: throw JavaRuntimeError("ghidra.program.model.data.InvalidDataTypeException", e.message);
    default: throw EditError(e);
  }
}

template <class T>
T must(Result<T> r) {
  if (!r) raise(r.error());
  return std::move(*r);
}
inline void must(Result<void> r) {
  if (!r) raise(r.error());
}

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// A DIE found by an attribute that holds a number, through the aggregate then the children of a
/// tag (findAttributeInChildren).
std::optional<fd::NumericValue> numeric_in_children(const Aggregate& a, Attribute id, Tag child) {
  if (auto f = a.find(id); f && f->get<fd::NumericValue>() != nullptr) return *f->get<fd::NumericValue>();
  for (const Die* d : a.children(child)) {
    const Aggregate* c = a.dies().aggregate(d);
    if (c == nullptr) continue;
    if (auto f = c->find(id); f && f->get<fd::NumericValue>() != nullptr) return *f->get<fd::NumericValue>();
  }
  return std::nullopt;
}

/// The stored type (a DB object): what the program's manager keeps, not a built-in's instance.
bool is_db(const DataType& t) { return t.program_id.has_value() && t.kind != K::BuiltIn; }

/// DataTypeUtilities.equalsIgnoreConflict of two path names.
bool equals_ignore_conflict(std::string_view a, std::string_view b) { return program::without_conflict(a) == program::without_conflict(b); }

/// DataTypeNamingUtil.mangleDTName.
std::string mangle_name(const DataType* t) {
  std::string out;
  for (const char c : std::string(program::without_conflict(t != nullptr ? TypeMaker::name_of(*t) : std::string("undefined")))) {
    if (c == ' ') {
      out += '_';
    } else if (c == '*') {
      out += "ptr";
    } else {
      out += c;
    }
  }
  return out;
}

/// DataTypeNamingUtil.generateMangledSignature.
std::string mangled_signature(const DataType& f) {
  std::string out = "_func";
  if (f.noreturn) out += "_noreturn";
  if (f.convention != "unknown") out += "_" + f.convention;
  out += "_" + mangle_name(f.target.get());
  for (const DataType::Parameter& p : f.parameters) out += "_" + mangle_name(p.type.get());
  if (f.varargs) out += "_varargs";
  return out;
}

/// The names Java's DWARFDataTypeManager knows by their Ghidra names.
constexpr std::pair<std::string_view, std::string_view> kBaseNames[] = {
    {"short", "short"},         {"short int", "short"},      {"signed short int", "short"},     {"unsigned short int", "ushort"},
    {"short unsigned int", "ushort"}, {"int", "int"},        {"signed int", "int"},             {"unsigned int", "uint"},
    {"long", "long"},           {"long int", "long"},        {"signed long int", "long"},       {"unsigned long int", "ulong"},
    {"long unsigned int", "ulong"}, {"long long", "longlong"}, {"long long int", "longlong"}, {"signed long long int", "longlong"},
    {"unsigned long long int", "ulonglong"}, {"long long unsigned int", "ulonglong"}, {"double", "double"}, {"long double", "longdouble"},
    {"float", "float"},         {"bool", "bool"},            {"wchar_t", "wchar_t"},
};

/// getExplicitSizeFromTypeName: "int64_t" and its like.
int explicit_size_of(const std::optional<std::string>& name) {
  if (!name) return -1;
  static const std::regex kPattern(R"(\D+(8|16|32|64|128)\D*)");
  std::smatch m;
  if (std::regex_match(*name, m, kPattern)) return std::stoi(m[1].str());
  return -1;
}

/// DataTypeComponent.usesZeroLengthComponent.
bool uses_zero_length(const DataType& t) {
  if (!t.zero_length()) return false;
  const DataTypePtr* at = nullptr;
  const DataType* base = &t;
  if (t.kind == K::Typedef) {
    at = &TypeMaker::typedef_base(t.target);
    base = at->get();
  }
  if (base == nullptr) return false;
  if (base->kind == K::Array) return true;
  return !TypeMaker::not_yet_defined(*base);
}

/// DataTypeGraphComparator: what was made and what was stored, walked in step.
class GraphComparator {
 public:
  using Observer = std::function<bool(const DataTypePtr& made, const DataTypePtr& stored)>;
  GraphComparator(TypeMaker& maker, Observer observer) : maker_(maker), observer_(std::move(observer)) {}

  void compare(const DataTypePtr& pre, const DataTypePtr& post) {
    if (pre == nullptr || post == nullptr) {
      // a function definition's undefined return or a pointer to nothing
      if (pre == nullptr || !visited_.insert(pre.get()).second) return;
      observer_(pre, post);
      return;
    }
    if (!visited_.insert(pre.get()).second) return;
    // A stored type holds only stored ones: nothing made is below it.
    if (is_db(*pre) && pre->program_id == post->program_id) {
      observer_(pre, post);
      return;
    }
    if (!observer_(pre, post)) return;
    if (pre->kind != post->kind) return;
    switch (pre->kind) {
      case K::Pointer:
        if (maker_.length(*pre) != maker_.length(*post)) return;  // "Ptr types don't match"
        compare(pre->target, post->target);
        break;
      case K::Array:
      case K::Typedef: compare(pre->target, post->target); break;
      case K::Function:
        compare(pre->target, post->target);
        if (pre->parameters.size() != post->parameters.size()) return;
        for (std::size_t i = 0; i < pre->parameters.size(); ++i) compare(pre->parameters[i].type, post->parameters[i].type);
        break;
      case K::Structure:
        for (const DataType::Component& c : pre->components) {
          const auto at = maker_.component_at(*post, c.offset);
          if (!at) continue;
          if (at->name && at->name == c.name) compare(c.type, at->type);
        }
        break;
      case K::Union: {
        std::map<std::string, const DataType::Component*> by_name;
        for (const DataType::Component& c : post->components) {
          if (c.name) by_name[*c.name] = &c;
        }
        for (const DataType::Component& c : pre->components) {
          if (!c.name) continue;
          if (const auto it = by_name.find(*c.name); it != by_name.end()) compare(c.type, it->second->type);
        }
        break;
      }
      default: break;
    }
  }

 private:
  TypeMaker& maker_;
  Observer observer_;
  std::set<const DataType*> visited_;
};

}  // namespace

/// DWARFUtil.isThisParam.
bool is_this_param(const Aggregate& param) {
  const std::optional<std::string> name = param.name();
  if (param.get_bool(Attribute::DW_AT_artificial, false) || name == "this") return true;
  const Aggregate* func = param.parent();
  if (func == nullptr) return false;
  if (auto op = func->find(Attribute::DW_AT_object_pointer); op && op->get<fd::NumericValue>() != nullptr) {
    if (param.has_offset(static_cast<std::uint64_t>(op->get<fd::NumericValue>()->unsigned_value()))) return true;
  }
  const Aggregate* cls = func->parent();
  if (!name && cls != nullptr && fd::is_structure_type(cls->tag())) {
    const Aggregate* t = param.type_ref();
    return t != nullptr && t->tag() == Tag::DW_TAG_pointer_type && t->type_ref() == cls;
  }
  return false;
}

// TypePath and SourceInfo.

std::string TypePath::text() const {
  std::string out;
  for (const std::string& part : category) {
    out += '/';
    for (const char c : part) {
      if (c == '/') out += '\\';
      out += c;
    }
  }
  return out + "/" + name;
}

TypePath path_of(const DataType& t) {
  // getDataTypePath: a pointer's and an array's category is what they hold's.
  const DataType* base = &t;
  for (int i = 0; base != nullptr && (base->kind == K::Pointer || base->kind == K::Array) && i < 64; ++i) base = base->target.get();
  TypePath out;
  if (base != nullptr && base->kind != K::Default && base->kind != K::BitField) out.category = base->category;
  out.name = TypeMaker::name_of(t);
  return out;
}

std::optional<SourceInfo> source_info(const Aggregate& a) {
  std::optional<std::string> file;
  for (const Aggregate* at = &a; at != nullptr && !(file = at->source_file()); at = at->parent()) {
  }
  if (!file) return std::nullopt;
  const auto line = numeric_in_children(a, Attribute::DW_AT_decl_line, Tag::DW_TAG_formal_parameter);
  if (!line) return std::nullopt;
  return SourceInfo{*file, static_cast<int>(line->unsigned_value())};
}

// DWARFDataTypeImporter.

/// DWARFDataTypeImporter.DWARFDataType: a type made, its name and source, and the DIEs that gave it.
struct Ddt {
  DataTypePtr type;
  NamePtr name;
  std::optional<SourceInfo> dsi;
  std::set<std::uint64_t> offsets;
};
using DdtPtr = std::shared_ptr<Ddt>;

class TypeImporter {
 public:
  explicit TypeImporter(TypeManager& m) : m_(m), prog_(m.program()), maker_(m.maker()) {
    voidDdt_ = std::make_shared<Ddt>();
    voidDdt_->type = m.void_type();
    voidDdt_->name = from_data_type(*m.void_type());
    voidDdt_->offsets.insert(static_cast<std::uint64_t>(-1));
  }

  [[nodiscard]] Ddt* by_instance(const DataType* t) {
    const auto it = by_instance_.find(t);
    return it != by_instance_.end() ? it->second.get() : nullptr;
  }

  DdtPtr get(const Aggregate* a, const DdtPtr& fallback) {
    if (a == nullptr) return fallback;
    if (const auto it = by_offset_.find(a->offset()); it != by_offset_.end()) return it->second;
    // shouldReuseAlreadyImportedDT: not an empty structure, so a fuller one gets its turn.
    if (DataTypePtr already = m_.data_type(a->offset(), nullptr); already != nullptr && !TypeMaker::not_yet_defined(*already)) {
      return ddt(already, nullptr, a->offset());
    }
    if (!track(a->offset(), 1)) return fallback;
    DdtPtr result;
    switch (a->tag()) {
      case Tag::DW_TAG_pointer_type:
      case Tag::DW_TAG_reference_type:
      case Tag::DW_TAG_rvalue_reference_type: result = make_pointer(*a); break;
      case Tag::DW_TAG_ptr_to_member_type: result = make_ptr_to_member(*a); break;
      case Tag::DW_TAG_base_type: result = make_base_type(*a); break;
      case Tag::DW_TAG_typedef: result = make_typedef(*a); break;
      case Tag::DW_TAG_unspecified_type: result = make_unspecified(*a); break;
      case Tag::DW_TAG_const_type:
      case Tag::DW_TAG_volatile_type:
      case Tag::DW_TAG_restrict_type:
      case Tag::DW_TAG_shared_type:
      case Tag::DW_TAG_APPLE_ptrauth_type:
      case Tag::DW_TAG_atomic_type: result = make_const(*a); break;
      case Tag::DW_TAG_enumeration_type: result = make_enum(*a); break;
      case Tag::DW_TAG_array_type: result = make_array(*a); break;
      case Tag::DW_TAG_structure_type:
      case Tag::DW_TAG_class_type:
      case Tag::DW_TAG_union_type:
        result = make_struct(*a);
        record(result);  // the partial type, for what refers back to it
        finish_struct(*a, *result);
        break;
      case Tag::DW_TAG_subroutine_type: result = make_function_definition(*a); break;
      default: m_.log("Unsupported datatype in die: " + hex(a->offset()));
    }
    track(a->offset(), -1);
    if (result == nullptr) return fallback;
    if (!result->dsi) result->dsi = source_info(*a);
    record(result);
    return result;
  }

 private:
  static NamePtr from_data_type(const DataType& t) {
    // DWARFName.fromDataType.
    auto out = std::make_shared<DwarfName>();
    out->parent = root_name(t.category);
    out->category = t.category;
    out->path.push_back({TypeMaker::name_of(t), SymbolKind::None});
    out->original = TypeMaker::name_of(t);
    return out;
  }

  static DdtPtr ddt(DataTypePtr t, NamePtr name, std::uint64_t offset) {
    auto out = std::make_shared<Ddt>();
    out->type = std::move(t);
    out->name = std::move(name);
    out->offsets.insert(offset);
    return out;
  }

  bool track(std::uint64_t offset, int delta) {
    // trackRecursion: a loop is allowed twice; a third time is an error and isn't counted.
    int count = recursion_[offset] + delta;
    if (count == 3) {
      m_.log("Recursive loop in datatype detected at " + hex(offset));
      return false;
    }
    recursion_[offset] = count;
    return true;
  }

  void record(const DdtPtr& d) {
    // recordTempDataType: a stored type isn't this session's.
    if (is_db(*d->type)) return;
    by_instance_[d->type.get()] = d;
    for (const std::uint64_t o : d->offsets) by_offset_[o] = d;
  }

  void update_mapping(const DataType* prev, const DataTypePtr& now) {
    // updateMapping: a clone's mapping moved to it.
    if (prev == now.get()) return;
    const auto it = by_instance_.find(prev);
    if (it == by_instance_.end()) return;
    DdtPtr d = it->second;
    by_instance_[now.get()] = d;
    d->type = now;
  }

  DataTypePtr fixup(const Ddt* d) {
    // fixupDataTypeInconsistencies: a function definition used as a pointer to it.
    if (d == nullptr) return nullptr;
    if (d->type->kind == K::Function) return m_.pointer_to(d->type);
    return d->type;
  }

  const NamePtr& replace_name(NamePtr& n, const std::string& name, const std::optional<std::string>& original) {
    n = child_name(n->parent, original, name, n->kind(), prog_.program().profile());
    return n;
  }

  int unit_language(const Aggregate& a) {
    Aggregate root = a.dies().root_of(a.dies().unit(a.unit()));
    return static_cast<int>(root.get_unsigned_long(Attribute::DW_AT_language, -1));
  }

  DdtPtr make_function_definition(const Aggregate& a) {
    NamePtr dni = prog_.name_of(a);
    DataTypePtr func = maker_.function(dni->parent_category_path(), dni->name());
    DataTypePtr to_add = func;
    if (unit_language(a) == kLangGo) {
      if (a.has(Attribute::DW_AT_byte_size)) {
        std::int64_t size = a.get_unsigned_long(Attribute::DW_AT_byte_size, -1);
        if (size == maker_.organization().pointer_size) size = -1;
        to_add = m_.pointer_to(to_add, static_cast<int>(size));
      }
      to_add = m_.pointer_to(to_add, -1);  // a Go function definition is a pointer to a pointer to one
    }
    DdtPtr result = ddt(to_add, dni, a.offset());
    record(result);  // what refers back to it finds it
    DdtPtr ret = get(a.type_ref(), voidDdt_);
    bool this_param = false;
    std::vector<DataType::Parameter> params;
    for (const Aggregate* p : a.function_params()) {
      DdtPtr pt = get(p->type_ref(), nullptr);
      DataTypePtr t = fixup(pt.get());
      if (t == nullptr || maker_.length(*t) <= 0) {
        m_.log("Bad function parameter type for " + dni->formatted());
        return nullptr;
      }
      params.push_back(must(maker_.parameter(p->name(), t, std::nullopt)));
      this_param |= is_this_param(*p);
    }
    must(maker_.set_return(*func, ret->type));
    func->noreturn = a.get_bool(Attribute::DW_AT_noreturn, false);
    std::vector<const DataType*> before;
    for (const DataType::Parameter& p : params) before.push_back(p.type.get());
    maker_.set_arguments(*func, std::move(params));
    if (!a.children(Tag::DW_TAG_unspecified_parameters).empty()) func->varargs = true;
    if (this_param) func->convention = "__thiscall";
    if (dni->anonymous()) {
      const std::string mangled = mangled_signature(*func);
      func->name = mangled;
      replace_name(dni, mangled, dni->original);
    }
    for (std::size_t i = 0; i < before.size(); ++i) update_mapping(before[i], func->parameters[i].type);
    return result;
  }

  DdtPtr make_base_type(const Aggregate& a) { return make_named_base_type(prog_.name_of(a), a); }

  DdtPtr make_named_base_type(const NamePtr& dni, const Aggregate& a) {
    const int size = prog_.parse_int(a, Attribute::DW_AT_byte_size, 0);
    const int encoding = static_cast<int>(a.get_unsigned_long(Attribute::DW_AT_encoding, -1));
    if (a.has(Attribute::DW_AT_bit_size)) {
      m_.log("Warning: Base type bit size and bit offset not currently handled for data type " + dni->formatted() + ", DIE " + hex(a.offset()));
    }
    bool explicit_size = false;
    if (a.has(Attribute::DW_AT_go_kind)) {
      // GoKind.parseByte: the sized integers, floats and complexes keep their size.
      const int kind = static_cast<int>(a.get_long(Attribute::DW_AT_go_kind, 0)) & 0x1f;
      explicit_size = (kind >= 3 && kind <= 6) || (kind >= 8 && kind <= 11) || (kind >= 13 && kind <= 16);
    }
    DataTypePtr t = m_.base_type(dni->original, size, encoding, explicit_size);
    return ddt(t, dni, a.offset());
  }

  DdtPtr make_const(const Aggregate& a) {
    // Whatever the modifier applies to, the modifier's offset added.
    DdtPtr refd = get(a.type_ref(), voidDdt_);
    refd->offsets.insert(a.offset());
    return refd;
  }

  DdtPtr make_enum(const Aggregate& a) {
    NamePtr dni = prog_.name_of(a);
    int size = static_cast<int>(a.get_unsigned_long(Attribute::DW_AT_byte_size, -1));
    if (size == 0) {
      m_.log("Enum " + dni->formatted() + "[DWARF DIE " + hex(a.offset()) + "] has a size of 0, forcing to 1");
      size = 1;
    }
    if (size == -1) {
      m_.log("Enum " + dni->formatted() + "[DWARF DIE " + hex(a.offset()) + "] does not have a size specified, forcing to 1");
      size = 1;
    }
    if (size < 1 || size > 8) throw JavaRuntimeError("java.lang.IllegalArgumentException", "unsupported enum length: " + std::to_string(size));
    DataTypePtr e = maker_.enumeration(dni->parent_category_path(), dni->name(), size);
    populate_enum(*e, a);
    // Values merged into an enum of that path and size that has none that disagree.
    for (const DataTypePtr& prev : m_.conflicts(TypePath{dni->parent_category_path(), dni->name()})) {
      if (prev->kind != K::Enum || maker_.length(*prev) != maker_.length(*e)) continue;
      bool compatible = true;
      for (const DataType::EnumValue& v : e->values) {
        if (auto there = TypeMaker::value_of(*prev, v.name); there && *there != v.value) compatible = false;
      }
      if (!compatible) continue;
      // mergeEnumValues: those it lacks added until one won't go.
      for (const DataType::EnumValue& v : e->values) {
        if (auto there = TypeMaker::value_of(*prev, v.name)) {
          if (*there == v.value) continue;
          break;
        }
        if (!maker_.add_stored_enum_value(*prev, v.name, v.value)) break;
      }
      return ddt(m_.stored(path_of(*prev)), dni, a.offset());
    }
    return ddt(must(maker_.resolve(e, edit::ConflictHandler::Dwarf)), dni, a.offset());
  }

  void populate_enum(DataType& e, const Aggregate& a) {
    for (const Die* d : a.children(Tag::DW_TAG_enumerator)) {
      const Aggregate* c = prog_.dies().aggregate(d);
      if (c == nullptr) continue;
      const std::optional<std::string> name = c->name();
      auto value = c->find(Attribute::DW_AT_const_value);
      if (!value || value->get<fd::NumericValue>() == nullptr) continue;
      const std::int64_t v = value->get<fd::NumericValue>()->value_with_sign_hint(false);
      // A name that's null is "null" to Java's message, and a key of its maps.
      if (auto r = maker_.add_value(e, name.value_or("null"), v); !r) {
        m_.log("Failed to add value " + name.value_or("null") + "=" + std::to_string(v) + "[" + hex(static_cast<std::uint64_t>(v)) + "] to enum " +
               TypePath{e.category, {}}.text());
      }
    }
  }

  DdtPtr make_struct(const Aggregate& a) {
    NamePtr dni = prog_.name_of(a);
    std::int64_t size = a.get_unsigned_long(Attribute::DW_AT_byte_size, 0);
    const std::int64_t original_size = size;
    const bool too_big = size < 0 || size > 0x7fffffff;
    if (too_big) {
      m_.log("Large DWARF structure encountered, substituting empty struct for " + dni->formatted() + ", size: " + std::to_string(size) + " at DIE " +
             hex(a.offset()));
      size = 0;
    }
    const bool is_union = a.tag() == Tag::DW_TAG_union_type;
    const bool is_decl = a.get_bool(Attribute::DW_AT_declaration, false);
    DataTypePtr s = is_union ? maker_.union_type(dni->parent_category_path(), dni->name())
                             : maker_.structure(dni->parent_category_path(), dni->name(), static_cast<int>(size));
    // A 0-byte one that's defined is packed, so it takes no room in another.
    if (!is_decl && original_size == 0) maker_.set_default_packing(*s);
    DdtPtr result = ddt(s, dni, a.offset());
    result->dsi = source_info(a);
    if (dni->name_modified() && !dni->anonymous()) TypeMaker::append_description(*s, "Original name: " + *dni->original, "\n");
    if (prog_.options().output_die_info) TypeMaker::append_description(*s, "DWARF DIE: " + hex(a.offset()), "\n");
    if (prog_.options().output_source_info && result->dsi) TypeMaker::append_description(*s, result->dsi->description(), "\n");
    if (too_big) TypeMaker::append_description(*s, "Structure oversize error, original size: " + std::to_string(original_size), "\n");
    return result;
  }

  void finish_struct(const Aggregate& a, Ddt& d) {
    if (d.type->kind == K::Union) {
      populate_union(d, a);
    } else if (d.type->kind == K::Structure) {
      populate_struct(d, a);
    } else {
      throw JavaRuntimeError("java.lang.RuntimeException", "bad datatype");
    }
  }

  static std::string member_desc(std::string_view prefix, const std::string& error, const std::string& name, const DataType& t, int offset, int bit_size,
                                 int bit_offset) {
    // memberDesc.
    std::string out;
    if (prefix.find_first_not_of(" \t") != std::string_view::npos) out += std::string(prefix) + " ";
    out += name + " : " + TypeMaker::name_of(t) + (bit_size != -1 ? ":" + std::to_string(bit_size) : std::string()) + " at offset " +
           (offset != -1 ? "0x" + hex(static_cast<std::uint64_t>(offset)) : std::string("unknown")) +
           (bit_offset != -1 ? ":" + std::to_string(bit_offset) : std::string());
    if (error.find_first_not_of(" \t") != std::string::npos) out += " [" + error + "]";
    return out;
  }

  void populate_union(Ddt& d, const Aggregate& a) {
    const std::int64_t union_size = a.get_unsigned_long(Attribute::DW_AT_byte_size, -1);
    DataType& u = *d.type;
    for (const Die* die : a.children(Tag::DW_TAG_member)) {
      const Aggregate* c = prog_.dies().aggregate(die);
      if (c == nullptr || c->has(Attribute::DW_AT_external)) continue;  // static members have no storage
      const int bit_size = prog_.parse_int(*c, Attribute::DW_AT_bit_size, -1);
      const bool is_bitfield = bit_size != -1;
      std::string name = c->name().value_or("field_" + std::to_string(u.num_components));
      DdtPtr child = get(c->type_ref(), nullptr);
      if (child == nullptr) {
        m_.log("Bad union member data type for " + name + " in " + path_of(u).text() + "[DWARF DIE " + hex(a.offset()) + "], skipping");
        continue;
      }
      DataTypePtr t = fixup(child.get());
      std::optional<std::string> comment;
      if (maker_.is_dynamic(*t)) {
        comment = "Unsupported dynamic size data type: " + TypeMaker::name_of(*t);
        t = must(maker_.undefined(1));
      }
      const int length = maker_.length(*t);
      if (union_size != -1 && !is_bitfield && length > union_size) {
        if (length > 1) {
          comment = "Data type larger than union's declared size: " + TypeMaker::name_of(*t);
          t = must(maker_.undefined(1));
        } else {
          TypeMaker::append_description(u, member_desc("Missing member", "data type larger than union", name, *t, -1, bit_size, -1), "\n");
          continue;
        }
      }
      if (is_bitfield) {
        const DataTypePtr& base = TypeMaker::typedef_base(t);
        if (base == nullptr || (base->kind != K::Enum && !TypeMaker::is_integer(*base))) {
          TypeMaker::append_description(u, member_desc("Missing member", "Bad data type for bitfield: " + TypeMaker::name_of(*t), name, *t, -1, bit_size, -1), "\n");
          continue;
        }
        if (auto r = maker_.add_bitfield(u, t, bit_size, name, comment); !r) {
          if (r.error().code != Errc::Unsupported) raise(r.error());
          m_.log("Unable to add member " + name + " to structure " + path_of(u).text() + "[DWARF DIE " + hex(a.offset()) + "], skipping: " + r.error().message);
          TypeMaker::append_description(u, member_desc("Missing member ", "Failed to add bitfield", name, *t, -1, bit_size, -1), "\n");
        }
      } else {
        if (auto r = maker_.add(u, t, -1, name, comment); !r) {
          if (r.error().code != Errc::InvalidArgument) raise(r.error());
          m_.log("Bad union member " + name + " in " + path_of(u).text() + "[DWARF DIE " + hex(a.offset()) + "] of type " + TypeMaker::name_of(*child->type) +
                 ", skipping");
        }
      }
    }
    if (maker_.length(u) < union_size) {
      // Padded out to what DWARF says.
      DataTypePtr padding = must(maker_.undefined(static_cast<int>(union_size)));
      if (auto r = maker_.add(u, padding, -1, std::nullopt, std::string("Automatically generated padding to match DWARF declared size")); !r) {
        if (r.error().code != Errc::InvalidArgument) raise(r.error());
        TypeMaker::append_description(u, "Failed to add padding to union, size should be " + std::to_string(union_size), "\n");
      }
    }
    if (union_size > 0 && maker_.length(u) > union_size) {
      TypeMaker::append_description(u, "Imported union size (" + std::to_string(maker_.length(u)) + ") is larger than DWARF value (" + std::to_string(union_size) + ")",
                                    "\n");
    }
    if (prog_.options().try_pack_structs) pack_if_possible(u);
  }

  void populate_struct(Ddt& d, const Aggregate& a) {
    DataType& s = *d.type;
    const std::int64_t size = a.get_unsigned_long(Attribute::DW_AT_byte_size, 0);
    if (size < 0 || size > 0x7fffffff) return;
    // Members before inheritance: an empty base's offset can be the first member's.
    populate_struct_worker(s, a, Tag::DW_TAG_member);
    populate_struct_worker(s, a, Tag::DW_TAG_inheritance);
    remove_unneeded_shrinkage(s);
    if (prog_.options().try_pack_structs) pack_if_possible(s);
  }

  void remove_unneeded_shrinkage(DataType& s) {
    // removeUneededStructMemberShrinkage: members cut short back to their size where there's room.
    const std::vector<DataType::Component> defined = s.components;
    for (std::size_t i = 0; i < defined.size(); ++i) {
      const DataType::Component& c = defined[i];
      if (c.type->zero_length()) continue;
      const int next = i + 1 < defined.size() ? defined[i + 1].offset : s.length;
      const int end = c.length == 0 ? c.offset : c.offset + c.length - 1;
      const int room = next - (end + 1);
      const int full = maker_.length(*c.type);
      if (c.length < full && room > 0) must(maker_.replace_at_offset(s, c.offset, c.type, std::min(next - c.offset, full), c.name, c.comment));
    }
  }

  int unpadded_length(const DataType& t) {
    // getUnpaddedDataTypeLength: a structure's to the end of its last member.
    const DataType* at = t.kind == K::Typedef && t.target != nullptr ? TypeMaker::typedef_base(t.target).get() : &t;
    if (at == nullptr) at = &t;
    if (at->kind == K::Structure && !at->components.empty()) return at->components.back().offset + at->components.back().length;
    return at->zero_length() ? 0 : maker_.length(*at);
  }

  void populate_struct_worker(DataType& s, const Aggregate& a, Tag child_tag) {
    for (const Die* die : a.children(child_tag)) {
      const Aggregate* c = prog_.dies().aggregate(die);
      if (c == nullptr || c->has(Attribute::DW_AT_external)) continue;  // static members have no storage
      const int bit_size = prog_.parse_int(*c, Attribute::DW_AT_bit_size, -1);
      const bool is_bitfield = bit_size != -1;
      DdtPtr child = get(c->type_ref(), nullptr);
      if (child == nullptr) {
        m_.log("Failed to get data type for struct field: " + hex(c->offset()));
        continue;
      }
      DataTypePtr t = fixup(child.get());
      std::string name;
      if (auto n = c->name()) {
        name = *n;
      } else if (c->tag() == Tag::DW_TAG_inheritance) {
        name = "super_" + TypeMaker::name_of(*t);
      } else {
        name = "field_" + std::to_string(s.components.size());
      }
      const bool has_offset = c->has(Attribute::DW_AT_data_member_location);
      int offset = 0;
      if (has_offset) {
        try {
          offset = prog_.parse_data_member_offset(*c, Attribute::DW_AT_data_member_location, 0);
        } catch (const fd::ExpressionError&) {
          TypeMaker::append_description(s, member_desc("Missing member", "failed to parse location", name, *t, -1, bit_size, -1), "\n");
          continue;
        }
      }
      if (is_bitfield) {
        const DataTypePtr& base = TypeMaker::typedef_base(t);
        if (base == nullptr || (base->kind != K::Enum && !TypeMaker::is_integer(*base))) {
          TypeMaker::append_description(s, member_desc("Missing member", "Bad data type for bitfield: " + TypeMaker::name_of(*t), name, *t, -1, bit_size, -1), "\n");
          continue;
        }
        int container = 0;
        if (has_offset) {
          const int byte_size = prog_.parse_int(*c, Attribute::DW_AT_byte_size, -1);
          container = byte_size <= 0 ? maker_.length(*t) : byte_size;
        } else {
          container = maker_.length(s);
        }
        const int container_bits = container * 8;
        int bit_offset = prog_.parse_int(*c, Attribute::DW_AT_data_bit_offset, -1);
        int ghidra_bit_offset = 0;
        if (bit_offset == -1) {
          // DWARF 2 and 3's bit_offset counts from the other end.
          bit_offset = prog_.parse_int(*c, Attribute::DW_AT_bit_offset, -1);
          ghidra_bit_offset = container_bits - bit_offset - bit_size;
        } else {
          ghidra_bit_offset = bit_offset - offset * 8;
          if (prog_.program().big_endian()) ghidra_bit_offset = container_bits - ghidra_bit_offset - bit_size;
        }
        if (bit_offset < 0 || ghidra_bit_offset < 0 || ghidra_bit_offset >= container_bits) {
          TypeMaker::append_description(s, member_desc("Missing member", "bad bitOffset", name, *t, offset, bit_size, bit_offset), "\n");
          continue;
        }
        if (auto r = maker_.insert_bitfield_at(s, offset, container, ghidra_bit_offset, t, bit_size, name, std::nullopt); !r) {
          if (r.error().code != Errc::Unsupported) raise(r.error());
          m_.log("Unable to add member " + name + " to structure " + path_of(s).text() + "[DWARF DIE " + hex(a.offset()) + "], skipping: " + r.error().message);
          TypeMaker::append_description(s, member_desc("Missing member ", "Failed to add bitfield", name, *t, offset, bit_size, bit_offset), "\n");
        }
        continue;
      }
      std::optional<std::string> comment;
      if (maker_.is_dynamic(*t)) {
        comment = "Unsupported dynamic size data type: " + TypeMaker::name_of(*t);
        t = must(maker_.undefined(1));
      }
      const int child_length = unpadded_length(*t);
      if (offset + child_length > maker_.length(s)) {
        TypeMaker::append_description(s, member_desc("Missing member", "exceeds parent struct len", name, *t, offset, -1, -1), "\n");
        continue;
      }
      Result<void> added;
      if (uses_zero_length(*t)) {
        if (!undefined_or_zero_length_at(s, offset)) {
          TypeMaker::append_description(s, member_desc("Missing member", "conflicting member at same offset", name, *t, offset, -1, -1), "\n");
          continue;
        }
        added = maker_.insert_at_offset(s, offset, t, 0, name, comment);  // zero-length ones can share an offset
      } else {
        const int ordinal = undefined_ordinal_at(s, offset);
        if (ordinal == -1) {
          if (auto existing = maker_.component_containing(s, offset)) {
            TypeMaker::append_description(s, member_desc("Missing member", "conflict with " + existing->name.value_or("null"), name, *t, offset, -1, -1), "\n");
          }
          continue;
        }
        auto r = maker_.replace(s, ordinal, t, child_length, name, comment);
        added = r ? Result<void>{} : Result<void>{std::unexpected(r.error())};
      }
      if (!added) {
        if (added.error().code != Errc::InvalidArgument) raise(added.error());
        m_.log("Unable to add member " + name + " to structure " + path_of(s).text() + "[DWARF DIE " + hex(a.offset()) + "], skipping: " + added.error().message);
        TypeMaker::append_description(s, member_desc("Missing member ", "", name, *t, offset, -1, -1), "\n");
      }
    }
  }

  bool undefined_or_zero_length_at(const DataType& s, int offset) {
    const auto at = maker_.components_containing(s, offset);
    if (at.empty()) return true;  // at the end, where a zero-length member can go
    const DataType::Component& last = at.back();
    if (last.offset != offset) return false;
    return last.type->zero_length() || last.type->kind == K::Default;
  }

  int undefined_ordinal_at(const DataType& s, int offset) {
    const auto at = maker_.components_containing(s, offset);
    if (at.empty() || at.back().offset != offset || at.back().type->kind != K::Default) return -1;
    return at.back().ordinal;
  }

  void pack_if_possible(DataType& c) {
    // DWARFUtil.packCompositeIfPossible: packed, if packing lays it out the same.
    if (c.zero_length() || c.components.empty()) return;
    DataTypePtr copy = must(maker_.copy(c));
    maker_.set_default_packing(*copy);
    if (maker_.length(*copy) != maker_.length(c)) return;
    if (copy->components.size() != c.components.size()) return;
    for (std::size_t i = 0; i < c.components.size(); ++i) {
      const DataType::Component& pre = c.components[i];
      const DataType::Component& post = copy->components[i];
      const bool pre_bits = pre.type->kind == K::BitField, post_bits = post.type->kind == K::BitField;
      if (pre.offset != post.offset || pre.length != post.length || pre_bits != post_bits) return;
      if (pre_bits && (pre.type->bit_offset != post.type->bit_offset ||
                       std::min(pre.type->bit_size, 8 * maker_.length(*pre.type->target)) != std::min(post.type->bit_size, 8 * maker_.length(*post.type->target)))) {
        return;
      }
    }
    maker_.set_default_packing(c);
  }

  DdtPtr make_array(const Aggregate& a) {
    DdtPtr element = get(a.type_ref(), voidDdt_);
    // A loop back to this array made it already: use that.
    if (const auto it = by_offset_.find(a.offset()); it != by_offset_.end()) return it->second;
    if (element == voidDdt_) return ddt(m_.unspecified_array(), nullptr, a.offset());
    DataTypePtr element_type = fixup(element.get());
    const std::int64_t explicit_size = a.get_unsigned_long(Attribute::DW_AT_byte_size, -1);
    if (is_zero_byte(*element->type) || explicit_size == 0) {
      return ddt(must(maker_.array(element_type, 0, -1)), nullptr, a.offset());
    }
    std::vector<int> dimensions;
    for (const Die* die : a.children(Tag::DW_TAG_subrange_type)) {
      const Aggregate* sub = prog_.dies().aggregate(die);
      std::int64_t count = -1;
      try {
        if (sub->has(Attribute::DW_AT_count)) {
          count = prog_.parse_unsigned_long(*sub, Attribute::DW_AT_count, 0xbadbeef);
        } else if (sub->has(Attribute::DW_AT_upper_bound)) {
          std::int64_t upper = prog_.parse_unsigned_long(*sub, Attribute::DW_AT_upper_bound, 0xbadbeef);
          // All ones, 32 or 64 bits of them, is an unknown dimension.
          if (upper == 0xffffffffLL || upper == -1) {
            upper = 0;
          } else {
            count = upper + 1;
          }
        }
      } catch (const formats::IoError&) {
      } catch (const fd::ExpressionError&) {
      } catch (const JavaRuntimeError& e) {
        if (e.type != "java.lang.UnsupportedOperationException" && e.type != "java.lang.IndexOutOfBoundsException") throw;
      }
      if (count == -1) {
        count = 0;
      } else if (count > 0x7fffffff) {
        m_.log("Bad value [" + std::to_string(count) + "] for array's size in DIE: " + hex(a.offset()) + ", forcing to 1");
        count = 1;
      }
      dimensions.push_back(static_cast<int>(count));
    }
    DataTypePtr t = element_type;
    for (auto it = dimensions.rbegin(); it != dimensions.rend(); ++it) {
      DataTypePtr sub = must(maker_.array(t, *it, -1));
      if (t == element_type) update_mapping(t.get(), sub->target);
      t = sub;
    }
    return ddt(t, nullptr, a.offset());
  }

  bool is_zero_byte(const DataType& t) {
    // DWARFUtil.isZeroByteDataType: void, or zero-length (an array's element for a non-empty one).
    if (t.kind == K::BuiltIn && t.builtin != nullptr && t.builtin->class_name == "ghidra.program.model.data.VoidDataType") return true;
    const DataType* at = &t;
    if (!t.zero_length() && t.kind == K::Array) {
      while (at->kind == K::Array && at->target != nullptr) at = at->target.get();
    }
    return at->zero_length();
  }

  DdtPtr make_pointer(const Aggregate& a) {
    DdtPtr refd = get(a.type_ref(), voidDdt_);
    int size = prog_.parse_int(a, Attribute::DW_AT_byte_size, prog_.dies().unit(a.unit()).pointer_size);
    // A loop back to this pointer made it already: use that.
    if (const auto it = by_offset_.find(a.offset()); it != by_offset_.end()) return it->second;
    if (size == maker_.organization().pointer_size) size = -1;
    DataTypePtr out;
    if (!is_db(*refd->type)) {
      out = must(maker_.pointer(refd->type, size));
    } else {
      out = must(maker_.resolve(must(maker_.pointer(refd->type, size)), edit::ConflictHandler::Default));
    }
    return ddt(out, nullptr, a.offset());
  }

  DdtPtr make_ptr_to_member(const Aggregate& a) {
    NamePtr dni = prog_.name_of(a);
    const Aggregate* type = a.type_ref();
    const Aggregate* containing = a.ref(Attribute::DW_AT_containing_type);
    if (type == nullptr || containing == nullptr) {
      m_.log("No type info for ptr_to_member: " + hex(a.offset()));
      return nullptr;
    }
    const int size = prog_.parse_int(a, Attribute::DW_AT_byte_size, prog_.dies().unit(a.unit()).pointer_size);
    DataTypePtr offset_type = m_.offset_type(size);
    std::string target = type->name().value_or(std::string(fd::container_type_name(type->tag())));
    const std::string name = "offset_in_" + containing->name().value_or("null") + "_to_" + target;
    if (offset_type == nullptr) throw JavaRuntimeError("java.lang.NullPointerException", "no offset type of " + std::to_string(size) + " bytes");
    DataTypePtr t = must(maker_.typedef_type(dni->parent_category_path(), name, offset_type));
    if (!dni->anonymous()) t = must(maker_.typedef_type(dni->parent_category_path(), dni->name(), t));
    return ddt(t, dni, a.offset());
  }

  DdtPtr make_typedef(const Aggregate& a) {
    NamePtr dni = prog_.name_of(a);
    const Aggregate* refd_a = a.type_ref();
    // A typedef of a base type: the base type maker makes a better one (int64_t and its like).
    if (refd_a != nullptr && refd_a->tag() == Tag::DW_TAG_base_type) return make_named_base_type(dni, *refd_a);
    DdtPtr refd = get(refd_a, voidDdt_);
    if (const auto it = by_offset_.find(a.offset()); it != by_offset_.end()) return it->second;
    const std::string dni_path = TypePath{dni->parent_category_path(), dni->name()}.text();
    bool same_name = equals_ignore_conflict(dni_path, path_of(*refd->type).text());
    if (!same_name && refd->type->kind == K::Pointer) {
      const DataType* p = refd->type.get();
      if (p->target != nullptr && p->target->kind == K::Pointer) p = p->target.get();  // Go's pointer to a pointer to a function definition
      if (p->target != nullptr && p->target->kind == K::Function) same_name = equals_ignore_conflict(dni_path, path_of(*p->target).text());
    }
    if (same_name) {
      if (prog_.options().elide_typedefs_with_same_name) {
        refd->offsets.insert(a.offset());
        return refd;
      }
      const std::string renamed = dni->name() + "_typedef";
      replace_name(dni, renamed, renamed);
    }
    DataTypePtr td = must(maker_.typedef_type(dni->parent_category_path(), dni->name(), refd->type));
    return ddt(must(maker_.typedef_replacement(td)), dni, a.offset());
  }

  DdtPtr make_unspecified(const Aggregate& a) {
    NamePtr dni = prog_.name_of(a);
    DataTypePtr t = dni->original ? m_.base_type(*dni->original) : nullptr;
    if (t == nullptr) return voidDdt_;
    return ddt(t, dni, a.offset());
  }

  TypeManager& m_;
  DwarfProgram& prog_;
  TypeMaker& maker_;
  DdtPtr voidDdt_;
  std::map<std::uint64_t, int> recursion_;
  std::map<std::uint64_t, DdtPtr> by_offset_;
  std::map<const DataType*, DdtPtr> by_instance_;

 public:
  [[nodiscard]] const DdtPtr& void_ddt() const { return voidDdt_; }
};

// DWARFDataTypeManager.

TypeManager::TypeManager(DwarfProgram& program, edit::TypeMaker& maker) : prog_(program), maker_(maker) {}

TypeManager::~TypeManager() = default;

DataTypePtr TypeManager::find_ghidra_type(const std::string& name) {
  // findGhidraType: the program's type of the name in the root, else the built-in's, cloned. A
  // built-in either way is the built-in's instance in the program, not a stored object.
  DataTypePtr t = must(maker_.find({}, name));
  if (t != nullptr && t->kind == K::BuiltIn) {
    DataTypePtr own = maker_.builtin(t->builtin->class_name);
    own->managed = true;
    return own;
  }
  if (t != nullptr) return t;
  return maker_.builtin_named(name);
}

Result<void> TypeManager::init() {
  try {
    void_ = find_ghidra_type("void");
    base_["void"] = void_;
    undefined1_ = find_ghidra_type("undefined1");
    base_["undefined1"] = undefined1_;
    null_pointer_ = must(maker_.resolve(must(maker_.pointer(void_, -1)), edit::ConflictHandler::Default));
    base_["nullptr"] = null_pointer_;
    base_["decltype(nullptr)"] = null_pointer_;
    untyped_ = {void_, find_ghidra_type("byte"), find_ghidra_type("word"), find_ghidra_type("dword"), find_ghidra_type("qword")};
    char_ = find_ghidra_type("char");
    uchar_ = find_ghidra_type("uchar");
    base_["char"] = char_;
    base_["signed char"] = char_;
    base_["unsigned char"] = uchar_;
    chars_ = {char_, find_ghidra_type("wchar16"), find_ghidra_type("wchar32")};
    std::map<std::string, DataTypePtr> ghidra;
    for (const auto& [dwarf, name] : kBaseNames) {
      auto& t = ghidra[std::string(name)];
      if (t == nullptr) t = find_ghidra_type(std::string(name));
      base_[std::string(dwarf)] = t;
    }
    bool_ = base_["bool"];
  } catch (const EditError& e) {
    return std::unexpected(e.error);
  }
  return {};
}

edit::DataTypePtr TypeManager::stored(const TypePath& path) {
  DataTypePtr t = must(maker_.find(path.category, path.name));
  if (t != nullptr && t->kind == K::BuiltIn) {
    DataTypePtr own = maker_.builtin(t->builtin->class_name);
    own->managed = true;
    return own;
  }
  return t;
}

void TypeManager::save_source_info(const DataType& t, const std::optional<SourceInfo>& dsi) {
  // isGoodDWARFSourceInfo: a file that isn't a built-in's.
  if (!dsi || dsi->filename.empty() || dsi->filename.find("built-in") != std::string::npos) return;
  const TypePath p = path_of(t);
  if (sources_.emplace(p, *dsi).second) source_order_.push_back(p);
}

void TypeManager::cache(std::uint64_t offset, const DataType& t) {
  const TypePath p = path_of(t);
  if (const auto it = offsets_.find(offset); it != offsets_.end()) {
    if (it->second == p) return;
    remappings_.push_back(it->second.text() + " -> " + p.text());
  }
  offsets_[offset] = p;
}

void TypeManager::add(std::uint64_t offset, const DataTypePtr& t, const std::optional<SourceInfo>& dsi) {
  cache(offset, *t);
  save_source_info(*t, dsi);
}

DataTypePtr TypeManager::make(const Aggregate& a) {
  TypeImporter importer(*this);
  DdtPtr pre = importer.get(&a, nullptr);
  if (pre == nullptr) return nullptr;
  DataTypePtr post = must(maker_.resolve(pre->type, edit::ConflictHandler::Dwarf));
  if (!is_db(*pre->type)) {
    // What each made type's DIEs gave is what it was stored as.
    GraphComparator(maker_, [&](const DataTypePtr& made, const DataTypePtr& kept) {
      Ddt* d = importer.by_instance(made.get());
      if (d != nullptr && kept != nullptr) {
        if (d->type == made) {
          for (const std::uint64_t o : d->offsets) cache(o, *kept);
        }
        save_source_info(*kept, d->dsi);
      }
      return true;
    }).compare(pre->type, post);
  }
  cache(a.offset(), *post);
  save_source_info(*post, pre->dsi);
  return post;
}

DataTypePtr TypeManager::data_type(const Aggregate* a, const DataTypePtr& fallback) {
  if (a == nullptr) return fallback;
  DataTypePtr result;
  if (const auto it = offsets_.find(a->offset()); it != offsets_.end()) result = stored(it->second);
  if (result == nullptr) {
    try {
      result = make(*a);
    } catch (const formats::IoError& e) {
      log("Problem while retrieving data type in DIE " + std::to_string(a->offset()) + ": " + formats::java_text(e));
    } catch (const fd::ExpressionError& e) {
      log("Problem while retrieving data type in DIE " + std::to_string(a->offset()) + ": " + e.message());
    }
  }
  return result != nullptr ? result : fallback;
}

DataTypePtr TypeManager::data_type(std::uint64_t offset, const DataTypePtr& fallback) {
  const auto it = offsets_.find(offset);
  DataTypePtr result = it != offsets_.end() ? stored(it->second) : nullptr;
  return result != nullptr ? result : fallback;
}

DataTypePtr TypeManager::variable_type(const Aggregate* a) {
  DataTypePtr t = data_type(a, void_);
  if (t != nullptr && t->kind == K::Function) t = pointer_to(t);
  return t;
}

DataTypePtr TypeManager::pointer_to(const DataTypePtr& t, int size) { return must(maker_.pointer(t, size)); }

DataTypePtr TypeManager::offset_type(int size) const {
  for (const DataTypePtr& t : untyped_) {
    if (t != nullptr && maker_.length(*t) == size) return t;
  }
  return nullptr;
}

DataTypePtr TypeManager::unspecified_array() {
  const TypePath path{{"DWARF"}, ".unknown_array"};
  DataTypePtr t = stored(path);
  if (t == nullptr) {
    DataTypePtr s = maker_.structure(path.category, path.name, 0);
    maker_.set_default_packing(*s);
    s->description = "Zero length data type for arrays that do not have element info";
    t = must(maker_.resolve(s, edit::ConflictHandler::Default));
  }
  return t;
}

DataTypePtr TypeManager::base_type(const std::string& name) {
  const auto it = base_.find(name);
  return it != base_.end() ? fresh(it->second) : nullptr;
}

std::vector<DataTypePtr> TypeManager::conflicts(const TypePath& path) { return must(maker_.by_base_name(path.category, path.name)); }

DataTypePtr TypeManager::base_type(const std::optional<std::string>& name, int size, int encoding, bool explicit_size) {
  std::string mangled;
  if (name) {
    if (const auto it = base_.find(*name); it != base_.end()) {
      const DataType& t = *it->second;
      // isEncodingCompatible: a signed one for signed, unsigned for unsigned.
      bool compatible = true;
      if (TypeMaker::is_integer(t)) {
        if (encoding == kAteSigned) compatible = t.builtin->is_signed == 1;
        if (encoding == kAteUnsigned) compatible = t.builtin->is_signed != 1;
      }
      if (maker_.aligned_length(t) == size && compatible) return fresh(it->second);
    }
    mangled = *name + std::string(kMangle) + "_" + std::to_string(size) + "_" + std::to_string(encoding);
    if (const auto it = base_.find(mangled); it != base_.end()) return fresh(it->second);
  }
  // getCorrectDTMForFixedLengthTypes: a size in the name that matches is a fixed-size type.
  const auto program_sizes = [&]() {
    if (explicit_size) return false;
    if (!prog_.options().special_case_sized_base_types) return true;
    const int named = explicit_size_of(name);
    return !(named != -1 && named / 8 == size);
  };
  DataTypePtr t;
  switch (encoding) {
    case kAteAddress: t = void_; break;
    case kAteBoolean: t = size == 1 ? fresh(bool_) : nullptr; break;
    case kAteFloat: t = must(maker_.float_type(size, program_sizes())); break;
    case kAteSigned: t = must(maker_.signed_integer(size, program_sizes())); break;
    case kAteUnsigned: t = must(maker_.unsigned_integer(size, program_sizes())); break;
    case kAteSignedChar: t = char_; break;
    case kAteUnsignedChar: t = uchar_; break;
    case kAteUtf:
      for (const DataTypePtr& c : chars_) {
        if (c != nullptr && maker_.length(*c) == size) t = c;
        if (t != nullptr) break;
      }
      break;
    default: break;
  }
  if (t == nullptr || t->kind == K::Default) {
    if (t == nullptr) t = offset_type(size);
  }
  if (t == nullptr) t = must(maker_.array(edit::TypeMaker::default_type(), size, -1));
  if (name) {
    DataTypePtr td = must(maker_.typedef_type(prog_.root()->category_path(), *name, t));
    t = must(maker_.resolve(must(maker_.typedef_replacement(td)), edit::ConflictHandler::Default));
    base_[mangled] = t;
  }
  return t;
}

DataTypePtr TypeManager::fresh(const DataTypePtr& t) {
  if (t == nullptr || !t->program_id || t->kind == K::BuiltIn) return t;
  return must(maker_.stored(*t->program_id));
}

std::vector<TypePath> TypeManager::imported_types() const { return source_order_; }

std::optional<SourceInfo> TypeManager::source_info(const DataType& t) const {
  const auto it = sources_.find(path_of(t));
  if (it == sources_.end()) return std::nullopt;
  return it->second;
}

Result<void> TypeManager::import_all(const Stepper& step) {
  for (const Aggregate* a : prog_.dies().all_aggregates()) {
    if (!fd::is_type(a->tag())) continue;
    auto r = step([&]() -> Result<void> {
      try {
        make(*a);
      } catch (const EditError& e) {
        return std::unexpected(e.error);
      } catch (const JavaRuntimeError& e) {
        // An IllegalArgumentException (a structure inside itself) is only its message.
        if (e.type == "java.lang.IllegalArgumentException") {
          log("Failed to process DWARF DIE " + hex(a->offset()) + ": " + e.what());
        } else {
          log("Error when processing DWARF information for DIE " + hex(a->offset()) + ": " + e.type + ": " + e.what());
        }
      } catch (const formats::IoError& e) {
        log("Error when processing DWARF information for DIE " + hex(a->offset()) + ": " + formats::java_text(e));
      } catch (const fd::ExpressionError& e) {
        log("Error when processing DWARF information for DIE " + hex(a->offset()) + ": " + e.message());
      }
      return {};
    });
    maker_.release();  // nothing of the session is kept but the paths
    if (!r) return r;
  }
  return {};
}

DataTypePtr TypeManager::function_signature(const Aggregate& a) {
  // getFuncDIEA: a call site's or inlined subroutine's head is of another tag, so it goes.
  switch (a.tag()) {
    case Tag::DW_TAG_gnu_call_site:
    case Tag::DW_TAG_call_site:
    case Tag::DW_TAG_inlined_subroutine: {
      if (a.fragments().size() == 1) return nullptr;
      const Aggregate rest(a.dies(), std::vector<const Die*>(a.fragments().begin() + 1, a.fragments().end()));
      return function_definition(rest, prog_.name_of(rest));
    }
    case Tag::DW_TAG_subprogram: return function_definition(a, prog_.name_of(a));
    default: return nullptr;
  }
}

DataTypePtr TypeManager::function_definition(const Aggregate& a, const NamePtr& name) {
  // createFunctionDefinitionDataType: of types already resolved.
  DataTypePtr ret = variable_type(a.type_ref());
  bool this_param = false;
  std::vector<DataType::Parameter> params;
  for (const Aggregate* p : a.function_params()) {
    DataTypePtr t = variable_type(p->type_ref());
    if (t == nullptr || maker_.length(*t) <= 0) {
      const Aggregate* pt = p->type_ref();
      log("Bad function parameter type for function " + TypePath{name->category_path(), {}}.text() + ", param " + std::to_string(params.size()) +
          ", func die " + hex(a.offset()) + ", param type die: " + (pt != nullptr ? hex(pt->offset()) : std::string("null")));
      return nullptr;
    }
    params.push_back(must(maker_.parameter(p->name(), t, std::nullopt)));
    this_param |= is_this_param(*p);
  }
  DataTypePtr f = maker_.function(name->parent_category_path(), name->name());
  must(maker_.set_return(*f, ret));
  f->noreturn = a.get_bool(Attribute::DW_AT_noreturn, false);
  maker_.set_arguments(*f, std::move(params));
  if (!a.dies().children_of(a.head().index).empty()) {
    for (const Die* d : a.dies().children_of(a.head().index)) {
      if (d->tag() == Tag::DW_TAG_unspecified_parameters) f->varargs = true;
    }
  }
  if (this_param) f->convention = "__thiscall";
  return f;
}

}  // namespace geryon::analysis::dwarf
