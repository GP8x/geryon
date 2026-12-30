// The type appliers (TypeApplierFactory and its MsTypeApplier classes) and
// PdbPrimitiveTypeApplicator: what each type record becomes, made as Java makes it.

#include <regex>

#include "geryon/base/java_char.hh"
#include "geryon/demangle/microsoft.hh"
#include "geryon/program/data_types.hh"
#include "pdb/applicator_internal.hh"
#include "pdb/cpp_composite.hh"

namespace geryon::analysis::pdb {

namespace {

using K = DataType::Kind;
using edit::TypeMaker;

#include "pdb/primitive_table.inc"

const fp::PrimitiveType* as_primitive(const fp::MsTypePtr& t) { return dynamic_cast<const fp::PrimitiveType*>(t.get()); }
bool is_no_type(const fp::MsTypePtr& t) {
  const auto* p = as_primitive(t);
  return p != nullptr && p->no_type();
}

std::string hex8(std::uint32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof buf, "%08x", v);
  return buf;
}

}  // namespace

/// MDMangUtils.standarizeSymbolPathUnderscores: a local namespace's "`n'" made "__ln".
SymbolPath standardize_underscores(SymbolPath path) {
  static const std::regex kWhole(R"(^`([0-9]+)'$)");
  static const std::regex kEmbedded(R"(::`([0-9]+)'::)");
  for (std::string& part : path.parts) {
    std::smatch m;
    if (std::regex_search(part, m, kWhole)) {
      part = "__l" + m[1].str();
    } else {
      part = std::regex_replace(part, kEmbedded, "::__l$1::");
    }
  }
  return path;
}

/// AbstractComplexTypeApplier.getSymbolPath(name, mangledName).
SymbolPath complex_symbol_path(const std::optional<std::string>& name, const std::optional<std::string>& mangled) {
  if (!name) throw JavaError("java.lang.NullPointerException", "name is null");
  // A name of 4,096 characters was cut short (Java counts UTF-16 units).
  const bool truncated = java_char::utf16_length(*name) == 4096;
  std::optional<SymbolPath> path;
  if (mangled) {
    if (auto parts = demangle::microsoft_type_symbol_path(*mangled, truncated ? std::nullopt : name)) path = SymbolPath{std::move(*parts)};
  }
  if (!path) {
    path = standardize_underscores(SymbolPath::parse(*name));
    if (truncated) path->parts.back() += "_truncated";
  }
  return *path;
}

std::optional<SymbolPath> complex_type_symbol_path(Applicator& a, const fp::RecordNumber& n) {
  const fp::MsTypePtr t = a.type_record(n);
  const auto* c = dynamic_cast<const fp::ComplexType*>(t.get());
  if (c == nullptr) return std::nullopt;
  if (CppComposite* cpp = a.class_type(c->record)) return cpp->path;
  return complex_symbol_path(c->complex_name, c->mangled_name);
}

namespace {

/// DataTypeUtilities.getNameWithoutConflict, then the spaces and stars DataTypeNamingUtil changes.
std::string mangle_type_name(const DataTypePtr& dt) {
  if (dt == nullptr) return "undefined";
  std::string name = TypeMaker::name_of(*dt);
  const DataType* base = dt.get();
  while (base != nullptr && (base->kind == K::Pointer || base->kind == K::Array)) base = base->target.get();
  const auto can_conflict = [](const DataType* t) { return t != nullptr && (t->kind != K::BuiltIn || t->kind == K::Pointer); };
  if (can_conflict(dt.get()) && base != nullptr && (base == dt.get() || can_conflict(base))) {
    if (base == dt.get()) {
      name = std::string(program::without_conflict(name));
    } else {
      static const std::regex kDecorations(R"((( \*\d*)|(\[\d+\]))+$)");
      std::smatch m;
      std::string decorations;
      std::string stem = name;
      if ((name.find('*') != std::string::npos || name.find('[') != std::string::npos) && std::regex_search(name, m, kDecorations)) {
        decorations = name.substr(static_cast<std::size_t>(m.position(0)));
        stem = name.substr(0, name.size() - decorations.size());
      }
      name = std::string(program::without_conflict(stem)) + decorations;
    }
  }
  std::string out;
  for (const char c : name) {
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

}  // namespace

// --- TypeApplierFactory -----------------------------------------------------------------------

Applier applier_for(int pdb_id) {
  switch (pdb_id) {
    case -1: return Applier::Primitive;
    case 0x0001:
    case 0x1001: return Applier::Modifier;
    case 0x0002:
    case 0x1002: return Applier::Pointer;
    case 0x0003:
    case 0x1003:
    case 0x1503: return Applier::Array;
    case 0x0004:
    case 0x0005:
    case 0x0006:
    case 0x1004:
    case 0x1005:
    case 0x1006:
    case 0x1504:
    case 0x1505:
    case 0x1506:
    case 0x1519:
    case 0x1608:
    case 0x1609: return Applier::Composite;
    case 0x0007:
    case 0x1007:
    case 0x1507: return Applier::Enum;
    case 0x0008:
    case 0x1008: return Applier::Procedure;
    case 0x0009:
    case 0x1009: return Applier::MemberFunction;
    case 0x000a: return Applier::VtShape;
    case 0x0201:
    case 0x1201: return Applier::ArgumentsList;
    case 0x0204:
    case 0x1203: return Applier::FieldList;
    case 0x0206:
    case 0x1205: return Applier::Bitfield;
    case 0x0400:
    case 0x0401:
    case 0x0402:
    case 0x1400:
    case 0x1401:
    case 0x1402: return Applier::BaseClass;
    case 0x0403:
    case 0x1502: return Applier::Enumerate;
    case 0x0406:
    case 0x1405:
    case 0x150d: return Applier::Member;
    case 0x0409:
    case 0x1408:
    case 0x140d:
    case 0x1510:
    case 0x1512: return Applier::Nested;
    case 0x040a:
    case 0x040d:
    case 0x1409:
    case 0x140c: return Applier::VftPointer;
    case 0x1606:
    case 0x1607: return Applier::UdtSourceLine;
    default: return Applier::NoType;  // the overloaded and one methods among them
  }
}

bool makes_data_type(Applier a) {
  switch (a) {
    case Applier::Primitive:
    case Applier::Modifier:
    case Applier::Pointer:
    case Applier::Array:
    case Applier::Composite:
    case Applier::Enum:
    case Applier::Procedure:
    case Applier::MemberFunction:
    case Applier::VtShape:
    case Applier::Bitfield: return true;
    default: return false;
  }
}

const char* applier_class(Applier a) {
  static constexpr const char* kNames[] = {"NoTypeApplier", "PrimitiveTypeApplier", "ModifierTypeApplier", "PointerTypeApplier",
                                           "ArrayTypeApplier", "CompositeTypeApplier", "EnumTypeApplier", "ProcedureTypeApplier",
                                           "MemberFunctionTypeApplier", "VtShapeTypeApplier", "ArgumentsListTypeApplier", "FieldListTypeApplier",
                                           "BitfieldTypeApplier", "BaseClassTypeApplier", "EnumerateTypeApplier", "MemberTypeApplier",
                                           "NestedTypeApplier", "VirtualFunctionTablePointerTypeApplier", "UdtSourceLineTypeApplier"};
  return kNames[static_cast<int>(a)];
}

// --- PdbPrimitiveTypeApplicator ---------------------------------------------------------------

namespace {

/// The primitive applicator's work, on the applicator's maker.
class PrimitiveMaker {
 public:
  PrimitiveMaker(Applicator& a, Applicator::Primitives& p) : a_(a), p_(p), maker_(a.maker) {}

  DataTypePtr resolve(const DataTypePtr& t) { return must(maker_.resolve(t, edit::ConflictHandler::ReplaceEmptyStructs)); }
  DataTypePtr builtin(const char* cls) { return maker_.builtin(cls); }

  /// NO_TYPE_DATATYPE: a typedef "<NoType>" of undefined1, the same one each time.
  DataTypePtr no_type() { return cached(p_.no_type, [&] { return must(maker_.typedef_type({}, "<NoType>", must(maker_.undefined(1)))); }); }
  DataTypePtr void_type() { return cached(p_.void_type, [&] { return resolve(builtin("VoidDataType")); }); }
  DataTypePtr char_type() { return cached(p_.char_type, [&] { return resolve(builtin("CharDataType")); }); }
  DataTypePtr signed_char() { return cached(p_.signed_char, [&] { return resolve(builtin("SignedCharDataType")); }); }
  DataTypePtr unsigned_char() { return cached(p_.unsigned_char, [&] { return resolve(builtin("UnsignedCharDataType")); }); }
  DataTypePtr char8() { return cached(p_.char8, [&] { return resolve(builtin("UnsignedCharDataType")); }); }
  DataTypePtr unicode16() { return builtin("WideChar16DataType"); }
  DataTypePtr unicode32() { return builtin("WideChar32DataType"); }
  DataTypePtr wide_char() { return builtin("WideCharDataType"); }

  /// The getNBit* integer getters: the built-in where the organization's size matches, else a
  /// typedef of the integral type of that size.
  DataTypePtr sized(const std::string& name, int size, int organization_size, const char* builtin_class, bool is_signed) {
    if (auto it = p_.others.find(name); it != p_.others.end()) return it->second;
    DataTypePtr type;
    if (organization_size == size) {
      type = builtin(builtin_class);
    } else {
      type = create_typedef(name, is_signed ? integral(size) : unsigned_integral(size));
    }
    DataTypePtr resolved = resolve(type);
    p_.others[name] = resolved;
    return resolved;
  }
  DataTypePtr integral(int size) {
    if (auto it = p_.integral.find(size); it != p_.integral.end()) return it->second;
    return p_.integral[size] = resolve(must(maker_.signed_integer(size, true)));
  }
  DataTypePtr unsigned_integral(int size) {
    if (auto it = p_.unsigned_integral.find(size); it != p_.unsigned_integral.end()) return it->second;
    return p_.unsigned_integral[size] = resolve(must(maker_.unsigned_integer(size, true)));
  }
  /// createTypedef: none of PDB's names is one getTypedefReplacement remaps.
  DataTypePtr create_typedef(const std::string& name, const DataTypePtr& base) { return resolve(must(maker_.typedef_type({}, name, base))); }
  DataTypePtr named_sized(const std::string& name, int size) { return resolve(must(maker_.typedef_type({}, name, must(maker_.undefined(size))))); }
  DataTypePtr real(int size, const std::string& name) {
    if (auto it = p_.others.find(name); it != p_.others.end()) return it->second;
    DataTypePtr resolved;
    if (auto it = p_.floats.find(size); it != p_.floats.end()) {
      resolved = it->second;
    } else {
      resolved = resolve(must(maker_.float_type(size, true)));
      p_.floats[size] = resolved;
      // Not a float Ghidra has: an undefined type, behind a typedef of the PDB's name.
      if (resolved->kind == K::BuiltIn && resolved->builtin != nullptr && resolved->builtin->repr.starts_with("Undefined")) {
        resolved = resolve(create_typedef(name, resolved));
      }
    }
    p_.others[name] = resolved;
    return resolved;
  }
  DataTypePtr complex(int size) {
    if (auto it = p_.complex.find(size); it != p_.complex.end()) return it->second;
    DataTypePtr dt;
    switch (size) {
      case 32: dt = builtin("Complex8DataType"); break;
      case 64: dt = builtin("Complex16DataType"); break;
      case 80: dt = named_sized("T_CPLX80", 20); break;
      case 128: dt = builtin("Complex32DataType"); break;
      default: throw JavaError("ghidra.util.exception.AssertException", "Programming error: Complex size not supported" + std::to_string(size));
    }
    return p_.complex[size] = resolve(dt);
  }
  DataTypePtr boolean(int size, const std::string& name) {
    if (auto it = p_.others.find(name); it != p_.others.end()) return it->second;
    DataTypePtr dt = size == 1 ? builtin("BooleanDataType") : integral(size);
    return p_.others[name] = resolve(dt);
  }
  /// getPointerType: the default size where the organization's matches.
  DataTypePtr pointer(int size, const DataTypePtr& base) {
    if (maker_.organization().pointer_size == size) return must(maker_.pointer(base, -1));
    return must(maker_.pointer(base, size));
  }

  DataTypePtr base(Base b, const fp::PrimitiveType& type) {
    const compat::DataOrganization& org = maker_.organization();
    switch (b) {
      case Base::NoOf: return no_type();
      case Base::Void: return void_type();
      case Base::Char: return char_type();
      case Base::SignedChar: return signed_char();
      case Base::UnsignedChar: return unsigned_char();
      case Base::Char8: return char8();
      case Base::Unicode16: return unicode16();
      case Base::Unicode32: return unicode32();
      case Base::WideChar: return wide_char();
      case Base::Integer8: return sized("int8", 1, org.int_size, "IntegerDataType", true);
      case Base::UnsignedInteger8: return sized("uint8", 1, org.int_size, "UnsignedIntegerDataType", false);
      case Base::Integer16: return sized("int16", 2, org.int_size, "IntegerDataType", true);
      case Base::UnsignedInteger16: return sized("uint16", 2, org.int_size, "UnsignedIntegerDataType", false);
      case Base::Short16: return sized("short16", 2, org.short_size, "ShortDataType", true);
      case Base::UnsignedShort16: return sized("ushort16", 2, org.short_size, "UnsignedShortDataType", false);
      case Base::Integer32: return sized("int32", 4, org.int_size, "IntegerDataType", true);
      case Base::UnsignedInteger32: return sized("uint32", 4, org.int_size, "UnsignedIntegerDataType", false);
      case Base::Long32: return sized("long32", 4, org.long_size, "LongDataType", true);
      case Base::UnsignedLong32: return sized("ulong32", 4, org.long_size, "UnsignedLongDataType", false);
      case Base::Long64: return sized("long64", 8, org.long_size, "LongDataType", true);
      case Base::UnsignedLong64: return sized("ulong64", 8, org.long_size, "UnsignedLongDataType", false);
      case Base::Integer64: return sized("int64", 8, org.int_size, "IntegerDataType", true);
      case Base::UnsignedInteger64: return sized("uint64", 8, org.int_size, "UnsignedIntegerDataType", false);
      // get128BitLongType keeps its result under the unsigned one's name too.
      case Base::Long128: return sized("ulong128", 16, org.long_size, "LongDataType", true);
      case Base::UnsignedLong128: return sized("ulong128", 16, org.long_size, "UnsignedLongDataType", false);
      case Base::Integer128: return sized("int128", 16, org.int_size, "IntegerDataType", true);
      case Base::UnsignedInteger128: return sized("uint128", 16, org.int_size, "UnsignedIntegerDataType", false);
      case Base::Real16: return real(2, "float16");
      case Base::Real32: return real(4, "float32");
      case Base::PartialPrecisionReal32: return named_sized("T_REAL32PP", 4);
      case Base::Real48: return real(6, "float48");
      case Base::Real64: return real(8, "float64");
      case Base::Real80: return real(10, "float80");
      case Base::Real128: return real(16, "float128");
      // The complex getters' sizes are bits and bytes mixed: only 128 is one getComplexType has.
      case Base::Complex16: return complex(16);
      case Base::Complex32: return complex(4);
      case Base::PartialPrecisionComplex32: return named_sized("T_CPLX32PP", 8);
      case Base::Complex48: return complex(48);
      case Base::Complex64: return complex(8);
      case Base::Complex80: return complex(10);
      case Base::Complex128: return complex(128);
      case Base::Boolean8: return boolean(1, "T_BOOL08");
      case Base::Boolean16: return boolean(2, "T_BOOL16");
      case Base::Boolean32: return boolean(4, "T_BOOL32");
      case Base::Boolean64: return boolean(8, "T_BOOL64");
      case Base::Boolean128: return boolean(16, "T_BOOL128");
      case Base::CreateTypedefNamedSizedOf: return named_sized(type.type_string, type.type_size);
      case Base::CreateUnmappedPdbOf: {
        char buf[32];
        std::snprintf(buf, sizeof buf, "UnmappedPdbType%04X", static_cast<unsigned>(type.number));
        return named_sized(buf, 1);
      }
      case Base::CVInternal: return named_sized("CVInternal", 1);
      case Base::Bool32FF: return named_sized("T_BOOL32FF", 4);
    }
    return nullptr;
  }

 private:
  template <class F>
  DataTypePtr cached(DataTypePtr& slot, F make) {
    if (!slot) slot = make();
    return slot;
  }
  Applicator& a_;
  Applicator::Primitives& p_;
  TypeMaker& maker_;
};

}  // namespace

DataTypePtr Applicator::primitive(const fp::PrimitiveType& type) {
  // PrimitiveTypeApplier.applyPrimitiveMsType: what's made already, else made and kept.
  const fp::RecordNumber n = fp::RecordNumber::type(type.number);
  if (DataTypePtr existing = data_type(n)) return existing;
  if (!primitives_) primitives_ = std::make_unique<Primitives>();
  PrimitiveMaker pm(*this, *primitives_);
  const auto it = std::lower_bound(std::begin(kCases), std::end(kCases), type.number, [](const PrimitiveCase& c, std::int32_t v) { return c.number < v; });
  DataTypePtr made;
  if (it != std::end(kCases) && it->number == type.number) {
    made = pm.base(it->base, type);
    if (it->pointer) made = pm.pointer(type.type_size, made);
  }
  // A primitive the switch doesn't have makes nothing: apply reports false.
  if (made) put_data_type(n, made);
  return made;
}

// --- The appliers -------------------------------------------------------------------------------

namespace {

/// FieldListTypeApplier.getFieldLists: the lists, an index record's continuation added.
struct FieldLists {
  std::vector<fp::MsTypePtr> bases, members, methods, non_static, statics, vft_ptrs, nested, enumerates;
};

FieldLists field_lists(Applicator& a, const fp::RecordNumber& n);

FieldLists field_lists(Applicator& a, const fp::FieldListType& list) {
  FieldLists out;
  out.bases = list.base_classes;
  out.members = list.members;
  out.methods = list.methods;
  out.non_static = list.non_static_members;
  out.statics = list.static_members;
  out.vft_ptrs = list.vft_pointers;
  out.nested = list.nested_types;
  out.enumerates = list.enumerates;
  for (const fp::MsTypePtr& index : list.indexes) {
    const fp::RecordNumber sub = static_cast<const fp::IndexType&>(*index).referenced;
    if (a.applier(sub) == Applier::FieldList) {
      FieldLists more = field_lists(a, sub);
      const auto append = [](std::vector<fp::MsTypePtr>& to, const std::vector<fp::MsTypePtr>& from) { to.insert(to.end(), from.begin(), from.end()); };
      append(out.bases, more.bases);
      append(out.members, more.members);
      append(out.methods, more.methods);
      append(out.non_static, more.non_static);
      append(out.statics, more.statics);
      append(out.vft_ptrs, more.vft_ptrs);
      append(out.nested, more.nested);
      append(out.enumerates, more.enumerates);
    }
    // else "referenceTypeApplier is not FieldListTypeApplier", logged
  }
  return out;
}

FieldLists field_lists(Applicator& a, const fp::RecordNumber& n) {
  const fp::MsTypePtr t = a.type_record(n);
  if (is_no_type(t)) return {};
  if (const auto* list = dynamic_cast<const fp::FieldListType*>(t.get())) return field_lists(a, *list);
  throw fp::PdbError(t->class_name() + " seen where FieldListMsType expected for record number " + n.str());
}

/// getFieldListApplierSpecial: a field list's applier, or the PdbException.
void check_field_list_applier(Applicator& a, const fp::RecordNumber& n) {
  if (n.no_type()) return;
  if (a.applier(n) != Applier::FieldList) throw fp::PdbError("Problem creating field list");
}

DataTypePtr apply_modifier(Applicator& a, const fp::ModifierType& t) { return a.data_type_or_schedule(t.modified); }

/// ArrayTypeApplier.calculateNumElements: -1 where the size isn't a multiple of the element's.
int array_elements(Applicator& a, const fp::ArrayType& t, DataTypePtr& element) {
  std::int64_t element_size = a.maker.length(*element);
  if (element_size > INT32_MAX) {
    element = must(a.maker.undefined(1));
    element_size = 1;
  } else if (element_size == 0) {
    element_size = 1;
  }
  const std::int64_t size = a.to_long(t.array_size);
  std::int64_t count = size / element_size;
  if (count > INT32_MAX) {
    count = 1;
  } else if (size == 0) {
    count = 0;
  } else if (size % element_size != 0) {
    return -1;
  }
  return static_cast<int>(count);
}

DataTypePtr apply_array(Applicator& a, const fp::ArrayType& t) {
  DataTypePtr element = a.data_type_or_schedule(t.element);
  if (!element) return nullptr;
  int count = array_elements(a, t, element);
  if (count == -1) {
    element = must(a.maker.undefined(1));
    count = a.to_int(t.array_size);
  }
  return must(a.maker.array(element, count, -1));
}

DataTypePtr apply_bitfield(Applicator& a, const fp::BitfieldType& t) {
  DataTypePtr base = a.data_type_or_schedule(t.element);
  if (!base) return nullptr;
  auto bf = pdb_bitfield(a.maker, base, t.length, t.position, a.bit_offsets);
  if (!bf) throw fp::PdbError("Problem creating PdbBitField for " + t.name() + ", error: ghidra.program.model.data.InvalidDataTypeException: " + bf.error().message);
  return *bf;
}

/// PointerTypeApplier.getCategoryPathForMemberPointer.
std::vector<std::string> member_pointer_category(Applicator& a, const fp::RecordNumber& containing);

DataTypePtr apply_pointer(Applicator& a, const fp::PointerType& t) {
  using Mode = fp::PointerType::Mode;
  DataTypePtr underlying = a.data_type_or_schedule(t.underlying);
  if (!underlying) return nullptr;
  const int size = static_cast<int>(t.size());
  const auto stub = [&]() -> DataTypePtr {
    const fp::MsTypePtr under = a.type_record(t.underlying);
    static constexpr const char* kKinds[] = {"invalid", "near", "far", "huge", "base(seg)", "base(val)", "base(segval)", "base(addr)",
                                             "base(segaddr)", "base(type)", "base(addr)", "", "far32", "far64", "unspecified"};
    static constexpr const char* kModes[] = {"", "*", "&", "::*", "::*", "&&", ""};
    const std::string name = "StubPtr" + std::to_string(8 * size) + "_" + kKinds[static_cast<int>(t.kind) + 1] + kModes[static_cast<int>(t.mode) + 1] +
                             "_To_" + under->name();
    return a.maker.structure(a.categories().anonymous_types(), name, size);
  };
  switch (t.mode) {
    case Mode::Pointer:
    case Mode::LvalueReference:
    case Mode::RvalueReference: {
      if (size > 8) return stub();  // PointerDataType.MAX_POINTER_SIZE_BYTES
      const int length = size == a.maker.organization().pointer_size ? -1 : size;
      return must(a.maker.pointer(underlying, length));
    }
    case Mode::MemberDataPointer:
    case Mode::MemberFunctionPointer: {
      const std::string text = t.str();
      const std::string name = (t.mode == Mode::MemberFunctionPointer ? "pmf_" : "pdm_") + hex8(static_cast<std::uint32_t>(java_char::string_hash(text)));
      DataTypePtr dt = a.maker.structure(member_pointer_category(a, t.member_pointer_class), name, size);
      dt->description = text;
      return dt;
    }
    case Mode::Invalid:
    case Mode::Reserved:
      // "Unable to process PointerMode ... Using default Pointer.": PointerDataType.dataType.
      return must(a.maker.pointer(nullptr, -1));
  }
  throw fp::PdbError("PDB Error: unhandled PointerMode in class ghidra.app.util.pdb.pdbapplicator.PointerTypeApplier");
}

/// AbstractComplexTypeApplier.getFixedSymbolPath.
SymbolPath fixed_symbol_path(Applicator& a, const fp::ComplexType& t) {
  if (CppComposite* c = a.class_type(t.record)) return c->path;
  SymbolPath path = complex_symbol_path(t.complex_name, t.mangled_name);
  return ghidra_path_name(path, a.mapped(t.record).number, a.profile);
}

std::vector<std::string> member_pointer_category(Applicator& a, const fp::RecordNumber& containing) {
  const fp::MsTypePtr type = a.type_record(containing);
  if (const auto* c = dynamic_cast<const fp::CompositeType*>(type.get()); c != nullptr && a.applier(containing) == Applier::Composite) {
    std::vector<std::string> category = a.categories().category(fixed_symbol_path(a, *c));
    category.push_back("!internals");
    return category;
  }
  return a.categories().anonymous_types();
}

/// The data types getDataType knows for a record, without scheduling.
DataTypePtr known(Applicator& a, const fp::RecordNumber& n) { return a.data_type(n); }

// Enum.

DataTypePtr apply_enum(Applicator& a, const fp::EnumType& type) {
  const auto defined = std::dynamic_pointer_cast<const fp::EnumType>(a.mapped_type_record(type.record));
  if (!defined) throw JavaError("java.lang.ClassCastException", "not an enum");
  const auto underlying = known(a, defined->underlying);
  const int length = underlying ? std::max(a.maker.length(*underlying), 1) : 1;
  const bool is_signed = underlying && TypeMaker::is_integer(*underlying) && underlying->builtin != nullptr && underlying->builtin->is_signed == 1;
  const SymbolPath fixed = fixed_symbol_path(a, *defined);
  DataTypePtr e = a.maker.enumeration(a.categories().category(fixed.parent()), fixed.name(), length);
  check_field_list_applier(a, defined->field_list);
  FieldLists lists = field_lists(a, defined->field_list);
  if (!lists.methods.empty()) a.predefine_class(fixed_symbol_path(a, *defined));
  const std::uint64_t mask = length == 1 ? 0xff : length == 2 ? 0xffff : length == 4 ? 0xffffffffULL : ~0ULL;
  (void)is_signed;  // narrowingConversion masks whatever the signedness
  for (const fp::MsTypePtr& m : lists.enumerates) {
    const auto& en = static_cast<const fp::EnumerateType&>(*m);
    const std::string name = SymbolPath::parse(en.enumerate_name).name();
    // BigInteger.longValue, then the mask.
    const auto value = static_cast<std::int64_t>(static_cast<std::uint64_t>(static_cast<fp::UInt128>(en.numeric.value)) & mask);
    must(a.maker.add_value(*e, name, value));
  }
  a.put_data_type(defined->record, e);
  return e;
}

// Functions.

struct FunctionParts {
  fp::RecordNumber return_type, arguments;
  std::optional<fp::RecordNumber> this_pointer, containing;
  fp::CallingConvention convention = fp::CallingConvention::Unknown;
  bool constructor = false;
  bool member = false;
};

FunctionParts function_parts(const fp::MsType& t) {
  FunctionParts p;
  if (const auto* proc = dynamic_cast<const fp::ProcedureType*>(&t)) {
    p.return_type = proc->return_type;
    p.arguments = proc->arguments;
    p.convention = proc->convention;
  } else {
    const auto& mf = static_cast<const fp::MemberFunctionType&>(t);
    p.member = true;
    p.return_type = mf.return_type;
    p.arguments = mf.arguments;
    p.this_pointer = mf.this_pointer;
    p.containing = mf.containing_class;
    p.convention = mf.convention;
    p.constructor = mf.attributes.is_constructor();
  }
  return p;
}

std::vector<fp::RecordNumber> argument_records(Applicator& a, const fp::RecordNumber& n) {
  const fp::MsTypePtr t = a.type_record(n);
  if (const auto* args = dynamic_cast<const fp::ArgumentsListType*>(t.get())) return args->arguments;
  if (is_no_type(t)) return {};
  throw fp::PdbError("Expecting arguments list but got: " + t->class_name());
}

/// MemberFunctionTypeApplier.getClassSymbolPath.
std::optional<SymbolPath> class_symbol_path(Applicator& a, const fp::RecordNumber& n) {
  const fp::MsTypePtr t = a.type_record(n);
  const auto* c = dynamic_cast<const fp::CompositeType*>(t.get());
  if (c == nullptr || a.applier(n) != Applier::Composite) return std::nullopt;
  return fixed_symbol_path(a, *c);
}

DataTypePtr apply_function(Applicator& a, const fp::MsType& type) {
  const FunctionParts p = function_parts(type);
  // precheckOrScheduleDependencies: everything it uses scheduled before failing.
  bool done = a.data_type_or_schedule(p.return_type) != nullptr;
  const std::vector<fp::RecordNumber> args = argument_records(a, p.arguments);
  for (const fp::RecordNumber& arg : args) done = (a.data_type_or_schedule(arg) != nullptr) && done;
  if (p.this_pointer) done = (a.data_type_or_schedule(*p.this_pointer) != nullptr) && done;
  if (p.containing) done = (a.data_type_or_schedule(*p.containing) != nullptr) && done;
  if (!done) return nullptr;

  // processContainingType: the class, predefined.
  std::optional<SymbolPath> container;
  if (p.containing) {
    container = class_symbol_path(a, *p.containing);
    a.predefine_class(container);
  }
  std::vector<std::string> category = a.categories().anonymous_functions();
  if (container) {
    category = a.categories().category(container);
    category.push_back("!_anon_funcs_");
  }
  DataTypePtr f = a.maker.function(category, "_func");

  // getThisPointer: the this pointer's type where it's a pointer.
  DataTypePtr this_pointer;
  if (p.this_pointer) {
    const fp::MsTypePtr pt = a.type_record(*p.this_pointer);
    if (!is_no_type(pt)) {
      if (const auto* ptr = dynamic_cast<const fp::PointerType*>(pt.get())) a.predefine_class(class_symbol_path(a, ptr->underlying));
      DataTypePtr dt = a.data_type(*p.this_pointer);
      if (dt && dt->kind == K::Pointer) this_pointer = dt;
    }
  }

  // setReturnType: a constructor returns its this pointer.
  DataTypePtr ret = p.constructor ? this_pointer : a.data_type(p.return_type);
  if (p.constructor || ret) must(a.maker.set_return(*f, ret));

  // setArguments: up to a no-type, each the type made for it.
  std::vector<DataType::Parameter> params;
  bool arguments_ok = true;
  int count = 0;
  for (const fp::RecordNumber& arg : args) {
    const fp::MsTypePtr at = a.type_record(arg);
    if (is_no_type(at)) break;
    DataTypePtr dt = a.data_type(arg);
    if (!dt) {
      a.log("PDB Warning: No type conversion for " + at->str() + " for parameter " + std::to_string(count) + " of " + f->name);
      continue;
    }
    auto param = a.maker.parameter(std::nullopt, dt, std::string());
    if (!param) {
      auto substitute = a.maker.undefined(a.maker.length(*dt));
      auto sub_param = substitute ? a.maker.parameter(std::nullopt, *substitute, std::string()) : decltype(param)(std::unexpected(substitute.error()));
      if (sub_param) {
        params.push_back(*sub_param);
        ++count;
        a.log("PDB Warning: Could not apply type " + TypeMaker::name_of(*dt) + " for parameter " + std::to_string(count) + " of " + f->name +
              ". Using undefined type instead.");
      } else {
        a.log("PDB Warning: Could not apply type " + TypeMaker::name_of(*dt) + " for parameter " + std::to_string(count) + " of " + f->name +
              ". Undefined failed: java.lang.IllegalArgumentException: " + sub_param.error().message);
      }
      arguments_ok = false;
      break;
    }
    params.push_back(*param);
    ++count;
  }
  if (arguments_ok) a.maker.set_arguments(*f, std::move(params));

  // setCallingConvention.
  std::string convention;
  if (this_pointer) {
    convention = "__thiscall";
  } else {
    switch (p.convention) {
      case fp::CallingConvention::ThisCall: convention = "__thiscall"; break;
      case fp::CallingConvention::NearVector: convention = "__vectorcall"; break;
      default: convention = "__cdecl"; break;
    }
  }
  f->convention = convention;
  a.name_function_definition(*f);
  return f;
}

// VtShape.

DataTypePtr apply_vt_shape(Applicator& a, const fp::VtShapeType& t) {
  DataTypePtr shape = a.maker.structure(a.categories().anonymous_types(), "vtshape" + std::to_string(t.record.number), 0);
  std::vector<PdbMember> members;
  int offset = 0;
  const int pointer_size = a.maker.organization().pointer_size;
  for (const int d : t.descriptors) {
    int size;
    switch (d) {
      case 0: size = 2; break;  // NEAR
      case 1: size = 4; break;  // FAR
      case 5: size = 4; break;  // NEAR32
      case 6: size = 6; break;  // FAR32
      default:
        if (d == 7) a.log("PDB Warning: UNUSED propery found in VTShape.");
        a.log("PDB Warning: No type conversion for " + t.str() + " as underlying type for pointer. Using void.");
        return a.maker.builtin("VoidDataType");
    }
    DataTypePtr element = must(a.maker.undefined(size));
    if (size == pointer_size) element = must(a.maker.pointer(nullptr, -1));
    members.push_back({"", element, offset, false, std::nullopt});
    offset += size;
  }
  if (!must(apply_data_type_members(a.maker, shape, false, false, offset, members, a.bit_offsets, [](const std::string&) {}))) {
    a.maker.delete_all(*shape);
  }
  return shape;  // not resolved
}

// Composites.

/// CompositeTypeApplier.clearComponents.
void clear_components(Applicator& a, DataType& c) {
  if (c.kind == K::Structure) {
    a.maker.delete_all(c);
  } else {
    while (!c.components.empty()) must(a.maker.delete_component(c, 0));
  }
}

/// ClassFieldAttributes.convert's access and property.
Access convert_access(const fp::ClassFieldAttributes& atts, Access default_access) {
  using A = fp::ClassFieldAttributes::Access;
  switch (atts.access) {
    case A::Public: return Access::Public;
    case A::Protected: return Access::Protected;
    case A::Private: return Access::Private;
    case A::Blank: return default_access;
    default: return Access::Unknown;
  }
}
Property convert_property(const fp::ClassFieldAttributes& atts) {
  using P = fp::ClassFieldAttributes::Property;
  switch (atts.property) {
    case P::Virtual:
    case P::Intro:
    case P::IntroPure: return Property::Virtual;
    case P::Static: return Property::Static;
    case P::Friend: return Property::Friend;
    case P::Blank: return Property::Blank;
    default: return Property::Unknown;
  }
}

bool composite_dependencies(Applicator& a, const FieldLists& lists) {
  bool done = true;
  for (const fp::MsTypePtr& base : lists.bases) {
    if (const auto* bc = dynamic_cast<const fp::BaseClassType*>(base.get())) {
      done = (a.base_class_data_type_or_schedule(bc->base_class) != nullptr) && done;
    } else if (const auto* vbc = dynamic_cast<const fp::VirtualBaseClassType*>(base.get())) {
      done = (a.data_type_or_schedule(vbc->base_pointer) != nullptr) && done;
      done = (a.base_class_data_type_or_schedule(vbc->base_class) != nullptr) && done;
    } else {
      throw fp::PdbError("Unhandled type: " + base->class_name());
    }
  }
  for (const fp::MsTypePtr& method : lists.methods) {
    if (const auto* one = dynamic_cast<const fp::OneMethodType*>(method.get())) {
      done = (a.data_type_or_schedule(one->procedure) != nullptr) && done;
    } else if (const auto* over = dynamic_cast<const fp::OverloadedMethodType*>(method.get())) {
      if (const auto* list = dynamic_cast<const fp::MethodListType*>(a.type_record(over->method_list).get())) {
        for (const fp::MethodRecord& r : list->records) done = (a.data_type_or_schedule(r.procedure) != nullptr) && done;
      }
    } else {
      throw fp::PdbError("Unhandled type: " + method->class_name());
    }
  }
  for (const fp::MsTypePtr& m : lists.non_static) done = (a.data_type_or_schedule(static_cast<const fp::MemberType&>(*m).field_type) != nullptr) && done;
  for (const fp::MsTypePtr& m : lists.statics) done = (a.data_type_or_schedule(static_cast<const fp::StaticMemberType&>(*m).field_type) != nullptr) && done;
  for (const fp::MsTypePtr& m : lists.vft_ptrs) done = (a.data_type_or_schedule(static_cast<const fp::VftPointerType&>(*m).pointer_type) != nullptr) && done;
  return done;
}

/// getNonStaticMember: the member's type made, its comment a member pointer's.
PdbMember non_static_member(Applicator& a, const fp::MemberType& m) {
  if (applier_for(m.pdb_id) != Applier::Member) throw fp::PdbError("Member applier expected");
  const int offset = a.to_int(m.offset);
  const fp::MsTypePtr field = a.type_record(m.field_type);
  const Applier field_applier = applier_for(field->pdb_id);
  DataTypePtr dt = a.data_type(m.field_type);
  if (!dt) throw fp::PdbError("Type not processed for record: " + m.field_type.str());
  std::optional<std::string> comment;
  if (field_applier == Applier::Pointer) {
    const auto& ptr = static_cast<const fp::PointerType&>(*field);
    if (ptr.mode == fp::PointerType::Mode::MemberFunctionPointer) comment = "\"::*\" (pmf)";
    if (ptr.mode == fp::PointerType::Mode::MemberDataPointer) comment = "\"::*\" (pdm)";
  }
  const bool zero_length_array = dt->kind == K::Array && field_applier == Applier::Array && field->size() == 0;
  return PdbMember{m.member_name, dt, offset, zero_length_array, comment};
}

void add_members(Applicator& a, CppComposite* cpp, const FieldLists& lists, std::vector<PdbMember>& members) {
  for (const fp::MsTypePtr& m : lists.non_static) {
    PdbMember member = non_static_member(a, static_cast<const fp::MemberType&>(*m));
    members.push_back(member);
    if (cpp) cpp->layout_members.push_back({member.name, member.type, member.zero_length_array, member.offset, member.comment});
  }
}

void add_vft_ptrs(Applicator& a, CppComposite* cpp, const FieldLists& lists, std::vector<PdbMember>& members) {
  for (const fp::MsTypePtr& m : lists.vft_ptrs) {
    const auto& v = static_cast<const fp::VftPointerType&>(*m);
    DataTypePtr dt = a.data_type(v.pointer_type);
    if (!dt || dt->kind != K::Pointer) throw fp::PdbError("vftptr not pointer type for record: " + v.pointer_type.str());
    members.push_back({v.name(), dt, v.offset, false, std::nullopt});
    if (cpp) cpp->vft_pointers[v.offset] = dt;
  }
}

/// getUnderlyingClassType.
CppComposite* underlying_class(Applicator& a, const fp::RecordNumber& n) {
  const fp::MsTypePtr t = a.type_record(n);
  if (dynamic_cast<const fp::CompositeType*>(t.get()) == nullptr) {
    a.log(t->class_name() + " seen where Composite Type expected for base class.");
    return nullptr;
  }
  if (a.applier(n) != Applier::Composite) {
    a.log(std::string(applier_class(a.applier(n))) + " seen where CompositeTypeApplier expected for base class.");
    return nullptr;
  }
  CppComposite* c = a.class_type(t->record);
  if (c == nullptr) a.log("Underlying base class type is null.");
  return c;
}

void add_bases(Applicator& a, CppComposite& cpp, const FieldLists& lists, const fp::CompositeType& type) {
  const Access default_access = cpp.default_access();
  for (const fp::MsTypePtr& base : lists.bases) {
    if (applier_for(base->pdb_id) != Applier::BaseClass) {
      a.log(std::string(applier_class(applier_for(base->pdb_id))) + " seen where BaseClassTypeApplier expected for " + type.name());
      continue;
    }
    CppComposite::Base b;
    fp::RecordNumber base_record;
    const fp::ClassFieldAttributes* atts = nullptr;
    if (const auto* bc = dynamic_cast<const fp::BaseClassType*>(base.get())) {
      base_record = bc->base_class;
      atts = &bc->attributes;
    } else {
      const auto& vbc = static_cast<const fp::VirtualBaseClassType&>(*base);
      base_record = vbc.base_class;
      atts = &vbc.attributes;
      b.kind = vbc.indirect ? CppComposite::BaseKind::IndirectVirtual : CppComposite::BaseKind::DirectVirtual;
    }
    DataTypePtr dt = a.data_type(base_record);
    if (!dt || !dt->is_composite()) continue;  // "Composite not found for base class", warned
    CppComposite* under = underlying_class(a, base_record);
    if (under == nullptr) continue;
    if (under->is_final) throw fp::PdbError("Cannot inherit base class marked final.");
    b.composite = dt;
    b.type = under;
    b.access = convert_access(*atts, default_access);
    b.property = convert_property(*atts);
    if (b.kind == CppComposite::BaseKind::Direct) {
      b.offset = a.to_int(static_cast<const fp::BaseClassType&>(*base).offset);
    } else {
      const auto& vbc = static_cast<const fp::VirtualBaseClassType&>(*base);
      b.vbt_pointer = a.data_type(vbc.base_pointer);
      if (!b.vbt_pointer) throw fp::PdbError("Type not processed for record: " + vbc.base_pointer.str());
      b.offset = a.to_int(vbc.base_pointer_offset);
      b.offset_from_vbt = a.to_int(vbc.base_offset_from_vbt);
    }
    cpp.bases.push_back(b);
  }
}

void add_methods(Applicator& a, CppComposite& cpp, const FieldLists& lists) {
  const Access default_access = cpp.default_access();
  const auto add = [&](const std::string& name, const fp::ClassFieldAttributes& atts, const fp::RecordNumber& procedure, std::int64_t offset) {
    int adjuster = 0;
    if (const auto* mf = dynamic_cast<const fp::MemberFunctionType*>(a.type_record(procedure).get())) adjuster = mf->this_adjuster;
    DataTypePtr dt = a.data_type(procedure);
    if (!dt || dt->kind != K::Function) return;  // "MemberFunction expected", warned
    (void)convert_access(atts, default_access);
    if (convert_property(atts) == Property::Virtual) {
      cpp.virtual_functions.push_back({static_cast<int>(offset), adjuster, cpp.path.append(SymbolPath::parse(name)).replace_invalid_chars(a.profile), dt});
    }
  };
  for (const fp::MsTypePtr& method : lists.methods) {
    if (const auto* one = dynamic_cast<const fp::OneMethodType*>(method.get())) {
      add(one->method_name, one->attributes, one->procedure, one->vftable_offset);
    } else if (const auto* over = dynamic_cast<const fp::OverloadedMethodType*>(method.get())) {
      if (const auto* list = dynamic_cast<const fp::MethodListType*>(a.type_record(over->method_list).get())) {
        for (const fp::MethodRecord& r : list->records) add(over->method_name, r.attributes, r.procedure, r.optional_offset);
      }
    }
  }
}

/// CompositeTypeApplier.apply: the composite made once, then filled in when what it uses is.
bool apply_composite(Applicator& a, const fp::CompositeType& in) {
  const auto type = std::dynamic_pointer_cast<const fp::CompositeType>(a.mapped_type_record(in.record));
  if (!type) throw fp::PdbError("PDB processing error");
  CppComposite* cpp = a.class_type(type->record);
  if (cpp == nullptr) {
    // create: under the definition's fixed path.
    const SymbolPath fixed = fixed_symbol_path(a, *type);
    const std::vector<std::string> category = a.categories().category(fixed.parent());
    const int size = a.to_int(type->composite_size);
    DataTypePtr composite;
    CppComposite::Key key;
    switch (type->kind) {
      case fp::CompositeType::Kind::Class:
        a.predefine_class(fixed);
        composite = a.maker.structure(category, fixed.name(), size);
        key = CppComposite::Key::Class;
        break;
      case fp::CompositeType::Kind::Structure:
        composite = a.maker.structure(category, fixed.name(), size);
        key = CppComposite::Key::Struct;
        break;
      case fp::CompositeType::Kind::Union:
        composite = a.maker.union_type(category, fixed.name());
        key = CppComposite::Key::Union;
        break;
      default:
        a.log("Unsupported datatype (" + type->class_name() + "): " + fixed.path());
        throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ComboType.dt()\" because \"combo\" is null");
    }
    auto made = std::make_unique<CppComposite>(fixed, composite, type->mangled_name);
    made->key = key;
    made->name = fixed.name();
    made->size = size;
    made->is_final = type->property.sealed;
    cpp = made.get();
    a.adopt_class(std::move(made));
    a.put_class_type(type->record, cpp);
    a.put_data_type(type->record, composite);
  }
  // applyInternal.
  check_field_list_applier(a, type->field_list);
  const FieldLists lists = field_lists(a, type->field_list);
  if (!composite_dependencies(a, lists)) return false;
  DataType& composite = *cpp->composite;
  std::vector<PdbMember> members;
  const auto warn = [](const std::string&) {};
  if (type->kind == fp::CompositeType::Kind::Union) {
    // applyBasic.
    clear_components(a, composite);
    if (!lists.methods.empty()) a.predefine_class(fixed_symbol_path(a, *type));
    add_vft_ptrs(a, nullptr, lists, members);
    add_members(a, nullptr, lists, members);
    if (!must(apply_data_type_members(a.maker, cpp->composite, false, false, a.to_int(type->composite_size), members, a.bit_offsets, warn))) {
      clear_components(a, composite);
    }
  } else {
    // applyCpp, laid out with the members only.
    clear_components(a, composite);
    if (!lists.bases.empty() || !lists.methods.empty()) a.predefine_class(cpp->path);
    add_bases(a, *cpp, lists, *type);
    add_vft_ptrs(a, cpp, lists, members);
    add_members(a, cpp, lists, members);
    add_methods(a, *cpp, lists);
    if (cpp->validate()) {
      std::vector<PdbMember> layout;
      for (const CppComposite::Member& m : cpp->layout_members) layout.push_back({m.name, m.type, m.offset, m.flexible, m.comment});
      if (!must(apply_data_type_members(a.maker, cpp->composite, false, false, cpp->size, layout, a.bit_offsets, warn))) {
        clear_components(a, composite);
      }
    }
    a.mark_filled_in(type->record);
  }
  return true;
}

}  // namespace

bool Applicator::apply(const fp::MsType& type) {
  switch (applier_for(type.pdb_id)) {
    case Applier::Primitive: return primitive(static_cast<const fp::PrimitiveType&>(type)) != nullptr;
    case Applier::Modifier: {
      DataTypePtr dt = apply_modifier(*this, static_cast<const fp::ModifierType&>(type));
      if (!dt) return false;
      put_data_type(type.record, dt);
      return true;
    }
    case Applier::Pointer: {
      DataTypePtr dt = apply_pointer(*this, static_cast<const fp::PointerType&>(type));
      if (!dt) return false;
      put_data_type(type.record, dt);
      return true;
    }
    case Applier::Array: {
      DataTypePtr dt = apply_array(*this, static_cast<const fp::ArrayType&>(type));
      if (!dt) return false;
      put_data_type(type.record, dt);
      return true;
    }
    case Applier::Bitfield: {
      DataTypePtr dt = apply_bitfield(*this, static_cast<const fp::BitfieldType&>(type));
      if (!dt) return false;
      put_data_type(type.record, dt);
      return true;
    }
    case Applier::Enum: return apply_enum(*this, static_cast<const fp::EnumType&>(type)) != nullptr;
    case Applier::Procedure:
    case Applier::MemberFunction: {
      DataTypePtr dt = apply_function(*this, type);
      if (!dt) return false;
      put_data_type(type.record, dt);
      return true;
    }
    case Applier::VtShape: {
      put_data_type(type.record, apply_vt_shape(*this, static_cast<const fp::VtShapeType&>(type)));
      return true;
    }
    case Applier::Composite: return apply_composite(*this, static_cast<const fp::CompositeType&>(type));
    default: throw JavaError("java.lang.ClassCastException", std::string(applier_class(applier_for(type.pdb_id))) + " cannot be cast to MsDataTypeApplier");
  }
}

void Applicator::name_function_definition(DataType& f) {
  // DataTypeNamingUtil.generateMangledSignature.
  std::string name = "_func";
  if (f.noreturn) name += "_noreturn";
  if (f.convention != "unknown") name += "_" + f.convention;
  name += "_" + mangle_type_name(f.target);
  for (const DataType::Parameter& p : f.parameters) name += "_" + mangle_type_name(p.type);
  if (f.varargs) name += "_varargs";
  f.name = name;
}

}  // namespace geryon::analysis::pdb
