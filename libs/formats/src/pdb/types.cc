#include "geryon/formats/pdb/types.hh"

#include <algorithm>
#include <bit>
#include <cstring>
#include <iterator>

#include "geryon/formats/pdb/pdb.hh"
#include "geryon/formats/pdb/symbols.hh"
#include "geryon/program/data.hh"

namespace geryon::formats::pdb {

namespace {

using RC = RecordCategory;

RecordNumber type_rn(PdbByteReader& r, int bits) { return RecordNumber::parse(r, RC::Type, bits); }
RecordNumber item_rn(PdbByteReader& r) { return RecordNumber::parse(r, RC::Item, 32); }

/// StringParseType: the one-byte charset is UTF-8, so the UTF-8 forms read the same.
enum class Str { Nt, St };
std::string string(PdbByteReader& r, Str s) { return s == Str::Nt ? r.null_terminated_string() : r.byte_length_prefixed_string(); }

constexpr std::int32_t kTpiStream = 2, kIpiStream = 4;
constexpr std::int32_t kTi20 = 920924, kTi40 = 19950410, kTi41 = 19951122, kTi42 = 19951204, kTi50Dep = 19960307, kTi50 = 19961031,
                       kTi70 = 19990903, kTi80 = 20040203;

/// The Java class of each PDB_ID TypeParser knows, with BadMsType's and DummyMsType's.
struct ClassName {
  int id;
  const char* name;
};
constexpr ClassName kClassNames[] = {
    {0x0001, "Modifier16MsType"},
    {0x0002, "Pointer16MsType"},
    {0x0003, "Array16MsType"},
    {0x0004, "Class16MsType"},
    {0x0005, "Structure16MsType"},
    {0x0006, "Union16MsType"},
    {0x0007, "Enum16MsType"},
    {0x0008, "Procedure16MsType"},
    {0x0009, "MemberFunction16MsType"},
    {0x000a, "VtShapeMsType"},
    {0x000b, "Cobol016MsType"},
    {0x000c, "Cobol1MsType"},
    {0x000d, "BasicArray16MsType"},
    {0x000e, "LabelMsType"},
    {0x000f, "NullMsType"},
    {0x0010, "NotTranMsType"},
    {0x0011, "DimensionedArray16MsType"},
    {0x0012, "VirtualFunctionTablePath16MsType"},
    {0x0013, "PrecompiledType16MsType"},
    {0x0014, "EndPrecompiledTypeMsType"},
    {0x0015, "OemDefinableString16MsType"},
    {0x0016, "TypeServerStMsType"},
    {0x0200, "Skip16MsType"},
    {0x0201, "ArgumentsList16MsType"},
    {0x0202, "DefaultArguments16MsType"},
    {0x0203, "ListMsType"},
    {0x0204, "FieldList16MsType"},
    {0x0205, "DerivedClassList16MsType"},
    {0x0206, "Bitfield16MsType"},
    {0x0207, "MethodList16MsType"},
    {0x0208, "DimensionedArrayConstBoundsUpper16MsType"},
    {0x0209, "DimensionedArrayConstBoundsLowerUpper16MsType"},
    {0x020a, "DimensionedArrayVarBoundsUpper16MsType"},
    {0x020b, "DimensionedArrayVarBoundsLowerUpper16MsType"},
    {0x020c, "ReferencedSymbolMsType"},
    {0x0400, "BaseClass16MsType"},
    {0x0401, "VirtualBaseClass16MsType"},
    {0x0402, "IndirectVirtualBaseClass16MsType"},
    {0x0403, "EnumerateStMsType"},
    {0x0404, "FriendFunction16MsType"},
    {0x0405, "Index16MsType"},
    {0x0406, "Member16MsType"},
    {0x0407, "StaticMember16MsType"},
    {0x0408, "OverloadedMethod16MsType"},
    {0x0409, "NestedType16MsType"},
    {0x040a, "VirtualFunctionTablePointer16MsType"},
    {0x040b, "FriendClass16MsType"},
    {0x040c, "OneMethod16MsType"},
    {0x040d, "VirtualFunctionTablePointerWithOffset16MsType"},
    {0x1001, "ModifierMsType"},
    {0x1002, "PointerMsType"},
    {0x1003, "ArrayStMsType"},
    {0x1004, "ClassStMsType"},
    {0x1005, "StructureStMsType"},
    {0x1006, "UnionStMsType"},
    {0x1007, "EnumStMsType"},
    {0x1008, "ProcedureMsType"},
    {0x1009, "MemberFunctionMsType"},
    {0x100a, "Cobol0MsType"},
    {0x100b, "BasicArrayMsType"},
    {0x100c, "DimensionedArrayStMsType"},
    {0x100d, "VirtualFunctionTablePathMsType"},
    {0x100e, "PrecompiledTypeStMsType"},
    {0x100f, "OemDefinableStringMsType"},
    {0x1010, "AliasStMsType"},
    {0x1011, "OemDefinableString2MsType"},
    {0x1200, "SkipMsType"},
    {0x1201, "ArgumentsListMsType"},
    {0x1202, "DefaultArgumentsStMsType"},
    {0x1203, "FieldListMsType"},
    {0x1204, "DerivedClassListMsType"},
    {0x1205, "BitfieldMsType"},
    {0x1206, "MethodListMsType"},
    {0x1207, "DimensionedArrayConstBoundsUpperMsType"},
    {0x1208, "DimensionedArrayConstBoundsLowerUpperMsType"},
    {0x1209, "DimensionedArrayVarBoundsUpperMsType"},
    {0x120a, "DimensionedArrayVarBoundsLowerUpperMsType"},
    {0x1400, "BaseClassMsType"},
    {0x1401, "VirtualBaseClassMsType"},
    {0x1402, "IndirectVirtualBaseClassMsType"},
    {0x1403, "FriendFunctionStMsType"},
    {0x1404, "IndexMsType"},
    {0x1405, "MemberStMsType"},
    {0x1406, "StaticMemberStMsType"},
    {0x1407, "OverloadedMethodStMsType"},
    {0x1408, "NestedTypeStMsType"},
    {0x1409, "VirtualFunctionTablePointerMsType"},
    {0x140a, "FriendClassMsType"},
    {0x140b, "OneMethodStMsType"},
    {0x140c, "VirtualFunctionTablePointerWithOffsetMsType"},
    {0x140d, "NestedTypeExtStMsType"},
    {0x140e, "MemberModifyStMsType"},
    {0x140f, "ManagedStMsType"},
    {0x1501, "TypeServerMsType"},
    {0x1502, "EnumerateMsType"},
    {0x1503, "ArrayMsType"},
    {0x1504, "ClassMsType"},
    {0x1505, "StructureMsType"},
    {0x1506, "UnionMsType"},
    {0x1507, "EnumMsType"},
    {0x1508, "DimensionedArrayMsType"},
    {0x1509, "PrecompiledTypeMsType"},
    {0x150a, "AliasMsType"},
    {0x150b, "DefaultArgumentsMsType"},
    {0x150c, "FriendFunctionMsType"},
    {0x150d, "MemberMsType"},
    {0x150e, "StaticMemberMsType"},
    {0x150f, "OverloadedMethodMsType"},
    {0x1510, "NestedTypeMsType"},
    {0x1511, "OneMethodMsType"},
    {0x1512, "NestedTypeExtMsType"},
    {0x1513, "MemberModifyMsType"},
    {0x1514, "ManagedMsType"},
    {0x1515, "TypeServer2MsType"},
    {0x1516, "StridedArrayMsType"},
    {0x1517, "HighLevelShaderLanguageMsType"},
    {0x1518, "ModifierExMsType"},
    {0x1519, "InterfaceMsType"},
    {0x151a, "BaseInterfaceMsType"},
    {0x151b, "VectorMsType"},
    {0x151c, "MatrixMsType"},
    {0x151d, "VirtualFunctionTableMsType"},
    {0x1601, "FunctionIdMsType"},
    {0x1602, "MemberFunctionIdMsType"},
    {0x1603, "BuildInfoMsType"},
    {0x1604, "SubstringListMsType"},
    {0x1605, "StringIdMsType"},
    {0x1606, "UserDefinedTypeSourceAndLineMsType"},
    {0x1607, "UserDefinedTypeModuleSourceAndLineMsType"},
    {0x1608, "Class19MsType"},
    {0x1609, "Structure19MsType"},
    {0xff00, "DummyMsType"},
    {0xff01, "BadMsType"},
};

/// The composites' common reads: Class, Structure, Interface (with the derivation and the vtable
/// shape) and Union, in their 16-bit, ST and NT forms.
void composite_16(PdbByteReader& r, CompositeType& t) {
  t.count = r.unsigned_short();
  t.field_list = type_rn(r, 16);
  t.property = MsProperty::parse(r);
  if (t.kind != CompositeType::Kind::Union) {
    t.derived_from = type_rn(r, 16);
    t.vshape = type_rn(r, 16);
  }
  t.composite_size = Numeric::parse_integral(r);
  t.complex_name = string(r, Str::St);
  r.skip_padding();
}

/// The names after a 32-bit composite or enum: one if a non-pad byte's left, the mangled one if
/// another is.
void names(PdbByteReader& r, ComplexType& t, Str s) {
  if (r.has_more_non_pad()) {
    t.complex_name = string(r, s);
    if (r.has_more_non_pad()) t.mangled_name = string(r, s);
  }
  r.skip_padding();
}

void composite_32(PdbByteReader& r, CompositeType& t, Str s) {
  t.count = r.unsigned_short();
  t.property = MsProperty::parse(r);
  t.field_list = type_rn(r, 32);
  if (t.kind != CompositeType::Kind::Union) {
    t.derived_from = type_rn(r, 32);
    t.vshape = type_rn(r, 32);
  }
  t.composite_size = Numeric::parse_integral(r);
  names(r, t, s);
}

/// Class19MsType and Structure19MsType: the count's place unknown, a numeric before the size.
void composite_19(PdbByteReader& r, CompositeType& t) {
  t.property = MsProperty::parse(r);
  (void)r.unsigned_short();
  t.field_list = type_rn(r, 32);
  t.derived_from = type_rn(r, 32);
  t.vshape = type_rn(r, 32);
  (void)Numeric::parse(r);
  t.composite_size = Numeric::parse_integral(r);
  names(r, t, Str::Nt);
}

void pointer_extended(PdbByteReader& r, PointerType& t, int bits, Str s) {
  // parseExtendedPointerInfo.
  using Mode = PointerType::Mode;
  using Kind = PointerType::Kind;
  if (t.mode == Mode::MemberDataPointer || t.mode == Mode::MemberFunctionPointer) {
    t.member_pointer_class = type_rn(r, bits);
    const int v = r.unsigned_short();
    t.member_pointer_type = v <= 13 ? v : -1;
    if (r.has_more()) (void)r.bytes_remaining();
  } else if (t.kind == Kind::SegmentBased) {
    t.base_segment = r.unsigned_short();
    if (r.has_more()) (void)r.bytes_remaining();
  } else if (t.kind == Kind::TypeBased) {
    t.pointer_base_type = type_rn(r, bits);
    t.name = string(r, s);
    r.skip_padding();
    if (r.has_more()) (void)r.bytes_remaining();
  } else if (t.kind == Kind::Invalid) {
    t.base_symbol = string(r, s);
    r.skip_padding();
  }
  r.skip_padding();
}

PointerType::Kind pointer_kind(int v) { return v <= 13 ? static_cast<PointerType::Kind>(v) : PointerType::Kind::Invalid; }
PointerType::Mode pointer_mode(int v) { return v <= 5 ? static_cast<PointerType::Mode>(v) : PointerType::Mode::Invalid; }

std::shared_ptr<MsType> pointer_16(PdbByteReader& r, int id) {
  auto t = std::make_shared<PointerType>(id);
  const int a1 = r.unsigned_byte();
  int a2 = r.unsigned_byte();
  t->kind = pointer_kind(a1 & 0x1f);
  t->mode = pointer_mode((a1 >> 5) & 0x7);
  t->flat = (a2 & 1) != 0;
  a2 >>= 1;
  t->is_volatile = (a2 & 1) != 0;
  a2 >>= 1;
  t->is_const = (a2 & 1) != 0;
  a2 >>= 1;
  t->unaligned = (a2 & 1) != 0;
  t->my_size = 2;
  t->underlying = type_rn(r, 16);
  pointer_extended(r, *t, 16, Str::St);
  return t;
}

std::shared_ptr<MsType> pointer_32(PdbByteReader& r, int id) {
  auto t = std::make_shared<PointerType>(id);
  t->underlying = type_rn(r, 32);
  std::uint32_t a = r.unsigned_int();
  t->kind = pointer_kind(static_cast<int>(a & 0x1f));
  a >>= 5;
  t->mode = pointer_mode(static_cast<int>(a & 0x7));
  a >>= 3;
  const auto bit = [&] {
    const bool b = (a & 1) != 0;
    a >>= 1;
    return b;
  };
  t->flat = bit();
  t->is_volatile = bit();
  t->is_const = bit();
  t->unaligned = bit();
  t->restrict = bit();
  t->my_size = static_cast<int>(a & 0x3f);
  a >>= 6;
  t->mocom = bit();
  t->lref = bit();
  t->rref = bit();
  t->unknown = bit();
  pointer_extended(r, *t, 32, Str::Nt);
  return t;
}

std::shared_ptr<MsType> modifier(PdbByteReader& r, int id, int bits) {
  auto t = std::make_shared<ModifierType>(id);
  if (bits == 16) {
    t->attributes = r.unsigned_short();
    t->modified = type_rn(r, 16);
  } else {
    t->modified = type_rn(r, 32);
    t->attributes = r.unsigned_short();
  }
  t->is_const = (t->attributes & 1) != 0;
  t->is_volatile = (t->attributes & 2) != 0;
  t->is_unaligned = (t->attributes & 4) != 0;
  r.skip_padding();
  return t;
}

std::shared_ptr<MsType> array(PdbByteReader& r, int id, int bits, Str s, bool stride) {
  auto t = std::make_shared<ArrayType>(id);
  t->element = type_rn(r, bits);
  t->index = type_rn(r, bits);
  t->array_size = Numeric::parse_integral(r);
  t->stride = stride ? static_cast<std::int64_t>(r.unsigned_int()) : -1;
  t->array_name = string(r, s);
  r.skip_padding();
  return t;
}

std::shared_ptr<MsType> enumeration(PdbByteReader& r, int id) {
  auto t = std::make_shared<EnumType>(id);
  switch (id) {
    case 0x0007:  // Enum16MsType
      t->count = r.unsigned_short();
      t->underlying = type_rn(r, 16);
      t->field_list = type_rn(r, 16);
      t->property = MsProperty::parse(r);
      t->complex_name = string(r, Str::St);
      r.skip_padding();
      break;
    case 0x1007:  // EnumStMsType
      t->count = r.unsigned_short();
      t->property = MsProperty::parse(r);
      t->underlying = type_rn(r, 32);
      t->field_list = type_rn(r, 32);
      t->complex_name = string(r, Str::St);
      r.skip_padding();
      break;
    default:  // EnumMsType
      t->count = r.unsigned_short();
      t->property = MsProperty::parse(r);
      t->underlying = type_rn(r, 32);
      t->field_list = type_rn(r, 32);
      names(r, *t, Str::Nt);
      break;
  }
  return t;
}

template <class T>
std::shared_ptr<MsType> function(PdbByteReader& r, int id, int bits) {
  auto t = std::make_shared<T>(id);
  t->return_type = type_rn(r, bits);
  if constexpr (std::is_same_v<T, MemberFunctionType>) {
    t->containing_class = type_rn(r, bits);
    t->this_pointer = type_rn(r, bits);
  }
  t->convention = calling_convention(r.unsigned_byte());
  t->attributes = FunctionAttributes::parse(r);
  t->parameter_count = r.unsigned_short();
  t->arguments = type_rn(r, bits);
  if constexpr (std::is_same_v<T, MemberFunctionType>) {
    t->this_adjuster = r.int_value();
  } else {
    r.skip_padding();
  }
  return t;
}

std::shared_ptr<MsType> field_list(const Pdb& pdb, PdbByteReader& r, int id) {
  auto t = std::make_shared<FieldListType>(id);
  while (r.has_more()) {
    std::shared_ptr<MsType> f = parse_field(pdb, r);
    const MsType* p = f.get();
    if (dynamic_cast<const BaseClassType*>(p) != nullptr || dynamic_cast<const VirtualBaseClassType*>(p) != nullptr) {
      t->base_classes.push_back(f);
    } else if (dynamic_cast<const OverloadedMethodType*>(p) != nullptr || dynamic_cast<const OneMethodType*>(p) != nullptr) {
      t->methods.push_back(f);
    } else if (dynamic_cast<const MemberType*>(p) != nullptr) {
      t->non_static_members.push_back(f);
      t->members.push_back(f);
    } else if (dynamic_cast<const StaticMemberType*>(p) != nullptr) {
      t->static_members.push_back(f);
      t->members.push_back(f);
    } else if (dynamic_cast<const VftPointerType*>(p) != nullptr) {
      t->vft_pointers.push_back(f);
      t->members.push_back(f);
    } else if (dynamic_cast<const NestedType*>(p) != nullptr) {
      t->nested_types.push_back(f);
      t->members.push_back(f);
    } else if (dynamic_cast<const EnumerateType*>(p) != nullptr) {
      t->enumerates.push_back(f);
      t->members.push_back(f);
    } else if (dynamic_cast<const IndexType*>(p) != nullptr) {
      t->indexes.push_back(f);
    }
    // Anything else (a BadMsType) is only logged.
  }
  return t;
}

std::shared_ptr<MsType> method_list(PdbByteReader& r, int id, int bits) {
  auto t = std::make_shared<MethodListType>(id);
  while (r.has_more()) {
    MethodRecord m;
    m.attributes = ClassFieldAttributes::parse(r);
    if (bits == 32) (void)r.bytes(2);
    m.procedure = type_rn(r, bits);
    m.optional_offset = m.attributes.intro() ? static_cast<std::int64_t>(r.unsigned_int()) : -1;
    t->records.push_back(m);
  }
  return t;
}

std::shared_ptr<MsType> vt_shape(PdbByteReader& r, int id) {
  auto t = std::make_shared<VtShapeType>(id);
  t->count = r.unsigned_short();
  for (int i = 0; i < t->count / 2; ++i) {
    const int b = r.unsigned_byte();
    t->descriptors.push_back(b >> 4);
    t->descriptors.push_back(b & 0xf);
  }
  if (t->count % 2 == 1) t->descriptors.push_back(r.unsigned_byte() >> 4);
  r.skip_padding();
  return t;
}

std::shared_ptr<MsType> base_class(PdbByteReader& r, int id, int bits) {
  auto t = std::make_shared<BaseClassType>(id);
  if (bits == 16) {
    t->base_class = type_rn(r, 16);
    t->attributes = ClassFieldAttributes::parse(r);
  } else {
    t->attributes = ClassFieldAttributes::parse(r);
    t->base_class = type_rn(r, 32);
  }
  t->offset = Numeric::parse_integral(r);
  if (bits == 16) {
    r.skip_padding();
  } else {
    r.align4();
  }
  return t;
}

std::shared_ptr<MsType> virtual_base_class(PdbByteReader& r, int id, int bits, bool indirect) {
  auto t = std::make_shared<VirtualBaseClassType>(id, indirect);
  if (bits == 32) t->attributes = ClassFieldAttributes::parse(r);
  t->base_class = type_rn(r, bits);
  t->base_pointer = type_rn(r, bits);
  if (bits == 16) t->attributes = ClassFieldAttributes::parse(r);
  t->base_pointer_offset = Numeric::parse_integral(r);
  t->base_offset_from_vbt = Numeric::parse_integral(r);
  return t;
}

std::shared_ptr<MsType> member(PdbByteReader& r, int id) {
  auto t = std::make_shared<MemberType>(id);
  if (id == 0x0406) {  // Member16MsType
    t->field_type = type_rn(r, 16);
    t->attributes = ClassFieldAttributes::parse(r);
  } else {
    t->attributes = ClassFieldAttributes::parse(r);
    t->field_type = type_rn(r, 32);
  }
  t->offset = Numeric::parse_integral(r);
  t->member_name = string(r, id == 0x150d ? Str::Nt : Str::St);
  if (id == 0x1405) {  // MemberStMsType
    r.align4();
  } else {
    r.skip_padding();
  }
  return t;
}

std::shared_ptr<MsType> static_member(PdbByteReader& r, int id) {
  auto t = std::make_shared<StaticMemberType>(id);
  if (id == 0x0407) {  // StaticMember16MsType
    t->field_type = type_rn(r, 16);
    t->attributes = ClassFieldAttributes::parse(r);
    t->member_name = string(r, Str::St);
    r.skip_padding();
  } else {
    t->attributes = ClassFieldAttributes::parse(r);
    t->field_type = type_rn(r, 32);
    t->member_name = string(r, id == 0x150e ? Str::Nt : Str::St);
    r.align4();
  }
  return t;
}

std::shared_ptr<MsType> nested(PdbByteReader& r, int id) {
  auto t = std::make_shared<NestedType>(id);
  if (id == 0x0409) {  // NestedType16MsType
    t->definition = type_rn(r, 16);
    t->nested_name = string(r, Str::St);
    r.skip_padding();
  } else {
    (void)r.bytes(2);
    t->definition = type_rn(r, 32);
    t->nested_name = string(r, id == 0x1510 ? Str::Nt : Str::St);
    r.align4();
  }
  return t;
}

std::shared_ptr<MsType> one_method(PdbByteReader& r, int id, int bits, Str s) {
  auto t = std::make_shared<OneMethodType>(id);
  t->attributes = ClassFieldAttributes::parse(r);
  t->procedure = type_rn(r, bits);
  t->vftable_offset = t->attributes.intro() ? static_cast<std::int64_t>(r.unsigned_int()) : -1;
  t->method_name = string(r, s);
  r.skip_padding();
  return t;
}

std::shared_ptr<MsType> overloaded_method(PdbByteReader& r, int id, int bits, Str s) {
  auto t = std::make_shared<OverloadedMethodType>(id);
  t->count = r.unsigned_short();
  t->method_list = type_rn(r, bits);
  t->method_name = string(r, s);
  if (bits == 16) {
    r.skip_padding();
  } else {
    r.align4();
  }
  return t;
}

std::shared_ptr<MsType> record_list(PdbByteReader& r, int id, int bits) {
  auto t = std::make_shared<RecordListType>(id);
  const int count = r.var_sized_count(bits);
  for (int i = 0; i < count; ++i) t->records.push_back(type_rn(r, bits));
  return t;
}

/// The bounds after a constant-bounds array's rank and type: each one byte (unsigned), or two,
/// four or eight (signed), by how many bytes are left for them.
std::shared_ptr<MsType> const_bounds(PdbByteReader& r, int id, int bits, bool lower) {
  auto t = std::make_shared<ConstBoundsType>(id);
  if (bits == 16) {
    t->rank = r.unsigned_short();
    t->type = type_rn(r, 16);
  } else {
    t->type = type_rn(r, 32);
    t->rank = r.unsigned_short();
  }
  PdbByteReader bounds(r.bytes_remaining());
  const int per = lower ? 2 * t->rank : t->rank;
  const int length = bounds.limit();
  if (per == 0) throw PdbRuntimeError("ArithmeticException", "/ by zero");
  if (length % per != 0) throw PdbError("We are not expecting this--needs investigation");
  const int size = length / per;
  const auto one = [&]() -> std::int64_t {
    switch (size) {
      case 1: return bounds.unsigned_byte();
      case 2: return bounds.short_value();
      case 4: return bounds.int_value();
      case 8: return bounds.long_value();
      default: throw PdbError("We are not expecting this--needs investigation");
    }
  };
  if (size != 1 && size != 2 && size != 4 && size != 8) throw PdbError("We are not expecting this--needs investigation");
  for (int i = 0; i < t->rank; ++i) {
    if (lower) t->lower.push_back(one());
    t->upper.push_back(one());
  }
  return t;
}

std::shared_ptr<MsType> var_bounds(const Pdb& pdb, PdbByteReader& r, int id, int bits, bool lower) {
  auto t = std::make_shared<VarBoundsType>(id);
  t->rank = r.var_sized_uint(bits);
  t->type = type_rn(r, bits);
  const auto bound = [&] {
    const RecordNumber n = type_rn(r, bits);
    if (!(dynamic_cast<const ReferencedSymbolType*>(pdb.type_record(n).get()) != nullptr || n.number == kTVoid)) {
      throw PdbError("We are not expecting this--needs investigation");
    }
    return n;
  };
  for (std::int64_t i = 0; i < t->rank; ++i) {
    if (lower) t->lower.push_back(bound());
    t->upper.push_back(bound());
  }
  return t;
}

std::shared_ptr<MsType> oem_string(PdbByteReader& r, int id, int bits) {
  auto t = std::make_shared<OemDefinableStringType>(id);
  if (id == 0x1011) {  // OemDefinableString2MsType
    t->guid = r.guid();
    const std::int32_t count = r.int_value();
    for (std::int32_t i = 0; i < count; ++i) t->records.push_back(type_rn(r, 32));
  } else {
    t->ms_oem_id = r.unsigned_short();
    t->oem_type_id = r.unsigned_short();
    const int count = r.var_sized_count(bits);
    for (int i = 0; i < count; ++i) t->records.push_back(type_rn(r, bits));
  }
  t->remaining_length = static_cast<int>(r.bytes_remaining().size());
  return t;
}

std::shared_ptr<MsType> type_server(PdbByteReader& r, int id) {
  auto t = std::make_shared<TypeServerType>(id);
  if (id == 0x1515) {  // TypeServer2MsType
    t->guid = r.guid();
  } else {
    t->signature = r.unsigned_int();
  }
  t->age = r.unsigned_int();
  t->server_name = string(r, id == 0x0016 ? Str::St : Str::Nt);
  return t;
}

std::shared_ptr<MsType> precompiled(PdbByteReader& r, int id, int bits, Str s) {
  auto t = std::make_shared<PrecompiledType>(id);
  t->start = type_rn(r, bits);
  t->count = r.var_sized_uint(bits);
  t->signature = r.unsigned_int();
  t->precompiled_name = string(r, s);
  return t;
}

std::shared_ptr<MsType> data(PdbByteReader& r, int id, int parent_bits) {
  auto t = std::make_shared<DataType>(id);
  if (parent_bits != 0) t->parent = type_rn(r, parent_bits);
  t->data = r.bytes_remaining();
  return t;
}

/// TypeParser.parse's switch.
std::shared_ptr<MsType> parse_id(const Pdb& pdb, PdbByteReader& r, int id) {
  using Kind = CompositeType::Kind;
  const auto composite = [&](Kind kind, int form) -> std::shared_ptr<MsType> {
    auto t = std::make_shared<CompositeType>(id, kind);
    if (form == 16) {
      composite_16(r, *t);
    } else if (form == 19) {
      composite_19(r, *t);
    } else {
      composite_32(r, *t, form == 1 ? Str::St : Str::Nt);
    }
    return t;
  };
  switch (id) {
    case 0x0001: return modifier(r, id, 16);
    case 0x0002: return pointer_16(r, id);
    case 0x0003: return array(r, id, 16, Str::St, false);
    case 0x0004: return composite(Kind::Class, 16);
    case 0x0005: return composite(Kind::Structure, 16);
    case 0x0006: return composite(Kind::Union, 16);
    case 0x0007: return enumeration(r, id);
    case 0x0008: return function<ProcedureType>(r, id, 16);
    case 0x0009: return function<MemberFunctionType>(r, id, 16);
    case 0x000a: return vt_shape(r, id);
    case 0x000b: return data(r, id, 16);
    case 0x000c: return data(r, id, 0);
    case 0x000d: {
      auto t = std::make_shared<BasicArrayType>(id);
      t->underlying = type_rn(r, 16);
      return t;
    }
    case 0x000e: {
      auto t = std::make_shared<MarkerType>(id);
      t->mode = r.unsigned_short();
      return t;
    }
    case 0x000f:
    case 0x0010: return std::make_shared<MarkerType>(id);
    case 0x0011: {
      auto t = std::make_shared<DimensionedArrayType>(id);
      t->element = type_rn(r, 16);
      t->dimension_information = type_rn(r, 16);
      t->array_name = string(r, Str::St);
      r.skip_padding();
      return t;
    }
    case 0x0012: return record_list(r, id, 16);
    case 0x0013: return precompiled(r, id, 16, Str::St);
    case 0x0014: {
      auto t = std::make_shared<EndPrecompiledType>(id);
      t->signature = r.unsigned_int();
      return t;
    }
    case 0x0015: return oem_string(r, id, 16);
    case 0x0016: return type_server(r, id);
    case 0x0200:
    case 0x1200: {
      auto t = std::make_shared<SkipType>(id);
      t->next_valid = type_rn(r, id == 0x0200 ? 16 : 32);
      t->record_length = r.limit() - r.index();
      if (id == 0x0200) {
        r.skip_padding();
      } else {
        r.align4();
      }
      return t;
    }
    case 0x0201:
    case 0x1201: {
      const int bits = id == 0x0201 ? 16 : 32;
      auto t = std::make_shared<ArgumentsListType>(id);
      const std::int64_t count = r.var_sized_uint(bits);
      for (std::int64_t i = 0; i < count; ++i) t->arguments.push_back(type_rn(r, bits));
      return t;
    }
    case 0x0202:
    case 0x1202:
    case 0x150b: {
      auto t = std::make_shared<DefaultArgumentsType>(id);
      t->type = type_rn(r, id == 0x0202 ? 16 : 32);
      t->expression = string(r, id == 0x150b ? Str::Nt : Str::St);
      return t;
    }
    case 0x0203: return data(r, id, 0);
    case 0x0204:
    case 0x1203: return field_list(pdb, r, id);
    case 0x0205: return record_list(r, id, 16);
    case 0x0206: {
      auto t = std::make_shared<BitfieldType>(id);
      t->length = r.unsigned_byte();
      t->position = r.unsigned_byte();
      t->element = type_rn(r, 16);
      r.skip_padding();
      return t;
    }
    case 0x0207: return method_list(r, id, 16);
    case 0x0208: return const_bounds(r, id, 16, false);
    case 0x0209: return const_bounds(r, id, 16, true);
    case 0x020a: return var_bounds(pdb, r, id, 16, false);
    case 0x020b: return var_bounds(pdb, r, id, 16, true);
    case 0x020c: {
      auto t = std::make_shared<ReferencedSymbolType>(id);
      t->symbol = parse_length_and_symbol(pdb, r);
      return t;
    }
    case 0x0400: return base_class(r, id, 16);
    case 0x0401: return virtual_base_class(r, id, 16, false);
    case 0x0402: return virtual_base_class(r, id, 16, true);
    case 0x0403:
    case 0x1502: {
      auto t = std::make_shared<EnumerateType>(id);
      t->attributes = ClassFieldAttributes::parse(r);
      t->numeric = Numeric::parse(r);
      if (!t->numeric.integral) throw PdbError("Expecting integral numeric");
      t->enumerate_name = string(r, id == 0x1502 ? Str::Nt : Str::St);
      r.align4();
      return t;
    }
    case 0x0404:
    case 0x1403:
    case 0x150c: {
      auto t = std::make_shared<FriendFunctionType>(id);
      if (id != 0x0404) (void)r.bytes(2);
      t->friend_function = type_rn(r, id == 0x0404 ? 16 : 32);
      t->friend_name = string(r, id == 0x150c ? Str::Nt : Str::St);
      return t;
    }
    case 0x0405:
    case 0x1404: {
      auto t = std::make_shared<IndexType>(id);
      if (id == 0x1404) (void)r.bytes(2);
      t->referenced = type_rn(r, id == 0x0405 ? 16 : 32);
      return t;
    }
    case 0x0406:
    case 0x1405:
    case 0x150d: return member(r, id);
    case 0x0407:
    case 0x1406:
    case 0x150e: return static_member(r, id);
    case 0x0408: return overloaded_method(r, id, 16, Str::St);
    case 0x0409:
    case 0x1408:
    case 0x1510: return nested(r, id);
    case 0x040a:
    case 0x1409: {
      auto t = std::make_shared<VftPointerType>(id, false);
      if (id == 0x1409) (void)r.bytes(2);
      t->pointer_type = type_rn(r, id == 0x040a ? 16 : 32);
      if (id == 0x040a) {
        r.skip_padding();
      } else {
        r.align4();
      }
      return t;
    }
    case 0x040b:
    case 0x140a: {
      auto t = std::make_shared<FriendClassType>(id);
      if (id == 0x140a) (void)r.bytes(2);
      t->friend_class = type_rn(r, id == 0x040b ? 16 : 32);
      if (id == 0x040b) {
        r.skip_padding();
      } else {
        r.align4();
      }
      return t;
    }
    case 0x040c: return one_method(r, id, 16, Str::St);
    case 0x040d:
    case 0x140c: {
      auto t = std::make_shared<VftPointerType>(id, true);
      (void)r.bytes(id == 0x040d ? 0 : 2);
      t->pointer_type = type_rn(r, id == 0x040d ? 16 : 32);
      t->offset = r.int_value();
      return t;
    }
    case 0x1001: return modifier(r, id, 32);
    case 0x1002: return pointer_32(r, id);
    case 0x1003: return array(r, id, 32, Str::St, false);
    case 0x1004: return composite(Kind::Class, 1);
    case 0x1005: return composite(Kind::Structure, 1);
    case 0x1006: return composite(Kind::Union, 1);
    case 0x1007: return enumeration(r, id);
    case 0x1008: return function<ProcedureType>(r, id, 32);
    case 0x1009: return function<MemberFunctionType>(r, id, 32);
    case 0x100a: return data(r, id, 32);
    case 0x100b: {
      auto t = std::make_shared<BasicArrayType>(id);
      t->underlying = type_rn(r, 32);
      return t;
    }
    case 0x100c:
    case 0x1508: {
      auto t = std::make_shared<DimensionedArrayType>(id);
      t->element = type_rn(r, 32);
      t->dimension_information = type_rn(r, 32);
      t->array_name = string(r, id == 0x1508 ? Str::Nt : Str::St);
      r.skip_padding();
      return t;
    }
    case 0x100d: return record_list(r, id, 32);
    case 0x100e: return precompiled(r, id, 32, Str::St);
    case 0x100f: return oem_string(r, id, 32);
    case 0x1010:
    case 0x150a: {
      auto t = std::make_shared<AliasType>(id);
      t->underlying = type_rn(r, 32);
      t->alias_name = string(r, id == 0x150a ? Str::Nt : Str::St);
      return t;
    }
    case 0x1011: return oem_string(r, id, 32);
    case 0x1204: return record_list(r, id, 32);
    case 0x1205: {
      auto t = std::make_shared<BitfieldType>(id);
      t->element = type_rn(r, 32);
      t->length = r.unsigned_byte();
      t->position = r.unsigned_byte();
      r.align4();
      return t;
    }
    case 0x1206: return method_list(r, id, 32);
    case 0x1207: return const_bounds(r, id, 32, false);
    case 0x1208: return const_bounds(r, id, 32, true);
    case 0x1209: return var_bounds(pdb, r, id, 32, false);
    case 0x120a: return var_bounds(pdb, r, id, 32, true);
    case 0x1400: return base_class(r, id, 32);
    case 0x1401: return virtual_base_class(r, id, 32, false);
    case 0x1402: return virtual_base_class(r, id, 32, true);
    case 0x1407: return overloaded_method(r, id, 32, Str::St);
    case 0x140b: return one_method(r, id, 32, Str::St);
    case 0x140d:
    case 0x1512: {
      auto t = std::make_shared<NestedTypeExtType>(id);
      t->attributes = ClassFieldAttributes::parse(r);
      t->definition = type_rn(r, 32);
      t->nested_name = string(r, id == 0x1512 ? Str::Nt : Str::St);
      r.align4();
      return t;
    }
    case 0x140e:
    case 0x1513: {
      auto t = std::make_shared<MemberModifyType>(id);
      t->attributes = ClassFieldAttributes::parse(r);
      t->base_class_definition = type_rn(r, 32);
      t->member_name = string(r, id == 0x1513 ? Str::Nt : Str::St);
      r.align4();
      return t;
    }
    case 0x140f:
    case 0x1514: {
      auto t = std::make_shared<ManagedType>(id);
      t->managed_name = string(r, id == 0x1514 ? Str::Nt : Str::St);
      return t;
    }
    case 0x1501: return type_server(r, id);
    case 0x1503: return array(r, id, 32, Str::Nt, false);
    case 0x1504: return composite(Kind::Class, 0);
    case 0x1505: return composite(Kind::Structure, 0);
    case 0x1506: return composite(Kind::Union, 0);
    case 0x1507: return enumeration(r, id);
    case 0x1509: return precompiled(r, id, 32, Str::Nt);
    case 0x150f: return overloaded_method(r, id, 32, Str::Nt);
    case 0x1511: return one_method(r, id, 32, Str::Nt);
    case 0x1515: return type_server(r, id);
    case 0x1516: return array(r, id, 32, Str::Nt, true);
    case 0x1517: {
      auto t = std::make_shared<HlslType>(id);
      t->subtype = type_rn(r, 32);
      const int kind = r.unsigned_short();
      t->kind = kind >= 0x0200 && kind <= 0x0223 ? kind : -1;
      t->numeric_properties = r.unsigned_short() & 0xf;
      t->data = r.bytes_remaining();
      return t;
    }
    case 0x1518: {
      auto t = std::make_shared<ModifierExType>(id);
      t->modified = type_rn(r, 32);
      const int count = r.unsigned_short();
      for (int i = 0; i < count; ++i) {
        const int m = r.unsigned_short();
        t->modifiers.push_back((m >= 1 && m <= 3) || (m >= 0x0200 && m <= 0x020e) ? m : 0);
      }
      return t;
    }
    case 0x1519: return composite(Kind::Interface, 0);
    case 0x151a: {
      auto t = std::make_shared<BaseInterfaceType>(id);
      t->attributes = ClassFieldAttributes::parse(r);
      t->base_class = type_rn(r, 32);
      t->offset = Numeric::parse_integral(r);
      r.align4();
      return t;
    }
    case 0x151b: {
      auto t = std::make_shared<VectorType>(id);
      t->element = type_rn(r, 32);
      t->count = r.unsigned_int();
      t->vector_size = Numeric::parse_integral(r);
      t->vector_name = string(r, Str::Nt);
      return t;
    }
    case 0x151c: {
      auto t = std::make_shared<MatrixType>(id);
      t->element = type_rn(r, 32);
      t->rows = r.unsigned_int();
      t->columns = r.unsigned_int();
      t->major_stride = r.unsigned_int();
      t->row_major = (r.unsigned_byte() & 1) != 0;
      t->matrix_size = Numeric::parse_integral(r);
      t->matrix_name = string(r, Str::Nt);
      return t;
    }
    case 0x151d: {
      auto t = std::make_shared<VirtualFunctionTableType>(id);
      t->owner = type_rn(r, 32);
      t->base_vftable = type_rn(r, 32);
      t->vfptr_offset = r.int_value();
      PdbByteReader names_reader = r.sub_reader(r.int_value());
      bool first = true;
      while (names_reader.has_more()) {
        std::string name = names_reader.null_terminated_string();
        if (first) {
          first = false;
          t->vftable_name = std::move(name);
        } else {
          t->names.push_back(std::move(name));
        }
      }
      r.skip_padding();
      return t;
    }
    case 0x1601: {
      auto t = std::make_shared<FunctionIdType>(id);
      t->scope = item_rn(r);
      t->function_type = type_rn(r, 32);
      t->function_name = string(r, Str::Nt);
      r.skip_padding();
      return t;
    }
    case 0x1602: {
      auto t = std::make_shared<MemberFunctionIdType>(id);
      t->parent_type = type_rn(r, 32);
      t->function_type = type_rn(r, 32);
      t->function_name = string(r, Str::Nt);
      r.skip_padding();
      return t;
    }
    case 0x1603: {
      auto t = std::make_shared<BuildInfoType>(id);
      const int count = r.unsigned_short();
      for (int i = 0; i < count; ++i) t->arguments.push_back(RecordNumber::item(r.int_value()));
      r.skip_padding();
      return t;
    }
    case 0x1604: {
      auto t = std::make_shared<SubstringListType>(id);
      const std::int32_t count = r.int_value();
      for (std::int32_t i = 0; i < count; ++i) t->records.push_back(item_rn(r));
      return t;
    }
    case 0x1605: {
      auto t = std::make_shared<StringIdType>(id);
      t->substrings = item_rn(r);
      t->portion = string(r, Str::Nt);
      r.skip_padding();
      return t;
    }
    case 0x1606: {
      auto t = std::make_shared<UdtSourceLineType>(id);
      t->udt = type_rn(r, 32);
      t->source_file_id = item_rn(r);
      t->line = r.int_value();
      r.skip_padding();
      return t;
    }
    case 0x1607: {
      auto t = std::make_shared<UdtSourceLineType>(id);
      t->udt = type_rn(r, 32);
      t->source_file_offset = r.int_value();
      t->line = r.int_value();
      t->module = r.unsigned_short();
      r.skip_padding();
      return t;
    }
    case 0x1608: return composite(Kind::Class, 19);
    case 0x1609: return composite(Kind::Structure, 19);
    default: {
      auto t = std::make_shared<UnknownType>(id);
      t->data = r.bytes_remaining();
      return t;
    }
  }
}

/// TypeParser.parse(pdb, reader, class): a BadMsType where the parse throws a PdbException, or
/// where the record isn't a field when one's wanted.
std::shared_ptr<MsType> parse_as(const Pdb& pdb, PdbByteReader& r, bool field) {
  const int id = r.unsigned_short();
  std::shared_ptr<MsType> t;
  try {
    t = parse_id(pdb, r, id);
  } catch (const PdbError&) {
    t = std::make_shared<BadType>(id);
  }
  if (field && !t->is_field()) t = std::make_shared<BadType>(id);
  t->pdb = &pdb;
  return t;
}

}  // namespace

std::string int128_string(Int128 v) {
  if (v == 0) return "0";
  const bool negative = v < 0;
  UInt128 u = negative ? -static_cast<UInt128>(v) : static_cast<UInt128>(v);
  std::string out;
  while (u != 0) {
    out.push_back(static_cast<char>('0' + static_cast<int>(u % 10)));
    u /= 10;
  }
  if (negative) out.push_back('-');
  std::reverse(out.begin(), out.end());
  return out;
}

std::string RecordNumber::str() const { return (category == RecordCategory::Type ? "TYPE[" : "ITEM[") + std::to_string(number) + "]"; }

// --- Numeric ------------------------------------------------------------------------------------

Numeric Numeric::parse(PdbByteReader& r) {
  Numeric n;
  n.subtype = r.unsigned_short();
  const auto integer = [&](int count, bool is_signed) {
    // LittleEndianDataConverter.getBigInteger.
    const std::vector<std::uint8_t> b = r.bytes(count);
    UInt128 u = 0;
    for (int i = count - 1; i >= 0; --i) u = (u << 8) | b[static_cast<std::size_t>(i)];
    Int128 v = static_cast<Int128>(u);
    if (is_signed && count < 16 && (b[static_cast<std::size_t>(count - 1)] & 0x80) != 0) v -= static_cast<Int128>(1) << (8 * count);
    n.value = v;
  };
  const auto other = [&](int count, const char* java_class) {
    // Real48 and the rest keep only their bytes; Object.toString's hash isn't reproducible.
    (void)r.bytes(count);
    n.integral = false;
    n.text = std::string("ghidra.app.util.bin.format.pdb2.pdbreader.Numeric$") + java_class + "@0";
  };
  switch (n.subtype) {
    case 0x8000: integer(1, true); break;
    case 0x8001: integer(2, true); break;
    case 0x8002: integer(2, false); break;
    case 0x8003: integer(4, true); break;
    case 0x8004: integer(4, false); break;
    case 0x8005: {
      // ByteBuffer.wrap(...).getFloat(): big-endian.
      const std::vector<std::uint8_t> b = r.bytes(4);
      const std::uint32_t bits = (std::uint32_t{b[0]} << 24) | (std::uint32_t{b[1]} << 16) | (std::uint32_t{b[2]} << 8) | b[3];
      n.integral = false;
      n.text = program::java_decimal(std::bit_cast<float>(bits), true);
      break;
    }
    case 0x8006: {
      const std::vector<std::uint8_t> b = r.bytes(8);
      std::uint64_t bits = 0;
      for (const std::uint8_t c : b) bits = (bits << 8) | c;
      n.integral = false;
      n.text = program::java_decimal(std::bit_cast<double>(bits), false);
      break;
    }
    case 0x8007: other(10, "Real80"); break;
    case 0x8008: other(16, "Real128"); break;
    case 0x8009: integer(8, true); break;
    case 0x800a: integer(8, false); break;
    case 0x800b: other(6, "Real48"); break;
    case 0x800c: other(8, "Complex32"); break;
    case 0x800d: other(16, "Complex64"); break;
    case 0x800e: other(20, "Complex80"); break;
    case 0x800f: other(32, "Complex128"); break;
    case 0x8017: integer(16, true); break;
    case 0x8018: integer(16, false); break;  // above 2^127 wraps
    case 0x8019: other(16, "Decimal"); break;
    case 0x801a: other(8, "Date"); break;
    case 0x801b: other(2, "Real16"); break;
    default: {
      if (n.subtype >= 0x8000) {
        char buf[64];
        std::snprintf(buf, sizeof buf, "Unknown Numeric subtype: 0x%04x", static_cast<unsigned>(n.subtype));
        throw PdbError(buf);
      }
      n.value = n.subtype;
      break;
    }
  }
  return n;
}

Int128 Numeric::parse_integral(PdbByteReader& r) {
  const Numeric n = parse(r);
  if (!n.integral) throw PdbError("Expecting integral numeric");
  return n.value;
}

bool Numeric::is_signed() const {
  switch (subtype) {
    case 0x8000:
    case 0x8001:
    case 0x8003:
    case 0x8009:
    case 0x8017: return true;
    default: return false;
  }
}

int Numeric::size() const {
  switch (subtype) {
    case 0x8000: return 1;
    case 0x8001:
    case 0x8002:
    case 0x801b: return 2;
    case 0x8003:
    case 0x8004:
    case 0x8005: return 4;
    case 0x800b: return 6;
    case 0x8006:
    case 0x8009:
    case 0x800a:
    case 0x800c:
    case 0x801a: return 8;
    case 0x8007: return 10;
    case 0x8008:
    case 0x800d:
    case 0x8017:
    case 0x8018:
    case 0x8019: return 16;
    case 0x800e: return 20;
    case 0x800f: return 32;
    default: return 0;
  }
}

// --- Attributes ---------------------------------------------------------------------------------

MsProperty MsProperty::parse(PdbByteReader& r) {
  int v = r.unsigned_short();
  MsProperty p;
  const auto bit = [&] {
    const bool b = (v & 1) != 0;
    v >>= 1;
    return b;
  };
  p.packed = bit();
  p.ctor = bit();
  p.overloaded_operators = bit();
  p.nested = bit();
  p.contains_nested = bit();
  p.overloaded_assignment = bit();
  p.casting_methods = bit();
  p.forward_reference = bit();
  p.scoped = bit();
  p.unique_name = bit();
  p.sealed = bit();
  p.hfa = static_cast<Hfa>(v & 0x3);
  v >>= 2;
  p.intrinsic = bit();
  p.mocom = static_cast<Mocom>(v & 0x3);
  return p;
}

ClassFieldAttributes ClassFieldAttributes::parse(PdbByteReader& r) {
  int v = r.unsigned_short();
  ClassFieldAttributes a;
  a.access = static_cast<Access>(v & 0x3);
  v >>= 2;
  a.property = static_cast<Property>(v & 0x7);
  v >>= 3;
  a.pseudo = (v & 1) != 0;
  a.no_inherit = (v & 2) != 0;
  a.no_construct = (v & 4) != 0;
  a.compiler_generated = (v & 8) != 0;
  a.sealed = (v & 16) != 0;
  return a;
}

FunctionAttributes FunctionAttributes::parse(PdbByteReader& r) {
  const int v = r.unsigned_byte();
  FunctionAttributes a;
  a.cpp_return_udt = (v & 1) != 0;
  a.constructor = (v & 2) != 0;
  a.constructor_virtual_bases = (v & 4) != 0;
  return a;
}

CallingConvention calling_convention(int value) {
  return value >= 0 && value <= 0x19 ? static_cast<CallingConvention>(value) : CallingConvention::Unknown;
}

const char* label(CallingConvention c) {
  switch (c) {
    case CallingConvention::Unknown: return "INVALID";
    case CallingConvention::NearC:
    case CallingConvention::FarC: return "__cdecl";
    case CallingConvention::NearPascal:
    case CallingConvention::FarPascal: return "__pascal";
    case CallingConvention::NearFast:
    case CallingConvention::FarFast: return "__fastcall";
    case CallingConvention::NearStd:
    case CallingConvention::FarStd: return "__stdcall";
    case CallingConvention::NearSys:
    case CallingConvention::FarSys: return "__syscall";
    case CallingConvention::ThisCall: return "__thiscall";
    case CallingConvention::NearVector: return "__vectorcall";
    default: return "";
  }
}

// --- Records ------------------------------------------------------------------------------------

std::string MsType::class_name() const {
  const auto it = std::lower_bound(std::begin(kClassNames), std::end(kClassNames), pdb_id, [](const ClassName& c, int id) { return c.id < id; });
  return it != std::end(kClassNames) && it->id == pdb_id ? it->name : "AbstractMsType";
}

MsTypePtr MsType::lookup(const RecordNumber& n) const { return pdb->type_record(n); }

void MsType::emit_nested(std::string& out, Bind bind) const {
  // How deep emit goes from record to record on this thread; Java's stack ends it at some depth.
  constexpr int kMaxDepth = 512;
  thread_local int depth = 0;
  if (depth >= kMaxDepth) throw PdbRuntimeError("StackOverflowError", "java.lang.StackOverflowError");
  ++depth;
  struct Leave {
    ~Leave() { --depth; }
  } leave;
  emit(out, bind);
}

std::string MsType::str() const {
  std::string out;
  emit_nested(out, Bind::None);
  return out;
}

std::string text(const MsTypePtr& t) { return t ? t->str() : "null"; }

std::string StringIdType::string() const {
  std::string out;
  emit(out, Bind::None);
  return out;
}

std::optional<std::string> UdtSourceLineType::source_file_name() const {
  if (module_form()) return pdb->names().name_at(source_file_offset);
  const auto* id = dynamic_cast<const StringIdType*>(lookup(source_file_id).get());
  if (id == nullptr) return std::nullopt;
  return id->string();
}

std::shared_ptr<MsType> parse_type(const Pdb& pdb, PdbByteReader& r) { return parse_as(pdb, r, false); }

std::shared_ptr<MsType> parse_field(const Pdb& pdb, PdbByteReader& r) { return parse_as(pdb, r, true); }

// --- TypeProgramInterface -----------------------------------------------------------------------

std::unique_ptr<TypeProgramInterface> TypeProgramInterface::parse(const Pdb& pdb, RecordCategory category) {
  const std::int32_t stream = category == RecordCategory::Type ? kTpiStream : kIpiStream;
  PdbByteReader probe = pdb.stream_reader(stream, 0, 4);
  if (probe.limit() < 4) return nullptr;
  const std::int32_t version = probe.int_value();
  int form = 0;
  switch (version) {
    case kTi20:
    case kTi40:
    case kTi41: form = 200; break;
    case kTi42:
    case kTi50Dep: form = 500; break;
    case kTi50:
    case kTi70:
    case kTi80: form = 800; break;
    default: {
      // ItemProgramInterfaceParser.isReasonableError: an eight-digit date in 199x to 201x.
      const std::string digits = std::to_string(version);
      const bool reasonable = category == RecordCategory::Type ||
                              (digits.size() == 8 && (digits.starts_with("199") || digits.starts_with("200") || digits.starts_with("201")));
      if (reasonable) throw PdbError("Unknown TPI Version: " + std::to_string(version));
      return nullptr;
    }
  }
  auto tpi = std::unique_ptr<TypeProgramInterface>(new TypeProgramInterface());
  tpi->pdb_ = &pdb;
  tpi->category_ = category;
  tpi->stream_ = stream;
  // initialize: the header, then where each record is.
  PdbByteReader r = pdb.stream_reader(stream);
  tpi->version_ = r.int_value();
  if (form == 200) {
    tpi->header_length_ = 16;
    tpi->min_ = r.unsigned_short();
    tpi->max_exclusive_ = r.unsigned_short();
    tpi->data_length_ = r.int_value();
    (void)r.unsigned_short();  // the hash stream
    r.align4();
  } else if (form == 500) {
    tpi->header_length_ = 20;
    tpi->min_ = r.int_value();
    tpi->max_exclusive_ = r.int_value();
    tpi->data_length_ = r.int_value();
    (void)r.unsigned_short();
  } else {
    tpi->header_length_ = r.int_value();
    tpi->min_ = r.int_value();
    tpi->max_exclusive_ = r.int_value();
    tpi->data_length_ = r.int_value();
    // TypeProgramInterfaceHash.deserializeHeader800: two stream numbers, eight ints.
    (void)r.unsigned_short();
    (void)r.unsigned_short();
    for (int i = 0; i < 8; ++i) (void)r.int_value();
  }
  while (r.has_more()) {
    const int length = r.unsigned_short();
    const int offset = r.index();
    r.skip(length);
    tpi->records_.push_back({offset, length});
  }
  tpi->cache_.resize(tpi->records_.size());
  return tpi;
}

MsTypePtr TypeProgramInterface::record(std::int32_t number) const {
  const auto bad = [&] {
    auto b = std::make_shared<BadType>(0);
    b->pdb = pdb_;
    b->record = RecordNumber::make(category_, number);
    return b;
  };
  if (number < 0 || static_cast<std::int64_t>(number) - min_ > static_cast<std::int64_t>(records_.size())) return bad();
  if (number < min_) {
    MsTypePtr& p = primitives_[number];
    if (!p) {
      auto t = std::make_shared<PrimitiveType>(number);
      t->pdb = pdb_;
      p = t;
    }
    return p;
  }
  const auto i = static_cast<std::size_t>(number - min_);
  if (i >= records_.size()) {
    throw PdbRuntimeError("IndexOutOfBoundsException", "Index " + std::to_string(i) + " out of bounds for length " + std::to_string(records_.size()));
  }
  if (cache_[i]) return cache_[i];
  MsTypePtr result;
  try {
    PdbByteReader r = pdb_->stream_reader(stream_, records_[i].offset, records_[i].length);
    r.mark_align(2);
    auto t = parse_type(*pdb_, r);
    t->record = RecordNumber::make(category_, number);
    result = t;
  } catch (const PdbError&) {
    result = bad();
  } catch (const IoError&) {
    result = bad();
  }
  cache_[i] = result;
  return result;
}

}  // namespace geryon::formats::pdb
