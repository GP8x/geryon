// The records' emit methods: what toString shows of each, as Java builds it.

#include "emit.hh"
#include "geryon/formats/pdb/pdb.hh"
#include "geryon/formats/pdb/symbols.hh"
#include "geryon/formats/pdb/types.hh"

namespace geryon::formats::pdb {

namespace {

using emit::bytes_dump;
using emit::Delimiter;
using emit::format;

void wrap(std::string& out, Bind bind, Bind at) {
  if (static_cast<int>(bind) < static_cast<int>(at)) {
    out.insert(0, "(");
    out += ")";
  }
}

const char* kind_label(PointerType::Kind k) {
  static constexpr const char* kLabels[] = {"invalid",   "near",      "far",           "huge",       "base(seg)", "base(val)", "base(segval)", "base(addr)",
                                            "base(segaddr)", "base(type)", "base(addr)", "",           "far32",     "far64",     "unspecified"};
  return kLabels[static_cast<int>(k) + 1];
}

const char* mode_label(PointerType::Mode m) {
  static constexpr const char* kLabels[] = {"", "*", "&", "::*", "::*", "&&", ""};
  return kLabels[static_cast<int>(m) + 1];
}

const char* member_pointer_label(int v) {
  static constexpr const char* kLabels[] = {"invalid",        "pdm16_nonvirt",   "pdm16_vfcn",      "pdm16_vbase",   "pdm32_nvvfcn",
                                            "pdm32_vbase",    "pmf16_nearnvsa",  "pmf16_nearnvma",  "pmf16_nearvbase", "pmf16_farnvsa",
                                            "pmf16_farnvma",  "pmf16_farvbase",  "pmf32_nvsa",      "pmf32_nvma",    "pmf32_vbase"};
  return kLabels[v + 1];
}

const char* modifier_label(int v) {
  switch (v) {
    case 1: return "const ";
    case 2: return "volatile ";
    case 3: return "__unaligned ";
    case 0x0200: return "__uniform__ ";
    case 0x0201: return "__line__ ";
    case 0x0202: return "__triangle__ ";
    case 0x0203: return "__lineadj__ ";
    case 0x0204: return "__triangleadj__ ";
    case 0x0205: return "__linear__ ";
    case 0x0206: return "__centroid__ ";
    case 0x0207: return "__constinterp__ ";
    case 0x0208: return "__noperspective__ ";
    case 0x0209: return "__sample__ ";
    case 0x020a: return "__center__ ";
    case 0x020b: return "__snorm__ ";
    case 0x020c: return "__unorm__ ";
    case 0x020d: return "__precise__ ";
    case 0x020e: return "__uav_globally_coherent__ ";
    default: return "INVALID ";
  }
}

const char* hlsl_label(int v) {
  static constexpr const char* kLabels[] = {
      "InterfacePointer", "Texture1D",        "Texture1DArray",     "Texture2D",          "Texture2DArray",         "Texture3D",
      "TextureCube",      "TextureCubeArray", "Texture2DMs",        "Texture2DMsArray",   "Sampler",                "SamplerComparison",
      "Buffer",           "PointStream",      "LineStream",         "TriangleStream",     "InputPatch",             "OutputPatch",
      "RwTexture1D",      "RwTexture1DArray", "RwTexture2D",        "RwTexture2DArray",   "RwTexture3D",            "RwBuffer",
      "ByteAddressBuffer", "RwByteAddressBuffer", "StructuredBuffer", "RwStructuredBuffer", "AppendStructuredBuffer", "ConsumeStructuredBuffer",
      "Min8Float",        "Min10Float",       "Min16Float",         "Min12Int",           "Min16Int",               "Min16UInt"};
  return v >= 0x0200 && v <= 0x0223 ? kLabels[v - 0x0200] : "invalid";
}

std::string optional_name(const std::optional<std::string>& s) { return s.value_or("null"); }

std::string number_list(const std::vector<RecordNumber>& records) {
  std::string out;
  for (std::size_t i = 0; i < records.size(); ++i) out += format("    recordNumber[%d]: 0x%08x\n", static_cast<int>(i), static_cast<unsigned>(records[i].number));
  return out;
}

}  // namespace

std::string MsProperty::str() const {
  static constexpr const char* kHfa[] = {"", "hfaFloat", "hfaDouble", "hfa(3)"};
  static constexpr const char* kMocom[] = {"", "ref", "value", "interface"};
  Delimiter ds("", " ");
  std::string out;
  out += ds.out(packed, "packed");
  out += ds.out(ctor, "ctor");
  out += ds.out(overloaded_operators, "ovlops");
  out += ds.out(nested, "isnested");
  out += ds.out(contains_nested, "cnested");
  out += ds.out(overloaded_assignment, "opassign");
  out += ds.out(casting_methods, "opcast");
  out += ds.out(forward_reference, "fwdref");
  out += ds.out(scoped, "scoped");
  out += ds.out(unique_name, "hasuniquename");
  out += ds.out(sealed, "sealed");
  out += ds.out(hfa != Hfa::None, kHfa[static_cast<int>(hfa)]);
  out += ds.out(intrinsic, "intrinsic");
  out += ds.out(mocom != Mocom::None, kMocom[static_cast<int>(mocom)]);
  return out;
}

std::string ClassFieldAttributes::str() const {
  static constexpr const char* kAccess[] = {"", "", "private", "protected", "public"};
  static constexpr const char* kProperty[] = {"", "", "virtual", "static", "friend", "<intro>", "<pure>", "<intro,pure>", ""};
  std::string out = kAccess[static_cast<int>(access) + 1];
  if (access != Access::Blank && property != Property::Blank) out += " ";
  out += kProperty[static_cast<int>(property) + 1];
  if (pseudo || no_inherit || no_construct) {
    Delimiter ds("<", ", ");
    out += ds.out(pseudo, "pseudo");
    out += ds.out(no_inherit, "noinherit");
    out += ds.out(no_construct, "noconstruct");
    out += ">";
  }
  return out;
}

std::string FunctionAttributes::str() const {
  Delimiter ds("", "|");
  std::string out;
  out += ds.out(cpp_return_udt, "return UDT (C++ style)");
  out += ds.out(constructor, "instance constructor");
  out += ds.out(constructor_virtual_bases, "instance constructor of a class with virtual base");
  return out;
}

void MsType::emit(std::string& out, Bind) const { out += "IncompleteImpl(" + class_name() + ")"; }

void PrimitiveType::emit(std::string& out, Bind) const {
  if (!out.empty()) out.insert(0, " ");
  out.insert(0, type_string);
}

void BadType::emit(std::string& out, Bind) const {
  if (!out.empty()) out.insert(0, " ");
  out.insert(0, format("BAD_TYPE: ID=0X%04X", static_cast<unsigned>(bad_id)));
}

void UnknownType::emit(std::string& out, Bind) const { out += format("UNKNOWN_TYPE (0X%04X): Bytes:", static_cast<unsigned>(unknown_id)) + bytes_dump(data); }

void ModifierType::emit(std::string& out, Bind) const {
  std::string m;
  m += is_const ? "const " : "";
  m += is_volatile ? "volatile " : "";
  m += is_unaligned ? "__unaligned " : "";
  m += text(lookup(modified));
  m += " ";
  out.insert(0, m);
}

void PointerType::emit(std::string& out, Bind) const {
  std::string m = flat ? "flat " : "";
  if (mode == Mode::MemberDataPointer || mode == Mode::MemberFunctionPointer) {
    lookup(member_pointer_class)->emit_nested(out, Bind::None);
    m += mode_label(mode);
    m += " <";
    m += member_pointer_label(member_pointer_type);
    m += ">";
  } else {
    m += kind_label(kind);
    m += mode_label(mode);
  }
  m += is_const ? "const " : "";
  m += is_volatile ? "volatile " : "";
  m += " ";
  out.insert(0, m);
  out += " ";
  lookup(underlying)->emit_nested(out, Bind::Ptr);
}

void ArrayType::emit(std::string& out, Bind bind) const {
  wrap(out, bind, Bind::Array);
  out += "[" + int128_string(array_size) + "<" + text(lookup(index)) + ">]";
  lookup(element)->emit_nested(out, Bind::Array);
}

const char* CompositeType::type_string() const {
  switch (kind) {
    case Kind::Class: return "class";
    case Kind::Structure: return "struct";
    case Kind::Union: return "union";
    case Kind::Interface: return "interface";
  }
  return "";
}

void CompositeType::emit(std::string& out, Bind) const {
  std::string m = std::string(type_string()) + " " + optional_name(complex_name) + "<";
  const MsTypePtr fields = lookup(field_list);
  if (kind == Kind::Interface) {
    // InterfaceMsType's own: the count always, the field list as it is.
    m += std::to_string(count) + "," + property.str() + ">" + text(fields);
  } else {
    if (count != -1) m += std::to_string(count) + ",";
    m += property.str() + ">";
    const auto* primitive = dynamic_cast<const PrimitiveType*>(fields.get());
    m += primitive != nullptr && primitive->no_type() ? "{}" : text(fields);
  }
  m += " ";
  out.insert(0, m);
}

void EnumType::emit(std::string& out, Bind) const {
  std::string m = std::string(type_string()) + " " + optional_name(complex_name) + "<";
  if (count != -1) m += std::to_string(count) + ",";
  m += text(lookup(underlying)) + "," + property.str() + ">";
  if (!field_list.no_type()) m += text(lookup(field_list));
  m += " ";
  out.insert(0, m);
}

void ProcedureType::emit(std::string& out, Bind bind) const {
  wrap(out, bind, Bind::Proc);
  out += text(lookup(arguments));
  lookup(return_type)->emit_nested(out, Bind::Proc);
}

void MemberFunctionType::emit(std::string& out, Bind bind) const {
  wrap(out, bind, Bind::Proc);
  out.insert(0, text(lookup(containing_class)) + "::");
  out += text(lookup(arguments));
  out += "<";
  std::string self = "this";
  lookup(this_pointer)->emit_nested(self, Bind::None);
  out += self + "," + std::to_string(this_adjuster) + "," + std::to_string(parameter_count) + "," + attributes.str() + ">";
  lookup(return_type)->emit_nested(out, Bind::Proc);
}

void ArgumentsListType::emit(std::string& out, Bind) const {
  Delimiter ds("", ", ");
  out += "(";
  for (const RecordNumber& n : arguments) out += ds.out(true, lookup(n)->str());
  out += ")";
}

void FieldListType::emit(std::string& out, Bind) const {
  Delimiter bases(" : ", ", ");
  for (const MsTypePtr& b : base_classes) out += bases.out(true, b->str());
  Delimiter fields("", ",");
  out += " {";
  for (const MsTypePtr& m : members) out += fields.out(true, m->str());
  out += "}";
  if (!methods.empty()) out += "...";
}

void BitfieldType::emit(std::string& out, Bind) const {
  lookup(element)->emit_nested(out, Bind::None);
  out += " : " + std::to_string(length) + " <@" + std::to_string(position) + ">";
}

void MethodListType::emit(std::string& out, Bind) const {
  Delimiter ds("", ",");
  out += "{";
  for (const MethodRecord& m : records) {
    std::string one = "<" + m.attributes.str() + ": " + text(lookup(m.procedure));
    if (m.optional_offset != -1) one += "," + std::to_string(m.optional_offset);
    out += ds.out(true, one + ">");
  }
  out += "}";
}

void VtShapeType::emit(std::string& out, Bind) const {
  static constexpr const char* kLabels[] = {"near", "far", "thin", "outer", "meta", "near32", "far32", "unused"};
  Delimiter ds("", ",");
  out += "vtshape: {";
  for (const int d : descriptors) out += ds.out(true, kLabels[d & 7]);
  out += "}";
}

void BaseClassType::emit(std::string& out, Bind) const { out += attributes.str() + ":" + text(lookup(base_class)) + "<@" + int128_string(offset) + ">"; }

void VirtualBaseClassType::emit(std::string& out, Bind) const {
  out += (indirect ? "<indirect " : "") + attributes.str() + ": ";
  const MsTypePtr base = lookup(base_class);
  const auto* complex = dynamic_cast<const ComplexType*>(base.get());
  out += complex != nullptr ? optional_name(complex->complex_name) : base->name();
  if (!indirect) out += "< ";
  std::string vbp = "vbp";
  lookup(base_pointer)->emit_nested(vbp, Bind::None);
  out += vbp + "; offVbp=" + int128_string(base_pointer_offset) + "; offVbte=" + int128_string(base_offset_from_vbt) + "; >";
}

void MemberType::emit(std::string& out, Bind) const {
  out += attributes.str() + ": ";
  std::string m = member_name;
  lookup(field_type)->emit_nested(m, Bind::None);
  out += m + "<@" + int128_string(offset) + ">";
}

void StaticMemberType::emit(std::string& out, Bind) const {
  out += member_name;
  lookup(field_type)->emit_nested(out, Bind::None);
  out.insert(0, attributes.str() + ": ");
}

void EnumerateType::emit(std::string& out, Bind) const { out += attributes.str() + ": " + enumerate_name + "=" + numeric.str(); }

void NestedType::emit(std::string& out, Bind) const {
  out += nested_name;
  lookup(definition)->emit_nested(out, Bind::None);
}

void NestedTypeExtType::emit(std::string& out, Bind) const {
  out += nested_name;
  lookup(definition)->emit_nested(out, Bind::None);
  out.insert(0, attributes.str() + ": ");
}

void OneMethodType::emit(std::string& out, Bind) const {
  out += "<" + attributes.str() + ": " + text(lookup(procedure));
  if (vftable_offset != -1) out += "," + std::to_string(vftable_offset);
  out += ">";
}

void OverloadedMethodType::emit(std::string& out, Bind) const {
  out += "overloaded[" + std::to_string(count) + "]:" + method_name + text(lookup(method_list));
}

void VftPointerType::emit(std::string& out, Bind) const {
  out += with_offset ? "VFTablePtr<off=" + std::to_string(offset) + ">: " : std::string("VFTablePtr: ");
  out += text(lookup(pointer_type));
}

void IndexType::emit(std::string& out, Bind) const { out += format("index: 0x%08x", static_cast<unsigned>(referenced.number)); }

void FriendClassType::emit(std::string& out, Bind) const { out += "friend: " + lookup(friend_class)->str(); }

void FriendFunctionType::emit(std::string& out, Bind) const {
  out += "friend: ";
  std::string m = friend_name;
  lookup(friend_function)->emit_nested(m, Bind::None);
  out += m;
}

void MemberModifyType::emit(std::string& out, Bind) const {
  out += attributes.str() + ": " + text(lookup(base_class_definition)) + " " + member_name;
}

void BaseInterfaceType::emit(std::string& out, Bind) const { out += attributes.str() + ":" + text(lookup(base_class)) + "<@" + int128_string(offset) + ">"; }

void AliasType::emit(std::string& out, Bind) const { out += text(lookup(underlying)) + " " + alias_name; }

void SkipType::emit(std::string& out, Bind) const {
  out += format("Skip Record, nextValidTypeIndex = 0x%x, Length = 0x%x", static_cast<unsigned>(next_valid.number), static_cast<unsigned>(record_length));
}

void DefaultArgumentsType::emit(std::string& out, Bind) const { out += text(lookup(type)) + " " + expression; }

void TypeServerType::emit(std::string& out, Bind) const {
  if (guid) {
    out += "<<" + class_name() + " " + server_name + " " + guid->str() + " " + std::to_string(age) + ">>";
  } else {
    out += format("<<%s %s 0x%08x %u>>", class_name().c_str(), server_name.c_str(), signature, age);
  }
}

void PrecompiledType::emit(std::string& out, Bind) const {
  out += format("Precompiled: signature=0X%08X, name=%s, start=%s, count=%lld", signature, precompiled_name.c_str(), lookup(start)->str().c_str(),
                static_cast<long long>(count));
}

void EndPrecompiledType::emit(std::string& out, Bind) const { out += format("EndPrecompiled: signature=0X%08X", signature); }

void RecordListType::emit(std::string& out, Bind) const {
  if (pdb_id == 0x0012 || pdb_id == 0x100d) {
    // AbstractVirtualFunctionTablePathMsType.
    out += format("VFTPath: count=%d\n", static_cast<int>(records.size()));
    for (std::size_t i = 0; i < records.size(); ++i) out += format("   base[%d]=%s\n", static_cast<int>(i), lookup(records[i])->str().c_str());
    return;
  }
  Delimiter ds("", ", ");
  for (const RecordNumber& n : records) out += ds.out(true, lookup(n)->str());
}

void BasicArrayType::emit(std::string& out, Bind bind) const {
  lookup(underlying)->emit_nested(out, bind);
  wrap(out, bind, Bind::Array);
  out += "[]";
}

void DimensionedArrayType::emit(std::string& out, Bind bind) const {
  wrap(out, bind, Bind::Array);
  out += "[<" + text(lookup(dimension_information)) + ">]";
  lookup(element)->emit_nested(out, Bind::Array);
}

void ConstBoundsType::emit(std::string& out, Bind) const {
  lookup(type)->emit_nested(out, Bind::None);
  for (int i = 0; i < rank; ++i) {
    const auto at = static_cast<std::size_t>(i);
    out += "[" + (lower.empty() ? std::string("0") : std::to_string(lower[at])) + ":" + std::to_string(upper[at]) + "]";
  }
}

void VarBoundsType::emit(std::string& out, Bind) const {
  lookup(type)->emit_nested(out, Bind::None);
  for (std::int64_t i = 0; i < rank; ++i) {
    const auto at = static_cast<std::size_t>(i);
    out += "[" + (lower.empty() ? std::string("0") : text(lookup(lower[at]))) + ":" + text(lookup(upper[at])) + "]";
  }
}

void OemDefinableStringType::emit(std::string& out, Bind) const {
  if (guid) {
    out += "OEM Definable String 2\n";
    out += "  GUID: " + guid->str() + "\n";
  } else {
    out += "OEM Definable String\n";
    out += format("  MSFT-assigned OEM Identifier: %d\n", ms_oem_id);
    out += format("  OEM-assigned Identifier: %d\n", oem_type_id);
  }
  out += format("  count: %d\n", static_cast<int>(records.size()));
  out += number_list(records);
  out += format("  additional data length: %d\n", remaining_length);
}

void DataType::emit(std::string& out, Bind) const {
  switch (pdb_id) {
    case 0x000b:
    case 0x100a:
      out += "Cobol0MsType\n";
      out += "  parent type index: " + text(lookup(parent)) + "\n";
      out += format("  additional data length: %d\n", static_cast<int>(data.size()));
      break;
    case 0x000c:
      out += "Cobol1MsType\n";
      out += format("  additional data length: %d\n", static_cast<int>(data.size()));
      break;
    default: out += format("<<ListMsType dataLength=%d>>", static_cast<int>(data.size())); break;
  }
}

void ManagedType::emit(std::string& out, Bind) const { out += managed_name; }

void MarkerType::emit(std::string& out, Bind) const {
  out += "<<" + class_name();
  if (pdb_id == 0x000e) out += std::string(mode == 0 ? " near" : "") + (mode == 4 ? " far" : "");
  out += ">>";
}

void ReferencedSymbolType::emit(std::string& out, Bind) const { symbol->emit(out); }

void ModifierExType::emit(std::string& out, Bind) const {
  std::string m;
  for (const int v : modifiers) m += modifier_label(v);
  m += text(lookup(modified));
  out.insert(0, m);
}

void VectorType::emit(std::string& out, Bind) const {
  out += "vector: " + vector_name + "[<" + text(lookup(element)) + "> " + std::to_string(count) + "]";
}

void MatrixType::emit(std::string& out, Bind) const {
  const std::string e = lookup(element)->str();
  if (row_major) {
    out += "matrix: " + matrix_name + "[row<" + e + "> " + std::to_string(rows) + "][column<" + e + "> " + std::to_string(columns) + "]";
  } else {
    out += "matrix: " + matrix_name + "[column<" + e + "> " + std::to_string(columns) + "][row<" + e + "> " + std::to_string(rows) + "]";
  }
}

void HlslType::emit(std::string& out, Bind) const {
  out += std::string("Built-In HLSL: ") + hlsl_label(kind) + format(" <numProperties=%d>", numeric_properties);
}

void VirtualFunctionTableType::emit(std::string& out, Bind) const {
  out += "VFTable for [" + text(lookup(owner)) + "<vfptr_offset=" + std::to_string(vfptr_offset) + ">";
  if (!base_vftable.no_type()) out += " : " + text(lookup(base_vftable));
  out += "] " + vftable_name + ": {";
  Delimiter ds("", ",");
  for (const std::string& n : names) out += ds.out(true, n);
  out += "}";
}

void FunctionIdType::emit(std::string& out, Bind) const {
  std::string m;
  if (!scope.no_type()) m += text(lookup(scope)) + "::";
  m += function_name;
  lookup(function_type)->emit_nested(m, Bind::None);
  out += "FunctionId for: " + m;
}

void MemberFunctionIdType::emit(std::string& out, Bind) const {
  std::string m = text(lookup(parent_type)) + "::" + function_name;
  lookup(function_type)->emit_nested(m, Bind::None);
  out += "MemberFunctionId for: " + m;
}

void BuildInfoType::emit(std::string& out, Bind) const {
  static constexpr const char* kLabels[] = {"CurrentDirectory: ", "BuildTool: ", "SourceFile: ", "ProgramDatabaseFile: ", "CommandArguments: "};
  Delimiter ds("", ", ");
  for (std::size_t i = 0; i < arguments.size() && i < 5; ++i) out += ds.out(true, kLabels[i] + text(lookup(arguments[i])));
}

void SubstringListType::emit(std::string& out, Bind) const {
  for (const RecordNumber& n : records) {
    const MsTypePtr t = lookup(n);
    if (dynamic_cast<const StringIdType*>(t.get()) == nullptr) return;  // fail quietly
    out += t->str();
  }
}

void StringIdType::emit(std::string& out, Bind) const {
  // buildString.
  if (!substrings.no_type()) {
    const MsTypePtr list = lookup(substrings);
    if (dynamic_cast<const SubstringListType*>(list.get()) == nullptr) return;
    out += list->str();
  }
  out += portion;
}

void UdtSourceLineType::emit(std::string& out, Bind) const {
  if (module_form()) {
    out += "UserDefinedTypeModuleSourceAndLineMsType, module: " + std::to_string(module) + ", line: " + std::to_string(line) +
           ", sourceFileName: " + optional_name(source_file_name());
  } else {
    out += "UserDefinedTypeSourceAndLineMsType, line: " + std::to_string(line) + ", SourceFileNameStringIdIndex: " + optional_name(source_file_name());
  }
  out += ", type: " + text(lookup(udt));
}

}  // namespace geryon::formats::pdb
