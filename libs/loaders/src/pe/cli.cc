#include "pe/cli.hh"

#include <algorithm>
#include <array>
#include <bit>
#include <initializer_list>
#include <string_view>

#include "../types.hh"

namespace geryon::loaders::pe::cli {

using changeset::Value;
using detail::EnumType;
using detail::StructType;

namespace {

constexpr int kMaxSaneCount = 0x10000;  // NTHeader.MAX_SANE_COUNT

// --- coded indexes (CliIndex*) ------------------------------------------------------------------

enum Coded : int {
  TypeDefOrRef, HasConstant, HasCustomAttribute, HasFieldMarshall, HasDeclSecurity, MemberRefParent, HasSemantics, MethodDefOrRef,
  MemberForwarded, Implementation, CustomAttributeType, ResolutionScope, TypeOrMethodDef
};
struct CodedIndex {
  int bits;
  std::vector<int> tables;  ///< -1 for an unused tag
};
const CodedIndex& coded(int kind) {
  static const std::array<CodedIndex, 13> all = {{
      {2, {TypeDef, TypeRef, TypeSpec}},
      {2, {Field, Param, Property}},
      {5, {MethodDef, Field, TypeRef, TypeDef, Param, InterfaceImpl, MemberRef, Module, -1, Property, Event, StandAloneSig, ModuleRef, TypeSpec,
           Assembly, AssemblyRef, File, ExportedType, ManifestResource}},
      {1, {Field, Param}},
      {2, {TypeDef, MethodDef, Assembly}},
      {3, {TypeDef, TypeRef, ModuleRef, MethodDef, TypeSpec}},
      {1, {Event, Property}},
      {1, {MethodDef, MemberRef}},
      {1, {Field, MethodDef}},
      {2, {File, AssemblyRef, ExportedType}},
      {3, {-1, -1, MethodDef, MemberRef}},
      {2, {Module, ModuleRef, AssemblyRef, TypeRef}},
      {1, {TypeDef, MethodDef}},
  }};
  return all.at(static_cast<std::size_t>(kind));
}

// --- the tables' columns ------------------------------------------------------------------------

enum class Kind : std::uint8_t { U8, U16, U32, Str, Guid, Blob, Tab, Coded };
struct Column {
  Kind kind;
  const char* type;  ///< U8/U16/U32: "byte", "word", "dword", or a flags enum's or TypeCode's name
  int arg;           ///< Tab: the table; Coded: the kind
  const char* name;
  const char* comment;
  Kind read;  ///< what the constructor reads (CliTableModule reads its GUID indexes at blob width)
};
constexpr Column col(Kind k, const char* type, int arg, const char* name, const char* comment = nullptr) { return {k, type, arg, name, comment, k}; }
constexpr Column u8(const char* type, const char* name, const char* comment = nullptr) { return col(Kind::U8, type, 0, name, comment); }
constexpr Column u16(const char* type, const char* name, const char* comment = nullptr) { return col(Kind::U16, type, 0, name, comment); }
constexpr Column u32(const char* type, const char* name, const char* comment = nullptr) { return col(Kind::U32, type, 0, name, comment); }
constexpr Column str(const char* name, const char* comment = nullptr) { return col(Kind::Str, nullptr, 0, name, comment); }
constexpr Column blob(const char* name, const char* comment = nullptr) { return col(Kind::Blob, nullptr, 0, name, comment); }
constexpr Column tab(int table, const char* name, const char* comment = nullptr) { return col(Kind::Tab, nullptr, table, name, comment); }
constexpr Column code(int kind, const char* name, const char* comment = nullptr) { return col(Kind::Coded, nullptr, kind, name, comment); }

/// How a table's toDataType comes out.
enum class Shape : std::uint8_t {
  Array,       ///< CliAbstractTable: an array of max(rows, 1) rows
  Row,         ///< CliTableModule, CliTableAssembly: the row itself
  ExactArray,  ///< an array of exactly the rows (AssemblyRef, and the tables whose row type is that array)
};
struct Schema {
  int id;
  const char* row;
  Shape shape;
  std::vector<Column> columns;
};

const std::vector<Schema>& schemas() {
  static const char* const index = "index into String heap";
  static const std::vector<Schema> all = {
      {Module, "Module Row", Shape::Row,
       {u16("word", "Generation", "reserved, shall be 0"), str("Name", index),
        Column{Kind::Guid, nullptr, 0, "MvId", "used to distinguish between versions of same module", Kind::Blob},
        Column{Kind::Guid, nullptr, 0, "EncId", "reserved, shall be 0", Kind::Blob}, Column{Kind::Guid, nullptr, 0, "EncBaseId", "reserved, shall be 0", Kind::Blob}}},
      {TypeRef, "TypeRef Row", Shape::Array, {code(ResolutionScope, "ResolutionScope"), str("TypeName"), str("TypeNamespace")}},
      {TypeDef, "TypeDef Row", Shape::Array,
       {u32("TypeAttributes", "Flags", "see CorTypeAttr"), str("TypeName", index), str("TypeNamespace", index), code(TypeDefOrRef, "Extends", "index: coded TypeDefOrRef"),
        tab(Field, "FieldList", "index into Field table"), tab(MethodDef, "MethodList", "index into MethodDef table")}},
      {Field, "Field Row", Shape::Array, {u16("FieldAttributes", "Flags", "see CorFieldAttr"), str("Name", index), blob("Signature", "index into Blob heap")}},
      {MethodDef, "MethodDef Row", Shape::Array,
       {u32("dword", "RVA"), u16("MethodImplAttributes", "ImplFlags", "Bitmask of type MethodImplAttributes"), u16("MethodAttributes", "Flags", "Bitmask of type MethodAttribute"),
        str("Name", index), blob("Signature", "index into Blob heap"), tab(Param, "ParamList", "index into Param table")}},
      {Param, "ParamRow", Shape::Array, {u16("ParamAttributes", "Flags", "bitmask of type ParamAttributes"), u16("word", "Sequence", "constant"), str("Name", index)}},
      {InterfaceImpl, "InterfaceImpl Row", Shape::Array,
       {tab(TypeDef, "Class", "index into TypeDef table"), code(TypeDefOrRef, "Interface", "index into TypeDef/TypeRef/TypeSpec - TypeDefOrRef coded")}},
      {MemberRef, "MemberRef Row", Shape::Array, {code(MemberRefParent, "Class", "index-MemberRefParent coded"), str("Name", index), blob("Signature", "index into Blob heap")}},
      {Constant, "Constant Row", Shape::Array,
       {u8("TypeCode", "Type", "if Class, indicates nullref"), u8("byte", "Reserved", "should be 0"), code(HasConstant, "Parent", "index - coded HasConstant"),
        blob("Value", "index into Blob heap")}},
      {CustomAttribute, "CustomAttribute Row", Shape::Array, {code(HasCustomAttribute, "Parent"), code(CustomAttributeType, "Type"), blob("Value")}},
      {FieldMarshal, "FieldMarshall Row", Shape::Array, {code(HasFieldMarshall, "Parent"), blob("NativeType")}},
      {DeclSecurity, "DeclSecurity Row", Shape::Array,
       {u16("word", "Action", "Points to a System.Security.SecurityAction as described in ISO23271 IV"), code(HasDeclSecurity, "Parent"), blob("PermissionSet")}},
      {ClassLayout, "ClassLayout Row", Shape::Array, {u16("word", "PackingSize"), u32("dword", "ClassSize"), tab(TypeDef, "Parent")}},
      {FieldLayout, "FieldLayout Row", Shape::Array, {u32("dword", "Offset"), tab(Field, "Field")}},
      {StandAloneSig, "StandAloneSig Row", Shape::Array, {blob("Signature")}},
      {EventMap, "EventMap Row", Shape::Array,
       {tab(TypeDef, "Parent"), tab(Event, "EventList", "First of a contiguous run in Event table, ending with next EventMap reference or end of table.")}},
      {Event, "Event Row", Shape::Array, {u16("EventAttributes", "EventFlags"), str("Name"), code(TypeDefOrRef, "EventType", "type of Event, not of owning class")}},
      {PropertyMap, "PropertyMap Row", Shape::Array,
       {tab(TypeDef, "Parent"),
        tab(Property, "options", "Index into Property table. Points to contiguous run of Properties until next ref from PropertyMap or end of table.")}},
      {Property, "Property Row", Shape::Array,
       {u16("PropertyAttributes", "Flags", "Bitmask of type PropertyAttributes"), str("Name"), blob("Type", "Blob index to the signature, not a TypeDef/TypeRef")}},
      {MethodSemantics, "MethodSemantics Row", Shape::Array,
       {u16("MethodSemanticsAttributes", "Semantics", "Bitmask of type MethodSemanticsAttributes"), tab(MethodDef, "Method", "index into MethodDef table"),
        code(HasSemantics, "Association", "HasSemantics coded index into Event or Property")}},
      {MethodImpl, "MethodImpl Row", Shape::Array,
       {tab(TypeDef, "Class", "index into TypeDef"), code(MethodDefOrRef, "MethodBody", "MethodDefOrRef coded index"),
        code(MethodDefOrRef, "MethodDeclaration", "MethodDefOrRef coded index")}},
      {ModuleRef, "ModuleRef Row", Shape::Array, {str("Name", index)}},
      {TypeSpec, "TypeSpec Row", Shape::Array, {blob("Signature", "index into Blob heap")}},
      {ImplMap, "ImplMap Row", Shape::Array,
       {u16("PInvokeAttributes", "MappingFlags", "Bitmask of type PInvokeAttributes"), code(MemberForwarded, "MemberForwarded", "MemberForwarded Coded Index"),
        str("ImportName", index), tab(ModuleRef, "ImportScope", "Index into ModuleRef table")}},
      {FieldRVA, "FieldRVA Row", Shape::Array, {u32("dword", "RVA"), tab(Field, "Field", "index into Field table")}},
      {Assembly, "Assembly Table", Shape::Row,
       {u32("AssemblyHash", "HashAlg", "Type of hash present"), u16("word", "MajorVersion"), u16("word", "MinorVersion"), u16("word", "BuildNumber"),
        u16("word", "RevisionNumber"), u32("AssemblyFlags", "Flags", "Bitmask of type AssemblyFlags"), blob("PublicKey", "index into Blob heap"), str("Name", index),
        str("Culture", index)}},
      {AssemblyProcessor, "AssemblyProcessor Row", Shape::ExactArray, {u32("dword", "Processor")}},
      {AssemblyOS, "AssemblyOS Row", Shape::ExactArray, {u32("dword", "OSPlatformID"), u32("dword", "OSMajorVersion"), u32("dword", "OSMinorVersion")}},
      {AssemblyRef, "AssemblyRef Row", Shape::ExactArray,
       {u16("word", "MajorVersion"), u16("word", "MinorVersion"), u16("word", "BuildNumber"), u16("word", "RevisionNumber"),
        u32("AssemblyFlags", "Flags", "Bitmask of type AssemblyFlags"), blob("PublicKeyOrToken", "Public Key or token identifying the author of the assembly."),
        str("Name", index), str("Culture", index), blob("HashValue", "index into Blob heap")}},
      {AssemblyRefProcessor, "AssemblyRefProcessor Row", Shape::Array, {u32("dword", "Processor"), tab(AssemblyRef, "AssemblyRef", "index into AssemblyRef table")}},
      {AssemblyRefOS, "AssemblyRefOS Row", Shape::ExactArray,
       {u32("dword", "OSPlatformID"), u32("dword", "OSMajorVersion"), u32("dword", "OSMinorVersion"), tab(AssemblyRef, "AssemblyRef", "index into AssemblyRef table")}},
      {File, "File Row", Shape::Array, {u32("FileAttributes", "Flags", "Bitmask of type FileAttributes"), str("Name", index), blob("Hash", "index into Blob heap")}},
      {ExportedType, "ExportedType Row", Shape::Array,
       {u32("TypeAttributes", "Flags", "Bitmask of type TypeAttributes"),
        u32("dword", "TypeDefId", "4B index into TypeDef table of another module in this Assembly. Hint only. Must match other fields in this row."),
        str("TypeName", index), str("TypeNamespace", index), code(Implementation, "Implementation", "index into File or ExportedType table.")}},
      {ManifestResource, "ManifestResource Row", Shape::Array,
       {u32("dword", "Offset"), u32("ManifestResourceAttributes", "Flags", "Bitmask of type ManifestResourceAttributes"), str("Name", index),
        code(Implementation, "Implementation", "Implementation coded index")}},
      {NestedClass, "NestedClass Row", Shape::Array, {tab(TypeDef, "NestedClass", "TypeDef index"), tab(TypeDef, "EnclosingClass", "TypeDef index")}},
      {GenericParam, "GenericParam Row", Shape::Array,
       {u16("word", "Number", "index of the generic param, numbered left-to-right, from 0"), u16("GenericParamAttributes", "Flags", "Bitmask of type GenericParamAttributes"),
        code(TypeOrMethodDef, "Owner", "TypeOrMethodDef coded index"), str("Name", "index into String heap, for description only")}},
      {MethodSpec, "MethodSpec Row", Shape::Array,
       {code(MethodDefOrRef, "Method", "MethodDefOrRef coded index"), blob("Instantiation", "index into Blob heap, signature of this instantiation")}},
      {GenericParamConstraint, "GenericParamConstraint Row", Shape::Array,
       {tab(GenericParam, "Owner", "index into GenericParam table"), code(TypeDefOrRef, "Constraint", "class/interface this param is constrained to derive/implement")}},
  };
  return all;
}

const Schema* schema(int id) {
  for (const Schema& s : schemas()) {
    if (s.id == id) return &s;
  }
  return nullptr;
}

/// The flags enums (CliFlags) and TypeCode (CliTypeCodeDataType): name, size, values in order.
struct EnumDef {
  const char* path;
  int size;
  std::vector<std::pair<const char*, std::int64_t>> values;
};
const std::vector<EnumDef>& enums() {
  static const std::vector<EnumDef> all = {
      {"/PE/CLI/Flags/AssemblyFlags", 4, {{"PublicKey", 0x1}, {"Retargetable", 0x100}, {"DisableJITcompileOptimizer", 0x4000}, {"EnableJITcompileTracking", 0x8000}}},
      {"/PE/CLI/Flags/AssemblyHash", 4, {{"None", 0}, {"Reserved (MD5)", 0x8003}, {"SHA1", 0x8004}}},
      {"/PE/CLI/Flags/EventAttributes", 2, {{"SpecialName", 0x200}, {"RTSpecialName", 0x400}}},
      {"/PE/CLI/Flags/FieldAttributes", 2,
       {{"Access_CompilerControlled", 0x0}, {"Access_Private", 0x1}, {"Access_FamANDAssem", 0x2}, {"Access_Assembly", 0x3}, {"Access_Family", 0x4},
        {"Access_FamORAssem", 0x5}, {"Access_Public", 0x6}, {"Static", 0x10}, {"InitOnly", 0x20}, {"Literal", 0x40}, {"NotSerialized", 0x80},
        {"SpecialName", 0x200}, {"PInvokeImpl", 0x2000}, {"RTSpecialName", 0x400}, {"HasFieldMarshal", 0x1000}, {"HasDefault", 0x8000}, {"HasFieldRVA", 0x100}}},
      {"/PE/CLI/Flags/FileAttributes", 4, {{"ContainsMetaData", 0}, {"ContainsNoMetaData", 1}}},
      {"/PE/CLI/Flags/GenericParamAttributes", 2,
       {{"Variance_None", 0}, {"Covariant", 1}, {"Contravariant", 2}, {"ReferenceTypeConstraint", 4}, {"NotNullableValueTypeConstraint", 8},
        {"DefaultConstructorContstraint", 0x10}}},
      {"/PE/CLI/Flags/PInvokeAttributes", 2,
       {{"NoMangle", 0x1}, {"CharSetNotSpec", 0}, {"CharSetAnsi", 0x2}, {"CharSetUnicode", 0x4}, {"CharSetAuto", 0x6}, {"SupportsLastError", 0x40},
        {"CallConvPlatformapi", 0x100}, {"CallConvCdecl", 0x200}, {"CallConvStdcall", 0x300}, {"CallConvThiscall", 0x400}, {"CallConvFastcall", 0x500}}},
      {"/PE/CLI/Flags/ManifestResourceAttributes", 4, {{"Public", 1}, {"Private", 2}}},
      {"/PE/CLI/Flags/MethodAttributes", 2,
       {{"MAccess_CompilerControlled", 0}, {"MAccess_Private", 1}, {"MAccess_FamANDAssem", 2}, {"MAccess_Assem", 3}, {"MAccess_Family", 4},
        {"MAccess_FamORAssem", 5}, {"MAccess_Public", 6}, {"Static", 0x10}, {"Final", 0x20}, {"Virtual", 0x40}, {"HideBySig", 0x80},
        {"VtableLayout_NewSlot", 0x100}, {"Strict", 0x200}, {"Abstract", 0x400}, {"SpecialName", 0x800},
        {"PInvokeImpl", 0x2000}, {"UnmanagedExport", 0x8}, {"RTSpecialName", 0x1000}, {"HasSecurity", 0x4000}, {"RequireSecObject", 0x8000}}},
      {"/PE/CLI/Flags/MethodImplAttributes", 2,
       {{"CodeType_IL", 0}, {"CodeType_Native", 1}, {"CodeType_OPTIL", 2}, {"CodeType_Runtime", 3}, {"Unmanaged", 4}, {"ForwardRef", 0x10},
        {"PreserveSig", 0x80}, {"InternalCall", 0x1000}, {"Synchronized", 0x20}, {"NoInlining", 0x8}, {"MaxMethodImplVal", 0xffff}, {"NoOptimization", 0x40}}},
      {"/PE/CLI/Flags/MethodSemanticsAttributes", 2, {{"Setter", 1}, {"Getter", 2}, {"Other", 4}, {"AddOn", 8}, {"RemoveOn", 0x10}, {"Fire", 0x20}}},
      {"/PE/CLI/Flags/ParamAttributes", 2, {{"In", 1}, {"Out", 2}, {"Optional", 0x10}, {"HasDefault", 0x1000}, {"HasFieldMarshal", 0x2000}, {"Unused", 0xcfe0}}},
      {"/PE/CLI/Flags/PropertyAttributes", 2, {{"SpecialName", 0x200}, {"RTSpecialName", 0x400}, {"HasDefault", 0x1000}, {"Unused", 0xe9ff}}},
      {"/PE/CLI/Flags/TypeAttributes", 4,
       {{"Visibility_NotPublic", 0},       {"Visibility_Public", 1},       {"Visibility_NestedPublic", 2},   {"Visibility_NestedPrivate", 3},
        {"Visibility_NestedFamily", 4},    {"Visibility_NestedAssembly", 5}, {"Visibility_NestedFamANDAssem", 6}, {"Visibility_NestedFamORAssem", 7},
        {"SequentialLayout", 8},           {"ExplicitLayout", 0x10},
        {"Interface", 0x20},               {"Abstract", 0x80},              {"Sealed", 0x100},                 {"SpecialName", 0x400},
        {"Import", 0x1000},                {"Serializable", 0x2000},        {"UnicodeClass", 0x10000},
        {"AutoClass", 0x20000},            {"CustomFormatClass", 0x30000},  {"CustomStringFormatMask", 0xc00000}, {"BeforeFieldInit", 0x100000},
        {"RTSpecialName", 0x800},          {"HasSecurity", 0x40000},        {"IsTypeForwarder", 0x200000}}},
      {"/PE/CLI/Types/TypeCode", 1,
       {{"ELEMENT_TYPE_END", 0x0},          {"ELEMENT_TYPE_VOID", 0x1},     {"ELEMENT_TYPE_BOOLEAN", 0x2},   {"ELEMENT_TYPE_CHAR", 0x3},
        {"ELEMENT_TYPE_I1", 0x4},           {"ELEMENT_TYPE_U1", 0x5},       {"ELEMENT_TYPE_I2", 0x6},        {"ELEMENT_TYPE_U2", 0x7},
        {"ELEMENT_TYPE_I4", 0x8},           {"ELEMENT_TYPE_U4", 0x9},       {"ELEMENT_TYPE_I8", 0xa},        {"ELEMENT_TYPE_U8", 0xb},
        {"ELEMENT_TYPE_R4", 0xc},           {"ELEMENT_TYPE_R8", 0xd},       {"ELEMENT_TYPE_STRING", 0xe},    {"ELEMENT_TYPE_PTR", 0xf},
        {"ELEMENT_TYPE_BYREF", 0x10},       {"ELEMENT_TYPE_VALUETYPE", 0x11}, {"ELEMENT_TYPE_CLASS", 0x12},  {"ELEMENT_TYPE_VAR", 0x13},
        {"ELEMENT_TYPE_ARRAY", 0x14},       {"ELEMENT_TYPE_GENERICINST", 0x15}, {"ELEMENT_TYPE_TYPEDBYREF", 0x16}, {"ELEMENT_TYPE_I", 0x18},
        {"ELEMENT_TYPE_U", 0x19},           {"ELEMENT_TYPE_FNPTR", 0x1b},   {"ELEMENT_TYPE_OBJECT", 0x1c},   {"ELEMENT_TYPE_SZARRAY", 0x1d},
        {"ELEMENT_TYPE_MVAR", 0x1e},        {"ELEMENT_TYPE_CMOD_REQD", 0x1f}, {"ELEMENT_TYPE_CMOD_OPT", 0x20}, {"ELEMENT_TYPE_INTERNAL", 0x21},
        {"ELEMENT_TYPE_MAX", 0x22},         {"ELEMENT_TYPE_MODIFIER", 0x40}, {"ELEMENT_TYPE_SENTINEL", 0x41}, {"ELEMENT_TYPE_PINNED", 0x45}}},
  };
  return all;
}

}  // namespace

std::optional<std::string> enum_type(const char* name, const Define& define) {
  for (const EnumDef& e : enums()) {
    const std::string_view path = e.path;
    if (path.substr(path.rfind('/') + 1) != name) continue;
    EnumType t(e.path, e.size);
    for (const auto& [n, v] : e.values) t.add(n, v);
    return define(t.fields());
  }
  return std::nullopt;
}

namespace {

int fixed_size(Kind k) { return k == Kind::U8 ? 1 : k == Kind::U16 ? 2 : 4; }

int column_size(const Metadata& m, const Column& c, Kind kind) {
  switch (kind) {
    case Kind::U8:
    case Kind::U16:
    case Kind::U32: return fixed_size(kind);
    case Kind::Str: return m.string_index_size();
    case Kind::Guid: return m.guid_index_size();
    case Kind::Blob: return m.blob_index_size();
    case Kind::Tab: return m.table_index_size(c.arg);
    case Kind::Coded: return m.coded_index_size(c.arg);
  }
  return 0;
}

int row_size(const Metadata& m, const Schema& s) {
  int n = 0;
  for (const Column& c : s.columns) n += column_size(m, c, c.kind);
  return n;
}

/// The table's toDataType length, which is how far the #~ stream's reader moves past it.
int table_length(const Metadata& m, const Schema& s) {
  const int rows = m.rows_of(s.id);
  switch (s.shape) {
    case Shape::Row: return row_size(m, s);
    case Shape::ExactArray: return rows * row_size(m, s);
    case Shape::Array: return std::max(rows, 1) * row_size(m, s);
  }
  return 0;
}

/// A reader that moves on as it reads, as Java's readNext* do.
class Cursor {
 public:
  Cursor(const ByteProvider& p, std::uint64_t at) : r_(p, true), at_(at) {}
  [[nodiscard]] std::uint64_t at() const { return at_; }
  void seek(std::uint64_t at) { at_ = at; }
  std::int8_t s8() { return r_.s8(at_++); }
  std::uint8_t u8() { return r_.u8(at_++); }
  std::int16_t s16() {
    const auto v = r_.s16(at_);
    at_ += 2;
    return v;
  }
  std::int32_t s32() {
    const auto v = r_.s32(at_);
    at_ += 4;
    return v;
  }
  std::int64_t s64() {
    const auto v = r_.s64(at_);
    at_ += 8;
    return v;
  }
  /// readNextAsciiString: to the terminator, the position after it.
  std::string ascii() {
    std::string s;
    for (std::uint8_t c; (c = u8()) != 0;) s += static_cast<char>(c);
    return s;
  }

 private:
  BinaryReader r_;
  std::uint64_t at_;
};

/// CliBlob's constructor: the coded size (one, two or four bytes), then past the contents.
Blob read_blob(Cursor& c, int index) {
  Blob b;
  b.index = index;
  b.blob_offset = c.at();
  const std::uint8_t one = c.u8();
  if ((one & 0x80) == 0) {
    b.contents_size = one & 0x7f;
  } else if ((one & 0xc0) == 0x80) {
    const std::uint8_t two = c.u8();
    b.contents_size = ((one & 0x3f) << 8) + two;
  } else if ((one & 0xe0) == 0xc0) {
    const std::uint8_t two = c.u8(), three = c.u8(), four = c.u8();
    b.contents_size = static_cast<int>((static_cast<std::uint32_t>(one & 0x1f) << 24) + (static_cast<std::uint32_t>(two) << 16) + (three << 8) + four);
  }
  b.contents_offset = c.at();
  c.seek(c.at() + static_cast<std::uint64_t>(static_cast<std::int64_t>(b.contents_size)));
  return b;
}

/// CliStreamBlob.parse (and CliStreamUserStrings'): the reserved byte, then blobs to the end.
std::vector<Blob> read_blobs(const ByteProvider& p, std::uint64_t offset, std::int32_t size) {
  std::vector<Blob> out;
  Cursor c(p, offset);
  (void)c.s8();
  for (int read = 1; read < size;) {
    const Blob b = read_blob(c, read);
    if (b.contents_size > 0) out.push_back(b);
    read += b.size();
  }
  return out;
}

void read_tables(const ByteProvider& p, Metadata& m, std::uint64_t offset) {
  Cursor c(p, offset);
  (void)c.s32();  // reserved
  m.tables_major = c.u8();
  m.tables_minor = c.u8();
  m.heap_sizes = c.u8();
  (void)c.u8();  // reserved
  m.valid = static_cast<std::uint64_t>(c.s64());
  m.sorted = static_cast<std::uint64_t>(c.s64());
  for (int i = 0; i < 64; ++i) {
    if ((m.valid & (std::uint64_t{1} << i)) != 0 && table_name(i) != nullptr) m.row_counts[i] = c.s32();
  }
  for (int i = 0; i < 64; ++i) {
    if ((m.valid & (std::uint64_t{1} << i)) == 0) continue;
    const Schema* s = schema(i);
    if (s == nullptr) continue;
    TableData t;
    t.id = i;
    t.offset = c.at();
    t.rows = m.rows_of(i);
    Cursor row(p, t.offset);
    for (int r = 0; r < t.rows; ++r) {
      std::vector<std::int64_t> values;
      for (const Column& col : s->columns) {
        const int size = column_size(m, col, col.read);
        switch (col.read) {
          case Kind::U8: values.push_back(row.s8()); break;
          case Kind::U16: values.push_back(row.s16()); break;
          case Kind::U32: values.push_back(row.s32()); break;
          case Kind::Coded: values.push_back(size == 2 ? std::int64_t{row.s16()} : std::int64_t{row.s32()}); break;  // a word reads signed
          default: values.push_back(size == 2 ? std::int64_t{row.s16() & 0xffff} : std::int64_t{row.s32()}); break;
        }
      }
      t.values.push_back(std::move(values));
    }
    m.tables.push_back(std::move(t));
    c.seek(c.at() + static_cast<std::uint64_t>(table_length(m, *s)));
  }
  m.has_tables = true;
}

/// CliMetadataRoot's constructor and parse.
Metadata read_root(const ByteProvider& p, std::uint64_t at, std::int32_t rva) {
  Metadata m;
  m.file_offset = at;
  m.rva = rva;
  Cursor c(p, at);
  m.signature = c.s32();
  m.major = c.s16();
  m.minor = c.s16();
  m.reserved = c.s32();
  m.version_length = c.s32();
  if (m.version_length > 0 && m.version_length < kMaxSaneCount) c.seek(c.at() + static_cast<std::uint64_t>(m.version_length));
  m.flags = c.s16();
  m.streams_count = c.s16();
  for (std::int16_t i = 0; i < m.streams_count; ++i) {
    const std::uint64_t start = c.at();
    StreamHeader h;
    h.offset = c.s32();
    h.size = c.s32();
    const std::uint64_t name_at = c.at();
    h.name = c.ascii();
    const auto bytes = static_cast<int>(c.at() - name_at);
    h.name_length = bytes + (bytes % 4 != 0 ? 4 - bytes % 4 : 0);
    c.seek(start + 8 + static_cast<std::uint64_t>(h.name_length));
    const auto same = std::ranges::find(m.headers, h.name, &StreamHeader::name);
    if (same != m.headers.end()) {
      *same = h;  // LinkedHashMap.put: the first one's place, the last one's value
    } else {
      m.headers.push_back(h);
    }
  }
  const auto stream_at = [&](const StreamHeader& h) { return at + static_cast<std::uint64_t>(static_cast<std::int64_t>(h.offset)); };
  if (const StreamHeader* h = m.header("#GUID")) m.guids = h->size / 16;
  if (const StreamHeader* h = m.header("#US")) m.user_strings = read_blobs(p, stream_at(*h), h->size);
  if (const StreamHeader* h = m.header("#Strings")) {
    Cursor s(p, stream_at(*h));
    int length = 0, previous = 0;
    for (int read = 0; read < h->size;) {
      const std::uint8_t b = s.u8();
      ++length;
      ++read;
      m.strings_heap.push_back(static_cast<char>(b));
      if (b == 0) {
        m.string_indexes.push_back(previous);
        previous = read;
        m.string_sizes.push_back(length);
        length = 0;
      }
    }
  }
  if (const StreamHeader* h = m.header("#Blob")) {
    m.blobs = read_blobs(p, stream_at(*h), h->size);
    int at = 1;  // after Reserved
    for (const Blob& b : m.blobs) {
      m.blob_components.push_back(at);
      at += b.size();
    }
  }
  if (const StreamHeader* h = m.header("#~")) read_tables(p, m, stream_at(*h));
  return m;
}

}  // namespace

const char* table_name(int id) {
  switch (id) {
    case Module: return "Module";
    case TypeRef: return "TypeRef";
    case TypeDef: return "TypeDef";
    case Field: return "Field";
    case MethodDef: return "MethodDef";
    case Param: return "Param";
    case InterfaceImpl: return "InterfaceImpl";
    case MemberRef: return "MemberRef";
    case Constant: return "Constant";
    case CustomAttribute: return "CustomAttribute";
    case FieldMarshal: return "FieldMarshal";
    case DeclSecurity: return "DeclSecurity";
    case ClassLayout: return "ClassLayout";
    case FieldLayout: return "FieldLayout";
    case StandAloneSig: return "StandAloneSig";
    case EventMap: return "EventMap";
    case Event: return "Event";
    case PropertyMap: return "PropertyMap";
    case Property: return "Property";
    case MethodSemantics: return "MethodSemantics";
    case MethodImpl: return "MethodImpl";
    case ModuleRef: return "ModuleRef";
    case TypeSpec: return "TypeSpec";
    case ImplMap: return "ImplMap";
    case FieldRVA: return "FieldRVA";
    case Assembly: return "Assembly";
    case AssemblyProcessor: return "AssemblyProcessor";
    case AssemblyOS: return "AssemblyOS";
    case AssemblyRef: return "AssemblyRef";
    case AssemblyRefProcessor: return "AssemblyRefProcessor";
    case AssemblyRefOS: return "AssemblyRefOS";
    case File: return "File";
    case ExportedType: return "ExportedType";
    case ManifestResource: return "ManifestResource";
    case NestedClass: return "NestedClass";
    case GenericParam: return "GenericParam";
    case MethodSpec: return "MethodSpec";
    case GenericParamConstraint: return "GenericParamConstraint";
    default: return nullptr;
  }
}

const StreamHeader* Metadata::header(const std::string& name) const {
  const auto it = std::ranges::find(headers, name, &StreamHeader::name);
  return it != headers.end() ? &*it : nullptr;
}

int Metadata::rows_of(int table) const {
  const auto it = row_counts.find(table);
  return it != row_counts.end() ? it->second : 0;
}

int Metadata::coded_index_size(int kind) const {
  const CodedIndex& c = coded(kind);
  const int max_for_word = (1 << (16 - c.bits)) - 1;
  for (const int t : c.tables) {
    if (t >= 0 && rows_of(t) > max_for_word) return 4;
  }
  return 2;
}

const TableData* Metadata::table(int id) const {
  const auto it = std::ranges::find(tables, id, &TableData::id);
  return it != tables.end() ? &*it : nullptr;
}

std::optional<std::string> Metadata::string_at(std::int64_t index) const {
  if (string_indexes.empty()) return std::nullopt;
  if (index < 0 || index >= string_indexes.back() + string_sizes.back()) return std::nullopt;
  const auto it = std::ranges::upper_bound(string_indexes, static_cast<int>(index));
  const auto i = static_cast<std::size_t>(it - string_indexes.begin()) - 1;
  const std::int64_t length = string_sizes[i] - (index - string_indexes[i]);
  if (length - 1 < 0) return std::nullopt;
  return strings_heap.substr(static_cast<std::size_t>(index), static_cast<std::size_t>(length - 1));
}

const Blob* Metadata::blob_at(std::int64_t index) const {
  const auto it = std::ranges::find(blobs, static_cast<int>(index), &Blob::index);
  return it != blobs.end() ? &*it : nullptr;
}

Cor20 read_cor20(const ByteProvider& provider, const NtHeader& nt, std::uint64_t pointer, bool parse_cli) {
  Cor20 h;
  Cursor c(provider, pointer);
  h.cb = c.s32();
  h.major = c.s16();
  h.minor = c.s16();
  h.metadata = {c.s32(), c.s32()};
  h.flags = c.s32();
  h.entry_point_token = c.s32();
  for (Directory* d : {&h.resources, &h.strong_name, &h.code_manager, &h.vtable_fixups, &h.export_jumps, &h.native_header}) *d = {c.s32(), c.s32()};
  if (!parse_cli) return h;
  // CliMetadataDirectory.parse: from its RVA's file offset, when it has a size.
  const std::int64_t ptr = h.metadata.rva == 0 ? -1 : nt.rva_to_pointer(h.metadata.rva);
  if (ptr < 0 || h.metadata.size == 0) return h;
  h.root = read_root(provider, static_cast<std::uint64_t>(ptr), h.metadata.rva);
  h.parsed = true;
  return h;
}

// --- data types ---------------------------------------------------------------------------------

std::optional<std::string> cor20_type(const Define& define) {
  StructType dd("/PE/IMAGE_DATA_DIRECTORY");  // DefaultDataDirectory's: no ImageBaseOffset32
  dd.add("dword", "VirtualAddress").add("dword", "Size");
  const auto directory = define(dd.fields());
  StructType md("/PE/CLI/CLI_METADATA_DIRECTORY");
  md.add("dword", "VirtualAddress").add("dword", "Size");
  const auto metadata = define(md.fields());
  EnumType flags("/PE/CLI/Flags/COR20_Flags", 4);
  flags.add("COMIMAGE_FLAGS_ILONLY", 0x1).add("COMIMAGE_FLAGS_32BITREQUIRED", 0x2).add("COMIMAGE_FLAGS_IL_LIBRARY", 0x4);
  flags.add("COMIMAGE_FLAGS_STRONGNAMESIGNED", 0x8).add("COMIMAGE_FLAGS_NATIVE_ENTRYPOINT", 0x10).add("COMIMAGE_FLAGS_TRACKDEBUGDATA", 0x10000);
  const auto flags_type = define(flags.fields());
  if (!directory || !metadata || !flags_type) return std::nullopt;
  StructType t("/PE/IMAGE_COR20_HEADER");
  t.add("dword", "cb", "Size of the structure").add("word", "MajorRuntimeVersion", "Version of CLR Runtime").add("word", "MinorRuntimeVersion");
  t.add(*metadata, "MetaData", "RVA and size of MetaData").add(*flags_type, "Flags");
  t.add("dword", "EntryPointToken", "This is a metadata token if not a valid RVA").add(*directory, "Resources").add(*directory, "StrongNameSignature");
  t.add(*directory, "CodeManagerTable", "Should be 0").add(*directory, "VTableFixups").add(*directory, "ExportAddressTableJumps", "Should be 0");
  t.add(*directory, "ManagedNativeHeader", "0 unless this is a native image");
  return define(t.fields());
}

namespace {

std::optional<std::string> header_type(const StreamHeader& h, const Define& define) {
  StructType t("/PE/CLI/Streams/Headers/CLI_Stream_Header_" + h.name);
  t.add("dword", "offset").add("dword", "size").add("char[" + std::to_string(h.name_length) + "]", "name");
  return define(t.fields());
}

/// A table's row type and its toDataType.
std::optional<std::string> table_type(const Metadata& m, const Schema& s, const Define& define) {
  StructType row("/PE/CLI/Metadata/Tables/" + std::string(s.row));
  for (const Column& c : s.columns) {
    std::optional<std::string> type;
    switch (c.kind) {
      case Kind::U8:
      case Kind::U16:
      case Kind::U32: type = std::string_view(c.type) == "byte" || std::string_view(c.type) == "word" || std::string_view(c.type) == "dword"
                                 ? std::optional<std::string>(c.type)
                                 : enum_type(c.type, define);
        break;
      default: type = column_size(m, c, c.kind) == 4 ? "dword" : "word"; break;
    }
    if (!type) return std::nullopt;
    row.add(*type, c.name, c.comment != nullptr ? c.comment : "");
  }
  const auto row_type = define(row.fields());
  if (!row_type) return std::nullopt;
  const int rows = m.rows_of(s.id);
  switch (s.shape) {
    case Shape::Row: return row_type;
    case Shape::ExactArray: return *row_type + "[" + std::to_string(rows) + "]";
    case Shape::Array: return *row_type + "[" + std::to_string(std::max(rows, 1)) + "]";
  }
  return std::nullopt;
}

std::string hex(std::int64_t v) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  auto u = static_cast<std::uint64_t>(v);
  do {
    out.insert(out.begin(), kDigits[u & 0xf]);
    u >>= 4;
  } while (u != 0);
  return out;
}

}  // namespace

std::optional<std::string> root_type(const Metadata& m, const Define& define) {
  StructType t("/PE/CLI/CLI_METADATA_HEADER");
  t.add("dword", "Signature", "must be 0x424a5342").add("word", "MajorVersion").add("word", "MinorVersion").add("dword", "Reserved", "should be 0");
  t.add("dword", "VersionLength").add("char[" + std::to_string(m.version_length) + "]", "Version").add("word", "Flags", "should be 0");
  t.add("word", "StreamsCount", "number of stream headers to follow");
  for (const StreamHeader& h : m.headers) {
    const auto type = header_type(h, define);
    if (!type) return std::nullopt;
    t.add(*type, h.name);
  }
  return define(t.fields());
}

std::optional<std::string> stream_type(const Metadata& m, const StreamHeader& h, const Define& define) {
  StructType t("/PE/CLI/Streams/" + h.name);
  if (h.name == "#GUID") {
    for (int i = 0; i < m.guids; ++i) t.add("GUID", "[" + hex(i) + "]");
  } else if (h.name == "#Strings") {
    for (std::size_t i = 0; i < m.string_sizes.size(); ++i) t.add("string-utf8", "[" + hex(m.string_indexes[i]) + "]", "", m.string_sizes[i]);
  } else if (h.name == "#US") {
    t.add("byte", "Reserved", "Always 0");
    for (const Blob& b : m.user_strings) {
      t.add(b.size_size() == 4 ? "dword" : b.size_size() == 2 ? "word" : "byte", "Next string size");
      if (b.contents_size - 1 > 0) t.add("unicode", "[" + hex(b.index) + "]", "", b.contents_size - 1);
      t.add("byte", "Extra byte", "0x01 if string contains non-ASCII");
    }
  } else if (h.name == "#Blob") {
    t.add("byte", "Reserved", "Always 0");
    for (const Blob& b : m.blobs) {
      // CliBlob.toDataType: the coded size, then the contents as bytes.
      StructType blob("/PE/CLI/Blobs/Blob_Generic_" + std::to_string(b.index));
      blob.add(b.size_size() == 4 ? "dword" : b.size_size() == 2 ? "word" : "byte", "Size", "coded integer - blob size");
      blob.add("byte[" + std::to_string(b.contents_size) + "]", "Generic", "Undefined blob contents");
      const auto type = define(blob.fields());
      if (!type) return std::nullopt;
      t.add(*type, "[" + hex(b.index) + "]", "", b.size());
    }
  } else if (h.name == "#~") {
    t.add("dword", "Reserved", "Always 0").add("byte", "MajorVersion").add("byte", "MinorVersion").add("byte", "HeapSizes", "Bit vector for heap sizes");
    t.add("byte", "Reserved", "Always 1").add("qword", "Valid", "Bit vector of present tables").add("qword", "Sorted", "Bit vector of sorted tables");
    t.add("dword[" + std::to_string(std::popcount(m.valid)) + "]", "Rows", "# of rows for each corresponding present table");
    for (const TableData& d : m.tables) {
      const Schema* s = schema(d.id);
      const auto type = table_type(m, *s, define);
      if (!type) return std::nullopt;
      t.add(*type, table_name(d.id), std::string("CLI Metadata Table: ") + table_name(d.id));
    }
  } else {
    return std::nullopt;
  }
  return define(t.fields());
}

std::optional<int> table_offset(const Metadata& m, int id) {
  // getPresentTableIndex counts every present table before it, known or not.
  const std::uint64_t below = id == 0 ? 0 : m.valid & ((std::uint64_t{1} << id) - 1);
  const auto index = static_cast<std::size_t>(std::popcount(below));
  if (index >= m.tables.size()) return std::nullopt;
  int offset = 24 + 4 * std::popcount(m.valid);
  for (std::size_t i = 0; i < index; ++i) offset += table_length(m, *schema(m.tables[i].id));
  return offset;
}

}  // namespace geryon::loaders::pe::cli
