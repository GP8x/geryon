#pragma once

// The type and item streams (TPI and IPI: TypeProgramInterface 200, 500 and 800) and their records
// (pdbreader.type). Each of Java's abstract record classes is a struct here, keeping the concrete
// class's PDB_ID; TypeParser's switch picks the parse. emit is Java's: a record inserts its prefix
// at the front of the text and appends its suffix, reaching other records through Pdb.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/pdb/msf.hh"

namespace geryon::formats::pdb {

class Pdb;
struct MsSymbol;

/// BigInteger's values here: Numeric's leaves are at most 128 bits.
__extension__ typedef __int128 Int128;
__extension__ typedef unsigned __int128 UInt128;

/// BigInteger.toString for the values Numeric holds.
[[nodiscard]] std::string int128_string(Int128 v);

enum class RecordCategory { Type, Item };

/// RecordNumber: an index into the TPI or the IPI; 0 is NO_TYPE, which is always a TYPE.
struct RecordNumber {
  RecordCategory category = RecordCategory::Type;
  std::int32_t number = 0;

  static RecordNumber make(RecordCategory category, std::int32_t number) {
    return number == 0 ? RecordNumber{} : RecordNumber{category, number};
  }
  static RecordNumber type(std::int32_t number) { return make(RecordCategory::Type, number); }
  static RecordNumber item(std::int32_t number) { return make(RecordCategory::Item, number); }
  /// RecordNumber.parse: a signed 16- or 32-bit index.
  static RecordNumber parse(PdbByteReader& r, RecordCategory category, int bits) { return make(category, r.var_sized_int(bits)); }
  [[nodiscard]] bool no_type() const { return number == 0; }
  /// "TYPE[5]", "ITEM[4096]".
  [[nodiscard]] std::string str() const;
  friend auto operator<=>(const RecordNumber&, const RecordNumber&) = default;
};
inline constexpr std::int32_t kTVoid = 3;

/// Numeric: a leaf's value, the integral ones (up to 128 bits) as BigInteger holds them.
struct Numeric {
  int subtype = 0;
  bool integral = true;
  Int128 value = 0;
  std::string text;  ///< toString of a non-integral value

  /// A PdbError for an unknown subtype at 0x8000 and up.
  static Numeric parse(PdbByteReader& r);
  /// parse, then "Expecting integral numeric" for any other.
  static Int128 parse_integral(PdbByteReader& r);
  [[nodiscard]] bool is_signed() const;
  [[nodiscard]] int size() const;
  [[nodiscard]] std::string str() const { return integral ? int128_string(value) : text; }
};

/// MsProperty: a composite's or an enum's property bits.
struct MsProperty {
  enum class Hfa { None, Float, Double, Resv };
  enum class Mocom { None, Ref, Value, Interface };
  bool packed = false, ctor = false, overloaded_operators = false, nested = false, contains_nested = false;
  bool overloaded_assignment = false, casting_methods = false, forward_reference = false, scoped = false;
  bool unique_name = false, sealed = false, intrinsic = false;
  Hfa hfa = Hfa::None;
  Mocom mocom = Mocom::None;

  static MsProperty parse(PdbByteReader& r);
  [[nodiscard]] std::string str() const;
};

/// ClassFieldMsAttributes: a field's access and property.
struct ClassFieldAttributes {
  enum class Access { Invalid = -1, Blank, Private, Protected, Public };
  enum class Property { Invalid = -1, Blank, Virtual, Static, Friend, Intro, Pure, IntroPure, Reserved };
  Access access = Access::Invalid;
  Property property = Property::Invalid;
  bool pseudo = false, no_inherit = false, no_construct = false, compiler_generated = false, sealed = false;

  static ClassFieldAttributes parse(PdbByteReader& r);
  [[nodiscard]] bool intro() const { return property == Property::Intro || property == Property::IntroPure; }
  [[nodiscard]] std::string str() const;
};

/// FunctionMsAttributes.
struct FunctionAttributes {
  bool cpp_return_udt = false, constructor = false, constructor_virtual_bases = false;

  static FunctionAttributes parse(PdbByteReader& r);
  [[nodiscard]] bool is_constructor() const { return constructor || constructor_virtual_bases; }
  [[nodiscard]] std::string str() const;
};

/// CallingConvention by value; -1 for an unknown one (UNKNOWN, "INVALID").
enum class CallingConvention : int {
  Unknown = -1, NearC, FarC, NearPascal, FarPascal, NearFast, FarFast, Skipped, NearStd, FarStd, NearSys, FarSys,
  ThisCall, MipsCall, Generic, AlphaCall, PpcCall, ShCall, ArmCall, Am33Call, TriCall, Sh5Call, M32rCall, ClrCall,
  Inline, NearVector, Reserved
};
[[nodiscard]] CallingConvention calling_convention(int value);
[[nodiscard]] const char* label(CallingConvention c);

/// AbstractMsType.Bind: how tightly the text around a record binds.
enum class Bind { Ptr, Array, Proc, None };

/// AbstractMsType.
struct MsType {
  explicit MsType(int id) : pdb_id(id) {}
  virtual ~MsType() = default;
  MsType(const MsType&) = delete;
  MsType& operator=(const MsType&) = delete;

  const Pdb* pdb = nullptr;
  int pdb_id = 0;  ///< the concrete class's PDB_ID; -1 for primitives and unknown records
  RecordNumber record;

  [[nodiscard]] virtual std::string name() const { return {}; }
  /// getSize (BigInteger).
  [[nodiscard]] virtual Int128 size() const { return 0; }
  /// Implements MsTypeField: what a field list keeps.
  [[nodiscard]] virtual bool is_field() const { return false; }
  /// getClass().getSimpleName().
  [[nodiscard]] virtual std::string class_name() const;
  virtual void emit(std::string& out, Bind bind) const;
  /// emit, as a record emits another it refers to: past a depth, records that refer to
  /// themselves without end throw Java's StackOverflowError (a PdbRuntimeError), where C++
  /// would crash. Java's isn't caught by anything a RuntimeException is.
  void emit_nested(std::string& out, Bind bind) const;
  /// toString: emit into an empty text (emit_nested's guard too).
  [[nodiscard]] std::string str() const;
  /// pdb.getTypeRecord(n).
  [[nodiscard]] std::shared_ptr<const MsType> lookup(const RecordNumber& n) const;
};
using MsTypePtr = std::shared_ptr<const MsType>;

/// String.valueOf on a record that may be missing.
[[nodiscard]] std::string text(const MsTypePtr& t);

/// PrimitiveMsType: a type index below the stream's minimum.
struct PrimitiveType : MsType {
  explicit PrimitiveType(std::int32_t number);
  std::int32_t number = 0;
  std::string type_string;
  int type_size = 0;
  [[nodiscard]] bool no_type() const { return number == 0; }
  [[nodiscard]] std::string name() const override { return type_string; }
  [[nodiscard]] Int128 size() const override { return type_size; }
  [[nodiscard]] std::string class_name() const override { return "PrimitiveMsType"; }
  void emit(std::string& out, Bind bind) const override;
};

/// BadMsType: what a record that couldn't be parsed, or wasn't the class wanted, becomes.
struct BadType : MsType {
  explicit BadType(int id) : MsType(0xff01), bad_id(id) {}
  int bad_id = 0;
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

/// UnknownMsType: a PDB_ID TypeParser has no class for.
struct UnknownType : MsType {
  /// Its pdb_id is the id read, as Java's getPdbId: -1 is PrimitiveMsType's.
  explicit UnknownType(int id) : MsType(id), unknown_id(id) {}
  int unknown_id = 0;
  std::vector<std::uint8_t> data;
  [[nodiscard]] std::string class_name() const override { return "UnknownMsType"; }
  void emit(std::string& out, Bind bind) const override;
};

struct ModifierType : MsType {  ///< AbstractModifierMsType
  using MsType::MsType;
  RecordNumber modified;
  int attributes = 0;
  bool is_const = false, is_volatile = false, is_unaligned = false;
  void emit(std::string& out, Bind bind) const override;
};

struct PointerType : MsType {  ///< AbstractPointerMsType
  using MsType::MsType;
  enum class Kind { Invalid = -1, Near, Far, Huge, SegmentBased, ValueBased, SegmentValueBased, AddressBased, SegmentAddressBased, TypeBased, SelfBased, Near32, Far32, Ptr64, Unspecified };
  enum class Mode { Invalid = -1, Pointer, LvalueReference, MemberDataPointer, MemberFunctionPointer, RvalueReference, Reserved };
  RecordNumber underlying;
  Kind kind = Kind::Invalid;
  Mode mode = Mode::Invalid;
  bool flat = false, is_volatile = false, is_const = false, unaligned = false;
  bool restrict = false, mocom = false, lref = false, rref = false, unknown = false;  ///< PointerMsType's
  int my_size = 0;  ///< getMySize: the attributes' size, 2 for a 16-bit pointer
  RecordNumber member_pointer_class;
  int member_pointer_type = -1;  ///< MemberPointerType's value, -1 for INVALID
  int base_segment = 0;
  std::string base_symbol, name;
  RecordNumber pointer_base_type;
  [[nodiscard]] Int128 size() const override { return my_size; }
  void emit(std::string& out, Bind bind) const override;
};

struct ArrayType : MsType {  ///< AbstractArrayMsType
  using MsType::MsType;
  RecordNumber element, index;
  Int128 array_size = 0;
  std::string array_name;
  std::int64_t stride = -1;
  [[nodiscard]] std::string name() const override { return array_name; }
  [[nodiscard]] Int128 size() const override { return array_size; }
  void emit(std::string& out, Bind bind) const override;
};

/// AbstractComplexMsType: composites and enums.
struct ComplexType : MsType {
  using MsType::MsType;
  int count = -1;
  RecordNumber field_list;
  MsProperty property;
  std::optional<std::string> complex_name, mangled_name;  ///< null where the record has none
  [[nodiscard]] std::string name() const override { return complex_name.value_or(std::string()); }
  [[nodiscard]] virtual const char* type_string() const = 0;
};

/// AbstractCompositeMsType: class, structure, union, interface.
struct CompositeType : ComplexType {
  enum class Kind { Class, Structure, Union, Interface };
  CompositeType(int id, Kind k) : ComplexType(id), kind(k) {}
  Kind kind;
  RecordNumber derived_from, vshape;
  Int128 composite_size = 0;
  [[nodiscard]] Int128 size() const override { return composite_size; }
  [[nodiscard]] const char* type_string() const override;
  void emit(std::string& out, Bind bind) const override;
};

struct EnumType : ComplexType {  ///< AbstractEnumMsType
  using ComplexType::ComplexType;
  RecordNumber underlying;
  [[nodiscard]] const char* type_string() const override { return "enum"; }
  void emit(std::string& out, Bind bind) const override;
};

struct ProcedureType : MsType {  ///< AbstractProcedureMsType
  using MsType::MsType;
  RecordNumber return_type, arguments;
  CallingConvention convention = CallingConvention::Unknown;
  FunctionAttributes attributes;
  int parameter_count = 0;
  void emit(std::string& out, Bind bind) const override;
};

struct MemberFunctionType : MsType {  ///< AbstractMemberFunctionMsType
  using MsType::MsType;
  RecordNumber return_type, containing_class, this_pointer, arguments;
  CallingConvention convention = CallingConvention::Unknown;
  FunctionAttributes attributes;
  int parameter_count = 0;
  std::int32_t this_adjuster = 0;
  void emit(std::string& out, Bind bind) const override;
};

struct ArgumentsListType : MsType {  ///< AbstractArgumentsListMsType
  using MsType::MsType;
  std::vector<RecordNumber> arguments;
  void emit(std::string& out, Bind bind) const override;
};

/// AbstractFieldListMsType: the fields sorted into Java's lists, each in order.
struct FieldListType : MsType {
  using MsType::MsType;
  std::vector<MsTypePtr> base_classes, members, methods;  ///< the MsTypeField lists
  std::vector<MsTypePtr> non_static_members, static_members, vft_pointers, nested_types, enumerates, indexes;
  void emit(std::string& out, Bind bind) const override;
};

struct BitfieldType : MsType {  ///< AbstractBitfieldMsType
  using MsType::MsType;
  RecordNumber element;
  int length = 0, position = 0;
  void emit(std::string& out, Bind bind) const override;
};

/// AbstractMethodRecordMs: one entry of a method list.
struct MethodRecord {
  ClassFieldAttributes attributes;
  RecordNumber procedure;
  std::int64_t optional_offset = -1;
};

struct MethodListType : MsType {  ///< AbstractMethodListMsType
  using MsType::MsType;
  std::vector<MethodRecord> records;
  void emit(std::string& out, Bind bind) const override;
};

struct VtShapeType : MsType {  ///< VtShapeMsType
  using MsType::MsType;
  /// VtShapeDescriptorMsProperty: near, far, thin, outer, meta, near32, far32, unused.
  std::vector<int> descriptors;
  int count = 0;
  void emit(std::string& out, Bind bind) const override;
};

struct BaseClassType : MsType {  ///< AbstractBaseClassMsType
  using MsType::MsType;
  RecordNumber base_class;
  ClassFieldAttributes attributes;
  Int128 offset = 0;
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

/// AbstractVirtualBaseClassMsType and AbstractIndirectVirtualBaseClassMsType.
struct VirtualBaseClassType : MsType {
  VirtualBaseClassType(int id, bool is_indirect) : MsType(id), indirect(is_indirect) {}
  bool indirect;
  RecordNumber base_class, base_pointer;
  ClassFieldAttributes attributes;
  Int128 base_pointer_offset = 0, base_offset_from_vbt = 0;
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

struct MemberType : MsType {  ///< AbstractMemberMsType
  using MsType::MsType;
  ClassFieldAttributes attributes;
  RecordNumber field_type;
  Int128 offset = 0;
  std::string member_name;
  [[nodiscard]] std::string name() const override { return member_name; }
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

struct StaticMemberType : MsType {  ///< AbstractStaticMemberMsType
  using MsType::MsType;
  ClassFieldAttributes attributes;
  RecordNumber field_type;
  std::string member_name;
  [[nodiscard]] std::string name() const override { return member_name; }
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

struct EnumerateType : MsType {  ///< AbstractEnumerateMsType
  using MsType::MsType;
  ClassFieldAttributes attributes;
  Numeric numeric;
  std::string enumerate_name;
  [[nodiscard]] std::string name() const override { return enumerate_name; }
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

struct NestedType : MsType {  ///< AbstractNestedTypeMsType
  using MsType::MsType;
  RecordNumber definition;
  std::string nested_name;
  [[nodiscard]] std::string name() const override { return nested_name; }
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

struct NestedTypeExtType : MsType {  ///< AbstractNestedTypeExtMsType (not a field)
  using MsType::MsType;
  ClassFieldAttributes attributes;
  RecordNumber definition;
  std::string nested_name;
  [[nodiscard]] std::string name() const override { return nested_name; }
  void emit(std::string& out, Bind bind) const override;
};

struct OneMethodType : MsType {  ///< AbstractOneMethodMsType
  using MsType::MsType;
  ClassFieldAttributes attributes;
  RecordNumber procedure;
  std::int64_t vftable_offset = -1;
  std::string method_name;
  [[nodiscard]] std::string name() const override { return method_name; }
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

struct OverloadedMethodType : MsType {  ///< AbstractOverloadedMethodMsType
  using MsType::MsType;
  int count = 0;
  RecordNumber method_list;
  std::string method_name;
  [[nodiscard]] std::string name() const override { return method_name; }
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

/// AbstractVirtualFunctionTablePointerMsType, and ...WithOffset (with_offset).
struct VftPointerType : MsType {
  VftPointerType(int id, bool has_offset) : MsType(id), with_offset(has_offset) {}
  bool with_offset;
  RecordNumber pointer_type;
  std::int32_t offset = 0;
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

struct IndexType : MsType {  ///< AbstractIndexMsType
  using MsType::MsType;
  RecordNumber referenced;
  [[nodiscard]] bool is_field() const override { return true; }
  void emit(std::string& out, Bind bind) const override;
};

struct FriendClassType : MsType {  ///< AbstractFriendClassMsType (not a field)
  using MsType::MsType;
  RecordNumber friend_class;
  void emit(std::string& out, Bind bind) const override;
};

struct FriendFunctionType : MsType {  ///< AbstractFriendFunctionMsType (not a field)
  using MsType::MsType;
  RecordNumber friend_function;
  std::string friend_name;
  void emit(std::string& out, Bind bind) const override;
};

struct MemberModifyType : MsType {  ///< AbstractMemberModifyMsType
  using MsType::MsType;
  ClassFieldAttributes attributes;
  RecordNumber base_class_definition;
  std::string member_name;
  void emit(std::string& out, Bind bind) const override;
};

struct BaseInterfaceType : MsType {  ///< BaseInterfaceMsType (not a field)
  using MsType::MsType;
  RecordNumber base_class;
  ClassFieldAttributes attributes;
  Int128 offset = 0;
  void emit(std::string& out, Bind bind) const override;
};

struct AliasType : MsType {  ///< AbstractAliasMsType
  using MsType::MsType;
  RecordNumber underlying;
  std::string alias_name;
  void emit(std::string& out, Bind bind) const override;
};

struct SkipType : MsType {  ///< AbstractSkipMsType
  using MsType::MsType;
  RecordNumber next_valid;
  int record_length = 0;
  void emit(std::string& out, Bind bind) const override;
};

struct DefaultArgumentsType : MsType {  ///< AbstractDefaultArgumentsMsType
  using MsType::MsType;
  RecordNumber type;
  std::string expression;
  void emit(std::string& out, Bind bind) const override;
};

struct TypeServerType : MsType {  ///< AbstractTypeServerMsType and TypeServer2MsType (guid)
  using MsType::MsType;
  std::uint32_t signature = 0, age = 0;
  std::optional<PdbByteReader::Guid> guid;
  std::string server_name;
  void emit(std::string& out, Bind bind) const override;
};

struct PrecompiledType : MsType {  ///< AbstractPrecompiledTypeMsType
  using MsType::MsType;
  RecordNumber start;
  std::int64_t count = 0;
  std::uint32_t signature = 0;
  std::string precompiled_name;
  void emit(std::string& out, Bind bind) const override;
};

struct EndPrecompiledType : MsType {  ///< EndPrecompiledTypeMsType
  using MsType::MsType;
  std::uint32_t signature = 0;
  void emit(std::string& out, Bind bind) const override;
};

/// AbstractDerivedClassListMsType and AbstractVirtualFunctionTablePathMsType.
struct RecordListType : MsType {
  using MsType::MsType;
  std::vector<RecordNumber> records;
  void emit(std::string& out, Bind bind) const override;
};

struct BasicArrayType : MsType {  ///< AbstractBasicArrayMsType
  using MsType::MsType;
  RecordNumber underlying;
  void emit(std::string& out, Bind bind) const override;
};

struct DimensionedArrayType : MsType {  ///< AbstractDimensionedArrayMsType
  using MsType::MsType;
  RecordNumber element, dimension_information;
  std::string array_name;
  [[nodiscard]] std::string name() const override { return array_name; }
  void emit(std::string& out, Bind bind) const override;
};

/// AbstractDimensionedArrayConstBounds(Lower)UpperMsType; lower empty for the upper-only ones.
struct ConstBoundsType : MsType {
  using MsType::MsType;
  int rank = 0;
  RecordNumber type;
  std::vector<std::int64_t> lower, upper;
  void emit(std::string& out, Bind bind) const override;
};

/// AbstractDimensionedArrayVarBounds(Lower)UpperMsType; lower empty for the upper-only ones.
struct VarBoundsType : MsType {
  using MsType::MsType;
  std::int64_t rank = 0;
  RecordNumber type;
  std::vector<RecordNumber> lower, upper;
  void emit(std::string& out, Bind bind) const override;
};

/// AbstractOemDefinableStringMsType and OemDefinableString2MsType (guid).
struct OemDefinableStringType : MsType {
  using MsType::MsType;
  int ms_oem_id = 0, oem_type_id = 0;
  std::optional<PdbByteReader::Guid> guid;
  std::vector<RecordNumber> records;
  int remaining_length = 0;
  void emit(std::string& out, Bind bind) const override;
};

/// Cobol0 (parent set), Cobol1, ListMsType: records Java only keeps the bytes of.
struct DataType : MsType {
  using MsType::MsType;
  RecordNumber parent;
  std::vector<std::uint8_t> data;
  void emit(std::string& out, Bind bind) const override;
};

struct ManagedType : MsType {  ///< AbstractManagedMsType
  using MsType::MsType;
  std::string managed_name;
  void emit(std::string& out, Bind bind) const override;
};

/// LabelMsType, NullMsType, NotTranMsType: no data but the label's mode.
struct MarkerType : MsType {
  using MsType::MsType;
  int mode = 0;
  void emit(std::string& out, Bind bind) const override;
};

struct ReferencedSymbolType : MsType {  ///< ReferencedSymbolMsType
  using MsType::MsType;
  std::shared_ptr<const MsSymbol> symbol;  ///< parsed with the type (parseLengthAndSymbol)
  void emit(std::string& out, Bind bind) const override;
};

struct ModifierExType : MsType {  ///< ModifierExMsType
  using MsType::MsType;
  RecordNumber modified;
  std::vector<int> modifiers;  ///< Modifier values; 0 is INVALID
  void emit(std::string& out, Bind bind) const override;
};

struct VectorType : MsType {  ///< VectorMsType
  using MsType::MsType;
  RecordNumber element;
  std::uint32_t count = 0;
  Int128 vector_size = 0;
  std::string vector_name;
  [[nodiscard]] Int128 size() const override { return vector_size; }
  void emit(std::string& out, Bind bind) const override;
};

struct MatrixType : MsType {  ///< MatrixMsType
  using MsType::MsType;
  RecordNumber element;
  std::uint32_t rows = 0, columns = 0, major_stride = 0;
  bool row_major = false;
  Int128 matrix_size = 0;
  std::string matrix_name;
  [[nodiscard]] Int128 size() const override { return matrix_size; }
  void emit(std::string& out, Bind bind) const override;
};

struct HlslType : MsType {  ///< HighLevelShaderLanguageMsType
  using MsType::MsType;
  RecordNumber subtype;
  int kind = -1;
  int numeric_properties = 0;
  std::vector<std::uint8_t> data;
  void emit(std::string& out, Bind bind) const override;
};

struct VirtualFunctionTableType : MsType {  ///< VirtualFunctionTableMsType
  using MsType::MsType;
  RecordNumber owner, base_vftable;
  std::int32_t vfptr_offset = 0;
  std::string vftable_name;
  std::vector<std::string> names;
  void emit(std::string& out, Bind bind) const override;
};

// The IPI's records.

struct FunctionIdType : MsType {  ///< FunctionIdMsType
  using MsType::MsType;
  RecordNumber scope, function_type;
  std::string function_name;
  [[nodiscard]] std::string name() const override { return function_name; }
  void emit(std::string& out, Bind bind) const override;
};

struct MemberFunctionIdType : MsType {  ///< MemberFunctionIdMsType
  using MsType::MsType;
  RecordNumber parent_type, function_type;
  std::string function_name;
  [[nodiscard]] std::string name() const override { return function_name; }
  void emit(std::string& out, Bind bind) const override;
};

struct BuildInfoType : MsType {  ///< BuildInfoMsType
  using MsType::MsType;
  std::vector<RecordNumber> arguments;  ///< ITEMs
  void emit(std::string& out, Bind bind) const override;
};

struct SubstringListType : MsType {  ///< SubstringListMsType
  using MsType::MsType;
  std::vector<RecordNumber> records;  ///< ITEMs
  void emit(std::string& out, Bind bind) const override;
};

struct StringIdType : MsType {  ///< StringIdMsType
  using MsType::MsType;
  RecordNumber substrings;  ///< an ITEM
  std::string portion;
  /// getString: the substrings' text, then this one's.
  [[nodiscard]] std::string string() const;
  void emit(std::string& out, Bind bind) const override;
};

/// UserDefinedTypeSourceAndLineMsType, and the module form (module set, the file an offset into
/// "/names").
struct UdtSourceLineType : MsType {
  using MsType::MsType;
  RecordNumber udt;
  RecordNumber source_file_id;  ///< an ITEM: a StringIdMsType
  std::int32_t source_file_offset = 0;
  std::int32_t line = 0;
  int module = -1;
  [[nodiscard]] bool module_form() const { return pdb_id == 0x1607; }
  /// getSourceFileName: none where the record isn't there.
  [[nodiscard]] std::optional<std::string> source_file_name() const;
  void emit(std::string& out, Bind bind) const override;
};

/// TypeParser.parse: the record whose PDB_ID `r` starts with (a BadMsType for a parse failure).
[[nodiscard]] std::shared_ptr<MsType> parse_type(const Pdb& pdb, PdbByteReader& r);
/// TypeParser.parseField: a BadMsType where the record isn't an MsTypeField.
[[nodiscard]] std::shared_ptr<MsType> parse_field(const Pdb& pdb, PdbByteReader& r);

/// TypeProgramInterface (200, 500 or 800): the header and where each record is.
class TypeProgramInterface {
 public:
  /// TypeProgramInterfaceParser (the TPI, stream 2) or ItemProgramInterfaceParser (the IPI, stream
  /// 4) and initialize: none where the stream is too short for a version, or for an IPI version
  /// that doesn't look like a date. A PdbError for an unknown version.
  [[nodiscard]] static std::unique_ptr<TypeProgramInterface> parse(const Pdb& pdb, RecordCategory category);

  [[nodiscard]] std::int32_t version() const { return version_; }
  [[nodiscard]] std::int32_t type_index_min() const { return min_; }
  [[nodiscard]] std::int32_t type_index_max_exclusive() const { return max_exclusive_; }
  [[nodiscard]] std::int32_t header_length() const { return header_length_; }
  [[nodiscard]] std::int32_t data_length() const { return data_length_; }
  [[nodiscard]] int record_count() const { return static_cast<int>(records_.size()); }
  /// getRandomAccessRecord: a primitive below the minimum, a BadMsType for a negative number or
  /// one more than a record past the last, Java's IndexOutOfBoundsException for the one just past.
  [[nodiscard]] MsTypePtr record(std::int32_t number) const;

 private:
  struct OffLen {
    std::int32_t offset = 0, length = 0;
  };
  const Pdb* pdb_ = nullptr;
  RecordCategory category_ = RecordCategory::Type;
  std::int32_t stream_ = 2;
  std::int32_t version_ = 0, header_length_ = 0, min_ = 0, max_exclusive_ = 0, data_length_ = 0;
  std::vector<OffLen> records_;
  mutable std::vector<MsTypePtr> cache_;
  mutable std::map<std::int32_t, MsTypePtr> primitives_;
};

}  // namespace geryon::formats::pdb
