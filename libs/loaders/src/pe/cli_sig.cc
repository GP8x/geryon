#include "pe/cli_sig.hh"

#include <charconv>
#include <cmath>
#include <cstring>
#include <string_view>

#include "../types.hh"
#include "geryon/program/data.hh"

namespace geryon::loaders::pe::cli {

using detail::EnumType;
using detail::StructType;

namespace {

constexpr const char* kSignatures = "/PE/CLI/Blobs/Signatures/";
constexpr const char* kTypes = "/PE/CLI/Types/";
constexpr const char* kBlobs = "/PE/CLI/Blobs/";

// CliElementType's codes this reads by name.
constexpr int kVoid = 0x1, kBoolean = 0x2, kChar = 0x3, kI1 = 0x4, kU1 = 0x5, kI2 = 0x6, kU2 = 0x7, kI4 = 0x8, kU4 = 0x9, kI8 = 0xa, kU8 = 0xb,
              kR4 = 0xc, kR8 = 0xd, kString = 0xe, kPtr = 0xf, kByRef = 0x10, kValueType = 0x11, kClass = 0x12, kVar = 0x13, kArray = 0x14,
              kGenericInst = 0x15, kI = 0x18, kU = 0x19, kFnPtr = 0x1b, kObject = 0x1c, kSzArray = 0x1d, kMVar = 0x1e, kCmodReqd = 0x1f,
              kCmodOpt = 0x20, kSentinel = 0x41, kPinned = 0x45;

/// NullPointerException and its like, where Java's toDataType or markup would throw.
IoError null_pointer(const char* what) { return IoError(std::string("NullPointerException: ") + what); }

/// A reader that moves on as it reads (little-endian, as the PE's reader is), with CLI's
/// compressed integers.
class Reader {
 public:
  Reader(const ByteProvider& p, std::uint64_t at) : r_(p, true), at_(at) {}
  [[nodiscard]] std::uint64_t at() const { return at_; }
  std::int8_t next_s8() { return r_.s8(at_++); }
  std::uint8_t next_u8() { return r_.u8(at_++); }
  [[nodiscard]] std::int8_t peek() const { return r_.s8(at_); }
  std::int16_t next_s16() {
    const auto v = r_.s16(at_);
    at_ += 2;
    return v;
  }
  std::int32_t next_s32() {
    const auto v = r_.s32(at_);
    at_ += 4;
    return v;
  }
  std::int64_t next_s64() {
    const auto v = r_.s64(at_);
    at_ += 8;
    return v;
  }
  void skip(std::uint64_t n) {
    (void)r_.bytes(at_, n);
    at_ += n;
  }
  std::string next_bytes(std::uint64_t n) {
    const auto b = r_.bytes(at_, n);
    at_ += n;
    return {reinterpret_cast<const char*>(b.data()), b.size()};
  }
  /// readNextUtf8String: to the terminator.
  std::string next_utf8() {
    std::string s;
    for (std::uint8_t c; (c = next_u8()) != 0;) s += static_cast<char>(c);
    return s;
  }
  /// CliBlob.decodeCompressedUnsignedInt: one, two or four big-endian bytes by the first's top
  /// bits, or nothing read and 0 when they're none of those.
  std::int32_t compressed() {
    const auto first = static_cast<std::uint8_t>(peek());
    if ((first & 0x80) == 0) return next_u8();
    if ((first & 0xc0) == 0x80) {
      const std::uint32_t v = (static_cast<std::uint32_t>(next_u8()) << 8) | next_u8();
      return static_cast<std::int32_t>(v & 0x3fff);
    }
    if ((first & 0xe0) == 0xc0) {
      std::uint32_t v = 0;
      for (int i = 0; i < 4; ++i) v = (v << 8) | next_u8();
      return static_cast<std::int32_t>(v & 0x1fffffff);
    }
    return 0;
  }

 private:
  BinaryReader r_;
  std::uint64_t at_;
};

bool known(int code) { return element_name(code) != nullptr; }

SigTypePtr read_type(Reader& r);
TypeBase read_base(Reader& r);
ArrayShape read_shape(Reader& r);

/// CliTypeFnPtr's, and the method signatures': flags, counts, the return and each parameter.
MethodShape read_method(Reader& r, bool generic_ok, bool sentinels) {
  MethodShape m;
  m.offset = r.at();
  m.flags = r.next_s8();
  if (generic_ok && (m.flags & 0x10) == 0x10) {
    const std::uint64_t at = r.at();
    m.generic_count = r.compressed();
    m.generic_bytes = static_cast<int>(r.at() - at);
  }
  const std::uint64_t at = r.at();
  const int count = r.compressed();
  m.count_bytes = static_cast<int>(r.at() - at);
  try {
    m.ret = read_base(r);
  } catch (const InvalidInput&) {
    m.ret.reset();
  }
  for (int i = 0; i < count; ++i) {
    if (sentinels && r.peek() == kSentinel) {
      (void)r.next_s8();
      m.sentinel = i;
    }
    try {
      m.params.emplace_back(read_base(r));
    } catch (const InvalidInput&) {
      m.params.emplace_back(std::nullopt);
    }
  }
  return m;
}

/// The coded TypeDefOrRef value a type holds, and how many bytes it took.
void read_encoded(Reader& r, SigType& t) {
  const std::uint64_t at = r.at();
  t.encoded = r.compressed();
  t.bytes = static_cast<int>(r.at() - at);
}

std::vector<CustomMod> read_mods(Reader& r) {
  std::vector<CustomMod> out;
  while (r.peek() == kCmodOpt || r.peek() == kCmodReqd) {
    CustomMod m;
    m.cmod = r.next_s8();
    const std::uint64_t at = r.at();
    m.encoded = r.compressed();
    m.size = static_cast<int>(r.at() - at);
    out.push_back(m);
  }
  return out;
}

/// The type a code makes, read past the code (readCliType's cases, which CliTypeArray repeats for
/// its element with its own code).
SigTypePtr read_coded(Reader& r, int code, int base) {
  auto t = std::make_shared<SigType>();
  t->base = base;
  switch (code) {
    case kArray: {
      t->kind = SigType::Kind::Array;
      const int value = r.next_s8();
      if (!known(value)) throw null_pointer("CliTypeArray's element code");
      switch (value) {
        case kValueType:
        case kClass:
        case kFnPtr:
        case kGenericInst:
        case kMVar:
        case kVar:
        case kPtr:
        case kSzArray:
        case kArray: t->types.push_back(read_coded(r, value, base)); break;
        default: {
          auto element = std::make_shared<SigType>();
          element->base = value;
          t->types.push_back(element);
          break;
        }
      }
      t->shape = read_shape(r);
      break;
    }
    case kClass:
      t->kind = SigType::Kind::Class;
      read_encoded(r, *t);
      break;
    case kValueType:
      t->kind = SigType::Kind::ValueType;
      read_encoded(r, *t);
      break;
    case kFnPtr:
      t->kind = SigType::Kind::FnPtr;
      t->fn = std::make_shared<MethodShape>(read_method(r, true, true));
      break;
    case kGenericInst: {
      t->kind = SigType::Kind::GenericInst;
      t->offset = r.at();
      t->first = r.next_s8();
      read_encoded(r, *t);
      const std::uint64_t at = r.at();
      const int count = r.compressed();
      t->count_bytes = static_cast<int>(r.at() - at);
      for (int i = 0; i < count; ++i) {
        try {
          t->types.push_back(read_type(r));
        } catch (const InvalidInput&) {
          // printStackTrace: the argument is left out
        }
      }
      break;
    }
    case kMVar:
    case kVar:
      t->kind = SigType::Kind::VarOrMvar;
      t->offset = r.at();
      (void)r.compressed();
      t->bytes = static_cast<int>(r.at() - t->offset);
      break;
    case kPtr:
    case kSzArray:
      t->kind = code == kPtr ? SigType::Kind::Ptr : SigType::Kind::SzArray;
      t->offset = r.at();
      t->mods = read_mods(r);
      t->types.push_back(read_type(r));
      break;
    default: t->kind = SigType::Kind::Primitive; break;
  }
  return t;
}

/// CliAbstractSig.readCliType.
SigTypePtr read_type(Reader& r) {
  const int code = r.next_s8();
  if (!known(code)) throw InvalidInput("TypeCode not found");
  return read_coded(r, code, code);
}

/// CliTypeBase's constructor.
TypeBase read_base(Reader& r) {
  TypeBase b;
  b.offset = r.at();
  while (r.peek() == kCmodOpt || r.peek() == kCmodReqd || r.peek() == kPinned || r.peek() == kByRef) {
    for (const CustomMod& m : read_mods(r)) b.mods.emplace_back(TypeBase::Mod::Custom, m);
    if (r.peek() == kPinned) {
      (void)r.next_s8();
      b.mods.emplace_back(TypeBase::Mod::Constraint, CustomMod{});
    }
    if (r.peek() == kByRef) {
      (void)r.next_s8();
      b.mods.emplace_back(TypeBase::Mod::ByRef, CustomMod{});
    }
  }
  b.type = read_type(r);
  return b;
}

ArrayShape read_shape(Reader& r) {
  ArrayShape s;
  std::uint64_t at = r.at();
  (void)r.compressed();
  s.rank_bytes = static_cast<int>(r.at() - at);
  at = r.at();
  const int sizes = r.compressed();
  s.num_sizes_bytes = static_cast<int>(r.at() - at);
  at = r.at();
  for (int i = 0; i < sizes; ++i) {
    (void)r.compressed();
    s.size_bytes.push_back(static_cast<int>(r.at() - at));
    at = r.at();
  }
  const int bounds = r.compressed();
  s.num_lo_bounds_bytes = static_cast<int>(r.at() - at);
  at = r.at();
  for (int i = 0; i < bounds; ++i) {
    (void)r.compressed();
    s.lo_bound_bytes.push_back(static_cast<int>(r.at() - at));
    at = r.at();
  }
  return s;
}

// --- data types --------------------------------------------------------------------------------

/// getDataTypeForBytes: byte, word or dword; Java's null otherwise, which the struct refuses.
std::string sized(int bytes) {
  if (bytes == 1) return "byte";
  if (bytes == 2) return "word";
  if (bytes == 4) return "dword";
  throw null_pointer("getDataTypeForBytes");
}

std::string hex(std::int64_t v) {
  char buf[24];
  const auto [end, ec] = std::to_chars(buf, buf + sizeof buf, static_cast<std::uint64_t>(v), 16);
  return std::string(buf, end);
}

/// CliIndexTypeDefOrRef.getTableName's name, for a comment: Java's NPE where it has none.
std::string typedef_or_ref_table(std::int64_t encoded) {
  static constexpr const char* kTables[] = {"TypeDef", "TypeRef", "TypeSpec"};
  const auto tag = static_cast<std::size_t>(encoded & 0x3);
  if (tag >= 3) throw null_pointer("CliIndexTypeDefOrRef table");
  return kTables[tag];
}

class Types {
 public:
  explicit Types(const Define& define) : define_(define) {}

  std::string type_code() {
    if (!type_code_) type_code_ = enum_type("TypeCode", define_);
    if (!type_code_) throw IoError("TypeCode type");
    return *type_code_;
  }
  std::string define(const StructType& t) {
    const auto path = define_(t.fields());
    if (!path) throw IoError("type definition");
    return *path;
  }

  std::string custom_mod(const CustomMod& m) {
    StructType t(std::string(kSignatures) + "CustomMod");
    const char* name = element_name(m.cmod);
    if (name == nullptr) throw null_pointer("CliCustomMod's code");
    t.add(type_code(), name);
    t.add(sized(m.size), "TypeDefOrRefEncoded", typedef_or_ref_table(m.encoded) + ": Row 0x" + hex(m.encoded >> 2));
    return define(t);
  }

  std::string shape(const ArrayShape& s) {
    StructType t(std::string(kSignatures) + "ArrayShape");
    t.add(sized(s.rank_bytes), "Rank", "Number of dimensions in array").add(sized(s.num_sizes_bytes), "NumSizes", "Number of sizes to follow");
    for (std::size_t i = 0; i < s.size_bytes.size(); ++i) t.add(sized(s.size_bytes[i]), "Size" + std::to_string(i), "Coded integer size");
    t.add(sized(s.num_lo_bounds_bytes), "NumLoBounds", "Number of lower bounds in array");
    for (std::size_t i = 0; i < s.lo_bound_bytes.size(); ++i) t.add(sized(s.lo_bound_bytes[i]), "LoBound" + std::to_string(i), "Coded integer lower bound");
    return define(t);
  }

  /// A CliSigType's getDefinitionDataType.
  std::string type(const SigTypePtr& p) {
    if (!p) throw null_pointer("CliSigType");
    const SigType& s = *p;
    const char* base = element_name(s.base);
    switch (s.kind) {
      case SigType::Kind::Primitive: return type_code();
      case SigType::Kind::Array: {
        StructType t(std::string(kTypes) + "Array");
        t.add(type_code(), "Array", "Fixed value: 0x14");
        if (s.types.at(0)->kind == SigType::Kind::Primitive) {
          t.add(type_code(), "Type", "Type of array");
        } else {
          t.add(type(s.types[0]), "ValueType", "Class token");
        }
        t.add(shape(s.shape), "ArrayShape");
        return define(t);
      }
      case SigType::Kind::Class: {
        StructType t(std::string(kTypes) + "Class");
        t.add(type_code(), "Class", "Class").add(sized(s.bytes), "Type", "TypeDefOrRefOrSpecEncoded");
        return define(t);
      }
      case SigType::Kind::ValueType: {
        StructType t(std::string(kTypes) + "ValueType");
        const std::string table = typedef_or_ref_table(s.encoded);
        t.add(type_code(), "ValueType", "ValueType").add(sized(s.bytes), "TypeDefOrRefEncoded", table + ": Row 0x" + hex(s.encoded >> 2));
        return define(t);
      }
      case SigType::Kind::FnPtr: {
        const MethodShape& m = *s.fn;
        StructType t(std::string(kTypes) + "FnPtr_" + std::to_string(m.offset));
        t.add(type_code(), "ELEMENT_TYPE_FNPTR").add("byte", "Flags", "ORed VARARG/GENERIC/HASTHIS/EXPLICITTHIS");
        if (m.generic_count > 0) t.add(sized(m.generic_bytes), "GenParamCount", "Number of generic paramameters for the method");
        t.add(sized(m.count_bytes), "ParamCount", "Number of parameter types to follow RetType");
        t.add(base_type(m.ret), "RetType");
        for (std::size_t i = 0; i < m.params.size(); ++i) t.add(base_type(m.params[i]), "Param" + std::to_string(i));
        return define(t);
      }
      case SigType::Kind::GenericInst: {
        StructType t(std::string(kTypes) + "GenericInstType_" + std::to_string(s.offset));
        t.add(type_code(), "GenericInst", "GenericInst").add(type_code(), "ClassOrValueType", "Class or ValueType");
        t.add(sized(s.bytes), "Type", "TypeDefOrRefOrSpecEncoded").add(sized(s.count_bytes), "GenArgCount", "Number of generics to follow");
        for (const SigTypePtr& arg : s.types) t.add(type(arg), "Type", "Generic Type");
        return define(t);
      }
      case SigType::Kind::VarOrMvar: {
        StructType t(std::string(kTypes) + base + "_" + std::to_string(s.offset));
        t.add(type_code(), base).add(sized(s.bytes), "number");
        return define(t);
      }
      case SigType::Kind::Ptr: {
        StructType t(std::string(kTypes) + "ELEMENT_TYPE_PTR_" + std::to_string(s.offset));
        t.add(type_code(), "ELEMENT_TYPE_PTR");
        for (const CustomMod& m : s.mods) t.add(custom_mod(m), "");
        t.add(type(s.types.at(0)), element_name(s.types[0]->base));
        return define(t);
      }
      case SigType::Kind::SzArray: {
        StructType t(std::string(kTypes) + "SzArray_" + std::to_string(s.offset));
        t.add(type_code(), "TypeCode", "SzArray");
        for (const CustomMod& m : s.mods) t.add(custom_mod(m), "");
        t.add(type(s.types.at(0)), "Type", "type or void");
        return define(t);
      }
    }
    return type_code();
  }

  /// CliTypeBase.getDefinitionDataType: Type_<offset>, its modifiers then its type.
  std::string base_type(const std::optional<TypeBase>& b) {
    if (!b) throw null_pointer("CliTypeBase");
    StructType t(std::string(kSignatures) + "Type_" + std::to_string(b->offset));
    for (const auto& [mod, custom] : b->mods) {
      switch (mod) {
        case TypeBase::Mod::Custom: t.add(custom_mod(custom), "CustomMod"); break;
        case TypeBase::Mod::Constraint: t.add(type_code(), "ELEMENT_TYPE_PINNED", "Constrained"); break;
        case TypeBase::Mod::ByRef: t.add(type_code(), "ELEMENT_TYPE_BYREF", "By Reference"); break;
      }
    }
    t.add(type(b->type), element_name(b->type->base));
    return define(t);
  }

 private:
  const Define& define_;
  std::optional<std::string> type_code_;
};

/// readSerStringLength: the packed length's indicator bits, then one, two or four bytes.
int ser_string_length(Reader& r) {
  const std::int8_t first = r.next_s8();
  const int indicator = (first >> 6) & 0x3;
  const int low = first & 0x3f;
  if (indicator <= 1) return low;
  if (indicator == 2) return static_cast<std::int16_t>((low << 8) | r.next_u8());
  std::uint32_t v = static_cast<std::uint32_t>(low);
  for (int i = 0; i < 3; ++i) v = (v << 8) | r.next_u8();
  return static_cast<std::int32_t>(v);
}

/// String.length of what Java decodes as UTF-8 (UTF-16 units; a bad byte is one U+FFFD).
int java_length(std::string_view utf8) {
  int n = 0;
  for (std::size_t i = 0; i < utf8.size();) {
    const auto b = static_cast<unsigned char>(utf8[i]);
    const std::size_t len = b < 0x80 ? 1 : (b & 0xe0) == 0xc0 ? 2 : (b & 0xf0) == 0xe0 ? 3 : (b & 0xf8) == 0xf0 ? 4 : 1;
    bool ok = len == 1 ? b < 0x80 : i + len <= utf8.size();
    for (std::size_t k = 1; ok && k < len; ++k) ok = (static_cast<unsigned char>(utf8[i + k]) & 0xc0) == 0x80;
    if (!ok) {
      ++n;
      ++i;
      continue;
    }
    n += len == 4 ? 2 : 1;
    i += len;
  }
  return n;
}

std::string packed_len(int length) { return length < 0x80 ? "byte" : length < 0xc0 ? "word" : "dword"; }

const char* native_name(int code) {
  static constexpr std::pair<int, const char*> kNative[] = {
      {0x00, "NATIVE_TYPE_END"},        {0x01, "NATIVE_TYPE_VOID"},         {0x02, "NATIVE_TYPE_BOOLEAN"},     {0x03, "NATIVE_TYPE_I1"},
      {0x04, "NATIVE_TYPE_U1"},         {0x05, "NATIVE_TYPE_I2"},           {0x06, "NATIVE_TYPE_U2"},          {0x07, "NATIVE_TYPE_I4"},
      {0x08, "NATIVE_TYPE_U4"},         {0x09, "NATIVE_TYPE_I8"},           {0x0a, "NATIVE_TYPE_U8"},          {0x0b, "NATIVE_TYPE_R4"},
      {0x0c, "NATIVE_TYPE_R8"},         {0x0d, "NATIVE_TYPE_SYSCHAR"},      {0x0e, "NATIVE_TYPE_VARIANT"},     {0x0f, "NATIVE_TYPE_CURRENCY"},
      {0x10, "NATIVE_TYPE_PTR"},        {0x11, "NATIVE_TYPE_DECIMAL"},      {0x12, "NATIVE_TYPE_DATE"},        {0x13, "NATIVE_TYPE_BSTR"},
      {0x14, "NATIVE_TYPE_LPSTR"},      {0x15, "NATIVE_TYPE_LPWSTR"},       {0x16, "NATIVE_TYPE_LPTSTR"},      {0x17, "NATIVE_TYPE_FIXEDSYSSTRING"},
      {0x18, "NATIVE_TYPE_OBJECTREF"},  {0x19, "NATIVE_TYPE_IUNKNOWN"},     {0x1a, "NATIVE_TYPE_IDISPATCH"},   {0x1b, "NATIVE_TYPE_STRUCT"},
      {0x1c, "NATIVE_TYPE_INTF"},       {0x1d, "NATIVE_TYPE_SAFEARRAY"},    {0x1e, "NATIVE_TYPE_FIXEDARRAY"},  {0x1f, "NATIVE_TYPE_INT"},
      {0x20, "NATIVE_TYPE_UINT"},       {0x21, "NATIVE_TYPE_NESTEDSTRUCT"}, {0x22, "NATIVE_TYPE_BYVALSTR"},    {0x23, "NATIVE_TYPE_ANSIBSTR"},
      {0x24, "NATIVE_TYPE_TBSTR"},      {0x25, "NATIVE_TYPE_VARIANTBOOL"},  {0x26, "NATIVE_TYPE_FUNC"},        {0x28, "NATIVE_TYPE_ASANY"},
      {0x2a, "NATIVE_TYPE_ARRAY"},      {0x2b, "NATIVE_TYPE_LPSTRUCT"},     {0x2c, "NATIVE_TYPE_CUSTOMMARSHALER"}, {0x2d, "NATIVE_TYPE_ERROR"},
      {0x2e, "NATIVE_TYPE_IINSPECTABLE"}, {0x2f, "NATIVE_TYPE_HSTRING"},    {0x50, "NATIVE_TYPE_MAX"},
  };
  for (const auto& [c, n] : kNative) {
    if (c == code) return n;
  }
  return nullptr;
}

}  // namespace

const char* element_name(int code) {
  switch (code) {
    case 0x00: return "ELEMENT_TYPE_END";
    case kVoid: return "ELEMENT_TYPE_VOID";
    case kBoolean: return "ELEMENT_TYPE_BOOLEAN";
    case kChar: return "ELEMENT_TYPE_CHAR";
    case kI1: return "ELEMENT_TYPE_I1";
    case kU1: return "ELEMENT_TYPE_U1";
    case kI2: return "ELEMENT_TYPE_I2";
    case kU2: return "ELEMENT_TYPE_U2";
    case kI4: return "ELEMENT_TYPE_I4";
    case kU4: return "ELEMENT_TYPE_U4";
    case kI8: return "ELEMENT_TYPE_I8";
    case kU8: return "ELEMENT_TYPE_U8";
    case kR4: return "ELEMENT_TYPE_R4";
    case kR8: return "ELEMENT_TYPE_R8";
    case kString: return "ELEMENT_TYPE_STRING";
    case kPtr: return "ELEMENT_TYPE_PTR";
    case kByRef: return "ELEMENT_TYPE_BYREF";
    case kValueType: return "ELEMENT_TYPE_VALUETYPE";
    case kClass: return "ELEMENT_TYPE_CLASS";
    case kVar: return "ELEMENT_TYPE_VAR";
    case kArray: return "ELEMENT_TYPE_ARRAY";
    case kGenericInst: return "ELEMENT_TYPE_GENERICINST";
    case 0x16: return "ELEMENT_TYPE_TYPEDBYREF";
    case kI: return "ELEMENT_TYPE_I";
    case kU: return "ELEMENT_TYPE_U";
    case kFnPtr: return "ELEMENT_TYPE_FNPTR";
    case kObject: return "ELEMENT_TYPE_OBJECT";
    case kSzArray: return "ELEMENT_TYPE_SZARRAY";
    case kMVar: return "ELEMENT_TYPE_MVAR";
    case kCmodReqd: return "ELEMENT_TYPE_CMOD_REQD";
    case kCmodOpt: return "ELEMENT_TYPE_CMOD_OPT";
    case 0x21: return "ELEMENT_TYPE_INTERNAL";
    case 0x22: return "ELEMENT_TYPE_MAX";
    case 0x40: return "ELEMENT_TYPE_MODIFIER";
    case kSentinel: return "ELEMENT_TYPE_SENTINEL";
    case kPinned: return "ELEMENT_TYPE_PINNED";
    default: return nullptr;
  }
}

std::string Sig::contents_name() const {
  switch (kind) {
    case Kind::MethodDef: return "MethodDefSig";
    case Kind::MethodRef: return "MethodRefSig";
    case Kind::StandAloneMethod: return "StandAloneMethodSig";
    case Kind::Field: return "FieldSig";
    case Kind::LocalVar: return "LocalVarSig";
    case Kind::Property: return "PropertySig";
    case Kind::TypeSpec: return "TypeSpec";
    case Kind::MethodSpec: return "MethodSpecSig";
    case Kind::Constant: return "ConstantSig";
    case Kind::CustomAttrib: return "CustomAttrib";
    case Kind::MarshalSpec: return "MarshalSpec";
    case Kind::Assembly: return "AssemblySig";
    case Kind::AssemblyRef: return "AssemblyRefSig";
  }
  return "Generic";
}

std::string Sig::contents_comment() const {
  switch (kind) {
    case Kind::MethodDef: return "Type info for method return and params";
    case Kind::MethodRef: return "Type info for imported method return and params";
    case Kind::StandAloneMethod: return "Typically for calli instruction; Type info for method return and params";
    case Kind::Field: return "Type information for Field";
    case Kind::LocalVar: return "Contains signature for function locals";
    case Kind::Property: return "Contains signature for properties. Gives params for getters/setters.";
    case Kind::TypeSpec: return "Describes a type.";
    case Kind::MethodSpec: return "Specifies a generic method with GenArgCount types";
    case Kind::Constant: return "Data stored in a constant";
    case Kind::CustomAttrib:
      return "A CustomAttrib blob stores values of fixed or named parameters supplied when instantiating a custom attribute";
    case Kind::MarshalSpec: return "Defines a native type for marshalling between managed/unmanaged code";
    case Kind::Assembly: return "Data describing an Assembly signature";
    case Kind::AssemblyRef: return "Data stored in an AssemblyRef blob";
  }
  return "Undefined blob contents";
}

int first_byte(const ByteProvider& p, const Blob& blob) { return Reader(p, blob.contents_offset).next_s8(); }

Sig read_sig(const ByteProvider& p, const Blob& blob, Sig::Kind kind) {
  Sig s;
  s.kind = kind;
  s.blob = blob;
  Reader r(p, blob.contents_offset);
  switch (kind) {
    case Sig::Kind::MethodDef: s.method = read_method(r, true, false); break;
    case Sig::Kind::MethodRef: s.method = read_method(r, true, true); break;
    case Sig::Kind::StandAloneMethod: s.method = read_method(r, false, true); break;
    case Sig::Kind::Field:
      if (r.next_s8() != 0x06) {
        s.prolog_ok = false;
        break;
      }
      try {
        s.field = read_base(r);
      } catch (const InvalidInput&) {
        s.field.reset();
      }
      break;
    case Sig::Kind::LocalVar: {
      if (r.next_s8() != 0x07) {
        s.prolog_ok = false;
        break;
      }
      const std::uint64_t at = r.at();
      const int count = r.compressed();
      s.count_bytes = static_cast<int>(r.at() - at);
      for (int i = 0; i < count; ++i) {
        try {
          s.locals.emplace_back(read_base(r));
        } catch (const InvalidInput&) {
          s.locals.emplace_back(std::nullopt);
        }
      }
      break;
    }
    case Sig::Kind::Property: {
      const std::int8_t flags = r.next_s8();
      if ((flags & 0x08) != 0x08) {
        s.prolog_ok = false;
        break;
      }
      const std::uint64_t at = r.at();
      const int count = r.compressed();
      s.method.count_bytes = static_cast<int>(r.at() - at);
      try {
        s.method.ret = read_base(r);
      } catch (const InvalidInput&) {
        s.method.ret.reset();
      }
      for (int i = 0; i < count; ++i) {
        try {
          s.method.params.emplace_back(read_base(r));
        } catch (const InvalidInput&) {
          s.method.params.emplace_back(std::nullopt);
        }
      }
      break;
    }
    case Sig::Kind::TypeSpec:
      try {
        s.type = read_type(r);
      } catch (const InvalidInput&) {
        s.type.reset();
      }
      break;
    case Sig::Kind::MethodSpec: {
      if (r.next_s8() != 0x0a) {
        s.prolog_ok = false;
        break;
      }
      const std::uint64_t at = r.at();
      const int count = r.compressed();
      s.count_bytes = static_cast<int>(r.at() - at);
      for (int i = 0; i < count; ++i) {
        try {
          s.generic_args.push_back(read_type(r));
        } catch (const InvalidInput&) {
          s.generic_args.push_back(nullptr);
        }
      }
      break;
    }
    case Sig::Kind::MarshalSpec: {
      s.native = r.next_s8();
      if (native_name(s.native) == nullptr) throw null_pointer("CliNativeType");
      switch (s.native) {
        case 0x2a:  // NATIVE_TYPE_ARRAY
        case 0x1e:  // NATIVE_TYPE_FIXEDARRAY
          s.array_elem = r.next_s8();
          if (blob.contents_size > 2) {
            std::uint64_t at = r.at();
            s.param_num = r.compressed();
            s.param_num_bytes = static_cast<int>(r.at() - at);
            if (blob.contents_size > 2 + s.param_num_bytes) {
              at = r.at();
              s.num_elem = r.compressed();
              s.num_elem_bytes = static_cast<int>(r.at() - at);
            }
          }
          break;
        case 0x17: (void)r.next_s8(); break;  // NATIVE_TYPE_FIXEDSYSSTRING
        case 0x2c:                            // NATIVE_TYPE_CUSTOMMARSHALER
          s.marshaller_type = r.next_utf8();
          (void)r.next_utf8();
          if (r.peek() != 0) {
            s.marshaller_cookie = r.next_utf8();
            s.has_cookie = true;
          }
          break;
        case 0x1d: (void)r.next_s8(); break;  // NATIVE_TYPE_SAFEARRAY
        default: break;
      }
      break;
    }
    case Sig::Kind::Assembly: {
      r.skip(20);
      s.sha1_length = 20;
      if (static_cast<std::uint32_t>(r.next_s32()) != 0x31415352U) {
        s.prolog_ok = false;
        break;
      }
      const std::int32_t bits = r.next_s32();
      (void)r.next_s32();
      s.pubkey_length = bits / 8;
      r.skip(static_cast<std::uint64_t>(static_cast<std::int64_t>(s.pubkey_length)));
      break;
    }
    case Sig::Kind::AssemblyRef: r.skip(static_cast<std::uint64_t>(blob.contents_size)); break;
    case Sig::Kind::Constant:
    case Sig::Kind::CustomAttrib: break;  // read_constant, read_custom_attrib
  }
  return s;
}

Sig read_constant(const ByteProvider& p, const Blob& blob, int element) {
  Sig s;
  s.kind = Sig::Kind::Constant;
  s.blob = blob;
  s.constant_type = element;
  Reader r(p, blob.contents_offset);
  if (element_name(element) == nullptr) throw null_pointer("CliElementType.fromInt");  // switch (type) on null
  switch (element) {
    case kBoolean:
    case kChar: (void)r.next_s8(); break;
    case kU2: (void)r.next_s16(); break;
    case kI2:
      (void)r.next_s16();
      s.constant_bad_cast = true;  // (int) value of a Short
      break;
    case kU4: (void)r.next_s32(); break;
    case kI4: {
      const std::int32_t v = r.next_s32();
      s.constant_negative = v < 0;
      s.constant_text = std::to_string(v);
      break;
    }
    case kR4: {
      const auto bytes = r.next_bytes(4);
      float f = 0;
      std::memcpy(&f, bytes.data(), 4);
      s.constant_text = program::java_decimal(f, true);
      break;
    }
    case kU8: (void)r.next_bytes(8); break;
    case kI8: {
      const std::int64_t v = r.next_s64();
      s.constant_negative = v < 0;
      s.constant_text = std::to_string(v);
      break;
    }
    case kR8: {
      const auto bytes = r.next_bytes(8);
      double d = 0;
      std::memcpy(&d, bytes.data(), 8);
      s.constant_text = program::java_decimal(d, false);
      break;
    }
    case kString: (void)r.next_bytes(static_cast<std::uint64_t>(blob.contents_size)); break;
    default: break;  // "An unrecognized data type was detected in a Constant blob"
  }
  return s;
}

Sig read_custom_attrib(const ByteProvider& p, const Blob& blob, const std::optional<std::vector<std::optional<TypeBase>>>& params) {
  Sig s;
  s.kind = Sig::Kind::CustomAttrib;
  s.blob = blob;
  Reader r(p, blob.contents_offset);
  if (r.next_s16() != 1) {
    s.prolog_ok = false;
    return s;
  }
  s.attrib_params = true;
  if (params) {
    for (const std::optional<TypeBase>& param : *params) {
      if (r.peek() == kI) {
        (void)r.next_s8();
        std::string text;
        while ((r.peek() & 0x7f) > 0x1f && (r.peek() & 0x7f) < 0x7f) text += static_cast<char>(r.next_s8());
        s.fixed_args.emplace_back(kI, text);
        continue;
      }
      if (!param) throw null_pointer("CliParam");
      const int base = param->type->base;
      switch (base) {
        case kBoolean:
        case kI1:
        case kU1: (void)r.next_s8(); break;
        case kChar:
        case kI2:
        case kU2: (void)r.next_s16(); break;
        case kI4:
        case kU4:
        case kValueType: (void)r.next_s32(); break;
        case kI8:
          (void)r.next_s8();
          s.fixed_args.emplace_back(base, std::string());
          (void)r.next_s64();
          break;
        case kU8:
        case kR8: (void)r.next_bytes(8); break;
        case kR4: (void)r.next_bytes(4); break;
        case kString: {
          const int length = ser_string_length(r);
          if (length > 0) s.fixed_args.emplace_back(base, r.next_bytes(static_cast<std::uint64_t>(length)));
          continue;
        }
        default: continue;  // "A CustomAttrib with an unprocessed element type was deteceted"
      }
      s.fixed_args.emplace_back(base, std::string());
    }
  }
  const std::int16_t named = r.next_s16();
  for (int i = 0; i < named; ++i) {
    const std::int8_t kind = r.next_s8();
    if (kind != 0x53 && kind != 0x54) continue;  // "Invalid FieldOrProp value"
    Sig::Named n;
    n.field_or_prop = kind;
    n.type = r.next_s8();
    const int length = ser_string_length(r) + 1;
    n.name = r.next_bytes(static_cast<std::uint64_t>(static_cast<std::int64_t>(length)));
    s.named_args.push_back(std::move(n));
  }
  return s;
}

std::optional<std::string> blob_type(const Sig& sig, const Define& define) {
  Types types(define);
  const std::string name = sig.name();
  std::optional<std::string> contents;
  switch (sig.kind) {
    case Sig::Kind::MethodDef:
    case Sig::Kind::MethodRef: {
      const MethodShape& m = sig.method;
      StructType t(kSignatures + name);
      t.add("byte", "Flags", "ORed VARARG/GENERIC/HASTHIS/EXPLICITTHIS");
      if (m.generic_count > 0) t.add(sized(m.generic_bytes), "GenParamCount", "Number of generic paramameters for the method");
      const bool ref = sig.kind == Sig::Kind::MethodRef;
      t.add(sized(m.count_bytes), ref ? "ParamCount" : "Count", "Number of parameter types to follow RetType");
      t.add(types.base_type(m.ret), "RetType");
      for (std::size_t i = 0; i < m.params.size(); ++i) {
        if (ref && m.sentinel == static_cast<int>(i)) t.add(types.type_code(), "ELEMENT_TYPE_SENTINEL", "SENTINEL");
        t.add(types.base_type(m.params[i]), "Param" + std::to_string(i));
      }
      contents = types.define(t);
      break;
    }
    case Sig::Kind::StandAloneMethod: {
      StructType t(kSignatures + name);
      t.add("byte", "flags", "ORed VARARG/DEFAULT/C/STDCALL/THISCALL/FASTCALL and HASTHIS/EXPLICITTHIS");
      t.add(sized(sig.method.count_bytes), "Count", "Number of param types to follow RetType");
      t.add(types.base_type(sig.method.ret), "RetType");
      for (const std::optional<TypeBase>& param : sig.method.params) t.add(types.base_type(param), "");
      contents = types.define(t);
      break;
    }
    case Sig::Kind::Field: {
      if (!sig.field) throw null_pointer("CliSigField's type");
      StructType t(kSignatures + name);
      t.add("byte", "FIELD", "Magic (0x06)").add(types.base_type(sig.field), element_name(sig.field->type->base));
      contents = types.define(t);
      break;
    }
    case Sig::Kind::LocalVar: {
      if (!sig.prolog_ok) throw null_pointer("CliSigLocalVar's types");
      StructType t(kSignatures + name);
      t.add("byte", "LOCAL_SIG", "Magic (0x07)").add(sized(sig.count_bytes), "Count", "Number of types to follow");
      for (const std::optional<TypeBase>& local : sig.locals) t.add(types.base_type(local), "Type");
      contents = types.define(t);
      break;
    }
    case Sig::Kind::Property: {
      if (!sig.prolog_ok) throw null_pointer("CliSigProperty's types");
      StructType t(kSignatures + name);
      t.add("byte", "PROPERTY", "Magic (0x08) optionalled OR'd with HASTHIS (0x20)");
      t.add(sized(sig.method.count_bytes), "Count", "Number of params to follow RetType").add(types.base_type(sig.method.ret), "RetType", "Return type");
      for (const std::optional<TypeBase>& param : sig.method.params) t.add(types.base_type(param), "Param");
      contents = types.define(t);
      break;
    }
    case Sig::Kind::TypeSpec: contents = types.type(sig.type); break;
    case Sig::Kind::MethodSpec: {
      if (!sig.prolog_ok) throw null_pointer("CliSigMethodSpec's types");
      StructType t(kSignatures + name);
      t.add("byte", "GENRICINST", "Magic (0x0a)").add(sized(sig.count_bytes), "GenArgCount", "Number of types to follow");
      for (std::size_t i = 0; i < sig.generic_args.size(); ++i) t.add(types.type(sig.generic_args[i]), "Type" + std::to_string(i));
      contents = types.define(t);
      break;
    }
    case Sig::Kind::Constant: {
      StructType t(kSignatures + name);
      const char* element = element_name(sig.constant_type);
      switch (sig.constant_type) {
        case kBoolean:
        case kChar: t.add("byte", element); break;
        case kU2: t.add("word", element); break;
        case kI2: throw IoError("ClassCastException: java.lang.Short cannot be cast to java.lang.Integer");
        case kU4: t.add("dword", element); break;
        case kI4: t.add("dword", element, sig.constant_negative ? sig.constant_text : ""); break;
        case kR4: t.add("dword", element, sig.constant_text); break;
        case kU8: t.add("qword", element); break;
        case kI8: t.add("qword", element, sig.constant_negative ? sig.constant_text : ""); break;
        case kR8: t.add("qword", element, sig.constant_text); break;
        case kString: t.add("unicode", element, "", sig.blob.contents_size); break;
        default: break;
      }
      contents = types.define(t);
      break;
    }
    case Sig::Kind::CustomAttrib: {
      StructType t(kBlobs + name);
      t.add("word", "PROLOG", "Magic (0x0001)");
      for (std::size_t i = 0; i < sig.fixed_args.size(); ++i) {
        const auto& [element, value] = sig.fixed_args[i];
        const std::string field = "FixedArg_" + std::to_string(i);
        const std::string comment = std::string("Elem (") + element_name(element) + ")";
        switch (element) {
          case kChar: throw IoError("IllegalArgumentException: unicode needs a length");
          case kI1:
          case kU1:
          case kBoolean: t.add("byte", field, comment); break;
          case kI2:
          case kU2: t.add("word", field, comment); break;
          case kI4:
          case kU4:
          case kR4:
          case kValueType: t.add("dword", field, comment); break;
          case kI8:
          case kU8:
          case kR8: throw IoError("ClassCastException: a number isn't a java.lang.String");  // the case falls through to STRING's cast
          case kString:
            t.add(packed_len(java_length(value)), "PackedLen");
            t.add("string-utf8", field, "", java_length(value));
            break;
          case kI:
            t.add("byte", "ELEMENT_TYPE_I");
            t.add("string-utf8", field, "", java_length(value));
            break;
          default: break;  // "Unprocessed FixedArg element type"
        }
      }
      t.add("word", "NumNamed", "Number of NamedArgs to follow");
      for (const Sig::Named& n : sig.named_args) {
        t.add("byte", "FieldOrProp", n.field_or_prop == 0x53 ? "FIELD" : n.field_or_prop == 0x54 ? "PROPERTY" : "Unknown value");
        const char* type = element_name(n.type);
        if (type == nullptr) throw null_pointer("FieldOrPropType");
        t.add("byte", "FieldOrPropType", type);
        const int length = java_length(n.name);
        t.add(packed_len(length), "PackedLen").add("string-utf8", "FieldOrPropName", "", length);
      }
      contents = types.define(t);
      break;
    }
    case Sig::Kind::MarshalSpec: {
      EnumType native(std::string(kBlobs) + "NativeType", 1);  // CliNativeTypeDataType: CliElementType's values
      for (int code = 0; code <= 0x45; ++code) {
        if (const char* n = element_name(code)) native.add(n, code);
      }
      const auto native_type = define(native.fields());
      if (!native_type) throw IoError("NativeType");
      StructType t(kBlobs + name);
      t.add(*native_type, native_name(sig.native), "NativeIntrinsic");
      switch (sig.native) {
        case 0x2a:
        case 0x1e: {
          const char* element = native_name(sig.array_elem);
          if (element == nullptr) throw null_pointer("arrayElemType");
          t.add(*native_type, element, "ArrayElemTyp");
          if (sig.param_num != -1) {
            t.add(sized(sig.param_num_bytes), "ParamNum", "which parameter provides number of elems for this array");
            if (sig.num_elem != -1) t.add(sized(sig.num_elem_bytes), "NumElem", "number of elements or additional elements");
          }
          break;
        }
        case 0x17: t.add("byte", "Fixed String Identifier"); break;
        case 0x1d: t.add(*native_type, "ElemType", "Type"); break;
        case 0x2c: {
          const int length = java_length(sig.marshaller_type);
          t.add("string-utf8", "", "GUID or Type Name", length).add("string-utf8", "", "Type Name", length);
          if (!sig.has_cookie) throw null_pointer("customMarshallerCookie");
          if (!sig.marshaller_cookie.empty()) {
            t.add("string-utf8", "", "Cookie", length);
          } else {
            t.add("byte", "Terminator for absent Cookie");
          }
          break;
        }
        default: break;
      }
      contents = types.define(t);
      break;
    }
    case Sig::Kind::Assembly: {
      if (!sig.prolog_ok) throw null_pointer("publicKeySignature");
      StructType t(kSignatures + name);
      t.add("byte[" + std::to_string(sig.sha1_length) + "]", "sha1", "SHA1 hash").add("dword", "_RSAPUBKEY.magic", "RSA1 Magic");
      t.add("dword", "_RSAPUBKEY.bitlen").add("dword", "_RSAPUBKEY.pubexp").add("byte[" + std::to_string(sig.pubkey_length) + "]", "pubkey", "Public Key");
      contents = types.define(t);
      break;
    }
    case Sig::Kind::AssemblyRef: {
      StructType t(kSignatures + name);
      t.add("byte[" + std::to_string(sig.blob.contents_size) + "]", "", "AssemblyRef Content");
      contents = types.define(t);
      break;
    }
  }
  if (!contents) return std::nullopt;
  StructType blob(kBlobs + std::string("Blob_") + name);
  blob.add(sized(sig.blob.size_size()), "Size", "coded integer - blob size").add(*contents, sig.contents_name(), sig.contents_comment());
  return define(blob.fields());
}

std::string execution_type(const TypeBase& t) {
  switch (t.type->base) {
    case kVoid: return "void";
    case kBoolean: return "bool";
    case kChar: return "char";
    case kI1: return "sbyte";
    case kU1: return "byte";
    case kI2: return "short";
    case kU2: return "ushort";
    case kI4:
    case kI: return "int";
    case kU4:
    case kU: return "uint";
    case kR4: return "float4";
    case kR8: return "float8";
    case kI8: return "longlong";
    case kU8: return "ulonglong";
    case kPtr:
    case kFnPtr:
    case kObject:
    case kClass:
    case kValueType:
    case kGenericInst: return "pointer";
    case kString: return "char *";
    case kArray:
    case kSzArray:
    case kVar:
    case kMVar: return "byte *";
    case kSentinel: return "undefined1";
    default: return "void";
  }
}

std::optional<std::string> method_header_type(const MethodHeader& h, const Define& define) {
  StructType t(std::string("/PE/CLI/Methods/MethodDefs/") + (h.fat ? "MethodDefHdr_Fat" : "MethodDefHdr_Tiny"));
  if (h.fat) {
    t.add("word", "Size+Flags", "L.S. Bits 0:3 Size of hdr in bytes, Bits 4:15 Flags").add("word", "MaxStack", "Maximum number of items on the operand stack");
    t.add("dword", "CodeSize", "Size of actual method body in bytes");
    t.add("dword", "LocalVarSigTok",
          "Signature for the local variables of the method. 0 means no locals. References standalone signature in Metadata tables, which references #Blob heap.");
  } else {
    t.add("byte", "Size+Flags", "L.S. Bits 0:1 Flags, Bits 2:7 Size of method in Bytes");
  }
  return define(t.fields());
}

std::optional<std::string> extra_sections_type(const std::vector<ExtraSection>& sections, const Define& define) {
  constexpr const char* kPath = "/PE/CLI/Methods/ExtraSections/";
  StructType all(std::string(kPath) + "ExtraSections");
  for (const ExtraSection& s : sections) {
    StructType clause(std::string(kPath) + (s.fat ? "FatExceptionHandlerClause" : "SmallExceptionHandlerClause"));
    const char* wide = s.fat ? "dword" : "word";
    clause.add(wide, "Flags", "COR_ILEXCEPTION_CLAUSE_*").add(wide, "TryOffset", "Offset in bytes of try block from start of header");
    clause.add(s.fat ? "dword" : "byte", "TryLength", "Length in bytes of try block").add(wide, "HandlerOffset", "Location of handler for this try block");
    clause.add(s.fat ? "dword" : "byte", "HandlerLength", "Size of handler code in bytes");
    if (s.filter) {
      clause.add("dword", "FilterOffset", "Offset in method body for filter-based exception handler");
    } else {
      clause.add("dword", "ClassToken", "Metadata token for type-based exception handler");
    }
    const auto clause_type = define(clause.fields());
    if (!clause_type) return std::nullopt;
    const int size = s.fat ? 24 : 12;
    const int clauses = (s.data_size - 4) / size;
    StructType section(std::string(kPath) + "ExtraSection");
    section.add("byte", "Kind", "flags: EH, OptIL, FatFormat, MoreSects");
    if (s.fat) {
      section.add("byte", "size byte 1", "first byte").add("word", "size bytes 2-3", "size continued. n*24+4 clauses follow.");
    } else {
      section.add("byte", "DataSize", "section size inc. header; n*12+4 clauses follow").add("word", "Padding", "always 0");
    }
    section.add(*clause_type + "[" + std::to_string(clauses) + "]", "Clauses");
    const auto section_type = define(section.fields());
    if (!section_type) return std::nullopt;
    all.add(*section_type, "ExtraSection");
  }
  return define(all.fields());
}

}  // namespace geryon::loaders::pe::cli
