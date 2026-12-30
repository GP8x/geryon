#pragma once

// The standards mode's C types and their layouts as the target's compiler has them:
// what the parser builds as it reads, before Ghidra's types are made of it.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::cparse {
struct PredefinedSet;
}
namespace geryon::compat {
struct DataOrganization;
}

namespace geryon::cparse::c17 {

/// What the target's compiler says of its types (a predefined set's layout facts).
struct Target {
  struct Prim {
    int size = 0;
    int member_align = 0;  ///< as a structure's member
    int align = 0;         ///< _Alignof
  };
  Prim bool_, char_, short_, int_, long_, llong, float_, double_, ldouble, ptr, fptr, int128, float16, wchar;
  bool char_unsigned = false;
  bool ms_bitfields = false;       ///< MSVC's bit-field rules (MSVC, mingw-w64)
  bool zero_width_aligns = false;  ///< an unnamed bit-field's type aligns the structure (AAPCS)
  bool short_enums = false;        ///< an enum as small as its values allow
  bool enum_widens = true;         ///< an enum past int's range is long long (MSVC's stays int)
  bool big_endian = false;         ///< bit-fields from a unit's most significant bit

  /// A set's facts; its macros say whether char is unsigned.
  [[nodiscard]] static Target from_set(const PredefinedSet& set);
  /// What an archive's (or program's) data organization says: its sizes and alignments, its
  /// bit-field rules and char's sign.
  [[nodiscard]] static Target from_organization(const compat::DataOrganization& org);
  /// This one's sizes and alignments with another's layout rules (bit-fields, enums, char's sign).
  [[nodiscard]] Target with_rules_of(const Target& rules) const;
  /// The basic types whose sizes or alignments differ from another's, as "long: 8 vs 4".
  [[nodiscard]] std::vector<std::string> differences(const Target& other) const;
  /// What's assumed without a set: x86-64 Linux's.
  [[nodiscard]] static Target fallback();
};

struct CType;
using CTypePtr = std::shared_ptr<CType>;
struct Record;
struct EnumDef;

enum class CK : std::uint8_t {
  Void,
  Bool,
  Char,
  SChar,
  UChar,
  Short,
  UShort,
  Int,
  UInt,
  Long,
  ULong,
  LLong,
  ULLong,
  Int128,
  UInt128,
  Float,
  Double,
  LDouble,
  Float16,
  Float128,
  Complex,  ///< _Complex of `base`
  Vector,   ///< GCC's vector_size: `vector_bytes` of `base`
  Enum,
  Record,
  Pointer,
  Array,
  Function,
  Typedef,  ///< `name`, standing for `base`
  VaList,   ///< __builtin_va_list
  Error,    ///< what a mistake left: taken as int
};

struct Param {
  std::string name;
  CTypePtr type;
};

/// A C type. Qualifiers are kept where Ghidra keeps them (none: a type's const is dropped).
struct CType {
  CK kind = CK::Int;
  CTypePtr base;               ///< pointee, element, return type, typedef's type, complex's or vector's element
  std::int64_t count = -1;     ///< an array's; -1 for none given (incomplete, or a flexible member)
  std::vector<Param> params;   ///< a function's
  bool variadic = false;
  bool prototype = true;       ///< false for "()" in C17: no parameters said
  bool noreturn = false;
  std::string convention;      ///< "__stdcall" …, Ghidra's names
  std::shared_ptr<Record> record;
  std::shared_ptr<EnumDef> enumdef;
  std::string name;            ///< a typedef's
  int align = 0;               ///< an aligned attribute on the type (a typedef's, a vector's)
  int vector_bytes = 0;
  int pointer_size = 0;        ///< MSVC's __ptr32 and __ptr64: a pointer's own size (0: the target's)
  int file = -1;               ///< where a typedef was declared

  [[nodiscard]] static CTypePtr make(CK kind, CTypePtr base = nullptr);
  /// Through typedefs to what it is.
  [[nodiscard]] const CType& real() const;
  [[nodiscard]] bool is_integer() const;   ///< an integer type, enums included
  [[nodiscard]] bool is_arithmetic() const;
  [[nodiscard]] bool is_signed(const Target& t) const;
  [[nodiscard]] bool is_scalar() const;
};

/// A structure's or union's member.
struct Member {
  std::string name;          ///< empty for an anonymous member or an unnamed bit-field
  CTypePtr type;
  int bits = -1;             ///< a bit-field's width; -1 for none
  int align = 0;             ///< its aligned attribute
  bool packed = false;       ///< its packed attribute
  int file = -1;
  int line = 0;
  // Where it is, once laid out.
  std::int64_t offset = 0;   ///< bytes; a bit-field's storage unit's start
  int bit_offset = 0;        ///< a bit-field's first bit within the unit, from its least significant
  int unit = 0;              ///< a bit-field's storage unit's size, bytes
};

struct Record {
  std::string tag;          ///< empty for an anonymous one
  bool is_union = false;
  bool complete = false;
  std::vector<Member> members;
  int pack = 0;             ///< #pragma pack's value as it was defined (0: none)
  bool packed = false;      ///< its packed attribute
  int align = 0;            ///< its aligned attribute (__declspec(align) too)
  int typedef_align = 0;    ///< a typedef naming it was aligned: its alignment raised, its size not padded (GCC's)
  int required = 0;         ///< MSVC: the alignment its declspec(align) and its members' ask, which #pragma pack doesn't cap
  bool ms_layout = false;   ///< ms_struct (or MSVC's rules for the target)
  int file = -1;            ///< where it was defined
  int line = 0;
  std::string name;         ///< what Ghidra calls it: its tag, a typedef's name, or _struct_N
  // Its layout, once laid out.
  bool laid = false;
  std::int64_t size = 0;
  int alignment = 1;
  std::uint64_t version = 0;  ///< bumped as it's defined, so what was built of it is built again
};

struct EnumDef {
  std::string tag;
  bool complete = false;
  std::vector<std::pair<std::string, std::int64_t>> values;
  bool packed = false;
  int fixed_size = 0;       ///< an underlying type's size given (MSVC's ": type")
  int file = -1;
  std::string name;
  [[nodiscard]] int size(const Target& t) const;
  [[nodiscard]] bool is_signed() const;
};

/// sizeof and _Alignof as the compiler has them; alignment as a member where `member`.
[[nodiscard]] std::int64_t size_of(const CType& t, const Target& target);
[[nodiscard]] int align_of(const CType& t, const Target& target, bool member = true);
/// Lays a structure or union out as the target's compiler does: its members' offsets and bits,
/// its size and alignment. Its members' records are laid out first.
void lay_out(Record& r, const Target& target);
/// Spelling for messages: "struct S", "int *", "int (*)(void)".
[[nodiscard]] std::string spelled(const CType& t);

}  // namespace geryon::cparse::c17
