#pragma once

// What the decompiler's C uses that C doesn't define: its helpers for p-code with no C
// operator (CONCAT44, SUB84, ZEXT48, SEXT48, CARRY4, SCARRY4, SBORROW4, POPCOUNT, LZCOUNT and the
// float ones), the types it makes up (unkbyte10, unkint12, unkfloat6), and the program's
// built-ins a types header may leave out (undefined4, dword …), as definitions for a header.

#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>

namespace geryon::exporting {

/// One of them, as a decompile used it.
struct CHelper {
  enum class Kind : std::uint8_t {
    Concat,     ///< CONCATab: a piece of a bytes over one of b
    Sub,        ///< SUBab(x, offset): b bytes of an a-byte value from a byte offset
    Zext,       ///< ZEXTab, SEXTab: a bytes extended to b
    Sext,
    Carry,      ///< CARRYa, SCARRYa, SBORROWa: of two a-byte values
    Scarry,
    Sborrow,
    Popcount,   ///< POPCOUNT(x), LZCOUNT(x)
    Lzcount,
    FloatNan,   ///< NAN(x), ABS, SQRT, CEIL, FLOOR, ROUND, TRUNC
    FloatAbs,
    FloatSqrt,
    FloatCeil,
    FloatFloor,
    FloatRound,
    FloatTrunc,
    Infinity,   ///< the constants INFINITY and NAN
    NanValue,
    HaltBaddata,  ///< halt_baddata(): the processor ran into bytes that aren't code
    Convention, ///< a calling convention's name in a prototype (__stdcall, processEntry): nothing
    MadeType,   ///< unkbyteN, unkuintN, unkintN, unkfloatN, BADSPACEBASE
    Builtin,    ///< one of Ghidra's built-in types (undefined4, dword, uint …)
  };
  Kind kind = Kind::Builtin;
  std::string name;
  int a = 0, b = 0;  ///< the sizes, in bytes, as the kind says; a made type's size is a

  friend auto operator<=>(const CHelper&, const CHelper&) = default;
};

/// What `name` is, if it's one of them. `sizes` are its op's first input's, second input's and
/// output's, where known (0 where not): CONCAT106's name doesn't say whether it joins 10 bytes and
/// 6 or 1 and 06, so a name of more than two digits needs them.
[[nodiscard]] std::optional<CHelper> c_helper(std::string_view name, std::array<int, 3> sizes = {0, 0, 0});

/// Their definitions, for a header after the program's types: a name in `defined` (what the types
/// already define) isn't defined again. Macros and static inline functions over integer types of
/// the header's own (gy_u32 …), with 128 bits where the compiler has them; what can't be written
/// in C is named in a comment. `cpp_comments`: comments as // rather than /* */.
[[nodiscard]] std::string c_helper_definitions(const std::set<CHelper>& used, const std::set<std::string, std::less<>>& defined, bool cpp_comments);

}  // namespace geryon::exporting
