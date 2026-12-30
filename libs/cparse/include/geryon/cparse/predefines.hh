#pragma once

// The standards mode's predefined macros: the C standard's own, always, and one
// compiler's set for the target, made from the compilers on the developer's machine by
// tools/build/make_predefines.py.

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::cparse {

/// One compiler's predefined macros for one target.
struct PredefinedSet {
  std::string_view id;         ///< "gcc-x86_64-linux", "msvc-x86_64", "clang-arm64-macos" …
  std::string_view compiler;   ///< "gcc", "msvc" or "clang"
  std::string_view processor;  ///< Ghidra's processor name ("x86", "AARCH64", "MIPS" …)
  std::string_view endian;     ///< "LE" or "BE"
  int size = 0;                ///< the language's address size in bits
  std::string_view description;
  std::string_view source;  ///< the compiler and target it came from
  std::string_view text;    ///< its #define lines
  /// The names __has_feature, __has_extension, __has_attribute, __has_c_attribute and
  /// __has_builtin hold for, as the compiler said, space-separated; each operator is defined
  /// only where its list has any (MSVC has none of them).
  std::string_view features;
  std::string_view extensions;
  std::string_view attributes;
  std::string_view c_attributes;
  std::string_view builtins;
  /// The compiler's layout facts, "name=size:member_alignment:alignof" for bool, char,
  /// short, int, long, llong, float, double, ldouble, ptr, fptr, int128, float16 and wchar (0s for
  /// one it hasn't), then "bits_types=N bits_zero=N enum=N enum_big=N": the sizes of
  /// `struct { char a : 1; int b : 1; }` (4 under GCC's rules, 8 under MSVC's), of
  /// `struct { char a; int : 0; char b; }`, of a small enum and of one past int.
  std::string_view layout;
};

/// Every set, as generated.
[[nodiscard]] const std::vector<PredefinedSet>& predefined_sets();
[[nodiscard]] const PredefinedSet* predefined_set(std::string_view id);

/// The set a parse for an architecture takes: MSVC's for the windows compiler spec, GCC's
/// where there's one for the processor (else Clang's), for a language id "PROC:ENDIAN:SIZE:…";
/// `dialect` ("gcc", "clang", "msvc") picks another compiler's for it where there's one, "none"
/// none. Nothing where no set fits.
[[nodiscard]] const PredefinedSet* choose_predefined(std::string_view language_id, std::string_view compiler_spec,
                                                     std::string_view dialect = {});

/// The C standard's own (C17): __STDC__, __STDC_VERSION__ 201710L, __STDC_HOSTED__ and the rest of
/// what a conforming compiler defines whatever its target, as #define lines. __FILE__, __LINE__,
/// __DATE__, __TIME__ and __COUNTER__ are the preprocessor's own.
[[nodiscard]] std::string_view standard_predefines();

}  // namespace geryon::cparse
