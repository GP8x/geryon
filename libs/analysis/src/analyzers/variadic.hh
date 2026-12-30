#pragma once

// FormatStringParser apart from the program: what a printf or scanf format string asks for, and
// the types those arguments are, named for the analyzer to make data types of.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::analysis::variadic {

/// FormatArgument: a conversion's length modifier (none for Java's null) and its specifier, "*"
/// for a width or precision passed as an argument.
struct FormatArgument {
  std::optional<std::string> length;
  std::string conversion;
  bool operator==(const FormatArgument&) const = default;
};

/// convertToFormatArgumentList of a Java string: none where Java returns null; an error where it
/// throws (StringIndexOutOfBoundsException for a raw string ending in '%', NumberFormatException
/// for a "%n$" index past Integer.MAX_VALUE), which ends the analyzer's decompiles. `output` is
/// false for scanf's family.
[[nodiscard]] Result<std::optional<std::vector<FormatArgument>>> format_arguments(std::u16string_view format, bool output);

/// What convertPairToDataType makes, before pointers: the built-ins, and the four typedefs the
/// parser looks up or makes.
enum class Base : std::uint8_t {
  Int, UInt, Long, ULong, LongLong, ULongLong, Short, UShort, Char, UChar, Double, LongDouble, WideChar, Void,
  IntMax, UIntMax, Size, PtrDiff,
};
struct ArgType {
  Base base = Base::Int;
  int pointers = 0;  ///< DataTypeManager.getPointer taken this many times
  bool operator==(const ArgType&) const = default;
};

/// convertToOutputDataTypes: none for an argument it has no type for.
[[nodiscard]] std::optional<std::vector<ArgType>> output_types(const std::vector<FormatArgument>& arguments);
/// convertToInputDataTypes: what scanf is given a pointer to, "*" skipping the next; none for an
/// argument it has no type for, an error where Java throws.
[[nodiscard]] Result<std::optional<std::vector<ArgType>>> input_types(const std::vector<FormatArgument>& arguments);

}  // namespace geryon::analysis::variadic
