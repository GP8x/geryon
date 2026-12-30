#pragma once

// Java's number syntax and rendering, as Ghidra's memory search formats use them.

#include <optional>
#include <string>
#include <string_view>

namespace geryon::search::detail {

/// Double.valueOf's grammar (FloatingDecimal.readJavaFormatString), trimmed of Java whitespace:
/// an optional sign; NaN or Infinity; a decimal literal (digits, a point, an exponent, an f/F/d/D
/// suffix); a hexadecimal one with its binary exponent (0x1.8p3); or a signed integer.
/// The number as a double or as a float, each rounded once from the text, as Java does.
struct JavaFloat {
  double as_double = 0;
  float as_float = 0;
};
[[nodiscard]] std::optional<JavaFloat> parse_java_float(std::string_view text);

}  // namespace geryon::search::detail
