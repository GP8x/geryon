#pragma once

// Ghidra's ghidra.pcode.floatformat for the float sizes a double can't hold exactly (2, 10 and 16
// bytes): BigFloat's arithmetic and rounding, FloatFormat's encodings, and the java.math
// BigDecimal pieces they use, ported as they are (their decimal-to-binary steps round more than
// once, so a correctly rounded conversion would differ from them). Integers are OpenSSL BIGNUMs.

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::program::detail {

/// FloatFormatFactory.getFloatFormat(size).toDecimalString(decodeBigFloat(bytes), true): the
/// value as AbstractFloatDataType shows it. None for a size FloatFormat has no format for.
[[nodiscard]] Result<std::optional<std::string>> big_float_string(std::span<const std::uint8_t> bytes, bool big_endian);

/// AbstractFloatDataType.encodeRepresentation for a size it doesn't take through a double:
/// FloatFormat.getBigFloat(text) and getEncoding, as `size` bytes. A text BigDecimal doesn't read
/// is a Parse error.
[[nodiscard]] Result<std::vector<std::uint8_t>> big_float_encode(std::u16string_view text, int size, bool big_endian);

}  // namespace geryon::program::detail
