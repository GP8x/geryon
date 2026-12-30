#pragma once

#include <QString>

#include <optional>
#include <string_view>

namespace geryon::ui {

/// What a constant as printed in hex reads as, if it is text: two or more bytes, its leading zero
/// bytes left out, all printable and not all the same, read in the program's byte order. A
/// decimal, negative or one-byte constant isn't, nor a mask or fill of one byte repeated.
[[nodiscard]] std::optional<QString> constant_text(std::string_view printed, bool big_endian);

/// Whether a constant as printed is zero (any of 0, 0x0, 0x00, with or without a suffix).
[[nodiscard]] bool constant_is_zero(std::string_view printed);

}  // namespace geryon::ui
