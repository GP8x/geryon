#pragma once

// The Hex tab's columns: each a format that turns a cell's bytes into text and typed
// text back into bytes. Ghidra's ByteViewer formats are these with fixed settings: Hex (1 byte),
// Hex Short/Integer/Long/Long Long (2, 4, 8, 16 bytes as a number), Integer (4 bytes, signed),
// Octal, Binary and Chars; Float and the other decimal sizes are new.

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::ui::hex {

enum class Kind { Hex, Decimal, Octal, Binary, Float, Text };
/// How a cell of more than one byte is read: as the bytes lie in memory (hex only), or as a
/// number in the program's byte order, little or big.
enum class Order { Memory, Program, Little, Big };

struct Column {
  Kind kind = Kind::Hex;
  int group = 1;  ///< bytes a cell: 1, 2, 4, 8 or 16 (Float 4 or 8; Text 1, its characters as wide as they are)
  Order order = Order::Memory;
  bool is_signed = false;  ///< Decimal
  std::string charset = "US-ASCII";  ///< Text
  bool uppercase = false;  ///< Hex digits

  bool operator==(const Column&) const = default;
};

/// A column as hex.columns writes it: "hex", "hex4:le", "hex8:be", "hex2:program", "dec4",
/// "dec2:u", "oct1", "bin1", "float4", "float8:be", "text", "text:Shift_JIS".
[[nodiscard]] Result<Column> parse_spec(std::string_view spec);
[[nodiscard]] std::string spec_of(const Column& column);
/// What the header calls it: "Hex", "Hex ×4 LE", "Decimal ×4", "Float ×8", "Text (Shift_JIS)".
[[nodiscard]] std::string title_of(const Column& column);

/// Whether a cell's bytes are read most significant first.
[[nodiscard]] bool big_first(const Column& column, bool program_big_endian);
/// How many characters a cell's text takes (Text: per byte).
[[nodiscard]] int width(const Column& column);
/// A cell's text, `width` characters, right-aligned for numbers; bytes it hasn't got all of (the
/// end of memory) leave it blank.
[[nodiscard]] std::string text(const Column& column, std::span<const std::byte> bytes, bool program_big_endian);

/// Typing over a cell in place: the character at `position` (0 ≤ position < width) of its text
/// becomes `c`. The bytes it becomes, or none where `c` can't go there. Hex and Binary change the
/// digit's bits alone; Decimal, Octal and Float aren't typed a digit at a time (see `parse`).
[[nodiscard]] std::optional<std::vector<std::byte>> type_digit(const Column& column, std::span<const std::byte> bytes, int position, char32_t c,
                                                               bool program_big_endian);
/// Whether the column's cells are typed a digit at a time (Hex, Binary) or as a value (the rest).
[[nodiscard]] bool digit_wise(const Column& column);
/// A value typed for a cell (Decimal, Octal, Float, and Hex as a whole): its bytes.
[[nodiscard]] Result<std::vector<std::byte>> parse(const Column& column, std::string_view text, bool program_big_endian);
/// A character typed in a Text column: its bytes in the column's charset; none where it has none.
[[nodiscard]] std::optional<std::vector<std::byte>> encode_char(const Column& column, char32_t c, bool program_big_endian);
/// The Text column's characters over `bytes`: for each byte, the character starting there (its
/// UTF-8, "." where none shows, empty where a wider character covers it).
[[nodiscard]] std::vector<std::string> text_cells(const Column& column, std::span<const std::byte> bytes, bool program_big_endian);

}  // namespace geryon::ui::hex
