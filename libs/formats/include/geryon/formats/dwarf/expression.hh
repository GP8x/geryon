#pragma once

// DWARF expressions as Ghidra 12.2 decodes them (DWARFExpression, DWARFExpressionInstruction,
// DWARFExpressionOpCode): their instructions and operands. Evaluating one needs the program's
// registers, so that's the analyzer's.

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/formats/dwarf/constants.hh"

namespace geryon::formats::dwarf {

/// DWARFExpressionOperandType.
enum class Operand : std::uint8_t { U_LEB128, S_LEB128, S_BYTE, S_SHORT, S_INT, S_LONG, U_BYTE, U_SHORT, U_INT, U_LONG, ADDR, SIZED_BLOB, DWARF_INT };

/// DWARFExpressionOpCode.parse: none for an opcode Ghidra doesn't know.
[[nodiscard]] std::optional<OpCode> opcode_of(int opcode);
[[nodiscard]] std::string_view opcode_name(OpCode op);
[[nodiscard]] std::span<const Operand> operand_types(OpCode op);

/// DWARFExpressionInstruction.
struct ExpressionInstruction {
  OpCode op = OpCode::DW_OP_unknown_opcode;
  std::vector<Operand> types;
  std::vector<std::int64_t> operands;
  std::optional<std::vector<std::uint8_t>> blob;
  int offset = 0;

  /// getOperandRepresentation.
  [[nodiscard]] std::string operand_text(std::size_t index) const;
};

/// DWARFExpression: what's read, up to and with an unknown opcode's rest as its blob.
struct Expression {
  std::vector<ExpressionInstruction> instructions;

  /// findInstructionByOffset: -1 where none starts there.
  [[nodiscard]] int find_by_offset(std::int64_t offset) const;
  /// toString(caretPosition, newlines, offsets, regMapping): `register_name` names DW_OP_reg<n>'s
  /// and DW_OP_breg<n>'s register where the mapping has it.
  [[nodiscard]] std::string text(int caret = -1, bool newlines = false, bool offsets = false,
                                 const std::function<std::optional<std::string>(int dwarf_register)>& register_name = {}) const;
};

/// DWARFExpressionException (an Exception, not an IOException): with the expression so far, and
/// where it stopped.
class ExpressionError : public std::runtime_error {
 public:
  ExpressionError(std::string message, std::optional<Expression> expression = std::nullopt, int instruction = -1);
  /// getMessage: the message, then the expression as text with the instruction marked.
  [[nodiscard]] std::string message() const;
  std::string base;
  std::optional<Expression> expression;  ///< setExpression: the evaluator's, where none was set
  int instruction = -1;
};

/// DWARFExpression.read: an error past the end ("Error reading DWARF expression, partial expression
/// is: ") or at an unknown opcode, carrying what was read.
[[nodiscard]] Expression read_expression(std::span<const std::uint8_t> bytes, int address_size, bool little_endian, int int_size);

}  // namespace geryon::formats::dwarf
