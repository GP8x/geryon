#pragma once

// DWARFExpressionEvaluator: a DWARF expression run over a stack of Scalars and Varnodes, as
// Ghidra 12.2 runs one to find where a variable is, or a value a DIE gives as an expression.

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

#include "geryon/formats/dwarf/expression.hh"
#include "geryon/program/address.hh"
#include "geryon/program/registers.hh"
#include "register_mappings.hh"

namespace geryon::analysis::dwarf {

namespace fd = formats::dwarf;

/// ghidra.program.model.scalar.Scalar: `bits` wide, masked, signed unless said otherwise.
struct Scalar {
  int bits = 64;
  std::uint64_t raw = 0;
  bool is_signed = true;

  Scalar() = default;
  Scalar(int bit_length, std::int64_t value, bool signed_value = true);
  [[nodiscard]] std::int64_t signed_value() const;
  [[nodiscard]] std::int64_t unsigned_value() const { return static_cast<std::int64_t>(raw); }
  /// getValue: signed or unsigned as the Scalar is.
  [[nodiscard]] std::int64_t value() const { return is_signed ? signed_value() : unsigned_value(); }
  /// toString: "0x<hex>", "-0x<hex>" for a negative signed one.
  [[nodiscard]] std::string text() const;
};

/// A Varnode of the evaluator's: a space, an offset and a size (0 for an address it computed).
struct Varnode {
  const program::AddressSpace* space = nullptr;
  std::uint64_t offset = 0;
  int size = 0;

  [[nodiscard]] bool is_register() const;
  [[nodiscard]] bool is_stack() const { return space != nullptr && space->is_stack(); }
  [[nodiscard]] bool is_constant() const;
  /// isAddress: a memory space's.
  [[nodiscard]] bool is_address() const { return space != nullptr && space->is_memory(); }
  /// toString: "(<space>, 0x<offset>, <size>)".
  [[nodiscard]] std::string text() const;
  auto operator<=>(const Varnode&) const = default;
};

using StackValue = std::variant<Scalar, Varnode>;

/// DWARFExpressionValueException: a register whose value the reader doesn't know.
class ValueError : public fd::ExpressionError {
 public:
  explicit ValueError(const Varnode& vn);
  Varnode varnode;
};
/// DWARFExpressionUnsupportedOpException.
class UnsupportedOpError : public fd::ExpressionError {
 public:
  explicit UnsupportedOpError(const fd::ExpressionInstruction& instr);
  fd::ExpressionInstruction instruction;
};
/// DWARFExpressionTerminalDerefException: a DW_OP_deref that ends the expression, and what it'd read.
class TerminalDerefError : public UnsupportedOpError {
 public:
  TerminalDerefError(const fd::ExpressionInstruction& instr, const Varnode& vn) : UnsupportedOpError(instr), varnode(vn) {}
  Varnode varnode;
};

/// What the evaluator needs of its unit and program (DWARFCompilationUnit, DWARFProgram).
struct EvaluatorContext {
  int pointer_size = 8;
  int int_size = 4;
  bool little_endian = true;
  const RegisterMappings* mappings = nullptr;  ///< none: DWARFRegisterMappings.DUMMY
  const program::RegisterModel* registers = nullptr;  ///< the language's
  const program::AddressSpace* stack_space = nullptr;
  const program::AddressSpace* constant_space = nullptr;
  /// DWARFProgram.getDataAddress: an offset in the default data space, the import's fixup added.
  std::function<program::Address(std::int64_t offset)> data_address;
  /// getAddress(DW_FORM_addrx, index, cu): an IoError for one that isn't there.
  std::function<std::uint64_t(std::int64_t index)> address_of_index;
};

class ExpressionEvaluator {
 public:
  /// ValueReader: a register varnode's value, or a ValueError (the DUMMY reader's always).
  using ValueReader = std::function<StackValue(const Varnode& vn)>;

  explicit ExpressionEvaluator(EvaluatorContext context);

  void set_frame_base(const Varnode& vn) { frame_base_ = vn; }
  /// setFrameBaseStackLocation.
  void set_frame_base_stack_location(int offset) { frame_base_ = stack_varnode(offset, 0); }
  void set_value_reader(ValueReader reader) { reader_ = std::move(reader); }
  /// withStaticStackRegisterValues: the stack frame register at `frame_offset`, the stack pointer
  /// at `stack_offset`, each where given; any other register a ValueError.
  [[nodiscard]] ValueReader static_stack_register_values(std::optional<int> stack_offset, std::optional<int> frame_offset) const;
  void set_max_steps(int steps) { max_steps_ = steps; }

  /// evaluate(bytes, stackArgs...): the expression read (an ExpressionError where it can't be) and run.
  void evaluate(std::span<const std::uint8_t> bytes, std::span<const std::int64_t> stack_args = {});
  void evaluate(const fd::Expression& expression, std::span<const std::int64_t> stack_args = {});

  [[nodiscard]] bool empty() const { return stack_.empty(); }
  StackValue pop();
  [[nodiscard]] Scalar pop_scalar();
  [[nodiscard]] Varnode pop_varnode();
  [[nodiscard]] std::int64_t pop_long() { return pop_scalar().value(); }
  [[nodiscard]] const fd::Expression& expression() const { return expression_; }

 private:
  void push(std::int64_t value) { stack_.emplace_back(Scalar(context_.pointer_size * 8, value)); }
  void push(bool b) { push(std::int64_t{b ? 1 : 0}); }
  void push(StackValue v) { stack_.push_back(std::move(v)); }
  [[nodiscard]] const StackValue& peek() const;
  [[nodiscard]] Scalar to_scalar(const StackValue& v) const;
  [[nodiscard]] const program::Register* reg(int dwarf) const;
  [[nodiscard]] Varnode register_varnode(const program::Register& r) const;
  [[nodiscard]] Varnode stack_varnode(std::int64_t offset, int size) const;
  [[nodiscard]] Varnode address_varnode(std::int64_t offset, int size) const;
  void step(const fd::ExpressionInstruction& instr);

  EvaluatorContext context_;
  RegisterMappings dummy_;
  const RegisterMappings* mappings_;
  ValueReader reader_;
  int max_steps_ = 1000;
  std::optional<Varnode> frame_base_;
  std::vector<StackValue> stack_;
  fd::Expression expression_;
  int index_ = -1;
};

}  // namespace geryon::analysis::dwarf
