#include "evaluator.hh"

#include <cstdio>
#include <limits>

#include "geryon/formats/bytes.hh"

namespace geryon::analysis::dwarf {

namespace {

using fd::OpCode;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

int code(OpCode op) { return static_cast<int>(op); }
bool in(OpCode op, OpCode lo, OpCode hi) { return code(lo) <= code(op) && code(op) <= code(hi); }

/// DWARFExpressionInstruction.toString: the opcode, its operands, its blob.
std::string instruction_text(const fd::ExpressionInstruction& instr) {
  std::string out(fd::opcode_name(instr.op));
  if (!instr.operands.empty()) {
    out += " [";
    for (std::size_t i = 0; i < instr.operands.size(); ++i) out += (i != 0 ? ", " : "") + std::to_string(instr.operands[i]);
    out += "]";
  }
  if (instr.blob) {
    out += " blob: [";
    for (const std::uint8_t b : *instr.blob) {
      char buf[4];
      std::snprintf(buf, sizeof buf, "%02x", b);
      out += buf;
    }
    out += "]";
  }
  return out;
}

std::uint64_t mask_of(int bits) { return bits >= 64 ? ~std::uint64_t{0} : bits <= 0 ? 0 : (std::uint64_t{1} << bits) - 1; }

/// Java's long arithmetic: wrapping, and MIN_VALUE / -1 as MIN_VALUE.
std::int64_t wrap_add(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) + static_cast<std::uint64_t>(b)); }
std::int64_t wrap_sub(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) - static_cast<std::uint64_t>(b)); }
std::int64_t wrap_mul(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) * static_cast<std::uint64_t>(b)); }
std::int64_t java_div(std::int64_t a, std::int64_t b) { return a == std::numeric_limits<std::int64_t>::min() && b == -1 ? a : a / b; }
std::int64_t java_rem(std::int64_t a, std::int64_t b) { return b == -1 ? 0 : a % b; }

}  // namespace

// --- Scalars and varnodes ------------------------------------------------------------------------

Scalar::Scalar(int bit_length, std::int64_t value, bool signed_value) : bits(bit_length), raw(static_cast<std::uint64_t>(value) & mask_of(bit_length)), is_signed(signed_value) {}

std::int64_t Scalar::signed_value() const {
  if (bits >= 64 || bits <= 0) return static_cast<std::int64_t>(raw);
  const std::uint64_t sign = std::uint64_t{1} << (bits - 1);
  return static_cast<std::int64_t>((raw ^ sign) - sign);
}

std::string Scalar::text() const {
  if (is_signed && signed_value() < 0) return "-0x" + hex(static_cast<std::uint64_t>(-static_cast<std::uint64_t>(signed_value())));
  return "0x" + hex(is_signed ? static_cast<std::uint64_t>(signed_value()) : raw);
}

bool Varnode::is_register() const { return space != nullptr && space->type == program::SpaceType::Register; }
bool Varnode::is_constant() const { return space != nullptr && space->type == program::SpaceType::Constant; }
std::string Varnode::text() const { return "(" + (space != nullptr ? space->name : std::string("null")) + ", 0x" + hex(offset) + ", " + std::to_string(size) + ")"; }

ValueError::ValueError(const Varnode& vn) : fd::ExpressionError("Unable to access value of " + vn.text()), varnode(vn) {}
UnsupportedOpError::UnsupportedOpError(const fd::ExpressionInstruction& instr) : fd::ExpressionError("Unsupported instruction " + instruction_text(instr)), instruction(instr) {}

// --- The evaluator ------------------------------------------------------------------------------

ExpressionEvaluator::ExpressionEvaluator(EvaluatorContext context)
    : context_(std::move(context)), mappings_(context_.mappings != nullptr ? context_.mappings : &dummy_), reader_([](const Varnode& vn) -> StackValue { throw ValueError(vn); }) {}

ExpressionEvaluator::ValueReader ExpressionEvaluator::static_stack_register_values(std::optional<int> stack_offset, std::optional<int> frame_offset) const {
  return [this, stack_offset, frame_offset](const Varnode& vn) -> StackValue {
    // lang.getRegister(vn.getAddress(), 0): the largest register there, as itself.
    const program::Register* r = vn.is_register() && context_.registers != nullptr ? context_.registers->at(vn.space, vn.offset, 0) : nullptr;
    if (r != nullptr) {
      if (r == mappings_->stack_frame_register && frame_offset) return stack_varnode(*frame_offset, 0);
      if (r == mappings_->stack_register() && stack_offset) return stack_varnode(*stack_offset, 0);
    }
    throw ValueError(vn);
  };
}

const StackValue& ExpressionEvaluator::peek() const {
  if (stack_.empty()) throw fd::ExpressionError("DWARF expression stack empty");
  return stack_.back();
}

StackValue ExpressionEvaluator::pop() {
  if (stack_.empty()) throw fd::ExpressionError("DWARF expression stack empty");
  StackValue v = std::move(stack_.back());
  stack_.pop_back();
  return v;
}

Scalar ExpressionEvaluator::to_scalar(const StackValue& v) const {
  if (const auto* s = std::get_if<Scalar>(&v)) return *s;
  const Varnode& vn = std::get<Varnode>(v);
  if (vn.is_register()) return to_scalar(reader_(vn));
  if (vn.is_constant()) return Scalar(vn.size * 8, static_cast<std::int64_t>(vn.offset));
  throw fd::ExpressionError("Unable to convert stack value to scalar: " + vn.text());
}

Scalar ExpressionEvaluator::pop_scalar() { return to_scalar(pop()); }

Varnode ExpressionEvaluator::pop_varnode() {
  StackValue v = pop();
  if (const auto* s = std::get_if<Scalar>(&v)) {
    if (s->bits == context_.pointer_size * 8) return address_varnode(s->unsigned_value(), context_.pointer_size);
    throw fd::ExpressionError("Unable to convert DWARF expression stack value " + s->text() + " to address");
  }
  return std::get<Varnode>(v);
}

const program::Register* ExpressionEvaluator::reg(int dwarf) const {
  const program::Register* r = mappings_->ghidra(dwarf);
  if (r == nullptr) throw fd::ExpressionError("Unknown/unmapped DWARF register: " + std::to_string(dwarf));
  return r;
}

Varnode ExpressionEvaluator::register_varnode(const program::Register& r) const { return {r.space, r.offset, r.min_bytes()}; }

Varnode ExpressionEvaluator::stack_varnode(std::int64_t offset, int size) const {
  return {context_.stack_space, context_.stack_space != nullptr ? context_.stack_space->normal_offset(static_cast<std::uint64_t>(offset)) : static_cast<std::uint64_t>(offset), size};
}

Varnode ExpressionEvaluator::address_varnode(std::int64_t offset, int size) const {
  const program::Address a = context_.data_address(offset);
  return {a.space, a.offset, size};
}

void ExpressionEvaluator::evaluate(std::span<const std::uint8_t> bytes, std::span<const std::int64_t> stack_args) {
  evaluate(fd::read_expression(bytes, context_.pointer_size, context_.little_endian, context_.int_size), stack_args);
}

void ExpressionEvaluator::evaluate(const fd::Expression& expression, std::span<const std::int64_t> stack_args) {
  for (const std::int64_t v : stack_args) push(v);
  expression_ = expression;
  index_ = 0;
  int steps = 0;
  while (index_ < static_cast<int>(expression_.instructions.size())) {
    if (steps >= max_steps_) throw fd::ExpressionError("Excessive expression run length, terminating after " + std::to_string(steps) + " operations");
    try {
      step(expression_.instructions[static_cast<std::size_t>(index_)]);
      ++index_;
      ++steps;
    } catch (fd::ExpressionError& e) {
      if (!e.expression) {
        e.expression = expression_;
        e.instruction = index_;
      }
      throw;
    }
  }
}

void ExpressionEvaluator::step(const fd::ExpressionInstruction& instr) {
  const OpCode op = instr.op;
  const auto operand = [&](std::size_t i) { return i < instr.operands.size() ? instr.operands[i] : 0; };
  const auto offset_varnode = [&](const Varnode& base, std::int64_t offset) {
    // Address.add, within the space as Address holds its offsets.
    Varnode out = base;
    out.offset = base.space != nullptr ? base.space->normal_offset(base.offset + static_cast<std::uint64_t>(offset)) : base.offset + static_cast<std::uint64_t>(offset);
    out.size = 0;
    return out;
  };
  if (in(op, OpCode::DW_OP_lit0, OpCode::DW_OP_lit31)) {
    push(std::int64_t{code(op) - code(OpCode::DW_OP_lit0)});
    return;
  }
  if (in(op, OpCode::DW_OP_breg0, OpCode::DW_OP_breg31)) {
    const program::Register* r = reg(code(op) - code(OpCode::DW_OP_breg0));
    const StackValue value = reader_(register_varnode(*r));
    if (const auto* vn = std::get_if<Varnode>(&value); vn != nullptr && (vn->is_stack() || vn->is_constant())) {
      push(StackValue(offset_varnode(*vn, operand(0))));
    } else if (const auto* s = std::get_if<Scalar>(&value)) {
      push(wrap_add(s->value(), operand(0)));
    } else {
      throw fd::ExpressionError("Unable to deref register value " + std::get<Varnode>(value).text());
    }
    return;
  }
  if (in(op, OpCode::DW_OP_reg0, OpCode::DW_OP_reg31)) {
    // The register's value, through the reader (DW_OP_regx pushes the register itself).
    push(reader_(register_varnode(*reg(code(op) - code(OpCode::DW_OP_reg0)))));
    return;
  }
  const auto two = [&]() {
    const Scalar first = pop_scalar();
    const Scalar second = pop_scalar();
    return std::pair{first, second};
  };
  switch (op) {
    case OpCode::DW_OP_addr: {
      const program::Address a = context_.data_address(operand(0));
      push(StackValue(Varnode{a.space, a.offset, 0}));
      break;
    }
    case OpCode::DW_OP_const1u:
    case OpCode::DW_OP_const2u:
    case OpCode::DW_OP_const4u:
    case OpCode::DW_OP_const8u:
    case OpCode::DW_OP_const1s:
    case OpCode::DW_OP_const2s:
    case OpCode::DW_OP_const4s:
    case OpCode::DW_OP_const8s:
    case OpCode::DW_OP_constu:
    case OpCode::DW_OP_consts: push(operand(0)); break;
    case OpCode::DW_OP_regx: push(StackValue(register_varnode(*reg(static_cast<int>(operand(0)))))); break;
    case OpCode::DW_OP_fbreg: {
      if (!frame_base_) throw fd::ExpressionError("Frame base has not been set, DW_OP_fbreg can not be evaluated");
      push(StackValue(offset_varnode(*frame_base_, operand(0))));
      break;
    }
    case OpCode::DW_OP_dup: push(StackValue(peek())); break;
    case OpCode::DW_OP_drop: (void)pop(); break;
    case OpCode::DW_OP_pick: {
      const auto index = static_cast<std::int32_t>(operand(0));
      if (index >= static_cast<std::int32_t>(stack_.size())) throw fd::ExpressionError("Invalid index for DW_OP_pick: " + std::to_string(index));
      push(StackValue(stack_[stack_.size() - static_cast<std::size_t>(index) - 1]));
      break;
    }
    case OpCode::DW_OP_over: {
      if (stack_.size() < 2) throw fd::ExpressionError("Not enough items on stack[size=" + std::to_string(stack_.size()) + "] for DW_OP_over");
      push(StackValue(stack_[stack_.size() - 2]));
      break;
    }
    case OpCode::DW_OP_swap: {
      StackValue first = pop(), second = pop();
      push(std::move(first));
      push(std::move(second));
      break;
    }
    case OpCode::DW_OP_rot: {
      StackValue first = pop(), second = pop(), third = pop();
      push(std::move(first));
      push(std::move(third));
      push(std::move(second));
      break;
    }
    case OpCode::DW_OP_deref: {
      if (index_ == static_cast<int>(expression_.instructions.size()) - 1) throw TerminalDerefError(instr, pop_varnode());
      throw UnsupportedOpError(instr);
    }
    case OpCode::DW_OP_call_frame_cfa: {
      if (!mappings_->call_frame_cfa) throw fd::ExpressionError("CFA not specified in DWARF register mappings for this arch");
      push(StackValue(stack_varnode(*mappings_->call_frame_cfa, 0)));
      break;
    }
    case OpCode::DW_OP_abs: {
      const Scalar v = pop_scalar();
      const std::int64_t s = v.signed_value();
      push(StackValue(Scalar(v.bits, s == std::numeric_limits<std::int64_t>::min() ? s : (s < 0 ? -s : s))));
      break;
    }
    case OpCode::DW_OP_and: {
      const auto [first, second] = two();
      push(StackValue(Scalar(std::max(first.bits, second.bits), first.unsigned_value() & second.unsigned_value())));
      break;
    }
    case OpCode::DW_OP_div:
    case OpCode::DW_OP_mod: {
      const auto [first, second] = two();
      if (first.value() == 0) throw fd::ExpressionError("Divide by zero");
      const std::int64_t v = op == OpCode::DW_OP_div ? java_div(second.value(), first.value()) : java_rem(second.value(), first.value());
      push(StackValue(Scalar(second.bits, v)));
      break;
    }
    case OpCode::DW_OP_minus: {
      const auto [first, second] = two();
      push(StackValue(Scalar(std::max(first.bits, second.bits), wrap_sub(second.value(), first.value()))));
      break;
    }
    case OpCode::DW_OP_mul: {
      const auto [first, second] = two();
      push(StackValue(Scalar(std::max(first.bits, second.bits), wrap_mul(second.value(), first.value()))));
      break;
    }
    case OpCode::DW_OP_neg: {
      const Scalar v = pop_scalar();
      push(StackValue(Scalar(v.bits, wrap_sub(0, v.signed_value()))));
      break;
    }
    case OpCode::DW_OP_not: {
      const Scalar v = pop_scalar();
      push(StackValue(Scalar(v.bits, ~v.value())));
      break;
    }
    case OpCode::DW_OP_or:
    case OpCode::DW_OP_xor:
    case OpCode::DW_OP_plus: {
      const auto [first, second] = two();
      const std::int64_t v = op == OpCode::DW_OP_or    ? (second.value() | first.value())
                             : op == OpCode::DW_OP_xor ? (second.value() ^ first.value())
                                                       : wrap_add(second.value(), first.value());
      push(StackValue(Scalar(std::max(first.bits, second.bits), v)));
      break;
    }
    case OpCode::DW_OP_plus_uconst: {
      const Scalar v = pop_scalar();
      push(StackValue(Scalar(v.bits, wrap_add(v.value(), operand(0)))));
      break;
    }
    case OpCode::DW_OP_shl:
    case OpCode::DW_OP_shr:
    case OpCode::DW_OP_shra: {
      // Java's shifts take the count's low six bits.
      const auto [first, second] = two();
      const auto count = static_cast<unsigned>(first.value() & 63);
      const std::int64_t v = op == OpCode::DW_OP_shl   ? static_cast<std::int64_t>(static_cast<std::uint64_t>(second.value()) << count)
                             : op == OpCode::DW_OP_shr ? static_cast<std::int64_t>(static_cast<std::uint64_t>(second.value()) >> count)
                                                       : second.value() >> count;
      push(StackValue(Scalar(second.bits, v)));
      break;
    }
    case OpCode::DW_OP_le:
    case OpCode::DW_OP_ge:
    case OpCode::DW_OP_lt:
    case OpCode::DW_OP_gt:
    case OpCode::DW_OP_ne: {
      const auto [first, second] = two();
      const std::int64_t a = second.signed_value(), b = first.signed_value();
      push(op == OpCode::DW_OP_le ? a <= b : op == OpCode::DW_OP_ge ? a >= b : op == OpCode::DW_OP_lt ? a < b : op == OpCode::DW_OP_gt ? a > b : a != b);
      break;
    }
    case OpCode::DW_OP_eq: {
      const auto [first, second] = two();
      push(second.value() == first.value());
      break;
    }
    case OpCode::DW_OP_skip:
    case OpCode::DW_OP_bra: {
      const std::int64_t dest = operand(0) + instr.offset;
      if (op == OpCode::DW_OP_bra && pop_scalar().value() == 0) break;
      const int target = expression_.find_by_offset(dest);
      if (target == -1) throw fd::ExpressionError(std::string(op == OpCode::DW_OP_skip ? "Invalid skip offset " : "Invalid bra offset ") + std::to_string(dest));
      index_ = target - 1;  // one before: the loop moves on to it
      break;
    }
    case OpCode::DW_OP_nop: break;
    case OpCode::DW_OP_addrx:
    case OpCode::DW_OP_constx: {
      try {
        push(static_cast<std::int64_t>(context_.address_of_index(operand(0))));
      } catch (const geryon::formats::IoError&) {
        throw fd::ExpressionError("Invalid indirect address index: " + std::to_string(operand(0)));
      }
      break;
    }
    default: throw UnsupportedOpError(instr);  // DW_OP_stack_value too
  }
}

}  // namespace geryon::analysis::dwarf
