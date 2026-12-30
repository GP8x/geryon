// DWARFExpression, DWARFExpressionInstruction and DWARFExpressionOpCode: decoding expressions.

#include "geryon/formats/dwarf/expression.hh"

#include <cstdio>
#include <unordered_map>

#include "dwarf_tables.hh"
#include "geryon/formats/bytes.hh"

namespace geryon::formats::dwarf {

namespace {

const std::unordered_map<int, const tables::OpCodeEntry*>& opcodes() {
  // parse binary-searches the declaration order, which is sorted and without repeats, so a
  // lookup finds what it finds.
  static const auto kMap = [] {
    std::unordered_map<int, const tables::OpCodeEntry*> out;
    for (std::size_t i = 0; i < tables::kOpCodeCount; ++i) out[static_cast<int>(tables::kOpCodes[i].op)] = &tables::kOpCodes[i];
    return out;
  }();
  return kMap;
}

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// NumericUtilities.convertBytesToString(bytes, delimiter).
std::string bytes_text(const std::vector<std::uint8_t>& bytes, std::string_view delimiter) {
  std::string out;
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    char buf[4];
    std::snprintf(buf, sizeof buf, "%02x", bytes[i]);
    if (i != 0) out += delimiter;
    out += buf;
  }
  return out;
}

std::vector<std::uint8_t> next_blob(BinaryReader& r, std::int64_t n) {
  // readNextByteArray((int) n).
  const auto length = static_cast<std::int32_t>(n);
  if (length < 0) throw IoError("Invalid blob length " + std::to_string(length));
  std::vector<std::uint8_t> out;
  for (const std::byte b : r.next_bytes(static_cast<std::uint64_t>(length))) out.push_back(static_cast<std::uint8_t>(b));
  return out;
}

std::int64_t next_operand(Operand type, BinaryReader& r, int address_size, int int_size) {
  switch (type) {
    case Operand::ADDR: return static_cast<std::int64_t>(r.next_value(address_size));
    case Operand::S_BYTE: return r.next_s8();
    case Operand::S_SHORT: return r.next_s16();
    case Operand::S_INT: return r.next_s32();
    case Operand::S_LONG:
    case Operand::U_LONG: return r.next_s64();  // there's no mask for an unsigned long
    case Operand::U_BYTE: return r.next_u8();
    case Operand::U_SHORT: return r.next_u16();
    case Operand::U_INT: return r.next_u32();
    case Operand::S_LEB128: return r.next_leb128(true);
    case Operand::U_LEB128: return r.next_leb128(false);
    case Operand::DWARF_INT: return static_cast<std::int64_t>(r.next_value(int_size));
    case Operand::SIZED_BLOB: break;
  }
  throw IoError("Can't read SIZED_BLOB as a Long value");
}

ExpressionInstruction read_instruction(BinaryReader& r, int address_size, int int_size) {
  ExpressionInstruction out;
  out.offset = static_cast<int>(r.index());
  const int code = r.next_u8();
  const auto op = opcode_of(code);
  if (!op) {
    // The rest, from the opcode on, as an unknown opcode's blob.
    r.set_index(static_cast<std::uint64_t>(out.offset));
    out.types = {Operand::SIZED_BLOB};
    out.blob = next_blob(r, static_cast<std::int64_t>(r.length() - r.index()));
    return out;
  }
  out.op = *op;
  const auto types = operand_types(*op);
  out.types.assign(types.begin(), types.end());
  out.operands.assign(types.size(), 0);
  for (std::size_t i = 0; i < types.size(); ++i) {
    if (types[i] == Operand::SIZED_BLOB) {
      out.blob = next_blob(r, out.operands[i - 1]);
    } else {
      out.operands[i] = next_operand(types[i], r, address_size, int_size);
    }
  }
  return out;
}

}  // namespace

std::optional<OpCode> opcode_of(int opcode) {
  const auto it = opcodes().find(opcode);
  if (it == opcodes().end()) return std::nullopt;
  return it->second->op;
}

std::string_view opcode_name(OpCode op) { return opcodes().at(static_cast<int>(op))->name; }

std::span<const Operand> operand_types(OpCode op) {
  const tables::OpCodeEntry* e = opcodes().at(static_cast<int>(op));
  return {e->types, static_cast<std::size_t>(e->count)};
}

std::string ExpressionInstruction::operand_text(std::size_t i) const {
  const std::int64_t v = i < operands.size() ? operands[i] : 0;
  switch (types[i]) {
    case Operand::ADDR: return hex(static_cast<std::uint64_t>(v));
    case Operand::S_BYTE:
    case Operand::S_SHORT:
    case Operand::S_INT:
    case Operand::S_LONG:
    case Operand::S_LEB128: return (v > 0 ? "+" : "") + std::to_string(v);
    case Operand::SIZED_BLOB: return bytes_text(blob.value_or(std::vector<std::uint8_t>{}), " ");
    default: return std::to_string(static_cast<std::uint64_t>(v));
  }
}

int Expression::find_by_offset(std::int64_t offset) const {
  for (std::size_t i = 0; i < instructions.size(); ++i) {
    if (instructions[i].offset == offset) return static_cast<int>(i);
  }
  return -1;
}

std::string Expression::text(int caret, bool newlines, bool offsets, const std::function<std::optional<std::string>(int)>& register_name) const {
  std::string out;
  for (std::size_t i = 0; i < instructions.size(); ++i) {
    const ExpressionInstruction& instr = instructions[i];
    if (i != 0) out += newlines ? "\n" : "; ";
    if (offsets) {
      char buf[32];
      std::snprintf(buf, sizeof buf, "%3d [%03x]: ", static_cast<int>(i), static_cast<unsigned>(instr.offset));
      out += buf;
    }
    if (caret == static_cast<int>(i)) out += " ==> [";
    out += opcode_name(instr.op);
    // DWARFExpressionOpCode.toString(regMapping).
    const int code = static_cast<int>(instr.op);
    int reg = -1;
    if (code >= static_cast<int>(OpCode::DW_OP_reg0) && code <= static_cast<int>(OpCode::DW_OP_reg31)) reg = code - static_cast<int>(OpCode::DW_OP_reg0);
    if (code >= static_cast<int>(OpCode::DW_OP_breg0) && code <= static_cast<int>(OpCode::DW_OP_breg31)) reg = code - static_cast<int>(OpCode::DW_OP_breg0);
    if (reg >= 0 && register_name) {
      if (auto name = register_name(reg)) out += "(" + *name + ")";
    }
    for (std::size_t j = 0; j < instr.types.size(); ++j) {
      if (j == 0) out += ':';
      out += ' ';
      out += instr.operand_text(j);
    }
    if (caret == static_cast<int>(i)) out += " ] <==";
    if (instr.op == OpCode::DW_OP_bra || instr.op == OpCode::DW_OP_skip) {
      std::int64_t dest = instr.offset;
      if (!instr.types.empty()) dest += instr.operands[0];
      char buf[64];
      std::snprintf(buf, sizeof buf, " /* dest index: %d, offset: %03x */", find_by_offset(dest), static_cast<unsigned>(static_cast<std::int32_t>(dest)));
      out += buf;
    }
  }
  return out;
}

ExpressionError::ExpressionError(std::string message, std::optional<Expression> expr, int instr)
    : std::runtime_error(message), base(std::move(message)), expression(std::move(expr)), instruction(instr) {}

std::string ExpressionError::message() const { return base + (expression ? "\n" + expression->text(instruction, false, false) : ""); }

Expression read_expression(std::span<const std::uint8_t> bytes, int address_size, bool little_endian, int int_size) {
  std::vector<std::byte> copy;
  for (const std::uint8_t b : bytes) copy.push_back(static_cast<std::byte>(b));
  const ByteProvider provider = ByteProvider::from_bytes(std::move(copy), "expression");
  BinaryReader r(provider, little_endian);
  Expression out;
  try {
    while (r.valid_index(r.index())) {
      out.instructions.push_back(read_instruction(r, address_size, int_size));
      if (out.instructions.back().op == OpCode::DW_OP_unknown_opcode) throw IoError("Unknown DWARF opcode(s) encountered");
    }
    return out;
  } catch (const IoError&) {
    throw ExpressionError("Error reading DWARF expression, partial expression is: ", out, -1);
  }
}

}  // namespace geryon::formats::dwarf
