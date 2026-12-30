#include "geryon/compare/function_diff.hh"

#include <map>
#include <memory>
#include <span>
#include <string>

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"

namespace geryon::compare {

namespace {

using program::Address;
using program::OpObject;

/// The function's instructions in address order, as its body holds them.
std::vector<Address> instructions_of(listing::ListingModel& m, const program::Function& f) {
  std::vector<Address> out;
  program::InstructionReader& reader = m.instruction_reader();
  for (const auto& [first, last] : f.body) {
    for (Address cur = first; cur <= last;) {
      const program::InstructionReader::Stored* s = reader.find(cur);
      std::uint64_t step = 1;
      if (s != nullptr) {
        out.push_back(cur);
        step = static_cast<std::uint64_t>(std::max(m.instruction_length(cur), 1));
      }
      if (cur.offset + step <= cur.offset || cur.offset + step > last.offset) break;
      cur.offset += step;
    }
  }
  return out;
}

/// Address.equals across programs: the space by name, and the offset.
bool same_address(const Address& a, const Address& b) {
  if (a.offset != b.offset) return false;
  if (a.space == b.space) return true;
  return a.space != nullptr && b.space != nullptr && a.space->name == b.space->name;
}

/// getOpObjects(i): the operand's registers, scalars and addresses (not its punctuation).
std::vector<const OpObject*> op_objects(const program::Instruction& in, std::size_t i) {
  std::vector<const OpObject*> out;
  if (i >= in.operands.size()) return out;
  for (const OpObject& o : in.operands[i]) {
    if (o.kind == OpObject::Kind::Register || o.kind == OpObject::Kind::Scalar || o.kind == OpObject::Kind::Address) out.push_back(&o);
  }
  return out;
}

/// ListingDiff.opObjectsDiffer.
bool objects_differ(const std::vector<const OpObject*>& x, const std::vector<const OpObject*>& y, const DiffOptions& o) {
  if (x.size() != y.size()) return true;
  for (std::size_t i = 0; i < x.size(); ++i) {
    const OpObject& a = *x[i];
    const OpObject& b = *y[i];
    if (a.kind == OpObject::Kind::Scalar && b.kind == OpObject::Kind::Scalar) {
      if (a.scalar.bits == b.scalar.bits && a.scalar.value == b.scalar.value && a.scalar.is_signed == b.scalar.is_signed) continue;
      if (o.ignore_constants) continue;
      return true;
    }
    if (a.kind == OpObject::Kind::Address && b.kind == OpObject::Kind::Address) {
      if (same_address(a.address, b.address) || o.ignore_constants) continue;
      return true;
    }
    if (a.kind == OpObject::Kind::Register && b.kind == OpObject::Kind::Register) {
      if (a.reg == nullptr || b.reg == nullptr) {
        if (a.reg != b.reg) return true;
        continue;
      }
      if (a.reg->bit_length != b.reg->bit_length) return true;
      if (!o.ignore_registers && a.reg->name != b.reg->name) return true;
      continue;
    }
    return true;
  }
  return false;
}

/// ListingDiff.equivalentCodeUnits for two instructions.
bool equivalent(const program::Instruction& a, const program::Instruction& b, const DiffOptions& o) {
  if (a.mnemonic != b.mnemonic) return false;
  if (a.operands.size() != b.operands.size()) return false;
  for (std::size_t i = 0; i < a.operands.size(); ++i) {
    if (objects_differ(op_objects(a, i), op_objects(b, i), o)) return false;
  }
  return true;
}

std::vector<std::byte> bytes_at(const listing::ListingModel& m, Address a, int length) {
  std::vector<std::byte> out(static_cast<std::size_t>(std::max(length, 0)));
  if (!out.empty() && !m.program().read(a, out)) out.clear();
  return out;
}

}  // namespace

double FunctionDiff::similarity() const {
  const int total = correlation.total_a + correlation.total_b;
  return total == 0 ? 1.0 : static_cast<double>(correlation.matched_a + correlation.matched_b) / total;
}

Result<FunctionDiff> diff_functions(const Side& a, const Side& b, const DiffOptions& options, const std::function<bool()>& stop) {
  auto c = correlate(a, b, stop);
  if (!c) return std::unexpected(c.error());
  FunctionDiff out;
  out.correlation = std::move(*c);
  const std::vector<Address> as = instructions_of(*a.model, *a.function);
  const std::vector<Address> bs = instructions_of(*b.model, *b.function);
  std::map<Address, std::size_t> b_position;
  for (std::size_t i = 0; i < bs.size(); ++i) b_position[bs[i]] = i;
  program::InstructionReader& ra = a.model->instruction_reader();
  program::InstructionReader& rb = b.model->instruction_reader();
  const auto only_b = [&](std::size_t from, std::size_t to) {
    for (std::size_t i = from; i < to; ++i) {
      if (out.correlation.b_to_a.contains(bs[i])) continue;  // its partner's row has it
      out.rows.push_back({std::nullopt, bs[i], DiffRow::Status::OnlyB, false});
      ++out.only_b;
    }
  };
  std::size_t next_b = 0;
  for (const Address& x : as) {
    const auto partner = out.correlation.a_to_b.find(x);
    if (partner == out.correlation.a_to_b.end()) {
      out.rows.push_back({x, std::nullopt, DiffRow::Status::OnlyA, false});
      ++out.only_a;
      continue;
    }
    const Address y = partner->second;
    if (const auto pos = b_position.find(y); pos != b_position.end() && pos->second >= next_b) {
      only_b(next_b, pos->second);
      next_b = pos->second + 1;
    }
    DiffRow row{x, y, DiffRow::Status::Same, false};
    const program::InstructionReader::Stored* sx = ra.find(x);
    const program::InstructionReader::Stored* sy = rb.find(y);
    if (sx != nullptr && sy != nullptr) {
      auto ix = ra.view(*sx);
      auto iy = rb.view(*sy);
      if (ix && iy) {
        if (!equivalent(**ix, **iy, options)) row.status = DiffRow::Status::Changed;
        if (!options.ignore_bytes) row.bytes_differ = bytes_at(*a.model, x, (*ix)->length) != bytes_at(*b.model, y, (*iy)->length);
      }
    }
    if (row.status == DiffRow::Status::Changed) {
      ++out.changed;
    } else {
      ++out.same;
    }
    out.rows.push_back(row);
  }
  only_b(next_b, bs.size());
  return out;
}

}  // namespace geryon::compare
