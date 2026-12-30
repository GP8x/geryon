#include "geryon/analysis/pseudo.hh"

#include <algorithm>
#include <cstring>

#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;
using program::FlowTypeInfo;

namespace {

constexpr int kMaxRepeatBytes = 4;  // MAX_REPEAT_BYTES_LIMIT
constexpr int kReturnOp = 10;       // PcodeOp.RETURN
constexpr int kBranchInd = 6, kCallInd = 8;
constexpr std::string_view kLowBitMode = "LowBitCodeMode";

std::optional<Address> next_target(const AddressSet& body, std::vector<Address>& untried) {
  for (auto it = untried.begin(); it != untried.end(); ++it) {
    if (!body.contains(*it)) {
      const Address target = *it;
      untried.erase(it);
      return target;
    }
  }
  return std::nullopt;
}

bool has(const std::vector<Address>& list, Address a) { return std::ranges::find(list, a) != list.end(); }

}  // namespace

AddressSet execute_set(const program::Program& program) {
  AddressSet out;
  for (const program::MemoryBlock& b : program.blocks()) {
    if ((b.flags & program::MemoryBlock::Execute) != 0) out.add(b.start, b.end());
  }
  return out;
}

PseudoContext::PseudoContext(const listing::ListingModel& model)
    : flow_(model.program(), const_cast<listing::ListingModel&>(model).instruction_reader().context_register(), model.register_context()) {}

void PseudoContext::set_value(const program::Register& reg, Address at, std::uint64_t value) {
  flow_.set_future(at, program::context_value(reg, *flow_.context_register(), value), true);
}

PseudoDisassembler::PseudoDisassembler(listing::ListingModel& model)
    : model_(model), program_(model.program()), reader_(model.instruction_reader()), dis_(program_, reader_, model.register_context()), execute_(execute_set(program_)) {
  dis_.set_repeat_limit(kMaxRepeatBytes);
  pointer_size_ = program_.pointer_size();
}

bool PseudoDisassembler::has_low_bit_mode(const program::Program& program) { return program.registers().find(kLowBitMode) != nullptr; }

Address PseudoDisassembler::normalized(const program::Program& program, Address at) {
  if (!at.space->is_memory() || !has_low_bit_mode(program) || (at.offset & 1) == 0) return at;
  return {at.space, at.offset & ~std::uint64_t{1}};
}

Address PseudoDisassembler::set_target_context(const program::Program& program, PseudoContext& context, Address at) {
  if (!at.space->is_memory() || (at.offset & 1) == 0) return at;
  const program::Register* mode = program.registers().find(kLowBitMode);
  if (mode == nullptr) return at;
  const Address aligned{at.space, at.offset & ~std::uint64_t{1}};
  context.set_value(*mode, aligned, 1);
  return aligned;
}

std::optional<program::ContextValue> PseudoDisassembler::start_context(Address at, PseudoContext& context) {
  if (reader_.context_register() == nullptr) return std::nullopt;
  context.flow().flow_to(at, true);
  return context.flow().current();
}

const PseudoDisassembler::Instruction* PseudoDisassembler::read(Address at, const std::optional<program::ContextValue>& entry, int limit, bool force) {
  if (!force && have_block_) {
    if (const Instruction* in = dis_.instruction_at(at)) return in;
    if (dis_.conflict() == at) return nullptr;
    have_block_ = false;
  }
  if (force) dis_.reset();  // resetDisassemblerContext: the flow and the temporary context both
  const int alignment = reader_.alignment();
  if (alignment > 1 && at.offset % static_cast<std::uint64_t>(alignment) != 0) return nullptr;
  dis_.disassemble_block(at, entry, limit);
  have_block_ = true;
  return dis_.instruction_at(at);
}

const PseudoDisassembler::Instruction* PseudoDisassembler::disassemble(Address at) {
  PseudoContext context(model_);
  return disassemble(at, context);
}

const PseudoDisassembler::Instruction* PseudoDisassembler::disassemble(Address at, PseudoContext& context) {
  at = set_target_context(program_, context, at);
  return read(at, start_context(at, context), 1, true);
}

bool PseudoDisassembler::is_valid_subroutine(Address entry, bool allow_existing, bool must_terminate) {
  PseudoContext context(model_);
  return check_valid_subroutine(entry, context, allow_existing, must_terminate);
}

AddressSet PseudoDisassembler::follow_sub_flows(Address entry, int max_instructions, const FlowProcessor& processor) {
  PseudoContext context(model_);
  return follow_sub_flows(entry, context, max_instructions, processor);
}

AddressSet PseudoDisassembler::follow_sub_flows(Address entry, PseudoContext& context, int max_instructions, const FlowProcessor& processor) {
  AddressSet body;
  std::optional<Address> target = entry;
  entry = set_target_context(program_, context, entry);
  const std::optional<program::ContextValue> entry_context = start_context(entry, context);
  std::vector<Address> targets, untried;
  // An entry point starting with a pointer's worth of zero isn't one.
  const std::vector<std::uint8_t> head = model_.bytes(entry, pointer_size_);
  if (static_cast<int>(head.size()) == pointer_size_ && std::ranges::all_of(head, [](std::uint8_t b) { return b == 0; })) return body;
  if (head.empty() && !program_.block_at(entry)) return body;
  for (int i = 0; target && i < max_instructions; ++i) {
    const Instruction* in = read(*target, entry_context, max_instructions_, false);
    if (!processor.process(in)) return body;
    if (in == nullptr) {
      // UnknownInstructionException goes round to process(null) and out, for what the block knew
      // was bad; what was only out of reach moves on.
      target = next_target(body, untried);
      continue;
    }
    std::optional<Address> next;
    const Address first = in->parsed->instruction.address;
    body.add(first, Address{first.space, first.offset + static_cast<std::uint64_t>(in->length) - 1});
    if (!processor.follow_flows(*in)) {
      target = next_target(body, untried);
      continue;
    }
    const FlowTypeInfo flow = program::flow_type_info(in->parsed->instruction.proto_flow);
    if (flow.fall) {
      next = Address{first.space, first.offset + static_cast<std::uint64_t>(in->fall_offset)};
    } else {
      const Address after{first.space, first.offset + static_cast<std::uint64_t>(in->length)};
      if (has(targets, after)) {
        next = after;
      } else if (flow.jump) {
        for (const Address& a : in->parsed->flows) {
          if (!body.contains(a)) {
            next = a;
            break;
          }
        }
      }
      if (!next) next = next_target(body, untried);
    }
    if (flow.jump) {
      for (const Address& a : in->parsed->flows) {
        targets.push_back(a);
        untried.push_back(a);
      }
    }
    target = next;
  }
  return body;
}

bool PseudoDisassembler::check_valid_subroutine(Address entry, PseudoContext& context, bool allow_existing, bool must_terminate, bool contiguous) {
  AddressSet contiguous_set;
  last_check_count_ = 0;
  if (!entry.space->is_memory()) return false;
  AddressSet body, starts;
  entry = set_target_context(program_, context, entry);
  const std::optional<program::ContextValue> entry_context = start_context(entry, context);
  std::optional<Address> target = entry;
  std::vector<Address> targets, untried;
  bool terminated = false, called_valid = false;
  // An entry point starting with zeros isn't one.
  const std::vector<std::uint8_t> head = model_.bytes(entry, 8);
  if (head.size() < 8 || std::ranges::all_of(head, [](std::uint8_t b) { return b == 0; })) return false;
  for (int i = 0; target && i < max_instructions_; ++i) {
    const Instruction* in = read(*target, entry_context, max_instructions_, false);
    // Java's quirk: pseudoDisassemble never gives null (what it can't read, the uninitialized
    // EXTERNAL block's "Unable to disassemble EXTERNAL block location" among it, is an
    // UnknownInstructionException, and the subroutine isn't valid), so its check that lets a jump
    // into that block through never runs. A tail jump to an external isn't a valid subroutine.
    if (in == nullptr) return false;
    const Address first = *target;
    Address last{first.space, first.offset + static_cast<std::uint64_t>(in->length) - 1};
    if (contiguous_set.empty() || !contiguous || (contiguous_set.ranges().front().last.offset + 1 == first.offset && contiguous_set.ranges().front().last.space == first.space)) {
      contiguous_set.add(first, last);
      ++last_check_count_;
    }
    if (dis_.conflict()) return false;
    std::optional<Address> next;
    body.add(first, last);
    starts.add(first);
    // Its delay slots have to read.
    Address cursor = last;
    for (int slot = 0; slot < in->delay_depth; ++slot) {
      if (cursor.offset == cursor.space->max_offset()) return false;
      const Address at{cursor.space, cursor.offset + 1};
      const Instruction* delay = read(at, entry_context, max_instructions_, false);
      if (delay == nullptr) return false;
      last = {at.space, at.offset + static_cast<std::uint64_t>(delay->length) - 1};
      body.add(at, last);
      starts.add(at);
      cursor = last;
    }
    in = dis_.instruction_at(first);
    if (in == nullptr) return false;
    const std::string& flow_name = in->parsed->instruction.proto_flow;
    const FlowTypeInfo flow = program::flow_type_info(flow_name);
    if (flow.terminal) terminated = terminated || really_returns(*in);
    std::optional<Address> fall;
    if (flow.fall) {
      if (non_returning(*in, flow)) {
        target = next_target(body, untried);
        continue;
      }
      next = Address{first.space, first.offset + static_cast<std::uint64_t>(in->fall_offset)};
      fall = next;
    } else {
      const std::optional<Address> after = last.offset == last.space->max_offset() ? std::nullopt : std::optional(Address{last.space, last.offset + 1});
      if (after && has(targets, *after)) {
        next = after;
      } else if (flow.jump) {
        for (const Address& a : in->parsed->flows) {
          if (!body.contains(a)) {
            next = a;
            break;
          }
        }
      }
      if (!next) next = next_target(body, untried);
    }
    if (flow.jump) {
      const std::vector<Address>& flows = in->parsed->flows;
      if (!flows.empty()) {
        for (const Address& a : flows) {
          // A jump to where it falls anyway isn't code, delay slots aside.
          if (fall && a == *fall && in->parsed->instruction.delay_slot_bytes == 0) return false;
          if (model_.function_at(a) != nullptr) {
            called_valid = true;
            next = next_target(body, untried);
            continue;
          }
          targets.push_back(a);
          untried.push_back(a);
        }
      } else if (flow.computed) {
        terminated = true;
      }
    }
    if (flow.call || (flow.jump && flow.computed)) {
      std::vector<Address> flows = in->parsed->flows;
      if (flows.empty()) {
        const auto refs = model_.references().from().find(first);
        if (refs != model_.references().from().end() && !refs->second.empty()) flows.push_back(refs->second.front().to);
      }
      for (const Address& a : flows) {
        if (const program::Symbol* primary = model_.primary_symbol(a); primary != nullptr && primary->type == model_.symbols().function_type) called_valid = true;
        if (respect_execute_ && !execute_.empty() && !execute_.contains(a) && a.space->type != program::SpaceType::External) {
          // Flowing into memory that can be read but not run is bad.
          const program::MemoryBlock* block = program_.block_at(a);
          if (block != nullptr && (block->flags & program::MemoryBlock::Read) != 0 && block->name != "EXTERNAL") return false;
        }
      }
    }
    target = next;
  }
  // What's left on the list has to start instructions in the body; with a limit, what was never
  // followed doesn't count.
  for (auto it = targets.begin(); it != targets.end();) {
    if (body.contains(*it)) {
      if (!starts.contains(*it)) return false;
      it = targets.erase(it);
    } else if (max_instructions_ > 0) {
      it = targets.erase(it);
    } else {
      ++it;
    }
  }
  if (targets.empty() && (terminated || !must_terminate || called_valid)) return check_body(entry, body, starts, allow_existing, called_valid);
  return false;
}

bool PseudoDisassembler::non_returning(const Instruction& in, const FlowTypeInfo& flow) {
  if (!flow.call) return false;
  const program::Function* function = nullptr;
  const program::Instruction& parsed = in.parsed->instruction;
  if (!in.parsed->flows.empty()) {
    function = model_.function_at(in.parsed->flows.front());
  } else if (flow.computed && !flow.conditional) {
    // getOperandRefType's INDIRECTION, then getReferencedFunction.
    auto ops = reader_.parsed_pcode(parsed.address, in.context);
    if (!ops) return false;
    for (std::size_t op = 0; op < parsed.op_address.size(); ++op) {
      const auto& address = parsed.op_address[op];
      if (!address) continue;
      const bool indirect = std::ranges::any_of(*ops, [&](const lang::PcodeOpData& pcode) {
        if ((pcode.code != kBranchInd && pcode.code != kCallInd && pcode.code != kReturnOp) || pcode.inputs.empty()) return false;
        return pcode.inputs[0].offset == address->offset && pcode.inputs[0].space == address->space->name;
      });
      if (indirect) {
        if (const program::Function* f = model_.referenced_function(*address)) function = f;
      }
    }
  }
  return function != nullptr && model_.functions().resolved(*function).noreturn();
}

bool PseudoDisassembler::really_returns(const Instruction& in) {
  auto ops = reader_.parsed_pcode(in.parsed->instruction.address, in.context);
  return ops && std::ranges::any_of(*ops, [](const lang::PcodeOpData& op) { return op.code == kReturnOp; });
}

bool PseudoDisassembler::any_referenced(const AddressSet& set, Address entry, bool only_entry_allowed) const {
  const bool low_bit = has_low_bit_mode(program_);
  const auto& to = model_.references().to();
  for (const AddressSet::Range& r : set.ranges()) {
    for (auto it = to.lower_bound(r.first); it != to.end() && it->first <= r.last; ++it) {
      if (!only_entry_allowed) return true;
      if (it->first == entry) continue;
      if (low_bit && it->first.space == entry.space && it->first.offset == entry.offset + 1) continue;
      return true;
    }
  }
  return false;
}

bool PseudoDisassembler::check_body(Address entry, const AddressSet& body, const AddressSet& starts, bool allow_existing, bool called_valid) {
  // It stays in memory that can run.
  if (respect_execute_ && !execute_.empty()) {
    AddressSet outside = body;
    outside.remove(execute_);
    if (!outside.empty()) return false;
  }
  bool any_data = false, any_code = false;
  for (const AddressSet::Range& r : body.ranges()) {
    for (const listing::ListingModel::DefinedUnit& u : model_.defined_units(r.first, r.last)) (u.instruction ? any_code : any_data) = true;
  }
  if (any_data) return false;
  AddressSet strictly = body;
  strictly.remove(starts);
  if (has_low_bit_mode(program_)) strictly.remove(entry, Address{entry.space, entry.offset + 1});
  if (any_referenced(strictly, entry, false)) return false;  // no offcut references
  if (allow_existing) return true;
  if (any_code) return false;
  // Not one instruction.
  if (!called_valid && starts.first() == starts.last()) return false;
  // Nothing inside is referred to but the entry.
  return !any_referenced(body, entry, true);
}

}  // namespace geryon::analysis
