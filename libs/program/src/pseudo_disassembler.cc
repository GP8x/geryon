#include "geryon/program/pseudo_disassembler.hh"

#include <algorithm>

#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"

namespace geryon::program {

namespace {

constexpr int kBlockLimit = 64;

bool readable(const Program& program, Address a) {
  const MemoryBlock* block = program.block_at(a);
  return block != nullptr && block->initialized();
}

}  // namespace

PseudoDisassembler::PseudoDisassembler(const Program& program, InstructionReader& reader, const ProgramContext& context)
    : program_(program), reader_(reader), flow_(program, reader.context_register(), context), has_context_(reader.context_register() != nullptr) {}

void PseudoDisassembler::reset() {
  block_.clear();
  temporary_.clear();
  flow_.reset();
}

Result<PseudoDisassembler::Instruction> PseudoDisassembler::at(Address a, Address entry) {
  auto found = block_.find(a);
  if (found == block_.end()) {
    block_.clear();
    conflict_.reset();
    const int alignment = reader_.alignment();
    if (alignment > 1 && a.offset % static_cast<std::uint64_t>(alignment) != 0) return fail(Errc::Parse, "Invalid instruction address (improperly aligned)");
    if (!readable(program_, a)) return fail(Errc::NotFound, "no memory to disassemble");
    seed(a, entry);
    reader_.start_block();
    block(a);
    reader_.end_block();
    found = block_.find(a);
    if (found == block_.end()) return fail(Errc::Parse, "Unable to resolve constructor");
  }
  auto ops = reader_.parsed_pcode(a, found->second.context);
  if (!ops) return std::unexpected(ops.error());
  return Instruction{std::move(*ops), found->second.fall_offset, found->second.length};
}

void PseudoDisassembler::disassemble_block(Address start, const std::optional<ContextValue>& entry, int limit) {
  block_.clear();
  conflict_.reset();
  limit_ = limit;
  keep_ = true;
  seed_with(start, entry);
  reader_.start_block();
  block(start);
  reader_.end_block();
  keep_ = false;
  limit_ = kBlockLimit;
}

const PseudoDisassembler::Entry* PseudoDisassembler::instruction_at(Address a) const {
  const auto found = block_.find(a);
  return found != block_.end() ? &found->second : nullptr;
}

// pseudoDisassembleBlock: memory left at its default takes the context of the function's entry.
void PseudoDisassembler::seed(Address start, Address entry) {
  if (has_context_) seed_with(start, flow_.value(entry));
}

void PseudoDisassembler::hold(Address first, Address last, const ContextValue& value) {
  // AddressRangeObjectMap.setObject: what was held over these bytes gives way.
  std::vector<std::pair<Address, Held>> kept;
  auto it = temporary_.lower_bound(first);
  if (it != temporary_.begin()) --it;
  while (it != temporary_.end() && it->first <= last) {
    const Address s = it->first;
    const Held h = it->second;
    if (h.last < first) {
      ++it;
      continue;
    }
    it = temporary_.erase(it);
    if (s < first) kept.emplace_back(s, Held{Address{first.space, first.offset - 1}, h.value});
    if (last < h.last) kept.emplace_back(Address{last.space, last.offset + 1}, Held{h.last, h.value});
  }
  for (auto& [s, h] : kept) temporary_.emplace(s, std::move(h));
  temporary_[first] = Held{last, value};
}

const ContextValue* PseudoDisassembler::held(Address a) const {
  auto it = temporary_.upper_bound(a);
  if (it == temporary_.begin()) return nullptr;
  --it;
  return it->first.space == a.space && a <= it->second.last ? &it->second.value : nullptr;
}

void PseudoDisassembler::seed_with(Address start, const std::optional<ContextValue>& at_entry) {
  if (!has_context_ || !at_entry) return;
  // getRegisterValue(base, start) never sees what a flow left waiting there: copyToFutureFlowState
  // keeps it by its source and then its destination, and the lookup goes by the destination and
  // then the source. What it sees is what an instruction read over the address was read with
  // (which flowStart takes under what's waiting), else what the program has there. So the
  // entry's context goes in wherever the program's is the default, whatever flowed there.
  std::optional<ContextValue> here;
  if (const ContextValue* read = held(start)) {
    here = *read;
    flow_.set_future(start, *read, false);
  } else {
    here = flow_.value(start);
  }
  if (here && !here->has_any()) here.reset();
  std::optional<ContextValue> fallback = flow_.default_value(start);
  if (!fallback->has_any()) fallback.reset();
  if (here == fallback) flow_.set_future(start, *at_entry, true);
}

// disassembleInstructionBlock, with no flows to follow and nothing to conflict with.
void PseudoDisassembler::block(Address start) {
  repeats_.reset();
  if (!readable(program_, start)) {
    // setMemoryConstraintError: the EXTERNAL block's an empty block, without an error.
    const MemoryBlock* memory = program_.block_at(start);
    if (memory == nullptr || memory->name != "EXTERNAL") conflict_ = start;
    return;
  }
  Address at = start;
  bool first = true;
  int count = 0;
  while (true) {
    flow_.flow_to(at, first);
    first = false;
    auto parsed = reader_.parse(at, flow_.words(), false);
    if (!parsed) {
      conflict_ = at;
      return;
    }
    // What it's read with is taken before its commits, even those for its own address.
    const ContextValue read_with = flow_.current();
    flow_.apply_commits(parsed->commits, at);
    if (has_context_) hold(at, Address{at.space, at.offset + static_cast<std::uint64_t>(parsed->instruction.length) - 1}, read_with);
    const bool repeated = repeats_.exceeded(parsed->bytes);
    if (repeated) conflict_ = at;
    // parseDelaySlots.
    int fall = parsed->instruction.length;
    int depth = 0;
    {
      int wanted = parsed->instruction.delay_slot_bytes;
      Address next = at;
      int length = parsed->instruction.length;
      const ContextValue before = flow_.current();
      while (wanted > 0) {
        next.offset += static_cast<std::uint64_t>(length);
        flow_.flow_to(next, false);
        auto slot = reader_.parse(next, flow_.words(), true);
        if (!slot) {
          conflict_ = next;
          return;
        }
        if (slot->instruction.delay_slot_bytes > 0) {  // nested: it's the instruction that fails
          conflict_ = at;
          return;
        }
        const ContextValue slot_with = flow_.current();
        flow_.apply_commits(slot->commits, next);
        if (has_context_) hold(next, Address{next.space, next.offset + static_cast<std::uint64_t>(slot->instruction.length) - 1}, slot_with);
        length = slot->instruction.length;
        wanted -= length;
        fall += length;
        ++count;
        ++depth;
        Entry entry;
        entry.context = context_words(slot_with.value);
        entry.fall_offset = entry.length = length;
        if (keep_) entry.parsed = std::move(*slot);
        block_[next] = std::move(entry);
      }
      flow_.set_current(before);
    }
    const bool falls = flow_type_info(parsed->instruction.proto_flow).fall;
    const bool is_call = flow_type_info(parsed->instruction.proto_flow).call;
    const bool can_end = block_can_end(program_, parsed->bytes);
    Entry entry;
    if (has_context_) entry.context = context_words(read_with.value);
    entry.fall_offset = fall;
    entry.length = parsed->instruction.length;
    entry.delay_depth = depth;
    if (keep_) entry.parsed = std::move(*parsed);
    block_[at] = std::move(entry);
    ++count;
    if (repeated) return;
    if (!falls) return;
    const std::uint64_t last = at.offset + static_cast<std::uint64_t>(fall) - 1;
    if (last >= at.space->max_offset()) return;
    const Address next{at.space, last + 1};
    if ((count >= limit_ && can_end) || !readable(program_, next) || (is_call && can_end)) {  // endBlockEarly, endBlockOnCall
      flow_.copy_to_future(next);
      return;
    }
    at = next;
  }
}

}  // namespace geryon::program
