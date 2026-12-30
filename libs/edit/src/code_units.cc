#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <set>

#include "function_records.hh"
#include "geryon/edit/editor.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/context_flow.hh"
#include "geryon/program/data.hh"
#include "geryon/program/dynamic_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/references.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/resource_types.hh"
#include "records.hh"
#include "range_map.hh"

namespace geryon::edit {

using db::Record;
using program::Address;
using program::ContextValue;
using namespace detail;

namespace {

constexpr int kFallThroughOverride = 0x01, kFlowOverrideMask = 0x0e, kLengthOverrideMask = 0x70;  // InstructionDB's flags
constexpr int kMnemonicOperand = -1;
constexpr std::string_view kInstructions = "Instructions", kPrototypes = "Prototypes", kContextTable = "ContextTable", kData = "Data";
constexpr std::string_view kErrorType = "Error", kWarningType = "Warning", kBadInstruction = "Bad Instruction";
constexpr int kCallReturnOverride = 3;  // FlowOverride.CALL_RETURN

std::string decimal_of(const std::vector<std::uint8_t>& be) {
  std::string digits = "0";
  for (const std::uint8_t byte : be) {
    int carry = byte;
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) {
      const int d = (*it - '0') * 256 + carry;
      *it = static_cast<char>('0' + d % 10);
      carry = d / 10;
    }
    while (carry != 0) {
      digits.insert(digits.begin(), static_cast<char>('0' + carry % 10));
      carry /= 10;
    }
  }
  return digits;
}

/// A RegisterValue's bytes, mask then value, over those already in a range: setRegisterValue
/// leaves the bits it doesn't set.
detail::RangeMap::Change over_bits(db::Value bits) {
  return [bits = std::move(bits)](const std::optional<db::Value>& was) -> std::optional<db::Value> {
    if (!was || was->bytes.size() != bits.bytes.size()) return bits;
    db::Value out = bits;
    const std::size_t half = bits.bytes.size() / 2;
    for (std::size_t i = 0; i < half; ++i) {
      const auto mask = static_cast<unsigned char>(bits.bytes[i]), old_mask = static_cast<unsigned char>(was->bytes[i]);
      const auto value = static_cast<unsigned char>(bits.bytes[half + i]), old_value = static_cast<unsigned char>(was->bytes[half + i]);
      out.bytes[i] = static_cast<char>(old_mask | mask);
      out.bytes[half + i] = static_cast<char>((old_value & ~mask) | (value & mask));
    }
    return out;
  };
}

}  // namespace

namespace detail {

/// Disassembler: follows flow from an address, as Java's does. Instructions are parsed a whole
/// InstructionSet at a time without looking at what's in the program, the set is then checked
/// against it, what's left is placed, and what the set couldn't reach goes round again.
class Disassembler {
 public:
  Disassembler(Editor& editor, listing::ListingModel& model)
      : e_(editor), model_(model), reader_(model.instruction_reader()), program_(*editor.program_), flow_(program_, reader_.context_register(), model.register_context()) {
    reg_ = reader_.context_register();
    const auto option = [&](const char* name, bool fallback) {
      const std::optional<std::string> value = program_.option("Disassembler", name);
      return value ? *value == "true" : fallback;
    };
    mark_bad_ = option("Mark Bad Disassembly", true);
    mark_unimplemented_pcode_ = option("Mark Unimplemented Pcode", true);
    restrict_to_execute_ = option("Restrict Disassembly to Executable Memory", false);
    // What the step cleared before this run, which the model still shows, and the bytes it wrote.
    for (const auto& [first, last] : e_.cleared_) {
      for (const auto& unit : model_.defined_units(first, last)) {
        if (first <= unit.first && unit.first <= last) removed_.insert(unit.first);
      }
    }
    if (!e_.written_.empty()) {
      reader_.set_pending(&e_.written_);
      reading_pending_ = true;
    }
  }
  ~Disassembler() {
    if (reading_pending_) reader_.set_pending(nullptr);
  }
  Disassembler(const Disassembler&) = delete;
  Disassembler& operator=(const Disassembler&) = delete;

  /// CodeManager's redisassembly mode: each instruction's old flags, its old DEFAULT memory
  /// references reused where the new ones match.
  void set_redisassembly(const std::map<Address, int>* flags) { redo_flags_ = flags; }
  void set_repeats(const program::AddressSet* ignored, int limit) {
    repeat_ignored_ = ignored;
    repeats_.set_limit(limit);
  }

  // CodeManager.addMovedInstructionReferences, for one instruction at its new address.
  Result<void> add_moved_references(Address at, int flags, bool in_delay_slot) {
    const auto context = reader_.context_at(at);
    auto parsed = reader_.parse(at, context, in_delay_slot);
    if (!parsed) return std::unexpected(parsed.error());
    return add_references(*parsed, parsed->instruction.proto_flow, flags, context);
  }

  // InstructionDB.setFlowOverride: the references that follow the instruction's flow.
  Result<void> follow_flow_override(Address at, const std::string& proto_flow, int was, int now, bool in_delay_slot) {
    constexpr int kReturn = 4;
    const auto context = reader_.context_at(at);
    auto parsed = reader_.parse(at, context, in_delay_slot);
    if (!parsed) return std::unexpected(parsed.error());
    auto ops = reader_.parsed_pcode(at, context);
    if (!ops) ops = std::vector<lang::PcodeOpData>{};
    std::set<Address> inputs, results;
    objects(*ops, inputs, results);
    std::vector<Address> flows = parsed->flows;
    if (now == kReturn && flows.size() == 1) flows.clear();  // getDefaultFlows
    const program::FlowTypeInfo old_flow = program::flow_type_info(program::modified_flow_type(proto_flow, was));
    const std::string flow = program::modified_flow_type(proto_flow, now);
    const auto refs = model_.references().from().find(at);
    if (refs == model_.references().from().end()) return {};
    const std::vector<program::Reference> list = refs->second;
    for (const program::Reference& ref : list) {
      const std::string type = model_.ref_type_name(ref.type);
      const program::FlowTypeInfo info = program::flow_type_info(type);
      if (!(old_flow.call && info.call) && !(old_flow.jump && info.jump) && !(old_flow.terminal && info.terminal)) continue;
      const std::string wanted = default_ref_type(parsed->instruction, flow, flows, *ops, ref.op, ref.to, inputs, results);
      if (wanted == type || wanted == "DATA" || wanted == "READ" || wanted == "WRITE" || wanted == "READ_WRITE") continue;
      if (auto gone = e_.remove_reference(at, ref.to, ref.op); !gone) return gone;
      if (auto made = e_.add_memory_reference(at, ref.to, e_.ref_type(wanted), ref.source, ref.op); !made) return made;
      if (ref.primary) {
        if (auto made = e_.set_reference_primary(at, ref.to, ref.op, true); !made) return made;
      }
    }
    return {};
  }

  [[nodiscard]] std::map<Address, program::ContextValue>& futures() { return flow_.futures(); }

  // setInitialContext, with LowBitCodeMode set.
  void set_low_bit_mode(Address start) {
    const program::Register* mode = program_.registers().find("LowBitCodeMode");
    if (mode != nullptr && flow_.context_register() != nullptr) flow_.set_future(start, program::context_value(*mode, *flow_.context_register(), 1), true);
  }

  // RefTypeFactory.getDefaultMemoryRefType, for an operand with no references.
  Result<std::string> memory_ref_type_of(Address at, int op, Address to) {
    const auto context = reader_.context_at(at);
    auto parsed = reader_.parse(at, context, model_.in_delay_slot(at));
    if (!parsed) return std::unexpected(parsed.error());
    auto ops = reader_.parsed_pcode(at, context);
    if (!ops) ops = std::vector<lang::PcodeOpData>{};
    std::set<Address> inputs, results;
    objects(*ops, inputs, results);
    const std::string flow = model_.flow_type_at(at).value_or(parsed->instruction.proto_flow);
    return default_ref_type(parsed->instruction, flow, parsed->flows, *ops, op, to, inputs, results);
  }

  // RefTypeFactory.getDefaultStackRefType.
  Result<std::string> stack_ref_type_of(Address at, int op) {
    constexpr int kCopy = 1, kLoad = 2, kStore = 3, kIntZext = 17;
    const auto context = reader_.context_at(at);
    auto parsed = reader_.parse(at, context, model_.in_delay_slot(at));
    if (!parsed) return std::unexpected(parsed.error());
    const program::Instruction& in = parsed->instruction;
    const program::Scalar* scalar = nullptr;
    const program::Register* reg = nullptr;
    for (const program::OpObject& object : in.operands[static_cast<std::size_t>(op)]) {
      if (object.kind == program::OpObject::Kind::Register) {
        if (reg != nullptr) return std::string("DATA");  // one register at most
        reg = object.reg;
      } else if (object.kind == program::OpObject::Kind::Scalar) {
        if (scalar != nullptr) return std::string("DATA");  // one scalar at most
        scalar = &object.scalar;
      }
    }
    if (reg == nullptr) return std::string("DATA");
    auto ops = reader_.parsed_pcode(at, context);
    if (!ops) ops = std::vector<lang::PcodeOpData>{};
    using Place = std::pair<std::string, std::uint64_t>;
    const auto place_of = [](const lang::PcodeVarnode& v) { return Place(v.space, v.offset); };
    // getLoadStoreRefType.
    const auto load_store = [&](std::size_t first, const Place& offset, std::string type) {
      for (std::size_t i = first; i < ops->size(); ++i) {
        const lang::PcodeOpData& pcode = (*ops)[i];
        if (pcode.code != kLoad && pcode.code != kStore) continue;
        if (place_of(pcode.inputs[1]) != offset) continue;
        const char* fresh = pcode.code == kLoad ? "READ" : "WRITE";
        if (type != "DATA" && type != fresh) return std::string("READ_WRITE");
        type = fresh;
      }
      return type;
    };
    std::string type = "DATA";
    std::optional<Place> offset;
    if (scalar == nullptr) {
      offset = Place(reg->space->name, reg->offset);
    } else {
      const int scalar_size = scalar->bits >> 3;
      for (const program::Instruction::PcodeSum& sum : in.op_sums[static_cast<std::size_t>(op)]) {
        int matches = 0;
        for (int i = 0; i < 2; ++i) {
          const program::Instruction::PcodeInput& input = sum.in[i];
          if (input.space == nullptr) continue;
          if ((!sum.subtract || i == 0) && input.space == reg->space && input.offset == reg->offset) {
            ++matches;
          } else if ((!sum.subtract || i == 1) && input.space->type == program::SpaceType::Constant) {
            const std::uint64_t mask = input.size >= 8 ? ~std::uint64_t{0} : (std::uint64_t{1} << (input.size * 8)) - 1;
            if (input.size >= scalar_size && input.size <= 8 && input.offset == (static_cast<std::uint64_t>(scalar->get()) & mask)) ++matches;
          }
        }
        if (matches == 2) {
          offset = Place(sum.out.space->name, sum.out.offset);
          type = load_store(0, *offset, type);
          break;
        }
      }
    }
    if (!offset) return type;
    for (std::size_t i = 0; i < ops->size(); ++i) {
      const lang::PcodeOpData& pcode = (*ops)[i];
      if ((pcode.code != kCopy && pcode.code != kIntZext) || !pcode.output || place_of(pcode.inputs[0]) != *offset) continue;
      const std::string found = load_store(i + 1, place_of(*pcode.output), type);
      if (found == "READ" || found == "WRITE") {
        if (type != "DATA" && type != found) return std::string("READ_WRITE");
        type = found;
      }
    }
    return type;
  }

  // Disassembler.disassemble.
  Result<program::AddressSet> run(Address start, const program::AddressSet* restricted, bool follow) {
    restricted_ = restricted;
    follow_ = follow;
    const auto alignment = static_cast<std::uint64_t>(std::max(1, reader_.alignment()));
    if (start.offset % alignment != 0) return fail(Errc::InvalidArgument, "Disassembly address violates instruction alignment");
    seeds_.insert({start, std::nullopt, FlowKind::Priority});
    while (next_set()) {
      Block* first = next_block();
      if (first == nullptr) break;
      if (instruction_at(first->start)) continue;  // a call point done already
      if (const auto unit = unit_at(first->start)) {
        if (auto r = conflict_at_call(first->start, *unit); !r) return std::unexpected(r.error());
        continue;
      }
      InstructionSet set;
      parse_set(set, first);
      if (set.count != 0) {
        if (auto r = add_instructions(set); !r) return std::unexpected(r.error());
      }
      flow_.clear_held();
      if (auto r = set_added(set); !r) return std::unexpected(r.error());
    }
    return std::move(done_);
  }

 private:
  static constexpr int kSetLimit = 2048;  // INSTRUCTION_SET_SIZE_LIMIT

  // InstructionBlockFlow.Type, in order of priority.
  enum class FlowKind : std::uint8_t { Priority, Branch, CallFallThrough, Call };
  struct QueuedFlow {
    Address to;
    std::optional<Address> from;
    FlowKind kind = FlowKind::Branch;
  };
  // ORDERED_FLOW_COMPARATOR: the first flow of a kind to somewhere is the one that counts.
  struct FlowOrder {
    bool operator()(const QueuedFlow& a, const QueuedFlow& b) const { return std::tie(a.kind, a.to) < std::tie(b.kind, b.to); }
  };
  using FlowQueue = std::set<QueuedFlow, FlowOrder>;

  // InstructionError, and its type.
  enum class ErrorType : std::uint8_t { Duplicate, InstructionConflict, DataConflict, Offcut, Parse, Memory, FlowAlignment };
  struct BlockError {
    ErrorType type = ErrorType::Parse;
    Address at;                       ///< where the instruction would have been
    std::optional<Address> conflict;  ///< what's in its way
    std::optional<Address> from;
    std::string message;
    std::optional<ContextValue> context;  ///< what a parse failed with
    [[nodiscard]] bool is_conflict() const { return type <= ErrorType::Offcut; }
    [[nodiscard]] bool instruction_conflict() const { return type == ErrorType::InstructionConflict || type == ErrorType::Offcut; }
  };

  // A PseudoInstruction: parsed, with nothing in the program yet.
  struct Planned {
    program::InstructionReader::Parsed parsed;
    ContextValue context;
    std::string flow_type;
    int flags = 0;
    int slots = 0;       ///< delay-slot instructions parsed after it
    int fall_length = 0;  ///< with them
    [[nodiscard]] Address at() const { return parsed.instruction.address; }
    [[nodiscard]] Address last() const { return {at().space, at().offset + static_cast<std::uint64_t>(parsed.instruction.length) - 1}; }
    [[nodiscard]] Address group_last() const { return {at().space, at().offset + static_cast<std::uint64_t>(fall_length) - 1}; }
    [[nodiscard]] bool in_slot() const { return parsed.instruction.in_delay_slot; }
  };

  // InstructionBlock.
  struct Block {
    Address start;
    std::optional<Address> from;
    bool flow_start = false;
    std::vector<Planned> instructions;
    std::vector<QueuedFlow> flows;
    std::vector<Address> branch_flows;
    std::optional<BlockError> error;
    int added = 0;
    [[nodiscard]] bool empty() const { return instructions.empty(); }
    [[nodiscard]] Address max() const { return empty() ? start : instructions.back().last(); }
    [[nodiscard]] const Planned* at(Address a) const {
      const auto it = std::ranges::lower_bound(instructions, a, {}, &Planned::at);
      return it != instructions.end() && it->at() == a ? &*it : nullptr;
    }
    [[nodiscard]] const Planned* first_intersecting(Address min, Address max) const {
      for (const Planned& p : instructions) {
        if (p.at() <= max && p.last() >= min) return &p;
      }
      return nullptr;
    }
  };

  // InstructionSet.
  struct InstructionSet {
    std::map<Address, Block*> blocks;
    std::set<Address> starts;
    std::vector<Block*> empty;
    int count = 0;
    [[nodiscard]] Block* containing(Address a) const {
      auto it = blocks.upper_bound(a);
      if (it == blocks.begin()) return nullptr;
      --it;
      return it->first.space == a.space && a <= it->second->max() ? it->second : nullptr;
    }
    [[nodiscard]] Block* first_intersecting(Address min, Address max) const {
      for (const auto& [start, block] : blocks) {
        if (start <= max && block->max() >= min) return block;
      }
      return nullptr;
    }
    [[nodiscard]] bool intersects(Address min, Address max) const { return first_intersecting(min, max) != nullptr; }
    void add(Block& block) {
      if (block.empty()) {
        empty.push_back(&block);
        return;
      }
      if (block.flow_start || !block.from || containing(*block.from) == nullptr) starts.insert(block.start);
      blocks[block.start] = &block;
      count += static_cast<int>(block.instructions.size());
    }
  };

  // InstructionSet.BlockIterator: blocks from the set's starts, by the flows that were followed
  // from ahead of each block's conflict. What can only be reached from past one is left out.
  class BlockWalk {
   public:
    explicit BlockWalk(const InstructionSet& set) : set_(set), queue_(set.starts) {}
    Block* next() {
      add_flows();
      current_ = nullptr;
      if (!queue_.empty()) {
        current_ = set_.blocks.at(*queue_.begin());
        queue_.erase(queue_.begin());
        visited_.insert(current_->start);
      }
      return current_;
    }

   private:
    void add_flows() {
      if (current_ == nullptr) return;
      const std::optional<Address> cutoff = current_->error ? std::optional(current_->error->at) : std::nullopt;
      for (const Address& to : current_->branch_flows) {
        if (set_.starts.contains(to) || visited_.contains(to)) continue;
        const auto block = set_.blocks.find(to);
        if (block == set_.blocks.end()) continue;
        if (cutoff && (!block->second->from || *block->second->from >= *cutoff)) continue;
        queue_.insert(to);
      }
    }
    const InstructionSet& set_;
    std::set<Address> queue_, visited_;
    Block* current_ = nullptr;
  };

  /// An instruction in the program, or placed by this run.
  struct Existing {
    Address at;
    std::uint64_t last = 0;
    std::string mnemonic;
    int length = 0;
    bool in_slot = false;
    std::uint64_t shape = 0;
  };
  struct Unit {
    Address first, last;
    bool instruction = false;
  };

  /// What's defined at an address: what the model has, or what's been placed here.
  [[nodiscard]] std::optional<Unit> unit_at(Address a) const {
    auto it = placed_.upper_bound(a);
    if (it != placed_.begin()) {
      --it;
      if (it->first.space == a.space && a.offset <= it->second.last) return Unit{it->first, Address{a.space, it->second.last}, true};
    }
    if (const auto unit = model_.defined_unit(a); unit && !removed_.contains(unit->first)) return Unit{unit->first, unit->last, unit->instruction};
    return std::nullopt;
  }
  /// startInstructionRange: what's at an address or holds it, or the first thing after it, up to `end`.
  [[nodiscard]] std::optional<Unit> start_range(Address first, Address end) const {
    if (auto unit = unit_at(first)) return unit;
    std::optional<Unit> next;
    if (const auto it = placed_.lower_bound(first); it != placed_.end() && it->first <= end) next = Unit{it->first, Address{first.space, it->second.last}, true};
    for (const auto& unit : model_.defined_units(first, end)) {
      if (removed_.contains(unit.first)) continue;
      if (!next || unit.first < next->first) next = Unit{unit.first, unit.last, unit.instruction};
      break;
    }
    return next;
  }

  [[nodiscard]] std::optional<Existing> instruction_at(Address a) const {
    if (const auto it = placed_.find(a); it != placed_.end()) return it->second;
    if (removed_.contains(a)) return std::nullopt;
    const program::InstructionReader::Stored* stored = reader_.find(a);
    if (stored == nullptr) return std::nullopt;
    auto instruction = reader_.get(*stored);
    if (!instruction) return std::nullopt;
    return Existing{a, a.offset + static_cast<std::uint64_t>(instruction->length) - 1, instruction->mnemonic, instruction->length, instruction->in_delay_slot, instruction->shape};
  }
  // InstructionPrototype.equals: what the bits were read as.
  [[nodiscard]] static bool same_prototype(const Existing& existing, const program::Instruction& parsed) {
    return existing.mnemonic == parsed.mnemonic && existing.length == parsed.length && existing.shape == parsed.shape;
  }
  [[nodiscard]] static bool same_prototype(const Planned& existing, const program::Instruction& parsed) {
    return existing.parsed.instruction.mnemonic == parsed.mnemonic && existing.parsed.instruction.length == parsed.length && existing.parsed.instruction.shape == parsed.shape;
  }

  [[nodiscard]] bool repeat_exceeded(Address at, std::span<const std::byte> bytes) {
    if (repeat_ignored_ != nullptr && repeat_ignored_->contains(at)) {
      repeats_.reset();
      return false;
    }
    return repeats_.exceeded(bytes);
  }

  [[nodiscard]] bool can_disassemble(Address a) const {
    const program::MemoryBlock* memory = program_.block_at(a);
    if (restrict_to_execute_ && (memory == nullptr || (memory->flags & program::MemoryBlock::Execute) == 0)) return false;
    return memory != nullptr && memory->initialized() && memory->start.space->type != program::SpaceType::Other;
  }
  /// Memory.contains: across blocks that touch.
  [[nodiscard]] bool in_memory(Address first, Address last) const {
    Address a = first;
    while (true) {
      const program::MemoryBlock* memory = program_.block_at(a);
      if (memory == nullptr) return false;
      if (memory->end() >= last) return true;
      a = Address{a.space, memory->end().offset + 1};
    }
  }

  [[nodiscard]] std::string shown(Address a) const { return program::ghidra_address_string(a); }
  /// UnknownInstructionException's message: a varnode list's own (patch 0007), else
  /// DecisionNode's.
  [[nodiscard]] std::string parse_message(const std::string& error, Address a) const {
    return error.starts_with("Failed to resolve varnode") ? error : "Unable to resolve constructor at " + shown(a);
  }

  /// markInstructionError: an Error bookmark in the block, unless there's no memory to put it on.
  /// Flowing nowhere through 0 is a Warning, at what flowed there.
  Result<void> mark(const BlockError& error) {
    if (error.type == ErrorType::Parse && error.context && reg_ != nullptr && flow_.value(error.at) != error.context) {
      // The context a parse failed with stays, to say what was tried: setRegisterValue, even where
      // it's the default (saveInstructionContext's clearing isn't this one's).
      if (auto r = store_context(error.at, error.at, *error.context); !r) return r;
    }
    if (!mark_bad_ || error.type == ErrorType::Duplicate) return {};
    const program::MemoryBlock* block = program_.block_at(error.at);
    Address place = error.at;
    std::string_view type = kErrorType;
    if (block == nullptr || !block->initialized()) {
      if (!error.from) return {};
      place = *error.from;
      if (error.type == ErrorType::Memory && error.at.offset == 0) type = kWarningType;
    }
    const std::string flow = error.from ? " (flow from " + shown(*error.from) + ")" : std::string();
    return e_.set_bookmark(place, type, kBadInstruction, error.message + flow);
  }
  Result<void> conflict_at_call(Address to, const Unit& unit) {
    if (!mark_bad_) return {};
    const program::MemoryBlock* block = program_.block_at(to);
    if (block != nullptr && !block->initialized()) return {};
    // markCallConflict(blockAddr, blockAddr, cu): the flow it names is its own address.
    return e_.set_bookmark(to, kErrorType, kBadInstruction,
                           "Failed to disassemble at " + shown(to) + " due to conflicting " + (unit.instruction ? "instruction" : "data") + " (flow from " + shown(to) + ")");
  }

  void set_unit_conflict(Block& block, Address unit, Address at, std::optional<Address> from, bool instruction, bool offcut) {
    const ErrorType type = instruction ? (offcut ? ErrorType::Offcut : ErrorType::InstructionConflict) : ErrorType::DataConflict;
    block.error = BlockError{type, at, unit, from, "Failed to disassemble at " + shown(at) + " due to conflicting " + (instruction ? "instruction" : "data") + " at " + shown(unit), std::nullopt};
  }
  void set_inconsistent(Block& block, Address at, std::optional<Address> from) {
    block.error = BlockError{ErrorType::InstructionConflict, at, at, from,
                             "Multiple flows produced inconsistent instruction prototype at " + shown(at) + " - possibly due to inconsistent context", std::nullopt};
  }
  void set_memory_error(Block& block, Address at, std::optional<Address> from, std::string message) {
    block.error = BlockError{ErrorType::Memory, at, at, from, std::move(message), std::nullopt};
  }
  void set_parse_conflict(Block& block, Address at, std::optional<Address> from, std::string message) {
    block.error = BlockError{ErrorType::Parse, at, std::nullopt, from, std::move(message), flow_.current()};
  }
  /// setMemoryConstraintError.
  void memory_constraint_error(Block& block, std::optional<Address> from) {
    const Address at = block.start;
    const program::MemoryBlock* memory = program_.block_at(at);
    if (memory == nullptr) {
      set_memory_error(block, at, from, "Could not follow disassembly flow into non-existing memory at " + shown(at));
      return;
    }
    if (memory->name == "EXTERNAL") return;
    const char* reason = memory->start.space->type == program::SpaceType::Other ? "non-loaded" : memory->initialized() ? "non-execute" : memory->mapped() ? "mapped" : "uninitialized";
    set_memory_error(block, at, from, std::string("Disassembly not permitted within ") + reason + " memory block");
  }

  // DisassemblerQueue.continueProducingInstructionSets.
  bool next_set() {
    current_.clear();
    processed_.clear();
    arena_.clear();
    if (!priority_.empty()) return true;
    if (seeds_.empty()) return false;
    priority_.insert(*seeds_.begin());
    seeds_.erase(seeds_.begin());
    return true;
  }

  // DisassemblerQueue.getNextBlockToBeDisassembled.
  Block* next_block() {
    while (!priority_.empty() || !current_.empty()) {
      const bool forced = !priority_.empty();
      FlowQueue& queue = forced ? priority_ : current_;
      const QueuedFlow flow = *queue.begin();
      queue.erase(queue.begin());
      processed_.emplace(flow.kind, flow.to, flow.from);
      if (restricted_ != nullptr && !restricted_->contains(flow.to)) continue;
      Block& block = arena_.emplace_back();
      block.start = flow.to;
      block.from = flow.from;
      block.flow_start = forced;
      return &block;
    }
    return nullptr;
  }

  // disassembleNextInstructionSet.
  void parse_set(InstructionSet& set, Block* first) {
    for (Block* block = first; block != nullptr; block = next_block()) {
      if (block->from) {
        if (const Block* holding = set.containing(block->start); holding != nullptr && holding->at(*block->from) != nullptr) continue;
      }
      reader_.start_block();
      parse_block(*block, set);
      reader_.end_block();
      if (!block->empty() || block->error) set.add(*block);
      if (set.count >= kSetLimit) break;
    }
  }

  // delaySlottedInstructionHasFallthrough.
  [[nodiscard]] static bool slot_has_fall_through(const Planned* slot, const Block& block) {
    while (slot != nullptr && slot->in_slot()) slot = block.at(Address{slot->at().space, slot->last().offset + 1});
    return slot != nullptr;
  }

  // parseDelaySlots: nothing if one couldn't be read, which goes down as the block's error.
  std::optional<std::vector<Planned>> parse_slots(const Planned& inst, Block& block) {
    int wanted = inst.parsed.instruction.delay_slot_bytes;
    if (wanted <= 0) return std::vector<Planned>{};
    std::vector<Planned> slots;
    Address next = inst.at();
    int length = inst.parsed.instruction.length;
    const ContextValue before = flow_.current();
    while (wanted > 0) {
      next.offset += static_cast<std::uint64_t>(length);
      flow_.flow_to(next, false);
      auto slot = reader_.parse(next, flow_.words(), true);
      if (!slot) {
        if (slot.error().message.starts_with("Not enough")) {
          set_memory_error(block, next, inst.at(), slot.error().message);
        } else {
          set_parse_conflict(block, next, inst.at(), parse_message(slot.error().message, next));
        }
        flow_.set_current(before);
        return std::nullopt;
      }
      // SleighLanguage.parse's NestedDelaySlotException, which is for the instruction itself.
      if (slot->instruction.delay_slot_bytes > 0) {
        nested_slot_ = true;
        return std::nullopt;
      }
      Planned planned;
      planned.context = flow_.current();
      flow_.hold(next, Address{next.space, next.offset + static_cast<std::uint64_t>(slot->instruction.length) - 1}, planned.context);
      flow_.apply_commits(slot->commits, next);
      if (repeat_exceeded(next, slot->bytes)) set_parse_conflict(block, next, inst.at(), "Maximum run of repeated byte instructions exceeded");
      length = slot->instruction.length;
      wanted -= length;
      planned.flow_type = slot->instruction.proto_flow;
      planned.fall_length = length;
      planned.parsed = std::move(*slot);
      slots.push_back(std::move(planned));
    }
    flow_.set_current(before);
    return slots;
  }

  // processInstructionFlows.
  void process_flows(Planned& inst, Block& block) {
    const program::Instruction& in = inst.parsed.instruction;
    const program::FlowTypeInfo info = program::flow_type_info(inst.flow_type);
    const auto alignment = static_cast<std::uint64_t>(std::max(1, reader_.alignment()));
    if (inst.parsed.flows.empty() && info.call) check_indirect_call_flow(inst, info);
    for (const Address& to : inst.parsed.flows) {
      if (inst.parsed.flows.size() == 1 && info.call && no_return_call(to)) {
        inst.flags = kCallReturnOverride << 1;
        continue;
      }
      if (to.offset % alignment != 0) {
        block.error = BlockError{ErrorType::FlowAlignment, in.address, std::nullopt, std::nullopt,
                                 "Flow destination address " + shown(to) + " from " + shown(in.address) + " violates " + std::to_string(alignment) + "-byte instruction alignment", std::nullopt};
        continue;
      }
      flow_.copy_to_future(to);
      if (info.call) {
        block.flows.push_back({to, in.address, FlowKind::Call});
      } else {
        const QueuedFlow branch{to, in.address, FlowKind::Branch};
        current_.insert(branch);
        block.flows.push_back(branch);
        block.branch_flows.push_back(to);
      }
    }
  }

  // checkForIndirectCallFlow. An operand can only have an address when its handle is static, and
  // getStaticOperandRefType makes those INDIRECTION when the computed flow goes through them.
  void check_indirect_call_flow(Planned& inst, const program::FlowTypeInfo& info) {
    constexpr int kBranchInd = 6, kCallInd = 8, kReturn = 10;
    if (!info.computed || info.conditional) return;
    const std::vector<std::uint32_t> words = reg_ != nullptr ? program::context_words(inst.context.value) : std::vector<std::uint32_t>{};
    const auto ops = reader_.parsed_pcode(inst.at(), words);
    if (!ops) return;
    const auto goes_through = [&](Address address) {
      return std::ranges::any_of(*ops, [&](const lang::PcodeOpData& op) {
        return (op.code == kBranchInd || op.code == kCallInd || op.code == kReturn) && !op.inputs.empty() &&
               op.inputs[0].space == address.space->name && op.inputs[0].offset == address.offset;
      });
    };
    for (const std::optional<Address>& address : inst.parsed.instruction.op_address) {
      if (!address || !goes_through(*address)) continue;
      if (no_return_function(model_.referenced_function(*address))) {
        inst.flags = kCallReturnOverride << 1;
        break;
      }
    }
  }

  // disassembleInstructionBlock, with skipIfBlockAlreadyDisassembled.
  void parse_block(Block& first_block, InstructionSet& set) {
    Block* block = &first_block;
    std::optional<Address> from = first_block.from;
    const int limit = kSetLimit - set.count;
    repeats_.reset();
    Address at = block->start;
    if (!can_disassemble(at)) {
      memory_constraint_error(*block, from);
      return;
    }
    std::optional<Existing> existing_start;
    if (Block* existing = set.containing(at); existing != nullptr && !existing->empty()) {
      const Planned* there = existing->at(at);
      if (there == nullptr) {  // offcut
        set_unit_conflict(*block, existing->first_intersecting(at, at)->at(), at, from, true, true);
        return;
      }
      if (there->in_slot() && !slot_has_fall_through(there, *existing)) {
        block = existing;
        at = Address{at.space, existing->max().offset + 1};
      } else {
        existing_start = Existing{there->at(), there->last().offset, there->parsed.instruction.mnemonic, there->parsed.instruction.length, there->in_slot(), there->parsed.instruction.shape};
      }
    }
    bool first = true;
    while (true) {
      if (restricted_ != nullptr && !restricted_->contains(at)) return;
      flow_.flow_to(at, first);
      first = false;
      auto parsed = reader_.parse(at, flow_.words(), false);
      if (!parsed) {
        if (parsed.error().message.starts_with("Not enough")) {
          set_memory_error(*block, at, from, parsed.error().message);
        } else {
          set_parse_conflict(*block, at, from, parse_message(parsed.error().message, at));
        }
        return;
      }
      // What it's saved with is taken before its commits, even those for its own address.
      const ContextValue parsed_with = flow_.current();
      flow_.apply_commits(parsed->commits, at);
      if (!block->empty() && set.blocks.contains(at)) {
        if (const Planned* there = set.blocks.at(at)->at(at)) {
          if (!same_prototype(*there, parsed->instruction)) set_inconsistent(*block, at, from);
          return;
        }
      }
      if (block->empty()) {
        if (!existing_start) existing_start = instruction_at(at);
        if (existing_start) {
          if (existing_start->in_slot) {
            auto slot = reader_.parse(at, parsed_with.value.empty() ? flow_.words() : program::context_words(parsed_with.value), true);
            if (slot && same_prototype(*existing_start, slot->instruction)) {
              flow_.copy_to_future(at);
              // queueDelaySlotFallthrough.
              priority_.insert({Address{at.space, existing_start->last + 1}, existing_start->at, FlowKind::Priority});
              return;
            }
          } else if (same_prototype(*existing_start, parsed->instruction)) {
            return;
          }
          set_inconsistent(*block, at, from);
        }
      }
      Planned inst;
      inst.context = parsed_with;
      inst.flow_type = parsed->instruction.proto_flow;
      inst.fall_length = parsed->instruction.length;
      inst.parsed = std::move(*parsed);
      const Address last = inst.last();
      flow_.hold(at, last, parsed_with);
      if (set.intersects(at, last)) {
        Block* existing = set.containing(at);
        const Planned* there = existing != nullptr ? existing->at(at) : nullptr;
        if (there == nullptr) {
          if (existing == nullptr) existing = set.first_intersecting(at, last);
          set_unit_conflict(*block, existing->first_intersecting(at, last)->at(), at, from, true, true);
        } else if (!same_prototype(*there, inst.parsed.instruction)) {
          set_inconsistent(*block, at, from);
        }
        return;
      }
      if (repeat_exceeded(at, inst.parsed.bytes)) set_parse_conflict(*block, at, from, "Maximum run of repeated byte instructions exceeded");
      // processInstruction.
      auto slots = parse_slots(inst, *block);
      if (nested_slot_) {
        nested_slot_ = false;
        set_parse_conflict(*block, at, from, "Nested delay slotted instruction not permitted");
        return;
      }
      if (follow_) process_flows(inst, *block);
      if (slots) {
        inst.slots = static_cast<int>(slots->size());
        for (const Planned& slot : *slots) inst.fall_length += slot.parsed.instruction.length;
      }
      const std::string modified = program::modified_flow_type(inst.flow_type, inst.flags >> 1);
      const bool falls = program::flow_type_info(modified).fall;
      const bool is_call = program::flow_type_info(inst.flow_type).call;
      const bool can_end = program::block_can_end(program_, inst.parsed.bytes);
      const Address inst_at = inst.at();
      block->instructions.push_back(std::move(inst));
      if (slots) {
        for (Planned& slot : *slots) block->instructions.push_back(std::move(slot));
      }
      if (!falls || block->max().offset == at.space->max_offset() || block->error) return;
      const Address next{at.space, block->max().offset + 1};
      // endBlockEarly.
      if ((static_cast<int>(block->instructions.size()) >= limit && can_end) || !can_disassemble(next)) {
        flow_.copy_to_future(next);
        block->flows.push_back({next, inst_at, FlowKind::Priority});
        return;
      }
      // endBlockOnCall: what follows a call is a flow of its own.
      if (is_call && follow_ && can_end) {
        flow_.copy_to_future(next);
        const QueuedFlow after{next, inst_at, FlowKind::CallFallThrough};
        current_.insert(after);
        block->flows.push_back(after);
        block->branch_flows.push_back(next);
        return;
      }
      if (!follow_ && restricted_ == nullptr) return;
      from = inst_at;
      at = next;
    }
  }

  // CodeManager.checkInstructionSet: where the set runs into what's in the program.
  Result<void> check_set(InstructionSet& set, std::set<Address>& skip_slots) {
    BlockWalk walk(set);
    while (Block* block = walk.next()) {
      const std::optional<Address> error_at = block->error ? std::optional(block->error->at) : std::nullopt;
      if (block->empty()) continue;
      std::optional<Unit> next = start_range(block->start, block->max());
      std::optional<Address> from = block->from;
      for (const Planned& proto : block->instructions) {
        const Address start = proto.at();
        if (next) {
          if (next->first == start && next->instruction) {
            const std::optional<Existing> there = instruction_at(start);
            if (there && proto.in_slot() != there->in_slot && there->length == proto.parsed.instruction.length) {
              if (proto.in_slot()) {
                // A delay slot overwrites what's there.
                if (auto r = e_.clear_code_units(there->at, there->at, false, model_); !r) return r;
                placed_.erase(there->at);
                removed_.insert(there->at);
              } else {
                skip_slots.insert(start);  // an odd flow into a delay slot, which stays
              }
              next = start_range(Address{start.space, there->last + 1}, block->max());
              continue;
            }
            if (there && !same_prototype(*there, proto.parsed.instruction)) {
              set_inconsistent(*block, start, from);
            } else {
              block->error = BlockError{ErrorType::Duplicate, start, start, from, {}, std::nullopt};
            }
            break;
          }
          if (next->first <= proto.last()) {
            set_unit_conflict(*block, next->first, start, from, next->instruction, next->instruction);
            break;
          }
        }
        if (error_at && *error_at <= start) break;
        from = start;
      }
    }
    return {};
  }

  // CodeManager.addInstructions.
  Result<void> add_instructions(InstructionSet& set) {
    std::set<Address> skip_slots;
    if (auto r = check_set(set, skip_slots); !r) return r;
    BlockWalk walk(set);
    while (Block* block = walk.next()) {
      const std::optional<BlockError> conflict = block->error;
      std::optional<Unit> in_way;
      if (conflict && conflict->is_conflict() && conflict->conflict) {
        if (const auto unit = unit_at(*conflict->conflict); unit && unit->first == *conflict->conflict) in_way = unit;
      }
      int count = 0;
      std::optional<Address> last_added;
      // A delay slot goes in before what it belongs to, which needs it for its p-code.
      std::vector<std::size_t> stack;
      std::size_t next = 0;
      while (!stack.empty() || next < block->instructions.size()) {
        const bool deferred = stack.empty();
        const std::size_t index = deferred ? next++ : stack.back();
        if (!deferred) stack.pop_back();
        const Planned& proto = block->instructions[index];
        const Address start = proto.at();
        const Address end = proto.group_last();
        if (in_way && end >= conflict->at && start <= in_way->last) {
          if (conflict->at > proto.last()) {
            set_unit_conflict(*block, *conflict->conflict, start, last_added ? last_added : block->from, conflict->instruction_conflict(), false);
          }
          break;
        }
        if (!skip_slots.contains(start)) {
          if (!in_memory(start, end)) {
            set_memory_error(*block, start, std::nullopt, "Not enough bytes available for instruction");
            break;
          }
          if (deferred && proto.parsed.instruction.delay_slot_bytes > 0) {
            stack.push_back(index);
            for (int depth = proto.slots; depth != 0 && next < block->instructions.size(); --depth) {
              const std::size_t slot = next++;
              if (!block->instructions[slot].in_slot() || skip_slots.contains(block->instructions[slot].at())) break;
              stack.push_back(slot);
            }
            continue;
          }
          if (auto r = place(start, proto.parsed, proto.context, proto.flow_type, proto.flags); !r) return r;
          done_.add(start, proto.last());
          // addInstructions' set ends at the block's last instruction as stored: in redisassembly
          // mode, one whose length override came back ends there.
          tail_.reset();
          if (placed_override_ > 0 && start.offset + static_cast<std::uint64_t>(placed_override_) - 1 < proto.last().offset) {
            tail_ = std::pair{Address{start.space, start.offset + static_cast<std::uint64_t>(placed_override_)}, proto.last()};
          }
          last_added = start;
          ++count;
        }
        if (conflict && !in_way && conflict->at <= start) break;
      }
      block->added = count;
      if (tail_) done_.remove(tail_->first, tail_->second);
      tail_.reset();
    }
    return {};
  }

  // DisassemblerQueue.instructionSetAddedToProgram.
  Result<void> set_added(InstructionSet& set) {
    program::AddressSet conflicts;
    BlockWalk walk(set);
    while (Block* block = walk.next()) {
      if (block->error) {
        if (auto r = mark(*block->error); !r) return r;
        if (block->error->at <= block->max()) conflicts.add(block->error->at, block->max());
      }
      if (block->added == 0) continue;
      for (const QueuedFlow& flow : block->flows) {
        if (flow.kind != FlowKind::Call && processed_.contains({flow.kind, flow.to, flow.from})) continue;
        if (block->error && block->error->at <= *flow.from) continue;
        (flow.kind == FlowKind::Call ? seeds_ : priority_).insert(flow);
      }
    }
    for (const Block* empty : set.empty) {
      if (empty->from && conflicts.contains(*empty->from)) continue;
      if (empty->error) {
        if (auto r = mark(*empty->error); !r) return r;
      }
    }
    return {};
  }

  /// isNoReturnCall.
  [[nodiscard]] bool no_return_call(Address target) {
    const program::Function* function = model_.function_at(target);
    if (function == nullptr) return false;
    if (no_return_function(function)) return true;
    const program::Function& called = model_.functions().resolved(*function);
    if (!called.call_fixup || called.call_fixup->empty()) return false;
    const decomp::InjectLibrary* library = e_.injects(model_);
    const auto* fixup = library != nullptr ? library->find(decomp::Queries::Inject::CallFixup, *called.call_fixup) : nullptr;
    return fixup != nullptr && !fixup->falls_through;
  }

  [[nodiscard]] bool no_return_function(const program::Function* function) const {
    // A thunk answers for what it thunks.
    for (int depth = 0; function != nullptr && function->thunked && depth < 16; ++depth) function = model_.functions().find(*function->thunked);
    return function != nullptr && function->noreturn();
  }

  // CodeManager.addInstruction.
  Result<void> place(Address at, const program::InstructionReader::Parsed& parsed, const ContextValue& context, const std::string& flow_type, int flags) {
    const program::Instruction& in = parsed.instruction;
    if (redo_flags_ != nullptr) {
      // The flags it had; then addInstructions' setFlowOverride of what the disassembler worked out.
      const auto had = redo_flags_->find(at);
      int restored = had != redo_flags_->end() ? had->second : 0;
      if ((flags & kFlowOverrideMask) != 0) restored = (restored & ~kFlowOverrideMask) | (flags & kFlowOverrideMask);
      flags = restored;
    }
    placed_override_ = (flags & kLengthOverrideMask) >> 4;
    auto proto = e_.prototype_id(parsed.bytes, at, reg_ != nullptr ? decimal_of(context.value) : std::string(), in.in_delay_slot, reg_ != nullptr);
    if (!proto) return std::unexpected(proto.error());
    const Address last{at.space, at.offset + static_cast<std::uint64_t>(in.length) - 1};
    if (reg_ != nullptr) {
      if (auto r = save_context(at, last, context); !r) return r;
    }
    auto key = e_.address_key(at);
    if (!key) return std::unexpected(key.error());
    Record r;
    r.key = long_value(*key);
    r.values = {int_value(*proto), byte_value(flags)};
    if (auto w = e_.writer_->put(kInstructions, r); !w) return w;
    placed_[at] = Existing{at, last.offset, in.mnemonic, in.length, in.in_delay_slot, in.shape};
    const std::vector<std::uint32_t> words = reg_ != nullptr ? program::context_words(context.value) : std::vector<std::uint32_t>();
    if (auto marked = mark_unimplemented(at, in.mnemonic, *proto, words); !marked) return marked;
    if (flags == 0) reader_.remember(in, *proto);
    return add_references(parsed, flow_type, flags, words);
  }

  // markUnimplementedPcode: an instruction whose whole p-code says it hasn't any.
  Result<void> mark_unimplemented(Address at, const std::string& mnemonic, int proto, std::span<const std::uint32_t> words) {
    if (!mark_unimplemented_pcode_) return {};
    auto known = e_.prototype_unimplemented_.find(proto);
    if (known == e_.prototype_unimplemented_.end()) {
      auto ops = reader_.parsed_pcode(at, words);
      // P-code that can't be made (a delay slot read again under another context) isn't the
      // UNIMPLEMENTED op: nothing to mark, and the instruction stays, as Ghidra places it.
      if (!ops) return {};
      known = e_.prototype_unimplemented_.emplace(proto, ops->size() == 1 && ops->front().opcode == "UNIMPLEMENTED").first;
    }
    if (!known->second) return {};
    return e_.set_bookmark(at, kWarningType, "Unimplemented Pcode", "Instruction pcode is unimplemented: " + mnemonic);
  }

  /// ProgramContext.setRegisterValue (RegisterValueStore.setValue): a value with every bit set
  /// replaces what's there, any other goes over it, so what's stored keeps the bits it leaves.
  Result<void> store_context(Address first, Address last, const ContextValue& context) {
    RangeMap map(*e_.writer_, program_, "Register_" + reg_->name, db::FieldKind::Binary, false, [this](Address a) { return e_.address_key(a); });
    std::string bytes(context.mask.begin(), context.mask.end());
    bytes.append(context.value.begin(), context.value.end());
    if (std::ranges::all_of(context.mask, [](std::uint8_t m) { return m == 0xff; })) return map.paint(first, last, binary_value(bytes));
    return map.change(first, last, over_bits(binary_value(bytes)));
  }

  // saveInstructionContext: the default clears what's stored; otherwise the instruction's first
  // byte takes it all and the rest what flows, so what's stored keeps the bits it was parsed
  // without.
  Result<void> save_context(Address first, Address last, const ContextValue& context) {
    if (context == flow_.default_value(first)) {
      RangeMap map(*e_.writer_, program_, "Register_" + reg_->name, db::FieldKind::Binary, false, [this](Address a) { return e_.address_key(a); });
      return map.paint(first, last, std::nullopt);
    }
    const bool has_non_flowing = std::ranges::any_of(flow_.flow_mask(), [](std::uint8_t b) { return b != 0xff; });
    if (has_non_flowing && first != last) {
      if (auto r = store_context(first, first, context); !r) return r;
      return store_context(Address{first.space, first.offset + 1}, last, flow_.flow_part(context));
    }
    return store_context(first, last, context);
  }

  // RefTypeFactory, over the instruction's p-code.
  struct PcodeFacts {
    std::vector<lang::PcodeOpData> ops;
  };
  [[nodiscard]] static bool same(const lang::PcodeVarnode& a, const lang::PcodeVarnode& b) { return a.space == b.space && a.offset == b.offset && a.size == b.size; }

  [[nodiscard]] const program::AddressSpace* space_of(const lang::PcodeVarnode& v) const { return program_.addresses().find(v.space); }

  /// getInputObjects and getResultObjects, for addresses alone.
  void objects(const std::vector<lang::PcodeOpData>& ops, std::set<Address>& inputs, std::set<Address>& results) const {
    const auto object_of = [&](const lang::PcodeVarnode& v) -> std::optional<Address> {
      const program::AddressSpace* s = space_of(v);
      if (s == nullptr || !s->is_memory()) return std::nullopt;
      if (program_.registers().at(s, v.offset, v.size) != nullptr) return std::nullopt;
      return Address{s, v.offset};
    };
    const auto load_or_store_address = [&](const lang::PcodeOpData& op) -> std::optional<Address> {
      if (op.inputs.size() < 2 || op.inputs[1].space != "const") return std::nullopt;
      const program::AddressSpace* s = program_.addresses().find(op.inputs[0].space);
      if (s == nullptr) return std::nullopt;
      return Address{s, op.inputs[1].offset};
    };
    for (const lang::PcodeOpData& op : ops) {
      constexpr int kCall = 7, kBranch = 4, kCbranch = 5, kStore = 3, kLoad = 2;
      if (op.code != kCall && op.code != kBranch) {
        std::size_t first = op.code == kCbranch || op.code == kStore ? 1 : 0;
        bool whole = true;
        if (op.code == kLoad) {
          if (const auto a = load_or_store_address(op)) {
            if (!results.contains(*a)) inputs.insert(*a);
            whole = false;
          }
          first = 1;
        }
        for (std::size_t i = first; whole && i < op.inputs.size(); ++i) {
          if (const auto a = object_of(op.inputs[i]); a && !results.contains(*a)) inputs.insert(*a);
        }
      }
      if (op.code == kStore) {
        if (const auto a = load_or_store_address(op)) results.insert(*a);
      } else if (op.output) {
        if (const auto a = object_of(*op.output)) results.insert(*a);
      }
    }
  }

  /// getOperandRefType's INDIRECTION, enough for getDefaultMemoryRefType.
  [[nodiscard]] bool operand_indirect(const program::Instruction& in, const std::vector<lang::PcodeOpData>& ops, int op) const {
    constexpr int kBranchInd = 6, kCallInd = 8, kReturn = 10;
    const auto& address = in.op_address[static_cast<std::size_t>(op)];
    if (!address) return false;
    for (const lang::PcodeOpData& pcode : ops) {
      if (pcode.code != kBranchInd && pcode.code != kCallInd && pcode.code != kReturn) continue;
      if (pcode.inputs.empty()) continue;
      const program::AddressSpace* s = space_of(pcode.inputs[0]);
      if (s == address->space && pcode.inputs[0].offset == address->offset) return true;
    }
    return false;
  }

  /// getDefaultJumpOrCallFlowType.
  [[nodiscard]] static std::optional<std::string> jump_or_call(const std::string& flow) {
    const program::FlowTypeInfo f = program::flow_type_info(flow);
    if (!f.call && !f.jump) return std::nullopt;
    if (f.conditional) {
      if (f.computed) return f.call ? "CONDITIONAL_COMPUTED_CALL" : "CONDITIONAL_COMPUTED_JUMP";
      return f.call ? "CONDITIONAL_CALL" : "CONDITIONAL_JUMP";
    }
    if (f.computed) return f.call ? "COMPUTED_CALL" : "COMPUTED_JUMP";
    return f.call ? "UNCONDITIONAL_CALL" : "UNCONDITIONAL_JUMP";
  }

  /// getMemRefType.
  [[nodiscard]] std::optional<std::string> memory_ref_type(const std::vector<lang::PcodeOpData>& ops, Address to) const {
    constexpr int kCopy = 1, kLoad = 2, kStore = 3, kZext = 17;
    std::optional<std::string> type;
    std::optional<lang::PcodeVarnode> offset_node, value_node;
    // getAddressableWordOffset: in a word-addressed space (PIC's CODE) the p-code's constants count words.
    const std::uint64_t word_offset = to.offset / static_cast<std::uint64_t>(std::max(to.space->word_size, 1U));
    const auto constant_is = [&](const lang::PcodeVarnode& v) { return v.space == "const" && v.offset == word_offset; };
    for (const lang::PcodeOpData& op : ops) {
      if ((op.code == kZext || op.code == kCopy) && !op.inputs.empty() && constant_is(op.inputs[0])) {
        offset_node = op.output;
        type = "DATA";
        continue;
      }
      const auto points_here = [&] {
        return op.inputs.size() >= 2 && (op.inputs[1].offset == word_offset || (offset_node && same(op.inputs[1], *offset_node))) &&
               op.inputs[0].space == to.space->name;
      };
      if (op.code == kStore) {
        if (points_here()) {
          if (type && *type == "READ") return "READ_WRITE";
          type = "WRITE";
        }
      } else if (op.code == kLoad) {
        if (points_here()) {
          if (type && *type == "WRITE") return "READ_WRITE";
          type = "READ";
          value_node = op.output;
        }
      } else {
        for (const lang::PcodeVarnode& in : op.inputs) {
          if (!type && constant_is(in)) {
            type = "DATA";
          } else if (const program::AddressSpace* space = space_of(in); space != nullptr && space->type == program::SpaceType::Ram && in.offset == to.offset) {
            // Varnode.isAddress: a RAM varnode at the address's offset is read (a branch's target
            // that isn't the instruction's default flow, under a RETURN override).
            if (type && (*type == "WRITE" || *type == "READ_WRITE")) return "READ_WRITE";
            type = "READ";
          }
        }
      }
      // isFlowOp: a flow through what was loaded from the address.
      constexpr int kBranch = 4, kCbranch = 5, kBranchInd = 6, kCall = 7, kCallInd = 8;
      const bool flow_op = op.code == kBranch || op.code == kCbranch || op.code == kBranchInd || op.code == kCall || op.code == kCallInd;
      if (value_node && flow_op && !op.inputs.empty() && same(*value_node, op.inputs[0])) return "INDIRECTION";
    }
    return type;
  }

  /// getDefaultFlowType, computed flows not allowed.
  [[nodiscard]] std::optional<std::string> default_flow_type(const std::string& flow, std::size_t flows, const std::vector<lang::PcodeOpData>& ops, Address to) const {
    constexpr int kBranch = 4, kCbranch = 5, kCall = 7;
    const bool simple = flow != "INVALID" && flows <= 1;
    std::optional<std::string> type;
    if (simple) type = jump_or_call(flow);
    if (type && !program::flow_type_info(*type).computed) return type;
    if (simple || to.space->type == program::SpaceType::External) return std::nullopt;
    for (const lang::PcodeOpData& op : ops) {
      if (op.inputs.empty() || space_of(op.inputs[0]) != to.space || op.inputs[0].offset != to.offset) continue;
      if (op.code == kCbranch || op.code == kBranch) return "CONDITIONAL_JUMP";
      if (op.code == kCall) return "CONDITIONAL_CALL";
    }
    return std::nullopt;
  }

  /// getDefaultComputedFlowType.
  [[nodiscard]] std::optional<std::string> computed_flow_type(const std::string& flow, std::size_t flows, const std::vector<lang::PcodeOpData>& ops) const {
    constexpr int kBranchInd = 6, kCallInd = 8;
    if (flow != "INVALID" && flows <= 1) return jump_or_call(flow);
    std::optional<std::string> type;
    for (const lang::PcodeOpData& op : ops) {
      if (op.code == kBranchInd) {
        if (type && *type == "CONDITIONAL_COMPUTED_CALL") return std::nullopt;
        type = "CONDITIONAL_COMPUTED_JUMP";
      } else if (op.code == kCallInd) {
        if (type && *type == "CONDITIONAL_COMPUTED_JUMP") return std::nullopt;
        type = "CONDITIONAL_COMPUTED_CALL";
      }
    }
    return type;
  }

  /// getDefaultMemoryRefType, ignoring what's there already.
  [[nodiscard]] std::string default_ref_type(const program::Instruction& in, const std::string& flow, const std::vector<Address>& flows,
                                             const std::vector<lang::PcodeOpData>& ops, int op, Address to, const std::set<Address>& inputs, const std::set<Address>& results) const {
    const program::MemoryBlock* target = to.space->is_memory() ? program_.block_at(to) : nullptr;
    const bool speculate = target == nullptr || !target->mapped();
    if (std::ranges::find(flows, to) != flows.end()) return default_flow_type(flow, flows.size(), ops, to).value_or("INVALID");
    std::optional<std::string> type;
    if (results.contains(to)) type = "WRITE";
    if (inputs.contains(to)) {
      if (type) return "READ_WRITE";
      if (!operand_indirect(in, ops, op)) return "READ";
      type = "INDIRECTION";
    }
    if (type) return *type;
    if (auto found = memory_ref_type(ops, to)) return *found;
    if (speculate) {
      if (auto computed = computed_flow_type(flow, flows.size(), ops)) return *computed;
    }
    return "DATA";
  }

  // CodeManager.addReferencesForInstruction.
  Result<void> add_references(const program::InstructionReader::Parsed& parsed, const std::string& flow_type, int flags, const std::vector<std::uint32_t>& context) {
    const program::Instruction& in = parsed.instruction;
    std::vector<Address> flows = parsed.flows;
    auto ops = reader_.parsed_pcode(in.address, context);
    if (!ops) ops = std::vector<lang::PcodeOpData>{};
    // The propagator's next, and would only work it out again.
    const auto keep = [&] {
      if (flags == 0) reader_.remember_pcode(in.address, std::move(*ops));
    };
    std::set<Address> inputs, results;
    objects(*ops, inputs, results);
    const std::string flow = program::modified_flow_type(flow_type, flags >> 1);
    int remaining = static_cast<int>(flows.size());
    // InstructionDB.getDefaultFlows: none for a single flow that a RETURN override takes away.
    constexpr int kReturnOverride = 4;  // FlowOverride.RETURN
    const std::vector<Address> default_flows =
        ((flags & kFlowOverrideMask) >> 1) == kReturnOverride && parsed.flows.size() == 1 ? std::vector<Address>{} : parsed.flows;
    // Redisassembly mode: the instruction's old DEFAULT memory references, each reused by a new one
    // of its operand, address and type, the rest deleted at the end.
    old_refs_.clear();
    if (redo_flags_ != nullptr) {
      if (const auto it = model_.references().from().find(in.address); it != model_.references().from().end()) {
        for (const program::Reference& ref : it->second) {
          if (ref.source == e_.default_source_ && ref.to.valid() && ref.to.space->is_memory()) old_refs_.push_back(ref);
        }
      }
    }
    const auto operand_type = [&](int op, Address to) -> std::optional<std::string> {
      if (program_.registers().at(to.space, to.offset, 0) != nullptr) return std::nullopt;
      std::string type = default_ref_type(in, flow, default_flows, *ops, op, to, inputs, results);
      const bool is_flow = type != "DATA" && type != "READ" && type != "WRITE" && type != "READ_WRITE" && type != "INDIRECTION";
      if (is_flow || type == "INDIRECTION") {
        for (Address& candidate : flows) {
          if (candidate == to) {
            candidate = Address{};
            return type;
          }
        }
        if (type != "INDIRECTION") type = "DATA";
      }
      return type;
    };
    const int count = static_cast<int>(in.operands.size());
    for (int op = 0; op < count; ++op) {
      int seen = 0;
      std::optional<Address> primary;
      for (const program::OpObject& object : in.operands[static_cast<std::size_t>(op)]) {
        if (object.kind != program::OpObject::Kind::Address) continue;
        ++seen;
        if (const auto type = operand_type(op, object.address)) {
          if (auto r = add_default(in.address, object.address, *type, op, primary); !r) return r;
          --remaining;
        }
      }
      if (seen == 0 && remaining > 0) {
        if (const auto& address = in.op_address[static_cast<std::size_t>(op)]) {
          if (const auto type = operand_type(op, *address)) {
            if (auto r = add_default(in.address, *address, *type, op, primary); !r) return r;
            --remaining;
          }
        }
      }
      if (primary) {
        if (auto r = e_.set_reference_primary(in.address, *primary, op, true); !r) return r;
      }
    }
    std::optional<Address> mnemonic;
    constexpr int kMnemonic = -1;
    for (const Address& to : flows) {
      if (!to.valid() || !to.space->is_memory()) continue;
      const std::string type = default_flow_type(flow, default_flows.size(), *ops, to).value_or("INVALID");
      const program::FlowTypeInfo f = program::flow_type_info(flow);
      const bool fall = program::flow_type_info(type).jump && to.offset == in.address.offset + static_cast<std::uint64_t>(in.length) && f.fall;
      if (fall) continue;
      if (auto r = add_default(in.address, to, type, kMnemonic, mnemonic); !r) return r;
    }
    keep();
    if (mnemonic) {
      if (auto r = e_.set_reference_primary(in.address, *mnemonic, kMnemonic, true); !r) return r;
    }
    // What's left of the old ones goes.
    for (const program::Reference& ref : old_refs_) {
      if (auto r = e_.remove_reference(ref.from, ref.to, ref.op); !r) return r;
    }
    old_refs_.clear();
    return {};
  }

  // addDefaultMemoryReferenceIfMissing: `primary` is the operand's primary reference so far (the
  // first one added, or one reused that was primary).
  Result<void> add_default(Address from, Address to, const std::string& type, int op, std::optional<Address>& primary) {
    if (redo_flags_ != nullptr) {
      // removeOldReference: the first old one of the operand and address goes from the list, and
      // is reused if its type is the same.
      const int wanted = e_.ref_type(type);
      const auto old = std::ranges::find_if(old_refs_, [&](const program::Reference& r) { return r.op == op && r.to == to; });
      if (old != old_refs_.end()) {
        const program::Reference was = *old;
        old_refs_.erase(old);
        // A type is stored as a byte: compared as one (INVALID's -2 reads back as 254).
        if (static_cast<std::int8_t>(static_cast<std::uint8_t>(was.type)) == static_cast<std::int8_t>(static_cast<std::uint8_t>(wanted))) {
          if (was.primary) primary = to;
          return {};
        }
      }
      if (auto r = e_.add_memory_reference(from, to, wanted, e_.default_source_, op); !r) return r;
      if (!primary) primary = to;
      return {};
    }
    auto there = e_.has_reference(from, to, op);
    if (!there) return std::unexpected(there.error());
    if (!primary) primary = to;
    if (*there) return {};
    return e_.add_memory_reference(from, to, e_.ref_type(type), e_.default_source_, op);
  }

  const std::map<Address, int>* redo_flags_ = nullptr;
  std::vector<program::Reference> old_refs_;
  int placed_override_ = 0;  ///< the length override the instruction just placed has, if any
  std::optional<std::pair<Address, Address>> tail_;  ///< what a block's last instruction's override leaves out
  bool mark_bad_ = true, mark_unimplemented_pcode_ = true, restrict_to_execute_ = false;
  Editor& e_;
  listing::ListingModel& model_;
  program::InstructionReader& reader_;
  program::Program& program_;
  const program::Register* reg_ = nullptr;
  const program::AddressSet* restricted_ = nullptr;
  bool follow_ = true;
  program::ContextFlow flow_;
  bool nested_slot_ = false;
  program::RepeatedBytes repeats_;
  const program::AddressSet* repeat_ignored_ = nullptr;
  std::map<Address, Existing> placed_;  // this run's instructions
  std::set<Address> removed_;           // what this run cleared, which the model still shows
  bool reading_pending_ = false;        // the reader sees the step's bytes while this runs
  FlowQueue seeds_, priority_, current_;
  std::set<std::tuple<FlowKind, Address, std::optional<Address>>> processed_;
  std::deque<Block> arena_;  // the blocks of the set in hand
  program::AddressSet done_;
};

}  // namespace detail

Result<int> Editor::default_memory_ref_type(Address from, int op, Address to, listing::ListingModel& model) {
  detail::Disassembler disassembler(*this, model);
  auto type = disassembler.memory_ref_type_of(from, op, to);
  if (!type) return std::unexpected(type.error());
  return ref_type(*type);
}

Result<int> Editor::default_stack_ref_type(Address from, int op, listing::ListingModel& model) {
  detail::Disassembler disassembler(*this, model);
  auto type = disassembler.stack_ref_type_of(from, op);
  if (!type) return std::unexpected(type.error());
  return ref_type(*type);
}

// PrototypeManager.getID.
Result<int> Editor::prototype_id(std::span<const std::byte> bytes, Address at, const std::string& context, bool delay_slot, bool has_context) {
  std::string key;
  key.reserve(bytes.size() + context.size() + 2);
  key.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  key += '/';
  key += context;
  key += delay_slot ? "d" : "";
  if (!prototypes_loaded_) {
    prototypes_loaded_ = true;
    std::map<std::int64_t, std::string> contexts;
    if (writer_->find_table(kContextTable) != nullptr) {
      auto scanned = writer_->scan(kContextTable, [&](const Record& r) {
        contexts[r.key.integer] = r.values[0].bytes;
        return true;
      });
      if (!scanned) return std::unexpected(scanned.error());
    }
    auto scanned = writer_->scan(kPrototypes, [&](const Record& r) {
      std::string known(r.values[0].bytes);
      known += '/';
      if (const auto it = contexts.find(r.key.integer); it != contexts.end()) known += it->second;
      known += r.values[2].integer != 0 ? "d" : "";
      prototype_ids_.emplace(std::move(known), static_cast<int>(r.key.integer));
      return true;
    });
    if (!scanned) return std::unexpected(scanned.error());
  }
  if (const auto it = prototype_ids_.find(key); it != prototype_ids_.end()) return it->second;
  auto id = writer_->next_key(kPrototypes);
  if (!id) return std::unexpected(id.error());
  auto address = address_key(at);
  if (!address) return std::unexpected(address.error());
  Record row;
  row.key = long_value(*id);
  db::Value delay = byte_value(delay_slot ? 1 : 0);
  delay.kind = db::FieldKind::Boolean;
  row.values = {binary_value(std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size())), long_value(*address), delay};
  if (auto w = writer_->put(kPrototypes, row); !w) return std::unexpected(w.error());
  if (has_context) {
    Record value;
    value.key = long_value(*id);
    value.values = {string_value(context)};
    if (auto w = writer_->put(kContextTable, value); !w) return std::unexpected(w.error());
  }
  prototype_ids_.emplace(std::move(key), static_cast<int>(*id));
  prototypes_added_.insert(*id);
  return static_cast<int>(*id);
}

void Editor::forget_prototypes() {
  prototypes_loaded_ = false;
  prototype_ids_.clear();
  prototype_unimplemented_.clear();
  prototypes_added_.clear();
}

Result<program::AddressSet> Editor::disassemble(Address start, listing::ListingModel& model, const program::AddressSet* restricted, bool follow) {
  return disassemble(start, model, DisassembleOptions{.restricted = restricted, .follow = follow});
}

Result<program::AddressSet> Editor::disassemble(Address start, listing::ListingModel& model, const DisassembleOptions& options) {
  detail::Disassembler disassembler(*this, model);
  disassembler.set_repeats(options.repeat_ignored, options.repeat_limit);
  if (options.future != nullptr) disassembler.futures() = std::move(*options.future);
  if (options.redisassembly != nullptr) disassembler.set_redisassembly(options.redisassembly);
  if (options.low_bit_mode) disassembler.set_low_bit_mode(start);
  auto made = disassembler.run(start, options.restricted, options.follow);
  if (options.future != nullptr) *options.future = std::move(disassembler.futures());
  return made;
}

// InstructionDB.setFlowOverride.
Result<void> Editor::set_flow_override(Address at, int flow_override, listing::ListingModel& model) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto row = writer_->get(kInstructions, long_value(*key));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no instruction at " + program::ghidra_address_string(at));
  Record r = **row;
  const int flags = static_cast<int>(r.values[1].integer) & 0xff;
  const int was = (flags & kFlowOverrideMask) >> 1;
  if (was == flow_override) return {};
  r.values[1] = byte_value((flags & ~kFlowOverrideMask) | (flow_override << 1));
  if (auto w = writer_->put(kInstructions, r); !w) return w;
  const program::InstructionReader::Stored stored{at, static_cast<int>(r.values[0].integer), flags};
  auto instruction = model.instruction_reader().get(stored);
  if (!instruction) return std::unexpected(instruction.error());
  detail::Disassembler disassembler(*this, model);
  return disassembler.follow_flow_override(at, instruction->proto_flow, was, flow_override, instruction->in_delay_slot);
}

Result<int> Editor::instruction_flags(Address at) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto row = writer_->get(kInstructions, long_value(*key));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no instruction at " + program::ghidra_address_string(at));
  return static_cast<int>((**row).values[1].integer) & 0xff;
}

Result<void> Editor::set_instruction_flags(Address at, int flags) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto row = writer_->get(kInstructions, long_value(*key));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no instruction at " + program::ghidra_address_string(at));
  Record r = **row;
  r.values[1] = byte_value(flags);
  return writer_->put(kInstructions, r);
}

// getLengthOverrideFallThrough: past the prototype's length and its delay slots, if its flow lets
// it fall through.
Result<std::optional<Address>> Editor::length_override_fall(Address at) {
  auto flags = instruction_flags(at);
  if (!flags) return std::unexpected(flags.error());
  if ((*flags & kLengthOverrideMask) == 0) return std::optional<Address>{};
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto row = writer_->get(kInstructions, long_value(*key));
  if (!row) return std::unexpected(row.error());
  auto proto = writer_->get(kPrototypes, long_value((**row).values[0].integer));
  if (!proto) return std::unexpected(proto.error());
  if (!proto->has_value()) return fail(Errc::NotFound, "an instruction without its prototype");
  if (flow_model_ != nullptr) {
    const program::InstructionReader::Stored stored{at, static_cast<int>((**row).values[0].integer), *flags};
    auto instruction = flow_model_->instruction_reader().get(stored);
    if (instruction && !program::flow_type_info(instruction->flow_type()).fall) return std::optional<Address>{};
    if (instruction) return std::optional<Address>{Address{at.space, at.offset + static_cast<std::uint64_t>(flow_model_->instruction_reader().fall_offset(stored))}};
  }
  return std::optional<Address>{Address{at.space, at.offset + (**proto).values[0].bytes.size()}};
}

// addLengthOverrideFallthroughRef.
Result<void> Editor::add_length_override_fall(Address at) {
  auto flags = instruction_flags(at);
  if (!flags) return std::unexpected(flags.error());
  if ((*flags & kFallThroughOverride) != 0) return {};
  auto fall = length_override_fall(at);
  if (!fall) return std::unexpected(fall.error());
  if (!*fall) return {};
  return add_memory_reference(at, **fall, ref_fall_through_, user_source_, kMnemonicOperand);
}

Result<void> Editor::fall_through_changed(Address from, std::optional<Address> to, int op) {
  if (clearing_fall_throughs_) return {};
  auto key = address_key(from);
  if (!key) return std::unexpected(key.error());
  auto row = writer_->get(kInstructions, long_value(*key));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) {
    if (to) return remove_reference(from, *to, op);
    return {};
  }
  if (auto r = clear_fall_through_refs(from, to); !r) return r;
  auto flags = instruction_flags(from);
  if (!flags) return std::unexpected(flags.error());
  if (!to) {
    if (auto r = set_instruction_flags(from, *flags & ~kFallThroughOverride); !r) return r;
    return add_length_override_fall(from);
  }
  auto fall = length_override_fall(from);
  if (!fall) return std::unexpected(fall.error());
  return set_instruction_flags(from, *to != *fall ? *flags | kFallThroughOverride : *flags & ~kFallThroughOverride);
}

// InstructionDB.clearFallThroughOverride.
Result<void> Editor::clear_fall_through_override(Address at) {
  auto flags = instruction_flags(at);
  if (!flags) return std::unexpected(flags.error());
  if ((*flags & kFallThroughOverride) == 0) return {};
  if (auto r = clear_fall_through_refs(at, std::nullopt); !r) return r;
  if (auto r = set_instruction_flags(at, *flags & ~kFallThroughOverride); !r) return r;
  return add_length_override_fall(at);
}

// InstructionDB.setFallThrough.
Result<void> Editor::set_fall_through(Address at, std::optional<Address> to, listing::ListingModel& model) {
  auto flags = instruction_flags(at);
  if (!flags) return std::unexpected(flags.error());
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto row = writer_->get(kInstructions, long_value(*key));
  if (!row) return std::unexpected(row.error());
  const program::InstructionReader::Stored stored{at, static_cast<int>((**row).values[0].integer), *flags};
  auto instruction = model.instruction_reader().get(stored);
  if (!instruction) return std::unexpected(instruction.error());
  std::optional<Address> standard;
  if (instruction->proto_falls) standard = Address{at.space, at.offset + static_cast<std::uint64_t>(model.instruction_reader().fall_offset(stored))};
  if (to == standard) return clear_fall_through_override(at);
  if (!to) {
    if (auto r = clear_fall_through_refs(at, std::nullopt); !r) return r;
    return set_instruction_flags(at, *flags | kFallThroughOverride);
  }
  return add_memory_reference(at, *to, ref_fall_through_, user_source_, kMnemonicOperand);
}

namespace {

// The handlers' lists of what's relocated by the image base, by ELF type.
bool elf_type_moves(std::string_view processor, int bits, int type) {
  if (processor == "x86" && bits == 64) return type == 1 || (type >= 5 && type <= 8) || type == 28 || type == 37 || type == 38;
  if (processor == "x86" && bits == 32) return type == 1 || type == 2 || (type >= 3 && type <= 10);
  if (processor == "ARM" && bits == 32) return type == 0 || type == 2 || type == 3 || type == 21 || type == 23 || (type >= 27 && type <= 30);
  if (processor == "SuperH4" && bits == 32) return type == 1 || type == 2 || (type >= 163 && type <= 165);
  return false;
}

}  // namespace

// RelocationFixupCommand and its handlers.
Result<std::vector<Editor::StashedInstruction>> Editor::fix_relocations(Address old_base, Address new_base, listing::ListingModel& model) {
  std::vector<StashedInstruction> stashed;
  std::set<Address> lost;  // cleared, and not to be put back
  auto relocations = program_->relocations();
  if (!relocations) return std::unexpected(relocations.error());
  const std::string format = program_->option("Program Information", "Executable Format").value_or("");
  const std::string& id = program_->language_id();
  const std::string processor = id.substr(0, id.find(':'));
  const auto size_at = id.find(':', id.find(':') + 1) + 1;
  const int bits = std::stoi(id.substr(size_at, id.find(':', size_at) - size_at));
  const bool elf = format.starts_with("Executable and Linking Format");
  const bool pe = format.starts_with("Portable Executable") && processor == "x86";
  const std::int64_t diff = static_cast<std::int64_t>(new_base.offset - old_base.offset);
  const int pointer_size = types().organization().pointer_size;
  program::InstructionReader& reader = model.instruction_reader();
  std::map<Address, std::byte> written;  // a step doesn't see its own bytes, and two can fix one place
  for (const program::Relocation& relocation : *relocations) {
    const Address at = relocation.address;
    const auto read = [&](int size) -> std::optional<std::uint64_t> {
      std::array<std::byte, 8> bytes{};
      for (int i = 0; i < size; ++i) {  // Memory.getLong reads on into the next block
        const Address a{at.space, at.offset + static_cast<std::uint64_t>(i)};
        const program::MemoryBlock* block = program_->block_at(a);
        if (block == nullptr || !program_->read_block(*block, a.offset - block->start.offset, std::span(bytes).subspan(static_cast<std::size_t>(i), 1))) return std::nullopt;
        const auto seen = written.find(a);
        if (seen != written.end()) bytes[static_cast<std::size_t>(i)] = seen->second;
      }
      std::uint64_t value = 0;
      for (int i = 0; i < size; ++i) {
        const auto byte = static_cast<std::uint64_t>(bytes[static_cast<std::size_t>(program_->big_endian() ? i : size - 1 - i)]);
        value = (value << 8) | byte;
      }
      return value;
    };
    // process32BitRelocation and process64BitRelocation, with an InstructionStasher in the way.
    bool unreadable = false;  // MemoryAccessException, which goes straight to the bookmark
    const auto process = [&](int size) -> Result<bool> {
      const auto value = read(size);
      if (!value) {
        unreadable = true;
        return false;
      }
      const std::uint64_t fresh = *value + static_cast<std::uint64_t>(diff);
      const auto unit = model.defined_unit(at);
      const bool in_code = unit && unit->instruction;
      if (in_code && !lost.contains(unit->first) && std::ranges::none_of(stashed, [&](const StashedInstruction& s) { return s.at == unit->first; })) {
        if (const program::InstructionReader::Stored* it = reader.find(unit->first)) {
          auto facts = reader.flow_facts(*it);
          // InstructionStasher keeps the flow override, and no other.
          StashedInstruction s{unit->first, it->prototype, it->flags & kFlowOverrideMask, facts && (*facts)->in_delay_slot, {}};
          if (const auto refs = model.references().from().find(unit->first); refs != model.references().from().end()) s.references = refs->second;
          if (auto r = clear_code_units(unit->first, unit->last, false, model); !r) return std::unexpected(r.error());
          stashed.push_back(std::move(s));
        }
      }
      // checkRangeForInstructions: the next instruction along stops the write, and what was
      // cleared for it is never put back. So do bytes a length override only hides.
      if (const auto over = model.instruction_over(at); over && !lost.contains(*over) && !(in_code && *over == unit->first)) {
        unreadable = true;
        return false;
      }
      for (int i = 1; i < size; ++i) {
        const auto next = model.defined_unit(Address{at.space, at.offset + static_cast<std::uint64_t>(i)});
        if (!next || !next->instruction || (in_code && next->first == unit->first) || lost.contains(next->first)) continue;
        if (in_code) {
          std::erase_if(stashed, [&](const StashedInstruction& s) { return s.at == unit->first; });
          lost.insert(unit->first);
        }
        unreadable = true;
        return false;
      }
      std::array<std::byte, 8> bytes{};
      for (int i = 0; i < size; ++i) {
        const int shift = 8 * (program_->big_endian() ? size - 1 - i : i);
        bytes[static_cast<std::size_t>(i)] = static_cast<std::byte>((fresh >> shift) & 0xff);
      }
      if (auto r = write_bytes(at, std::span(bytes).first(static_cast<std::size_t>(size)), model, true); !r) return std::unexpected(r.error());
      for (int i = 0; i < size; ++i) written[Address{at.space, at.offset + static_cast<std::uint64_t>(i)}] = bytes[static_cast<std::size_t>(i)];
      return true;
    };
    bool handled = false;
    if (pe) {
      auto done = process(bits == 64 ? 8 : 4);
      if (!done) return std::unexpected(done.error());
      handled = *done;
    } else if (elf && program::relocation_status_name(relocation.status) == "APPLIED" && elf_type_moves(processor, bits, relocation.type)) {
      auto done = process(bits == 64 ? 8 : 4);
      if (!done) return std::unexpected(done.error());
      handled = *done;
    }
    if (!handled && !unreadable && (pointer_size == 4 || pointer_size == 8)) {
      // GenericRefernenceBaseRelocationFixupHandler: if a reference says that's what it holds.
      const auto value = read(pointer_size);
      unreadable = !value;
      if (value) {
        std::uint64_t fresh = *value + static_cast<std::uint64_t>(diff);
        if (pointer_size == 4) fresh &= 0xffffffffU;
        // getReferencesFrom: an instruction's are all at its address, and data's anywhere in it.
        const auto unit = model.defined_unit(at);
        const Address first = unit ? unit->first : at;
        const Address last = unit && !unit->instruction ? unit->last : first;
        const auto& from = model.references().from();
        bool matches = false;
        for (auto refs = from.lower_bound(first); refs != from.end() && refs->first <= last; ++refs) {
          matches = matches || std::ranges::any_of(refs->second, [&](const program::Reference& r) { return r.to.space == new_base.space && r.to.offset == fresh; });
        }
        if (matches) {
          auto done = process(pointer_size);
          if (!done) return std::unexpected(done.error());
          handled = *done;
        }
      }
    }
    if (!handled) {
      const std::string text = "Unhandled Elf relocation fixup (type = " + std::to_string(relocation.type) + ") at address: " + program::ghidra_address_string(at) + ". Reason = " + (unreadable ? "Memory access Exception" : "Unhandled relocation type");
      if (auto r = set_bookmark(at, "Error", "Unhandled Image Base Relocation Fixup", text); !r) return std::unexpected(r.error());
    }
  }
  return stashed;
}

// InstructionStasher.restore.
Result<void> Editor::restore_instructions(const std::vector<StashedInstruction>& stashed, listing::ListingModel& model) {
  detail::Disassembler disassembler(*this, model);
  for (const StashedInstruction& s : stashed) {
    auto key = address_key(s.at);
    if (!key) return std::unexpected(key.error());
    Record row;
    row.key = long_value(*key);
    row.values = {int_value(s.prototype), byte_value(s.flags)};
    if (auto w = writer_->put(kInstructions, row); !w) return w;
    if (auto r = disassembler.add_moved_references(s.at, s.flags, s.in_delay_slot); !r) return r;
    for (const program::Reference& ref : s.references) {
      if (ref.source == default_source_) continue;
      if (auto r = add_memory_reference(s.at, ref.to, ref.type, ref.source, ref.op); !r) return r;
      if (auto r = set_reference_primary(s.at, ref.to, ref.op, ref.primary); !r) return r;  // addReference
    }
  }
  return {};
}

// CodeManager.addMovedInstructionReferences.
Result<void> Editor::add_moved_references(Address from, Address to, std::uint64_t length, listing::ListingModel& model) {
  program::InstructionReader& reader = model.instruction_reader();
  detail::Disassembler disassembler(*this, model);
  for (const auto& [address, s] : reader.all()) {
    if (s.address.space != from.space || s.address.offset < from.offset || s.address.offset - from.offset >= length) continue;
    auto facts = reader.flow_facts(s);
    const Address at{to.space, to.offset + (s.address.offset - from.offset)};
    if (auto r = disassembler.add_moved_references(at, s.flags, facts && (*facts)->in_delay_slot); !r) return r;
  }
  return {};
}

// InstructionDB.doSetLengthOverride and checkLengthOverride.
Result<void> Editor::set_length_override(Address at, int length, listing::ListingModel& model) {
  constexpr int kMaxLengthOverride = 7;
  if (length < 0) return fail(Errc::InvalidArgument, "Negative length not permitted");
  auto flags = instruction_flags(at);
  if (!flags) return std::unexpected(flags.error());
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto row = writer_->get(kInstructions, long_value(*key));
  if (!row) return std::unexpected(row.error());
  auto proto = writer_->get(kPrototypes, long_value((**row).values[0].integer));
  if (!proto) return std::unexpected(proto.error());
  if (!proto->has_value()) return fail(Errc::NotFound, "an instruction without its prototype");
  const int full = static_cast<int>((**proto).values[0].bytes.size());
  if (length >= full) length = 0;
  if (length != 0) {
    const int alignment = model.instruction_reader().sleigh().instruction_alignment();
    if (alignment > 1 && length % alignment != 0) return fail(Errc::InvalidArgument, "Length(" + std::to_string(length) + ") override must be a multiple of " + std::to_string(alignment) + " bytes");
    if (length > kMaxLengthOverride) return fail(Errc::InvalidArgument, "Unsupported length override: " + std::to_string(length));
  }
  const int was = (*flags & kLengthOverrideMask) >> 4;
  if (length == was) return {};
  const int now_length = length != 0 ? length : full, was_length = was != 0 ? was : full;
  if (now_length > was_length) {
    for (std::uint64_t o = at.offset + 1; o <= at.offset + static_cast<std::uint64_t>(now_length) - 1; ++o) {
      const Address here{at.space, o};
      if (const auto unit = model.defined_unit(here); unit && unit->first != at) {
        return fail(Errc::InvalidArgument, "Length override of " + std::to_string(now_length) + " conflicts with code unit at " + program::ghidra_address_string(unit->first));
      }
    }
  }
  if (auto r = set_instruction_flags(at, (*flags & ~kLengthOverrideMask) | (length << 4)); !r) return r;
  return add_length_override_fall(at);
}

Result<void> Editor::check_context_write(const program::Register& base, Address first, Address last) const {
  if (flow_model_ == nullptr) return {};
  const program::Register* context = flow_model_->instruction_reader().context_register();
  if (context == nullptr || context->name != base.name) return {};
  // Only where memory holds the whole range (Memory.contains).
  Address at = first;
  while (true) {
    const program::MemoryBlock* block = program_->block_at(at);
    if (block == nullptr) return {};
    if (block->end() >= last) break;
    at = Address{at.space, block->end().offset + 1};
  }
  // An instruction holding the range's start (getInstructionContaining), or starting in it.
  bool conflict = false;
  if (const auto holding = flow_model_->defined_unit(first); holding && holding->instruction) conflict = true;
  for (const listing::ListingModel::DefinedUnit& unit : flow_model_->defined_units(first, last)) conflict = conflict || unit.instruction;
  if (conflict) return fail(Errc::Locked, "Context register change conflicts with one or more instructions");
  return {};
}

// ProgramRegisterContextDB.setValue: a base register's bytes, mask then value, over a range. What's
// there stays for the bits this register doesn't cover.
Result<void> Editor::set_context_value(const program::Register& base, Address first, Address last, const program::ContextValue& value) {
  if (auto r = check_context_write(base, first, last); !r) return r;
  detail::RangeMap map(*writer_, *program_, "Register_" + base.name, db::FieldKind::Binary, false, [this](Address a) { return address_key(a); });
  std::string bytes(value.mask.begin(), value.mask.end());
  bytes.append(value.value.begin(), value.value.end());
  return map.change(first, last, over_bits(binary_value(bytes)));
}

Result<void> Editor::set_register_value(std::string_view name, Address first, Address last, std::optional<std::uint64_t> value) {
  const program::Register* reg = program_->registers().find(name);
  if (reg == nullptr) return fail(Errc::NotFound, "no register " + std::string(name));
  const program::Register& base = program_->registers().base(*reg);
  if (auto r = check_context_write(base, first, last); !r) return r;  // setValue and remove alike
  const auto size = static_cast<std::size_t>(base.num_bytes);
  std::vector<std::uint8_t> mask(size, 0), bits(size, 0);
  for (int i = 0; i < reg->bit_length; ++i) {
    const int bit = reg->lsb_in_base + i;
    const auto byte = size - 1 - static_cast<std::size_t>(bit / 8);
    if (byte >= size) continue;
    mask[byte] |= static_cast<std::uint8_t>(1U << (bit % 8));
    if (value && i < 64 && ((*value >> i) & 1U) != 0) bits[byte] |= static_cast<std::uint8_t>(1U << (bit % 8));
  }
  detail::RangeMap map(*writer_, *program_, "Register_" + base.name, db::FieldKind::Binary, false, [this](Address a) { return address_key(a); });
  std::string bytes(mask.begin(), mask.end());
  bytes.append(bits.begin(), bits.end());
  if (value) return map.change(first, last, over_bits(binary_value(bytes)));
  if (reg == &base) return map.paint(first, last, std::nullopt);
  // RegisterValueStore.clearValue: the others keep theirs.
  return map.change(first, last, [&](const std::optional<db::Value>& was) -> std::optional<db::Value> {
    if (!was || was->bytes.size() != size * 2) return was;
    db::Value out = *was;
    bool any = false;
    for (std::size_t i = 0; i < size; ++i) {
      out.bytes[i] = static_cast<char>(static_cast<unsigned char>(out.bytes[i]) & ~mask[i]);
      out.bytes[size + i] = static_cast<char>(static_cast<unsigned char>(out.bytes[size + i]) & ~mask[i]);
      any = any || out.bytes[i] != 0;
    }
    return any ? std::optional(out) : std::nullopt;
  });
}

Result<void> Editor::set_register_bits(std::string_view name, Address first, Address last, std::span<const std::uint8_t> bytes) {
  const program::Register* reg = program_->registers().find(name);
  if (reg == nullptr) return fail(Errc::NotFound, "no register " + std::string(name));
  const program::Register& base = program_->registers().base(*reg);
  if (bytes.size() != static_cast<std::size_t>(base.num_bytes) * 2) return fail(Errc::InvalidArgument, "the bits aren't " + base.name + "'s width twice");
  detail::RangeMap map(*writer_, *program_, "Register_" + base.name, db::FieldKind::Binary, false, [this](Address a) { return address_key(a); });
  return map.change(first, last, over_bits(binary_value(std::string(bytes.begin(), bytes.end()))));
}

// CodeManager.clearCodeUnits, with what it takes along.
Result<void> Editor::clear_code_units(Address start, Address end, bool clear_context, listing::ListingModel& model) {
  const auto unit = [&](Address a) { return model.defined_unit(a); };
  if (const auto first = unit(start)) start = first->first;
  // adjustStartForDelaySlot and adjustEndForDelaySlot.
  while (model.is_instruction(start) && model.in_delay_slot(start)) {
    const auto before = unit(Address{start.space, start.offset - 1});
    if (!before) break;
    start = before->first;
  }
  if (const auto last = unit(end)) {
    end = last->last;
    Address at = last->first;
    bool follow = last->instruction && (model.has_delay_slots(at) || model.in_delay_slot(at));
    while (follow) {
      const auto next = unit(Address{end.space, end.offset + 1});
      if (!next || !next->instruction) break;
      follow = model.in_delay_slot(next->first);
      if (follow) end = next->last;
    }
  }
  // removeAllReferencesFrom.
  std::vector<Address> sources;
  for (const auto& [from, list] : model.references().from()) {
    if (from.space == start.space && start.offset <= from.offset && from.offset <= end.offset) sources.push_back(from);
  }
  for (const Address& from : sources) {
    if (auto r = remove_references_from(from); !r) return r;
  }
  // equateTable.deleteAddressRange.
  if (auto equates = model.program().equates()) {
    for (const program::Equate& equate : *equates) {
      for (const program::EquateRef& ref : equate.refs) {
        if (ref.address.space != start.space || ref.address.offset < start.offset || ref.address.offset > end.offset) continue;
        if (auto gone = remove_equate_reference(ref.address, ref.operand); !gone) return std::unexpected(gone.error());
      }
    }
  }
  // deleteAddressRange (AddressRecordDeleter): what's defined, in each run of keys the range
  // covers (getKeyRanges without INDEX_CREATE, so no base is made for it).
  for (const program::AddressMap::KeyRange& range : program_->address_map().key_ranges(start.space)) {
    const std::uint64_t last = range.first + static_cast<std::uint64_t>(range.last_key - range.first_key);
    if (last < start.offset || end.offset < range.first) continue;
    const db::Value from = long_value(range.first_key + static_cast<std::int64_t>(std::max(start.offset, range.first) - range.first));
    const db::Value to = long_value(range.first_key + static_cast<std::int64_t>(std::min(end.offset, last) - range.first));
    for (const std::string_view table : {kInstructions, kData}) {
      if (writer_->find_table(table) == nullptr) continue;
      if (auto gone = writer_->erase_range(table, from, to); !gone) return std::unexpected(gone.error());
    }
    // dataManager.deleteAddressRange: the instance settings of what was there, by their address.
    constexpr std::string_view kSettings = "Instance Settings";
    if (writer_->find_table(kSettings) != nullptr) {
      std::vector<db::Value> settings;
      auto at = writer_->index_at_or_after(kSettings, 0, from);
      for (; at && *at && (**at).first.integer <= to.integer; at = writer_->index_next(kSettings, 0, (**at).first, (**at).second, true)) settings.push_back((**at).second);
      if (!at) return std::unexpected(at.error());
      for (const db::Value& key : settings) {
        if (auto gone = writer_->erase(kSettings, key); !gone) return std::unexpected(gone.error());
      }
    }
  }
  cleared_.emplace_back(start, end);
  if (clear_context && model.instruction_reader().context_register() != nullptr) {
    const std::string name = "Register_" + model.instruction_reader().context_register()->name;
    if (writer_->find_table("Range Map - " + name) != nullptr) {
      detail::RangeMap map(*writer_, *program_, name, db::FieldKind::Binary, false, [this](Address a) { return address_key(a); });
      if (auto r = map.paint(start, end, std::nullopt); !r) return r;
    }
  }
  return {};
}

// CodeManager.createCodeUnit, and addDataReferences. A string runs to its terminator, as
// TerminatedStringDataType and TerminatedUnicodeDataType measure themselves.
Result<void> Editor::create_data(Address at, const TypeSpec& type, listing::ListingModel& model, bool replace, std::optional<int> given) {
  std::optional<std::pair<Address, Address>> clearing;
  if (replace) {
    if (const auto here = model.defined_unit(at); here && here->first == at && !here->instruction) clearing = std::pair{here->first, here->last};
  }
  return place_data(at, type, model, clearing, given);
}

Result<std::pair<int, bool>> Editor::data_length(Address at, const TypeSpec& type, std::optional<int> given) {
  int length = type_length(type);
  // The dynamic types are built-ins: a type of one's name that isn't (Go's "string" structure) is
  // measured as any other.
  const bool builtin = type.kind == TypeSpec::Kind::Builtin || [&] {
    if (type.kind != TypeSpec::Kind::Stored || type.id == 0) return false;
    const program::DataTypeRecord* r = types().find(type.id);
    return r != nullptr && r->builtin != nullptr;
  }();
  const std::string name = builtin ? type_text(type) : std::string();
  const int char_size = name == "string" || name == "string-utf8" || name == "TerminatedCString" ? 1
                        : name == "unicode" || name == "TerminatedUnicode"                       ? 2
                        : name == "unicode32" || name == "TerminatedUnicode32"                   ? 4
                                                                                                  : 0;
  if (name == "PEx64_UnwindInfo" && !given) {
    const auto info = program::pex64_unwind_info(memory_reader(at));
    if (!info || info->length <= 0) return fail(Errc::InvalidArgument, "Failed to resolve data length for " + name);
    return std::pair{static_cast<int>(info->length), true};
  }
  if (!given) {
    // The resource types measure themselves from the bytes there (getLength, or their components').
    const bool big = program_->big_endian();
    std::optional<std::int64_t> measured;
    bool resource = true;
    if (name == "PNG-Image") {
      measured = program::png_length(memory_reader(at));
    } else if (name == "GIF-Image") {
      measured = program::gif_length(memory_reader(at));
    } else if (name == "WAVE-Sound") {
      measured = program::wave_length(memory_reader(at), big);
    } else if (name == "MIDI-Score") {
      measured = program::midi_length(memory_reader(at));
    } else if (name == "BitmapResource" || name == "IconResource") {
      measured = program::components_length(program::bitmap_components(memory_reader(at), name == "IconResource", big));
    } else if (name == "GroupIconResource") {
      measured = program::components_length(program::group_icon_components(memory_reader(at), big));
    } else if (name == "MenuResource") {
      measured = program::components_length(program::menu_components(memory_reader(at), big));
    } else if (name == "DialogResource") {
      measured = program::components_length(program::dialog_components(memory_reader(at), at.offset, big));
    } else if (name == "WEVTResource") {
      measured = program::components_length(program::wevt_components(memory_reader(at), at.offset, at.space->max_offset(), big).components);
    } else if (name == "MUIResource") {
      measured = program::components_length(program::mui_components(memory_reader(at), at.offset, at.space->max_offset(), big).components);
    } else if (name == "IMAGE_RICH_HEADER") {
      measured = program::components_length(program::rich_table_components(memory_reader(at), big));
    } else {
      resource = false;
    }
    if (resource) {
      if (!measured || *measured <= 0) return fail(Errc::InvalidArgument, "Failed to resolve data length for " + name);
      return std::pair{static_cast<int>(*measured), true};
    }
  }
  if ((name == "uleb128" || name == "sleb128") && !given) {
    // LEB128.getLength: to the first byte without its high bit, within 10.
    for (int i = 0; i < 10; ++i) {
      const Address a{at.space, at.offset + static_cast<std::uint64_t>(i)};
      const program::MemoryBlock* in = program_->block_at(a);
      std::array<std::byte, 1> byte{};
      if (in == nullptr || !in->initialized() || !program_->read_block(*in, a.offset - in->start.offset, byte)) break;
      if ((static_cast<std::uint8_t>(byte[0]) & 0x80) == 0) return std::pair{i + 1, true};
    }
    return fail(Errc::InvalidArgument, "Failed to resolve data length for " + name);
  }
  if (name == "PascalUnicode" || name == "PascalString" || name == "PascalString255") {
    // A counted string: its count (a byte for PascalString255, else a word), then that many
    // characters, whatever length it's given (getPascalLength ignores Dynamic.getLength's).
    const bool short_count = name != "PascalString255";
    std::array<std::byte, 2> count{};
    const program::MemoryBlock* in = program_->block_at(at);
    if (in == nullptr || !in->initialized() || !program_->read_block(*in, at.offset - in->start.offset, std::span(count.data(), short_count ? 2 : 1))) {
      return fail(Errc::InvalidArgument, "Failed to resolve data length for " + name);
    }
    const bool big = program_->big_endian();
    const int n = !short_count ? static_cast<int>(count[0]) : big ? (static_cast<int>(count[0]) << 8) | static_cast<int>(count[1]) : (static_cast<int>(count[1]) << 8) | static_cast<int>(count[0]);
    return std::pair{(short_count ? 2 : 1) + n * (name == "PascalUnicode" ? 2 : 1), true};
  }
  if (name == "AndroidElfRelocationTable" && !given) {
    // DynamicDataType.getLength: what its components read from memory there.
    const auto table = program::android_relocation_table(memory_reader(at));
    if (!table || table->length <= 0) return fail(Errc::InvalidArgument, "Failed to resolve data length for " + name);
    return std::pair{static_cast<int>(table->length), true};
  }
  const bool sized = char_size != 0 || (length <= 0 && given);
  // A terminated string runs to its terminator whatever length it's given
  // (getNullTerminatedLength measures NULL_TERMINATED_UNBOUNDED as far as it must).
  const bool terminated = name.starts_with("Terminated");
  if (sized && given && !terminated) {
    length = *given;
  } else if (char_size != 0) {
    // getNullTerminatedLength: through any blocks that follow on, to a terminator it has to find.
    constexpr int kMaxStringLength = 16384;
    length = -1;
    for (int offset = 0; length < 0 && offset < kMaxStringLength; offset += char_size) {
      bool terminator = true;
      for (int i = 0; i < char_size; ++i) {
        const Address a{at.space, at.offset + static_cast<std::uint64_t>(offset + i)};
        const program::MemoryBlock* in = program_->block_at(a);
        std::array<std::byte, 1> byte{};
        if (in == nullptr || !in->initialized() || !program_->read_block(*in, a.offset - in->start.offset, byte)) return fail(Errc::InvalidArgument, "Failed to resolve data length for " + name);
        written_.overlay(a, byte);  // bytes this step wrote, as setBytes before createData leaves them
        terminator = terminator && byte[0] == std::byte{0};
      }
      if (terminator) length = offset + char_size;
    }
  }
  if (length <= 0) return fail(Errc::InvalidArgument, "Failed to resolve data length for " + name);
  return std::pair{length, sized};
}

Result<void> Editor::check_data_room(Address at, const TypeSpec& type, listing::ListingModel& model, std::optional<int> length, ClearData clear) {
  std::optional<std::pair<Address, Address>> clearing;
  if (clear != ClearData::None) {
    if (length && *length <= 0) length.reset();
    const auto measure = [&]() -> Result<std::uint64_t> {
      auto measured = data_length(at, type, length);
      if (!measured) return std::unexpected(measured.error());
      return static_cast<std::uint64_t>(measured->first);
    };
    auto plan = plan_data(at, model, clear, measure, [&] { return type_text(type); }, [&](std::int64_t id) { return existing_type_id(type) == id; });
    if (!plan) return std::unexpected(plan.error());
    if (plan->there) return {};
    clearing = plan->clearing;
  }
  auto room = data_room(at, type, model, clearing, length);
  if (!room) return std::unexpected(room.error());
  return {};
}

Result<std::pair<int, bool>> Editor::data_room(Address at, const TypeSpec& type, listing::ListingModel& model,
                                               const std::optional<std::pair<Address, Address>>& clearing, std::optional<int> given) {
  auto measured = data_length(at, type, given);
  if (!measured) return std::unexpected(measured.error());
  if (auto r = data_room(at, static_cast<std::uint64_t>(measured->first), model, clearing); !r) return std::unexpected(r.error());
  return *measured;
}

Result<void> Editor::data_room(Address at, std::uint64_t length, listing::ListingModel& model, const std::optional<std::pair<Address, Address>>& clearing) {
  if (length == 0) return fail(Errc::InvalidArgument, "Failed to resolve data length");
  const program::MemoryBlock* block = program_->block_at(at);
  const Address last{at.space, at.offset + length - 1};
  // Memory.contains: one block or several, with no gap.
  bool contained = block != nullptr;
  for (const program::MemoryBlock* in = block; contained && in->start.offset + in->length - 1 < last.offset;) {
    in = program_->block_at(Address{at.space, in->start.offset + in->length});
    contained = in != nullptr;
  }
  if (!contained) return fail(Errc::InvalidArgument, "Insufficent memory at address " + program::ghidra_address_string(at) + " (length: " + std::to_string(length) + " bytes)");
  // What's being cleared first is out of the way, and so is what this step has cleared already:
  // whatever overlaps the ranges cleared.
  const auto overlaps = [](const listing::ListingModel::DefinedUnit& unit, const std::pair<Address, Address>& range) {
    return unit.first.space == range.first.space && unit.first.offset <= range.second.offset && range.first.offset <= unit.last.offset;
  };
  const auto going = [&](const listing::ListingModel::DefinedUnit& unit) {
    if (clearing && overlaps(unit, *clearing)) return true;
    return std::ranges::any_of(cleared_, [&](const auto& range) { return overlaps(unit, range); });
  };
  for (std::uint64_t o = at.offset;; ++o) {
    const Address a{at.space, o};
    if (const auto unit = model.defined_unit(a); unit && !going(*unit)) {
      return fail(Errc::InvalidArgument, std::string("Conflicting ") + (unit->instruction ? "instruction" : "data") + " exists at address " + program::ghidra_address_string(unit->first) + " to " +
                                             program::ghidra_address_string(unit->last));
    }
    if (o == last.offset) break;
  }
  // checkValidAddressRange's data record before: as long as DataDB.computeLength makes it once
  // what's cleared is gone, so a structure cut short by what was cleared grows into the range.
  if (const auto before = model.data_before(at, going); before && before->second > 0) {
    const Address end{at.space, before->first.offset + static_cast<std::uint64_t>(before->second) - 1};
    if (end.offset >= at.offset) {
      return fail(Errc::InvalidArgument, "Conflicting data exists at address " + program::ghidra_address_string(before->first) + " to " + program::ghidra_address_string(end));
    }
  }
  return {};
}

Result<void> Editor::place_data(Address at, const TypeSpec& type, listing::ListingModel& model, std::optional<std::pair<Address, Address>> clearing,
                                std::optional<int> given) {
  // checkEnoughSpace clears before listing.createData's second try finds whether there's room,
  // and what it cleared stays cleared when there isn't.
  if (clearing) {
    if (auto r = clear_code_units(clearing->first, clearing->second, false, model); !r) return r;
  }
  auto room = data_room(at, type, model, clearing, given);
  if (!room) return std::unexpected(room.error());
  const auto [length, sized] = *room;
  auto id = resolve_type(type);
  if (!id) return std::unexpected(id.error());
  if (*id == 0) return {};  // undefined: nothing to store
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  Record r;
  r.key = long_value(*key);
  r.values = {long_value(*id)};
  if (auto w = writer_->put(kData, r); !w) return w;
  if (sized) {
    constexpr std::string_view kLengths = "Property Map - Lengths";
    if (writer_->find_table(kLengths) == nullptr) {
      db::Schema schema;
      schema.version = 0;
      schema.key_name = "Address";
      db::Column value;
      value.name = "Value";
      value.type.kind = FieldKind::Int;
      value.type.code = static_cast<std::uint8_t>(FieldKind::Int);
      schema.columns.push_back(std::move(value));
      if (auto made = writer_->create_table(kLengths, std::move(schema)); !made) return made;
    }
    Record row;
    row.key = long_value(*key);
    row.values = {int_value(length)};
    if (auto w = writer_->put(kLengths, row); !w) return w;
  }
  return add_data_references(at, type, model);
}

std::optional<std::int64_t> Editor::existing_type_id(const TypeSpec& type) {
  if (!index_types()) return std::nullopt;
  switch (type.kind) {
    case TypeSpec::Kind::Stored: return type.id;
    case TypeSpec::Kind::Builtin: {
      const auto it = type_index_->builtins.find(std::string(type.builtin->name));
      return it == type_index_->builtins.end() ? std::nullopt : std::optional(it->second);
    }
    case TypeSpec::Kind::Pointer: {
      std::int64_t target = -1;
      if (type.target != nullptr) {
        const auto id = existing_type_id(*type.target);
        if (!id) return std::nullopt;
        target = *id;
      }
      const std::int64_t category = target >= 0 ? type_category(TypeSpec::stored(target)) : 0;
      const auto it = type_index_->pointers.find({target, type.count != 0 ? type.count : -1, category});
      return it == type_index_->pointers.end() ? std::nullopt : std::optional(it->second);
    }
    case TypeSpec::Kind::Array: {
      const auto element = existing_type_id(*type.target);
      if (!element) return std::nullopt;
      const auto it = type_index_->arrays.find({*element, type.count, -1, type_category(TypeSpec::stored(*element))});
      return it == type_index_->arrays.end() ? std::nullopt : std::optional(it->second);
    }
    case TypeSpec::Kind::Defined: return std::nullopt;
  }
  return std::nullopt;
}

Result<void> Editor::apply_data(Address at, const TypeSpec& type, listing::ListingModel& model, ClearData clear, std::optional<int> given) {
  if (clear == ClearData::None) return create_data(at, type, model, false, given);
  // DataUtilities.getDtInstance: a length that isn't positive is none, a dynamic type's own.
  if (given && *given <= 0) given.reset();
  const auto measure = [&]() -> Result<std::uint64_t> {
    auto measured = data_length(at, type, given);
    if (!measured) return std::unexpected(measured.error());
    return static_cast<std::uint64_t>(measured->first);
  };
  auto plan = plan_data(at, model, clear, measure, [&] { return type_text(type); }, [&](std::int64_t id) { return existing_type_id(type) == id; });
  if (!plan) return std::unexpected(plan.error());
  if (plan->there) return {};
  // getExternalPointerReference: a pointer over a pointer keeps the old one's external reference.
  std::optional<KeptReference> external;
  if (is_pointer(type)) {
    const program::DefinedData* d = model.defined_data_containing(at);
    if (d != nullptr && d->address == at && d->type != 0 && program::type_kind(d->type) == program::TypeKind::Pointer) {
      auto kept = external_reference_from(at);
      if (!kept) return std::unexpected(kept.error());
      external = *kept;
    }
  }
  if (auto r = place_data(at, type, model, plan->clearing, given); !r) return r;
  if (external) return restore_external_reference(at, *external);
  return {};
}

Result<void> Editor::check_apply_data(Address at, int length, std::string_view name, listing::ListingModel& model, ClearData clear,
                                      const std::function<bool(std::int64_t)>& same) {
  if (length < 1) return fail(Errc::InvalidArgument, "Failed to resolve data length");
  std::optional<std::pair<Address, Address>> clearing;
  if (clear != ClearData::None) {
    auto plan = plan_data(at, model, clear, [&]() -> Result<std::uint64_t> { return static_cast<std::uint64_t>(length); }, [&] { return std::string(name); }, same);
    if (!plan) return std::unexpected(plan.error());
    if (plan->there) return {};
    clearing = plan->clearing;
  }
  return data_room(at, static_cast<std::uint64_t>(length), model, clearing);
}

Result<Editor::DataPlan> Editor::plan_data(Address at, listing::ListingModel& model, ClearData clear, const std::function<Result<std::uint64_t>()>& measure,
                                           const std::function<std::string()>& name, const std::function<bool(std::int64_t)>& same) {
  const auto could_not = [&] { return fail(Errc::InvalidArgument, "Could not create Data at address " + program::ghidra_address_string(at)); };
  const auto no_space = [&] { return fail(Errc::InvalidArgument, "Not enough space to create DataType " + name()); };
  // The type of the data starting at `a`; 0 is undefined.
  const auto stored_type = [&](Address a) -> std::int64_t {
    auto key = address_key(a);
    if (!key) return 0;
    auto r = writer_->get(kData, long_value(*key));
    return r && r->has_value() ? (**r).values.at(0).integer : 0;
  };
  // Undefined.isUndefined: the default, an UndefinedN or an array of either; and isDefaultData's
  // pointers to nothing.
  const auto undefined_builtin = [&](std::int64_t id) {
    if (id == 0) return true;
    const program::DataTypeRecord* r = types().find(id);
    return r != nullptr && r->builtin != nullptr && std::string_view(r->builtin->name).starts_with("undefined");
  };
  const auto undefined = [&](std::int64_t id) {
    if (undefined_builtin(id)) return true;
    const program::DataTypeRecord* r = types().find(id);
    return r != nullptr && r->kind == program::TypeKind::Array && undefined_builtin(r->target);
  };
  const auto default_data = [&](std::int64_t id) {
    if (undefined(id)) return true;
    const program::DataTypeRecord* r = types().find(id);
    return r != nullptr && r->kind == program::TypeKind::Pointer && r->target <= 0;
  };
  // isDataClearingDenied.
  const auto denied = [&](std::int64_t id) { return (clear == ClearData::Undefined && !undefined(id)) || (clear == ClearData::Default && !default_data(id)); };

  // getData: the data at `at`, or with the clear-all modes the data holding it.
  if (program_->block_at(at) == nullptr) return could_not();
  const auto unit = model.defined_unit(at);
  const bool all_modes = clear == ClearData::Undefined || clear == ClearData::Default || clear == ClearData::All;
  std::int64_t existing = 0;
  std::uint64_t existing_length = 1;
  if (unit) {
    if (unit->instruction) return could_not();
    existing = stored_type(unit->first);
    if (unit->first != at && (!all_modes || denied(existing))) return could_not();
  }
  if (!unit || unit->first == at) {
    if (denied(existing)) return could_not();
    if (unit) {
      existing_length = unit->last.offset - unit->first.offset + 1;
      if (same(existing)) return DataPlan{.there = true, .clearing = std::nullopt};
    }
  }
  auto measured = measure();
  if (!measured) return std::unexpected(measured.error());
  const std::uint64_t length = *measured;
  if (at.offset + length - 1 < at.offset) return no_space();
  const Address last{at.space, at.offset + length - 1};
  // listing.createData first, with nothing in the way.
  if (!unit && model.defined_units(at, last).empty()) return DataPlan{};
  std::pair<Address, Address> clearing{at, at};
  if (clear != ClearData::Single) {
    // checkEnoughSpace.
    const Address end{at.space, at.offset + existing_length - 1};
    if (end.offset < last.offset) {
      const auto after = model.defined_units(Address{at.space, end.offset + 1}, last);
      if (std::ranges::any_of(after, [](const auto& u) { return u.instruction; })) return no_space();
      if (!after.empty()) {
        const bool clearable = (clear == ClearData::Undefined || clear == ClearData::Default) && !denied(stored_type(after.front().first));
        if (clearable) {
          // checkForDefinedData.
          for (const auto& u : after) {
            if (denied(stored_type(u.first))) return no_space();
          }
        } else if (clear != ClearData::All) {
          return no_space();
        }
        clearing.second = last;
      }
    }
  }
  return DataPlan{.there = false, .clearing = clearing};
}

// CodeManager.addDataReferences.
program::ByteAt Editor::memory_reader(Address at) const {
  // A MemBuffer from `at`: on through the blocks that follow, as far as they're initialized.
  return [this, at](std::uint64_t offset) -> std::optional<std::uint8_t> {
    const Address a{at.space, at.offset + offset};
    const program::MemoryBlock* in = program_->block_at(a);
    std::array<std::byte, 1> byte{};
    if (in == nullptr || !in->initialized() || !program_->read_block(*in, a.offset - in->start.offset, byte)) return std::nullopt;
    written_.overlay(a, byte);  // what this step has written there
    return static_cast<std::uint8_t>(byte[0]);
  };
}

Result<void> Editor::add_data_references(Address at, const TypeSpec& type, listing::ListingModel& model) {
  const Address source = model.instruction_reader().read_from(at);
  const program::MemoryBlock* block = program_->block_at(source);
  if (block == nullptr || !block->initialized()) return {};
  if (type_text(type) == "AndroidElfRelocationTable") return add_android_references(at);
  if (type_text(type) == "PEx64_UnwindInfo") return add_unwind_info_references(at);
  const int pointer_size = types().organization().pointer_size;
  // Where each pointer is, and a pointer-typedef's component offset (0 for none). An image base
  // offset (ImageBaseOffset32/64) has its own length, and counts from the image base.
  std::map<std::uint64_t, std::int64_t> component_offsets;
  std::map<std::uint64_t, int> image_base_offsets;
  std::map<std::uint64_t, std::int64_t> masks;  // a pointer typedef's OffsetMaskSettingsDefinition
  std::map<std::uint64_t, int> relative_offsets;  // a RELATIVE pointer typedef's: signed, from where it's stored
  // A pointer's own length where it isn't the program's: Pointer32 in a 64-bit program
  // (PointerDataType.getAddressValue reads any length up to 8).
  std::map<std::uint64_t, int> pointer_sizes;
  const auto pointer_at = [&](std::uint64_t offset, int size, std::vector<std::uint64_t>& out) {
    if (size <= 0 || size > 8) return;
    if (size != pointer_size) pointer_sizes[offset] = size;
    out.push_back(offset);
  };
  std::function<void(const TypeSpec&, std::uint64_t, std::vector<std::uint64_t>&)> pointers = [&](const TypeSpec& t, std::uint64_t offset, std::vector<std::uint64_t>& out) {
    if (t.kind == TypeSpec::Kind::Stored && t.id != 0) {
      if (const program::DataTypeRecord* r = types().find(t.id); r != nullptr && r->kind == program::TypeKind::Typedef && r->component_offset != 0) {
        component_offsets[offset] = r->component_offset;
      }
    }
    if (t.kind == TypeSpec::Kind::Pointer) {
      pointer_at(offset, t.count != 0 ? t.count : pointer_size, out);
    } else if (t.kind == TypeSpec::Kind::Builtin) {
      if (std::string_view(t.builtin->repr) == "AbstractPointerTypedefBuiltIn") {
        image_base_offsets[offset] = type_length(t);
        out.push_back(offset);
      } else if (std::string_view(t.builtin->name).starts_with("pointer")) {
        pointer_at(offset, type_length(t), out);
      }
    } else if (t.kind == TypeSpec::Kind::Array) {
      const auto size = static_cast<std::uint64_t>(type_length(*t.target));
      for (int i = 0; i < t.count; ++i) pointers(*t.target, offset + static_cast<std::uint64_t>(i) * size, out);
    } else if (t.kind == TypeSpec::Kind::Stored && t.id != 0) {
      const std::int64_t base = types().typedef_base(t.id);
      const program::DataTypeRecord* own = types().find(t.id);
      if (own != nullptr && own->kind == program::TypeKind::Typedef && own->pointer_type == 1 && program::is_pointer(types(), base)) {
        // An image-base-relative pointer typedef (PointerTypeSettingsDefinition), its own length
        // whatever the program's pointers are, its mask applied first.
        image_base_offsets[offset] = types().length(base);
        if (own->offset_mask != -1) masks[offset] = own->offset_mask;
        out.push_back(offset);
      } else if (own != nullptr && own->kind == program::TypeKind::Typedef && own->pointer_type == 2 && program::is_pointer(types(), base)) {
        // A RELATIVE pointer typedef (Objective-C's small method lists): a signed offset of its own
        // length from where it's stored; 0 is no pointer.
        relative_offsets[offset] = types().length(base);
        out.push_back(offset);
      } else if (program::is_image_base_offset(types(), base)) {
        image_base_offsets[offset] = types().length(base);
        out.push_back(offset);
      } else if (program::is_pointer(types(), base)) {
        pointer_at(offset, types().length(base), out);
      } else if (const program::DataTypeRecord* record = types().find(base); record != nullptr && program::type_kind(base) == program::TypeKind::Array) {
        const auto size = static_cast<std::uint64_t>(types().length(record->target));
        const std::uint64_t whole = static_cast<std::uint64_t>(types().length(base));
        for (std::uint64_t o = 0; size != 0 && o < whole; o += size) pointers(TypeSpec::stored(record->target), offset + o, out);
      } else if (record != nullptr && program::type_kind(base) == program::TypeKind::Composite && !record->is_union) {
        for (const program::TypeComponent& c : record->components) pointers(TypeSpec::stored(c.type), offset + static_cast<std::uint64_t>(c.offset), out);
      }
    }
  };
  std::vector<std::uint64_t> places;
  pointers(type, 0, places);
  std::set<std::uint64_t> segments;  // CodeManager's longSegmentAddressList
  for (const std::uint64_t place : places) {
    const auto relative = image_base_offsets.find(place);
    const auto from_here = relative_offsets.find(place);
    const auto own_size = pointer_sizes.find(place);
    const int size = relative != image_base_offsets.end()  ? relative->second
                     : from_here != relative_offsets.end() ? from_here->second
                     : own_size != pointer_sizes.end()     ? own_size->second
                                                           : pointer_size;
    std::vector<std::byte> bytes(static_cast<std::size_t>(size));
    bool readable = true;  // the next block on can hold the rest of it
    for (int i = 0; readable && i < size; ++i) {
      const Address a{source.space, source.offset + place + static_cast<std::uint64_t>(i)};
      const program::MemoryBlock* in = program_->block_at(a);
      readable = in != nullptr && in->initialized() && program_->read_block(*in, a.offset - in->start.offset, std::span(bytes).subspan(static_cast<std::size_t>(i), 1)).has_value();
    }
    if (!readable) continue;
    std::uint64_t value = 0;
    for (int i = 0; i < size; ++i) {
      const auto byte = static_cast<std::uint64_t>(bytes[program_->big_endian() ? static_cast<std::size_t>(i) : static_cast<std::size_t>(size - 1 - i)]);
      value = (value << 8) | byte;
    }
    if (const auto mask = masks.find(place); mask != masks.end()) {
      if (mask->second == 0) continue;  // "Invalid pointer mask: 0"
      value &= static_cast<std::uint64_t>(mask->second);
    }
    // CodeManager.createReference, on what Data.getValue gives.
    const Address from{at.space, at.offset + place};
    std::optional<Address> target;
    if (from_here != relative_offsets.end()) {
      // PointerDataType.getAddressValue for PointerType.RELATIVE: base.addWrap(offset).
      const int bits = 8 * size;
      const std::uint64_t sign = bits < 64 ? std::uint64_t{1} << (bits - 1) : 0;
      const std::uint64_t offset = bits < 64 && (value & sign) != 0 ? value | ~((sign << 1) - 1) : value;
      if (offset == 0) continue;
      target = Address{from.space, (from.offset + offset) & from.space->max_offset()};
    } else if (relative != image_base_offsets.end() && effective_image_base_) {
      // ImageBaseOffset's value, from the effective image base (a dump's module being marked up).
      const program::AddressSpace* space = effective_image_base_->space;
      if (value == 0) continue;
      std::uint64_t to = effective_image_base_->offset + value * space->word_size;
      if (space->bits < 64) to &= space->max_offset();
      target = Address{space, to};
    } else {
      target = program::pointer_address(*program_, from, value, size, relative != image_base_offsets.end());
    }
    if (!target || !target->space->is_loaded() || target->offset == 0 || target->offset == target->space->max_offset()) continue;
    if (exceeds_segment_limit(segments, *target)) continue;
    // PointerTypedefInspector.getPointerComponentOffset: an offset reference, from the base.
    if (const auto it = component_offsets.find(place); it != component_offsets.end()) {
      const std::uint64_t mask = target->space->max_offset();
      const Address base{target->space, (target->offset - static_cast<std::uint64_t>(it->second)) & mask};
      if (auto ref = add_offset_reference(from, base, true, it->second, ref_type("DATA"), default_source_, 0); !ref) return ref;
      continue;
    }
    if (auto ref = add_memory_reference(from, *target, ref_type("DATA"), default_source_, 0); !ref) return ref;
  }
  return {};
}

bool Editor::exceeds_segment_limit(std::set<std::uint64_t>& segments, const Address& to) {
  // exceedsLimitOn64BitAddressSegments: pointers on random bytes would spread a 64-bit program's
  // references over too many 32-bit segments.
  constexpr std::size_t kMaxSegments = 2;  // CodeManager.MAX_SEGMENT_LIMIT
  if (to.space->bits <= 32) return false;
  const std::uint64_t segment = to.offset >> 32;
  if (segments.contains(segment)) return false;
  if (segments.size() < kMaxSegments) {
    segments.insert(segment);
    return false;
  }
  return true;
}

Result<void> Editor::add_unwind_info_references(Address at) {
  // Its ImageBaseOffset32 components' values: the image base and the offset, each a DATA reference.
  const auto info = program::pex64_unwind_info(memory_reader(at));
  if (!info) return {};
  const auto read = memory_reader(at);
  const program::AddressSpace* space = effective_image_base().space;
  std::set<std::uint64_t> segments;
  for (const std::int64_t offset : info->image_base_offsets) {
    std::uint32_t value = 0;
    for (int i = 3; i >= 0; --i) {
      const auto b = read(static_cast<std::uint64_t>(offset + i));
      if (!b) return {};
      value = (value << 8) | *b;
    }
    const Address to{space, effective_image_base().offset + value};
    if (!to.space->is_loaded() || to.offset == 0 || to.offset == to.space->max_offset() || to.offset > to.space->max_offset()) continue;
    if (exceeds_segment_limit(segments, to)) continue;
    const Address from{at.space, at.offset + static_cast<std::uint64_t>(offset)};
    if (auto ref = add_memory_reference(from, to, ref_type("DATA"), default_source_, 0); !ref) return ref;
  }
  return {};
}

Result<void> Editor::add_android_references(Address at) {
  // AndroidElfRelocationOffset.getValue: an address in the table's physical space, moved by the
  // image base's move since loading; each a DATA reference from its component.
  const auto table = program::android_relocation_table(memory_reader(at));
  if (!table) return {};
  std::int64_t adjustment = 0;
  if (const auto original = program_->option("Program Information", "ELF Original Image Base")) {
    adjustment = static_cast<std::int64_t>(program_->image_base().offset - std::stoull(*original, nullptr, 16));
  }
  const program::AddressSpace* space = at.space->overlay_base != nullptr ? at.space->overlay_base : at.space;
  std::set<std::uint64_t> segments;
  for (const program::AndroidRelocationTable::Offset& o : table->offsets) {
    const auto offset = static_cast<std::uint64_t>(o.value + adjustment);
    if (offset > space->max_offset()) continue;
    const Address to{space, offset};
    if (!to.space->is_loaded() || to.offset == 0 || to.offset == to.space->max_offset()) continue;
    if (exceeds_segment_limit(segments, to)) continue;
    const Address from{at.space, at.offset + static_cast<std::uint64_t>(o.at)};
    if (auto ref = add_memory_reference(from, to, ref_type("DATA"), default_source_, 0); !ref) return ref;
  }
  return {};
}

}  // namespace geryon::edit
