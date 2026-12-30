// Aggressive Instruction Finder (AggressiveInstructionFinderAnalyzer, a prototype): undefined
// bytes that start the way at least four functions start (their first two instructions' masked
// bytes) and pass as a subroutine there disassembled, one start a run, the rest of the set
// scheduled again.

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/context_flow.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;
using program::ContextValue;

constexpr std::string_view kName = "Aggressive Instruction Finder";
constexpr std::string_view kBookmarks = "Create Analysis Bookmarks";
constexpr int kMinimumFunctionCount = 20;

/// new BigInteger(bytes), as a key: the shortest two's complement bytes of the same value; none
/// for no bytes (NumberFormatException).
std::optional<std::vector<std::uint8_t>> big_integer(std::vector<std::uint8_t> b) {
  if (b.empty()) return std::nullopt;
  std::size_t drop = 0;
  while (drop + 1 < b.size() && ((b[drop] == 0x00 && (b[drop + 1] & 0x80) == 0) || (b[drop] == 0xff && (b[drop + 1] & 0x80) != 0))) ++drop;
  b.erase(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(drop));
  return b;
}

/// BigInteger.hashCode: over the magnitude's ints, times the sign.
std::int32_t big_integer_hash(const std::vector<std::uint8_t>& two_complement) {
  const bool negative = (two_complement.front() & 0x80) != 0;
  std::vector<std::uint8_t> magnitude = two_complement;
  if (negative) {
    // Negate: invert and add one, with room for the carry.
    magnitude.insert(magnitude.begin(), 0xff);
    for (std::uint8_t& v : magnitude) v = static_cast<std::uint8_t>(~v);
    for (auto it = magnitude.rbegin(); it != magnitude.rend(); ++it) {
      if (++*it != 0) break;
    }
  }
  std::size_t first = 0;
  while (first < magnitude.size() && magnitude[first] == 0) ++first;
  if (first == magnitude.size()) return 0;
  std::uint32_t hash = 0;
  const std::size_t count = magnitude.size() - first;
  std::size_t at = first;
  // The first int takes what's left over from whole ints.
  std::size_t take = count % 4 == 0 ? 4 : count % 4;
  while (at < magnitude.size()) {
    std::uint32_t word = 0;
    for (std::size_t i = 0; i < take; ++i) word = word << 8 | magnitude[at++];
    hash = 31 * hash + word;
    take = 4;
  }
  return negative ? -static_cast<std::int32_t>(hash) : static_cast<std::int32_t>(hash);
}

/// RegisterValue.hashCode of the base context register's value: its register's offset, its mask
/// then value bytes, its bits.
std::int32_t register_value_hash(const program::Register& base, const ContextValue& v) {
  std::uint32_t bytes = 1;
  for (const std::uint8_t b : v.mask) bytes = 31 * bytes + static_cast<std::uint32_t>(static_cast<std::int8_t>(b));
  for (const std::uint8_t b : v.value) bytes = 31 * bytes + static_cast<std::uint32_t>(static_cast<std::int8_t>(b));
  std::uint32_t h = 1;
  h = 31 * h + static_cast<std::uint32_t>(static_cast<std::int32_t>(base.offset));
  h = 31 * h + bytes;
  h = 31 * h + 0;                                                  // startBit
  h = 31 * h + static_cast<std::uint32_t>(base.bit_length - 1);  // endBit
  return static_cast<std::int32_t>(h);
}

/// getUnsignedValueIgnoreMask.
std::uint64_t unsigned_value(const ContextValue& v) {
  std::uint64_t out = 0;
  for (const std::uint8_t b : v.value) out = out << 8 | b;
  return out;
}

class AggressiveInstructionFinder final : public Analyzer {
 public:
  AggressiveInstructionFinder()
      : Analyzer(std::string(kName),
                 "Finds valid code in undefined bytes that have not been disassembled.\nWARNING: This should not be run unless good code has already been "
                 "found.\nYOU MUST CHECK THE RESULTS, IT MAY CREATE A LOT OF BAD CODE!",
                 AnalyzerType::Byte) {
    set_prototype();
    set_one_time();
    set_priority(priority::kDataTypePropagation + 1);  // DATA_TYPE_PROPOGATION.after()
    add_option({std::string(kBookmarks), true,
                "If checked, an analysis bookmark will be created at the start of each disassembly location where a run of instructions are identified by this "
                "analyzer."});
  }

  Result<bool> added(Manager& manager, const AddressSet& given) override {
    listing::ListingModel& model = manager.model();
    const program::Program& program = manager.program();
    AddressSet set = check_exec_blocks(program, given);
    const std::size_t alignment = static_cast<std::size_t>(model.instruction_reader().alignment());
    // getFunctionCount counts the external functions too.
    const std::size_t function_count = model.functions().entries().size() + model.functions().external_entries().size();
    if (static_cast<int>(function_count) < kMinimumFunctionCount || model.instruction_reader().all().empty()) {
      manager.log("AggressiveInstructionFinder", "Aggressive Instruction Finder Not Run.  Too few functions defined for proper analysis!");
      return true;
    }
    const program::Register* base = model.instruction_reader().context_register();
    if (starts_.empty() || program_ != &program || static_cast<double>(function_count) > static_cast<double>(last_count_) * 1.10) {
      program_ = &program;
      last_count_ = function_count;
      hash_function_starts(model, base);
    }
    const std::vector<std::optional<ContextValue>> contexts = context_set(base);

    PseudoDisassembler pseudo(model);
    while (!set.empty()) {
      if (manager.monitor().canceled()) break;
      const Address min = set.first();
      std::optional<Address> entry;
      if (undefined_at(model, min)) {
        entry = min;
      } else {
        set.remove(min, min);
        entry = first_undefined(model, set);
      }
      if (!entry) return true;
      // The undefined byte, its end aligned as the code is.
      Address max = *entry;
      if (alignment > 1) max.offset += (alignment - 1) - (max.offset % alignment);
      const bool contains = set.contains(*entry);
      set.remove(set.first(), max);
      if (!contains) continue;
      // Each context functions start in: is there a start like this, at least four times, and
      // does it pass as a subroutine?
      std::optional<ContextValue> context;
      std::optional<int> start_count;
      bool valid = false;
      bool failed = false;  // an exception Java only logs: this start is done with
      for (const std::optional<ContextValue>& candidate : contexts) {
        context = candidate;
        const std::vector<std::uint32_t> words = candidate ? pseudo_words(model, base, *entry, *candidate) : std::vector<std::uint32_t>{};
        const auto key = start_key(model, *entry, words);
        if (!key) continue;  // a failed parse (IllegalStateException)
        const auto found = starts_.find(*key);
        start_count = found != starts_.end() ? std::optional<int>(found->second.count) : std::nullopt;
        if (!start_count || *start_count < 4) continue;
        // possibleDisContext.equals(disContext): a null one throws, and the start is skipped.
        if (!found->second.context) {
          failed = true;
          break;
        }
        if (!candidate || !(*found->second.context == *candidate)) continue;
        PseudoContext check(model);
        if (candidate) check.set_value(*base, *entry, unsigned_value(*candidate));
        valid = pseudo.check_valid_subroutine(*entry, check, true, false);
        if (valid) break;
      }
      if (failed || !valid) continue;
      // Pseudo disassembled to see whether this is a good function start.
      int count = 0;
      bool adds_info = false;
      PseudoContext follow(model);
      if (context) follow.set_value(*base, *entry, unsigned_value(*context));
      PseudoDisassembler::FlowProcessor processor;
      processor.follow_flows = [](const PseudoDisassembler::Instruction&) { return true; };
      processor.process = [&](const PseudoDisassembler::Instruction* in) {
        if (in == nullptr) {
          adds_info = false;
          return false;
        }
        ++count;
        const program::FlowTypeInfo flow = program::flow_type_info(in->parsed->instruction.proto_flow);
        if (flow.terminal) return true;
        const std::vector<Address>& flows = in->parsed->flows;
        if (!flows.empty()) {
          if (program.block_at(flows.front()) == nullptr) {
            adds_info = false;
            return false;
          }
          if (flow.call) adds_info = true;                                         // calls always add info
          if (flow.jump && model.is_instruction(flows.front())) adds_info = true;  // jumps must go to code
        }
        return true;
      };
      const AddressSet body = pseudo.follow_sub_flows(*entry, follow, 4000, processor);
      // Not two-instruction routines; one that adds nothing must start like a great many others.
      if (count <= 2 || (!adds_info && start_count.value_or(0) < 50)) continue;
      if (has_data(model, body)) continue;
      // Its context set there, disassembled, and done for this run.
      if (context && base != nullptr) {
        auto r = manager.step(std::string(kName), [&]() -> Result<void> { return manager.editor().set_context_value(*base, *entry, *entry, *context); });
        if (!r) return std::unexpected(r.error());
      }
      AddressSet start;
      start.add(*entry);
      DisassembleCommand disassemble(start, std::nullopt, true);
      if (auto r = disassemble.apply(manager); !r) return std::unexpected(r.error());
      set.remove(disassemble.disassembled());
      if (option_bool(kBookmarks)) {
        auto r = manager.step(std::string(kName), [&]() -> Result<void> {
          return manager.editor().set_bookmark(*entry, "Analysis", "Aggressive Instruction Finder", "Found code");
        });
        if (!r) return std::unexpected(r.error());
      }
      break;
    }
    // A one-time analysis to come back for what's left of the set.
    if (!set.empty()) manager.schedule_one_time(this, set);
    return true;
  }

 private:
  struct Start {
    int count = 0;
    std::optional<ContextValue> context;  ///< the first function's that starts so
  };

  /// checkExecBlocks: just the executable blocks, if any are.
  static AddressSet check_exec_blocks(const program::Program& program, const AddressSet& set) {
    AddressSet exec;
    for (const program::MemoryBlock& b : program.blocks()) {
      if ((b.flags & program::MemoryBlock::Execute) != 0) exec.add(b.start, b.end());
    }
    return exec.empty() ? set : set.intersection(exec);
  }

  /// ProgramContext.getDisassemblyContext: the default there, the stored value over it.
  static std::optional<ContextValue> disassembly_context(listing::ListingModel& model, const program::Register* base, Address a) {
    if (base == nullptr) return std::nullopt;
    const program::ContextFlow flow(model.program(), base, model.register_context());
    ContextValue v = flow.default_value(a);
    if (const auto stored = flow.stored_value(a)) v = v.under(*stored);
    return v;
  }

  /// A PseudoDisassemblerContext started at `a` with a function's context over it, as words.
  static std::vector<std::uint32_t> pseudo_words(listing::ListingModel& model, const program::Register* base, Address a, const ContextValue& over) {
    const std::optional<ContextValue> here = disassembly_context(model, base, a);
    const ContextValue v = here ? here->under(over) : over;
    return program::context_words(v.value);
  }

  /// getMaskedBytes(getInstructionMask()) of what the bytes at `a` parse as under `words` (a
  /// one-byte instruction's mask all ones); none where it doesn't parse.
  static std::optional<std::vector<std::uint8_t>> masked(listing::ListingModel& model, Address a, const std::vector<std::uint32_t>& words) {
    auto masks = model.instruction_reader().masks_at(a, words);
    if (!masks || masks->instruction.empty()) return std::nullopt;
    std::vector<std::uint8_t> mask = masks->instruction;
    if (mask.size() == 1) mask[0] = 0xff;
    std::vector<std::uint8_t> bytes = model.bytes(a, static_cast<int>(mask.size()));
    if (bytes.size() != mask.size()) return std::nullopt;
    for (std::size_t k = 0; k < mask.size(); ++k) bytes[k] &= mask[k];
    return bytes;
  }

  /// The first two instructions' masked bytes at `a`, as the BigInteger keying them; none where
  /// either doesn't parse.
  static std::optional<std::vector<std::uint8_t>> start_key(listing::ListingModel& model, Address a, const std::vector<std::uint32_t>& words) {
    const auto first = masked(model, a, words);
    if (!first) return std::nullopt;
    const std::uint64_t next = a.offset + first->size();
    if (next < a.offset || next > a.space->max_offset()) return std::nullopt;
    const auto second = masked(model, Address{a.space, next}, words);
    if (!second) return std::nullopt;
    std::vector<std::uint8_t> bytes = *first;
    bytes.insert(bytes.end(), second->begin(), second->end());
    return big_integer(std::move(bytes));
  }

  /// funcStartMap and funcStartContext: each function whose entry is an instruction, by its first
  /// two instructions' masked bytes (the second only where an instruction follows the first).
  void hash_function_starts(listing::ListingModel& model, const program::Register* base) {
    starts_.clear();
    order_.clear();
    std::vector<Address> entries;
    for (const auto& [entry, f] : model.functions().entries()) entries.push_back(entry);
    for (const Address& entry : entries) {
      if (!model.is_instruction(entry)) continue;
      const std::optional<ContextValue> context = disassembly_context(model, base, entry);
      // SleighDebugLogger(program, address): the bytes there under the program's context; the
      // second only where an instruction follows the first.
      const auto first = masked(model, entry, model.instruction_reader().context_at(entry));
      if (!first) continue;
      std::vector<std::uint8_t> bytes = *first;
      const auto unit = model.defined_unit(entry);
      if (unit && model.is_instruction(Address{entry.space, unit->last.offset + 1})) {
        const Address next{entry.space, entry.offset + first->size()};
        const auto second = masked(model, next, model.instruction_reader().context_at(next));
        if (!second) continue;  // IllegalStateException
        bytes.insert(bytes.end(), second->begin(), second->end());
      }
      const auto key = big_integer(std::move(bytes));
      if (!key) continue;
      auto [it, added] = starts_.try_emplace(*key);
      if (added) {
        it->second.context = context;
        order_.push_back(*key);
      }
      ++it->second.count;
    }
  }

  /// new HashSet<>(funcStartContext.values()), in the order it iterates: the values as the map
  /// gives them, each distinct one once.
  std::vector<std::optional<ContextValue>> context_set(const program::Register* base) const {
    std::vector<std::int32_t> key_hashes;
    for (const auto& key : order_) key_hashes.push_back(big_integer_hash(key));
    std::vector<std::optional<ContextValue>> added;
    std::vector<std::int32_t> hashes;
    for (const std::size_t i : program::java_hash_set_order(key_hashes)) {
      const std::optional<ContextValue>& v = starts_.at(order_[i]).context;
      if (std::ranges::find(added, v) != added.end()) continue;
      added.push_back(v);
      hashes.push_back(v && base != nullptr ? register_value_hash(*base, *v) : 0);
    }
    std::vector<std::optional<ContextValue>> out;
    for (const std::size_t i : program::java_hash_set_order(hashes)) out.push_back(added[i]);
    return out;
  }

  /// Listing.getUndefinedDataAt: in memory, and in no instruction or data.
  static bool undefined_at(listing::ListingModel& model, Address a) { return model.program().block_at(a) != nullptr && !model.defined_unit(a); }

  /// Listing.getFirstUndefinedData(set): the first such address of the set.
  static std::optional<Address> first_undefined(listing::ListingModel& model, const AddressSet& set) {
    for (const AddressSet::Range& r : set.ranges()) {
      Address a = r.first;
      for (;;) {
        const auto unit = model.defined_unit(a);
        if (!unit && model.program().block_at(a) != nullptr) return a;
        const std::uint64_t next = unit ? unit->last.offset + 1 : a.offset + 1;
        if (next <= a.offset || next > r.last.offset) break;
        a.offset = next;
      }
    }
    return std::nullopt;
  }

  /// getDefinedData(body, true).hasNext().
  static bool has_data(listing::ListingModel& model, const AddressSet& body) {
    for (const AddressSet::Range& r : body.ranges()) {
      for (const listing::ListingModel::DefinedUnit& u : model.defined_units(r.first, r.last)) {
        if (!u.instruction) return true;
      }
    }
    return false;
  }

  // Kept from one run to the next, as Java's fields are: hashed again for another program or once
  // there are a tenth more functions.
  std::map<std::vector<std::uint8_t>, Start> starts_;
  std::vector<std::vector<std::uint8_t>> order_;  ///< the keys as they were first added
  const program::Program* program_ = nullptr;
  std::size_t last_count_ = 0;
};


/// ARM Aggressive Instruction Finder (ArmAggressiveInstructionFinderAnalyzer, a prototype): the
/// external entry points, then the even undefined addresses, tried as code in the Thumb mode
/// before them and the other, one start a run that's taken on its evidence.
class ArmAggressiveInstructionFinder final : public Analyzer {
 public:
  ArmAggressiveInstructionFinder() : Analyzer("ARM Aggressive Instruction Finder", "Aggressively attempt to disassemble ARM/Thumb mixed code.", AnalyzerType::Byte) {
    set_prototype();
    set_priority(priority::kDataTypePropagation + 1);  // DATA_TYPE_PROPOGATION.after()
    set_one_time();
  }

  /// The ARM processor.
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return p.language_id().starts_with("ARM:"); }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    m_ = &manager;
    listing::ListingModel& model = manager.model();
    todo_ = check_exec_blocks(manager.program(), set);
    tmode_ = manager.program().registers().find("TMode");
    last_body_.reset();
    last_body_same_ = 0;
    PseudoDisassembler pseudo(model);
    pseudo_ = &pseudo;
    // The external entry points first, as ARM and as Thumb, in their stored order
    // (getExternalEntryPointIterator).
    const std::vector<Address> entries = model.references().entry_points();
    for (const Address& entry : entries) {
      if (manager.monitor().canceled()) return true;
      if (!todo_.contains(entry)) continue;
      todo_.remove(entry, entry);
      auto valid = valid_start(entry);
      if (!valid) return std::unexpected(valid.error());
      if (*valid) {
        follow_on();
        return true;
      }
    }
    // Then the undefined bytes: even addresses, and after five tries on from the next defined
    // code unit.
    int checked = 0;
    while (!todo_.empty()) {
      Address min = todo_.first();
      if (min.offset % 2 != 0) {
        todo_.remove(min, min);
        continue;
      }
      if (checked > 4) {
        checked = 0;
        const std::optional<Address> after = defined_after(model, min);
        if (!after) return true;
        const auto unit = model.defined_unit(*after);
        todo_.remove(min, unit->last);
        min = Address{min.space, unit->last.offset + 1};
      }
      std::optional<Address> entry;
      if (model.program().block_at(min) != nullptr && !model.defined_unit(min)) {
        entry = min;
      } else {
        checked = 0;
        todo_.remove(min, min);
        entry = first_undefined(model, todo_);
      }
      if (!entry || todo_.empty()) return true;
      if (manager.monitor().canceled()) break;
      const bool contains = todo_.contains(*entry);
      todo_.remove(min, *entry);
      if (contains) {
        auto valid = valid_start(*entry);
        if (!valid) return std::unexpected(valid.error());
        if (*valid) {
          follow_on();
          return true;
        }
        ++checked;
      }
    }
    // Java then looks for "Error" bookmarks beside its own "ARM Aggressive Instruction Finder"
    // bookmarks to clear and repair, but it makes them as "ARM Aggressive Intruction Finder", so
    // none is ever found.
    return true;
  }

 private:
  /// scheduleFollowOnAnalysis: back for what's left.
  void follow_on() {
    if (!todo_.empty()) m_->schedule_one_time(this, todo_);
  }

  /// checkExecBlocks: the executable blocks within the set (all of them for an empty set), or the
  /// set where none is executable.
  static AddressSet check_exec_blocks(const program::Program& program, const AddressSet& set) {
    AddressSet exec;
    for (const program::MemoryBlock& b : program.blocks()) {
      if ((b.flags & program::MemoryBlock::Execute) != 0) exec.add(b.start, b.end());
    }
    if (exec.empty()) return set;
    if (set.empty()) return exec;
    return set.intersection(exec);
  }

  /// Listing.getDefinedCodeUnitAfter: where the first instruction or data after `a` starts.
  static std::optional<Address> defined_after(listing::ListingModel& model, Address a) {
    const auto unit = model.defined_unit(a);
    const std::uint64_t from = unit ? unit->last.offset + 1 : a.offset + 1;
    if (from <= a.offset) return std::nullopt;
    const AddressSet memory = model.memory();
    for (const AddressSet::Range& r : memory.ranges()) {
      if (r.last < Address{a.space, from}) continue;
      const Address first = r.first < Address{a.space, from} ? Address{a.space, from} : r.first;
      const auto units = model.defined_units(first, r.last);
      if (!units.empty()) return units.front().first;
    }
    return std::nullopt;
  }

  static std::optional<Address> first_undefined(listing::ListingModel& model, const AddressSet& set) {
    for (const AddressSet::Range& r : set.ranges()) {
      Address a = r.first;
      for (;;) {
        const auto unit = model.defined_unit(a);
        if (!unit && model.program().block_at(a) != nullptr) return a;
        const std::uint64_t next = unit ? unit->last.offset + 1 : a.offset + 1;
        if (next <= a.offset || next > r.last.offset) break;
        a.offset = next;
      }
    }
    return std::nullopt;
  }

  /// ProgramContext.getValue(TMode, a, false): none unless the context there sets all its bits.
  std::optional<std::uint64_t> tmode_at(Address a) const {
    listing::ListingModel& model = m_->model();
    const program::Register* base = model.instruction_reader().context_register();
    if (tmode_ == nullptr || base == nullptr) return std::nullopt;
    const program::ContextFlow flow(model.program(), base, model.register_context());
    const std::optional<ContextValue> v = flow.value(a);
    if (!v) return std::nullopt;
    std::uint64_t out = 0;
    const int bytes = static_cast<int>(v->value.size());
    for (int bit = tmode_->bit_length - 1; bit >= 0; --bit) {
      const int at = tmode_->lsb_in_base + bit;
      const std::size_t index = static_cast<std::size_t>(bytes - 1 - at / 8);
      if (index >= v->mask.size() || (v->mask[index] & (1u << (at % 8))) == 0) return std::nullopt;
      out = out << 1 | ((v->value[index] >> (at % 8)) & 1u);
    }
    return out;
  }

  /// A pseudo context with TMode set at the entry (setValue, which throws without the register).
  PseudoContext tmode_context(Address entry, std::uint64_t tmode) {
    if (tmode_ == nullptr) throw std::runtime_error("java.lang.NullPointerException: no TMode register");
    PseudoContext context(m_->model());
    context.set_value(*tmode_, entry, tmode);
    return context;
  }

  /// isFillerInstruction: a nop, or a move of a register to itself.
  static bool filler(const program::Instruction& in) {
    if (in.mnemonic == "nop") return true;
    if ((in.mnemonic == "mov" || in.mnemonic == "movs") && in.operands.size() == 2) {
      return in.op_register.size() == 2 && in.op_register[0] != nullptr && in.op_register[0] == in.op_register[1];
    }
    return false;
  }

  /// checkValidARMTMode: an instruction there, not filler, and a subroutine from it in that mode.
  /// The instruction is read as the program's context has it: Java sets the mode and starts the
  /// flow, then disassemble starts it again, and the second start no longer sees the mode.
  bool valid_mode(Address entry, std::optional<std::uint64_t> tmode) {
    PseudoContext first(m_->model());
    const PseudoDisassembler::Instruction* in = pseudo_->disassemble(entry, first);
    PseudoContext check = tmode_context(entry, tmode.value_or(0));
    if (in == nullptr || !in->parsed || filler(in->parsed->instruction)) return false;
    return pseudo_->check_valid_subroutine(entry, check, true, false);
  }

  /// The registers an instruction's p-code reads (getInputObjects) or writes (getResultObjects).
  std::vector<const program::Register*> registers(const PseudoDisassembler::Instruction& in, bool written) {
    listing::ListingModel& model = m_->model();
    std::vector<const program::Register*> out;
    auto ops = model.instruction_reader().parsed_pcode(in.parsed->instruction.address, in.context);
    if (!ops) return out;
    const auto reg_of = [&](const lang::PcodeVarnode& v) -> const program::Register* {
      if (v.space_ref) return nullptr;
      const program::AddressSpace* sp = model.program().addresses().find(v.space);
      if (sp == nullptr || sp->type != program::SpaceType::Register) return nullptr;
      return model.program().registers().at(sp, v.offset, v.size);
    };
    for (const lang::PcodeOpData& o : *ops) {
      if (written) {
        if (o.opcode != "STORE" && o.output) {
          if (const program::Register* r = reg_of(*o.output)) out.push_back(r);
        }
        continue;
      }
      if (o.opcode == "CALL" || o.opcode == "BRANCH") continue;
      std::size_t i = (o.opcode == "CBRANCH" || o.opcode == "STORE" || o.opcode == "LOAD") ? 1 : 0;
      for (; i < o.inputs.size(); ++i) {
        if (const program::Register* r = reg_of(o.inputs[i])) out.push_back(r);
      }
    }
    return out;
  }

  /// doValidStart.
  Result<bool> valid_start(Address entry) {
    Manager& manager = *m_;
    listing::ListingModel& model = manager.model();
    // The Thumb mode: the instruction before's, else what's set at the entry, else ARM.
    std::optional<std::uint64_t> tmode;
    if (tmode_ != nullptr) {
      const auto& all = model.instruction_reader().all();
      auto before = all.lower_bound(entry);
      if (before != all.begin() && (--before)->first.space == entry.space) tmode = tmode_at(before->first);
      if (!tmode) tmode = tmode_at(entry);
      if (!tmode) tmode = 0;
    }
    bool valid = valid_mode(entry, tmode);
    if (!valid && tmode_ != nullptr) {
      tmode = *tmode ^ 1;
      valid = valid_mode(entry, tmode);
    }
    if (!valid) return false;
    int count = 0;
    bool adds_info = false;
    // An imported symbol at the top is taken to add information.
    if (const program::Symbol* sym = model.primary_symbol(entry); sym != nullptr && sym->source == model.symbols().imported_source) adds_info = true;
    PseudoContext context = tmode_context(entry, tmode.value_or(0));
    std::vector<const program::Register*> last_results;
    PseudoDisassembler::FlowProcessor processor;
    processor.follow_flows = [](const PseudoDisassembler::Instruction&) { return true; };
    // (Java's check for more than four duplicate instructions compares a PseudoInstruction with
    // its prototype, which never matches.)
    processor.process = [&](const PseudoDisassembler::Instruction* in) {
      if (in == nullptr) {
        adds_info = false;
        return false;
      }
      ++count;
      const program::Instruction& instruction = in->parsed->instruction;
      const program::FlowTypeInfo flow = program::flow_type_info(instruction.proto_flow);
      if (flow.terminal) {
        // validTerminator: a load multiple reading a register that isn't the stack pointer, and
        // no register has TYPE_SP, which a SLEIGH language never sets.
        if (instruction.mnemonic.starts_with("ldm")) return !registers(*in, false).empty();
        return true;
      }
      if (flow.computed && flow.jump) return true;  // can't follow computed jumps
      const std::vector<Address>& flows = in->parsed->flows;
      if (!flows.empty()) {
        if (model.program().block_at(flows.front()) == nullptr) {
          adds_info = false;
          return false;
        }
        if (flow.jump && model.function_at(flows.front()) != nullptr) {
          adds_info = true;
          return false;
        }
        // It must call something else to be worth it now.
        if (flow.call) {
          if (const program::Function* f = model.function_at(flows.front())) {
            adds_info = true;
            return !model.functions().resolved(*f).noreturn();
          }
          if (!model.is_instruction(flows.front())) {
            adds_info = true;
            return true;
          }
        }
      }
      // A computed call through the register the instruction before loaded.
      if (flow.call && flow.computed && !last_results.empty() && instruction.operands.size() == 1) {
        const program::Register* reg = instruction.op_register.empty() ? nullptr : instruction.op_register[0];
        if (reg != nullptr && std::ranges::find(last_results, reg) != last_results.end()) {
          adds_info = true;
          return true;
        }
      }
      last_results.clear();
      if (instruction.mnemonic.starts_with("ld")) last_results = registers(*in, true);
      return true;
    };
    const AddressSet body = pseudo_->follow_sub_flows(entry, context, 1000, processor);
    // The same body again and again: what keeps coming back is given up on.
    if (last_body_ && contains_all(*last_body_, body) && last_body_same_++ > 5) {
      todo_.remove(body);
      last_body_.reset();
      last_body_same_ = 0;
    } else {
      last_body_ = body;
    }
    if (count <= 2 || !adds_info) return false;
    const std::vector<AddressSet::Range> ranges = body.ranges();
    // Not a very small first block.
    if (ranges.size() > 1 && ranges.front().last.offset - ranges.front().first.offset + 1 <= 6) return false;
    for (const AddressSet::Range& r : ranges) {
      for (const listing::ListingModel::DefinedUnit& u : model.defined_units(r.first, r.last)) {
        if (!u.instruction) return false;  // data in the body
      }
    }
    // Not just after a computed jump that something refers to it from.
    const auto& all = model.instruction_reader().all();
    if (auto before = all.lower_bound(entry); before != all.begin()) {
      --before;
      const auto unit = model.defined_unit(before->first);
      if (unit && unit->last.space == entry.space && unit->last.offset + 1 == entry.offset) {
        const program::FlowTypeInfo flow = program::flow_type_info(model.flow_type_at(before->first).value_or(""));
        if (flow.computed && flow.jump && model.reference_count(entry) > 0) {
          if (!ranges.empty()) todo_.remove(ranges.front().first, ranges.back().last);
          return false;
        }
      }
    }
    // A body all over the place, or going back before the entry, or with a tiny range, isn't one.
    std::uint64_t distance = 0;
    std::optional<Address> last;
    for (const AddressSet::Range& r : ranges) {
      if (last) distance += last->offset > r.first.offset ? last->offset - r.first.offset : r.first.offset - last->offset;
      last = r.last;
      if (r.first.offset < entry.offset || r.last.offset - r.first.offset + 1 <= 4) {
        distance = 0x777777;
        break;
      }
    }
    if (distance > 4096) return false;
    // Not flowing into another routine.
    for (const AddressSet::Range& r : ranges) {
      const auto& entries = model.functions().entries();
      const auto it = entries.lower_bound(r.first);
      if (it != entries.end() && it->first <= r.last) return false;
    }
    if (tmode_ != nullptr) {
      const program::Register* base = model.instruction_reader().context_register();
      auto r = manager.step("ARM Aggressive Instruction Finder", [&]() -> Result<void> {
        return manager.editor().set_context_value(*base, entry, entry, program::context_value(*tmode_, *base, *tmode));
      });
      if (!r) return std::unexpected(r.error());
    }
    auto before = error_count();
    if (!before) return std::unexpected(before.error());
    AddressSet start;
    start.add(entry);
    DisassembleCommand disassemble(start, std::nullopt, true);
    if (auto r = disassemble.apply(manager); !r) return std::unexpected(r.error());
    auto after = error_count();
    if (!after) return std::unexpected(after.error());
    // A mistake somewhere: cleared.
    if (*before < *after) {
      AddressSet clear;
      clear.add(entry);
      if (auto r = clear_flow_and_repair(manager, clear, {}, true, false, false); !r) return std::unexpected(r.error());
      return false;
    }
    todo_.remove(disassemble.disassembled());
    auto r = manager.step("ARM Aggressive Instruction Finder", [&]() -> Result<void> {
      return manager.editor().set_bookmark(entry, "Analysis", "ARM Aggressive Intruction Finder", "Found code");
    });
    if (!r) return std::unexpected(r.error());
    return true;
  }

  /// BookmarkManager.getBookmarkCount("Error").
  Result<std::size_t> error_count() const {
    auto all = m_->program().bookmarks();
    if (!all) return std::unexpected(all.error());
    return static_cast<std::size_t>(std::ranges::count_if(*all, [](const program::Bookmark& b) { return b.type == "Error"; }));
  }

  static bool contains_all(const AddressSet& outer, const AddressSet& inner) { return inner.intersection(outer) == inner; }

  Manager* m_ = nullptr;
  PseudoDisassembler* pseudo_ = nullptr;
  const program::Register* tmode_ = nullptr;
  AddressSet todo_;
  std::optional<AddressSet> last_body_;
  int last_body_same_ = 0;
};
}  // namespace

void add_aggressive_finder_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<AggressiveInstructionFinder>());
  out.push_back(std::make_unique<ArmAggressiveInstructionFinder>());
}

}  // namespace geryon::analysis
