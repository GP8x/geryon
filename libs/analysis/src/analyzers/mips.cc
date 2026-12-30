#include <algorithm>
#include <cstdlib>
#include <set>
#include <string>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr int kCall = 2;
constexpr int kMaxUniqueGpSymbols = 50;
constexpr int kUnimplementedOp = 0;

const program::Register* reg(const program::Program& p, std::string_view name) { return p.registers().find(name); }

/// MipsSymbolAnalyzer: odd symbols in code mark mips16, whose instructions start one lower.
class MipsSymbols final : public Analyzer {
 public:
  MipsSymbols() : Analyzer("MIPS Symbol", "Analyze bytes for Mips16 symbols and shift -1 as necessary.", AnalyzerType::Byte) {
    set_priority(priority::kFormat - 4);  // right before the no-return analyzer
    set_default_enabled(true);
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return program.language().processor == "MIPS" && reg(program, "ISA_MODE") != nullptr; }

  Result<bool> added(Manager& manager, const AddressSet&) override {
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    const program::SymbolTable& symbols = model.symbols();
    AddressSet redo;
    std::vector<const program::Symbol*> shifted;
    for (const program::Symbol& s : symbols.all()) {
      if (s.source != symbols.imported_source || !s.address.valid() || !s.address.space->is_memory()) continue;
      const program::MemoryBlock* block = p.block_at(s.address);
      if (block != nullptr && (block->flags & program::MemoryBlock::Execute) != 0 && (s.address.offset & 1) != 0) shifted.push_back(&s);
    }
    for (const program::Symbol* s : shifted) {
      const Address old_at = s->address;
      const Address at{old_at.space, old_at.offset - 1};
      const std::string name = s->stored_name;
      const std::int64_t id = s->id;
      const int source = s->source;
      const bool function = model.function_at(old_at) != nullptr;
      auto r = manager.step("Move Symbol", [&]() -> Result<void> {
        edit::Editor& editor = manager.editor();
        if (auto gone = editor.remove_symbol(id); !gone) return std::unexpected(gone.error());
        if (function) {
          if (auto gone = editor.remove_function(old_at); !gone) return std::unexpected(gone.error());
          if (auto gone = editor.remove_function(at); !gone) return std::unexpected(gone.error());
        }
        auto label = editor.create_label(at, name, 0, source);
        if (!label) return std::unexpected(label.error());
        if (function) {
          if (auto primary = editor.set_primary(*label); !primary) return std::unexpected(primary.error());
          auto made = editor.create_function(at, {{at, at}}, name, 0, source);
          if (!made) manager.log("MIPS Symbol", made.error().message);
        }
        if (model.is_entry_point(old_at)) {
          if (auto moved = editor.remove_entry_point(old_at); !moved) return moved;
          if (auto moved = editor.add_entry_point(at); !moved) return moved;
        }
        return {};
      });
      if (!r) return std::unexpected(r.error());
      if (p.block_at(at) != nullptr && !model.defined_unit(at)) {
        auto mode = manager.step("Set Register Value", [&]() -> Result<void> { return manager.editor().set_register_value("ISA_MODE", at, at, 1); });
        if (!mode) return std::unexpected(mode.error());
        redo.add(at);
      }
    }
    if (!redo.empty()) manager.re_analyze_all(&redo);
    return true;
  }
};

/// MipsPreAnalyzer: left and right unaligned loads and stores go in pairs, which are read again
/// as such.
class MipsUnaligned final : public Analyzer {
 public:
  MipsUnaligned() : Analyzer("MIPS UnAlligned Instruction Fix", "Analyze MIPS Instructions for unaligned load pairs ldl/ldr sdl/sdr lwl/lwr swl/swr.", AnalyzerType::Instruction) {
    set_priority(priority::kBlock + 1);  // ahead of any code fixup: it changes what instructions are
    set_default_enabled(true);
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return program.language().processor == "MIPS"; }

  Result<bool> added(Manager& manager, const AddressSet& given) override {
    manager_ = &manager;
    model_ = &manager.model();
    AddressSet set = given;
    for (const program::MemoryBlock& b : manager.program().blocks()) {
      if (!b.initialized() || !b.start.space->is_loaded()) set.remove(b.start, b.end());
    }
    AddressSet pairs;
    for (const AddressSet::Range& r : set.ranges()) {
      const std::uint64_t first = (r.first.offset + 3) & ~std::uint64_t{3};
      for (std::uint64_t offset = first; offset <= r.last.offset; offset += 4) {
        if (manager.monitor().canceled()) return false;
        const Address at{r.first.space, offset};
        if (pairs.contains(at) || !possible_pair(at) || !model_->is_instruction(at)) continue;
        if (skip_for_mode(at)) continue;
        find_pair(pairs, at);
      }
    }
    return redo_pairs(pairs);
  }

 private:
  [[nodiscard]] std::optional<std::uint64_t> context_value(std::string_view name, Address at) const {
    const program::Register* r = reg(manager_->program(), name);
    if (r == nullptr) return std::nullopt;
    const auto value = model_->register_context().value(*r, at);
    if (!value || !value->has_value()) return std::nullopt;
    return value->unsigned_value();
  }

  /// skipif16orR6.
  [[nodiscard]] bool skip_for_mode(Address at) const {
    const auto mode = context_value("ISA_MODE", at), bit = context_value("ISAModeSwitch", at), rel6 = context_value("REL6", at), relp = context_value("RELP", at);
    return (mode == 1 && relp == 1) || (bit == 1 && relp == 1) || rel6 == 1;
  }

  [[nodiscard]] bool possible_pair(Address addr) const {
    // The primary opcode's in the last byte, little-endian.
    if (!manager_->program().big_endian()) addr.offset += 3;
    const std::vector<std::uint8_t> byte = model_->bytes(addr, 1);
    if (byte.empty()) return false;
    const int opcode = (static_cast<std::int8_t>(byte[0]) >> 2) & 0x3f;
    return opcode == 34 || opcode == 38 || opcode == 42 || opcode == 46 || opcode == 26 || opcode == 27 || opcode == 44 || opcode == 45;
  }

  [[nodiscard]] std::optional<program::Instruction> read(Address at) const {
    const program::InstructionReader::Stored* stored = model_->instruction_reader().find(at);
    if (stored == nullptr) return std::nullopt;
    auto in = model_->instruction_reader().get(*stored);
    return in ? std::optional(std::move(*in)) : std::nullopt;
  }

  [[nodiscard]] std::optional<Address> previous_instruction(Address a) const {
    const auto& all = model_->instruction_reader().all();
    auto it = all.lower_bound(a);
    if (it == all.begin()) return std::nullopt;
    --it;
    return it->first;
  }

  [[nodiscard]] std::optional<Address> next_after(Address at) const {
    // In a delay slot, the instruction there's next.
    if (model_->has_delay_slots(at)) return model_->next_instruction(at);
    while (model_->in_delay_slot(at)) {
      const auto previous = previous_instruction(at);
      if (!previous) return std::nullopt;
      at = *previous;
    }
    const std::optional<std::string> flow = model_->flow_type_at(at);
    const program::FlowTypeInfo info = program::flow_type_info(flow.value_or(""));
    if (info.jump && !info.conditional) {
      const auto& from = model_->references().from();
      const auto refs = from.find(at);
      if (refs == from.end()) return std::nullopt;
      std::vector<Address> flows;
      for (const program::Reference& ref : refs->second) {
        const std::string type = model_->ref_type_name(ref.type);
        if (program::is_flow_ref_type(type) && !program::is_indirect_ref_type(type)) flows.push_back(ref.to);
      }
      if (flows.empty()) return std::nullopt;
      const Address to = program::java_hash_order(std::move(flows)).front();
      return model_->is_instruction(to) ? std::optional(to) : std::nullopt;
    }
    const auto fall = model_->fall_through(at);
    return fall && model_->is_instruction(*fall) ? fall : std::nullopt;
  }

  struct Objects {
    const program::Register* destination = nullptr;
    const program::Register* base = nullptr;
    std::optional<program::Scalar> offset;
  };

  /// getInstObjs.
  [[nodiscard]] static std::optional<Objects> objects_of(const program::Instruction& in) {
    if (in.operands.size() < 2) return std::nullopt;
    std::vector<const program::OpObject*> first;
    for (const program::OpObject& o : in.operands[0]) {
      if (o.kind == program::OpObject::Kind::Register || o.kind == program::OpObject::Kind::Scalar || o.kind == program::OpObject::Kind::Address) first.push_back(&o);
    }
    if (first.size() != 1 || first[0]->kind != program::OpObject::Kind::Register) return std::nullopt;
    Objects out;
    out.destination = first[0]->reg;
    for (const program::OpObject& o : in.operands[1]) {
      if (o.kind == program::OpObject::Kind::Register) out.base = o.reg;
      if (o.kind == program::OpObject::Kind::Scalar) out.offset = o.scalar;
    }
    return out;
  }

  [[nodiscard]] static std::string_view stem(std::string_view mnemonic) {
    if (mnemonic.starts_with('_')) mnemonic.remove_prefix(1);
    return mnemonic.substr(0, 2);
  }

  /// getPairInstruction.
  [[nodiscard]] bool pairs_with(const program::Instruction& start, const program::Instruction& current, const program::Register* alternate) const {
    const auto one = objects_of(start), two = objects_of(current);
    if (!one || !two || one->base == nullptr || !one->offset || two->base == nullptr || !two->offset) return false;
    if (stem(start.mnemonic) != stem(current.mnemonic)) return false;
    const std::int64_t diff = std::abs(two->offset->signed_value() - one->offset->signed_value());
    if ((start.mnemonic.ends_with("wl") || start.mnemonic.ends_with("wr")) && diff != 3) return false;
    if ((start.mnemonic.ends_with("dl") || start.mnemonic.ends_with("dr")) && diff != 7) return false;
    return one->base == two->base && (one->destination == two->destination || two->destination == alternate);
  }

  void add_pair_range(AddressSet& pairs, Address at) const {
    Address start = at;
    if (model_->in_delay_slot(at)) {
      if (const auto previous = previous_instruction(at)) start = *previous;
    }
    pairs.add(start, at);
  }

  void find_pair(AddressSet& pairs, Address start) {
    if (context_value("PAIR_INSTRUCTION_FLAG", start) == 1) return;
    const std::optional<program::Instruction> first = read(start);
    if (!first) return;
    const program::Register* alternate = nullptr;
    Address current = start;
    for (int count = 0; count < 5; ++count) {
      const auto next = next_after(current);
      if (!next) return;
      current = *next;
      const std::optional<program::Instruction> in = read(current);
      if (!in) return;
      // A move into another register, wasted as that is, carries the value on.
      if (in->mnemonic == "move" && !first->op_register.empty() && in->op_register.size() > 1 && first->op_register[0] != nullptr && first->op_register[0] == in->op_register[1]) alternate = in->op_register[0];
      if (possible_pair(current) && pairs_with(*first, *in, alternate)) {
        add_pair_range(pairs, start);
        add_pair_range(pairs, current);
        break;
      }
    }
  }

  Result<bool> redo_pairs(const AddressSet& pairs) {
    for (const AddressSet::Range& range : pairs.ranges()) {
      if (manager_->monitor().canceled()) return false;
      auto r = manager_->step("Clear Code", [&]() -> Result<void> { return manager_->editor().clear_code_units(range.first, range.last, false, *model_); });
      if (!r) return std::unexpected(r.error());
      r = manager_->step("Set Register Value", [&]() -> Result<void> { return manager_->editor().set_register_value("PAIR_INSTRUCTION_FLAG", range.first, range.last, 1); });
      if (!r) return std::unexpected(r.error());
      AddressSet set;
      set.add(range.first, range.last);
      edit::DisassembleOptions options;
      options.restricted = &set;
      options.follow = false;
      // Nobody's told of the new code: this runs ahead of all that's new.
      auto made = disassemble(*manager_, set, options);
      if (!made) return std::unexpected(made.error());
    }
    return true;
  }

  Manager* manager_ = nullptr;
  listing::ListingModel* model_ = nullptr;
};

class MipsConstants;

class MipsEvaluator final : public ConstantEvaluator {
 public:
  MipsEvaluator(Manager& manager, Settings settings, MipsConstants& analyzer, bool mark_dual, bool assume_t9, bool discover_gp)
      : ConstantEvaluator(manager, settings), analyzer_(analyzer), mark_dual_(mark_dual), assume_t9_(assume_t9), discover_gp_(discover_gp) {
    const program::Program& p = manager.program();
    t9_ = reg(p, "t9");
    gp_ = reg(p, "gp");
    ra_ = reg(p, "ra");
    isa_mode_ = reg(p, "ISA_MODE");
    isa_switch_ = reg(p, "ISAModeSwitch");
  }

  void set_flow(const program::Function* function, std::optional<Address> gp_value) {
    function_ = function != nullptr ? std::optional(function->entry) : std::nullopt;
    gp_value_ = gp_value;
  }
  [[nodiscard]] const AddressSet& covered() const { return covered_; }

  bool evaluate_context_before(VarnodeContext&, const FlowInstruction&) override { return must_stop_; }
  bool evaluate_context(VarnodeContext& context, const FlowInstruction& instruction) override;
  bool evaluate_reference(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, Address address, int size, const std::string& type) override;
  bool evaluate_destination(VarnodeContext&, const FlowInstruction&) override { return false; }
  std::optional<std::int64_t> unknown_value(VarnodeContext& context, const FlowInstruction* instruction, const Vn& node) override;

 private:
  void markup_dual(VarnodeContext& context, const FlowInstruction& instruction);
  [[nodiscard]] std::optional<Address> extended_disassembly(VarnodeContext& context, Address target);
  [[nodiscard]] std::optional<Address> flow_isa(VarnodeContext& context, Address target);
  void set_gp_symbol(Address at);

  MipsConstants& analyzer_;
  bool mark_dual_, assume_t9_, discover_gp_, must_stop_ = false;
  const program::Register* t9_ = nullptr;
  const program::Register* gp_ = nullptr;
  const program::Register* ra_ = nullptr;
  const program::Register* isa_mode_ = nullptr;
  const program::Register* isa_switch_ = nullptr;
  std::optional<Address> function_, gp_value_;
  AddressSet covered_;
};

/// MipsAddressAnalyzer.
class MipsConstants final : public ConstantAnalyzer {
 public:
  MipsConstants() : ConstantAnalyzer("MIPS") {
    add_option({"Attempt to recover switch tables", false, "", {}});
    add_option({"Mark dual instruction references", false, "Turn on to mark all potential dual instruction refs,\n(lis - addi/orri/subi)\n even if they are not seen to be used as a reference.", {}});
    add_option({"Assume T9 set to Function entry", true, "Turn on to assume that T9 is set to the entry address of a function when unset T9 register usage encountered.", {}});
    add_option({"Recover global GP register writes", true, "Discover writes to the global GP register and assume as constant at the start of functions if only one value is discovered.", {}});
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    gp_value_.reset();
    check_for_global_gp(manager, set);
    return ConstantAnalyzer::added(manager, set);
  }

  void set_gp_value(std::optional<Address> value) { gp_value_ = value; }

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override {
    return std::make_unique<MipsEvaluator>(manager, evaluator_settings(), *this, option_bool("Mark dual instruction references"), option_bool("Assume T9 set to Function entry"), option_bool("Recover global GP register writes"));
  }

  Result<AddressSet> flow_constants(Manager& manager, Address start, const AddressSet*, SymbolicPropagator& propagator, ConstantEvaluator& evaluator) override {
    const program::Function* f = manager.model().function_containing(start);
    const std::optional<Address> assumed = gp_value_;
    if (f != nullptr) {
      start = f->entry;
      if (assumed) {
        if (auto r = assume_register(manager, *reg(manager.program(), "gp"), start, f->entry, assumed->offset); !r) return std::unexpected(r.error());
      }
    }
    auto& mips = static_cast<MipsEvaluator&>(evaluator);
    mips.set_flow(f, assumed);
    auto result = propagator.flow_constants(start, nullptr);
    if (!result) return result;
    result->add(mips.covered());
    return result;
  }

 private:
  void check_for_global_gp(Manager& manager, const AddressSet& set) {
    if (!option_bool("Recover global GP register writes")) return;
    listing::ListingModel& model = manager.model();
    if (const auto symbol = global_symbol(model, "_mips_gp_value")) {
      gp_value_ = symbol;
      return;
    }
    // Set already, don't go looking; but keep the value, to know if it changes.
    if (!set.empty()) {
      const program::Register* gp = reg(manager.program(), "gp");
      for (const auto& [first, last] : model.register_context().ranges(*gp)) {
        if (!set.contains(first) || !set.contains(last)) continue;
        const auto value = model.register_context().value(*gp, first);
        gp_value_ = Address{first.space, value ? value->unsigned_value() : 0};
        return;
      }
    }
    // The global _gp variable ELF sets.
    auto symbol = global_symbol(model, "_gp");
    if (!symbol) symbol = global_symbol(model, "_GP");
    if (symbol) gp_value_ = symbol;
    // Any _gp_# set before.
    const auto one = global_symbol(model, "_gp_1");
    if (!one) return;
    if (gp_value_ && *one == *gp_value_) {
      gp_value_.reset();
      return;
    }
    if (!global_symbol(model, "_gp_2")) gp_value_ = one;  // on its own, it'll do for now
  }

  std::optional<Address> gp_value_;
};

bool MipsEvaluator::evaluate_context(VarnodeContext& context, const FlowInstruction& instruction) {
  listing::ListingModel& model = manager_.model();
  if (mark_dual_) markup_dual(context, instruction);
  // ra a constant, of what's right after this: it's a call.
  const OptVn ra = context.value(context.register_varnode(*ra_), false);
  if (ra && context.is_constant(*ra) && ra->offset == instruction.max.offset + 1 && !instruction.info.call) {
    propagator_->override_flow(instruction, kCall);
    (void)extended_disassembly(context, Address{instruction.max.space, instruction.max.offset + 1});
    if (const program::Function* f = model.function_containing(instruction.address)) {
      if (auto r = propagator_->flush(); !r) return true;
      if (auto r = fixup_function_body(manager_, f); !r) return true;
      propagator_->code_changed(instruction);
    }
  }
  // The GP register being set.
  if (discover_gp_ && (instruction.info.call || instruction.info.terminal)) {
    if (const auto value = context.register_value(*gp_); value && (!gp_value_ || *value != gp_value_->offset)) {
      const Address gp_ref{instruction.address.space, *value};
      set_gp_symbol(gp_ref);
      const std::optional<Address> last_set = context.last_set(*gp_, value);
      if (last_set) {
        const FlowInstruction* last = &instruction;
        if (const auto holding = model.instruction_over(*last_set)) {
          if (const FlowInstruction* in = propagator_->instruction_at(*holding)) last = in;
        }
        propagator_->make_reference(*last, -1, instruction.address.space, *value, 1, "DATA", kUnimplementedOp, true);
        if (!gp_value_) {
          if (auto r = propagator_->flush(); r) {
            const Address at = last->address;
            (void)manager_.step("Set Bookmark", [&]() -> Result<void> { return manager_.editor().set_bookmark(at, "Warning", "GP Global Register Set", "Global GP Register is set here."); });
          }
        }
        if (gp_value_ && *gp_value_ != gp_ref) {
          gp_value_.reset();
        } else {
          gp_value_ = gp_ref;
        }
        analyzer_.set_gp_value(gp_value_);
      }
    }
  }
  return must_stop_;
}

void MipsEvaluator::set_gp_symbol(Address at) {
  listing::ListingModel& model = manager_.model();
  for (int index = 1; index < kMaxUniqueGpSymbols; ++index) {
    const std::string name = "_gp_" + std::to_string(index);
    if (const auto existing = global_symbol(model, name)) {
      if (*existing == at) return;
      continue;
    }
    if (auto r = propagator_->flush(); !r) return;
    (void)manager_.step("Create Label", [&]() -> Result<void> {
      auto made = manager_.editor().create_label(at, name, 0, model.symbols().analysis_source);
      if (!made) return std::unexpected(made.error());
      return {};
    });
    return;
  }
}

void MipsEvaluator::markup_dual(VarnodeContext& context, const FlowInstruction& instruction) {
  static const std::set<std::string, std::less<>> kTargets = {"addiu", "daddiu", "lw", "_lw", "sw", "_sw", "sh", "_sh", "sd", "_sd", "lbu", "lhu"};
  if (!kTargets.contains(instruction.in->mnemonic) || instruction.in->op_register.empty() || instruction.in->op_register[0] == nullptr) return;
  const auto value = context.register_value(*instruction.in->op_register[0], false);
  if (!value) return;
  const Address ref{instruction.address.space, static_cast<std::uint64_t>(*value)};
  if ((*value > 4096 || *value < 0) && *value != 0xffff && manager_.program().block_at(ref) != nullptr) {
    const auto refs = propagator_->references_from(instruction.address);
    if (std::ranges::none_of(refs, [](const program::Reference& r) { return r.op == 0; })) propagator_->add_operand_reference(instruction, 0, ref, "DATA");
  }
}

bool MipsEvaluator::evaluate_reference(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, Address address, int size, const std::string& type) {
  if (!address.valid()) return false;
  if (instruction.in->mnemonic.ends_with("lui")) return false;
  const program::FlowTypeInfo info = program::flow_type_info(type);
  Address addr = address;
  if ((info.jump || info.call) && info.computed) addr = extended_disassembly(context, address).value_or(address);
  // What's called may use the register that held the address for PIC. The register's set for the
  // target, if it's not to matter there it won't.
  if (info.call && addr.space->type != program::SpaceType::External && instruction.info.computed && !instruction.in->op_register.empty()) {
    const program::Register* target = instruction.in->op_register[0];
    if (target != nullptr && target == t9_ && assume_t9_) {
      if (const auto value = context.register_value(*target, false)) {
        // Clear, so it's not set below the call: that can lead to the value being used wrongly.
        context.clear_register(*target);
        propagator_->add_operand_reference(instruction, 0, addr, instruction.in->flow_type());
        const auto held = manager_.model().register_context().value(*target, addr);
        if (!held || !held->has_value()) {
          if (auto r = propagator_->flush(); r) {
            (void)manager_.step("Set Register Value", [&]() -> Result<void> { return manager_.editor().set_register_value(target->name, addr, addr, static_cast<std::uint64_t>(*value)); });
            AddressSet again;
            again.add(addr);
            manager_.code_defined(again);
          }
        }
      }
    }
  }
  return ConstantEvaluator::evaluate_reference(context, instruction, pcodeop, address, size, type);
}

std::optional<std::int64_t> MipsEvaluator::unknown_value(VarnodeContext& context, const FlowInstruction*, const Vn& node) {
  if (!assume_t9_ || !context.is_register_kind(node)) return std::nullopt;
  const Vn t9 = context.register_varnode(*t9_);
  if (node.offset < t9.offset || node.offset >= t9.offset + static_cast<std::uint64_t>(t9.size)) return std::nullopt;
  // The start of the function's the value to go on, and stopping here, it's taken up with that
  // value; without a function, something that waits for one has to pick this up.
  if (function_) {
    const Address entry = *function_;
    const auto held = manager_.model().register_context().value(*t9_, entry);
    if (held && held->has_value()) return std::nullopt;  // set to something unknown in the function, then
    if (auto r = propagator_->flush(); r) {
      (void)manager_.step("Set Register Value", [&]() -> Result<void> { return manager_.editor().set_register_value(t9_->name, entry, entry, entry.offset); });
    }
    if (const program::Function* f = manager_.model().function_at(entry)) {
      for (const auto& [first, last] : f->body) covered_.add(first, last);
    }
    manager_.code_defined(covered_);
  }
  must_stop_ = true;
  return std::nullopt;
}

std::optional<Address> MipsEvaluator::flow_isa(VarnodeContext& context, Address target) {
  const Address addr{context.current_address().space, target.offset & 0xfffffffe};
  listing::ListingModel& model = manager_.model();
  if (isa_mode_ == nullptr || manager_.program().block_at(addr) == nullptr || model.defined_unit(addr)) return std::nullopt;  // there's an instruction already
  bool m16 = context.register_value(*isa_mode_) == 1;
  // If the ISM bit is set, that trumps any mode being tracked.
  if (const auto bit = isa_switch_ != nullptr ? context.register_value(*isa_switch_) : std::nullopt) m16 = *bit == 1;
  if (auto r = propagator_->flush(); r) {
    (void)manager_.step("Set Register Value", [&]() -> Result<void> { return manager_.editor().set_register_value(isa_mode_->name, addr, addr, m16 ? 1 : 0); });
  }
  return addr;
}

std::optional<Address> MipsEvaluator::extended_disassembly(VarnodeContext& context, Address target) {
  if (target.space->type == program::SpaceType::External) return std::nullopt;
  const std::optional<Address> addr = flow_isa(context, target);
  if (!addr) return addr;
  const program::MemoryBlock* block = manager_.program().block_at(*addr);
  if (block == nullptr || (block->flags & program::MemoryBlock::Execute) == 0 || !block->initialized() || block->name == "EXTERNAL") return addr;
  if (auto r = propagator_->flush(); !r) return addr;
  AddressSet start;
  start.add(*addr);
  if (auto made = disassemble(manager_, start)) manager_.code_defined(*made);
  return addr;
}

}  // namespace

void add_mips_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<MipsSymbols>());
  out.push_back(std::make_unique<MipsUnaligned>());
  out.push_back(std::make_unique<MipsConstants>());
}

}  // namespace geryon::analysis
