#include <algorithm>
#include <string>

#include "analyzers.hh"
#include "geryon/analysis/blocks.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr int kBranch = 1, kCall = 2, kReturn = 4;
constexpr int kStore = 3;

const program::Register* reg(const program::Program& p, std::string_view name) { return p.registers().find(name); }

/// ArmSymbolAnalyzer: an odd symbol in code marks Thumb, whose instructions start one lower.
class ArmSymbols final : public Analyzer {
 public:
  ArmSymbols() : Analyzer("ARM Symbol", "Analyze bytes for Thumb symbols and shift -1 as necessary.", AnalyzerType::Byte) {
    set_priority(priority::kFormat - 4);  // right before the no-return analyzer
    set_default_enabled(true);
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return program.language().processor == "ARM" && reg(program, "TMode") != nullptr; }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    std::vector<Address> odd;
    for (const auto& [at, list] : model.symbols_by_address()) {
      if ((at.offset & 1) == 0 || !set.contains(at) || !at.space->is_memory()) continue;
      const program::MemoryBlock* block = p.block_at(at);
      if (block != nullptr && (block->flags & program::MemoryBlock::Execute) != 0 && model.primary_symbol(at) != nullptr) odd.push_back(at);
    }
    for (const Address& at : odd) {
      if (manager.monitor().canceled()) return false;
      const Address fresh{at.space, at.offset - 1};
      auto r = manager.step("Move Symbols", [&]() -> Result<void> {
        edit::Editor& editor = manager.editor();
        // moveFunction.
        if (model.function_at(at) != nullptr) {
          if (auto gone = editor.remove_function(at); !gone) return std::unexpected(gone.error());
          if (auto gone = editor.remove_function(fresh); !gone) return std::unexpected(gone.error());
          auto made = editor.create_function(fresh, {{fresh, fresh}}, "", 0, model.symbols().default_source);
          if (!made) manager.log("ARM Symbol", made.error().message);
        }
        // moveSymbols.
        const program::Symbol* primary = model.primary_symbol(at);
        if (primary != nullptr && primary->source != model.symbols().default_source) {
          auto label = editor.create_label(fresh, primary->stored_name, 0, primary->source);
          if (!label) return std::unexpected(label.error());
          const auto here = model.symbols_by_address().find(at);
          if (here != model.symbols_by_address().end()) {
            for (const program::Symbol* s : here->second) {
              if (s != primary) {
                auto other = editor.create_label(fresh, s->stored_name, 0, s->source);
                if (!other) return std::unexpected(other.error());
              }
              if (s->type == model.symbols().label_type) {
                if (auto gone = editor.remove_symbol(s->id); !gone) return std::unexpected(gone.error());
              }
            }
          }
        }
        if (model.is_entry_point(at)) {
          if (auto moved = editor.remove_entry_point(at); !moved) return moved;
          if (auto moved = editor.add_entry_point(fresh); !moved) return moved;
        }
        return {};
      });
      if (!r) return std::unexpected(r.error());
      if (p.block_at(fresh) != nullptr && !model.defined_unit(fresh)) {
        auto mode = manager.step("Set Register Value", [&]() -> Result<void> { return manager.editor().set_register_value("TMode", fresh, fresh, 1); });
        if (!mode) return std::unexpected(mode.error());
      }
    }
    return true;
  }
};

class ArmEvaluator final : public ConstantEvaluator {
 public:
  ArmEvaluator(Manager& manager, Settings settings) : ConstantEvaluator(manager, settings) {
    const program::Program& p = manager.program();
    tmode_ = reg(p, "TMode");
    tb_ = reg(p, "ISAModeSwitch");
    lr_ = reg(p, "lr");
  }

  bool evaluate_context(VarnodeContext& context, const FlowInstruction& instruction) override {
    if (!instruction.info.computed || !instruction.info.jump) return false;
    const OptVn pc = context.value(context.register_varnode(*manager_.program().registers().program_counter()), false);
    if (pc && is_link_register(context, *pc) && !instruction.info.terminal) {
      propagator_->override_flow(instruction, kReturn);
      // References that came of bad flows go.
      if (auto r = propagator_->flush(); !r) return false;
      const Address at = instruction.address;
      (void)manager_.step("Remove References", [&]() -> Result<void> { return manager_.editor().remove_references_from(at); });
    }
    // lr a constant, right after this: it's a call.
    const OptVn link = context.value(context.register_varnode(*lr_), false);
    if (!link || !context.is_constant(*link)) return false;
    const Address next{instruction.max.space, instruction.max.offset + 1};
    if (link->offset != next.offset || instruction.info.call) return false;
    if (has_data_reference_to(next)) return false;  // a read too: then it's really a branch
    if (instruction.in->flow_override() != 0) return false;
    propagator_->override_flow(instruction, kCall);
    do_disassembly(context, instruction, next, false);
    if (const program::Function* f = manager_.model().function_containing(instruction.address)) {
      if (auto r = propagator_->flush(); !r) return true;
      if (auto r = fixup_function_body(manager_, f); !r) return true;
      propagator_->code_changed(instruction);
    }
    return false;
  }

  bool evaluate_reference(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, Address address, int size, const std::string& type) override {
    const program::FlowTypeInfo info = program::flow_type_info(type);
    const bool in_memory = manager_.program().block_at(address) != nullptr;
    if (info.jump && info.computed && in_memory && address.offset != 0) {
      if (instruction.in->mnemonic.starts_with("tb")) return false;
      do_disassembly(context, instruction, address, true);
      ConstantEvaluator::evaluate_reference(context, instruction, pcodeop, address, size, type);
      return !propagator_->encountered_branch();
    }
    if (program::is_data_ref_type(type) && in_memory) {
      if (program::is_read_ref_type(type) || program::is_write_ref_type(type)) {
        const auto operands = static_cast<int>(instruction.in->operands.size());
        // With two operands, reads and writes go on the second.
        if (size >= 1 && size <= 8) propagator_->defer_data(address, size, true);
        if (operands <= 2) {
          propagator_->add_operand_reference(instruction, operands - 1, address, type);
          return false;
        }
        return true;
      }
      // Most likely the PC going on the stack: it's the instruction plus 8.
      if (pcodeop == kStore && instruction.address.offset + 8 == address.offset) return false;
    } else if (info.call && info.computed && address.space->type != program::SpaceType::External) {
      // Now, as the TB flag could be set back by the end of a blx.
      do_disassembly(context, instruction, address, true);
    }
    return ConstantEvaluator::evaluate_reference(context, instruction, pcodeop, address, size, type);
  }

  bool evaluate_destination(VarnodeContext&, const FlowInstruction& instruction) override {
    if (!instruction.info.jump) return false;
    const std::vector<program::Reference> refs = propagator_->references_from(instruction.address);
    if (refs.empty() || (refs.size() == 1 && program::is_data_ref_type(manager_.model().ref_type_name(refs.front().type))) || propagator_->encountered_branch()) destinations_.add(instruction.address);
    return false;
  }

  bool evaluate_return(const Vn& value, VarnodeContext& context, const FlowInstruction& instruction) override {
    if (instruction.in->flow_override() != 0 || !context.is_constant(value)) return false;
    const auto offset = static_cast<std::int64_t>(value.offset);
    // A branch with a constant PC, not a return.
    if (offset > 3 || offset < -1) propagator_->override_flow(instruction, kBranch);
    return false;
  }

 private:
  [[nodiscard]] bool has_data_reference_to(Address a) const {
    const listing::ListingModel& model = manager_.model();
    const auto& to = model.references().to();
    const auto sources = to.find(a);
    if (sources == to.end()) return false;
    return std::ranges::any_of(sources->second, [&](const program::ReferenceTable::Source& s) { return program::is_data_ref_type(model.ref_type_name(s.type)); });
  }

  [[nodiscard]] bool is_link_register(VarnodeContext& context, const Vn& value) const {
    if (context.is_register(value) && context.register_at(value) == lr_) return true;
    return context.is_symbol(value) && context.space(value.space).reg == lr_ && context.space(value.space).plain && value.offset == 0;
  }

  /// flowArmThumb: what's flowed to, if it's new, with its mode set.
  std::optional<Address> flow_arm_thumb(VarnodeContext& context, const FlowInstruction& instruction, Address target, bool add_reference) {
    const std::uint64_t mode_bit = target.offset & 1;
    const Address addr{instruction.address.space, target.offset & 0xfffffffe};
    int op = -1;
    for (std::size_t i = 0; i < instruction.in->operands.size(); ++i) {
      if ((i < instruction.in->op_register.size() && instruction.in->op_register[i] != nullptr) || (i < instruction.in->op_dynamic.size() && instruction.in->op_dynamic[i])) {
        op = static_cast<int>(i);
        break;
      }
    }
    if (add_reference) {
      const std::vector<program::Reference> refs = propagator_->references_from(instruction.address);
      if (std::ranges::none_of(refs, [&](const program::Reference& r) { return r.to == addr; })) propagator_->add_operand_reference(instruction, op, addr, instruction.in->flow_type());
    }
    listing::ListingModel& model = manager_.model();
    if (tmode_ == nullptr || manager_.program().block_at(addr) == nullptr || model.defined_unit(addr)) return std::nullopt;
    bool thumb = context.register_value(*tmode_) == 1;
    // The TB register trumps any mode that's tracked.
    if (const auto tb = tb_ != nullptr ? context.register_value(*tb_) : std::nullopt) {
      thumb = *tb == 1;
    } else if (instruction.in->mnemonic == "blx" || mode_bit != 0) {
      thumb = true;  // blx to a direct address in ARM mode always goes to Thumb
    }
    if (auto r = propagator_->flush(); r) {
      (void)manager_.step("Set Register Value", [&]() -> Result<void> { return manager_.editor().set_register_value(tmode_->name, addr, addr, thumb ? 1 : 0); });
    }
    return addr;
  }

  void do_disassembly(VarnodeContext& context, const FlowInstruction& instruction, Address target, bool add_reference) {
    const std::optional<Address> addr = flow_arm_thumb(context, instruction, target, add_reference);
    if (!addr) return;
    // The reference goes on, but nothing's disassembled in a bad part of memory.
    const program::MemoryBlock* block = manager_.program().block_at(*addr);
    if (block == nullptr || (block->flags & program::MemoryBlock::Execute) == 0 || !block->initialized() || block->name == "EXTERNAL") return;
    if (auto r = propagator_->flush(); !r) return;
    AddressSet start;
    start.add(*addr);
    if (auto made = disassemble(manager_, start)) manager_.code_defined(*made);
  }

  const program::Register* tmode_ = nullptr;
  const program::Register* tb_ = nullptr;
  const program::Register* lr_ = nullptr;
};

/// ArmAnalyzer.
class ArmConstants final : public ConstantAnalyzer {
 public:
  ArmConstants() : ConstantAnalyzer("ARM") { add_option({"Switch Table Recovery", false, "Turn on to recover switch tables", {}}); }

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override { return std::make_unique<ArmEvaluator>(manager, evaluator_settings()); }
};

class PpcEvaluator final : public ConstantEvaluator {
 public:
  struct Options {
    bool mark_dual = false, propagate_r2 = false, propagate_r30 = false;
  };
  PpcEvaluator(Manager& manager, Settings settings, Options options) : ConstantEvaluator(manager, settings), options_(options) {
    const program::Program& p = manager.program();
    r2_ = reg(p, "r2");
    r30_ = reg(p, "r30");
    pef_ = p.option("Program Information", "Executable Format") == "Preferred Executable Format (PEF)";
  }

  void set_flow(std::optional<std::uint64_t> starting_r2) { starting_r2_ = starting_r2; }

  bool evaluate_context(VarnodeContext& context, const FlowInstruction& instruction) override {
    if (options_.mark_dual) markup_dual(context, instruction);
    if ((options_.propagate_r2 || options_.propagate_r30) && instruction.info.call) {
      for (const program::Reference& ref : propagator_->references_from(instruction.address)) {
        const Address destination = ref.to;
        const auto held = manager_.model().register_context().value(*r2_, destination);
        if (options_.propagate_r2 && !held) set_if_not_set(*r2_, destination, starting_r2_);
        if (options_.propagate_r30) set_if_not_set(*r30_, destination, context.register_value(*r30_));
      }
    }
    // PEF: r2's restored after a call. ELF restores it itself, in what it's returned to.
    if (options_.propagate_r2 && pef_ && starting_r2_ && is_pef_convention(instruction)) context.set_register(*r2_, *starting_r2_);
    return false;
  }

  bool evaluate_reference(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, Address address, int size, const std::string& type) override {
    const program::FlowTypeInfo info = program::flow_type_info(type);
    if (info.jump && info.computed && manager_.program().block_at(address) != nullptr && address.offset != 0) {
      ConstantEvaluator::evaluate_reference(context, instruction, pcodeop, address, size, type);
      // What's not straight code, say thunk computation, is for something else to mark.
      return !propagator_->encountered_branch();
    }
    const std::string& mnemonic = instruction.in->mnemonic;
    // Addresses don't fit in a li's scalar.
    if (mnemonic == "li" && instruction.in->op_scalar.size() > 1 && instruction.in->op_scalar[1]) return false;
    // Only the upper half of something.
    if (mnemonic == "lis") return false;
    // A short constant on a load or store's no address.
    if ((mnemonic.starts_with("ld") || mnemonic.starts_with("lw") || mnemonic.starts_with("lb") || mnemonic.starts_with("st")) && instruction.in->operands.size() > 1) {
      for (const program::OpObject& object : instruction.in->operands[1]) {
        if (object.kind == program::OpObject::Kind::Scalar && object.scalar.value == address.offset) return false;
      }
    }
    return ConstantEvaluator::evaluate_reference(context, instruction, pcodeop, address, size, type);
  }

  bool evaluate_destination(VarnodeContext&, const FlowInstruction& instruction) override {
    if (!instruction.info.jump) return false;
    const std::string& mnemonic = instruction.in->mnemonic;
    if ((mnemonic == "bcctr" || mnemonic == "bcctrl" || mnemonic == "bctr") && !already_recovered(instruction.address)) destinations_.add(instruction.address);
    return false;
  }

  std::optional<std::int64_t> unknown_value(VarnodeContext& context, const FlowInstruction*, const Vn& node) override {
    if (!context.is_register_kind(node)) return std::nullopt;
    const program::Register* r = context.register_at(node);
    if (r == nullptr) return std::nullopt;
    if (r->name == "xer_so") return 0;
    if (options_.propagate_r2 && r == r2_ && starting_r2_) return static_cast<std::int64_t>(*starting_r2_);
    return std::nullopt;
  }

 private:
  void markup_dual(VarnodeContext& context, const FlowInstruction& instruction) {
    const std::string& mnemonic = instruction.in->mnemonic;
    if ((mnemonic != "subi" && mnemonic != "addi") || instruction.in->op_register.empty() || instruction.in->op_register[0] == nullptr) return;
    const auto value = context.register_value(*instruction.in->op_register[0], false);
    if (!value) return;
    const program::AddressSpace* space = instruction.address.space;
    const Address ref{space, static_cast<std::uint64_t>(*value) & space->max_offset()};
    if ((*value > 4096 || *value < 0) && manager_.program().block_at(ref) != nullptr) {
      const auto refs = propagator_->references_from(instruction.address);
      if (std::ranges::none_of(refs, [](const program::Reference& r) { return r.op == 2; })) propagator_->add_operand_reference(instruction, 2, ref, "DATA");
    }
  }

  void set_if_not_set(const program::Register& r, Address at, std::optional<std::uint64_t> value) {
    if (!value || *value == 0) return;
    listing::ListingModel& model = manager_.model();
    const auto held = model.register_context().value(r, at);
    if (held && held->has_value() && held->unsigned_value() != 0) return;
    if (auto flushed = propagator_->flush(); !flushed) return;
    (void)manager_.step("Set Register Value", [&]() -> Result<void> { return manager_.editor().set_register_value(r.name, at, at, *value); });
    if (model.function_at(at) != nullptr) {
      AddressSet again;
      again.add(at);
      manager_.function_defined(again);  // kick the function, and its values, for re-analysis
      manager_.code_defined(again);
    }
  }

  [[nodiscard]] bool already_recovered(Address a) {
    const std::vector<program::Reference> refs = propagator_->references_from(a);
    if (refs.size() > 1) return true;
    return refs.size() == 1 && !program::is_data_ref_type(manager_.model().ref_type_name(refs.front().type));
  }

  [[nodiscard]] bool is_pef_convention(const FlowInstruction& instruction) const {
    const program::Instruction& in = *instruction.in;
    if (in.mnemonic != "lwz" || in.op_register.empty() || in.op_register[0] != r2_ || in.operands.size() < 2) return false;
    const program::Register* stack = manager_.program().registers().find(manager_.program().compiler_spec().stack_pointer);
    for (const program::OpObject& object : in.operands[1]) {
      if (object.kind == program::OpObject::Kind::Register && object.reg != stack) return false;
      if (object.kind == program::OpObject::Kind::Scalar && object.scalar.get() != 0x14) return false;
    }
    const auto fall = manager_.model().fall_from(instruction.address);
    if (!fall) return false;
    const auto holding = manager_.model().instruction_over(*fall);
    return holding && program::flow_type_info(manager_.model().flow_type_at(*holding).value_or("")).call;
  }

  Options options_;
  const program::Register* r2_ = nullptr;
  const program::Register* r30_ = nullptr;
  bool pef_ = false;
  std::optional<std::uint64_t> starting_r2_;
};

/// The SwitchEvaluator of PowerPCAddressAnalyzer: runs the block up to a computed jump with the
/// index assumed, a value at a time, to see where it goes.
class PpcSwitchEvaluator final : public ContextEvaluator {
 public:
  PpcSwitchEvaluator(Manager& manager, std::vector<Address>& targets) : manager_(manager), targets_(targets) {}
  void set_guard(bool hit) { hit_guard_ = hit; }
  void set_assume(std::int64_t value) { assume_ = value; }
  void set_target(Address at) { target_ = at; }
  [[nodiscard]] int max_table_size() const { return table_max_; }

  bool evaluate_context(VarnodeContext& context, const FlowInstruction& instruction) override {
    // The compare that bounds the table.
    std::string lower = instruction.in->mnemonic;
    std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "cmpi" || lower == "cmpwi" || lower == "cmpli" || lower == "cmplwi") {
      const auto count = static_cast<int>(instruction.in->operands.size());
      if (count > 1) {
        const program::Register* r = instruction.in->op_register[static_cast<std::size_t>(count - 2)];
        const std::optional<program::Scalar>& scalar = instruction.in->op_scalar[static_cast<std::size_t>(count - 1)];
        if (r != nullptr && scalar) {
          const int size = static_cast<int>(scalar->signed_value()) + 1;
          if (size > 0 && size < 128) table_max_ = size;
          hit_guard_ = true;
          context.clear_register(*r);
        }
      }
    }
    if (instruction.info.conditional) hit_guard_ = true;
    return false;
  }

  Constant evaluate_constant(VarnodeContext&, const FlowInstruction&, int, std::uint64_t, int, const program::AddressSpace*, const std::string&) override { return {}; }

  bool evaluate_reference(VarnodeContext&, const FlowInstruction& instruction, int, Address address, int, const std::string& type) override {
    const program::FlowTypeInfo info = program::flow_type_info(type);
    if (!((info.computed || info.conditional) && manager_.program().block_at(address) != nullptr)) {
      if (program::is_read_ref_type(type)) create_data_type(instruction, address);
      return false;
    }
    if (std::ranges::find(targets_, address) == targets_.end()) targets_.push_back(address);
    return true;  // the instruction's marked up
  }

  bool evaluate_destination(VarnodeContext&, const FlowInstruction& instruction) override { return instruction.address == target_; }

  std::optional<std::int64_t> unknown_value(VarnodeContext& context, const FlowInstruction* instruction, const Vn& node) override {
    if (!context.is_register_kind(node) || (instruction != nullptr && instruction->info.jump)) return std::nullopt;
    // Never for flags or control registers.
    if (const program::Register* r = context.register_at(node); r != nullptr && (r->name == "xer_so" || r->name.starts_with("cr"))) return 0;
    if (hit_guard_) return assume_;
    return std::nullopt;
  }

  bool follow_false_conditional_branches() override { return false; }

 private:
  void create_data_type(const FlowInstruction& instruction, Address address) {
    listing::ListingModel& model = manager_.model();
    if (model.defined_unit(address) || manager_.program().block_at(address) == nullptr) return;
    const std::string& mnemonic = instruction.in->mnemonic;
    if ((!mnemonic.starts_with('l') && !mnemonic.starts_with('s')) || mnemonic.size() < 2) return;
    int size = 0;
    switch (mnemonic[1]) {
      case 'd': size = 8; break;
      case 'w': size = 4; break;
      case 'h': size = 2; break;
      case 'b': size = 1; break;
      default: return;
    }
    (void)create_undefined_data(manager_, address, size);
  }

  Manager& manager_;
  std::vector<Address>& targets_;
  std::optional<Address> target_;
  bool hit_guard_ = false;
  std::int64_t assume_ = 0;
  int table_max_ = 64;
};

/// PowerPCAddressAnalyzer.
class PpcConstants final : public ConstantAnalyzer {
 public:
  PpcConstants() : ConstantAnalyzer("PowerPC") {
    add_option({"Restrict Address to same 256M page", false, "", {}});
    add_option({"Mark dual instruction references", false, "Turn on to mark all potential dual instruction refs,\n(lis - addi/orri/subi)\neven if they are not seen to be used as a reference.", {}});
    add_option({"Switch Table Recovery", true, "Turn on to recover switch tables", {}});
    add_option({"Propagate r2 register value", false, "Propagate r2 register value into called functions\nto facilitate function descriptor resolution.", {}});
    add_option({"Propagate r30 register value", false, "Propagate r30 register value into called functions\n", {}});
  }

  void prepare(Manager& manager) override {
    const program::Program& p = manager.program();
    const bool elf = p.option("Program Information", "Executable Format") == "Executable and Linking Format (ELF)";
    const int size = p.language().size;
    set_option("Propagate r2 register value", elf && size == 64);
    // Relocatable PIC code's GOT pointer, in the V1.0 ABI.
    set_option("Propagate r30 register value", elf && size == 32 && global_symbol(manager.model(), "__DT_PPC_GOT").has_value());
  }

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override {
    return std::make_unique<PpcEvaluator>(manager, evaluator_settings(), PpcEvaluator::Options{option_bool("Mark dual instruction references"), option_bool("Propagate r2 register value"), option_bool("Propagate r30 register value")});
  }

  Result<AddressSet> flow_constants(Manager& manager, Address start, const AddressSet* flow_set, SymbolicPropagator& propagator, ConstantEvaluator& evaluator) override {
    const program::Register* r2 = reg(manager.program(), "r2");
    std::optional<std::uint64_t> starting;
    if (option_bool("Propagate r2 register value")) {
      const auto held = manager.model().register_context().value(*r2, start);
      if (held && held->has_value()) starting = held->unsigned_value();
    }
    static_cast<PpcEvaluator&>(evaluator).set_flow(starting);
    auto result = propagator.flow_constants(start, flow_set);
    if (!result) return result;
    if (option_bool("Switch Table Recovery")) {
      if (auto r = recover_switches(manager, propagator, evaluator.destinations()); !r) return std::unexpected(r.error());
    }
    return result;
  }

 private:
  /// recoverSwitches.
  static Result<void> recover_switches(Manager& manager, SymbolicPropagator& propagator, const AddressSet& destinations) {
    listing::ListingModel& model = manager.model();
    if (auto r = propagator.flush(); !r) return r;
    std::vector<Address> targets;
    PpcSwitchEvaluator evaluator(manager, targets);
    SimpleBlockModel blocks(model);
    for (const AddressSet::Range& r : destinations.ranges()) {
      for (Address loc = r.first;; ++loc.offset) {
        if (manager.monitor().canceled()) return {};
        const bool done_already = [&] {
          const auto refs = model.references().from().find(loc);
          return refs != model.references().from().end() && refs->second.size() > 2;
        }();
        if (!done_already) {
          if (auto result = recover_switch(manager, propagator, evaluator, targets, blocks, loc); !result) return result;
        }
        if (loc == r.last) break;
      }
    }
    return {};
  }

  static Result<void> recover_switch(Manager& manager, SymbolicPropagator& propagator, PpcSwitchEvaluator& evaluator, std::vector<Address>& targets, SimpleBlockModel& blocks, Address loc) {
    listing::ListingModel& model = manager.model();
    const CodeBlock* found = blocks.first_containing(loc);
    if (found == nullptr) return {};
    const CodeBlock block = *found;
    AddressSet branch_set;
    branch_set.add(block.first, block.last);
    const std::vector<BlockFlow> sources = blocks.sources(block);
    const bool one_source = sources.size() == 1;
    for (const BlockFlow& flow : sources) {
      const program::FlowTypeInfo info = program::flow_type_info(flow.type);
      if (info.call) continue;
      if (flow.type == "FALL_THROUGH" || one_source || !info.conditional) {
        if (const CodeBlock* source = blocks.first_containing(flow.from)) branch_set.add(source->first, source->last);
      }
    }
    for (std::int64_t assume = 0; assume < evaluator.max_table_size(); ++assume) {
      evaluator.set_assume(assume);
      evaluator.set_guard(false);
      evaluator.set_target(loc);
      // A context of its own each time, as flowConstants with saveContext false has.
      SymbolicPropagator flow(manager, &evaluator);
      flow.copy_checks(propagator);
      auto flowed = flow.flow_constants(branch_set.first(), &branch_set);
      if (!flowed) return std::unexpected(flowed.error());
      if (assume > 0 && targets.empty()) break;
      if (flow.context().read_executable_code()) break;
    }
    if (targets.size() > 1) {
      if (auto r = fixup_table_function(manager, loc, static_cast<int>(targets.size())); !r) return r;
      if (auto r = label_table(manager, loc, targets); !r) return r;
    } else if (targets.size() == 1) {
      if (const program::Function* f = model.function_containing(loc)) {
        if (auto r = fixup_function_body(manager, f); !r) return std::unexpected(r.error());
      }
    }
    return {};
  }

  /// AddressTable.fixupFunctionBody, of a table with its top at the jump.
  static Result<void> fixup_table_function(Manager& manager, Address loc, int entries) {
    listing::ListingModel& model = manager.model();
    const program::Function* f = model.function_containing(loc);
    if (f == nullptr || program::flow_type_info(model.flow_type_at(loc).value_or("")).call) return {};
    AddressSet old_body;
    for (const auto& [first, last] : f->body) old_body.add(first, last);
    AddressSet covered = function_body(manager, f->entry, true);  // getFunctionBody(program, entryPoint)
    covered.add(old_body);
    AddressSet body = covered;
    const int length = entries * manager.program().pointer_size();
    body.add(loc, Address{loc.space, loc.offset + static_cast<std::uint64_t>(length) - 1});
    for (const program::Function* other : edit::Editor::functions_overlapping(covered, model)) {
      if (other->entry == f->entry) continue;
      for (const auto& [first, last] : other->body) body.remove(first, last);
    }
    if (body == old_body) return {};
    const std::int64_t id = f->symbol->id;
    const auto set_body = [&](const AddressSet& to) {
      edit::Editor::Ranges ranges;
      for (const AddressSet::Range& r : to.ranges()) ranges.emplace_back(r.first, r.last);
      return manager.step("Set Function Body", [&]() -> Result<void> { return manager.editor().set_function_body(id, ranges); });
    };
    auto r = set_body(body);
    if (r || r.error().code != Errc::InvalidArgument) return r;
    // OverlappingFunctionException: the flow (getFunctionBody(monitor, program, entryPoint), the
    // same set) and the table with nothing taken out, which can't but overlap again; then the flow
    // alone, without the table; if that overlaps too, nothing, and nothing said.
    AddressSet whole = covered;
    whole.add(loc, Address{loc.space, loc.offset + static_cast<std::uint64_t>(length) - 1});
    if (!(whole == old_body)) {
      r = set_body(whole);
      if (r || r.error().code != Errc::InvalidArgument) return r;
    }
    r = set_body(covered);
    if (!r && r.error().code != Errc::InvalidArgument) return r;
    return {};
  }

  /// labelTable: case_# labels for each target, in a namespace for the switch.
  static Result<void> label_table(Manager& manager, Address loc, const std::vector<Address>& targets) {
    const std::string name = "switch_" + program::ghidra_address_string(loc);
    const int source = manager.model().symbols().analysis_source;
    return manager.step("Add Label", [&]() -> Result<void> {
      auto found = manager.editor().find_namespace(0, name);
      if (!found) return std::unexpected(found.error());
      std::int64_t space = found->value_or(0);
      if (!found->has_value()) {
        auto made = manager.editor().create_namespace(0, name, source);
        if (!made) return std::unexpected(made.error());
        space = *made;
      }
      int number = 0;
      for (const Address& at : targets) {
        char text[32];
        std::snprintf(text, sizeof text, "case_%x", number++);
        auto label = manager.editor().create_label(at, text, space, source);
        if (!label) return std::unexpected(label.error());
      }
      return {};
    });
  }
};

}  // namespace

void add_arm_ppc_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<ArmSymbols>());
  out.push_back(std::make_unique<ArmConstants>());
  out.push_back(std::make_unique<PpcConstants>());
}

}  // namespace geryon::analysis
