#include <algorithm>
#include <string>

#include "analyzers.hh"
#include "byte_patterns.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/decision_tree.hh"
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

constexpr int kCallReturn = 3;
constexpr int kUnimplementedOp = 0;

/// RISCVAddressAnalyzer: the global pointer's value is known from a symbol.
class RiscvAnalyzer final : public ConstantAnalyzer {
 public:
  RiscvAnalyzer() : ConstantAnalyzer("RISCV") {}

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    gp_value_ = global_symbol(manager.model(), "__global_pointer$");
    return ConstantAnalyzer::added(manager, set);
  }

 protected:
  Result<AddressSet> flow_constants(Manager& manager, Address start, const AddressSet*, SymbolicPropagator& propagator, ConstantEvaluator&) override {
    const program::Function* f = manager.model().function_containing(start);
    const program::Register* gp = manager.program().registers().find("gp");
    if (f != nullptr && gp_value_ && gp != nullptr) {
      if (auto r = assume_register(manager, *gp, start, f->entry, gp_value_->offset); !r) return std::unexpected(r.error());
    }
    return propagator.flow_constants(start, nullptr);
  }

 private:
  std::optional<Address> gp_value_;
};

/// NDS32Analyzer's evaluator: a ConstantPropagationContextEvaluator made with the trust option
/// only, and no jump's destination kept.
class Nds32Evaluator final : public ConstantEvaluator {
 public:
  using ConstantEvaluator::ConstantEvaluator;
  bool evaluate_destination(VarnodeContext&, const FlowInstruction&) override { return false; }
};

/// NDS32Analyzer: gp's value from _SDA_BASE_, set at each function's entry that has none.
class Nds32Analyzer final : public ConstantAnalyzer {
 public:
  Nds32Analyzer() : ConstantAnalyzer("NDS32") {
    add_option({"Recover global GP register writes", true, "Reads the global GP value from the symbol _SDA_BASE_", {}});
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    gp_value_.reset();
    if (option_bool("Recover global GP register writes")) gp_value_ = global_symbol(manager.model(), "_SDA_BASE_");
    return ConstantAnalyzer::added(manager, set);
  }

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override {
    ConstantEvaluator::Settings settings;
    settings.trust_writable = option_bool("Trust values read from writable memory");
    return std::make_unique<Nds32Evaluator>(manager, settings);
  }
  Result<AddressSet> flow_constants(Manager& manager, Address start, const AddressSet*, SymbolicPropagator& propagator, ConstantEvaluator&) override {
    const program::Function* f = manager.model().function_containing(start);
    const program::Register* gp = manager.program().registers().find("gp");
    if (f != nullptr) {
      start = f->entry;
      if (gp_value_ && gp != nullptr) {
        if (auto r = assume_register(manager, *gp, start, start, gp_value_->offset); !r) return std::unexpected(r.error());
      }
    }
    return propagator.flow_constants(start, nullptr);
  }

 private:
  std::optional<Address> gp_value_;
};

/// HCS12ConventionAnalyzer: each function's calling convention by how it returns.
class Hcs12ConventionAnalyzer final : public Analyzer {
 public:
  Hcs12ConventionAnalyzer()
      : Analyzer("HCS12 Calling Convention",
                 "Analyzes HCS12 programs with paged memory access  to identify a calling convention for each function.  This analyzer looks at the type of return used for "
                 "the function to identify the calling convention.",
                 AnalyzerType::Function) {
    set_priority(priority::kFunction);
    set_default_enabled(true);
  }
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return p.language().processor == "HCS-12" || p.language().processor == "HCS-12X"; }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    const program::Register* xgate = manager.program().registers().find("XGATE");
    std::vector<Address> entries;
    for (const auto& [entry, f] : model.functions().entries()) {
      if (set.contains(entry)) entries.push_back(entry);
    }
    const auto& all = model.instruction_reader().all();
    for (const Address& entry : entries) {
      const program::Function* f = model.function_at(entry);
      if (f == nullptr) continue;
      AddressSet body;
      for (const auto& [first, last] : f->body) body.add(first, last);
      std::vector<Address> returns;
      for (const AddressSet::Range& r : body.ranges()) {
        for (auto it = all.lower_bound(r.first); it != all.end() && !(r.last < it->first); ++it) {
          if (program::flow_type_info(model.flow_type_at(it->first).value_or("")).terminal) returns.push_back(it->first);
        }
      }
      for (const Address& at : returns) check_return(manager, xgate, at);
    }
    return true;
  }

 private:
  static void check_return(Manager& manager, const program::Register* xgate, Address at) {
    listing::ListingModel& model = manager.model();
    // XGATE code returns as XGATE does.
    if (xgate != nullptr) {
      const auto held = model.register_context().value(*xgate, at);
      if (held && held->has_value() && held->unsigned_value() == 1) {
        set_convention(manager, at, "__asm_xgate");
        return;
      }
    }
    const program::InstructionReader::Stored* stored = model.instruction_reader().find(at);
    if (stored == nullptr) return;
    const auto in = model.instruction_reader().get(*stored);
    if (!in) return;
    std::string mnemonic = in->mnemonic;
    std::ranges::transform(mnemonic, mnemonic.begin(), [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; });
    if (mnemonic == "rtc") {
      set_convention(manager, at, "__asmA_longcall");
    } else if (mnemonic == "rts") {
      set_convention(manager, at, "__asmA");
    }
  }

  static void set_convention(Manager& manager, Address at, std::string_view convention) {
    listing::ListingModel& model = manager.model();
    const program::Function* f = model.function_containing(at);
    if (f == nullptr) return;
    if (model.functions().signature_source(*f) != model.symbols().default_source) return;
    const std::int64_t id = f->id;
    (void)manager.step("HCS12 Calling Convention", [&]() -> Result<void> { return manager.editor().set_calling_convention(id, convention); });
  }
};

class LoongarchEvaluator final : public ConstantEvaluator {
 public:
  using ConstantEvaluator::ConstantEvaluator;

  /// A return that's really a branch with a constant in hand.
  bool evaluate_return(const Vn& value, VarnodeContext& context, const FlowInstruction& instruction) override {
    if (instruction.in->flow_override() != 0 || !context.is_constant(value)) return false;
    const auto offset = static_cast<std::int64_t>(value.offset);
    if (offset > 3 || offset < -1) {
      propagator_->override_flow(instruction, kCallReturn);
      AddressSet again;
      again.add(context.current_address());
      manager_.code_defined(again);
    }
    return false;
  }
};

class LoongarchAnalyzer final : public ConstantAnalyzer {
 public:
  LoongarchAnalyzer() : ConstantAnalyzer("Loongarch") {}

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override { return std::make_unique<LoongarchEvaluator>(manager, evaluator_settings()); }
};

class SparcEvaluator final : public ConstantEvaluator {
 public:
  SparcEvaluator(Manager& manager, Settings settings, bool o7_check) : ConstantEvaluator(manager, settings), o7_check_(o7_check) {}

  bool evaluate_context(VarnodeContext& context, const FlowInstruction& instruction) override {
    if (!o7_check_ || !instruction.info.call || !instruction.fall) return false;
    // A restore in a call's delay slot: the called function's return is this one's.
    listing::ListingModel& model = manager_.model();
    const auto delay = model.next_instruction(instruction.max);
    if (!delay) return false;
    auto ops = model.pcode_ops(*delay, true);
    if (!ops) return false;
    const program::Register* link = manager_.program().registers().find("o7");
    const Vn link_node = context.register_varnode(*link);
    const Address fall = *instruction.fall;
    for (const lang::PcodeOpData& op : *ops) {
      if (!op.output || op.output->space != link->space->name || op.output->offset != link->offset || op.output->size != link_node.size) continue;
      if (op.inputs.front().space == "const") continue;  // the return value's being set after the call
      if (auto r = propagator_->flush(); !r) return false;
      if (auto r = manager_.step("Set Fallthrough", [&]() -> Result<void> { return manager_.editor().set_fall_through(instruction.address, std::nullopt, model); }); !r) return false;
      propagator_->code_changed(instruction);
      if (!model.is_instruction(fall) || model.references().to().contains(fall)) return false;
      AddressSet start;
      start.add(fall);
      (void)clear_flow_and_repair(manager_, start, {}, false, false, true);
      propagator_->code_changed(instruction);
      break;
    }
    return false;
  }

 private:
  bool o7_check_ = true;
};

constexpr std::string_view kO7Check = "Call/Return o7 check";

/// SparcAnalyzer, and SparcEarlyAddressAnalyzer under the same name right after disassembly.
class SparcAnalyzer final : public ConstantAnalyzer {
 public:
  explicit SparcAnalyzer(bool early) : ConstantAnalyzer("Sparc"), early_(early) {
    set_priority(early ? priority::kDisassembly : priority::kFunction + 1);
    add_option({std::string(kO7Check), true, "Turn on check for setting of o7 return link register in delay slot of all calls", {}});
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    if (!early_) return ConstantAnalyzer::added(manager, set);
    if (!option_bool(std::string(kO7Check))) return true;
    listing::ListingModel& model = manager.model();
    const program::Register* link = manager.program().registers().find("o7");
    program::InstructionReader& reader = model.instruction_reader();
    std::vector<Address> calls;
    for (const AddressSet::Range& r : set.ranges()) {
      for (auto it = reader.all().lower_bound(r.first); it != reader.all().end() && it->first <= r.last; ++it) calls.push_back(it->first);
    }
    for (const Address& at : calls) {
      const program::FlowTypeInfo info = program::flow_type_info(model.flow_type_at(at).value_or(""));
      if (!info.call || !model.fall_through(at)) continue;
      auto ops = model.pcode_ops(at, true);
      if (!ops) continue;
      for (const lang::PcodeOpData& op : *ops) {
        if (!op.output || op.output->space != link->space->name || op.output->offset != link->offset) continue;
        if (op.inputs.front().space == "const") continue;
        auto r = manager.step("Set Flow Override", [&]() -> Result<void> { return manager.editor().set_flow_override(at, kCallReturn, model); });
        if (!r) return std::unexpected(r.error());
        break;
      }
    }
    return true;
  }

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override { return std::make_unique<SparcEvaluator>(manager, evaluator_settings(), option_bool(std::string(kO7Check))); }

 private:
  bool early_ = false;
};

class Sh4Evaluator final : public ConstantEvaluator {
 public:
  Sh4Evaluator(Manager& manager, Settings settings, bool propagate_r12, bool early) : ConstantEvaluator(manager, settings), propagate_r12_(propagate_r12), early_(early) {}

  bool evaluate_reference(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, Address address, int size, const std::string& type) override {
    const program::FlowTypeInfo info = program::flow_type_info(type);
    const bool external = address.valid() && address.space->type == program::SpaceType::External;
    if (early_) {
      // Nothing but computed calls gets laid down this early.
      if (!program::is_flow_ref_type(type)) return false;
      if (external) return true;
      if (instruction.info.call) propagate_r12(context, address);
      if (!info.computed) return false;
    } else {
      if (external) return true;
      // The register's what's used for PIC by what's called, so it's set where it's called.
      if (info.call && instruction.info.call) propagate_r12(context, address);
    }
    if (!ConstantEvaluator::evaluate_reference(context, instruction, pcodeop, address, size, type)) return false;
    return !computed_relative_branch(instruction, address, type, pcodeop);
  }

 private:
  void propagate_r12(VarnodeContext& context, Address to) {
    if (!propagate_r12_ || !to.valid()) return;
    const program::Register* r12 = manager_.program().registers().find("r12");
    const auto value = context.register_value(*r12);
    if (!value) return;
    if (auto r = propagator_->flush(); !r) return;
    (void)manager_.step("Set Register Value", [&]() -> Result<void> { return manager_.editor().set_register_value(r12->name, to, to, *value); });
  }

  bool computed_relative_branch(const FlowInstruction& instruction, Address address, const std::string& type, int pcodeop) {
    if (pcodeop == kUnimplementedOp || !program::flow_type_info(type).computed) return false;
    // The reference goes on the first operand of these, and what's there has to be disassembled.
    const std::string& mnemonic = instruction.in->mnemonic;
    if (mnemonic != "bsrf" && mnemonic != "braf") return false;
    propagator_->add_operand_reference(instruction, 0, address, type);
    if (auto r = propagator_->flush(); !r) return false;
    AddressSet start;
    start.add(address);
    auto made = disassemble(manager_, start);
    if (made) manager_.code_defined(*made);
    return true;
  }

  bool propagate_r12_ = true, early_ = false;
};

/// SH4AddressAnalyzer, and SH4EarlyAddressAnalyzer under the same name right after disassembly.
class Sh4Analyzer final : public ConstantAnalyzer {
 public:
  explicit Sh4Analyzer(bool early) : ConstantAnalyzer("SuperH4"), early_(early) {
    if (early) set_priority(priority::kDisassembly);
    add_option({"Propagate constant R12", true, "R12 can be used as a pointer to the GOT table. If it is a constant value propagate the value into called functions.", {}});
  }

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override {
    ConstantEvaluator::Settings settings = evaluator_settings();
    if (early_) {
      const ConstantEvaluator::Settings defaults;
      settings.min_store_load = defaults.min_store_load;
      settings.min_speculative = defaults.min_speculative;
      settings.max_speculative = defaults.max_speculative;
    }
    return std::make_unique<Sh4Evaluator>(manager, settings, option_bool("Propagate constant R12"), early_);
  }
  Result<AddressSet> flow_constants(Manager&, Address start, const AddressSet*, SymbolicPropagator& propagator, ConstantEvaluator&) override { return propagator.flow_constants(start, nullptr); }

 private:
  bool early_ = false;
};

class M68kEvaluator final : public ConstantEvaluator {
 public:
  using ConstantEvaluator::ConstantEvaluator;

  bool evaluate_context(VarnodeContext& context, const FlowInstruction& instruction) override {
    const std::string& mnemonic = instruction.in->mnemonic;
    const program::Program& program = manager_.program();
    const auto first_free = [&]() {
      const std::vector<program::Reference> refs = propagator_->references_from(instruction.address);
      return std::ranges::none_of(refs, [](const program::Reference& r) { return r.op == 0; });
    };
    if (mnemonic == "pea") {
      // What's been pushed.
      const OptVn stack = context.value(context.stack_varnode(), true);
      const OptVn value = context.value(stack, true);
      if (value && context.is_plain_constant(*value)) {
        const auto signed_value = static_cast<std::int64_t>(value->offset);
        const std::uint64_t v = value->offset;
        if (signed_value <= 4096 || (signed_value % 1024) == 0 || v == 0xffff || v == 0xff00 || v == 0xffffff || v == 0xff0000 || v == 0xff00ff || v == 0xffffffff || v == 0xffffff00 || v == 0xffff0000 || v == 0xff000000) return false;
        const Address ref{instruction.address.space, v};
        if (program.block_at(ref) != nullptr && first_free()) propagator_->add_operand_reference(instruction, 0, ref, "DATA");
      }
    }
    if (mnemonic == "lea") {
      const program::Register* destination = instruction.in->op_register.size() > 1 ? instruction.in->op_register[1] : nullptr;
      if (destination == nullptr) return false;
      if (const auto value = context.register_value(*destination)) {
        const auto signed_value = static_cast<std::int64_t>(*value);
        const Address ref{instruction.address.space, *value};
        const auto is_pc = [](const program::OpObject& o) { return o.kind == program::OpObject::Kind::Register && o.reg->name == "PC"; };
        const bool pc_relative = !instruction.in->operands.empty() && std::ranges::any_of(instruction.in->operands[0], is_pc);
        if ((((signed_value > 4096 || signed_value < 0) && program.block_at(ref) != nullptr) || pc_relative) && first_free()) propagator_->add_operand_reference(instruction, 0, ref, "DATA");
      }
    }
    return false;
  }

  bool evaluate_reference(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, Address address, int size, const std::string& type) override {
    if (instruction.info.jump || instruction.in->operands.size() > 2) return false;
    return ConstantEvaluator::evaluate_reference(context, instruction, pcodeop, address, size, type);
  }

  bool evaluate_destination(VarnodeContext&, const FlowInstruction& instruction) override {
    if (!instruction.info.jump || instruction.in->mnemonic != "jmp") return false;
    if (propagator_->references_from(instruction.address).size() >= 4) destinations_.add(instruction.address);
    return false;
  }
};

class M68kAnalyzer final : public ConstantAnalyzer {
 public:
  M68kAnalyzer() : ConstantAnalyzer("68000") { add_option({"Switch Table Recovery", false, "Turn on to recover switch tables", {}}); }

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override { return std::make_unique<M68kEvaluator>(manager, evaluator_settings()); }
};

/// The evaluator of AARCH64PltThunkAnalyzer: follows one PLT stub to where it branches.
class PltEvaluator final : public ContextEvaluator {
 public:
  PltEvaluator(Manager& manager, const program::Register& x17, Address entry, AddressSet body) : manager_(manager), x17_(x17), entry_(entry), body_(std::move(body)) {}
  void attach(SymbolicPropagator& propagator) { propagator_ = &propagator; }

  bool follow_false_conditional_branches() override { return false; }
  bool evaluate_reference(VarnodeContext&, const FlowInstruction&, int, Address, int, const std::string&) override { return true; }
  Constant evaluate_constant(VarnodeContext&, const FlowInstruction&, int, std::uint64_t, int, const program::AddressSpace*, const std::string&) override { return {}; }
  bool allow_access(VarnodeContext&, Address) override { return true; }

  bool evaluate_destination(VarnodeContext& context, const FlowInstruction& instruction) override {
    // Only what goes through x17.
    if (instruction.in->mnemonic != "br" || instruction.in->op_register.empty() || instruction.in->op_register[0] != &x17_) return true;
    propagator_->override_flow(instruction, kCallReturn);
    if (const auto value = context.register_value(x17_)) {
      const auto thunked = destination_function(Address{entry_.space, *value}, instruction.address);
      if (thunked) {
        (void)propagator_->flush();
        manager_.editor().hint_thunk(entry_, *thunked);
        (void)manager_.step("Create Thunk Function", [&]() -> Result<void> {
          auto made = manager_.editor().make_thunk(entry_, &body_, manager_.model());
          if (!made) return std::unexpected(made.error());
          return {};
        });
      }
    }
    return true;
  }

 private:
  Result<void> bookmark(Address at, std::string category, std::string comment) {
    return manager_.step("Set Bookmark", [&]() -> Result<void> { return manager_.editor().set_bookmark(at, "Error", category, comment); });
  }

  /// createDestinationFunction.
  std::optional<Address> destination_function(Address addr, Address from) {
    listing::ListingModel& model = manager_.model();
    const std::string to = program::ghidra_address_string(addr);
    const std::string by = program::ghidra_address_string(from);
    if (manager_.program().block_at(addr) == nullptr) {
      (void)bookmark(from, "Bad Reference", "No memory for PLT Thunk destination at " + to);
      return std::nullopt;
    }
    if (model.function_at(addr) != nullptr) return addr;
    if (const auto unit = model.defined_unit(addr)) {
      if (unit->first != addr) {
        (void)bookmark(unit->first, "Code Unit Conflict", "Expected function entry at " + to + " referenced by PLT Thunk at " + by);
        return std::nullopt;
      }
      if (!unit->instruction) {
        (void)bookmark(addr, "Code Unit Conflict", "Expected function entry referenced by PLT Thunk at " + by);
        return std::nullopt;
      }
    } else {
      AddressSet start;
      start.add(addr);
      DisassembleCommand command(start, std::nullopt, true, true);
      if (auto r = command.apply(manager_); !r) return std::nullopt;
    }
    auto made = create_function(manager_, addr);
    return made && *made ? std::optional(addr) : std::nullopt;
  }

  Manager& manager_;
  const program::Register& x17_;
  Address entry_;
  AddressSet body_;
  SymbolicPropagator* propagator_ = nullptr;
};

/// AARCH64PltThunkAnalyzer: thunks over the PLT that the ELF loader's disassembled.
class Aarch64PltThunks final : public Analyzer {
 public:
  Aarch64PltThunks() : Analyzer("AARCH64 ELF PLT Thunks", "Create AARM64 ELF PLT thunk functions", AnalyzerType::Byte) {
    set_default_enabled(true);
    set_priority(priority::kFormat);
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return program.language().processor == "AARCH64" && program.registers().find("x17") != nullptr; }

  Result<bool> added(Manager& manager, const AddressSet& given) override {
    if (!patterns_) {
      std::vector<BytePattern> patterns;
      const std::filesystem::path file = find_data_file(module_data_dirs(manager.install()), "aarch64-pltThunks.xml");
      if (auto r = read_patterns(file, patterns); !r) return std::unexpected(r.error());
      patterns_ = std::make_unique<PatternSearcher>(std::move(patterns));
    }
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    const auto block = std::ranges::find_if(p.blocks(), [](const program::MemoryBlock& b) { return b.name == ".plt"; });
    if (block == p.blocks().end()) return true;
    AddressSet range;
    range.add(block->start, block->end());
    AddressSet set = given.intersection(range);
    // Only what the importer disassembled that no function's taken yet.
    const auto& entries = model.functions().entries();
    for (const AddressSet::Range& r : given.intersection(range).ranges()) {
      for (auto it = entries.lower_bound(r.first); it != entries.end() && it->first <= r.last; ++it) {
        for (const auto& [first, last] : it->second->body) set.remove(first, last);
      }
    }
    if (set.empty()) return true;
    const program::Register* x17 = p.registers().find("x17");
    struct Found {
      Address at;
      int length = 0;
    };
    std::vector<Found> found;
    patterns_->search(p, set, [&](const BytePattern& pattern, Address at) {
      found.push_back({at, static_cast<int>(pattern.bits.size())});
      return true;
    });
    for (const Found& f : found) {
      AddressSet body;
      body.add(f.at, Address{f.at.space, f.at.offset + static_cast<std::uint64_t>(f.length) - 1});
      PltEvaluator evaluator(manager, *x17, f.at, body);
      SymbolicPropagator propagator(manager, &evaluator);
      evaluator.attach(propagator);
      propagator.set_param_ref_check(false);
      propagator.set_return_ref_check(false);
      propagator.set_stored_ref_check(false);
      auto flowed = propagator.flow_constants(f.at, &body);
      if (!flowed) return std::unexpected(flowed.error());
      if (auto r = propagator.flush(); !r) return std::unexpected(r.error());
    }
    return true;
  }

 private:
  std::unique_ptr<PatternSearcher> patterns_;
};

}  // namespace

std::optional<Address> global_symbol(listing::ListingModel& model, std::string_view name) {
  std::optional<Address> found;
  for (const program::Symbol& s : model.symbols().all()) {
    if (s.stored_name != name || s.parent != 0 || !s.address.valid()) continue;
    if (s.type != model.symbols().label_type && s.type != model.symbols().function_type) continue;
    if (found) return std::nullopt;
    found = s.address;
  }
  return found;
}

void add_processor_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<RiscvAnalyzer>());
  out.push_back(std::make_unique<LoongarchAnalyzer>());
  out.push_back(std::make_unique<SparcAnalyzer>(false));
  out.push_back(std::make_unique<SparcAnalyzer>(true));
  out.push_back(std::make_unique<Sh4Analyzer>(false));
  out.push_back(std::make_unique<Sh4Analyzer>(true));
  out.push_back(std::make_unique<M68kAnalyzer>());
  out.push_back(std::make_unique<Nds32Analyzer>());
  out.push_back(std::make_unique<Hcs12ConventionAnalyzer>());
  out.push_back(std::make_unique<Aarch64PltThunks>());
  add_mips_analyzers(out);
  add_arm_ppc_analyzers(out);
  add_hexagon_analyzers(out);
  add_pic_analyzers(out);
}

}  // namespace geryon::analysis
