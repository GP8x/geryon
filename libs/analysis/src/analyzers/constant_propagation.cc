#include <limits>
#include <algorithm>
#include <array>
#include <cstdlib>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr int kCopyOp = 1;
constexpr int kUnimplementedOp = 0;

/// The function definition a pointer (or a typedef of one) points to: what createPointedToData
/// takes it for; 0 for anything else.
std::int64_t pointed_to_function(const program::DataTypeManager& types, const program::VarType* type) {
  if (type == nullptr) return 0;
  std::int64_t pointer = 0;
  if (type->kind == program::VarType::Kind::Pointer) {
    if (type->target == nullptr || type->target->kind != program::VarType::Kind::Stored) return 0;
    const program::DataTypeRecord* target = types.find(type->target->id);
    return target != nullptr && target->kind == program::TypeKind::FunctionDef ? target->id : 0;
  }
  if (type->kind != program::VarType::Kind::Stored || type->id == 0) return 0;
  const program::DataTypeRecord* record = types.find(type->id);
  if (record == nullptr) return 0;
  if (record->kind == program::TypeKind::Pointer) {
    pointer = record->id;
  } else if (record->kind == program::TypeKind::Typedef) {
    const program::DataTypeRecord* base = types.find(types.typedef_base(record->id));
    if (base != nullptr && base->kind == program::TypeKind::Pointer) pointer = base->id;
  }
  if (pointer == 0) return 0;
  const program::DataTypeRecord* target = types.find(types.find(pointer)->target);
  return target != nullptr && target->kind == program::TypeKind::FunctionDef ? target->id : 0;
}

/// The ApplyFunctionSignatureCmd createFunctionApplySignature schedules: the pointer's signature
/// on the function holding `entry`, its name and calling convention kept, as ANALYSIS.
class ApplyPointerSignature final : public Command {
 public:
  ApplyPointerSignature(Address entry, std::int64_t definition) : entry_(entry), definition_(definition) {}
  [[nodiscard]] std::string_view name() const override { return "Apply Function Signature"; }
  [[nodiscard]] Result<void> apply(Manager& manager) override {
    const program::Function* f = manager.model().function_containing(entry_);
    if (f == nullptr) return {};
    const std::int64_t id = f->id;
    return manager.step(std::string(name()), [&]() -> Result<void> {
      edit::Editor& ed = manager.editor();
      edit::TypeMaker maker(ed);
      auto definition = maker.stored(definition_);
      if (!definition) return std::unexpected(definition.error());
      if (*definition == nullptr) return {};
      auto applied = ed.apply_signature(id, **definition, ed.analysis_source(), {.rename_if_default = false, .preserve_convention = true});
      maker.release();
      if (!applied) return std::unexpected(applied.error());
      return {};
    });
  }

 private:
  Address entry_;
  std::int64_t definition_;
};

}  // namespace

ConstantEvaluator::Settings ConstantEvaluator::settings_of(const ConstantAnalyzer& analyzer) { return analyzer.evaluator_settings(); }

ContextEvaluator::Constant ConstantEvaluator::evaluate_constant(VarnodeContext&, const FlowInstruction&, int, std::uint64_t constant, int, const program::AddressSpace* space, const std::string&) {
  // Below the speculative minimum or near the end of the space is suspect, memory there or not.
  // The constant space is Ghidra's 64-bit GenericAddressSpace of signed offsets, whose max address
  // is Long.MAX_VALUE; Math.abs and the subtraction wrap as Java's longs do.
  const std::int64_t max_offset = space == nullptr || space->type == program::SpaceType::Constant ? std::numeric_limits<std::int64_t>::max()
                                                                                                    : static_cast<std::int64_t>(space->max_offset());
  const auto offset = static_cast<std::int64_t>(constant);
  const auto diff = static_cast<std::int64_t>(static_cast<std::uint64_t>(max_offset) - constant);
  const auto distance = diff < 0 ? static_cast<std::int64_t>(std::uint64_t{0} - static_cast<std::uint64_t>(diff)) : diff;
  const bool external = space != nullptr && space->type == program::SpaceType::External;
  if (((offset >= 0 && offset < settings_.min_speculative) || distance < settings_.max_speculative) && !external) return {};
  // It could just be an integer -1 extended into an address.
  if (constant == 0xffffffff || constant == 0xffff || constant == ~std::uint64_t{0}) return {};
  return {true, std::nullopt};
}

bool ConstantEvaluator::evaluate_reference(VarnodeContext&, const FlowInstruction& instruction, int pcodeop, Address address, int size, const std::string& type) {
  const program::FlowTypeInfo info = program::flow_type_info(type);
  // A check for parameters, on the evaluation of the call.
  if (info.call && !info.computed && pcodeop == kUnimplementedOp) return true;
  if (address.space->type == program::SpaceType::External) return true;
  // Unless a direct copy, computed accesses below the minimum aren't trusted.
  const auto word = static_cast<std::uint64_t>(address.space->word_size);
  const auto max_offset = static_cast<std::int64_t>(address.space->max_offset() / word);
  const auto offset = static_cast<std::int64_t>(address.offset / word);
  const bool known = address.space->type != program::SpaceType::Constant;
  if (pcodeop != kCopyOp && ((offset >= 0 && offset < settings_.min_store_load) || std::abs(max_offset - offset) < settings_.min_store_load)) {
    if (!known || instruction.ops.size() > 1) return false;  // simple p-code's assumed a good location
  }
  const program::Program& program = manager_.program();
  if (program::is_data_ref_type(type)) {
    // createPointedToData: a function pointer's target made code and a function, anything else
    // undefined data of the access's size ("Create Data from pointer" making more of it isn't
    // ported).
    const program::MemoryBlock* block = program.block_at(address);
    if (block != nullptr && block->name != "EXTERNAL") {
      if (const std::int64_t function = pointed_to_function(manager_.model().types(), reference_type)) {
        create_function_apply_signature(address, function);
      } else if (size >= 1 && size <= 8) {
        propagator_->defer_data(address, size);
      }
    }
  }
  // A flow to somewhere runnable gets disassembled.
  if (program::is_flow_ref_type(type) && !program::is_indirect_ref_type(type)) {
    const program::MemoryBlock* block = program.block_at(address);
    if (block != nullptr && block->name != "EXTERNAL" && (block->flags & program::MemoryBlock::Execute) != 0 && !manager_.model().defined_unit(address)) {
      if (auto r = propagator_->flush(); !r) return false;
      AddressSet start;
      start.add(address);
      DisassembleCommand command(std::move(start), std::nullopt, true, true);
      (void)command.apply(manager_);
    }
  }
  return true;
}

void ConstantEvaluator::create_function_apply_signature(Address address, std::int64_t definition) {
  listing::ListingModel& model = manager_.model();
  const program::Program& program = manager_.program();
  if (auto r = propagator_->flush(); !r) return;
  if (model.defined_data_containing(address) != nullptr) return;
  const program::MemoryBlock* block = program.block_at(address);
  if (block == nullptr || !block->initialized()) return;
  // Code starts where the address says, less a mode bit (ARM and MIPS).
  const Address normalized = PseudoDisassembler::normalized(program, address);
  if (const auto unit = model.defined_unit(normalized)) {
    if (!unit->instruction || unit->first != normalized) return;
  } else {
    AddressSet start;
    start.add(normalized);
    DisassembleCommand command(std::move(start), std::nullopt, true, true);
    if (normalized != address) command.set_low_bit_mode(true);
    (void)command.apply(manager_);
  }
  address = normalized;
  const program::Function* function = model.function_at(address);
  if (function == nullptr) {
    // Not in the middle of another.
    if (model.function_containing(address) != nullptr) return;
    AddressSet entry;
    entry.add(address);
    manager_.schedule(std::make_unique<CreateFunctionCommand>(std::move(entry), false), priority::kFunction);
  } else {
    if (function->thunked) return;
    // getMostTrustedParameterSource: the signature's or a parameter's, whichever's higher.
    const edit::Editor& ed = manager_.editor();
    int trusted = ed.source_priority(function->signature_source());
    for (const program::Variable& p : model.functions().parameters(*function)) trusted = std::max(trusted, ed.source_priority(p.source));
    if (trusted >= ed.source_priority(ed.imported_source())) return;
  }
  if (!settings_.create_data) return;
  // Only a signature with something in it: no arguments and no return could be opaque.
  const program::DataTypeManager& types = model.types();
  const program::DataTypeRecord* f = types.find(definition);
  if (f == nullptr) return;
  const bool no_return = f->target <= 0 || [&] {
    const program::DataTypeRecord* r = types.find(f->target);
    return r != nullptr && r->builtin != nullptr && r->builtin->repr.starts_with("Undefined");
  }();
  if (f->params.empty() && no_return) return;
  manager_.schedule(std::make_unique<ApplyPointerSignature>(address, definition), priority::kFunction + 1);
}

ConstantAnalyzer::ConstantAnalyzer(std::string processor)
    : Analyzer(processor + " Constant Reference Analyzer", processor + " Constant Propagation Analyzer for constant references computed with multiple instructions.", AnalyzerType::Instruction), processor_(std::move(processor)) {
  set_priority(priority::kReference - 4);
  set_default_enabled(true);
  add_option({"Function parameter/return Pointer analysis", true, "Turn on to check if values passed as parameters or returned could be pointer references", {}});
  add_option({"Require pointer param data type", false, "Turn on to require values passed as parameters or returned to be a known pointer data type", {}});
  add_option({"Stored Value Pointer analysis", true, "Turn on to check if values stored into memory or the stack could be pointer references", {}});
  add_option({"Trust values read from writable memory", true, "Turn on to trust values read from writable memory", {}});
  add_option({"Create Data from pointer", false, "Create complex data types from pointers if the data type is known, currently from function parameters.", {}});
  add_option({"Max Threads", std::int64_t{2}, "Maximum threads for constant propagation.  Too many threads causes thrashing in DB.", {}});
  add_option({"Min absolute reference", std::int64_t{4}, "Minimum address for calcuated constant store/load references", {}});
  add_option({"Speculative reference min", std::int64_t{1024}, "Minimum speculative reference address for offsets and parameters", {}});
  add_option({"Speculative reference max", std::int64_t{256}, "Prototype - Maxmimum speculative reference address offset from the end of memory for offsets and parameters", {}});
}

bool ConstantAnalyzer::can_analyze(const program::Program& program) const {
  if (processor_ != "Basic") return program.language().processor == processor_;
  // What's not claimed by one of its own (handledProcessors).
  // Every ConstantPropagationAnalyzer subclass of Ghidra 12.2 claims its processor as it's made,
  // whether or not Geryon has its own one yet (Pic16Analyzer, NDS32Analyzer).
  static constexpr std::array<std::string_view, 12> kClaimed = {"68000", "ARM", "Hexagon", "Loongarch", "MIPS", "NDS32", "PIC-16", "PowerPC", "RISCV", "Sparc", "SuperH4", "x86"};
  return std::ranges::find(kClaimed, program.language().processor) == kClaimed.end();
}

Result<void> ConstantAnalyzer::assume_register(Manager& manager, const program::Register& reg, Address at, Address to, std::uint64_t value) {
  const auto held = manager.model().register_context().value(reg, at);
  if (held && held->has_value()) return {};
  return manager.step("Set Register Value", [&]() -> Result<void> { return manager.editor().set_register_value(reg.name, to, to, value); });
}

bool ConstantEvaluator::evaluate_destination(VarnodeContext&, const FlowInstruction& instruction) {
  if (!instruction.info.jump) return false;
  const std::vector<program::Reference> refs = propagator_->references_from(instruction.address);
  if (refs.empty() || (refs.size() == 1 && program::is_data_ref_type(manager_.model().ref_type_name(refs.front().type)))) destinations_.add(instruction.address);
  return false;
}

void ConstantAnalyzer::prepare(Manager& manager) {
  // The processors' own analyzers leave these as they are, but those that call super.canAnalyze.
  if (processor_ == "Basic") program_defaults(manager);
}

void ConstantAnalyzer::program_defaults(Manager& manager) {
  const program::Program& program = manager.program();
  // Don't look for constants passed in a small space, or a segmented one, without a good type.
  const program::AddressSpace* space = program.addresses().default_space();
  const bool harvard = space != program.default_data_space();
  const auto bits = static_cast<std::int64_t>(space->bits);
  set_option("Require pointer param data type", program.pointer_size() <= 2 || harvard);
  set_option("Stored Value Pointer analysis", program.pointer_size() > 2 && !harvard);
  set_option("Speculative reference min", bits * 16);
  set_option("Speculative reference max", bits * 8);
  set_option("Function parameter/return Pointer analysis", !space->segmented);
}

ConstantEvaluator::Settings ConstantAnalyzer::evaluator_settings() const {
  return {option_bool("Trust values read from writable memory"), option_int("Min absolute reference"), option_int("Speculative reference min"), option_int("Speculative reference max"),
          option_bool("Create Data from pointer")};
}

void ConstantAnalyzer::find_locations(Manager& manager, AddressSet& set, std::vector<Address>& locations) {
  listing::ListingModel& model = manager.model();
  // Each function, and what's left of the set outside their bodies.
  std::set<Address> seen;
  AddressSet in_body;
  for (const program::Function* f : edit::Editor::functions_overlapping(set, model)) {
    if (seen.insert(f->entry).second) locations.push_back(f->entry);
    for (const auto& [first, last] : f->body) in_body.add(first, last);
  }
  set.remove(in_body);
  // Called from somewhere.
  AddressSet out_of_body;
  const auto& to = model.references().to();
  for (const AddressSet::Range& r : set.ranges()) {
    for (auto it = to.lower_bound(r.first); it != to.end() && it->first <= r.last; ++it) {
      const bool called = std::ranges::any_of(it->second, [&](const program::ReferenceTable::Source& s) { return program::flow_type_info(model.ref_type_name(s.type)).call; });
      if (!called) continue;
      if (seen.insert(it->first).second) locations.push_back(it->first);
      out_of_body.add(it->first);
    }
  }
  set.remove(out_of_body);
  // The start of each range that's left.
  out_of_body.clear();
  for (const AddressSet::Range& r : set.ranges()) {
    if (seen.insert(r.first).second) locations.push_back(r.first);
    out_of_body.add(r.first);
  }
  set.remove(out_of_body);
}

Result<AddressSet> ConstantAnalyzer::flow_constants(Manager& manager, Address start, const AddressSet* flow_set, SymbolicPropagator& propagator, ConstantEvaluator& evaluator) {
  (void)manager;
  (void)evaluator;
  return propagator.flow_constants(start, flow_set);
}

Result<AddressSet> ConstantAnalyzer::analyze_location(Manager& manager, Address start, const AddressSet* set) {
  listing::ListingModel& model = manager.model();
  if (!model.is_instruction(start)) return AddressSet{};
  Address flow_start = start;
  const AddressSet* flow_set = set;
  AddressSet body;
  if (const program::Function* f = model.function_containing(start)) {
    for (const auto& [first, last] : f->body) body.add(first, last);
    // Don't override it with a single address.
    if (body.count() > 1) flow_set = &body;
    flow_start = f->entry;
  }
  auto evaluator = make_evaluator(manager);
  SymbolicPropagator propagator(manager, evaluator.get());
  evaluator->attach(propagator);
  propagator.set_param_ref_check(option_bool("Function parameter/return Pointer analysis"));
  propagator.set_param_pointer_ref_check(option_bool("Require pointer param data type"));
  propagator.set_return_ref_check(option_bool("Function parameter/return Pointer analysis"));
  propagator.set_stored_ref_check(option_bool("Stored Value Pointer analysis"));
  return flow_constants(manager, flow_start, flow_set, propagator, *evaluator);
}

std::unique_ptr<ConstantEvaluator> ConstantAnalyzer::make_evaluator(Manager& manager) { return std::make_unique<ConstantEvaluator>(manager, evaluator_settings()); }

Result<bool> ConstantAnalyzer::added(Manager& manager, const AddressSet& given) {
  const program::Program& p = manager.program();
  listing::ListingModel& model = manager.model();
  AddressSet todo = given;
  for (const program::MemoryBlock& b : p.blocks()) {
    if (!b.initialized() && !b.mapped()) todo.remove(b.start, b.end());
  }
  std::vector<Address> locations;
  find_locations(manager, todo, locations);
  AddressSet analyzed;
  // Ghidra takes these from a HashSet, on two threads: they don't depend on each other's order.
  const std::vector<Address> ordered = program::java_hash_order(std::move(locations));
  std::uint64_t done = 0;
  for (const Address& at : ordered) {
    if (manager.monitor().canceled()) return false;
    manager.monitor().set_progress(++done, ordered.size());
    if (analyzed.contains(at)) continue;
    auto result = analyze_location(manager, at, nullptr);
    if (!result) return std::unexpected(result.error());
    analyzed.add(*result);
  }
  todo.remove(analyzed);
  // The rest, one at a time.
  while (!todo.empty()) {
    if (manager.monitor().canceled()) return false;
    Address next = todo.first();
    const auto unit = model.is_instruction(next) ? std::optional(next) : model.next_instruction(next);
    if (!unit) break;
    next = *unit;
    if (!todo.contains(next)) {
      todo.remove(todo.first(), next);
      continue;
    }
    auto result = analyze_location(manager, next, &todo);
    if (!result) return std::unexpected(result.error());
    if (next != todo.first()) todo.remove(todo.first(), Address{next.space, next.offset - 1});
    todo.remove(*result);
    if (result->empty()) todo.remove(next, next);
  }
  return true;
}

namespace {

/// X86Analyzer.
class X86Evaluator final : public ConstantEvaluator {
 public:
  using ConstantEvaluator::ConstantEvaluator;

  bool evaluate_context(VarnodeContext& context, const FlowInstruction& instruction) override {
    if (instruction.in->mnemonic != "LEA") return false;
    const program::Register* reg = instruction.in->op_register.empty() ? nullptr : instruction.in->op_register[0];
    if (reg == nullptr) return false;
    const auto value = context.register_value(*reg, false);
    if (!value) return false;
    const auto space = instruction.address.space;
    const Address ref{space, static_cast<std::uint64_t>(*value)};
    if ((*value > 4096 || *value < 0) && manager_.program().block_at(ref) != nullptr) {
      const auto refs = propagator_->references_from(instruction.address);
      if (std::ranges::none_of(refs, [](const program::Reference& r) { return r.op == 1; })) propagator_->add_operand_reference(instruction, 1, ref, "DATA");
    }
    return false;
  }

  bool evaluate_reference(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, Address address, int size, const std::string& type) override {
    // No flow references to what isn't in memory, unless it's external.
    if (program::is_flow_ref_type(type) && (!address.valid() || (manager_.program().block_at(address) == nullptr && address.space->type != program::SpaceType::External))) return false;
    return ConstantEvaluator::evaluate_reference(context, instruction, pcodeop, address, size, type);
  }
};

class X86Analyzer final : public ConstantAnalyzer {
 public:
  X86Analyzer() : ConstantAnalyzer("x86") {}

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override { return std::make_unique<X86Evaluator>(manager, evaluator_settings()); }
};

}  // namespace

void add_constant_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<ConstantAnalyzer>("Basic"));
  out.push_back(std::make_unique<X86Analyzer>());
}

}  // namespace geryon::analysis
