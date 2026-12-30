#include <algorithm>
#include <map>
#include <set>

#include "geryon/analysis/commands.hh"
#include "analyzers.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/edit/types.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr int kLoad = 2, kStore = 3;
constexpr int kMaxParamOffset = 2048;        // how far references to parameters go
constexpr int kMaxLocalOffset = -64 * 1024;  // how far references to locals go

/// A stack variable on its way in (ParameterImpl, LocalVariableImpl).
struct StackVariable {
  int offset = 0;
  int length = 0;
  bool parameter = false;
  edit::TypeSpec type;
};

/// isProtectedVariable: what stack analysis mustn't touch.
bool is_protected(const listing::ListingModel& model, const program::Variable& v) {
  if (!v.storage.is_stack() || v.storage.varnodes.size() != 1) return true;
  const bool undefined = v.type.kind == program::VarType::Kind::Undefined || (v.type.kind == program::VarType::Kind::Stored && program::is_undefined_type(model.types(), v.type.id));
  if (!undefined) return true;
  return v.source == model.symbols().imported_source || v.source == model.symbols().user_source;
}

/// Undefined.getUndefinedDataType.
Result<edit::TypeSpec> undefined_type(Manager& manager, int size) {
  if (size < 1) return edit::TypeSpec::stored(0);
  if (size > 8) {
    auto one = undefined_type(manager, 1);
    if (!one) return one;
    return edit::TypeSpec::array(*one, size);
  }
  return manager.editor().builtin_type("undefined" + std::to_string(size));
}

bool overlaps(const program::VariableStorage& storage, int offset, int length) {
  return std::ranges::any_of(storage.varnodes, [&](const program::Varnode& v) {
    if (v.address.space->type != program::SpaceType::Stack) return false;
    const auto start = static_cast<std::int32_t>(v.address.offset);
    return start < offset + length && offset < start + v.size;
  });
}

/// The ContextEvaluator of NewFunctionStackAnalysisCmd: what's relative to the stack pointer on
/// the way through a function.
class StackEvaluator final : public ContextEvaluator {
 public:
  struct NewReference {
    Address from;
    int op = 0, offset = 0, type = 0;
  };

  StackEvaluator(Manager& manager, const program::Function& function, std::vector<StackVariable> variables, bool locals, bool params)
      : manager_(manager), model_(manager.model()), function_(function), locals_(locals), params_(params), variables_(std::move(variables)) {
    const program::Program& p = manager.program();
    x86_ = p.language().processor == "x86" && p.pointer_size() <= 32;  // bytes against what was meant for bits
    frame_param_offset_ = model_.functions().frame(function).param_offset;
    grows_negative_ = p.stack_grows_negative();
  }

  void attach(SymbolicPropagator& propagator) { propagator_ = &propagator; }
  [[nodiscard]] const std::vector<NewReference>& references() const { return references_; }
  [[nodiscard]] const std::vector<StackVariable>& variables() const { return variables_; }
  [[nodiscard]] const Result<void>& status() const { return status_; }

  bool evaluate_reference(VarnodeContext&, const FlowInstruction&, int, Address, int, const std::string&) override { return false; }
  Constant evaluate_constant(VarnodeContext&, const FlowInstruction&, int, std::uint64_t, int, const program::AddressSpace*, const std::string&) override { return {}; }

  bool evaluate_context(VarnodeContext& context, const FlowInstruction& instruction) override {
    if (x86_ && instruction.in->mnemonic == "LEA" && !instruction.in->op_register.empty()) {
      if (const program::Register* destination = instruction.in->op_register[0]) {
        const OptVn value = context.value(context.register_varnode(*destination), false);
        if (value) check_for_stack_offset(context, instruction, *value, 0);
      }
    }
    return false;
  }

  void evaluate_symbolic_reference(VarnodeContext& context, const FlowInstruction& instruction, const Vn& target) override {
    if (!instruction.info.terminal) check_for_stack_offset(context, instruction, target, -1);
  }

 private:
  void check_for_stack_offset(VarnodeContext& context, const FlowInstruction& given, const Vn& value, int op) {
    if (!context.is_stack_symbolic(value)) return;
    const FlowInstruction* instruction = &given;
    if (op == -1) {
      op = stack_op_index(context, *instruction, static_cast<int>(value.offset));
      // Not the right operand, and a delay slot: see about a good stack reference there.
      if (op == -1 && instruction->in->delay_slot_bytes > 0) {
        const auto next = model_.after(instruction->max);
        instruction = next ? propagator_->instruction_at(*next) : nullptr;
        if (instruction == nullptr) return;
        op = stack_op_index(context, *instruction, static_cast<int>(value.offset));
      }
    }
    if (op == -1) return;
    // Restoring a value to the register it came from is no reference (POP EBP).
    if (x86_ && instruction->in->mnemonic == "POP") {
      const program::Register* reg = instruction->in->op_register[static_cast<std::size_t>(op)];
      if (reg != nullptr && reg->name.find("BP") != std::string::npos) return;
    }
    const int bits = context.stack_register()->bit_length;
    const auto extended = static_cast<std::int64_t>(value.offset << (64 - bits)) >> (64 - bits);
    define_variable(*instruction, op, static_cast<int>(extended));
  }

  /// getStackOpIndex.
  [[nodiscard]] static int stack_op_index(VarnodeContext& context, const FlowInstruction& instruction, int offset) {
    for (std::size_t op = 0; op < instruction.in->operands.size(); ++op) {
      int local = 0;
      for (const program::OpObject& object : instruction.in->operands[op]) {
        if (object.kind == program::OpObject::Kind::Register) {
          const OptVn value = context.value(context.register_varnode(*object.reg), false);
          if (!value || !context.is_stack_symbolic(*value)) continue;
          local += static_cast<int>(value->offset);
        } else if (object.kind == program::OpObject::Kind::Scalar) {
          local += static_cast<int>(object.scalar.signed_value());
        } else {
          continue;
        }
        if (local == offset || (local & 0xffff) == offset) return static_cast<int>(op);
      }
    }
    return -1;
  }

  /// getRefSize.
  [[nodiscard]] static int ref_size(const FlowInstruction& instruction) {
    for (auto op = instruction.ops.rbegin(); op != instruction.ops.rend(); ++op) {
      if (op->code == kLoad) return op->out ? op->out->size : 0;
      if (op->code == kStore) return op->in.at(2).size;
    }
    return 0;
  }

  /// defineFuncVariable.
  void define_variable(const FlowInstruction& instruction, int op, int offset) {
    if (offset > kMaxParamOffset || offset < kMaxLocalOffset) return;
    const int size = ref_size(instruction);
    const auto waiting = pending_.find({instruction.address, op});
    if (waiting != pending_.end()) {
      accumulate(waiting->second, size);
      return;
    }
    const auto& from = model_.references().from();
    if (const auto refs = from.find(instruction.address); refs != from.end()) {
      const auto primary = std::ranges::find_if(refs->second, [&](const program::Reference& r) { return r.op == op && r.primary; });
      if (primary != refs->second.end()) {
        if (primary->to.space->type == program::SpaceType::Stack) {
          const auto offset_of_ref = static_cast<std::int32_t>(primary->to.offset);
          const auto covers = [&](const program::Variable& v) { return overlaps(v.storage, offset_of_ref, 1); };
          // getReferencedVariable looks through getAllVariables, the auto-parameters among them.
          if (std::ranges::none_of(function_.auto_params, covers) && std::ranges::none_of(function_.params, covers) && std::ranges::none_of(function_.locals, covers)) {
            accumulate(offset_of_ref, size);
          }
        }
        return;
      }
    }
    auto type = manager_.editor().default_stack_ref_type(instruction.address, op, model_);
    if (!type) {
      status_ = std::unexpected(type.error());
      return;
    }
    pending_[{instruction.address, op}] = offset;
    references_.push_back({instruction.address, op, offset, *type});
    accumulate(offset, size);
  }

  [[nodiscard]] std::size_t lower(int offset) const {
    return static_cast<std::size_t>(std::ranges::lower_bound(variables_, offset, {}, &StackVariable::offset) - variables_.begin());
  }

  /// getVariableContaining, as an index.
  [[nodiscard]] std::optional<std::size_t> containing(int offset) const {
    std::size_t index = lower(offset);
    if (index < variables_.size() && variables_[index].offset == offset) return index;
    if (index == 0) return std::nullopt;
    --index;
    const StackVariable& v = variables_[index];
    if (v.offset + v.length > offset) return index;
    return std::nullopt;
  }

  /// accumulateVariable.
  void accumulate(int offset, int reference_size) {
    const int size = reference_size > 0 ? reference_size : 1;
    const bool parameter = grows_negative_ ? offset >= frame_param_offset_ : offset <= frame_param_offset_;
    if (parameter ? !params_ : !locals_) return;
    int type_size = reference_size;
    int length = size;
    std::vector<std::size_t> intersecting;
    for (int at = offset; at <= offset + size - 1;) {
      if (const auto index = containing(at)) {
        intersecting.push_back(*index);
        at += variables_[*index].length;
      } else {
        ++at;
      }
    }
    if (!intersecting.empty()) {
      const StackVariable& first = variables_[intersecting.front()];
      if (first.length == size) return;  // exact match
      const StackVariable& last = variables_[intersecting.back()];
      const int low = std::min(first.offset, offset);
      const int high = std::max(last.offset + last.length - 1, offset + size - 1);
      for (auto it = intersecting.rbegin(); it != intersecting.rend(); ++it) variables_.erase(variables_.begin() + static_cast<std::ptrdiff_t>(*it));
      length = type_size = std::abs(high - low) + 1;
      offset = low;
    }
    if (offset < 0 && -offset < length) return;  // nothing spans the 0 offset
    auto type = undefined_type(manager_, type_size);
    if (!type) {
      status_ = std::unexpected(type.error());
      return;
    }
    variables_.insert(variables_.begin() + static_cast<std::ptrdiff_t>(lower(offset)), {offset, length, parameter, std::move(*type)});
  }

  Manager& manager_;
  listing::ListingModel& model_;
  const program::Function& function_;
  bool locals_ = true, params_ = false, x86_ = false, grows_negative_ = true;
  int frame_param_offset_ = 0;
  SymbolicPropagator* propagator_ = nullptr;
  std::vector<StackVariable> variables_;
  std::vector<NewReference> references_;
  std::map<std::pair<Address, int>, int> pending_;
  Result<void> status_{};
};

/// StackVariableAnalyzer, and NewFunctionStackAnalysisCmd for each function.
class StackVariables final : public Analyzer {
 public:
  StackVariables() : Analyzer("Stack", "Creates stack variables for a function.", AnalyzerType::Function) {
    set_priority(priority::kDataTypePropagation + 3);
    set_default_enabled(true);
    set_one_time();
    add_option({"Create Local Variables", true, "Create Function Local stack variables and references", {}});
    add_option({"Create Param Variables", false, "Create Function Parameter stack variables and references", {}});
    add_option({"Max Threads", std::int64_t{2}, "Maximum threads for stack variable reference creation.  Too many threads causes thrashing in DB.", {}});
  }

  /// NewFunctionStackAnalysisCmd's forceProcessing: a function whose stack variables have
  /// references already is analyzed again.
  void set_force(bool on) { force_ = on; }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    std::vector<Address> entries;
    for (const program::Function* f : edit::Editor::functions_overlapping(set, model)) entries.push_back(f->entry);
    std::ranges::sort(entries);
    entries.erase(std::ranges::unique(entries).begin(), entries.end());
    std::uint64_t done = 0;
    for (const Address& entry : entries) {
      if (manager.monitor().canceled()) return false;
      manager.monitor().set_progress(++done, entries.size());
      const program::Function* f = model.function_at(entry);
      if (f == nullptr || f->thunked) continue;
      // analyzeFunction queues it once for being forced and again when none of its stack
      // variables has a reference, so a forced one with none is analyzed twice over.
      const int times = (force_ ? 1 : 0) + (needs_analysis(model, *f) ? 1 : 0);
      for (int i = 0; i < times; ++i) {
        f = model.function_at(entry);
        if (f == nullptr) break;
        auto r = analyze(manager, *f);
        if (!r) manager.log(name(), r.error().message);
      }
    }
    return true;
  }

 private:
  bool force_ = false;

  /// Whether none of the function's stack variables have a reference.
  [[nodiscard]] static bool needs_analysis(listing::ListingModel& model, const program::Function& f) {
    const auto referenced = [&](const program::Variable& v) {
      if (!v.storage.is_stack()) return false;
      const program::Varnode& place = v.storage.varnodes.front();
      const auto& to = model.references().to();
      for (int i = 0; i < place.size; ++i) {
        const Address at{place.address.space, (place.address.offset + static_cast<std::uint64_t>(i)) & place.address.space->max_offset()};
        const auto sources = to.find(at);
        if (sources == to.end()) continue;
        const bool here = std::ranges::any_of(sources->second, [&](const program::ReferenceTable::Source& s) {
          const auto range = std::ranges::find_if(f.body, [&](const auto& r) { return r.first <= s.from && s.from <= r.second; });
          return range != f.body.end();
        });
        if (here) return true;
      }
      return false;
    };
    for (const auto* list : {&f.auto_params, &f.params, &f.locals}) {
      if (std::ranges::any_of(*list, referenced)) return false;
    }
    return true;
  }

  Result<void> analyze(Manager& manager, const program::Function& f) {
    listing::ListingModel& model = manager.model();
    const int signature_source = f.signature_source();
    // Stack variables with undefined types go in with the rest, to be merged.
    std::vector<StackVariable> sorted;
    for (const auto* list : {&f.auto_params, &f.params, &f.locals}) {
      for (const program::Variable& v : *list) {
        if (!v.storage.is_stack() || is_protected(model, v)) continue;
        auto type = v.type.kind == program::VarType::Kind::Stored ? edit::TypeSpec::stored(v.type.id) : undefined_type(manager, v.type.size);
        if (!type) return std::unexpected(type.error());
        sorted.push_back({static_cast<std::int32_t>(*v.storage.stack_offset()), v.storage.size(), list != &f.locals, std::move(*type)});
      }
    }
    std::ranges::sort(sorted, {}, &StackVariable::offset);
    StackEvaluator evaluator(manager, f, std::move(sorted), option_bool("Create Local Variables"), option_bool("Create Param Variables"));
    SymbolicPropagator propagator(manager, &evaluator);
    evaluator.attach(propagator);
    propagator.set_param_ref_check(false);
    propagator.set_return_ref_check(false);
    propagator.set_stored_ref_check(false);
    const program::Register* stack = propagator.context().stack_register();
    if (stack == nullptr) return {};
    propagator.set_register(f.entry, *stack);
    AddressSet body;
    for (const auto& [first, last] : f.body) body.add(first, last);
    auto flowed = propagator.flow_constants(f.entry, &body);
    if (!flowed) return std::unexpected(flowed.error());
    if (auto r = propagator.flush(); !r) return r;
    if (const auto& status = evaluator.status(); !status) return status;
    const std::int64_t id = f.symbol->id;
    const int source = model.symbols().analysis_source;
    if (!evaluator.references().empty() || !evaluator.variables().empty()) {
      auto r = manager.step("Create Function Stack Variables", [&]() -> Result<void> {
        for (const StackEvaluator::NewReference& ref : evaluator.references()) {
          if (auto added = manager.editor().add_stack_reference(ref.from, ref.op, ref.offset, ref.type, source); !added) return added;
        }
        return {};
      });
      if (!r) return r;
    }
    const std::vector<StackVariable>& variables = evaluator.variables();
    if (variables.empty()) return {};
    // VariableStorageConflicts: over what's protected (of getAllVariables, the auto-parameters
    // too), in the same scope. A local matches only a local with its storage.
    const program::Function* now = model.function_at(f.entry);
    std::vector<program::Variable> guarded;
    std::vector<program::Variable> guarded_locals;
    for (const auto* list : {&now->auto_params, &now->params, &now->locals}) {
      for (const program::Variable& v : *list) {
        if (!is_protected(model, v) || v.first_use != 0) continue;
        guarded.push_back(v);
        if (list == &now->locals) guarded_locals.push_back(v);
      }
    }
    std::set<int> conflicted;
    for (const StackVariable& v : variables) {
      const auto against = [&](const program::Variable& p) { return overlaps(p.storage, v.offset, v.length); };
      const bool exact = std::ranges::any_of(guarded_locals, [&](const program::Variable& p) { return !v.parameter && p.storage.is_stack() && *p.storage.stack_offset() == v.offset && p.storage.size() == v.length; });
      if (!exact && std::ranges::any_of(guarded, against)) conflicted.insert(v.offset);
    }
    if (std::ranges::any_of(variables, [&](const StackVariable& v) { return v.parameter && conflicted.contains(v.offset); })) {
      for (const StackVariable& v : variables) {
        if (v.parameter) conflicted.insert(v.offset);
      }
    }
    if (f.signature_source() != model.symbols().imported_source && f.signature_source() != model.symbols().user_source) {
      if (auto r = add_parameters(manager, id, *now, variables, conflicted); !r) return r;
      now = model.function_at(f.entry);
    }
    if (auto r = add_locals(manager, id, *now, variables, conflicted); !r) return r;
    now = model.function_at(f.entry);
    if (now->signature_source() != signature_source) {
      auto r = manager.step("Create Function Stack Variables", [&]() -> Result<void> { return manager.editor().set_signature_source(id, signature_source); });
      if (!r) return r;
    }
    return {};
  }

  /// addStackLocalVariables.
  static Result<void> add_locals(Manager& manager, std::int64_t id, const program::Function& f, const std::vector<StackVariable>& variables, const std::set<int>& conflicted) {
    listing::ListingModel& model = manager.model();
    std::vector<program::Variable> old;
    std::vector<program::Variable> rest = f.auto_params;
    rest.insert(rest.end(), f.params.begin(), f.params.end());
    for (const program::Variable& v : f.locals) {
      if (v.storage.is_stack() && !is_protected(model, v)) {
        old.push_back(v);
      } else {
        rest.push_back(v);
      }
    }
    const program::AddressSpace* stack = manager.program().addresses().stack_space();
    std::vector<const StackVariable*> made;
    return manager.step("Create Function Stack Variables", [&]() -> Result<void> {
      for (const StackVariable& v : variables) {
        if (v.parameter || conflicted.contains(v.offset)) continue;
        for (auto it = old.begin(); it != old.end();) {
          if (overlaps(it->storage, v.offset, v.length)) {
            if (auto r = manager.editor().remove_variable(it->symbol); !r) return r;
            it = old.erase(it);
          } else {
            ++it;
          }
        }
        // checkVariableConflict: any other variable there stops this one.
        const auto against = [&](const program::Variable& p) { return overlaps(p.storage, v.offset, v.length); };
        if (std::ranges::any_of(old, against) || std::ranges::any_of(rest, against)) continue;
        if (std::ranges::any_of(made, [&](const StackVariable* m) { return m->offset < v.offset + v.length && v.offset < m->offset + m->length; })) continue;
        made.push_back(&v);
        edit::NewVariable fresh;
        fresh.type = v.type;
        fresh.storage.kind = program::VariableStorage::Kind::Varnodes;
        fresh.storage.varnodes.push_back({{stack, static_cast<std::uint64_t>(static_cast<std::int64_t>(v.offset))}, v.length});
        auto local = manager.editor().add_local(id, fresh, model.symbols().default_source);
        if (!local) manager.log("Stack", local.error().message);
      }
      return {};
    });
  }

  /// addStackParameters.
  static Result<void> add_parameters(Manager& manager, std::int64_t id, const program::Function& f, const std::vector<StackVariable>& variables, const std::set<int>& conflicted) {
    listing::ListingModel& model = manager.model();
    const bool negative = manager.program().stack_grows_negative();
    std::vector<const StackVariable*> list;
    if (negative) {
      for (const StackVariable& v : variables) {
        if (v.parameter) list.push_back(&v);
      }
    } else {
      for (auto v = variables.rbegin(); v != variables.rend(); ++v) {
        if (v->parameter) list.push_back(&*v);
      }
    }
    if (list.empty()) return {};
    const program::PrototypeModel* convention = model.functions().convention(f);
    if (convention == nullptr) convention = model.functions().default_convention();
    if (convention == nullptr || !convention->stack_parameter_offset()) return {};
    const program::AddressSpace* stack = manager.program().addresses().stack_space();
    auto edit = manager.editor().function_edit(id);
    if (!edit) return std::unexpected(edit.error());
    std::vector<edit::EditedVariable> formal = edit->params;
    std::erase_if(formal, [](const edit::EditedVariable& p) { return p.automatic; });
    std::vector<edit::NewVariable> fresh;
    const auto keep = [&](std::size_t index) {
      const program::Variable& p = f.params[index];
      edit::NewVariable v;
      v.name = p.name;
      v.type = formal[index].type;
      v.storage = p.storage;
      v.source = p.source;
      fresh.push_back(std::move(v));
    };
    std::size_t next = 0;
    for (const StackVariable* v : list) {
      if (conflicted.contains(v->offset)) continue;
      // addMissingParameters: what comes before it stays.
      for (; next < f.params.size(); ++next) {
        const program::Variable& p = f.params[next];
        if (p.storage.is_stack()) {
          const auto at = static_cast<std::int32_t>(*p.storage.stack_offset());
          if (!((v->offset > 0 && v->offset > at) || (v->offset < 0 && v->offset < at))) {
            if (v->offset == at) ++next;
            break;
          }
        }
        keep(next);
      }
      edit::NewVariable param;
      param.type = v->type;
      param.storage.kind = program::VariableStorage::Kind::Varnodes;
      param.storage.varnodes.push_back({{stack, static_cast<std::uint64_t>(static_cast<std::int64_t>(v->offset))}, v->length});
      fresh.push_back(std::move(param));
    }
    for (; next < f.params.size(); ++next) keep(next);
    const int source = f.signature_source();
    // Java's list holds the auto-parameters, which is how a real first parameter isn't taken for
    // an unnamed `this` by DYNAMIC_STORAGE_ALL_PARAMS.
    const edit::FunctionUpdate update = f.custom_storage() ? edit::FunctionUpdate::CustomStorage
                                        : f.auto_params.empty() ? edit::FunctionUpdate::DynamicAllParams
                                                                : edit::FunctionUpdate::DynamicFormalParams;
    auto replaced = manager.step("Create Function Stack Variables", [&]() -> Result<void> { return manager.editor().update_function(id, std::nullopt, std::nullopt, fresh, update, true, source); });
    if (!replaced) {
      manager.log("Stack", replaced.error().message);
      return {};
    }
    // Where dynamic storage puts them elsewhere, they're put where they were found.
    const program::Function* now = model.function_at(f.entry);
    const bool same = now->params.size() == fresh.size() && std::ranges::equal(now->params, fresh, [](const program::Variable& a, const edit::NewVariable& b) {
      return program::serialize_storage(a.storage) == program::serialize_storage(b.storage);
    });
    if (same) return {};
    auto custom = manager.step("Create Function Stack Variables", [&]() -> Result<void> { return manager.editor().update_function(id, std::nullopt, std::nullopt, fresh, edit::FunctionUpdate::CustomStorage, true, source); });
    if (!custom) manager.log("Stack", custom.error().message);
    return {};
  }
};

}  // namespace

void add_stack_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<StackVariables>()); }

Result<void> function_stack_command(Manager& manager, const AddressSet& entries, bool force) {
  StackVariables command;
  command.set_force(force);
  auto r = command.added(manager, entries);
  if (!r) return std::unexpected(r.error());
  return {};
}

}  // namespace geryon::analysis
