#include "geryon/analysis/commands.hh"

#include <algorithm>

#include "geryon/analysis/blocks.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

/// getUndefinedDataAt.
bool undefined_at(listing::ListingModel& model, Address a) { return model.program().block_at(a) != nullptr && !model.defined_unit(a).has_value(); }

/// Listing.getUndefinedRanges: what's left of `set` that's not in a code unit.
AddressSet undefined_ranges(listing::ListingModel& model, const AddressSet& set) {
  AddressSet out = set;
  for (const AddressSet::Range& r : set.ranges()) {
    if (const auto unit = model.defined_unit(r.first)) out.remove(unit->first, unit->last);
    for (const listing::ListingModel::DefinedUnit& u : model.defined_units(r.first, r.last)) out.remove(u.first, u.last);
  }
  return out;
}

}  // namespace

Result<AddressSet> disassemble(Manager& manager, const AddressSet& starts, const edit::DisassembleOptions& given) {
  AddressSet done;
  // One Disassembler for them all: what one start sets ahead, another finds. A caller that keeps
  // its Disassembler from one call to the next gives its own.
  std::map<Address, program::ContextValue> future;
  edit::DisassembleOptions options = given;
  if (options.future == nullptr) options.future = &future;
  listing::ListingModel& model = manager.model();
  const int alignment = model.instruction_reader().alignment();
  for (const AddressSet::Range& range : starts.ranges()) {
    if (manager.monitor().canceled()) break;
    AddressSet todo;
    todo.add(range.first, range.last);
    while (!todo.empty() && !manager.monitor().canceled()) {
      const Address next = todo.first();
      if (done.contains(next)) {
        // The rest of what's been done, from here.
        const auto ranges = done.ranges();
        const auto holding = std::ranges::find_if(ranges, [&](const AddressSet::Range& r) { return r.first <= next && next <= r.last; });
        todo.remove(holding->first, holding->last);
        continue;
      }
      todo.remove(next, next);
      if (next.offset % static_cast<std::uint64_t>(alignment) != 0) continue;
      if (!undefined_at(model, next)) {
        todo = undefined_ranges(model, todo);
        continue;
      }
      AddressSet made;
      auto r = manager.step("Disassemble", [&]() -> Result<void> {
        auto set = manager.editor().disassemble(next, model, options);
        if (!set) return std::unexpected(set.error());
        made = std::move(*set);
        return {};
      });
      if (!r) return std::unexpected(r.error());
      todo.remove(made);
      done.add(made);
    }
  }
  return done;
}

DisassembleCommand::DisassembleCommand(AddressSet starts, std::optional<AddressSet> restricted, bool follow, bool default_repeats)
    : starts_(std::move(starts)), restricted_(std::move(restricted)), follow_(follow), default_repeats_(default_repeats) {}

Result<AddressSet> DisassembleCommand::seeds(Manager& manager, const AddressSet& set) {
  edit::DisassembleOptions options;
  options.restricted = restricted_ ? &*restricted_ : nullptr;
  options.follow = follow_;
  if (!default_repeats_) {
    if (!restricted_ || !(*restricted_ == starts_)) {
      options.repeat_ignored = &starts_;
    } else {
      options.repeat_limit = -1;  // an exactly specified set: runs of zeros stay
    }
  }
  options.low_bit_mode = low_bit_mode_;
  // Disassembler.disassemble with a seed context: each start's future value is what the seed
  // flows to it.
  std::map<Address, program::ContextValue> future;
  if (seed_ != nullptr && seed_->context_register() != nullptr) {
    for (const AddressSet::Range& r : set.ranges()) {
      for (Address a = r.first;; ++a.offset) {
        future[a] = seed_->flow_value(a, false);
        if (a.offset == r.last.offset) break;
      }
    }
    options.future = &future;
  }
  auto made = disassemble(manager, set, options);
  if (made) {
    disassembled_.add(*made);
    manager.code_defined(*made);
  }
  return made;
}

Result<void> DisassembleCommand::apply(Manager& manager) {
  listing::ListingModel& model = manager.model();
  const int alignment = model.instruction_reader().alignment();
  AddressSet done, seed_set;
  for (const AddressSet::Range& range : starts_.ranges()) {
    if (manager.monitor().canceled()) break;
    AddressSet sub;
    sub.add(range.first, range.last);
    while (!sub.empty() && !manager.monitor().canceled()) {
      Address next = sub.first();
      if (done.contains(next)) {
        const auto ranges = done.ranges();
        const auto holding = std::ranges::find_if(ranges, [&](const AddressSet::Range& r) { return r.first <= next && next <= r.last; });
        sub.remove(holding->first, holding->last);
        continue;
      }
      sub.remove(next, next);
      if (const auto off = next.offset % static_cast<std::uint64_t>(alignment); off != 0) next.offset -= off;
      // Small ranges go together; a big one goes flow by flow, analysis running in between.
      if (sub.count() <= 4) {
        seed_set.add(next);
        continue;
      }
      if (!undefined_at(model, next)) {
        sub = undefined_ranges(model, sub);
        continue;
      }
      if (auto r = seeds(manager, seed_set); !r) return std::unexpected(r.error());
      seed_set.clear();
      AddressSet one;
      one.add(next);
      auto local = seeds(manager, one);
      if (!local) return std::unexpected(local.error());
      done.add(*local);
      if (!local->empty()) {
        // analyzeIfNeeded: the flow ended inside what's left to do.
        const Address end = local->ranges().front().last;
        const bool more = end.offset != end.space->max_offset() && sub.contains(end) && sub.contains(Address{end.space, end.offset + 1});
        if (more) {
          if (auto r = manager.yield(); !r) return r;
        }
      }
      sub.remove(*local);
    }
  }
  if (!seed_set.empty()) {
    if (auto r = seeds(manager, seed_set); !r) return std::unexpected(r.error());
  }
  return {};
}

AddressSet function_body(Manager& manager, Address entry, bool include_other_functions) {
  listing::ListingModel& model = manager.model();
  AddressSet start;
  start.add(entry);
  if (!model.is_instruction(entry)) return start;
  listing::ListingModel::FlowFilter filter;
  filter.computed_call = filter.conditional_call = filter.unconditional_call = filter.pointers = false;
  filter.into_functions = include_other_functions;
  filter.data = false;
  filter.same_space = true;
  return model.flows_from(start, filter);
}

namespace {

std::uint64_t body_size(const program::Function& f) { return listing::ListingModel::body_size(f); }

edit::Editor::Ranges ranges_of(const AddressSet& set) {
  edit::Editor::Ranges out;
  for (const AddressSet::Range& r : set.ranges()) out.emplace_back(r.first, r.last);
  return out;
}

AddressSet set_of(const program::Function& f) {
  AddressSet out;
  for (const auto& [first, last] : f.body) out.add(first, last);
  return out;
}

/// findFunctionEntry: backwards along the flow, into a function or to where something calls.
std::optional<Address> find_function_entry(Manager& manager, Address at) {
  listing::ListingModel& model = manager.model();
  AddressSet seen;
  std::optional<Address> follow = model.instruction_over(at);
  while (follow && !seen.contains(*follow) && follow->space == at.space) {
    const Address here = *follow;
    seen.add(here, Address{here.space, here.offset + static_cast<std::uint64_t>(model.instruction_length(here)) - 1});
    if (const program::Function* f = model.function_containing(here)) return f->entry;
    std::optional<Address> from = model.fall_from(here);
    if (!from) {
      const auto refs = model.references_to(here);
      if (refs.empty()) break;
      if (program::flow_type_info(refs.front().type).call) return here;
      from = refs.front().from;
    }
    follow = model.instruction_over(*from);
  }
  return std::nullopt;
}

Result<void> prepare_thunk(Manager& manager, Address entry, bool side_effects_matter = true);

}  // namespace

Result<bool> fixup_function_body(Manager& manager, const program::Function* f) {
  if (f == nullptr || f->external) return false;
  const std::int64_t id = f->symbol->id;
  const Address entry = f->entry;
  AddressSet body = function_body(manager, entry);
  // It could be a thunk now, as flow's what's changed.
  if (f->signature_source() == manager.model().symbols().default_source && !f->thunked) {
    if (auto prepared = prepare_thunk(manager, entry); !prepared) return std::unexpected(prepared.error());
    f = manager.model().function_at(entry);
    bool made = false;
    auto r = manager.step("Fix Function Body", [&]() -> Result<void> {
      auto thunk = manager.editor().make_thunk(entry, &body, manager.model());
      if (!thunk) return std::unexpected(thunk.error());
      made = *thunk;
      return {};
    });
    if (!r) return std::unexpected(r.error());
    if (made) return true;
  }
  if (body.empty() || set_of(*f) == body) return false;
  bool overlapped = false;
  auto set = manager.step("Fix Function Body", [&]() -> Result<void> {
    if (auto r = manager.editor().set_function_body(id, ranges_of(body)); !r) {
      if (r.error().code != Errc::InvalidArgument) return r;
      overlapped = true;
    }
    return {};
  });
  if (!set) return std::unexpected(set.error());
  if (!overlapped) return true;
  // subtractBodyFromExisting, then again; back as it was if that doesn't do it.
  auto carved = manager.step("Fix Function Body", [&]() -> Result<void> {
    auto kept = manager.editor().subtract_body(entry, body, manager.model());
    if (!kept) return std::unexpected(kept.error());
    return manager.editor().set_function_body(id, ranges_of(*kept));
  });
  if (!carved) {
    if (carved.error().code == Errc::InvalidArgument) return false;
    return std::unexpected(carved.error());
  }
  return true;
}

namespace {

/// CreateThunkFunctionCmd.resolveComputableFlow's evaluator.
class ComputedFlow final : public ContextEvaluator {
 public:
  explicit ComputedFlow(Manager& manager) : manager_(manager) {}
  [[nodiscard]] int found() const { return found_; }
  [[nodiscard]] Address last() const { return last_; }
  bool evaluate_reference(VarnodeContext& context, const FlowInstruction&, int, Address address, int, const std::string& type) override {
    const program::FlowTypeInfo info = program::flow_type_info(type);
    if (!program::is_flow_ref_type(type) || !info.computed || manager_.program().block_at(address) == nullptr) return false;
    carry_code_mode(context, address);
    ++found_;
    last_ = address;
    return true;
  }
  Constant evaluate_constant(VarnodeContext&, const FlowInstruction&, int, std::uint64_t, int, const program::AddressSpace*, const std::string&) override { return {}; }
  bool allow_access(VarnodeContext&, Address) override { return true; }

 private:
  /// propogateCodeMode: what's flowed to goes on in the mode it's been switched to.
  void carry_code_mode(VarnodeContext& context, Address to) {
    const program::RegisterModel& registers = manager_.program().registers();
    const program::Register* mode_switch = registers.find("ISAModeSwitch");
    const program::Register* mode = registers.find("ISA_MODE");
    if (mode_switch == nullptr || mode == nullptr || manager_.model().is_instruction(to)) return;
    if (const auto value = context.register_value(*mode_switch)) pending_mode_.emplace_back(to, *value);
  }

  Manager& manager_;
  int found_ = 0;
  Address last_;

 public:
  std::vector<std::pair<Address, std::uint64_t>> pending_mode_;
};

/// resolveComputableFlow: a thunk's target, if a flow of constants through its block gives one.
Result<std::optional<Address>> resolve_computable_flow(Manager& manager, Address location) {
  listing::ListingModel& model = manager.model();
  SimpleBlockModel blocks(model, true);
  const CodeBlock* block = blocks.first_containing(location);
  if (block == nullptr) return std::nullopt;
  AddressSet set;
  set.add(block->first, block->last);
  ComputedFlow evaluator(manager);
  SymbolicPropagator propagator(manager, &evaluator);
  auto flowed = propagator.flow_constants(block->starts.front(), &set);
  if (!flowed) return std::unexpected(flowed.error());
  if (auto r = propagator.flush(); !r) return std::unexpected(r.error());
  if (!evaluator.pending_mode_.empty()) {
    const program::Register* mode = manager.program().registers().find("ISA_MODE");
    auto set = manager.step("Set Register Value", [&]() -> Result<void> {
      for (const auto& [at, value] : evaluator.pending_mode_) {
        if (auto r = manager.editor().set_register_value(mode->name, at, at, value); !r) return r;
      }
      return {};
    });
    if (!set) return std::unexpected(set.error());
  }
  if (evaluator.found() != 1) return std::nullopt;
  return evaluator.last();
}

/// What's needed ahead of making a function, where it might be a thunk of something computed.
Result<void> prepare_thunk(Manager& manager, Address entry, bool side_effects_matter) {
  listing::ListingModel& model = manager.model();
  edit::Editor& editor = manager.editor();
  const auto computed = [&]() {
    const std::optional<Address> thunked = editor.thunked_address(entry, model, side_effects_matter);
    return thunked && !thunked->valid();
  };
  if (!computed()) return {};
  auto resolved = resolve_computable_flow(manager, entry);
  if (!resolved) return std::unexpected(resolved.error());
  if (manager.in_callers_step() && *resolved) {
    // The model shows that reference only after the step.
    editor.hint_thunk(entry, **resolved);
    return {};
  }
  if (!computed()) return {};
  // getFirstBlockJumpCall.
  SimpleBlockModel blocks(model);
  const CodeBlock* block = blocks.block_at(entry);
  if (block == nullptr) return {};
  const CodeBlock here = *block;
  for (const BlockFlow& flow : blocks.destinations(here)) {
    const program::FlowTypeInfo info = program::flow_type_info(flow.type);
    if ((info.call || info.jump) && !info.conditional) {
      editor.hint_thunk(entry, blocks.destination_block(flow).starts.front());
      break;
    }
  }
  return {};
}

}  // namespace

Result<void> create_thunk(Manager& manager, Address entry) {
  if (auto r = prepare_thunk(manager, entry, false); !r) return r;
  return manager.step("Create Thunk", [&]() -> Result<void> {
    auto made = manager.editor().make_thunk(entry, nullptr, manager.model(), false);
    if (!made) return std::unexpected(made.error());
    return {};
  });
}

Result<void> prepare_thunk_in_step(edit::Editor& editor, listing::ListingModel& model, Address entry) {
  const std::optional<Address> thunked = editor.thunked_address(entry, model);
  if (!thunked || thunked->valid()) return {};
  Manager manager(editor, model, {});
  manager.use_callers_step();
  return prepare_thunk(manager, entry);
}

Result<bool> fixup_function_body_in_step(edit::Editor& editor, listing::ListingModel& model, Address entry) {
  Manager manager(editor, model, {});
  manager.use_callers_step();
  return fixup_function_body(manager, model.function_at(entry));
}

Result<std::int64_t> create_function_in_step(edit::Editor& editor, listing::ListingModel& model, Address entry) {
  if (auto r = prepare_thunk_in_step(editor, model, entry); !r) return std::unexpected(r.error());
  return editor.create_function_at(entry, model);
}

Result<bool> create_function(Manager& manager, Address entry, bool find_entry, bool recreate) {
  listing::ListingModel& model = manager.model();
  if (entry.space->type == program::SpaceType::External) {
    const program::Symbol* symbol = model.primary_symbol(entry);
    if (symbol == nullptr) return false;
    if (symbol->type == model.symbols().function_type) return true;
    auto r = manager.step("Create Function", [&]() -> Result<void> {
      auto made = manager.editor().create_external_function(symbol->id);
      if (!made) return std::unexpected(made.error());
      return {};
    });
    if (!r) return std::unexpected(r.error());
    return true;
  }
  if (find_entry) {
    if (const program::Function* containing = model.function_containing(entry)) {
      if (!recreate) {
        entry = containing->entry;
        if (body_size(*containing) != 1) return true;
      }
      if (containing->entry != entry) {
        const auto found = find_function_entry(manager, entry);
        if (!found) return false;
        entry = *found;
      }
    }
    // fixupFunctionBody(instruction at entry): no instruction, nothing to do.
    if (!model.is_instruction(entry)) return true;
    auto fixed = fixup_function_body(manager, model.function_containing(entry));
    if (!fixed) return fixed;
    if (*fixed) return true;
  }
  if (const program::Function* existing = model.function_at(entry)) {
    // handleExistingFunction: a one-byte function is holding a place.
    if (body_size(*existing) > 1) {
      if (!recreate) return true;
      if (auto prepared = prepare_thunk(manager, entry); !prepared) return std::unexpected(prepared.error());
      bool thunk = false;
      auto r = manager.step("Create Function", [&]() -> Result<void> {
        auto made = manager.editor().make_thunk(entry, nullptr, model);
        if (!made) return std::unexpected(made.error());
        thunk = *made;
        return {};
      });
      if (!r) return std::unexpected(r.error());
      if (thunk) return true;
    }
    auto fixed = fixup_function_body(manager, existing);
    if (!fixed) return fixed;
    return *fixed || recreate;
  }
  // A code unit has to start there, though what its body would be has gone from others by then.
  if (!model.containing(entry)) return false;
  if (const auto unit = model.defined_unit(entry); unit && unit->first != entry) {
    const AddressSet body = function_body(manager, entry);
    auto r = manager.step("Create Function", [&]() -> Result<void> {
      auto left = manager.editor().subtract_body(entry, body, model);
      if (!left) return std::unexpected(left.error());
      return {};
    });
    if (!r) return std::unexpected(r.error());
    return false;
  }
  if (auto prepared = prepare_thunk(manager, entry); !prepared) return std::unexpected(prepared.error());
  // CreateFunctionCmd.applyTo, in one transaction (its retry after an overlap is
  // create_function_at's): what's thrown is only its status, and nothing is undone.
  bool made = false;
  std::optional<std::string> status;
  auto r = manager.step("Create Function", [&]() -> Result<void> {
    auto id = manager.editor().create_function_at(entry, model);
    if (id) {
      made = true;
      return {};
    }
    if (id.error().code != Errc::InvalidArgument) return std::unexpected(id.error());
    status = id.error().message;
    return {};
  });
  if (!r) return std::unexpected(r.error());
  if (!made && status) manager.log("Create Function", *status);
  return made;
}

Result<void> CreateFunctionCommand::apply(Manager& manager) {
  std::uint64_t count = 0;
  const std::uint64_t total = entries_.count();
  for (const AddressSet::Range& range : entries_.ranges()) {
    for (Address a = range.first;; ++a.offset) {
      if (manager.monitor().canceled()) return {};
      manager.monitor().set_progress(++count, total);
      auto r = create_function(manager, a, find_entry_, recreate_);
      if (!r) manager.log(name(), r.error().message);
      if (a == range.last) break;
    }
  }
  return {};
}

Result<void> create_undefined_data(Manager& manager, Address at, int size, bool plain) {
  listing::ListingModel& model = manager.model();
  const auto undefined = [](std::string_view name) { return name.starts_with("undefined") && !name.ends_with('*'); };  // not a pointer to it
  const auto unit = model.defined_unit(at);
  if (plain && unit) {
    // ConstantPropagationAnalyzer.createData: only over one of the undefined types itself, not an
    // array of them, and only for what's wider.
    if (unit->instruction || unit->first != at) return {};
    const std::optional<std::string> existing = model.data_type_at(at);
    if (!existing || existing->size() != 10 || !existing->starts_with("undefined")) return {};
    if (static_cast<int>(unit->last.offset - unit->first.offset) + 1 >= size) return {};
  }
  if (unit && (unit->instruction || unit->first != at)) return {};
  if (!unit && manager.program().block_at(at) == nullptr) return {};
  const std::string wanted = "undefined" + std::to_string(size);
  const std::optional<std::string> existing = model.data_type_at(at);
  if (unit && (!existing || !undefined(*existing) || *existing == wanted)) return {};
  const Address end = unit ? unit->last : at;
  const Address new_end{at.space, at.offset + static_cast<std::uint64_t>(size) - 1};
  if (new_end.offset < at.offset) return {};
  // In the way: nothing but undefined data can be.
  std::vector<listing::ListingModel::DefinedUnit> clear;
  if (unit) clear.push_back(*unit);
  if (end < new_end) {
    for (const listing::ListingModel::DefinedUnit& u : model.defined_units(Address{end.space, end.offset + 1}, new_end)) {
      if (u.instruction || plain) return {};
      if (const auto name = model.data_type_at(u.first); !name || !undefined(*name)) return {};
      clear.push_back(u);
    }
  }
  auto type = manager.editor().builtin_type(wanted);
  if (!type) return std::unexpected(type.error());
  if (!clear.empty()) {
    auto r = manager.step("Clear Data", [&]() -> Result<void> {
      for (const listing::ListingModel::DefinedUnit& u : clear) {
        if (auto w = manager.editor().clear_code_units(u.first, u.first, false, model); !w) return w;
      }
      return {};
    });
    if (!r) return r;
  }
  (void)manager.step("Create Data", [&]() -> Result<void> { return manager.editor().create_data(at, *type, model); });  // or not: it doesn't matter
  return {};
}

Result<Address> set_target_context(Manager& manager, Address at) {
  const Address code = PseudoDisassembler::normalized(manager.program(), at);
  if (code != at) {
    auto r = manager.step("Set Context", [&]() -> Result<void> { return manager.editor().set_register_value("LowBitCodeMode", code, code, 1); });
    // PseudoDisassembler.setTargetContextForDisassembly ignores a ContextChangeException.
    if (!r && r.error().code != Errc::Locked) return std::unexpected(r.error());
  }
  return code;
}

void schedule_disassembly(Manager& manager, const AddressSet& starts) { schedule_disassembly(manager, starts, manager.disassembly_priority()); }

void schedule_disassembly(Manager& manager, const AddressSet& starts, int priority) {
  manager.schedule(std::make_unique<DisassembleCommand>(starts, std::nullopt, true), priority);
}

void schedule_function(Manager& manager, const AddressSet& entries, bool find_starts) { schedule_function(manager, entries, find_starts, manager.function_priority()); }

void schedule_function(Manager& manager, const AddressSet& entries, bool find_starts, int priority) {
  manager.schedule(std::make_unique<CreateFunctionCommand>(entries, find_starts), priority);
}

ProtectedItems protected_items(listing::ListingModel& model, edit::Editor& editor, const edit::OverwriteRow& row) {
  ProtectedItems out;
  const program::SymbolTable& symbols = model.symbols();
  const auto is_protected = [&](int source) {
    if (source == symbols.default_source) return false;
    const edit::ItemState state = source == symbols.user_source ? edit::ItemState::Human : source == symbols.imported_source ? edit::ItemState::Imported
                                  : source == symbols.analysis_source                                                        ? edit::ItemState::Analysis
                                                                                                                             : edit::ItemState::AiUnreviewed;
    return !row.allows(state);
  };
  for (const auto& [address, list] : model.symbols_by_address()) {
    for (const program::Symbol* s : list) {
      if ((s->type == symbols.label_type || s->type == symbols.function_type) && is_protected(s->source)) out.names.push_back({address, symbols.path(*s), s->source});
    }
  }
  for (const auto& [entry, function] : model.functions().entries()) {
    if (!is_protected(function->signature_source())) continue;
    auto edit = editor.function_edit(function->symbol->id);
    if (edit) out.signatures.push_back({entry, editor.signature_text(*edit), function->signature_source()});
  }
  return out;
}

Result<std::vector<edit::Overwritten>> restore_protected(listing::ListingModel& model, edit::Editor& editor, const ProtectedItems& items) {
  std::vector<edit::Overwritten> out;
  const program::SymbolTable& symbols = model.symbols();
  const auto note = [&](std::string kind, Address at, std::string before, std::string after, int source) {
    out.push_back({std::move(kind), at, program::ghidra_address_string(at), std::move(before), std::move(after), source, "Ghidra", "restored"});
  };
  for (const ProtectedItems::Name& name : items.names) {
    const auto list = model.symbols_by_address().find(name.address);
    std::string now;
    bool there = false;
    if (list != model.symbols_by_address().end()) {
      for (const program::Symbol* s : list->second) {
        there = there || symbols.path(*s) == name.path;
        if (s->type == symbols.function_type || now.empty()) now = symbols.path(*s);
      }
    }
    if (there) continue;
    // Its namespaces, as they stood.
    std::int64_t parent = 0;
    std::string rest = name.path;
    for (std::size_t at = rest.find("::"); at != std::string::npos; at = rest.find("::")) {
      const std::string part = rest.substr(0, at);
      auto found = editor.find_namespace(parent, part, false);
      if (!found) return std::unexpected(found.error());
      if (found->has_value()) {
        parent = **found;
      } else {
        auto made = editor.create_namespace(parent, part, symbols.user_source);
        if (!made) return std::unexpected(made.error());
        parent = *made;
      }
      rest = rest.substr(at + 2);
    }
    if (const program::Function* f = model.function_at(name.address); f != nullptr && f->symbol->source != symbols.default_source) {
      if (auto r = editor.create_label(name.address, symbols.name(*f->symbol), symbols.parent_namespace(*f->symbol), f->symbol->source); !r) return std::unexpected(r.error());
      if (auto r = editor.rename_and_move_symbol(f->symbol->id, rest, parent, name.source); !r) return std::unexpected(r.error());
    } else if (f != nullptr) {
      if (auto r = editor.rename_and_move_symbol(f->symbol->id, rest, parent, name.source); !r) return std::unexpected(r.error());
    } else if (auto r = editor.create_label(name.address, rest, parent, name.source); !r) {
      return std::unexpected(r.error());
    }
    note("name", name.address, name.path, now, name.source);
  }
  for (const ProtectedItems::Signature& signature : items.signatures) {
    const program::Function* f = model.function_at(signature.entry);
    if (f == nullptr) continue;
    auto edit = editor.function_edit(f->symbol->id);
    if (!edit) continue;
    const std::string now = editor.signature_text(*edit);
    if (now == signature.text) continue;
    if (auto r = editor.parse_signature(*edit, signature.text); !r) continue;
    if (auto r = editor.apply_function_edit(f->symbol->id, *edit); !r) return std::unexpected(r.error());
    if (auto r = editor.set_signature_source(f->symbol->id, signature.source); !r) return std::unexpected(r.error());
    note("signature", signature.entry, signature.text, now, signature.source);
  }
  return out;
}

}  // namespace geryon::analysis
