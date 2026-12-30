// Live vtable sync: a virtual function's slots and their definitions kept in step with it,
// and with the overrides below it, what Ghidra's ApplyClassFunctionSignatureUpdatesScript and
// ApplyClassFunctionDefinitionUpdatesScript do on request.

#include <algorithm>
#include <map>
#include <set>

#include "classes/var_types.hh"
#include "geryon/analysis/classes.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

/// The function definition of a vftable structure's slot (its ordinal), if its member is a
/// pointer to one.
std::int64_t slot_definition(const program::DataTypeManager& types, const std::string& vftable_structure, std::size_t slot) {
  const program::DataTypeRecord* s = vftable_structure.empty() ? nullptr : types.listed_named(vftable_structure);
  if (s == nullptr || slot >= s->components.size()) return 0;
  const program::DataTypeRecord* pointer = types.find(s->components[slot].type);
  if (pointer == nullptr || pointer->kind != program::TypeKind::Pointer) return 0;
  const program::DataTypeRecord* target = types.find(pointer->target);
  return target != nullptr && target->kind == program::TypeKind::FunctionDef ? target->id : 0;
}

/// A vftable's structure name says which base it's for ("C_vftable_for_B"); a class's own is
/// "C_vftable" (or numbered, "C_vftable0").
std::string vftable_for(const std::string& structure) {
  const std::size_t at = structure.rfind("_for_");
  return at == std::string::npos ? std::string() : structure.substr(at + 5);
}

}  // namespace

std::optional<SlotSync> slot_sync(const listing::ListingModel& model, program::Address function) {
  const std::vector<ClassInfo> classes = stored_classes(model);
  const program::DataTypeManager& types = model.types();
  std::map<std::int64_t, std::vector<std::int64_t>> children;
  std::map<std::int64_t, const ClassInfo*> by_ns;
  for (const ClassInfo& c : classes) {
    by_ns[c.ns] = &c;
    for (const std::int64_t p : c.parents) children[p].push_back(c.ns);
  }
  SlotSync out;
  out.function = function;
  std::set<program::Address> overrides;
  for (const ClassInfo& c : classes) {
    for (std::size_t vi = 0; vi < c.vftables.size(); ++vi) {
      const ClassVftable& v = c.vftables[vi];
      for (std::size_t i = 0; i < v.slots.size(); ++i) {
        if (v.slots[i] != function) continue;
        SlotSync::Slot slot;
        slot.ns = c.ns;
        slot.class_path = c.path;
        slot.vftable = v.address;
        slot.index = static_cast<int>(i) + 1;
        slot.definition = slot_definition(types, v.structure, i);
        if (slot.definition != 0) slot.definition_path = types.path(slot.definition);
        out.slots.push_back(slot);
        // The same slot below it: in each descendant, its vftable for this one's base (a class's
        // own vftable for its own first one).
        const std::string base = vftable_for(v.structure.substr(v.structure.rfind('/') + 1));
        std::vector<std::int64_t> todo = children[c.ns];
        std::set<std::int64_t> seen;
        while (!todo.empty()) {
          const std::int64_t d = todo.back();
          todo.pop_back();
          if (!seen.insert(d).second) continue;
          const auto it = by_ns.find(d);
          if (it == by_ns.end()) continue;
          for (const ClassVftable& dv : it->second->vftables) {
            const std::string name = dv.structure.substr(dv.structure.rfind('/') + 1);
            const std::string for_base = vftable_for(name);
            const bool same = base.empty() ? (for_base.empty() || for_base == c.name) : for_base == base;
            if (!same || i >= dv.slots.size() || !dv.slots[i] || *dv.slots[i] == function) continue;
            overrides.insert(*dv.slots[i]);
            break;
          }
          for (const std::int64_t g : children[d]) todo.push_back(g);
        }
      }
    }
  }
  if (out.slots.empty()) return std::nullopt;
  out.overrides.assign(overrides.begin(), overrides.end());
  return out;
}

std::vector<program::Address> definition_functions(const listing::ListingModel& model, std::int64_t definition) {
  std::set<program::Address> out;
  const program::DataTypeManager& types = model.types();
  for (const ClassInfo& c : stored_classes(model)) {
    for (const ClassVftable& v : c.vftables) {
      for (std::size_t i = 0; i < v.slots.size(); ++i) {
        if (v.slots[i] && slot_definition(types, v.structure, i) == definition) out.insert(*v.slots[i]);
      }
    }
  }
  return {out.begin(), out.end()};
}

namespace {

/// A definition of the function's signature as it is: its return and parameters, `this` too.
Result<edit::DataTypePtr> signature_of(edit::TypeMaker& tm, const listing::ListingModel& model, const program::Function& f, bool with_this) {
  const program::FunctionManager& functions = model.functions();
  const program::Function& resolved = functions.resolved(f);
  edit::DataTypePtr def = tm.function({}, "signature");
  const edit::DataTypePtr ret = classes::var_type_of(tm, functions.return_value(f).type);
  if (auto r = tm.set_return(*def, ret != nullptr ? ret : edit::TypeMaker::default_type()); !r) return std::unexpected(r.error());
  std::vector<edit::DataType::Parameter> params;
  for (const program::Variable& v : functions.parameters(f)) {
    edit::DataTypePtr type = classes::var_type_of(tm, functions.data_type(v));
    if (v.name == "this") {
      if (!with_this) continue;
      // As the recovery makes a slot's: `this` a void *, for the whole class family.
      auto p = tm.pointer(tm.builtin("ghidra.program.model.data.VoidDataType"));
      if (!p) return std::unexpected(p.error());
      type = *p;
    }
    auto p = tm.parameter(v.name, type, std::nullopt);
    if (!p) return std::unexpected(p.error());
    params.push_back(std::move(*p));
  }
  tm.set_arguments(*def, std::move(params));
  def->varargs = resolved.varargs();
  def->noreturn = resolved.noreturn();
  def->convention = functions.convention_name(f);
  return def;
}

/// The definition without its `this`: what an override takes, keeping its own.
Result<edit::DataTypePtr> without_this(edit::TypeMaker& tm, std::int64_t definition) {
  auto whole = tm.whole(definition);
  if (!whole) return std::unexpected(whole.error());
  auto copy = std::make_shared<edit::DataType>(**whole);
  copy->program_id.reset();
  if (!copy->parameters.empty() && copy->parameters.front().name == std::optional<std::string>("this")) {
    std::vector<edit::DataType::Parameter> rest(copy->parameters.begin() + 1, copy->parameters.end());
    tm.set_arguments(*copy, std::move(rest));
  }
  return copy;
}

Result<void> apply_to(edit::Editor& editor, const listing::ListingModel& model, const edit::DataType& definition, program::Address at) {
  const program::Function* f = model.function_at(at);
  if (f == nullptr || f->symbol == nullptr) return fail(Errc::NotFound, "no function at " + program::ghidra_address_string(at));
  edit::SignatureOptions options;
  options.rename_if_default = false;
  options.preserve_convention = true;
  auto r = editor.apply_signature(f->symbol->id, definition, model.symbols().user_source, options);
  if (!r) return std::unexpected(r.error());
  if (r->kind == edit::Editor::PrototypeOutcome::Kind::Failed) return fail(Errc::InvalidArgument, r->message);
  return {};
}

}  // namespace

Result<void> sync_slots(edit::Editor& editor, const listing::ListingModel& model, const SlotSync& sync, bool overrides) {
  const program::Function* f = model.function_at(sync.function);
  if (f == nullptr) return fail(Errc::NotFound, "no function at " + program::ghidra_address_string(sync.function));
  edit::TypeMaker tm(editor);
  auto signature = signature_of(tm, model, *f, true);
  if (!signature) return std::unexpected(signature.error());
  std::set<std::int64_t> done;
  for (const SlotSync::Slot& slot : sync.slots) {
    if (slot.definition == 0 || !done.insert(slot.definition).second) continue;
    // The definition keeps its name and folder; what it says is the function's.
    auto whole = tm.whole(slot.definition);
    if (!whole) return std::unexpected(whole.error());
    auto copy = std::make_shared<edit::DataType>(**whole);
    copy->program_id.reset();
    if (auto r = tm.set_return(*copy, (*signature)->target != nullptr ? (*signature)->target : edit::TypeMaker::default_type()); !r) return r;
    tm.set_arguments(*copy, (*signature)->parameters);
    copy->varargs = (*signature)->varargs;
    copy->noreturn = (*signature)->noreturn;
    copy->convention = (*signature)->convention;
    if (auto r = tm.replace_stored_with(slot.definition, copy); !r) return r;
  }
  if (!overrides || sync.overrides.empty()) return {};
  auto plain = signature_of(tm, model, *f, false);
  if (!plain) return std::unexpected(plain.error());
  for (const program::Address at : sync.overrides) {
    if (auto r = apply_to(editor, model, **plain, at); !r) return r;
  }
  return {};
}

Result<void> apply_definition(edit::Editor& editor, const listing::ListingModel& model, std::int64_t definition, const std::vector<program::Address>& functions) {
  edit::TypeMaker tm(editor);
  auto plain = without_this(tm, definition);
  if (!plain) return std::unexpected(plain.error());
  for (const program::Address at : functions) {
    if (auto r = apply_to(editor, model, **plain, at); !r) return r;
  }
  return {};
}

}  // namespace geryon::analysis
