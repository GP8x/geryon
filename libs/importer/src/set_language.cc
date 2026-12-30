#include "geryon/importer/set_language.hh"

#include <algorithm>
#include <map>
#include <memory>
#include <optional>

#include "geryon/db/database.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/language_change.hh"
#include "geryon/program/program.hh"

namespace geryon::importer {

namespace {

using program::Address;
using program::AddressSet;

/// getUndefinedDataAt: in memory, and in no code unit.
bool undefined_at(const listing::ListingModel& model, Address a) { return model.program().block_at(a) != nullptr && !model.defined_unit(a).has_value(); }

/// Listing.getUndefinedRanges: what's left of `set` that's not in a code unit.
AddressSet undefined_ranges(const listing::ListingModel& model, const AddressSet& set) {
  AddressSet out = set;
  for (const AddressSet::Range& r : set.ranges()) {
    if (const auto unit = model.defined_unit(r.first)) out.remove(unit->first, unit->last);
    for (const listing::ListingModel::DefinedUnit& u : model.defined_units(r.first, r.last)) out.remove(u.first, u.last);
  }
  return out;
}

}  // namespace

Result<SetLanguageResult> set_language(const lang::LanguageRegistry& languages, const compat::Profile& profile, const SetLanguageRequest& request) {
  const lang::LanguageDescription* target = languages.find(request.language);
  if (target == nullptr) return fail(Errc::NotFound, "no language " + request.language + " is installed");
  auto database = db::Database::open(request.item_dir, request.unpack);
  if (!database) return std::unexpected(database.error());
  auto opened = program::Program::open(std::move(*database), request.name, languages, profile);
  if (!opened) return std::unexpected(opened.error());
  std::unique_ptr<program::Program> old_program = std::move(*opened);
  SetLanguageResult out;
  out.language = request.language;
  // LanguageTranslatorAdapter.getNewCompilerSpecID.
  out.compiler = request.compiler;
  if (out.compiler.empty()) {
    const bool has_own = std::ranges::any_of(target->compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == old_program->compiler_spec_id(); });
    out.compiler = has_own || target->compiler_specs.empty() ? old_program->compiler_spec_id() : target->compiler_specs.front().id;
  }
  const bool same_language = request.language == old_program->language_id();
  std::optional<program::LanguageTranslator> translator;
  if (!same_language) {
    auto made = program::LanguageTranslator::make(old_program->language(), *target);
    if (!made) return std::unexpected(made.error());
    translator = std::move(*made);
  } else if (old_program->language_version() == target->version) {
    // A compiler spec change only: nothing disassembled again (ProgramDB's redisassemblyRequired).
    auto editor = edit::Editor::open(*old_program, request.item_dir, request.store);
    if (!editor) return std::unexpected(editor.error());
    auto model = listing::ListingModel::open(*old_program, listing::ListingModel::default_config(*old_program));
    if (!model) return std::unexpected(model.error());
    (*editor)->use_model(model->get());
    if (auto r = (*editor)->step("Set Language", [&]() -> Result<void> { return (*editor)->set_compiler_spec(out.compiler, **model, &out.notes); }); !r) {
      return std::unexpected(r.error());
    }
    if (auto r = (*editor)->save(request.save); !r) return std::unexpected(r.error());
    return out;
  }

  // Its first half under the old language.
  edit::RecordedCode code;
  std::shared_ptr<db::Store> store = old_program->db().store();
  {
    auto editor = edit::Editor::open(*old_program, request.item_dir, request.store);
    if (!editor) return std::unexpected(editor.error());
    auto model = listing::ListingModel::open(*old_program, listing::ListingModel::default_config(*old_program));
    if (!model) return std::unexpected(model.error());
    (*editor)->use_model(model->get());
    auto r = (*editor)->step("Set Language", [&]() -> Result<void> {
      auto recorded = (*editor)->begin_language_change(translator ? &*translator : nullptr, *target, out.compiler, **model, &out.notes);
      if (!recorded) return std::unexpected(recorded.error());
      code = std::move(*recorded);
      return {};
    });
    if (!r) return std::unexpected(r.error());
  }
  old_program.reset();
  out.instructions = code.instructions;

  // The rest under the new one, opened from what's been written.
  auto reopened_db = db::Database::open(store);
  if (!reopened_db) return std::unexpected(reopened_db.error());
  auto reopened = program::Program::open(std::move(*reopened_db), request.name, languages, profile);
  if (!reopened) return std::unexpected(reopened.error());
  program::Program& p = **reopened;
  auto editor = edit::Editor::open(p, request.item_dir, request.store);
  if (!editor) return std::unexpected(editor.error());
  auto model = listing::ListingModel::open(p, listing::ListingModel::default_config(p));
  if (!model) return std::unexpected(model.error());
  (*editor)->use_model(model->get());
  AddressSet set;
  for (const edit::RecordedCode::Range& r : code.ranges) {
    const program::AddressSpace* space = p.addresses().find(r.space);
    if (space != nullptr) set.add(Address{space, r.first}, Address{space, r.last});
  }
  std::map<Address, int> flags;
  for (const auto& [where, value] : code.flags) {
    if (const program::AddressSpace* space = p.addresses().find(where.first)) flags[Address{space, where.second}] = value;
  }
  // reDisassembleAllInstructions: Disassembler.disassemble(codeSet, codeSet, true), each undefined
  // start in turn, in redisassembly mode.
  std::map<Address, program::ContextValue> future;
  edit::DisassembleOptions options;
  options.restricted = &set;
  options.follow = true;
  options.redisassembly = &flags;
  options.future = &future;
  listing::ListingModel& m = **model;
  const int alignment = std::max(1, m.instruction_reader().alignment());
  AddressSet done;
  for (const AddressSet::Range& range : set.ranges()) {
    if (done.contains(range.first, range.last)) continue;
    AddressSet todo;
    todo.add(range.first, range.last);
    while (!todo.empty()) {
      const Address next = todo.first();
      if (done.contains(next)) {
        const auto ranges = done.ranges();
        const auto holding = std::ranges::find_if(ranges, [&](const AddressSet::Range& r) { return r.first <= next && next <= r.last; });
        todo.remove(holding->first, holding->last);
        continue;
      }
      todo.remove(next, next);
      if (next.offset % static_cast<std::uint64_t>(alignment) != 0) continue;
      if (!undefined_at(m, next)) {
        todo = undefined_ranges(m, todo);
        continue;
      }
      AddressSet made;
      auto r = (*editor)->step("Set Language", [&]() -> Result<void> {
        auto disassembled = (*editor)->disassemble(next, m, options);
        if (!disassembled) return std::unexpected(disassembled.error());
        made = std::move(*disassembled);
        return {};
      });
      if (!r) return std::unexpected(r.error());
      m.apply((*editor)->changes());
      todo.remove(made);
      done.add(made);
    }
  }
  if (auto r = (*editor)->step("Set Language", [&]() -> Result<void> { return (*editor)->finish_language_change(m, &out.notes); }); !r) {
    return std::unexpected(r.error());
  }
  if (auto r = (*editor)->save(request.save); !r) return std::unexpected(r.error());
  return out;
}

}  // namespace geryon::importer
