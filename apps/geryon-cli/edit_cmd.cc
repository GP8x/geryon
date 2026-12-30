#include "edit_cmd.hh"

#include <chrono>
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <functional>
#include <memory>
#include <iterator>
#include <span>
#include <string>
#include <thread>

#include "db_cmd.hh"
#include "dump_cmd.hh"
#include "geryon/importer/set_language.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/layout.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/base/process.hh"
#include "geryon/base/paths.hh"
#include "geryon/fallback/fallback.hh"
#include "geryon/program/language_change.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

namespace {

using program::Address;

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

/// What a model holds of functions and references, to compare one kept up to date with one read
/// afresh.
std::vector<std::string> model_digest(const listing::ListingModel& m) {
  std::vector<std::string> out;
  const auto hex = [](const Address& a) { return a.valid() ? a.space->name + ":" + std::to_string(a.offset) : std::string("none"); };
  const auto variable = [&](const program::Variable& v) {
    return " " + v.name + "/" + std::to_string(v.symbol) + "/" + program::var_type_path(m.types(), v.type) + "/" +
           program::serialize_storage(v.storage) + "/" + std::to_string(v.first_use) + "/" + std::to_string(v.ordinal) + "/" + std::to_string(v.source);
  };
  for (const program::Function& f : m.functions().all()) {
    std::string line = "function " + hex(f.entry) + " " + f.symbol->stored_name + " " + std::to_string(f.return_type) + " " + std::to_string(f.purge) + " " +
                       std::to_string(f.return_offset) + " " + std::to_string(f.local_size) + " " + std::to_string(f.flags) + " " +
                       std::to_string(f.convention) + " " + f.return_storage.value_or("-") + " " + std::to_string(f.thunked.value_or(-1)) + " " +
                       f.call_fixup.value_or("-");
    for (const auto& [first, last] : f.body) line += " " + hex(first) + "-" + hex(last);
    for (const std::string& tag : f.tags) line += " #" + tag;
    if (f.dynamic_return) line += " ret=" + program::serialize_storage(*f.dynamic_return);
    for (const program::Variable& v : f.auto_params) line += variable(v);
    for (const program::Variable& v : f.params) line += variable(v);
    for (const program::Variable& v : f.locals) line += variable(v);
    if (!f.external) {
      line += m.function_at(f.entry) == &f ? " at" : " LOST";
      for (const auto& [first, last] : f.body) line += m.function_containing(first) == &f ? " in" : " OUT";
    }
    out.push_back(std::move(line));
  }
  if (const auto first = m.first()) {
    if (const auto last = m.last()) {
      for (const listing::ListingModel::DefinedUnit& u : m.defined_units(*first, *last)) {
        out.push_back("unit " + hex(u.first) + " " + hex(u.last) + (u.instruction ? " code " : " data ") + m.data_type_at(u.first).value_or("-"));
      }
    }
  }
  for (const auto& [from, list] : m.references().from()) {
    std::string line = "from " + hex(from);
    for (const program::Reference& r : list) {
      line += " " + hex(r.to) + "/" + std::to_string(r.type) + "/" + std::to_string(r.op) + "/" + std::to_string(r.source) + "/" + (r.primary ? "p" : "") +
              std::to_string(r.offset_or_shift) + "/" + std::to_string(r.symbol_id.value_or(-1));
    }
    out.push_back(std::move(line));
  }
  for (const auto& [to, sources] : m.references().to()) {
    std::string line = "to " + hex(to) + " " + std::to_string(m.reference_count(to));
    for (const listing::ListingModel::Xref& x : m.references_to(to)) line += " " + hex(x.from) + "/" + x.type + "/" + std::to_string(x.op);
    out.push_back(std::move(line));
  }
  return out;
}

/// That `model`, kept up to date, holds what a fresh read of the program does.
Result<void> check_model(const listing::ListingModel& model, const program::Program& program, const char* when) {
  auto fresh = listing::ListingModel::open(program, listing::ListingModel::default_config(program));
  if (!fresh) return std::unexpected(fresh.error());
  const std::vector<std::string> kept = model_digest(model), read = model_digest(**fresh);
  const std::size_t common = std::min(kept.size(), read.size());
  for (std::size_t i = 0; i < common; ++i) {
    if (kept[i] != read[i]) return fail(Errc::Internal, std::string(when) + ": the model holds\n  " + kept[i] + "\nand the program\n  " + read[i]);
  }
  if (kept.size() != read.size()) return fail(Errc::Internal, std::string(when) + ": the model has " + std::to_string(kept.size()) + " lines, the program " + std::to_string(read.size()));
  return {};
}

}  // namespace

int run_edit(const settings::Store& store, const EditArgs& args) {
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return report(locator.error());
  auto project = project::Project::open_for_write(*locator);
  if (!project) return report(project.error());
  const auto [folder, name] = project::split_path(args.program);
  auto files = (*project)->files(folder);
  if (!files) return report(files.error());
  const project::FileEntry* file = nullptr;
  for (const project::FileEntry& f : *files) {
    if (f.name == name) file = &f;
  }
  if (file == nullptr) return report(Error{Errc::NotFound, "no file " + args.program});
  if (auto why = (*project)->why_read_only(*file)) return report(Error{Errc::PermissionDenied, args.program + " can't be changed: " + *why});

  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  const compat::Profile* profile = install.selected->profile;
  if (profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for this Ghidra"});
  auto database = db::Database::open(file->item.data_dir, db::unpack_options(store));
  if (!database) return report(database.error());
  const db::WriteGate gate = program::write_gate(**database, *profile, *languages);
  if (gate.verdict != db::WriteGate::Verdict::Writable) return report(Error{Errc::PermissionDenied, args.program + " can't be changed: " + gate.reason});
  auto program = program::Program::open(std::move(*database), name, *languages, *profile);
  if (!program) return report(program.error());
  auto editor = edit::Editor::open(**program, file->item.data_dir, db::store_options(store));
  if (!editor) return report(editor.error());

  std::unique_ptr<listing::ListingModel> model;
  if (args.check_model || args.one_step || args.make) {
    auto opened = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
    if (!opened) return report(opened.error());
    model = std::move(*opened);
    (*editor)->use_model(model.get());
  }
  Result<changeset::ChangeSet> changes = fail(Errc::InvalidArgument, "no ChangeSet");
  if (args.make) {
    changes = args.make(**program, *model);
  } else {
    std::ifstream ops(args.ops, std::ios::binary);
    if (!ops) return report(Error{Errc::NotFound, "can't read " + args.ops});
    const std::string text((std::istreambuf_iterator<char>(ops)), std::istreambuf_iterator<char>());
    changes = changeset::is_encoded(std::span(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()))
                  ? changeset::decode(std::span(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()))
                  : changeset::from_json(text);
  }
  if (!changes) return report(changes.error());
  std::filesystem::path decompiler;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") decompiler = ghidra_env::find_native(*install.selected, tool).path.value_or(std::filesystem::path());
  }
  const decomp::Ids ids((*program)->profile());
  changeset::Target target{**editor, **program, model.get(), {}, {}, {}, {}};
  // Every address in it has changed.
  target.reopen_model = [&]() -> Result<listing::ListingModel*> {
    auto opened = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
    if (!opened) return std::unexpected(opened.error());
    model = std::move(*opened);
    (*editor)->use_model(model.get());
    return model.get();
  };
  // A session for each: what's been edited since the last is what's asked about.
  target.decompile = [&](program::Address entry) -> Result<decomp::DecodedFunction> {
    if (model == nullptr) return fail(Errc::InvalidArgument, "decompiler edits want --check-model");
    decomp::DecompilerPool::Options options = decomp::pool_options(store);
    options.binary = decompiler;
    options.processes = 1;
    auto pool = decomp::DecompilerPool::open(*model, std::move(options));
    if (!pool) return std::unexpected(pool.error());
    const program::Function* function = model->function_at(entry);
    if (function == nullptr) return fail(Errc::NotFound, "no function");
    std::optional<Result<decomp::Decompiled>> answer;
    (*pool)->submit(*function, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> done) { answer = std::move(done); });
    (*pool)->wait();
    if (!answer || !*answer) return fail(Errc::Internal, "the decompile failed");
    if ((*answer)->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, (*answer)->error);
    return decomp::decode_function(ids, (*program)->addresses(), (*answer)->output);
  };
  changeset::ApplyOptions options;
  // A program the items take from, read as it's stored.
  std::unique_ptr<program::Program> source_program;
  std::unique_ptr<listing::ListingModel> source_model;
  if (!args.from_program.empty()) {
    DumpArgs where_args;
    where_args.target = args.from_program[0];
    if (args.from_program.size() > 1) where_args.program = args.from_program[1];
    auto where = locate_program(where_args);
    if (!where) return report(where.error());
    auto source_database = db::Database::open(where->first, db::unpack_options(store));
    if (!source_database) return report(source_database.error());
    auto opened = program::Program::open(std::move(*source_database), where->second, *languages, *profile);
    if (!opened) return report(opened.error());
    source_program = std::move(*opened);
    auto source_listing = listing::ListingModel::open(*source_program, listing::ListingModel::default_config(*source_program));
    if (!source_listing) return report(source_listing.error());
    source_model = std::move(*source_listing);
    const std::string given = args.from_program.back();
    options.program_sources = [&, given](const std::string& name) -> listing::ListingModel* {
      return name == given || name == source_program->name() ? source_model.get() : nullptr;
    };
  }
  if (!args.one_step) {
    options.steps = changeset::ApplyOptions::Steps::Each;
    options.keep_going = args.keep_going;
    options.history = true;
    // Comment history groups what happened in the same millisecond, as OracleEdit.java allows for.
    options.spacing = std::chrono::milliseconds(2);
  }
  options.after_item = [&](const changeset::Item& item, std::size_t index) {
    if (std::getenv("GERYON_TRACE_KEYS") != nullptr) {  // where the symbol ids part company
      if (auto key = (*editor)->writer().next_key("Symbols")) std::fprintf(stderr, "KEY %lld %lld\n", static_cast<long long>(item.n.value_or(static_cast<std::int64_t>(index + 1))), static_cast<long long>(*key));
    }
  };
  auto applied = changeset::apply(target, *changes, options);
  if (!applied) {
    std::fprintf(stderr, "%s\n", applied.error().message.c_str());
    return 1;
  }
  if (args.one_step) std::printf("applied %zu items\n", applied->applied);
  for (const changeset::Failure& failure : applied->failures) {
    std::printf("failed %lld %s\n", static_cast<long long>(failure.n.value_or(static_cast<std::int64_t>(failure.index + 1))), failure.error.message.c_str());
  }
  const bool rebased = applied->rebased;
  if (auto r = (*editor)->writer().check(); !r) return report(r.error());
  if (args.check_model && model != nullptr && !rebased) {
    if (auto r = check_model(*model, **program, "after the edits"); !r) return report(r.error());
    int undone = 0;
    while ((*editor)->can_undo()) {
      if (auto r = (*editor)->undo(); !r) return report(r.error());
      model->apply((*editor)->changes());
      ++undone;
    }
    if (auto r = check_model(*model, **program, "after undo"); !r) return report(r.error());
    for (; undone > 0; --undone) {
      if (auto r = (*editor)->redo(); !r) return report(r.error());
      model->apply((*editor)->changes());
    }
    if (auto r = check_model(*model, **program, "after redo"); !r) return report(r.error());
  }
  const db::SaveOptions save{.backup_dir = (*project)->backup_dir(*file), .backups_kept = static_cast<int>(store.get(db::keys::backups_kept))};
  if (auto r = (*editor)->save(save); !r) return report(r.error());
  return 0;
}

int run_set_language(settings::Store& store, const SetLanguageArgs& args) {
  DumpArgs where_args;
  where_args.target = args.project;
  where_args.program = args.program;
  auto where = locate_program(where_args);
  if (!where) return report(where.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  const compat::Profile* profile = install.selected->profile;
  if (profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for this Ghidra"});
  std::string language = args.language;
  bool upgrade = false;
  {
    auto database = db::Database::open(where->first, db::unpack_options(store));
    if (!database) return report(database.error());
    auto opened = program::Program::open(std::move(*database), where->second, *languages, *profile);
    if (!opened) return report(opened.error());
    if (language.empty()) language = (*opened)->language_id();
    // The program's own language at an older version: disassembled again under the installed one,
    // as below.
    const lang::LanguageDescription* installed = languages->find(language);
    upgrade = installed != nullptr && language == (*opened)->language_id() && (*opened)->language_version() != installed->version;
    if (upgrade && args.preview) {
      std::printf("%s %s -> version %s: an upgrade, every instruction disassembled again\n", language.c_str(), (*opened)->language_version().c_str(), installed->version.c_str());
      return 0;
    }
  }
  if (!upgrade) {
    auto database = db::Database::open(where->first, db::unpack_options(store));
    if (!database) return report(database.error());
    auto opened = program::Program::open(std::move(*database), where->second, *languages, *profile);
    if (!opened) return report(opened.error());
    auto change = program::preview_language_change(**opened, *languages, language, args.compiler);
    if (!change) return report(change.error());
    const program::LanguageChange& c = *change;
    if (args.preview || c.refused) {
      std::printf("%s / %s -> %s / %s: %s\n", (*opened)->language_id().c_str(), (*opened)->compiler_spec_id().c_str(), c.language.c_str(), c.compiler.c_str(),
                  c.refused ? ("refused: " + *c.refused).c_str() : c.compiler_only ? "a compiler spec change" : "a language change");
      if (!c.compiler_only && !c.refused) std::printf("  instructions disassembled again: %llu\n", static_cast<unsigned long long>(c.instructions));
      for (const std::string& r : c.registers_dropped) std::printf("  register values lost: %s\n", r.c_str());
      if (c.storage_lost > 0) std::printf("  variable storage lost: %d\n", c.storage_lost);
      if (c.organization_changes) std::printf("  data organization changes: composites laid out again\n");
      for (const std::string& o : c.options_reset) std::printf("  option reset: %s\n", o.c_str());
      for (const std::string& e : c.extensions_removed) std::printf("  specification extension removed: %s\n", e.c_str());
      return c.refused ? 1 : 0;
    }
    if (c.compiler_only) {
      if (c.compiler == (*opened)->compiler_spec_id()) {
        std::printf("%s already has %s\n", args.program.c_str(), c.compiler.c_str());
        return 0;
      }
      EditArgs edit;
      edit.project = args.project;
      edit.program = args.program;
      edit.one_step = true;
      const std::string compiler = c.compiler;
      edit.make = [compiler](const program::Program&, const listing::ListingModel&) -> Result<changeset::ChangeSet> {
        changeset::ChangeSet cs;
        cs.label = "Set Compiler Spec";
        changeset::Item item;
        item.op = "compiler_spec";
        item.fields.emplace_back("compiler", changeset::Value::text(compiler));
        cs.items.push_back(std::move(item));
        return cs;
      };
      return run_edit(store, edit);
    }
  }
  // Another language: ProgramDB.setLanguage natively, on the closed program.
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return report(locator.error());
  auto project = project::Project::open_for_write(*locator);
  if (!project) return report(project.error());
  const auto [folder, name] = project::split_path(args.program);
  auto files = (*project)->files(folder);
  if (!files) return report(files.error());
  const project::FileEntry* file = nullptr;
  for (const project::FileEntry& f : *files) {
    if (f.name == name) file = &f;
  }
  if (file == nullptr) return report(Error{Errc::NotFound, "no file " + args.program});
  if (auto why = (*project)->why_read_only(*file)) return report(Error{Errc::PermissionDenied, args.program + " can't be changed: " + *why});
  importer::SetLanguageRequest request;
  request.item_dir = file->item.data_dir;
  request.name = name;
  request.language = language;
  request.compiler = args.compiler;
  request.store = db::store_options(store);
  request.unpack = db::unpack_options(store);
  request.save = db::SaveOptions{.backup_dir = (*project)->backup_dir(*file), .backups_kept = static_cast<int>(store.get(db::keys::backups_kept))};
  auto done = importer::set_language(*languages, *profile, request);
  if (!done) return report(done.error());
  for (const std::string& note : done->notes) std::fprintf(stderr, "%s\n", note.c_str());
  std::printf("%s now has the language %s (%s), %llu instructions disassembled again\n", args.program.c_str(), done->language.c_str(), done->compiler.c_str(),
              static_cast<unsigned long long>(done->instructions));
  return 0;
}

}  // namespace geryon::cli
