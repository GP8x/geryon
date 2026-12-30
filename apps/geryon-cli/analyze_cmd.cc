#include "analyze_cmd.hh"

#include "geryon/analysis/pdb_load.hh"
#include "geryon/analysis/classes.hh"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <set>

#include <nlohmann/json.hpp>

#include "geryon/analysis/manager.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/layout.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

}  // namespace

int run_analyze(const settings::Store& store, const AnalyzeArgs& args) {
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
  auto opened = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  if (!opened) return report(opened.error());
  listing::ListingModel& model = **opened;
  (*editor)->use_model(&model);

  analysis::Manager manager(**editor, model, install.selected->root);
  decomp::DecompilerPool::Options decompiler = decomp::pool_options(store);
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") decompiler.binary = ghidra_env::find_native(*install.selected, tool).path.value_or(std::filesystem::path{});
  }
  manager.set_decompiler(std::move(decompiler));
  manager.set_overwrite_policy(analysis::overwrite_policy(store));
  // External debug files: where they're looked for, and loaded as the program was.
  manager.set_debug_file_search(args.debug_file_search.empty() ? store.get(analysis::keys::debug_file_search) : args.debug_file_search,
                                store.get(analysis::keys::debug_file_storage));
  // --pdb-symbol-search given with nothing stands for no servers at all.
  std::vector<std::string> servers = args.pdb_symbol_search_given ? args.pdb_symbol_search : store.get(analysis::keys::pdb_symbol_search);
  std::erase(servers, std::string());
  manager.set_pdb_symbol_search(args.pdb_symbol_storage.value_or(store.get(analysis::keys::pdb_symbol_storage)), std::move(servers));
  // Function ID's databases: those added to the install's, and those not used.
  manager.set_function_id_files(args.function_id_added_given ? args.function_id_added : store.get(analysis::keys::fid_added),
                                args.function_id_inactive_given ? args.function_id_inactive : store.get(analysis::keys::fid_inactive));
  auto opinions = lang::read_opinions(install.selected->root / "Ghidra");
  if (!opinions) return report(opinions.error());
  const lang::OpinionService service = lang::OpinionService::build(*opinions, *languages);
  const importer::Importer importer(*languages, service, *profile, db::store_options(store), install.selected->root);
  manager.set_file_loader([&](const program::Program& like, const std::filesystem::path& external) -> Result<analysis::Manager::LoadedFile> {
    auto loaded = importer.load_like(like, external, std::filesystem::temp_directory_path() / "geryon-external-debug");
    if (!loaded) return std::unexpected(loaded.error());
    return analysis::Manager::LoadedFile{*loaded, &importer::Importer::model_of(**loaded)};
  });
  // The project's other programs, as External Symbol Resolver reads them.
  manager.set_project_files(analysis::Manager::ProjectFiles{
      project::join_path(folder, name), [&](const std::string& path) -> Result<std::set<std::string>> {
        auto library = importer::open_library_program((*project)->real_file(path), path, *languages, *profile);
        if (!library) return std::unexpected(library.error());
        return importer::exported_names(**library);
      }});
  const bool developer = args.developer_options || store.get(analysis::keys::developer_options);
  for (auto& analyzer : analysis::native_analyzers()) {
    if (developer) analyzer->show_developer_options();
    manager.add(std::move(analyzer));
  }
  // --option: each analyzer option set in the program as its kind of option is stored (an enum as
  // the SaveState Ghidra keeps it in), before the options are read; an analyzer's that doesn't
  // apply to the program too, as Ghidra stores it.
  std::vector<std::unique_ptr<analysis::Analyzer>> registered;
  if (!args.options.empty()) registered = analysis::native_analyzers();
  for (const std::string& assignment : args.options) {
    const std::size_t eq = assignment.find('=');
    const std::string key = assignment.substr(0, eq), text = eq == std::string::npos ? std::string() : assignment.substr(eq + 1);
    const analysis::OptionSpec* spec = nullptr;
    for (const auto& a : registered) {
      if (developer) a->show_developer_options();
      for (const analysis::OptionSpec& o : a->options()) {
        if (a->name() + "." + o.name == key) spec = &o;
      }
    }
    if (eq == std::string::npos || spec == nullptr) return report(Error{Errc::InvalidArgument, "no analyzer option " + key});
    const auto type_of = [&](const char* name) { return compat::Profile::lookup(profile->option_types, name).value_or(-1); };
    int type = type_of("STRING_TYPE");
    std::string value = text;
    if (std::holds_alternative<bool>(spec->default_value)) {
      type = type_of("BOOLEAN_TYPE");
    } else if (std::holds_alternative<std::int64_t>(spec->default_value)) {
      type = type_of("INT_TYPE");
    } else if (std::holds_alternative<double>(spec->default_value)) {
      type = type_of(spec->floating ? "FLOAT_TYPE" : "DOUBLE_TYPE");
    } else if (spec->file) {
      // FileStringAdapter: the File's absolute path.
      type = type_of("FILE_TYPE");
      if (!text.empty()) value = std::filesystem::absolute(text).lexically_normal().string();
    } else if (!spec->enum_class.empty()) {
      type = type_of("ENUM_TYPE");
      value = "<SAVE_STATE>\n    <ENUM NAME=\"ENUM\" TYPE=\"enum\" ENUM_CLASS=\"" + spec->enum_class + "\" VALUE=\"" + text + "\" />\n</SAVE_STATE>\n";
    }
    if (auto r = manager.step("Analysis Options", [&]() -> Result<void> { return (*editor)->set_option("Analyzers", key, type, value); }); !r) {
      return report(r.error());
    }
  }
  // Geryon's defaults; --only names exactly what runs, as the oracles ask.
  manager.set_default_off(store.get(analysis::keys::default_off));
  manager.read_options();
  for (const analysis::Analyzer* a : manager.analyzers()) {
    if (!args.only.empty()) manager.set_enabled(a->name(), std::ranges::find(args.only, a->name()) != args.only.end());
    if (std::ranges::find(args.disable, a->name()) != args.disable.end()) manager.set_enabled(a->name(), false);
  }
  if (args.list) {
    for (const analysis::Analyzer* a : manager.analyzers()) std::printf("%6d %c %s\n", a->priority(), manager.enabled(*a) ? '+' : '-', a->name().c_str());
    return 0;
  }
  if (!args.pdb_file.empty()) {
    // PdbAnalyzerCommon.setPdbFileOption: a File option, stored as its absolute path.
    const auto file_type = compat::Profile::lookup(profile->option_types, "FILE_TYPE");
    if (!file_type) return report(Error{Errc::Unsupported, "the profile has no option types"});
    const std::string path = std::filesystem::absolute(args.pdb_file).lexically_normal().string();
    if (auto r = manager.step("PDB File", [&]() -> Result<void> { return (*editor)->set_option("Analyzers", "PDB Universal.PDB File", *file_type, path); }); !r) {
      return report(r.error());
    }
  }
  const std::string pdb_storage = args.pdb_symbol_storage.value_or(store.get(analysis::keys::pdb_symbol_storage));
  std::vector<std::string> pdb_search = args.pdb_symbol_search_given ? args.pdb_symbol_search : store.get(analysis::keys::pdb_symbol_search);
  std::erase(pdb_search, std::string());
  const bool untrusted = (*program)->option("Analyzers", "PDB Universal.Search untrusted symbol servers") == "true";
  if (args.list_pdbs) {
    for (const analysis::PdbFound& f : analysis::find_pdb_files(**program, pdb_storage, pdb_search, untrusted, args.ignore_age, args.ignore_guid, false)) {
      std::printf("%-13s %s  %s age %d%s\n", f.match.c_str(), f.file.c_str(), f.unique_id.c_str(), f.age, f.compressed ? " (compressed)" : "");
    }
    return 0;
  }
  if (!args.class_header.empty()) {
    // The C++ header export.
    std::vector<std::int64_t> chosen;
    if (!args.class_hierarchy.empty()) {
      for (const program::Symbol& s : model.symbols().all()) {
        if (s.type == model.symbols().class_type && model.symbols().path(s) == args.class_hierarchy) chosen.push_back(s.id);
      }
      if (chosen.empty()) return report(Error{Errc::NotFound, "no class " + args.class_hierarchy});
    }
    analysis::ClassHeaderOptions options;
    options.guard = std::filesystem::path(args.class_header).filename().string();
    auto header = analysis::class_header(**editor, model, chosen, options);
    if (!header) return report(header.error());
    std::FILE* f = std::fopen(args.class_header.c_str(), "w");
    if (f == nullptr) return report(Error{Errc::Io, "can't write " + args.class_header});
    std::fwrite(header->data(), 1, header->size(), f);
    std::fclose(f);
    std::printf("%s\n", args.class_header.c_str());
    return 0;
  }
  if (args.list_classes) {
    // The records Recover Classes keeps, a class a line.
    const auto text = [](program::Address a) { return program::ghidra_address_string(a); };
    for (const analysis::ClassInfo& c : analysis::stored_classes(model)) {
      nlohmann::json j = {{"namespace", c.ns}, {"path", c.path}, {"structure", c.structure}, {"parents", c.parents}, {"virtual_parents", c.virtual_parents}};
      if (c.descriptor) j["descriptor"] = text(*c.descriptor);
      nlohmann::json vftables = nlohmann::json::array();
      for (const analysis::ClassVftable& v : c.vftables) {
        nlohmann::json slots = nlohmann::json::array();
        for (const auto& s : v.slots) slots.push_back(s ? nlohmann::json(text(*s)) : nlohmann::json(nullptr));
        vftables.push_back({{"address", text(v.address)}, {"structure", v.structure}, {"slots", slots}});
      }
      j["vftables"] = vftables;
      nlohmann::json roles = nlohmann::json::array();
      for (const analysis::ClassRole& r : c.roles) {
        nlohmann::json role = {{"function", text(r.function)}, {"role", r.role}, {"step", r.step}, {"reason", r.reason}};
        if (!r.variant.empty()) role["variant"] = r.variant;
        roles.push_back(std::move(role));
      }
      j["roles"] = roles;
      std::printf("%s\n", j.dump().c_str());
    }
    return 0;
  }
  const auto started = std::chrono::steady_clock::now();
  analysis::Monitor monitor;
  if (args.recover_classes) {
    analysis::ClassRecoveryOptions options;
    const auto off = [&](std::string_view name) { return std::ranges::find(args.class_off, name) != args.class_off.end(); };
    options.fixup = !off("fixup");
    options.data_members = !off("members");
    options.commit_signatures = !off("signatures");
    options.thiscalls = !off("thiscalls");
    options.bookmarks = !off("bookmarks");
    options.short_template_names = !off("short-template-names");
    options.virtual_inheritance = !off("virtual-inheritance");
    options.library_bases = !off("library-bases");
    if (!args.class_hierarchy.empty()) {
      options.scope = analysis::ClassScope::Hierarchy;
      for (const program::Symbol& s : model.symbols().all()) {
        if (s.type == model.symbols().class_type && model.symbols().path(s) == args.class_hierarchy) options.hierarchy_of = s.id;
      }
      if (options.hierarchy_of == 0) return report(Error{Errc::NotFound, "no class " + args.class_hierarchy});
    }
    if (const char* trace = std::getenv("GERYON_CLASS_TRACE")) options.trace_file = trace;
    auto recovered = analysis::recover_classes(manager, options);
    if (!recovered) return report(recovered.error());
    for (const std::string& w : recovered->warnings) std::fprintf(stderr, "%s\n", w.c_str());
    std::printf("%zu classes recovered\n", recovered->classes.size());
  } else if (args.load_pdb) {
    // LoadPdbTask: the file, else the search's first exact match.
    std::filesystem::path pdb = *args.load_pdb;
    if (args.load_pdb->empty()) {
      const auto found = analysis::find_pdb_files(**program, pdb_storage, pdb_search, untrusted, args.ignore_age, args.ignore_guid, false);
      const analysis::PdbFound* first = analysis::first_loadable(found, args.ignore_age, args.ignore_guid);
      if (first == nullptr) return report(Error{Errc::NotFound, "no PDB found for " + args.program + " (--list-pdbs says what the search finds)"});
      pdb = first->file;
    }
    analysis::PdbLoadOptions options;
    options.control = args.pdb_control == "types" ? analysis::PdbControl::DataTypesOnly : args.pdb_control == "publics" ? analysis::PdbControl::PublicSymbolsOnly : analysis::PdbControl::All;
    options.record = args.pdb_record;
    auto loaded = analysis::load_pdb(manager, pdb, options);
    if (!loaded) return report(loaded.error());
    if (!*loaded) {
      for (const std::string& message : manager.messages()) std::fprintf(stderr, "%s\n", message.c_str());
      return report(Error{Errc::Parse, "the PDB couldn't be applied: " + pdb.string()});
    }
    std::printf("loading %s\n", pdb.c_str());
    if (auto r = manager.run(monitor, true); !r) return report(r.error());
  } else if (!args.one_shot.empty()) {
    // AnalysisManager.scheduleOneTimeAnalysis over memory: the analyzer alone, whether it's on or
    // not, and what it changes analyzed by those that are.
    const analysis::Analyzer* analyzer = manager.analyzer(args.one_shot);
    if (analyzer == nullptr) return report(Error{Errc::InvalidArgument, "no analyzer is called " + args.one_shot});
    manager.schedule_one_time(analyzer, model.memory());
    if (auto r = manager.run(monitor); !r) return report(r.error());
  } else {
    manager.re_analyze_all();
    if (auto r = manager.run(monitor); !r) return report(r.error());
    // GhidraProgramUtilities.markProgramAnalyzed.
    constexpr int kBoolean = 4;
    if (auto r = manager.step("Mark Analyzed", [&]() -> Result<void> { return (*editor)->set_option("Program Information", "Analyzed", kBoolean, "true"); }); !r) return report(r.error());
  }
  const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
  for (const std::string& message : manager.messages()) std::fprintf(stderr, "%s\n", message.c_str());
  const std::vector<edit::Overwritten> overwritten = manager.take_overwritten();
  if (!overwritten.empty()) std::printf("%zu values replaced or kept by the overwrite policy\n", overwritten.size());
  for (const auto& [task, time] : manager.times()) std::printf("%10.1f ms  %s\n", time, task.c_str());
  std::printf("%10.1f ms  in all\n", ms);
  if (args.save) {
    const db::SaveOptions save{.backup_dir = (*project)->backup_dir(*file), .backups_kept = 0};
    if (auto r = (*editor)->save(save); !r) return report(r.error());
    if (auto r = edit::append_overwritten((*project)->overwritten_file(*file), overwritten); !r) return report(r.error());
  }
  return 0;
}

}  // namespace geryon::cli
