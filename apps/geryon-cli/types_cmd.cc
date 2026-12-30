#include "types_cmd.hh"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>

#include "db_cmd.hh"
#include "dump_cmd.hh"
#include "geryon/base/file.hh"
#include "geryon/edit/c_header.hh"
#include "geryon/base/json_line.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/cparse/parse_front.hh"
#include "geryon/cparse/parse_job.hh"
#include "geryon/cparse/parser_profiles.hh"
#include "geryon/cparse/standard.hh"
#include "geryon/db/database.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/store.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/layout.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/type_dump.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

/// A project (its .gpr) rather than a .gdt.
bool is_project(const std::filesystem::path& p) { return p.extension() == ".gpr"; }

/// A project's file, opened for writing (and checked writable) or only to read.
struct ProjectFile {
  std::unique_ptr<project::Project> project;
  project::FileEntry file;
};

Result<ProjectFile> project_file(const std::filesystem::path& gpr, const std::string& path, bool write, std::string_view content = "Archive") {
  if (path.empty()) return fail(Errc::InvalidArgument, "with a project, the archive's path in it (/folder/name)");
  auto locator = project::Locator::from_path(gpr.string());
  if (!locator) return std::unexpected(locator.error());
  auto opened = write ? project::Project::open_for_write(*locator) : project::Project::open(*locator);
  if (!opened) return std::unexpected(opened.error());
  const auto [folder, name] = project::split_path(path);
  auto files = (*opened)->files(folder);
  if (!files) return std::unexpected(files.error());
  for (const project::FileEntry& f : *files) {
    if (f.name != name) continue;
    if (f.item.content_type != content) {
      return fail(Errc::InvalidArgument, path + (content == "Archive" ? " isn't a data type archive (" : " isn't a program (") + f.item.content_type + ")");
    }
    if (write) {
      if (auto why = (*opened)->why_read_only(f)) return fail(Errc::PermissionDenied, path + " can't be changed: " + *why);
    }
    return ProjectFile{std::move(*opened), f};
  }
  return fail(Errc::NotFound, "no file " + path);
}

int create(const settings::Store& store, const compat::Profile& profile, const std::filesystem::path& file, const TypesArgs& args) {
  const bool project = is_project(file);
  if (!project && file.extension() != ".gdt") return report(Error{Errc::InvalidArgument, "an archive's name ends .gdt, or it goes in a project (.gpr)"});
  if (!project && std::filesystem::exists(file)) return report(Error{Errc::InvalidArgument, file.string() + " already exists"});
  if (project && args.paths.size() < 2) return report(Error{Errc::InvalidArgument, "with a project, the new archive's path in it (/folder/name)"});
  if (args.language.empty() != args.compiler.empty()) return report(Error{Errc::InvalidArgument, "--language and --compiler go together"});
  std::optional<edit::ArchiveArchitecture> architecture;
  if (!args.language.empty()) {
    // The language's version, from the install it's defined in.
    auto install = ghidra_env::discover(store);
    if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
    auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
    if (!languages) return report(languages.error());
    const lang::LanguageDescription* d = languages->find(args.language);
    if (d == nullptr) return report(Error{Errc::NotFound, "no language " + args.language});
    if (std::ranges::none_of(d->compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == args.compiler; })) {
      return report(Error{Errc::NotFound, args.language + " has no compiler spec " + args.compiler});
    }
    architecture = edit::ArchiveArchitecture{args.language, d->version, args.compiler};
  }
  const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  if (project) {
    // new DataTypeArchiveDB(folder, name): the project file made, then its first version saved.
    auto locator = project::Locator::from_path(file.string());
    if (!locator) return report(locator.error());
    auto opened = project::Project::open_for_write(*locator);
    if (!opened) return report(opened.error());
    const auto [folder, name] = project::split_path(args.paths[1]);
    auto made = edit::create_project_archive_database(architecture, profile, now);
    if (!made) return report(made.error());
    auto entry = (*opened)->create_database_file(folder, name, "Archive");
    if (!entry) return report(entry.error());
    auto editor = edit::Editor::open_archive(*made, name, edit::ArchiveKind::Project, profile, db::store_options(store), entry->item.data_dir);
    if (!editor) return report(editor.error());
    if (auto r = (*editor)->save({}); !r) return report(r.error());
    return 0;
  }
  auto made = edit::create_file_archive_database(architecture, profile, now);
  if (!made) return report(made.error());
  auto writer = db::Writer::open(*made);
  if (!writer) return report(writer.error());
  if (auto r = edit::save_file_archive(**writer, file); !r) return report(r.error());
  return 0;
}

/// An archive_architecture's language version, from the install's .ldefs, read into `registry`
/// when first asked.
std::function<std::optional<changeset::LanguageInfo>(const std::string&)> language_infos(const settings::Store& store,
                                                                                         std::optional<lang::LanguageRegistry>& registry) {
  return [&store, &registry](const std::string& language) -> std::optional<changeset::LanguageInfo> {
    if (!registry) {
      auto install = ghidra_env::discover(store);
      if (!install.selected) return std::nullopt;
      auto scanned = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
      if (!scanned) return std::nullopt;
      registry.emplace(std::move(*scanned));
    }
    const lang::LanguageDescription* d = registry->find(language);
    if (d == nullptr) return std::nullopt;
    // The default space's size: the language's, or what a truncate_space makes the RAM space.
    const auto truncated = d->truncated_spaces.find("ram");
    return changeset::LanguageInfo{d->version, d->processor, truncated != d->truncated_spaces.end() ? truncated->second * 8 : d->size};
  };
}

int apply(const settings::Store& store, const compat::Profile& profile, const std::filesystem::path& file, const TypesArgs& args) {
  const bool project = is_project(file);
  if (!project && args.output.empty()) return report(Error{Errc::InvalidArgument, "apply writes the archive to -o (it may be the one read)"});
  auto text = read_text_file(args.changes);
  if (!text) return report(text.error());
  auto changes = changeset::from_json(*text);
  if (!changes) return report(changes.error());
  std::unique_ptr<edit::Editor> editor;
  std::optional<ProjectFile> held;
  std::unique_ptr<db::Database> database;
  if (project) {
    // A project archive: its next version saved in place.
    auto found = project_file(file, args.in, true);
    if (!found) return report(found.error());
    held = std::move(*found);
    auto d = db::Database::open(held->file.item.data_dir, db::unpack_options(store));
    if (!d) return report(d.error());
    database = std::move(*d);
    const db::WriteGate gate = db::write_gate(*database, profile);
    if (gate.verdict != db::WriteGate::Verdict::Writable) return report(Error{Errc::PermissionDenied, args.in + " can't be changed: " + gate.reason});
    auto opened = edit::Editor::open_archive(database->store(), held->file.name, edit::ArchiveKind::Project, profile, db::store_options(store),
                                             held->file.item.data_dir);
    if (!opened) return report(opened.error());
    editor = std::move(*opened);
  } else {
    auto unpacked = db::unpack(file, db::unpack_options(store));
    if (!unpacked) return report(unpacked.error());
    auto opened_store = db::Store::open(std::move(*unpacked));
    if (!opened_store) return report(opened_store.error());
    auto opened = edit::Editor::open_archive(*opened_store, file.stem().string(), edit::ArchiveKind::File, profile);
    if (!opened) return report(opened.error());
    editor = std::move(*opened);
  }
  changeset::ApplyOptions options;
  options.steps = args.each ? changeset::ApplyOptions::Steps::Each : changeset::ApplyOptions::Steps::One;
  options.keep_going = args.keep_going;
  // A step each: change times a millisecond apart at least, as OracleTypes.java spaces its items,
  // so sync states (which compare them) don't hang on two items landing in the same one.
  if (args.each) options.spacing = std::chrono::milliseconds(2);
  // A program to capture functions from, read as it's stored.
  std::optional<lang::LanguageRegistry> languages;
  std::unique_ptr<program::Program> source_program;
  std::unique_ptr<listing::ListingModel> source_model;
  if (!args.from_program.empty()) {
    DumpArgs where_args;
    where_args.target = args.from_program[0];
    if (args.from_program.size() > 1) where_args.program = args.from_program[1];
    auto where = locate_program(where_args);
    if (!where) return report(where.error());
    auto database = db::Database::open(where->first, db::unpack_options(store));
    if (!database) return report(database.error());
    auto install = ghidra_env::discover(store);
    if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
    auto scanned = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
    if (!scanned) return report(scanned.error());
    languages.emplace(std::move(*scanned));
    auto opened = program::Program::open(std::move(*database), where->second, *languages, profile);
    if (!opened) return report(opened.error());
    source_program = std::move(*opened);
    auto model = listing::ListingModel::open(*source_program, listing::ListingModel::default_config(*source_program));
    if (!model) return report(model.error());
    source_model = std::move(*model);
    const std::string given = args.from_program.back();
    options.program_sources = [&, given](const std::string& name) -> listing::ListingModel* {
      return name == given || name == source_program->name() ? source_model.get() : nullptr;
    };
  }
  std::optional<lang::LanguageRegistry> version_languages;
  options.language_info = language_infos(store, version_languages);
  auto applied = changeset::apply_to_archive(*editor, *changes, options);
  if (!applied) return report(applied.error());
  for (const changeset::Failure& f : applied->failures) {
    std::fprintf(stderr, "%s: %s\n", changeset::item_label(changes->items[f.index], f.index).c_str(), f.error.message.c_str());
  }
  if (!args.report.empty()) {
    // The type edit check's comparison with Ghidra's (OracleTypes' applied lines).
    std::FILE* out = std::fopen(args.report.c_str(), "wb");
    if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.report});
    std::map<std::size_t, const Error*> failed;
    for (const changeset::Failure& f : applied->failures) failed[f.index] = &f.error;
    for (std::size_t i = 0; i < changes->items.size(); ++i) {
      JsonLine l(out);
      l.raw("{").key("i").num(static_cast<std::int64_t>(i)).key("ok").boolean(!failed.contains(i));
      if (failed.contains(i)) l.key("error").str(failed[i]->message);
      l.raw("}").end();
    }
    std::fclose(out);
  }
  if (project) {
    if (auto r = editor->save({}); !r) return report(r.error());
  } else if (auto r = edit::save_file_archive(editor->writer(), args.output); !r) {
    return report(r.error());
  }
  std::fprintf(stderr, "%zu of %zu applied\n", applied->applied, changes->items.size());
  return applied->failures.empty() ? 0 : 1;
}

/// The Ghidra install's version of a language, for an archive's architecture.
Result<edit::ArchiveArchitecture> architecture_of(const settings::Store& store, const std::string& language, const std::string& compiler) {
  auto install = ghidra_env::discover(store);
  if (!install.selected) return std::unexpected(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return std::unexpected(languages.error());
  const lang::LanguageDescription* d = languages->find(language);
  if (d == nullptr) return fail(Errc::NotFound, "no language " + language);
  if (std::ranges::none_of(d->compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == compiler; })) {
    return fail(Errc::NotFound, language + " has no compiler spec " + compiler);
  }
  return edit::ArchiveArchitecture{language, d->version, compiler};
}

/// What a parse ended with, as the C parser's oracle writes it (OracleTypes' messages.json).
struct ParseResult {
  bool ok = false;
  std::optional<std::string> cpp, c, error;
  std::size_t count = 0;
  /// The standards mode's.
  std::optional<cparse::ParseOutcome> standard;
};

Result<void> write_parse_result(const std::string& file, const ParseResult& r) {
  std::FILE* out = std::fopen(file.c_str(), "wb");
  if (out == nullptr) return fail(Errc::Io, "can't write " + file);
  {
    JsonLine l(out);
    l.raw("{").key("ok").boolean(r.ok);
    if (r.cpp) l.key("cpp").str(*r.cpp);
    if (r.c) l.key("c").str(*r.c);
    if (r.error) l.key("error").str(*r.error);
    if (r.standard) {
      const cparse::ParseOutcome& o = *r.standard;
      l.key("mode").str("standard").key("predefined").str(o.predefined);
      l.key("errors").num(o.errors).key("warnings").num(o.warnings).key("skipped").num(o.skipped).key("applied").boolean(o.applied);
      const auto list = [&](const char* name, const std::vector<std::string>& items) {
        l.key(name).raw("[");
        for (std::size_t i = 0; i < items.size(); ++i) {
          if (i != 0) l.raw(",");
          l.str(items[i]);
        }
        l.raw("]");
      };
      list("laid_out", o.laid_out);
      list("differ", o.differ);
      list("problems", o.problems);
    }
    l.key("count").num(static_cast<std::int64_t>(r.count)).raw("}").end();
  }
  std::fclose(out);
  return {};
}

/// CParserTask's parse to a file: the archive made as createFileArchive makes it, the headers
/// parsed into it (CParserUtils.parseHeaderFiles), and the archive saved unless the parse threw or
/// left it without a type.
int parse_into_archive(const settings::Store& store, const TypesArgs& args, const cparse::ParseJob& job) {
  const std::filesystem::path archive = args.paths.at(0);
  if (archive.extension() != ".gdt") return report(Error{Errc::InvalidArgument, "an archive's name ends .gdt"});
  if (std::filesystem::exists(archive)) return report(Error{Errc::InvalidArgument, archive.string() + " already exists"});
  ParseResult result;
  const auto finish = [&](int code) {
    if (!args.result.empty()) {
      if (auto w = write_parse_result(args.result, result); !w) return report(w.error());
    }
    return code;
  };
  const cparse::ParserProfile& prof = job.profile;
  const std::string language = !args.language.empty() ? args.language : args.no_architecture ? std::string() : prof.language.value_or("");
  const std::string compiler = !args.compiler.empty() ? args.compiler : args.no_architecture ? std::string() : prof.compiler.value_or("");
  if (language.empty() != compiler.empty()) {
    // createFileArchive's IllegalArgumentException.
    result.error = std::string("java.lang.IllegalArgumentException: ") +
                   (language.empty() ? "compilerSpecId specified without languageId" : "languageId specified without compilerSpecId");
    std::fprintf(stderr, "error: %s\n", result.error->c_str());
    return finish(1);
  }
  const compat::Profile* profile = choose_profile(store, args.profile);
  if (profile == nullptr) {
    std::fprintf(stderr, "error: no compatibility profile for Ghidra %s\n", args.profile.c_str());
    return 2;
  }
  std::optional<edit::ArchiveArchitecture> architecture;
  if (!language.empty()) {
    auto a = architecture_of(store, language, compiler);
    if (!a) return report(a.error());
    architecture = std::move(*a);
  }
  const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  auto made = edit::create_file_archive_database(architecture, *profile, now);
  if (!made) return report(made.error());
  const std::string name = archive.stem().string();
  auto editor = edit::Editor::open_archive(*made, name, edit::ArchiveKind::File, *profile);
  if (!editor) return report(editor.error());
  auto parsed = cparse::parse_into(**editor, job, name);
  if (!parsed) return report(parsed.error());
  if (auto w = write_file_atomic(args.paths.at(0) + "_CParser.out", parsed->output); !w) return report(w.error());
  if (!args.messages.empty()) {
    // Ghidra's mode's preprocessor messages (getParseMessages); the standards mode's own, a compiler's.
    const std::string& messages = job.mode == cparse::ParseMode::Standard ? parsed->c_messages : parsed->cpp_messages;
    if (auto w = write_file_atomic(args.messages, messages); !w) return report(w.error());
  }
  if (parsed->thrown) {
    result.error = parsed->thrown;
    std::fprintf(stderr, "%s\n", parsed->thrown->c_str());
    return finish(1);
  }
  result.ok = parsed->ok;
  result.cpp = parsed->cpp_messages;
  result.c = parsed->c_messages;
  result.count = parsed->count;
  if (job.mode == cparse::ParseMode::Standard) {
    // The compiler-style messages and what was laid out as the compiler does, unless --messages
    // takes them.
    if (args.messages.empty()) std::fputs(parsed->c_messages.c_str(), stderr);
    for (const std::string& s : parsed->laid_out) std::fprintf(stderr, "laid out as the compiler does: %s\n", s.c_str());
    for (const std::string& s : parsed->differ) std::fprintf(stderr, "Ghidra's layout differs from the compiler's: %s\n", s.c_str());
    for (const std::string& s : parsed->problems) std::fprintf(stderr, "not made: %s\n", s.c_str());
    std::fprintf(stderr, "%d errors, %d warnings, %d declarations skipped%s (predefined: %s)\n", parsed->errors, parsed->warnings, parsed->skipped,
                 parsed->applied ? "" : ", nothing applied", parsed->predefined.c_str());
    result.standard = *parsed;
  }
  if (result.count != 0) {
    if (auto w = edit::save_file_archive((*editor)->writer(), archive); !w) return report(w.error());
  }
  std::fprintf(stderr, "%zu types%s\n", result.count, result.count != 0 ? "" : " (no archive written)");
  return finish(result.ok ? 0 : 1);
}

int parse(const settings::Store& store, const TypesArgs& args) {
  cparse::ParseJob job;
  for (const auto& m : args.map) {
    auto map = cparse::path_map(m);
    if (!map) {
      std::fprintf(stderr, "error: --map takes FROM=TO: %s\n", m.c_str());
      return 2;
    }
    job.maps.push_back(std::move(*map));
  }
  if (!args.prf.empty()) {
    auto p = cparse::load_profile(args.prf);
    if (!p) return report(p.error());
    job.profile = std::move(*p);
  }
  // A shipped profile in Ghidra's mode, the rest in the standards mode, unless --mode says.
  job.mode = cparse::profile_file_mode(args.prf.empty() ? std::nullopt : std::optional(std::filesystem::path(args.prf)));
  if (!args.mode.empty()) {
    const auto mode = cparse::mode_named(args.mode);
    if (!mode) {
      std::fprintf(stderr, "error: --mode is standard or ghidra: %s\n", args.mode.c_str());
      return 2;
    }
    job.mode = *mode;
  }
  job.more_files = args.files;
  job.more_include_paths = args.includes;
  job.more_options = args.options;
  job.standard.predefined = args.predefined;
  job.standard.error_limit = args.error_limit;
  job.standard.sizes = args.sizes;
  job.standard.compiler_layouts = !args.ghidra_layouts;
  job.standard.apply_with_errors = !args.nothing_if_errors;
  job.standard.categories_by_header = !args.no_categories;
  job.standard.functions_category = !args.no_functions_category;
  job.standard.defines = !args.no_defines;
  job.standard.name_function_objects = !args.func_n_objects;
  job.standard.rename_typedef_enums = args.rename_typedef_enums;
  job.standard.includes_case = args.includes_case;
  job.working_dir = args.cwd.empty() ? std::filesystem::current_path() : std::filesystem::absolute(args.cwd);
  if (args.syntax_only) {
    if (job.mode != cparse::ParseMode::Standard) {
      std::fprintf(stderr, "error: --syntax-only is the standards mode's (--mode standard)\n");
      return 2;
    }
    cparse::StandardOptions options;
    options.predefined = args.predefined;
    options.language = args.language;
    options.compiler = args.compiler;
    options.error_limit = args.error_limit;
    options.includes_case = args.includes_case;
    auto checked = cparse::standard_check(job, options);
    if (!checked) return report(checked.error());
    if (!args.messages.empty()) {
      if (auto w = write_file_atomic(args.messages, checked->messages); !w) return report(w.error());
    } else {
      std::fputs(checked->messages.c_str(), stderr);
    }
    std::string declared;
    for (const auto& [kind, n] : checked->declared) declared += (declared.empty() ? "" : ", ") + std::to_string(n) + " " + kind;
    std::fprintf(stderr, "%d errors, %d warnings, %d declarations skipped, %d Objective-C blocks skipped (predefined: %s)\ndeclared: %s\n",
                 checked->errors, checked->warnings, checked->skipped, checked->objc_skipped, checked->predefined.c_str(),
                 declared.empty() ? "nothing" : declared.c_str());
    return checked->errors == 0 ? 0 : 1;
  }
  if (args.preprocess_only && job.mode == cparse::ParseMode::Standard) {
    // The standards mode's preprocessor: its output with line markers, its messages a compiler's.
    cparse::StandardOptions options;
    options.predefined = args.predefined;
    options.language = args.language;
    options.compiler = args.compiler;
    options.error_limit = args.error_limit;
    options.includes_case = args.includes_case;
    auto pre = cparse::standard_preprocess(job, options);
    if (!pre) return report(pre.error());
    if (auto w = write_file_atomic(args.paths.at(0) + "_CParser.out", pre->output); !w) return report(w.error());
    if (!args.messages.empty()) {
      if (auto w = write_file_atomic(args.messages, pre->messages); !w) return report(w.error());
    } else {
      std::fputs(pre->messages.c_str(), stderr);
    }
    std::fprintf(stderr, "%d errors, %d warnings (predefined: %s)\n", pre->errors, pre->warnings, pre->predefined.c_str());
    return pre->errors == 0 ? 0 : 1;
  }
  if (!args.preprocess_only) return parse_into_archive(store, args, job);
  const cparse::ResolvedJob resolved = cparse::resolve(job);
  auto pre = cparse::preprocess_files(resolved.files, resolved.include_paths, cparse::parse_options(resolved.options), job.working_dir);
  if (!pre) return report(pre.error());
  const std::string out_file = args.paths.at(0) + "_CParser.out";
  if (auto w = write_file_atomic(out_file, pre->output); !w) return report(w.error());
  if (!args.messages.empty()) {
    if (auto w = write_file_atomic(args.messages, pre->messages); !w) return report(w.error());
  } else {
    std::fputs(pre->messages.c_str(), stderr);
  }
  if (!pre->succeeded) {
    std::fprintf(stderr, "preprocessing failed: %s\n", pre->failure.c_str());
    return 1;
  }
  std::fprintf(stderr, "%zu define equates\n", pre->equates.size());
  return 0;
}

int export_c(const settings::Store& store, const compat::Profile& profile, const TypesArgs& args) {
  // Export C Header: the archive's types in the tree's order, laid out as a program of
  // that language and compiler lays them out, else as the archive does.
  if (args.paths.size() != 1) return report(Error{Errc::InvalidArgument, "export-c takes one archive"});
  if (args.output.empty()) return report(Error{Errc::InvalidArgument, "export-c writes to -o"});
  const std::filesystem::path file = args.paths[0];
  auto unpacked = db::unpack(file, db::unpack_options(store));
  if (!unpacked) return report(unpacked.error());
  auto opened_store = db::Store::open(std::move(*unpacked));
  if (!opened_store) return report(opened_store.error());
  auto opened = edit::Editor::open_archive(*opened_store, file.stem().string(), edit::ArchiveKind::File, profile);
  if (!opened) return report(opened.error());
  edit::Editor& source = **opened;
  std::unique_ptr<edit::Editor> program;
  std::shared_ptr<db::Store> program_store;
  if (!args.language.empty()) {
    auto architecture = architecture_of(store, args.language, args.compiler);
    if (!architecture) return report(architecture.error());
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    auto made = edit::create_file_archive_database(*architecture, profile, now);
    if (!made) return report(made.error());
    program_store = *made;
    auto e = edit::Editor::open_archive(program_store, "program", edit::ArchiveKind::Program, profile);
    if (!e) return report(e.error());
    program = std::move(*e);
  }
  // The program's built-ins, for the preamble.
  if (program != nullptr && !args.builtins.empty()) {
    std::string lines;
    std::size_t start = 0;
    while (start <= args.builtins.size()) {
      const std::size_t comma = std::min(args.builtins.find(',', start), args.builtins.size());
      const std::string name = args.builtins.substr(start, comma - start);
      if (!name.empty()) lines += R"({"op": "type_resolve", "type": ")" + name + "\"}\n";
      start = comma + 1;
    }
    auto changes = changeset::from_json(lines);
    if (!changes) return report(changes.error());
    auto applied = changeset::apply_to_archive(*program, *changes, {});
    if (!applied) return report(applied.error());
  }
  // Each type cloned into the program's data organization as DataTypeWriter clones it.
  std::map<std::int64_t, edit::DataTypePtr> from_source;
  edit::CHeaderOptions options;
  options.compilable = args.compilable;
  options.reserved_prefix = args.reserved_prefix;
  options.guard = std::filesystem::path(args.output).filename().string();
  options.other_manager = program != nullptr;
  auto text = edit::write_c_header(program != nullptr ? *program : source, [&]() -> Result<std::vector<edit::DataTypePtr>> {
    std::vector<edit::DataTypePtr> out;
    for (const std::int64_t id : edit::tree_order(source.types())) {
      auto t = edit::archive_type(source.types(), id, from_source);
      if (!t) return std::unexpected(t.error());
      out.push_back(*t);
    }
    return out;
  }, options);
  edit::release_archive_types(from_source);
  if (!text) return report(text.error());
  if (auto w = write_file_atomic(args.output, *text); !w) return report(w.error());
  return 0;
}

}  // namespace

int export_isf(const settings::Store& store, const compat::Profile& profile, const TypesArgs& args) {
  // Export Data Types (ISF): a program's types as IsfDataTypeWriter writes them,
  // with its metadata and symbols. The program is read; nothing is saved.
  if (args.paths.empty() || args.output.empty()) return report(Error{Errc::InvalidArgument, "export-isf takes a program (a project and its path in it) and -o"});
  const std::filesystem::path file = args.paths[0];
  if (!is_project(file)) return report(Error{Errc::InvalidArgument, "export-isf takes a project's program: the .gpr and the program's path"});
  auto found = project_file(file, args.paths.size() > 1 ? args.paths[1] : std::string(), false, "Program");
  if (!found) return report(found.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto database = db::Database::open(found->file.item.data_dir, db::unpack_options(store));
  if (!database) return report(database.error());
  auto program = program::Program::open(std::move(*database), found->file.name, *languages, profile);
  if (!program) return report(program.error());
  auto editor = edit::Editor::open(**program, found->file.item.data_dir, db::store_options(store));
  if (!editor) return report(editor.error());
  auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  if (!model) return report(model.error());
  std::map<std::int64_t, edit::DataTypePtr> made;
  edit::IsfOptions options;
  options.symbols = args.isf_symbols;
  options.dynamic_name = [&](const program::Address& a) -> std::optional<std::string> {
    if (!(*model)->has_dynamic_symbol(a)) return std::nullopt;
    return (*model)->dynamic_name(a);
  };
  auto text = edit::write_isf(**editor, [&]() -> Result<std::vector<edit::DataTypePtr>> {
    std::vector<edit::DataTypePtr> out;
    const program::DataTypeManager& types = (*editor)->types();
    for (const std::string& path : args.isf_types) {
      const program::DataTypeRecord* r = types.listed_named(path);
      if (r == nullptr) return fail(Errc::NotFound, "the program has no type " + path);
      auto t = edit::archive_type(types, r->id, made);
      if (!t) return std::unexpected(t.error());
      out.push_back(*t);
    }
    return out;
  }, options);
  edit::release_archive_types(made);
  if (!text) return report(text.error());
  if (auto w = write_file_atomic(args.output, *text); !w) return report(w.error());
  return 0;
}

int run_types(const settings::Store& store, const TypesArgs& args) {
  if (args.action == "parse") return parse(store, args);
  const compat::Profile* profile = choose_profile(store, args.profile);
  if (profile == nullptr) {
    std::fprintf(stderr, "error: no compatibility profile for Ghidra %s\n", args.profile.c_str());
    return 2;
  }
  if (args.action == "apply") return apply(store, *profile, args.archive, args);
  if (args.action == "export-c") return export_c(store, *profile, args);
  if (args.action == "export-isf") return export_isf(store, *profile, args);
  const std::filesystem::path file = args.paths.at(0);
  if (args.action == "new") return create(store, *profile, file, args);
  if (args.action != "dump") return 2;
  // FileDataTypeManager names an archive by its file, without the extension; ProjectDataTypeManager
  // by its project file's name.
  std::filesystem::path where = file;
  std::string name = file.stem().string();
  if (is_project(file)) {
    auto found = project_file(file, args.paths.size() > 1 ? args.paths[1] : std::string(), false);
    if (!found) return report(found.error());
    where = found->file.item.data_dir;
    name = found->file.name;
  }
  auto d = db::Database::open(where, db::unpack_options(store));
  if (!d) {
    std::fprintf(stderr, "error: %s\n", d.error().to_string().c_str());
    return 1;
  }
  auto types = program::DataTypeManager::open_archive(**d, *profile, name);
  if (!types) {
    std::fprintf(stderr, "error: %s\n", types.error().to_string().c_str());
    return 1;
  }
  std::FILE* out = stdout;
  if (!args.output.empty()) {
    out = std::fopen(args.output.c_str(), "wb");
    if (out == nullptr) {
      std::perror(args.output.c_str());
      return 1;
    }
  }
  program::dump_type_records(*types, out);
  if (out != stdout) std::fclose(out);
  return 0;
}

}  // namespace geryon::cli
