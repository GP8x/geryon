#include "import_cmd.hh"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/layout.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer.hh"
#include "geryon/importer/packed.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/loaders/container.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/program/program.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

/// HeadlessAnalyzer's "Save failed for": what an import couldn't save, the rest saved;
/// false when there was any, for a non-zero exit.
bool report_unsaved(const importer::ImportResult& result) {
  for (const auto& [path, why] : result.unsaved) std::fprintf(stderr, "error: save failed for %s: %s\n", path.c_str(), why.c_str());
  return result.unsaved.empty();
}

/// What importing a file did, or its error; false for an error. An import that failed at its
/// save shows what its load said first, as analyzeHeadless does.
bool report_one(const std::string& source, const Result<importer::ImportResult>& result, const std::string& log_text) {
  if (!result) {
    std::istringstream lines(log_text);
    for (std::string line; std::getline(lines, line);) std::printf("  %s\n", line.c_str());
    std::fprintf(stderr, "error: %s: %s\n", source.c_str(), result.error().to_string().c_str());
    return false;
  }
  for (const importer::ImportedProgram& p : result->programs) {
    std::printf("imported %s as %s (%s, %s) with %s\n", source.c_str(), p.path.c_str(), p.language.c_str(), p.compiler_spec.c_str(), result->loader.c_str());
  }
  for (const std::string& path : result->replaced) std::printf("replaced %s\n", path.c_str());
  for (const auto& [from, to] : result->renamed) std::printf("saved %s as %s: the name was taken\n", from.c_str(), to.c_str());
  for (const std::string& line : result->log) std::printf("  %s\n", line.c_str());
  return report_unsaved(*result);
}

/// Each import's MessageLog, a JSON line each: where from, into what, whether it was imported,
/// and the log as Java's toString gives it (which one that failed at its save still has).
class LogFile {
 public:
  explicit LogFile(const std::string& path) {
    if (!path.empty()) out_ = std::make_unique<std::ofstream>(path, std::ios::binary | std::ios::trunc);
  }
  void write(const std::string& source, const std::string& into, const Result<importer::ImportResult>& result, const std::string& text,
             const std::vector<std::string>* offered = nullptr) {
    if (!out_) return;
    nlohmann::json line = {{"source", source}, {"ok", result.has_value()}, {"text", text}};
    if (!into.empty()) line["into"] = into;
    if (offered != nullptr) line["offered"] = *offered;
    if (result) line["loader"] = result->loader;
    if (!result) line["error"] = result.error().message;
    *out_ << line.dump() << '\n';
  }

 private:
  std::unique_ptr<std::ofstream> out_;
};

/// Load Libraries: the libraries of the project's program at `libraries_for` loaded and saved,
/// and the program linked to them and saved; or with --preview, how each would be found.
int load_libraries(const settings::Store& store, const ImportArgs& args, const importer::Importer& importer, const lang::LanguageRegistry& languages,
                   const compat::Profile& profile, const std::function<void(importer::ImportRequest&, const std::string&)>& prepare) {
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return report(locator.error());
  auto project = project::Project::open_for_write(*locator);
  if (!project) return report(project.error());
  const auto entry = (*project)->real_file(args.libraries_for);
  if (!entry) return report(Error{Errc::NotFound, "no program " + args.libraries_for});
  if (auto why = (*project)->why_read_only(*entry)) return report(Error{Errc::PermissionDenied, args.libraries_for + " can't be changed: " + *why});
  auto database = db::Database::open(entry->item.data_dir, db::unpack_options(store));
  if (!database) return report(database.error());
  const db::WriteGate gate = db::write_gate(**database, profile);
  if (gate.verdict != db::WriteGate::Verdict::Writable) return report(Error{Errc::PermissionDenied, args.libraries_for + " can't be changed: " + gate.reason});
  auto program = program::Program::open(std::move(*database), entry->name, languages, profile);
  if (!program) return report(program.error());
  auto editor = edit::Editor::open(**program, entry->item.data_dir, db::store_options(store));
  if (!editor) return report(editor.error());
  auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  if (!model) return report(model.error());
  (*editor)->use_model(model->get());
  importer::ImportRequest request;
  prepare(request, std::string());
  // A library whose name the project has: refused, unless replaced or kept beside it.
  request.overwrite = args.overwrite;
  if (args.keep_both) request.on_conflict = importer::ImportRequest::OnConflict::KeepBoth;
  if (args.preview) {
    auto rows = importer.library_preview(**project, **program, **model, args.libraries_for, request);
    if (!rows) return report(rows.error());
    for (const importer::LibraryLookup& row : *rows) {
      std::printf("%-32s %-18s %s\n", row.name.c_str(), std::string(importer::library_state_name(row.state)).c_str(), row.where.c_str());
    }
    return 0;
  }
  std::string text;
  auto result = importer.load_libraries(**project, **editor, **program, **model, args.libraries_for, request, nullptr, &text);
  LogFile log(args.log);
  log.write(args.libraries_for, args.libraries_for, result, text, nullptr);
  if (!result) return report(result.error());
  for (const importer::ImportedProgram& made : result->programs) std::printf("loaded %s\n", made.path.c_str());
  for (const std::string& line : result->log) std::printf("  %s\n", line.c_str());
  const bool all_saved = report_unsaved(*result);
  // Ghidra leaves the open program to its user to save; here there's no user, so it's saved.
  const db::SaveOptions save{.backup_dir = (*project)->backup_dir(*entry), .backups_kept = static_cast<int>(store.get(db::keys::backups_kept))};
  if (auto r = (*editor)->save(save); !r) return report(r.error());
  return all_saved ? 0 : 1;
}

/// Add to Program: each file loaded in turn into the project's program at `into`, saved after.
int add_to_program(const settings::Store& store, const ImportArgs& args, const importer::Importer& importer, const lang::LanguageRegistry& languages,
                   const compat::Profile& profile, const std::function<void(importer::ImportRequest&, const std::string&)>& prepare) {
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return report(locator.error());
  auto project = project::Project::open_for_write(*locator);
  if (!project) return report(project.error());
  const auto [folder, name] = project::split_path(args.into);
  auto files = (*project)->files(folder);
  if (!files) return report(files.error());
  const project::FileEntry* file = nullptr;
  for (const project::FileEntry& f : *files) {
    if (f.name == name) file = &f;
  }
  if (file == nullptr) return report(Error{Errc::NotFound, "no program " + args.into});
  if (auto why = (*project)->why_read_only(*file)) return report(Error{Errc::PermissionDenied, args.into + " can't be changed: " + *why});
  auto database = db::Database::open(file->item.data_dir, db::unpack_options(store));
  if (!database) return report(database.error());
  const db::WriteGate gate = db::write_gate(**database, profile);
  if (gate.verdict != db::WriteGate::Verdict::Writable) return report(Error{Errc::PermissionDenied, args.into + " can't be changed: " + gate.reason});
  auto program = program::Program::open(std::move(*database), name, languages, profile);
  if (!program) return report(program.error());
  auto editor = edit::Editor::open(**program, file->item.data_dir, db::store_options(store));
  if (!editor) return report(editor.error());
  auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  if (!model) return report(model.error());
  (*editor)->use_model(model->get());
  LogFile log(args.log);
  int status = 0;
  bool added = false;
  for (const std::string& source : args.files) {
    importer::ImportRequest request;
    request.file = source;
    request.loader = args.loader;
    prepare(request, source);
    // What Add to Program offers for the file, in its order.
    std::vector<std::string> offered;
    for (const loaders::SupportedSpecs& s : importer.plan_into(source, **program).supported) offered.emplace_back(s.loader->name());
    std::string text;
    auto result = importer.import_into(**editor, **program, **model, request, nullptr, &text);
    log.write(source, args.into, result, text, &offered);
    if (!result) {
      std::fprintf(stderr, "error: %s: %s\n", source.c_str(), result.error().to_string().c_str());
      status = 1;
      continue;
    }
    added = true;
    std::printf("added %s to %s with %s\n", source.c_str(), args.into.c_str(), result->loader.c_str());
    for (const std::string& line : result->log) std::printf("  %s\n", line.c_str());
  }
  if (added) {
    const db::SaveOptions save{.backup_dir = (*project)->backup_dir(*file), .backups_kept = static_cast<int>(store.get(db::keys::backups_kept))};
    if (auto r = (*editor)->save(save); !r) return report(r.error());
  }
  return status;
}

}  // namespace

int run_import(const settings::Store& store, const ImportArgs& args) {
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  const compat::Profile* profile = install.selected->profile;
  if (profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for this Ghidra"});
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto opinions = lang::read_opinions(install.selected->root / "Ghidra");
  if (!opinions) return report(opinions.error());
  const lang::OpinionService service = lang::OpinionService::build(*opinions, *languages);
  const importer::Importer importer(*languages, service, *profile, db::store_options(store), install.selected->root);

  if (args.list_specs) {
    for (const std::string& file : args.files) {
      auto provider = loaders::ByteProvider::open(file);
      if (!provider) return report(provider.error());
      if (args.json) {
        // As OracleLoadSpecs.java writes Ghidra's.
        nlohmann::json loaders_json = nlohmann::json::array();
        for (const loaders::SupportedSpecs& s : loaders::supported_load_specs(*provider, importer.environment())) {
          nlohmann::json specs = nlohmann::json::array();
          for (const loaders::LoadSpec& spec : s.specs) {
            char base[24];
            std::snprintf(base, sizeof base, "%llx", static_cast<unsigned long long>(spec.image_base));
            specs.push_back({{"language", spec.language.empty() ? nlohmann::json() : nlohmann::json(spec.language)},
                             {"compiler", spec.compiler_spec.empty() ? nlohmann::json() : nlohmann::json(spec.compiler_spec)},
                             {"preferred", spec.preferred},
                             {"base", base}});
          }
          loaders_json.push_back({{"name", std::string(s.loader->name())}, {"specs", specs}});
        }
        std::printf("%s\n", nlohmann::json({{"file", file}, {"loaders", loaders_json}}).dump().c_str());
        continue;
      }
      std::printf("%s\n", file.c_str());
      for (const loaders::SupportedSpecs& s : loaders::supported_load_specs(*provider, importer.environment())) {
        std::printf("  %.*s: %zu load specs\n", static_cast<int>(s.loader->name().size()), s.loader->name().data(), s.specs.size());
        for (const loaders::LoadSpec& spec : s.specs) {
          if (!spec.preferred && s.specs.size() > 8) continue;
          std::printf("    %s %s%s base 0x%llx\n", spec.language.c_str(), spec.compiler_spec.c_str(), spec.preferred ? " (preferred)" : "",
                      static_cast<unsigned long long>(spec.image_base));
        }
      }
    }
    return 0;
  }

  // What every file's request takes from the arguments and the settings.
  const auto prepare = [&](importer::ImportRequest& request, const std::string&) {
    const auto release = install.selected->properties.find("application.release.name");
    importer::apply_settings(request, store, {}, install.selected->root, install.selected->version,
                             release != install.selected->properties.end() ? release->second : std::string());
    if (!args.library_search_paths.empty()) {
      // LibrarySearchPathManager.setLibraryPaths(arg.split(";")).
      std::vector<std::string> paths;
      for (std::size_t start = 0;;) {
        const std::size_t semi = args.library_search_paths.find(';', start);
        paths.push_back(args.library_search_paths.substr(start, semi == std::string::npos ? std::string::npos : semi - start));
        if (semi == std::string::npos) break;
        start = semi + 1;
      }
      while (!paths.empty() && paths.back().empty()) paths.pop_back();  // String.split drops them
      request.library_search_paths = std::move(paths);
    }
    for (const std::string& a : args.args) {
      const std::size_t eq = a.find('=');
      std::string arg = eq == std::string::npos ? a : a.substr(0, eq);
      if (!arg.starts_with("-")) arg = "-" + arg;
      request.loader_args.emplace_back(arg, eq == std::string::npos ? std::string() : a.substr(eq + 1));
    }
    for (const std::string& o : args.options) {
      const std::size_t eq = o.find('=');
      request.named_options.emplace_back(o.substr(0, eq), eq == std::string::npos ? std::string() : o.substr(eq + 1));
    }
  };
  if (!args.into.empty()) return add_to_program(store, args, importer, *languages, *profile, prepare);
  if (!args.libraries_for.empty()) return load_libraries(store, args, importer, *languages, *profile, prepare);
  if (args.files.empty()) return report(Error{Errc::InvalidArgument, "files: give the files to import"});

  // AnalyzeHeadless.parseOptions, before anything is imported: the files to import, the first by
  // its canonical path (getCanonicalFile) and the rest by their absolute ones (getAbsoluteFile),
  // as java.io.File writes a path (no doubled or trailing separator); each a file or directory
  // that's there, and named as checkValidFilename takes it (FilenameUtils.getName, after the last
  // '/' or '\'); then the loader, the language and its compiler spec (setLoader,
  // setLanguageAndCompiler). What fails ends the run.
  const auto as_java_file = [](std::string path) {
    std::string out;
    for (const char c : path) {
      if (c != '/' || !out.ends_with('/')) out.push_back(c);
    }
    while (out.size() > 1 && out.ends_with('/')) out.pop_back();
    return out;
  };
  std::vector<std::string> files_to_import;
  for (std::size_t i = 0; i < args.files.size(); ++i) {
    // A container's file, by its FSRL: located when it's imported.
    if (args.files[i].starts_with("file://")) {
      files_to_import.push_back(args.files[i]);
      continue;
    }
    std::error_code ec;
    // java.io.File takes an empty path for user.dir.
    std::filesystem::path path = args.files[i].empty() ? std::filesystem::current_path(ec) : std::filesystem::absolute(args.files[i], ec);
    if (i == 0) {
      if (auto canonical = std::filesystem::weakly_canonical(path, ec); !ec) path = canonical;
    }
    const std::string file = as_java_file(path.string());
    if (!std::filesystem::is_directory(file, ec) && !std::filesystem::is_regular_file(file, ec)) {
      return report(Error{Errc::InvalidArgument, file + " is not a valid directory or file."});
    }
    const std::string name(loaders::file_name_of(file));
    if (const auto c = importer::invalid_name_character(name)) {
      // Java's char: a character past the BMP is its lone high surrogate, which prints as '?'.
      const std::string shown = *c > 0xffff ? std::string("?") : project::encode_utf8(std::u32string(1, *c));
      return report(Error{Errc::InvalidArgument,
                          "'" + name + "' contains the invalid character: '" + shown + "' and can not be imported (full path: " + file + "). Please rename."});
    }
    files_to_import.push_back(file);
  }
  if (!args.loader.empty() && !importer.knows_loader(args.loader)) {
    return report(Error{Errc::InvalidArgument, "Invalid loader name specified: " + args.loader});
  }
  if (!args.compiler_spec.empty() && args.language.empty()) return report(Error{Errc::InvalidArgument, "Compiler spec specified without specifying language."});
  if (!args.language.empty()) {
    const lang::LanguageDescription* language = languages->find(args.language);
    if (language == nullptr) return report(Error{Errc::InvalidArgument, "Unsupported language: " + args.language});
    if (!args.compiler_spec.empty() &&
        std::ranges::none_of(language->compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == args.compiler_spec; })) {
      return report(Error{Errc::InvalidArgument, "Compiler spec \"" + args.compiler_spec + "\" is not supported for language \"" + args.language + "\""});
    }
  }

  Result<std::unique_ptr<project::Project>> project = fail(Errc::NotFound, "no project");
  if (auto locator = project::Locator::from_path(args.project)) {
    project = project::Project::open_for_write(*locator);
  } else if (args.create) {
    // A new project's place: the .gpr as given, or its directory and name.
    std::filesystem::path path = std::filesystem::absolute(args.project);
    if (path.extension() == ".gpr") path.replace_extension();
    project = project::Project::create({path.parent_path(), path.filename().string()});
  } else {
    return report(locator.error());
  }
  if (!project) return report(project.error());
  LogFile log(args.log);
  int status = 0;
  for (const std::string& file : files_to_import) {
    importer::ImportRequest request;
    request.file = file;
    request.name = files_to_import.size() == 1 ? args.name : std::string();
    request.folder = args.folder;
    request.loader = args.loader;
    request.language = args.language;
    request.compiler_spec = args.compiler_spec;
    request.overwrite = args.overwrite;
    if (args.keep_both) request.on_conflict = importer::ImportRequest::OnConflict::KeepBoth;
    request.headless = true;
    prepare(request, file);
    if (file.starts_with("file://") || !args.inside.empty()) {
      // A file inside containers: its bytes found, imported as that file, its FSRL with
      // each container's MD5.
      Result<loaders::Located> located = fail(Errc::Internal, "");
      if (file.starts_with("file://")) {
        located = loaders::locate_fsrl(file);
        if (located && !args.inside.empty() && located->file) located = loaders::locate(*located->file, args.inside);
      } else {
        auto outer = loaders::ByteProvider::open(file);
        located = outer ? loaders::locate(*outer, args.inside) : Result<loaders::Located>(std::unexpected(outer.error()));
      }
      if (!located) {
        std::fprintf(stderr, "error: %s: %s\n", file.c_str(), located.error().message.c_str());
        status = 1;
        continue;
      }
      if (!located->file) {
        std::fprintf(stderr, "error: %s: that's a folder; import a file, or the container with --recursive\n", file.c_str());
        status = 1;
        continue;
      }
      std::string log_text;
      const std::string source = located->file->qualified_fsrl();
      const Result<importer::ImportResult> result = importer.import(**project, request, *located->file, &log_text);
      log.write(source, {}, result, log_text);
      if (!report_one(source, result, log_text)) status = 1;
      continue;
    }
    // A directory, or anything with --recursive, is walked as analyzeHeadless walks it.
    std::error_code ec;
    if (args.recursive || std::filesystem::is_directory(file, ec)) {
      importer::BatchOptions batch;
      batch.recursive = args.recursive;
      if (args.depth >= 0) batch.depth = args.depth;
      for (importer::BatchItem& item : importer.import_batch(**project, request, batch)) {
        if (item.skipped) {
          std::printf("skipped %s: %s\n", item.source.c_str(), item.result.error().message.c_str());
          continue;
        }
        log.write(item.source, {}, item.result, item.log_text);
        if (!report_one(item.source, item.result, item.log_text)) status = 1;
      }
      continue;
    }
    // A Ghidra Zip File (GzfLoader): the packed program saved as it is. What Geryon can't
    // keep as it is is said; with no loader given, nothing else takes it.
    if (args.loader.empty() && importer::is_packed_program(file)) {
      auto packed = importer::import_packed(**project, file, args.folder, *languages, *profile, db::store_options(store), request.name, request.conflict());
      if (!packed) {
        std::fprintf(stderr, "error: %s: %s\n", file.c_str(), packed.error().message.c_str());
        status = 1;
      } else {
        std::printf("imported %s as %s\n", file.c_str(), packed->path.c_str());
      }
      continue;
    }
    // A data type archive (GdtLoader): kept in the project as a project archive.
    if (args.loader.empty() && importer::is_packed_archive(file)) {
      auto archive = importer::import_archive(**project, file, args.folder, *profile, db::store_options(store), request.name, request.conflict());
      if (!archive) {
        std::fprintf(stderr, "error: %s: %s\n", file.c_str(), archive.error().message.c_str());
        status = 1;
      } else {
        std::printf("imported %s as %s\n", file.c_str(), archive->path.c_str());
      }
      continue;
    }
    // ProgramLoader echoes a load's log once it's loaded, whether the save then fails or not.
    std::string log_text;
    const Result<importer::ImportResult> result = importer.import(**project, request, &log_text);
    log.write(file, {}, result, log_text);
    if (!report_one(file, result, log_text)) status = 1;
  }
  return status;
}

}  // namespace geryon::cli
