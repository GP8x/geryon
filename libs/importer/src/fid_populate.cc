// Populating a Function ID database from a project folder or from files: see
// fid_populate.hh.

#include "geryon/importer/fid_populate.hh"

#include <algorithm>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "geryon/analysis/analyzer.hh"
#include "geryon/analysis/fid.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/base/java_char.hh"
#include "geryon/listing/model.hh"
#include "geryon/loaders/container.hh"
#include "geryon/loaders/language.hh"
#include "geryon/program/program.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"

namespace geryon::importer {

namespace {

/// How many containers deep a file's own containers are opened (a static library in a zip).
constexpr int kMostDepth = 4;

/// GhidraFolder.getFiles' order: a folder's file names come from its index (a TreeMap) into
/// HashMaps and a HashSet grown from empty, so they come out by bucket of the HashMap's final
/// table, and within a bucket by name.
std::vector<std::size_t> java_file_order(const std::vector<std::string>& names) {
  std::size_t table = 16;  // HashMap's default, doubled whenever it's more than 3/4 full
  while (names.size() > table / 4 * 3) table *= 2;
  const auto bucket = [&](const std::string& name) {
    const auto h = static_cast<std::uint32_t>(java_char::string_hash(name));
    return static_cast<std::size_t>(h ^ (h >> 16)) & (table - 1);
  };
  std::vector<std::size_t> order(names.size());
  for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
  std::ranges::sort(order, [&](std::size_t a, std::size_t b) {
    const std::size_t x = bucket(names[a]), y = bucket(names[b]);
    if (x != y) return x < y;
    return java_char::utf16(names[a]) < java_char::utf16(names[b]);
  });
  return order;
}

/// The project folders the files would land in, each sorted as a project lists it.
struct Tree {
  std::map<std::string, Tree> folders;
  std::map<std::string, FidSource> files;
};

void add_container(Tree& into, const std::shared_ptr<const loaders::Container>& c, std::size_t dir, int depth, std::vector<std::string>& problems) {
  for (const std::size_t i : c->entry(dir).listing) {
    const loaders::Container::Entry& e = c->entry(i);
    if (e.special) continue;
    if (e.directory) {
      add_container(into.folders[e.name], c, i, depth, problems);
      continue;
    }
    if (depth < kMostDepth) {
      try {
        const loaders::ByteProvider bytes = c->open(e);
        if (auto inner = loaders::probe_container(bytes)) {
          add_container(into.folders[e.name], std::make_shared<const loaders::Container>(std::move(*inner)), 0, depth + 1, problems);
          continue;
        }
      } catch (const std::exception& ex) {
        problems.push_back(c->fsrl(e) + ": " + ex.what());
        continue;
      }
    }
    FidSource s;
    s.container = c;
    s.entry = i;
    into.files[e.name] = std::move(s);
  }
}

void add_path(Tree& into, const std::filesystem::path& path, std::vector<std::string>& problems) {
  std::error_code ec;
  const std::string name = path.filename().string();
  if (std::filesystem::is_directory(path, ec)) {
    Tree& folder = into.folders[name];
    for (const std::filesystem::directory_entry& e : std::filesystem::directory_iterator(path, ec)) {
      if (e.path().filename().string().starts_with('.')) continue;  // as a batch import leaves them
      add_path(folder, e.path(), problems);
    }
    if (ec) problems.push_back(path.string() + ": " + ec.message());
    return;
  }
  if (!std::filesystem::is_regular_file(path, ec)) {
    problems.push_back(path.string() + ": not a file");
    return;
  }
  try {
    auto provider = loaders::ByteProvider::open(path);
    if (!provider) {
      problems.push_back(path.string() + ": " + provider.error().message);
      return;
    }
    if (auto c = loaders::probe_container(*provider)) {
      add_container(into.folders[name], std::make_shared<const loaders::Container>(std::move(*c)), 0, 1, problems);
      return;
    }
  } catch (const std::exception& ex) {
    problems.push_back(path.string() + ": " + ex.what());
    return;
  }
  FidSource s;
  s.file = path;
  into.files[name] = std::move(s);
}

/// findPrograms' order: a folder's files (as the project would list them), then each subfolder's.
void walk(Tree& tree, const std::string& folder, std::vector<FidSource>& out) {
  std::vector<std::string> names;
  for (const auto& [name, source] : tree.files) names.push_back(name);
  for (const std::size_t i : java_file_order(names)) {
    FidSource& source = tree.files[names[i]];
    source.domain_path = project::join_path(folder, names[i]);
    out.push_back(std::move(source));
  }
  for (auto& [name, sub] : tree.folders) walk(sub, project::join_path(folder, name), out);
}

Result<void> find_programs(const project::Project& project, const std::string& folder, std::vector<project::FileEntry>& out) {
  auto files = project.files(folder);
  if (!files) return std::unexpected(files.error());
  std::vector<std::string> names;
  for (const project::FileEntry& f : *files) names.push_back(f.name);
  for (const std::size_t i : java_file_order(names)) {
    project::FileEntry& f = (*files)[i];
    if (!f.link && f.item.content_type == "Program") out.push_back(std::move(f));
  }
  auto folders = project.folders(folder);
  if (!folders) return std::unexpected(folders.error());
  for (const std::string& name : *folders) {
    if (auto r = find_programs(project, project::join_path(folder, name), out); !r) return r;
  }
  return {};
}

}  // namespace

std::vector<FidSource> fid_sources(const std::vector<std::filesystem::path>& inputs, std::vector<std::string>& problems) {
  Tree root;
  for (const std::filesystem::path& p : inputs) add_path(root, p.has_filename() ? p : p.parent_path(), problems);
  std::vector<FidSource> out;
  walk(root, "/", out);
  return out;
}

Result<FidPopulateRun> fid_populate_files(const Importer& importer, analysis::FidIngest& ingest, const std::vector<FidSource>& sources,
                                          const FidAnalysis& analysis, analysis::Monitor& monitor, const FidProgress& progress) {
  FidPopulateRun run;
  run.total = sources.size();
  const loaders::Environment environment = importer.environment();
  std::map<std::pair<std::string, std::string>, std::unique_ptr<loaders::Language>> opened;
  const std::filesystem::path scratch = std::filesystem::temp_directory_path() / "geryon-fid-populate";
  for (std::size_t i = 0; i < sources.size(); ++i) {
    const FidSource& source = sources[i];
    if (monitor.canceled()) return fail(Errc::Canceled, "canceled");
    if (progress) progress(i, sources.size(), source.domain_path);
    const auto skip = [&](std::string why) { run.skipped.push_back({source.domain_path, std::move(why)}); };
    try {
      Result<loaders::ByteProvider> provider = fail(Errc::Internal, "unopened");
      if (source.container) {
        provider = source.container->open(source.container->entry(source.entry));
      } else {
        provider = open_source(source.file);
      }
      if (!provider) {
        skip(provider.error().message);
        continue;
      }
      // As a batch import takes it: the first preferred spec.
      const std::optional<loaders::LoadSpec> spec = loaders::choose_load_spec(loaders::supported_load_specs(*provider, environment), environment.languages);
      if (!spec) {
        skip("no loader takes it");
        continue;
      }
      if (const loaders::Loader* l = loaders::find_loader(spec->loader); l == nullptr || l->adds_only()) {
        skip(spec->loader + " only adds to a program");
        continue;
      }
      if (!ingest.may_accept(spec->language, spec->compiler_spec)) {
        ingest.count_filtered();
        skip("not of the library's language or compiler spec: " + spec->language + " " + spec->compiler_spec);
        continue;
      }
      auto& language = opened[{spec->language, spec->compiler_spec}];
      if (!language) {
        const lang::LanguageDescription* d = environment.languages.find(spec->language);
        if (d == nullptr) {
          skip("no language " + spec->language);
          continue;
        }
        auto made = loaders::Language::open(*d, spec->compiler_spec);
        if (!made) {
          skip(made.error().message);
          continue;
        }
        language = std::move(*made);
      }
      auto base = importer.trial_base(*provider, *spec, *language, scratch);
      if (!base) {
        skip(base.error().message);
        continue;
      }
      auto [editor, model] = Importer::trial_program(**base);
      analysis::Manager manager(*editor, *model, analysis.install);
      if (analysis.configure) analysis.configure(manager);
      for (auto& a : analysis::native_analyzers()) manager.add(std::move(a));
      manager.set_default_off(analysis.default_off);
      manager.read_options();
      for (const std::string& name : analysis.off) manager.set_enabled(name, false);
      for (const std::string& name : analysis.on) manager.set_enabled(name, true);
      manager.re_analyze_all();
      if (auto ran = manager.run(monitor); !ran) {
        if (monitor.canceled()) return fail(Errc::Canceled, "canceled");
        skip("analysis failed: " + ran.error().message);
        continue;
      }
      if (monitor.canceled()) return fail(Errc::Canceled, "canceled");
      if (auto added = ingest.add_program(manager, source.domain_path, [&] { return monitor.canceled(); }); !added) return std::unexpected(added.error());
    } catch (const std::exception& ex) {
      skip(ex.what());
    }
  }
  return run;
}

Result<FidPopulateRun> fid_populate_project(const project::Project& project, const std::string& folder, const lang::LanguageRegistry& languages,
                                            const compat::Profile& profile, const std::filesystem::path& install, analysis::FidIngest& ingest,
                                            analysis::Monitor& monitor, const FidProgress& progress) {
  std::vector<project::FileEntry> programs;
  if (auto r = find_programs(project, folder, programs); !r) return std::unexpected(r.error());
  FidPopulateRun run;
  run.total = programs.size();
  for (std::size_t i = 0; i < programs.size(); ++i) {
    const project::FileEntry& file = programs[i];
    if (monitor.canceled()) return fail(Errc::Canceled, "canceled");
    if (progress) progress(i, programs.size(), file.path);
    auto program = open_library_program(file, file.path, languages, profile);
    if (!program) {
      run.skipped.push_back({file.path, program.error().message});
      continue;
    }
    auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
    if (!model) {
      run.skipped.push_back({file.path, model.error().message});
      continue;
    }
    analysis::Manager manager(**model, install);
    if (auto added = ingest.add_program(manager, file.path, [&] { return monitor.canceled(); }); !added) return std::unexpected(added.error());
  }
  return run;
}

}  // namespace geryon::importer
