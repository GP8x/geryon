#include "project_cmd.hh"

#include <cstdio>

#include "geryon/app/recent_projects.hh"
#include "db_cmd.hh"
#include "geryon/base/paths.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/layout.hh"
#include "geryon/db/writer.hh"
#include "geryon/project/archive.hh"
#include "geryon/project/dump.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"
#include "geryon/project/project_settings.hh"
#include "geryon/project/recent.hh"
#include "geryon/settings/files.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

int show(const project::Project& p, const ProjectArgs& args) {
  if (args.action == "info") {
    std::printf("%s\n", p.locator().marker().c_str());
    std::printf("  owner  %s\n", p.owner().empty() ? "(none)" : p.owner().c_str());
    std::printf("  lock   %s\n", project::describe_lock(p.lock()).c_str());
    for (const char* name : {"idata", "versioned", "user"}) {
      if (const auto* lfs = p.file_system(name)) {
        std::printf("  %-9s %s\n", name, std::string(project::fs_kind_name(lfs->kind())).c_str());
      }
    }
    return 0;
  }
  if (args.dump) {
    std::FILE* out = stdout;
    if (!args.output.empty() && (out = std::fopen(args.output.c_str(), "wb")) == nullptr) {
      std::perror(args.output.c_str());
      return 1;
    }
    const int errors = project::dump_jsonl(p, out);
    if (out != stdout) std::fclose(out);
    return errors == 0 ? 0 : 1;
  }
  auto r = p.walk([](std::string_view folder, const std::vector<project::FileEntry>& files) {
    std::printf("%s\n", std::string(folder).c_str());
    for (const auto& f : files) {
      std::printf("  %-40s %-16s %s\n", f.name.c_str(), f.item.content_type.c_str(),
                  f.link ? ("-> " + f.link->path).c_str() : "");
    }
  });
  return r ? 0 : report(r.error());
}

/// Geryon's recent projects, then Ghidra's that Geryon's list lacks.
int recent(const settings::Store& store) {
  for (const auto& r : app::recent_projects(store)) {
    std::printf("%s%s\n", r.locator.marker().c_str(), r.from_ghidra ? "  (Ghidra)" : r.exists ? "" : "  (missing)");
  }
  return 0;
}

/// Project-tree edits: take Ghidra's lock for the duration, as Ghidra would hold it.
Result<project::FileEntry> find_file(const project::Project& p, const std::string& path) {
  const auto [folder, name] = project::split_path(path);
  auto files = p.files(folder);
  if (!files) return std::unexpected(files.error());
  for (project::FileEntry& f : *files) {
    if (f.name == name) return std::move(f);
  }
  return fail(Errc::NotFound, "no file " + path);
}

// Saves files unchanged as their next version, for the write oracle.
int resave(project::Project& p, const settings::Store& store, const ProjectArgs& args) {
  std::vector<project::FileEntry> files;
  if (!args.item.empty()) {
    auto entry = find_file(p, args.item);
    if (!entry) return report(entry.error());
    files.push_back(std::move(*entry));
  } else {
    auto walked = p.walk([&](std::string_view, const std::vector<project::FileEntry>& here) {
      files.insert(files.end(), here.begin(), here.end());
    });
    if (!walked) return report(walked.error());
  }
  const compat::Profile* profile = choose_profile(store, {});
  int failures = 0;
  for (const project::FileEntry& f : files) {
    if (auto why = p.why_read_only(f)) {
      std::fprintf(stderr, "%s: read-only: %s\n", f.path.c_str(), why->c_str());
      ++failures;
      continue;
    }
    auto writer = db::Writer::open(f.item.data_dir, db::store_options(store));
    if (!writer) {
      std::fprintf(stderr, "%s: %s\n", f.path.c_str(), writer.error().message.c_str());
      ++failures;
      continue;
    }
    auto current = (*writer)->database();
    if (!current) return report(current.error());
    const db::WriteGate gate = db::write_gate(**current, *profile);
    if (gate.verdict != db::WriteGate::Verdict::Writable) {
      std::fprintf(stderr, "%s: can't write: %s\n", f.path.c_str(), gate.reason.c_str());
      ++failures;
      continue;
    }
    const db::SaveOptions options{.backup_dir = p.backup_dir(f), .backups_kept = static_cast<int>(store.get(db::keys::backups_kept))};
    if (auto r = (*writer)->save(f.item.data_dir, options); !r) {
      std::fprintf(stderr, "%s: %s\n", f.path.c_str(), r.error().message.c_str());
      ++failures;
    }
  }
  return failures == 0 ? 0 : 1;
}

int edit(const settings::Store& store, const ProjectArgs& args) {
  if (args.action == "create") {
    auto p = project::Project::create({std::filesystem::absolute(args.dir), args.name});
    if (!p) return report(p.error());
    std::printf("created %s\n", (*p)->locator().marker().c_str());
    return 0;
  }
  auto locator = project::Locator::from_path(args.path);
  if (!locator) return report(locator.error());
  if (args.action == "rebuild-index") {
    auto problems = project::Project::rebuild_damaged_indexes(*locator);
    if (!problems) return report(problems.error());
    for (const std::string& p : *problems) std::printf("%s\n", p.c_str());
    return 0;
  }
  auto p = project::Project::open_for_write(*locator);
  if (!p) return report(p.error());
  if (args.action == "resave") return resave(**p, store, args);
  if (args.action == "backups" || args.action == "revert") {
    auto entry = find_file(**p, args.item);
    if (!entry) return report(entry.error());
    if (args.action == "backups") {
      for (int version : (*p)->backups(*entry)) std::printf("%d\n", version);
      return 0;
    }
    auto reverted = (*p)->restore_backup(*entry, args.version);
    return reverted ? 0 : report(reverted.error());
  }
  Result<void> r;
  if (args.action == "mkdir") {
    const auto [parent, name] = project::split_path(args.item);
    r = (*p)->create_folder(parent, name);
  } else if (args.action == "rename") {
    r = (*p)->rename(args.item, args.name);
  } else if (args.action == "move") {
    r = (*p)->move(args.item, args.target);
  } else if (args.action == "rm") {
    const auto* idata = (*p)->file_system("idata");
    r = idata->folder_exists(args.item) ? (*p)->delete_folder(args.item) : (*p)->delete_file(args.item);
  }
  return r ? 0 : report(r.error());
}

}  // namespace

int run_project(settings::Store& store, const ProjectArgs& args) {
  if (args.action == "recent") return recent(store);
  if (args.action == "create" || args.action == "mkdir" || args.action == "rename" || args.action == "move" ||
      args.action == "rm" || args.action == "rebuild-index" || args.action == "resave" || args.action == "backups" ||
      args.action == "revert") {
    return edit(store, args);
  }
  const std::uint64_t max_archive = static_cast<std::uint64_t>(store.get(project::keys::max_archive_size)) << 20;
  const auto parts = [&](const settings::Context& context) {
    if (args.no_sidecar) return std::vector<std::string>{};
    return args.parts.empty() ? project::archive_parts(store, context) : args.parts;
  };
  if (args.action == "restore") {
    auto loc = project::restore_archive(args.path, {.dir = args.dir, .name = args.name, .owner = {}, .max_size = max_archive, .sidecar_parts = parts({})});
    if (!loc) return report(loc.error());
    std::printf("restored %s\n", loc->marker().c_str());
    return 0;
  }
  if (args.action == "archive") {
    auto locator = project::Locator::from_path(args.path);
    if (!locator) return report(locator.error());
    // The project's own settings say what it carries.
    const std::string id = locator->marker().string();
    store.replace_layers(settings::Scope::Project, id, settings::load_scope_dir(locator->sidecar(), settings::Scope::Project, store.registry(), false).layers);
    std::filesystem::path out = args.output.empty() ? locator->dir / project::default_archive_name(*locator) : std::filesystem::path(args.output);
    std::error_code ec;
    if (std::filesystem::is_directory(out, ec)) out /= project::default_archive_name(*locator);
    auto done = project::archive_project(*locator, out, {.sidecar_parts = parts({.project = id}), .overwrite = args.overwrite, .lock_held = false, .progress = {}});
    if (!done) return report(done.error());
    std::printf("archived %s to %s: %llu entries, %llu bytes (%llu of Geryon's under save/)\n", locator->marker().c_str(), out.c_str(),
                static_cast<unsigned long long>(done->entries), static_cast<unsigned long long>(done->archive_size),
                static_cast<unsigned long long>(done->sidecar_entries));
    return 0;
  }
  // A .gar is browsed read-only in place.
  std::error_code ec;
  if (std::filesystem::is_regular_file(args.path, ec) && project::is_archive(args.path)) {
    auto view = project::ArchiveView::open(args.path, paths::user_cache_dir() / "archives", max_archive);
    if (!view) return report(view.error());
    return show((*view)->project(), args);
  }
  auto locator = project::Locator::from_path(args.path);
  if (!locator) return report(locator.error());
  auto p = project::Project::open(*locator);
  if (!p) return report(p.error());
  // Reading is always read-only; "refuse" stops even that while Ghidra has it open.
  if ((*p)->lock().state == project::LockInfo::State::Held) {
    if (store.get(project::keys::locked_open) == "refuse") {
      std::fprintf(stderr, "error: %s (project.locked_open = refuse)\n", project::describe_lock((*p)->lock()).c_str());
      return 1;
    }
    std::fprintf(stderr, "note: %s; showing a read-only snapshot\n", project::describe_lock((*p)->lock()).c_str());
  }
  return show(**p, args);
}

}  // namespace geryon::cli
