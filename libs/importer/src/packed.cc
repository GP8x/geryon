#include "geryon/importer/packed.hh"

#include <algorithm>
#include <cctype>

#include "geryon/db/database.hh"
#include "geryon/db/packed.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/lang/language.hh"
#include "geryon/program/program.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/project.hh"

namespace geryon::importer {

bool is_packed_program(const std::filesystem::path& file) {
  auto header = db::read_packed_header(file);
  return header && header->content_type == "Program";
}

std::string packed_program_name(const std::filesystem::path& file) {
  std::string name = file.filename().string();
  if (name.size() > 4) {
    std::string tail = name.substr(name.size() - 4);
    std::ranges::transform(tail, tail.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    if (tail == ".gzf") name.resize(name.size() - 4);
  }
  return name;
}

bool is_packed_archive(const std::filesystem::path& file) {
  auto header = db::read_packed_header(file);
  return header && header->content_type == "Archive";
}

namespace {

/// The name an item gets in `folder`: `base`, or with a name the project has, refused, the old one
/// deleted, or kept beside as Loaded.save's "name.0", "name.1" ….
Result<std::string> free_name(project::Project& project, const std::string& folder, const std::string& base, ImportRequest::OnConflict on_conflict, std::string_view what) {
  if (auto r = project::check_item_name(base); !r) return std::unexpected(r.error());
  const auto taken = [&](const std::string& name) { return project.file_system("idata")->item(folder, name).has_value(); };
  std::string name = base;
  if (!taken(name)) return name;
  if (on_conflict == ImportRequest::OnConflict::Refuse) return fail(Errc::InvalidArgument, "Found conflicting " + std::string(what) + " file in project: " + project::join_path(folder, name));
  if (on_conflict == ImportRequest::OnConflict::Replace) {
    if (auto r = project.delete_file(project::join_path(folder, name)); !r) return std::unexpected(r.error());
    return name;
  }
  for (int i = 0; taken(name); ++i) name = base + "." + std::to_string(i);
  return name;
}

/// The database saved into the project as a program of its own: `base` in `folder`; a name the
/// project has refused, replaced, or kept beside as Loaded.save's "name.0", "name.1" ….
Result<PackedImport> save_into(project::Project& project, std::unique_ptr<db::Database> database, const std::string& folder, const std::string& base,
                               ImportRequest::OnConflict on_conflict, const lang::LanguageRegistry& languages, const compat::Profile& profile,
                               const db::StoreOptions& store) {
  const db::WriteGate gate = program::write_gate(*database, profile, languages);
  if (gate.verdict != db::WriteGate::Verdict::Writable) return fail(Errc::Unsupported, "Geryon can't keep it as it is: " + gate.reason);
  auto free = free_name(project, folder, base, on_conflict, "program");
  if (!free) return std::unexpected(free.error());
  const std::string name = *free;
  auto program = program::Program::open(std::move(database), name, languages, profile);
  if (!program) return std::unexpected(program.error());
  auto entry = project.create_database_file(folder, name, "Program");
  if (!entry) return std::unexpected(entry.error());
  // Its first version: the packed database as it is, saved by an editor on it.
  auto editor = edit::Editor::open(**program, entry->item.data_dir, store);
  if (!editor) {
    (void)project.delete_file(entry->path);
    return std::unexpected(editor.error());
  }
  if (auto r = (*editor)->save({}); !r) {
    (void)project.delete_file(entry->path);
    return std::unexpected(r.error());
  }
  return PackedImport{entry->path, name};
}

}  // namespace

Result<PackedImport> import_packed(project::Project& project, const std::filesystem::path& file, const std::string& folder, const lang::LanguageRegistry& languages,
                                   const compat::Profile& profile, const db::StoreOptions& store, const std::string& given,
                                   ImportRequest::OnConflict on_conflict) {
  auto header = db::read_packed_header(file);
  if (!header) return std::unexpected(header.error());
  if (header->content_type != "Program") return fail(Errc::Unsupported, file.filename().string() + " holds a " + header->content_type + ", not a program");
  auto database = db::Database::open(file, {});
  if (!database) return std::unexpected(database.error());
  return save_into(project, std::move(*database), folder, given.empty() ? packed_program_name(file) : given, on_conflict, languages, profile, store);
}

Result<PackedImport> import_archive(project::Project& project, const std::filesystem::path& file, const std::string& folder, const compat::Profile& profile,
                                    const db::StoreOptions& store, const std::string& given, ImportRequest::OnConflict on_conflict) {
  auto header = db::read_packed_header(file);
  if (!header) return std::unexpected(header.error());
  if (header->content_type != "Archive") return fail(Errc::Unsupported, file.filename().string() + " holds a " + header->content_type + ", not a data type archive");
  auto database = db::Database::open(file, {});
  if (!database) return std::unexpected(database.error());
  std::shared_ptr<db::Store> data = (*database)->store();
  if (data == nullptr) return fail(Errc::Internal, "the archive's database can't be written");
  // GdtLoader: named for the file, less its extension.
  std::string base = given;
  if (base.empty()) {
    base = file.filename().string();
    if (const std::size_t dot = base.rfind('.'); dot != std::string::npos && dot > 0) base.resize(dot);
  }
  auto free = free_name(project, folder, base, on_conflict, "data type archive");
  if (!free) return std::unexpected(free.error());
  auto entry = project.create_database_file(folder, *free, "Archive");
  if (!entry) return std::unexpected(entry.error());
  auto saved = [&]() -> Result<void> {
    auto editor = edit::Editor::open_archive(data, *free, edit::ArchiveKind::Project, profile, store, entry->item.data_dir);
    if (!editor) return std::unexpected(editor.error());
    if (auto r = (*editor)->step("Upgrade", [&]() -> Result<void> { return edit::make_project_archive((*editor)->writer(), profile); }); !r) return r;
    return (*editor)->save({});
  }();
  if (!saved) {
    (void)project.delete_file(entry->path);
    return std::unexpected(saved.error());
  }
  return PackedImport{entry->path, *free};
}

Result<PackedImport> save_program_copy(project::Project& project, const std::filesystem::path& database, const std::string& folder, const std::string& name,
                                       const lang::LanguageRegistry& languages, const compat::Profile& profile, const db::StoreOptions& store) {
  if (project.file_system("idata")->item(folder, name)) return fail(Errc::InvalidArgument, project::join_path(folder, name) + " is there already");
  auto opened = db::Database::open(database, {});
  if (!opened) return std::unexpected(opened.error());
  return save_into(project, std::move(*opened), folder, name, ImportRequest::OnConflict::Refuse, languages, profile, store);
}

}  // namespace geryon::importer
