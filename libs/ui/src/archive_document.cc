#include "geryon/ui/archive_document.hh"

#include <unistd.h>

#include <chrono>
#include <utility>

#include "geryon/changeset/apply.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/db/database.hh"
#include "geryon/db/layout.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/store.hh"
#include "geryon/db/writer.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/lock.hh"
#include "geryon/project/project.hh"

namespace geryon::ui {

namespace fs = std::filesystem;

struct ArchiveDocument::Loaded {
  Kind kind = Kind::File;
  fs::path file;
  std::string project_path;
  std::string name;
  std::unique_ptr<db::Database> database;
  std::unique_ptr<edit::Editor> editor;
  std::unique_ptr<project::FileLock> lock;  ///< a file archive's update lock, while open for editing
  bool editable = false;
  std::string read_only;  ///< why it can't be changed, or opened for editing
  db::StoreOptions store_options;
};

fs::path with_archive_extension(fs::path file) {
  if (file.extension() != ".gdt") file += ".gdt";
  return file;
}

namespace {

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

/// A file archive read from `file`, holding `lock` if it's given (open for editing).
Result<std::shared_ptr<ArchiveDocument::Loaded>> read_file(const fs::path& file, std::unique_ptr<project::FileLock> lock,
                                                           const compat::Profile& profile, const db::UnpackOptions& unpack) {
  auto loaded = std::make_shared<ArchiveDocument::Loaded>();
  loaded->kind = ArchiveDocument::Kind::File;
  loaded->file = file;
  loaded->name = file.stem().string();
  auto unpacked = db::unpack(file, unpack);
  if (!unpacked) return std::unexpected(unpacked.error());
  auto store = db::Store::open(std::move(*unpacked));
  if (!store) return std::unexpected(store.error());
  auto database = db::Database::open(*store);
  if (!database) return std::unexpected(database.error());
  const db::WriteGate gate = db::write_gate(**database, profile);
  if (gate.verdict != db::WriteGate::Verdict::Writable) {
    loaded->read_only = gate.reason;
  } else if (::access(file.parent_path().empty() ? "." : file.parent_path().c_str(), W_OK) != 0) {
    loaded->read_only = "its folder can't be written";
  }
  if (lock != nullptr && !loaded->read_only.empty()) {
    return fail(Errc::PermissionDenied, file.filename().string() + " can't be changed: " + loaded->read_only);
  }
  auto editor = edit::Editor::open_archive(*store, loaded->name, edit::ArchiveKind::File, profile);
  if (!editor) return std::unexpected(editor.error());
  loaded->editor = std::move(*editor);
  loaded->database = std::move(*database);
  loaded->lock = std::move(lock);
  loaded->editable = loaded->lock != nullptr;
  // Listed here, on the opening thread, so the Data Types tree doesn't wait for it.
  (void)loaded->editor->types().listed();
  return loaded;
}

}  // namespace

Result<std::shared_ptr<ArchiveDocument::Loaded>> ArchiveDocument::load_file(const fs::path& file, bool for_editing,
                                                                            const compat::Profile& profile, const db::UnpackOptions& unpack) {
  std::error_code ec;
  if (!fs::is_regular_file(file, ec)) return fail(Errc::NotFound, file.string() + " isn't there");
  std::unique_ptr<project::FileLock> lock;
  if (for_editing) {
    auto taken = project::FileLock::acquire(file, "u");
    if (!taken) return std::unexpected(taken.error());
    lock = std::move(*taken);
  }
  return read_file(file, std::move(lock), profile, unpack);
}

Result<ArchiveDocument::ProjectItem> ArchiveDocument::locate(const project::Project& project, const std::string& project_path) {
  const auto [folder, name] = project::split_path(project_path);
  const auto* idata = project.file_system("idata");
  if (idata == nullptr) return fail(Errc::NotFound, "the project has no data file system");
  auto item = idata->item(folder, name);
  if (!item) return std::unexpected(item.error());
  if (item->content_type != "Archive") return fail(Errc::InvalidArgument, project_path + " isn't a data type archive");
  ProjectItem out{project_path, name, item->data_dir, {}};
  if (auto files = project.files(folder)) {
    for (const project::FileEntry& file : *files) {
      if (file.name != name) continue;
      if (auto why = project.why_read_only(file)) out.read_only = *why;
    }
  }
  return out;
}

Result<std::shared_ptr<ArchiveDocument::Loaded>> ArchiveDocument::load_project(const ProjectItem& item, const compat::Profile& profile,
                                                                               const db::UnpackOptions& unpack, const db::StoreOptions& store) {
  auto loaded = std::make_shared<Loaded>();
  loaded->kind = Kind::Project;
  loaded->project_path = item.path;
  loaded->name = item.name;
  loaded->store_options = store;
  loaded->read_only = item.read_only;
  auto database = db::Database::open(item.data_dir, unpack);
  if (!database) return std::unexpected(database.error());
  const db::WriteGate gate = db::write_gate(**database, profile);
  if (gate.verdict != db::WriteGate::Verdict::Writable && loaded->read_only.empty()) loaded->read_only = gate.reason;
  auto editor = edit::Editor::open_archive((*database)->store(), item.name, edit::ArchiveKind::Project, profile, store, item.data_dir);
  if (!editor) return std::unexpected(editor.error());
  loaded->editor = std::move(*editor);
  loaded->database = std::move(*database);
  loaded->editable = loaded->read_only.empty();
  (void)loaded->editor->types().listed();
  return loaded;
}

Result<std::shared_ptr<ArchiveDocument::Loaded>> ArchiveDocument::create_file(const fs::path& path,
                                                                              const std::optional<edit::ArchiveArchitecture>& architecture,
                                                                              const compat::Profile& profile, const db::UnpackOptions& unpack) {
  const fs::path file = with_archive_extension(path);
  std::error_code ec;
  if (fs::exists(file, ec)) return fail(Errc::InvalidArgument, file.string() + " is there already");
  // The update lock first, as PackedDatabase makes a new packed file holding it.
  auto lock = project::FileLock::acquire(file, "u");
  if (!lock) return std::unexpected(lock.error());
  auto made = edit::create_file_archive_database(architecture, profile, now_ms());
  if (!made) return std::unexpected(made.error());
  auto writer = db::Writer::open(*made);
  if (!writer) return std::unexpected(writer.error());
  if (auto r = edit::save_file_archive(**writer, file); !r) return std::unexpected(r.error());
  return read_file(file, std::move(*lock), profile, unpack);
}

Result<std::shared_ptr<ArchiveDocument::Loaded>> ArchiveDocument::create_project(project::Project& project, const std::string& project_path,
                                                                                 const std::optional<edit::ArchiveArchitecture>& architecture,
                                                                                 const compat::Profile& profile, const db::UnpackOptions& unpack,
                                                                                 const db::StoreOptions& store) {
  // new DataTypeArchiveDB(folder, name): the project file made, then its first version saved.
  const auto [folder, name] = project::split_path(project_path);
  auto made = edit::create_project_archive_database(architecture, profile, now_ms());
  if (!made) return std::unexpected(made.error());
  auto entry = project.create_database_file(folder, name, "Archive");
  if (!entry) return std::unexpected(entry.error());
  {
    auto editor = edit::Editor::open_archive(*made, name, edit::ArchiveKind::Project, profile, store, entry->item.data_dir);
    if (!editor) return std::unexpected(editor.error());
    if (auto r = (*editor)->save({}); !r) return std::unexpected(r.error());
  }
  auto item = locate(project, entry->path);
  if (!item) return std::unexpected(item.error());
  return load_project(*item, profile, unpack, store);
}

ArchiveDocument::ArchiveDocument(std::shared_ptr<Loaded> loaded, QObject* parent) : QObject(parent) { adopt(std::move(loaded)); }

ArchiveDocument::~ArchiveDocument() = default;

void ArchiveDocument::adopt(std::shared_ptr<Loaded> loaded) {
  loaded_ = std::move(loaded);
  read_only_reason_ = QString::fromStdString(loaded_->read_only);
}

ArchiveDocument::Kind ArchiveDocument::kind() const { return loaded_->kind; }
QString ArchiveDocument::name() const { return QString::fromStdString(loaded_->name); }
const fs::path& ArchiveDocument::file() const { return loaded_->file; }
const std::string& ArchiveDocument::project_path() const { return loaded_->project_path; }
QString ArchiveDocument::location() const {
  return loaded_->kind == Kind::File ? QString::fromStdString(loaded_->file.string()) : QString::fromStdString(loaded_->project_path);
}
bool ArchiveDocument::editable() const { return loaded_->editable; }

std::unique_ptr<project::FileLock> ArchiveDocument::take_lock() {
  if (loaded_->lock == nullptr) return nullptr;
  loaded_->editable = false;
  return std::move(loaded_->lock);
}
const QString& ArchiveDocument::read_only_reason() const { return read_only_reason_; }

Result<void> ArchiveDocument::open_for_editing(const compat::Profile& profile, const db::UnpackOptions& unpack) {
  if (loaded_->kind != Kind::File) return fail(Errc::InvalidArgument, "only a file archive is opened for editing");
  if (loaded_->editable) return {};
  auto loaded = load_file(loaded_->file, true, profile, unpack);
  if (!loaded) return std::unexpected(loaded.error());
  adopt(std::move(*loaded));
  Q_EMIT changed();
  Q_EMIT state_changed();
  return {};
}

Result<void> ArchiveDocument::close_for_editing(const compat::Profile& profile, const db::UnpackOptions& unpack) {
  if (loaded_->kind != Kind::File) return fail(Errc::InvalidArgument, "only a file archive is closed for editing");
  if (!loaded_->editable) return {};
  // Read again before the lock goes, so nothing's written between.
  auto loaded = read_file(loaded_->file, nullptr, profile, unpack);
  if (!loaded) return std::unexpected(loaded.error());
  adopt(std::move(*loaded));
  Q_EMIT changed();
  Q_EMIT state_changed();
  return {};
}

const program::DataTypeManager& ArchiveDocument::types() { return loaded_->editor->types(); }
edit::Editor& ArchiveDocument::editor() { return *loaded_->editor; }

Result<changeset::Applied> ArchiveDocument::apply(const changeset::ChangeSet& changes,
                                                  std::function<const program::DataTypeManager*(const std::string&)> type_sources,
                                                  std::function<listing::ListingModel*(const std::string&)> program_sources,
                                                  std::function<std::optional<changeset::LanguageInfo>(const std::string&)> language_info) {
  if (!loaded_->editable) {
    return fail(Errc::PermissionDenied, read_only_reason_.isEmpty() ? std::string("the archive isn't open for editing") : read_only_reason_.toStdString());
  }
  const std::uint64_t before = loaded_->editor->commits();
  changeset::ApplyOptions options;
  options.type_sources = std::move(type_sources);
  options.program_sources = std::move(program_sources);
  options.language_info = std::move(language_info);
  auto applied = changeset::apply_to_archive(*loaded_->editor, changes, options);
  if (loaded_->editor->commits() != before) after_step(1);
  return applied;
}

Result<void> ArchiveDocument::edit(const QString& name, const std::function<Result<void>(edit::Editor&)>& body) {
  if (!loaded_->editable) {
    return fail(Errc::PermissionDenied, read_only_reason_.isEmpty() ? std::string("the archive isn't open for editing") : read_only_reason_.toStdString());
  }
  const std::uint64_t before = loaded_->editor->commits();
  edit::Editor& editor = *loaded_->editor;
  auto r = editor.step(name.toStdString(), [&] { return body(editor); });
  if (editor.commits() != before) after_step(1);
  return r;
}

bool ArchiveDocument::can_undo() const { return loaded_->editable && loaded_->editor->can_undo(); }
bool ArchiveDocument::can_redo() const { return loaded_->editable && loaded_->editor->can_redo(); }
QString ArchiveDocument::undo_name() const {
  const auto names = loaded_->editor->undo_names();
  return names.empty() ? QString() : QString::fromStdString(names.front());
}
QString ArchiveDocument::redo_name() const {
  const auto names = loaded_->editor->redo_names();
  return names.empty() ? QString() : QString::fromStdString(names.front());
}

Result<void> ArchiveDocument::undo() {
  if (!can_undo()) return {};
  auto r = loaded_->editor->undo();
  if (!r) return std::unexpected(r.error());
  if (*r) after_step(-1);
  return {};
}

Result<void> ArchiveDocument::redo() {
  if (!can_redo()) return {};
  auto r = loaded_->editor->redo();
  if (!r) return std::unexpected(r.error());
  if (*r) after_step(1);
  return {};
}

void ArchiveDocument::after_step(int /*direction*/) {
  Q_EMIT changed();
  Q_EMIT state_changed();
}

bool ArchiveDocument::unsaved() const { return loaded_->editable && loaded_->editor->changed(); }

Result<void> ArchiveDocument::save() {
  if (!loaded_->editable) return fail(Errc::PermissionDenied, "the archive isn't open for editing");
  if (loaded_->kind == Kind::Project) {
    // The project's files are being read whole (an archive of it is written): not now.
    if (write_gate_) {
      if (const QString why = write_gate_(); !why.isEmpty()) return fail(Errc::Locked, why.toStdString());
    }
    if (auto r = loaded_->editor->save({}); !r) return std::unexpected(r.error());
  } else {
    // PackedDatabase.packDatabase holds the file's general lock while it writes.
    auto writing = project::FileLock::acquire(loaded_->file, "");
    if (!writing) return std::unexpected(writing.error());
    if (auto r = edit::save_file_archive(loaded_->editor->writer(), loaded_->file); !r) return std::unexpected(r.error());
    loaded_->editor->writer().mark_saved();
  }
  Q_EMIT state_changed();
  return {};
}

Result<void> ArchiveDocument::save_as(fs::path path) {
  if (loaded_->kind != Kind::File) return fail(Errc::InvalidArgument, "only a file archive is saved as another file");
  const fs::path file = with_archive_extension(std::move(path));
  std::error_code ec;
  if (fs::equivalent(file, loaded_->file, ec)) return save();
  if (fs::exists(file, ec)) return fail(Errc::InvalidArgument, file.string() + " is there already");
  auto lock = project::FileLock::acquire(file, "u");
  if (!lock) return std::unexpected(lock.error());
  if (auto r = edit::save_file_archive(loaded_->editor->writer(), file); !r) return std::unexpected(r.error());
  loaded_->editor->writer().mark_saved();
  // FileArchive.saveAs: it's the new file's from now on, open for editing there; undo goes on.
  loaded_->lock = std::move(*lock);
  loaded_->file = file;
  loaded_->name = file.stem().string();
  loaded_->editable = true;
  loaded_->read_only.clear();
  read_only_reason_.clear();
  Q_EMIT changed();
  Q_EMIT state_changed();
  return {};
}

Result<void> ArchiveDocument::export_file(fs::path path) {
  if (loaded_->kind != Kind::Project) return fail(Errc::InvalidArgument, "only a project archive is saved as a file archive");
  if (unsaved()) return fail(Errc::InvalidArgument, "the archive has changes that aren't saved");
  const fs::path file = with_archive_extension(std::move(path));
  std::error_code ec;
  if (fs::exists(file, ec)) return fail(Errc::InvalidArgument, file.string() + " is there already");
  // PackedDatabase.packDatabase holds the file's general lock while it writes.
  auto writing = project::FileLock::acquire(file, "");
  if (!writing) return std::unexpected(writing.error());
  return edit::save_file_archive(loaded_->editor->writer(), file);
}

}  // namespace geryon::ui
