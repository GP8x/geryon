#pragma once

#include <QObject>
#include <QString>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/edit/create.hh"

namespace geryon::changeset {
struct ChangeSet;
struct Applied;
}  // namespace geryon::changeset
namespace geryon::compat {
struct Profile;
}
namespace geryon::db {
struct UnpackOptions;
struct StoreOptions;
}  // namespace geryon::db
namespace geryon::edit {
class Editor;
}
namespace geryon::project {
class FileLock;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class DataTypeManager;
}
namespace geryon::project {
class Project;
}

namespace geryon::ui {

/// A data type archive open in the Data Types panel: a file archive (.gdt) or a
/// project's, its types read and changed through an editor. A file archive opens read-only, as
/// Ghidra's does, until Open for Editing takes its update lock, the one Ghidra takes
/// (<file>.ulock beside it), so the two never edit one archive at once; a project archive can be
/// changed unless its file can't. Every change is a ChangeSet, each one step of undo.
class ArchiveDocument : public QObject {
  Q_OBJECT

 public:
  enum class Kind { File, Project };

  /// What opening reads, on any thread; the document is made of it on this one.
  struct Loaded;
  /// A file archive, read-only or, with `for_editing`, holding its update lock.
  [[nodiscard]] static Result<std::shared_ptr<Loaded>> load_file(const std::filesystem::path& file, bool for_editing,
                                                                 const compat::Profile& profile, const db::UnpackOptions& unpack);
  /// Where a project's archive ("/folder/name") is kept, read on the project's thread.
  struct ProjectItem {
    std::string path;
    std::string name;
    std::filesystem::path data_dir;
    std::string read_only;  ///< why its file can't be changed
  };
  [[nodiscard]] static Result<ProjectItem> locate(const project::Project& project, const std::string& project_path);
  /// A project's archive, on any thread.
  [[nodiscard]] static Result<std::shared_ptr<Loaded>> load_project(const ProjectItem& item, const compat::Profile& profile,
                                                                    const db::UnpackOptions& unpack, const db::StoreOptions& store);
  /// A new file archive written at `file` (FileDataTypeManager.createFileArchive), open for
  /// editing.
  [[nodiscard]] static Result<std::shared_ptr<Loaded>> create_file(const std::filesystem::path& file,
                                                                   const std::optional<edit::ArchiveArchitecture>& architecture,
                                                                   const compat::Profile& profile, const db::UnpackOptions& unpack);
  /// A new archive in the project at "/folder/name", its first version saved.
  [[nodiscard]] static Result<std::shared_ptr<Loaded>> create_project(project::Project& project, const std::string& project_path,
                                                                      const std::optional<edit::ArchiveArchitecture>& architecture,
                                                                      const compat::Profile& profile, const db::UnpackOptions& unpack,
                                                                      const db::StoreOptions& store);

  explicit ArchiveDocument(std::shared_ptr<Loaded> loaded, QObject* parent = nullptr);
  ~ArchiveDocument() override;

  [[nodiscard]] Kind kind() const;
  /// The archive's name: a file's without .gdt, a project file's.
  [[nodiscard]] QString name() const;
  /// A file archive's file.
  [[nodiscard]] const std::filesystem::path& file() const;
  /// A project archive's "/folder/name".
  [[nodiscard]] const std::string& project_path() const;
  /// Where it's from, for messages and the recent list: the file, or the project path.
  [[nodiscard]] QString location() const;

  /// Whether it can be changed now: a file archive open for editing, a project one that isn't
  /// read-only.
  [[nodiscard]] bool editable() const;
  /// Why a project archive can't be changed (its file's read-only, a newer Ghidra's), or why a
  /// file archive can't be opened for editing; empty if it can be.
  [[nodiscard]] const QString& read_only_reason() const;
  /// A file archive: read again from its file holding the update lock, or Errc::Locked saying
  /// who holds it. As FileArchive.acquireWriteLock.
  [[nodiscard]] Result<void> open_for_editing(const compat::Profile& profile, const db::UnpackOptions& unpack);
  /// A file archive open for editing: its update lock handed over (to delete its file), and it
  /// can't be changed from then on; null if it holds none.
  [[nodiscard]] std::unique_ptr<project::FileLock> take_lock();
  /// A file archive: what's unsaved thrown away, read again from its file, the lock let go. As
  /// FileArchive.releaseWriteLock; the caller asks to save first.
  [[nodiscard]] Result<void> close_for_editing(const compat::Profile& profile, const db::UnpackOptions& unpack);

  /// The types as they are now.
  [[nodiscard]] const program::DataTypeManager& types();
  [[nodiscard]] edit::Editor& editor();

  /// Applies a ChangeSet of type ops as one step of undo named by its label, all or nothing.
  /// `type_sources` and `program_sources` are the managers and programs its items may take from.
  [[nodiscard]] Result<changeset::Applied> apply(const changeset::ChangeSet& changes,
                                                 std::function<const program::DataTypeManager*(const std::string&)> type_sources = {},
                                                 std::function<listing::ListingModel*(const std::string&)> program_sources = {},
                                                 std::function<std::optional<changeset::LanguageInfo>(const std::string&)> language_info = {});
  /// Runs an edit as one step of undo called `name`.
  [[nodiscard]] Result<void> edit(const QString& name, const std::function<Result<void>(edit::Editor&)>& body);

  [[nodiscard]] bool can_undo() const;
  [[nodiscard]] bool can_redo() const;
  [[nodiscard]] QString undo_name() const;
  [[nodiscard]] QString redo_name() const;
  [[nodiscard]] Result<void> undo();
  [[nodiscard]] Result<void> redo();

  /// It differs from what's saved.
  [[nodiscard]] bool unsaved() const;
  /// A file archive packed to its file (holding the lock Ghidra holds while it writes one); a
  /// project archive's next version.
  [[nodiscard]] Result<void> save();
  /// Why a project archive can't be saved now (its project's files are being archived), or "";
  /// asked before each save.
  void set_write_gate(std::function<QString()> gate) { write_gate_ = std::move(gate); }
  /// A file archive written to another file, which it is from then on, open for editing there
  /// (FileArchive.saveAs). `file` gets .gdt if it hasn't.
  [[nodiscard]] Result<void> save_as(std::filesystem::path file);
  /// GdtExporter: a project archive, as saved, written to a new file archive at `file`
  /// (.gdt added if it hasn't one); the archive stays the project's.
  [[nodiscard]] Result<void> export_file(std::filesystem::path file);

 Q_SIGNALS:
  /// The types changed: an edit, undo, redo or reading the file again.
  void changed();
  /// unsaved(), editable(), can_undo() or can_redo() changed.
  void state_changed();

 private:
  void after_step(int direction);
  void adopt(std::shared_ptr<Loaded> loaded);

  std::shared_ptr<Loaded> loaded_;
  QString read_only_reason_;
  std::function<QString()> write_gate_;
};

/// A file name with Ghidra's archive extension (FileDataTypeManager.convertFilename).
[[nodiscard]] std::filesystem::path with_archive_extension(std::filesystem::path file);

}  // namespace geryon::ui
