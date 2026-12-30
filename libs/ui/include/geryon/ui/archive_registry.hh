#pragma once

#include <QObject>
#include <QString>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/create.hh"

class QWidget;

namespace geryon::compat {
struct Profile;
}
namespace geryon::settings {
class Store;
}
namespace geryon::program {
class DataTypeManager;
struct SourceArchiveRecord;
}

namespace geryon::ui {

class ArchiveDocument;
class ProjectSession;

/// The data type archives open in a workspace, which its windows' Data Types panels
/// share: file archives (.gdt) and the project's, each opened once, on a worker thread. The
/// ones open and the ones opened last (data_types.recent_count) are remembered per project, in
/// its sidecar (ui/data_types.json); one remembered that can't be opened again is missing, as
/// Ghidra shows one, until it's removed.
class ArchiveRegistry : public QObject {
  Q_OBJECT

 public:
  /// Where an archive is: a file, or a project's "/folder/name".
  struct Place {
    bool project = false;
    std::string path;
    friend bool operator==(const Place&, const Place&) = default;
    /// The archive's name: the file's without .gdt, or the project file's.
    [[nodiscard]] QString name() const;
  };
  struct Missing {
    Place place;
    QString why;
    bool referenced = false;  ///< a program's, not looked for again at the start
  };

  ArchiveRegistry(settings::Store& store, ProjectSession& session, QObject* parent = nullptr);
  ~ArchiveRegistry() override;

  /// The open archives, in the order they opened.
  [[nodiscard]] const std::vector<ArchiveDocument*>& archives() const { return archives_; }
  [[nodiscard]] ArchiveDocument* find(const Place& place) const;
  [[nodiscard]] static Place place_of(const ArchiveDocument& archive);
  [[nodiscard]] const std::vector<Missing>& missing() const { return missing_; }
  void forget_missing(const Place& place);
  /// The archives opened last, the newest first.
  [[nodiscard]] const std::vector<Place>& recent() const { return recent_; }
  /// One taken off the recent list.
  void forget_recent(const Place& place);
  void clear_recent();

  using Done = std::function<void(Result<ArchiveDocument*>)>;
  /// Opens an archive, or gives the one open there; `done` is called on this thread.
  void open(const Place& place, Done done = {});
  /// Makes a new archive there and opens it: a file archive open for editing, or a project's.
  [[nodiscard]] Result<ArchiveDocument*> create(const Place& place, const std::optional<edit::ArchiveArchitecture>& architecture);
  /// Closes an archive, unsaved changes and all (confirm_close asks first).
  void close(ArchiveDocument* archive);
  /// Asks once whether to save the unsaved ones of `closing` (every archive, if none's given), and
  /// saves them if it's told to; a save that fails is tried again or left unsaved, as the user
  /// says. False if the user cancels.
  [[nodiscard]] bool confirm_close(QWidget* parent, std::vector<ArchiveDocument*> closing = {});
  /// Opening is under way.
  [[nodiscard]] bool opening() const { return !waiting_.empty(); }

  /// The selected Ghidra install's compatibility profile (the newest known without one) and root.
  [[nodiscard]] const compat::Profile* profile() const;
  [[nodiscard]] std::filesystem::path install_root() const;
  /// The archives the install ships (its typeinfo folders), by path.
  [[nodiscard]] std::vector<std::filesystem::path> standard_archives() const;
  /// Where file archives are looked for by name (data_types.archive_paths, Ghidra's archive
  /// paths): what the setting names, then the install's typeinfo folders.
  [[nodiscard]] std::vector<std::filesystem::path> search_paths() const;
  /// A file archive found by name ("windows_vs12_64") on the search paths, recursively.
  [[nodiscard]] std::optional<std::filesystem::path> find_by_name(const std::string& name) const;

  /// GdtLoader: a file archive's file copied into the open project as a project archive
  /// at `folder`/`name`, which must be free; its path in the project.
  [[nodiscard]] Result<std::string> copy_to_project(const std::filesystem::path& file, const std::string& folder, const std::string& name);
  /// The project's data type archives, "/folder/name", every folder's.
  [[nodiscard]] std::vector<std::string> project_archives() const;
  /// Opens the archives a program's types came from (data_types.open_referenced), as Ghidra
  /// opens them with it: file archives found by name on the search paths, the project's by
  /// name; one not found is missing. Once per program while the project's open.
  void open_referenced(const QString& program, const program::DataTypeManager& types);
  /// Where a source archive a manager's types came from is (one of its records): a file archive
  /// found by name on the search paths, the project's by name; none if it isn't found.
  [[nodiscard]] std::optional<Place> place_for(const program::SourceArchiveRecord& record) const;

  /// Where the open and recent archives are kept for the open project (or the user, without one).
  [[nodiscard]] std::filesystem::path state_file() const;
  void save_state() const;
  /// Opens what's remembered for the project just opened.
  void restore_state();
  /// Closes every archive without asking (the project's closing).
  void close_all();

 Q_SIGNALS:
  void added(geryon::ui::ArchiveDocument* archive);
  void removing(geryon::ui::ArchiveDocument* archive);
  /// The open, missing or recent archives changed.
  void changed();

 private:
  void finish_open(const Place& place, Result<ArchiveDocument*> result);
  void remember(const Place& place);
  void adopt(ArchiveDocument* archive);

  settings::Store& store_;
  ProjectSession& session_;
  std::vector<ArchiveDocument*> archives_;
  std::vector<Missing> missing_;
  std::vector<Place> recent_;
  std::vector<std::pair<Place, std::vector<Done>>> waiting_;
  bool restoring_ = false;
  std::vector<QString> referenced_done_;  ///< the programs whose archives have been opened
};

}  // namespace geryon::ui
