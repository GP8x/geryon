#pragma once

#include <QObject>
#include <QString>

#include <filesystem>
#include <functional>
#include <memory>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"
#include "geryon/settings/watch.hh"

namespace geryon::project {
class ArchiveView;
class Project;
struct Locator;
}  // namespace geryon::project

namespace geryon::ui {

/// The project a window has open: a Ghidra project, or a .gar archive browsed in place. A project
/// opens for writing, holding Ghidra's lock as Ghidra does, unless Ghidra has it open (then
/// project.locked_open decides), someone else owns it, or it uses a storage layout Geryon can't
/// write; then it opens read-only and says why.
class ProjectSession : public QObject {
  Q_OBJECT

 public:
  explicit ProjectSession(settings::Store& store, QObject* parent = nullptr);
  ~ProjectSession() override;

  /// Asked when Ghidra has the project open and project.locked_open is "offer": true opens a
  /// read-only snapshot, false cancels. Gets the lock's description.
  using ConfirmLocked = std::function<bool(const std::string& lock)>;
  /// Asked when an index doesn't read: true rebuilds it from the files, as Ghidra would.
  /// Gets the problem.
  using ConfirmRebuild = std::function<bool(const std::string& problem)>;

  /// Opens a project (its .gpr, .rep, or path without extension) or a .gar, replacing the
  /// open one. A canceled open is an error with Errc::PermissionDenied.
  [[nodiscard]] Result<void> open(const std::filesystem::path& path, const ConfirmLocked& confirm_locked,
                                  const ConfirmRebuild& confirm_rebuild = {});
  /// Creates a project and opens it.
  [[nodiscard]] Result<void> create(const std::filesystem::path& dir, const std::string& name);
  /// Renames and/or moves the open project (closing it meanwhile, reopening it after; it
  /// reopens where it was if that fails).
  [[nodiscard]] Result<void> relocate(const std::filesystem::path& dir, const std::string& name);
  void close();

  [[nodiscard]] bool writable() const { return writable_ != nullptr; }

  /// The settings context of the open project: its layer (<Project>.geryon/settings.toml and
  /// conf.d) loads as it opens.
  [[nodiscard]] settings::Context context() const;
  /// Writes the project's settings layer to its sidecar.
  [[nodiscard]] Result<void> save_project_settings();

  /// Lets go of the project's lock while headless Ghidra works on it; the tree stays,
  /// read-only, with `why` as the reason.
  [[nodiscard]] Result<void> hand_over(const QString& why);
  /// Takes the project back after the fallback: reads it again, writable unless something
  /// else took the lock meanwhile (then read-only, saying so).
  [[nodiscard]] Result<void> take_back();

  // Project-tree edits; each emits changed() on success.
  [[nodiscard]] Result<void> create_folder(const std::string& parent_path, const std::string& name);
  [[nodiscard]] Result<void> rename(const std::string& path, const std::string& new_name);
  [[nodiscard]] Result<void> move(const std::string& path, const std::string& new_parent_path);
  [[nodiscard]] Result<void> remove(const std::string& path);

  [[nodiscard]] bool is_open() const { return project_ != nullptr; }
  [[nodiscard]] const project::Project* project() const { return project_; }
  /// The project, to import into; none when it's read-only.
  [[nodiscard]] project::Project* writable_project() const { return writable_; }
  /// Says the project tree changed other than by an edit here: an import.
  void touched() { Q_EMIT changed(); }
  /// A native import is writing to the project on a worker: headless Ghidra's jobs wait
  /// to take it or give it back until it's done.
  void set_busy(bool busy) {
    busy_ = busy;
    if (!busy) Q_EMIT idle();
  }
  [[nodiscard]] bool busy() const { return busy_; }
  /// The project's files are being read whole (an archive of it is written): until let go with
  /// an empty `why`, the project tree's edits and moving the project are refused with `why`
  /// ("Tiny is being archived"), and so is a save of its programs. Edits in memory go on.
  void hold_files(QString why) { held_ = std::move(why); }
  [[nodiscard]] const QString& files_held() const { return held_; }
  /// Whether the open project is the one at `project`.
  [[nodiscard]] bool holds(const project::Locator& project) const;
  /// The project's name (or the archive's file name).
  [[nodiscard]] QString name() const;
  /// The .gpr marker or the .gar file.
  [[nodiscard]] const std::filesystem::path& path() const { return path_; }
  [[nodiscard]] bool is_archive() const { return archive_ != nullptr; }
  /// Why the project is read-only, for the panel's banner.
  [[nodiscard]] const QString& read_only_reason() const { return read_only_reason_; }

 Q_SIGNALS:
  void opened();
  /// Just before closing, while project() and path() still say which project it is.
  void about_to_close();
  void closed();
  /// The project tree changed (an edit here).
  void changed();
  /// A native import is done with the project.
  void idle();

 private:
  [[nodiscard]] Result<void> edited(Result<void> r);
  void adopt(std::unique_ptr<project::Project> p, const std::filesystem::path& marker, QString reason);
  /// The project's settings files are read again when they change: an edit outside Geryon (by
  /// hand, a pull of a shared project) applies while the project is open.
  void watch_settings();
  void reload_settings(const std::string& id);

  settings::Store& store_;
  std::string settings_id_;  ///< the project layer's context id (the .gpr path), when loaded
  project::Project* writable_ = nullptr;
  std::unique_ptr<project::Project> owned_;
  std::unique_ptr<project::ArchiveView> archive_;
  const project::Project* project_ = nullptr;
  std::filesystem::path path_;
  QString read_only_reason_;
  bool busy_ = false;
  QString held_;  ///< why the project's files can't be written now; empty when they can
  bool settings_watched_ = false;  ///< the project's folder existed when its watch began
  /// Last, so it stops first: its thread asks for reloads on this one's.
  std::unique_ptr<settings::ConfigWatcher> settings_watcher_;
};

}  // namespace geryon::ui
