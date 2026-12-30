#pragma once

#include <QDateTime>
#include <QObject>
#include <QPoint>
#include <QString>

#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/welcome_page.hh"

namespace geryon::ui {

class EditorTab;
class FallbackJobs;
class Indicators;
class LayoutManager;
class Overlays;
class MainWindow;
class ProgramDocument;
class ProgramSettings;
class ProgramTab;
class ProjectSession;
class ScriptHost;
class Extensions;
class ArchiveRegistry;
class AiHost;
class SettingsWindow;
class TaskFeeds;
class TaskRegistry;

/// What a process's windows share: the project, its tasks, the open programs and the
/// field layouts. Windows are equal: one closing leaves the others, and the project closes with
/// the last. It saves and restores the session: each window's place, docks, groups and tabs.
class Workspace : public QObject {
  Q_OBJECT

 public:
  /// `config_dir` is Geryon's configuration directory.
  Workspace(settings::Store& store, std::filesystem::path config_dir, RecentProjectsService recent);
  ~Workspace() override;

  [[nodiscard]] settings::Store& store() const { return store_; }
  [[nodiscard]] const std::filesystem::path& config_dir() const { return config_dir_; }
  [[nodiscard]] ProjectSession& session() const { return *session_; }
  [[nodiscard]] FallbackJobs& jobs() const { return *jobs_; }
  [[nodiscard]] LayoutManager& layouts() const { return *layouts_; }
  [[nodiscard]] Indicators& indicators() const { return *indicators_; }
  /// The open programs' overlays: layers drawn over every view of a program.
  [[nodiscard]] Overlays& overlays() const { return *overlays_; }
  /// The data type archives open in its windows' Data Types panels.
  [[nodiscard]] ArchiveRegistry& archives() const { return *archives_; }
  /// The AI: the profiles, where keys are kept, a service for the open project.
  [[nodiscard]] AiHost& ai() const { return *ai_; }
  [[nodiscard]] RecentProjectsService& recent() { return recent_; }
  /// Everything long-running in its windows: analysis, Ghidra's jobs, script runs, the AI's
  /// batches, imports. The analysis pill, the status bar's tasks and the Tasks panel read it.
  [[nodiscard]] TaskRegistry& tasks() const { return *tasks_; }
#ifdef GERYON_SCRIPTING
  /// Python, for this workspace's windows: made when first asked for.
  [[nodiscard]] ScriptHost& scripts();
  /// The extensions: imported as they are found, and what they declare.
  [[nodiscard]] Extensions& extensions() const { return *extensions_; }
#endif

  /// The open windows, the oldest first.
  [[nodiscard]] const std::vector<MainWindow*>& windows() const { return windows_; }
  /// The window most recently active.
  [[nodiscard]] MainWindow* active_window() const;
  /// A new window, at `at` if given, laid out as `like` when windows.new_window_layout says so.
  MainWindow* new_window(const MainWindow* like, std::optional<QPoint> at = {});
  /// What every window gets once it's built: the app's own commands.
  void set_window_setup(std::function<void(MainWindow&)> setup) { setup_ = std::move(setup); }

  /// The program, opening it if no view has it open; none without a project. Views hold it, and
  /// it goes with the last of them.
  [[nodiscard]] std::shared_ptr<ProgramDocument> document(const QString& path);
  /// The document for `path` is no longer the one to hand out, even while something still holds
  /// it: the next document(path) reads the program afresh (its file changed under it).
  void forget_document(const QString& path) { documents_.erase(path); }
  /// The program's document if it's open now; it opens none.
  [[nodiscard]] std::shared_ptr<ProgramDocument> opened(const QString& path) const;
  /// What's kept with a program, while a project is open; none in an archive.
  [[nodiscard]] ProgramSettings* program_settings(const QString& path);
  /// Lets `editor` edit for the program, which it starts on.
  void add_program_place(SettingsWindow& editor, const QString& path);
  /// Lets `editor` edit for the program, and for one of its functions, which it starts on.
  void add_function_places(SettingsWindow& editor, const QString& path, program::Address function, const QString& name);
  /// A function goes back to the program's options.
  void reset_function_options(const QString& path, program::Address function);
  /// A tab showing a program, in any window; none if there's none.
  [[nodiscard]] ProgramTab* find_tab(const QString& path) const;

  /// Where the session is kept: the open project's sidecar, else the user's state
  /// directory.
  [[nodiscard]] std::filesystem::path layout_file() const;
  void save_session();
  /// Restores the session saved for the open project (or the user's); false if none.
  bool restore_session();
  /// Closes every window, keeping the session.
  void quit();

 private:
  friend class MainWindow;
  void add_window(MainWindow* window) { windows_.push_back(window); }
  void remove_window(MainWindow* window);
  /// A window is closing: the last one takes the project with it.
  void window_closing(MainWindow& window);
  /// Tells a program what its functions with settings of their own are decompiled with.
  void update_setups(ProgramDocument& document);

  settings::Store& store_;
  std::filesystem::path config_dir_;
  RecentProjectsService recent_;
  std::unique_ptr<TaskRegistry> tasks_;  ///< outlives its feeds: they go first in the destructor
  TaskFeeds* feeds_ = nullptr;
  ProjectSession* session_ = nullptr;
#ifdef GERYON_SCRIPTING
  std::unique_ptr<ScriptHost> scripts_;  ///< goes first: it reads the windows
  Extensions* extensions_ = nullptr;
#endif
  FallbackJobs* jobs_ = nullptr;
  LayoutManager* layouts_ = nullptr;
  Indicators* indicators_ = nullptr;
  Overlays* overlays_ = nullptr;
  ArchiveRegistry* archives_ = nullptr;
  AiHost* ai_ = nullptr;
  std::vector<MainWindow*> windows_;
  std::function<void(MainWindow&)> setup_;
  std::map<QString, std::weak_ptr<ProgramDocument>> documents_;
  std::map<QString, std::weak_ptr<ProgramDocument>> snapshots_;  ///< Program Diff's, by their paths

 Q_SIGNALS:
  /// A program opened in a view is read and ready; one is gone, its last view closed.
  void document_ready(const QString& path);
  void document_closed(const QString& path);
  /// What a program's tabs say of the work a crash left in it changed: recovery_notice() says it now.
  void recovery_changed(const QString& path);

 public:
  /// Every program open now.
  [[nodiscard]] std::vector<std::shared_ptr<ProgramDocument>> open_documents() const;
  /// A snapshot Program Diff compares with: not one of the open programs, but a source
  /// Apply and the Review panel may take from, by its path, while it's held.
  void add_snapshot(const std::shared_ptr<ProgramDocument>& snapshot);
  /// Asks what to do about each document's unsaved changes. False if the user goes back.
  [[nodiscard]] bool confirm_close(QWidget* parent, const std::vector<std::shared_ptr<ProgramDocument>>& documents);
  /// The same for the documents that `closing` holds the last views of.
  [[nodiscard]] bool confirm_close_tabs(QWidget* parent, const std::vector<EditorTab*>& closing);
  [[nodiscard]] bool quitting() const { return quitting_; }

  /// When the program at `path` was last saved: the time of the version it's at on disk; invalid
  /// when that can't be read.
  [[nodiscard]] QDateTime saved_at(const QString& path) const;
  /// A program a crash left unsaved work in opens with that work recovered (in a writable project),
  /// and its tabs say so in a banner: these are its words (rich text), empty once the work is kept,
  /// discarded or saved.
  [[nodiscard]] QString recovery_notice(const ProgramDocument& document) const;
  /// Where the recovered work differs from the saved version; empty until that's been compared.
  [[nodiscard]] program::AddressSet recovered_changes(const QString& path) const;
  /// Keep: the banners go, and the recovered work stays unsaved as any other.
  void keep_recovered(const QString& path);
  /// Discard…: asks first; then the program's tabs close without asking, its recovery snapshot is
  /// cleared and the saved version opens again in their windows. False if the answer was no.
  bool discard_recovered(QWidget* parent, const QString& path);

 private:
  /// A crash's work recovered as a program opened: when its snapshot was written, and where the
  /// program differs from its saved version, found by comparing the two once both are read.
  struct Recovered {
    const ProgramDocument* document = nullptr;
    QDateTime taken;  ///< when the recovery snapshot was written
    std::optional<program::AddressSet> changes;
    std::shared_ptr<ProgramDocument> saved;  ///< the saved version, while it's read and compared
    bool kept = false;  ///< Keep came before the comparison was done: no banner, the comparison goes on
  };
  void watch_recovered(const std::shared_ptr<ProgramDocument>& document, const QDateTime& taken);
  /// Compares the recovered program with its saved version once both are read.
  void compare_recovered(const QString& path);
  /// The banner goes from the program's tabs.
  void forget_recovered(const QString& path, const ProgramDocument* document);
  std::map<QString, Recovered> recovered_;
  std::map<QString, std::unique_ptr<ProgramSettings>> program_settings_;
  settings::Store::Subscription decompiler_settings_;
  settings::Store::Subscription listing_settings_;  ///< the listing's field options
  settings::Store::Subscription processor_settings_;  ///< Processor Options
  bool quitting_ = false;
};

}  // namespace geryon::ui
