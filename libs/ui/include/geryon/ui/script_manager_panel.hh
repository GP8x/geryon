#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <filesystem>
#include <map>
#include <optional>
#include <vector>

#include "geryon/fallback/ghidra_scripts.hh"
#include "geryon/settings/store.hh"

class QFileSystemWatcher;
class QLabel;
class QLineEdit;
class QPushButton;
class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::ui {

class MainWindow;
class ScriptHost;

/// The script manager: every `.py` in the script folders, read without being run, by folder and
/// category. The folders are the user's own (scripts in Geryon's configuration directory), those of
/// scripting.directories, the system's, the bundled examples, and the open project's own (scripts
/// in its .geryon folder), which run only once that project is trusted. Run gives a @gy.script
/// script its dialog, the last values it was given in it; the most recent runs are listed first.
class ScriptManagerPanel : public QWidget {
  Q_OBJECT

 public:
  ScriptManagerPanel(settings::Store& store, ScriptHost& host, MainWindow& window, QWidget* parent = nullptr);

  /// A folder the manager lists, with whether its scripts may run.
  struct Folder {
    QString name;  ///< "My scripts", "Examples" …
    std::filesystem::path path;
    bool trusted = true;
    bool project = false;  ///< the open project's own
  };
  [[nodiscard]] std::vector<Folder> folders() const;
  /// Reads the folders again.
  void refresh();
  /// Every script listed, as "folder|category path|title|file name", in the tree's order.
  [[nodiscard]] QStringList listed() const;
  /// What a script says of itself, once read: by its file's path.
  [[nodiscard]] std::optional<QJsonObject> described(const QString& path) const;
  /// Runs a script: a decorated one through its dialog, unless `values` are given. False, with
  /// why in the status line, where it can't run (its project isn't trusted, nothing is in
  /// front for a script that works on a program, it says what it is wrongly). With `debug`, it
  /// runs under debugpy for a debugger to attach (scripting.debug.*).
  bool run(const QString& path, std::optional<QJsonObject> values = std::nullopt, bool debug = false);
  /// Rerun Last Script: the last script run, with the values it was given. False where
  /// there's none.
  bool rerun_last();
  /// Trusts the open project's scripts: kept in the user's settings.
  void trust_project();
  /// Opens a script in the user's editor, at a line.
  bool edit(const QString& path, int line = 1);
  /// A legacy Ghidra script of the list, run with Ghidra on the program in front: its
  /// dialog, then the window's run. False if it isn't one, or it didn't start.
  bool run_with_ghidra(const QString& path);
  [[nodiscard]] const fallback::GhidraScript* ghidra_script(const QString& path) const;
  /// A new script in the user's own folder, from a template, opened in the editor. Gives
  /// its path; nothing, with why in the status line, if it can't be made.
  std::optional<QString> new_script(const QString& name, bool declared);
  /// Whether every script listed has been read.
  [[nodiscard]] bool settled() const { return pending_.empty(); }
  [[nodiscard]] QString status() const;
  /// A trusted script that asks for a place of its own: a menu, a key, a toolbar button.
  /// The bundled examples ask for none: they are examples.
  struct Placement {
    QString path, title, menu, key;
    bool toolbar = false;
  };
  [[nodiscard]] std::vector<Placement> placements() const;
  /// Whether a trusted folder has a script that may ask for a place: the window reads the folders
  /// at its start for those alone, so Python isn't started for nothing.
  [[nodiscard]] bool may_place() const;
  /// The history: the most recent first, each a script's path, title and values.
  [[nodiscard]] std::vector<QJsonObject> history() const { return history_; }
  /// A script as the quick launcher offers it (Go to anything's "$"): every one listed, Geryon's and
  /// Ghidra's.
  struct Entry {
    QString path, title, folder, category, key, description;
    bool ghidra = false;    ///< run with Ghidra (run_with_ghidra)
    bool read_only = false;  ///< a Ghidra install's own
    bool trusted = true;    ///< false in a project's folder not yet trusted: listed, and it doesn't run
  };
  /// Every script listed, those run most recently first, then the tree's order; the folders are
  /// read first if they haven't been (titles follow as the scripts are read: refreshed()).
  [[nodiscard]] std::vector<Entry> entries();
  /// Runs a listed script as its row would: a Ghidra one with Ghidra, any other through run().
  bool launch(const QString& path);

 Q_SIGNALS:
  /// Every script listed has been read.
  void refreshed();
  /// What the last run printed is asked for, from the line at the foot.
  void output_wanted();

 protected:
  /// The folders are read when it is first shown: Python starts when it is first wanted.
  void showEvent(QShowEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  /// Lists a script just made, and opens it to be written.
  void show_new(const QString& path);
  void described_(int ticket, const QString& json);
  void place(QTreeWidgetItem* item, const QJsonObject& script);
  int show_matching(const class TextFilter& f);
  void remember(const QString& path, const QString& title, const QJsonObject& values);
  void load_history();
  void save_history() const;
  void show_history();
  [[nodiscard]] std::filesystem::path history_file() const;
  [[nodiscard]] QTreeWidgetItem* folder_item(const Folder& folder);
  [[nodiscard]] const Folder* folder_of(const QString& path) const;

  settings::Store& store_;
  ScriptHost& host_;
  MainWindow& window_;
  QLineEdit* filter_ = nullptr;
  class RowsFilter* filtering_ = nullptr;
  QTreeWidget* tree_ = nullptr;
  QLabel* banner_ = nullptr;
  QPushButton* trust_ = nullptr;
  QPushButton* run_ = nullptr;
  void say_status(const QString& text);
  void run_changed(int id);
  void fit_columns();
  QLabel* status_ = nullptr;
  class TableFooter* footer_ = nullptr;
  int said_run_ = -1;     ///< the run the line at the foot is about, until it's over
  bool printed_ = false;  ///< it has printed or shown something
  QFileSystemWatcher* watcher_ = nullptr;
  std::vector<Folder> folders_;
  std::map<int, QTreeWidgetItem*> pending_;  ///< what is being read, by ticket
  std::map<QString, QJsonObject> scripts_;   ///< what was read, by path
  std::map<QString, fallback::GhidraScript> ghidra_;  ///< the Ghidra scripts listed, by path
  void list_ghidra_scripts();
  std::vector<QJsonObject> history_;
  bool read_ = false;  ///< the folders have been read once
};

/// Where the bundled example scripts are: installed beside the application, or the source tree's.
[[nodiscard]] std::filesystem::path example_scripts_dir();

}  // namespace geryon::ui
