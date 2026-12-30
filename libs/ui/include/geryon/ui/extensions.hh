#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QString>

#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"

class QTimer;
class QWidget;

namespace geryon::ui {

class ProgramDocument;
class Workspace;

/// An extension's action: a command of the application's, run as a script run.
struct ExtensionAction {
  QString id;  ///< "<module>.<function>"
  QString title, description;
  QString context;    ///< "listing" or "decompiler": the right-click menu it is in; or none
  QString menu, key;  ///< where its decorator asks to be put
  QString path;       ///< its extension's file or folder
  QJsonArray params;  ///< its function's, as a script's are described
};

/// An extension's column of a table panel.
struct ExtensionColumn {
  QString id;  ///< "<module>.<function>"
  QString title;
  std::string table;  ///< the panel's id: functions, symbol_table, strings, data or memory_map
  bool numeric = false;
};

/// A cell of an extension's column, once computed.
struct ExtensionCell {
  QString text;
  std::optional<double> number;  ///< what it sorts by, for a number
  bool error = false;            ///< its function raised: `text` says what
};

/// An extension's annotation: text it adds where the listing or the decompiler shows a place.
struct ExtensionAnnotation {
  QString id, title;
  QString where;  ///< "listing" or "decompiler"
};

/// An extension's analyzer, as the analysis runs it.
struct ExtensionAnalyzer {
  QString id, title, description;
  QString kind;  ///< what wakes it: "bytes", "instructions", "functions", "function_modifiers", "function_signatures" or "data"
  int priority = 10000;
  bool default_enabled = true;
};

/// What became of an extension as it was imported.
struct ExtensionLoaded {
  QString path, module;
  QString error;     ///< the traceback, if it failed: it declared nothing
  int declared = 0;  ///< how many things it declared
};

/// The workspace's extensions: Python modules imported from the user's `extensions`
/// folder, those `scripting.extension_directories` names and a trusted project's, when the
/// application starts and as what they would be changes, and what they declare.
class Extensions : public QObject {
  Q_OBJECT

 public:
  explicit Extensions(Workspace& workspace);
  ~Extensions() override;

  /// The folders extensions are imported from, as things stand: the user's, the setting's, and
  /// the open project's if it is trusted.
  [[nodiscard]] std::vector<std::filesystem::path> folders() const;
  /// The extensions in them: each .py file and package folder, in name order, less those
  /// scripting.extensions.disabled names. None while scripting.extensions.enabled is off.
  [[nodiscard]] std::vector<std::filesystem::path> found() const;
  /// Imports what is found again, in place of what was imported (Reload Extensions).
  void reload();
  /// Imports what is found if it isn't what was imported: at start, and as a project opens or
  /// closes, is trusted, or the settings change. Nothing to import and nothing imported starts
  /// nothing.
  void load_if_changed();

  /// An import is under way.
  [[nodiscard]] bool loading() const { return loading_; }
  /// What the last import found, and what became of each.
  [[nodiscard]] const std::vector<ExtensionLoaded>& loaded() const { return loaded_; }
  /// Why the last import couldn't be done at all, if it couldn't.
  [[nodiscard]] const QString& failure() const { return failure_; }
  [[nodiscard]] const std::vector<ExtensionAction>& actions() const { return actions_; }
  [[nodiscard]] const ExtensionAction* action(const QString& id) const;
  [[nodiscard]] const std::vector<ExtensionColumn>& columns() const { return columns_; }
  [[nodiscard]] const std::vector<ExtensionAnnotation>& annotations() const { return annotations_; }
  [[nodiscard]] const std::vector<ExtensionAnalyzer>& analyzers() const { return analyzers_; }
  /// Whether some annotation is shown in the listing or the decompiler (`where`): one is
  /// declared there, scripting.annotations.enabled, and not every one is hidden.
  [[nodiscard]] bool annotates(const QString& where) const;
  /// The listing's annotations of the code unit at an address, together, once computed (as a
  /// cell is: `text`, and whether one of them raised); none until then, when it is asked for, and
  /// none where nothing annotates the listing.
  const ExtensionCell* listing_annotation(const std::shared_ptr<ProgramDocument>& document, program::Address at);
  /// The decompiler's annotations of a function, each with the address it is of ("space:hex"),
  /// once computed; none until then, when they are asked for, and none where nothing annotates
  /// the decompiler. Whether one of them raised, in `failed`.
  std::optional<std::vector<std::pair<QString, QString>>> decompiler_annotations(const std::shared_ptr<ProgramDocument>& document, program::Address entry,
                                                                                bool* failed = nullptr);

  /// A cell of a column for a row of a program, if it has been computed; if not, none, and it is
  /// asked for: on Python's thread, a batch at a time (scripting.columns.batch_size), each batch
  /// one program's and one column's, cells_ready() as it comes. Kept until the program changes.
  /// `name` tells rows at one address apart (a symbol's full name).
  const ExtensionCell* cell(const std::shared_ptr<ProgramDocument>& document, const QString& column, program::Address at, const QString& name = {});

  /// Runs an action in the window in front: its dialog first, if it has parameters to
  /// ask for, then a run with where the cursor is now. Gives why it can't, or nothing once it is
  /// queued or its dialog is open.
  std::optional<QString> run(const QString& id, QWidget* parent);

  /// Tells the hooks what happens to a program: it opening and closing, its changes, its
  /// cursor's moves and its analyses. The workspace calls it for each it opens.
  void watch(const std::shared_ptr<ProgramDocument>& document);
  /// Queues an event for the hooks on it, if any has one: `event` is its name, the rest what it
  /// says. One of a run (`coalesce`) takes the place of the one before it of the same program
  /// still waiting, and waits scripting.hooks.delay for the next.
  void fire(const QString& event, QJsonObject what, bool coalesce = false);
  /// The events some hook is on.
  [[nodiscard]] const std::set<QString>& hooked() const { return hooked_; }
  /// The workspace is going: nothing more is imported, fired or run.
  void stop();

 Q_SIGNALS:
  /// An import ended: what the extensions declare may be different.
  void changed();
  /// A column's cells came for a program; with no column, all of its cells were dropped.
  void cells_ready(const QString& program, const QString& column);

 private:
  void import(std::vector<std::filesystem::path> paths);
  void take(const QString& json, const QString& failure);
  void queue(const ExtensionAction& action, QJsonObject values);
  /// Sends what is waiting to Python, unless some of it is still being called.
  void flush();
  /// Sends a batch of the cells asked for, unless one is with Python.
  void send_cells();
  void take_cells(int ticket, const QString& json, const QString& failure);
  /// Forgets a program's cells: it changed.
  void drop_cells(const QString& program);

  Workspace& workspace_;
  std::optional<std::vector<std::filesystem::path>> imported_;  ///< what the last import was asked for
  std::optional<std::vector<std::filesystem::path>> pending_;   ///< asked for while one was under way
  bool loading_ = false;
  std::vector<ExtensionLoaded> loaded_;
  QString failure_;
  std::vector<ExtensionAction> actions_;
  std::map<QString, QJsonObject> last_values_;  ///< each action's dialog's, the last time
  // Hooks.
  std::set<QString> hooked_;
  std::vector<QJsonObject> waiting_;  ///< events not yet sent, in order
  bool firing_ = false;               ///< a batch is with Python
  QTimer* delay_ = nullptr;           ///< a run of coalesced events, waited out
  bool stopped_ = false;
  // Columns and annotations: an annotation's cells are a column's, "@listing" or
  // "@decompiler", by the code unit or the function they are of.
  std::vector<ExtensionColumn> columns_;
  std::vector<ExtensionAnnotation> annotations_;
  std::vector<ExtensionAnalyzer> analyzers_;
  struct ProgramCells {
    std::weak_ptr<ProgramDocument> document;
    std::uint64_t generation = 0;                                 ///< what results must match to be kept
    std::map<QString, std::map<QString, ExtensionCell>> cells;   ///< by column, then row
    std::map<QString, std::vector<QJsonObject>> wanted;          ///< by column: rows asked for, not sent yet
    std::map<QString, std::set<QString>> asked;                  ///< by column: rows asked for, sent or not
  };
  std::map<QString, ProgramCells> programs_;  ///< by the program's path
  std::uint64_t generations_ = 0;
  struct Batch {
    int ticket = 0;  ///< none with Python
    QString program, column;
    std::uint64_t generation = 0;
    std::vector<QString> rows;
  } batch_;
  QTimer* cells_timer_ = nullptr;
  settings::Store::Subscription settings_;
};

}  // namespace geryon::ui
