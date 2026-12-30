#pragma once

// The Results panel: SARIF logs of the program in front, a tab each. Each result
// placed in the program (address, source line or logical location) or said why not; its detail
// with the rule's help, its places and its code flows' steps, a row each that goes there. Each log draws as overlay
// layers by level (error, warning, note) in every view. Nothing is applied to the program but by
// Bookmark Results…, which shows what it would set before it does, one step of undo.

#include <QPointer>
#include <QWidget>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "geryon/analysis/sarif.hh"
#include "geryon/formats/sarif.hh"

class QAction;
class QLabel;
class QTabBar;
class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::settings {
class Store;
}

namespace geryon::ui {

class ChoiceChip;
class EmptyStack;
class Overlays;
class ProgramDocument;
class TablePanel;

class SarifPanel : public QWidget {
  Q_OBJECT

 public:
  SarifPanel(settings::Store& store, Overlays& overlays, QWidget* parent = nullptr);
  ~SarifPanel() override;

  /// The program in front; its logs show.
  void set_document(const std::shared_ptr<ProgramDocument>& document);
  /// What a program with no log offers: Open SARIF Log.
  void set_open_log(QAction* open);
  /// Reads a log and places it in the program in front: "" or why not.
  QString open_log(const QString& path);
  /// Asks for a log.
  void open_asked();
  void close_current();

  // For tests and the commands.
  [[nodiscard]] int log_count() const;
  [[nodiscard]] int shown_rows() const;
  void set_level(const QString& level);
  void set_filter(const QString& text);
  /// The shown row's result, placed.
  [[nodiscard]] const analysis::sarif::Placed* placed(int row) const;
  /// What's said of the chosen result, its places and steps too.
  [[nodiscard]] QString detail() const;
  void choose(int row);
  /// Bookmark Results: the shown results placed, a "SARIF" bookmark each with its rule as the
  /// category, one step. With `toast`, a toast says so with Undo (off for tests: the status
  /// line does). How many were set.
  int bookmark_shown(bool toast = true);
  /// The shown results' addresses.
  [[nodiscard]] program::AddressSet shown_addresses() const;

 Q_SIGNALS:
  void go_to(geryon::program::Address address);
  void select(const geryon::program::AddressSet& addresses);
  void message(const QString& text);

 private:
  struct Log {
    QString file;
    formats::sarif::Log log;
    analysis::sarif::Placement placement;
    int number = 0;  ///< its layers' ids
  };
  struct Logs {
    std::weak_ptr<ProgramDocument> document;
    std::vector<std::unique_ptr<Log>> logs;
    int next = 1;
  };
  [[nodiscard]] Logs* logs_of_current();
  [[nodiscard]] Log* current_log();
  void show_tabs();
  void show_rows();
  void show_detail();
  /// The result in a row of the table, by the row's index in the rows set.
  [[nodiscard]] const analysis::sarif::Placed* result(int row) const;
  void go(const QTreeWidgetItem* item);
  void put_layers(ProgramDocument& document, const Log& log);
  void remove_layers(ProgramDocument& document, const Log& log);

  settings::Store& store_;
  Overlays& overlays_;
  std::weak_ptr<ProgramDocument> document_;
  std::map<const ProgramDocument*, Logs> by_document_;
  QTabBar* tabs_ = nullptr;
  ChoiceChip* level_ = nullptr;
  std::vector<QWidget*> of_a_log_;  ///< the bar's controls that work on the log in front
  TablePanel* table_ = nullptr;
  std::vector<std::size_t> shown_;  ///< the table's rows: which of the log's results each is
  QLabel* rule_ = nullptr;          ///< the chosen result: its rule, its message and the rule's help
  QLabel* message_ = nullptr;
  QLabel* help_ = nullptr;
  QTreeWidget* places_ = nullptr;  ///< where it is, and its code flows' steps
  EmptyStack* stack_ = nullptr;    ///< the logs, or why there are none
  EmptyStack* detail_ = nullptr;   ///< the chosen result, or that there's none
  QAction* open_ = nullptr;
};

}  // namespace geryon::ui
