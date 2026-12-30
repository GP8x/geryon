#pragma once

// The sync dialog: the types a program or archive took from one source archive, each with
// how it stands with the archive's own (DataTypeSyncInfo), Ghidra's compare pane below, and
// Update, Commit, Revert and Disassociate side by side, each on the ticked rows it suits. Every
// change is a ChangeSet step; a commit is a step in each of the two.

#include <QFont>
#include <QJsonArray>
#include <QString>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/ui/form_dialog.hh"

class QAction;
class QLabel;
class QLineEdit;
class QPushButton;
class QSortFilterProxyModel;
class QTableView;
class QToolButton;

namespace geryon::changeset {
struct ChangeSet;
}
namespace geryon::program {
class DataTypeManager;
}

namespace geryon::ui {

class ArchiveDocument;
class EmptyStack;
class NoticeBar;
class SyncTableModel;
class TypeCompareView;
struct Ask;

class SyncDialog : public FormDialog {
  Q_OBJECT

 public:
  /// What the dialog works with: the client (a program or an archive) and the source archive.
  struct Host {
    QString client_name;
    /// The client's types as they are now; none once it's gone.
    std::function<const program::DataTypeManager*()> client_types;
    /// Why the client can't be changed, empty if it can.
    std::function<QString()> client_read_only;
    /// The source archive, if it's open.
    std::function<ArchiveDocument*()> source;
    /// The names the ChangeSets give each side by ("program:<path>", "archive:<location>").
    std::string client_ref;
    /// Applies a ChangeSet to the client, as one step.
    std::function<Result<void>(const changeset::ChangeSet&)> apply_client;
    /// The managers a ChangeSet's items name, by their refs.
    std::function<const program::DataTypeManager*(const std::string&)> sources;
    /// Opens the source archive where it can be found; `done` when it is (or can't be).
    std::function<void(std::function<void(Result<ArchiveDocument*>)>)> open_source;
    /// Opens a file archive for editing.
    std::function<Result<void>(ArchiveDocument*)> open_for_editing;
    /// Opens the setting of where file archives are found by name.
    std::function<void()> edit_archive_paths;
    /// The client's last step's name, empty when it has none to undo.
    std::function<QString()> client_undo_name;
    /// Takes the client's last step back.
    std::function<Result<void>()> undo_client;
  };
  /// The operations, as the buttons name them.
  enum class Op { Update, Commit, Revert, Disassociate };

  SyncDialog(Host host, std::int64_t archive_id, const QFont& code_font, QWidget* parent = nullptr);
  ~SyncDialog() override;

  /// The source archive's name: the open archive's, else its record's.
  [[nodiscard]] QString source_name() const;
  /// Reads every row's state again (after a change either side).
  void reload();
  /// Runs an operation on the ticked rows it suits and says what it did on a toast with Undo; a
  /// commit that writes over changes made in the archive asks first.
  void run(Op op);
  /// Ghidra's Refresh Sync Indicators.
  void refresh();
  /// Selects a type's row, showing it in the compare pane.
  void select(std::int64_t id);
  /// Ticks or clears a type's row.
  void set_ticked(std::int64_t id, bool ticked);
  /// How the dialog asks a question (a card by default): tests answer it.
  void set_asker(std::function<bool(const QString& title, const QString& text)> ask) { ask_ = std::move(ask); }

  // For tests.
  [[nodiscard]] QTableView* table() const { return table_; }
  [[nodiscard]] TypeCompareView* compare() const { return compare_; }
  [[nodiscard]] QPushButton* button(Op op) const;
  /// The rows shown: "<path>\t<state>\t<ticked>" each.
  [[nodiscard]] QStringList rows() const;

 Q_SIGNALS:
  /// A ChangeSet was applied to one side or the other.
  void changed();

 protected:
  /// Enter goes to the list: it never closes the window, which would forget the ticks.
  void keyPressEvent(QKeyEvent* event) override;

 private:
  void build(const QFont& code_font);
  void update_header();
  void update_buttons();
  void show_current();
  /// Ghidra's clean-up before a bulk sync: the types out of sync only by their times synced.
  void clean_up();
  [[nodiscard]] Result<void> apply_client(const QString& label, const QJsonArray& items);
  [[nodiscard]] Result<void> apply_source(const QString& label, const QJsonArray& items);
  [[nodiscard]] std::string source_ref() const;
  [[nodiscard]] bool ask(const Ask& question);
  /// Ticks the rows shown.
  void tick_shown();
  /// Clears every tick, those of rows the filter hides too.
  void untick_all();
  /// The list, or why there's nothing in it.
  void update_empty();
  /// Opens the source archive, or says in a bar under the header why it couldn't be.
  void open_source();
  /// Opens the source archive for editing, or says in a bar under the header why it couldn't be.
  void open_source_for_editing();
  /// The bar under the header: what went wrong, and what can be done about it. It goes once the
  /// archive is open (`opening`), else once it's open for editing or closed.
  void show_notice(const QString& title, const QString& text, const QList<QAction*>& actions, bool opening);
  void clear_notice();

  Host host_;
  std::int64_t archive_id_ = 0;
  std::function<bool(const QString&, const QString&)> ask_;
  SyncTableModel* model_ = nullptr;
  QSortFilterProxyModel* proxy_ = nullptr;
  QTableView* table_ = nullptr;
  TypeCompareView* compare_ = nullptr;
  EmptyStack* list_ = nullptr;
  QWidget* header_row_ = nullptr;
  QLabel* header_ = nullptr;
  QPushButton* open_ = nullptr;
  QPushButton* open_editing_ = nullptr;
  NoticeBar* notice_ = nullptr;
  bool notice_opening_ = false;
  QLineEdit* filter_ = nullptr;
  std::vector<QToolButton*> state_toggles_;
  QPushButton* buttons_[4] = {};
  QPushButton* refresh_ = nullptr;
};

}  // namespace geryon::ui
