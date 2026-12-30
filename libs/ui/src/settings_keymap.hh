#pragma once

#include <QFont>
#include <QKeyCombination>
#include <QKeySequence>
#include <QList>
#include <QPointer>
#include <QWidget>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "geryon/ui_core/keymap.hh"

class QHBoxLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QStandardItemModel;
class QTimer;
class QTreeView;
class QVBoxLayout;

namespace geryon::ui {
class CommandRegistry;
class KeymapManager;
}  // namespace geryon::ui

namespace geryon::ui::settings_window {

/// Takes the next key, or two for a chord ("G, G"), saying "Press keys…" until then. Escape
/// alone cancels; a pause after the first key ends it there.
class KeyRecorder final : public QWidget {
  Q_OBJECT

 public:
  KeyRecorder(int steps, QWidget* parent);

 Q_SIGNALS:
  void recorded(const QKeySequence& keys);
  void cancelled();

 protected:
  bool event(QEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  void focusOutEvent(QFocusEvent* event) override;
  void paintEvent(QPaintEvent* event) override;
  [[nodiscard]] QSize sizeHint() const override;

 private:
  void finish();

  int steps_;
  QList<QKeyCombination> keys_;
  QTimer* pause_ = nullptr;
  bool done_ = false;
};

/// The Keymap page's commands, by category: each with its keys, where they work and where they
/// come from (the preset, or you). Keys are recorded in the row; keys another command has where
/// this one works are asked about first.
class KeymapPage final : public QWidget {
  Q_OBJECT

 public:
  /// `editable` false shows the keys without letting them change (the switch on a project).
  KeymapPage(CommandRegistry& commands, KeymapManager& keymaps, bool editable, QFont code, QWidget* parent);
  ~KeymapPage() override;

  /// The preset's choice, for the page's head; `choose` sets input.keymap.
  [[nodiscard]] QWidget* make_preset(std::function<void(const std::string&)> choose, QWidget* parent);
  /// Opens a command's category and shows its row, selected.
  void show_command(const QString& id);
  /// Starts recording keys in a command's row: they replace its keys, or join them (`add`).
  void record(const QString& id, bool add = false);
  /// Gives a command keys as recorded, asking first when another command has them where this one
  /// works.
  void take_keys(const QString& id, const QKeySequence& keys, bool add);
  void remove_keys(const QString& id);
  /// Gives a command its preset's keys again.
  void reset(const QString& id);
  /// Only the rows of a kind: empty for all, "changed", "conflicts" or "unbound".
  void set_filter(const QString& kind);
  /// Rows whose title, id, category or keys have each word; `by_key`: rows with exactly that key.
  void set_search(const QString& text, bool by_key = false);
  [[nodiscard]] int count(const QString& kind) const;
  [[nodiscard]] int command_count() const { return static_cast<int>(list_.size()); }

 Q_SIGNALS:
  void bindings_changed();
  /// Import Ghidra's Keys was asked for.
  void import_ghidra();

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  struct Command {
    QString id, title, category, where;
    QStringList keys;  ///< portable text
    const QObject* scope = nullptr;
    bool mine = false;
    bool conflict = false;
  };

  void gather();
  void rebuild();
  void apply_filter();
  void fit();
  void fit_columns();
  void update_chips();
  [[nodiscard]] bool matches(const Command& c) const;
  /// Writes `keys` for `id`, and what's left of others' keys after giving theirs up; `said`: with
  /// that in a toast, and Undo.
  void assign(const QString& id, const QStringList& keys, const std::vector<std::pair<QString, QStringList>>& others, const QString& said = {});
  /// Makes `next` your keys, saying so with Undo where `said` has something to say.
  void keep(const Bindings& next, const QString& said);
  /// Puts the recorder over its row's keys, where they are now.
  void place_recorder();
  /// A note under the table: what a key is to another command, with what can be done about it.
  void show_note(bool warning, const QString& html, const std::vector<std::pair<QString, std::function<void()>>>& actions, const QString& about);
  void clear_note();
  void row_menu(const QModelIndex& index, QPoint global);
  void find_by_key();
  void scroll_to(const QModelIndex& index);
  [[nodiscard]] const Command* find(const QString& id) const;
  [[nodiscard]] QModelIndex index_of(const QString& id, int column) const;
  [[nodiscard]] QString preset_name() const;

  CommandRegistry& commands_;
  KeymapManager& keymaps_;
  bool editable_;
  std::vector<Command> list_;
  QStandardItemModel* model_ = nullptr;
  QTreeView* view_ = nullptr;
  QHBoxLayout* bar_ = nullptr;
  QLabel* none_ = nullptr;  ///< in the table's place while nothing matches
  QVBoxLayout* layout_ = nullptr;
  QLineEdit* search_ = nullptr;
  QPushButton* by_key_button_ = nullptr;
  QPointer<KeyRecorder> finding_;
  QPointer<KeyRecorder> recorder_;
  QString recording_;  ///< the command whose keys it takes
  std::map<QString, QPushButton*> chips_;
  QPointer<QWidget> note_;
  QString filter_;
  QString search_text_;
  bool by_key_ = false;
  bool arranging_ = false;
  std::set<QString> open_;  ///< the categories opened
};

}  // namespace geryon::ui::settings_window
