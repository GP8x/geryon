#pragma once

#include <QIcon>
#include <QPointer>
#include <QStringList>
#include <QWidget>

#include <functional>
#include <vector>

#include "geryon/settings/spec.hh"
#include "geryon/ui_core/keymap.hh"

class QComboBox;
class QFrame;
class QLabel;
class QPushButton;
class QVBoxLayout;

namespace geryon::ui {
class CommandRegistry;
class KeymapManager;
}  // namespace geryon::ui

namespace geryon::ui::settings_window {

/// Modifier keys and a mouse word as one drawn gesture: [Ctrl] [Alt] Double-click.
class GestureCaps final : public QWidget {
  Q_OBJECT

 public:
  GestureCaps(const QString& gesture, QWidget* parent);
  /// "Ctrl+Alt+LeftDoubleClick" as the caps and the words: {"Ctrl", "Alt"}, "Double-click".
  static std::pair<QStringList, QString> parts(const QString& gesture);
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  QStringList caps_;
  QString words_;
};

/// The listing's mouse gestures: the keymap's and yours, a row each with its command and where it
/// comes from. What's added or taken away is stored as a change to the keymap's, so the rest keep
/// following the preset.
class GestureEditor final : public QWidget {
  Q_OBJECT

 public:
  GestureEditor(const KeymapManager& keymaps, const CommandRegistry& commands, std::function<void(const settings::Value&)> commit,
                QWidget* parent);
  /// Shows the stored entries ("Gesture=command").
  void show_value(const settings::Value& value);
  /// Gives a gesture a command (empty: takes it away).
  void set_gesture(const QString& gesture, const QString& command);
  /// Takes a gesture away, as its row's × does: with Undo.
  void remove(const QString& gesture);

 private:
  void rebuild();
  void add();

  const KeymapManager& keymaps_;
  const CommandRegistry& commands_;
  std::function<void(const settings::Value&)> commit_;
  MouseBindings wanted_;
  QString go_to_;  ///< the gesture the keyboard goes to once the rows are made again
  QVBoxLayout* rows_ = nullptr;
  QComboBox* modifiers_ = nullptr;
  QComboBox* button_ = nullptr;
  QComboBox* kind_ = nullptr;
};


/// What a list setting can hold: an id, its title, the category it's in and its icon.
struct ListChoice {
  QString id;
  QString title;
  QString category;
  QIcon icon;
};

/// What the status bar can show, and what its location can say of the cursor.
[[nodiscard]] std::vector<ListChoice> status_items();
[[nodiscard]] std::vector<ListChoice> location_segments();

/// A list setting's entries (a menu's, a bar's, the rail's), by title. Add picks from `choices`;
/// the grip drags, Alt+Up and Alt+Down move, × and Delete take away, with Undo. It's always open,
/// unless its row has the button that opens it in place (opener()).
class ListEditor final : public QWidget {
  Q_OBJECT

 public:
  struct Shape {
    bool lines = false;   ///< "-", a line between groups
    bool groups = false;  ///< "Name/id": a submenu; in a code view's menu "Quick/" and "More/" too
    QString add;          ///< Add's button ("Add Command…")
    QString what;         ///< what the entries are, for the picker's count ("commands")
  };
  ListEditor(std::vector<ListChoice> choices, Shape shape, std::function<void(const settings::Value&)> commit, QWidget* parent);
  ~ListEditor() override;
  /// Shows the stored entries.
  void show_value(const settings::Value& value);
  /// The button that opens and closes it, Edit and then Done, for the row it's in; it's closed
  /// from then on, until that's pressed.
  [[nodiscard]] QPushButton* opener(QWidget* parent);
  void set_open(bool open);
  [[nodiscard]] bool is_open() const { return open_; }
  /// The entries as stored, in order.
  [[nodiscard]] const QStringList& entries() const { return entries_; }
  /// What it holds: "Disassemble, Clear Code Bytes and 10 more", or "None".
  [[nodiscard]] QString summary() const;
  /// An entry's title as the list shows it: "Find References or Show References" for "a|b"; once
  /// where both are called the same.
  [[nodiscard]] QString title_of(const QString& entry) const;
  /// Moves the entry at `from` to `to`, keeping its group; commits.
  void move(int from, int to);
  /// Takes the entry at `at` away; commits.
  void remove(int at);
  /// Puts `entry` in at `at` (the end when -1); commits.
  void insert(const QString& entry, int at = -1);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void rebuild();
  void commit();
  void add();
  /// Where a drop at `y` in the entries puts it.
  [[nodiscard]] int drop_index(int y) const;
  void focus_entry(int at);

  std::vector<ListChoice> choices_;
  Shape shape_;
  std::function<void(const settings::Value&)> commit_;
  QStringList entries_;
  QPointer<QPushButton> toggle_;
  bool open_ = true;
  QWidget* list_ = nullptr;
  QVBoxLayout* rows_ = nullptr;
  QFrame* drop_line_ = nullptr;
  std::vector<QWidget*> entry_rows_;  ///< in entries_' order
  std::vector<std::pair<QWidget*, int>> headings_;  ///< a group's heading, and its first entry
  int current_ = -1;                  ///< the entry last focused: Add puts one after it
  int focus_after_ = -1;              ///< the entry to focus once rebuilt
};

}  // namespace geryon::ui::settings_window
