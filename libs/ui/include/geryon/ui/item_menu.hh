#pragma once

#include <QIcon>
#include <QMenu>
#include <QPointer>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <string_view>
#include <vector>

#include "geryon/settings/spec.hh"
#include "geryon/ui/drop_down.hh"

class QStyleOptionMenuItem;

namespace geryon::ui {

class CommandRegistry;

/// What a context menu is about: the kind of thing under the pointer when it was asked for.
enum class ItemKind : std::uint8_t {
  None,  ///< nothing in particular (a keyword of the C, blank space): only what every menu ends with
  Function,
  Reference,
  Label,
  Variable,
  Constant,
  Instruction,
  Data,
  Undefined,
  Type,
  Field,
  Comment,
  Selection,
};

/// "function", "reference" … as the settings name them; "" for None.
[[nodiscard]] std::string_view item_kind_name(ItemKind kind);
/// The list a kind's context menu is made from (ui.menu.item.<kind>); None's is the one every
/// context menu ends with (ui.menu.item.all).
[[nodiscard]] const settings::Key<settings::StringList>& item_menu_key(ItemKind kind);

/// The one kind of menu: the card everything drops down in, a row an action (geryon/ui/drop_down.hh).
/// One column at the left holds an action's icon, or its tick: what can be on or off shows no
/// icon, so that it always shows whether it's on. Keys are caps at the right; what an action's
/// text has after a tab is dim there. Too long for the screen, it scrolls.
class ItemMenu : public QMenu {
  Q_OBJECT

 public:
  /// Whose icons show: every action's, or only those of actions that are buttons somewhere too
  /// (a tool button's own action, or one marked kOnButton: its button runs the command another
  /// way), so that the menu teaches the button. For its submenus as well.
  enum class Icons : std::uint8_t { All, OnButtons };
  static constexpr char kOnButton[] = "on_button";

  explicit ItemMenu(QWidget* parent = nullptr);
  ItemMenu(const QString& title, QWidget* parent);

  /// QMenu's, making menus of this kind.
  ItemMenu* addMenu(const QString& title);
  ItemMenu* addMenu(const QIcon& icon, const QString& title);
  using QMenu::addMenu;

  void set_icons(Icons icons) { icons_ = icons; }
  [[nodiscard]] Icons icons() const;
  /// How wide its rows need to be, all of them.
  [[nodiscard]] int rows_width() const;
  /// The cap a row shows: its shortcut's keys in one, else those of the "shown_keys" property
  /// (a key that works there through another command, as Del on a comment).
  [[nodiscard]] static QStringList caps_of(const QAction* action);

 protected:
  void actionEvent(QActionEvent* event) override;
  void changeEvent(QEvent* event) override;

 private:
  Icons icons_ = Icons::All;
  mutable int rows_width_ = -1;  ///< until its actions or its font change
};

/// What a menu shows for an action, and how the app's style lays out and paints the menus' rows:
/// every QMenu's, the toolkit's own (a text field's) among them.
[[nodiscard]] DropRow menu_row(const QMenu& menu, const QAction& action);
[[nodiscard]] QSize menu_row_size(const QMenu& menu, const QStyleOptionMenuItem& option);
void paint_menu(QMenu& menu, const QRect& dirty);

/// Where a context menu's commands come from, and which of them it holds.
struct ItemMenuSource {
  const CommandRegistry* commands = nullptr;
  /// Whether a command is this view's at all: the decompiler's aren't the listing's.
  std::function<bool(const QString& id)> ours;
  /// Whether it applies to what was clicked. A row that doesn't is left out; a quick icon that
  /// doesn't is shown dimmed, so the row of icons keeps its places.
  std::function<bool(const QString& id)> applies;
};

/// Fills `menu` from a kind's list and the list every kind ends with, as ui.menu.item.* write
/// them: "Quick/id" entries are the row of icons on top (or "Quick/Name", a submenu of this
/// menu's); "More/…" entries go in the More submenu at the foot; "Name/id" puts a command in a
/// submenu ("Copy/Copy As/id" one in another); "-" separates; "a|b" is the first of those
/// that is the view's. A command is shown once. `extra` (scripts' actions) go just above More.
void fill_item_menu(ItemMenu& menu, const settings::StringList& kind, const settings::StringList& all, const ItemMenuSource& source,
                    const QList<QAction*>& extra = {});

/// The row of icons atop a context menu: the commonest actions on this kind of thing. Pointing
/// at one names it and shows its keys above the menu; a click runs it, or opens its submenu
/// there. With the keyboard: Left and Right move along it, Enter runs one.
class QuickRow : public QWidget {
  Q_OBJECT

 public:
  struct Item {
    QAction* action = nullptr;  ///< what a click runs
    QMenu* menu = nullptr;      ///< or opens (the AI's actions, Copy As …)
    QString title;
    QIcon icon;
    QStringList caps;
    bool enabled = true;
    bool ai = false;  ///< the Assistant's: its icon keeps its color
  };
  QuickRow(QMenu* menu, std::vector<Item> items);
  ~QuickRow() override;

  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] const std::vector<Item>& items() const { return items_; }
  /// Where item `i` is drawn.
  [[nodiscard]] QRect cell(int i) const;
  /// The item pointed at or chosen with the keys; -1 for none.
  [[nodiscard]] int hot() const { return hot_; }
  /// What a click on item `i` does.
  void activate(int i);
  /// The name-and-keys tip shown for the item pointed at, while it is.
  [[nodiscard]] QWidget* tip() const { return tip_; }

 protected:
  void paintEvent(QPaintEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mouseReleaseEvent(QMouseEvent* event) override;
  void leaveEvent(QEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  void focusOutEvent(QFocusEvent* event) override;
  void hideEvent(QHideEvent* event) override;

 private:
  void set_hot(int i);
  [[nodiscard]] int item_at(QPoint at) const;
  void close_menu();

  QMenu* menu_ = nullptr;
  std::vector<Item> items_;
  int hot_ = -1;
  QPointer<QWidget> tip_;
};

}  // namespace geryon::ui
