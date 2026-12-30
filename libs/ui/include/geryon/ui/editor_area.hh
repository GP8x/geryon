#pragma once

#include <QJsonObject>
#include <QPoint>
#include <QPointer>
#include <QTabBar>
#include <QTabWidget>
#include <QWidget>

#include <functional>
#include <vector>

class QSplitter;
class QTimer;
class QToolButton;

namespace geryon::ui {

class EditorArea;
class EditorTab;
class ProgramTab;

/// Where a dragged tab lands on a group: among its tabs, or on a side, which splits it.
enum class DropZone { Tabs, Left, Right, Top, Bottom };

/// A group of tabs in the center of a window. Tabs reorder on its bar, and drag to other
/// groups, in this window or another; dragged anywhere else they get a window of their own.
class TabGroup : public QTabWidget {
  Q_OBJECT

 public:
  explicit TabGroup(EditorArea& area);

  [[nodiscard]] EditorArea& area() const { return area_; }
  /// Whether it's in the editors' top left corner, where its first tab takes their panel's corner.
  [[nodiscard]] bool in_corner() const { return property("corner").toBool(); }
  /// Adds a tab with its close button, and shows it.
  void add(QWidget* page, const QString& title, const QString& tip, bool closable, int index = -1);
  /// The tabs were laid out: where they don't fit even cut short, a button lists them all.
  void tabs_laid_out(int least);

 protected:
  void dragEnterEvent(QDragEnterEvent* event) override;
  void dragMoveEvent(QDragMoveEvent* event) override;
  void dragLeaveEvent(QDragLeaveEvent* event) override;
  void dropEvent(QDropEvent* event) override;
  void moveEvent(QMoveEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  void showEvent(QShowEvent* event) override;
  void tabInserted(int index) override;
  void tabRemoved(int index) override;

 private:
  friend class EditorArea;
  void update_corner();
  /// The options button shows for a tab with options of its view's.
  void update_options();
  [[nodiscard]] DropZone zone_at(QPoint at) const;
  void show_hint(DropZone zone);
  void list_tabs();

  EditorArea& area_;
  QWidget* hint_ = nullptr;
  QToolButton* list_ = nullptr;
  QToolButton* options_ = nullptr;
};

/// The center of a window: tab groups in splitters, any number of them.
class EditorArea : public QWidget {
  Q_OBJECT

 public:
  explicit EditorArea(QWidget* parent = nullptr);

  [[nodiscard]] std::vector<TabGroup*> groups() const;
  /// The group last used; there's always one.
  [[nodiscard]] TabGroup* current_group() const;
  /// Every program's tab, group by group, and every tab of any kind.
  [[nodiscard]] std::vector<ProgramTab*> tabs() const;
  [[nodiscard]] std::vector<EditorTab*> all_tabs() const;
  /// The front listing: what's in front of the current group if it's a program, or the program
  /// in front last if a view of it is.
  [[nodiscard]] ProgramTab* current_tab() const;
  /// What's in front of the current group, of any kind.
  [[nodiscard]] EditorTab* current_page() const;
  [[nodiscard]] TabGroup* group_of(const QWidget* page) const;

  /// The page shown when there are no programs (a window's Welcome page), which can't be
  /// dragged; closed only where it's `closable` (asked for beside programs). None takes it away.
  void set_welcome(QWidget* page, const QString& title, bool closable = false);
  [[nodiscard]] QWidget* welcome() const { return welcome_; }

  /// Adds a tab to a group (the current one by default) and shows it.
  void add_tab(EditorTab* tab, TabGroup* group = nullptr, int index = -1);
  /// Takes a tab out; a group left empty goes, unless it's the only one. The caller has it now.
  void take_tab(EditorTab* tab);
  void show_tab(EditorTab* tab);
  /// Shows a tab and gives its view the keyboard, as what opens a view does (a tab just added
  /// has it). A text field that has it elsewhere keeps it: someone may be typing there while an
  /// assistant or a script opens the view.
  void open_tab(EditorTab* tab);
  /// Brings a tab's look up to date: its title, its view's icon and color, its pin, a dot for
  /// edits not saved, a spinner while it works.
  void update_tab(EditorTab* tab);
  /// Whether tabs say what kind of view they are before its name (EditorTab::title, not
  /// short_title).
  void set_whole_titles(bool whole);
  /// Where a tab is, to put it, or another in its stead, back there: its place in its group, or
  /// with the group to itself, the group it was beside and on which side.
  struct Place {
    QPointer<TabGroup> group, beside;
    int index = -1;
    DropZone side = DropZone::Tabs;
  };
  [[nodiscard]] Place place_of(EditorTab* tab) const;
  /// Puts a tab there; false where neither group is there any more.
  bool put_at(EditorTab* tab, const Place& place);
  /// Puts a tab beside a group, in a new group of its own.
  void split(TabGroup* beside, DropZone side, EditorTab* tab);
  /// A tab from anywhere lands on a group of this area: what a drop does.
  void place(EditorTab* tab, TabGroup* group, DropZone zone, int index);

  /// The groups' arrangement and tabs, and restoring it with `make` making each tab. `make`
  /// may refuse one, which leaves it out.
  [[nodiscard]] QJsonObject save() const;
  void restore(const QJsonObject& state, const std::function<EditorTab*(const QJsonObject&)>& make);
  /// The same, each tab marked by a reference this session knows it by: what arrange() puts back.
  [[nodiscard]] QJsonObject save_arrangement() const;
  /// The tabs there are, put as `state` arranges them: each found by its reference, else by what
  /// it shows (its kind and its program or file). None is made or closed; those `state` doesn't
  /// have go into the first group.
  void arrange(const QJsonObject& state);
  /// Every tab in one group: `order` first, in that order, the rest after as they were, the
  /// Welcome page last; `front` in front.
  void gather(const std::vector<EditorTab*>& order, EditorTab* front);

 Q_SIGNALS:
  /// What's in front changed: another tab, or another group.
  void current_changed();
  void close_requested(geryon::ui::EditorTab* tab);
  void menu_requested(geryon::ui::EditorTab* tab, QPoint global);
  /// A tab's options, from its row's sliders button (`anchor`).
  void options_requested(geryon::ui::EditorTab* tab, QWidget* anchor);
  /// A tab was dragged out of every window.
  void tear_off_requested(geryon::ui::EditorTab* tab, QPoint global);
  /// A tab is about to leave for another area, or has just arrived from one.
  void tab_leaving(geryon::ui::EditorTab* tab);
  void tab_arrived(geryon::ui::EditorTab* tab);
  /// A group's split buttons, on the group now current.
  void split_requested(geryon::ui::DropZone side);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  friend class TabGroup;
  /// Marks the group in the top left corner. Any group moved or resized may have moved another
  /// (a split inside a split moves with what's beside it), so each one asks for all.
  void update_corners();
  /// Each tab's name, with its kind where two would read the same ("main (graph)", "main (calls)").
  void name_tabs(TabGroup& group) const;
  TabGroup* new_group();
  void set_current(TabGroup* group);
  void watch(EditorTab* tab);
  void remove_group(TabGroup* group);
  void replace(QWidget* old_widget, QWidget* new_widget);
  [[nodiscard]] QWidget* root() const;
  void collect(QWidget* w, std::vector<TabGroup*>& out) const;
  [[nodiscard]] QJsonObject save_node(QWidget* w, bool refs = false) const;
  QWidget* restore_node(const QJsonObject& state, const std::function<EditorTab*(const QJsonObject&)>& make);

  QPointer<TabGroup> current_;
  mutable QPointer<ProgramTab> front_;
  QPointer<QWidget> welcome_;
  QString welcome_title_;
  bool welcome_closable_ = false;
  bool whole_titles_ = false;
  QTimer* working_ = nullptr;  ///< looks at the tabs at work again, while any is
};

/// An arrangement from save_arrangement() as save() would have it: without its references, which
/// mean nothing in another session.
[[nodiscard]] QJsonObject arrangement_without_refs(const QJsonObject& state);

}  // namespace geryon::ui
