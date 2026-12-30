#pragma once

// The panels' docks: their tabs, their areas' title bars, and each panel's bar, which rides in the
// title bar beside the tabs while there's room for it.

#include <QPointer>
#include <QWidget>

#include <DockAreaTitleBar.h>
#include <DockComponentsFactory.h>

#include <cstdint>
#include <vector>

class QAbstractButton;
class QBoxLayout;
class QFrame;
class QMenu;
class QToolButton;

namespace ads {
class CDockAreaWidget;
class CDockManager;
class CFloatingDockContainer;
class CDockWidget;
class CDockWidgetTab;
}  // namespace ads

namespace geryon::ui {

class MainWindow;

/// The main window a panel belongs to.
[[nodiscard]] MainWindow* window_of(const ads::CDockWidget* dock);

/// Shows a panel: opened if it's closed, in front of the others in its area, its window over the
/// others if it floats. (Its command is the rail's: it's on while the panel is open, seen or not.)
void reveal_panel(ads::CDockManager* docks, const QString& id);

/// While a panel is dragged: the place it would land in has the accent's tint and a line around,
/// as an editor's tab has it.
void mark_landing(ads::CDockManager& docks);

/// A detached panel's window opens no larger than it needs and all of it on the screen: it's given
/// its dock's size at its tab's place, a lower panel's as wide as the main window.
void open_on_screen(ads::CFloatingDockContainer* floating);

/// Up from `w` as the keyboard sees it: from a panel's bar riding in a title bar, its panel.
[[nodiscard]] QWidget* up_from(const QWidget* w);
/// Whether `w` is `panel` or in it, its bar riding in a title bar or not.
[[nodiscard]] bool within(const QWidget* panel, const QWidget* w);

/// A panel's bar (its first row, from bar_layout()) taken out of its layout: at the panel's top, or
/// riding in its area's title bar beside the tabs. Its parts are in one order in every panel: what
/// the panel is about, its filter, its chips, then after a rule its icons and its one button. What
/// there's no room for, and the buttons marked "rare", are folded: the ··· menu has them.
class PanelHeader final : public QWidget {
 public:
  /// Where what isn't about the panel stands: at the right, by the buttons of its area; or from the
  /// left, over an editor's page, which has no tabs beside its bar.
  enum class Lead : std::uint8_t { Right, Left };
  PanelHeader(QWidget* panel, QBoxLayout* outer, QBoxLayout* bar, Lead lead = Lead::Right);

  [[nodiscard]] QWidget* panel() const { return panel_; }
  [[nodiscard]] bool home() const { return parentWidget() == panel_; }
  /// Whether it's the panel's own header (the Assistant's), shown in its tab's place and laid out as
  /// the panel has it.
  [[nodiscard]] bool own() const { return panel_ != nullptr && panel_->property("own_header").toBool(); }
  /// The buttons that aren't on the bar for now, in its order.
  [[nodiscard]] std::vector<QAbstractButton*> folded() const;
  /// The room it needs to ride beside the tabs: everything on it, its filter at its narrowest.
  [[nodiscard]] int least_riding() const;

  /// Into a title bar's row at `index`, taking what room there is.
  void ride(QBoxLayout* row, int index);
  /// Back at its panel's top.
  void go_home();
  /// Its own ··· button while anything is folded, for a panel floating alone: its window has no
  /// title bar with one.
  void set_more(bool on);

  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;

 protected:
  bool event(QEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;

 private:
  enum class Part { About, Filter, Chip, Icon, Act };
  struct Item {
    QPointer<QWidget> widget;
    Part part = Part::Icon;
    bool rare = false;
    bool wanted = true;  ///< the panel shows it; else it's hidden whatever the room
  };
  [[nodiscard]] static Part part_of(const QWidget* w);
  /// Puts the bar's widgets in their order.
  void order();
  [[nodiscard]] bool on_bar(const Item& item) const { return item.widget != nullptr && item.wanted && !item.rare; }
  /// The width of `items` with their gaps, the filter `filter` wide and what it's about `about` wide.
  [[nodiscard]] int width_of(const std::vector<const Item*>& items, int filter, bool about_whole) const;
  /// Shows what there's room for, and gives the filter its width.
  void fit();
  /// The panel's row under the bar (marked "bar_row") keeps its distance while the bar is away.
  void set_row_under(bool riding);
  void show_part(QWidget* w, bool on);
  /// The control in the bar with the keyboard, if one has it: a widget moved to another parent
  /// loses the focus, which would go on to the panel's next control. The window's, not the
  /// application's: the same while another window has the keyboard.
  [[nodiscard]] QWidget* focus_inside() const;

  QPointer<QWidget> panel_;
  QPointer<QBoxLayout> outer_;
  QPointer<QBoxLayout> bar_;
  Lead lead_ = Lead::Right;
  std::vector<Item> items_;
  QFrame* rule_ = nullptr;
  QToolButton* more_ = nullptr;
  bool own_more_ = false;  ///< what's folded is in the bar's own ··· menu, not a title bar's
  bool fitting_ = false;
};

/// The entries of a panel's ··· menu for the buttons its bar has folded.
void add_folded(QMenu& menu, const PanelHeader& header);

/// A panel area's title bar: the bar of the panel in front rides in it, beside the tabs, as there
/// is room; its ··· menu has that panel's folded buttons and the area's own (Float, Close …); its
/// menu docks the area's panels again while they float.
class PanelAreaTitleBar final : public ads::CDockAreaTitleBar {
 public:
  explicit PanelAreaTitleBar(ads::CDockAreaWidget* area);
  ~PanelAreaTitleBar() override { host(nullptr); }  // its panel's bar goes home, not with it
  PanelAreaTitleBar(const PanelAreaTitleBar&) = delete;
  PanelAreaTitleBar& operator=(const PanelAreaTitleBar&) = delete;

  /// The bar riding here, or none; one riding here before goes home.
  void host(PanelHeader* header);
  /// The room a bar has here beside the tabs open now, all of each.
  [[nodiscard]] int room() const;
  /// Has the tabs share what room there is: those not in front give up their X's place first, then
  /// their names, an icon with the name in its tooltip each.
  void fit_tabs();
  [[nodiscard]] QToolButton* more() const { return more_; }

  QMenu* buildContextMenu(QMenu* menu) override;

 protected:
  bool event(QEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;

 private:
  [[nodiscard]] MainWindow* main_window() const;
  void show_more();

  QPointer<PanelHeader> hosted_;
  QToolButton* more_ = nullptr;
};

/// Qt-ADS's parts with Geryon's menus.
class PanelComponents final : public ads::CDockComponentsFactory {
 public:
  ads::CDockWidgetTab* createDockWidgetTab(ads::CDockWidget* dock) const override;
  ads::CDockAreaTitleBar* createDockAreaTitleBar(ads::CDockAreaWidget* area) const override;
};

}  // namespace geryon::ui
