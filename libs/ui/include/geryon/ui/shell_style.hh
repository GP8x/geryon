#pragma once

#include <QString>
#include <QStringList>
#include <QToolButton>

#include <cstdint>
#include <string_view>

class QTimer;

class QAction;
class QBoxLayout;
class QButtonGroup;
class QStackedWidget;
class QFont;
class QHBoxLayout;
class QLineEdit;
class QTabBar;
class QTreeView;
class QToolBar;
class QWidget;

namespace ads {
class CDockManager;
}

namespace geryon::ui {

class ThemeManager;

/// The shell's metrics. The Functions panel's top, its tab bar, filter row and header
/// row, is the rule the rest follows: every bar (a dock's tabs, an editor's tabs, a panel's
/// filter or tool row, an editor tab's toolbar) is one control high with bar_margin around it;
/// every single-line control in it (fields, combo boxes, spin boxes, buttons, icon buttons,
/// tabs) is control_height() high. The style sheet below gives the controls their height;
/// layouts take their spacing from here.
namespace metrics {
inline constexpr int bar_margin = 4;   ///< around a bar's controls
inline constexpr int bar_spacing = 6;  ///< between them
inline constexpr int icon = 16;        ///< an icon on a bar's button
inline constexpr int close_icon = 16;  ///< a tab's close button's icon: the panels' and title bars' X
inline constexpr int page_margin = 8;  ///< around a page's content that isn't edge to edge (a form, a dialog's page)
inline constexpr int tight = 2;     ///< between buttons that work as one (a title bar's, a find bar's arrows, chips)
inline constexpr int hairline = 1;  ///< inside a frame's own line
inline constexpr int gutter = 6;    ///< between panels, between them and the rail, and between them and the window's right edge
}  // namespace metrics

/// The height of fields, combo boxes, buttons and tabs in the shell for the font.
[[nodiscard]] int control_height(const QFont& font);

/// A bar's row: bar_margin around, bar_spacing between.
/// A panel's bar, first in its layout: while the panel is in front in its area and the area's
/// title bar has room, the bar rides there beside the tabs (one row of chrome); a button with
/// the property "rare" set goes under the area's ··· menu.
[[nodiscard]] QHBoxLayout* bar_layout(QWidget* parent = nullptr);
/// Gives an existing bar's layout the bar's margins and spacing.
void set_bar_metrics(QBoxLayout* layout);

/// An icon button for a bar: square, flat until hovered, the icon tinted by the theme.
[[nodiscard]] QToolButton* bar_button(std::string_view icon_name, const QString& tip, QWidget* parent);
/// The same for an action: its icon, tip, checked state and enabled state.
[[nodiscard]] QToolButton* bar_button(QAction* action, QWidget* parent);

/// A toolbar for a panel or an editor tab: a bar's spacing and icon size (its margins and
/// look are the style sheet's).
[[nodiscard]] QToolBar* bar_toolbar(QWidget* parent);

/// A panel's filter field, as the Functions panel's: a search icon before the text, a clear
/// button after it, "Filter…" unless `placeholder` says more.
[[nodiscard]] QLineEdit* panel_filter(QWidget* parent, const QString& placeholder = {});

/// A tree's name column as wide as its names, up to three fifths of the view, so a
/// narrow panel's names aren't cut short to the header's default width. Again as the tree fills.
void fit_name_column(QTreeView* tree, int column = 0);

/// A segmented switch (one of a few modes, as Answers and Chat): checkable buttons side by side
/// in one frame, exclusive in `group`, the first checked. Ids are the labels' indices.
[[nodiscard]] QWidget* segmented_switch(const QStringList& labels, QWidget* parent, QButtonGroup*& group);

/// A pill switch (Ask | Agent): checkable buttons in a sunken pill, the one on raised in it,
/// exclusive in `group`, the first checked. Ids are the labels' indices.
[[nodiscard]] QWidget* pill_switch(const QStringList& labels, QWidget* parent, QButtonGroup*& group);

/// A stack as wide and tall as the page in front, not as its largest: the pages behind don't hold
/// a narrow place (a sidebar) wider than it is. For the pages it has now, and as they turn.
void size_to_front(QStackedWidget* stack);

/// A tab's close button. It is always there, so the tab keeps its width as it becomes
/// current or the mouse passes over it; keep_tab_widths() draws it only on the current tab and
/// the one under the mouse, as the docks' tabs show theirs.
class TabCloseButton : public QToolButton {
 public:
  /// What shows in the X's place while the mouse isn't over the tab: a dot for edits not yet
  /// saved, a spinner while the tab is at work.
  enum class Mark : std::uint8_t { None, Unsaved, Working };

  explicit TabCloseButton(QWidget* parent);

  void set_shown(bool shown);
  [[nodiscard]] bool shown() const { return shown_; }
  void set_tab_hovered(bool hovered);
  void set_mark(Mark mark);
  [[nodiscard]] Mark mark() const { return mark_; }

 protected:
  void paintEvent(QPaintEvent* event) override;
  void enterEvent(QEnterEvent* event) override;
  void leaveEvent(QEvent* event) override;

 private:
  bool shown_ = true;
  bool tab_hovered_ = false;
  Mark mark_ = Mark::None;
  QTimer* spin_ = nullptr;  ///< turns the spinner, while motion is allowed
  int turn_ = 0;
};

/// A tab bar's tabs keep their width: its close buttons are TabCloseButtons (Qt's own,
/// from tabsClosable, are replaced as tabs come, and still ask tabCloseRequested), shown on the
/// current tab and the one under the mouse.
void keep_tab_widths(QTabBar* bar);

/// The dock tabs keep their width: the space for the close button is always there, the
/// button shown on the current tab and the one under the mouse. Set up before the docks.
void keep_dock_tab_widths(ads::CDockManager& docks);

/// A panel's content runs square to its area's edge; caps over the area's bottom corners draw
/// its rounded corner over it, as the style sheet draws the frame: what's behind the panels
/// outside the curve, the border along it.
void round_dock_area_corners(ads::CDockManager& docks);

/// The shell's look ("Pro IDE" with subtle rounding) as Qt style sheets, from the
/// active theme's tokens and the corner radius: menus, fields, buttons, item views, scroll
/// bars, the icon rail, the top bar and the status bar.
[[nodiscard]] QString shell_stylesheet(const ThemeManager& theme, int radius);

/// Qt-ADS's docking (set on its CDockManager, replacing its own sheet): inset, rounded dock
/// areas on the window color, rounded tabs. Icons come from its icon provider, not here.
[[nodiscard]] QString dock_stylesheet(const ThemeManager& theme, int radius);

}  // namespace geryon::ui
