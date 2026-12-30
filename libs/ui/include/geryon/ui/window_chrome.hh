#pragma once

#include <QObject>
#include <QWidget>

#include <functional>
#include <string_view>

class QDialog;
class QHBoxLayout;
class QLabel;
class QToolButton;

namespace ads {
class CFloatingDockContainer;
}

namespace geryon::ui {

/// How wide the edge of a window without the system's frame is, to resize it by.
inline constexpr int kWindowEdge = 4;
/// The room around a floating panel window's panels, as between the main window's.
inline constexpr int kPanelGap = 6;
/// Dock's icon: an arrow back into the window, the opposite of the dock areas' undock button.
inline constexpr std::string_view kDockIcon = "square-arrow-down-left";

/// The height of Geryon's title bars: the main window's top bar's, which it sets as it
/// is laid out, so a dialog's or a floating panel's bar is as tall; before it is, one worked
/// out from the interface font.
[[nodiscard]] int title_bar_height();
/// Sets it, resizing the bars there are.
void set_title_bar_height(int height);

/// The ring that resizes a window with no system frame, by asking the window system to
/// (QWindow::startSystemResize, which is what works on Wayland). It's masked to the window's
/// margin, so its cursors stop there rather than passing to everything inside. With `border` it
/// draws the window's edge too, as the stylesheet's #ChromeEdge says. A window of a fixed size
/// isn't resized.
class WindowEdge final : public QWidget {
 public:
  WindowEdge(QWidget* window, int thickness, bool border = false);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;

 private:
  void fit();
  /// The ring is thin, so the first few pixels along an edge count as the corner.
  [[nodiscard]] Qt::Edges edges_at(QPoint at) const;
  [[nodiscard]] bool resizable() const;

  int thickness_;
};

/// The title bar of Geryon's windows other than the main one: the window's title, buttons
/// of its own, and Close, in the theme, as tall as the main window's top bar and with its window
/// buttons. Dragging it moves the window by asking the window system to
/// (QWindow::startSystemMove, which is what works on Wayland); a double-click is
/// double_clicked(), a right-click menu_requested().
class ChromeTitleBar final : public QWidget {
  Q_OBJECT

 public:
  /// The bar of `window`, showing its title, and its icon with `with_icon`.
  explicit ChromeTitleBar(QWidget* window, bool with_icon = false, QWidget* parent = nullptr);

  /// A button before Close, named `object` for the stylesheet.
  QToolButton* add_button(std::string_view icon_name, const QString& tip, const QString& object = QStringLiteral("ChromeButton"));
  void set_closable(bool closable);
  /// The bar reaches the window's edge (a floating panel's does): its content keeps clear of
  /// the edge's `inset` pixels, as a dialog's does by being placed inside them.
  void set_edge_inset(int inset);
  /// The title shown: the window's, else the application's name.
  [[nodiscard]] QString title() const;
  [[nodiscard]] QToolButton* close_button() const { return close_; }

 Q_SIGNALS:
  void close_clicked();
  void double_clicked();
  void menu_requested(QPoint global);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void mouseDoubleClickEvent(QMouseEvent* event) override;
  void contextMenuEvent(QContextMenuEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;

 public:
  /// Its layout asks for its fixed height: QDockWidget gives a floating panel's bar what this
  /// says, and the panels began under the bar's bottom.
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;
  /// Takes the height title_bar_height() says.
  void fit_height();

 private:
  void update_title();

  QWidget* window_;
  QLabel* icon_ = nullptr;
  QLabel* title_ = nullptr;
  QHBoxLayout* row_ = nullptr;
  QToolButton* close_ = nullptr;
  int inset_ = 0;
};

/// Geryon's chrome on every dialog of the application, while windows.custom_title_bar is
/// on: frameless, a ChromeTitleBar along the top and an edge to resize by. An application-wide
/// filter frames each dialog as it is first shown, QMessageBox, QInputDialog and QProgressDialog
/// among them; the platform's own file, color and font dialogs are left alone. Escape, default
/// buttons and modality stay the dialog's own.
class DialogChrome final : public QObject {
 public:
  /// The filter, for as long as `owner` lives.
  explicit DialogChrome(QObject* owner);
  ~DialogChrome() override;

  /// Frames a dialog that's being shown: false if it isn't one to frame, or already is.
  static bool frame(QDialog* dialog);
  /// The title bar a framed dialog or floating panel window has, if it has one.
  [[nodiscard]] static ChromeTitleBar* title_bar(const QWidget* window);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;
};

/// Geryon's chrome on a floating panel window: its title bar, with Dock and Close, moving
/// the window the way that works on Wayland, and an edge to resize by. Dock and a double-click
/// on the bar call `dock`. False where Qt-ADS draws a title bar of its own (KWin on X11), which is
/// left as it is.
bool frame_floating_panel(ads::CFloatingDockContainer* floating, std::function<void()> dock);

}  // namespace geryon::ui
