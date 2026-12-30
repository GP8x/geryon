#include "geryon/ui/window_chrome.hh"
#include "geryon/ui/item_menu.hh"

#include <FloatingDockContainer.h>
#include <DockContainerWidget.h>

#include <QApplication>
#include <QColorDialog>
#include <QContextMenuEvent>
#include <QDialog>
#include <QFileDialog>
#include <QFontMetrics>
#include <QFontDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QMouseEvent>
#include <QPointer>
#include <QProgressDialog>
#include <QPushButton>
#include <QRegion>
#include <QResizeEvent>
#include <QToolButton>
#include <QWindow>

#include <algorithm>
#include <memory>
#include <utility>

#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui/shell_style.hh"

namespace geryon::ui {

namespace {

/// Set on a window once it has Geryon's chrome.
constexpr char kChromeProperty[] = "geryon_chrome";

/// The main window's top bar's height, once it is laid out (title_bar_height()).
int g_title_bar_height = 0;

/// A framed dialog's title bar, kept along its top inside the edge as the dialog resizes.
class DialogFrame final : public QObject {
 public:
  DialogFrame(QWidget* window, ChromeTitleBar* bar, WindowEdge* edge) : QObject(window), window_(window), bar_(bar), edge_(edge) {
    window->installEventFilter(this);
    bar->installEventFilter(this);
    place();
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (watched == window_ && (event->type() == QEvent::Resize || event->type() == QEvent::Show || event->type() == QEvent::WindowStateChange)) place();
    // The bar's height follows the main window's top bar: the content moves down or up with it.
    if (watched == bar_ && event->type() == QEvent::Resize) {
      const auto* resize = static_cast<QResizeEvent*>(event);
      const int grown = resize->size().height() - resize->oldSize().height();
      if (grown != 0 && resize->oldSize().height() > 0 && window_->layout() != nullptr) {
        window_->setContentsMargins(window_->contentsMargins() + QMargins(0, grown, 0, 0));
      }
    }
    return QObject::eventFilter(watched, event);
  }

 private:
  void place() {
    const bool full = window_->isMaximized() || window_->isFullScreen();
    const int edge = full ? 0 : kWindowEdge;
    bar_->setGeometry(edge, edge, window_->width() - 2 * edge, bar_->height());
    bar_->raise();
    edge_->raise();  // the border is drawn over the bar's ends
  }

  QWidget* window_;
  ChromeTitleBar* bar_;
  WindowEdge* edge_;
};

/// A window already sized for its content grows by the room its chrome takes, a fixed size too.
void grow(QWidget* window, QSize extra) {
  if (window->minimumSize() == window->maximumSize()) {
    window->setFixedSize(window->size() + extra);
    return;
  }
  if (window->maximumWidth() < QWIDGETSIZE_MAX) window->setMaximumWidth(std::min(QWIDGETSIZE_MAX, window->maximumWidth() + extra.width()));
  if (window->maximumHeight() < QWIDGETSIZE_MAX) window->setMaximumHeight(std::min(QWIDGETSIZE_MAX, window->maximumHeight() + extra.height()));
  window->resize(window->size() + extra);
}

}  // namespace

int title_bar_height() {
  if (g_title_bar_height > 0) return g_title_bar_height;
  // As the top bar comes out: its 29-pixel buttons in their toolbar's 4 pixels, 5 above and
  // below; more for a large font.
  return std::max(47, QFontMetrics(QApplication::font()).height() + 24);
}

void set_title_bar_height(int height) {
  if (height <= 0 || height == g_title_bar_height) return;
  g_title_bar_height = height;
  for (QWidget* w : QApplication::allWidgets()) {
    if (auto* bar = qobject_cast<ChromeTitleBar*>(w)) bar->fit_height();
  }
}

// --- WindowEdge ------------------------------------------------------------------------------

WindowEdge::WindowEdge(QWidget* window, int thickness, bool border) : QWidget(window), thickness_(thickness) {
  setMouseTracking(true);
  if (border) {
    setObjectName(QStringLiteral("ChromeEdge"));
    setAttribute(Qt::WA_StyledBackground);
  }
  window->installEventFilter(this);
  fit();
}

bool WindowEdge::eventFilter(QObject* watched, QEvent* event) {
  if (watched == parentWidget()) {
    if (event->type() == QEvent::Resize) fit();
    // Nothing to resize while it fills the screen.
    if (event->type() == QEvent::WindowStateChange && objectName() == QLatin1String("ChromeEdge")) {
      setVisible(!parentWidget()->isMaximized() && !parentWidget()->isFullScreen());
    }
  }
  return QWidget::eventFilter(watched, event);
}

void WindowEdge::mouseMoveEvent(QMouseEvent* event) {
  if (!resizable()) {
    unsetCursor();
    return;
  }
  const Qt::Edges edges = edges_at(event->position().toPoint());
  const bool sideways = edges.testFlags(Qt::LeftEdge) || edges.testFlags(Qt::RightEdge);
  const bool upright = edges.testFlags(Qt::TopEdge) || edges.testFlags(Qt::BottomEdge);
  if (sideways && upright) {
    const bool falling = edges == (Qt::LeftEdge | Qt::TopEdge) || edges == (Qt::RightEdge | Qt::BottomEdge);
    setCursor(falling ? Qt::SizeFDiagCursor : Qt::SizeBDiagCursor);
  } else {
    setCursor(sideways ? Qt::SizeHorCursor : Qt::SizeVerCursor);
  }
}

void WindowEdge::mousePressEvent(QMouseEvent* event) {
  QWindow* handle = window()->windowHandle();
  if (event->button() == Qt::LeftButton && handle != nullptr && resizable()) handle->startSystemResize(edges_at(event->position().toPoint()));
}

void WindowEdge::fit() {
  const QRect all = parentWidget()->rect();
  setGeometry(all);
  const int t = thickness_;
  setMask(QRegion(all).subtracted(QRegion(all.adjusted(t, t, -t, -t))));
  raise();
}

Qt::Edges WindowEdge::edges_at(QPoint at) const {
  constexpr int kCorner = 12;
  Qt::Edges edges;
  if (at.x() < kCorner) edges |= Qt::LeftEdge;
  if (at.x() >= width() - kCorner) edges |= Qt::RightEdge;
  if (at.y() < kCorner) edges |= Qt::TopEdge;
  if (at.y() >= height() - kCorner) edges |= Qt::BottomEdge;
  return edges;
}

bool WindowEdge::resizable() const { return window()->minimumSize() != window()->maximumSize(); }

// --- ChromeTitleBar --------------------------------------------------------------------------

ChromeTitleBar::ChromeTitleBar(QWidget* window, bool with_icon, QWidget* parent) : QWidget(parent), window_(window) {
  setObjectName(QStringLiteral("ChromeTitleBar"));
  setAttribute(Qt::WA_StyledBackground);
  row_ = new QHBoxLayout(this);
  // The main window's top bar's: a step at the sides, its window buttons together.
  row_->setContentsMargins(space(Space::S), 0, space(Space::S), 0);
  row_->setSpacing(metrics::tight);
  if (with_icon) {
    icon_ = new QLabel(this);
    icon_->setObjectName(QStringLiteral("ChromeIcon"));
    icon_->setFixedSize(16, 16);
    row_->addSpacing(4);
    row_->addWidget(icon_, 0, Qt::AlignVCenter);
    row_->addSpacing(6);
  }
  title_ = new QLabel(this);
  title_->setObjectName(QStringLiteral("ChromeTitle"));
  title_->setTextFormat(Qt::PlainText);
  // A long title is cut short rather than widening the window.
  title_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
  row_->addWidget(title_, 1, Qt::AlignVCenter);
  close_ = add_button("x", tr("Close"), QStringLiteral("ChromeClose"));
  close_->setIcon(icon_with_hover("x", "ui.rail_icon", "ui.error:ink"));  // on red under the pointer
  connect(close_, &QToolButton::clicked, this, &ChromeTitleBar::close_clicked);
  fit_height();
  window_->installEventFilter(this);
  update_title();
}

QToolButton* ChromeTitleBar::add_button(std::string_view icon_name, const QString& tip, const QString& object) {
  auto* button = new QToolButton(this);
  button->setObjectName(object);
  button->setIcon(icon(icon_name, "ui.rail_icon"));
  button->setIconSize(QSize(16, 16));  // the main window's window buttons' size
  button->setToolTip(tip);
  button->setAutoRaise(true);
  button->setFocusPolicy(Qt::NoFocus);  // the dialog's keys stay the dialog's
  // Before Close, which is last.
  row_->insertWidget(close_ != nullptr ? row_->indexOf(close_) : row_->count(), button, 0, Qt::AlignVCenter);
  return button;
}

void ChromeTitleBar::set_closable(bool closable) { close_->setVisible(closable); }

void ChromeTitleBar::set_edge_inset(int inset) {
  inset_ = inset;
  row_->setContentsMargins(space(Space::S) + inset, inset, space(Space::S) + inset, 0);
  fit_height();
}

void ChromeTitleBar::fit_height() {
  setFixedHeight(title_bar_height() + inset_);
  updateGeometry();
}

QSize ChromeTitleBar::sizeHint() const { return {QWidget::sizeHint().width(), minimumHeight()}; }

QSize ChromeTitleBar::minimumSizeHint() const { return {QWidget::minimumSizeHint().width(), minimumHeight()}; }

QString ChromeTitleBar::title() const {
  QString text = window_->windowTitle();
  text.remove(QStringLiteral("[*]"));
  return text.isEmpty() ? QGuiApplication::applicationDisplayName() : text;
}

void ChromeTitleBar::update_title() {
  const QString text = title();
  const int room = title_->width();
  const QString shown = room > 0 ? title_->fontMetrics().elidedText(text, Qt::ElideRight, room) : text;
  title_->setText(shown);
  title_->setToolTip(shown == text ? QString() : text);
  if (icon_ != nullptr) {
    const QIcon window_icon = window_->windowIcon();
    icon_->setPixmap(window_icon.isNull() ? QPixmap() : window_icon.pixmap(QSize(16, 16), devicePixelRatioF()));
    icon_->setVisible(!window_icon.isNull());
  }
}

bool ChromeTitleBar::eventFilter(QObject* watched, QEvent* event) {
  if (watched == window_ && (event->type() == QEvent::WindowTitleChange || event->type() == QEvent::WindowIconChange)) update_title();
  return QWidget::eventFilter(watched, event);
}

void ChromeTitleBar::mousePressEvent(QMouseEvent* event) {
  // The window system moves the window, which is what works on Wayland.
  if (event->button() == Qt::LeftButton) {
    if (QWindow* handle = window()->windowHandle(); handle != nullptr && handle->startSystemMove()) {
      event->accept();
      return;
    }
  }
  QWidget::mousePressEvent(event);
}

void ChromeTitleBar::mouseDoubleClickEvent(QMouseEvent* event) {
  if (event->button() == Qt::LeftButton) {
    event->accept();
    Q_EMIT double_clicked();
    return;
  }
  QWidget::mouseDoubleClickEvent(event);
}

void ChromeTitleBar::contextMenuEvent(QContextMenuEvent* event) {
  event->accept();
  Q_EMIT menu_requested(event->globalPos());
}

void ChromeTitleBar::resizeEvent(QResizeEvent* event) {
  QWidget::resizeEvent(event);
  update_title();
}

// --- DialogChrome ----------------------------------------------------------------------------

DialogChrome::DialogChrome(QObject* owner) : QObject(owner) { qApp->installEventFilter(this); }

DialogChrome::~DialogChrome() {
  if (qApp != nullptr) qApp->removeEventFilter(this);
}

bool DialogChrome::eventFilter(QObject* watched, QEvent* event) {
  // Before the dialog's own showEvent: its size and place are worked out with the chrome in.
  if (event->type() == QEvent::Show && watched->isWidgetType()) {
    if (auto* dialog = qobject_cast<QDialog*>(watched)) frame(dialog);
  }
  return QObject::eventFilter(watched, event);
}

bool DialogChrome::frame(QDialog* dialog) {
  if (dialog == nullptr || !dialog->isWindow() || dialog->property(kChromeProperty).isValid()) return false;
  const Qt::WindowType type = dialog->windowType();
  if (type != Qt::Dialog && type != Qt::Window && type != Qt::Sheet && type != Qt::Tool) return false;
  if (dialog->windowFlags().testFlag(Qt::FramelessWindowHint) || dialog->testAttribute(Qt::WA_DontShowOnScreen)) return false;
  // The platform's own file, color and font dialogs aren't Qt's to frame.
  if (const auto* files = qobject_cast<QFileDialog*>(dialog); files != nullptr && !files->testOption(QFileDialog::DontUseNativeDialog)) return false;
  if (const auto* colors = qobject_cast<QColorDialog*>(dialog); colors != nullptr && !colors->testOption(QColorDialog::DontUseNativeDialog)) return false;
  if (const auto* fonts = qobject_cast<QFontDialog*>(dialog); fonts != nullptr && !fonts->testOption(QFontDialog::DontUseNativeDialog)) return false;
  // A dialog that places its children itself has no layout to make room in; QProgressDialog's
  // label makes it.
  auto* progress = qobject_cast<QProgressDialog*>(dialog);
  if (dialog->layout() == nullptr && progress == nullptr) return false;
  dialog->setProperty(kChromeProperty, true);

  // Frameless, told to the window system as well if the window is made already (it isn't on
  // screen yet: the Show event comes first).
  dialog->overrideWindowFlags(dialog->windowFlags() | Qt::FramelessWindowHint);
  if (QWindow* handle = dialog->windowHandle()) handle->setFlags(dialog->windowFlags());
  auto* bar = new ChromeTitleBar(dialog, false, dialog);
  QObject::connect(bar, &ChromeTitleBar::close_clicked, dialog, &QWidget::close);
  const Qt::WindowFlags flags = dialog->windowFlags();
  bool closable = !flags.testFlag(Qt::CustomizeWindowHint) || flags.testFlag(Qt::WindowCloseButtonHint);
  if (progress != nullptr) closable = closable && progress->findChild<QPushButton*>(QString(), Qt::FindDirectChildrenOnly) != nullptr;
  bar->set_closable(closable);
  auto* edge = new WindowEdge(dialog, kWindowEdge, true);
  // Wide enough for its title whole (a small dialog's was cut short): the bar's margins, its bold
  // title and Close.
  const QFont bold = role_font(TextRole::Strong, bar->font());
  const int titled = QFontMetrics(bold).horizontalAdvance(bar->title()) + 2 * (8 + kWindowEdge) + bar->close_button()->sizeHint().width() + 24;
  if (dialog->maximumWidth() >= titled) dialog->setMinimumWidth(std::max(dialog->minimumWidth(), titled - 2 * kWindowEdge));
  const int top = kWindowEdge + bar->height();
  if (progress != nullptr) {
    // Its label is at its top: the label's own margin keeps the text below the bar, and the
    // dialog's size hint, which it shows at, grows with it.
    if (auto* label = progress->findChild<QLabel*>(QString(), Qt::FindDirectChildrenOnly)) label->setContentsMargins(0, top, 0, 0);
  } else {
    dialog->setContentsMargins(dialog->contentsMargins() + QMargins(kWindowEdge, top, kWindowEdge, kWindowEdge));
    grow(dialog, QSize(2 * kWindowEdge, top + kWindowEdge));
  }
  new DialogFrame(dialog, bar, edge);
  bar->show();
  edge->show();
  return true;
}

ChromeTitleBar* DialogChrome::title_bar(const QWidget* window) {
  return window != nullptr ? window->findChild<ChromeTitleBar*>(QString(), Qt::FindDirectChildrenOnly) : nullptr;
}

// --- Floating panels -------------------------------------------------------------------------

bool frame_floating_panel(ads::CFloatingDockContainer* floating, std::function<void()> dock) {
#if defined(Q_OS_UNIX) && !defined(Q_OS_MACOS)
  // Qt-ADS's own title bar (it moves the window by hand, which works where it's used) stays.
  if (floating == nullptr || floating->property(kChromeProperty).isValid() || !floating->hasNativeTitleBar()) return false;
  floating->setProperty(kChromeProperty, true);
  auto* bar = new ChromeTitleBar(floating, true, floating);
  bar->setProperty("panel", true);  // the panels' own frame is below it
  QToolButton* dock_button = bar->add_button(kDockIcon, QObject::tr("Dock (put the panel back in the window)"), QStringLiteral("ChromeDock"));
  const auto docking = std::make_shared<std::function<void()>>(std::move(dock));
  const QPointer<ads::CFloatingDockContainer> guarded(floating);
  // After the click is done with: docking deletes the window it's in.
  const auto dock_later = [docking, guarded] {
    QMetaObject::invokeMethod(
        qApp, [docking, guarded] {
          if (guarded != nullptr && *docking) (*docking)();
        },
        Qt::QueuedConnection);
  };
  QObject::connect(dock_button, &QToolButton::clicked, floating, dock_later);
  QObject::connect(bar, &ChromeTitleBar::double_clicked, floating, dock_later);
  QObject::connect(bar, &ChromeTitleBar::close_clicked, floating, [guarded] {
    if (guarded != nullptr) guarded->close();
  });
  QObject::connect(bar, &ChromeTitleBar::menu_requested, floating, [bar, dock_later, guarded](QPoint at) {
    ItemMenu menu(bar);
    menu.addAction(icon(kDockIcon), QObject::tr("Dock"), dock_later);
    menu.addAction(icon("x"), QObject::tr("Close"), [guarded] {
      if (guarded != nullptr) guarded->close();
    });
    menu.exec(at);
  });
  // The bar replaces the empty one Qt-ADS gives a window with the system's title bar. Setting it
  // makes QDockWidget a frameless tool window: it becomes a frameless window again.
  QWidget* empty = floating->titleBarWidget();
  floating->setTitleBarWidget(bar);
  if (empty != nullptr && empty != bar) empty->deleteLater();
  floating->setWindowFlags(Qt::Window | Qt::FramelessWindowHint);
  // As the main window looks: the bar across the top, its content clear of the edge (the
  // style gives the window no frame of its own, so the bar reaches the edge), and the panels'
  // rounded areas below it on the window's color, as far from the edge as the main window's
  // are from its side.
  bar->set_edge_inset(kWindowEdge);
  const int gap = kWindowEdge + kPanelGap;
  floating->dockContainer()->setContentsMargins(gap, 0, gap, gap);
  new WindowEdge(floating, kWindowEdge, true);
  return true;
#else
  // Elsewhere a floating window is a plain window with the system's frame.
  Q_UNUSED(floating);
  Q_UNUSED(dock);
  return false;
#endif
}

}  // namespace geryon::ui
