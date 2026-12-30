#include "geryon/ui/shell_style.hh"

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QButtonGroup>
#include <QColor>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QPointer>
#include <QRegularExpression>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QStyle>
#include <QStyleOptionToolButton>
#include <QTimer>
#include <QSaveFile>
#include <QTabBar>
#include <QTreeView>
#include <QToolBar>
#include <QStackedWidget>
#include <QToolButton>

#include <DockAreaTitleBar.h>
#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>
#include <DockWidgetTab.h>

#include <algorithm>
#include <cmath>

#include "geryon/base/paths.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "theme/shadow.hh"
#include "theme/sheet.hh"

namespace geryon::ui {

namespace {

/// A built-in icon in a color, as a file a style sheet's image can name (style sheets read
/// files, not icons): written once into Geryon's cache.
QString tinted_icon_file(const QString& name, const QColor& color) {
  const QString dir = QString::fromStdString((paths::user_cache_dir() / "style").string());
  const QString file = dir + QStringLiteral("/%1-%2-%3.svg").arg(name, color.name(QColor::HexRgb).mid(1), QString::number(kIconStroke));
  if (QFile::exists(file)) return file;
  QFile in(icon_resource(name.toStdString()));
  if (!in.open(QIODevice::ReadOnly) || !QDir().mkpath(dir)) return {};
  QByteArray svg = in.readAll();
  svg.replace("currentColor", color.name(QColor::HexRgb).toLatin1());
  svg.replace("stroke-width=\"2\"", QByteArray("stroke-width=\"") + QByteArray::number(kIconStroke) + '"');
  QSaveFile out(file);
  if (!out.open(QIODevice::WriteOnly) || out.write(svg) != svg.size() || !out.commit()) return {};
  return file;
}

/// Replaces a color between braces ({ui.accent}, {ui.accent/18@ui.panel}, {ui.accent:hover},
/// {hover}: all of look()'s) with it, {r-small}, {r-control}, {r-card} and {r-dialog} with radii,
/// {ch} and {tch} with a control's and a tool button's content height, and
/// {icon:name:section.token} with a tinted icon's file; and puts the rules in order (sheet.hh), so
/// a rule may stand anywhere: the more specific one wins, and of two alike the later.
QString fill(QString css, const ThemeManager& t, int radius) {
  // Rounding by the size of the thing (the setting is a card's): 4 / 7 / 10 / 14 at the default.
  const Radii radii = radii_for(radius);
  css.replace(QStringLiteral("{r-small}"), QString::number(radii.small) + QStringLiteral("px"));
  css.replace(QStringLiteral("{r-control}"), QString::number(radii.control) + QStringLiteral("px"));
  css.replace(QStringLiteral("{r-card}"), QString::number(radii.card) + QStringLiteral("px"));
  css.replace(QStringLiteral("{r-card-in}"), QString::number(std::max(0, radii.card - 1)) + QStringLiteral("px"));  // inside a card's border
  css.replace(QStringLiteral("{r-dialog}"), QString::number(radii.dialog) + QStringLiteral("px"));
  // A control's content: the font's line, or an icon, with a pixel above and below (a field's
  // own margin); padding 2px and a 1px border make control_height().
  css.replace(QStringLiteral("{ch}"), QString::number(control_height(QApplication::font()) - 6) + QStringLiteral("px"));
  // A tool button's: Qt's style sheets add 3px to a tool button's contents.
  css.replace(QStringLiteral("{tch}"), QString::number(control_height(QApplication::font()) - 9) + QStringLiteral("px"));
  static const QRegularExpression image(QStringLiteral(R"(\{icon:([a-z0-9-]+):([a-z_]+\.[a-z_]+)\})"));
  for (auto it = image.globalMatch(css); it.hasNext();) {
    const QRegularExpressionMatch m = it.next();
    css.replace(m.captured(0), QStringLiteral("url(\"%1\")").arg(tinted_icon_file(m.captured(1), t.color(m.captured(2).toStdString()))));
  }
  static const QRegularExpression color(QStringLiteral(R"(\{(hover|press|[a-z_]+\.[a-z0-9_]+(?:[/:][a-z0-9]+)?(?:@[a-z_]+\.[a-z_]+)?)\})"));
  QString out;
  qsizetype last = 0;
  for (auto it = color.globalMatch(css); it.hasNext();) {
    const QRegularExpressionMatch m = it.next();
    out += css.mid(last, m.capturedStart() - last);
    // Style sheets read #RRGGBB, or rgba() for translucent colors.
    const QColor c = look(t, m.captured(1).toStdString());
    out += c.alpha() == 255 ? c.name(QColor::HexRgb)
                            : QStringLiteral("rgba(%1, %2, %3, %4)").arg(c.red()).arg(c.green()).arg(c.blue()).arg(c.alpha());
    last = m.capturedEnd();
  }
  return sheet_in_order(out + css.mid(last));
}

/// Shows a dock tab's close button while the mouse is over the tab; the current tab's stays.
class DockTabHover : public QObject {
 public:
  using QObject::QObject;

  void watch(ads::CDockWidget* dock) {
    ads::CDockWidgetTab* tab = dock != nullptr ? dock->tabWidget() : nullptr;
    if (tab != nullptr) tab->installEventFilter(this);
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::Enter || event->type() == QEvent::Leave) {
      auto* tab = static_cast<ads::CDockWidgetTab*>(watched);
      auto* close = tab->findChild<QAbstractButton*>(QStringLiteral("tabCloseButton"));
      const bool closable = tab->dockWidget() != nullptr && tab->dockWidget()->features().testFlag(ads::CDockWidget::DockWidgetClosable);
      if (close != nullptr && closable) close->setVisible(event->type() == QEvent::Enter || tab->isActiveTab());
    }
    return QObject::eventFilter(watched, event);
  }
};

/// Gives a tab bar TabCloseButtons and shows them on the current tab and the one under the
/// mouse.
class TabWidthKeeper : public QObject {
 public:
  explicit TabWidthKeeper(QTabBar* bar) : QObject(bar), bar_(bar) {
    bar->setMouseTracking(true);
    bar->installEventFilter(this);
    connect(bar, &QTabBar::currentChanged, this, &TabWidthKeeper::refresh);
    connect(bar, &QTabBar::tabMoved, this, &TabWidthKeeper::refresh);
    adopt();
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (watched != bar_) return false;
    switch (event->type()) {
      case QEvent::MouseMove:
      case QEvent::HoverMove: {
        const QPoint at = event->type() == QEvent::MouseMove ? static_cast<QMouseEvent*>(event)->position().toPoint()
                                                             : static_cast<QHoverEvent*>(event)->position().toPoint();
        if (const int under = bar_->tabAt(at); under != hovered_) {
          hovered_ = under;
          refresh();
        }
        break;
      }
      case QEvent::Leave:
      case QEvent::HoverLeave:
        hovered_ = -1;
        refresh();
        break;
      case QEvent::ChildAdded:
        // Qt's close button for a new tab: replaced once the tab has it.
        QMetaObject::invokeMethod(this, &TabWidthKeeper::adopt, Qt::QueuedConnection);
        break;
      default: break;
    }
    return false;
  }

 private:
  void adopt() {
    for (int i = 0; i < bar_->count(); ++i) {
      QWidget* old = bar_->tabButton(i, QTabBar::RightSide);
      // A tab that can't close has its button hidden by its owner, or the room an editor tab
      // keeps instead (TabEnd): left so.
      if (old == nullptr || old->isHidden() || old->objectName() == QLatin1String("TabEnd") || dynamic_cast<TabCloseButton*>(old) != nullptr) continue;
      auto* close = new TabCloseButton(bar_);
      close->setToolTip(old->toolTip());
      connect(close, &QToolButton::clicked, bar_, [bar = bar_, close] {
        for (int t = 0; t < bar->count(); ++t) {
          if (bar->tabButton(t, QTabBar::RightSide) == close) Q_EMIT bar->tabCloseRequested(t);
        }
      });
      bar_->setTabButton(i, QTabBar::RightSide, close);
      old->deleteLater();
    }
    refresh();
  }

  void refresh() {
    for (int i = 0; i < bar_->count(); ++i) {
      if (auto* close = dynamic_cast<TabCloseButton*>(bar_->tabButton(i, QTabBar::RightSide))) {
        close->set_shown(i == bar_->currentIndex() || i == hovered_);
        close->set_tab_hovered(i == hovered_);
      }
    }
  }

  QTabBar* bar_;
  int hovered_ = -1;
};

}  // namespace

TabCloseButton::TabCloseButton(QWidget* parent) : QToolButton(parent) {
  setObjectName(QStringLiteral("TabClose"));
  setIcon(geryon::ui::icon("x"));
  setIconSize(QSize(metrics::close_icon, metrics::close_icon));
  setAutoRaise(true);
  setFocusPolicy(Qt::NoFocus);
}

void TabCloseButton::set_shown(bool shown) {
  if (shown == shown_) return;
  shown_ = shown;
  update();
}

void TabCloseButton::set_tab_hovered(bool hovered) {
  if (hovered == tab_hovered_) return;
  tab_hovered_ = hovered;
  update();
}

void TabCloseButton::set_mark(Mark mark) {
  if (mark == mark_) return;
  mark_ = mark;
  if (mark_ == Mark::Working && current_motion() != MotionLevel::None) {
    if (spin_ == nullptr) {
      spin_ = new QTimer(this);
      spin_->setInterval(80);
      connect(spin_, &QTimer::timeout, this, [this] {
        turn_ = (turn_ + 1) % 12;
        if (isVisible()) update();
      });
    }
    spin_->start();
  } else if (spin_ != nullptr) {
    spin_->stop();
  }
  update();
}

void TabCloseButton::enterEvent(QEnterEvent* event) {
  QToolButton::enterEvent(event);
  update();
}

void TabCloseButton::leaveEvent(QEvent* event) {
  QToolButton::leaveEvent(event);
  update();
}

void TabCloseButton::paintEvent(QPaintEvent* event) {
  const ThemeManager* tm = ThemeManager::instance();
  if (mark_ != Mark::None && !underMouse() && !tab_hovered_ && tm != nullptr) {
    // Where the X would be: the button less the style sheet's margins.
    QStyleOptionToolButton option;
    initStyleOption(&option);
    const QRectF box = style()->subControlRect(QStyle::CC_ToolButton, &option, QStyle::SC_ToolButton, this);
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    if (mark_ == Mark::Unsaved) {
      p.setPen(Qt::NoPen);
      p.setBrush(tm->color("ui.warning"));
      p.drawEllipse(box.center(), 3.5, 3.5);
    } else {
      QPen pen(tm->color("ui.accent"), 1.6);
      pen.setCapStyle(Qt::RoundCap);
      p.setPen(pen);
      const double r = std::min(box.width(), box.height()) / 2.0 - 3.0;
      p.drawArc(QRectF(box.center() - QPointF(r, r), QSizeF(2 * r, 2 * r)), -turn_ * 30 * 16, 270 * 16);
    }
    return;
  }
  if (shown_) QToolButton::paintEvent(event);
}

void keep_tab_widths(QTabBar* bar) { new TabWidthKeeper(bar); }

int control_height(const QFont& font) {
  // Rounded up, as a drop-down takes it: rounded, the fields beside one are a pixel lower at some sizes.
  const int line = static_cast<int>(std::ceil(QFontMetricsF(font).height())) + 2;
  return std::max(line, metrics::icon + 2) + 6;
}

void fit_name_column(QTreeView* tree, int column) {
  tree->resizeColumnToContents(column);
  const int most = tree->viewport()->width() * 3 / 5;
  if (most > 0 && tree->columnWidth(column) > most) tree->setColumnWidth(column, most);
}

QHBoxLayout* bar_layout(QWidget* parent) {
  auto* layout = new QHBoxLayout(parent);
  layout->setObjectName(QStringLiteral("PanelBar"));  // at a panel's top: what rides in its area's title bar
  set_bar_metrics(layout);
  return layout;
}

void set_bar_metrics(QBoxLayout* layout) {
  layout->setContentsMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, metrics::bar_margin);
  layout->setSpacing(metrics::bar_spacing);
}

QToolButton* bar_button(std::string_view icon_name, const QString& tip, QWidget* parent) {
  auto* button = new QToolButton(parent);
  button->setProperty("iconOnly", true);
  button->setIcon(icon(icon_name));
  button->setIconSize(QSize(metrics::icon, metrics::icon));
  button->setToolTip(tip);
  button->setAutoRaise(true);
  return button;
}

QToolButton* bar_button(QAction* action, QWidget* parent) {
  auto* button = new QToolButton(parent);
  button->setProperty("iconOnly", true);
  button->setIconSize(QSize(metrics::icon, metrics::icon));
  button->setDefaultAction(action);
  button->setAutoRaise(true);
  return button;
}

QToolBar* bar_toolbar(QWidget* parent) {
  auto* bar = new QToolBar(parent);
  bar->setIconSize(QSize(metrics::icon, metrics::icon));
  bar->layout()->setSpacing(metrics::bar_spacing);
  return bar;
}

QLineEdit* panel_filter(QWidget* parent, const QString& placeholder) {
  auto* filter = new QLineEdit(parent);
  filter->setObjectName(QStringLiteral("PanelFilter"));
  filter->setPlaceholderText(placeholder.isEmpty() ? QObject::tr("Filter…") : placeholder);
  filter->setClearButtonEnabled(true);
  filter->addAction(icon("search", "ui.placeholder_text"), QLineEdit::LeadingPosition);
  return filter;
}

QWidget* pill_switch(const QStringList& labels, QWidget* parent, QButtonGroup*& group) {
  auto* frame = new QWidget(parent);
  frame->setObjectName(QStringLiteral("PillSwitch"));
  frame->setProperty("choice", "pill");  // its look, whatever name it is given after
  frame->setAttribute(Qt::WA_StyledBackground);
  auto* row = new QHBoxLayout(frame);
  row->setContentsMargins(2, 2, 2, 2);
  row->setSpacing(0);
  group = new QButtonGroup(frame);
  group->setExclusive(true);
  for (int i = 0; i < labels.size(); ++i) {
    auto* b = new QToolButton(frame);
    b->setText(labels[i]);
    b->setCheckable(true);
    b->setFocusPolicy(Qt::TabFocus);
    group->addButton(b, i);
    row->addWidget(b);
  }
  if (QAbstractButton* first = group->button(0)) first->setChecked(true);
  return frame;
}

void size_to_front(QStackedWidget* stack) {
  const auto turn = [stack] {
    for (int i = 0; i < stack->count(); ++i) {
      const QSizePolicy::Policy p = stack->widget(i) == stack->currentWidget() ? QSizePolicy::Preferred : QSizePolicy::Ignored;
      stack->widget(i)->setSizePolicy(p, p);
    }
    stack->updateGeometry();
  };
  turn();
  QObject::connect(stack, &QStackedWidget::currentChanged, stack, turn);
}

QWidget* segmented_switch(const QStringList& labels, QWidget* parent, QButtonGroup*& group) {
  auto* frame = new QWidget(parent);
  frame->setObjectName(QStringLiteral("Segmented"));
  frame->setProperty("choice", "joined");  // its look, whatever name it is given after
  auto* row = new QHBoxLayout(frame);
  row->setContentsMargins(0, 0, 0, 0);
  row->setSpacing(0);
  group = new QButtonGroup(frame);
  group->setExclusive(true);
  for (int i = 0; i < labels.size(); ++i) {
    auto* button = new QToolButton(frame);
    button->setText(labels[i]);
    button->setCheckable(true);
    button->setChecked(i == 0);
    button->setProperty("segment", i == 0 ? "first" : i + 1 == labels.size() ? "last" : "middle");
    group->addButton(button, i);
    row->addWidget(button);
  }
  // Tab goes to the chosen one, or the first while none is; the arrows go on from there.
  const auto stop = [group] {
    const QList<QAbstractButton*> all = group->buttons();
    const QAbstractButton* at = group->checkedButton() != nullptr ? group->checkedButton() : all.value(0);
    for (QAbstractButton* b : all) b->setFocusPolicy(b == at ? Qt::TabFocus : Qt::NoFocus);
  };
  QObject::connect(group, &QButtonGroup::buttonToggled, group, stop);
  stop();
  return frame;
}

namespace {

/// One of a dock area's corners, drawn over what its panel draws there. It stays on top
/// of the area's children, and in its corner as the area resizes or the radius changes.
class FrameCorner : public QWidget {
 public:
  FrameCorner(QWidget* area, Qt::Corner corner) : QWidget(area), corner_(corner) {
    setObjectName(QStringLiteral("FrameCorner"));
    setAttribute(Qt::WA_TransparentForMouseEvents);
    setAttribute(Qt::WA_NoSystemBackground);
    setFocusPolicy(Qt::NoFocus);
    area->installEventFilter(this);
    place();
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (watched == parent()) {
      if (event->type() == QEvent::Resize || event->type() == QEvent::Show || event->type() == QEvent::StyleChange || event->type() == QEvent::LayoutRequest) place();
      if (event->type() == QEvent::ChildAdded) raise();  // over the panel put in it
    }
    return QWidget::eventFilter(watched, event);
  }

  void paintEvent(QPaintEvent* /*event*/) override {
    const ThemeManager* tm = ThemeManager::instance();
    if (tm == nullptr) return;
    // Over the panel's corner, so painted again with each of its frames: drawn once, then copied.
    const double r = current_radii().card;
    const QColor window = tm->color("ui.window");
    const QColor border = tm->color("ui.border");
    const qreal scale = devicePixelRatioF();
    if (drawn_.isNull() || drawn_radius_ != r || drawn_window_ != window || drawn_border_ != border || drawn_.devicePixelRatio() != scale ||
        drawn_.deviceIndependentSize() != QSizeF(size())) {
      drawn_ = QPixmap((QSizeF(size()) * scale).toSize());
      drawn_.setDevicePixelRatio(scale);
      drawn_.fill(Qt::transparent);
      QPainter p(&drawn_);
      p.setRenderHint(QPainter::Antialiasing);
      // Drawn as the bottom left corner, mirrored for the others; the curve's center is at this
      // square's top right, the border's outer edge on it and its inner edge a pixel in.
      const bool top = corner_ == Qt::TopLeftCorner || corner_ == Qt::TopRightCorner;
      const bool right = corner_ == Qt::BottomRightCorner || corner_ == Qt::TopRightCorner;
      p.translate(right ? width() : 0, top ? height() : 0);
      p.scale(right ? -1 : 1, top ? -1 : 1);
      QPainterPath square;
      square.addRect(QRectF(0, 0, width(), height()));
      QPainterPath outer;
      outer.addEllipse(QPointF(r, 0), r, r);
      QPainterPath inner;
      inner.addEllipse(QPointF(r, 0), r - 1, r - 1);
      p.fillPath(square.subtracted(outer), window);
      p.fillPath(square.intersected(outer).subtracted(inner), border);
      drawn_radius_ = r;
      drawn_window_ = window;
      drawn_border_ = border;
    }
    QPainter p(this);
    p.drawPixmap(0, 0, drawn_);
  }

 private:
  void place() {
    auto* area = static_cast<ads::CDockAreaWidget*>(parentWidget());
    const int r = current_radii().card;
    const bool top = corner_ == Qt::TopLeftCorner || corner_ == Qt::TopRightCorner;
    const bool left = corner_ == Qt::BottomLeftCorner || corner_ == Qt::TopLeftCorner;
    // The tabs round the upper ones; a panel alone in its window has none over it.
    setVisible(r > 1 && (!top || area->titleBar()->isHidden()));
    setGeometry(left ? 0 : area->width() - r, top ? 0 : area->height() - r, r, r);
    raise();
  }

  Qt::Corner corner_;
  QPixmap drawn_;  ///< the corner as last drawn, with what it was drawn for
  double drawn_radius_ = 0;
  QColor drawn_window_, drawn_border_;
};

void cap_corners(ads::CDockAreaWidget* area) {
  if (area == nullptr || area->findChild<QWidget*>(QStringLiteral("FrameCorner"), Qt::FindDirectChildrenOnly) != nullptr) return;
  for (const Qt::Corner corner : {Qt::BottomLeftCorner, Qt::BottomRightCorner, Qt::TopLeftCorner, Qt::TopRightCorner}) new FrameCorner(area, corner);
}

}  // namespace

void round_dock_area_corners(ads::CDockManager& docks) {
  for (ads::CDockAreaWidget* area : docks.findChildren<ads::CDockAreaWidget*>()) cap_corners(area);
  QObject::connect(&docks, &ads::CDockManager::dockAreaCreated, &docks, &cap_corners);
}

void keep_dock_tab_widths(ads::CDockManager& docks) {
  ads::CDockManager::setConfigFlag(ads::CDockManager::RetainTabSizeWhenCloseButtonHidden, true);
  auto* hover = new DockTabHover(&docks);
  for (ads::CDockWidget* dock : docks.dockWidgetsMap()) hover->watch(dock);
  QObject::connect(&docks, &ads::CDockManager::dockWidgetAdded, hover, [hover](ads::CDockWidget* dock) { hover->watch(dock); });
}

QString shell_stylesheet(const ThemeManager& theme, int radius) {
  return fill(QStringLiteral(R"(
QMainWindow, #TopBar { background: {ui.window}; }
QMainWindow[frameless="true"] { border: 1px solid {ui.control_border}; }  /* as the dialogs' edge (window chrome, below) */
#TopBar QMenuBar { background: transparent; border: none; }
#TopBar QMenuBar::item { padding: 4px 9px; border-radius: {r-control}; background: transparent; }
#TopBar QMenuBar::item:selected { background: {hover}; }
#TopBar QMenuBar::item:pressed { background: {press}; }
/* A progress bar fills with the accent; the style draws its words in the text on the accent over
   the filled part. (Colors only: the style still draws the bar.) */
QProgressBar { selection-background-color: {ui.accent}; selection-color: {ui.accent_text}; }
/* The progress card's bar: a rounded track in the accent's tint, no frame, filled with the accent. */
QProgressBar#ProgressBar { border: none; border-radius: 3px; background: {ui.accent_tint}; min-height: 6px; max-height: 6px; }
QProgressBar#ProgressBar::chunk { background: {ui.accent}; border-radius: 3px; }
QLineEdit#Omnibox { background: {ui.alternate_base}; border: 1px solid {ui.control_border}; border-radius: {r-control}; padding: 3px 8px; }
QLineEdit#Omnibox:focus { border-color: {ui.focus_border}; }

/* ---- Buttons. Each kind (looks.hh) has five looks: at rest, under the pointer, pressed, on and
   off. One with a fill of its own lightens under the pointer and dips as it's pressed; one without
   gets a layer of the text's color over whatever it stands on ({hover}, {press}), so it answers on
   any surface. What's on has the accent's tint. The keyboard's mark is the ring (focus.cc). ---- */
QPushButton { background: {ui.button}; border: 1px solid {ui.control_border}; border-radius: {r-control}; padding: 2px 12px; min-height: {ch}; }
QPushButton:hover { background: {ui.text/9@ui.button}; }
QPushButton:pressed { background: {ui.shadow/45@ui.button}; }
QPushButton:checked { background: {ui.accent/18@ui.button}; border-color: {ui.accent}; color: {ui.bright_text}; }
QPushButton:checked:hover { background: {ui.accent/25@ui.button}; }
QPushButton:checked:pressed { background: {ui.accent/34@ui.button}; }
QPushButton:disabled { color: {ui.disabled_text}; }
QPushButton:checked:disabled { background: {ui.accent/8@ui.button}; border-color: {ui.accent/35@ui.button}; color: {ui.disabled_text}; }
QPushButton:default, QPushButton[primary="true"] { background: {ui.accent}; border-color: {ui.accent}; color: {ui.accent:ink}; }
QPushButton[primary="true"] { font-weight: 600; }  /* not :default's: a size is measured without the weight a state adds, so its words would be cut */
QPushButton:default:hover, QPushButton[primary="true"]:hover { background: {ui.accent:hover}; border-color: {ui.accent:hover}; }
QPushButton:default:pressed, QPushButton[primary="true"]:pressed { background: {ui.accent:press}; border-color: {ui.accent:press}; }
QPushButton:default:disabled, QPushButton[primary="true"]:disabled { background: {ui.accent/45@ui.floating}; border-color: transparent; color: {ui.accent_text/60@ui.floating}; }
QPushButton[tone="ai"] { background: {ui.ai}; border-color: {ui.ai}; color: {ui.ai:ink}; font-weight: 600; }
QPushButton[tone="ai"]:hover { background: {ui.ai:hover}; border-color: {ui.ai:hover}; }
QPushButton[tone="ai"]:pressed { background: {ui.ai:press}; border-color: {ui.ai:press}; }
QPushButton[tone="ai"]:disabled { background: {ui.ai/45@ui.floating}; border-color: transparent; color: {ui.window/60@ui.floating}; }
QPushButton[tone="danger"] { background: {ui.error}; border-color: {ui.error}; color: {ui.error:ink}; font-weight: 600; }
QPushButton[tone="danger"]:hover { background: {ui.error:hover}; border-color: {ui.error:hover}; }
QPushButton[tone="danger"]:pressed { background: {ui.error:press}; border-color: {ui.error:press}; }
QPushButton[tone="danger"]:disabled { background: {ui.error/45@ui.floating}; border-color: transparent; color: {ui.window/60@ui.floating}; }
QPushButton[tone="lose"] { background: transparent; border-color: {ui.error}; color: {ui.error}; font-weight: normal; }
QPushButton[tone="lose"]:hover { background: {ui.error/12}; color: {ui.error:on@ui.floating}; }
QPushButton[tone="lose"]:pressed { background: {ui.error/26}; color: {ui.bright_text}; }
QPushButton[tone="lose"]:disabled { background: transparent; border-color: {ui.control_border}; color: {ui.disabled_text}; }
QPushButton[quiet="true"] { background: transparent; border-color: transparent; color: {ui.secondary_text}; font-weight: normal; }
QPushButton[quiet="true"][flush="true"] { margin-left: -12px; }
QPushButton[quiet="true"]:hover { background: {hover}; border-color: transparent; color: {ui.text}; }
QPushButton[quiet="true"]:pressed { background: {press}; border-color: transparent; color: {ui.text}; }
QPushButton[quiet="true"]:checked { background: {ui.accent/18}; border-color: transparent; color: {ui.bright_text}; }
QPushButton[quiet="true"]:disabled { background: transparent; border-color: transparent; color: {ui.disabled_text}; }
QPushButton[link="true"] { background: transparent; border: none; color: {ui.link}; padding: 0px; min-height: 0px; text-align: left; font-weight: normal; }
QPushButton[link="true"]:hover { background: transparent; text-decoration: underline; }
QPushButton[link="true"]:pressed { background: transparent; color: {ui.text}; text-decoration: underline; }
QPushButton[link="true"]:disabled { background: transparent; color: {ui.disabled_text}; }
/* One of a few, side by side (segmented_switch(), pill_switch()): joined in one frame, or a pill on
   sunken ground. The one chosen is raised and bright; the others are words to pick, not disabled ones. */
QWidget[choice="joined"] QToolButton { background: {ui.base}; color: {ui.secondary_text}; border: 1px solid {ui.control_border}; border-radius: 0; padding: 2px 10px; min-height: {tch}; max-height: {ch}; }
QWidget[choice="joined"] QToolButton:hover { background: {ui.text/7@ui.base}; color: {ui.text}; }
QWidget[choice="joined"] QToolButton:pressed { background: {ui.text/22@ui.base}; color: {ui.text}; }
QWidget[choice="joined"] QToolButton:checked { background: {ui.tab_active}; color: {ui.bright_text}; border-color: {ui.control_border}; }
QWidget[choice="joined"] QToolButton:checked:hover { background: {ui.text/9@ui.tab_active}; }
QWidget[choice="joined"] QToolButton:checked:pressed { background: {ui.text/18@ui.tab_active}; }
QWidget[choice="joined"] QToolButton:disabled { background: {ui.base}; color: {ui.disabled_text}; }
QWidget[choice="joined"] QToolButton:checked:disabled { background: {ui.tab_active/60@ui.base}; color: {ui.secondary_text}; }
QWidget[choice="joined"] QToolButton[segment="first"] { border-top-left-radius: {r-control}; border-bottom-left-radius: {r-control}; }
QWidget[choice="joined"] QToolButton[segment="middle"] { border-left: none; }
QWidget[choice="joined"] QToolButton[segment="last"] { border-left: none; border-top-right-radius: {r-control}; border-bottom-right-radius: {r-control}; }
QWidget[choice="pill"] { background: {code.background}; border: 1px solid {ui.control_border}; border-radius: {r-control}; }
/* As high as Go to anything, which it stands beside: a control and two pixels. */
QWidget[choice="pill"] QToolButton { background: transparent; border: none; border-radius: {r-control}; color: {ui.secondary_text}; padding: 2px 10px; min-height: {tch}; max-height: {ch}; }
QWidget[choice="pill"] QToolButton:hover { background: {ui.text/7@code.background}; color: {ui.text}; }
QWidget[choice="pill"] QToolButton:pressed { background: {ui.text/22@code.background}; color: {ui.text}; }
QWidget[choice="pill"] QToolButton:checked { background: {ui.tab_active}; color: {ui.bright_text}; }
QWidget[choice="pill"] QToolButton:checked:hover { background: {ui.text/9@ui.tab_active}; }
QWidget[choice="pill"] QToolButton:checked:pressed { background: {ui.text/18@ui.tab_active}; }
QWidget[choice="pill"] QToolButton:disabled { background: transparent; color: {ui.disabled_text}; }
QWidget[choice="pill"] QToolButton:checked:disabled { background: {ui.tab_active/60@code.background}; color: {ui.secondary_text}; }
QWidget#CodeCorner { background: {code.background}; }
/* A slider: a thin groove, filled with the accent (the AI's color in its own places) up to a round handle in the text's color. */
QSlider:horizontal { min-height: 18px; }
QSlider::groove:horizontal { height: 4px; border-radius: 2px; background: {ui.control_border}; }
QSlider::sub-page:horizontal { height: 4px; border-radius: 2px; background: {ui.accent}; }
QSlider::handle:horizontal { width: 14px; height: 14px; margin: -5px 0px; border-radius: 7px; background: {ui.text}; }
QSlider::handle:horizontal:hover { background: {ui.bright_text}; }
QSlider::handle:horizontal:pressed { background: {ui.accent}; }
QSlider::sub-page:horizontal:disabled { background: {ui.accent/35@ui.panel}; }
QSlider::handle:horizontal:disabled { background: {ui.mid}; }
QSlider[tone="ai"]::sub-page:horizontal { background: {ui.ai}; }
QSlider[tone="ai"]::handle:horizontal:pressed { background: {ui.ai}; }
QSlider[tone="ai"]::sub-page:horizontal:disabled { background: {ui.ai/35@ui.panel}; }
QLabel#EmptyTitle { color: {ui.text}; }
QFrame#NoticeBar { background: {ui.accent_tint}; border: none; border-bottom: 1px solid {ui.border}; }
/* Settings' "starts again" notice, a card at the window's foot in the Restart badges' amber. */
QWidget#SettingsRestart QFrame#NoticeBar { background: {ui.warning/14@ui.floating}; border: 1px solid {ui.warning/45@ui.floating}; border-radius: {r-card}; }
QLabel#NoticeTitle { color: {ui.text}; }
QLabel#NoticeText { color: {ui.secondary_text}; }
QLabel#EmptyText { color: {ui.secondary_text}; }
QAbstractButton#AiChatTryPrompt { background: transparent; border: 1px solid {ui.control_border}; border-radius: {r-control}; }
QAbstractButton#AiChatTryPrompt:hover { background: {hover}; }
QAbstractButton#AiChatTryPrompt:pressed { background: {press}; }
QLabel#AiChatWelcomeStats { color: {ui.secondary_text}; }
QFrame#AiSetupCard { background: {ui.panel}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QLabel#AiSetupAbout { color: {ui.secondary_text}; }
QLabel#AiSetupCheckWhat { color: {ui.secondary_text}; }
QLabel#AiSetupPrivateText { color: {ui.secondary_text}; }
QFrame#AiTrustCard, QFrame#AiBatchEstimateCard { background: {ui.panel}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QFrame#RunCard { background: {ui.panel}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QFrame#RunCard[running="true"] { border-color: {ui.ai/45@ui.panel}; }
QFrame#RunCard[limit="true"] { background: {ui.warning/7@ui.panel}; border-color: {ui.warning/50@ui.panel}; }
QFrame#RunsPaused { background: {ui.warning/12@ui.panel}; border: 1px solid {ui.warning/40@ui.panel}; border-radius: {r-card}; }
QFrame[chip="entity"] { background: {ui.accent/14@ui.panel}; border: 1px solid {ui.accent/40@ui.panel}; border-radius: {r-control}; }
QFrame[chip="entity"] QLabel { color: {ui.accent}; }
QLabel#AiTrustBody { color: {ui.secondary_text}; }
QFrame#AiChatUser { background: {ui.raised}; border: 1px solid {ui.control_border}; border-radius: {r-card}; }
QLabel#AiChatUserText { color: {ui.bright_text}; }
QLabel#AiChatAvatar { background: {ui.ai/18@ui.panel}; border-radius: {r-small}; }
QAbstractButton#AiChatFold { background: transparent; border: 1px dashed {ui.control_border}; border-radius: {r-small}; }
QAbstractButton#AiChatFold:hover { background: {hover}; }
QAbstractButton#AiChatFold:pressed { background: {press}; }
QFrame#AiChatFoldBody { background: transparent; border: none; border-left: 2px solid {ui.border}; }
QFrame#AiChatToolCard { background: {ui.panel}; border: 1px solid {ui.control_border}; border-radius: {r-control}; }
QFrame#AiChatToolCard[failed="true"] { border-color: {ui.error/50@ui.panel}; }
QFrame#AiChatToolBody { background: {code.background}; border: none; border-top: 1px solid {ui.control_border}; border-bottom-left-radius: {r-control}; border-bottom-right-radius: {r-control}; }
QAbstractButton#AiChatToolHead { background: transparent; border: none; border-radius: {r-control}; }
QAbstractButton#AiChatToolHead:hover { background: {hover}; }
QAbstractButton#AiChatToolHead:pressed { background: {press}; }
QAbstractButton#AiChatToolMore { background: transparent; border: none; border-radius: {r-small}; }
QAbstractButton#AiChatToolMore:hover { background: {hover}; }
QAbstractButton#AiChatToolMore:pressed { background: {press}; }
QLabel#AiChatToolWords[staged="true"] { color: {ui.ai}; }
QLabel#AiChatToolError { color: {ui.error}; }
QFrame#AiChatLimit { background: {ui.warning/7@ui.panel}; border: 1px solid {ui.warning/50@ui.panel}; border-radius: {r-card}; }
QFrame#AiChatUnshaped, QFrame#AiChatReadOnly { background: {ui.panel}; border: 1px solid {ui.control_border}; border-radius: {r-card}; }
QPushButton#AiChatJumpToLatest { background: {ui.floating}; border: 1px solid {ui.control_border}; border-radius: {r-control}; }
QPushButton#AiChatJumpToLatest:hover { background: {ui.text/9@ui.floating}; }
QPushButton#AiChatJumpToLatest:pressed { background: {ui.shadow/45@ui.floating}; }
QFrame#PopoverRule { background: {ui.border}; border: none; max-height: 1px; }
QFrame#AiChatAsk { background: {ui.ai/6@ui.panel}; border: 1px solid {ui.ai/45@ui.panel}; border-radius: {r-card}; }
QFrame#AiChatFailed { background: {ui.error/6@ui.panel}; border: 1px solid {ui.error/50@ui.panel}; border-radius: {r-card}; }
QFrame#AiChatFinding { background: {ui.warning/7@ui.panel}; border: 1px solid {ui.warning/50@ui.panel}; border-radius: {r-card}; }
QFrame#AiChatProposals { background: {ui.panel}; border: 1px solid {ui.ai/45@ui.panel}; border-radius: {r-card}; }
QFrame#AiChatProposalsHead { background: {ui.raised}; border: none; border-bottom: 1px solid {ui.control_border}; border-top-left-radius: {r-card-in}; border-top-right-radius: {r-card-in}; }
QFrame#AiChatProposals[settled="true"] { border-color: {ui.border}; }
QFrame#AiChatProposalsHead[alone="true"] { border-bottom: none; border-radius: {r-card-in}; }
QLabel#AiChatChangeProposed { color: {ui.bright_text}; }
QLabel#ReviewFrom { background: {ui.ai/6@ui.panel}; border: 1px solid {ui.ai/50@ui.panel}; border-radius: {r-card}; color: {ui.secondary_text}; }
QFrame#AiComposer { background: {code.background}; border: 1px solid {ui.control_border}; border-radius: {r-card}; }
QFrame#AiComposer[focused="true"] { border-color: {ui.ai}; }
QFrame#AiComposer QPlainTextEdit { background: transparent; border: none; }
QFrame#AiSlash { background: transparent; border: none; }  /* it draws its card and shadow */
QFrame#AiSlash QListWidget { background: transparent; border: none; }
QFrame#AiChatElsewhere { background: {ui.panel}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QFrame#AnswerCode { background: {code.background}; border: 1px solid {ui.control_border}; border-radius: {r-card}; }
QFrame#AnswerCodeHead { background: {ui.raised}; border: none; border-bottom: 1px solid {ui.control_border}; border-top-left-radius: {r-card-in}; border-top-right-radius: {r-card-in}; }
QFrame#AnswerCode QPlainTextEdit { background: transparent; border: none; color: {code.text}; }
QFrame#AnswerCodeHead QToolButton { background: transparent; border: none; padding: 0px 6px; min-height: 0px; color: {ui.secondary_text}; }
QFrame#AnswerCodeHead QToolButton:hover { background: {hover}; color: {ui.text}; }
QFrame#AnswerCodeHead QToolButton:pressed { background: {press}; color: {ui.text}; }
QFrame#AnswerQuote { background: transparent; border: none; border-left: 2px solid {ui.control_border}; }
QFrame#DocumentSame { background: transparent; border: none; }
QFrame#DocumentGone { background: {ai.diff_removed}; border: none; border-radius: {r-small}; }
QFrame#DocumentNew { background: {ai.diff_added}; border: none; border-radius: {r-small}; }
QFrame#AnswerCard { background: {ui.panel}; border: 1px solid {ui.control_border}; border-radius: {r-card}; }
QFrame#AnswerCardHead, QFrame#AiAskBoxHead { background: {ui.raised}; border: none; border-bottom: 1px solid {ui.control_border}; border-top-left-radius: {r-card-in}; border-top-right-radius: {r-card-in}; }
QFrame#AnswerCard QToolButton#AnswerCardMore { background: transparent; border: none; padding: 0px; color: {ui.secondary_text}; }
QFrame#AnswerCard QToolButton#AnswerCardMore:hover { color: {ui.text}; }
QFrame#AnswerCallout { border-radius: {r-card}; }
QFrame#AnswerCallout[tone="note"] { background: {ui.accent/8@ui.base}; border: 1px solid {ui.accent/45@ui.base}; }
QFrame#AnswerCallout[tone="warning"] { background: {ui.warning/8@ui.base}; border: 1px solid {ui.warning/60@ui.base}; }
QFrame#AnswerCallout[tone="caution"] { background: {ui.error/8@ui.base}; border: 1px solid {ui.error/60@ui.base}; }
QFrame#AnswerCallout[tone="note"] QLabel#AnswerCalloutTitle { color: {ui.accent}; }
QFrame#AnswerCallout[tone="warning"] QLabel#AnswerCalloutTitle { color: {ui.warning}; }
QFrame#AnswerCallout[tone="caution"] QLabel#AnswerCalloutTitle { color: {ui.error}; }
QFrame[chip="ai"] { background: {ui.ai/14@code.background}; border: 1px solid {ui.ai/40@code.background}; border-radius: {r-control}; }
QFrame[chip="ai"] QLabel { color: {ui.ai}; }
QFrame[chip="ai"] QFrame#AiChatChipRule { border: none; background: {ui.ai/40@code.background}; max-width: 1px; }
QFrame[chip="ai"] QToolButton { border: none; background: transparent; padding: 0px 4px; color: {ui.ai}; }
QFrame[chip="ai"] QToolButton:hover { background: {ui.ai/18@code.background}; }
QToolButton[chip="plain"] { background: {ui.raised}; border: 1px solid {ui.control_border}; border-radius: {r-control}; }
QToolButton[chip="plain"]:hover { background: {ui.text/9@ui.raised}; }
QToolButton[chip="plain"]:pressed { background: {ui.shadow/45@ui.raised}; }
QToolButton#AiLensTakeAll, QToolButton#AiLensAction, QToolButton#AiLensMore { border: none; background: transparent; color: {ui.secondary_text}; padding: 0px 2px; min-height: 0px; }
QToolButton#AiLensTakeAll:hover, QToolButton#AiLensAction:hover, QToolButton#AiLensMore:hover { color: {ui.ai}; }
QToolButton#AiLensMore::menu-indicator { image: none; }
QLabel#AiLensSuggestions { color: {ui.ai}; }
QToolButton#AiLensWaiting { border: none; background: {ui.ai/14@code.background}; color: {ui.ai}; border-radius: {r-small}; padding: 0px 6px; min-height: 0px; }
QFrame#AiAskBox { background: {ui.panel}; border: 1px solid {ui.ai/45@ui.panel}; border-radius: {r-card}; }
QToolButton#AiAskBoxContinue { border: none; background: transparent; color: {ui.ai}; padding: 0px; }
QFrame#AiSelectionToolbar { background: {ui.floating}; border: 1px solid {ui.control_border}; border-radius: {r-control}; }
QLabel#DecompilerProposedBand { color: {ui.ai}; background: {ui.ai/10@ui.panel}; padding: 2px 8px; }
QToolButton#DecompilerProposed:checked, QToolButton#DecompilerWithout:checked { color: {ui.ai}; background: {ui.ai/14@ui.panel}; }
QFrame#AiReviewBar { background: {ui.floating}; border: 1px solid {ui.ai/40@ui.floating}; border-radius: {r-card}; }
QLabel#AiReviewBarText { color: {ui.text}; }
QToolButton#AiChatTagChip { background: {ui.raised}; border: 1px solid {ui.control_border}; border-radius: {r-control}; padding: 2px 8px; color: {ui.secondary_text}; }
QToolButton#AiChatTagChip:hover { background: {ui.text/9@ui.raised}; color: {ui.text}; }
QToolButton#AiChatTagChip:pressed { background: {ui.shadow/45@ui.raised}; color: {ui.text}; }
QToolButton#AiChatTagChip:checked { background: {ui.ai/14@code.background}; border-color: {ui.ai/40@code.background}; color: {ui.ai}; }
QToolButton#AiChatProfile, QToolButton#AiChatMeter { border: none; background: transparent; color: {ui.secondary_text}; padding: 0px 4px; }
QToolButton#AiChatProfile:hover, QToolButton#AiChatMeter:hover { background: {hover}; color: {ui.text}; }
QToolButton#AiChatProfile:pressed, QToolButton#AiChatMeter:pressed { background: {press}; color: {ui.text}; }
QToolButton#AiChatSend { background: {ui.ai}; border: none; border-radius: {r-control}; }
QToolButton#AiChatSend:hover { background: {ui.ai:hover}; }
QToolButton#AiChatSend:pressed { background: {ui.ai:press}; }
QToolButton#AiChatStopAnswer { background: {ui.ai/14@code.background}; border: 1px solid {ui.ai/40@code.background}; border-radius: {r-control}; }
QToolButton#AiChatSend:disabled { background: {ui.ai/45@code.background}; }
QLabel[quiet="true"] { color: {ui.secondary_text}; }
QLabel[accent="true"] { color: {ui.accent}; }
QLabel#PromptHint { color: {ui.secondary_text}; }
QLabel#PromptHint[error="true"], QLabel#PanelCount[error="true"] { color: {ui.error}; }
QLabel[error="true"] { color: {ui.error}; }
QLabel[warning="true"] { color: {ui.warning}; }
QLineEdit[error="true"], QPlainTextEdit[error="true"], QAbstractSpinBox[error="true"] { border-color: {ui.error}; }
QFrame#CardDetails[open="true"] { border: 1px solid {ui.control_border}; border-radius: {r-control}; background: {ui.alternate_base}; }
QPushButton#CardDetailsToggle { background: transparent; border: none; color: {ui.link}; padding: 2px 0px; min-height: 0px; text-align: left; }
QPushButton#CardDetailsToggle[open="true"] { color: {ui.secondary_text}; padding: 4px 8px; }
QToolButton#CardDetailsCopy { color: {ui.secondary_text}; border: none; background: transparent; padding: 4px 8px; }
QPlainTextEdit#CardDetailsText { background: transparent; border: none; border-top: 1px solid {ui.border}; padding: 0px; }
/* A list of choices in a dialog: roomier rows than a table's, the one chosen in the accent's tint
   (rows.cc: chosen_row_fill(), where a delegate draws the row). */
QTreeWidget#PickerList, QTreeWidget#FormList { background: transparent; border: none; }
QTreeWidget#PickerList::item, QTreeWidget#FormList::item { border: none; min-height: 24px; }
QTreeWidget#PickerList::item:hover, QTreeWidget#FormList::item:hover { background: {hover}; }
QTreeWidget#PickerList::item:selected, QTreeWidget#FormList::item:selected { background: {ui.accent/18@ui.floating}; }
/* A table in a dialog, and the titles over any list there: on the card's own color. */
QTreeWidget#FormTable { background: transparent; border: none; }
QDialog QHeaderView, QDialog QHeaderView::section, QDialog QWidget#HeaderEnd { background: transparent; }
QFrame#AskRow { border: 1px solid {ui.control_border}; border-radius: {r-control}; }
QFrame#AskRow[chosen="true"] { border-color: {ui.accent}; background: {ui.accent_tint}; }
/* The larger dialogs' frame (form_dialog.cc): a list beside its details on the card's own
   surface, a hairline between them, and links (Reset this analyzer to its defaults). */
QFrame#FormRule { background: {ui.border}; border: none; }
QScrollArea#FormPane, QScrollArea#FormPane > QWidget#qt_scrollarea_viewport, QWidget#FormPaneContent { background: transparent; border: none; }
/* The × of a card, a form, a notice and a floating window: one look. Red is the main window's own. */
QToolButton#CardClose, QToolButton#ToastClose, QToolButton#SettingsClose { border: none; border-radius: {r-control}; background: transparent; padding: 4px; }
QToolButton#CardClose:hover, QToolButton#ToastClose:hover, QToolButton#SettingsClose:hover, QToolButton#ChromeClose:hover { background: {hover}; }
QToolButton#CardClose:pressed, QToolButton#ToastClose:pressed, QToolButton#SettingsClose:pressed, QToolButton#ChromeClose:pressed { background: {press}; }
/* The control a refusal is about, focused or not. */
QLineEdit[error="true"]:focus, QPlainTextEdit[error="true"]:focus, QAbstractSpinBox[error="true"]:focus, QComboBox[error="true"] { border-color: {ui.error}; }
/* The settings window (settings_window.cc): the sections down its left, a page's cards of rows,
   a card's fold, a list setting's items. */
QWidget#SettingsHeader { border-bottom: 1px solid {ui.border}; }
QWidget#SettingsSidebar { background: transparent; border-right: 1px solid {ui.border}; }  /* on the card, which rounds its corners */
QScrollArea#SettingsPane, QScrollArea#SettingsPane > QWidget#qt_scrollarea_viewport, QWidget#SettingsPaneContent,
QScrollArea#SettingsSidebarScroll, QScrollArea#SettingsSidebarScroll > QWidget#qt_scrollarea_viewport, QWidget#SettingsSidebarItems { background: transparent; border: none; }
QScrollArea#ImportRows, QScrollArea#ImportRows > QWidget#qt_scrollarea_viewport, QWidget#ImportRowsList { background: transparent; border: none; }
QScrollArea#ViewOptionsScroll, QScrollArea#ViewOptionsScroll > QWidget#qt_scrollarea_viewport, QWidget#ViewOptionsRows { background: transparent; border: none; }
QScrollArea#TaskListScroll, QScrollArea#TaskListScroll > QWidget#qt_scrollarea_viewport, QWidget#TaskListRows,
QScrollArea#TasksPanelScroll, QScrollArea#TasksPanelScroll > QWidget#qt_scrollarea_viewport, QWidget#TasksPanelRows { background: transparent; border: none; }
QFrame#ViewOptionsLine { background: {ui.border}; border: none; }
QPushButton#SettingsNav { background: transparent; border: none; border-radius: {r-control}; padding: 6px 10px; text-align: left; min-height: {ch}; color: {ui.text}; }
QPushButton#SettingsNav:hover { background: {hover}; }
QPushButton#SettingsNav:pressed { background: {press}; }
QPushButton#SettingsNav:checked { background: {ui.accent/18@ui.window}; color: {ui.bright_text}; font-weight: 600; }
QPushButton#SettingsNav:checked:hover { background: {ui.accent/25@ui.window}; }
QPushButton#SettingsNav[page="true"] { padding-left: 38px; color: {ui.secondary_text}; }
QPushButton#SettingsNav[page="true"]:hover { color: {ui.text}; }
QPushButton#SettingsNav[page="true"]:checked { background: {ui.tab_active}; color: {ui.bright_text}; font-weight: normal; }
QPushButton#SettingsNav[page="true"]:checked:hover { background: {ui.text/9@ui.tab_active}; }
QFrame#SettingsCard, QFrame#FirstRunCard, QFrame#FirstRunGhidra { background: {ui.raised}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QToolButton#SettingsFold, QToolButton#ImportSame { border: none; background: transparent; color: {ui.secondary_text}; padding: 8px 14px; }
QToolButton#SettingsFold:hover, QToolButton#ImportSame:hover { color: {ui.text}; }
QToolButton#ImportSame { padding: 4px 0px; }
QFrame#SettingsListItem { background: {ui.button}; border: 1px solid {ui.control_border}; border-radius: {r-small}; }
QToolButton#SettingsListRemove, QToolButton#SettingsListAdd { border: none; background: transparent; color: {ui.secondary_text}; padding: 2px 4px; }
QToolButton#SettingsListAdd:hover, QToolButton#SettingsListRemove:hover { color: {ui.text}; }
QToolButton#SettingReset, QToolButton#SettingMore { border: none; background: transparent; padding: 3px; border-radius: {r-small}; }
QToolButton#SettingReset:hover, QToolButton#SettingMore:hover { background: {hover}; }
QToolButton#SettingReset:pressed, QToolButton#SettingMore:pressed { background: {press}; }
QPushButton#SettingsFilter { background: transparent; border: 1px solid {ui.control_border}; border-radius: 13px; padding: 0px 12px; min-height: 24px; max-height: 24px; color: {ui.text}; }
QPushButton#SettingsFilter:hover { background: {hover}; }
QPushButton#SettingsFilter:pressed { background: {press}; }
QPushButton#SettingsFilter:checked { background: {ui.accent}; border-color: {ui.accent}; color: {ui.accent:ink}; font-weight: 600; }
QPushButton#SettingsFilter:checked:hover { background: {ui.accent:hover}; border-color: {ui.accent:hover}; }
QPushButton#SettingsFilter:checked:pressed { background: {ui.accent:press}; border-color: {ui.accent:press}; }
QFrame#SettingsFilterRule { color: {ui.border}; max-width: 1px; min-height: 22px; margin: 0px 4px; }
QWidget#RulesRows, QWidget#KeymapCard { background: {ui.raised}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QTreeView#KeymapTable, QTreeView#KeymapTable QHeaderView, QTreeView#KeymapTable QHeaderView::section { background: transparent; }
QWidget#RuleRow { border-top: 1px solid {ui.border}; }
QWidget#RuleRow[lit="true"] { background: {ui.accent_tint}; }
QWidget#RuleChanged[on="true"] { background: {ui.accent}; }
QWidget#OverlayLayers { background: {ui.raised}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QWidget#OverlayLayer { border-top: 1px solid {ui.border}; }
QWidget#OverlayLayer[first="true"] { border-top: none; }
QWidget#OverlayLayerRow[lit="true"], QWidget#OverlayLayerRow:focus { background: {ui.accent_tint}; }
QWidget#OverlayLayerRow[off="true"] QLabel#OverlayName { color: {ui.secondary_text}; }
QWidget#FieldList { background: {ui.raised}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QPushButton#FieldEntry { background: transparent; border: none; border-radius: {r-control}; min-height: {ch}; text-align: left; }
QPushButton#FieldEntry:hover { background: {hover}; }
QPushButton#FieldEntry:pressed { background: {press}; }
QPushButton#FieldEntry:checked { background: {ui.tab_active}; }
QPushButton#FieldEntry:checked:hover { background: {ui.text/9@ui.tab_active}; }
QPushButton#FieldEntry:checked QLabel#FieldEntryName { color: {ui.bright_text}; }
QWidget#FieldChanged { background: {ui.accent}; border-radius: 3px; }
QPushButton#PresetCard { background: {ui.base}; border: 1px solid {ui.control_border}; border-radius: {r-card}; padding: 0px; text-align: left; }
QPushButton#PresetCard:hover { border-color: {ui.text}; }
QPushButton#PresetCard:checked { border: 2px solid {ui.accent}; }
QFrame#PresetFoot { border: none; border-top: 1px solid {ui.border}; }
QFrame#RecentChange { border: none; border-top: 1px solid {ui.border}; }
QFrame#RecentChange[first="true"] { border-top: none; }
QWidget#IndicatorGrid { background: {ui.raised}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QWidget#IndicatorCell { border-radius: {r-control}; }
QWidget#IndicatorCell[lit="true"] { background: {ui.accent_tint}; }
QLabel#RuleGroup { border: 1px solid {ui.control_border}; border-radius: 4px; padding: 1px 6px; }
QFrame#SettingsSidebarRule { background: {ui.border}; border: none; max-height: 1px; margin: 6px 10px; }
QPushButton#SettingsChangeTitle { background: transparent; border: none; padding: 0px; text-align: left; color: {ui.text}; min-height: 0px; }
QPushButton#SettingsChangeTitle:hover { text-decoration: underline; }
/* A setting's value that was refused: its field stays marked till it's put right. */
QComboBox[invalid="true"], QComboBox[invalid="true"]:focus, QAbstractSpinBox[invalid="true"], QAbstractSpinBox[invalid="true"]:focus { border-color: {ui.error}; }
QWidget#ListEntry { border-radius: 6px; }
QWidget#ListEntry:focus { background: {ui.accent_tint}; }
QFrame#ListEntryLine { background: {ui.border}; border: none; }
QLineEdit, QComboBox, QAbstractSpinBox {
  background: {ui.base}; border: 1px solid {ui.control_border}; border-radius: {r-control}; padding: 2px 6px; min-height: {ch}; }
QPlainTextEdit, QKeySequenceEdit { background: {ui.base}; border: 1px solid {ui.control_border}; border-radius: {r-control}; padding: 3px 6px; }
QLineEdit:focus, QComboBox:focus, QAbstractSpinBox:focus, QPlainTextEdit:focus { border-color: {ui.focus_border}; }
QLineEdit[invalid="true"], QLineEdit[invalid="true"]:focus { border-color: {ui.error}; }
QLineEdit:disabled, QComboBox:disabled, QAbstractSpinBox:disabled { color: {ui.disabled_text}; }
QComboBox { padding-right: 22px; }
QComboBox::drop-down { subcontrol-origin: border; subcontrol-position: center right; width: 22px; border: none; }
QComboBox::down-arrow { image: {icon:chevron-down:ui.icon}; width: 14px; height: 14px; }
QComboBox::down-arrow:disabled { image: {icon:chevron-down:ui.icon_disabled}; }
/* A number field asks for room for its two buttons, which is more than a field has. */
QAbstractSpinBox { padding-right: 20px; max-height: {ch}; }
QAbstractSpinBox::up-button, QAbstractSpinBox::down-button { subcontrol-origin: border; width: 18px; border: none; background: transparent; border-radius: {r-small}; }
QAbstractSpinBox::up-button { subcontrol-position: top right; margin: 2px 2px 0 0; }
QAbstractSpinBox::down-button { subcontrol-position: bottom right; margin: 0 2px 2px 0; }
QAbstractSpinBox::up-button:hover, QAbstractSpinBox::down-button:hover { background: {hover}; }
QAbstractSpinBox::up-button:pressed, QAbstractSpinBox::down-button:pressed { background: {press}; }
QAbstractSpinBox::up-arrow { image: {icon:chevron-up:ui.icon}; width: 12px; height: 12px; }
QAbstractSpinBox::down-arrow { image: {icon:chevron-down:ui.icon}; width: 12px; height: 12px; }
QAbstractSpinBox::up-arrow:disabled, QAbstractSpinBox::up-arrow:off { image: {icon:chevron-up:ui.icon_disabled}; }
QAbstractSpinBox::down-arrow:disabled, QAbstractSpinBox::down-arrow:off { image: {icon:chevron-down:ui.icon_disabled}; }
QComboBox QLineEdit, QAbstractSpinBox QLineEdit { background: transparent; border: none; padding: 0; min-height: 0; }

QTreeView, QListView, QTableView, QTreeWidget, QListWidget, QTableWidget { background: {ui.panel}; border: none; outline: 0; }
QTreeView::item, QListView::item { border-radius: {r-small}; padding: 2px 4px; }
/* A tree's row is rounded at its ends, not at every cell: the cells' own corners notched
   a hovered or selected row. */
QTreeView::item { border-radius: 0; }
QTreeView::item:first { border-top-left-radius: {r-small}; border-bottom-left-radius: {r-small}; }
QTreeView::item:last { border-top-right-radius: {r-small}; border-bottom-right-radius: {r-small}; }
QTreeView::item:only-one { border-radius: {r-small}; }
QTreeView[branches="true"]::item:first, QTreeView[branches="true"]::item:only-one { border-top-left-radius: 0; border-bottom-left-radius: 0; }  /* meets the branches' square fill */
QTreeView::item:hover, QListView::item:hover { background: {hover}; }
QTreeView::item:selected, QListView::item:selected { background: {ui.highlight}; color: {ui.highlighted_text}; }
/* What a view shows while new work over it runs: there still, quieter, out of date. */
QTreeView[stale="true"], QListView[stale="true"], QTableView[stale="true"] { color: {ui.secondary_text}; }
QHeaderView::section { background: {ui.panel}; color: {ui.placeholder_text}; border: none; border-bottom: 1px solid {ui.border}; padding: 3px 6px; }
/* A title stands over its cells' text: a row's first and last are set in with the row's block (rows.cc). */
QHeaderView::section:horizontal:first { padding-left: 10px; }
QHeaderView::section:horizontal:last { padding-right: 10px; }
QHeaderView::section:horizontal:only-one { padding-left: 10px; padding-right: 10px; }
QWidget#HeaderEnd { background: {ui.panel}; border: none; border-bottom: 1px solid {ui.border}; }
/* A view with the row design (rows.cc) draws its rows' blocks itself. */
QTreeView[rows="true"]::item, QTreeView[rows="true"]::item:hover, QTreeView[rows="true"]::item:selected,
QListView[rows="true"]::item, QListView[rows="true"]::item:hover, QListView[rows="true"]::item:selected { background: transparent; }
QWidget#TableFooter { border-top: 1px solid {ui.border}; }
QWidget#TableFooter QLabel { color: {ui.placeholder_text}; }
QAbstractItemView QLineEdit, QAbstractItemView QComboBox, QAbstractItemView QAbstractSpinBox { min-height: 0; padding: 0 4px; border-radius: 0; }
QAbstractItemView QComboBox { padding-right: 22px; }
QAbstractItemView QAbstractSpinBox { padding-right: 20px; max-height: 9999px; }
QAbstractItemView QPushButton, QAbstractItemView QToolButton { min-height: 0; padding: 0 6px; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:vertical, QScrollBar::handle:horizontal { background: {ui.mid}; border-radius: 3px; min-height: 24px; min-width: 24px; }
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page { background: none; border: none; width: 0; height: 0; }

/* Tool buttons in a panel, in its bar (also while that rides in the title bar) and in a dialog: with
   words, a button; with an icon alone, flat. */
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton {
  background: {ui.button}; border: 1px solid {ui.control_border}; border-radius: {r-control}; padding: 2px 10px; min-height: {tch}; max-height: {ch}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton:hover { background: {ui.text/9@ui.button}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton:pressed { background: {ui.shadow/45@ui.button}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton:checked { background: {ui.accent/18@ui.button}; border-color: {ui.accent/55@ui.button}; color: {ui.bright_text}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton:checked:hover { background: {ui.accent/25@ui.button}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton:checked:pressed { background: {ui.accent/34@ui.button}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton:disabled { color: {ui.disabled_text}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton[iconOnly="true"] { background: transparent; border-color: transparent; padding: 2px; min-width: {tch}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton[iconOnly="true"]:hover { background: {hover}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton[iconOnly="true"]:pressed { background: {press}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton[iconOnly="true"]:checked { background: {ui.accent/18}; border-color: transparent; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton[iconOnly="true"]:checked:hover { background: {ui.accent/25}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton[iconOnly="true"]:checked:pressed { background: {ui.accent/34}; }
QDialog QToolButton#OverwriteRemove { background: transparent; border: none; border-radius: 4px; padding: 0px; min-height: 0px; }
QDialog QToolButton#OverwriteRemove:hover { background: {hover}; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton:is([popupMode="2"], [popupMode="InstantPopup"]) { padding-right: 18px; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton[iconOnly="true"]:is([popupMode="2"], [popupMode="InstantPopup"]) { padding-right: 2px; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton[iconOnly="true"]::menu-indicator { image: none; width: 0; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton::menu-indicator {
  image: {icon:chevron-down:ui.icon}; subcontrol-origin: padding; subcontrol-position: center right; width: 12px; height: 12px; right: 3px; }
:is(ads--CDockWidget, ads--CDockAreaTitleBar, QDialog) QToolButton::menu-indicator:disabled { image: {icon:chevron-down:ui.icon_disabled}; }
QLineEdit QToolButton { background: transparent; border: none; padding: 0; min-height: 0; min-width: 0; }
QWidget#GraphTools QToolButton {
  background: transparent; border: 1px solid transparent; border-radius: {r-control}; padding: 2px; min-height: {tch}; max-height: {ch}; min-width: {tch}; }
QWidget#GraphTools QToolButton:hover { background: {hover}; }
QWidget#GraphTools QToolButton:pressed { background: {press}; border-color: transparent; }
QWidget#GraphTools QToolButton:checked { background: {ui.accent/18}; border-color: transparent; }
QWidget#GraphTools QToolButton:checked:hover { background: {ui.accent/25}; }
QWidget#GraphTools QToolButton#GraphToolsZoom { padding: 2px 6px; color: {ui.text}; }
QWidget#GraphTools QToolButton#GraphToolsChoice { padding: 2px 20px 2px 8px; color: {ui.text}; }
QFrame#GraphToolsRule { background: {ui.control_border}; border: none; margin: 0 4px; }
QWidget#GraphTools QWidget[choice="joined"] QToolButton {
  background: transparent; color: {ui.secondary_text}; border: 1px solid transparent; border-radius: {r-control}; padding: 2px 8px; }
QWidget#GraphTools QWidget[choice="joined"] QToolButton:hover { background: {hover}; color: {ui.text}; }
QWidget#GraphTools QWidget[choice="joined"] QToolButton:pressed { background: {press}; color: {ui.text}; }
QWidget#GraphTools QWidget[choice="joined"] QToolButton:checked { background: {ui.text/16@ui.floating}; color: {ui.bright_text}; }
QWidget#GraphTools QWidget[choice="joined"] QToolButton:checked:hover { background: {ui.text/24@ui.floating}; }
QWidget#GraphTools QWidget[choice="joined"] QToolButton:disabled { color: {ui.disabled_text}; }
ads--CDockWidget QToolBar, QDialog QToolBar { background: transparent; border: none; padding: 4px; }
ads--CDockWidget QToolBar::separator, QDialog QToolBar::separator { background: {ui.border}; width: 1px; height: 1px; margin: 4px 0; }

QToolBar#IconRail { background: {ui.rail}; border: none; padding: 4px 4px 4px 0px; spacing: 4px; }
QToolBar#IconRail QToolButton { border-radius: {r-control}; padding: 6px; margin-left: 4px; }  /* the margin: room for the bar of the one in front */
QToolBar#IconRail QToolButton:checked { background: transparent; }  /* open: its icon lit (ui.rail_icon_active) */
QToolBar#IconRail QToolButton:hover, QToolBar#IconRail QToolButton:checked:hover { background: {hover}; }
QToolBar#IconRail QToolButton:pressed, QToolBar#IconRail QToolButton:checked:pressed { background: {press}; }
QToolBar#IconRail QToolButton[front="true"] { background: {ui.accent_tint}; }  /* in front: tinted, with the bar */
QToolBar#IconRail QToolButton[front="true"]:hover { background: {ui.accent/25}; }
QToolBar#IconRail::separator { background: {ui.border}; height: 1px; margin: 4px 6px; }  /* the panels' buttons apart from the tools' */
/* The top bar's own buttons (Back, Forward, the gear), not those of a switch there. */
#TopBar QToolBar > QToolButton { border-radius: {r-control}; padding: 4px; }
#TopBar QToolBar > QToolButton:hover { background: {hover}; }
#TopBar QToolBar > QToolButton:pressed { background: {press}; }
#TopBar QToolBar > QToolButton:checked { background: {ui.accent/18}; }
QStatusBar { background: {ui.status_bar}; color: {ui.status_text}; border: none; }
QStatusBar::item { border: none; }
/* Its own words, not those in what opens over it (the list of tasks). */
QStatusBar > QLabel { padding: 2px 8px; border-radius: {r-small}; color: {ui.status_text}; }
QStatusBar > QLabel:hover { background: {hover}; }

QTabWidget::pane { border: none; border-top: 1px solid {ui.border}; top: -1px; }
QTabBar::tab { background: transparent; color: {ui.placeholder_text}; border: none; border-bottom: 2px solid transparent; border-radius: {r-control};
  padding: 2px 8px; margin: 4px 2px; min-height: {ch}; }
QTabBar::tab:hover { background: {ui.alternate_base}; }
QTabBar::tab:selected { color: {ui.bright_text}; background: {ui.tab_active}; border-bottom-color: {ui.accent}; }
QTabBar::tab:disabled { color: {ui.disabled_text}; }
QTabBar QToolButton { background: {ui.panel}; border: none; border-radius: {r-small}; padding: 0; min-height: 0; min-width: 0; }
QTabBar QToolButton#TabClose, QToolButton#AiChatChipRemove {
  background: transparent; border: none; border-radius: {r-small}; padding: 0; min-width: 18px; max-width: 18px; min-height: 18px; max-height: 18px; }
QTabBar QToolButton#TabClose { margin-bottom: 2px; }
/* The editors' tabs as the panels': their words as far in as a panel tab's icon, the X as
   far after them and from the tab's end; a tab without an X keeps that room (editor_area.cc). */
QTabWidget#Documents > QTabBar QToolButton#TabClose { margin-right: 10px; }
QTabBar QToolButton:hover { background: {ui.text/9@ui.panel}; }
QTabBar QToolButton:pressed { background: {ui.text/18@ui.panel}; }
QTabBar QToolButton#TabClose:hover, QToolButton#AiChatChipRemove:hover { background: {hover}; }
QTabBar QToolButton#TabClose:pressed, QToolButton#AiChatChipRemove:pressed { background: {press}; }
QTabWidget#Documents { background: {ui.panel}; }
QTabWidget#Documents > QTabBar { background: transparent; border: none; border-bottom: 1px solid {ui.border}; }
QTabWidget#Documents[focused="true"] > QTabBar { border-bottom-color: {ui.focus_border}; }  /* the group with the keys */
QTabWidget#Documents[focused="true"] > QWidget#TabCorner { border-bottom-color: {ui.focus_border}; }
/* Flat tabs, as the panels' below: the one in front lit, a line along its top in its view's
   color (editor_area.cc draws it), faint unless the group has the keys. */
QTabWidget#Documents > QTabBar::tab { border: none; border-top: 2px solid transparent; border-radius: 0; margin: 0; padding: 6px 0 8px 8px; }
QTabWidget#Documents > QTabBar::tab:selected { border-bottom: none; }
/* The group in the editors' top left corner: its first tab's corner is the panel's. */
QTabWidget#Documents[corner="true"] > QTabBar::tab:first, QTabWidget#Documents[corner="true"] > QTabBar::tab:only-one { border-top-left-radius: {r-card-in}; }
QTabBar QToolButton#TabPin { background: transparent; border: none; padding: 0; margin-left: 4px; }
QWidget#TabCorner { background: transparent; border: none; border-bottom: 1px solid {ui.border}; }  /* the tab bar's line goes on under the buttons */
QWidget#TabCorner QToolButton { background: transparent; border: 1px solid transparent; border-radius: {r-control}; padding: 2px; min-width: {tch}; min-height: {tch}; }
QWidget#TabCorner QToolButton:hover { background: {hover}; }
QWidget#TabCorner QToolButton:pressed { background: {press}; }
QWidget#TabCorner QToolButton:checked { background: {ui.accent/18}; }
QWidget#TabCorner QToolButton:checked:hover { background: {ui.accent/25}; }

QFrame#EditBox { background: {ui.floating}; border: 1px solid {ui.control_border}; border-radius: {r-card}; }
QFrame#EditBox[bare="true"] { background: transparent; border: none; border-radius: 0; }  /* in a dialog, which has the frame */
QLabel#EditBoxTitle { color: {ui.bright_text}; font-weight: 600; }
QFrame#EditBox QLineEdit[error="true"]:focus, QFrame#EditBox QPlainTextEdit[error="true"]:focus { border-color: {ui.error}; }
/* Why a type editor's cell refuses what's typed in it, over the rows under it. */
QLabel#CellProblem { background: {ui.floating}; color: {ui.error}; border: 1px solid {ui.control_border}; border-radius: {r-control}; padding: 3px 7px; }
QToolButton#WindowButton { border: none; border-radius: {r-control}; padding: 5px 9px; }
QToolButton#WindowButton:hover { background: {hover}; }
QToolButton#WindowButton:pressed { background: {press}; }
QToolButton#WindowClose { border: none; border-radius: {r-control}; padding: 5px 9px; }
QToolButton#WindowClose:hover { background: {ui.error}; }
QToolButton#WindowClose:pressed { background: {ui.error:press}; }
/* A list searched by typing draws its rows itself (FinderRowDelegate), on the card it's in. */
QListWidget[finder="true"] { background: transparent; border: none; outline: 0; }
QListWidget[finder="true"]::item, QListWidget[finder="true"]::item:selected, QListWidget[finder="true"]::item:hover { background: transparent; border: none; }
QFrame#FindBar { background: {ui.panel}; border: 1px solid {ui.control_border}; border-radius: {r-card}; }
QWidget#TabDropHint { background: {ui.accent_tint}; border: 1px solid {ui.accent}; border-radius: {r-card}; }
QToolButton#FieldHeaderLayout { padding: 2px 16px 2px 6px; border-radius: {r-control}; }
QToolButton#FieldHeaderLayout:hover { background: {hover}; }
QToolButton#FieldHeaderLayout:pressed { background: {press}; }
QLabel#PanelCount { color: {ui.placeholder_text}; }
/* ---- Panels' content: what fills a panel under its bar (a table, a log, an answer, an empty
   panel's word) is flush with it in the content's color, as the Functions panel's table is; the
   bar above stays the window's color. Text views made frameless are content (the style marks
   them); a field keeps its frame. Splitters inside a panel or between editors are a line, 5 pixels
   to take hold of (the borders count in the handle's width). ---- */
QPlainTextEdit[content="true"], QTextEdit[content="true"] { background: {ui.base}; border: none; border-radius: 0; padding: 2px 4px; }
QLabel#ScriptOutputEmpty { background: {ui.base}; color: {ui.placeholder_text}; }
QLabel#AiAbout { background: {ui.base}; color: {ui.placeholder_text}; padding: 4px 6px; border-bottom: 1px solid {ui.border}; }
QSplitter::handle { image: none; }
/* A hairline in the middle of five pixels to take hold of, as a gradient: Qt counts a handle's own
   border twice across a stacked splitter. */
QSplitter::handle:horizontal { width: 5px; border: none;
  background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {ui.base}, stop:0.39 {ui.base}, stop:0.4 {ui.border}, stop:0.6 {ui.border}, stop:0.61 {ui.base}, stop:1 {ui.base}); }
QSplitter::handle:vertical { height: 5px; border: none;
  background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 {ui.base}, stop:0.39 {ui.base}, stop:0.4 {ui.border}, stop:0.6 {ui.border}, stop:0.61 {ui.base}, stop:1 {ui.base}); }
/* ---- Window chrome (window_chrome.cc): the title bar and edge of dialogs and floating panel
   windows, which draw their own instead of the system's. Kept together here, at the end. ---- */
QWidget#ChromeTitleBar { background: {ui.window}; border-bottom: 1px solid {ui.border}; }
QWidget#ChromeTitleBar[panel="true"] { border-bottom: none; }
QLabel#ChromeTitle { font-weight: 600; }
QLabel#TipText { color: {ui.tooltip_text}; }
QLabel#ToastText { color: {ui.text}; }
QPushButton#ToastAction { background: transparent; border: none; color: {ui.accent}; font-weight: 600; padding: 2px 6px; }
QWidget#AboutHead { border-bottom: 1px solid {ui.border}; }
QPushButton#AboutRow { background: transparent; border: none; border-radius: {r-control}; text-align: left; }
QPushButton#AboutRow:hover { background: {hover}; }
QPushButton#AboutRow:pressed { background: {press}; }
QPushButton#ToastAction:hover { background: {ui.accent_tint}; }
QPushButton#ToastAction:pressed { background: {ui.accent/30}; }
QToolButton#ChromeButton, QToolButton#ChromeDock, QToolButton#ChromeClose { border: none; border-radius: {r-control}; padding: 5px 9px; }  /* as #WindowButton */
QToolButton#ChromeButton:hover, QToolButton#ChromeDock:hover { background: {hover}; }
QToolButton#ChromeButton:pressed, QToolButton#ChromeDock:pressed { background: {press}; }
QWidget#ChromeEdge { background: transparent; border: 1px solid {ui.control_border}; }
/* ---- end of window chrome ---- */

/* What drops down. Its card and its rows are drawn in drop_down.cc: the list in it shows nothing of its own. */
QComboBox QAbstractItemView, QListView#DropListRows { background: {ui.floating}; border: none; }
/* A button's arrow, wherever the button is: the app's chevron, after its words. */
QToolButton::menu-indicator { image: {icon:chevron-down:ui.icon}; subcontrol-origin: padding; subcontrol-position: center right; width: 12px; height: 12px; right: 3px; }
QToolButton::menu-indicator:disabled { image: {icon:chevron-down:ui.icon_disabled}; }
QToolButton[iconOnly="true"]::menu-indicator { image: none; width: 0; }
QToolButton#AiChatProfile { padding-right: 20px; }
/* More tabs than room: the app's chevrons, a control high, and no torn edge over the first tab. */
QTabBar::scroller { width: 26px; }
QTabBar QToolButton::left-arrow { image: {icon:chevron-left:ui.icon}; width: 14px; height: 14px; }
QTabBar QToolButton::right-arrow { image: {icon:chevron-right:ui.icon}; width: 14px; height: 14px; }
QTabBar QToolButton::left-arrow:disabled { image: {icon:chevron-left:ui.icon_disabled}; }
QTabBar QToolButton::right-arrow:disabled { image: {icon:chevron-right:ui.icon_disabled}; }
QTabBar::tear { image: none; width: 0px; }
/* Lines on raised surfaces, a step the eye can see there; a row under the pointer, a tint of the text. */
QFrame#FormRule, QFrame#PopoverRule, QFrame#ListEntryLine, QFrame#ViewOptionsLine { background: {ui.raised_border}; }
QWidget#RuleRow, QWidget#OverlayLayer, QFrame#PresetFoot, QFrame#RecentChange { border-top-color: {ui.raised_border}; }
QTreeView::item:hover, QListView::item:hover { background: {ui.text/6@ui.panel}; }
QTreeView[rows="true"]::item:hover, QListView[rows="true"]::item:hover { background: transparent; }
)"),
              theme, radius);
}

QString dock_stylesheet(const ThemeManager& theme, int radius) {
  return fill(QStringLiteral(R"(
ads--CDockContainerWidget { background: {ui.window}; }
ads--CDockContainerWidget > QSplitter { padding: 0; }
ads--CDockContainerWidget ads--CDockSplitter::handle { background: {ui.window}; border: none; }  /* not the line between a panel's parts */
ads--CDockSplitter::handle:horizontal { width: 6px; }
ads--CDockSplitter::handle:vertical { height: 6px; }
ads--CDockAreaWidget { background: {ui.panel}; border: 1px solid {ui.border}; border-radius: {r-card}; }
ads--CDockAreaWidget #tabsMenuButton::menu-indicator { image: none; }
ads--CDockAreaTitleBar { background: transparent; border: none; border-bottom: 1px solid {ui.border}; padding: 0 4px 0 0; }
ads--CDockAreaWidget[focused="true"] ads--CDockAreaTitleBar { border-bottom-color: {ui.focus_border}; }  /* the panel with the keys */
ads--CDockAreaTabBar, ads--CDockAreaTabBar > QWidget, ads--CDockAreaTabBar QWidget#tabsContainerWidget { background: transparent; border: none; }
ads--CTitleBarButton { background: transparent; border: 1px solid transparent; border-radius: {r-control}; padding: 2px;
  min-width: {ch}; max-width: {ch}; min-height: {ch}; max-height: {ch}; }
ads--CTitleBarButton:hover { background: {hover}; }
ads--CTitleBarButton:pressed { background: {press}; }
ads--CDockAreaTitleBar QToolButton#PanelMore { background: transparent; border: 1px solid transparent; border-radius: {r-control}; padding: 2px;
  min-width: {ch}; max-width: {ch}; min-height: {ch}; max-height: {ch}; }
ads--CDockAreaTitleBar QToolButton#PanelMore:hover { background: {hover}; }
ads--CDockAreaTitleBar QToolButton#PanelMore:pressed { background: {press}; }
QWidget#PanelHeader { background: transparent; }
/* Where a dragged panel can go. */
ads--CDockOverlayCross { qproperty-iconColors: "Frame={ui.accent} Background={ui.floating} Overlay={ui.accent} Arrow={ui.accent} Shadow=#00000000"; }
/* In a panel's bar: a short rule before what it does, and its ··· where its window has no title bar. */
QFrame#PanelBarRule { background: {ui.control_border}; border: none; }
QWidget#PanelHeader > QToolButton#PanelMore { background: transparent; border: 1px solid transparent; border-radius: {r-control}; padding: 2px;
  min-width: {ch}; max-width: {ch}; min-height: {ch}; max-height: {ch}; }
QWidget#PanelHeader > QToolButton#PanelMore:hover { background: {ui.button}; }
QWidget#WelcomePage { background: {ui.window}; }
QWidget#StartLeft { background: {ui.panel}; border-right: 1px solid {ui.border}; }
QWidget#StartRight, QScrollArea#StartScroll { background: {ui.window}; }
QPushButton#StartRow { background: transparent; border: none; border-radius: {r-control}; text-align: left; }
QPushButton#StartRow:hover { background: {hover}; }
QPushButton#StartRow:pressed { background: {press}; }
QPushButton#StartRow:disabled { background: transparent; }
QWidget#StartDrop { background: transparent; border: 1px dashed {ui.control_border}; border-radius: {r-card}; }
QPushButton#StartLink { background: transparent; border: none; color: {ui.accent}; padding: 0; }
QPushButton#StartLink:hover { text-decoration: underline; }
QWidget#StartLeftOff { background: {ui.accent_tint}; border: 1px solid {ui.accent}; border-radius: {r-card}; }
QWidget#ProjectCard { background: {ui.panel}; border: 1px solid {ui.border}; border-radius: {r-card}; }
QWidget#ProjectCard:hover { border-color: {ui.control_border}; background: {ui.text/9@ui.panel}; }
QWidget#ProjectCard:focus { border-color: {ui.accent}; }
QWidget#ProjectCard[missing="true"] { background: transparent; }
QLabel#ProjectCardPrograms { color: {ui.accent}; }
QWidget#StartKeys { background: {ui.panel}; border: 1px solid {ui.border}; border-radius: {r-card}; }
ads--CDockWidgetTab { background: transparent; border: none; border-top: 2px solid transparent; border-radius: 0; padding: 6px 6px 7px 2px; margin: 0; min-height: {ch}; }
/* The first tab meets the panel's edge: its corner is the panel's (MainWindow::sync_panel_headers marks it). */
ads--CDockWidgetTab[first="true"] { border-top-left-radius: {r-card-in}; }
ads--CDockWidgetTab:hover { background: {ui.alternate_base}; }
/* The panel in front: a line along its top, a table's in the tables' color (view="table"). */
/* The faint lines are mixed over the tab, opaque: a translucent one shows twice where a rounded
   first tab's curve meets its straight top. */
ads--CDockWidgetTab[activeTab="true"] { background: {ui.tab_active}; border-top-color: {ui.accent/45@ui.tab_active}; }
ads--CDockWidgetTab[activeTab="true"][focused="true"] { border-top-color: {ui.accent}; }
ads--CDockWidgetTab[activeTab="true"][view="table"] { border-top-color: {view.table/45@ui.tab_active}; }
ads--CDockWidgetTab[activeTab="true"][view="table"][focused="true"] { border-top-color: {view.table}; }
ads--CDockWidgetTab QLabel { color: {ui.placeholder_text}; }
ads--CDockWidgetTab[activeTab="true"] QLabel { color: {ui.bright_text}; }
#tabCloseButton { background: none; border: none; border-radius: {r-small}; padding: 0; min-width: 18px; max-width: 18px; min-height: 18px; max-height: 18px;
  qproperty-iconSize: 16px 16px; }
#tabCloseButton:hover { background: {hover}; }
#tabCloseButton:pressed { background: {press}; }
ads--CDockWidget { background: {ui.panel}; border: none; border-radius: {r-card}; }
QScrollArea#dockWidgetScrollArea { padding: 0px; border: none; background: transparent; }
ads--CFloatingWidgetTitleBar { background: {ui.window}; }
/* Comparisons: the names over the two sides, and their code on the code's page. */
QWidget#SideHeads { background: {ui.panel}; border-top: 1px solid {ui.border}; border-bottom: 1px solid {ui.border}; }
QTableWidget#CompareRows { background: {code.background}; }
QPlainTextEdit#CompareCode { background: {code.background}; border: none; border-radius: 0; padding: 0px; }
)"),
              theme, radius);
}

}  // namespace geryon::ui
