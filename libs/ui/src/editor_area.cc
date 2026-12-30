#include "geryon/ui/editor_area.hh"

#include <QApplication>
#include <QContextMenuEvent>
#include <QDrag>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QJsonArray>
#include <QLineEdit>
#include <QMimeData>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QSplitter>
#include <QStyle>
#include <QTabBar>
#include <QHBoxLayout>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QTextEdit>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>

#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

constexpr auto kTabMime = "application/x-geryon-program-tab";
/// How far past its bar a tab is pulled before it's a drag to elsewhere, not a reorder.
constexpr int kPullMargin = 16;

EditorTab* dragged(const QMimeData* mime) {
  if (!mime->hasFormat(QString::fromLatin1(kTabMime))) return nullptr;
  return EditorTab::find(mime->data(QString::fromLatin1(kTabMime)).toULongLong());
}

TabGroup* owning_group(const QWidget* page) {
  for (QWidget* w = page != nullptr ? page->parentWidget() : nullptr; w != nullptr; w = w->parentWidget()) {
    if (auto* group = qobject_cast<TabGroup*>(w)) return group;
  }
  return nullptr;
}

/// A text field, unless it's read-only.
bool takes_typing(const QWidget* w) {
  const bool text = qobject_cast<const QLineEdit*>(w) != nullptr || qobject_cast<const QTextEdit*>(w) != nullptr || qobject_cast<const QPlainTextEdit*>(w) != nullptr;
  return text && w->testAttribute(Qt::WA_InputMethodEnabled);
}

/// The tab bar: tabs pulled off it start a drag; middle-click closes; right-click has the menu.
class ProgramTabBar : public QTabBar {
 public:
  ProgramTabBar(TabGroup& group, QWidget* parent) : QTabBar(parent), group_(group) {
    keep_tab_widths(this);
    // Short of room every tab gives up some of its name, down to its icon and first letters; past
    // that they go on out of sight, the one in front always in it, and are all in a list.
    setElideMode(Qt::ElideRight);
    setUsesScrollButtons(false);
  }
  [[nodiscard]] QSize minimumSizeHint() const override { return {count() > 0 ? minimumTabSizeHint(0).width() : 0, QTabBar::minimumSizeHint().height()}; }

 protected:
  void tabLayoutChange() override {
    int least = 0;
    for (int i = 0; i < count(); ++i) least += isTabVisible(i) ? minimumTabSizeHint(i).width() : 0;
    group_.tabs_laid_out(least);
  }

  void mousePressEvent(QMouseEvent* event) override {
    pressed_ = event->button() == Qt::LeftButton ? tabAt(event->pos()) : -1;
    QTabBar::mousePressEvent(event);
  }

  void mouseMoveEvent(QMouseEvent* event) override {
    if ((event->buttons() & Qt::LeftButton) != 0 && pressed_ >= 0 && !rect().adjusted(-kPullMargin, -kPullMargin, kPullMargin, kPullMargin).contains(event->pos())) {
      if (auto* tab = qobject_cast<EditorTab*>(group_.widget(pressed_))) {
        // Ends the bar's own reorder before the drag takes over the mouse.
        QMouseEvent release(QEvent::MouseButtonRelease, event->position(), event->globalPosition(), Qt::LeftButton, Qt::NoButton, event->modifiers());
        QTabBar::mouseReleaseEvent(&release);
        const QRect shown = tabRect(pressed_);
        pressed_ = -1;
        auto* drag = new QDrag(tab);  // a group can go during the drag; the tab doesn't
        auto* mime = new QMimeData;
        mime->setData(QString::fromLatin1(kTabMime), QByteArray::number(static_cast<qulonglong>(tab->id())));
        drag->setMimeData(mime);
        drag->setPixmap(grab(shown));
        EditorArea* area = &group_.area();
        if (drag->exec(Qt::MoveAction) == Qt::IgnoreAction) Q_EMIT area->tear_off_requested(tab, QCursor::pos());
        return;
      }
    }
    QTabBar::mouseMoveEvent(event);
  }

  void mouseReleaseEvent(QMouseEvent* event) override {
    pressed_ = -1;
    if (event->button() == Qt::MiddleButton) {
      if (auto* tab = qobject_cast<EditorTab*>(group_.widget(tabAt(event->pos())))) {
        Q_EMIT group_.area().close_requested(tab);
        return;
      }
    }
    QTabBar::mouseReleaseEvent(event);
  }

  // Its menu is about the tab clicked; the one in front stays there.
  void contextMenuEvent(QContextMenuEvent* event) override {
    const int index = tabAt(event->pos());
    auto* tab = qobject_cast<EditorTab*>(group_.widget(index));
    if (tab == nullptr) return;
    Q_EMIT group_.area().menu_requested(tab, event->globalPos());
  }

  // The tab in front has a line along its top in its view's color, faint unless its group has
  // the keys (EditorArea::update_tab keeps the color's token in the tab's data).
  void paintEvent(QPaintEvent* event) override {
    QTabBar::paintEvent(event);
    const int at = currentIndex();
    const ThemeManager* tm = ThemeManager::instance();
    const QString token = at >= 0 ? tabData(at).toString() : QString();
    if (tm == nullptr || token.isEmpty()) return;
    QColor line = tm->color(token.toStdString());
    if (!group_.property("focused").toBool()) line.setAlphaF(line.alphaF() * 0.45);
    QPainter p(this);
    const QRect r = tabRect(at);
    if (at != 0 || !group_.in_corner()) {
      p.fillRect(QRect(r.left(), r.top(), r.width(), 2), line);
      return;
    }
    // In the panel's corner the line follows it round, thinning as it goes down.
    const double radius = std::max(0, current_radii().card - 1);
    const auto top_rounded = [radius](QRectF box) {
      QPainterPath path;
      path.moveTo(box.right(), box.top());
      path.lineTo(box.left() + radius, box.top());
      path.arcTo(QRectF(box.left(), box.top(), 2 * radius, 2 * radius), 90, 90);
      path.lineTo(box.left(), box.bottom());
      path.lineTo(box.right(), box.bottom());
      path.closeSubpath();
      return path;
    };
    const QRectF box(r.left(), r.top(), r.width(), radius + 2);
    p.setRenderHint(QPainter::Antialiasing);
    p.fillPath(top_rounded(box).subtracted(top_rounded(box.adjusted(0, 2, 0, 0))), line);
  }

 private:
  TabGroup& group_;
  int pressed_ = -1;
};

/// The line over a kind of view's tab: its color, or the accent for views of no kind of their own.
std::string_view line_token(EditorTab::Kind kind) { return kind == EditorTab::Kind::Other ? "ui.accent" : view_token(kind); }

QIcon tab_icon(std::string_view name, std::string_view token) {
  static QHash<QString, QIcon> made;  // the icons tint themselves as the theme changes
  const QString key = QString::fromLatin1(name.data(), static_cast<qsizetype>(name.size())) + QLatin1Char('/') +
                      QString::fromLatin1(token.data(), static_cast<qsizetype>(token.size()));
  auto it = made.find(key);
  if (it == made.end()) it = made.insert(key, icon(name, token));
  return *it;
}

}  // namespace

void TabGroup::update_corner() {
  // The editors fill their panel: the group at their top left is in its corner.
  const bool corner = area_.isAncestorOf(this) && mapTo(&area_, QPoint(0, 0)) == QPoint(0, 0);
  if (property("corner").toBool() == corner) return;
  setProperty("corner", corner);
  tabBar()->style()->unpolish(tabBar());
  tabBar()->style()->polish(tabBar());
  tabBar()->update();
}

void TabGroup::moveEvent(QMoveEvent* event) {
  QTabWidget::moveEvent(event);
  area_.update_corners();
}

void TabGroup::resizeEvent(QResizeEvent* event) {
  QTabWidget::resizeEvent(event);
  area_.update_corners();
}

void TabGroup::tabInserted(int index) {
  QTabWidget::tabInserted(index);
  area_.name_tabs(*this);
}

void TabGroup::tabRemoved(int index) {
  QTabWidget::tabRemoved(index);
  area_.name_tabs(*this);
}

void TabGroup::showEvent(QShowEvent* event) {
  QTabWidget::showEvent(event);
  area_.update_corners();
}

TabGroup::TabGroup(EditorArea& area) : QTabWidget(&area), area_(area) {
  setObjectName(QStringLiteral("Documents"));
  setTabBar(new ProgramTabBar(*this, this));
  setDocumentMode(true);
  tabBar()->setDrawBase(false);  // the style sheet draws the line under the tabs
  setTabsClosable(true);
  setMovable(true);
  setAcceptDrops(true);
  connect(this, &QTabWidget::currentChanged, this, [this] {
    update_options();
    if (area_.current_ == this) Q_EMIT area_.current_changed();
  });
  connect(this, &QTabWidget::tabBarClicked, this, [this] { area_.set_current(this); });
  // Splitting, at the end of the tab bar: the dock areas' own buttons' size and place.
  auto* corner = new QWidget(this);
  corner->setObjectName(QStringLiteral("TabCorner"));
  corner->setAttribute(Qt::WA_StyledBackground);  // it draws the bar's line under its buttons
  auto* buttons = new QHBoxLayout(corner);
  buttons->setContentsMargins(0, 0, metrics::bar_margin, metrics::bar_margin + metrics::hairline);  // centered over the bar's line
  buttons->setSpacing(0);
  const auto add_button = [&](std::string_view name, const QString& tip, const QString& command, DropZone side) {
    QToolButton* button = bar_button(name, tip, corner);
    set_tip_command(button, command);
    button->setObjectName(QStringLiteral("TabSplit"));
    connect(button, &QToolButton::clicked, this, [this, side] {
      area_.set_current(this);
      Q_EMIT area_.split_requested(side);
    });
    buttons->addWidget(button);
  };
  list_ = bar_button("chevron-down", tr("List All Tabs"), corner);
  list_->setObjectName(QStringLiteral("TabList"));
  list_->hide();
  connect(list_, &QToolButton::clicked, this, &TabGroup::list_tabs);
  buttons->addWidget(list_);
  // The view's options: about ten of its settings, at hand.
  options_ = bar_button("sliders-horizontal", tr("View Options"), corner);
  options_->setObjectName(QStringLiteral("TabOptions"));
  options_->hide();
  connect(options_, &QToolButton::clicked, this, [this] {
    area_.set_current(this);
    if (auto* tab = qobject_cast<EditorTab*>(currentWidget())) Q_EMIT area_.options_requested(tab, options_);
  });
  buttons->addWidget(options_);
  add_button("columns-2", tr("Split Right"), QStringLiteral("tab.split_right"), DropZone::Right);
  // The rest (split down, a window of its own, pin, close) are the tab's menu.
  QToolButton* more = bar_button("ellipsis", tr("More"), corner);
  more->setObjectName(QStringLiteral("TabMore"));
  connect(more, &QToolButton::clicked, this, [this, more] {
    area_.set_current(this);
    if (auto* tab = qobject_cast<EditorTab*>(currentWidget())) Q_EMIT area_.menu_requested(tab, more->mapToGlobal(QPoint(0, more->height())));
  });
  buttons->addWidget(more);
  setCornerWidget(corner, Qt::TopRightCorner);
}

void TabGroup::tabs_laid_out(int least) {
  if (list_ == nullptr) return;  // while it's being made
  // The room there'd be without the button, or it would come and go by itself.
  const int room = tabBar()->width() + (list_->isHidden() ? 0 : list_->width());
  list_->setVisible(count() > 1 && least > room);
}

void TabGroup::list_tabs() {
  auto* menu = new ItemMenu(this);
  menu->setObjectName(QStringLiteral("TabListMenu"));
  menu->setAttribute(Qt::WA_DeleteOnClose);
  for (int i = 0; i < count(); ++i) {
    QAction* a = menu->addAction(tabIcon(i), QString(tabText(i)).replace(QLatin1Char('&'), QStringLiteral("&&")));
    a->setCheckable(true);
    a->setChecked(i == currentIndex());
    connect(a, &QAction::triggered, this, [this, page = QPointer<QWidget>(widget(i))] {
      if (page != nullptr) setCurrentWidget(page);
      area_.set_current(this);
    });
  }
  menu->popup(list_->mapToGlobal(QPoint(0, list_->height())));
}

void TabGroup::update_options() {
  const auto* tab = qobject_cast<const EditorTab*>(currentWidget());
  options_->setVisible(tab != nullptr && !tab->options_view().empty());
}

void TabGroup::add(QWidget* page, const QString& title, const QString& tip, bool closable, int index) {
  const int at = insertTab(index, page, title);
  setTabToolTip(at, tip);
  if (closable) {
    // A themed close button, like the docks' (the style's own is out of place).
    auto* close = new TabCloseButton(tabBar());
    close->setToolTip(tr("Close %1").arg(title));
    connect(close, &QToolButton::clicked, this, [this, page] {
      if (auto* tab = qobject_cast<EditorTab*>(page)) {
        Q_EMIT area_.close_requested(tab);
      } else if (page == area_.welcome()) {
        QMetaObject::invokeMethod(&area_, [area = &area_] { area->set_welcome(nullptr, {}); }, Qt::QueuedConnection);
      }
    });
    tabBar()->setTabButton(at, QTabBar::RightSide, close);
  } else {
    // No close button: the room a panel's tab keeps after its words, as the close button's
    // right margin gives a closable tab.
    if (QWidget* close = tabBar()->tabButton(at, QTabBar::RightSide)) close->deleteLater();
    auto* room = new QWidget(tabBar());
    room->setObjectName(QStringLiteral("TabEnd"));
    room->setAttribute(Qt::WA_TransparentForMouseEvents);
    room->setFixedSize(12, 1);
    tabBar()->setTabButton(at, QTabBar::RightSide, room);
  }
  if (page == area_.welcome()) setTabIcon(at, tab_icon("house", "view.other"));
  setCurrentIndex(at);
}

DropZone TabGroup::zone_at(QPoint at) const {
  if (tabBar()->geometry().contains(at)) return DropZone::Tabs;
  const QRect page = rect().adjusted(0, tabBar()->height(), 0, 0);
  const double x = static_cast<double>(at.x() - page.left()) / std::max(1, page.width());
  const double y = static_cast<double>(at.y() - page.top()) / std::max(1, page.height());
  if (x < 0.25) return DropZone::Left;
  if (x > 0.75) return DropZone::Right;
  if (y < 0.25) return DropZone::Top;
  if (y > 0.75) return DropZone::Bottom;
  return DropZone::Tabs;
}

void TabGroup::show_hint(DropZone zone) {
  if (hint_ == nullptr) {
    hint_ = new QWidget(this);
    hint_->setObjectName(QStringLiteral("TabDropHint"));
    hint_->setAttribute(Qt::WA_TransparentForMouseEvents);
    hint_->setAttribute(Qt::WA_StyledBackground);
  }
  QRect r = rect().adjusted(0, tabBar()->height(), 0, 0);
  switch (zone) {
    case DropZone::Tabs: break;
    case DropZone::Left: r.setWidth(r.width() / 2); break;
    case DropZone::Right: r.setLeft(r.left() + r.width() / 2); break;
    case DropZone::Top: r.setHeight(r.height() / 2); break;
    case DropZone::Bottom: r.setTop(r.top() + r.height() / 2); break;
  }
  hint_->setGeometry(r);
  hint_->show();
  hint_->raise();
}

void TabGroup::dragEnterEvent(QDragEnterEvent* event) {
  if (dragged(event->mimeData()) != nullptr) event->acceptProposedAction();
}

void TabGroup::dragMoveEvent(QDragMoveEvent* event) {
  if (dragged(event->mimeData()) == nullptr) return;
  event->acceptProposedAction();
  show_hint(zone_at(event->position().toPoint()));
}

void TabGroup::dragLeaveEvent(QDragLeaveEvent* /*event*/) {
  if (hint_ != nullptr) hint_->hide();
}

void TabGroup::dropEvent(QDropEvent* event) {
  if (hint_ != nullptr) hint_->hide();
  EditorTab* tab = dragged(event->mimeData());
  if (tab == nullptr) return;
  const QPoint at = event->position().toPoint();
  const DropZone zone = zone_at(at);
  const int index = tabBar()->tabAt(tabBar()->mapFrom(this, at));
  event->acceptProposedAction();
  area_.place(tab, this, zone, index);
}

EditorArea::EditorArea(QWidget* parent) : QWidget(parent) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  current_ = new_group();
  layout->addWidget(current_);
  connect(qApp, &QApplication::focusChanged, this, [this](QWidget*, QWidget* now) {
    // Focus gone to another window (a dialog) or none leaves the marks as they were, as the
    // docks' do.
    if (now == nullptr || now->window() != window()) return;
    TabGroup* in = nullptr;
    for (QWidget* w = now; w != nullptr && in == nullptr; w = w->parentWidget()) {
      if (auto* group = qobject_cast<TabGroup*>(w); group != nullptr && &group->area() == this) in = group;
    }
    // The group with the keys is marked as a panel with them is: the style sheet draws its
    // edge in the accent.
    for (TabGroup* group : groups()) {
      const bool focused = group == in;
      if (group->property("focused").toBool() == focused) continue;
      group->setProperty("focused", focused);
      group->tabBar()->style()->unpolish(group->tabBar());
      group->tabBar()->style()->polish(group->tabBar());
      group->tabBar()->update();
    }
    if (in != nullptr) set_current(in);
  });
  qApp->installEventFilter(this);
}

bool EditorArea::eventFilter(QObject* watched, QEvent* event) {
  // A press makes its group the current one, whether or not the keyboard moves with it: a view
  // that has it already says nothing as it's clicked again.
  if (event->type() == QEvent::MouseButtonPress && watched->isWidgetType()) {
    for (auto* w = static_cast<QWidget*>(watched); w != nullptr && !w->isWindow(); w = w->parentWidget()) {
      if (auto* group = qobject_cast<TabGroup*>(w); group != nullptr && &group->area() == this) {
        set_current(group);
        break;
      }
    }
  }
  return QWidget::eventFilter(watched, event);
}

TabGroup* EditorArea::new_group() { return new TabGroup(*this); }

void EditorArea::update_corners() {
  for (TabGroup* group : groups()) group->update_corner();
}

void EditorArea::set_current(TabGroup* group) {
  if (current_ == group) return;
  current_ = group;
  Q_EMIT current_changed();
}

QWidget* EditorArea::root() const { return layout()->itemAt(0)->widget(); }

void EditorArea::collect(QWidget* w, std::vector<TabGroup*>& out) const {
  if (auto* group = qobject_cast<TabGroup*>(w)) {
    out.push_back(group);
  } else if (auto* splitter = qobject_cast<QSplitter*>(w)) {
    for (int i = 0; i < splitter->count(); ++i) collect(splitter->widget(i), out);
  }
}

std::vector<TabGroup*> EditorArea::groups() const {
  std::vector<TabGroup*> out;
  collect(root(), out);
  return out;
}

TabGroup* EditorArea::current_group() const { return current_; }

std::vector<ProgramTab*> EditorArea::tabs() const {
  std::vector<ProgramTab*> out;
  for (TabGroup* group : groups()) {
    for (int i = 0; i < group->count(); ++i) {
      if (auto* tab = qobject_cast<ProgramTab*>(group->widget(i))) out.push_back(tab);
    }
  }
  return out;
}

std::vector<EditorTab*> EditorArea::all_tabs() const {
  std::vector<EditorTab*> out;
  for (TabGroup* group : groups()) {
    for (int i = 0; i < group->count(); ++i) {
      if (auto* tab = qobject_cast<EditorTab*>(group->widget(i))) out.push_back(tab);
    }
  }
  return out;
}

ProgramTab* EditorArea::current_tab() const {
  if (auto* tab = qobject_cast<ProgramTab*>(current_->currentWidget())) {
    front_ = tab;
    return tab;
  }
  if (current_page() == nullptr) return nullptr;
  if (front_ == nullptr || group_of(front_) == nullptr) {
    // The one that was in front has gone: any listing left will do.
    const std::vector<ProgramTab*> left = tabs();
    front_ = left.empty() ? nullptr : left.front();
  }
  return front_;
}

EditorTab* EditorArea::current_page() const { return qobject_cast<EditorTab*>(current_->currentWidget()); }

TabGroup* EditorArea::group_of(const QWidget* page) const {
  TabGroup* group = owning_group(page);
  return group != nullptr && &group->area() == this ? group : nullptr;
}

void EditorArea::set_welcome(QWidget* page, const QString& title, bool closable) {
  if (const QPointer<QWidget> was = std::exchange(welcome_, nullptr); was != nullptr) {
    if (TabGroup* group = group_of(was)) {
      group->removeTab(group->indexOf(was));
      was->hide();
      if (group->count() == 0 && page == nullptr) remove_group(group);
    }
  }
  welcome_ = page;
  welcome_title_ = title;
  welcome_closable_ = closable;
  if (page != nullptr) groups().front()->add(page, title, {}, closable, 0);
}

void EditorArea::set_whole_titles(bool whole) {
  if (whole == whole_titles_) return;
  whole_titles_ = whole;
  for (EditorTab* tab : all_tabs()) update_tab(tab);
}

EditorArea::Place EditorArea::place_of(EditorTab* tab) const {
  Place out;
  TabGroup* group = group_of(tab);
  if (group == nullptr) return out;
  if (group->count() > 1) {
    out.group = group;
    out.index = group->indexOf(tab);
    return out;
  }
  // Alone in its group, which goes with it: beside which, and where.
  const auto* splitter = qobject_cast<QSplitter*>(group->parentWidget());
  if (splitter == nullptr) return out;
  const int at = splitter->indexOf(group);
  const bool across = splitter->orientation() == Qt::Horizontal;
  if (auto* before = at > 0 ? qobject_cast<TabGroup*>(splitter->widget(at - 1)) : nullptr) {
    out.beside = before;
    out.side = across ? DropZone::Right : DropZone::Bottom;
  } else if (auto* after = qobject_cast<TabGroup*>(splitter->widget(at + 1))) {
    out.beside = after;
    out.side = across ? DropZone::Left : DropZone::Top;
  }
  return out;
}

bool EditorArea::put_at(EditorTab* tab, const Place& place) {
  const std::vector<TabGroup*> here = groups();
  const auto ours = [&here](const QPointer<TabGroup>& g) { return g != nullptr && std::ranges::find(here, g.data()) != here.end(); };
  if (ours(place.group)) {
    add_tab(tab, place.group, std::min(place.index, place.group->count()));
    return true;
  }
  if (!ours(place.beside)) return false;
  split(place.beside, place.side, tab);
  return true;
}

void EditorArea::add_tab(EditorTab* tab, TabGroup* group, int index) {
  if (group == nullptr) group = current_;
  group->add(tab, tab->title(), tab->tip(), true, index);
  update_tab(tab);
  open_tab(tab);
  watch(tab);
}

void EditorArea::watch(EditorTab* tab) {
  disconnect(tab, &EditorTab::title_changed, this, nullptr);  // it may be back from a move
  disconnect(tab, &EditorTab::state_changed, this, nullptr);
  connect(tab, &EditorTab::title_changed, this, [this, tab] { update_tab(tab); });
  connect(tab, &EditorTab::state_changed, this, [this, tab] { update_tab(tab); });
}

void EditorArea::update_tab(EditorTab* tab) {
  TabGroup* group = group_of(tab);
  if (group == nullptr) return;
  const int at = group->indexOf(tab);
  QTabBar* bar = group->tabBar();
  group->setTabIcon(at, tab_icon(tab->glyph(), view_token(tab->kind())));
  const std::string_view line = line_token(tab->kind());
  bar->setTabData(at, QString::fromLatin1(line.data(), static_cast<qsizetype>(line.size())));
  // Pinned: a pin before its icon.
  QWidget* pin = bar->tabButton(at, QTabBar::LeftSide);
  if (tab->pinned() && pin == nullptr) {
    auto* mark = new QToolButton(bar);
    mark->setObjectName(QStringLiteral("TabPin"));
    mark->setIcon(icon("pin"));
    mark->setIconSize(QSize(metrics::close_icon, metrics::close_icon));
    mark->setAttribute(Qt::WA_TransparentForMouseEvents);
    mark->setFocusPolicy(Qt::NoFocus);
    mark->setAutoRaise(true);
    bar->setTabButton(at, QTabBar::LeftSide, mark);
  } else if (!tab->pinned() && pin != nullptr) {
    bar->setTabButton(at, QTabBar::LeftSide, nullptr);
    pin->deleteLater();
  }
  const bool working = tab->working();
  if (auto* close = dynamic_cast<TabCloseButton*>(bar->tabButton(at, QTabBar::RightSide))) {
    close->set_mark(working ? TabCloseButton::Mark::Working : tab->unsaved() ? TabCloseButton::Mark::Unsaved : TabCloseButton::Mark::None);
  }
  // Work's end isn't said: the tabs at work are looked at again until none is.
  if (working) {
    if (working_ == nullptr) {
      working_ = new QTimer(this);
      working_->setInterval(250);
      connect(working_, &QTimer::timeout, this, [this] {
        bool any = false;
        for (EditorTab* t : all_tabs()) {
          auto* close = group_of(t) != nullptr ? dynamic_cast<TabCloseButton*>(group_of(t)->tabBar()->tabButton(group_of(t)->indexOf(t), QTabBar::RightSide)) : nullptr;
          if (close == nullptr || close->mark() != TabCloseButton::Mark::Working) continue;
          update_tab(t);
          any = any || t->working();
        }
        if (!any) working_->stop();
      });
    }
    if (!working_->isActive()) working_->start();
  }
  name_tabs(*group);
}

void EditorArea::name_tabs(TabGroup& group) const {
  struct Named {
    int at = 0;
    EditorTab* tab = nullptr;
    QString shown, kind;
  };
  std::vector<Named> tabs;
  for (int i = 0; i < group.count(); ++i) {
    if (auto* tab = qobject_cast<EditorTab*>(group.widget(i))) tabs.push_back({i, tab, whole_titles_ ? tab->title() : tab->short_title(), tab->kind_word()});
  }
  for (const Named& t : tabs) {
    const bool twice = std::ranges::any_of(tabs, [&t](const Named& o) { return o.tab != t.tab && o.shown == t.shown && o.kind != t.kind; });
    const QString text = twice && !t.kind.isEmpty() ? tr("%1 (%2)").arg(t.shown, t.kind) : t.shown;
    if (group.tabText(t.at) != text) group.setTabText(t.at, text);
    // What kind of view it is, in its tooltip where its tab leaves that to the icon.
    const QString title = t.tab->title();
    group.setTabToolTip(t.at, t.shown == title ? t.tab->tip() : title + QLatin1Char('\n') + t.tab->tip());
    if (auto* close = dynamic_cast<TabCloseButton*>(group.tabBar()->tabButton(t.at, QTabBar::RightSide))) close->setToolTip(tr("Close %1").arg(text));
  }
}

void EditorArea::show_tab(EditorTab* tab) {
  TabGroup* group = group_of(tab);
  if (group == nullptr) return;
  group->setCurrentWidget(tab);
  set_current(group);
}

void EditorArea::open_tab(EditorTab* tab) {
  if (group_of(tab) == nullptr) return;
  show_tab(tab);
  if (const QWidget* now = window()->focusWidget(); now != nullptr && now->isVisible() && !tab->isAncestorOf(now) && takes_typing(now)) return;
  tab->focus_view();
}

void EditorArea::take_tab(EditorTab* tab) {
  TabGroup* group = group_of(tab);
  if (group == nullptr) return;
  group->removeTab(group->indexOf(tab));
  tab->hide();
  tab->setParent(nullptr);
  if (group->count() == 0) remove_group(group);
  Q_EMIT current_changed();
}

void EditorArea::replace(QWidget* old_widget, QWidget* new_widget) {
  if (auto* splitter = qobject_cast<QSplitter*>(old_widget->parentWidget())) {
    const QList<int> sizes = splitter->sizes();
    splitter->replaceWidget(splitter->indexOf(old_widget), new_widget);
    splitter->setSizes(sizes);
  } else {
    delete layout()->replaceWidget(old_widget, new_widget);
  }
  new_widget->show();
}

void EditorArea::remove_group(TabGroup* group) {
  const std::vector<TabGroup*> all = groups();
  if (all.size() <= 1) return;
  if (current_ == group) {
    auto it = std::ranges::find(all, group);
    current_ = it + 1 != all.end() ? *(it + 1) : *(it - 1);
  }
  auto* parent = qobject_cast<QSplitter*>(group->parentWidget());
  group->hide();
  group->setParent(nullptr);
  group->deleteLater();
  // A splitter with one part left steps aside for it.
  if (parent != nullptr && parent->count() == 1) {
    replace(parent, parent->widget(0));
    parent->hide();
    parent->setParent(nullptr);
    parent->deleteLater();
  }
}

void EditorArea::split(TabGroup* beside, DropZone side, EditorTab* tab) {
  const Qt::Orientation orientation = side == DropZone::Left || side == DropZone::Right ? Qt::Horizontal : Qt::Vertical;
  const bool after = side == DropZone::Right || side == DropZone::Bottom;
  TabGroup* group = new_group();
  auto* parent = qobject_cast<QSplitter*>(beside->parentWidget());
  if (parent != nullptr && parent->orientation() == orientation) {
    // The neighbor gives up half of its room.
    QList<int> sizes = parent->sizes();
    const int at = parent->indexOf(beside);
    const int half = sizes[at] / 2;
    sizes[at] -= half;
    parent->insertWidget(at + (after ? 1 : 0), group);
    sizes.insert(at + (after ? 1 : 0), half);
    parent->setSizes(sizes);
  } else {
    // It takes the place and size of the group, which it needs to know to halve it.
    const QRect place = beside->geometry();
    const int room = orientation == Qt::Horizontal ? place.width() : place.height();
    auto* holder = new QSplitter(orientation, this);
    holder->setChildrenCollapsible(false);
    replace(beside, holder);
    holder->setGeometry(place);
    holder->addWidget(after ? beside : group);
    holder->addWidget(after ? group : beside);
    beside->show();
    holder->setStretchFactor(0, 1);
    holder->setStretchFactor(1, 1);
    holder->setSizes({room / 2, room - room / 2});
  }
  group->show();
  add_tab(tab, group);
}

void EditorArea::place(EditorTab* tab, TabGroup* group, DropZone zone, int index) {
  TabGroup* from = owning_group(tab);
  if (from == nullptr) return;
  if (from == group) {
    if (zone == DropZone::Tabs) {
      if (index >= 0) group->tabBar()->moveTab(group->indexOf(tab), index);
      return;
    }
    if (group->count() == 1) return;  // beside itself is where it is
  }
  EditorArea& source = from->area();
  const bool leaving = &source != this;
  if (leaving) Q_EMIT source.tab_leaving(tab);
  source.take_tab(tab);
  if (zone == DropZone::Tabs) {
    add_tab(tab, group, index);
  } else {
    split(group, zone, tab);
  }
  if (leaving) Q_EMIT tab_arrived(tab);
}

namespace {

constexpr const char* kRef = "arrangement_ref";

/// The reference a tab is known by in arrangements this session.
qint64 ref_of(EditorTab* tab) {
  static qint64 next = 0;
  if (!tab->property(kRef).isValid()) tab->setProperty(kRef, ++next);
  return tab->property(kRef).toLongLong();
}

/// What a tab shows, as its saved state says: its kind, and its program or file.
QString tab_key(const QJsonObject& o) {
  QString key = o[QStringLiteral("kind")].toString(QStringLiteral("program"));
  for (const char* k : {"program", "file", "where", "path"}) {
    if (o.contains(QLatin1String(k))) key += QLatin1Char('|') + o[QLatin1String(k)].toString();
  }
  return key;
}

QJsonObject strip_refs(const QJsonObject& node) {
  QJsonObject out = node;
  if (node.contains(QStringLiteral("parts"))) {
    QJsonArray parts;
    for (const QJsonValue& part : node[QStringLiteral("parts")].toArray()) parts.append(strip_refs(part.toObject()));
    out[QStringLiteral("parts")] = parts;
  }
  if (node.contains(QStringLiteral("tabs"))) {
    QJsonArray tabs;
    int current = node[QStringLiteral("current")].toInt(-1);
    int kept = 0;
    const QJsonArray all = node[QStringLiteral("tabs")].toArray();
    for (qsizetype i = 0; i < all.size(); ++i) {
      QJsonObject t = all[i].toObject();
      t.remove(QStringLiteral("ref"));
      if (t.size() <= 1 && !t.contains(QStringLiteral("kind")) && !t.contains(QStringLiteral("program"))) {  // nothing to bring back
        if (current == i) current = -1;
        if (current > i) --current;
        continue;
      }
      tabs.append(t);
      ++kept;
    }
    out[QStringLiteral("tabs")] = tabs;
    out[QStringLiteral("current")] = current < kept ? current : -1;
  }
  return out;
}

}  // namespace

QJsonObject arrangement_without_refs(const QJsonObject& state) { return strip_refs(state); }

QJsonObject EditorArea::save_node(QWidget* w, bool refs) const {
  QJsonObject out;
  if (auto* splitter = qobject_cast<QSplitter*>(w)) {
    out[QStringLiteral("split")] = splitter->orientation() == Qt::Horizontal ? QStringLiteral("h") : QStringLiteral("v");
    QJsonArray sizes, parts;
    for (const int size : splitter->sizes()) sizes.append(size);
    for (int i = 0; i < splitter->count(); ++i) parts.append(save_node(splitter->widget(i), refs));
    out[QStringLiteral("sizes")] = sizes;
    out[QStringLiteral("parts")] = parts;
    return out;
  }
  auto* group = qobject_cast<TabGroup*>(w);
  QJsonArray tabs;
  int current = -1;
  for (int i = 0; group != nullptr && i < group->count(); ++i) {
    auto* tab = qobject_cast<EditorTab*>(group->widget(i));
    if (tab == nullptr) continue;
    QJsonObject o = tab->save();
    if (refs) {
      o[QStringLiteral("ref")] = ref_of(tab);  // kept for this session, whatever it shows
    } else if (o.isEmpty()) {
      continue;  // a tab with nothing to bring back (a comparison): read back, it would be a program tab with no path
    }
    o[QStringLiteral("pinned")] = tab->pinned();
    if (tab == group->currentWidget()) current = static_cast<int>(tabs.size());
    tabs.append(o);
  }
  out[QStringLiteral("tabs")] = tabs;
  out[QStringLiteral("current")] = current;
  return out;
}

QJsonObject EditorArea::save() const { return save_node(root()); }

QJsonObject EditorArea::save_arrangement() const {
  QJsonObject out = save_node(root(), true);
  // Where the Welcome page is: after the tabs, or before them as a new window has it.
  if (TabGroup* group = welcome_ != nullptr ? group_of(welcome_) : nullptr) out[QStringLiteral("welcome_last")] = group->indexOf(welcome_) == group->count() - 1 && group->count() > 1;
  return out;
}

void EditorArea::arrange(const QJsonObject& state) {
  const std::vector<EditorTab*> tabs = all_tabs();
  if (tabs.empty()) return;
  // Each tab with what it shows and its reference, to be found by.
  std::vector<std::pair<QPointer<EditorTab>, QJsonObject>> pool;
  for (EditorTab* tab : tabs) {
    QJsonObject shown = tab->save();
    shown[QStringLiteral("ref")] = ref_of(tab);
    pool.emplace_back(tab, std::move(shown));
  }
  // Out of their groups, quietly: the old arrangement goes once the new one's made, and a tab
  // left in it would go with it.
  for (EditorTab* tab : tabs) {
    if (TabGroup* group = group_of(tab)) group->removeTab(group->indexOf(tab));
    tab->hide();
    tab->setParent(this);
  }
  const auto take = [&](const std::function<bool(const QJsonObject&)>& match) -> EditorTab* {
    for (auto& [tab, shown] : pool) {
      if (tab == nullptr || !match(shown)) continue;
      EditorTab* found = tab;
      tab = nullptr;
      return found;
    }
    return nullptr;
  };
  restore(state, [&](const QJsonObject& o) -> EditorTab* {
    if (o.contains(QStringLiteral("ref"))) {
      if (EditorTab* t = take([&](const QJsonObject& s) { return s[QStringLiteral("ref")] == o[QStringLiteral("ref")]; })) return t;
    }
    const QString key = tab_key(o);
    return take([&](const QJsonObject& s) { return tab_key(s) == key; });
  });
  // What it didn't have: into the first group, behind what's in front there.
  bool left = false;
  for (auto& [tab, shown] : pool) {
    if (tab == nullptr) continue;
    TabGroup* first = groups().front();
    QWidget* front = first->currentWidget();
    first->add(tab, tab->title(), tab->tip(), true);
    update_tab(tab);
    watch(tab);
    if (front != nullptr) first->setCurrentWidget(front);
    left = true;
  }
  if (TabGroup* group = welcome_ != nullptr && state[QStringLiteral("welcome_last")].toBool() ? group_of(welcome_) : nullptr) {
    group->tabBar()->moveTab(group->indexOf(welcome_), group->count() - 1);
  }
  if (left) Q_EMIT current_changed();
}

void EditorArea::gather(const std::vector<EditorTab*>& order, EditorTab* front) {
  const std::vector<EditorTab*> all = all_tabs();
  if (all.empty()) return;
  std::vector<EditorTab*> sequence;
  for (EditorTab* tab : order) {
    if (tab != nullptr && std::ranges::find(all, tab) != all.end() && std::ranges::find(sequence, tab) == sequence.end()) sequence.push_back(tab);
  }
  for (EditorTab* tab : all) {
    if (std::ranges::find(sequence, tab) == sequence.end()) sequence.push_back(tab);
  }
  QJsonArray tabs;
  int current = 0;
  for (EditorTab* tab : sequence) {
    if (tab == front) current = static_cast<int>(tabs.size());
    tabs.append(QJsonObject{{QStringLiteral("ref"), ref_of(tab)}});
  }
  arrange(QJsonObject{{QStringLiteral("tabs"), tabs}, {QStringLiteral("current"), current}, {QStringLiteral("welcome_last"), true}});
}

QWidget* EditorArea::restore_node(const QJsonObject& state, const std::function<EditorTab*(const QJsonObject&)>& make) {
  if (state.contains(QStringLiteral("split"))) {
    auto* splitter = new QSplitter(state[QStringLiteral("split")].toString() == QStringLiteral("h") ? Qt::Horizontal : Qt::Vertical, this);
    splitter->setChildrenCollapsible(false);
    QList<int> sizes;
    const QJsonArray parts = state[QStringLiteral("parts")].toArray(), saved = state[QStringLiteral("sizes")].toArray();
    for (qsizetype i = 0; i < parts.size(); ++i) {
      if (QWidget* part = restore_node(parts[i].toObject(), make)) {
        splitter->addWidget(part);
        sizes.append(i < saved.size() ? saved[i].toInt() : 1000);
      }
    }
    if (splitter->count() == 0) {
      delete splitter;
      return nullptr;
    }
    if (splitter->count() == 1) {  // the rest were left out
      QWidget* only = splitter->widget(0);
      only->setParent(this);
      delete splitter;
      return only;
    }
    splitter->setSizes(sizes);
    return splitter;
  }
  auto* group = new_group();
  const QJsonArray tabs = state[QStringLiteral("tabs")].toArray();
  QWidget* shown = nullptr;
  for (qsizetype i = 0; i < tabs.size(); ++i) {
    EditorTab* tab = make(tabs[i].toObject());
    if (tab == nullptr) continue;
    group->add(tab, tab->title(), tab->tip(), true);
    update_tab(tab);
    watch(tab);
    if (i == state[QStringLiteral("current")].toInt()) shown = tab;
  }
  if (group->count() == 0) {
    delete group;
    return nullptr;
  }
  if (shown != nullptr) group->setCurrentWidget(shown);
  return group;
}

void EditorArea::restore(const QJsonObject& state, const std::function<EditorTab*(const QJsonObject&)>& make) {
  QWidget* built = restore_node(state, make);
  if (built == nullptr) return;
  QWidget* old = root();
  // The Welcome page moves to the new first group, behind what was in front there.
  QPointer<QWidget> page = welcome_;
  if (page != nullptr) {
    if (TabGroup* group = group_of(page)) group->removeTab(group->indexOf(page));
    page->setParent(nullptr);
  }
  delete layout()->replaceWidget(old, built);
  old->hide();
  old->setParent(nullptr);
  old->deleteLater();
  built->show();
  const std::vector<TabGroup*> all = groups();
  current_ = all.front();
  if (page != nullptr) {
    TabGroup* first = all.front();
    QWidget* shown = first->currentWidget();
    first->add(page, welcome_title_, {}, welcome_closable_, 0);
    if (shown != nullptr) first->setCurrentWidget(shown);
  }
  Q_EMIT current_changed();
}

}  // namespace geryon::ui
