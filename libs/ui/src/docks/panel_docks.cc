#include "docks/panel_docks.hh"

#include <QAction>
#include <QBoxLayout>
#include <QFrame>
#include <QGraphicsEffect>
#include <QLineEdit>
#include <QMenu>
#include <QPainter>
#include <QPushButton>
#include <QScopedValueRollback>
#include <QScreen>
#include <QToolButton>

#include <DockAreaTabBar.h>
#include <DockAreaWidget.h>
#include <DockContainerWidget.h>
#include <DockManager.h>
#include <DockOverlay.h>
#include <DockWidget.h>
#include <DockWidgetTab.h>
#include <FloatingDockContainer.h>

#include <algorithm>

#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/window_chrome.hh"

namespace geryon::ui {

MainWindow* window_of(const ads::CDockWidget* dock) {
  return dock != nullptr && dock->dockManager() != nullptr ? qobject_cast<MainWindow*>(dock->dockManager()->window()) : nullptr;
}

void reveal_panel(ads::CDockManager* docks, const QString& id) {
  ads::CDockWidget* dock = docks->findDockWidget(id);
  if (dock == nullptr) return;
  dock->toggleView(true);
  dock->raise();
}

namespace {

/// The mark drawn in place of the docking toolkit's own, which has the desktop's highlight color
/// and square corners. An effect, as the overlay works out its place while it paints itself.
class LandingMark final : public QGraphicsEffect {
 public:
  explicit LandingMark(ads::CDockOverlay* overlay) : QGraphicsEffect(overlay), overlay_(overlay) {}

 protected:
  void draw(QPainter* painter) override {
    (void)sourcePixmap(Qt::LogicalCoordinates);
    const QRect place = overlay_->dropOverlayRect();
    const ThemeManager* tm = ThemeManager::instance();
    if (!place.isValid() || tm == nullptr) return;
    painter->save();
    painter->setRenderHint(QPainter::Antialiasing);
    painter->setPen(QPen(tm->color("ui.accent"), 1.0));
    painter->setBrush(tm->color("ui.accent_tint"));
    const double r = current_radii().card;
    painter->drawRoundedRect(QRectF(place).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
    painter->restore();
  }

 private:
  ads::CDockOverlay* overlay_;
};

/// The most a detached panel's window opens at.
constexpr QSize kDetachedMost(900, 500);

}  // namespace

void mark_landing(ads::CDockManager& docks) {
  for (ads::CDockOverlay* overlay : docks.findChildren<ads::CDockOverlay*>()) overlay->setGraphicsEffect(new LandingMark(overlay));
}

void open_on_screen(ads::CFloatingDockContainer* floating) {
  // As it's about to show, its size and place given: a window moved after that would jump.
  class Opening final : public QObject {
   public:
    using QObject::QObject;

   protected:
    bool eventFilter(QObject* watched, QEvent* event) override {
      if (event->type() != QEvent::Show || event->spontaneous()) return QObject::eventFilter(watched, event);
      auto* window = static_cast<QWidget*>(watched);
      window->removeEventFilter(this);
      deleteLater();
      const QScreen* screen = window->screen();
      const QRect all = screen != nullptr ? screen->availableGeometry() : QRect(QPoint(), kDetachedMost);
      window->resize(window->size().boundedTo(kDetachedMost).boundedTo(all.size()));
      window->move(std::clamp(window->x(), all.left(), all.right() + 1 - window->width()), std::clamp(window->y(), all.top(), all.bottom() + 1 - window->height()));
      return false;
    }
  };
  floating->installEventFilter(new Opening(floating));
}

QWidget* up_from(const QWidget* w) {
  if (const auto* header = dynamic_cast<const PanelHeader*>(w); header != nullptr && !header->home() && header->panel() != nullptr) return header->panel();
  return w->parentWidget();
}

bool within(const QWidget* panel, const QWidget* w) {
  for (; w != nullptr; w = up_from(w)) {
    if (w == panel) return true;
  }
  return false;
}

namespace {

/// A panel's tab: its menu docks the panel again while it floats.
class PanelTab final : public ads::CDockWidgetTab {
 public:
  using ads::CDockWidgetTab::CDockWidgetTab;

  QMenu* buildContextMenu(QMenu* menu) override {
    menu = ads::CDockWidgetTab::buildContextMenu(menu);
    ads::CDockWidget* dock = dockWidget();
    MainWindow* window = window_of(dock);
    if (window == nullptr || !dock->isInFloatingContainer()) return menu;
    auto* action = new QAction(geryon::ui::icon(geryon::ui::kDockIcon), MainWindow::tr("Dock"), menu);
    action->setToolTip(MainWindow::tr("Put the panel back where it was docked"));
    // Once the menu is done with: docking moves this tab.
    QObject::connect(action, &QAction::triggered, window, [window, guarded = QPointer<ads::CDockWidget>(dock)] {
      QMetaObject::invokeMethod(window, [window, guarded] {
        if (guarded != nullptr) window->dock_panel(guarded);
      }, Qt::QueuedConnection);
    });
    const QList<QAction*> entries = menu->actions();
    menu->insertAction(entries.isEmpty() ? nullptr : entries.front(), action);
    if (!entries.isEmpty()) menu->insertSeparator(entries.front());
    return menu;
  }
};

constexpr int kRuleHeight = 16;
/// Below this a panel in a row of its own is narrow: its filter has all that's left of the row.
constexpr int kNarrow = 2 * kFilterWidth;

/// A filter's width where there's room for it: one in every bar, but for a field that says its own
/// ("bar_width"), a query more than a filter.
int filter_width(const QWidget* filter) {
  const int own = filter->property("bar_width").toInt();
  return own > 0 ? own : kFilterWidth;
}

/// A widget's width as a layout gives it.
int width_hint(const QWidget* w) { return w->sizeHint().expandedTo(w->minimumSize()).boundedTo(w->maximumSize()).width(); }

/// How much of a tab that isn't in front shows: all of it, no room for the X it shows in front, or
/// its icon alone.
enum class TabFit : std::uint8_t { Whole, NoClose, Icon };

QWidget* tab_name(const ads::CDockWidgetTab* tab) { return tab->findChild<QWidget*>(QStringLiteral("dockWidgetTabLabel"), Qt::FindDirectChildrenOnly); }
QWidget* tab_close(const ads::CDockWidgetTab* tab) { return tab->findChild<QWidget*>(QStringLiteral("tabCloseButton"), Qt::FindDirectChildrenOnly); }

/// A tab's width so, whatever it shows now.
int tab_width(const ads::CDockWidgetTab* tab, TabFit fit) {
  const QWidget* name = tab_name(tab);
  const QWidget* close = tab_close(tab);
  int width = width_hint(tab);
  if (name == nullptr || close == nullptr) return width;
  if (name->isHidden()) width += width_hint(name);
  if (close->isHidden() && !close->sizePolicy().retainSizeWhenHidden() && tab->dockWidget()->features().testFlag(ads::CDockWidget::DockWidgetClosable)) {
    width += width_hint(close);
  }
  if (tab->isActiveTab() || fit == TabFit::Whole) return width;
  if (tab->dockWidget()->features().testFlag(ads::CDockWidget::DockWidgetClosable)) width -= width_hint(close);
  return fit == TabFit::Icon && !tab->icon().isNull() ? width - width_hint(name) : width;
}

QToolButton* more_button(QWidget* parent) {
  auto* more = new QToolButton(parent);
  more->setObjectName(QStringLiteral("PanelMore"));
  more->setIcon(geryon::ui::icon("ellipsis"));
  more->setToolTip(MainWindow::tr("More"));
  more->setIconSize(QSize(metrics::close_icon, metrics::close_icon));  // as the tabs' X
  more->setAutoRaise(true);
  more->setFocusPolicy(Qt::NoFocus);
  return more;
}

}  // namespace

PanelHeader::PanelHeader(QWidget* panel, QBoxLayout* outer, QBoxLayout* bar, Lead lead) : QWidget(panel), panel_(panel), outer_(outer), bar_(bar), lead_(lead) {
  setObjectName(QStringLiteral("PanelHeader"));
  setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
  // Its widgets are given this parent one by one, and one that has the keys passes them on to
  // the next as it goes: the keys stay where they were (as Search, opened, puts them in its query).
  const QPointer<QWidget> keys = window()->focusWidget();
  outer->removeItem(bar);
  bar->setParent(nullptr);
  setLayout(bar);  // its widgets come with it
  order();
  outer->insertWidget(0, this);
  if (keys != nullptr && isAncestorOf(keys)) keys->setFocus(Qt::OtherFocusReason);
}

PanelHeader::Part PanelHeader::part_of(const QWidget* w) {
  if (qobject_cast<const PanelAbout*>(w) != nullptr) return Part::About;
  if (qobject_cast<const ChipButton*>(w) != nullptr) return Part::Chip;
  if (qobject_cast<const QToolButton*>(w) != nullptr) return Part::Icon;
  if (qobject_cast<const QPushButton*>(w) != nullptr) return Part::Act;
  return Part::Filter;
}

void PanelHeader::order() {
  for (int i = 0; i < bar_->count(); ++i) {
    QWidget* w = bar_->itemAt(i)->widget();
    if (w == nullptr) continue;
    // Hidden by the panel, not just not shown yet.
    const bool hidden = w->isHidden() && w->testAttribute(Qt::WA_WState_ExplicitShowHide);
    items_.push_back({w, part_of(w), qobject_cast<QAbstractButton*>(w) != nullptr && w->property("rare").toBool(), !hidden});
  }
  if (!own()) {
    std::ranges::stable_sort(items_, {}, &Item::part);
    while (QLayoutItem* item = bar_->takeAt(0)) delete item;  // the places, not the widgets in them
    // What it's about at the left, by the tabs; the rest at the right, by the ··· button.
    for (const Item& item : items_) {
      if (item.part == Part::About) bar_->addWidget(item.widget);
    }
    if (lead_ == Lead::Right) bar_->addStretch(1);
    for (const Item& item : items_) {
      if (item.part == Part::About) continue;
      if (item.part == Part::Icon && rule_ == nullptr) {
        rule_ = new QFrame(this);
        rule_->setObjectName(QStringLiteral("PanelBarRule"));
        rule_->setFixedSize(1, kRuleHeight);
        bar_->addWidget(rule_);
      }
      bar_->addWidget(item.widget);
    }
    more_ = more_button(this);
    more_->hide();
    bar_->addWidget(more_);
    if (lead_ == Lead::Left) bar_->addStretch(1);
    QObject::connect(more_, &QToolButton::clicked, this, [this] {
      ItemMenu menu(this);
      add_folded(menu, *this);
      if (!menu.isEmpty()) menu.exec(more_->mapToGlobal(QPoint(0, more_->height())));
    });
  }
  for (const Item& item : items_) {
    item.widget->installEventFilter(this);
    if (item.rare) show_part(item.widget, false);
  }
  fit();
}

std::vector<QAbstractButton*> PanelHeader::folded() const {
  std::vector<QAbstractButton*> out;
  for (const Item& item : items_) {
    auto* button = qobject_cast<QAbstractButton*>(item.widget.data());
    if (button != nullptr && item.wanted && button->isHidden()) out.push_back(button);
  }
  return out;
}

int PanelHeader::width_of(const std::vector<const Item*>& items, int filter, bool about_whole) const {
  const QMargins margins = bar_->contentsMargins();
  int width = margins.left() + margins.right();
  int count = 0;
  bool icons = false;
  for (const Item* item : items) {
    const QWidget* w = item->widget;
    int own = 0;
    if (item->part == Part::Filter) {
      own = filter;
    } else if (item->part == Part::About) {
      own = about_whole ? w->sizeHint().width() : w->minimumSizeHint().width();
      if (own == 0) continue;
    } else {
      own = width_hint(w);
    }
    icons = icons || item->part == Part::Icon;
    width += own;
    ++count;
  }
  if (icons && rule_ != nullptr) {
    width += rule_->width();
    ++count;
  }
  if (more_ != nullptr && !more_->isHidden()) {
    width += width_hint(more_);
    ++count;
  }
  return width + std::max(0, count - 1) * bar_->spacing();
}

int PanelHeader::least_riding() const {
  if (own() || bar_ == nullptr) return std::max(minimumSizeHint().width(), std::min(kLeastFilterWidth, sizeHint().width()));
  std::vector<const Item*> all;
  for (const Item& item : items_) {
    if (on_bar(item)) all.push_back(&item);
  }
  return width_of(all, kLeastFilterWidth, false);
}

QSize PanelHeader::sizeHint() const {
  if (own() || bar_ == nullptr) return QWidget::sizeHint();
  std::vector<const Item*> all;
  for (const Item& item : items_) {
    if (on_bar(item)) all.push_back(&item);
  }
  const auto filter = std::ranges::find(all, Part::Filter, &Item::part);
  const QMargins margins = bar_->contentsMargins();
  return {width_of(all, filter != all.end() ? filter_width((*filter)->widget) : 0, true), control_height(font()) + margins.top() + margins.bottom()};
}

QSize PanelHeader::minimumSizeHint() const {
  if (own() || bar_ == nullptr) return QWidget::minimumSizeHint();
  return {0, sizeHint().height()};  // what doesn't fit is folded: it holds nothing wider
}

void PanelHeader::show_part(QWidget* w, bool on) {
  if (w == nullptr || w->isHidden() == !on) return;
  const QScopedValueRollback<bool> own_doing(fitting_, true);
  w->setVisible(on);
  // Hidden for want of room, not by the panel: the panel hiding it too still says so (eventFilter).
  if (!on) w->setAttribute(Qt::WA_WState_ExplicitShowHide, false);
}

void PanelHeader::fit() {
  if (fitting_ || own() || bar_ == nullptr) return;
  std::vector<const Item*> shown;
  for (const Item& item : items_) {
    if (on_bar(item)) shown.push_back(&item);
  }
  // Its own ··· is there while something is folded, and takes room from the rest. Hidden and shown
  // only as that changes: each asks for the layout again, and so for this.
  const bool rare = std::ranges::any_of(items_, [](const Item& item) { return item.widget != nullptr && item.wanted && item.rare; });
  const int its_own = more_ != nullptr && !more_->isHidden() ? width_hint(more_) + bar_->spacing() : 0;
  show_part(more_, own_more_ && (rare || width() < width_of(shown, kLeastFilterWidth, false) - its_own));
  // Short of room, the last icon folds first and the chips after the icons; the filter, what the
  // panel is about and its one button stay.
  while (width() < width_of(shown, kLeastFilterWidth, false)) {
    auto last = std::ranges::find(shown.rbegin(), shown.rend(), Part::Icon, &Item::part);
    if (last == shown.rend()) last = std::ranges::find(shown.rbegin(), shown.rend(), Part::Chip, &Item::part);
    if (last == shown.rend()) break;
    shown.erase(std::next(last).base());
  }
  bool icons = false;
  for (const Item& item : items_) {
    if (item.widget == nullptr || !item.wanted) continue;
    const bool on = std::ranges::find(shown, &item) != shown.end();
    icons = icons || (on && item.part == Part::Icon);
    show_part(item.widget, on);
  }
  const bool alone = std::ranges::none_of(shown, [](const Item* item) { return item->part == Part::Filter || item->part == Part::Chip; });
  show_part(rule_, icons && !(home() && alone));  // at a panel's top with nothing before the icons, there's nothing to divide
  // The filter gives way before the words beside the tabs do.
  const int spare = width() - width_of(shown, kLeastFilterWidth, true);
  for (const Item* item : shown) {
    const int most = home() && width() < kNarrow ? QWIDGETSIZE_MAX : filter_width(item->widget);
    if (item->part == Part::Filter) item->widget->setFixedWidth(std::clamp(kLeastFilterWidth + spare, kLeastFilterWidth, std::max(most, kLeastFilterWidth)));
    if (item->part == Part::About) {
      const int whole = item->widget->sizeHint().width();
      item->widget->setFixedWidth(std::clamp(whole + std::min(spare, 0), std::min(whole, item->widget->minimumSizeHint().width()), whole));
    }
  }
  bar_->activate();
}

bool PanelHeader::event(QEvent* event) {
  const bool done = QWidget::event(event);
  if (event->type() == QEvent::LayoutRequest) fit();  // a part shown, hidden or resized
  return done;
}

bool PanelHeader::eventFilter(QObject* watched, QEvent* event) {
  if (!fitting_ && (event->type() == QEvent::ShowToParent || event->type() == QEvent::HideToParent)) {
    const auto item = std::ranges::find_if(items_, [&](const Item& i) { return i.widget == watched; });
    if (item != items_.end()) item->wanted = event->type() == QEvent::ShowToParent;
  }
  return QWidget::eventFilter(watched, event);
}

void PanelHeader::resizeEvent(QResizeEvent* event) {
  QWidget::resizeEvent(event);
  fit();
}

void PanelHeader::ride(QBoxLayout* row, int index) {
  const QPointer<QWidget> keys = focus_inside();
  if (outer_ != nullptr) outer_->removeWidget(this);
  set_more(false);
  // What the tabs and the buttons leave: its own width doesn't take from theirs.
  if (!own()) setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
  row->insertWidget(index, this, 1);
  if (bar_ != nullptr) bar_->setContentsMargins(own() ? metrics::bar_spacing : metrics::bar_margin, 0, 0, 0);
  set_row_under(true);
  fit();
  show();
  if (keys != nullptr) keys->setFocus(Qt::OtherFocusReason);
}

void PanelHeader::go_home() {
  if (panel_ == nullptr) {
    hide();
    deleteLater();
    return;
  }
  if (home()) return;
  const QPointer<QWidget> keys = focus_inside();
  setParent(panel_);
  setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
  if (bar_ != nullptr) set_bar_metrics(bar_);
  if (outer_ != nullptr) outer_->insertWidget(0, this);
  set_row_under(false);
  fit();
  show();
  if (keys != nullptr) keys->setFocus(Qt::OtherFocusReason);
}

void PanelHeader::set_row_under(bool riding) {
  // The panel's next row of controls stands off what's over it as it does off the bar.
  QLayoutItem* next = outer_ != nullptr ? outer_->itemAt(riding ? 0 : 1) : nullptr;
  if (next == nullptr) return;
  const auto keep_off = [riding](auto* row) {
    if (row == nullptr || !row->property("bar_row").toBool()) return;
    QMargins margins = row->contentsMargins();
    margins.setTop(riding ? metrics::bar_margin : 0);
    row->setContentsMargins(margins);
  };
  keep_off(next->widget());
  keep_off(next->layout());
}

void PanelHeader::set_more(bool on) {
  if (more_ == nullptr || own_more_ == on) return;
  own_more_ = on;
  fit();
}

QWidget* PanelHeader::focus_inside() const {
  QWidget* focused = window()->focusWidget();
  return focused != nullptr && isAncestorOf(focused) ? focused : nullptr;
}

void add_folded(QMenu& menu, const PanelHeader& header) {
  for (const QAbstractButton* folded : header.folded()) {
    auto* button = const_cast<QAbstractButton*>(folded);
    const QString name = !button->accessibleName().isEmpty() ? button->accessibleName() : !button->text().isEmpty() ? button->text() : button->toolTip();
    QAction* a = menu.addAction(button->icon(), name);
    a->setToolTip(button->toolTip());
    a->setEnabled(button->isEnabled());
    // One that opens a menu: the menu, under its name.
    QMenu* opens = nullptr;
    if (const auto* tool = qobject_cast<QToolButton*>(button)) opens = tool->menu();
    if (const auto* choice = qobject_cast<ChoiceChip*>(button)) opens = choice->list();
    if (opens != nullptr) {
      a->setMenu(opens);
      continue;
    }
    a->setCheckable(button->isCheckable());
    a->setChecked(button->isChecked());
    QObject::connect(a, &QAction::triggered, button, [b = QPointer<QAbstractButton>(button)] {
      if (b != nullptr) b->click();
    });
  }
}

PanelAreaTitleBar::PanelAreaTitleBar(ads::CDockAreaWidget* area) : ads::CDockAreaTitleBar(area) {
  more_ = more_button(this);
  layout()->addWidget(more_);
  QObject::connect(more_, &QToolButton::clicked, this, [this] { show_more(); });
}

void PanelAreaTitleBar::host(PanelHeader* header) {
  if (header == hosted_ && (header == nullptr || header->parentWidget() == this)) return;
  if (hosted_ != nullptr && hosted_->parentWidget() == this) hosted_->go_home();
  hosted_ = header;
  if (header == nullptr) return;
  auto* row = qobject_cast<QBoxLayout*>(layout());
  if (row != nullptr) header->ride(row, row->indexOf(tabBar()) + 1);
}

int PanelAreaTitleBar::room() const {
  // Added up from the tabs open now: the tab bar's own width still has a tab just closed in it
  // until it's laid out again.
  int taken = width() - contentsRect().width();
  for (int i = 0; i < tabBar()->count(); ++i) {
    if (const ads::CDockWidgetTab* tab = tabBar()->tab(i); !tab->isHidden()) taken += tab_width(tab, TabFit::Whole);
  }
  for (int i = 0; i < layout()->count(); ++i) {
    const QWidget* w = layout()->itemAt(i)->widget();
    if (w != nullptr && w != tabBar() && w != hosted_ && !w->isHidden()) taken += width_hint(w);
  }
  return width() - taken;
}

void PanelAreaTitleBar::fit_tabs() {
  QList<ads::CDockWidgetTab*> tabs;
  int whole = 0, short_of_close = 0;
  for (int i = 0; i < tabBar()->count(); ++i) {
    ads::CDockWidgetTab* tab = tabBar()->tab(i);
    if (tab->isHidden() || tab_name(tab) == nullptr || tab_close(tab) == nullptr) continue;
    tabs << tab;
    whole += tab_width(tab, TabFit::Whole);
    short_of_close += tab_width(tab, TabFit::NoClose);
  }
  // A bar rides here only where all of the tabs have room too.
  const int free = hosted_ != nullptr ? whole : room() + whole;
  const TabFit fit = whole <= free ? TabFit::Whole : short_of_close <= free ? TabFit::NoClose : TabFit::Icon;
  for (ads::CDockWidgetTab* tab : std::as_const(tabs)) {
    const bool front = tab->isActiveTab();
    QWidget* close = tab_close(tab);
    QSizePolicy policy = close->sizePolicy();
    const bool keeps = (front || fit == TabFit::Whole) && tab->dockWidget()->features().testFlag(ads::CDockWidget::DockWidgetClosable);
    if (policy.retainSizeWhenHidden() != keeps) {
      policy.setRetainSizeWhenHidden(keeps);
      close->setSizePolicy(policy);
    }
    const bool named = front || fit != TabFit::Icon || tab->icon().isNull();
    if (QWidget* name = tab_name(tab); name->isHidden() == named) {
      name->setVisible(named);
      tab->setToolTip(named ? QString() : tab->text());
    }
  }
}

MainWindow* PanelAreaTitleBar::main_window() const {
  const ads::CDockAreaWidget* area = dockAreaWidget();
  return area != nullptr && !area->dockWidgets().isEmpty() ? window_of(area->dockWidgets().front()) : nullptr;
}

QMenu* PanelAreaTitleBar::buildContextMenu(QMenu* menu) {
  menu = ads::CDockAreaTitleBar::buildContextMenu(menu);
  ads::CDockAreaWidget* area = dockAreaWidget();
  if (area == nullptr || area->dockContainer() == nullptr || !area->dockContainer()->isFloating() || area->dockWidgets().isEmpty()) return menu;
  MainWindow* window = main_window();
  if (window == nullptr) return menu;
  auto* action = new QAction(geryon::ui::icon(geryon::ui::kDockIcon), MainWindow::tr("Dock Group"), menu);
  QObject::connect(action, &QAction::triggered, window, [window, guarded = QPointer<ads::CDockAreaWidget>(area)] {
    QMetaObject::invokeMethod(window, [window, guarded] {
      if (guarded == nullptr) return;
      for (ads::CDockWidget* dock : guarded->dockWidgets()) window->dock_panel(dock);
    }, Qt::QueuedConnection);
  });
  const QList<QAction*> entries = menu->actions();
  menu->insertAction(entries.isEmpty() ? nullptr : entries.front(), action);
  if (!entries.isEmpty()) menu->insertSeparator(entries.front());
  return menu;
}

bool PanelAreaTitleBar::event(QEvent* event) {
  const bool done = ads::CDockAreaTitleBar::event(event);
  // A tab came, went or changed its name: the room beside them did too, its own width or not.
  if (event->type() == QEvent::LayoutRequest) {
    if (MainWindow* window = main_window()) window->schedule_panel_headers();
  }
  return done;
}

void PanelAreaTitleBar::resizeEvent(QResizeEvent* event) {
  ads::CDockAreaTitleBar::resizeEvent(event);
  if (MainWindow* window = main_window()) window->schedule_panel_headers();
}

void PanelAreaTitleBar::show_more() {
  ItemMenu menu(this);
  const ads::CDockAreaWidget* area = dockAreaWidget();
  MainWindow* window = main_window();
  const auto* header = dynamic_cast<PanelHeader*>(window != nullptr && area->currentDockWidget() != nullptr ? window->panel_header(area->currentDockWidget()) : nullptr);
  if (header != nullptr) add_folded(menu, *header);
  if (!menu.actions().isEmpty()) menu.addSeparator();
  buildContextMenu(&menu);
  menu.exec(more_->mapToGlobal(QPoint(0, more_->height())));
}

ads::CDockWidgetTab* PanelComponents::createDockWidgetTab(ads::CDockWidget* dock) const { return new PanelTab(dock); }

ads::CDockAreaTitleBar* PanelComponents::createDockAreaTitleBar(ads::CDockAreaWidget* area) const { return new PanelAreaTitleBar(area); }

}  // namespace geryon::ui
