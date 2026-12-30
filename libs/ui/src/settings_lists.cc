#include "settings_lists.hh"

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAbstractSpinBox>
#include <QApplication>
#include <QComboBox>
#include <QGridLayout>
#include <QLayout>
#include <QLineEdit>
#include <QMainWindow>
#include <QPlainTextEdit>
#include <QScrollArea>
#include <QScrollBar>
#include <QStyle>
#include <QTimer>

#include <algorithm>
#include <iterator>
#include <tuple>

#include "geryon/ui_core/design.hh"

namespace geryon::ui::settings_window {

namespace {

/// Whether `w`, or something it's in below `top`, was hidden: a row on its way out. (One just
/// made isn't showing yet either, but nobody hid it.)
bool gone(const QWidget* w, const QWidget* top) {
  for (; w != nullptr && w != top; w = w->parentWidget()) {
    if (w->isHidden() && w->testAttribute(Qt::WA_WState_ExplicitShowHide)) return true;
  }
  return false;
}

bool takes_keyboard(const QWidget* w) { return (w->focusPolicy() & Qt::TabFocus) != 0 && w->isEnabled(); }

/// The outermost of what's in `list` around `w` that is a row.
QWidget* row_around(QWidget* w, const QWidget* list, const char* key) {
  QWidget* row = nullptr;
  for (; w != nullptr && w != list; w = w->parentWidget()) {
    if (w->property(key).isValid()) row = w;
  }
  return row;
}

/// The scroll area `w` is on.
QScrollArea* area_of(const QWidget* w) {
  QScrollArea* area = nullptr;
  for (w = w->parentWidget(); w != nullptr && area == nullptr; w = w->parentWidget()) area = qobject_cast<QScrollArea*>(const_cast<QWidget*>(w));
  return area;
}

void gather(QWidget* w, std::vector<QWidget*>& out);

void gather(QLayout* layout, std::vector<QWidget*>& out) {
  std::vector<QLayoutItem*> items;
  for (int i = 0; i < layout->count(); ++i) items.push_back(layout->itemAt(i));
  if (auto* grid = qobject_cast<QGridLayout*>(layout)) {
    // As it's read, not as it was filled.
    std::vector<std::tuple<int, int, QLayoutItem*>> cells;
    for (int i = 0; i < grid->count(); ++i) {
      int row = 0, column = 0, rows = 0, columns = 0;
      grid->getItemPosition(i, &row, &column, &rows, &columns);
      cells.emplace_back(row, column, grid->itemAt(i));
    }
    std::ranges::stable_sort(cells, [](const auto& a, const auto& b) { return std::tie(std::get<0>(a), std::get<1>(a)) < std::tie(std::get<0>(b), std::get<1>(b)); });
    items.clear();
    for (const auto& [row, column, item] : cells) items.push_back(item);
  }
  for (QLayoutItem* item : items) {
    if (QWidget* w = item->widget()) gather(w, out);
    else if (QLayout* inner = item->layout()) gather(inner, out);
  }
}

void gather(QWidget* w, std::vector<QWidget*>& out) {
  // A button of a choice takes the keyboard only while it's the chosen one: it has its place all the same.
  const auto* button = qobject_cast<const QAbstractButton*>(w);
  if ((w->focusPolicy() & Qt::TabFocus) != 0 || (button != nullptr && button->group() != nullptr)) out.push_back(w);
  if (auto* area = qobject_cast<QScrollArea*>(w)) {
    if (area->widget() != nullptr) gather(area->widget(), out);
    return;
  }
  // These have parts of their own, which Qt sees to.
  if (qobject_cast<QAbstractSpinBox*>(w) != nullptr || qobject_cast<QComboBox*>(w) != nullptr || qobject_cast<QLineEdit*>(w) != nullptr ||
      qobject_cast<QAbstractScrollArea*>(w) != nullptr) {
    return;
  }
  const std::size_t before = out.size();
  if (w->layout() != nullptr) gather(w->layout(), out);
  // Then what no layout places, by where it stands; hidden or not, as it may show later (a choice's
  // menu, where there's no room for its buttons).
  std::vector<QWidget*> loose;
  const QList<QWidget*> children = w->findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly);
  for (QWidget* child : children) {
    if (child->isWindow() || (w->layout() != nullptr && w->layout()->indexOf(child) >= 0)) continue;
    loose.push_back(child);
  }
  std::ranges::stable_sort(loose, [](const QWidget* a, const QWidget* b) { return std::pair(a->y(), a->x()) < std::pair(b->y(), b->x()); });
  for (QWidget* child : loose) {
    // In a layout inside this one's: it has its place already.
    std::vector<QWidget*> inside;
    gather(child, inside);
    for (QWidget* one : inside) {
      if (std::find(out.begin() + static_cast<std::ptrdiff_t>(before), out.end(), one) == out.end()) out.push_back(one);
    }
  }
}

/// Shows what's new in `layout`, as Qt does by itself a moment later: the page is laid out once then,
/// not first without the new rows, which would leave one scrolled to its end further up.
void show_new(const QLayout* layout) {
  for (int i = 0; layout != nullptr && i < layout->count(); ++i) {
    QLayoutItem* item = layout->itemAt(i);
    show_new(item->layout());
    QWidget* w = item->widget();
    if (w == nullptr) continue;
    if (w->isVisible()) show_new(w->layout());
    else if (!w->testAttribute(Qt::WA_WState_ExplicitShowHide)) w->show();
  }
}

}  // namespace

InPlace::InPlace(QWidget* list, const char* row_key) : list_(list), key_(row_key) {
  area_ = area_of(list);
  if (area_ != nullptr) place_ = area_->verticalScrollBar()->value();
  QWidget* had = QApplication::focusWidget();
  if (had == nullptr || (had != list && !list->isAncestorOf(had))) return;
  holding_ = true;
  seen_ = !had->visibleRegion().isEmpty();
  control_ = had->objectName();
  if (QWidget* row = row_around(had, list, key_)) {
    row_ = row->property(key_);
    const std::vector<QWidget*> all = rows();
    at_ = static_cast<int>(std::ranges::find(all, row) - all.begin());
  }
  list->setFocus(Qt::OtherFocusReason);
}

InPlace::~InPlace() {
  if (list_ == nullptr) return;
  if (list_->isVisible()) show_new(list_->layout());
  QWidget* to = (holding_ || sent_) && list_->isVisible() ? target() : nullptr;
  if (to != nullptr) to->setFocus(Qt::OtherFocusReason);
  QWidget* page = area_ != nullptr ? area_->widget() : list_.data();
  if (page != nullptr) order_tabs(qobject_cast<QMainWindow*>(page->window()) == nullptr ? page->window() : page);
  if (area_ == nullptr) return;
  // Once the new rows are laid out.
  QTimer::singleShot(0, area_, [area = area_.data(), place = place_, show = QPointer<QWidget>(sent_ || seen_ ? to : nullptr)] {
    area->verticalScrollBar()->setValue(place);
    if (show != nullptr && show->isVisible()) area->ensureWidgetVisible(show, 0, space(Space::M));
  });
}

void InPlace::go_to(QVariant row, const QString& control) {
  sent_ = true;
  row_ = std::move(row);
  control_ = control;
  at_ = -1;
}

std::vector<QWidget*> InPlace::rows() const {
  std::vector<QWidget*> out;
  const QList<QWidget*> all = list_->findChildren<QWidget*>();
  for (QWidget* w : all) {
    if (w->property(key_).isValid() && row_around(w, list_, key_) == w && !gone(w, list_)) out.push_back(w);
  }
  return out;
}

QWidget* InPlace::target() const {
  const auto in = [this](QWidget* top) -> QWidget* {
    const QList<QWidget*> all = top->findChildren<QWidget*>();
    if (top != list_ && top->objectName() == control_ && top->focusPolicy() != Qt::NoFocus) return top;
    if (!control_.isEmpty()) {
      for (QWidget* w : all) {
        if (w->objectName() == control_ && w->focusPolicy() != Qt::NoFocus && w->isEnabled() && !gone(w, list_)) return w;
      }
    }
    if (top != list_ && takes_keyboard(top)) return top;
    for (QWidget* w : all) {
      if (takes_keyboard(w) && !gone(w, list_)) return w;
    }
    return nullptr;
  };
  const std::vector<QWidget*> all = rows();
  if (row_.isValid()) {
    const auto same = std::ranges::find_if(all, [this](const QWidget* w) { return w->property(key_) == row_; });
    if (same != all.end()) return in(*same);
    if (at_ >= 0 && !all.empty()) return in(all[std::min(static_cast<std::size_t>(at_), all.size() - 1)]);
  }
  return in(list_);
}

void bring_into_view(QWidget* w) {
  QTimer::singleShot(0, w, [w] {
    if (QScrollArea* area = area_of(w); area != nullptr && w->isVisible()) area->ensureWidgetVisible(w, 0, space(Space::M));
  });
}

void repolish(QWidget* w) {
  w->style()->unpolish(w);
  w->style()->polish(w);
  w->update();
}

void order_tabs(QWidget* page) {
  std::vector<QWidget*> all;
  gather(page, all);
  // Qt gives no place to one that doesn't take the keyboard, as a choice's other buttons: they do meanwhile.
  std::vector<QWidget*> others;
  std::ranges::copy_if(all, std::back_inserter(others), [](const QWidget* w) { return w->focusPolicy() == Qt::NoFocus; });
  for (QWidget* w : others) w->setFocusPolicy(Qt::TabFocus);
  for (std::size_t i = 1; i < all.size(); ++i) QWidget::setTabOrder(all[i - 1], all[i]);
  for (QWidget* w : others) w->setFocusPolicy(Qt::NoFocus);
}

}  // namespace geryon::ui::settings_window
