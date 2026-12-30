#include "geryon/ui/bar_fit.hh"

#include <QAbstractButton>
#include <QAction>
#include <QEvent>
#include <QHBoxLayout>
#include <QMenu>
#include <QScopedValueRollback>
#include <QStyle>
#include <QToolButton>

#include <algorithm>
#include <limits>

#include "geryon/ui/item_menu.hh"
#include "geryon/ui/shell_style.hh"

namespace geryon::ui {

BarFit::BarFit(QWidget* bar, QHBoxLayout* row) : QObject(bar), bar_(bar), row_(row) {
  more_ = bar_button("ellipsis", tr("More"), bar);
  more_->setObjectName(QStringLiteral("BarMore"));
  more_->setPopupMode(QToolButton::InstantPopup);
  menu_ = new ItemMenu(more_);
  connect(menu_, &QMenu::aboutToShow, this, &BarFit::fill_more);
  more_->setMenu(menu_);
  more_->hide();
  row->addWidget(more_);
  bar->installEventFilter(this);
}

void BarFit::add(QAbstractButton* button, int place) {
  const auto at = place < 0 || static_cast<std::size_t>(place) > parts_.size() ? parts_.end() : parts_.begin() + place;
  parts_.insert(at, Part{.button = button});
  button->installEventFilter(this);
  fit();
}

void BarFit::set_wanted(QAbstractButton* button, bool wanted) {
  for (Part& part : parts_) {
    if (part.button != button || part.wanted == wanted) continue;
    part.wanted = wanted;
    fit();
  }
}

bool BarFit::eventFilter(QObject* watched, QEvent* event) {
  switch (event->type()) {
    case QEvent::Resize:
    case QEvent::Show:
    case QEvent::LayoutRequest:
      if (watched == bar_) fit();
      break;
    case QEvent::StyleChange:
    case QEvent::FontChange:
    case QEvent::ActionChanged:
      // Measured again; what its own words going does to it isn't news.
      if (fitting_) break;
      for (Part& part : parts_) {
        if (watched == part.button || watched == bar_) part.words = part.icon = -1;
      }
      bar_->updateGeometry();
      QMetaObject::invokeMethod(this, &BarFit::fit, Qt::QueuedConnection);
      break;
    default:
      break;
  }
  return false;
}

void BarFit::show_words(QAbstractButton* of, bool words) {
  auto* button = qobject_cast<QToolButton*>(of);
  if (button == nullptr) return;
  const Qt::ToolButtonStyle style = words ? Qt::ToolButtonTextBesideIcon : Qt::ToolButtonIconOnly;
  if (button->toolButtonStyle() == style && button->property("iconOnly").toBool() == !words) return;
  button->setToolButtonStyle(style);
  // The style sheet draws an icon alone flat, and one with words as a button.
  button->setProperty("iconOnly", !words);
  button->style()->unpolish(button);
  button->style()->polish(button);
}

void BarFit::measure(Part& part) {
  if (part.icon >= 0) return;
  QAbstractButton* button = part.button;
  const auto width = [button] { return std::max(button->minimumWidth(), button->sizeHint().width()); };
  const bool with_words = !button->property("iconOnly").toBool();
  show_words(button, !button->text().isEmpty());
  part.words = width();
  show_words(button, false);
  part.icon = width();
  show_words(button, with_words);
}

void BarFit::fit() {
  if (fitting_) return;
  const QScopedValueRollback<bool> guard(fitting_, true);
  std::erase_if(parts_, [](const Part& p) { return p.button == nullptr; });
  bar_->ensurePolished();
  const auto part_of = [this](const QWidget* w) -> Part* {
    const auto it = std::ranges::find_if(parts_, [w](const Part& p) { return p.button == w; });
    return it != parts_.end() ? &*it : nullptr;
  };
  // What stays takes its least width.
  const QMargins margins = row_->contentsMargins();
  const int gap = std::max(0, row_->spacing());
  int kept = margins.left() + margins.right() - gap;
  for (int i = 0; i < row_->count(); ++i) {
    QLayoutItem* item = row_->itemAt(i);
    const QWidget* w = item->widget();
    if (w == nullptr || w == more_ || part_of(w) != nullptr || w->isHidden()) continue;
    kept += item->minimumSize().width() + gap;
  }
  int words = 0, icons = 0;
  for (Part& part : parts_) {
    if (!part.wanted) continue;
    measure(part);
    words += part.words + gap;
    icons += part.icon + gap;
  }
  more_->ensurePolished();
  const int dots = more_->sizeHint().width() + gap;
  // The first of these that fits: words and icons, icons alone, as many icons as there's room for
  // beside the ···.
  const int room = bar_->isVisible() ? bar_->width() - kept : std::numeric_limits<int>::max();
  const bool with_words = words <= room;
  int left = with_words || icons <= room ? room : room - dots;
  bool behind = false;
  for (Part& part : parts_) {
    if (part.wanted && !behind) {
      left -= (with_words ? part.words : part.icon) + gap;
      behind = left < 0;
    }
    show_words(part.button, with_words && !part.button->text().isEmpty());
    part.button->setVisible(part.wanted && !behind);
  }
  more_->setVisible(behind);
  // The bar can be as narrow as what stays and the ··· are.
  bar_->setMinimumWidth(std::max(1, kept + dots));
}

void BarFit::fill_more() {
  menu_->clear();
  for (const Part& part : parts_) {
    if (part.button == nullptr || !part.wanted || !part.button->isHidden()) continue;
    const auto* tool = qobject_cast<QToolButton*>(part.button);
    if (tool != nullptr && tool->defaultAction() != nullptr) {
      menu_->addAction(tool->defaultAction());
      continue;
    }
    const QString name = part.button->text().isEmpty() ? part.button->toolTip() : part.button->text();
    QAction* entry = menu_->addAction(part.button->icon(), name);
    entry->setEnabled(part.button->isEnabled());
    entry->setCheckable(part.button->isCheckable());
    entry->setChecked(part.button->isChecked());
    if (tool != nullptr && tool->menu() != nullptr) {
      entry->setMenu(tool->menu());
    } else {
      connect(entry, &QAction::triggered, part.button, [button = part.button] {
        if (button != nullptr) button->click();
      });
    }
  }
}

}  // namespace geryon::ui
