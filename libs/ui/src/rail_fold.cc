#include "rail_fold.hh"

#include <QEvent>
#include <QLayout>
#include <QToolBar>
#include <QToolButton>
#include <QWidgetAction>

#include <algorithm>

#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"

namespace geryon::ui {

RailFold::RailFold(QToolBar& rail, std::function<void(QToolButton&)> dress, std::function<void()> done)
    : QObject(&rail), rail_(rail), dress_(std::move(dress)), done_(std::move(done)), more_(new QAction(tr("More panels"), this)) {
  more_->setObjectName(QStringLiteral("RailMore"));
  more_->setIcon(icon("ellipsis", "ui.rail_icon"));
  connect(more_, &QAction::triggered, this, &RailFold::open_menu);
  rail_.installEventFilter(this);
}

void RailFold::refilled() {
  all_.clear();
  for (QAction* a : rail_.actions()) {
    if (a != more_) all_.emplace_back(a);
  }
  fit();
}

std::vector<QAction*> RailFold::folded() const {
  std::vector<QAction*> out;
  const QList<QAction*> shown = rail_.actions();
  for (const QPointer<QAction>& a : all_) {
    if (a != nullptr && !a->isSeparator() && !shown.contains(a.data())) out.push_back(a.data());
  }
  return out;
}

bool RailFold::eventFilter(QObject* watched, QEvent* event) {
  if (event->type() == QEvent::Resize || event->type() == QEvent::Show || event->type() == QEvent::StyleChange) fit();
  return QObject::eventFilter(watched, event);
}

void RailFold::fit() {
  if (fitting_ || rail_.layout() == nullptr || !rail_.isVisible()) return;
  std::erase_if(all_, [](const QPointer<QAction>& a) { return a == nullptr; });
  // Every button is as high as the others, and every line: those shown say how high.
  int button = 0, line = 0;
  for (QAction* a : rail_.actions()) {
    const QWidget* w = rail_.widgetForAction(a);
    if (w == nullptr) continue;
    if (a->isSeparator()) {
      line = std::max(line, w->sizeHint().height());
    } else if (qobject_cast<const QToolButton*>(w) != nullptr) {
      button = std::max(button, w->sizeHint().height());
    }
  }
  const int gap = rail_.layout()->spacing();
  const auto height = [&](const std::vector<QAction*>& some) {
    int h = 0;
    for (const QAction* a : some) h += (a->isSeparator() ? line : qobject_cast<const QWidgetAction*>(a) != nullptr ? 0 : button) + gap;
    return h;
  };
  const QList<QAction*> now = rail_.actions();
  const int frame = rail_.sizeHint().height() - height({now.begin(), now.end()});
  const int room = rail_.height() - frame;
  // The panels end at the spacer; what's after it is the foot's.
  std::vector<QAction*> panels, foot;
  for (const QPointer<QAction>& a : all_) (foot.empty() && qobject_cast<QWidgetAction*>(a.data()) == nullptr ? panels : foot).push_back(a.data());
  const auto whole = [&](bool more) {
    std::vector<QAction*> want = panels;
    if (more) want.push_back(more_);
    want.insert(want.end(), foot.begin(), foot.end());
    return want;
  };
  std::vector<QAction*> want = whole(false);
  while (height(want) > room && !panels.empty()) {
    panels.pop_back();
    while (!panels.empty() && panels.back()->isSeparator()) panels.pop_back();
    want = whole(true);
  }
  if (std::ranges::equal(want, now)) return;
  fitting_ = true;
  rail_.clear();
  for (QAction* a : want) {
    rail_.addAction(a);
    if (auto* made = qobject_cast<QToolButton*>(rail_.widgetForAction(a)); made != nullptr && a != more_) dress_(*made);
  }
  fitting_ = false;
  done_();
}

void RailFold::open_menu() {
  auto* menu = new ItemMenu(&rail_);
  menu->setObjectName(QStringLiteral("RailMoreMenu"));
  menu->setAttribute(Qt::WA_DeleteOnClose);
  for (QAction* a : folded()) menu->addAction(a);
  const QWidget* button = rail_.widgetForAction(more_);
  menu->popup(button != nullptr ? button->mapToGlobal(QPoint(button->width(), 0)) : rail_.mapToGlobal(QPoint(rail_.width(), 0)));
}

}  // namespace geryon::ui
