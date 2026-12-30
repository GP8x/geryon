#include "docks/left_pane.hh"

#include <QResizeEvent>
#include <QSplitter>

#include <DockManager.h>
#include <DockWidget.h>

#include <algorithm>

namespace geryon::ui {

namespace {

/// Wide enough for the panels' trees, and the least of a narrow window it gets.
constexpr int kUsual = 320;
constexpr int kLeast = 200;

int share_of(int window) { return std::max(window * 3 / 10, kLeast); }

}  // namespace

LeftPane::LeftPane(ads::CDockManager& docks) : QObject(&docks), docks_(docks) { docks_.installEventFilter(this); }

int LeftPane::width_in(int window) { return std::min(share_of(window), kUsual); }

bool LeftPane::eventFilter(QObject* watched, QEvent* event) {
  if (watched == &docks_ && event->type() == QEvent::Resize) {
    const auto* resized = static_cast<QResizeEvent*>(event);
    if (resized->oldSize().isValid() && resized->size().width() != resized->oldSize().width()) fit(resized->size().width() < resized->oldSize().width());
  }
  return QObject::eventFilter(watched, event);
}

void LeftPane::fit(bool narrower) {
  // The panes are in rows and columns inside one another: of the rows with one shown left of the
  // editors, the one at the window's edge.
  QSplitter* row = nullptr;
  int left = 0, editors = 0;
  for (QWidget* w = docks_.centralWidget(); w != nullptr && w != &docks_; w = w->parentWidget()) {
    auto* in = qobject_cast<QSplitter*>(w->parentWidget());
    if (in == nullptr || in->orientation() != Qt::Horizontal) continue;
    const int at = in->indexOf(w);
    int first = 0;
    while (first < at && in->widget(first)->isHidden()) ++first;
    if (first == at) continue;
    row = in;
    left = first;
    editors = at;
  }
  if (row == nullptr) return;
  QList<int> sizes = row->sizes();
  const int now = sizes[left];
  const int share = share_of(docks_.width());
  const bool narrow = share < kUsual;
  int wanted = now;
  if (own_ > 0 && now != given_) own_ = 0;  // dragged since
  if (narrower && narrow && now > share) {
    if (own_ == 0) own_ = now;
    wanted = share;
  } else if (!narrower && own_ > 0) {
    wanted = narrow ? std::min(own_, share) : own_;
  }
  if (wanted != now) {
    sizes[editors] += now - wanted;
    sizes[left] = wanted;
    row->setSizes(sizes);
    given_ = row->sizes()[left];
  }
  if (!narrower && wanted == own_) own_ = 0;
}

}  // namespace geryon::ui
