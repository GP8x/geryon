#pragma once

#include <QEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QPointer>
#include <QResizeEvent>
#include <QWidget>

#include <algorithm>
#include <functional>
#include <utility>
#include <vector>

#include "flow_layout.hh"

namespace geryon::ui {

/// A row of a tab's controls for any width: some at its left end, some at its right. Where all of
/// them don't fit, its steps are taken one after the other (words given up for an icon, a value that
/// goes into a tooltip), then those at the left go on in a second line.
class FoldingRow final : public QWidget {
 public:
  explicit FoldingRow(QWidget* parent) : QWidget(parent), row_(new QHBoxLayout(this)), left_(new QWidget(this)), flow_(new FlowLayout(left_)) {
    row_->setContentsMargins(0, 0, 0, 0);
    row_->setSpacing(metrics::bar_spacing);
    row_->addWidget(left_, 1);
  }
  void add(QWidget* w) {
    flow_->addWidget(w);
    std::erase(items_, nullptr);
    items_.emplace_back(w);
  }
  /// `words` before `fields`, which they stay with.
  void add(const QString& words, const std::vector<QWidget*>& fields) {
    auto* together = new QWidget(left_);
    auto* line = new QHBoxLayout(together);
    line->setContentsMargins(0, 0, 0, 0);
    line->setSpacing(metrics::bar_spacing);
    line->addWidget(new QLabel(words, together));
    for (QWidget* w : fields) line->addWidget(w);
    add(together);
  }
  void add_right(QWidget* w) {
    row_->addWidget(w, 0, Qt::AlignTop);
    items_.emplace_back(w);
  }
  /// Something to give up where there's less room, and to have again: called with true and false.
  void add_step(std::function<void(bool given_up)> step) { steps_.push_back(std::move(step)); }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QWidget::resizeEvent(event);
    fit();
  }
  bool event(QEvent* event) override {
    const bool done = QWidget::event(event);
    // A control came, went or has other words.
    if (event->type() == QEvent::LayoutRequest) fit();
    return done;
  }

 private:
  [[nodiscard]] int needed() const {
    int all = 0;
    for (const auto& w : items_) {
      if (w != nullptr && !w->isHidden()) all += std::max(w->sizeHint().width(), w->minimumWidth()) + space(Space::S);
    }
    return all;
  }
  void fit() {
    if (fitting_ || (width() == for_width_ && needed() == for_needed_)) return;
    fitting_ = true;
    for (const auto& step : steps_) step(false);
    for (std::size_t i = 0; i < steps_.size() && needed() > width(); ++i) steps_[i](true);
    for_width_ = width();
    for_needed_ = needed();
    fitting_ = false;
  }

  QHBoxLayout* row_;
  QWidget* left_;
  FlowLayout* flow_;
  std::vector<QPointer<QWidget>> items_;  ///< null once deleted
  std::vector<std::function<void(bool)>> steps_;
  int for_width_ = -1, for_needed_ = -1;  ///< what it was last fitted for
  bool fitting_ = false;
};

}  // namespace geryon::ui
