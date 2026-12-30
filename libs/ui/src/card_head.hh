#pragma once

#include <QLayout>
#include <QStyle>
#include <QWidget>

#include <algorithm>
#include <vector>

#include "geryon/ui/components.hh"

namespace geryon::ui {

/// A card's head: its mark, its title, then its buttons. On one row while the whole title fits
/// beside them; narrower, they go under it, at the right, on as many rows as they need: none is
/// ever out of reach.
class CardHeadLayout final : public QLayout {
 public:
  explicit CardHeadLayout(QWidget* parent) : QLayout(parent) {}
  ~CardHeadLayout() override { qDeleteAll(items_); }
  CardHeadLayout(const CardHeadLayout&) = delete;
  CardHeadLayout& operator=(const CardHeadLayout&) = delete;

  void addItem(QLayoutItem* item) override { items_.append(item); }
  [[nodiscard]] int count() const override { return static_cast<int>(items_.size()); }
  [[nodiscard]] QLayoutItem* itemAt(int index) const override { return items_.value(index); }
  QLayoutItem* takeAt(int index) override { return index >= 0 && index < items_.size() ? items_.takeAt(index) : nullptr; }
  [[nodiscard]] Qt::Orientations expandingDirections() const override { return {}; }
  [[nodiscard]] bool hasHeightForWidth() const override { return true; }
  [[nodiscard]] int heightForWidth(int width) const override { return arrange(QRect(0, 0, width, 0), false); }
  void setGeometry(const QRect& rect) override {
    QLayout::setGeometry(rect);
    (void)arrange(rect, true);
  }
  /// All of it on one row.
  [[nodiscard]] QSize sizeHint() const override {
    QSize all(0, 0);
    for (const QLayoutItem* item : items_) {
      const QSize s = item->sizeHint();
      all = {all.width() + (all.width() > 0 ? spacing() : 0) + s.width(), std::max(all.height(), s.height())};
    }
    return all.grownBy(contentsMargins());
  }
  /// Its widest button alone on a row.
  [[nodiscard]] QSize minimumSize() const override {
    QSize least(0, 0);
    for (qsizetype i = 0; i < items_.size(); ++i) least = least.expandedTo(i == kTitle ? items_[i]->minimumSize() : items_[i]->sizeHint());
    return least.grownBy(contentsMargins());
  }

 private:
  static constexpr qsizetype kMark = 0, kTitle = 1, kButtons = 2;

  /// Places them in `all`, or only measures without `apply`: the height they take.
  int arrange(const QRect& all, bool apply) const {
    if (items_.size() < kButtons) return 0;
    const QMargins around = contentsMargins();
    const QRect in(all.x() + around.left(), all.y() + around.top(), std::max(0, all.width() - around.left() - around.right()), 0);
    const int gap = spacing();
    const auto place = [&](QLayoutItem* item, int x, int y, QSize size, int tall) {
      if (!apply) return;
      const Qt::LayoutDirection direction = parentWidget() != nullptr ? parentWidget()->layoutDirection() : Qt::LeftToRight;
      item->setGeometry(QStyle::visualRect(direction, in, QRect(QPoint(x, y + (tall - size.height()) / 2), size)));
    };
    const QSize mark = items_[kMark]->sizeHint(), title = items_[kTitle]->sizeHint();
    int buttons = 0, tall = 0;
    for (qsizetype i = kButtons; i < items_.size(); ++i) {
      buttons += gap + items_[i]->sizeHint().width();
      tall = std::max(tall, items_[i]->sizeHint().height());
    }
    const int words = in.x() + mark.width() + gap;
    const bool beside = mark.width() + gap + title.width() + buttons <= in.width();
    const int first = std::max({mark.height(), title.height(), beside ? tall : 0});
    place(items_[kMark], in.x(), in.y(), mark, first);
    place(items_[kTitle], words, in.y(), {std::max(0, in.x() + in.width() - (beside ? buttons : 0) - words), title.height()}, first);
    int y = in.y() + first;
    // A row of buttons ends at the right.
    std::vector<QLayoutItem*> row;
    int wide = 0;
    const auto put = [&](int top) {
      int x = in.x() + in.width() - wide;
      for (QLayoutItem* item : row) {
        place(item, x, top, item->sizeHint(), beside ? first : tall);
        x += item->sizeHint().width() + gap;
      }
      row.clear();
      wide = 0;
    };
    for (qsizetype i = kButtons; i < items_.size(); ++i) {
      const int w = items_[i]->sizeHint().width();
      if (!row.empty() && wide + gap + w > in.width()) {
        y += metrics::bar_margin;
        put(y);
        y += tall;
      }
      wide += (row.empty() ? 0 : gap) + w;
      row.push_back(items_[i]);
    }
    if (!row.empty() && beside) {
      put(in.y());
    } else if (!row.empty()) {
      y += metrics::bar_margin;
      put(y);
      y += tall;
    }
    return y - all.y() + around.bottom();
  }

  QList<QLayoutItem*> items_;
};

}  // namespace geryon::ui
