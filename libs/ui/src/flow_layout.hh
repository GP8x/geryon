#pragma once

#include <QLayout>
#include <QStyle>
#include <QWidget>

#include <algorithm>
#include <memory>
#include <vector>

#include "geryon/ui/components.hh"

namespace geryon::ui {

/// Lays its items out left to right within its margins, a new row where the next one doesn't fit,
/// each row's items centered on it; as tall as that takes for the width it's given. Aligned right,
/// each row ends at the right edge; justified, the last item does.
class FlowLayout final : public QLayout {
 public:
  explicit FlowLayout(QWidget* parent) : QLayout(parent) { setContentsMargins(0, 0, 0, 0); }
  ~FlowLayout() override { qDeleteAll(items_); }
  FlowLayout(const FlowLayout&) = delete;
  FlowLayout& operator=(const FlowLayout&) = delete;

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
    int width = 0;
    int height = 0;
    for (const QLayoutItem* item : items_) {
      if (item->isEmpty()) continue;
      const QSize s = item->sizeHint();
      width += (width > 0 ? space(Space::S) : 0) + s.width();
      height = std::max(height, s.height());
    }
    return QSize(width, height).grownBy(contentsMargins());
  }
  /// The widest item alone on its row.
  [[nodiscard]] QSize minimumSize() const override {
    QSize least(0, 0);
    for (const QLayoutItem* item : items_) {
      if (!item->isEmpty()) least = least.expandedTo(item->minimumSize());
    }
    return least.grownBy(contentsMargins());
  }

 private:
  /// As large as it asks to be, but no wider than a row where it can be narrower.
  static QSize size_in(const QLayoutItem* item, int width) {
    const QSize s = item->sizeHint();
    return {std::min(s.width(), std::max(width, item->minimumSize().width())), s.height()};
  }
  /// Places the items in `all`, or only measures without `apply`: the height they take.
  int arrange(const QRect& all, bool apply) const {
    const int gap = space(Space::S);
    const QMargins around = contentsMargins();
    const QRect rect(all.x() + around.left(), all.y() + around.top(), std::max(0, all.width() - around.left() - around.right()), 0);
    int y = rect.y();
    std::vector<QLayoutItem*> row;
    int row_width = 0;
    int row_height = 0;
    const auto flush = [&] {
      int x = rect.x() + (alignment().testFlag(Qt::AlignRight) ? std::max(0, rect.width() - row_width) : 0);
      for (QLayoutItem* item : row) {
        const QSize s = size_in(item, rect.width());
        if (alignment().testFlag(Qt::AlignJustify) && item == items_.back()) x = std::max(x, rect.x() + rect.width() - s.width());
        if (apply) item->setGeometry(QRect(QPoint(x, y + (row_height - s.height()) / 2), s));
        x += s.width() + gap;
      }
      if (!row.empty()) y += row_height + gap;
      row.clear();
      row_width = 0;
      row_height = 0;
    };
    for (QLayoutItem* item : items_) {
      if (item->isEmpty()) continue;
      const QSize s = size_in(item, rect.width());
      if (!row.empty() && row_width + gap + s.width() > rect.width()) flush();
      row_width += (row.empty() ? 0 : gap) + s.width();
      row_height = std::max(row_height, s.height());
      row.push_back(item);
    }
    const bool any = !row.empty() || y > rect.y();
    flush();
    return (any ? y - gap - rect.y() : 0) + around.top() + around.bottom();
  }

  QList<QLayoutItem*> items_;
};

}  // namespace geryon::ui
