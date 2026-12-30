#pragma once

#include <QEvent>
#include <QLabel>
#include <QPainter>
#include <QResizeEvent>
#include <QStyle>
#include <QWidget>

#include <algorithm>
#include <vector>

namespace geryon::ui {

/// One line of words, as wide as they are where there's room; where there isn't it gives way, cut
/// with "…", and has the whole in its tooltip. A plain label never goes below its words, and
/// what it's in no narrower than that.
class GivingLabel final : public QLabel {
 public:
  /// `least`: the characters it keeps room for, however little there is.
  GivingLabel(const QString& text, Qt::TextElideMode cut, QWidget* parent, int least = 4) : QLabel(text, parent), cut_(cut), least_(least) {
    setTextFormat(Qt::PlainText);
    setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Preferred);
  }
  [[nodiscard]] QSize minimumSizeHint() const override {
    const QSize whole = QLabel::minimumSizeHint();
    return {std::min(whole.width(), fontMetrics().averageCharWidth() * least_), whole.height()};
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    const QString shown = fontMetrics().horizontalAdvance(text()) <= contentsRect().width() ? text() : fontMetrics().elidedText(text(), cut_, contentsRect().width());
    setToolTip(shown == text() ? QString() : text());
    p.setPen(palette().color(foregroundRole()));
    p.drawText(contentsRect(), static_cast<int>(alignment() | Qt::AlignVCenter), shown);
  }

 private:
  Qt::TextElideMode cut_;
  int least_;
};

/// Words and chips in a row. Where there isn't room a layout takes evenly from each, so the short
/// ones go first; here it's the last (a sentence, cut at its end), the longest (two names), or the
/// words, where that keeps the chips whole: where it can't, the longest of the chips.
class GivingRow final : public QWidget {
 public:
  enum class Cut { Last, Longest, Words };
  GivingRow(int gap, Cut cut, QWidget* parent) : QWidget(parent), gap_(gap), cut_(cut) { setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Preferred); }
  void add(QWidget* w) {
    w->setParent(this);
    parts_.push_back(w);
    updateGeometry();
    place();
  }
  void clear() {
    for (QWidget* w : parts_) delete w;
    parts_.clear();
    updateGeometry();
  }
  [[nodiscard]] QSize sizeHint() const override { return sum(&QWidget::sizeHint); }
  [[nodiscard]] QSize minimumSizeHint() const override { return sum(&QWidget::minimumSizeHint); }

 protected:
  bool event(QEvent* event) override {
    if (event->type() == QEvent::LayoutRequest) {  // one of them changed its size
      updateGeometry();
      place();
    }
    return QWidget::event(event);
  }
  void resizeEvent(QResizeEvent* event) override {
    QWidget::resizeEvent(event);
    place();
  }

 private:
  template <typename Hint>
  [[nodiscard]] QSize sum(Hint hint) const {
    QSize all(parts_.empty() ? 0 : gap_ * (static_cast<int>(parts_.size()) - 1), 0);
    for (const QWidget* w : parts_) {
      const QSize s = (w->*hint)();
      all = {all.width() + s.width(), std::max(all.height(), s.height())};
    }
    return all;
  }
  void place() {
    std::vector<int> widths;
    for (const QWidget* w : parts_) widths.push_back(w->sizeHint().width());
    const int over = sizeHint().width() - width();
    if (over > 0 && cut_ == Cut::Last) cut_last(widths, over);
    if (over > 0 && cut_ == Cut::Longest) cut_longest(widths);
    if (over > 0 && cut_ == Cut::Words) {
      int words = 0;
      for (std::size_t i = 0; i < parts_.size(); ++i) words += is_words(i) ? widths[i] - parts_[i]->minimumSizeHint().width() : 0;
      if (words < over) cut_longest(widths, true);
      cut_last(widths, sum_of(widths) - width(), true);
      // Still too much: the words go, the last first, and leave the chips their room.
      for (std::size_t i = parts_.size(); i-- > 0 && sum_of(widths) > width();) {
        if (!is_words(i)) continue;
        for (std::size_t k = 0; k < parts_.size(); ++k) {
          if (!is_words(k)) widths[k] = parts_[k]->sizeHint().width();
        }
        widths[i] = 0;
        cut_longest(widths, true);
      }
      if (sum_of(widths) > width()) cut_longest(widths, true, false);
    }
    int x = 0;
    for (std::size_t i = 0; i < parts_.size(); ++i) {
      const int h = std::min(parts_[i]->sizeHint().height(), height());
      parts_[i]->setGeometry(QStyle::visualRect(layoutDirection(), rect(), QRect(x, (height() - h) / 2, widths[i], h)));
      if (widths[i] > 0) x += widths[i] + gap_;
    }
  }

  [[nodiscard]] bool is_words(std::size_t i) const { return qobject_cast<QLabel*>(parts_[i]) != nullptr; }
  [[nodiscard]] int sum_of(const std::vector<int>& widths) const {
    int all = 0;
    for (const int w : widths) all += w > 0 ? (all > 0 ? gap_ : 0) + w : 0;
    return all;
  }
  /// `words_only` leaves the chips as they are.
  void cut_last(std::vector<int>& widths, int over, bool words_only = false) const {
    for (std::size_t i = parts_.size(); i-- > 0 && over > 0;) {
      if (words_only && !is_words(i)) continue;
      const int given = std::clamp(widths[i] - parts_[i]->minimumSizeHint().width(), 0, over);
      widths[i] -= given;
      over -= given;
    }
  }
  /// From the shortest up, each what it needs or an even share of what's left; `chips_only`
  /// leaves the words as they are, `least` keeps the room each asks for at least.
  void cut_longest(std::vector<int>& widths, bool chips_only = false, bool least = true) const {
    std::vector<std::size_t> order;
    int left = width() - gap_ * std::max(0, static_cast<int>(std::ranges::count_if(widths, [](int w) { return w > 0; })) - 1);
    for (std::size_t i = 0; i < parts_.size(); ++i) {
      if (chips_only && is_words(i)) {
        left -= widths[i];
      } else {
        order.push_back(i);
      }
    }
    std::ranges::stable_sort(order, {}, [&](std::size_t i) { return widths[i]; });
    for (std::size_t k = 0; k < order.size(); ++k) {
      const std::size_t i = order[k];
      widths[i] = std::min(widths[i], std::max(left / static_cast<int>(order.size() - k), least ? parts_[i]->minimumSizeHint().width() : 0));
      left -= widths[i];
    }
  }

  int gap_;
  Cut cut_;
  std::vector<QWidget*> parts_;
};

}  // namespace geryon::ui
