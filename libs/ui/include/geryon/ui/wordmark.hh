#pragma once

#include <QPointF>
#include <QWidget>

#include <span>
#include <string>
#include <vector>

class QPainter;
class QVariantAnimation;

namespace geryon::ui {

/// One of the wordmark's code blocks, in the drawing's units, and its syntax color (0 to 5).
struct WordmarkBlock {
  double x, y, w;
  int color;
};

/// Which wordmark a surface shows: the lens (its blocks blurred and muted outside a lens that shows
/// them sharp and in syntax colors) on a dark surface with a blue cast and on a light one; the
/// gray plain one (every block gray) on a dark neutral one.
struct WordmarkLook {
  bool lens = true;
  bool dark = true;
};
[[nodiscard]] WordmarkLook wordmark_look(const QColor& surface);

/// How wide the wordmark is at a height.
[[nodiscard]] double wordmark_width(double height);
/// How many blocks it has (for `lit`).
[[nodiscard]] std::size_t wordmark_block_count();
/// Where block `i` is along the wordmark, from 0 at its left to 1 at its right.
[[nodiscard]] double wordmark_block_place(std::size_t i);

/// Draws the wordmark `height` high with its top-left at `origin`, over `surface`. `lit` gives,
/// per block, how far it is lit in its syntax color (0: the block color): the plain look's
/// blocks lighting as work runs.
void paint_wordmark(QPainter& p, QPointF origin, double height, const WordmarkLook& look, const QColor& surface,
                    std::span<const double> lit = {});

/// The wordmark as a widget, a height high, in the look its surface calls for. Working, it is the
/// gray plain one with its blocks lighting in turn, left to right (a program opening); still, all
/// gray, at appearance.motion = none. It moves only while shown.
class Wordmark : public QWidget {
  Q_OBJECT

 public:
  explicit Wordmark(int height, QWidget* parent = nullptr);

  void set_working(bool on);
  /// The theme color it sits on (ui.window unless said): what its look follows, and the lens's inside.
  void set_surface(std::string surface_token) {
    surface_ = std::move(surface_token);
    update();
  }
  [[nodiscard]] bool working() const { return working_; }
  /// Whether its blocks are lighting now.
  [[nodiscard]] bool moving() const;
  /// For tests: how far each block is lit now.
  [[nodiscard]] const std::vector<double>& lit() const { return lit_; }

  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;
  void showEvent(QShowEvent* event) override;
  void hideEvent(QHideEvent* event) override;

 private:
  void restart();

  int height_;
  std::string surface_ = "ui.window";
  bool working_ = false;
  QVariantAnimation* turn_ = nullptr;
  std::vector<double> lit_;
};

}  // namespace geryon::ui
