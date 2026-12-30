#pragma once

// A name of the program's as a chip, the same in an answer's words, a run's steps, a message and
// a thread's row: its kind's mark and color round its words in the code font.

#include <QFont>
#include <QRectF>
#include <QSizeF>
#include <QString>
#include <QWidget>

#include <string_view>

#include "geryon/ui/answer_blocks.hh"

class QPainter;

namespace geryon::ui {

/// What a chip is drawn with: its color, its mark ("" for none), and its words struck out where
/// they're a name that goes.
struct NameLook {
  std::string_view token;
  std::string_view icon = {};
  bool struck = false;
  bool operator==(const NameLook&) const = default;
};

/// The look of what it names: a function's, a label's, a type's …
[[nodiscard]] NameLook name_look(answer::Entity kind);

/// The font a chip in words of `text` has: the code font, a little smaller than they are.
[[nodiscard]] QFont name_chip_font(const QFont& code, const QFont& text);

[[nodiscard]] QSizeF name_chip_size(const QString& text, const NameLook& look, const QFont& font);

/// Drawn in `box`, its words' baseline at `baseline`; by itself, in the middle.
void paint_name_chip(QPainter& p, const QRectF& box, const QString& text, const NameLook& look, const QFont& font, double baseline = -1);

/// One in a row of widgets. Where there isn't room for it, it's cut in its middle, the whole in
/// its tooltip.
class NameChip final : public QWidget {
 public:
  NameChip(const QString& text, const NameLook& look, const QFont& code, QWidget* parent);
  [[nodiscard]] const QString& text() const { return text_; }
  [[nodiscard]] const NameLook& look() const { return look_; }
  /// What its tooltip says besides.
  void set_about(const QString& about);
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;

 private:
  [[nodiscard]] QString shown() const;
  QString text_;
  NameLook look_;
  QString about_;
};

}  // namespace geryon::ui
