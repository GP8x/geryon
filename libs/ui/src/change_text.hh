#pragma once

// A change in a line: what was, struck through, an arrow, and what it becomes, the words that
// differ marked in each.

#include <QFont>
#include <QLabel>
#include <QRect>
#include <QString>

#include <utility>
#include <vector>

class QColor;
class QFontMetrics;
class QPainter;

namespace geryon::ui {

/// One side as it's shown: its words, cut where there isn't room, and where in them it differs
/// from the other (from, length); nowhere where they share no word.
struct ChangeSide {
  QString text;
  std::vector<std::pair<qsizetype, qsizetype>> marks = {};
  bool operator==(const ChangeSide&) const = default;
};
struct FittedChange {
  ChangeSide was, becomes;
};

/// Both sides in `room` px between them, whole where they fit. Else the start they share goes
/// first, as much of it as it takes ("…int flags)" and "…uint flags)"), then the longer's end.
[[nodiscard]] FittedChange fit_change(const QString& was, const QString& becomes, const QFontMetrics& fm, int room);

/// A type as C writes it before a name: "uint size", "char *text".
[[nodiscard]] QString typed_name(const QString& type, const QString& name);

/// How wide the whole of it is.
[[nodiscard]] int change_width(const QString& was, const QString& becomes, const QFont& code);
/// Drawn in `at` from its left, in its middle: what was in `quiet`, what it becomes in `ink`. One
/// that only goes has no arrow.
void paint_change(QPainter& p, const QRect& at, const QString& was, const QString& becomes, const QFont& code, const QColor& ink, const QColor& quiet);

/// One in a row of widgets, as wide as the whole of it where there's room; where there isn't, the
/// whole is in its tooltip. Its text is what it becomes.
class ChangeLabel final : public QLabel {
 public:
  ChangeLabel(const QString& was, const QString& becomes, const QFont& code, QWidget* parent);
  [[nodiscard]] const QString& was() const { return was_; }
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;

 private:
  QString was_;
};

}  // namespace geryon::ui
