#pragma once

// What a line of an answer draws as a box of its own: inline code, and chips that name something
// in the program (their kind's mark and color).

#include <QObject>
#include <QTextFormat>
#include <QTextObjectInterface>

namespace geryon::ui::answer_detail {

class InlineObjects : public QObject, public QTextObjectInterface {
  Q_OBJECT
  Q_INTERFACES(QTextObjectInterface)

 public:
  static constexpr int kCode = QTextFormat::UserObject + 1;
  static constexpr int kChip = QTextFormat::UserObject + 2;
  static constexpr int kText = QTextFormat::UserProperty + 1;  ///< what it says
  static constexpr int kFont = QTextFormat::UserProperty + 2;  ///< in which font
  static constexpr int kEntity = QTextFormat::UserProperty + 3;  ///< a chip's: what it names (answer::Entity)

  using QObject::QObject;
  QSizeF intrinsicSize(QTextDocument* document, int position, const QTextFormat& format) override;
  void drawObject(QPainter* painter, const QRectF& rect, QTextDocument* document, int position, const QTextFormat& format) override;
};

}  // namespace geryon::ui::answer_detail
