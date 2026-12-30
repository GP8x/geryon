#pragma once

#include <QColor>
#include <QFont>
#include <QString>
#include <QWidget>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "geryon/ui/indicators.hh"

namespace geryon::ui {

/// A code view's top row: where the view is (a function's name and signature, or a memory
/// block), and chips that say more about it (its callers, its size, what the AI knows of it).
/// Stays as the view scrolls. The name always has its room: chips give way to it, then the rest of
/// the signature ends in an ellipsis.
class FunctionStrip : public QWidget {
  Q_OBJECT
 public:
  /// A run of the text, in its color. The first is the name.
  struct Piece {
    QString text;
    QColor color;
    std::optional<Indicator> mark = std::nullopt;  ///< its symbol, after the text
  };
  /// What goes when there's no room for every chip: a sentence once the signature isn't whole
  /// beside it, then the details, the counts last.
  enum class Gives : std::uint8_t { Never, Count, Detail, Sentence };
  /// A chip at the right end: its text, its hover text, what a click on it asks for (none
  /// if it's negative).
  struct Chip {
    QString text, tip;
    int id = 0;
    bool ai = false;        ///< drawn in the AI's tone
    std::string icon = {};  ///< before its text, in the chip's color
    Gives gives = Gives::Never;
    friend bool operator==(const Chip&, const Chip&) = default;
  };

  explicit FunctionStrip(QWidget* parent = nullptr);
  /// What it shows: an icon in a theme color, the text, the chips.
  void set(std::string icon, std::string icon_token, std::vector<Piece> pieces, std::vector<Chip> chips = {});
  void clear();
  /// The code font the text is in.
  void set_code_font(const QFont& font);
  [[nodiscard]] int wanted_height() const;
  /// The text, and the chips shown after it (for tests).
  [[nodiscard]] QString text() const;
  /// How far the text reaches, and what of that is the name's (for tests).
  [[nodiscard]] double text_width() const;
  [[nodiscard]] double name_width() const;
  /// Where a chip is, by its id (for tests); empty if there is none, or no room for it.
  [[nodiscard]] QRect chip_rect(int id) const;

 Q_SIGNALS:
  void chip_clicked(int id);

 protected:
  void paintEvent(QPaintEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  bool event(QEvent* event) override;

 private:
  /// The chips' boxes, right to left from the right edge; none for one that gave way.
  [[nodiscard]] std::vector<QRectF> chip_boxes() const;
  [[nodiscard]] double piece_width(const Piece& piece) const;
  /// The chips' font: the interface's, as small as the code's beside it.
  [[nodiscard]] QFont chip_words() const;
  /// Where the text starts, after its icon.
  [[nodiscard]] double text_left() const;
  [[nodiscard]] int chip_at(QPointF at) const;

  std::string icon_, icon_token_;
  std::vector<Piece> pieces_;
  std::vector<Chip> chips_;
  QFont code_;
};

}  // namespace geryon::ui
