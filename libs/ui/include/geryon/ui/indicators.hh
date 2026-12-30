#pragma once

#include <QColor>
#include <QObject>
#include <QString>

#include <array>
#include <cstdint>

#include "geryon/program/provenance.hh"
#include "geryon/settings/store.hh"

class QFont;
class QPainter;

namespace geryon::ui {

/// How one provenance state shows: the channels of `indicators.<state>`.
struct Indicator {
  enum class Line : std::uint8_t { None, Dotted, Dashed, Solid, Wavy };
  enum class Glyph : std::uint8_t { None, Superscript, Inline };
  Line underline = Line::None;
  Glyph glyph = Glyph::None;
  QString symbol;  ///< the character that stands for it
  bool margin = false, overview = false, tree_badge = false, tint = false, background = false, status_count = false;
  QColor color;
};

/// The indicators as set up now, shared by every view that shows names: guesses today, and AI's
/// states through the same channels.
class Indicators : public QObject {
  Q_OBJECT

 public:
  explicit Indicators(settings::Store& store, QObject* parent = nullptr);

  /// False while they're hidden (Ctrl+Alt+I), when a guess shows its stored name.
  [[nodiscard]] bool shown() const;
  /// How `state` shows, or null if it has no indicators or they're hidden.
  [[nodiscard]] const Indicator* of(program::Provenance state) const;

  /// True if lines are marked in the code margins, which need room for it.
  [[nodiscard]] bool use_margin() const;
  /// Draws an underline across `width` from (x, y).
  static void underline(QPainter& p, const Indicator& indicator, double x, double y, double width);
  /// A faint fill in the indicator's color.
  [[nodiscard]] static QColor background(const Indicator& indicator);
  /// True if names in this state are followed by the indicator's symbol.
  [[nodiscard]] static bool has_symbol(const Indicator& indicator);
  /// Draws the symbol small in a character's cell at `x`, whose line has this `top` and `baseline`:
  /// raised, or on the line for an inline one. It has a cell because over the next character it
  /// can't be read, and that's usually a function's opening bracket.
  static void symbol(QPainter& p, const Indicator& indicator, const QFont& font, double x, double top, double baseline);

  /// How a Source column and a hover name a state.
  [[nodiscard]] static QString label(program::Provenance state);
  /// How the status bar counts a state.
  [[nodiscard]] static QString count(program::Provenance state, int names);
  /// The line a hover adds about a marked name.
  [[nodiscard]] static QString description(program::Provenance state);

 Q_SIGNALS:
  void changed();

 private:
  void read();

  settings::Store& store_;
  settings::Store::Subscription subscription_;
  std::array<Indicator, 3> states_;  // Guess, AiUnreviewed, AiReviewed
};

}  // namespace geryon::ui
