#pragma once

#include <QColor>
#include <QFont>
#include <QFontMetricsF>
#include <QRectF>
#include <QString>

#include <deque>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include "geryon/listing/layout.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/text.hh"
#include "geryon/program/provenance.hh"
#include "geryon/ui/view_rows.hh"

class QPainter;

namespace geryon::ui {

class Indicators;

/// A CodeBrowser character's width in Ghidra pixels, the unit of field widths and positions.
inline constexpr double kGhidraCharWidth = listing::kGhidraCharWidth;

/// A line of a laid-out field: its runs, and what kind of line it is (a plate's border …).
struct RowLine {
  std::vector<const listing::Run*> runs;
  listing::Element::Role role = listing::Element::Role::Text;
  double room = 0;    ///< how wide it may be drawn: its field's width, or more over what's empty beside it (give_room)
  double before = 0;  ///< an address: how far left of its column it may start
};

/// A field placed for drawing: where it goes, and its lines.
struct RowField {
  int field = 0;  ///< index into the layout's fields
  double x = 0, width = 0;
  double column = 0;  ///< where its column starts: x, but for a comment moved in to show
  int top = 0;        ///< first line, within the layout
  std::vector<RowLine> lines;
  bool clipped = false;  ///< some of its text doesn't show
  bool more = false;     ///< it has more lines than the most it shows
  /// The pieces word wrapping cut runs into, which its lines point at (shared: a copy's lines
  /// point here too).
  std::shared_ptr<std::deque<listing::Run>> pieces;
};

/// A code unit's layout and where its fields go.
struct LaidRow {
  listing::Layout layout;
  std::vector<RowField> placed;
  int lines = 1;
  program::Provenance mark = program::Provenance::Default;  ///< the strongest of its names
  /// What the listing view shows over the rows, when it hides some or adds zones (else empty):
  /// then `placed` and `lines` are the rows as shown, and these the rows as laid out.
  RowIndex view;
  std::vector<RowField> all_placed;
  int all_lines = 0;
  /// A function's entry, shown with a title row where its signature is: the row as shown (-1:
  /// none), where its icon goes, and what its variables fold says ("2 locals"; empty: none).
  int title_row = -1;
  double title_icon_x = 0;
  QString fold;
  bool folded = false;
  int variables_first = -1, variables_last = -1;  ///< the variables' rows, as laid out
  int label_first = -1, label_last = -1;  ///< the label rows the title stands for, as laid out (-1: none)
};

/// The runs a highlight follows: names and values, not punctuation or comments.
[[nodiscard]] bool highlightable(listing::Style s);

/// Lays out and draws listing rows, in one font: the listing's, a graph's blocks' and a hover's.
/// The listing's own marks (find matches, highlights, provenance indicators) come
/// in with each field drawn.
class RowPainter {
 public:
  /// The font, and the Ghidra-pixel scale and margin the listing derives from it.
  void set_font(const QFont& font, double scale, double margin, double line_height);
  /// The listing's: scale from the font's digit width, margin a digit, a line's spacing.
  void set_font(const QFont& font);
  [[nodiscard]] const QFont& font() const { return font_; }
  [[nodiscard]] const QFontMetricsF& metrics() const { return *metrics_; }
  [[nodiscard]] double line_height() const { return line_height_; }
  [[nodiscard]] double scale() const { return scale_; }
  [[nodiscard]] double margin() const { return margin_; }

  /// Each field's elements onto lines; a row as tall as its tallest field.
  void place(LaidRow& l) const;
  /// Lets text run on over what's empty beside it: each line up to a character short of the next
  /// text on its row, the last on a row up to `edge` (from the rows' left; none: as far as it
  /// goes). Fields `drawn` says no of take no room.
  void give_room(LaidRow& l, double edge = std::numeric_limits<double>::infinity(), const std::function<bool(const listing::Field&)>& drawn = {}) const;
  /// How wide a line's text is, the spaces at its end not counted.
  [[nodiscard]] double line_width(const RowLine& line) const;

  struct Marks {
    const Indicators* indicators = nullptr;
    /// Spans of a line's text to mark as found, or nothing.
    std::function<std::vector<std::pair<qsizetype, qsizetype>>(const QString&)> find;
    const std::vector<QString>* pins = nullptr;
    QString highlight;
    /// A register's scope: the highlight only in instructions' operands and p-code there,
    /// colored as they set or use it.
    const listing::ListingModel::RegisterScope* scope = nullptr;
    /// Where the text of each of the layout's rows has to end, from the rows' left; none: anywhere.
    const std::vector<double>* ends = nullptr;
    /// What's under the text where it isn't the page (its row selected), on `ground_line` alone
    /// (the current line) or on all the field's lines (-1): its colors are kept readable there.
    QColor ground;
    int ground_line = -1;
    /// The field's line whose first match is the one the find bar went to, or -1.
    int current_match = -1;
  };
  /// Draws a placed field, its row's left edge at `x0_origin` and its top at `y0`.
  void paint_field(QPainter& p, const LaidRow& l, const RowField& f, double x0_origin, double y0, const Marks& marks) const;
  /// Where line `k` of a field's text starts, from the row's left.
  [[nodiscard]] double text_left(const LaidRow& l, const RowField& f, std::size_t k) const;
  /// An address as its column has the room for it: whole, else its digits after an ellipsis (what
  /// it's an offset into is the same all around it), else as many of them as fit.
  [[nodiscard]] QString address_text(const RowField& f, const RowLine& line) const;

  [[nodiscard]] static QString line_text(const RowLine& line, bool with_symbols = false);
  [[nodiscard]] QColor color(listing::Style s) const;
  /// Colors other than the theme's (an export's print colors); empty: the theme's.
  void set_colors(std::function<QColor(listing::Style)> colors) { colors_ = std::move(colors); }
  /// An instruction's bytes on one line, cut between bytes with an ellipsis where the column
  /// ends (a view's), rather than wrapped onto more (Ghidra's, which an export keeps).
  void set_bytes_on_one_line(bool on) { bytes_on_one_line_ = on; }

 private:
  /// Where a field's open/close box is, from its row's top left.
  [[nodiscard]] QRectF widget_box(const listing::Field& f) const;

  QFont font_;
  std::optional<QFontMetricsF> metrics_;
  double scale_ = 1, margin_ = 8, line_height_ = 16;
  double mark_height_ = 16;  ///< as tall as what's beside a line's letters gets
  std::function<QColor(listing::Style)> colors_;
  bool bytes_on_one_line_ = false;
};

}  // namespace geryon::ui
