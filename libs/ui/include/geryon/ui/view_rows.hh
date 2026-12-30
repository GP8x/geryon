#pragma once

// What a code view shows over its lines of text, without changing the text: runs of lines hidden,
// each leaving one row that says what's there or nothing, and zones of whole rows between lines,
// each holding a widget the view places and moves as it scrolls, or a painting. The listing keeps
// one for each code unit's rows, the decompiler one for its C.

#include <QPointer>
#include <QString>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <vector>

class QPainter;
class QRectF;

namespace geryon::ui {

/// Whole rows between two lines.
struct Zone {
  /// How many rows; 0: as many as the widget's size hint needs.
  int rows = 0;
  /// Placed in the zone and moved with it; the view takes it, and deletes it with the zone.
  QPointer<QWidget> widget;
  /// Or drawn in the zone's rectangle.
  std::function<void(QPainter&, const QRectF&)> paint;
};

/// How many rows of `line_height` a zone takes: its own count, else what its widget needs (the
/// most of its size hint, minimum size hint and minimum height), at least 1.
[[nodiscard]] int zone_rows(const Zone& zone, double line_height);

/// One row as a view shows it.
struct ViewRow {
  enum class Kind : std::uint8_t { Line, Summary, Zone };
  Kind kind = Kind::Line;
  int line = 0;  ///< a line's own; a summary's first hidden line; the line a zone follows (-1: above all)
  int id = 0;    ///< a summary's run, a zone's
  int part = 0;  ///< which of a zone's rows
};

class ViewRows {
 public:
  struct Run {
    int first = 0, last = 0;
    QString summary;  ///< the row it leaves; empty: none
  };
  struct Placed {
    int after = -1;
    Zone zone;
  };

  /// Hides lines first to last as run `id`. Runs may nest or overlap: what any of them hides is
  /// hidden, and each stretch hidden leaves the row of the run that starts it (the longest there).
  void hide(int id, int first, int last, QString summary = {});
  /// Shows a run's lines again (those another run hides stay hidden); false if there's no such run.
  bool show(int id);
  /// Zone `id` after line `after` (-1: above the first). A zone after a hidden line comes after
  /// what its run leaves. Zones after one line come in the order they were added.
  void add_zone(int id, int after, Zone zone);
  /// Takes zone `id` out, its widget with it (the caller deletes it); false if there's none.
  bool remove_zone(int id, QPointer<QWidget>* widget = nullptr);
  /// The text's lines have moved: `first` says where a run that began at a line begins now, `last`
  /// where one that ended there ends, which a zone after that line follows too.
  void move_lines(const std::function<int(int)>& first, const std::function<int(int)>& last);
  /// Sets a zone's height in rows; false if there's none.
  bool set_zone_rows(int id, int rows);

  [[nodiscard]] bool empty() const { return runs_.empty() && zones_.empty(); }
  [[nodiscard]] const std::map<int, Run>& runs() const { return runs_; }
  [[nodiscard]] const std::map<int, Placed>& zones() const { return zones_; }
  [[nodiscard]] const Zone* zone(int id) const;
  /// The runs hiding `line`, outermost first.
  [[nodiscard]] std::vector<int> hiding(int line) const;

  /// The rows of a text of `lines` lines, top to bottom; a zone of 0 rows takes `rows_of`'s count
  /// for its widget (at least 1).
  [[nodiscard]] std::vector<ViewRow> rows(int lines, const std::function<int(const Zone&)>& rows_of = {}) const;

 private:
  std::map<int, Run> runs_;
  std::map<int, Placed> zones_;
  std::vector<int> order_;  ///< zone ids in the order added
};

/// A view's rows worked out: the rows, and each line's row (a hidden line's: the row its run
/// leaves, or the next row after it).
struct RowIndex {
  std::vector<ViewRow> rows;
  std::vector<int> row_of_line;
  std::vector<bool> hidden;

  void build(std::vector<ViewRow> shown, int lines);
  [[nodiscard]] int row_of(int line) const;
  [[nodiscard]] bool is_hidden(int line) const { return line >= 0 && line < static_cast<int>(hidden.size()) && hidden[static_cast<std::size_t>(line)]; }
  [[nodiscard]] int size() const { return static_cast<int>(rows.size()); }
};

}  // namespace geryon::ui
