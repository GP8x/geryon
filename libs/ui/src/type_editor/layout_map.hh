#pragma once

// A type editor's layout map: a byte ruler with each member a block, bit-fields slices of
// their bytes, undefined bytes hatched; a union's members a lane each. Members are dragged to an
// offset (snapped to their alignment, never over another; Shift pushes the rest along), an edge
// dragged resizes one, and a range of undefined bytes selected takes a type typed.

#include <QString>
#include <QWidget>
#include <functional>
#include <optional>
#include <set>
#include <vector>

#include "geryon/changeset/type_session.hh"

namespace geryon::ui {

class LayoutMap : public QWidget {
  Q_OBJECT

 public:
  explicit LayoutMap(QWidget* parent = nullptr);

  struct Look {
    std::function<QColor(std::int64_t type)> color;  ///< a type's kind color
    std::function<int(std::int64_t type)> alignment;  ///< what a member snaps to
    bool hex = true;
    bool laned = false;   ///< a union: a lane a member
    bool movable = true;  ///< a structure that isn't packed
    bool resizable = true;  ///< an edge drags to resize a member
    /// What the first byte is called: a stack frame's lowest offset.
    int base = 0;
    /// Lines across the map at offsets (from its start), each with a word: a stack frame's
    /// return address and parameter offset.
    std::vector<std::pair<int, QString>> marks;
    /// Byte ranges the code reads or writes, and those where an access conflicts: a bar
    /// under the bytes.
    std::vector<std::pair<int, int>> accessed, conflicts;
  };
  void show_rows(std::vector<changeset::EditorRow> rows, int length, Look look);
  void set_selected(const std::set<int>& rows);
  /// The undefined bytes selected by dragging over them: the first row and how many bytes.
  [[nodiscard]] std::optional<std::pair<int, int>> range() const { return range_; }
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;
  /// Where a byte's cell is, in the widget (for a popup over a range).
  [[nodiscard]] QRect byte_rect(int offset) const;

 Q_SIGNALS:
  void row_clicked(int row, bool extend);
  /// A key typed over a range of undefined bytes: a type to put there.
  void type_wanted(int first_row, int bytes, const QString& typed);
  void moved(int row, int offset, bool push);
  void resized(int row, int bytes);

 protected:
  void paintEvent(QPaintEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mouseReleaseEvent(QMouseEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  /// A field's tip: its name, type, where it is and how large.
  bool event(QEvent* event) override;

 private:
  struct Hit {
    int row = -1;
    int offset = -1;
    bool edge = false;
  };
  [[nodiscard]] int per_row() const;
  [[nodiscard]] int lines() const;
  [[nodiscard]] QRectF span_rect(int line, int from, int to, int lane = 0) const;
  [[nodiscard]] Hit hit(QPoint at) const;
  [[nodiscard]] int offset_at(QPoint at) const;

  std::vector<changeset::EditorRow> rows_;
  int length_ = 0;
  Look look_;
  std::set<int> selected_;
  std::optional<std::pair<int, int>> range_;
  // A drag under way.
  enum class Drag { None, Range, Move, Resize } drag_ = Drag::None;
  int drag_row_ = -1, drag_start_ = -1, drag_now_ = -1;
  QPoint press_;
};

}  // namespace geryon::ui
