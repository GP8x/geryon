#pragma once

#include <QPersistentModelIndex>
#include <QPointer>
#include <QStyledItemDelegate>
#include <cstdint>

#include "geryon/ui/components.hh"

class QAbstractItemView;

namespace geryon::ui {

/// What a cell holds, so it is drawn as what it is (LookRole): plain text, code (in the code
/// font), an address, a string, a type, a count, a size with its bar, tags as chips, or a short
/// value in a chip.
enum class CellLook : std::uint8_t { Text, Code, Address, String, Type, Count, Bar, Tags, Chip };

/// What a row is, its mark before its name (KindRole): a function, a thunk, an import … and
/// whether its name is one nobody gave (FUN_…), drawn fainter (GenericRole).
struct RowKind {
  Kind kind = Kind::Label;
  bool generic = false;
};

/// What a model can tell the row design about a cell. All are optional: a cell with none of them
/// is drawn as text.
enum RowRole : int {
  KindRole = Qt::UserRole + 0x400,  ///< int, a Kind: its mark before the text
  GenericRole,                      ///< bool: the mark faint (a name nobody gave, FUN_…)
  LookRole,                         ///< int, a CellLook
  BarRole,                          ///< double, 0 to 1: a Bar cell's bar
  TagsRole,                         ///< QStringList: a Tags cell's chips
  TrailRole,                        ///< QString: faint text at the cell's right (a folder's count, a type)
  CursorRole,                       ///< bool, asked of a row's first cell: the row at the cursor's address
  MatchRole,                        ///< QList<QPoint>: the filter's matches in the text, (start, length) each
  ToneRole,                         ///< int, a Tone: a Chip cell's
  LinkRole,                         ///< bool: an Address cell that goes somewhere other than its row
  BadgeRole,                        ///< QString: a state's symbol in the corner of the kind's mark
  BadgeColorRole,                   ///< QColor: the badge's
  DepthRole,       ///< int: in a table, how deep the row nests: its cell indented, with guides
  ExpandRole,      ///< int: 0 the row holds nothing, 1 it can open, 2 it's open (a chevron)
  ChipColorsRole,  ///< QVariantList of QColor: Tags chips tinted these, not by the tone
};

/// Draws the rows of every table and tree one way. A row's kind is a mark before its name, so the
/// name stays one color; a size is a bar; tags and short values are chips; strings, types and
/// addresses look like what they are. The mouse over a row tints it (and, where asked, shows its
/// buttons), a selected row is a rounded block set in from the edges, and the row at the cursor's
/// address has an accent bar at its left. Rows are as tall as appearance.density says.
class RowDelegate : public QStyledItemDelegate {
  Q_OBJECT

 public:
  explicit RowDelegate(QAbstractItemView* view);
  ~RowDelegate() override;

  void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
  /// A cell's whole text where it's cut short, and what the row's buttons do.
  bool helpEvent(QHelpEvent* event, QAbstractItemView* view, const QStyleOptionViewItem& option, const QModelIndex& index) override;
  [[nodiscard]] QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;
  /// The width `index`'s cell needs to show whole where it is: a row's first and last cells are
  /// set in from the view's edges.
  [[nodiscard]] int whole_width(const QStyleOptionViewItem& option, const QModelIndex& index) const;
  /// The least width a cell still shows in: a bar shortened, the rest as sizeHint.
  [[nodiscard]] int least_width(const QStyleOptionViewItem& option, const QModelIndex& index) const;

  /// The row under the mouse shows two buttons at its right end: go there, and its menu.
  void set_row_buttons(bool on) { buttons_ = on; }
  /// Where a row's buttons are, in the viewport (for tests): go, then more.
  [[nodiscard]] std::pair<QRect, QRect> button_rects(const QModelIndex& index) const;
  /// Where an Address cell's text is drawn, in the viewport (for tests).
  [[nodiscard]] QRect link_rect(const QModelIndex& index) const;
  /// Where a nesting row's chevron is (DepthRole), in the viewport: a click there opens or
  /// closes it. Empty for a cell that doesn't nest.
  [[nodiscard]] QRect chevron_rect(const QModelIndex& index) const;

  /// The density changed: every view with the design lays its rows out again.
  static void density_changed();

 Q_SIGNALS:
  /// An address in a cell clicked: go there.
  void link_clicked(const QModelIndex& index);
  /// A row's buttons: go there; its menu, at a point on the screen.
  void go_clicked(const QModelIndex& index);
  void more_clicked(const QModelIndex& index, QPoint global);

 protected:
  bool editorEvent(QEvent* event, QAbstractItemModel* model, const QStyleOptionViewItem& option, const QModelIndex& index) override;
  bool eventFilter(QObject* watched, QEvent* event) override;
  /// Where a cell's text is drawn (as much of it as fits), for a delegate that draws more after it.
  [[nodiscard]] QRect text_rect(const QStyleOptionViewItem& option, const QModelIndex& index) const;

 private:
  [[nodiscard]] QStyleOptionViewItem option_for(const QModelIndex& index) const;

  QPointer<QAbstractItemView> view_;
  bool buttons_ = false;
  QPersistentModelIndex over_link_;  ///< the link under the mouse: underlined
  int mouse_y_ = -1;                 ///< where the mouse is in a table, its whole row lit; -1 when it isn't
};

/// Gives a view the row design: the delegate, rows at the density's height, the mouse tracked.
RowDelegate* use_row_design(QAbstractItemView* view);
/// The same with a delegate of the view's own (one that edits its cells, say).
RowDelegate* use_row_design(QAbstractItemView* view, RowDelegate* delegate);
/// A row's height at the density in use, for a view's font.
[[nodiscard]] int design_row_height(const QFont& font);
/// A chosen row's fill: the selection's color; in a dialog's list of choices the accent's tint.
[[nodiscard]] QColor chosen_row_fill(const QWidget* view);

}  // namespace geryon::ui
