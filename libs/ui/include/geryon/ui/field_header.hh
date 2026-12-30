#pragma once

#include <QWidget>

#include <functional>

#include "geryon/listing/format.hh"
#include "geryon/settings/store.hh"

class QTabBar;
class QToolButton;

namespace geryon::ui {

class ItemMenu;
class LayoutManager;
class ListingView;

/// The field header (Ghidra's): a strip above the listing with a tab for each format,
/// following the cursor, and that format's fields in boxes that line up with the listing's
/// columns. Fields are dragged to move, their right edges to resize; the context menu adds,
/// removes, enables and disables them. Edits go to the layout in use.
class FieldHeader : public QWidget {
  Q_OBJECT

 public:
  FieldHeader(ListingView& view, LayoutManager& layouts, settings::Store& store);
  ~FieldHeader() override;

  /// Reads the listing's formats again.
  void reload();
  /// Shows the format at the cursor and marks the field there, unless a drag is under way.
  void follow(listing::Formats::Model model, int row, int column);
  [[nodiscard]] listing::Formats::Model model() const;
  /// How tall it wants to be: as tall as its tallest format, so the listing keeps its place
  /// while the tab follows the cursor.
  [[nodiscard]] int wanted_height() const;
  [[nodiscard]] QSize sizeHint() const override { return {100, wanted_height()}; }

  /// What's at a point: a row (or -1), a field in it (or -1), and whether it's on the field's
  /// right edge, which resizes it.
  struct Place {
    int row = -1, column = -1;
    bool edge = false;
  };
  [[nodiscard]] Place place_at(QPoint at) const;
  /// A field's box.
  [[nodiscard]] QRectF box(int row, int column) const;
  /// Makes a change to the formats and keeps it in the layout in use.
  void edit(const std::function<void(listing::Formats&)>& change);
  /// The context menu's entries for a place, and the layouts' (also behind the layout button).
  void fill_menu(ItemMenu& menu, Place at);
  void fill_layouts(ItemMenu& menu);
  /// The layouts as a quick pick, the one chosen put in use.
  void choose_layout();
  /// The same without a header: the listing's layouts as a quick pick over `over`.
  static void choose_layout(QWidget* over, LayoutManager& layouts);

 protected:
  void paintEvent(QPaintEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mouseReleaseEvent(QMouseEvent* event) override;
  void contextMenuEvent(QContextMenuEvent* event) override;
  bool event(QEvent* event) override;

 private:
  enum class Drag { None, Pending, Move, Resize };
  void read_formats();
  [[nodiscard]] int row_height() const;
  [[nodiscard]] int rows_top() const;
  [[nodiscard]] QColor token(std::string_view name, QPalette::ColorRole fallback) const;
  /// Where a dragged field would land: a row, and its column once it has left its place.
  [[nodiscard]] std::pair<int, int> drop_at(QPoint at) const;
  /// Keeps the outcome of a drag, if it changed anything.
  void commit(const listing::Formats& after);
  /// A layout's file couldn't be written, read or removed: a toast saying what, with the raw
  /// message, offering the layouts folder (or, `again`, another file to import).
  void show_failure(const QString& what, const Error& error, bool again = false);
  void open_layouts_folder();
  void save_layout_as();
  void import_layout();
  void delete_layout();
  void place_controls();

  ListingView& view_;
  LayoutManager& layouts_;
  settings::Store& store_;
  QTabBar* tabs_ = nullptr;
  QToolButton* layout_button_ = nullptr;
  listing::Formats formats_;  ///< as shown: with a resize under way, ahead of the layout
  int mark_row_ = -1, mark_column_ = -1;  ///< the cursor's field
  Drag drag_ = Drag::None;
  int drag_row_ = 0, drag_column_ = 0;
  QPoint drag_start_, drag_at_;
  int drag_width_ = 0;
  listing::Formats before_drag_;
};

}  // namespace geryon::ui
