#pragma once

#include <QIcon>
#include <QPointer>
#include <QStringList>
#include <QStyledItemDelegate>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

class QComboBox;
class QKeyEvent;
class QLineEdit;
class QListView;

namespace geryon::program {
class DataTypeManager;
}

namespace geryon::ui {

enum class Kind : std::uint8_t;  // components.hh

/// A row of whatever drops down to choose from: a menu, a combo box's list, a field's
/// completions, a quick pick. A column at its left for one mark (an icon, a kind's letter or a
/// tick, never two), the words, and at its right what tells it apart or its keys.
struct DropRow {
  QString text;
  QString quiet;             ///< dim at the right end, never cut ("4 bytes", a count)
  QString note;              ///< dim after the words (a pick's description), cut where the room ends
  QString chip;              ///< in a frame at the right
  QStringList caps;          ///< its keys, at the right
  QIcon icon;
  std::optional<Kind> kind;  ///< a kind's mark in the icon's place
  bool tick = false;         ///< a tick in the icon's place: it's on, or the one chosen now
  bool column = true;        ///< the marks' column is kept, with a mark in it or not
  bool opens = false;        ///< a chevron at the right: it opens a menu
  bool code = false;         ///< the words in the code font
  bool path = false;         ///< cut in the middle, not at the end: a path's end tells it apart
  bool enabled = true;
  bool lit = false;          ///< the row you're on
  bool dim = false;
  QString typed;             ///< marked where the words hold it
};

/// A row's height, and how wide it has to be to say all it says.
[[nodiscard]] int drop_row_height(const QFont& font);
[[nodiscard]] int drop_row_width(const DropRow& row, const QFont& font);
/// Draws a row in `box`. `note_at` is where the note starts from the words' start, for rows whose
/// notes stand in one column; 0 is right after the words.
void paint_drop_row(QPainter& p, const QRectF& box, const DropRow& row, const QFont& font, const QWidget* on, int note_at = 0);
/// The line between two groups of rows, across the middle of `box`.
void paint_drop_rule(QPainter& p, const QRectF& box, const QWidget* on);
/// The room between a card's edge and its rows, its border in.
[[nodiscard]] int drop_card_inset();

/// Draws a list's rows as DropRows: the one an index holds under RowRole, else its text and icon.
class DropRows : public QStyledItemDelegate {
  Q_OBJECT
 public:
  static constexpr int RowRole = Qt::UserRole + 100;
  using QStyledItemDelegate::QStyledItemDelegate;
  /// Where the rows' notes start, from their words: one column. 0: each after its own words.
  void set_note_at(int px) { note_at_ = px; }
  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
  [[nodiscard]] QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;

 protected:
  [[nodiscard]] virtual DropRow row_of(const QModelIndex& index) const;

 private:
  int note_at_ = 0;
};

/// Menus and combo boxes' lists float: each a rounded card with an edge and a soft shadow, where
/// it was asked to be with the card, not the shadow's room, at that point; a submenu against its
/// menu, its first row level with the row that opens it. Every menu draws its rows as DropRows,
/// a text field's own too. Once per application, on the application's events.
void install_drop_cards();

/// Opens a menu over `by` (one of the status bar's items), its card's foot against it.
void open_over(QMenu& menu, const QWidget& by);

/// The card that drops down from a field, or from the cursor in one: rows to choose from. The
/// field keeps the keyboard, and hands over the keys that are the list's (take_key).
class DropList : public QWidget {
  Q_OBJECT
 public:
  explicit DropList(QWidget* owner);

  void set_rows(std::vector<DropRow> rows);
  [[nodiscard]] const std::vector<DropRow>& rows() const;
  [[nodiscard]] QListView* view() const { return view_; }
  /// Under `at` (global), or over it where there's no room below; as wide as its rows need, and
  /// at least `least`. Showing already, it's placed again.
  void open(const QRect& at, int least = 0);
  /// The same, with the start of its rows' words at `at`'s left: under a word being typed.
  void open_at_word(const QRect& at);
  /// The row that's lit; -1 for none.
  [[nodiscard]] int current() const;
  void set_current(int row);
  /// A key pressed in the field while the list shows: the arrows and the page keys move along it,
  /// Enter and Tab take the lit row, Escape closes it. False: it isn't the list's (Enter with
  /// nothing lit).
  bool take_key(const QKeyEvent* key);

 Q_SIGNALS:
  void taken(int row);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;
  void paintEvent(QPaintEvent* event) override;
  void showEvent(QShowEvent* event) override;
  void hideEvent(QHideEvent* event) override;

 private:
  QPointer<QWidget> owner_;
  QListView* view_ = nullptr;
  QPoint pointer_;  ///< where the pointer was as it opened: it lights a row once it moves
};

/// Those of `names` that hold `typed`, best first, as indices: the whole name, then names that
/// start with it, then those with a word that does, then the rest; among equals the shorter
/// first. A path counts by its last part too. All of them, as they come, for nothing typed.
[[nodiscard]] std::vector<int> best_matches(const QString& typed, const QStringList& names, int most = 200);

/// What a field could be given, as it's typed. The best match is first and lit, and Enter or Tab
/// takes it; with a whole name typed, Enter goes on to the field's own form. Down opens the list.
class Completions : public QObject {
  Q_OBJECT
 public:
  enum class Takes : std::uint8_t {
    Listed,   ///< one of the names: the best is lit
    Anything  ///< the names are suggestions: nothing is lit until an arrow goes to one
  };
  /// Gives `field` its list, in place of one it had.
  Completions(QLineEdit* field, QStringList names, Takes takes = Takes::Listed);
  /// An editable combo box's own items.
  explicit Completions(QComboBox* box);
  /// The list a field was given; null for none.
  [[nodiscard]] static Completions* of(const QLineEdit* field);

  void set_names(QStringList names);
  /// Names of things in the program: in the code font.
  void set_code(bool on) { code_ = on; }
  /// Fills in what's known of a name (its row's `kind`, its `quiet` words) for the rows shown.
  void set_about(std::function<void(DropRow& row)> about) { about_ = std::move(about); }
  /// Offers exactly these now, in this order, whatever's typed: what the caller worked out.
  void offer(const QStringList& names);
  void close();
  [[nodiscard]] DropList* list() const { return list_; }

 Q_SIGNALS:
  void taken(const QString& name);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void refresh(bool all);
  void show_rows(const QStringList& names, const QString& typed, int lit);
  void take(int row);
  [[nodiscard]] bool whole(const QString& name) const;

  QLineEdit* field_;
  DropList* list_;
  QStringList names_;
  Takes takes_;
  bool code_ = false;
  bool taking_ = false;
  std::function<void(DropRow&)> about_;
};

/// A field that takes a type: `names` (or paths), each with its kind and how big it is.
Completions* complete_types(QLineEdit* field, QStringList names, const program::DataTypeManager* types);

}  // namespace geryon::ui

Q_DECLARE_METATYPE(geryon::ui::DropRow)
