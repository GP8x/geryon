#pragma once

#include <QAbstractButton>
#include <QFont>
#include <QIcon>
#include <QStyledItemDelegate>

#include <optional>
#include <string_view>

class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::ui {

/// What a review row carries for its look, beside its text columns (what it is, where, now,
/// proposed, confidence, why).
inline constexpr int kRowConfidenceRole = Qt::UserRole + 20;  ///< int: percent; -1 for none
inline constexpr int kRowIconRole = Qt::UserRole + 21;        ///< QString: its icon's name
inline constexpr int kRowFlagRole = Qt::UserRole + 22;        ///< QString: a word in a warning chip ("yours")
inline constexpr int kRowGroupRole = Qt::UserRole + 23;       ///< bool: a group of rows (a function's)
inline constexpr int kRowStateRole = Qt::UserRole + 24;       ///< QString: a state chip on the right ("unreviewed")
inline constexpr int kRowStateToneRole = Qt::UserRole + 25;   ///< int: its Tone (the AI's when none)

/// A change's icon, by its kind in words ("Rename variable", "EOL comment", "Variable").
[[nodiscard]] const char* change_icon(const QString& kind);
/// How sure the model is, as a color's token: sure (80 % and over), half sure (55 %), unsure.
[[nodiscard]] std::string_view confidence_token(int percent);

/// The tick on an Accept button. It's the same while the button can't be pressed: the button dims
/// by itself, and a dimmed tick on it is lost.
[[nodiscard]] QIcon accept_mark(const QWidget* on);
/// How sure the model is, wherever it's said: a bar in its color, then the percent in a column of
/// its own, as wide as "100%" whatever it says. Drawn at the right of `area`.
void paint_confidence(QPainter* p, const QRect& area, int percent, const QFont& font, const QPalette& palette);
/// How wide that is.
[[nodiscard]] int confidence_width(const QFont& font);

/// The same as a widget: in a card's head, in a change's row.
class ConfidenceMark : public QWidget {
  Q_OBJECT

 public:
  explicit ConfidenceMark(int percent, QWidget* parent = nullptr);
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  int percent_;
};

/// A proposal's tick where it shows outside Review (the chat's changes card): Review's box, in
/// the AI's color. Checkable.
class ReviewTick : public QAbstractButton {
  Q_OBJECT

 public:
  explicit ReviewTick(QWidget* parent = nullptr);
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;
};

/// Review's rows, as the Assistant draws them. A group: its icon, its name, how many rows it has
/// and, where the tree has one, an action for the rows ticked in it ("Accept 5"). A row: a box in
/// the AI's color, its kind's icon, what it is now struck through → what's proposed, a chip
/// where it replaces what someone gave, and its confidence as a bar. Everything else (the kind
/// in words, where, why) is in its tooltip and under the list.
class ReviewRows : public QStyledItemDelegate {
  Q_OBJECT

 public:
  /// Draws `tree`'s rows; its columns after the first are hidden, as is its header.
  explicit ReviewRows(QTreeWidget* tree);
  /// The groups' action: "Accept %1" (the count ticked in it), or none.
  void set_group_action(const QString& format) { action_ = format; }
  /// The font names and values are drawn in.
  void set_code_font(const QFont& font) { code_ = font; }
  /// The columns a row's value is read from: what it was (struck through), and what it's to be.
  void set_columns(int before, int after) {
    before_ = before;
    after_ = after;
  }

  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
  [[nodiscard]] QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;
  bool editorEvent(QEvent* event, QAbstractItemModel* model, const QStyleOptionViewItem& option, const QModelIndex& index) override;

  /// Whether a row of the list says how sure the model is: its column is there then.
  [[nodiscard]] bool any_confidence() const;
  /// A group's action, where it's drawn in `row` (for tests).
  [[nodiscard]] QRect action_rect(const QRect& row, const QModelIndex& group) const;
  /// A row's box, where it's drawn in `row`.
  [[nodiscard]] static QRect box_rect(const QRect& row);
  /// A group's chevron, which folds it, where it's drawn in `row`.
  [[nodiscard]] static QRect chevron_rect(const QRect& row);
  /// A checkable group's box, after its chevron.
  [[nodiscard]] static QRect group_box_rect(const QRect& row);

 Q_SIGNALS:
  /// A group's action was clicked.
  void group_action(QTreeWidgetItem* group);

 private:
  [[nodiscard]] QString action_text(const QModelIndex& group) const;
  [[nodiscard]] QFont code_font(const QFont& base) const;
  QTreeWidget* tree_;
  QString action_;
  QFont code_;
  int before_ = 2;
  int after_ = 3;
  mutable std::optional<bool> any_confidence_;  ///< as last looked for, until the rows change
};

}  // namespace geryon::ui
