#pragma once

#include <QFont>
#include <QList>
#include <QMetaType>
#include <QString>
#include <QStringList>
#include <QStyledItemDelegate>

#include <cstdint>
#include <optional>
#include <vector>

class QFontMetrics;
class QListWidget;
class QListWidgetItem;

namespace geryon::ui {

enum class Kind : std::uint8_t;

/// A row of a list that's searched by typing: Go to anything, the quick picks, the Assistant's @
/// list and its function picker. They all draw it one way: its kind's mark, its title with the
/// letters typed picked out, what tells it apart quiet after that, and an address, a count or its
/// keys at the right.
struct FinderRow {
  QString title;
  QString quiet;             ///< after the title: a signature, a category, a folder
  QString trail;             ///< at the right: an address, a count, or why it can't be chosen
  QStringList keys;          ///< at the right end, as caps (KeyCaps::caps)
  std::optional<Kind> kind;  ///< its mark
  QString glyph;             ///< or an icon in the mark's place, by its Lucide name ("bookmark")
  QList<int> matched;        ///< the title's characters that were typed
  int tail = -1;             ///< the title from here on keeps its room: a name's own part, a setting's value
  bool text = false;         ///< the title is a text, not a name: cut where what was typed still shows
  bool code = false;         ///< the title in the code face: a program's names
  bool code_trail = false;   ///< the trail in the code face: an address
  bool off = false;          ///< it can't be chosen now; the trail says why
  bool note = false;         ///< the list's own words ("Nothing is named main"), nothing to choose
  bool quiet_kept = false;   ///< the quiet text has its room before the title has (which program it's in)
  int quiet_least = 40;      ///< px: with less room than this and than its words, the quiet text goes
  int quiet_from = 0;        ///< px after the title's start: the quiet texts of a list's rows in one column
  Qt::TextElideMode quiet_cut = Qt::ElideRight;
};

/// How well what's typed fits a row.
struct RowFit {
  int score = 0;       ///< higher is better
  bool loose = false;  ///< its letters are strewn: worth listing only where nothing fits better
  bool letters = false;  ///< by the beginnings of words alone: no word of the row was typed
  QList<int> matched;  ///< the title's characters that were typed
};

/// `typed` against a row's title, then against the words `beside` it (a category, a folder, a
/// setting's key), which come after every title that fits: the one order of every such list. None:
/// it doesn't fit.
[[nodiscard]] std::optional<RowFit> fit_row(const QString& typed, const QString& title, const QString& beside = {});
/// The characters of `text` that a match's bytes (FuzzyMatch::positions) stand for.
[[nodiscard]] QList<int> matched_characters(const QString& text, const std::vector<int>& bytes);
/// Where the part of a name that's never cut starts (FinderRow::tail): its own part, with the "::"
/// before it. -1 for a name with no namespace.
[[nodiscard]] int name_tail(const QString& name);

/// What shows of a title too long for its room: characters up to `head`, then those from `from` to
/// `to`, "…" standing for what's left out before `from` and after `to`.
struct TitleCut {
  qsizetype head = 0, from = 0, to = 0;
  [[nodiscard]] QString shown(const QString& title) const;
};
[[nodiscard]] TitleCut cut_title(const QFontMetrics& fm, const FinderRow& row, int room);

/// Draws FinderRows. An item with a check state shows its box before the mark.
class FinderRowDelegate : public QStyledItemDelegate {
 public:
  static constexpr int RowRole = Qt::UserRole + 100;

  using QStyledItemDelegate::QStyledItemDelegate;

  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
  [[nodiscard]] QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;

  /// A row's pad from its band's ends.
  static constexpr int kPad = 10;
};

/// A list of such rows for under a field, which keeps the keyboard: the pointer's row tinted, no
/// frame, nothing wider than the list.
[[nodiscard]] QListWidget* finder_list(QWidget* parent);
/// Adds a row at the list's end. A note can't be chosen.
QListWidgetItem* add_finder_row(QListWidget& list, const FinderRow& row);
/// The quiet texts in one column, where the longest title ends or half way across the list; a
/// longer title pushes its own along.
void line_up_quiet(QListWidget& list);
/// A row's own, as it was added.
[[nodiscard]] FinderRow finder_row(const QListWidgetItem& item);
/// A key of the field above the list: Up and Down go round its ends, Page Up and Page Down stop
/// there, all past what can't be chosen. False for any other key, and for an empty list.
bool move_in_finder_list(QListWidget& list, int key);

}  // namespace geryon::ui

Q_DECLARE_METATYPE(geryon::ui::FinderRow)
