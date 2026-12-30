#include "geryon/ui/finder_rows.hh"

#include <QFontDatabase>
#include <QFontMetrics>
#include <QListWidget>
#include <QPainter>
#include <QPalette>
#include <QStyle>

#include <algorithm>
#include <cmath>
#include <string>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/fuzzy.hh"

namespace geryon::ui {

namespace {

constexpr int kGap = 10;       ///< between a row's parts
constexpr int kRowRoom = 10;   ///< over and under its words, together
constexpr double kHover = 0.06;  ///< the text's color laid on the surface, for the pointer's row
constexpr QChar kDots(0x2026);

QColor ink(std::string_view token, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return w != nullptr ? w->palette().color(fallback) : QPalette().color(fallback);
}

/// Whether every word typed is in `text`.
bool has_words(const QString& typed, const QString& text) {
  const QStringList words = typed.split(QLatin1Char(' '), Qt::SkipEmptyParts);
  return std::ranges::all_of(words, [&](const QString& word) { return text.contains(word, Qt::CaseInsensitive); });
}

bool choosable(const QListWidgetItem* item) { return item != nullptr && (item->flags() & Qt::ItemIsSelectable) != 0; }

}  // namespace

// --- What fits -----------------------------------------------------------------------------

QList<int> matched_characters(const QString& text, const std::vector<int>& bytes) {
  QList<int> out;
  std::size_t next = 0;
  int byte = 0;
  for (qsizetype i = 0; i < text.size() && next < bytes.size();) {
    const bool pair = text.at(i).isHighSurrogate() && i + 1 < text.size();
    const char32_t c = pair ? QChar::surrogateToUcs4(text.at(i), text.at(i + 1)) : text.at(i).unicode();
    const int size = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    bool in = false;
    for (; next < bytes.size() && bytes[next] < byte + size; ++next) in = true;
    if (in) out.push_back(static_cast<int>(i));
    byte += size;
    i += pair ? 2 : 1;
  }
  return out;
}

std::optional<RowFit> fit_row(const QString& typed, const QString& title, const QString& beside) {
  using Fit = FuzzyMatch::Fit;
  const std::string pattern = typed.toStdString();
  const std::optional<FuzzyMatch> m = fuzzy_match(pattern, title.toStdString());
  RowFit fit;
  if (m) {
    fit.score = m->score;
    fit.matched = matched_characters(title, m->positions);
    if (m->fit >= Fit::Inside || m->positions.empty()) return fit;
  }
  // Under any title that fits, over strewn letters.
  constexpr int kBeside = 9999;
  const QString all = beside.isEmpty() ? title : beside + QLatin1Char(' ') + title;
  if (has_words(typed, all)) {
    fit.score = std::max(fit.score, kBeside);
    return fit;
  }
  if (m && m->fit == Fit::Letters) {
    fit.letters = true;
    return fit;
  }
  if (!beside.isEmpty()) {
    if (const auto wide = fuzzy_match(pattern, all.toStdString()); wide && wide->fit != Fit::Loose) return RowFit{kBeside, false, true, {}};
  }
  if (!m) return std::nullopt;
  fit.loose = true;
  return fit;
}

int name_tail(const QString& name) {
  const std::string bytes = name.toStdString();
  const std::size_t own = own_part(bytes);
  if (own < 2) return -1;
  const QList<int> at = matched_characters(name, {static_cast<int>(own) - 2});
  return at.isEmpty() ? -1 : at.front();
}

// --- How it's drawn --------------------------------------------------------------------------

QString TitleCut::shown(const QString& title) const {
  QString out = title.left(head);
  if (from > head) out += kDots;
  out += title.mid(from, to - from);
  if (to < title.size()) out += kDots;
  return out;
}

TitleCut cut_title(const QFontMetrics& fm, const FinderRow& row, int room) {
  const QString& title = row.title;
  const qsizetype size = title.size();
  const auto width = [&](qsizetype from, qsizetype to) { return fm.horizontalAdvance(title.mid(from, to - from)); };
  if (width(0, size) <= room) return {size, size, size};
  // Past the last character of [from, to) that shows in `w` pixels.
  const auto fitting = [&](qsizetype from, qsizetype to, int w) {
    qsizetype least = from, most = to;
    while (least < most) {
      const qsizetype middle = (least + most + 1) / 2;
      if (width(from, middle) <= w) least = middle;
      else most = middle - 1;
    }
    return least > from && title.at(least - 1).isHighSurrogate() ? least - 1 : least;
  };
  const int dots = fm.horizontalAdvance(kDots) + 1;
  if (row.tail > 0 && row.tail < size) {
    // Cut before the part that tells it apart; that alone, cut at its end, where even it is too long.
    const int left = room - dots - width(row.tail, size);
    if (left >= 0) return {fitting(0, row.tail, left), row.tail, size};
    return {0, row.tail, fitting(row.tail, size, room - 2 * dots)};
  }
  const qsizetype plain = fitting(0, size, room - dots);
  if (row.text && !row.matched.isEmpty() && row.matched.back() >= plain) {
    // Begun at a word a little before what was typed.
    constexpr int kBefore = 16;
    qsizetype from = std::max(0, row.matched.front() - kBefore);
    if (const qsizetype blank = title.indexOf(QLatin1Char(' '), from); from > 0 && blank >= 0 && blank < row.matched.front()) from = blank + 1;
    if (from > 0) return {0, from, width(from, size) <= room - dots ? size : fitting(from, size, room - 2 * dots)};
  }
  return {plain, plain, plain};
}

void FinderRowDelegate::paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const {
  const auto row = index.data(RowRole).value<FinderRow>();
  const QWidget* w = option.widget;
  p->save();
  p->setRenderHint(QPainter::Antialiasing);
  p->setClipRect(option.rect);
  const bool chosen = (option.state & QStyle::State_Selected) != 0 && !row.note;
  const QColor plain = ink("ui.text", w, QPalette::Text);
  QColor surface = ink("ui.floating", w, QPalette::Window);
  if (chosen || ((option.state & QStyle::State_MouseOver) != 0 && !row.note)) {
    surface = chosen ? ink("ui.highlight", w, QPalette::Highlight) : blend(plain, surface, kHover);
    p->setPen(Qt::NoPen);
    p->setBrush(surface);
    p->drawRoundedRect(QRectF(option.rect), current_radii().small, current_radii().small);
  }
  // On the chosen row all of it is bright: the quiet colors can't be read on the selection.
  const QColor bright = chosen ? ink("ui.highlighted_text", w, QPalette::HighlightedText) : plain;
  const QColor quiet = chosen ? bright : ink("ui.placeholder_text", w, QPalette::PlaceholderText);
  const QColor name = !row.off ? bright : chosen ? blend(bright, surface, 0.7) : ink("ui.disabled_text", w, QPalette::PlaceholderText);
  const QRect r = option.rect.adjusted(kPad, 0, -kPad, 0);
  const QFontMetrics ui(option.font);
  const auto words = [&](const QRect& box, const QString& text, const QFont& font, const QColor& color, Qt::TextElideMode cut, Qt::Alignment align) {
    const QFontMetrics fm(font);
    p->setFont(font);
    p->setPen(color);
    // Cut only where it doesn't fit: an advance is rounded, elidedText() isn't.
    p->drawText(box, align | Qt::AlignVCenter, fm.horizontalAdvance(text) <= box.width() ? text : fm.elidedText(text, cut, box.width()));
  };
  if (row.note) {
    words(r, row.title, option.font, quiet, Qt::ElideMiddle, Qt::AlignLeft);
    p->restore();
    return;
  }
  const QFont code = row.code ? code_font() : option.font;
  int x = r.left();
  // Whether it's picked, where several can be.
  if (const QVariant ticked = index.data(Qt::CheckStateRole); ticked.isValid() && w != nullptr) {
    QStyleOptionViewItem box = option;
    const int side = w->style()->pixelMetric(QStyle::PM_IndicatorWidth, &option, w);
    box.rect = QRect(x, r.top() + (r.height() - side) / 2, side, side);
    box.state &= ~(QStyle::State_On | QStyle::State_Off | QStyle::State_Selected | QStyle::State_HasFocus);
    box.state |= ticked.toInt() == Qt::Checked ? QStyle::State_On : QStyle::State_Off;
    w->style()->drawPrimitive(QStyle::PE_IndicatorItemViewItemCheck, &box, p, w);
    x += side + kGap;
  }
  const int px = icon_px(IconSize::Row);
  const QRectF mark(x, r.top() + (r.height() - px) / 2.0, px, px);
  if (row.kind) {
    paint_kind_mark(*p, mark, *row.kind, option.font, surface);
  } else if (!row.glyph.isEmpty()) {
    icon(row.glyph.toStdString(), chosen ? "ui.highlighted_text" : "ui.secondary_text").paint(p, mark.toAlignedRect());
  }
  if (row.kind || !row.glyph.isEmpty()) x += px + kGap;
  // From the right: its keys, then its trail.
  int end = r.right() + 1;
  if (!row.keys.isEmpty()) {
    const QFont small = role_font(TextRole::Small, option.font);
    const QSizeF caps = key_caps_size(row.keys, small);
    paint_key_caps(*p, QPointF(end - caps.width(), r.top() + (r.height() - caps.height()) / 2.0), caps.height() - 1, row.keys, small,
                   ink("ui.raised", w, QPalette::Button), ink("ui.control_border", w, QPalette::Mid), chosen ? plain : ink("ui.status_text", w, QPalette::Text));
    end -= static_cast<int>(std::ceil(caps.width())) + kGap;
  }
  if (!row.trail.isEmpty()) {
    const QFont face = row.code_trail ? code_font() : option.font;
    const int room = std::min(QFontMetrics(face).horizontalAdvance(row.trail) + 1, r.width() * 2 / 5);
    words(QRect(end - room, r.top(), room, r.height()), row.trail, face, quiet, row.code_trail ? Qt::ElideLeft : Qt::ElideRight, Qt::AlignRight);
    end -= room + kGap;
  }
  // The title, its typed letters in the accent; on the selection that is lost, and they are underlined.
  const int kept = row.quiet_kept && !row.quiet.isEmpty() ? std::min(ui.horizontalAdvance(row.quiet) + 1 + kGap, (end - x) / 2) : 0;
  const QFontMetrics fm(code);
  const TitleCut cut = cut_title(fm, row, end - x - kept);
  const QColor hit = chosen ? name : ink("ui.accent", w, QPalette::Highlight);
  const int baseline = r.top() + (r.height() + fm.ascent() - fm.descent()) / 2;
  const auto piece = [&](const QString& text, bool typed) {
    QFont font = code;
    font.setUnderline(typed && chosen);
    p->setFont(font);
    p->setPen(typed ? hit : name);
    p->drawText(x, baseline, text);
  };
  const auto stretch = [&](qsizetype from, qsizetype to) {
    const int left = x;
    for (qsizetype start = from; start < to;) {
      const bool typed = row.matched.contains(static_cast<int>(start));
      qsizetype stop = start + 1;
      while (stop < to && row.matched.contains(static_cast<int>(stop)) == typed) ++stop;
      x = left + fm.horizontalAdvance(row.title.mid(from, start - from));
      piece(row.title.mid(start, stop - start), typed);
      start = stop;
    }
    x = left + fm.horizontalAdvance(row.title.mid(from, to - from));
  };
  const auto dots = [&] {
    piece(QString(kDots), false);
    x += fm.horizontalAdvance(kDots);
  };
  const int start = x;
  stretch(0, cut.head);
  if (cut.from > cut.head) dots();
  stretch(cut.from, cut.to);
  if (cut.to < row.title.size()) dots();
  // And what tells it apart, where there's room.
  x = std::max(x, start + std::min(row.quiet_from, r.width() / 2));
  if (!row.quiet.isEmpty() && (row.quiet_kept || cut.head == row.title.size())) {
    const QRect box(x + kGap, r.top(), std::max(0, end - x - kGap), r.height());
    if (box.width() >= std::min(ui.horizontalAdvance(row.quiet), row.quiet_least)) words(box, row.quiet, option.font, quiet, row.quiet_cut, Qt::AlignLeft);
  }
  p->restore();
}

QSize FinderRowDelegate::sizeHint(const QStyleOptionViewItem& option, const QModelIndex&) const {
  // As wide as the list, whatever its words: no row makes it scroll sideways.
  return {0, std::max(QFontMetrics(option.font).height(), QFontMetrics(code_font()).height()) + kRowRoom};
}

// --- The list ----------------------------------------------------------------------------------

QListWidget* finder_list(QWidget* parent) {
  auto* list = new QListWidget(parent);
  list->setObjectName(QStringLiteral("FinderList"));
  list->setProperty("finder", true);  // the sheet's rule for them, whatever they're named
  list->setItemDelegate(new FinderRowDelegate(list));
  list->setFrameShape(QFrame::NoFrame);
  list->setFocusPolicy(Qt::NoFocus);
  list->setUniformItemSizes(true);
  list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
  list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  list->setMouseTracking(true);
  list->viewport()->setAttribute(Qt::WA_Hover);
  return list;
}

QListWidgetItem* add_finder_row(QListWidget& list, const FinderRow& row) {
  auto* item = new QListWidgetItem(row.title, &list);
  item->setData(FinderRowDelegate::RowRole, QVariant::fromValue(row));
  if (row.note) item->setFlags(Qt::ItemIsEnabled);
  return item;
}

void line_up_quiet(QListWidget& list) {
  std::vector<FinderRow> rows;
  int from = 0;
  for (int i = 0; i < list.count(); ++i) {
    rows.push_back(finder_row(*list.item(i)));
    if (!rows.back().quiet.isEmpty()) from = std::max(from, QFontMetrics(rows.back().code ? code_font() : list.font()).horizontalAdvance(rows.back().title));
  }
  for (int i = 0; i < list.count(); ++i) {
    FinderRow& row = rows[static_cast<std::size_t>(i)];
    if (row.quiet.isEmpty() || row.quiet_from == from) continue;
    row.quiet_from = from;
    list.item(i)->setData(FinderRowDelegate::RowRole, QVariant::fromValue(row));
  }
}

FinderRow finder_row(const QListWidgetItem& item) { return item.data(FinderRowDelegate::RowRole).value<FinderRow>(); }

bool move_in_finder_list(QListWidget& list, int key) {
  const int count = list.count(), at = list.currentRow();
  const bool down = key == Qt::Key_Down || key == Qt::Key_PageDown;
  if (!down && key != Qt::Key_Up && key != Qt::Key_PageUp) return false;
  if (count == 0) return false;
  const int step = down ? 1 : -1;
  if (key == Qt::Key_Down || key == Qt::Key_Up) {
    // With nothing chosen, Down takes the first row and Up the last.
    int row = at < 0 ? (down ? -1 : count) : at;
    for (int k = 0; k < count; ++k) {
      row = (row + step + count) % count;
      if (!choosable(list.item(row))) continue;
      list.setCurrentRow(row);
      break;
    }
    return true;
  }
  // A page on, short of a row: the one at the edge stays in view.
  const int height = std::max(1, list.sizeHintForRow(0));
  const int page = std::max(1, list.viewport()->height() / height - 1);
  int row = std::clamp((at < 0 ? 0 : at) + step * page, 0, count - 1);
  while (row >= 0 && row < count && !choosable(list.item(row))) row -= step;
  if (choosable(list.item(row))) list.setCurrentRow(row);
  return true;
}

}  // namespace geryon::ui
