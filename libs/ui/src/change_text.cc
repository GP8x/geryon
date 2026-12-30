#include "change_text.hh"

#include <QFontMetrics>
#include <QPainter>
#include <QStringView>

#include <algorithm>

#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

constexpr int kArrow = 12;
int arrow_width() { return kArrow + 2 * space(Space::XS); }

bool in_word(QChar c) { return c.isLetterOrNumber() || c == QLatin1Char('_'); }

/// Its words, and each sign and space between them.
std::vector<QStringView> pieces_of(const QString& text) {
  std::vector<QStringView> out;
  for (qsizetype i = 0; i < text.size();) {
    qsizetype end = i + 1;
    while (in_word(text[i]) && end < text.size() && in_word(text[end])) ++end;
    out.push_back(QStringView(text).mid(i, end - i));
    i = end;
  }
  return out;
}

/// Where `a` and `b` differ, by the longest row of pieces they share; nowhere if that has no word
/// in it (the one is another name altogether).
void mark(ChangeSide& a, ChangeSide& b) {
  const std::vector<QStringView> x = pieces_of(a.text), y = pieces_of(b.text);
  constexpr std::size_t kMost = 256;  ///< pieces compared: more than a row shows
  if (x.empty() || y.empty() || x.size() > kMost || y.size() > kMost) return;
  std::vector<std::vector<int>> shared(x.size() + 1, std::vector<int>(y.size() + 1, 0));
  for (std::size_t i = x.size(); i-- > 0;) {
    for (std::size_t j = y.size(); j-- > 0;) shared[i][j] = x[i] == y[j] ? shared[i + 1][j + 1] + 1 : std::max(shared[i + 1][j], shared[i][j + 1]);
  }
  std::vector<bool> in_x(x.size(), false), in_y(y.size(), false);
  bool word = false;
  for (std::size_t i = 0, j = 0; i < x.size() && j < y.size();) {
    if (x[i] == y[j]) {
      in_x[i] = in_y[j] = true;
      word = word || in_word(x[i].front());
      ++i, ++j;
    } else if (shared[i + 1][j] >= shared[i][j + 1]) {
      ++i;
    } else {
      ++j;
    }
  }
  if (!word) return;
  const auto put = [](ChangeSide& side, const std::vector<QStringView>& pieces, const std::vector<bool>& kept) {
    qsizetype at = 0;
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      const qsizetype size = pieces[i].size();
      if (!kept[i]) {
        // One mark over words with only a space between them.
        const bool on = !side.marks.empty() && side.text.mid(side.marks.back().first + side.marks.back().second, at - side.marks.back().first - side.marks.back().second).trimmed().isEmpty();
        if (on) {
          side.marks.back().second = at + size - side.marks.back().first;
        } else if (!pieces[i].trimmed().isEmpty()) {
          side.marks.emplace_back(at, size);
        }
      }
      at += size;
    }
  };
  put(a, x, in_x);
  put(b, y, in_y);
}

/// Its first `cut` characters gone, "…" in their place.
void cut_start(ChangeSide& side, qsizetype cut) {
  side.text = QChar(0x2026) + side.text.mid(cut);
  std::vector<std::pair<qsizetype, qsizetype>> left;
  for (const auto& [from, size] : side.marks) {
    const qsizetype begin = std::max(from, cut), end = from + size;
    if (end > begin) left.emplace_back(begin - cut + 1, end - begin);
  }
  side.marks = std::move(left);
}

/// Its end cut to `width`.
void cut_end(ChangeSide& side, const QFontMetrics& fm, int width) {
  if (fm.horizontalAdvance(side.text) <= width) return;
  side.text = fm.elidedText(side.text, Qt::ElideRight, std::max(0, width));
  const qsizetype shown = side.text.size();
  std::erase_if(side.marks, [shown](const auto& m) { return m.first >= shown; });
  for (auto& [from, size] : side.marks) size = std::min(size, shown - from);
}

QColor token(std::string_view name, const QColor& fallback) {
  const ThemeManager* tm = ThemeManager::instance();
  return tm != nullptr ? tm->color(name) : fallback;
}

}  // namespace

FittedChange fit_change(const QString& was, const QString& becomes, const QFontMetrics& fm, int room) {
  FittedChange out{{was}, {becomes}};
  mark(out.was, out.becomes);
  const auto wide = [&fm](const ChangeSide& s) { return fm.horizontalAdvance(s.text); };
  if (wide(out.was) + wide(out.becomes) <= room) return out;
  // The start they share, as many of its words as it takes; not the last of either.
  const std::vector<QStringView> x = pieces_of(was), y = pieces_of(becomes);
  const int dots = fm.horizontalAdvance(QChar(0x2026)), over = wide(out.was) + wide(out.becomes) - room;
  qsizetype cut = 0;
  int saved = -2 * dots;
  for (std::size_t i = 0; i + 1 < x.size() && i + 1 < y.size() && x[i] == y[i] && saved < over; ++i) {
    cut += x[i].size();
    saved += 2 * fm.horizontalAdvance(x[i].toString());
  }
  if (saved > 0) {
    cut_start(out.was, cut);
    cut_start(out.becomes, cut);
    if (wide(out.was) + wide(out.becomes) <= room) return out;
  }
  // Then the longer one's end: the shorter is whole while it's under half.
  const int first = wide(out.was), second = wide(out.becomes);
  const int half = room / 2;
  cut_end(out.was, fm, second <= half ? room - second : std::min(first, half));
  cut_end(out.becomes, fm, first <= half ? room - first : std::min(second, half));
  return out;
}

QString typed_name(const QString& type, const QString& name) {
  if (type.isEmpty()) return name;
  return type.endsWith(QLatin1Char('*')) ? type + name : type + QLatin1Char(' ') + name;
}

int change_width(const QString& was, const QString& becomes, const QFont& code) {
  const QFontMetrics fm(code);
  return (was.isEmpty() ? 0 : fm.horizontalAdvance(was) + arrow_width()) + fm.horizontalAdvance(becomes);
}

void paint_change(QPainter& p, const QRect& at, const QString& was, const QString& becomes, const QFont& code, const QColor& ink, const QColor& quiet) {
  const QFontMetrics fm(code);
  const FittedChange shown = fit_change(was, becomes, fm, std::max(0, at.width() - (was.isEmpty() ? 0 : arrow_width())));
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  const int baseline = at.top() + (at.height() + fm.ascent() - fm.descent()) / 2;
  int x = at.left();
  const auto side = [&](const ChangeSide& s, bool gone) {
    p.setPen(Qt::NoPen);
    p.setBrush(token(gone ? "ai.diff_removed_word" : "ai.diff_added_word", Qt::transparent));
    for (const auto& [from, size] : s.marks) {
      const int left = x + fm.horizontalAdvance(s.text.left(from));
      p.drawRoundedRect(QRectF(left - 1, baseline - fm.ascent(), fm.horizontalAdvance(s.text.mid(from, size)) + 2, fm.height()), 3, 3);
    }
    QFont font = code;
    font.setStrikeOut(gone);
    p.setFont(font);
    p.setPen(gone ? quiet : ink);
    p.drawText(x, baseline, s.text);
    x += fm.horizontalAdvance(s.text);
  };
  if (!was.isEmpty()) side(shown.was, true);
  if (!was.isEmpty() && !becomes.isEmpty()) {
    x += space(Space::XS);
    icon("arrow-right", "ui.placeholder_text").paint(&p, QRect(x, at.center().y() - kArrow / 2 + 1, kArrow, kArrow));
    x += kArrow + space(Space::XS);
  }
  side(shown.becomes, false);
  p.restore();
}

ChangeLabel::ChangeLabel(const QString& was, const QString& becomes, const QFont& code, QWidget* parent) : QLabel(becomes.simplified(), parent), was_(was.simplified()) {
  setTextFormat(Qt::PlainText);
  setFont(code);
  setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Preferred);
  setAccessibleName(was_.isEmpty() ? text() : tr("%1 to %2").arg(was_, text()));
}

QSize ChangeLabel::sizeHint() const { return {change_width(was_, text(), font()), QFontMetrics(font()).height()}; }

QSize ChangeLabel::minimumSizeHint() const {
  constexpr int kLeast = 12;  // letters, both sides together
  return {std::min(sizeHint().width(), QFontMetrics(font()).averageCharWidth() * kLeast), sizeHint().height()};
}

void ChangeLabel::paintEvent(QPaintEvent*) {
  QPainter p(this);
  paint_change(p, contentsRect(), was_, text(), font(), palette().color(foregroundRole()), palette().color(QPalette::PlaceholderText));
}

void ChangeLabel::resizeEvent(QResizeEvent* event) {
  QLabel::resizeEvent(event);
  setToolTip(width() >= sizeHint().width() ? QString() : was_.isEmpty() ? text() : was_ + QStringLiteral(" → ") + text());
}

}  // namespace geryon::ui
