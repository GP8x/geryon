// Listing rows laid out and drawn: the listing's own painting, shared with graphs' blocks.

#include "geryon/ui/shell_style.hh"
#include "geryon/ui/row_painter.hh"

#include <QApplication>
#include <QPainter>

#include <algorithm>
#include <cmath>
#include <map>
#include <utility>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/theme_manager.hh"
#include "live_fonts.hh"

namespace geryon::ui {

using listing::Element;
using listing::Field;
using listing::Style;

/// The runs a highlight follows: names and values, not punctuation or comments.
bool highlightable(Style s) {
  switch (s) {
    case Style::Mnemonic:
    case Style::Register:
    case Style::Scalar:
    case Style::String:
    case Style::Label:
    case Style::LabelPrimary:
    case Style::LabelNonPrimary:
    case Style::LabelExternal:
    case Style::LabelUnreferenced:
    case Style::LabelLocal:
    case Style::Variable:
    case Style::ParamDynamic:
    case Style::ParamCustom:
    case Style::ParamAuto:
    case Style::FunctionName:
    case Style::Address:
    case Style::Xref:
    case Style::XrefOffcut: return true;
    default: return false;
  }
}


void RowPainter::set_font(const QFont& font, double scale, double margin, double line_height) {
  font_ = font;
  metrics_.emplace(font_);
  scale_ = scale;
  margin_ = margin;
  line_height_ = line_height;
  mark_height_ = code_mark_height(*metrics_, line_height_);
}

void RowPainter::set_font(const QFont& font) {
  const QFontMetricsF m(font);
  set_font(font, m.horizontalAdvance(QLatin1Char('0')) / kGhidraCharWidth, std::round(m.horizontalAdvance(QLatin1Char('0'))), std::ceil(m.lineSpacing()));
}

QColor RowPainter::color(Style s) const {
  if (colors_) return colors_(s);
  if (auto* themes = ThemeManager::instance()) return themes->color(style_token(s));
  return {};
}

QString RowPainter::line_text(const RowLine& line, bool with_symbols) {
  QString s;
  for (const listing::Run* r : line.runs) {
    if (with_symbols || !r->symbol) s += QString::fromStdString(r->text);
  }
  return s;
}

void RowPainter::place(LaidRow& l) const {
  // Lay each field's elements onto lines; a row is as tall as its tallest field. A nested
  // component's open/close field is wider by its indent, which shifts the rest of its row
  // (Ghidra's varWidth).
  std::map<int, int> row_lines;
  std::map<int, double> row_shift;
  for (std::size_t i = 0; i < l.layout.fields.size(); ++i) {
    const Field& f = l.layout.fields[i];
    RowField p;
    p.field = static_cast<int>(i);
    double& shift = row_shift[f.row];
    p.x = f.x * scale_ + shift;
    p.width = f.width * scale_;
    if (f.widget == Field::Widget::OpenClose || f.widget == Field::Widget::Indent) {
      const double extra = f.indent * std::round(margin_ * 1.2);
      p.width += extra;
      shift += extra;
    }
    const auto width_of = [&](const Element& e) {
      double w = 0;
      for (const listing::Run& r : e.runs) w += metrics_->horizontalAdvance(QString::fromStdString(r.text));
      return w;
    };
    if (f.widget != Field::Widget::None) {
      p.lines.emplace_back();
    } else if (f.flow == Field::Flow::Single) {
      RowLine line;
      double w = 0;
      for (const Element& e : f.elements) {
        for (const listing::Run& r : e.runs) line.runs.push_back(&r);
        w += width_of(e);
      }
      p.clipped = w > p.width;
      p.lines.push_back(std::move(line));
    } else if (f.flow == Field::Flow::Packed) {
      // FlowLayoutTextField: as many elements per line as fit (at least one).
      const bool one_line = bytes_on_one_line_ && f.name == "Bytes";
      RowLine line;
      double w = 0;
      for (const Element& e : f.elements) {
        const double ew = width_of(e);
        if (!one_line && !line.runs.empty() && w + ew > p.width) {
          p.lines.push_back(std::move(line));
          line = {};
          w = 0;
        }
        for (const listing::Run& r : e.runs) line.runs.push_back(&r);
        w += ew;
        if (w > p.width) p.clipped = true;
      }
      if (!line.runs.empty()) p.lines.push_back(std::move(line));
    } else {
      // A plate's row has its borders' four characters less room.
      const double char_w = metrics_->horizontalAdvance(QLatin1Char('*'));
      const auto room = [&](const Element& e) {
        if (e.role != Element::Role::PlateRow && e.role != Element::Role::PlateRowCentered) return p.width;
        return std::max(1.0, std::floor(std::max(4.0, p.width / char_w)) - 4) * char_w;
      };
      for (const Element& e : f.elements) {
        const bool wraps = f.flow == Field::Flow::Wrapped && e.role != Element::Role::PlateBorder && width_of(e) > room(e);
        if (!wraps) {
          RowLine line;
          line.role = e.role;
          for (const listing::Run& r : e.runs) line.runs.push_back(&r);
          if (e.role == Element::Role::Text && width_of(e) > p.width) p.clipped = true;
          p.lines.push_back(std::move(line));
          continue;
        }
        // FieldUtils.wrap: words onto lines as wide as there's room for, a word too long for a
        // line of its own broken where it reaches the edge.
        if (p.pieces == nullptr) p.pieces = std::make_shared<std::deque<listing::Run>>();
        const double limit = room(e);
        RowLine line;
        line.role = e.role;
        double w = 0;
        const auto put = [&](const listing::Run& from, const QString& text) {
          listing::Run& piece = p.pieces->emplace_back(from);
          piece.text = text.toStdString();
          line.runs.push_back(&piece);
          w += metrics_->horizontalAdvance(text);
        };
        const auto next_line = [&] {
          p.lines.push_back(std::move(line));
          line = {};
          line.role = e.role;
          w = 0;
        };
        for (std::size_t n = 0; n < e.runs.size(); ++n) {
          const listing::Run& r = e.runs[n];
          const QString text = QString::fromStdString(r.text);
          if (r.symbol) {  // an indicator's stays with the word before it, whose line has room for it
            put(r, text);
            continue;
          }
          const double symbol = n + 1 < e.runs.size() && e.runs[n + 1].symbol ? metrics_->horizontalAdvance(QString::fromStdString(e.runs[n + 1].text)) : 0;
          int at = 0;
          while (at < text.size()) {
            // The next word with the spaces after it.
            int end = at;
            while (end < text.size() && text[end] != QLatin1Char(' ')) ++end;
            while (end < text.size() && text[end] == QLatin1Char(' ')) ++end;
            QString word = text.mid(at, end - at);
            const double ww = metrics_->horizontalAdvance(word.trimmed()) + (end == text.size() ? symbol : 0);
            if (w > 0 && w + ww > limit) next_line();
            while (metrics_->horizontalAdvance(word.trimmed()) > limit && word.size() > 1) {
              int fit = 1;
              while (fit < word.size() && metrics_->horizontalAdvance(word.left(fit + 1)) <= limit - w) ++fit;
              put(r, word.left(fit));
              word = word.mid(fit);
              next_line();
            }
            if (!word.isEmpty()) put(r, word);
            at = end;
          }
        }
        if (!line.runs.empty()) p.lines.push_back(std::move(line));
      }
    }
    if (f.max_lines > 0 && static_cast<int>(p.lines.size()) > f.max_lines) {
      p.lines.resize(static_cast<std::size_t>(f.max_lines));
      p.clipped = p.more = true;
    }
    if (p.lines.empty()) p.lines.emplace_back();
    p.column = p.x;
    for (RowLine& line : p.lines) line.room = p.width;
    int& rl = row_lines[f.row];
    rl = std::max(rl, static_cast<int>(p.lines.size()));
    l.placed.push_back(std::move(p));
  }
  std::map<int, int> row_top;
  int top = 0;
  for (const auto& [row, lines] : row_lines) {
    row_top[row] = top;
    top += lines;
  }
  for (RowField& p : l.placed) p.top = row_top[l.layout.fields[static_cast<std::size_t>(p.field)].row];
  l.lines = std::max(1, top);
}

double RowPainter::line_width(const RowLine& line) const {
  double w = 0;
  for (std::size_t i = 0; i < line.runs.size(); ++i) {
    QString text = QString::fromStdString(line.runs[i]->text);
    if (i + 1 == line.runs.size()) {
      while (text.endsWith(QLatin1Char(' '))) text.chop(1);
    }
    w += metrics_->horizontalAdvance(text);
  }
  return w;
}

void RowPainter::give_room(LaidRow& l, double edge, const std::function<bool(const Field&)>& drawn) const {
  // What's drawn on each row, left to right.
  struct Piece {
    double from = 0, to = 0;
    RowField* field = nullptr;
    RowLine* line = nullptr;  ///< none: a box, or a plate's row, as wide as its field
  };
  std::vector<std::vector<Piece>> rows(static_cast<std::size_t>(std::max(l.lines, 1)));
  for (RowField& p : l.placed) {
    const Field& f = l.layout.fields[static_cast<std::size_t>(p.field)];
    if (f.widget == Field::Widget::Indent || (drawn && !drawn(f))) continue;
    for (std::size_t k = 0; k < p.lines.size(); ++k) {
      const std::size_t row = static_cast<std::size_t>(p.top) + k;
      if (row >= rows.size()) break;
      RowLine& line = p.lines[k];
      if (f.widget != Field::Widget::None) {
        const QRectF box = widget_box(f);
        rows[row].push_back({p.x + box.left(), p.x + box.right(), &p, nullptr});
      } else if (line.role != Element::Role::Text) {
        rows[row].push_back({p.x, p.x + p.width, &p, nullptr});
      } else if (!line_text(line, true).trimmed().isEmpty()) {
        const double from = text_left(l, p, k);
        rows[row].push_back({from, from + line_width(line), &p, &line});
      }
    }
  }
  for (std::vector<Piece>& row : rows) {
    std::ranges::stable_sort(row, {}, [](const Piece& piece) { return piece.field->x; });
    for (std::size_t i = 0; i < row.size(); ++i) {
      if (row[i].line == nullptr) continue;
      const RowField& p = *row[i].field;
      if (l.layout.fields[static_cast<std::size_t>(p.field)].name == "Address") {
        // At its column's right: what's empty is before it.
        row[i].line->before = std::max(0.0, p.x - (i > 0 ? row[i - 1].to + margin_ : 0));
        continue;
      }
      row[i].line->room = std::max(0.0, (i + 1 < row.size() ? row[i + 1].from - margin_ : edge) - p.x);
    }
  }
  for (RowField& p : l.placed) {
    p.clipped = p.more || std::ranges::any_of(p.lines, [&](const RowLine& line) { return line.role == Element::Role::Text && line_width(line) > line.room + line.before; });
  }
}

QRectF RowPainter::widget_box(const Field& f) const {
  const double s = std::round(mark_height_ * 0.55);
  return {1 + f.indent * std::round(margin_ * 1.2), (line_height_ - s) / 2, s, s};
}

QString RowPainter::address_text(const RowField& f, const RowLine& line) const {
  const QString whole = line_text(line);
  const double room = f.width + line.before;
  if (metrics_->horizontalAdvance(whole) <= room) return whole;
  const qsizetype space = whole.lastIndexOf(QLatin1String("::"));
  return metrics_->elidedText(space >= 0 ? QChar(0x2026) + whole.mid(space + 2) : whole, Qt::ElideLeft, room);
}

double RowPainter::text_left(const LaidRow& l, const RowField& f, std::size_t k) const {
  // Addresses are right-justified, keeping a character's room from the next field where there's
  // room for that; the rest start at the field's left.
  if (k >= f.lines.size() || l.layout.fields[static_cast<std::size_t>(f.field)].name != "Address") return f.x;
  const double text = metrics_->horizontalAdvance(address_text(f, f.lines[k]));
  return f.x + std::max(-f.lines[k].before, f.width - text - metrics_->horizontalAdvance(QLatin1Char('*')));
}

void RowPainter::paint_field(QPainter& p, const LaidRow& l, const RowField& f, double x0_origin, double y0, const Marks& marks) const {
  const Field& field = l.layout.fields[static_cast<std::size_t>(f.field)];
  const double x0 = x0_origin + f.x;
  const double ascent = metrics_->ascent(), stands = code_baseline(*metrics_, line_height_);
  if (p.font() != font_) p.setFont(font_);  // a styled run before left it bold or italic
  const double char_w = metrics_->horizontalAdvance(QLatin1Char('*'));
  if (field.widget != Field::Widget::None) {
    // An open/close box: "+" closed, "-" open.
    if (field.widget == Field::Widget::Indent) return;
    const QRectF box = widget_box(field).translated(x0, y0 + f.top * line_height_);
    p.setPen(color(Style::CommentAuto));
    p.drawRect(box);
    const QPointF c = box.center();
    p.drawLine(QPointF(box.left() + 2, c.y()), QPointF(box.right() - 2, c.y()));
    if (!field.open) p.drawLine(QPointF(c.x(), box.top() + 2), QPointF(c.x(), box.bottom() - 2));
    return;
  }
  std::vector<std::pair<QRectF, QColor>> found;  // the find bar's matches: what they cover, and their color
  for (std::size_t k = 0; k < f.lines.size(); ++k) {
    // The run's color, or one that reads on what the line has under it.
    const bool on_page = !marks.ground.isValid() || (marks.ground_line >= 0 && marks.ground_line != static_cast<int>(k));
    const auto readable = [&](const QColor& c) { return on_page ? c : on_ground(c, marks.ground); };
    const RowLine& line = f.lines[k];
    const double baseline = y0 + (f.top + static_cast<int>(k)) * line_height_ + stands;
    if (line.role == Element::Role::PlateBorder) {
      p.setPen(readable(color(Style::CommentPlate)));
      const int n = std::max(0, static_cast<int>(f.width / char_w));
      p.drawText(QPointF(x0, baseline), QString(n, QLatin1Char('*')));
      continue;
    }
    if (line.role == Element::Role::PlateRow || line.role == Element::Role::PlateRowCentered) {
      // "* text *", centered for a default plate.
      const int n = std::max(4, static_cast<int>(f.width / char_w));
      QString text = line_text(line);
      const int room = n - 4;
      if (text.size() > room) text = text.left(std::max(0, room - 1)) + QChar(0x2026);
      const int pad = room - static_cast<int>(text.size());
      const int before = line.role == Element::Role::PlateRowCentered ? pad / 2 : 0;
      const QString row = QStringLiteral("* ") + QString(before, QLatin1Char(' ')) + text +
                          QString(pad - before, QLatin1Char(' ')) + QStringLiteral(" *");
      p.setPen(readable(color(line.runs.empty() ? Style::CommentPlate : line.runs.front()->style)));
      p.drawText(QPointF(x0, baseline), row);
      // Its mark after its last word, where the frame leaves a blank.
      const auto symbol = std::ranges::find_if(line.runs, [](const listing::Run* r) { return r->symbol; });
      const Indicator* mark = symbol != line.runs.end() && marks.indicators != nullptr ? marks.indicators->of((*symbol)->mark) : nullptr;
      if (mark != nullptr) Indicators::symbol(p, *mark, font_, x0 + metrics_->horizontalAdvance(row.left(2 + before + static_cast<int>(text.size()))), baseline - ascent, baseline);
      continue;
    }
    if (field.name == "Address" && f.clipped && !line.runs.empty()) {
      if (const QString cut = address_text(f, line); cut != line_text(line)) {
        p.setPen(color(line.runs.front()->style));
        p.drawText(QPointF(x0_origin + text_left(l, f, k), baseline), cut);
        continue;
      }
    }
    // Runs left to right, ending in an ellipsis where there's no more room. The spaces it ends in
    // (a wrapped line's) need none.
    const auto drawn = [&line](const listing::Run* r) {
      QString text = QString::fromStdString(r->text);
      while (r == line.runs.back() && text.endsWith(QLatin1Char(' '))) text.chop(1);
      return text;
    };
    double text_w = 0;
    for (const listing::Run* r : line.runs) text_w += metrics_->horizontalAdvance(drawn(r));
    double room = field.name == "Address" ? std::numeric_limits<double>::infinity() : line.room;
    if (const std::size_t row = static_cast<std::size_t>(f.top) + k; marks.ends != nullptr && row < marks.ends->size()) room = std::min(room, (*marks.ends)[row] - f.x);
    const bool clip = text_w > room;
    const double ellipsis = metrics_->horizontalAdvance(QChar(0x2026));
    double x = x0_origin + text_left(l, f, k);
    if (clip && room < ellipsis) continue;  // not even for that
    const double limit = clip ? x0 + room - ellipsis : std::numeric_limits<double>::infinity();
    if (marks.find) {
      // The find bar's matches.
      const QString text = line_text(line, true);
      bool current = marks.current_match == static_cast<int>(k);
      for (const auto& [at, n] : marks.find(text)) {
        const QColor match = look(std::exchange(current, false) ? "listing.find_current" : "listing.find_match");
        const double hx = x + metrics_->horizontalAdvance(text.left(at));
        const double hw = std::min(metrics_->horizontalAdvance(text.mid(at, n)), std::max(0.0, limit - hx));
        if (hw > 0) found.emplace_back(QRectF(hx, baseline - ascent, hw, metrics_->height()), match);
      }
    }
    for (const listing::Run* r : line.runs) {
      const QString s = drawn(r);
      const Indicator* mark = marks.indicators != nullptr ? marks.indicators->of(r->mark) : nullptr;
      const double w = metrics_->horizontalAdvance(s);
      if (r->symbol) {
        if (mark != nullptr && x + w <= limit) Indicators::symbol(p, *mark, font_, x, baseline - ascent, baseline);
        x += w;
        continue;
      }
      if (r->style == Style::GhostKey) {
        // The key that takes the name at the cursor, as a cap.
        const QStringList caps{QObject::tr("Tab")};
        const QFont small = role_font(TextRole::Small, QApplication::font());
        const QSizeF size = key_caps_size(caps, small);
        const ThemeManager* tm = ThemeManager::instance();
        if (tm != nullptr && x + w <= limit) {
          p.save();
          paint_key_caps(p, QPointF(std::round(x + (w - size.width()) / 2), std::round(baseline - ascent + (metrics_->height() - size.height()) / 2)), size.height() - 1, caps, small,
                         tm->color("ui.raised"), tm->color("ui.control_border"), tm->color("ui.status_text"));
          p.restore();
        }
        x += w;
        continue;
      }
      p.setPen(readable(mark != nullptr && mark->tint ? mark->color : color(r->style)));
      // The theme's style for its token: bold, italic or both.
      {
        const ThemeManager* tm = ThemeManager::instance();
        const Theme::Style st = tm != nullptr ? tm->active().style(style_token(r->style)) : Theme::Style{};
        if (p.font().bold() != st.bold || p.font().italic() != st.italic) {
          QFont styled = font_;
          styled.setBold(st.bold);  // lint:allow(raw-size): a syntax style's weight, from the theme
          styled.setItalic(st.italic);
          p.setFont(styled);
        }
      }
      if (r->style == Style::Ghost) {
        // A ghost name: the AI's colour, faint, in italics.
        QColor ai = color(Style::Ghost);
        ai.setAlphaF(0.75F);
        p.setPen(ai);
        QFont italic = font_;
        italic.setItalic(true);
        p.setFont(italic);
      }
      if (r->style >= Style::DiffRemoved && r->style <= Style::DiffReject) {
        static constexpr std::string_view kDiff[] = {"ai.diff_removed", "ai.diff_added", "ai.diff_added_word", "ai.diff_removed_word"};
        if (const ThemeManager* tm = ThemeManager::instance()) {
          p.fillRect(QRectF(x, baseline - ascent, std::max(0.0, std::min(w, limit - x)), metrics_->height()),
                     tm->color(kDiff[static_cast<int>(r->style) - static_cast<int>(Style::DiffRemoved)]));
          p.setPen(tm->color("code.text"));
        }
      }
      if (mark != nullptr && mark->background) {
        p.fillRect(QRectF(x, baseline - ascent, std::min(w, limit - x), metrics_->height()), Indicators::background(*mark));
      }
      if (((marks.pins != nullptr && !marks.pins->empty()) || !marks.highlight.isEmpty()) && highlightable(r->style)) {
        // A pinned token in its pin's color, else the cursor's token.
        const QString token = s.trimmed();
        std::string_view fill;
        static constexpr std::string_view kPins[] = {"listing.highlight_pin_1", "listing.highlight_pin_2",
                                                     "listing.highlight_pin_3", "listing.highlight_pin_4"};
        const auto pin = marks.pins != nullptr ? std::ranges::find(*marks.pins, token) : std::vector<QString>::const_iterator();
        if (marks.pins != nullptr && pin != marks.pins->end()) {
          fill = kPins[static_cast<std::size_t>(pin - marks.pins->begin()) % 4];
        } else if (token == marks.highlight) {
          fill = "listing.highlight";
          if (marks.scope != nullptr) {
            const program::Address at = l.layout.address;
            const bool code = field.name == "Operands" || field.name == "PCode";
            fill = !code                                   ? std::string_view()
                   : marks.scope->writes.contains(at) ? std::string_view("listing.highlight_scoped_write")
                   : marks.scope->reads.contains(at)  ? std::string_view("listing.highlight_scoped_read")
                                                      : std::string_view();
          }
        }
        if (!fill.empty() && x < limit) {
          const double lead = metrics_->horizontalAdvance(s.left(s.indexOf(token)));
          const double hw = std::min(metrics_->horizontalAdvance(token), limit - x - lead);
          if (const ThemeManager* tm = ThemeManager::instance(); tm != nullptr && hw > 0) {
            fill_token(p, QRectF(x + lead, baseline - ascent, hw, metrics_->height()), tm->color(fill));
          }
        }
      }
      // A field with references the Underline options mark (ListingColors.UNDERLINE).
      const auto reference_underline = [&](double uw) {
        if (!r->underline || uw <= 0) return;
        if (const ThemeManager* tm = ThemeManager::instance()) {
          const QPen keep = p.pen();
          p.setPen(QPen(tm->color("listing.underline"), 1));
          p.drawLine(QPointF(x, baseline + 1.5), QPointF(x + uw, baseline + 1.5));
          p.setPen(keep);
        }
      };
      if (x + w <= limit) {
        p.drawText(QPointF(x, baseline), s);
        reference_underline(w);
        if (mark != nullptr) Indicators::underline(p, *mark, x, baseline + 2, w);
        x += w;
        continue;
      }
      // The part that fits, then the ellipsis; bytes on one line are cut only between bytes.
      if (bytes_on_one_line_ && l.layout.fields[static_cast<std::size_t>(f.field)].name == "Bytes") break;
      QString part;
      double pw = 0;
      for (QChar ch : s) {
        const double cw = metrics_->horizontalAdvance(ch);
        if (x + pw + cw > limit) break;
        part += ch;
        pw += cw;
      }
      p.drawText(QPointF(x, baseline), part);
      reference_underline(pw);
      if (mark != nullptr) Indicators::underline(p, *mark, x, baseline + 2, pw);
      x += pw;
      break;
    }
    if (clip) {
      p.setPen(readable(color(Style::CommentAuto)));
      p.drawText(QPointF(x, baseline), QString(QChar(0x2026)));
    }
  }
  // The matches over it, the text on them again in colors that read there.
  for (const auto& [rect, match] : found) {
    Marks inside = marks;
    inside.find = nullptr;
    inside.ground = match;
    inside.ground_line = -1;
    p.save();
    p.setClipRect(rect, Qt::IntersectClip);
    p.fillRect(rect, match);
    paint_field(p, l, f, x0_origin, y0, inside);
    p.restore();
  }
}


}  // namespace geryon::ui
