// The AI's proposals in the C: the diff's rows, their ✓ and ✗, and the card of a word on its own.

#include "geryon/ui/decompiler_view.hh"

#include <QFontMetricsF>
#include <QPainter>
#include <QScrollBar>

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iterator>
#include <numeric>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "live_fonts.hh"

namespace geryon::ui {

namespace {

using decomp::CToken;
using TokenKind = decomp::CToken::Kind;

QColor theme_color(std::string_view token, const QColor& fallback) {
  const ThemeManager* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(token) : fallback;
}

bool renames(const std::string& kind) { return kind == "Rename function" || kind == "Rename variable"; }
bool comments(const std::string& kind) { return kind.ends_with("comment"); }

/// A comment's rows, as the C writes one.
QStringList comment_rows(const QString& text) {
  QStringList rows = text.split(QLatin1Char('\n'));
  for (qsizetype i = 0; i < rows.size(); ++i) rows[i].prepend(i == 0 ? QStringLiteral("/* ") : QStringLiteral("   "));
  rows.back() += QStringLiteral(" */");
  return rows;
}

}  // namespace

void DecompilerView::set_review(std::vector<InlineProposal> proposals) {
  if (proposals.empty() && review_.empty()) return;
  const std::vector<int> was = numbers_;
  review_ = std::move(proposals);
  // The row at the top stays there too.
  const int top = verticalScrollBar()->value();
  const int above = top < index_.size() ? index_.rows[static_cast<std::size_t>(top)].line : -1;
  const int into = above >= 0 ? top - index_.row_of(above) : 0;
  lay_out();
  if (numbers_ != was) {
    follow_rows(was);
    if (above >= 0 && above < static_cast<int>(was.size())) {
      const auto now = std::ranges::find(numbers_, std::abs(was[static_cast<std::size_t>(above)]));
      if (now != numbers_.end()) verticalScrollBar()->setValue(index_.row_of(static_cast<int>(now - numbers_.begin())) + into);
    }
  }
  update_highlight();
  update_scrollbars();
  viewport()->update();
}

void DecompilerView::follow_rows(const std::vector<int>& was) {
  // Each of the C's lines now: its own row, and the first and last with what's proposed for it.
  struct Rows {
    int own = 0, first = 0, last = 0;
  };
  std::map<int, Rows> rows;
  for (int i = 0; i < static_cast<int>(numbers_.size()); ++i) {
    const int number = numbers_[static_cast<std::size_t>(i)];
    Rows& r = rows.try_emplace(std::abs(number), Rows{i, i, i}).first->second;
    r.last = i;
    if (number > 0) r.own = i;
  }
  const int end = std::max(0, static_cast<int>(numbers_.size()) - 1);
  const auto at = [&](int line, int Rows::* which) {
    if (line < 0 || line >= static_cast<int>(was.size())) return std::clamp(line, 0, end);
    const auto it = rows.find(std::abs(was[static_cast<std::size_t>(line)]));
    return it != rows.end() ? it->second.*which : std::min(line, end);
  };
  view_rows_.move_lines([&](int line) { return at(line, &Rows::first); }, [&](int line) { return at(line, &Rows::last); });
  std::map<int, int> folds;
  for (const auto& [line, run] : folds_) {
    // What's proposed for the line that opens the block has no arrow: the block shows.
    if (const int now = at(line, &Rows::own); diff_rows_.contains(now)) {
      view_rows_.show(run);
    } else {
      folds.emplace(now, run);
    }
  }
  folds_ = std::move(folds);
  const auto moved = [&](Spot s) {
    const bool added = s.line >= 0 && s.line < static_cast<int>(was.size()) && was[static_cast<std::size_t>(s.line)] < 0;
    s.line = at(s.line, added ? &Rows::last : &Rows::own);
    if (s.line < static_cast<int>(line_columns_.size())) s.column = std::min(s.column, line_columns_[static_cast<std::size_t>(s.line)]);
    return s;
  };
  cursor_ = moved(cursor_);
  if (anchor_) anchor_ = moved(*anchor_);
  rebuild_rows();
}

int DecompilerView::line_number(int line) const { return line >= 0 && line < static_cast<int>(numbers_.size()) ? std::max(0, numbers_[static_cast<std::size_t>(line)]) : 0; }

void DecompilerView::apply_review() {
  diff_rows_.clear();
  diff_tokens_.clear();
  glyphs_.clear();
  card_.reset();
  const int n = static_cast<int>(lines_.size());
  numbers_.resize(lines_.size());
  std::iota(numbers_.begin(), numbers_.end(), 1);
  if (review_.empty() || n == 0) return;
  using Pieces = std::vector<Piece>;
  /// Some of a line's words (first to last - 1), and what stands there on its new one.
  struct Edit {
    int first = 0, last = 0;
    Pieces with;
    int proposal = -1;
  };
  struct Row {
    Pieces pieces;
    DiffRow diff;
  };
  std::map<int, std::vector<Edit>> edits;  // by line: one with none yet has only names to change
  std::map<int, std::vector<int>> takes;   // what each new line's ✓ and ✗ take
  std::map<int, std::vector<Row>> before, after;
  const auto line_at = [&](int i) -> Pieces& { return lines_[static_cast<std::size_t>(i)]; };
  const auto is = [](const Piece& p, TokenKind kind) { return p.token != nullptr && !p.symbol && p.token->kind == kind; };
  const auto named = [&](const Piece& p, const InlineProposal& r) {
    return is(p, r.kind == "Rename function" ? TokenKind::FunctionName : TokenKind::Variable) && (p.token->text == r.now || p.text == QString::fromStdString(r.now));
  };
  const auto find = [&](const auto& wanted) -> std::optional<std::pair<int, int>> {
    for (int i = 0; i < n; ++i) {
      const auto it = std::ranges::find_if(line_at(i), wanted);
      if (it != line_at(i).end()) return std::pair{i, static_cast<int>(it - line_at(i).begin())};
    }
    return std::nullopt;
  };
  const auto made = [&](const QString& text, TokenKind kind, int color, int proposal) {
    CToken& t = diff_tokens_.emplace_back();
    t.kind = kind;
    t.color = color;
    t.text = text.toStdString();
    Piece p;
    p.text = text;
    p.token = &t;
    p.diff = proposal >= 0 ? 1 : 0;
    p.proposal = proposal;
    return p;
  };
  // A type as it's written before a name.
  const auto type_before = [&](const QString& type, int i) {
    Pieces out{made(type, TokenKind::Type, decomp::syntax::kType, i)};
    if (!type.endsWith(QLatin1Char('*'))) out.push_back(made(QStringLiteral(" "), TokenKind::Syntax, decomp::syntax::kPlain, -1));
    return out;
  };
  const auto trimmed = [&](int line, int k) { return line_at(line)[static_cast<std::size_t>(k)].text.trimmed(); };
  const auto signature = find([&](const Piece& p) { return is(p, TokenKind::FunctionName); });
  for (int i = 0; i < static_cast<int>(review_.size()); ++i) {
    const InlineProposal& r = review_[static_cast<std::size_t>(i)];
    const QString proposed = QString::fromStdString(r.proposed);
    if (renames(r.kind)) {
      const auto first = find([&](const Piece& p) { return named(p, r); });
      if (!first) continue;
      edits[first->first];
      takes[first->first].push_back(i);
    } else if (r.kind == "Set signature") {
      if (!signature) continue;
      // The whole of it, over all its lines.
      int last = signature->first;
      for (int depth = 0; last < n; ++last) {
        for (const Piece& p : line_at(last)) depth += p.symbol ? 0 : static_cast<int>(p.text.count(QLatin1Char('(')) - p.text.count(QLatin1Char(')')));
        if (depth <= 0) break;
      }
      last = std::min(last, n - 1);
      for (int line = signature->first; line <= last; ++line) {
        edits[line].push_back({0, static_cast<int>(line_at(line).size()), line == last ? Pieces{made(proposed, TokenKind::Syntax, decomp::syntax::kPlain, i)} : Pieces{}, i});
      }
      takes[last].push_back(i);
    } else if (r.kind == "Set return type") {
      if (!signature) continue;
      // What's before its name, but the name's namespaces and a calling convention.
      const auto [line, name] = *signature;
      const auto word_before = [&](int k) {
        while (--k >= 0 && trimmed(line, k).isEmpty()) {}
        return k;
      };
      int to = name;
      for (int k = word_before(to); k >= 0 && trimmed(line, k).endsWith(QLatin1String("::")); k = word_before(to)) {
        to = trimmed(line, k).size() > 2 ? k : std::max(0, word_before(k));  // its name may be a word of its own
      }
      if (const int k = word_before(to); k > 0 && trimmed(line, k).startsWith(QLatin1String("__"))) to = k;
      if (to == 0) continue;
      QString type = QString::fromStdString(r.type).trimmed();
      if (type.isEmpty()) type = proposed.left(proposed.indexOf(QLatin1Char('('))).section(QLatin1Char(' '), 0, -2).trimmed();
      edits[line].push_back({0, to, type_before(type, i), i});
      takes[line].push_back(i);
    } else if (r.kind == "Retype variable" || r.kind == "Define structure") {
      const auto declared = find([&](const Piece& p) { return is(p, TokenKind::Variable) && p.token->text == r.name; });
      if (!declared) continue;
      const auto [line, name] = *declared;
      // Its type: what's before it, back to a parameter's ( or , or the line's start.
      int from = name;
      while (from > 0 && trimmed(line, from - 1) != QLatin1String("(") && trimmed(line, from - 1) != QLatin1String(",")) --from;
      while (from < name && trimmed(line, from).isEmpty()) ++from;
      if (std::none_of(line_at(line).begin() + from, line_at(line).begin() + name, [&](const Piece& p) { return is(p, TokenKind::Type); })) continue;
      const QString type = QString::fromStdString(r.type).trimmed();
      const qsizetype sizes = type.indexOf(QLatin1Char('['));  // an array's go after the name
      edits[line].push_back({from, name, type_before(sizes < 0 ? type : type.left(sizes).trimmed(), i), i});
      int after_name = name + 1;
      while (after_name < static_cast<int>(line_at(line).size()) && line_at(line)[static_cast<std::size_t>(after_name)].symbol) ++after_name;
      int end = after_name;
      for (int k = after_name; k < static_cast<int>(line_at(line).size()); ++k) {
        const QString word = trimmed(line, k);
        if (word == QLatin1String(";") || word == QLatin1String(",") || word == QLatin1String(")") || word == QLatin1String("=")) break;
        if (word.endsWith(QLatin1Char(']'))) end = k + 1;
      }
      if (sizes >= 0 || end > after_name) {
        edits[line].push_back({after_name, end, sizes < 0 ? Pieces{} : Pieces{made(QLatin1Char(' ') + type.mid(sizes), TokenKind::Type, decomp::syntax::kType, i)}, i});
      }
      takes[line].push_back(i);
    } else if (comments(r.kind)) {
      int line = r.kind == "Plate comment" && signature ? signature->first : -1;
      if (r.kind != "Plate comment" && r.at) {
        // The line of its address, or else the first after it.
        std::optional<program::Address> best;
        for (int l = 0; l < n; ++l) {
          const auto a = line_address(l);
          if (!a || a->space != r.at->space || *a < *r.at || (best && *best <= *a)) continue;
          best = a;
          line = l;
        }
      }
      if (line < 0) continue;
      std::vector<Row>& rows = r.kind == "EOL comment" || r.kind == "Post-comment" ? after[line] : before[line];
      const int indent = line_at(line).empty() ? 0 : line_at(line).front().column;
      bool first = true;
      for (const QString& text : comment_rows(proposed)) {
        Row row{{made(text, TokenKind::Comment, decomp::syntax::kComment, i)}, {{i}, true, first}};
        row.pieces.front().column = indent;
        rows.push_back(std::move(row));
        first = false;
      }
    }
  }
  // The names: on a line that changes, on its new row; anywhere else in place.
  const auto end_of_name = [](const Pieces& line, std::size_t k) {
    // With its mark and its ghost, which were the old name's.
    std::size_t end = k + 1;
    while (end < line.size() && line[end].symbol && line[end].token == line[k].token) ++end;
    return end;
  };
  for (int i = 0; i < static_cast<int>(review_.size()); ++i) {
    const InlineProposal& r = review_[static_cast<std::size_t>(i)];
    if (!renames(r.kind)) continue;
    const QString proposed = QString::fromStdString(r.proposed);
    for (int line = 0; line < n; ++line) {
      Pieces& pieces = line_at(line);
      const auto changes = edits.find(line);
      for (std::size_t k = 0; k < pieces.size(); ++k) {
        if (!named(pieces[k], r) || pieces[k].proposal >= 0) continue;
        const std::size_t end = end_of_name(pieces, k);
        Piece now = pieces[k];
        now.text = proposed;
        now.mark = nullptr;
        now.diff = changes != edits.end() ? 1 : 3;
        now.proposal = i;
        if (changes != edits.end()) {
          changes->second.push_back({static_cast<int>(k), static_cast<int>(end), {std::move(now)}, i});
        } else {
          pieces[k] = std::move(now);
          pieces.erase(pieces.begin() + static_cast<std::ptrdiff_t>(k) + 1, pieces.begin() + static_cast<std::ptrdiff_t>(end));
        }
      }
    }
  }
  // The lines again, with the diff's rows in.
  std::vector<Pieces> out;
  std::vector<int> numbers;
  std::map<int, int> moved;
  const auto add = [&](Pieces pieces, int number, std::optional<DiffRow> diff) {
    if (diff) diff_rows_[static_cast<int>(out.size())] = std::move(*diff);
    out.push_back(std::move(pieces));
    numbers.push_back(number);
  };
  for (int line = 0; line < n; ++line) {
    for (Row& row : before[line]) add(std::move(row.pieces), -(line + 1), std::move(row.diff));
    moved[line] = static_cast<int>(out.size());
    if (const auto changes = edits.find(line); changes != edits.end()) {
      Pieces& old = line_at(line);
      std::ranges::stable_sort(changes->second, {}, &Edit::first);
      Pieces now;
      int at = 0;
      for (Edit& e : changes->second) {
        if (e.first < at) continue;  // in what another replaces whole
        now.insert(now.end(), old.begin() + at, old.begin() + e.first);
        std::ranges::move(e.with, std::back_inserter(now));
        at = e.last;
      }
      now.insert(now.end(), old.begin() + at, old.end());
      if (!now.empty() && !old.empty()) now.front().column = old.front().column;  // as far in as the old one
      for (const Edit& e : changes->second) {
        for (int k = e.first; k < e.last; ++k) {
          Piece& p = old[static_cast<std::size_t>(k)];
          if (p.symbol || (k + 1 == e.last && p.text.trimmed().isEmpty())) continue;
          p.diff = 2;
          p.proposal = e.proposal;
        }
      }
      add(std::move(old), line + 1, DiffRow{takes[line], false, false});
      if (std::ranges::any_of(now, [](const Piece& p) { return !p.text.trimmed().isEmpty(); })) add(std::move(now), -(line + 1), DiffRow{takes[line], true, true});
    } else {
      add(std::move(line_at(line)), line + 1, std::nullopt);
    }
    for (Row& row : after[line]) add(std::move(row.pieces), -(line + 1), std::move(row.diff));
  }
  lines_ = std::move(out);
  numbers_ = std::move(numbers);
  line_columns_.assign(lines_.size(), 0);
  for (std::size_t l = 0; l < lines_.size(); ++l) {
    int column = lines_[l].empty() ? 0 : lines_[l].front().column;
    for (Piece& p : lines_[l]) {
      p.line = static_cast<int>(l);
      p.column = column;
      column += static_cast<int>(p.text.size());
    }
    line_columns_[l] = column;
  }
  std::map<int, const Indicator*> marks;
  for (const auto& [line, mark] : line_marks_) marks[moved[line]] = mark;
  line_marks_ = std::move(marks);
}

DecompilerView::Proposals DecompilerView::proposals_of(const std::vector<int>& indices) const {
  Proposals out;
  for (const int i : indices) out.emplace_back(review_[static_cast<std::size_t>(i)].run, review_[static_cast<std::size_t>(i)].index);
  return out;
}

DecompilerView::Proposals DecompilerView::proposals_at_cursor() const {
  if (const Piece* word = piece_at(cursor_); word != nullptr && word->proposal >= 0) return proposals_of({word->proposal});
  const auto row = diff_rows_.find(cursor_.line);
  return row != diff_rows_.end() ? proposals_of(row->second.proposals) : Proposals{};
}

int DecompilerView::proposal_index_at_cursor() const {
  if (const Piece* word = piece_at(cursor_); word != nullptr && word->proposal >= 0) return word->proposal;
  const auto row = diff_rows_.find(cursor_.line);
  return row == diff_rows_.end() || row->second.proposals.empty() ? -1 : row->second.proposals.front();
}

bool DecompilerView::show_proposal(int i) {
  // Its word on a new line, else what it takes away, else a name it changes in place.
  for (const int diff : {1, 2, 3}) {
    for (const std::vector<Piece>& line : lines_) {
      const auto word = std::ranges::find_if(line, [&](const Piece& p) { return p.proposal == i && p.diff == diff; });
      if (word == line.end()) continue;
      move_cursor(Spot{word->line, word->column}, false);
      return true;
    }
  }
  return false;
}

QString DecompilerView::diff_of(int line) const {
  const auto row = diff_rows_.find(line);
  if (row == diff_rows_.end()) return {};
  return row->second.added ? QStringLiteral("+") : QStringLiteral("-");
}

const DecompilerView::Glyph* DecompilerView::glyph_at(QPointF at) const {
  // The card's first: it's over the rows.
  for (const bool card : {true, false}) {
    for (const Glyph& g : glyphs_) {
      if ((g.line < 0) == card && g.rect.contains(at)) return &g;
    }
    if (card && card_ && card_->frame.contains(at)) return nullptr;
  }
  return nullptr;
}

std::optional<QRectF> DecompilerView::glyph_rect(int line, bool accept) const {
  const auto it = std::ranges::find_if(glyphs_, [&](const Glyph& g) { return g.line == line && g.accept == accept; });
  return it != glyphs_.end() ? std::optional(it->rect) : std::nullopt;
}

std::optional<QRectF> DecompilerView::word_glyph_rect(bool accept) const { return glyph_rect(-1, accept); }

std::optional<QRectF> DecompilerView::word_card() const { return card_ && !card_->frame.isEmpty() ? std::optional(card_->frame) : std::nullopt; }

QRectF DecompilerView::cells(int line, int from, int to) const {
  return {left_margin() - horizontalScrollBar()->value() + from * char_width_, (index_.row_of(line) - verticalScrollBar()->value()) * line_height_, (to - from) * char_width_, line_height_};
}

void DecompilerView::update_word_card() {
  // A changed word the cursor's on says what it is.
  if (const Piece* word = anchor_ ? nullptr : piece_at(cursor_); word != nullptr && word->proposal >= 0) {
    card_ = WordCard{Spot{word->line, word->column}, false, {}, {}};
  } else {
    card_.reset();
  }
}

void DecompilerView::hide_word_card() {
  if (!card_) return;
  card_.reset();
  viewport()->update();
}

double DecompilerView::paint_glyphs(QPainter& p, double x, double y, double height, int line, const std::vector<int>& proposals) {
  const double radius = current_radii().small;
  p.save();
  p.setFont(font_);
  p.setRenderHint(QPainter::Antialiasing);
  for (const bool accept : {true, false}) {
    const QString glyph = QString::fromStdString(store_.get(accept ? ai::keys::review_accept_glyph : ai::keys::review_reject_glyph));
    const QRectF box = code_mark_rect(*metrics_, height, x, y, (std::max<double>(static_cast<double>(glyph.size()), 1) + 1) * char_width_).adjusted(0, 1, 0, -1);
    p.setPen(Qt::NoPen);
    p.setBrush(theme_color(accept ? "ai.diff_added_word" : "ai.diff_removed_word", palette().color(QPalette::Button)));
    p.drawRoundedRect(box, radius, radius);
    p.setPen(theme_color("code.text", palette().color(QPalette::Text)));
    p.drawText(box, Qt::AlignCenter, glyph);
    glyphs_.push_back({box, line, proposals, accept});
    x = box.right() + space(Space::XS);
  }
  p.restore();
  return x;
}

void DecompilerView::paint_diff_row(QPainter& p, const DiffRow& row, int line, double x, double y) {
  const Gutter g = gutter();
  const double ascent = code_baseline(*metrics_, line_height_);
  p.setPen(theme_color("code.text", palette().color(QPalette::Text)));
  p.drawText(QRectF(g.chevron, y, g.chevron_width, line_height_), Qt::AlignCenter, row.added ? QStringLiteral("+") : QStringLiteral("−"));
  if (!row.buttons) return;
  const auto warned = std::ranges::find_if(row.proposals, [this](int i) { return !review_[static_cast<std::size_t>(i)].warning.isEmpty(); });
  const QString risky = warned != row.proposals.end() ? QStringLiteral("⚠") : QString();
  const QString all = row.proposals.size() > 1 ? tr("%1 changes").arg(row.proposals.size()) : QString();
  // On a line wider than the view, at its right edge over the code.
  const auto glyph = [this](const settings::Key<std::string>& key) { return std::max<double>(static_cast<double>(QString::fromStdString(store_.get(key)).size()), 1) + 1; };
  const double wide = (glyph(ai::keys::review_accept_glyph) + glyph(ai::keys::review_reject_glyph)) * char_width_ + 2 * space(Space::XS) +
                      metrics_->horizontalAdvance(risky + all) + (risky.isEmpty() ? 0 : space(Space::S)) + (all.isEmpty() ? 0 : space(Space::S));
  if (const double most = code_right() - space(Space::S) - wide; x > most) {
    x = std::max<double>(left_margin(), most);
    p.fillRect(QRectF(x - space(Space::S), y, code_right() - x + space(Space::S), line_height_), theme_color("code.background", palette().color(QPalette::Base)));
    p.fillRect(QRectF(x - space(Space::S), y, code_right() - x + space(Space::S), line_height_), theme_color("ai.diff_added", palette().color(QPalette::AlternateBase)));
  }
  x = paint_glyphs(p, x, y, line_height_, line, row.proposals);
  if (!risky.isEmpty()) {
    x += space(Space::S);
    p.setPen(theme_color("ui.warning", palette().color(QPalette::Text)));
    p.drawText(QPointF(x, y + ascent), risky);
    x += metrics_->horizontalAdvance(risky);
  }
  if (!all.isEmpty()) {
    p.setPen(theme_color("ui.secondary_text", palette().color(QPalette::PlaceholderText)));
    p.drawText(QPointF(x + space(Space::S), y + ascent), all);
  }
}

void DecompilerView::paint_word_card(QPainter& p) {
  const Piece* word = card_ ? piece_at(card_->word) : nullptr;
  if (word == nullptr || word->proposal < 0 || index_.is_hidden(word->line)) return;
  const InlineProposal& r = review_[static_cast<std::size_t>(word->proposal)];
  const QRectF at = cells(word->line, word->column, word->column + static_cast<int>(word->text.size()));
  card_->at = code_mark_rect(*metrics_, line_height_, at.left(), at.top(), at.width());
  card_->frame = {};
  if (card_->at.bottom() <= 0 || card_->at.top() >= viewport()->height()) return;
  const QFont small = role_font(TextRole::Small, QWidget::font());
  const QFontMetricsF words(small);
  const double pad = space(Space::S), gap = space(Space::M), most = std::max(40 * char_width_, 320.0);
  // was → becomes, how sure, ✓ ✗
  const QString arrow = QStringLiteral(" → ");
  const double part = (most - metrics_->horizontalAdvance(arrow)) / 2;
  const QString was = metrics_->elidedText(r.was, Qt::ElideRight, part);
  const QString becomes = r.becomes.isEmpty() ? QString::fromStdString(r.kind) : metrics_->elidedText(r.becomes, Qt::ElideRight, part);
  const QString sure = r.confidence >= 0 ? tr("%1%").arg(r.confidence) : QString();
  const auto wide = [this](const QString& text) { return text.isEmpty() ? 0 : metrics_->horizontalAdvance(text); };
  const double change = wide(was) + (was.isEmpty() ? 0 : wide(arrow)) + wide(becomes);
  const double buttons = 4 * char_width_ + 2 * space(Space::XS);
  const double head = change + (sure.isEmpty() ? 0 : gap + words.horizontalAdvance(sure)) + gap + buttons;
  const QString warning = r.warning.isEmpty() ? QString() : QStringLiteral("⚠ ") + r.warning;
  const double inner = std::max(head, std::min(most, std::max(words.horizontalAdvance(r.reason), words.horizontalAdvance(warning))));
  const auto tall = [&](const QString& text) {
    return text.isEmpty() ? 0 : std::ceil(words.boundingRect(QRectF(0, 0, inner, 10000), Qt::TextWordWrap, text).height()) + space(Space::XS);
  };
  const double first = std::ceil(metrics_->height());  // its own line, wherever the code's are
  const double height = first + tall(r.reason) + tall(warning) + 2 * pad, width = inner + 2 * pad;
  // Under the word, or over it at the foot.
  const double left = std::clamp(card_->at.left() - pad, 2.0, std::max(2.0, code_right() - width - 2));
  const bool under = card_->at.bottom() + 2 + height <= viewport()->height() || card_->at.top() - 2 - height < 0;
  card_->frame = QRectF(std::round(left), under ? card_->at.bottom() + 2 : card_->at.top() - 2 - height, std::ceil(width), height);
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(QPen(theme_color("ui.control_border", palette().color(QPalette::Mid)), 1));
  p.setBrush(theme_color("ui.floating", palette().color(QPalette::Window)));
  p.drawRoundedRect(card_->frame.adjusted(0.5, 0.5, -0.5, -0.5), current_radii().control, current_radii().control);
  const QColor text = theme_color("code.text", palette().color(QPalette::Text)), quiet = theme_color("ui.secondary_text", palette().color(QPalette::PlaceholderText));
  double x = card_->frame.left() + pad, y = card_->frame.top() + pad;
  const double baseline = y + metrics_->ascent();
  p.setFont(font_);
  if (!was.isEmpty()) {
    p.setPen(quiet);
    p.drawText(QPointF(x, baseline), was + arrow);
    x += wide(was) + wide(arrow);
  }
  p.setPen(text);
  p.drawText(QPointF(x, baseline), becomes);
  x += wide(becomes);
  p.setFont(small);
  p.setPen(quiet);
  if (!sure.isEmpty()) {
    x += gap;
    p.drawText(QPointF(x, baseline), sure);
  }
  paint_glyphs(p, card_->frame.right() - pad - buttons + space(Space::XS), y, first, -1, {word->proposal});
  y += first;
  for (const QString& note : {r.reason, warning}) {
    if (note.isEmpty()) continue;
    p.setPen(note == warning ? theme_color("ui.warning", text) : quiet);
    p.drawText(QRectF(card_->frame.left() + pad, y + space(Space::XS), inner, tall(note)), Qt::TextWordWrap, note);
    y += tall(note);
  }
  p.restore();
}

}  // namespace geryon::ui
