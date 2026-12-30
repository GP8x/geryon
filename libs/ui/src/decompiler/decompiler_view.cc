#include "geryon/ui_core/design.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/decompiler_view.hh"

#include "code_export.hh"

#include <set>
#include <tuple>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileInfo>

#include "geryon/ui/type_drag.hh"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QHelpEvent>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QRegularExpression>
#include <QScrollBar>
#include <QTimer>

#include <algorithm>
#include <cmath>
#include <limits>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/function_strip.hh"
#include "geryon/ui/value_hints.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/signature.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "live_fonts.hh"
#include "overlays/overlay_paint.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

using decomp::CToken;

constexpr int kMarkedMargin = 18;  // with room for marks there


QColor theme_color(std::string_view token, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(token) : fallback;
}

bool highlightable(const CToken& t) {
  switch (t.kind) {
    case CToken::Kind::Variable:
    case CToken::Kind::FunctionName:
    case CToken::Kind::Type:
    case CToken::Kind::Field:
    case CToken::Kind::BitField:
    case CToken::Kind::Label:
    case CToken::Kind::Case:
      return true;
    default:
      return false;
  }
}

}  // namespace

DecompilerView::DecompilerView(settings::Store& store, QWidget* parent) : QAbstractScrollArea(parent), store_(store) {
  setFrameShape(QFrame::NoFrame);  // its panel has one
  setCornerWidget(code_corner(this));
  empty_ = new EmptyState(viewport());
  empty_->hide();
  shimmer_ = new Shimmer(viewport());
  setFocusPolicy(Qt::StrongFocus);
  viewport()->setCursor(Qt::IBeamCursor);
  setAcceptDrops(true);
  viewport()->setAcceptDrops(true);
  viewport()->setMouseTracking(true);
  hover_timer_ = new QTimer(this);
  hover_timer_->setSingleShot(true);
  connect(hover_timer_, &QTimer::timeout, this, [this] {
    if (hover_piece_ == nullptr || hover_piece_->token == nullptr) return;
    if (hover_piece_->proposal >= 0) {
      card_ = WordCard{Spot{hover_piece_->line, hover_piece_->column}, true, {}, {}};
      return viewport()->update();
    }
    Q_EMIT hover_requested(*hover_piece_->token, target_of(*hover_piece_), hover_at_);
  });
  strip_ = new FunctionStrip(this);
  connect(strip_, &FunctionStrip::chip_clicked, this, &DecompilerView::strip_chip);
  strip_->hide();
  update_font();
  if (auto* themes = ThemeManager::instance()) {
    connect(themes, &ThemeManager::changed, this, [this] {
      update_strip();
      viewport()->update();
    });
  }
  connect(&CodeZoom::instance(), &CodeZoom::changed, this, [this] { update_font(); });
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::any_of(changed, [](const std::string& key) { return key.starts_with("appearance.code_font"); })) {
      QMetaObject::invokeMethod(this, [this] { update_font(); }, Qt::QueuedConnection);
    }
    if (std::ranges::any_of(changed, [](const std::string& key) { return key == keys::decompiler_minimap.name; })) {
      QMetaObject::invokeMethod(this, [this] {
        update_scrollbars();
        viewport()->update();
      }, Qt::QueuedConnection);
    }
  });
}

DecompilerView::Gutter DecompilerView::gutter() const {
  Gutter g;
  g.marks = indicators_ != nullptr && indicators_->use_margin() ? kMarkedMargin : 0;
  int digits = 2;
  for (std::size_t n = function_ != nullptr ? function_->lines.size() : 0; n >= 100; n /= 10) ++digits;
  g.numbers = std::round(g.marks + char_width_ * (1.2 + digits));
  g.chevron = std::round(g.numbers + char_width_ * 0.7);
  g.chevron_width = std::round(char_width_ * 1.2);
  return g;
}

int DecompilerView::left_margin() const {
  const Gutter g = gutter();
  return static_cast<int>(std::round(g.chevron + g.chevron_width + char_width_ * 0.8));
}

int DecompilerView::here_line() const { return hasFocus() || marked_lines_.empty() ? cursor_.line : *marked_lines_.begin(); }

std::optional<std::pair<int, int>> DecompilerView::fold_range(int line) const {
  // What's proposed for a line shows whole.
  if (line < 0 || line >= static_cast<int>(blocks_.closes.size()) || blocks_.closes[static_cast<std::size_t>(line)] <= line || diff_rows_.contains(line)) return std::nullopt;
  const std::vector<Piece>& pieces = lines_[static_cast<std::size_t>(line)];
  const auto last = std::find_if(pieces.rbegin(), pieces.rend(), [](const Piece& p) { return !p.symbol && p.token->kind != CToken::Kind::Comment && !p.text.trimmed().isEmpty(); });
  if (last == pieces.rend() || !last->text.trimmed().endsWith(QLatin1Char('{'))) return std::nullopt;
  return std::pair{line + 1, blocks_.closes[static_cast<std::size_t>(line)]};
}

QPoint DecompilerView::fold_point(int line) const {
  const Gutter g = gutter();
  const double y = (index_.row_of(line) - verticalScrollBar()->value() + 0.5) * line_height_;
  return QPointF(g.chevron + g.chevron_width / 2, y).toPoint();
}

bool DecompilerView::folded(int line) const {
  const auto it = folds_.find(line);
  return it != folds_.end() && view_rows_.runs().contains(it->second);
}

void DecompilerView::toggle_fold(int line) {
  if (folded(line)) {
    show_lines(folds_.at(line));
    folds_.erase(line);
    viewport()->update();
    return;
  }
  const std::optional<std::pair<int, int>> range = fold_range(line);
  if (!range) return;
  folds_[line] = hide_lines(range->first, range->second);
  viewport()->update();
}

void DecompilerView::set_indicators(Indicators* indicators, std::function<program::Provenance(const decomp::CToken&)> marks) {
  if (indicators_ != nullptr) disconnect(indicators_, nullptr, this, nullptr);
  indicators_ = indicators;
  marks_ = std::move(marks);
  if (indicators_ != nullptr) connect(indicators_, &Indicators::changed, this, &DecompilerView::refresh_names);
  refresh_names();
}

void DecompilerView::set_overlays(ProgramOverlays* overlays) {
  if (overlays_ == overlays) return;
  QObject::disconnect(overlays_watch_);
  overlays_ = overlays;
  if (overlays != nullptr) overlays_watch_ = connect(overlays, &ProgramOverlays::changed, viewport(), qOverload<>(&QWidget::update));
  viewport()->update();
}

DecompilerView::OverlayLine DecompilerView::overlay_line(int line) {
  OverlayLine out;
  auto* overlays = static_cast<ProgramOverlays*>(overlays_.data());
  if (overlays == nullptr || function_ == nullptr || line < 0 || line >= static_cast<int>(lines_.size())) return out;
  // Each token from an address, and what marks it.
  struct Marked {
    const Piece* piece;
    std::vector<analysis::overlays::Stack::Mark> marks;
  };
  std::vector<Marked> marked;
  for (const Piece& piece : lines_[static_cast<std::size_t>(line)]) {
    if (piece.symbol || piece.token == nullptr || piece.token->kind == CToken::Kind::Comment) continue;
    if (const auto a = address_of(piece)) marked.push_back({&piece, overlays->marks(*a, *a, ProgramOverlays::View::Decompiler)});
  }
  if (marked.empty()) return out;
  // A layer over every one of them fills the line; over some, just those.
  std::vector<const analysis::overlays::Layer*> layers;
  for (const Marked& m : marked) {
    for (const auto& mark : m.marks) {
      if (std::ranges::find(layers, mark.layer) == layers.end()) layers.push_back(mark.layer);
    }
  }
  std::ranges::stable_sort(layers, {}, &analysis::overlays::Layer::order);
  for (const analysis::overlays::Layer* l : layers) {
    double strongest = 0;
    std::size_t hits = 0;
    for (const Marked& m : marked) {
      for (const auto& mark : m.marks) {
        if (mark.layer != l) continue;
        ++hits;
        strongest = std::max(strongest, mark.strength);
      }
    }
    if (hits == marked.size()) {
      out.line.push_back(overlays->fill({l, strongest}));
      continue;
    }
    for (const Marked& m : marked) {
      for (const auto& mark : m.marks) {
        if (mark.layer == l) out.tokens.emplace_back(m.piece, overlays->fill(mark));
      }
    }
  }
  return out;
}

std::vector<QColor> DecompilerView::overlay_fills(int line) const {
  std::vector<QColor> out;
  const auto it = overlay_lines_.find(line);
  if (it == overlay_lines_.end()) return out;
  out = it->second.line;
  for (const auto& [piece, color] : it->second.tokens) out.push_back(color);
  return out;
}

void DecompilerView::lay_out_in_place() {
  // What the cursor is on, to find it again: hints before it may come or go.
  const Piece* on = piece_at(cursor_);
  const CToken* token = on != nullptr ? on->token : nullptr;
  const auto kind = [](const Piece& piece) { return std::tuple(piece.symbol, piece.hint, piece.ghost, piece.key); };
  const auto was = on != nullptr ? kind(*on) : std::tuple(false, false, false, false);
  const QString text = on != nullptr ? on->text : QString();
  const int offset = on != nullptr ? cursor_.column - on->column : 0;
  const auto columns = [this](int line) { return line >= 0 && line < static_cast<int>(line_columns_.size()) ? line_columns_[static_cast<std::size_t>(line)] : 0; };
  const int from_end = columns(cursor_.line) - cursor_.column;
  const Spot place = cursor_;
  const bool card = card_ && !card_->pointed;
  lay_out();
  cursor_ = place;
  if (cursor_.line < 0 || cursor_.line >= static_cast<int>(lines_.size())) return;
  if (token == nullptr) {
    if (from_end <= 0) cursor_.column = std::max(0, columns(cursor_.line) - from_end);
    return;
  }
  for (const Piece& piece : lines_[static_cast<std::size_t>(cursor_.line)]) {
    if (piece.token != token || kind(piece) != was || piece.text != text) continue;
    cursor_.column = piece.column + offset;
    break;
  }
  if (card) update_word_card();
}

bool DecompilerView::has_ghost(const CToken& t) const {
  // A name that waits for review shows as that.
  if (std::ranges::any_of(review_, [&](const InlineProposal& r) { return r.kind.starts_with("Rename") && r.now == t.text; })) return false;
  if (ghosts_.empty() || (t.kind != CToken::Kind::FunctionName && (t.kind != CToken::Kind::Variable || t.color == decomp::syntax::kConstant))) return false;
  return ghosts_.contains(QString::fromStdString(t.text));
}

void DecompilerView::update_ghost_here() {
  const Piece* piece = piece_at(cursor_);
  const CToken* here = piece != nullptr && piece->token != nullptr && has_ghost(*piece->token) ? piece->token : nullptr;
  if (here == ghost_here_) return;
  ghost_here_ = here;
  lay_out_in_place();
  update_highlight();
  update_scrollbars();
  viewport()->update();
}

void DecompilerView::refresh_names() {
  lay_out_in_place();
  update_scrollbars();
  viewport()->update();
}

void DecompilerView::update_font() {
  // The cursor's line, in view, still is with taller ones.
  const auto below = [this] { return (index_.row_of(cursor_.line) - verticalScrollBar()->value() + 1) * line_height_; };
  const bool seen = function_ != nullptr && !index_.is_hidden(cursor_.line) && below() > 0 && below() <= viewport()->height();
  font_ = code_font(store_);
  metrics_.emplace(font_);
  char_width_ = metrics_->horizontalAdvance(QLatin1Char('M'));
  line_height_ = code_line_height(store_, *metrics_);
  mark_height_ = code_mark_height(*metrics_, line_height_);
  strip_->set_code_font(font_);
  update_strip();
  rebuild_rows();  // the zones are as many of the new rows as they need, and where those are
  if (seen) ensure_visible(cursor_.line);
}

void DecompilerView::lay_out() {
  std::set<QString> ghosted;  // a name's ghost after its first use only
  InPlaceEdit::moved(viewport());  // a name being edited goes where it's laid out now, or closes
  hover_piece_ = nullptr;
  lines_.clear();
  line_columns_.clear();
  slice_.clear();
  marked_lines_.clear();
  line_marks_.clear();
  partner_ = cursor_bracket_ = nullptr;
  links_.clear();
  link_tokens_.clear();
  comment_tokens_.clear();
  if (function_ == nullptr) {
    numbers_.clear();
    diff_rows_.clear();
    glyphs_.clear();
    card_.reset();
    blocks_ = {};
    return rebuild_rows();  // no lines, and nothing between them
  }
  const std::map<const CToken*, CommentWord> comments = comment_words();
  // After a name or a comment's last word: its indicator's symbol, in a cell of its own.
  const auto add_symbol = [](std::vector<Piece>& pieces, const CToken* token, const Indicator* mark, int line, int& column) {
    if (mark == nullptr || !Indicators::has_symbol(*mark)) return;
    Piece symbol;
    symbol.text = mark->symbol;
    symbol.column = column;
    symbol.line = line;
    symbol.token = token;
    symbol.mark = mark;
    symbol.symbol = true;
    column += static_cast<int>(symbol.text.size());
    pieces.push_back(std::move(symbol));
  };
  lines_.reserve(function_->lines.size());
  for (const decomp::CLine& line : function_->lines) {
    std::vector<Piece> pieces;
    pieces.reserve(line.tokens.size());
    int column = line.indent;
    for (const CToken& t : line.tokens) {
      const auto comment = comments.find(&t);
      // A comment's annotations: its text as the listing shows it, the links pieces of
      // their own, each still the comment's (where it came from) but going where it says.
      if (t.kind == CToken::Kind::Comment && comment_links_ && t.text.find("{@") != std::string::npos) {
        std::vector<CommentRun> runs = comment_links_(t.text);
        if (runs.size() > 1 || (runs.size() == 1 && (runs.front().link || !runs.front().target.empty()))) {
          const Indicator* mark = comment != comments.end() ? comment->second.mark : nullptr;
          if (mark != nullptr) line_marks_.try_emplace(static_cast<int>(lines_.size()), mark);
          for (CommentRun& run : runs) {
            Piece part;
            part.mark = mark;
            part.text = QString::fromStdString(run.text);
            part.column = column;
            part.line = static_cast<int>(lines_.size());
            part.token = &t;
            if (run.link || !run.target.empty()) {
              CToken& made = link_tokens_.emplace_back(t);
              made.text = run.text;
              made.color = decomp::syntax::kFunction;  // drawn as a function's name
              part.token = &made;
              links_.emplace(&made, std::move(run));
            }
            column += static_cast<int>(part.text.size());
            pieces.push_back(std::move(part));
          }
          if (mark != nullptr && comment->second.last) add_symbol(pieces, comment->second.whole, mark, static_cast<int>(lines_.size()), column);
          continue;
        }
      }
      Piece piece;
      piece.text = QString::fromStdString(t.text);
      piece.column = column;
      piece.line = static_cast<int>(lines_.size());
      piece.token = &t;
      if (t.kind == CToken::Kind::Comment) {
        piece.mark = comment != comments.end() ? comment->second.mark : nullptr;
        if (piece.mark != nullptr) line_marks_.try_emplace(piece.line, piece.mark);
      } else if (marks_ && indicators_ != nullptr) {
        const program::Provenance state = marks_(t);
        piece.mark = indicators_->of(state);
        if (piece.mark != nullptr) {
          if (state == program::Provenance::Guess) piece.text.chop(1);
          line_marks_.try_emplace(piece.line, piece.mark);
        }
      }
      column += static_cast<int>(piece.text.size());
      const Indicator* mark = piece.mark;
      const int line_number = piece.line;
      pieces.push_back(std::move(piece));
      if (t.kind != CToken::Kind::Comment) {
        add_symbol(pieces, &t, mark, line_number, column);
      } else if (mark != nullptr && comment->second.last) {
        add_symbol(pieces, comment->second.whole, mark, line_number, column);
      }
      // A constant's meaning: the text it is, or NULL for a zero cast to a pointer.
      if (t.color == decomp::syntax::kConstant && t.kind == CToken::Kind::Variable) {
        QString meaning;
        if (const auto text = constant_text(t.text, big_endian_)) {
          meaning = QLatin1Char('"') + *text + QLatin1Char('"');
        } else if (constant_is_zero(t.text)) {
          // (type *)0x0: a ")" before it, and a "*" between it and its "(".
          auto it = std::ranges::find_if(pieces.rbegin(), pieces.rend(), [](const Piece& p) { return !p.symbol; });  // the constant
          if (it != pieces.rend()) ++it;
          it = std::find_if(it, pieces.rend(), [](const Piece& p) { return !p.symbol && !p.text.trimmed().isEmpty(); });
          if (it != pieces.rend() && it->text.trimmed() == QStringLiteral(")")) {
            bool star = false;
            for (++it; it != pieces.rend() && it->text.trimmed() != QStringLiteral("("); ++it) star = star || it->text.trimmed().endsWith(QLatin1Char('*'));
            if (star && it != pieces.rend()) meaning = QStringLiteral("NULL");
          }
        }
        if (!meaning.isEmpty()) {
          Piece hint;
          hint.text = QLatin1Char(' ') + meaning + QLatin1Char(' ');
          hint.column = column;
          hint.line = line_number;
          hint.token = &t;
          hint.symbol = hint.hint = true;
          column += static_cast<int>(hint.text.size());
          pieces.push_back(std::move(hint));
        }
      }
      // A default name's ghost: the AI's suggestion after its first use.
      if (has_ghost(t)) {
        const QString name = QString::fromStdString(t.text);
        const bool here = &t == ghost_here_;
        if (const auto ghost = ghosts_.find(name); ghosted.insert(name).second || here) {
          Piece hint;
          hint.text = QStringLiteral(" → ") + ghost->second;
          hint.column = column;
          hint.line = line_number;
          hint.token = &t;
          hint.symbol = hint.hint = hint.ghost = true;
          column += static_cast<int>(hint.text.size());
          pieces.push_back(hint);
          if (here) {
            // Room for the key's cap, in cells.
            hint.ghost = false;
            hint.key = true;
            hint.column = column;
            const double cap = key_caps_size({tr("Tab")}, role_font(TextRole::Small, QWidget::font())).width() + 2 * space(Space::XS);
            hint.text = QString(static_cast<int>(std::ceil(cap / std::max(1.0, char_width_))), QLatin1Char(' '));
            column += static_cast<int>(hint.text.size());
            pieces.push_back(std::move(hint));
          }
        }
      }
    }
    lines_.push_back(std::move(pieces));
    line_columns_.push_back(column);
  }
  apply_review();
  find_blocks();
  place_annotations();
  rebuild_rows();
  update_matches();  // the find bar's, of the words as they're laid out now
  update_strip();
  find_cited();
}

std::map<const CToken*, DecompilerView::CommentWord> DecompilerView::comment_words() {
  std::map<const CToken*, CommentWord> out;
  if (!marks_ || indicators_ == nullptr) return out;
  std::vector<const CToken*> words;
  const auto done = [&] {
    if (words.empty()) return;
    const CToken& whole = comment_tokens_.back();
    const Indicator* mark = indicators_->of(marks_(whole));
    for (const CToken* word : words) out[word] = {&whole, mark, word == words.back()};
    words.clear();
  };
  for (const decomp::CLine& line : function_->lines) {
    for (const CToken& t : line.tokens) {
      if (t.kind != CToken::Kind::Comment) continue;
      std::string_view text = t.text;
      const bool opens = text.starts_with("/*"), closes = text.ends_with("*/");
      if (opens || comment_tokens_.empty() || comment_tokens_.back().address != t.address) {
        done();
        comment_tokens_.emplace_back(t).text.clear();
      }
      if (opens || text.starts_with("//")) text.remove_prefix(2);
      if (closes && text.size() >= 2) text.remove_suffix(2);
      if (text.find_first_not_of(' ') != std::string_view::npos) {
        std::string& whole = comment_tokens_.back().text;
        if (!whole.empty()) whole += ' ';
        whole += text;
        words.push_back(&t);
      }
      if (closes) done();
    }
  }
  done();
  return out;
}

std::optional<program::Provenance> DecompilerView::mark_of(const QString& name) const {
  if (!marks_) return std::nullopt;
  for (const auto& line : lines_) {
    for (const Piece& piece : line) {
      if (piece.token != nullptr && !piece.symbol && piece.text == name) return marks_(*piece.token);
    }
  }
  return std::nullopt;
}

void DecompilerView::set_cited(std::vector<program::Address> addresses) {
  if (addresses == cited_) return;
  cited_ = std::move(addresses);
  find_cited();
  viewport()->update();
}

void DecompilerView::find_cited() {
  cited_lines_.clear();
  if (cited_.empty() || function_ == nullptr) return;
  for (int line = 0; line < static_cast<int>(lines_.size()); ++line) {
    for (const Piece& piece : lines_[static_cast<std::size_t>(line)]) {
      if (piece.token->kind == CToken::Kind::Comment) continue;
      if (const auto a = address_of(piece); a && std::ranges::find(cited_, *a) != cited_.end()) {
        cited_lines_.insert(line);
        break;
      }
    }
  }
}

bool DecompilerView::event(QEvent* event) {
  if (event->type() == QEvent::ShortcutOverride && static_cast<QKeyEvent*>(event)->key() != Qt::Key_Control) hover_timer_->stop();  // the keys have it now
  return QAbstractScrollArea::event(event);
}

bool DecompilerView::viewportEvent(QEvent* event) {
  if (event->type() == QEvent::ToolTip && !glyphs_.empty()) {
    auto* help = static_cast<QHelpEvent*>(event);
    if (const Glyph* g = glyph_at(help->pos())) {
      const auto many = g->proposals.size();
      Tips::show(viewport(),
                 g->accept ? (many > 1 ? tr("Accept all %1 changes to this line").arg(many) : tr("Accept"))
                           : (many > 1 ? tr("Reject all %1 changes to this line").arg(many) : tr("Reject")),
                 g->rect.toAlignedRect());
      return true;
    }
    Tips::hide();
  }
  return QAbstractScrollArea::viewportEvent(event);
}

void DecompilerView::set_comment_links(std::function<std::vector<CommentRun>(const std::string& line)> links) {
  comment_links_ = std::move(links);
  lay_out();
  viewport()->update();
}

void DecompilerView::set_annotations(std::vector<std::pair<QString, QString>> texts, const QString& entry) {
  annotation_texts_ = std::move(texts);
  annotation_entry_ = entry;
  place_annotations();
  viewport()->update();
}

QString DecompilerView::annotation_of(int line) const {
  const auto it = annotations_.find(line);
  return it != annotations_.end() ? it->second : QString();
}

void DecompilerView::place_annotations() {
  annotations_.clear();
  if (annotation_texts_.empty()) return;
  // Each address's first line, by its space and offset; and the declaration's, the first line
  // with a function's name.
  std::map<std::pair<QString, quint64>, int> first;
  int declaration = -1;
  for (std::size_t line = 0; line < lines_.size(); ++line) {
    for (const Piece& piece : lines_[line]) {
      if (declaration < 0 && piece.token != nullptr && piece.token->kind == decomp::CToken::Kind::FunctionName) declaration = static_cast<int>(line);
      const std::optional<program::Address> a = address_of(piece);
      if (!a || !a->valid()) continue;
      first.emplace(std::pair{QString::fromStdString(a->space->name), a->offset}, static_cast<int>(line));
    }
  }
  for (const auto& [where, text] : annotation_texts_) {
    int line = -1;
    if (where == annotation_entry_ && declaration >= 0) {
      line = declaration;
    } else {
      const QString space = where.section(QLatin1Char(':'), 0, -2);
      bool ok = false;
      const quint64 offset = where.section(QLatin1Char(':'), -1).toULongLong(&ok, 16);
      const auto at = ok ? first.lower_bound({space, offset}) : first.end();
      if (at != first.end() && at->first.first == space) line = at->second;
    }
    if (line < 0) continue;
    QString& on = annotations_[line];
    if (!on.isEmpty()) on += QStringLiteral("  ·  ");
    on += text;
  }
}

DecompilerView::Place DecompilerView::place() const {
  Place out{cursor_, verticalScrollBar()->value(), horizontalScrollBar()->value()};
  // What the cursor is on, to find again: its words and its address.
  if (const Piece* piece = piece_at(cursor_); piece != nullptr && piece->token != nullptr) {
    out.text = QString::fromStdString(piece->token->text);
    out.at = address_of(*piece);
    out.offset = cursor_.column - piece->column;
  }
  return out;
}

void DecompilerView::put_back(const Place& was) {
  const int lines = static_cast<int>(lines_.size());
  if (lines == 0) return;
  cursor_.line = std::clamp(was.cursor.line, 0, lines - 1);
  cursor_.column = std::clamp(was.cursor.column, 0, line_columns_[static_cast<std::size_t>(cursor_.line)]);
  // The nearest of the same words at the same address; renamed, the nearest at the address.
  for (const bool by_words : {true, false}) {
    const Piece* best = nullptr;
    if (!was.at || (by_words && was.text.isEmpty())) continue;
    for (const auto& line : lines_) {
      for (const Piece& piece : line) {
        if (piece.symbol || piece.token == nullptr || address_of(piece) != was.at) continue;
        if (by_words && QString::fromStdString(piece.token->text) != was.text) continue;
        if (best == nullptr || std::abs(piece.line - was.cursor.line) < std::abs(best->line - was.cursor.line)) best = &piece;
      }
    }
    if (best == nullptr) continue;
    cursor_ = {best->line, best->column + std::clamp(was.offset, 0, std::max(0, static_cast<int>(best->text.size()) - 1))};
    break;
  }
  verticalScrollBar()->setValue(was.top);
  horizontalScrollBar()->setValue(was.left);
}

void DecompilerView::show_function(std::shared_ptr<const decomp::DecodedFunction> function, bool same_function) {
  same_function = same_function && function_ != nullptr;
  const Place was = same_function ? place() : Place{};
  drop_hover();
  ghost_here_ = nullptr;
  function_ = std::move(function);
  message_.clear();
  skeleton_ = false;
  shimmer_->stop();
  empty_->hide();
  if (!same_function) {
    clear_rows();
    folds_.clear();
    annotation_texts_.clear();  // the function's own come after
    review_.clear();
  }
  lay_out();
  if (same_function && !folds_.empty()) {
    // The C again: a fold stays where its line still opens the same block, else it goes.
    for (auto it = folds_.begin(); it != folds_.end();) {
      const auto run = view_rows_.runs().find(it->second);
      const std::optional<std::pair<int, int>> range = fold_range(it->first);
      if (run != view_rows_.runs().end() && range && run->second.first == range->first && run->second.last == range->second) {
        ++it;
        continue;
      }
      if (run != view_rows_.runs().end()) view_rows_.show(it->second);
      it = folds_.erase(it);
    }
    rebuild_rows();
  }
  if (!same_function) {
    cursor_ = {};
    anchor_.reset();
    highlight_.clear();
  }
  update_scrollbars();
  if (same_function) {
    anchor_.reset();  // what was selected may not be what's there now
    put_back(was);
  } else {
    verticalScrollBar()->setValue(verticalScrollBar()->minimum());
    horizontalScrollBar()->setValue(0);
  }
  update_highlight();
  viewport()->update();
}

void DecompilerView::show_message(const QString& title, const QString& text, const QList<QAction*>& actions) {
  const QString message = text.isEmpty() ? title : title + QLatin1Char('\n') + text;
  // Said already (as the listing's cursor moves where there's no function): as it is.
  if (!function_ && !skeleton_ && message == message_ && !empty_->isHidden() && !empty_->working() && empty_->geometry() == viewport()->rect() &&
      empty_->buttons().size() == actions.size()) {
    return;
  }
  drop_hover();
  function_.reset();
  lay_out();
  update_strip();
  message_ = message;
  skeleton_ = false;
  shimmer_->stop();
  empty_->set_empty(EmptyPicture::Code, title, text, actions);
  empty_->setGeometry(viewport()->rect());
  empty_->show();
  cursor_ = {};
  anchor_.reset();
  highlight_.clear();
  update_scrollbars();
  viewport()->update();
}

void DecompilerView::show_working(const QString& title, const QString& text) {
  show_message(title, text);
  empty_->set_working(title, text);
}

void DecompilerView::show_skeleton() {
  drop_hover();
  function_.reset();
  lay_out();
  update_strip();
  message_.clear();
  skeleton_ = true;
  empty_->hide();
  shimmer_->start();
  cursor_ = {};
  anchor_.reset();
  highlight_.clear();
  update_scrollbars();
  viewport()->update();
}

std::vector<decomp::CLine> DecompilerView::shown_lines() const {
  if (function_ == nullptr) return {};
  std::vector<decomp::CLine> shown = function_->lines;
  if (line_marks_.empty()) return shown;
  // As shown: c_text would make a guess's ? fit for C, as an underscore.
  for (decomp::CLine& line : shown) {
    for (CToken& t : line.tokens) {
      if (marks_(t) == program::Provenance::Guess && !t.text.empty() && t.text.back() == '?') t.text.pop_back();
    }
  }
  return shown;
}

QString DecompilerView::text() const {
  if (function_ == nullptr) return message_;
  return QString::fromStdString(decomp::c_text(shown_lines()));
}

QString DecompilerView::export_view(const QString& path, const QString& title) const {
  if (function_ == nullptr) return tr("There's no function to export");
  CodeExport e;
  e.title = title;
  e.lines = shown_lines();
  const QString suffix = QFileInfo(path).suffix().toLower();
  const bool pdf = suffix == QLatin1String("pdf");
  const bool html = suffix == QLatin1String("html") || suffix == QLatin1String("htm");
  const bool current = (pdf ? store_.get(keys::export_pdf_theme) : store_.get(keys::export_html_theme)) == "current" && ThemeManager::instance() != nullptr;
  e.colors = current ? CodeColors::theme(kSyntaxColorTokens) : CodeColors::print();
  if (pdf) {
    e.font = code_font(store_);
    e.page = QString::fromStdString(store_.get(keys::export_pdf_page));
    e.landscape = store_.get(keys::export_pdf_landscape);
    return write_code_pdf(e, path);
  }
  if (html) return write_code_html(e, path);
  return write_code_c(e, path);
}

std::optional<program::Address> DecompilerView::address_of(const Piece& piece) const {
  if (function_ == nullptr) return std::nullopt;
  if (piece.token->address) return piece.token->address;
  if (!function_->tree || piece.token->op < 0) return std::nullopt;
  const int op = function_->tree->op(static_cast<std::uint32_t>(piece.token->op));
  if (op < 0) return std::nullopt;
  return function_->tree->ops[static_cast<std::size_t>(op)].address;
}

std::optional<program::Address> DecompilerView::line_address(int line) const {
  if (line < 0 || line >= static_cast<int>(lines_.size())) return std::nullopt;
  for (const Piece& piece : lines_[static_cast<std::size_t>(line)]) {
    if (auto a = address_of(piece)) return a;
  }
  return std::nullopt;
}

std::optional<program::Address> DecompilerView::cursor_address() const {
  if (const Piece* piece = piece_at(cursor_)) {
    if (auto a = address_of(*piece)) return a;
  }
  return line_address(cursor_.line);
}

namespace {

/// Where a string's text begins in a token that is one (`"…"`, `L"…"`, `u8"…"`); -1 for any other.
qsizetype string_start(const CToken& t) {
  if (t.kind != CToken::Kind::Variable || t.color != decomp::syntax::kConstant) return -1;
  const std::size_t quote = t.text.find('"');
  return quote != std::string::npos && quote <= 2 ? static_cast<qsizetype>(quote) + 1 : -1;
}

}  // namespace

std::optional<program::Address> DecompilerView::target_of(const Piece& piece) const {
  if (function_ == nullptr) return std::nullopt;
  const CToken& t = *piece.token;
  if (const auto link = links_.find(&t); link != links_.end()) return link->second.link;
  if (t.kind == CToken::Kind::Label) return t.address;
  if (!function_->tree) return std::nullopt;
  const decomp::HighTree& tree = *function_->tree;
  const auto memory = [&](int varnode) -> std::optional<program::Address> {
    if (varnode < 0) return std::nullopt;
    const decomp::HighVarnode& v = tree.varnodes[static_cast<std::size_t>(varnode)];
    if (v.space == nullptr || v.space->type != program::SpaceType::Ram) return std::nullopt;
    return program::Address{v.space, v.offset};
  };
  if (t.kind == CToken::Kind::FunctionName && t.op >= 0) {
    const int op = tree.op(static_cast<std::uint32_t>(t.op));
    if (op >= 0 && !tree.ops[static_cast<std::size_t>(op)].inputs.empty()) return memory(tree.ops[static_cast<std::size_t>(op)].inputs.front());
  }
  if (t.kind == CToken::Kind::Variable && t.varnode >= 0) {
    const int varnode = tree.varnode(t.varnode);
    if (string_start(t) < 0 || varnode < 0) return memory(varnode);
    // A string: the data its pointer's value is the address of.
    const auto constant = [&](int v) -> std::optional<std::uint64_t> {
      const decomp::HighVarnode& held = tree.varnodes[static_cast<std::size_t>(v)];
      return held.space != nullptr && held.space->type == program::SpaceType::Constant ? std::optional(held.offset) : std::nullopt;
    };
    std::optional<std::uint64_t> at = constant(varnode);
    if (const int def = tree.varnodes[static_cast<std::size_t>(varnode)].def; !at && def >= 0) {
      for (const int input : tree.ops[static_cast<std::size_t>(def)].inputs) {
        if (const auto value = constant(input); value && *value != 0) at = value;
      }
    }
    const program::AddressSpace* space = tree.ops.empty() ? nullptr : tree.ops.front().address.space;
    if (at && space != nullptr) return program::Address{space, *at};
    return memory(varnode);
  }
  return std::nullopt;
}

std::optional<QString> DecompilerView::cursor_string() const {
  const Piece* piece = piece_at(cursor_);
  const qsizetype from = piece != nullptr && piece->token != nullptr ? string_start(*piece->token) : -1;
  if (from < 0) return std::nullopt;
  QString text = QString::fromStdString(piece->token->text).mid(from);
  if (text.endsWith(QLatin1Char('"'))) text.chop(1);
  return text;
}

const decomp::CToken* DecompilerView::cursor_token() const {
  const Piece* piece = piece_at(cursor_);
  return piece != nullptr ? piece->token : nullptr;
}

std::optional<program::Address> DecompilerView::cursor_target() const {
  const Piece* piece = piece_at(cursor_);
  return piece != nullptr ? target_of(*piece) : std::nullopt;
}

QPoint DecompilerView::cursor_point() const {
  const int rows = index_.row_of(cursor_.line) - verticalScrollBar()->value() + 1;
  const double x = left_margin() - horizontalScrollBar()->value() + cursor_.column * char_width_;
  return QPoint(std::max(0, static_cast<int>(x)), std::max(0, static_cast<int>(rows * line_height_) + 2));
}

std::optional<InPlace> DecompilerView::cursor_name_place() const {
  const Piece* piece = piece_at(cursor_);
  // On a guess's mark, a cell of its own after the name: the name it marks.
  if (piece != nullptr && piece->symbol && !piece->hint && piece->token != nullptr) {
    const Piece* named = nullptr;
    for (const Piece& p : lines_[static_cast<std::size_t>(cursor_.line)]) {
      if (&p == piece) break;
      if (!p.symbol && p.token == piece->token) named = &p;
    }
    piece = named;
  }
  if (piece == nullptr || piece->symbol || piece->hint || piece->token == nullptr || piece->text.isEmpty()) return std::nullopt;
  const CToken::Kind kind = piece->token->kind;
  if (kind != CToken::Kind::Variable && kind != CToken::Kind::FunctionName && kind != CToken::Kind::Label) return std::nullopt;
  if (index_.is_hidden(piece->line)) return std::nullopt;
  // Where paintEvent draws it, and only if all of it shows: past the gutter, inside the view.
  const double x = left_margin() - horizontalScrollBar()->value() + piece->column * char_width_;
  const double width = piece->text.size() * char_width_;
  const double y = (index_.row_of(piece->line) - verticalScrollBar()->value()) * line_height_;
  if (x < left_margin() || x + width > code_right() || y < 0 || y + line_height_ > viewport()->height()) return std::nullopt;
  InPlace place;
  place.host = viewport();
  place.box = QRect(static_cast<int>(std::lround(x)), static_cast<int>(std::lround(y)), static_cast<int>(std::ceil(width)), static_cast<int>(line_height_));
  place.baseline = static_cast<int>(std::lround(y + code_baseline(*metrics_, line_height_)));
  place.font = font_;
  place.ink = piece->mark != nullptr && piece->mark->tint ? piece->mark->color : theme_color(color_token(*piece->token), palette().color(QPalette::Text));
  place.background = theme_color("code.background", palette().color(QPalette::Base));
  place.text = piece->text;
  return place;
}

int DecompilerView::uses_of(std::uint64_t id) const {
  if (function_ == nullptr || id == 0) return 0;
  // ClangToken.getHighSymbol, as the edits read it: a use by its variable's symbol (a local's or a
  // parameter's), a declaration by its own.
  const decomp::DecodedFunction& high = *function_;
  int n = 0;
  for (const auto& line : lines_) {
    for (const Piece& piece : line) {
      if (piece.symbol || piece.hint || piece.token == nullptr || piece.token->kind != CToken::Kind::Variable) continue;
      std::uint64_t of = piece.token->symbol;
      if (piece.token->varnode >= 0 && high.tree) {
        const int varnode = high.tree->varnode(piece.token->varnode);
        const int variable = varnode >= 0 ? high.tree->varnodes[static_cast<std::size_t>(varnode)].high : -1;
        if (variable >= 0) {
          const decomp::HighVariable& v = high.tree->variables[static_cast<std::size_t>(variable)];
          of = v.kind == decomp::HighVariable::Kind::Local || v.kind == decomp::HighVariable::Kind::Param ? v.symbol : 0;
        }
      }
      if (of == id) ++n;
    }
  }
  return n;
}

namespace {

bool names_type(const decomp::CToken& t) {
  return t.kind == decomp::CToken::Kind::Type || t.kind == decomp::CToken::Kind::Field || t.kind == decomp::CToken::Kind::BitField;
}

}  // namespace

bool DecompilerView::follow_cursor() {
  const Piece* piece = piece_at(cursor_);
  if (piece == nullptr) return false;
  if (auto target = target_of(*piece)) {
    Q_EMIT follow_requested(*target);
    return true;
  }
  if (const auto link = links_.find(piece->token); link != links_.end() && !link->second.target.empty()) {
    Q_EMIT annotation_requested(QString::fromStdString(link->second.target));
    return true;
  }
  // A type's name: to it in the Data Types panel.
  if (piece->token == nullptr || !names_type(*piece->token)) return false;
  Q_EMIT type_requested(*piece->token, false);
  return true;
}

void DecompilerView::mark_address(program::Address a, bool reveal) {
  marked_lines_.clear();
  int first = -1;
  for (int line = 0; line < static_cast<int>(lines_.size()); ++line) {
    for (const Piece& piece : lines_[static_cast<std::size_t>(line)]) {
      if (function_ != nullptr && piece.token->kind != CToken::Kind::Comment && address_of(piece) == a) {
        marked_lines_.insert(line);
        if (first < 0) first = line;
        break;
      }
    }
  }
  if (reveal && first >= 0 && !marked_lines_.contains(cursor_.line)) ensure_visible(first);
  viewport()->update();
}

bool DecompilerView::show_token(int op_uniq, int varnode_ref) {
  if (function_ == nullptr || (op_uniq < 0 && varnode_ref < 0)) return false;
  // An op's own token (its operator) first, then any token of it, then the varnode's.
  const Piece* found = nullptr;
  for (int pass = 0; pass < 3 && found == nullptr; ++pass) {
    for (const auto& line : lines_) {
      for (const Piece& piece : line) {
        const CToken& t = *piece.token;
        const bool hit = pass == 0 ? op_uniq >= 0 && t.op == op_uniq && t.kind == CToken::Kind::Op
                         : pass == 1 ? op_uniq >= 0 && t.op == op_uniq
                                     : varnode_ref >= 0 && t.varnode == varnode_ref;
        if (hit && !piece.symbol) {
          found = &piece;
          break;
        }
      }
      if (found != nullptr) break;
    }
  }
  if (found == nullptr) return false;
  anchor_.reset();
  cursor_ = Spot{found->line, found->column};
  ensure_visible(cursor_.line);
  show_columns(found->column, found->column + static_cast<int>(found->text.size()));
  update_highlight();
  viewport()->update();
  return true;
}

const DecompilerView::Piece* DecompilerView::piece_at(Spot s) const {
  if (s.line < 0 || s.line >= static_cast<int>(lines_.size())) return nullptr;
  for (const Piece& piece : lines_[static_cast<std::size_t>(s.line)]) {
    if (s.column >= piece.column && s.column < piece.column + piece.text.size()) return &piece;
  }
  return nullptr;
}

QString DecompilerView::highlight_text(const Piece& piece) const { return highlightable(*piece.token) && !piece.symbol ? piece.text : QString(); }

void DecompilerView::update_highlight() {
  const Piece* piece = piece_at(cursor_);
  highlight_ = piece != nullptr && store_.get(keys::highlight_auto) ? highlight_text(*piece) : QString();
  find_partner();
}

void DecompilerView::find_partner() {
  // A parenthesis names its partner; braces are paired by counting, as DecompilerUtils does.
  partner_ = cursor_bracket_ = nullptr;
  const Piece* piece = piece_at(cursor_);
  if (piece == nullptr || piece->token->kind != CToken::Kind::Syntax) return;
  const CToken& t = *piece->token;
  const int id = t.open >= 0 ? t.open : t.close;
  if (id >= 0) {
    for (const auto& line : lines_) {
      for (const Piece& other : line) {
        if (&other != piece && other.token->kind == CToken::Kind::Syntax && (other.token->open == id || other.token->close == id)) {
          partner_ = &other;
          cursor_bracket_ = piece;
          return;
        }
      }
    }
    return;
  }
  const int step = t.text == "{" ? 1 : t.text == "}" ? -1 : 0;
  if (step == 0) return;
  int depth = 0;
  for (int line = piece->line; line >= 0 && line < static_cast<int>(lines_.size()); line += step) {
    const auto& pieces = lines_[static_cast<std::size_t>(line)];
    for (int i = step > 0 ? 0 : static_cast<int>(pieces.size()) - 1; i >= 0 && i < static_cast<int>(pieces.size()); i += step) {
      const Piece& other = pieces[static_cast<std::size_t>(i)];
      if (line == piece->line && (step > 0 ? other.column < piece->column : other.column > piece->column)) continue;
      if (other.token->kind != CToken::Kind::Syntax) continue;
      if (other.token->text == t.text) ++depth;
      if (other.token->text == (step > 0 ? "}" : "{") && --depth == 0) {
        partner_ = &other;
        cursor_bracket_ = piece;
        return;
      }
    }
  }
}

bool DecompilerView::toggle_pin() {
  const Piece* piece = piece_at(cursor_);
  if (piece == nullptr) return false;
  const QString token = highlight_text(*piece);
  if (token.isEmpty()) return false;
  if (auto it = std::ranges::find(pins_, token); it != pins_.end()) {
    pins_.erase(it);
  } else {
    pins_.push_back(token);
  }
  viewport()->update();
  return true;
}

bool DecompilerView::clear_highlights() {
  if (pins_.empty() && slice_.empty()) return false;
  pins_.clear();
  slice_.clear();
  viewport()->update();
  return true;
}

bool DecompilerView::slice(bool forward) {
  const Piece* piece = piece_at(cursor_);
  if (piece == nullptr || function_ == nullptr || !function_->tree || piece->token->varnode < 0) return false;
  const decomp::HighTree& tree = *function_->tree;
  // Over the data flow from the token's varnode, stopping at memory's ops as Ghidra does not:
  // what's reached is every varnode and op on a path.
  std::set<int> varnodes, ops;
  std::vector<int> work{tree.varnode(piece->token->varnode)};
  while (!work.empty()) {
    const int v = work.back();
    work.pop_back();
    if (v < 0 || !varnodes.insert(v).second) continue;
    const decomp::HighVarnode& node = tree.varnodes[static_cast<std::size_t>(v)];
    if (forward) {
      for (const int op : node.reads) {
        if (!ops.insert(op).second) continue;
        work.push_back(tree.ops[static_cast<std::size_t>(op)].output);
      }
    } else if (node.def >= 0 && ops.insert(node.def).second) {
      for (const int input : tree.ops[static_cast<std::size_t>(node.def)].inputs) work.push_back(input);
    }
  }
  slice_.clear();
  for (const auto& line : lines_) {
    for (const Piece& p : line) {
      const CToken& t = *p.token;
      const bool hit_var = t.varnode >= 0 && varnodes.contains(tree.varnode(t.varnode));
      const bool hit_op = t.op >= 0 && t.kind == CToken::Kind::Op && ops.contains(tree.op(static_cast<std::uint32_t>(t.op)));
      if (hit_var || hit_op) slice_.insert(&t);
    }
  }
  viewport()->update();
  return true;
}

const Indicator* DecompilerView::own_name_mark() const {
  for (const auto& line : lines_) {
    for (const Piece& p : line) {
      if (p.token != nullptr && p.token->kind == CToken::Kind::FunctionName) return p.mark;
    }
  }
  return nullptr;
}

bool DecompilerView::cursor_on_return_type() const {
  const Piece* piece = piece_at(cursor_);
  if (piece == nullptr || piece->token == nullptr || piece->token->kind != CToken::Kind::Type) return false;
  // The signature: the first line with a function's name, which is the function's own.
  for (const auto& line : lines_) {
    for (const Piece& p : line) {
      if (p.token == nullptr || p.token->kind != CToken::Kind::FunctionName) continue;
      return piece->line == p.line && piece->column < p.column;
    }
  }
  return false;
}

bool DecompilerView::def_use() {
  // HighlightDefinedUseAction: the varnode and its defining op (SliceHighlightColorProvider).
  const Piece* piece = piece_at(cursor_);
  if (piece == nullptr || function_ == nullptr || !function_->tree || piece->token->varnode < 0) return false;
  const decomp::HighTree& tree = *function_->tree;
  const int v = tree.varnode(piece->token->varnode);
  if (v < 0) return false;
  const int def = tree.varnodes[static_cast<std::size_t>(v)].def;
  slice_.clear();
  for (const auto& line : lines_) {
    for (const Piece& p : line) {
      const CToken& t = *p.token;
      if ((t.varnode >= 0 && tree.varnode(t.varnode) == v) || (def >= 0 && t.op >= 0 && t.kind == CToken::Kind::Op && tree.op(static_cast<std::uint32_t>(t.op)) == def)) {
        slice_.insert(&t);
      }
    }
  }
  viewport()->update();
  return true;
}

bool DecompilerView::step_highlight(bool forward) {
  std::vector<QString> wanted = pins_;
  if (wanted.empty() && !highlight_.isEmpty()) wanted.push_back(highlight_);
  if (wanted.empty()) return false;
  // The tokens in order, the cursor's place among them.
  std::vector<const Piece*> all;
  for (const auto& line : lines_) {
    for (const Piece& p : line) {
      if (!p.symbol && p.token != nullptr) all.push_back(&p);
    }
  }
  if (all.empty()) return false;
  const Piece* here = piece_at(cursor_);
  std::size_t at = 0;
  while (at < all.size() && Spot{all[at]->line, all[at]->column} < Spot{cursor_.line, cursor_.column} && all[at] != here) ++at;
  const std::size_t n = all.size();
  // Between tokens, the one after the cursor is the first forward.
  for (std::size_t step = here == nullptr && forward ? 0 : 1; step <= n; ++step) {
    // TokenIterator from the cursor's token, then round from the first (or the last).
    const std::size_t i = forward ? (at + step) % n : (at + n - step % n) % n;
    const Piece* p = all[i];
    if (p == here) continue;
    if (std::ranges::find(wanted, highlight_text(*p)) == wanted.end()) continue;
    move_cursor(Spot{p->line, p->column}, false);
    return true;
  }
  return false;
}

bool DecompilerView::go_to_brace(bool forward) {
  std::vector<const Piece*> all;
  for (const auto& line : lines_) {
    for (const Piece& p : line) {
      if (!p.symbol && p.token != nullptr) all.push_back(&p);
    }
  }
  const Piece* here = piece_at(cursor_);
  std::ptrdiff_t at = 0;
  while (at < static_cast<std::ptrdiff_t>(all.size()) && Spot{all[static_cast<std::size_t>(at)]->line, all[static_cast<std::size_t>(at)]->column} < Spot{cursor_.line, cursor_.column} &&
         all[static_cast<std::size_t>(at)] != here) {
    ++at;
  }
  // Skipping the token itself: a brace opening a block nests, one closing it un-nests; the block's
  // own brace is where the count first goes the other way.
  const int target = forward ? -1 : 1;
  int nest = 0;
  const std::ptrdiff_t start = forward ? (here == nullptr ? at : at + 1) : at - 1;
  for (std::ptrdiff_t i = start; i >= 0 && i < static_cast<std::ptrdiff_t>(all.size()); i += forward ? 1 : -1) {
    const Piece* p = all[static_cast<std::size_t>(i)];
    if (p->token->kind != CToken::Kind::Syntax) continue;
    if (p->token->text == "{") {
      if (++nest == target) {
        move_cursor(Spot{p->line, p->column}, false);
        return true;
      }
    } else if (p->token->text == "}") {
      if (--nest == target) {
        move_cursor(Spot{p->line, p->column}, false);
        return true;
      }
    }
  }
  return false;
}

void DecompilerView::set_ghosts(std::map<QString, QString> ghosts) {
  if (ghosts == ghosts_) return;
  ghosts_ = std::move(ghosts);
  ghost_here_ = nullptr;
  refresh_names();
  update_ghost_here();
}

std::optional<std::pair<QString, QString>> DecompilerView::ghost_at_cursor() const {
  const Piece* piece = piece_at(cursor_);
  if (piece == nullptr || piece->token == nullptr || !has_ghost(*piece->token)) return std::nullopt;
  const auto it = ghosts_.find(QString::fromStdString(piece->token->text));
  return std::pair{it->first, it->second};
}

bool DecompilerView::focusNextPrevChild(bool next) {
  if (ghost_at_cursor()) return false;  // Tab takes it, Shift+Tab drops it
  return QAbstractScrollArea::focusNextPrevChild(next);
}

void DecompilerView::set_strip_chips(std::vector<FunctionStrip::Chip> chips) {
  if (chips == strip_chips_) return;
  strip_chips_ = std::move(chips);
  update_strip();
}

void DecompilerView::update_strip() {
  const Signature signature = function_ != nullptr ? signature_of(*function_) : Signature{};
  const bool shown = !signature.name.isEmpty();
  if (shown) {
    std::vector<FunctionStrip::Piece> pieces = signature_pieces(signature, SignatureForm::NameFirst);
    if (const Indicator* mark = own_name_mark(); mark != nullptr && !pieces.empty() && Indicators::has_symbol(*mark)) pieces.front().mark = *mark;
    strip_->set("square-function", "ui.accent", std::move(pieces), strip_chips_);
  } else {
    strip_->clear();
  }
  const int height = shown ? strip_->wanted_height() : 0;
  strip_->setVisible(shown);
  if (viewportMargins().top() != height) setViewportMargins(0, height, 0, 0);
  const QRect vp = viewport()->geometry();
  strip_->setGeometry(vp.left(), vp.top() - height, vp.width(), height);
}

void DecompilerView::resizeEvent(QResizeEvent* event) {
  QAbstractScrollArea::resizeEvent(event);
  if (strip_->isVisibleTo(this)) strip_->setGeometry(viewport()->geometry().left(), viewport()->geometry().top() - strip_->height(), viewport()->width(), strip_->height());
  empty_->setGeometry(viewport()->rect());
  update_scrollbars();
  place_zones();
}

void DecompilerView::update_scrollbars() {
  place_find_bar();  // beside the minimap, which comes and goes with the rows
  const int rows = static_cast<int>(viewport()->height() / line_height_);
  verticalScrollBar()->setPageStep(rows);
  verticalScrollBar()->setRange(-covered_rows(), std::max(0, index_.size() - rows));  // the first rows can come out from under the find bar
  int widest = 0;
  for (const int columns : line_columns_) widest = std::max(widest, columns);
  horizontalScrollBar()->setPageStep(viewport()->width());
  const QRectF map = minimap_rect();
  horizontalScrollBar()->setRange(0, std::max(0, static_cast<int>(widest * char_width_ + map.width()) + 2 * left_margin() - viewport()->width()));
}

QRectF DecompilerView::minimap_rect() const {
  if (function_ == nullptr || lines_.empty() || !store_.get(keys::decompiler_minimap)) return {};
  if (index_.size() * line_height_ <= viewport()->height()) return {};
  constexpr int kLeastWithMap = 300;  // narrower than this the C needs all of it
  if (viewport()->width() < kLeastWithMap) return {};
  const double w = std::round(char_width_ * 7);
  return {viewport()->width() - w, 0, w, static_cast<double>(viewport()->height())};
}

double DecompilerView::code_right() const {
  const QRectF map = minimap_rect();
  return map.isNull() ? viewport()->width() : map.left();
}

void DecompilerView::paint_minimap(QPainter& p) {
  const QRectF m = minimap_rect();
  if (m.isNull()) return;
  const QColor page = theme_color("code.background", palette().color(QPalette::Base));
  const QColor ink = theme_color("decompiler.text", palette().color(QPalette::Text));
  p.save();
  p.setClipRect(m);
  p.fillRect(m, blend(ink, page, 0.03));
  p.fillRect(QRectF(m.left(), m.top(), 1, m.height()), blend(ink, page, 0.12));
  // Each row a strip of blocks, a token's in its color; a function too long for the map's
  // height squeezes its rows.
  const int n = index_.size();
  const double per = std::min(3.0, m.height() / n);
  int widest = 40;
  for (const int columns : line_columns_) widest = std::max(widest, columns);
  const double cx = std::min(1.0, (m.width() - 10) / widest);
  const double height = std::max(1.0, per * 0.7);
  for (int r = 0; r < n; ++r) {
    const ViewRow& row = index_.rows[static_cast<std::size_t>(r)];
    if (row.kind != ViewRow::Kind::Line) continue;
    const double y = m.top() + r * per;
    for (const Piece& piece : lines_[static_cast<std::size_t>(row.line)]) {
      if (piece.symbol || piece.token == nullptr) continue;
      const qsizetype lead = std::ranges::find_if(piece.text, [](QChar c) { return !c.isSpace(); }) - piece.text.begin();
      const qsizetype length = piece.text.trimmed().size();
      if (length == 0) continue;
      p.fillRect(QRectF(m.left() + 6 + (piece.column + lead) * cx, y, std::max(1.0, length * cx), height),
                 blend(theme_color(color_token(*piece.token), ink), page, 0.6));
    }
  }
  // The part in view.
  const int top = verticalScrollBar()->value(), first = std::max(0, top);
  const int rows = std::min(static_cast<int>(viewport()->height() / line_height_) + top, n) - first;
  const QRectF frame(m.left() + 2, m.top() + first * per, m.width() - 4, std::max(4.0, rows * per));
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(QPen(blend(ink, page, 0.4), 1));
  QColor tint = ink;
  tint.setAlphaF(0.06);
  p.setBrush(tint);
  p.drawRoundedRect(frame.adjusted(0.5, 0.5, -0.5, -0.5), 2.5, 2.5);
  p.restore();
}

void DecompilerView::minimap_scroll(double y) {
  const QRectF m = minimap_rect();
  if (m.isNull()) return;
  const double per = std::min(3.0, m.height() / index_.size());
  const int row = static_cast<int>((y - m.top()) / per);
  const int rows = static_cast<int>(viewport()->height() / line_height_);
  verticalScrollBar()->setValue(row - rows / 2);
}

// --- Rows: lines hidden and zones between them -----------------------------------------------

int DecompilerView::hide_lines(int first, int last, const QString& summary) {
  const int id = next_row_id_++;
  view_rows_.hide(id, first, last, summary);
  rebuild_rows();
  // A cursor on a line now hidden goes to the nearest line shown, above it if there's one.
  if (index_.is_hidden(cursor_.line)) move_cursor(Spot{visible_line(index_.row_of(cursor_.line) - 1, -1), 0}, false);
  return id;
}

void DecompilerView::show_lines(int id) {
  if (view_rows_.show(id)) rebuild_rows();
}

int DecompilerView::add_zone(int after, Zone zone) {
  const int id = next_row_id_++;
  if (zone.widget != nullptr) {
    zone.widget->setParent(viewport());
    zone.widget->hide();  // until placed
  }
  view_rows_.add_zone(id, after, std::move(zone));
  rebuild_rows();
  return id;
}

void DecompilerView::remove_zone(int id) {
  QPointer<QWidget> widget;
  if (!view_rows_.remove_zone(id, &widget)) return;
  if (widget != nullptr) {
    widget->hide();
    widget->deleteLater();
  }
  zone_rects_.erase(id);
  rebuild_rows();
}

void DecompilerView::set_zone_rows(int id, int rows) {
  if (view_rows_.set_zone_rows(id, rows)) rebuild_rows();
}

std::optional<QRect> DecompilerView::zone_rect(int id) const {
  const auto it = zone_rects_.find(id);
  return it != zone_rects_.end() ? std::optional(it->second) : std::nullopt;
}

int DecompilerView::zone_rows(const Zone& zone) const { return ui::zone_rows(zone, line_height_); }

void DecompilerView::clear_rows() {
  std::vector<int> zones;
  for (const auto& [id, placed] : view_rows_.zones()) zones.push_back(id);
  for (const int id : zones) {
    QPointer<QWidget> widget;
    view_rows_.remove_zone(id, &widget);
    if (widget != nullptr) {
      widget->hide();
      widget->deleteLater();
    }
  }
  std::vector<int> runs;
  for (const auto& [id, run] : view_rows_.runs()) runs.push_back(id);
  for (const int id : runs) view_rows_.show(id);
  zone_rects_.clear();
  for (const int id : zones) Q_EMIT zone_removed(id);
}

void DecompilerView::rebuild_rows() {
  const int lines = static_cast<int>(lines_.size());
  // With no function there's nothing to be between: zones wait for it to be back.
  index_.build(function_ != nullptr ? view_rows_.rows(lines, [this](const Zone& z) { return zone_rows(z); }) : std::vector<ViewRow>(), lines);
  update_scrollbars();
  place_zones();
  InPlaceEdit::moved(viewport());
  viewport()->update();
}

void DecompilerView::place_zones() {
  zone_rects_.clear();
  if (function_ == nullptr) {
    for (const auto& [id, placed] : view_rows_.zones()) {
      if (placed.zone.widget != nullptr) placed.zone.widget->hide();
    }
    return;
  }
  const int first = verticalScrollBar()->value();
  const int x = static_cast<int>(left_margin());
  const int width = std::max(0, static_cast<int>(code_right()) - x - space(Space::M));
  for (int r = 0; r < index_.size(); ++r) {
    const ViewRow& row = index_.rows[static_cast<std::size_t>(r)];
    if (row.kind != ViewRow::Kind::Zone || row.part != 0) continue;
    const Zone* zone = view_rows_.zone(row.id);
    if (zone == nullptr) continue;
    const QRect rect(x, static_cast<int>((r - first) * line_height_), width, static_cast<int>(zone_rows(*zone) * line_height_));
    zone_rects_[row.id] = rect;
    if (zone->widget == nullptr) continue;
    // Out of view it stays where it would be, clipped, and keeps the focus it has.
    zone->widget->setGeometry(rect);
    zone->widget->show();
  }
}

void DecompilerView::drop_hover() {
  hover_piece_ = nullptr;
  hover_timer_->stop();
  Q_EMIT hover_gone();
}

void DecompilerView::scrollContentsBy(int, int) {
  drop_hover();
  place_zones();
  InPlaceEdit::moved(viewport());
  viewport()->update();
}

void DecompilerView::reveal(int line) {
  const std::vector<int> runs = view_rows_.hiding(line);
  if (runs.empty()) return;
  for (const int id : runs) view_rows_.show(id);
  rebuild_rows();
  for (const int id : runs) Q_EMIT lines_shown(id);
}

int DecompilerView::row_at(QPoint at) const {
  return std::clamp(verticalScrollBar()->value() + static_cast<int>(at.y() / line_height_), 0, std::max(0, index_.size() - 1));
}

int DecompilerView::visible_line(int row, int direction) const {
  const int n = index_.size();
  if (n == 0) return 0;
  row = std::clamp(row, 0, n - 1);
  const int dir = direction < 0 ? -1 : 1;
  for (const int d : {dir, -dir}) {
    for (int r = row; r >= 0 && r < n; r += d) {
      if (index_.rows[static_cast<std::size_t>(r)].kind == ViewRow::Kind::Line) return index_.rows[static_cast<std::size_t>(r)].line;
    }
  }
  return std::clamp(cursor_.line, 0, std::max(0, static_cast<int>(lines_.size()) - 1));
}

int DecompilerView::step_line(int line, int by) const {
  if (by == 0) return line;
  return visible_line(index_.row_of(line) + by, by);
}

void DecompilerView::paint_extra_row(QPainter& p, const ViewRow& row, double y, bool top) {
  const QPalette& palette = this->palette();
  if (row.kind == ViewRow::Kind::Summary) {
    const auto run = view_rows_.runs().find(row.id);
    if (run == view_rows_.runs().end()) return;
    // Where the first hidden line would start, a quiet pill that says what's there.
    const int indent = row.line < static_cast<int>(lines_.size()) && !lines_[static_cast<std::size_t>(row.line)].empty()
                           ? lines_[static_cast<std::size_t>(row.line)].front().column
                           : 0;
    const QString text = run->second.summary;
    const double x = left_margin() - horizontalScrollBar()->value() + indent * char_width_;
    const QRectF pill = code_mark_rect(*metrics_, line_height_, x, y, (text.size() + 2) * char_width_).adjusted(0, 1, 0, -1);
    const QColor ink = theme_color("ui.secondary_text", palette.color(QPalette::PlaceholderText));
    p.save();
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(blend(ink, theme_color("code.background", palette.color(QPalette::Base)), 0.14));
    p.drawRoundedRect(pill, pill.height() / 2, pill.height() / 2);
    p.setPen(ink);
    p.drawText(pill, Qt::AlignCenter, text);
    // A chevron in the gutter: there's more here.
    p.drawText(QRectF(0, y, left_margin() - 2, line_height_), Qt::AlignCenter, QStringLiteral("›"));
    p.restore();
    return;
  }
  // A zone's painting, drawn from its first row even when that's scrolled off.
  if (row.part != 0 && !top) return;
  const Zone* zone = view_rows_.zone(row.id);
  if (zone == nullptr || !zone->paint) return;
  const QRectF rect(left_margin(), y - row.part * line_height_, code_right() - left_margin() - space(Space::M), zone_rows(*zone) * line_height_);
  p.save();
  p.setClipRect(QRectF(0, y, code_right(), viewport()->height() - y));
  zone->paint(p, rect);
  p.restore();
}

void DecompilerView::ensure_visible(int line) {
  reveal(line);
  const int row = index_.row_of(line);
  QScrollBar* bar = verticalScrollBar();
  const int rows = std::max(1, bar->pageStep());
  const int covered = dragging_ ? 0 : std::min(covered_rows(), rows - 1);  // a drag only past the view's edge
  if (row < bar->value() + covered) {
    bar->setValue(row - std::max(covered, rows / 3));
  } else if (row >= bar->value() + rows) {
    bar->setValue(row - 2 * rows / 3);
  }
}

void DecompilerView::show_columns(int from, int to) {
  const double width = code_right() - left_margin(), left = from * char_width_, right = to * char_width_;
  QScrollBar* bar = horizontalScrollBar();
  if (width <= 0 || (left >= bar->value() && right <= bar->value() + width)) return;
  // On the first page it's back at the start; else they go a fifth of the width in from the edge
  // they were past, what they begin with in view.
  double x = 0;
  if (right > width) x = left < bar->value() ? left - width / 5 : std::min(right - width * 4 / 5, left);
  bar->setValue(static_cast<int>(std::ceil(x)));
}

DecompilerView::Spot DecompilerView::spot_at(QPoint at) const {
  Spot s;
  s.line = visible_line(row_at(at), -1);
  const int columns = s.line < static_cast<int>(line_columns_.size()) ? line_columns_[static_cast<std::size_t>(s.line)] : 0;
  s.column = std::clamp(static_cast<int>((at.x() + horizontalScrollBar()->value() - left_margin()) / char_width_), 0, columns);
  return s;
}

void DecompilerView::place_cursor(QPoint global) { move_cursor(spot_at(viewport()->mapFromGlobal(global)), false, true); }

void DecompilerView::move_cursor(Spot to, bool selecting, bool clicked) {
  if (selecting && !anchor_) anchor_ = cursor_;
  if (!selecting) anchor_.reset();
  const bool line_changed = to.line != cursor_.line;
  cursor_ = to;
  marked_lines_.clear();  // where another view was
  update_word_card();
  if (!selecting && !dragging_) update_ghost_here();  // a press's, once it's let go
  if (!clicked) {
    ensure_visible(cursor_.line);
    show_columns(cursor_.column, cursor_.column + (dragging_ ? 0 : 1));
  }
  update_highlight();
  viewport()->update();
  if (const Piece* piece = piece_at(cursor_); piece != nullptr || line_changed) {
    if (auto a = cursor_address()) Q_EMIT cursor_moved(*a);
    if (piece != nullptr && piece->token != nullptr) Q_EMIT token_selected(piece->token->op, piece->token->varnode);
  }
}

void DecompilerView::keyPressEvent(QKeyEvent* event) {
  if (event->key() == Qt::Key_Tab || event->key() == Qt::Key_Backtab) {
    if (const auto ghost = ghost_at_cursor()) {
      Q_EMIT ghost_answered(ghost->first, event->key() == Qt::Key_Tab);
      return;
    }
  }
  const bool selecting = (event->modifiers() & Qt::ShiftModifier) != 0;
  const int page = std::max(1, verticalScrollBar()->pageStep() - 1);
  Spot to = cursor_;
  const auto columns = [&](int line) { return line < static_cast<int>(line_columns_.size()) ? line_columns_[static_cast<std::size_t>(line)] : 0; };
  switch (event->key()) {
    // Lines hidden, what they leave and zones are stepped over.
    case Qt::Key_Up: to.line = step_line(to.line, -1); break;
    case Qt::Key_Down: to.line = step_line(to.line, 1); break;
    case Qt::Key_PageUp: to.line = step_line(to.line, -page); break;
    case Qt::Key_PageDown: to.line = step_line(to.line, page); break;
    case Qt::Key_Left:
      if (to.column > 0) {
        to.column = past_hint(to.line, to.column - 1, false);
      } else if (const int up = step_line(to.line, -1); up < to.line) {
        to.line = up;
        to.column = columns(to.line);
      }
      break;
    case Qt::Key_Right:
      if (to.column < columns(to.line)) {
        to.column = past_hint(to.line, to.column + 1, true);
      } else if (const int down = step_line(to.line, 1); down > to.line) {
        to.line = down;
        to.column = 0;
      }
      break;
    case Qt::Key_Home:
      to.column = 0;
      if ((event->modifiers() & Qt::ControlModifier) != 0) to.line = visible_line(0, 1);
      break;
    case Qt::Key_End:
      if ((event->modifiers() & Qt::ControlModifier) != 0) to.line = visible_line(index_.size() - 1, -1);
      to.column = columns(to.line);
      break;
    case Qt::Key_Return:
    case Qt::Key_Enter:
      follow_cursor();
      return;
    case Qt::Key_Escape:
      // What's marked goes, the last thing marked first; then it's the window's.
      if (card_) {
        card_.reset();
      } else if (anchor_) {
        anchor_.reset();
      } else if (!slice_.empty()) {
        slice_.clear();
      } else if (!pins_.empty()) {
        pins_.clear();
      } else {
        return event->ignore();
      }
      viewport()->update();
      return;
    default:
      if (event->matches(QKeySequence::Copy)) {
        copy_selection();
      } else if (event->matches(QKeySequence::SelectAll)) {
        select_all();
      } else {
        QAbstractScrollArea::keyPressEvent(event);
      }
      return;
  }
  to.column = std::min(to.column, columns(to.line));
  move_cursor(to, selecting);
}

void DecompilerView::dragEnterEvent(QDragEnterEvent* event) {
  if (dragged_type_key(event->mimeData()).isEmpty() || lines_.empty()) return event->ignore();
  event->acceptProposedAction();
}

void DecompilerView::dragMoveEvent(QDragMoveEvent* event) {
  if (dragged_type_key(event->mimeData()).isEmpty() || lines_.empty()) return event->ignore();
  event->acceptProposedAction();
}

void DecompilerView::dropEvent(QDropEvent* event) {
  // A type dropped on a token retypes what it names, as Retype would.
  const QString key = dragged_type_key(event->mimeData());
  if (key.isEmpty() || lines_.empty()) return event->ignore();
  event->acceptProposedAction();
  setFocus();
  move_cursor(spot_at(event->position().toPoint()), false, true);
  QMetaObject::invokeMethod(this, [this, key] { Q_EMIT type_dropped(key); }, Qt::QueuedConnection);
}

void DecompilerView::mousePressEvent(QMouseEvent* event) {
  if (event->button() == Qt::BackButton || event->button() == Qt::ForwardButton) return event->ignore();  // the window's
  setFocus();
  if (lines_.empty()) return;
  if (const QRectF map = minimap_rect(); !map.isNull() && map.contains(event->position())) {
    if (event->button() == Qt::LeftButton) {
      minimap_drag_ = true;
      minimap_scroll(event->position().y());
    }
    return;
  }
  if (event->button() == Qt::LeftButton) {
    if (const Glyph* g = glyph_at(event->position())) {
      const Proposals taken = proposals_of(g->proposals);
      Q_EMIT review_requested(taken, g->accept);
      return;
    }
  }
  if (card_ && card_->frame.contains(event->position())) return;
  // An AI change's mark: its card, which the press has closed, kept open.
  if (event->button() == Qt::LeftButton && hover_on_mark() && hover_piece_->token != nullptr) {
    hover_timer_->stop();
    Q_EMIT hover_requested(*hover_piece_->token, target_of(*hover_piece_), event->globalPosition().toPoint());
    Q_EMIT mark_clicked();
  }
  if (const int at = row_at(event->pos()); at < index_.size()) {
    const ViewRow& row = index_.rows[static_cast<std::size_t>(at)];
    if (row.kind == ViewRow::Kind::Summary && event->button() == Qt::LeftButton) {
      const int id = row.id;
      view_rows_.show(id);
      rebuild_rows();
      Q_EMIT lines_shown(id);
      return;
    }
    if (row.kind != ViewRow::Kind::Line) return;
    // The gutter's chevron, or a fold's "… }": the block folds or unfolds.
    if (event->button() == Qt::LeftButton) {
      const Gutter g = gutter();
      const bool on_chevron = event->position().x() >= g.chevron - 2 && event->position().x() < g.chevron + g.chevron_width + 2;
      const auto chip = fold_chips_.find(row.line);
      if ((on_chevron && (folded(row.line) || fold_range(row.line))) || (chip != fold_chips_.end() && chip->second.contains(event->position()))) {
        toggle_fold(row.line);
        return;
      }
    }
  }
  // A suggested name: taken.
  if (event->button() == Qt::LeftButton && event->modifiers() == Qt::NoModifier) {
    if (const Piece* piece = piece_at(spot_at(event->pos())); piece != nullptr && (piece->ghost || piece->key) && piece->token != nullptr) {
      Q_EMIT ghost_answered(QString::fromStdString(piece->token->text), true);
      return;
    }
  }
  if (event->button() == Qt::LeftButton) {
    dragging_ = true;
    move_cursor(spot_at(event->pos()), (event->modifiers() & Qt::ShiftModifier) != 0, true);
    // Ctrl and a click on a type's name: to it in the Data Types panel.
    if ((event->modifiers() & Qt::ControlModifier) != 0) {
      const Piece* piece = piece_at(cursor_);
      if (piece != nullptr && piece->token != nullptr) {
        const std::optional<program::Address> to = target_of(*piece);
        if (to || names_type(*piece->token)) dragging_ = false;
        if (to) {
          Q_EMIT follow_requested(*to);
        } else if (names_type(*piece->token)) {
          Q_EMIT type_requested(*piece->token, false);
        }
      }
    }
  } else if (event->button() == Qt::RightButton) {
    // A selection stays for a click inside it; one outside goes, the cursor to the click.
    const Spot at = spot_at(event->pos());
    const bool inside = anchor_ && !(at < std::min(*anchor_, cursor_)) && at < std::max(*anchor_, cursor_);
    if (!inside) move_cursor(at, false, true);
  }
}

void DecompilerView::mouseMoveEvent(QMouseEvent* event) {
  if (minimap_drag_) {
    minimap_scroll(event->position().y());
    return;
  }
  if (const QRectF map = minimap_rect(); !map.isNull() && map.contains(event->position())) {
    viewport()->setCursor(Qt::ArrowCursor);
    if (hover_piece_ != nullptr) Q_EMIT hover_left();
    hover_piece_ = nullptr;
    hover_timer_->stop();
    return;
  }
  // Off the word and its card, that goes; on it, what's under it is out of reach.
  if (card_ && card_->pointed && !card_->at.united(card_->frame).adjusted(-3, -3, 3, 3).contains(event->position())) hide_word_card();
  const Glyph* glyph = dragging_ ? nullptr : glyph_at(event->position());
  if (glyph != nullptr || (!dragging_ && card_ && card_->frame.contains(event->position()))) {
    viewport()->setCursor(glyph != nullptr ? Qt::PointingHandCursor : Qt::ArrowCursor);
    if (hover_piece_ != nullptr) Q_EMIT hover_left();
    hover_piece_ = nullptr;
    hover_timer_->stop();
    return;
  }
  viewport()->setCursor(Qt::IBeamCursor);
  if (dragging_) {
    const Spot to = spot_at(event->pos());
    if (to != cursor_) move_cursor(to, true);
    return;
  }
  const int at = row_at(event->pos());
  const bool on_c = at < index_.size() && index_.rows[static_cast<std::size_t>(at)].kind == ViewRow::Kind::Line;
  const Piece* piece = on_c ? piece_at(spot_at(event->pos())) : nullptr;
  if (piece != nullptr && (piece->ghost || piece->key || (piece->token != nullptr && target_of(*piece)))) viewport()->setCursor(Qt::PointingHandCursor);  // it can be taken, or followed
  if (piece == hover_piece_) return;
  hover_piece_ = piece;
  hover_timer_->stop();
  Q_EMIT hover_left();
  if (piece == nullptr || piece->token == nullptr || !store_.get(keys::hover_enabled)) return;
  hover_at_ = viewport()->mapToGlobal(event->pos());
  hover_timer_->start(static_cast<int>(store_.get(keys::hover_delay).count()));
}

void DecompilerView::leaveEvent(QEvent* event) {
  QAbstractScrollArea::leaveEvent(event);
  hover_piece_ = nullptr;
  hover_timer_->stop();
  Q_EMIT hover_left();
  if (card_ && card_->pointed) hide_word_card();
}

FindBar& DecompilerView::find_bar() {
  if (find_bar_ == nullptr) {
    FindBar::Target target;
    target.set = [this](const QString& text, bool case_sensitive, bool regex) { return set_find(text, case_sensitive, regex); };
    target.next = [this](bool forward, bool from_cursor_line) { find_next(forward, from_cursor_line); };
    target.cancel = [] {};
    target.placeholder = tr("Find in decompiled code");
    find_bar_ = new FindBar(std::move(target), this);
    connect(find_bar_, &FindBar::opened, this, &DecompilerView::update_scrollbars);
    place_find_bar();
  }
  return *find_bar_;
}

void DecompilerView::place_find_bar() {
  if (find_bar_ == nullptr) return;
  find_bar_->adjustSize();
  // In the corner of the code: what's after it is the minimap's.
  const QRect vp = viewport()->geometry();
  const int gap = space(Space::S), right = vp.left() + static_cast<int>(code_right());
  const int w = std::min(find_bar_->sizeHint().width(), right - vp.left() - 2 * gap);
  find_bar_->setGeometry(right - w - gap, vp.top() + gap, w, find_bar_->sizeHint().height());
}

int DecompilerView::covered_rows() const { return find_bar_ != nullptr ? find_bar_->rows_covered(viewport()->geometry(), line_height_) : 0; }

QString DecompilerView::selection_or_line() const {
  const QString selected = selected_text();
  if (!selected.isEmpty() || lines_.empty()) return selected;
  return line_text(cursor_.line);
}

QString DecompilerView::line_text(int line, std::vector<int>* columns) const {
  QString out;
  int skipped = 0;  // the hints' cells so far
  for (const Piece& piece : lines_[static_cast<std::size_t>(line)]) {
    if (piece.hint) {
      skipped += static_cast<int>(piece.text.size());
      continue;
    }
    if (piece.symbol) continue;  // its cell stays blank, as find needs the columns
    if (out.size() < piece.column - skipped) out.append(QString(piece.column - skipped - out.size(), QLatin1Char(' ')));
    out += piece.text;
    if (columns != nullptr) {
      while (static_cast<qsizetype>(columns->size()) < out.size()) columns->push_back(static_cast<int>(columns->size()) + skipped);
    }
  }
  if (columns != nullptr) {
    while (static_cast<qsizetype>(columns->size()) < out.size()) columns->push_back(static_cast<int>(columns->size()) + skipped);
    columns->push_back(static_cast<int>(out.size()) + skipped);
  }
  return out;
}

int DecompilerView::past_hint(int line, int column, bool forward) const {
  if (line < 0 || line >= static_cast<int>(lines_.size())) return column;
  for (const Piece& piece : lines_[static_cast<std::size_t>(line)]) {
    const int end = piece.column + static_cast<int>(piece.text.size());
    if (piece.hint && column > piece.column && column < end) return forward ? end : piece.column;
  }
  return column;
}

QStringList DecompilerView::hints(int line) const {
  QStringList out;
  if (line < 0 || line >= static_cast<int>(lines_.size())) return out;
  for (const Piece& piece : lines_[static_cast<std::size_t>(line)]) {
    if (piece.hint && !piece.key) out << (piece.ghost ? piece.text.mid(3) : piece.text.trimmed());  // a ghost without its arrow
  }
  return out;
}

QString DecompilerView::line_part(int line, int start, int end) const {
  QString out;
  int at = start;
  for (const Piece& piece : lines_[static_cast<std::size_t>(line)]) {
    const int piece_end = piece.column + static_cast<int>(piece.text.size());
    if (piece_end <= start) continue;
    if (piece.column >= end) break;
    if (piece.column > at) out.append(QString(piece.column - at, QLatin1Char(' ')));
    const int from = std::max(start, piece.column), to = std::min(end, piece_end);
    if (!piece.symbol) out += piece.text.mid(from - piece.column, to - from);
    at = to;
  }
  return out;
}

void DecompilerView::update_matches() {
  matches_.clear();
  if (find_text_.isEmpty()) return;
  QRegularExpression::PatternOptions options;
  if (!find_case_) options |= QRegularExpression::CaseInsensitiveOption;
  const QRegularExpression pattern(find_regex_ ? find_text_ : QRegularExpression::escape(find_text_), options);
  if (!pattern.isValid()) return;
  for (int line = 0; line < static_cast<int>(lines_.size()); ++line) {
    std::vector<int> columns;
    auto it = pattern.globalMatch(line_text(line, &columns));
    while (it.hasNext()) {
      const QRegularExpressionMatch m = it.next();
      if (m.capturedLength() <= 0) continue;
      // From the text without hints back to columns.
      const int first = columns[static_cast<std::size_t>(m.capturedStart())];
      const int last = columns[static_cast<std::size_t>(m.capturedEnd() - 1)];
      matches_.push_back({line, first, last + 1 - first});
    }
  }
}

QString DecompilerView::set_find(const QString& text, bool case_sensitive, bool regex) {
  find_text_ = text;
  find_case_ = case_sensitive;
  find_regex_ = regex;
  update_matches();
  viewport()->update();
  if (!regex) return {};
  const QRegularExpression pattern(text);
  return pattern.isValid() ? QString() : pattern.errorString();
}

void DecompilerView::find_next(bool forward, bool from_cursor_line) {
  if (matches_.empty()) {
    if (find_bar_ != nullptr) find_bar_->finished(false, false);
    return;
  }
  const Spot from = from_cursor_line ? Spot{cursor_.line, 0} : cursor_;
  const auto after = [&](const Match& m) {
    const Spot at{m.line, m.start};
    return forward ? (from_cursor_line ? at >= from : at > from) : at < from;
  };
  const Match* found = nullptr;
  for (const Match& m : matches_) {
    if (!after(m)) continue;
    found = &m;
    if (forward) break;
  }
  const bool wrapped = found == nullptr;
  if (wrapped) found = forward ? &matches_.front() : &matches_.back();
  move_cursor({found->line, found->start}, false);
  show_columns(found->start, found->start + found->length);
  if (find_bar_ != nullptr) find_bar_->finished(true, wrapped, FindBar::which_of(found - matches_.data() + 1, static_cast<qint64>(matches_.size())));
}

void DecompilerView::mouseReleaseEvent(QMouseEvent* event) {
  // A selection of more than a word: the AI's toolbar may come over it.
  if (event->button() == Qt::LeftButton && anchor_ && *anchor_ != cursor_) {
    const QString chosen = selected_text().trimmed();
    if (chosen.contains(QLatin1Char(' ')) || chosen.contains(QLatin1Char('\n'))) {
      const Spot from = std::min(*anchor_, cursor_), to = std::max(*anchor_, cursor_);
      const QRectF first = cells(from.line, from.column, line_columns_[static_cast<std::size_t>(from.line)]), last = cells(to.line, 0, to.column);
      Q_EMIT selection_released(QRectF(QPointF(first.left(), first.top()), QPointF(std::max(first.right(), last.right()), last.bottom())).toAlignedRect());
    }
  }
  dragging_ = false;
  minimap_drag_ = false;
  if (!anchor_) update_ghost_here();
}

void DecompilerView::mouseDoubleClickEvent(QMouseEvent* event) {
  if (event->button() != Qt::LeftButton) return;
  // A type's name opens its editor; anything else is followed.
  const Piece* piece = piece_at(cursor_);
  if (piece != nullptr && piece->token != nullptr && names_type(*piece->token) && !target_of(*piece)) return Q_EMIT type_requested(*piece->token, true);
  follow_cursor();
}

ItemKind DecompilerView::cursor_kind() const {
  if (anchor_) return ItemKind::Selection;
  const Piece* piece = piece_at(cursor_);
  if (piece == nullptr || piece->token == nullptr) return ItemKind::None;
  using K = decomp::CToken::Kind;
  const decomp::CToken& t = *piece->token;
  switch (t.kind) {
    case K::Comment: return ItemKind::Comment;
    // Its own name, in its signature, leads nowhere: the function. A call's leads to the callee.
    case K::FunctionName: return target_of(*piece) ? ItemKind::Reference : ItemKind::Function;
    case K::Variable: return string_start(t) >= 0 ? ItemKind::Data : t.color == decomp::syntax::kConstant ? ItemKind::Constant : ItemKind::Variable;
    case K::Type: return ItemKind::Type;
    case K::Field:
    case K::BitField: return ItemKind::Field;
    case K::Label: return ItemKind::Label;
    default: return ItemKind::None;
  }
}

bool DecompilerView::request_type_at_cursor(bool edit) {
  const Piece* piece = piece_at(cursor_);
  if (piece == nullptr || piece->token == nullptr || !names_type(*piece->token)) return false;
  Q_EMIT type_requested(*piece->token, edit);
  return true;
}

void DecompilerView::contextMenuEvent(QContextMenuEvent* event) {
  DecompilerContext context;
  context.kind = cursor_kind();
  context.highlights = !pins_.empty() || !slice_.empty();
  if (const Piece* piece = piece_at(cursor_)) {
    context.token = !highlight_text(*piece).isEmpty();
    context.link = target_of(*piece).has_value();
    context.variable = piece->token->varnode >= 0;
    context.target = context.link || piece->token->kind == decomp::CToken::Kind::FunctionName;
    context.type = names_type(*piece->token);
    context.ghost = has_ghost(*piece->token);
    context.string = string_start(*piece->token) >= 0;
    context.number = context.kind == ItemKind::Constant && piece->token->text.find('\'') == std::string::npos;
  }
  context.selection = anchor_.has_value();
  context.address = cursor_address().has_value();
  // The menu key's is at the cursor.
  Q_EMIT context_requested(event->reason() == QContextMenuEvent::Keyboard ? viewport()->mapToGlobal(cursor_point()) : event->globalPos(), context);
}

QString DecompilerView::selected_text() const {
  if (!anchor_) return {};
  const Spot from = std::min(*anchor_, cursor_), to = std::max(*anchor_, cursor_);
  QString out;
  for (int line = from.line; line <= to.line; ++line) {
    const int start = line == from.line ? from.column : 0;
    const int end = line == to.line ? to.column : line_columns_[static_cast<std::size_t>(line)];
    out += line_part(line, start, end);
    if (line != to.line) out += QLatin1Char('\n');
  }
  return out;
}

void DecompilerView::copy_selection() {
  QString text = selected_text();
  if (text.isEmpty() && cursor_.line < static_cast<int>(lines_.size())) {
    text = line_part(cursor_.line, 0, line_columns_[static_cast<std::size_t>(cursor_.line)]);
  }
  if (!text.isEmpty()) QApplication::clipboard()->setText(text);
}

void DecompilerView::select_all() {
  if (lines_.empty()) return;
  anchor_ = Spot{};
  cursor_.line = static_cast<int>(lines_.size()) - 1;
  cursor_.column = line_columns_.back();
  viewport()->update();
}

std::string_view DecompilerView::color_token(const CToken& t) const {
  return syntax_color_token(t);
}

void DecompilerView::find_blocks() {
  const int n = static_cast<int>(lines_.size());
  blocks_ = {};
  blocks_.levels.assign(lines_.size(), 0);
  blocks_.closes.assign(lines_.size(), -1);
  blocks_.opener.assign(lines_.size(), -1);
  std::vector<int> indent(lines_.size(), -1);  // -1 for a blank line
  std::vector<int> open;                       // the lines of the braces open so far
  for (int i = 0; i < n; ++i) {
    const auto line = static_cast<std::size_t>(i);
    const bool added = numbers_[line] < 0;  // a line again, as proposed: its braces are counted
    bool started = false;                   // past the braces that close blocks at its start
    int closed = -1;
    const auto start = [&] {
      started = true;
      blocks_.levels[line] = static_cast<int>(open.size());
      blocks_.opener[line] = closed >= 0 ? closed : open.empty() ? -1 : open.back();
    };
    for (const Piece& piece : lines_[line]) {
      if (piece.symbol || piece.token == nullptr) continue;
      const bool braces = !added && piece.token->kind == CToken::Kind::Syntax;
      for (qsizetype k = 0; k < piece.text.size(); ++k) {
        const QChar c = piece.text[k];
        if (c.isSpace()) continue;
        if (indent[line] < 0) {
          indent[line] = piece.column + static_cast<int>(k);
          if (indent[line] > 0 && (blocks_.step == 0 || indent[line] < blocks_.step)) blocks_.step = indent[line];
        }
        if (braces && c == QLatin1Char('}') && !open.empty()) {
          if (open.back() != i) blocks_.closes[static_cast<std::size_t>(open.back())] = i;
          if (!started && closed < 0) closed = open.back();
          open.pop_back();
          continue;
        }
        if (!started) start();
        if (braces && c == QLatin1Char('{')) open.push_back(i);
      }
    }
    if (!started) start();
  }
  // No further in than it's written (a label, a switch's case); a blank line as those around it.
  int after = 0;
  std::vector<int> next(lines_.size(), 0);
  for (int i = n - 1; i >= 0; --i) {
    const auto line = static_cast<std::size_t>(i);
    next[line] = after;
    if (indent[line] < 0) continue;
    blocks_.levels[line] = blocks_.step == 0 ? 0 : std::min(blocks_.levels[line], indent[line] / blocks_.step);
    after = blocks_.levels[line];
  }
  for (int i = 0, before = 0; i < n; ++i) {
    const auto line = static_cast<std::size_t>(i);
    if (indent[line] < 0) blocks_.levels[line] = std::min(before, next[line]);
    else before = blocks_.levels[line];
  }
}

DecompilerView::Guides DecompilerView::guides() const {
  Guides g;
  g.levels = blocks_.levels;
  g.step = blocks_.step;
  // The cursor's block: the one its line opens, else the one it closes, else the one it's in.
  const int c = here_line();
  if (c < 0 || c >= static_cast<int>(blocks_.closes.size())) return g;
  const int from = blocks_.closes[static_cast<std::size_t>(c)] > c ? c : blocks_.opener[static_cast<std::size_t>(c)];
  if (from < 0) return g;
  const int to = blocks_.closes[static_cast<std::size_t>(from)];
  g.active = g.levels[static_cast<std::size_t>(from)];
  g.first = from + 1;
  g.last = to >= 0 ? to - 1 : static_cast<int>(lines_.size()) - 1;
  return g;
}

double DecompilerView::paint_fold(QPainter& p, int line, double x, double y, const QColor& behind) {
  const QColor page = theme_color("code.background", palette().color(QPalette::Base)), ink = theme_color("decompiler.text", palette().color(QPalette::Text));
  // The line that closes the block, from its brace on: a loop's says what it goes on for.
  const auto run = view_rows_.runs().find(folds_.at(line));
  std::vector<Piece> closing;
  if (run != view_rows_.runs().end() && run->second.last < static_cast<int>(lines_.size())) closing = lines_[static_cast<std::size_t>(run->second.last)];
  closing.erase(closing.begin(), std::ranges::find_if(closing, [](const Piece& piece) { return !piece.symbol && piece.text.contains(QLatin1Char('}')); }));
  const int from = closing.empty() ? 0 : closing.front().column + static_cast<int>(closing.front().text.indexOf(QLatin1Char('}')));
  const double columns = closing.empty() ? 0 : closing.back().column + static_cast<double>(closing.back().text.size()) - from;
  // In sight on a line wider than the view: at its right edge, over the code.
  const double chip_width = char_width_ * 2.4, gap = char_width_ * 0.6, room = code_right() - space(Space::S) - left_margin();
  const double wide = chip_width + gap + std::min(columns * char_width_, room / 2);
  if (const double most = code_right() - space(Space::S) - wide; x > most) {
    x = std::max<double>(left_margin() + gap, most);
    p.fillRect(QRectF(x - gap, y, code_right() - x + gap, line_height_), page);
    p.fillRect(QRectF(x - gap, y, code_right() - x + gap, line_height_), behind);
  }
  const QRectF chip = code_mark_rect(*metrics_, line_height_, x, y, chip_width).adjusted(0, 2, 0, -2);
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  p.setBrush(blend(ink, page, 0.14));
  p.drawRoundedRect(chip, chip.height() * 0.3, chip.height() * 0.3);
  // Three dots, in the chip's middle.
  p.setBrush(blend(ink, page, 0.45));
  const double dot = std::max(1.0, mark_height_ / 14), step = char_width_ * 0.45;
  for (int k = -1; k <= 1; ++k) p.drawEllipse(chip.center() + QPointF(k * step, 0), dot, dot);
  p.restore();
  fold_chips_[line] = chip;
  const double left = chip.right() + gap;
  for (const Piece& piece : closing) {
    if (piece.symbol) continue;
    const QString text = &piece == &closing.front() ? piece.text.mid(piece.text.indexOf(QLatin1Char('}'))) : piece.text;
    const int column = &piece == &closing.front() ? 0 : piece.column - from;
    p.setPen(theme_color(color_token(*piece.token), ink));
    p.drawText(QPointF(left + column * char_width_, y + code_baseline(*metrics_, line_height_)), text);
  }
  return left + columns * char_width_;
}

void DecompilerView::paintEvent(QPaintEvent*) {
  QPainter p(viewport());
  const QPalette& palette = this->palette();
  p.fillRect(viewport()->rect(), theme_color("code.background", palette.color(QPalette::Base)));
  p.setFont(font_);
  if (function_ == nullptr) {
    if (!skeleton_) return;  // the empty state, over the page, says why
    // A function's shape: its signature, its declarations and some statements.
    static const std::vector<SkeletonLine> kShape = {
        {0, {{4, "decompiler.type"}, {9, "decompiler.function"}, {14, "decompiler.parameter"}}},
        {0, {{1, "decompiler.text"}}},
        {2, {{5, "decompiler.type"}, {8, "decompiler.variable"}}},
        {2, {{4, "decompiler.type"}, {6, "decompiler.variable"}}},
        {2, {{7, "decompiler.type"}, {9, "decompiler.variable"}}},
        {},
        {2, {{7, "decompiler.variable"}, {1}, {11, "decompiler.function"}, {12, "decompiler.parameter"}}},
        {2, {{2, "decompiler.keyword"}, {9, "decompiler.variable"}, {2}, {4, "decompiler.constant"}}},
        {4, {{13, "decompiler.function"}, {16, "decompiler.variable"}}},
        {4, {{7, "decompiler.variable"}, {1}, {9, "decompiler.global"}}},
        {2, {{1, "decompiler.text"}}},
        {2, {{6, "decompiler.keyword"}, {7, "decompiler.variable"}, {1}, {4, "decompiler.constant"}}},
        {0, {{1, "decompiler.text"}}},
    };
    const QColor surface = theme_color("code.background", palette.color(QPalette::Base));
    const double top = line_height_;  // where the C's first line is, under a blank one
    paint_skeleton(p, QPointF(left_margin(), top), char_width_, line_height_, mark_height_, kShape, surface, shimmer_->band(), char_width_ * 60);
    return;
  }
  const int first = verticalScrollBar()->value();
  const int rows = static_cast<int>(viewport()->height() / line_height_) + 2;
  const double left = left_margin() - horizontalScrollBar()->value();
  const double ascent = code_baseline(*metrics_, line_height_);
  const std::optional<Spot> from = anchor_ ? std::optional(std::min(*anchor_, cursor_)) : std::nullopt;
  const std::optional<Spot> to = anchor_ ? std::optional(std::max(*anchor_, cursor_)) : std::nullopt;
  static constexpr std::string_view kPins[] = {"listing.highlight_pin_1", "listing.highlight_pin_2", "listing.highlight_pin_3", "listing.highlight_pin_4"};
  glyphs_.clear();
  overlay_lines_.clear();
  const Guides guide = guides();
  const QColor page = theme_color("code.background", palette.color(QPalette::Base));
  const QColor ink = theme_color("decompiler.text", palette.color(QPalette::Text));
  const QColor faint_guide = blend(ink, page, 0.12), bright_guide = blend(ink, page, 0.3);
  // The gutter: dim numbers, the line the view is at brighter; chevrons where a block opens.
  const Gutter gut = gutter();
  const int here = here_line();
  const QColor number = blend(ink, page, 0.32), here_number = blend(ink, page, 0.8), chevron = blend(ink, page, 0.45);
  const double code_left = left_margin();
  fold_chips_.clear();
  for (int r = std::max(0, first); r < first + rows && r < index_.size(); ++r) {
    const double y = (r - first) * line_height_;
    const ViewRow& shown = index_.rows[static_cast<std::size_t>(r)];
    if (shown.kind != ViewRow::Kind::Line) {
      paint_extra_row(p, shown, y, r == first);
      continue;
    }
    const int line = shown.line;
    const QRectF row(0, y, viewport()->width(), line_height_);
    const auto diff = diff_rows_.find(line);
    QColor proposed;
    if (diff != diff_rows_.end()) proposed = theme_color(diff->second.added ? "ai.diff_added" : "ai.diff_removed", palette.color(QPalette::AlternateBase));
    if (proposed.isValid()) p.fillRect(row, proposed);
    if (marked_lines_.contains(line)) {
      // Where the listing is; fainter than the cursor's own line, and where it's one of several.
      const QColor linked = theme_color("decompiler.linked", palette.color(QPalette::AlternateBase));
      p.fillRect(row, hasFocus() || marked_lines_.size() > 1 ? blend(linked, page, 0.5) : linked);
    }
    if (cited_lines_.contains(line)) {
      // A finding rests on it: the AI's tint, its bar at the edge.
      const QColor ai = theme_color("ui.ai", palette.color(QPalette::Highlight));
      QColor tint = ai;
      tint.setAlphaF(0.12F);
      fill_current_line(p, row, tint, ai);
    }
    // What's under the code but the page, the topmost first, so its text stays readable there:
    // columns from, to, and the color. The current line's is under all of it.
    std::vector<std::tuple<int, int, QColor>> grounds;
    QColor base = proposed.isValid() ? proposed : page;
    const bool at_cursor = line == cursor_.line && hasFocus();
    if (at_cursor) {
      if (!proposed.isValid()) base = theme_color("code.current_line", palette.color(QPalette::AlternateBase));  // a proposal's row keeps its own
      fill_current_line(p, row, base, theme_color("ui.accent", palette.color(QPalette::Highlight)));
    }
    // The overlays, the cursor's line keeping their color: a layer over all the line's tokens
    // fills it; over some, those.
    const OverlayLine& marks = overlays_ != nullptr ? overlay_lines_.emplace(line, overlay_line(line)).first->second : OverlayLine{};
    paint_overlays(p, row, marks.line, metrics::tight);
    base = overlay_ground(marks.line, base);
    if (at_cursor || !marks.line.empty()) grounds.emplace_back(0, std::numeric_limits<int>::max(), base);
    for (auto token = marks.tokens.rbegin(); token != marks.tokens.rend(); ++token) {
      const auto& [piece, c] = *token;
      // Of the layers over it, the topmost, which comes last.
      if (std::any_of(marks.tokens.rbegin(), token, [piece](const auto& over) { return over.first == piece; })) continue;
      const int to_column = piece->column + static_cast<int>(piece->text.size());
      p.fillRect(code_mark_rect(*metrics_, line_height_, left + piece->column * char_width_, y, static_cast<double>(piece->text.size()) * char_width_), c);
      grounds.emplace(grounds.begin(), piece->column, to_column, overlay_ground({c}, base));
    }
    p.setClipRect(QRectF(code_left, y, viewport()->width() - code_left, line_height_));  // the code, scrolled past the gutter
    if (from && line >= from->line && line <= to->line) {
      const int start = line == from->line ? from->column : 0;
      const int end = line == to->line ? to->column : line_columns_[static_cast<std::size_t>(line)];
      grounds.emplace(grounds.begin(), start, end, theme_color("code.selection", palette.color(QPalette::Highlight)));
      p.fillRect(QRectF(left + start * char_width_, y, (end - start) * char_width_, line_height_), std::get<QColor>(grounds.front()));
    }
    for (auto m = std::ranges::lower_bound(matches_, line, {}, &Match::line); m != matches_.end() && m->line == line; ++m) {
      const bool current = m->line == cursor_.line && m->start == cursor_.column;  // the one gone to
      grounds.emplace(grounds.begin(), m->start, m->start + m->length, theme_color(current ? "listing.find_current" : "listing.find_match", palette.color(QPalette::Highlight)));
      p.fillRect(code_mark_rect(*metrics_, line_height_, left + m->start * char_width_, y, m->length * char_width_), std::get<QColor>(grounds.front()));
    }
    // The indent guides, in the indent's blank columns.
    if (line < static_cast<int>(guide.levels.size())) {
      for (int k = 0; k < guide.levels[static_cast<std::size_t>(line)]; ++k) {
        const bool active = k == guide.active && line >= guide.first && line <= guide.last;
        const double gx = std::round(left + k * guide.step * char_width_) + 0.5;
        p.setPen(QPen(active ? bright_guide : faint_guide, 1));
        p.drawLine(QPointF(gx, y), QPointF(gx, y + line_height_));
      }
    }
    for (const Piece& piece : lines_[static_cast<std::size_t>(line)]) {
      const double x = left + piece.column * char_width_;
      const double width = piece.text.size() * char_width_;
      if (piece.key) {
        const QFont small = role_font(TextRole::Small, QWidget::font());
        const QSizeF cap = key_caps_size({tr("Tab")}, small);
        p.save();
        p.setOpacity(hasFocus() ? 1.0 : 0.6);  // the key works once the view has it
        paint_key_caps(p, QPointF(std::round(x + (width - cap.width()) / 2), std::round(y + (line_height_ - cap.height()) / 2)), cap.height() - 1, {tr("Tab")}, small,
                       theme_color("ui.raised", palette.color(QPalette::Button)), theme_color("ui.control_border", palette.color(QPalette::Mid)),
                       theme_color("ui.status_text", palette.color(QPalette::Text)));
        p.restore();
        continue;
      }
      if (piece.ghost) {
        // A ghost name: the AI's colour, faint, in italics.
        QColor ai = theme_color("ui.ai", palette.color(QPalette::Highlight));
        ai.setAlphaF(0.75);
        QFont italic = p.font();
        italic.setItalic(true);
        p.save();
        p.setFont(italic);
        p.setPen(ai);
        p.drawText(QRectF(x, y, width, line_height_), Qt::AlignLeft | Qt::AlignVCenter, piece.text);
        p.restore();
        continue;
      }
      if (piece.hint) {
        // A chip a cell clear of the constant, its text dimmed.
        const QColor dim = theme_color("ui.secondary_text", palette.color(QPalette::PlaceholderText));
        const QRectF chip = code_mark_rect(*metrics_, line_height_, x + char_width_ * 0.6, y, width - char_width_ * 0.75).adjusted(0, 2, 0, -2);
        p.save();
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(Qt::NoPen);
        p.setBrush(blend(dim, page, 0.14));
        p.drawRoundedRect(chip, 3, 3);
        p.setPen(dim);
        p.drawText(chip, Qt::AlignCenter, piece.text.trimmed());
        p.restore();
        continue;
      }
      if (piece.symbol) {
        Indicators::symbol(p, *piece.mark, font_, x, y + ascent - metrics_->ascent(), y + ascent);
        continue;
      }
      std::string_view fill;
      const QString token = highlight_text(piece);
      if (!token.isEmpty()) {
        if (auto it = std::ranges::find(pins_, token); it != pins_.end()) {
          fill = kPins[static_cast<std::size_t>(it - pins_.begin()) % 4];
        } else if (token == highlight_ && find_text_.isEmpty()) {  // the find bar's matches alone while it's open
          fill = "listing.highlight";
        }
      }
      if (slice_.contains(piece.token)) fill = "decompiler.slice";
      if (&piece == partner_ || &piece == cursor_bracket_) fill = "listing.highlight";
      if (piece.diff == 2) fill = "ai.diff_removed_word";
      if (piece.diff == 1 || piece.diff == 3) fill = "ai.diff_added_word";
      if (!fill.empty()) {
        const QRectF box = code_mark_rect(*metrics_, line_height_, x, y, width);
        const QColor color = theme_color(fill, palette.color(QPalette::Highlight));
        if (piece.diff != 0) {
          p.fillRect(box, color);  // a changed word runs on into the next
        } else {
          fill_token(p, box, color);
        }
      }
      if (piece.mark != nullptr && piece.mark->background) p.fillRect(code_mark_rect(*metrics_, line_height_, x, y, width), Indicators::background(*piece.mark));
      const std::string_view color = color_token(*piece.token);
      const QColor own = piece.mark != nullptr && piece.mark->tint ? piece.mark->color : theme_color(color, palette.color(QPalette::Text));
      // The theme's style for its token, as the listing draws it.
      const ThemeManager* themes = ThemeManager::instance();
      const Theme::Style style = themes != nullptr ? themes->active().style(color) : Theme::Style{};
      const QFont plain = p.font();
      if (style != Theme::Style{}) {
        QFont styled = plain;
        styled.setBold(style.bold);  // lint:allow(raw-size): a syntax style's weight, from the theme
        styled.setItalic(style.italic);
        p.setFont(styled);
      }
      for (qsizetype at = 0, end = 0; at < piece.text.size(); at = end) {
        // A stretch with the same under it.
        const auto under = [&](qsizetype i) {
          const auto g = std::ranges::find_if(grounds, [c = piece.column + static_cast<int>(i)](const auto& s) { return c >= std::get<0>(s) && c < std::get<1>(s); });
          return g != grounds.end() ? std::get<QColor>(*g) : QColor();
        };
        const QColor ground = under(at);
        end = grounds.empty() ? piece.text.size() : at + 1;
        while (end < piece.text.size() && under(end) == ground) ++end;
        p.setPen(ground.isValid() ? on_ground(own, ground) : own);
        p.drawText(QPointF(x + static_cast<double>(at) * char_width_, y + ascent), piece.text.mid(at, end - at));
      }
      p.setFont(plain);
      p.setPen(own);
      if (piece.mark != nullptr) Indicators::underline(p, *piece.mark, x, y + ascent + 2, width);
      if (links_.contains(piece.token)) p.drawLine(QPointF(x, y + ascent + 2), QPointF(x + width, y + ascent + 2));  // a comment's link
    }
    // A folded block: "… }" after its line.
    double after_line = left + (line_columns_[static_cast<std::size_t>(line)] + 1) * char_width_;
    if (folded(line)) {
      const bool current = line == cursor_.line && hasFocus();
      after_line = paint_fold(p, line, after_line, y, current ? theme_color("code.current_line", palette.color(QPalette::AlternateBase)) : page) + char_width_;
    }
    // An extension's annotation, after the line's end.
    if (const auto note = annotations_.find(line); note != annotations_.end()) {
      p.setPen(theme_color("decompiler.comment", palette.color(QPalette::PlaceholderText)));
      p.drawText(QPointF(after_line + 2 * char_width_, y + ascent), note->second);
      after_line += static_cast<double>(note->second.size() + 2) * char_width_;
    }
    p.setClipping(false);
    // The gutter.
    if (const int own = line_number(line); own > 0) {
      p.setPen(line == here ? here_number : number);
      p.drawText(QRectF(gut.marks, y, gut.numbers - gut.marks, line_height_), Qt::AlignRight | Qt::AlignVCenter, QString::number(own));
    }
    const bool fold = folded(line);
    if (fold || fold_range(line)) {
      const double s = std::round(mark_height_ * 0.3), cx = gut.chevron + gut.chevron_width / 2, cy = y + line_height_ / 2;
      p.save();
      p.setRenderHint(QPainter::Antialiasing);
      p.setPen(QPen(chevron, std::max(1.0, mark_height_ / 13), Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
      if (fold) {
        const QPointF tip[] = {{cx - s / 2, cy - s}, {cx + s / 2, cy}, {cx - s / 2, cy + s}};
        p.drawPolyline(tip, 3);
      } else {
        const QPointF tip[] = {{cx - s, cy - s / 2}, {cx, cy + s / 2}, {cx + s, cy - s / 2}};
        p.drawPolyline(tip, 3);
      }
      p.restore();
    }
    if (const auto mark = line_marks_.find(line); mark != line_marks_.end() && mark->second->margin && !mark->second->symbol.isEmpty()) {
      p.fillRect(QRectF(0, y, gut.marks - 2, line_height_), theme_color("code.background", palette.color(QPalette::Base)));
      p.setPen(mark->second->color);
      p.drawText(QRectF(0, y, gut.marks - 2, line_height_), Qt::AlignCenter, mark->second->symbol);
    }
    if (diff != diff_rows_.end()) paint_diff_row(p, diff->second, line, after_line + 2 * char_width_, y);
    if (line == cursor_.line && hasFocus()) {
      p.setPen(QPen(theme_color("code.cursor", palette.color(QPalette::Text)), 1));
      const double x = left + cursor_.column * char_width_;
      if (x >= code_left) p.drawLine(QPointF(x, y), QPointF(x, y + line_height_));
    }
  }
  paint_minimap(p);
  paint_word_card(p);
}

}  // namespace geryon::ui
