#include "geryon/ui/messages.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/bookmark_look.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/looks.hh"

#include "geryon/program/data.hh"

#include <QApplication>
#include <QDragEnterEvent>
#include <QDropEvent>

#include "geryon/ui/type_drag.hh"

#include <QClipboard>
#include <QContextMenuEvent>
#include <QElapsedTimer>
#include <QGuiApplication>
#include <QUrl>
#include <QKeyEvent>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QScopedValueRollback>
#include <QScrollBar>
#include <QTimer>
#include <QVariantAnimation>
#include <algorithm>
#include <cctype>
#include <climits>
#include <cmath>

#include "geryon/ai/ai_settings.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/field_header.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/layout_manager.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/data_image.hh"
#include "geryon/ui/hover_cards.hh"
#include "geryon/ui/hover_popup.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/signature.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/overlay_settings.hh"
#include "geryon/ui_core/listing_options.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/function_strip.hh"
#include "geryon/ui/value_hints.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/type_preview.hh"
#include "../marked_function.hh"
#include "live_fonts.hh"
#include "overlays/overlay_paint.hh"
#include "theme/tips.hh"

namespace geryon::ui {

std::string_view bookmark_token(const std::string& type) {
  return type == "Error"      ? "ui.error"
         : type == "Warning"  ? "ui.warning"
         : type == "Analysis" ? "ui.success"
         : type == "Note"     ? "ui.accent"
                              : "ui.info";
}

QIcon bookmark_icon(const std::string& type) { return icon("bookmark", bookmark_token(type)); }

namespace {

using listing::Element;
using listing::Field;
using listing::Style;
using program::Address;

constexpr std::size_t kCacheSize = 4096;
constexpr int kCommentColumns = 60;  // of a comment's tooltip, and its lines
constexpr int kCommentLines = 12;

/// The field an extension's annotation or a proposal makes for itself, where a row has no EOL comment.
constexpr std::string_view kAnnotationField = "Extension Annotation";

/// An XREF header or list: shown as a pill, not as text.
bool is_xref(std::string_view name) { return name == "XRef" || name == "XRef Header" || name == "Variable XRef" || name == "Variable XRef Header"; }
/// Ghidra's listing font (Monospaced 12) advances about this many pixels per character; the
/// formats' positions and widths are in those pixels (its byte field holds four groups).

std::string_view token_of(Style s) {
  switch (s) {
    case Style::DiffRemoved: return "listing.comment_eol";
    case Style::DiffAdded: return "listing.comment_eol";
    case Style::DiffAccept: return "listing.comment_eol";
    case Style::DiffReject: return "listing.comment_eol";
    case Style::Ghost:
    case Style::GhostKey: return "ui.ai";
    case Style::Address: return "listing.address";
    case Style::Bytes: return "listing.bytes";
    case Style::BytesAlignment: return "listing.bytes_alignment";
    case Style::Mnemonic: return "listing.mnemonic";
    case Style::MnemonicOverride: return "listing.mnemonic_override";
    case Style::BadPrototype: return "listing.bad_reference";
    case Style::Separator: return "listing.separator";
    case Style::Register: return "listing.register";
    case Style::Scalar: return "listing.scalar";
    case Style::String: return "listing.string";
    case Style::Label: return "listing.label";
    case Style::LabelPrimary: return "listing.label_primary";
    case Style::LabelNonPrimary: return "listing.label_non_primary";
    case Style::LabelExternal: return "listing.label_external";
    case Style::LabelUnreferenced: return "listing.label";
    case Style::LabelLocal: return "listing.label_local";
    case Style::Variable: return "listing.variable";
    case Style::ParamDynamic:
    case Style::ParamCustom: return "listing.parameter";
    case Style::ParamAuto: return "listing.parameter_auto";
    case Style::BadReference: return "listing.bad_reference";
    case Style::FieldName: return "listing.field_name";
    case Style::FunctionName: return "listing.function_name";
    case Style::FunctionSignature: return "code.text";
    case Style::FunctionReturnType: return "listing.return_type";
    case Style::FunctionModifier: return "listing.function_modifier";
    case Style::FunctionCallFixup: return "listing.call_fixup";
    case Style::FunctionTag: return "listing.tag";
    case Style::Comment: return "listing.comment_offcut";
    case Style::CommentEol: return "listing.comment_eol";
    case Style::CommentPre: return "listing.comment_pre";
    case Style::CommentPost: return "listing.comment_post";
    case Style::CommentPlate: return "listing.comment_plate";
    case Style::CommentRepeatable: return "listing.comment_repeatable";
    case Style::CommentRefRepeatable: return "listing.comment_ref_repeatable";
    case Style::CommentAuto: return "listing.comment_auto";
    case Style::XrefHeader: return "listing.xref_header";
    case Style::Xref: return "listing.xref";
    case Style::XrefOffcut: return "listing.xref_offcut";
    case Style::XrefRead: return "listing.xref_read";
    case Style::XrefWrite: return "listing.xref_write";
    case Style::XrefOther: return "listing.xref_other";
    case Style::BlockStart: return "listing.block_start";
    case Style::RegisterValue: return "listing.register_value";
    case Style::SourceMap: return "listing.source_map";
    case Style::Parallel: return "listing.parallel";
    case Style::Offset: return "listing.offset";
    case Style::FunctionPurge: return "listing.function_purge";
    case Style::SignatureSource: return "listing.signature_source";
    case Style::VariableAssigned: return "listing.variable_assigned";
    case Style::ArrayValues: return "listing.array_values";
    case Style::MaskLabel: return "listing.mask_label";
    case Style::MaskBits: return "listing.mask_bits";
    case Style::MaskValue: return "listing.mask_value";
    case Style::Error: return "listing.bad_reference";
    case Style::Default: break;
  }
  return "code.text";
}

}  // namespace

std::string_view style_token(Style s) { return token_of(s); }

QString mouse_gesture(Qt::MouseButton button, Qt::KeyboardModifiers modifiers, bool double_click) {
  QString g;
  if (modifiers & Qt::ControlModifier) g += QStringLiteral("Ctrl+");
  if (modifiers & Qt::AltModifier) g += QStringLiteral("Alt+");
  if (modifiers & Qt::ShiftModifier) g += QStringLiteral("Shift+");
  if (modifiers & Qt::MetaModifier) g += QStringLiteral("Meta+");
  switch (button) {
    case Qt::LeftButton: g += QStringLiteral("Left"); break;
    case Qt::MiddleButton: g += QStringLiteral("Middle"); break;
    case Qt::RightButton: g += QStringLiteral("Right"); break;
    case Qt::BackButton: g += QStringLiteral("Back"); break;
    case Qt::ForwardButton: g += QStringLiteral("Forward"); break;
    default: return {};
  }
  return g + (double_click ? QStringLiteral("DoubleClick") : QStringLiteral("Click"));
}

namespace {


}  // namespace

ListingView::ListingView(settings::Store& store, listing::ListingModel& model, QWidget* parent)
    : QAbstractScrollArea(parent), store_(store), model_(model) {
  setFrameShape(QFrame::NoFrame);  // its panel has one
  setCornerWidget(code_corner(this));
  setFocusPolicy(Qt::StrongFocus);
  viewport()->setMouseTracking(true);
  viewport()->setAutoFillBackground(false);
  setAcceptDrops(true);
  viewport()->setAcceptDrops(true);
  apply_font();
  if (auto first = model_.first()) {
    top_ = *first;
    cursor_.address = *first;
  }
  if (auto* themes = ThemeManager::instance()) {
    connect(themes, &ThemeManager::changed, this, [this] {
      strip_stale_ = true;
      update_strip();
      viewport()->update();
    });
  }
  connect(&CodeZoom::instance(), &CodeZoom::changed, this, [this] {
    apply_font();
    viewport()->update();
  });
  apply_pcode_settings();
  // Every variable row is laid out; the view folds them.
  model_.set_all_variables_open(true);
  variables_shown_ = store_.get(keys::listing_variables_shown);
  font_subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& key : changed) {
      if (key.starts_with("appearance.code_font") || key == keys::flow_arrow_width.name) {
        QMetaObject::invokeMethod(this, [this] {
          apply_font();
          viewport()->update();
        }, Qt::QueuedConnection);
        return;
      }
      if (key == keys::listing_variables_shown.name) {
        QMetaObject::invokeMethod(this, [this] {
          variables_shown_ = store_.get(keys::listing_variables_shown);
          variables_flipped_.clear();
          relayout();
        }, Qt::QueuedConnection);
        return;
      }
      if (key.starts_with("listing.pcode.")) {
        QMetaObject::invokeMethod(this, [this] {
          apply_pcode_settings();
          relayout();
        }, Qt::QueuedConnection);
        return;
      }
      // A listing field option: its document applies it, this lays out again after.
      if (key.starts_with("listing.") && std::ranges::any_of(listing_options(), [&](const ListingOption& o) { return o.key == key; })) {
        QMetaObject::invokeMethod(this, [this] { relayout(); }, Qt::QueuedConnection);
        return;
      }
      if (key == keys::field_header_show.name || key == keys::fit_address_column.name) {
        QMetaObject::invokeMethod(this, [this] {
          if (layouts_ != nullptr && !preview_) apply_layout();  // fitted, or the layout's own widths
          update_header();
        }, Qt::QueuedConnection);
        return;
      }
    }
  });
  update_scrollbars();
  hover_timer_ = new QTimer(this);
  hover_timer_->setSingleShot(true);
  connect(hover_timer_, &QTimer::timeout, this, &ListingView::hover_fire);
  find_timer_ = new QTimer(this);
  find_timer_->setSingleShot(true);
  connect(find_timer_, &QTimer::timeout, this, &ListingView::find_step);
  count_timer_ = new QTimer(this);
  count_timer_->setSingleShot(true);
  connect(count_timer_, &QTimer::timeout, this, &ListingView::count_step);
  strip_ = new FunctionStrip(this);
  strip_->set_code_font(font_);
  connect(strip_, &FunctionStrip::chip_clicked, this, [this](int id) {
    if (!strip_at_.valid() || !strip_function_) return;
    if (id == 0) return void(Q_EMIT references_wanted(strip_at_));
    go_to(strip_at_);
    setFocus();
    open_ai_chip(this, id);  // the AI's: its changes, its proposals, its threads
  });
  update_header();
}

// --- Find ----------------------------------------------------------------------------

std::vector<std::pair<qsizetype, qsizetype>> ListingView::Finder::spans(const QString& s) const {
  std::vector<std::pair<qsizetype, qsizetype>> out;
  if (text.isEmpty()) return out;
  if (re) {
    for (auto it = re->globalMatch(s); it.hasNext();) {
      const QRegularExpressionMatch m = it.next();
      if (m.capturedLength() > 0) out.emplace_back(m.capturedStart(), m.capturedLength());
    }
    return out;
  }
  for (qsizetype at = s.indexOf(text, 0, cs); at >= 0; at = s.indexOf(text, at + text.size(), cs)) out.emplace_back(at, text.size());
  return out;
}

QString ListingView::set_find(const QString& text, bool case_sensitive, bool regex) {
  QString wrong;
  // The bar hands the same words over again before each step.
  if (!finder_ || finder_->text != text || (finder_->cs == Qt::CaseSensitive) != case_sensitive || finder_->re.has_value() != regex) count_.reset();
  if (text.isEmpty()) {
    finder_.reset();
  } else {
    Finder f;
    f.text = text;
    f.cs = case_sensitive ? Qt::CaseSensitive : Qt::CaseInsensitive;
    if (regex) {
      QRegularExpression re(text, case_sensitive ? QRegularExpression::NoPatternOption : QRegularExpression::CaseInsensitiveOption);
      if (!re.isValid()) wrong = re.errorString();
      f.re = wrong.isEmpty() ? re : QRegularExpression(QStringLiteral("(?!)"));  // a broken one matches nothing
    }
    finder_ = std::move(f);
  }
  viewport()->update();
  return wrong;
}

void ListingView::cancel_find() {
  find_timer_->stop();
  search_.reset();
}

void ListingView::find_next(bool forward, bool from_cursor_line) {
  if (!finder_ || !cursor_.address.valid()) return;
  Search s;
  s.forward = forward;
  s.inclusive = from_cursor_line;
  s.start = cursor_.address;
  s.start_line = cursor_.line;
  s.at = cursor_.address;
  search_ = s;
  find_step();
}

std::vector<ListingView::Match> ListingView::matches_in(Address a, const std::function<bool(int)>& accept) {
  // The fields' text first, from the cache when it has the layout: most layouts don't match.
  std::optional<listing::Layout> made;
  const listing::Layout* layout = nullptr;
  if (auto it = cache_.find(a); it != cache_.end()) {
    layout = &it->second.first.layout;
  } else {
    made = model_.layout(a);
    if (!made) return {};
    layout = &*made;
  }
  const bool any = std::ranges::any_of(layout->fields, [&](const Field& f) {
    return !is_xref(f.name) && !finder_->spans(QString::fromStdString(f.text())).empty();  // a cross-reference is a pill, not text
  });
  if (!any) return {};
  // Then the lines as placed, for where: hidden ones too, at the row they left.
  const Laid& l = laid(a);
  const bool over = !l.view.rows.empty();
  std::vector<Match> out;
  for (const Placed& p : over ? l.all_placed : l.placed) {
    if (is_xref(l.layout.fields[static_cast<std::size_t>(p.field)].name)) continue;
    for (std::size_t k = 0; k < p.lines.size(); ++k) {
      const int line = p.top + static_cast<int>(k);
      const int row = over ? l.view.row_of(line) : line;
      if (over && l.view.is_hidden(line) && !revealable(a, l, line)) continue;  // the banner a title stands for
      if (accept && !accept(row)) continue;
      const QString text = line_text(p.lines[k]);
      const auto spans = finder_->spans(text);
      if (spans.empty()) continue;
      const auto [at, length] = spans.front();
      const double from = painter_.text_left(l, p, k) + metrics_->horizontalAdvance(text.left(at));
      out.push_back({row, p.x, from, from + metrics_->horizontalAdvance(text.mid(at, length)), line});
    }
  }
  std::ranges::stable_sort(out, {}, [](const Match& m) { return std::pair(m.line, m.x); });
  return out;
}

std::optional<ListingView::Match> ListingView::find_in(Address a, bool forward, const std::function<bool(int)>& accept) {
  const std::vector<Match> found = matches_in(a, accept);
  if (found.empty()) return std::nullopt;
  Match best = forward ? found.front() : found.back();
  const Laid& l = laid(a);
  if (!l.view.rows.empty() && l.view.is_hidden(best.laid)) {
    if (l.folded && best.laid >= l.variables_first && best.laid <= l.variables_last) {
      variables_flipped_.erase(a);
      if (variables_folded(a)) variables_flipped_.insert(a);
      rows_changed(a);
    }
    reveal(a, best.laid);
    best.line = shown_line(laid(a), best.laid);
  }
  return best;
}

void ListingView::count_matches(bool wrapped) {
  if (!count_) {
    count_.emplace();
    if (const auto first = model_.first()) count_->next = model_.containing(*first);
  }
  count_->wrapped = wrapped;
  if (!count_->next) tell_count();
  else if (!count_->given_up) count_timer_->start(0);
}

void ListingView::count_step() {
  constexpr qint64 kSlice = 8, kTelling = 250, kMost = 4000;  // ms
  if (!count_ || !finder_ || search_) return;
  QElapsedTimer t;
  t.start();
  while (count_->next && t.elapsed() < kSlice) {
    const Address at = *count_->next;
    if (const std::size_t n = matches_in(at).size(); n > 0) count_->units[at] = static_cast<int>(n);
    const std::optional<Address> next = model_.after(at);
    count_->next = next && *next > at ? next : std::nullopt;
  }
  count_->spent += t.elapsed();
  if (!count_->next) return tell_count();
  // In a large program it stops early, by how far it has come: the bar then says no number.
  const auto done = static_cast<double>(model_.index_of(*count_->next).value_or(0)), whole = static_cast<double>(model_.index_size());
  count_->given_up = count_->spent >= kMost || (count_->spent >= kTelling && static_cast<double>(count_->spent) * whole > static_cast<double>(kMost) * done);
  if (!count_->given_up) count_timer_->start(0);
}

void ListingView::tell_count() {
  const std::vector<Match> here = matches_in(cursor_.address);
  const Placed* field = cursor_placed(laid(cursor_.address));
  const auto at = std::ranges::find_if(here, [&](const Match& m) { return field != nullptr && m.line == cursor_.line && m.x == field->x; });
  if (at == here.end()) return;  // the cursor has gone elsewhere since
  qint64 before = 0, all = 0;
  for (const auto& [unit, n] : count_->units) {
    all += n;
    if (unit < cursor_.address) before += n;
  }
  Q_EMIT find_counted(FindBar::which_of(before + (at - here.begin()) + 1, all), count_->wrapped);
}

void ListingView::find_step() {
  if (!search_ || !finder_) return;
  Search& s = *search_;
  QElapsedTimer t;
  t.start();
  while (t.elapsed() < 25) {
    // In the cursor's layout, lines past the cursor's; back there after wrapping, the rest.
    std::function<bool(int)> accept = [](int) { return true; };
    if (s.at == s.start) {
      const int from = s.start_line;
      if (s.wraps == 0) {
        accept = s.forward ? std::function<bool(int)>([from, inc = s.inclusive](int line) { return inc ? line >= from : line > from; })
                           : std::function<bool(int)>([from, inc = s.inclusive](int line) { return inc ? line <= from : line < from; });
      } else {
        accept = s.forward ? std::function<bool(int)>([from](int line) { return line <= from; })
                           : std::function<bool(int)>([from](int line) { return line >= from; });
      }
    }
    if (auto hit = find_in(s.at, s.forward, accept)) {
      Cursor c;
      c.address = s.at;
      c.line = hit->line;
      c.x = hit->x;
      const bool wrapped = s.wraps > 0;
      search_.reset();
      set_cursor(c);
      show_across(hit->from, hit->to);  // in a long comment, perhaps far along it
      Q_EMIT find_finished(true, wrapped);
      count_matches(wrapped);
      return;
    }
    if (s.at == s.start && s.wraps > 0) {
      search_.reset();
      Q_EMIT find_finished(false, true);
      return;
    }
    std::optional<Address> next = s.forward ? model_.after(s.at) : model_.before(s.at);
    if (!next || (s.forward ? *next <= s.at : *next >= s.at)) {
      // Past the end: around once from the other end (a start inside a closed function
      // is never met again, so a second wrap ends it).
      if (++s.wraps > 1) {
        search_.reset();
        Q_EMIT find_finished(false, true);
        return;
      }
      next = s.forward ? model_.first() : model_.last();
      if (next && s.forward) next = model_.containing(*next);
      if (!next) {
        search_.reset();
        Q_EMIT find_finished(false, false);
        return;
      }
    }
    s.at = *next;
    if (s.wraps > 0 && (s.forward ? s.at > s.start : s.at < s.start)) s.at = s.start;  // the start was skipped
  }
  const std::uint64_t size = model_.index_size();
  const auto index = model_.index_of(s.at);
  Q_EMIT find_progress(size == 0 || !index ? 0 : static_cast<int>(100.0 * static_cast<double>(*index) / static_cast<double>(size)));
  find_timer_->start(0);
}

FindBar& ListingView::find_bar() {
  if (find_bar_ == nullptr) {
    FindBar::Target target;
    target.set = [this](const QString& text, bool case_sensitive, bool regex) { return set_find(text, case_sensitive, regex); };
    target.next = [this](bool forward, bool from_cursor_line) { find_next(forward, from_cursor_line); };
    target.cancel = [this] { cancel_find(); };
    target.placeholder = tr("Find in listing");
    find_bar_ = new FindBar(std::move(target), this);
    connect(this, &ListingView::find_progress, find_bar_, &FindBar::progress);
    connect(this, &ListingView::find_finished, find_bar_, [bar = find_bar_](bool found, bool wrapped) { bar->finished(found, wrapped); });
    connect(this, &ListingView::find_counted, find_bar_, [bar = find_bar_](const QString& which, bool wrapped) { bar->finished(true, wrapped, which); });
    connect(find_bar_, &FindBar::opened, this, [this] { scroll_lines(0); });  // closed, the room it had over the first row goes
    place_find_bar();
  }
  return *find_bar_;
}

QPoint ListingView::cursor_point() {
  const QRect shown = viewport()->rect();
  if (!cursor_.address.valid()) return shown.center();
  viewport()->repaint();  // which notes where the row is, if the cursor only just went there
  const auto row = row_of_cursor_;
  return QPoint(static_cast<int>(markers_ + arrows_ + margin_ + 90 * scale_), std::clamp(row + static_cast<int>(line_height_) + 2, 0, shown.height()));
}

QRect ListingView::selection_place() {
  if (!top_.valid()) return {};
  double y = -top_line_ * line_height_;
  std::optional<double> first;
  double last = 0;
  for (Address a = top_; y < viewport()->height();) {
    const Laid& l = laid(a);
    const double below = y + l.lines * line_height_;
    if (selected(a, {a.space, a.offset + std::max<std::uint64_t>(l.layout.index_size, 1) - 1})) {
      if (!first) first = y;
      last = below;
    }
    y = below;
    const auto next = model_.after(a);
    if (!next) break;
    a = *next;
  }
  if (!first) return {};
  const int x = static_cast<int>(left() + margin_);
  return QRect(QPoint(x, static_cast<int>(*first)), QPoint(viewport()->width() - 1, static_cast<int>(last) - 1));
}

QPoint ListingView::cursor_place() {
  const int x = static_cast<int>(markers_ + arrows_ + margin_ + 90 * scale_), under = static_cast<int>(line_height_) + 2;
  if (!cursor_.address.valid() || !top_.valid()) return {x, 0};
  if (cursor_.address < top_) return {x, -viewport()->height()};
  double y = -top_line_ * line_height_;
  for (Address a = top_; a != cursor_.address;) {
    y += laid(a).lines * line_height_;
    const auto next = model_.after(a);
    if (!next || y >= viewport()->height()) return {x, 2 * viewport()->height()};
    a = *next;
  }
  return {x, static_cast<int>(y + cursor_.line * line_height_) + under};
}

std::optional<InPlace> ListingView::cursor_name_place(const QString& name) {
  if (!cursor_.address.valid() || !top_.valid() || name.isEmpty()) return std::nullopt;
  // The cursor's code unit's top, walking down from the first in view as paintEvent does.
  double y = -top_line_ * line_height_;
  Address a = top_;
  while (a != cursor_.address) {
    y += laid(a).lines * line_height_;
    const auto next = model_.after(a);
    if (!next || y >= viewport()->height()) return std::nullopt;
    a = *next;
  }
  const Laid& l = laid(cursor_.address);
  const bool variable = cursor_variable() != 0;
  // The name on one of the code unit's rows: a label's, or the function's on its title; the
  // variable's the cursor is on, on its own row or in the title.
  const auto on_row = [&](int row) -> std::optional<InPlace> {
    const bool title = l.title_row >= 0 && row == l.title_row;
    const auto is_name = [title, variable](Style s) {
      if (variable) return s == Style::Variable || s == Style::ParamAuto || s == Style::ParamCustom;
      if (title) return s == Style::FunctionName;
      return s == Style::Label || s == Style::LabelPrimary || s == Style::LabelNonPrimary || s == Style::LabelExternal || s == Style::LabelUnreferenced ||
             s == Style::LabelLocal || s == Style::FunctionName;
    };
    const double top = y + row * line_height_;
    if (top < 0 || top + line_height_ > viewport()->height()) return std::nullopt;
    for (const Placed& f : l.placed) {
      if (row < f.top || row >= f.top + static_cast<int>(f.lines.size())) continue;
      const std::string_view field = l.layout.fields[static_cast<std::size_t>(f.field)].name;
      if (field != (title ? "Function Signature" : variable ? "Variable Name" : "Label")) continue;
      const Line& line = f.lines[static_cast<std::size_t>(row - f.top)];
      const double x0 = left() - horizontalScrollBar()->value() + f.x;
      double x = x0;
      for (const listing::Run* r : line.runs) {
        const QString text = QString::fromStdString(r->text);
        const double w = metrics_->horizontalAdvance(text);
        if (!r->symbol && is_name(r->style) && (text == name || text.endsWith(QStringLiteral("::") + name))) {
          // The name's own part, where RowPainter draws it; all of it in view, none of it cut off
          // by the field's ellipsis (the title's own width gives way to its fold, so not there).
          const double skip = metrics_->horizontalAdvance(text.left(text.size() - name.size()));
          const double right = x + w;
          if (x + skip < markers_ + arrows_ || right > left() + l.ends[static_cast<std::size_t>(row)] || (!title && right > x0 + line.room)) return std::nullopt;
          InPlace place;
          place.host = viewport();
          place.box = QRect(static_cast<int>(std::lround(x + skip)), static_cast<int>(std::lround(top)), static_cast<int>(std::ceil(w - skip)), static_cast<int>(line_height_));
          place.baseline = static_cast<int>(std::lround(top + code_baseline(*metrics_, line_height_)));
          place.font = font_;
          // The theme's style for its token: bold, italic or both, as RowPainter draws it.
          if (const ThemeManager* tm = ThemeManager::instance()) {
            const Theme::Style st = tm->active().style(style_token(r->style));
            place.font.setBold(st.bold);  // lint:allow(raw-size): a syntax style's weight, from the theme
            place.font.setItalic(st.italic);
            place.background = tm->color("code.background");
          }
          place.ink = painter_.color(r->style);
          place.text = name;
          return place;
        }
        x += w;
      }
    }
    return std::nullopt;
  };
  // The cursor's own row first, wherever on it the cursor is (a label's row has its references
  // beside it); then elsewhere on the code unit: the function's title or a label row above the
  // instruction the cursor is on, when that's where the name shows.
  if (auto place = on_row(cursor_.line)) return place;
  if (variable) return std::nullopt;
  for (int row = 0; row < l.lines; ++row) {
    if (row == cursor_.line) continue;
    if (auto place = on_row(row)) return place;
  }
  return std::nullopt;
}

void ListingView::set_indicators(Indicators* indicators) {
  indicators_ = indicators;
  if (indicators_ == nullptr) return;
  apply_font();
  connect(indicators_, &Indicators::changed, this, [this] {
    apply_font();  // the margin's width follows what's in it
    reload();
  });
}

void ListingView::set_overlays(ProgramOverlays* overlays) {
  if (overlays == overlays_) return;
  QObject::disconnect(overlays_connection_);
  overlays_ = overlays;
  if (overlays != nullptr) overlays_connection_ = connect(overlays, &ProgramOverlays::changed, viewport(), qOverload<>(&QWidget::update));
  viewport()->update();
}

ProgramOverlays* ListingView::overlays() const { return overlays_; }

std::optional<QColor> ListingView::overview_mark(int row) const {
  return row >= 0 && row < static_cast<int>(overview_marks_.size()) ? overview_marks_[static_cast<std::size_t>(row)] : std::nullopt;
}

std::optional<std::pair<listing::ListingModel::AddressType, bool>> ListingView::overview_row(int row) const {
  if (row < 0 || row >= static_cast<int>(overview_.size())) return std::nullopt;
  const bool unsaved = !model_.unsaved().empty() && row < static_cast<int>(unsaved_rows_.size()) && unsaved_rows_[static_cast<std::size_t>(row)] != 0;
  return std::pair{static_cast<listing::ListingModel::AddressType>(overview_[static_cast<std::size_t>(row)]), unsaved};
}

void ListingView::reload() {
  InPlaceEdit::moved(viewport());  // a name being edited goes where it's laid out now, or closes
  strip_stale_ = true;
  update_strip();
  cache_.clear();
  lru_.clear();
  count_.reset();  // the text may be another
  overview_height_ = -1;  // what each stretch holds may have changed
  unsaved_key_ = {};
  update_scrollbars();
  viewport()->update();
}

void ListingView::place_find_bar() {
  if (find_bar_ == nullptr) return;
  find_bar_->adjustSize();
  const QRect vp = viewport()->geometry();
  const int gap = space(Space::S), right = vp.right() - static_cast<int>(overview_width());
  const int w = std::min(find_bar_->sizeHint().width(), right - vp.left() - 2 * gap);
  find_bar_->setGeometry(right - w - gap, vp.top() + gap, w, find_bar_->sizeHint().height());
}

int ListingView::covered_rows() const { return find_bar_ != nullptr ? find_bar_->rows_covered(viewport()->geometry(), line_height_) : 0; }

const listing::Run* ListingView::run_at_cursor(const std::function<bool(const listing::Run&)>& want) {
  if (!cursor_.address.valid()) return nullptr;
  const Placed* p = cursor_placed(laid(cursor_.address));
  if (p == nullptr) return nullptr;
  double x = p->x;
  const listing::Run* first = nullptr;
  for (const listing::Run* r : p->lines[static_cast<std::size_t>(cursor_.line - p->top)].runs) {
    const double w = metrics_->horizontalAdvance(QString::fromStdString(r->text));
    if (want(*r)) {
      if (first == nullptr) first = r;
      if (token_x_ >= x && token_x_ < x + w) return r;
    }
    x += w;
  }
  return first;
}

QString ListingView::token_at_cursor() {
  const listing::Run* r = run_at_cursor([](const listing::Run& run) { return highlightable(run.style); });
  return r != nullptr ? QString::fromStdString(r->text).trimmed() : QString();
}

std::optional<std::pair<program::Address, std::vector<int>>> ListingView::data_at_cursor() {
  const Laid& l = laid(cursor_.address);
  for (const Placed& p : l.placed) {
    const listing::Field& f = l.layout.fields[static_cast<std::size_t>(p.field)];
    if (!f.component_top.valid()) continue;
    if (cursor_.line < p.top || cursor_.line >= p.top + std::max<int>(1, static_cast<int>(p.lines.size()))) continue;
    return std::pair{f.component_top, f.component_path};
  }
  const auto unit = model_.defined_unit(cursor_.address);
  if (!unit || unit->instruction) return std::nullopt;
  return std::pair{unit->first, std::vector<int>{}};
}

bool ListingView::follow_cursor() { return follow_link(store_.get(keys::follow_indirection)); }

bool ListingView::follow_cursor_through() { return follow_link(!store_.get(keys::follow_indirection)); }

bool ListingView::follow_link(bool through) {
  if (const listing::Run* r = run_at_cursor([](const listing::Run& run) { return run.link.valid(); })) {
    // Through a pointer to what it points at (OperandFieldMouseHandler's Follow Indirection).
    const auto beyond = through ? model_.through_pointer(r->link) : std::nullopt;
    go_to(beyond ? *beyond : r->link);
    return true;
  }
  // An annotation's URL or program.
  if (const listing::Run* r = run_at_cursor([](const listing::Run& run) { return !run.target.empty(); })) {
    Q_EMIT target_wanted(QString::fromStdString(r->target));
    return true;
  }
  // A data type's name: its editor.
  const auto type = type_at_cursor();
  auto* w = qobject_cast<MainWindow*>(window());
  const auto doc = type && w != nullptr ? w->current_document() : nullptr;
  if (doc == nullptr) return false;
  w->open_type_editor(doc.get(), nullptr, *type);
  return true;
}

std::optional<program::Address> ListingView::operand_link_at_cursor() {
  if (cursor_field_name() != QLatin1String("Operands")) return std::nullopt;
  if (const listing::Run* r = run_at_cursor([](const listing::Run& run) { return run.link.valid(); })) return r->link;
  return std::nullopt;
}

const listing::Run* ListingView::run_under_cursor() {
  if (!cursor_.address.valid()) return nullptr;
  const Placed* p = cursor_placed(laid(cursor_.address));
  if (p == nullptr) return nullptr;
  // The keyboard moves by field: its first token, as run_at_cursor takes it.
  const std::vector<const listing::Run*>& runs = p->lines[static_cast<std::size_t>(cursor_.line - p->top)].runs;
  if (token_x_ < 0) {
    const auto first = std::ranges::find_if(runs, [](const listing::Run* r) { return !QString::fromStdString(r->text).trimmed().isEmpty(); });
    return first != runs.end() ? *first : nullptr;
  }
  double x = p->x;
  for (const listing::Run* r : runs) {
    const double w = metrics_->horizontalAdvance(QString::fromStdString(r->text));
    if (token_x_ >= x && token_x_ < x + w) return r;
    x += w;
  }
  return nullptr;
}

std::optional<int> ListingView::cursor_comment_kind() {
  using S = listing::Style;
  const listing::Run* run = run_under_cursor();
  if (run == nullptr) return std::nullopt;
  switch (run->style) {
    case S::Comment:
    case S::CommentEol:
    case S::CommentPre:
    case S::CommentPost:
    case S::CommentPlate:
    case S::CommentRepeatable:
    case S::CommentRefRepeatable:
    case S::CommentAuto: break;
    default: return std::nullopt;
  }
  // As Ghidra's comment field locations: the EOL field's repeatable lines are the repeatable
  // comment, its other lines (automatic ones too) the EOL comment.
  const QString field = cursor_field_name();
  int kind = -1;
  if (field == QLatin1String("EOL Comment")) kind = run->style == S::CommentRepeatable ? 4 : 0;
  if (field == QLatin1String("Pre-Comment")) kind = 1;
  if (field == QLatin1String("Post-Comment")) kind = 2;
  if (field == QLatin1String("Plate Comment") || field == QLatin1String("Plate")) kind = 3;
  if (field == QLatin1String("Function Repeatable Comment")) kind = 4;
  if (kind < 0 || !model_.comment_at(cursor_.address, kind)) return std::nullopt;
  return kind;
}

std::optional<program::Address> ListingView::cursor_link_target() {
  if (const listing::Run* r = run_at_cursor([](const listing::Run& run) { return run.link.valid(); })) return r->link;
  return std::nullopt;
}

QString ListingView::cursor_field_text() {
  if (!cursor_.address.valid()) return {};
  const Placed* p = cursor_placed(laid(cursor_.address));
  if (p == nullptr) return {};
  QStringList lines;
  for (const Line& line : p->lines) {
    QString text;
    for (const listing::Run* r : line.runs) text += QString::fromStdString(r->text);
    lines << text;
  }
  return lines.join(QLatin1Char('\n')).trimmed();
}

ItemKind ListingView::cursor_kind() {
  const Address a = cursor_.address;
  if (!a.valid()) return ItemKind::None;
  // A selection wins when the click is inside it.
  if (const program::AddressSet s = selection(); !s.empty() && s.contains(a)) return ItemKind::Selection;
  if (cursor_comment_kind()) return ItemKind::Comment;
  const QString field = cursor_field_name();
  if (cursor_on_title() || field == QLatin1String("Function Signature")) return cursor_variable() != 0 ? ItemKind::Variable : ItemKind::Function;
  if (field == QLatin1String("Label")) {
    const QString text = cursor_text();
    for (const listing::ListingModel::StoredSymbol& symbol : model_.symbols_at(a)) {
      const QString name = QString::fromStdString(symbol.shown);
      if (symbol.function && (text == name || text.endsWith(QStringLiteral("::") + name))) return ItemKind::Function;
    }
  }
  if (cursor_variable() != 0) return ItemKind::Variable;
  if (field == QLatin1String("Field Name")) return ItemKind::Field;
  if (const listing::Run* run = run_under_cursor()) {
    if (run->link.valid() || !run->target.empty()) return ItemKind::Reference;
    if (run->style == listing::Style::Scalar || run->style == listing::Style::String) return ItemKind::Constant;
  }
  if (type_at_cursor()) return ItemKind::Type;
  if (field == QLatin1String("Label")) return ItemKind::Label;  // one nobody stored too: LAB_…, DAT_…
  if (model_.is_instruction(a)) return ItemKind::Instruction;
  if (model_.is_data(a)) return ItemKind::Data;
  return ItemKind::Undefined;
}

std::optional<std::int64_t> ListingView::type_at_cursor() {
  // Data's mnemonic is its type's name.
  if (cursor_field_name() != QLatin1String("Mnemonic") || !cursor_.address.valid() || model_.is_instruction(cursor_.address)) return std::nullopt;
  return model_.data_type_id_at(cursor_.address);
}

bool ListingView::show_type_at_cursor() {
  const auto type = type_at_cursor();
  return type && show_type(*type);
}

bool ListingView::show_type(std::int64_t type) {
  auto* w = qobject_cast<MainWindow*>(window());
  const auto doc = w != nullptr ? w->current_document() : nullptr;
  DataTypesPanel* panel = doc != nullptr ? w->program_panels().data_types() : nullptr;
  if (panel == nullptr) return false;
  panel->reveal(doc.get(), nullptr, model_.types().path(type));
  return true;
}

void ListingView::copy_selection() {
  const QString text = selection().empty() ? cursor_field_text() : selection_text();
  if (QClipboard* clip = QGuiApplication::clipboard(); clip != nullptr && !text.isEmpty()) clip->setText(text);
}

void ListingView::place_cursor(QPoint at) {
  const auto h = hit(at);
  if (!h) return;
  Cursor c;
  c.address = h->address;
  c.line = h->line;
  c.x = h->placed != nullptr ? h->placed->x : at.x() + horizontalScrollBar()->value() - left();
  token_x_ = at.x() + horizontalScrollBar()->value() - left();
  clicked_x_ = token_x_;
  clicking_ = true;
  set_cursor(c);
  clicking_ = false;
}

void ListingView::contextMenuEvent(QContextMenuEvent* event) {
  hover_dismiss();
  if (preview_) return;
  setFocus();
  if (event->reason() == QContextMenuEvent::Keyboard) {
    // The menu key: about the cursor, at it, and the cursor stays.
    const QPoint at = cursor_place();
    Q_EMIT context_requested(viewport()->mapToGlobal(QPoint(at.x(), std::clamp(at.y(), 0, viewport()->height()))), context_here());
    return;
  }
  place_cursor(event->pos());
  ListingContext where = context_here();
  if (const Pill* pill = pill_at(event->pos()); pill != nullptr && pill->unit.valid() && where.kind != ItemKind::Selection) {
    where.pill = true;
    if (where.kind != ItemKind::Function) where.kind = ItemKind::Label;
  }
  Q_EMIT context_requested(event->globalPos(), where);
}

ListingContext ListingView::context_here() {
  ListingContext where;
  const Address a = cursor_.address;
  where.highlights = !pins_.empty();
  where.instruction = model_.is_instruction(a);
  where.data = model_.is_data(a);
  where.undefined = !where.instruction && !where.data;
  if (where.data) {
    if (const auto held = data_at_cursor()) {
      if (const auto unit = model_.data_unit(held->first, held->second)) {
        where.value = program::value_encodable(model_.types(), unit->type);
        where.string = program::string_data(model_.program(), model_.types(), model_.data_settings(), listing::ListingModel::defined_data_of(*unit)).has_string_value;
      }
    }
  }
  where.function = model_.function_containing(a) != nullptr;
  where.token = run_at_cursor([](const listing::Run& r) { return highlightable(r.style); }) != nullptr;
  where.link = run_at_cursor([](const listing::Run& r) { return r.link.valid() || !r.target.empty(); }) != nullptr;
  where.selection = !selection().empty();
  where.highlight = overlays_ != nullptr && !overlays_->highlight().empty();
  where.label = cursor_field_name() == QLatin1String("Label") && model_.symbols_at(a).size() > 1;
  where.named = !model_.symbols_at(a).empty();
  where.type = type_at_cursor().has_value();
  where.ghost = ghost_at_cursor().has_value();
  where.kind = cursor_kind();
  return where;
}

void ListingView::toggle_pin(const QString& token) {
  if (token.isEmpty()) return;
  if (auto it = std::ranges::find(pins_, token); it != pins_.end()) {
    pins_.erase(it);
  } else {
    pins_.push_back(token);
  }
  viewport()->update();
}

bool ListingView::toggle_pin() {
  const QString token = highlight_.isEmpty() ? token_at_cursor() : highlight_;
  if (token.isEmpty()) return false;
  toggle_pin(token);
  return true;
}

bool ListingView::clear_pins() {
  if (pins_.empty()) return false;
  pins_.clear();
  viewport()->update();
  return true;
}

program::AddressSet ListingView::selection() const {
  program::AddressSet out = selection_;
  if (anchor_.valid() && cursor_.address.valid()) {
    const Address lo = std::min(anchor_, cursor_.address), hi = std::max(anchor_, cursor_.address);
    out.add(lo, model_.unit_end(hi));
  }
  return out;
}

void ListingView::set_selection(program::AddressSet set) {
  if (!restoring_ && set != selection()) remember_selection();
  selection_ = std::move(set);
  anchor_ = {};
  note_selection();
}

void ListingView::remember_selection() {
  const program::AddressSet now = selection();
  if (now.empty() || (!selection_history_.empty() && selection_history_.front() == now)) return;
  selection_history_.push_front(now);
  const auto most = static_cast<std::size_t>(std::max<std::int64_t>(1, store_.get(keys::selection_history)));
  while (selection_history_.size() > most) selection_history_.pop_back();
}

bool ListingView::mark_and_select() {
  if (!mark_.valid()) {
    mark_ = cursor_.address;
    viewport()->update();
    return false;
  }
  const Address lo = std::min(mark_, cursor_.address), hi = std::max(mark_, cursor_.address);
  program::AddressSet set;
  set.add(model_.containing(lo).value_or(lo), model_.unit_end(model_.containing(hi).value_or(hi)));
  mark_ = {};
  set_selection(std::move(set));
  return true;
}

void ListingView::clear_mark() {
  if (!mark_.valid()) return;
  mark_ = {};
  viewport()->update();
}

bool ListingView::restore_selection(bool older) {
  std::size_t to = 0;
  if (older) {
    if (!history_at_) {
      // Starting a walk: what's selected now is kept first, to come back to.
      remember_selection();
      to = !selection_history_.empty() && selection_history_.front() == selection() ? 1 : 0;
    } else {
      to = *history_at_ + 1;
    }
    if (to >= selection_history_.size()) return false;
  } else {
    if (!history_at_ || *history_at_ == 0) return false;
    to = *history_at_ - 1;
  }
  restoring_ = true;
  set_selection(selection_history_[to]);
  restoring_ = false;
  history_at_ = to;
  return true;
}

void ListingView::clear_selection() { set_selection({}); }

void ListingView::keep_range() {
  selection_ = selection();
  anchor_ = {};
}

void ListingView::note_selection() {
  if (!restoring_) history_at_.reset();
  const program::AddressSet s = selection();
  selection_count_ = s.count();
  selection_marks_.clear();
  if (const std::uint64_t size = model_.index_size(); size != 0) {
    for (const program::AddressSet::Range& r : s.ranges()) {
      const auto first = model_.index_of(r.first), last = model_.index_of(r.last);
      if (first && last) {
        selection_marks_.emplace_back(static_cast<double>(*first) / static_cast<double>(size),
                                      static_cast<double>(*last + 1) / static_cast<double>(size));
      }
    }
  }
  Q_EMIT selection_changed(selection_count_);
  viewport()->update();
}

QString ListingView::cursor_text() {
  if (!cursor_.address.valid()) return {};
  const Placed* p = cursor_placed(laid(cursor_.address));
  return p != nullptr ? line_text(p->lines[static_cast<std::size_t>(cursor_.line - p->top)]).trimmed() : QString();
}

namespace {

constexpr int kReturn = -1;

/// What a word of a function's title stands for, as make_title() writes it: kReturn for the type
/// it returns, a parameter's place for that one's type and its name; none for anything else.
std::optional<int> title_word(const LaidRow& l, const listing::Run* word) {
  if (word == nullptr) return std::nullopt;
  for (const RowField& p : l.placed) {
    const int line = l.title_row - p.top;
    if (line < 0 || line >= static_cast<int>(p.lines.size()) || l.layout.fields[static_cast<std::size_t>(p.field)].name != "Function Signature") continue;
    int part = kReturn;
    for (const listing::Run* r : p.lines[static_cast<std::size_t>(line)].runs) {
      if (r->style == Style::Separator) {
        if (r->text == "(" || (r->text == ", " && part != kReturn)) ++part;
      } else if (r == word) {
        const bool type = r->style == Style::FunctionReturnType, name = r->style == Style::ParamCustom || r->style == Style::ParamAuto;
        return type || (name && part != kReturn) ? std::optional(part) : std::nullopt;
      }
    }
  }
  return std::nullopt;
}

}  // namespace

std::int64_t ListingView::cursor_variable() {
  if (!cursor_.address.valid()) return 0;
  const Laid& l = laid(cursor_.address);
  if (cursor_on_title()) {
    // A word of the signature that was clicked: the parameter's it stands for.
    const program::Function* f = model_.function_at(cursor_.address);
    const std::optional<int> word = token_x_ >= 0 ? title_word(l, run_under_cursor()) : std::nullopt;
    if (f == nullptr || !word || *word < 0) return 0;
    const std::vector<program::Variable> params = model_.functions().parameters(*f);
    return static_cast<std::size_t>(*word) < params.size() ? params[static_cast<std::size_t>(*word)].symbol : 0;
  }
  for (const Placed& p : l.placed) {
    if (cursor_.line >= p.top && cursor_.line < p.top + static_cast<int>(p.lines.size())) return l.layout.fields[static_cast<std::size_t>(p.field)].variable;
  }
  return 0;
}

bool ListingView::cursor_on_return() {
  if (!cursor_.address.valid()) return false;
  const Laid& l = laid(cursor_.address);
  if (cursor_on_title()) return token_x_ >= 0 && title_word(l, run_under_cursor()) == kReturn;  // clicked there
  for (const Placed& p : l.placed) {
    if (cursor_.line >= p.top && cursor_.line < p.top + static_cast<int>(p.lines.size())) return l.layout.fields[static_cast<std::size_t>(p.field)].is_return;
  }
  return false;
}

bool ListingView::cursor_on_title() {
  if (!cursor_.address.valid()) return false;
  const Laid& l = laid(cursor_.address);
  return l.title_row >= 0 && cursor_.line == l.title_row;
}

QString ListingView::cursor_field_name() {
  if (!cursor_.address.valid()) return {};
  const Laid& l = laid(cursor_.address);
  const Placed* p = cursor_placed(l);
  if (p == nullptr) return {};
  const std::string_view name = l.layout.fields[static_cast<std::size_t>(p->field)].name;
  return QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size()));
}

ListingView::~ListingView() = default;

// --- Hover cards ---------------------------------------------------------------------

namespace {

/// What the AI's record of a name or a comment is about, by how that's shown.
std::string_view record_of(listing::Style style) {
  using S = listing::Style;
  switch (style) {
    case S::CommentEol: return "comment:eol";
    case S::CommentPre: return "comment:pre";
    case S::CommentPost: return "comment:post";
    case S::CommentPlate: return "comment:plate";
    case S::CommentRepeatable: return "comment:repeatable";
    case S::Comment:
    case S::CommentRefRepeatable:
    case S::CommentAuto: return "comment";
    case S::Variable:
    case S::ParamDynamic:
    case S::ParamCustom:
    case S::ParamAuto: return "var";
    default: return "name";
  }
}

}  // namespace

void ListingView::hover_moved(QPoint at) {
  const listing::Run* r = run_at(at);
  if (r == hover_run_) {
    if (hover_timer_->isActive()) hover_point_ = at;
    return;
  }
  hover_run_ = r;
  hover_timer_->stop();
  if (hover_ != nullptr) hover_->hide_soon();
  if (r == nullptr || preview_ || !store_.get(keys::hover_enabled)) return;
  hover_point_ = at;
  hover_timer_->start(static_cast<int>(store_.get(keys::hover_delay).count()));
}

void ListingView::hover_fire() {
  // Not while one is pinned or the pointer is on it, nor over an edit, a menu or a box.
  if ((hover_ != nullptr && (hover_->pinned() || hover_->holding())) || !FloatingCard::may_open(this)) return;
  if (show_hover(hover_point_)) Tips::hide();
}

HoverPopup& ListingView::hover_card() {
  if (hover_ != nullptr) return *hover_;
  hover_ = new HoverPopup(store_, model_, this);
  hover_->set_indicators(indicators_);
  connect(hover_, &HoverPopup::change_answered, this, &ListingView::change_answered);
  connect(hover_, &HoverPopup::type_wanted, this, &ListingView::show_type);
  connect(hover_, &HoverPopup::go_wanted, this, [this](program::Address entry) {
    go_to(entry);
    setFocus();
  });
  connect(hover_, &HoverPopup::references_wanted, this, &ListingView::references_wanted);
  connect(hover_, &HoverPopup::suggestion_answered, this, [this](const QString& name, bool take) {
    if (hover_ghost_) Q_EMIT ghost_answered(hover_ghost_->first, name, take);
    setFocus();
  });
  connect(hover_, &HoverPopup::command_wanted, this, &ListingView::hover_command);
  return *hover_;
}

bool ListingView::show_hover(QPoint at) {
  const auto h = hit(at);
  const listing::Run* r = run_at(at);
  if (!h || h->placed == nullptr || r == nullptr) return false;
  const std::size_t line = static_cast<std::size_t>(h->line - h->placed->top);
  if (r->symbol) {
    // A mark says what the name or the comment it's on does.
    const auto& runs = h->placed->lines[line].runs;
    if (const auto mark = std::ranges::find(runs, r); mark != runs.end() && mark != runs.begin()) r = *std::prev(mark);
  }
  using S = listing::Style;
  const auto q = [](const std::string& text) { return QString::fromStdString(text); };
  const QPoint global = viewport()->mapToGlobal(at);
  HoverPopup& card = hover_card();
  // Who made it, where an AI did, over what it is.
  const bool ai = r->mark == program::Provenance::AiUnreviewed || r->mark == program::Provenance::AiReviewed;
  const bool changed = [&] {
    std::optional<ProvenanceFacts> change;
    if (ai) change = provenance_facts(model_, r->link.valid() ? r->link : h->address, record_of(r->style));
    const bool any = change.has_value();
    card.set_change(std::move(change));
    return any;
  }();
  const bool guess = r->mark == program::Provenance::Guess && indicators_ != nullptr && indicators_->of(r->mark) != nullptr;
  card.set_note(guess ? Indicators::description(r->mark) : QString());

  // A name the AI suggests another for, or the suggestion.
  hover_ghost_ = ghost_at(at);
  if (!hover_ghost_ && ghosts_ && highlightable(r->style)) {
    if (const program::Function* fn = model_.function_containing(h->address)) hover_ghost_ = std::pair{fn->entry, q(r->text).trimmed()};
  }
  if (hover_ghost_) {
    const auto& [entry, name] = *hover_ghost_;
    const std::map<QString, QString>& suggested = ghosts_in(entry);
    if (const auto to = suggested.find(name); to != suggested.end()) {
      card.show_suggestion(name, to->second, ghost_why_ ? ghost_why_(entry, name) : QString(), global);
      return true;
    }
    hover_ghost_.reset();
  }
  // Where it leads, or the function it names.
  if (store_.get(keys::hover_references)) {
    program::Address to = r->link;
    if (!to.valid() && r->style == S::FunctionName) {
      if (const program::Function* f = model_.functions().containing(h->address)) to = f->entry;
    }
    if (to.valid()) {
      if (!card.show_function(to, global)) card.show_listing(to, global);
      return true;
    }
  }
  if (r->style == S::Scalar && store_.get(keys::hover_scalars)) return card.show_scalar(q(r->text), global, h->address);
  if (changed) {
    card.show_card({}, global);
    return true;
  }
  if (guess) {
    card.show_part(place_part(model_, h->address), global);
    return true;
  }
  if (r->style == S::Address) {
    if (!store_.get(keys::hover_address)) return false;
    // The layers over it that are on, the topmost first.
    QStringList layers;
    if (overlays_ != nullptr) {
      const auto marks = overlays_->marks(h->address, h->address, ProgramOverlays::View::Listing);
      for (const analysis::overlays::Stack::Mark& m : marks) layers.prepend(q(m.layer->name));
    }
    card.show_address(h->address, layers, global);
    return true;
  }
  if (r->style == S::SourceMap) {
    const std::optional<std::string> source = store_.get(keys::hover_source_map) ? model_.source_map_hover(h->address, line) : std::nullopt;
    if (source) card.show_part(source_part(q(*source)), global);
    return source.has_value();
  }
  // The Data Type Preview's values at a byte of the Bytes field, or at undefined data: its own
  // switch, which the provider reads.
  if (value_hover_) {
    std::optional<program::Address> from;
    if (r->style == S::Bytes) {
      from = byte_in_field(h->address, *h->placed, h->line, at.x() + horizontalScrollBar()->value() - left() - h->placed->x);
    } else if (r->style == S::Mnemonic && !model_.defined_unit(h->address)) {
      from = h->address;
    }
    if (std::optional<CardPart> values = from ? value_hover_(&model_, *from) : std::nullopt) {
      card.show_part(std::move(*values), global);
      return true;
    }
  }
  // A data type's name: an image's data item shows the image, any other its type.
  if (r->style != S::Mnemonic || !store_.get(keys::hover_types) || model_.is_instruction(h->address)) return false;
  if (const auto image = data_image(model_, h->address)) {
    card.show_image(image->image, tr("%1 image, %2 × %3").arg(image->kind).arg(image->image.width()).arg(image->image.height()), global);
    return true;
  }
  const std::optional<std::int64_t> type = model_.data_type_id_at(h->address);
  if (type) card.show_type(*type, global);
  return type.has_value();
}

void ListingView::hover_command(const QString& id) {
  place_cursor(hover_point_);
  setFocus();
  // The window's own command: it acts on what's at the cursor.
  if (auto* w = qobject_cast<MainWindow*>(window())) {
    if (QAction* a = w->commands().action(id)) a->trigger();
  }
}

void ListingView::hover_dismiss() {
  hover_timer_->stop();
  hover_run_ = nullptr;
  if (hover_ != nullptr && !hover_->pinned()) hover_->hide();
}

void ListingView::apply_font() {
  // The cursor's row, in view, still is with taller ones.
  const std::optional<int> row = cursor_row();
  const bool seen = row && *row >= 0 && (*row + 1) * line_height_ <= viewport()->height();
  font_ = code_font(store_);
  metrics_.emplace(font_);
  line_height_ = code_line_height(store_, *metrics_);
  mark_height_ = code_mark_height(*metrics_, line_height_);
  scale_ = metrics_->horizontalAdvance(QLatin1Char('0')) / kGhidraCharWidth;
  margin_ = std::round(metrics_->horizontalAdvance(QLatin1Char('0')));
  painter_.set_font(font_, scale_, margin_, line_height_);
  painter_.set_bytes_on_one_line(true);
  arrows_ = preview_ ? 0.0 : std::round(metrics_->horizontalAdvance(QLatin1Char('0')) * static_cast<double>(store_.get(keys::flow_arrow_width)));
  const bool marked = indicators_ != nullptr && indicators_->use_margin();
  // The marks' column, a glyph wide (and the indicators' beside it, for those who ask).
  markers_ = preview_ ? 0.0 : std::round(metrics_->horizontalAdvance(QLatin1Char('0')) * (marked ? 3.6 : 2.6));
  // Placement depends on the font: lay everything out again.
  cache_.clear();
  lru_.clear();
  InPlaceEdit::moved(viewport());
  update_scrollbars();
  if (seen) ensure_cursor_visible();
  if (header_ != nullptr) header_->update();
  if (strip_ != nullptr) {
    strip_->set_code_font(font_);
    update_header();
  }
}

QColor ListingView::color(Style s) const {
  if (auto* themes = ThemeManager::instance()) return themes->color(token_of(s));
  return palette().color(QPalette::Text);
}

// --- Layouts ---------------------------------------------------------------------------------

const ListingView::Laid& ListingView::laid(Address a) {
  if (auto it = cache_.find(a); it != cache_.end()) {
    lru_.splice(lru_.begin(), lru_, it->second.second);
    if (it->second.first.fitted != shown_width()) fit(it->second.first);  // the view is wider or narrower since
    return it->second.first;
  }
  Laid l;
  if (auto layout = model_.layout(a, !preview_ && model_.is_gap(a))) l.layout = std::move(*layout);
  l.layout.address = a;
  // An indicator's symbol is a run of its own, so everything that measures runs allows for it:
  // after a name, or a comment's last word.
  for (Field& field : l.layout.fields) {
    const bool comment = field.name.ends_with("Comment");
    // Which comment a line of the field is of: an EOL comment's field has a repeatable one's too.
    const auto kind = [](const Element& element) {
      const auto marked = std::ranges::find_if(element.runs, [](const listing::Run& run) { return run.mark != program::Provenance::Default; });
      return marked != element.runs.end() ? std::optional(marked->style) : std::nullopt;
    };
    for (std::size_t e = 0; e < field.elements.size(); ++e) {
      Element& element = field.elements[e];
      const auto more = [&] {
        return std::any_of(field.elements.begin() + static_cast<std::ptrdiff_t>(e) + 1, field.elements.end(), [&](const Element& later) { return kind(later) == kind(element); });
      };
      for (std::size_t i = 0; i < element.runs.size(); ++i) {
        const listing::Run& run = element.runs[i];
        l.mark = std::max(l.mark, run.mark);
        const Indicator* mark = indicators_ != nullptr ? indicators_->of(run.mark) : nullptr;
        if (mark == nullptr || run.symbol || !Indicators::has_symbol(*mark)) continue;
        if (comment && (i + 1 < element.runs.size() || more())) continue;
        listing::Run symbol(mark->symbol.toStdString(), listing::Style::Default);
        symbol.mark = run.mark;
        symbol.symbol = true;
        element.runs.insert(element.runs.begin() + static_cast<std::ptrdiff_t>(i) + 1, std::move(symbol));
      }
    }
  }
  // Extensions' annotations of the code unit, where they have been computed.
  if (annotations_ && !preview_ && (model_.is_instruction(a) || model_.is_data(a))) {
    if (const std::optional<Annotation> annotation = annotations_(a); annotation && !annotation->text.isEmpty()) annotate(l.layout, *annotation);
  }
  // The AI's proposals here, as a diff.
  if (review_ && !preview_ && (model_.is_instruction(a) || model_.is_data(a))) {
    const QString accept = QString::fromStdString(store_.get(ai::keys::review_accept_glyph)), reject = QString::fromStdString(store_.get(ai::keys::review_reject_glyph));
    for (const ReviewLine& r : review_(a)) {
      if (!r.old_text.isEmpty()) {
        listing::Element old_line(QStringLiteral("− %1").arg(r.old_text).toStdString(), listing::Style::DiffRemoved);
        add_line(l.layout, std::move(old_line));
      }
      listing::Element new_line(QStringLiteral("+ %1").arg(r.new_text).toStdString(), listing::Style::DiffAdded);
      new_line.runs.emplace_back(" ", listing::Style::DiffAdded);
      listing::Run yes(QStringLiteral(" %1 ").arg(accept).toStdString(), listing::Style::DiffAccept);
      yes.review = r.proposal;
      new_line.runs.push_back(std::move(yes));
      new_line.runs.emplace_back(" ", listing::Style::DiffAdded);
      listing::Run no(QStringLiteral(" %1 ").arg(reject).toStdString(), listing::Style::DiffReject);
      no.review = r.proposal;
      new_line.runs.push_back(std::move(no));
      if (r.warning) new_line.runs.emplace_back(" ⚠", listing::Style::DiffAdded);
      add_line(l.layout, std::move(new_line));
    }
  }
  // The AI's suggested names for default ones, after each where it's named: the function's
  // label and signature, its variables, a label in it.
  if (ghosts_ && !preview_) {
    if (const program::Function* fn = model_.function_containing(a)) {
      const std::map<QString, QString>& names = ghosts_in(fn->entry);
      if (!names.empty()) {
        std::set<QString> shown;
        int nth = 0;
        for (Field& field : l.layout.fields) {
          const bool first_use = field.name == "Label" || field.name == "Function Signature" || field.name == "Variable Name";
          for (Element& element : field.elements) {
            for (std::size_t i = 0; i < element.runs.size(); ++i) {
              if (element.runs[i].style == Style::Ghost || element.runs[i].style == Style::GhostKey || !highlightable(element.runs[i].style)) continue;
              const QString name = QString::fromStdString(element.runs[i].text).trimmed();
              const auto ghost = names.find(name);
              if (ghost == names.end()) continue;
              const bool here = ghost_here_ && ghost_here_->unit == a && ghost_here_->name == name && ghost_here_->nth == nth++;
              if (!(first_use && shown.insert(name).second) && !here) continue;
              element.runs.insert(element.runs.begin() + static_cast<std::ptrdiff_t>(++i), listing::Run((QStringLiteral(" → ") + ghost->second).toStdString(), Style::Ghost));
              if (here) element.runs.insert(element.runs.begin() + static_cast<std::ptrdiff_t>(++i), listing::Run(std::string(5, ' '), Style::GhostKey));
            }
          }
        }
      }
    }
  }
  place(l);
  apply_rows(l);
  fit(l);
  lru_.push_front(a);
  auto [it, inserted] = cache_.emplace(a, std::pair{std::move(l), lru_.begin()});
  if (cache_.size() > kCacheSize) {
    cache_.erase(lru_.back());
    lru_.pop_back();
  }
  return it->second.first;
}

double ListingView::shown_width() const { return viewport()->width() - overview_width() - space(Space::M) - left(); }

const ListingView::Placed* ListingView::field_at(const Laid& l, int row, double x) const {
  const Placed* column = nullptr;
  for (const Placed& p : l.placed) {
    const int k = row - p.top;
    if (k < 0 || k >= static_cast<int>(p.lines.size())) continue;
    const Line& line = p.lines[static_cast<std::size_t>(k)];
    const bool drawn = preview_ || !is_xref(l.layout.fields[static_cast<std::size_t>(p.field)].name);  // a pill instead
    const double from = painter_.text_left(l, p, static_cast<std::size_t>(k));
    if (drawn && x >= from && x < from + std::min(painter_.line_width(line), line.room)) return &p;
    if (x >= p.x && x < p.x + p.width) column = &p;
  }
  return column;
}

const ListingView::Placed* ListingView::cursor_placed(const Laid& l) const {
  const Placed* column = nullptr;
  for (const Placed& p : l.placed) {
    if (cursor_.line < p.top || cursor_.line >= p.top + static_cast<int>(p.lines.size())) continue;
    if (cursor_.x == p.x) return &p;
    if (column == nullptr && cursor_.x >= p.x && cursor_.x < p.x + std::max(p.width, 1.0)) column = &p;
  }
  return column;
}

void ListingView::fit(Laid& l) {
  const double edge = shown_width();
  const auto field_of = [&l](const Placed& p) -> const Field& { return l.layout.fields[static_cast<std::size_t>(p.field)]; };
  // The cursor stays on its field where that moves.
  const Placed* on = nullptr;
  if (l.fitted && cursor_.address == l.layout.address) {
    const auto it = std::ranges::find_if(l.placed, [this](const Placed& p) {
      return cursor_.line >= p.top && cursor_.line < p.top + static_cast<int>(p.lines.size()) && cursor_.x == p.x;
    });
    if (it != l.placed.end()) on = &*it;
  }
  l.fitted = edge;
  // Pills stand for the references, and a title's fold for its variables' box.
  const auto drawn = [&](const Field& f) { return preview_ || (!is_xref(f.name) && (l.title_row < 0 || f.widget != Field::Widget::VariablesOpenClose)); };
  // A row's text ends at the view's edge, or clear of the row's pill (or its fold).
  const QRectF fold = l.title_row >= 0 ? fold_box(l, l.title_row * line_height_) : QRectF();
  l.pills = preview_ ? std::vector<Pill>{} : make_pills(l.layout.address, l, fold);
  const auto comment = [](std::string_view name) { return name == "EOL Comment" || name == kAnnotationField || name == "Variable Comment"; };
  // Where its row needs the place (a comment gives way instead), a pill for one reference says how
  // many, as the others do; its tip has where it's from.
  for (Pill& pill : l.pills) {
    if (pill.tip.contains(QLatin1Char('\n'))) continue;  // more than one
    const int row = static_cast<int>(pill.rect.center().y() / line_height_);
    double end = 0;
    for (const Placed& p : l.placed) {
      const int k = row - p.top;
      if (k < 0 || k >= static_cast<int>(p.lines.size()) || !drawn(field_of(p)) || comment(field_of(p).name)) continue;
      end = std::max(end, painter_.text_left(l, p, static_cast<std::size_t>(k)) + painter_.line_width(p.lines[static_cast<std::size_t>(k)]));
    }
    if (end <= pill.rect.left() - space(Space::L) - left()) continue;
    const QFontMetricsF m(font_);
    const QString count = QString::number(1);
    pill.rect.setLeft(pill.rect.left() + m.horizontalAdvance(pill.label + pill.kind) - m.horizontalAdvance(count));
    pill.label = count;
    pill.kind.clear();
  }
  l.ends.assign(static_cast<std::size_t>(std::max(l.lines, 1)), edge);
  const auto stop = [&](double y, double x) {
    const auto row = static_cast<std::size_t>(std::max(0.0, y / line_height_));
    if (row < l.ends.size()) l.ends[row] = std::min(l.ends[row], x - space(Space::L) - left());
  };
  if (!fold.isNull()) stop(fold.center().y(), fold.left());
  for (const Pill& pill : l.pills) stop(pill.rect.center().y(), pill.rect.left());
  // A comment that isn't whole in its column starts after the rest of its rows' text, where that's
  // nearer. The columns stay as they are for a field header over them.
  for (Placed& p : l.placed) {
    if (comment(field_of(p).name)) p.x = p.column;
  }
  painter_.give_room(l, std::numeric_limits<double>::infinity(), drawn);
  if (!preview_ && (header_ == nullptr || header_->isHidden())) {
    const auto text_before = [&](const Placed& comment_field, int row) {
      double end = 0;
      for (const Placed& p : l.placed) {
        const int k = row - p.top;
        if (p.column >= comment_field.column || k < 0 || k >= static_cast<int>(p.lines.size()) || !drawn(field_of(p))) continue;
        const Line& line = p.lines[static_cast<std::size_t>(k)];
        if (field_of(p).widget != Field::Widget::None || line.role != Element::Role::Text) {
          end = std::max(end, p.x + p.width);
        } else if (const double width = painter_.line_width(line); width > 0) {
          end = std::max(end, painter_.text_left(l, p, static_cast<std::size_t>(k)) + width);
          if (const QString hint = hint_after(field_of(p), line); !hint.isEmpty()) end = std::max(end, p.x + width + margin_ * 2 + metrics_->horizontalAdvance(hint));
        }
      }
      return end;
    };
    bool moved = false;
    for (Placed& p : l.placed) {
      if (!comment(field_of(p).name)) continue;
      bool whole = true;
      double before = 0;
      for (std::size_t k = 0; k < p.lines.size(); ++k) {
        const std::size_t row = static_cast<std::size_t>(p.top) + k;
        whole = whole && painter_.line_width(p.lines[k]) <= std::min(p.lines[k].room, l.ends[std::min(row, l.ends.size() - 1)] - p.x);
        before = std::max(before, text_before(p, static_cast<int>(row)));
      }
      if (whole || before + space(Space::XL) >= p.x) continue;
      p.x = before + space(Space::XL);
      moved = true;
    }
    if (moved) painter_.give_room(l, std::numeric_limits<double>::infinity(), drawn);
  }
  // How far it all reaches, for the horizontal scroll bar; what ends short of its text.
  l.reach = 0;
  for (Placed& p : l.placed) {
    if (!drawn(field_of(p)) || field_of(p).widget != Field::Widget::None) continue;
    for (std::size_t k = 0; k < p.lines.size(); ++k) {
      const Line& line = p.lines[k];
      const bool text = line.role == Element::Role::Text;
      const double from = painter_.text_left(l, p, k), width = text ? painter_.line_width(line) : p.width;
      l.reach = std::max(l.reach, from + std::min(width, std::max(line.room, p.width)));
      if (const std::size_t row = static_cast<std::size_t>(p.top) + k; text && row < l.ends.size() && from + width > l.ends[row] + 0.5) p.clipped = true;
    }
  }
  if (on != nullptr && on->x != cursor_.x) {
    const double by = on->x - std::exchange(cursor_.x, on->x);
    if (token_x_ >= 0) token_x_ += by;
    if (clicked_x_ >= 0) clicked_x_ += by;
  }
}

// --- Rows over a code unit's rows: hidden ones and zones -------------------------------------

namespace {
// The runs the view hides itself, apart from those it's asked to.
constexpr int kBannerRun = -1;
constexpr int kVariablesRun = -2;
constexpr int kLabelRun = -3;  ///< a function's label row, which its title stands for
constexpr int kXrefRuns = -100;  ///< and down: an XREF list's lines a pill stands for

}  // namespace

void ListingView::apply_rows(Laid& l) {
  ViewRows rows;
  if (const auto it = unit_rows_.find(l.layout.address); it != unit_rows_.end()) rows = it->second;
  const int signature = function_rows(l, rows);
  xref_rows(l, rows);
  if (rows.empty() && signature < 0) return;
  RowIndex index;
  index.build(rows.rows(l.lines, [this](const Zone& z) { return zone_rows(z, line_height_); }), l.lines);
  if (index.size() == 0) return;  // a code unit keeps a row: all of it shows
  l.all_placed = l.placed;
  l.all_lines = l.lines;
  // Each field's lines on their rows as shown; a field a hidden run cuts in two is two pieces.
  std::vector<Placed> shown;
  for (const Placed& f : l.all_placed) {
    if (f.lines.empty()) {
      if (!index.is_hidden(f.top)) {
        shown.push_back(f);
        shown.back().top = index.row_of(f.top);
      }
      continue;
    }
    std::optional<Placed> piece;
    int last = -2;
    for (std::size_t k = 0; k < f.lines.size(); ++k) {
      const int line = f.top + static_cast<int>(k);
      if (index.is_hidden(line)) continue;
      const int row = index.row_of(line);
      if (!piece || row != last + 1) {
        if (piece) shown.push_back(std::move(*piece));
        piece = f;
        piece->lines.clear();
        piece->top = row;
      }
      piece->lines.push_back(f.lines[k]);
      last = row;
    }
    if (piece) shown.push_back(std::move(*piece));
  }
  l.placed = std::move(shown);
  l.lines = index.size();
  l.view = std::move(index);
  if (signature >= 0 && !l.view.is_hidden(signature)) {
    l.title_row = l.view.row_of(signature);
    make_title(l);
    if (!l.folded) color_variables(l);
  }
}

void ListingView::xref_rows(const Laid& l, ViewRows& rows) const {
  if (preview_) return;  // a layout's preview shows the fields as laid out
  int id = kXrefRuns;
  for (const Placed& f : l.placed) {
    if (f.lines.size() < 2 || !is_xref(l.layout.fields[static_cast<std::size_t>(f.field)].name)) continue;
    const auto alone = [&](int line) {
      return std::ranges::none_of(l.placed, [&](const Placed& o) {
        if (is_xref(l.layout.fields[static_cast<std::size_t>(o.field)].name)) return false;
        const int k = line - o.top;
        return k >= 0 && k < static_cast<int>(o.lines.size()) && !line_text(o.lines[static_cast<std::size_t>(k)]).trimmed().isEmpty();
      });
    };
    const int end = f.top + static_cast<int>(f.lines.size());
    for (int line = f.top + 1; line < end;) {
      if (!alone(line)) {
        ++line;
        continue;
      }
      int last = line;
      while (last + 1 < end && alone(last + 1)) ++last;
      rows.hide(id--, line, last);
      line = last + 1;
    }
  }
}

const ListingView::Pill* ListingView::pill_at(QPoint at) const {
  for (const Pill& p : pills_) {
    if (p.rect.adjusted(-2, -2, 2, 2).contains(at)) return &p;
  }
  return nullptr;
}

namespace {

/// What an operand line's constants read as, in order.
QStringList operand_hints(const RowLine& line, bool big_endian) {
  QStringList out;
  for (const listing::Run* r : line.runs) {
    if (r->style != Style::Scalar) continue;
    if (const auto text = constant_text(r->text, big_endian)) out << QLatin1Char('"') + *text + QLatin1Char('"');
  }
  return out;
}

}  // namespace

QStringList ListingView::hints(Address a) {
  QStringList out;
  const Laid& l = laid(a);
  for (const Placed& f : l.placed) {
    if (l.layout.fields[static_cast<std::size_t>(f.field)].name != "Operands") continue;
    for (const RowLine& line : f.lines) out << operand_hints(line, model_.program().big_endian());
  }
  return out;
}

QString ListingView::hint_after(const Field& field, const Line& line) const {
  return preview_ || field.name != "Operands" ? QString() : operand_hints(line, model_.program().big_endian()).join(QStringLiteral("  "));
}

void ListingView::paint_hints(QPainter& p, const Laid& l, const Placed& f, double y) {
  for (std::size_t k = 0; k < f.lines.size(); ++k) {
    const QString hint = hint_after(l.layout.fields[static_cast<std::size_t>(f.field)], f.lines[k]);
    if (hint.isEmpty()) continue;
    const double x0 = left() - horizontalScrollBar()->value() + f.x;
    const double from = x0 + painter_.line_width(f.lines[k]) + margin_ * 2;
    const double to = std::min(x0 + f.lines[k].room, left() + l.ends[std::min(static_cast<std::size_t>(f.top) + k, l.ends.size() - 1)]);
    if (f.clipped || from >= to) continue;  // no room beside it
    auto* themes = ThemeManager::instance();
    p.save();
    p.setClipRect(QRectF(std::max(from, markers_ + arrows_), y, to - from, viewport()->height()));
    p.setPen(themes != nullptr ? themes->color("ui.secondary_text") : palette().color(QPalette::PlaceholderText));
    p.drawText(QRectF(from, y + (f.top + static_cast<int>(k)) * line_height_, to - from, line_height_), Qt::AlignLeft | Qt::AlignVCenter, metrics_->elidedText(hint, Qt::ElideRight, to - from));
    p.restore();
  }
}

std::optional<QRectF> ListingView::field_rect(Address unit, std::string_view field) {
  const auto row = rows_.find(unit);
  if (row == rows_.end()) return std::nullopt;
  const Laid& l = laid(unit);
  double top = 0;
  for (const Placed& p : l.placed) {
    if (l.layout.fields[static_cast<std::size_t>(p.field)].name == "Address") top = row->second - (p.top + 0.5) * line_height_;
  }
  for (const Placed& p : l.placed) {
    if (l.layout.fields[static_cast<std::size_t>(p.field)].name != field || p.lines.empty()) continue;
    const double from = painter_.text_left(l, p, 0), across = left() - horizontalScrollBar()->value();
    const double to = std::min({from + painter_.line_width(p.lines.front()), p.x + p.lines.front().room, l.ends[static_cast<std::size_t>(p.top)] + horizontalScrollBar()->value()});
    return QRectF(across + from, top + p.top * line_height_, to - from, line_height_);
  }
  return std::nullopt;
}

std::vector<std::pair<QString, QRect>> ListingView::pills() const {
  std::vector<std::pair<QString, QRect>> out;
  for (const Pill& p : pills_) out.emplace_back(p.tip, p.rect.toAlignedRect());
  return out;
}

namespace {

/// What a reference does, by the sign its text ends with ("00101fbc(j)"), which is taken off it.
QString take_reference_kind(QString& text) {
  const qsizetype open = text.lastIndexOf(QLatin1Char('('));
  if (open < 0 || !text.endsWith(QLatin1Char(')'))) return {};
  const QStringView sign = QStringView(text).sliced(open + 1).chopped(1);
  const QString kind = sign == QLatin1String("c")    ? QObject::tr("call")
                       : sign == QLatin1String("j")  ? QObject::tr("jump")
                       : sign == QLatin1String("R")  ? QObject::tr("read")
                       : sign == QLatin1String("W")  ? QObject::tr("write")
                       : sign == QLatin1String("RW") ? QObject::tr("read and write")
                       : sign == QLatin1String("T")  ? QObject::tr("thunk")
                       : sign == QLatin1String("*")  ? QObject::tr("data")
                                                     : QString();
  if (!kind.isEmpty()) text.truncate(open);
  return kind;
}

}  // namespace

std::vector<ListingView::Pill> ListingView::make_pills(Address a, const Laid& l, const QRectF& fold) const {
  std::vector<Pill> out;
  const bool over = !l.view.rows.empty();
  std::set<int> done;
  for (const Placed& f : over ? l.all_placed : l.placed) {
    const Field& field = l.layout.fields[static_cast<std::size_t>(f.field)];
    if ((field.name != "XRef" && field.name != "Variable XRef") || !done.insert(f.field).second) continue;
    // Its row: its first line's, or the title's for the label rows the title stands for.
    int row = f.top;
    bool title = false;
    if (over) {
      if (!l.view.is_hidden(f.top)) {
        row = l.view.row_of(f.top);
      } else if (l.title_row >= 0 && f.top >= l.label_first && f.top <= l.label_last) {
        row = l.title_row;
        title = true;
      } else {
        continue;  // folded away with its variable
      }
    }
    // The count from its header (direct and offcut), else the list's length.
    int count = 0;
    const std::string header = std::string(field.name) + " Header";
    for (const Field& h : l.layout.fields) {
      if (h.name != header || h.variable != field.variable || h.row != field.row) continue;
      static const QRegularExpression numbers(QStringLiteral("\\d+"));
      for (auto it = numbers.globalMatch(QString::fromStdString(h.text())); it.hasNext();) count += it.next().captured(0).toInt();
    }
    QStringList refs;
    QString first, first_kind;  // where the first is from, and what it does
    std::vector<std::pair<QString, Address>> targets;
    for (const listing::Element& e : field.elements) {
      QString text = QString::fromStdString(e.text()).trimmed();
      if (text.endsWith(QLatin1Char(','))) text.chop(1);
      if (text.isEmpty()) continue;
      const QString kind = take_reference_kind(text);
      if (refs.isEmpty()) std::tie(first, first_kind) = std::pair(text, kind);
      if (!kind.isEmpty()) text += QLatin1Char(' ') + kind;
      refs << text;
      const auto to = std::ranges::find_if(e.runs, [](const listing::Run& r) { return r.link.valid(); });
      if (to != e.runs.end()) targets.emplace_back(text, to->link);
    }
    if (count == 0) count = static_cast<int>(refs.size());
    if (count == 0) continue;
    // A count and an arrow, or with one reference where it's from and what it does; in the
    // addresses' font and size, the pill tall enough to leave room above and below its digits.
    const QFontMetricsF m(font_);
    const double h = std::min(mark_height_ - 2, std::round(m.capHeight() * 1.9)), arrow = std::round(m.capHeight() * 1.05), pad = std::round(h * 0.5);
    Pill pill;
    const bool one = count == 1 && !refs.isEmpty();
    pill.label = one ? first : QString::number(count);
    if (one && !first_kind.isEmpty()) pill.kind = QLatin1Char(' ') + first_kind;
    const double w = pad + m.horizontalAdvance(pill.label + pill.kind) + arrow * 0.4 + arrow + pad * 0.7;
    const double right = title && !fold.isNull() ? fold.left() - space(Space::L) : viewport()->width() - overview_width() - space(Space::M);
    pill.rect = QRectF(right - w, row * line_height_ + (line_height_ - h) / 2, w, h);
    QStringList tip = refs;
    if (count > refs.size()) tip << tr("and %1 more").arg(count - refs.size());
    pill.tip = tip.join(QLatin1Char('\n'));
    if (field.name == "XRef") {
      pill.unit = a;
    } else {
      pill.refs = std::move(targets);
    }
    out.push_back(std::move(pill));
  }
  return out;
}

void ListingView::paint_pill(QPainter& p, const Pill& pill) const {
  auto* themes = ThemeManager::instance();
  if (themes == nullptr) return;
  const QFontMetricsF m(font_);
  const QRectF& box = pill.rect;
  const double h = box.height(), arrow = std::round(m.capHeight() * 1.05), pad = std::round(h * 0.5);
  const QColor page = themes->color("code.background");
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(QPen(blend(themes->color("ui.text"), page, 0.22), 1));
  p.setBrush(blend(themes->color("ui.text"), page, 0.06));
  p.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), h / 2, h / 2);
  p.setFont(font_);
  p.setPen(color(Style::Address));
  const QPointF at(box.left() + pad, box.center().y() + m.capHeight() / 2);  // centered on the digits
  p.drawText(at, pill.label);
  p.setPen(themes->color("ui.secondary_text"));
  p.drawText(at + QPointF(m.horizontalAdvance(pill.label), 0), pill.kind);
  const QPixmap mark = icon("arrow-up-left", "ui.secondary_text").pixmap(QSize(static_cast<int>(arrow), static_cast<int>(arrow)), devicePixelRatioF());
  p.drawPixmap(QPointF(box.right() - pad * 0.7 - arrow, box.top() + (h - arrow) / 2), mark);
  p.restore();
}

void ListingView::color_variables(Laid& l) const {
  const auto entry = model_.functions().entries().find(l.layout.address);
  if (entry == model_.functions().entries().end() || entry->second == nullptr) return;
  std::set<std::int64_t> params;
  for (const program::Variable& v : model_.functions().parameters(*entry->second)) {
    if (v.symbol != 0) params.insert(v.symbol);
  }
  for (Placed& f : l.placed) {
    const Field& field = l.layout.fields[static_cast<std::size_t>(f.field)];
    std::optional<listing::Style> style;
    if (field.name == "Variable Type") {
      style = listing::Style::FunctionReturnType;
    } else if (field.name == "Variable Name" && params.contains(field.variable)) {
      style = listing::Style::ParamCustom;
    }
    if (!style) continue;
    if (!f.pieces) f.pieces = std::make_shared<std::deque<listing::Run>>();
    for (RowLine& line : f.lines) {
      for (const listing::Run*& r : line.runs) {
        listing::Run run = *r;
        run.style = *style;
        f.pieces->push_back(std::move(run));
        r = &f.pieces->back();
      }
    }
  }
}

int ListingView::function_rows(Laid& l, ViewRows& rows) const {
  const auto& entries = model_.functions().entries();
  const auto entry = entries.find(l.layout.address);
  if (entry == entries.end() || entry->second == nullptr) return -1;
  int signature = -1, banner_first = -1, banner_last = -1, label_first = -1, label_last = -1;
  for (const Placed& f : l.placed) {
    const Field& field = l.layout.fields[static_cast<std::size_t>(f.field)];
    const int last = f.top + std::max(1, static_cast<int>(f.lines.size())) - 1;
    if (field.name == "Function Signature") {
      signature = signature < 0 ? f.top : std::min(signature, f.top);
    } else if (field.name == "Label" && !f.lines.empty()) {
      label_first = f.top;
      label_last = last;
    } else if (field.name.starts_with("Variable ") || field.widget == Field::Widget::VariablesOpenClose) {
      l.variables_first = l.variables_first < 0 ? f.top : std::min(l.variables_first, f.top);
      l.variables_last = std::max(l.variables_last, last);
    } else if (field.name == "Plate Comment") {
      // Only the banner drawn for a function with no plate comment of its own.
      bool own = false, banner = false;
      for (const RowLine& line : f.lines) {
        own = own || line.role == Element::Role::PlateRow;
        banner = banner || (line.role == Element::Role::PlateRowCentered && line_text(line).trimmed() == QStringLiteral("FUNCTION"));
      }
      if (!banner || own) continue;
      for (std::size_t k = 0; k < f.lines.size(); ++k) {
        if (f.lines[k].role != Element::Role::PlateBorder && f.lines[k].role != Element::Role::PlateRowCentered) continue;
        const int line = f.top + static_cast<int>(k);
        banner_first = banner_first < 0 ? line : std::min(banner_first, line);
        banner_last = std::max(banner_last, line);
      }
    }
  }
  if (signature < 0) return -1;
  if (banner_first >= 0) rows.hide(kBannerRun, banner_first, banner_last);
  // The label row when the function's name is all it holds: the title has the name, and its
  // references go to a pill on the title. An entry with more labels keeps it, to list them.
  if (label_first >= 0 && (label_last < signature || label_first > signature) && model_.symbols_at(l.layout.address).size() == 1) {
    const bool alone = std::ranges::none_of(l.placed, [&](const Placed& o) {
      const std::string_view name = l.layout.fields[static_cast<std::size_t>(o.field)].name;
      if (name == "Label" || is_xref(name)) return false;
      for (std::size_t k = 0; k < o.lines.size(); ++k) {
        const int line = o.top + static_cast<int>(k);
        if (line >= label_first && line <= label_last && !line_text(o.lines[k]).trimmed().isEmpty()) return true;
      }
      return false;
    });
    if (alone) {
      rows.hide(kLabelRun, label_first, label_last);
      l.label_first = label_first;
      l.label_last = label_last;
    }
  }
  if (l.variables_first >= 0) {
    // What they fold to: the locals, or with none the parameters (the title has their names).
    const program::Function& fn = *entry->second;
    const std::size_t locals = model_.functions().local_variables(fn).size();
    const std::size_t params = model_.functions().parameters(fn).size();
    if (locals > 0) {
      l.fold = tr("%n local(s)", nullptr, static_cast<int>(locals));
    } else if (params > 0) {
      l.fold = tr("%n param(s)", nullptr, static_cast<int>(params));
    } else {
      l.fold = tr("return");
    }
    l.folded = variables_folded(l.layout.address);
    if (l.folded) rows.hide(kVariablesRun, l.variables_first, l.variables_last);
  }
  return signature;
}

void ListingView::make_title(Laid& l) const {
  Placed* signature = nullptr;
  for (Placed& f : l.placed) {
    if (f.top == l.title_row && !f.lines.empty() && l.layout.fields[static_cast<std::size_t>(f.field)].name == "Function Signature") signature = &f;
  }
  const auto entry = model_.functions().entries().find(l.layout.address);
  if (signature == nullptr || entry == model_.functions().entries().end()) return;
  // The name first, then what it returns and takes; the convention only where it isn't the
  // program's default.
  const program::FunctionManager& functions = model_.functions();
  const std::string convention = functions.convention_name(*entry->second);
  const bool usual = convention == "default" || convention == functions.default_convention_name();
  const std::string convention_text = (convention == "default" ? functions.default_convention_name() : convention) + " ";
  RowLine& line = signature->lines.front();
  const listing::Run* name = nullptr;
  std::vector<const listing::Run*> name_ghost;  // its mark and the AI's suggestion for it (and its key), which go with it
  std::vector<const listing::Run*> before, after;
  for (const listing::Run* r : line.runs) {
    if (name == nullptr && r->style == listing::Style::FunctionName) {
      name = r;
    } else if (name != nullptr && after.empty() && (r->symbol || r->style == listing::Style::Ghost || r->style == listing::Style::GhostKey)) {
      name_ghost.push_back(r);
    } else {
      (name == nullptr ? before : after).push_back(r);
    }
  }
  if (name == nullptr) return;
  if (usual && !before.empty() && before.back()->text == convention_text) before.pop_back();
  if (!signature->pieces) signature->pieces = std::make_shared<std::deque<listing::Run>>();
  signature->pieces->push_back(listing::Run{" ", listing::Style::Separator});
  RowLine title;
  title.role = line.role;
  title.runs.push_back(name);
  title.runs.insert(title.runs.end(), name_ghost.begin(), name_ghost.end());
  title.runs.push_back(&signature->pieces->back());
  // The return type and the parameters' written as in every signature: "char **argv".
  const auto as_c = [](const std::string& type, bool named) {
    std::string text = type_text(type).toStdString();
    if (named && text.ends_with("* ")) text.pop_back();
    return text;
  };
  for (const listing::Run* r : before) {
    signature->pieces->push_back(*r);
    signature->pieces->back().text = as_c(r->text, false);
    title.runs.push_back(&signature->pieces->back());
  }
  // Each parameter's type in the types' color and its name in the parameters', as the C has
  // them (auto-parameters' names stay quiet); between separators, a type and then a name.
  bool type_next = true;
  for (const listing::Run* r : after) {
    if (r->style == listing::Style::Separator) {
      type_next = true;
      title.runs.push_back(r);
      continue;
    }
    if (r->style == listing::Style::Ghost || r->style == listing::Style::GhostKey) {  // a parameter's suggested name, as it is
      title.runs.push_back(r);
      continue;
    }
    listing::Run run = *r;
    if (type_next) {
      run.style = listing::Style::FunctionReturnType;
      run.text = as_c(run.text, true);
    } else if (run.style != listing::Style::ParamAuto) {
      run.style = listing::Style::ParamCustom;
    }
    type_next = false;
    signature->pieces->push_back(std::move(run));
    title.runs.push_back(&signature->pieces->back());
  }
  line = std::move(title);
  // At the address column, after the icon; as wide as it is (painting clips it to the room).
  const double char_w = metrics_->horizontalAdvance(QLatin1Char('0'));
  const double icon = std::round(mark_height_ * 0.72);
  double at = -1;
  for (const Placed& f : l.all_placed) {
    if (l.layout.fields[static_cast<std::size_t>(f.field)].name == "Address" && !f.lines.empty()) at = painter_.text_left(l, f, 0);
  }
  if (at < 0) at = std::max(0.0, signature->x - icon - char_w);
  l.title_icon_x = at;
  signature->x = signature->column = at + icon + char_w;
  double width = 0;
  for (const listing::Run* r : signature->lines.front().runs) width += metrics_->horizontalAdvance(QString::fromStdString(r->text));
  signature->width = std::ceil(width);
  signature->clipped = false;
}

void ListingView::toggle_variables(Address entry) {
  std::optional<int> was;  // the cursor's row as laid out
  if (cursor_.address == entry) was = laid_line(laid(entry), cursor_.line);
  if (!variables_flipped_.erase(entry)) variables_flipped_.insert(entry);
  rows_changed(entry);
  // Folded from one of them, the cursor goes to the title.
  const Laid& l = laid(entry);
  if (was && l.title_row >= 0 && *was >= l.variables_first && *was <= l.variables_last && l.folded) {
    Cursor c = cursor_;
    c.line = l.title_row;
    set_cursor(c);
  }
}

std::optional<QRectF> ListingView::fold_rect(Address entry) const {
  const auto it = fold_rects_.find(entry);
  return it != fold_rects_.end() ? std::optional(it->second) : std::nullopt;
}

int ListingView::laid_line(const Laid& l, int shown) {
  if (l.view.rows.empty()) return shown;
  const ViewRow& row = l.view.rows[static_cast<std::size_t>(std::clamp(shown, 0, l.view.size() - 1))];
  return std::max(0, row.line);
}

int ListingView::shown_line(const Laid& l, int laid) { return l.view.rows.empty() ? laid : l.view.row_of(laid); }

bool ListingView::on_line(const Laid& l, int shown) {
  return l.view.rows.empty() || (shown >= 0 && shown < l.view.size() && l.view.rows[static_cast<std::size_t>(shown)].kind == ViewRow::Kind::Line);
}

void ListingView::rows_changed(Address a) {
  // Where the cursor and the top were, as laid out, to put them back on.
  std::optional<int> cursor_line, top_line;
  if (auto it = cache_.find(a); it != cache_.end()) {
    if (cursor_.address == a) cursor_line = laid_line(it->second.first, cursor_.line);
    if (top_ == a && top_line_ > 0) top_line = laid_line(it->second.first, top_line_);
    lru_.erase(it->second.second);
    cache_.erase(it);
  }
  const Laid& l = laid(a);
  if (cursor_line) cursor_.line = std::clamp(shown_line(l, *cursor_line), 0, l.lines - 1);
  if (top_line) top_line_ = std::clamp(shown_line(l, *top_line), 0, l.lines - 1);
  update_scrollbars();
  viewport()->update();
}

std::optional<int> ListingView::cursor_row() {
  if (!top_.valid() || !cursor_.address.valid() || cursor_.address < top_) return std::nullopt;
  constexpr int kBeyond = 256;  // as far under the view as rows that came might have pushed it
  int row = -top_line_;
  for (Address at = top_; row < viewport()->height() / line_height_ + kBeyond;) {
    if (at == cursor_.address) return row + cursor_.line;
    row += laid(at).lines;
    const auto next = model_.after(at);
    if (!next) break;
    at = *next;
  }
  return std::nullopt;
}

void ListingView::keep_row(const std::function<void()>& change) {
  if (keeping_row_) return change();  // the outer one does it, once
  const std::optional<int> was = cursor_row();
  {
    const QScopedValueRollback<bool> keeping(keeping_row_, true);
    change();
  }
  if (!was || *was < 0 || *was * line_height_ >= viewport()->height()) return;  // it wasn't in view
  if (const std::optional<int> now = cursor_row(); now && *now != *was) scroll_lines(*now - *was);
}

int ListingView::hide_rows(Address a, int first, int last, const QString& summary) {
  const int id = next_row_id_++;
  unit_rows_[a].hide(id, first, last, summary);
  row_owner_[id] = a;
  rows_changed(a);
  // A cursor on a row now hidden goes to the nearest row shown, above it if there's one.
  if (cursor_.address == a && !on_line(laid(a), cursor_.line)) {
    move_cursor_lines(-1);
    if (cursor_.address == a && !on_line(laid(a), cursor_.line)) move_cursor_lines(1);
  }
  return id;
}

void ListingView::show_rows(int id) {
  const auto owner = row_owner_.find(id);
  if (owner == row_owner_.end()) return;
  const Address a = owner->second;
  row_owner_.erase(owner);
  if (auto it = unit_rows_.find(a); it != unit_rows_.end() && it->second.show(id)) {
    if (it->second.empty()) unit_rows_.erase(it);
    rows_changed(a);
  }
}

int ListingView::above_title(program::Address entry) {
  const Laid& l = laid(entry);
  return l.title_row > 0 ? laid_line(l, l.title_row) - 1 : -1;
}

int ListingView::add_zone(Address a, int after, Zone zone) {
  const int id = next_row_id_++;
  if (zone.widget != nullptr) {
    zone.widget->setParent(viewport());
    zone.widget->hide();  // until painted where it goes
  }
  unit_rows_[a].add_zone(id, after, std::move(zone));
  row_owner_[id] = a;
  rows_changed(a);
  return id;
}

void ListingView::remove_zone(int id) {
  const auto owner = row_owner_.find(id);
  if (owner == row_owner_.end()) return;
  const Address a = owner->second;
  row_owner_.erase(owner);
  zone_rects_.erase(id);
  auto it = unit_rows_.find(a);
  if (it == unit_rows_.end()) return;
  QPointer<QWidget> widget;
  if (!it->second.remove_zone(id, &widget)) return;
  if (widget != nullptr) {
    widget->hide();
    widget->deleteLater();
  }
  if (it->second.empty()) unit_rows_.erase(it);
  rows_changed(a);
}

void ListingView::set_zone_rows(int id, int rows) {
  const auto owner = row_owner_.find(id);
  if (owner == row_owner_.end()) return;
  const auto it = unit_rows_.find(owner->second);
  if (it != unit_rows_.end() && it->second.set_zone_rows(id, rows)) rows_changed(owner->second);
}

std::optional<QRect> ListingView::zone_rect(int id) const {
  const auto it = zone_rects_.find(id);
  return it != zone_rects_.end() ? std::optional(it->second) : std::nullopt;
}

QString ListingView::row_text(Address a, int row) {
  const Laid& l = laid(a);
  std::vector<std::pair<double, QString>> parts;
  const double star = metrics_->horizontalAdvance(QLatin1Char('*'));
  for (const Placed& f : l.placed) {
    const int k = row - f.top;
    if (k < 0 || k >= static_cast<int>(f.lines.size())) continue;
    if (!preview_ && is_xref(l.layout.fields[static_cast<std::size_t>(f.field)].name)) continue;  // a pill
    const RowLine& line = f.lines[static_cast<std::size_t>(k)];
    QString text = line.role == Element::Role::PlateBorder ? QString(std::max(0, static_cast<int>(f.width / star)), QLatin1Char('*')) : line_text(line);
    if (!text.trimmed().isEmpty()) parts.emplace_back(f.x, text.trimmed());
  }
  std::ranges::stable_sort(parts, {}, &std::pair<double, QString>::first);
  QStringList out;
  for (auto& [x, text] : parts) out << text;
  return out.join(QLatin1Char(' '));
}

std::vector<ViewRow> ListingView::unit_rows(Address a) {
  const Laid& l = laid(a);
  if (!l.view.rows.empty()) return l.view.rows;
  std::vector<ViewRow> rows;
  for (int line = 0; line < l.lines; ++line) rows.push_back(ViewRow{ViewRow::Kind::Line, line, 0, 0});
  return rows;
}

bool ListingView::revealable(Address a, const Laid& l, int line) const {
  if (l.folded && line >= l.variables_first && line <= l.variables_last) return true;
  const auto it = unit_rows_.find(a);
  return it != unit_rows_.end() && !it->second.hiding(line).empty();
}

void ListingView::reveal(Address a, int line) {
  auto it = unit_rows_.find(a);
  if (it == unit_rows_.end()) return;
  const std::vector<int> runs = it->second.hiding(line);
  if (runs.empty()) return;
  for (const int id : runs) {
    it->second.show(id);
    row_owner_.erase(id);
  }
  if (it->second.empty()) unit_rows_.erase(it);
  rows_changed(a);
  for (const int id : runs) Q_EMIT rows_shown(id);
}

void ListingView::place_zones(const std::map<int, QRect>& seen) {
  zone_rects_ = seen;
  for (const auto& [a, rows] : unit_rows_) {
    for (const auto& [id, placed] : rows.zones()) {
      QWidget* w = placed.zone.widget;
      if (w == nullptr) continue;
      QRect rect;
      if (const auto at = seen.find(id); at != seen.end()) {
        rect = at->second;
      } else {
        // Out of view, above or below: still shown, clipped, so it keeps the focus it has.
        const int height = zone_rows(placed.zone, line_height_) * static_cast<int>(line_height_);
        rect = QRect(static_cast<int>(left()), a < top_ ? -height - viewport()->height() : 2 * viewport()->height(), std::max(0, w->width()), height);
      }
      if (w->geometry() != rect) w->setGeometry(rect);
      if (!w->isVisible()) w->show();
    }
  }
}

void ListingView::set_annotations(Annotations annotations) {
  annotations_ = std::move(annotations);
  relayout();
}

void ListingView::set_review(Review review) {
  review_ = std::move(review);
  relayout();
}

const std::map<QString, QString>& ListingView::ghosts_in(program::Address entry) {
  auto known = ghost_cache_.find(entry);
  if (known == ghost_cache_.end()) known = ghost_cache_.emplace(entry, ghosts_ ? ghosts_(entry) : std::map<QString, QString>{}).first;
  return known->second;
}

std::optional<std::pair<program::Address, QString>> ListingView::ghost_at(QPoint at) {
  const listing::Run* on = run_at(at);
  if (on == nullptr || (on->style != listing::Style::Ghost && on->style != listing::Style::GhostKey)) return std::nullopt;
  const auto h = hit(at);
  const program::Function* fn = h ? model_.function_containing(h->address) : nullptr;
  if (fn == nullptr || h->placed == nullptr) return std::nullopt;
  QString name;  // the run before it
  for (const listing::Run* r : h->placed->lines[static_cast<std::size_t>(h->line - h->placed->top)].runs) {
    if (r == on) break;
    if (r->style != listing::Style::Ghost) name = QString::fromStdString(r->text).trimmed();
  }
  if (!ghosts_in(fn->entry).contains(name)) return std::nullopt;
  return std::pair{fn->entry, name};
}

void ListingView::update_ghost_here() {
  ghost_here_due_ = false;
  std::optional<GhostHere> here;
  const listing::Run* on = nullptr;
  if (const auto ghost = ghost_at_cursor()) {
    on = run_at_cursor([](const listing::Run& run) { return highlightable(run.style); });
    here = GhostHere{cursor_.address, ghost->second, 0};
    // Which of its uses in the unit, as the layout is made.
    const Laid& l = laid(cursor_.address);
    const listing::Run* source = on;
    int uses = 0;
    bool found = false;
    for (const Field& field : l.layout.fields) {
      for (const Element& element : field.elements) {
        for (const listing::Run& r : element.runs) {
          if (r.style == Style::Ghost || r.style == Style::GhostKey || !highlightable(r.style) || QString::fromStdString(r.text).trimmed() != ghost->second) continue;
          // A title's run is a copy: the signature's first use of it is the one.
          if (&r == source || (!found && source != nullptr && r.text == source->text && field.name == "Function Signature" && cursor_field_name() == QLatin1String("Function Signature"))) {
            if (!found) here->nth = uses;
            found = true;
          }
          ++uses;
        }
      }
    }
  }
  if (here == ghost_here_) return;
  // Its units laid out again: the one it left, the one it's on.
  const std::optional<GhostHere> was = std::exchange(ghost_here_, here);
  hover_run_ = nullptr;
  for (const auto& unit : {was ? was->unit : program::Address{}, here ? here->unit : program::Address{}}) {
    const auto it = unit.valid() ? cache_.find(unit) : cache_.end();
    if (it == cache_.end()) continue;
    lru_.erase(it->second.second);
    cache_.erase(it);
  }
  // A clicked name is where its click would be now.
  if (here && token_x_ >= 0) {
    if (const Placed* p = cursor_placed(laid(cursor_.address)); p != nullptr) {
      double x = p->x, name_x = -1;
      for (const listing::Run* r : p->lines[static_cast<std::size_t>(cursor_.line - p->top)].runs) {
        if (r->style == Style::GhostKey && name_x >= 0) token_x_ = name_x + 1;
        if (r->style != Style::Ghost && QString::fromStdString(r->text).trimmed() == here->name) name_x = x;
        x += metrics_->horizontalAdvance(QString::fromStdString(r->text));
      }
    }
  }
  viewport()->update();
}

void ListingView::set_ghosts(Ghosts ghosts, std::function<QString(program::Address, const QString&)> why) {
  ghosts_ = std::move(ghosts);
  ghost_why_ = std::move(why);
  refresh_ghosts();
}

void ListingView::refresh_ghosts() {
  ghost_cache_.clear();
  ghost_here_.reset();
  relayout();
  update_ghost_here();
}

bool ListingView::focusNextPrevChild(bool next) {
  if (ghost_at_cursor()) return false;  // Tab takes it, Shift+Tab drops it
  return QAbstractScrollArea::focusNextPrevChild(next);
}

std::optional<std::pair<program::Address, QString>> ListingView::ghost_at_cursor() {
  if (!ghosts_) return std::nullopt;
  const program::Function* fn = model_.function_containing(cursor_.address);
  if (fn == nullptr) return std::nullopt;
  const std::map<QString, QString>& names = ghosts_in(fn->entry);
  if (names.empty()) return std::nullopt;
  const QString token = token_at_cursor();
  if (token.isEmpty() || !names.contains(token)) return std::nullopt;
  return std::pair{fn->entry, token};
}

QString ListingView::title_text(program::Address a) {
  const Laid& l = laid(a);
  for (const Placed& f : l.placed) {
    if (l.title_row < 0 || f.top != l.title_row || f.lines.empty() || l.layout.fields[static_cast<std::size_t>(f.field)].name != "Function Signature") continue;
    return RowPainter::line_text(f.lines.front(), true);
  }
  return {};
}

QString ListingView::laid_text(program::Address a) {
  QStringList out;
  for (const Field& f : laid(a).layout.fields) {
    for (const Element& e : f.elements) {
      QString line;
      for (const listing::Run& r : e.runs) line += QString::fromStdString(r.text);
      out << line;
    }
  }
  return out.join(QLatin1Char('\n'));
}

void ListingView::annotate(listing::Layout& layout, const Annotation& annotation) const {
  add_line(layout, listing::Element(annotation.text.toStdString(), annotation.error ? listing::Style::Error : listing::Style::CommentAuto));
}

void ListingView::add_line(listing::Layout& layout, listing::Element element) const {
  // After the EOL comment, where there is one, or in the field an earlier line made for itself.
  for (Field& f : layout.fields) {
    if (f.format != listing::Formats::CodeUnit || (f.name != "EOL Comment" && f.name != kAnnotationField)) continue;
    if (f.flow == Field::Flow::Single) f.flow = Field::Flow::Lines;
    f.elements.push_back(std::move(element));
    return;
  }
  // Where the format would have it, on the row of the code unit's that has it.
  const listing::FormatModel& unit = model_.formats()[listing::Formats::CodeUnit];
  for (std::size_t r = 0; r < unit.rows.size(); ++r) {
    const auto& specs = unit.rows[r].fields;
    for (std::size_t column = 0; column < specs.size(); ++column) {
      const listing::FieldSpec& spec = specs[column];
      if (spec.name != "EOL Comment" || !spec.enabled) continue;
      const auto on_row = std::ranges::find_if(layout.fields, [&](const Field& f) {
        return f.format == listing::Formats::CodeUnit && f.format_row == static_cast<int>(r);
      });
      if (on_row == layout.fields.end()) return;  // the row shows nothing here: nor does this
      Field f;
      f.format = listing::Formats::CodeUnit;
      f.format_row = static_cast<int>(r);
      f.format_column = static_cast<int>(column);
      f.name = kAnnotationField;
      f.row = on_row->row;
      f.x = spec.x;
      f.width = spec.width;
      f.flow = Field::Flow::Lines;
      f.elements.push_back(std::move(element));
      // In order along its row, as the rest are.
      const auto at = std::ranges::find_if(layout.fields, [&](const Field& g) { return g.row > f.row || (g.row == f.row && g.x > f.x); });
      layout.fields.insert(at, std::move(f));
      return;
    }
  }
}

void ListingView::place(Laid& l) const { painter_.place(l); }

// --- Scrolling -------------------------------------------------------------------------------

void ListingView::update_scrollbars() {
  // The vertical bar follows the address index; past INT_MAX it's scaled down.
  const std::uint64_t size = model_.index_size();
  const double ratio = size > static_cast<std::uint64_t>(INT_MAX) ? static_cast<double>(INT_MAX) / static_cast<double>(size) : 1.0;
  updating_scrollbar_ = true;
  QScrollBar* v = verticalScrollBar();
  v->setRange(0, static_cast<int>(static_cast<double>(size > 0 ? size - 1 : 0) * ratio));
  v->setPageStep(std::max(1, static_cast<int>(viewport()->height() / line_height_)));
  v->setSingleStep(1);
  if (top_.valid()) {
    if (auto index = model_.index_of(top_)) v->setValue(static_cast<int>(static_cast<double>(*index) * ratio));
  }
  // The horizontal bar: as far as the text laid out reaches, and with the field header, every
  // field. Never short of where it's scrolled to; what's laid out again counts once it's painted.
  if (!across_due_) {
    double width = 0;
    for (const auto& [a, entry] : cache_) width = std::max(width, entry.first.reach);
    if (header_ != nullptr && header_->isVisibleTo(this)) {
      for (const listing::FormatModel& m : model_.formats().models) {
        for (const listing::RowSpec& row : m.rows) {
          if (!row.fields.empty()) width = std::max(width, (row.fields.back().x + row.fields.back().width) * scale_);
        }
      }
    }
    QScrollBar* h = horizontalScrollBar();
    h->setRange(0, std::max(h->value(), static_cast<int>(std::ceil(width - shown_width()))));
    h->setPageStep(viewport()->width());
    h->setSingleStep(static_cast<int>(margin_));
  }
  updating_scrollbar_ = false;
}

void ListingView::scrollContentsBy(int dx, int dy) {
  hover_dismiss();
  InPlaceEdit::moved(viewport());
  if (header_ != nullptr && dx != 0) header_->update();  // it keeps to the listing's columns
  if (updating_scrollbar_) return;
  if (dy != 0) {
    // The user moved the vertical bar: start at the code unit holding that index.
    const std::uint64_t size = model_.index_size();
    const double ratio = size > static_cast<std::uint64_t>(INT_MAX) ? static_cast<double>(INT_MAX) / static_cast<double>(size) : 1.0;
    const auto index = static_cast<std::uint64_t>(verticalScrollBar()->value() / ratio);
    if (auto a = model_.address_at(std::min(index, size > 0 ? size - 1 : 0))) {
      if (auto start = model_.containing(*a)) {
        top_ = *start;
        top_line_ = 0;
      }
    }
  }
  viewport()->update();
}

void ListingView::scroll_lines(int n) {
  if (!top_.valid()) return;
  top_line_ += n;
  while (top_line_ < 0) {
    auto prev = model_.before(top_);
    if (!prev) {
      top_line_ = std::max(top_line_, -covered_rows());  // the first rows come out from under the find bar
      break;
    }
    top_ = *prev;
    top_line_ += laid(top_).lines;
  }
  while (top_line_ >= laid(top_).lines) {
    auto next = model_.after(top_);
    if (!next) {
      top_line_ = laid(top_).lines - 1;
      break;
    }
    top_line_ -= laid(top_).lines;
    top_ = *next;
  }
  update_scrollbars();
  viewport()->update();
}

void ListingView::wheelEvent(QWheelEvent* event) {
  hover_dismiss();
  // Three lines a notch, or as far as the fingers went; what's short of a line is kept for the
  // next turn. Sideways (or with Shift) it scrolls across.
  const QPoint pixels = event->pixelDelta(), degrees = event->angleDelta();
  const bool across = (event->modifiers() & Qt::ShiftModifier) != 0 || std::abs(degrees.x()) > std::abs(degrees.y());
  if (across) {
    const int by = !pixels.isNull() ? (pixels.x() != 0 ? pixels.x() : pixels.y()) : (degrees.x() != 0 ? degrees.x() : degrees.y());
    horizontalScrollBar()->setValue(horizontalScrollBar()->value() - by);
  } else {
    const double lines = !pixels.isNull() ? pixels.y() / line_height_ : degrees.y() / 40.0;
    if (lines * wheel_rest_ < 0) wheel_rest_ = 0;  // turned back
    wheel_rest_ += lines;
    const int whole = static_cast<int>(wheel_rest_);
    wheel_rest_ -= whole;
    if (whole != 0) scroll_lines(-whole);
  }
  event->accept();
}

void ListingView::resizeEvent(QResizeEvent* event) {
  QAbstractScrollArea::resizeEvent(event);
  if (event->size().width() != event->oldSize().width()) across_due_ = true;
  update_scrollbars();
  place_find_bar();
  place_header();
}

// --- Cursor ----------------------------------------------------------------------------------

void ListingView::set_cursor(const Cursor& c, bool notify) {
  const bool moved = c.address != cursor_.address;
  if (moved && anchor_.valid() && !extending_) keep_range();
  if (!clicking_) clicked_x_ = -1;
  cursor_ = c;
  highlight_ = store_.get(keys::highlight_auto) ? token_at_cursor() : QString();
  // A register's highlight, scoped to where its value here is in use.
  scope_.reset();
  if (!highlight_.isEmpty() && store_.get(keys::highlight_scoped_registers)) {
    const listing::Run* r = run_at_cursor([](const listing::Run& run) { return run.style == listing::Style::Register; });
    if (r != nullptr && QString::fromStdString(r->text).trimmed() == highlight_) scope_ = model_.register_scope(cursor_.address, highlight_.toStdString());
  }
  if (anchor_.valid() || selection_count_ != selection_.count()) note_selection();
  // What's clicked is in view, and stays where the pointer is.
  if (!clicking_) {
    ensure_cursor_visible();
    if (!dragging_) show_cursor_across();
  }
  viewport()->update();
  follow_in_header();
  update_strip();
  // Once what moved it is done with the layout.
  if (ghosts_ && !preview_ && !std::exchange(ghost_here_due_, true)) QMetaObject::invokeMethod(this, &ListingView::update_ghost_here, Qt::QueuedConnection);
  if (!notify) return;
  tell_location();
  if (moved && !following_) Q_EMIT cursor_moved(c.address);
}

void ListingView::tell_location() {
  if (!cursor_.address.valid()) return;
  Q_EMIT location_changed(QString::fromStdString(program::ghidra_address_string(cursor_.address)), cursor_field_name());
}

void ListingView::move_cursor_lines(int n) {
  // Onto the layout the line falls in; false where it ran off an end and stopped there.
  const auto settle = [this](Cursor& c) {
    bool moved = true;
    while (c.line < 0) {
      auto prev = model_.before(c.address);
      if (!prev) {
        c.line = 0;
        moved = false;
        break;
      }
      c.address = *prev;
      c.line += laid(c.address).lines;
    }
    while (c.line >= laid(c.address).lines) {
      auto next = model_.after(c.address);
      if (!next) {
        c.line = laid(c.address).lines - 1;
        moved = false;
        break;
      }
      c.line -= laid(c.address).lines;
      c.address = *next;
    }
    return moved;
  };
  Cursor c = cursor_;
  c.line += n;
  settle(c);
  // Rows a hidden run leaves and zones' rows are stepped over, the way it was going; with no line
  // that way, the cursor stays.
  const int step = n >= 0 ? 1 : -1;
  for (int guard = 0; guard < 4096 && !on_line(laid(c.address), c.line); ++guard) {
    Cursor next = c;
    next.line += step;
    if (!settle(next)) {
      c = cursor_;
      break;
    }
    c = next;
  }
  set_cursor(c);
}

void ListingView::ensure_cursor_visible() {
  if (!top_.valid() || !cursor_.address.valid()) return;
  const int visible = std::max(1, static_cast<int>(viewport()->height() / line_height_));
  const int covered = std::min(covered_rows(), visible - 1);
  // Above the view: scroll so the cursor's line is the first, or the first clear of the find bar.
  if (cursor_.address < top_ || (cursor_.address == top_ && cursor_.line < top_line_ + covered)) {
    top_ = cursor_.address;
    top_line_ = cursor_.line;
    scroll_lines(-covered);
    return;
  }
  // Below the view: count lines from the top to the cursor.
  int lines = -top_line_;
  Address a = top_;
  while (a != cursor_.address) {
    lines += laid(a).lines;
    if (lines > visible + 1) break;
    auto next = model_.after(a);
    if (!next) break;
    a = *next;
  }
  if (a == cursor_.address) {
    lines += cursor_.line;
    if (lines < covered) scroll_lines(lines - covered);
    if (lines >= visible) scroll_lines(lines - visible + 1);
  } else {
    // Far below: start the view a little above the cursor.
    top_ = cursor_.address;
    top_line_ = cursor_.line;
    scroll_lines(-std::max(covered, std::min(visible / 3, 8)));
  }
}

void ListingView::show_cursor_across() {
  if (!cursor_.address.valid()) return;
  const Laid& l = laid(cursor_.address);
  double from = cursor_.x, to = from;
  if (const Placed* p = cursor_placed(l); p != nullptr) {
    if (!preview_ && is_xref(l.layout.fields[static_cast<std::size_t>(p->field)].name)) return;  // a pill, always in view
    // Its beginning: a long comment's end can wait for whoever reads on.
    const auto k = static_cast<std::size_t>(cursor_.line - p->top);
    from = painter_.text_left(l, *p, k);
    to = from + std::min(painter_.line_width(p->lines[k]), shown_width() / 5);
  }
  show_across(from, to);
}

void ListingView::show_across(double from, double to) {
  const double width = shown_width();
  QScrollBar* bar = horizontalScrollBar();
  if (width <= 0 || (from >= bar->value() && to <= bar->value() + width)) return;
  // On the first page it's back at the start; else it goes a fifth of the width in from the edge
  // it's past, its start in view.
  double x = 0;
  if (to > width) x = from < bar->value() ? from - width / 5 : std::min(to - width * 4 / 5, from);
  const int value = static_cast<int>(std::ceil(std::max(0.0, x)));
  if (value > bar->maximum()) bar->setMaximum(value);  // laid out just now, and not yet counted
  bar->setValue(value);
}

void ListingView::apply_pcode_settings() {
  // The PCode field and its options, from listing.pcode.*.
  model_.set_field_enabled("PCode", store_.get(keys::pcode_show));
  model_.set_option("Pcode Field.Display Raw Pcode", store_.get(keys::pcode_raw) ? "true" : "false");
  model_.set_option("Pcode Field.Maximum Lines To Display", std::to_string(store_.get(keys::pcode_max_lines)));
}

void ListingView::set_all_functions_open(bool open) {
  model_.set_all_functions_open(open);
  if (!open && cursor_.address.valid()) {
    if (const program::Function* f = model_.function_containing(cursor_.address); f != nullptr && cursor_.address != f->entry) {
      if (anchor_.valid()) keep_range();
      cursor_.address = f->entry;
      cursor_.line = 0;
    }
  }
  relayout();
  ensure_cursor_visible();
}

bool ListingView::set_all_data_open(bool open) {
  const program::AddressSet selected = selection();
  bool done = true;
  if (!selected.empty()) {
    model_.set_data_open_in(selected, open);
  } else {
    // Expand: the data on the cursor's row (DataUtilities.getDataAtLocation), a component's row
    // naming its path; Collapse: the outermost data there.
    std::vector<int> path;
    if (open && cursor_.address.valid()) {
      const Laid& l = laid(cursor_.address);
      for (const Placed& p : l.placed) {
        const Field& f = l.layout.fields[static_cast<std::size_t>(p.field)];
        if (cursor_.line >= p.top && cursor_.line < p.top + static_cast<int>(p.lines.size()) && f.component_top.valid()) {
          path = f.component_path;
          break;
        }
      }
    }
    done = cursor_.address.valid() && model_.set_data_open_recursively(cursor_.address, path, open);
    // Collapsed under the cursor: the cursor goes to the data's top.
    if (done && !open) {
      if (const auto unit = model_.defined_unit(cursor_.address); unit && unit->first != cursor_.address) {
        cursor_.address = unit->first;
        cursor_.line = 0;
      }
    }
  }
  if (done) {
    relayout();
    ensure_cursor_visible();
  }
  return done;
}

void ListingView::relayout() {
  // The cursor and the top's rows as laid out, to find them again where folds have moved them, and
  // which of the format's fields the cursor is on (by number: the formats may have changed).
  std::optional<int> cursor_line, top_line;
  const auto spec = [](const Laid& l, const Placed& p) {
    const Field& f = l.layout.fields[static_cast<std::size_t>(p.field)];
    return std::tuple(f.format, f.format_row, f.format_column);
  };
  std::optional<std::invoke_result_t<decltype(spec), const Laid&, const Placed&>> cursor_field;
  if (const auto it = cache_.find(cursor_.address); cursor_.address.valid() && it != cache_.end()) {
    const Laid& l = it->second.first;
    cursor_line = laid_line(l, cursor_.line);
    for (const Placed& p : l.placed) {
      if (cursor_.line >= p.top && cursor_.line < p.top + static_cast<int>(p.lines.size()) && cursor_.x == p.x) cursor_field = spec(l, p);
    }
  }
  if (const auto it = cache_.find(top_); top_.valid() && top_line_ > 0 && it != cache_.end()) top_line = laid_line(it->second.first, top_line_);
  cache_.clear();
  lru_.clear();
  count_.reset();
  across_due_ = true;
  overview_height_ = -1;  // a scope changes what the bar spans
  unsaved_key_ = {};
  // Rows and fields may have gone: the cursor and the view stay on what's left.
  if (cursor_.address.valid()) {
    const Laid& l = laid(cursor_.address);
    if (cursor_line) cursor_.line = shown_line(l, *cursor_line);
    cursor_.line = std::clamp(cursor_.line, 0, l.lines - 1);
    const Placed* on = nullptr;
    for (const Placed& p : l.placed) {
      if (cursor_.line < p.top || cursor_.line >= p.top + static_cast<int>(p.lines.size())) continue;
      if (cursor_field ? spec(l, p) == *cursor_field : cursor_.x >= p.x && cursor_.x < p.x + p.width) {
        on = &p;
        break;
      }
      if (on == nullptr) on = &p;
    }
    if (on != nullptr) cursor_.x = on->x;
  }
  if (top_.valid()) {
    const Laid& l = laid(top_);
    if (top_line) top_line_ = shown_line(l, *top_line);
    top_line_ = std::min(top_line_, l.lines - 1);
  }
  update_scrollbars();
  InPlaceEdit::moved(viewport());
  viewport()->update();
  follow_in_header();
}

void ListingView::set_layouts(LayoutManager* layouts) {
  layouts_ = layouts;
  connect(layouts_, &LayoutManager::changed, this, &ListingView::apply_layout);
  apply_layout();
  update_header();
}

void ListingView::apply_layout() {
  listing::Formats formats = layouts_->current(model_.default_formats());
  // The address column as wide as this program's addresses, the right-justified address
  // keeping a character's room before the next field; not while the field header is out, where
  // the layout's own widths are edited and saved.
  if (store_.get(keys::fit_address_column) && !store_.get(keys::field_header_show)) {
    if (const int chars = listing::widest_address(model_.program()); chars > 0) {
      formats = listing::fit_address_column(formats, static_cast<int>(std::ceil((chars + 1.5) * kGhidraCharWidth)));
    }
  }
  model_.set_formats(std::move(formats));
  apply_pcode_settings();
  relayout();
  if (header_ != nullptr) header_->reload();
}

void ListingView::preview_formats(listing::Formats formats) {
  model_.set_formats(std::move(formats));
  relayout();
}

void ListingView::update_header() {
  const bool show = layouts_ != nullptr && !preview_ && store_.get(keys::field_header_show);
  if (show && header_ == nullptr) header_ = new FieldHeader(*this, *layouts_, store_);
  if (header_ != nullptr) header_->setVisible(show);
  const int strip = strip_ != nullptr && !preview_ ? strip_->wanted_height() : 0;
  if (strip_ != nullptr) strip_->setVisible(strip > 0);
  const int height = (show ? header_->wanted_height() : 0) + strip;
  if (viewportMargins().top() != height) {
    // A cursor in view stays in view, though the listing loses room to the header.
    const bool in_view = rows_.contains(cursor_.address);
    setViewportMargins(0, height, 0, 0);
    if (in_view) ensure_cursor_visible();
  }
  place_header();
  update_scrollbars();
  follow_in_header();
}

void ListingView::place_header() {
  const QRect vp = viewport()->geometry();
  const int height = viewportMargins().top();
  const int strip = strip_ != nullptr && !strip_->isHidden() ? strip_->wanted_height() : 0;
  if (strip_ != nullptr) strip_->setGeometry(vp.left(), vp.top() - height, vp.width(), strip);
  if (header_ != nullptr) header_->setGeometry(vp.left(), vp.top() - height + strip, vp.width(), height - strip);
  update_strip();
}

void ListingView::refresh_strip() {
  strip_stale_ = true;
  update_strip();
}

void ListingView::set_run_follow(RunFollow follow) {
  if (follow == run_follow_) return;
  run_follow_ = follow;
  refresh_strip();
}

void ListingView::update_strip() {
  if (strip_ == nullptr || strip_->isHidden()) return;
  const program::Function* fn = cursor_.address.valid() ? model_.functions().containing(cursor_.address) : nullptr;
  if (fn != nullptr && only_marked(model_, *fn)) fn = nullptr;  // nothing to say of it yet: the block
  const program::MemoryBlock* block = fn == nullptr && cursor_.address.valid() ? model_.program().block_at(cursor_.address) : nullptr;
  const Address at = fn != nullptr ? fn->entry : block != nullptr ? block->start : Address{};
  if (at == strip_at_ && (fn != nullptr) == strip_function_ && !strip_stale_) return;
  strip_at_ = at;
  strip_function_ = fn != nullptr;
  strip_stale_ = false;
  const ThemeManager* themes = ThemeManager::instance();
  const auto token = [&](std::string_view t) { return themes != nullptr ? themes->color(t) : palette().color(QPalette::Text); };
  const QColor dim = token("ui.secondary_text");
  std::vector<FunctionStrip::Piece> pieces;
  if (fn != nullptr) {
    pieces = signature_pieces(signature_of(model_, *fn), SignatureForm::NameFirst);
    const Indicator* mark = fn->symbol != nullptr && indicators_ != nullptr ? indicators_->of(model_.symbols().provenance(*fn->symbol)) : nullptr;
    if (mark != nullptr && !pieces.empty() && Indicators::has_symbol(*mark)) pieces.front().mark = *mark;
    // Its callers, each once, as call graphs and the function card count them.
    std::map<Address, QString> callers;
    for (const CallerLine& c : callers_of(model_, *fn)) callers.try_emplace(c.key, c.text);
    QStringList tip;
    for (const auto& [a, line] : callers) {
      if (tip.size() == 12) {
        tip << tr("and %1 more").arg(callers.size() - 12);
        break;
      }
      tip << line;
    }
    std::uint64_t size = 0;
    for (const auto& [first, last] : fn->body) size += last.offset - first.offset + 1;
    // Called from nowhere but referred to (a table, an export): what its own row counts.
    const std::size_t references = callers.empty() ? model_.references_to(fn->entry).size() : 0;
    const QString used = references > 0 ? (tr("%n reference(s)", nullptr, static_cast<int>(references))) : tr("%n caller(s)", nullptr, static_cast<int>(callers.size()));
    if (references > 0) tip << tr("No function calls it; this is what refers to it");
    using Gives = FunctionStrip::Gives;
    std::vector<FunctionStrip::Chip> chips = {{used, tip.join(QLatin1Char('\n')), 0, false, {}, Gives::Detail},
                                              {tr("%n byte(s)", nullptr, static_cast<int>(size)), tr("The function's body, in bytes"), -1, false, {}, Gives::Detail}};
    // What the AI knows of it: its summary, its unreviewed changes, its proposals, its threads.
    if (const std::optional<FunctionAiFacts> ai = ai_facts(model_, fn->entry)) std::ranges::move(ai_chips(*ai), std::back_inserter(chips));
    if (std::optional<FunctionStrip::Chip> run = run_chip(run_follow_)) chips.push_back(std::move(*run));
    strip_->set("square-function", "ui.accent", std::move(pieces), std::move(chips));
  } else if (block != nullptr) {
    pieces.push_back({QString::fromStdString(block->name), token("code.text")});
    pieces.push_back({QStringLiteral("  ") + QString::fromStdString(program::ghidra_address_string(block->start)) + QStringLiteral(" – ") +
                          QString::fromStdString(program::ghidra_address_string(block->end())),
                      dim});
    strip_->set("view-memory-map", "ui.secondary_text", std::move(pieces));
  } else {
    strip_->clear();
  }
}

double ListingView::field_x(int x) const { return left() + x * scale_ - horizontalScrollBar()->value(); }

const listing::Field* ListingView::cursor_field() {
  if (!cursor_.address.valid()) return nullptr;
  const Laid& l = laid(cursor_.address);
  const Placed* on = cursor_placed(l);
  if (on == nullptr) {
    const auto first = std::ranges::find_if(l.placed, [this](const Placed& p) { return cursor_.line >= p.top && cursor_.line < p.top + static_cast<int>(p.lines.size()); });
    if (first == l.placed.end()) return nullptr;
    on = &*first;
  }
  return &l.layout.fields[static_cast<std::size_t>(on->field)];
}

void ListingView::follow_in_header() {
  if (header_ == nullptr || !header_->isVisibleTo(this)) return;
  if (const Field* f = cursor_field()) {
    header_->follow(static_cast<listing::Formats::Model>(f->format), f->format_row, f->format_column);
  }
}

bool ListingView::toggle_pcode_line() {
  const Address a = cursor_.address;
  if (!a.valid() || !model_.is_instruction(a)) return false;
  model_.set_pcode_shown(a, !model_.is_pcode_shown(a));
  if (auto it = cache_.find(a); it != cache_.end()) {
    lru_.erase(it->second.second);
    cache_.erase(it);
  }
  viewport()->update();
  return true;
}

void ListingView::set_preview(bool on) {
  preview_ = on;
  setFocusPolicy(on ? Qt::NoFocus : Qt::StrongFocus);
  apply_font();
  update_header();
  viewport()->update();
}

void ListingView::set_scope(const std::optional<program::AddressSet>& scope) {
  model_.set_scope(scope);
  if (const program::AddressSet* s = model_.scope(); s != nullptr && !s->contains(cursor_.address)) {
    if (const auto first = model_.first()) {
      move_to(*first);
      top_ = *first;
      top_line_ = 0;
    }
  }
  relayout();
  update_scrollbars();
  viewport()->update();
}

void ListingView::go_to(Address a) {
  // An external: its linkage here, or its library, as the window decides.
  if (a.space != nullptr && a.space->type == program::SpaceType::External) {
    if (!preview_) Q_EMIT external_wanted(a);
    return;
  }
  // Outside the scope: whoever set it decides (the view grows, or the scope goes) first.
  if (const program::AddressSet* s = model_.scope(); s != nullptr && !s->contains(a)) Q_EMIT left_scope(a);
  auto start = model_.containing(a);
  if (!start) {
    if (!preview_) Q_EMIT nowhere(a);
    return;
  }
  if (preview_) {
    // The place from its first line (its plate, label or header), without history.
    move_to(*start);
    top_ = *start;
    top_line_ = 0;
    update_scrollbars();
    viewport()->update();
    return;
  }
  // Remember where we were and where we go; going somewhere new drops the forward places.
  if (history_index_ < 0) {
    history_ = {visit()};
    history_index_ = 0;
  } else {
    history_.resize(static_cast<std::size_t>(history_index_ + 1));
    history_.back() = visit();
  }
  if (history_.back().at != *start) {
    history_.push_back({*start});
    ++history_index_;
  }
  constexpr std::size_t kMax = 256;
  if (history_.size() > kMax) {
    history_.erase(history_.begin());
    --history_index_;
  }
  move_to(*start);
  flash_cursor();
  Q_EMIT went_to(a);
  Q_EMIT history_changed();
}

void ListingView::go_back() {
  if (!can_go_back()) return;
  history_[static_cast<std::size_t>(history_index_)] = visit();
  return_to(history_[static_cast<std::size_t>(--history_index_)]);
  flash_cursor();
  Q_EMIT history_changed();
}

void ListingView::go_forward() {
  if (!can_go_forward()) return;
  history_[static_cast<std::size_t>(history_index_)] = visit();
  return_to(history_[static_cast<std::size_t>(++history_index_)]);
  flash_cursor();
  Q_EMIT history_changed();
}

// HistoryList.nextFunction and previousFunction: the first place that way whose function (one
// holding it) isn't the cursor's.
template <typename Visits>
static std::optional<int> function_in_history(const listing::ListingModel& model, const Visits& history, int index, program::Address at, bool forward) {
  const program::Function* current = model.function_containing(at);
  for (int i = index + (forward ? 1 : -1); i >= 0 && i < static_cast<int>(history.size()); i += forward ? 1 : -1) {
    const program::Function* f = model.function_containing(history[static_cast<std::size_t>(i)].at);
    if (f != nullptr && f != current) return i;
  }
  return std::nullopt;
}

bool ListingView::has_function_in_history(bool forward) const {
  return history_index_ >= 0 && function_in_history(model_, history_, history_index_, cursor_.address, forward).has_value();
}

bool ListingView::go_to_function_in_history(bool forward) {
  if (history_index_ < 0) return false;
  const auto to = function_in_history(model_, history_, history_index_, cursor_.address, forward);
  if (!to) return false;
  history_[static_cast<std::size_t>(history_index_)] = visit();
  history_index_ = *to;
  return_to(history_[static_cast<std::size_t>(history_index_)]);
  flash_cursor();
  Q_EMIT history_changed();
  return true;
}

void ListingView::flash_cursor() {
  if (store_.get(keys::motion) == "none") return;
  if (flash_ == nullptr) {
    flash_ = new QVariantAnimation(this);
    flash_->setStartValue(1.0);
    flash_->setEndValue(0.0);
    flash_->setEasingCurve(QEasingCurve::InQuad);  // held a moment, then gone
    connect(flash_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) {
      flash_level_ = v.toDouble();
      viewport()->update();
    });
    connect(flash_, &QVariantAnimation::finished, this, [this] {
      flash_level_ = 0;
      viewport()->update();
    });
  }
  flash_->stop();
  flash_at_ = cursor_.address;
  flash_line_ = cursor_.line;
  flash_level_ = 1.0;
  flash_->setDuration(motion_ms(Motion::Flash));
  flash_->start();
  viewport()->update();
}

void ListingView::clear_history() {
  history_.clear();
  history_index_ = -1;
  Q_EMIT history_changed();
}

void ListingView::follow(Address a) {
  auto start = model_.containing(a);
  if (!start || *start == cursor_.address) return;
  following_ = true;
  move_to(*start);
  following_ = false;
}

QJsonObject ListingView::save_place() const {
  QJsonObject out;
  if (cursor_.address.valid()) {
    out[QStringLiteral("cursor")] = QString::fromStdString(cursor_.address.str());
    out[QStringLiteral("line")] = cursor_.line;
  }
  if (top_.valid()) {
    out[QStringLiteral("top")] = QString::fromStdString(top_.str());
    out[QStringLiteral("top_line")] = top_line_;
  }
  return out;
}

void ListingView::restore_place(const QJsonObject& place) {
  // "space:hex", as Address::str writes them; what's no longer there is passed over.
  const auto parse = [this](const QString& text) -> std::optional<Address> {
    const qsizetype colon = text.lastIndexOf(QLatin1Char(':'));
    if (colon < 0) return std::nullopt;
    const program::AddressSpace* space = model_.program().addresses().find(text.left(colon).toStdString());
    bool ok = false;
    const std::uint64_t offset = text.mid(colon + 1).toULongLong(&ok, 16);
    if (space == nullptr || !ok) return std::nullopt;
    return model_.containing(Address{space, offset});
  };
  if (auto a = parse(place[QStringLiteral("cursor")].toString())) {
    move_to(*a);
    Cursor c = cursor_;
    // Without a line, the unit's own row, where move_to() went: its first may be a blank one.
    c.line = std::clamp(place[QStringLiteral("line")].toInt(c.line), 0, laid(*a).lines - 1);
    for (const Placed& p : laid(*a).placed) {
      if (c.line >= p.top && c.line < p.top + static_cast<int>(p.lines.size())) {
        c.x = p.x;
        break;
      }
    }
    set_cursor(c, false);
  }
  if (auto a = parse(place[QStringLiteral("top")].toString())) {
    top_ = *a;
    top_line_ = std::clamp(place[QStringLiteral("top_line")].toInt(), 0, laid(*a).lines - 1);
    update_scrollbars();
    viewport()->update();
  }
}

ListingView::Cursor ListingView::on_unit(Address unit) {
  Cursor c;
  c.address = unit;
  // The code unit's own row (its address field), else its first line.
  const Laid& l = laid(unit);
  for (const Placed& p : l.placed) {
    if (l.layout.fields[static_cast<std::size_t>(p.field)].name == "Address") {
      c.line = p.top;
      c.x = p.x;
    }
  }
  return c;
}

bool ListingView::row_in_view(Address unit) {
  if (!top_.valid() || unit < top_) return false;
  const int visible = std::max(1, static_cast<int>(viewport()->height() / line_height_));
  const int clear = std::min(2, visible / 4);  // rows from the edge it has to be, to count as seen
  int row = -top_line_;
  for (Address at = top_; row < visible;) {
    if (at == unit) {
      const int line = row + on_unit(unit).line;
      return line >= std::max(clear, covered_rows()) && line < visible - clear;
    }
    row += laid(at).lines;
    const auto next = model_.after(at);
    if (!next) return false;
    at = *next;
  }
  return false;
}

void ListingView::move_to(Address a) {
  auto start = model_.containing(a);
  if (!start) return;
  const Cursor c = on_unit(*start);
  // In view already: the cursor goes, the rows stay.
  if (!row_in_view(*start)) {
    top_ = *start;
    top_line_ = 0;
    const int visible = std::max(1, static_cast<int>(viewport()->height() / line_height_));
    scroll_lines(-std::max(visible / 3, covered_rows()));
  }
  set_cursor(c);
}

void ListingView::sync_to(Address a) {
  if (a.space == nullptr || a.space->type == program::SpaceType::External) return;
  const auto start = model_.containing(a);
  if (!start || (cursor_.address == *start && row_in_view(*start))) return;
  move_to(*start);
}

void ListingView::return_to(const Visit& place) {
  if (!place.top.valid() || !model_.containing(place.top)) return move_to(place.at);
  const auto start = model_.containing(place.at);
  if (!start) return;
  const Cursor c = on_unit(*start);
  const auto show = [&] {
    top_ = *model_.containing(place.top);
    top_line_ = std::clamp(place.top_line, -covered_rows(), std::max(0, laid(top_).lines - 1));
    update_scrollbars();
  };
  show();
  set_cursor(c);
  show();  // and again: a line that comes with the cursor was among the rows as they were left
}

void ListingView::keyPressEvent(QKeyEvent* event) {
  // A ghost name at the cursor: Tab takes it, Shift+Tab drops it. The name clicked, not its
  // field's first.
  if (event->key() == Qt::Key_Tab || event->key() == Qt::Key_Backtab) {
    if (const auto ghost = ghost_at_cursor()) {
      Q_EMIT ghost_answered(ghost->first, ghost->second, event->key() == Qt::Key_Tab);
      return;
    }
  }
  token_x_ = -1;  // the keyboard moves by field: their first token
  const int page = std::max(1, static_cast<int>(viewport()->height() / line_height_) - 1);
  if (event->matches(QKeySequence::SelectAll)) {
    set_selection(model_.memory());
    return;
  }
  if (event->matches(QKeySequence::Copy)) {
    copy_selection();
    return;
  }
  if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) {
    follow_cursor();
    return;
  }
  const bool extend = (event->modifiers() & Qt::ShiftModifier) != 0;
  // Shift starts a selection by moving the cursor, not by being held for some command's key.
  const auto moves = {Qt::Key_Up, Qt::Key_Down, Qt::Key_Left, Qt::Key_Right, Qt::Key_PageUp, Qt::Key_PageDown, Qt::Key_Home, Qt::Key_End};
  if (extend && !anchor_.valid() && std::ranges::find(moves, event->key()) != moves.end()) anchor_ = cursor_.address;
  if (!extend && event->key() != Qt::Key_Space && anchor_.valid()) keep_range();  // selections stay as the cursor moves
  const QScopedValueRollback<bool> extending(extending_, extend);
  switch (event->key()) {
    case Qt::Key_Escape:
      if (pins_.empty() && !mark().valid() && selection().empty()) return event->ignore();  // nothing here to clear: the window's
      pins_.clear();
      clear_mark();
      clear_selection();
      break;
    case Qt::Key_Up: move_cursor_lines(-1); break;
    case Qt::Key_Down: move_cursor_lines(1); break;
    case Qt::Key_PageUp:
      scroll_lines(-page);
      move_cursor_lines(-page);
      break;
    case Qt::Key_PageDown:
      scroll_lines(page);
      move_cursor_lines(page);
      break;
    case Qt::Key_Home:
      if (event->modifiers() & Qt::ControlModifier) {
        if (auto a = model_.first()) go_to(*a);
      } else {
        Cursor c = cursor_;
        c.x = 0;
        set_cursor(c);
      }
      break;
    case Qt::Key_End:
      if (event->modifiers() & Qt::ControlModifier) {
        if (auto a = model_.last()) go_to(*a);
      } else {
        // The last field on the cursor's line.
        Cursor c = cursor_;
        for (const Placed& p : laid(cursor_.address).placed) {
          if (cursor_.line >= p.top && cursor_.line < p.top + static_cast<int>(p.lines.size())) c.x = std::max(c.x, p.x);
        }
        set_cursor(c);
      }
      break;
    case Qt::Key_Left:
    case Qt::Key_Right: {
      // To the previous or next field on the cursor's line.
      const Laid& l = laid(cursor_.address);
      std::vector<double> xs;
      for (const Placed& p : l.placed) {
        if (cursor_.line >= p.top && cursor_.line < p.top + static_cast<int>(p.lines.size())) xs.push_back(p.x);
      }
      std::ranges::sort(xs);
      Cursor c = cursor_;
      if (event->key() == Qt::Key_Right) {
        auto it = std::ranges::upper_bound(xs, c.x);
        if (it != xs.end()) c.x = *it;
      } else {
        auto it = std::ranges::lower_bound(xs, c.x);
        if (it != xs.begin()) c.x = *std::prev(it);
      }
      set_cursor(c);
      break;
    }
    case Qt::Key_Space: {
      // On a function's title, its variables or its return: the variables fold.
      if (const Laid& t = laid(cursor_.address); t.title_row >= 0 && !t.fold.isEmpty() &&
                                                 (cursor_.line == t.title_row || cursor_variable() != 0 || cursor_on_return())) {
        toggle_variables(cursor_.address);
        break;
      }
      // Opens or closes the data, function or variables on the cursor's line; on any of a
      // function's variables (or its return), its variables, wherever their +/- is.
      const Laid& l = laid(cursor_.address);
      const Placed* found = nullptr;
      for (const Placed& f : l.placed) {
        const Field::Widget w = l.layout.fields[static_cast<std::size_t>(f.field)].widget;
        if (cursor_.line >= f.top && cursor_.line < f.top + static_cast<int>(f.lines.size()) &&
            (w == Field::Widget::OpenClose || w == Field::Widget::FunctionOpenClose || w == Field::Widget::VariablesOpenClose)) {
          found = &f;
          break;
        }
      }
      if (found == nullptr && (cursor_variable() != 0 || cursor_on_return())) {
        for (const Placed& f : l.placed) {
          if (l.layout.fields[static_cast<std::size_t>(f.field)].widget == Field::Widget::VariablesOpenClose) {
            found = &f;
            break;
          }
        }
      }
      if (found != nullptr) {
        const bool variables = l.layout.fields[static_cast<std::size_t>(found->field)].widget == Field::Widget::VariablesOpenClose;
        toggle_open(l, *found);
        // Closed from one of them, the cursor goes to the row that opens them again.
        if (variables) {
          const Laid& now = laid(cursor_.address);
          for (const Placed& f : now.placed) {
            if (now.layout.fields[static_cast<std::size_t>(f.field)].widget != Field::Widget::VariablesOpenClose) continue;
            Cursor c = cursor_;
            c.line = f.top;
            set_cursor(c);
            break;
          }
        }
      }
      break;
    }
    default: QAbstractScrollArea::keyPressEvent(event); return;
  }
  event->accept();
}

std::optional<ListingView::Hit> ListingView::hit(QPoint at) {
  if (!top_.valid()) return std::nullopt;
  const double x = at.x() + horizontalScrollBar()->value() - left();
  int line = static_cast<int>(std::floor(at.y() / line_height_)) + top_line_;
  if (line < 0) return std::nullopt;  // the room over the first row
  Address a = top_;
  for (int guard = 0; guard < 10000; ++guard) {
    const Laid& l = laid(a);
    if (line < l.lines) return Hit{a, line, field_at(l, line, x)};
    line -= l.lines;
    auto next = model_.after(a);
    if (!next) return std::nullopt;
    a = *next;
  }
  return std::nullopt;
}

void ListingView::toggle_open(const Laid& l, const Placed& f) {
  const Field& field = l.layout.fields[static_cast<std::size_t>(f.field)];
  if (field.widget == Field::Widget::OpenClose) {
    model_.set_open(field.data, field.data_path, !field.open);
  } else if (field.widget == Field::Widget::FunctionOpenClose) {
    model_.set_function_open(field.data, !field.open);
  } else if (field.widget == Field::Widget::VariablesOpenClose) {
    model_.set_variables_open(field.data, !field.open);
  } else {
    return;
  }
  // Opening data changes the layouts at and after it: lay everything out again.
  cache_.clear();
  lru_.clear();
  count_.reset();
  viewport()->update();
}

void ListingView::dragEnterEvent(QDragEnterEvent* event) {
  if (dragged_type_key(event->mimeData()).isEmpty() || preview_) return event->ignore();
  event->acceptProposedAction();
}

void ListingView::dragMoveEvent(QDragMoveEvent* event) {
  if (dragged_type_key(event->mimeData()).isEmpty() || preview_) return event->ignore();
  event->acceptProposedAction();
}

void ListingView::dropEvent(QDropEvent* event) {
  // DataDropOnBrowserHandler: created where it's dropped (or over the selection).
  const QString key = dragged_type_key(event->mimeData());
  if (key.isEmpty() || preview_) return event->ignore();
  event->acceptProposedAction();
  place_cursor(event->position().toPoint());
  setFocus();
  QMetaObject::invokeMethod(this, [this, key] { Q_EMIT type_dropped(key); }, Qt::QueuedConnection);
}

void ListingView::mousePressEvent(QMouseEvent* event) {
  // An AI change's mark: its card, kept open.
  if (const listing::Run* r = event->button() == Qt::LeftButton ? run_at(event->pos()) : nullptr;
      r != nullptr && r->symbol && (r->mark == program::Provenance::AiUnreviewed || r->mark == program::Provenance::AiReviewed) && show_hover(event->pos())) {
    hover_timer_->stop();
    hover_->pin();
    return;
  }
  hover_dismiss();
  // A reference pill: References for its code unit, or a variable's references to go to.
  if (const Pill* pill = event->button() == Qt::LeftButton ? pill_at(event->pos()) : nullptr) {
    if (pill->unit.valid()) {
      Q_EMIT references_wanted(pill->unit);
    } else if (!pill->refs.empty()) {
      ItemMenu menu(this);
      for (const auto& [text, to] : pill->refs) {
        const Address target = to;
        connect(menu.addAction(text), &QAction::triggered, this, [this, target] { go_to(target); });
      }
      menu.exec(viewport()->mapToGlobal(pill->rect.bottomLeft().toPoint()));
    }
    return;
  }
  // A suggested name: taken.
  if (event->button() == Qt::LeftButton && event->modifiers() == Qt::NoModifier) {
    if (const auto ghost = ghost_at(event->pos())) {
      Q_EMIT ghost_answered(ghost->first, ghost->second, true);
      return;
    }
  }
  // An inline diff's ✓ or ✗.
  if (event->button() == Qt::LeftButton && event->modifiers() == Qt::NoModifier) {
    if (const listing::Run* r = run_at(event->pos()); r != nullptr && r->review >= 0) {
      Q_EMIT review_requested(r->review, r->style == Style::DiffAccept);
      return;
    }
  }
  if (event->button() == Qt::LeftButton && event->pos().x() >= viewport()->width() - overview_width()) {
    // The overview bar: go to that stretch of memory.
    const std::uint64_t size = model_.index_size();
    const double at = std::clamp(event->pos().y() / static_cast<double>(std::max(1, viewport()->height())), 0.0, 1.0);
    if (auto a = model_.address_at(std::min(size - 1, static_cast<std::uint64_t>(at * static_cast<double>(size))))) {
      // Looking along it, click after click, is one step of the history.
      const int was = history_index_;
      const bool again = overview_at_.valid() && was > 0 && history_[static_cast<std::size_t>(was)].at == overview_at_ && cursor_.address == overview_at_;
      go_to(*a);
      if (again && history_index_ > was) {
        history_.erase(history_.begin() + was);
        --history_index_;
        Q_EMIT history_changed();
      }
      overview_at_ = cursor_.address;
    }
    return;
  }
  if (auto h = hit(event->pos()); h) {
    const Laid& l = laid(h->address);
    if (!on_line(l, h->line)) {
      const ViewRow& row = l.view.rows[static_cast<std::size_t>(h->line)];
      if (row.kind == ViewRow::Kind::Summary && event->button() == Qt::LeftButton) {
        const int id = row.id;
        show_rows(id);
        Q_EMIT rows_shown(id);
      }
      return;
    }
  }
  if (event->button() == Qt::LeftButton) {
    for (const auto& [entry, box] : fold_rects_) {
      if (!box.contains(event->position())) continue;
      const Address at = entry;
      toggle_variables(at);
      return;
    }
  }
  if (auto h = hit(event->pos()); event->button() == Qt::LeftButton && h && h->placed != nullptr) {
    const Laid& l = laid(h->address);
    const Field::Widget w = l.layout.fields[static_cast<std::size_t>(h->placed->field)].widget;
    if (w == Field::Widget::OpenClose || w == Field::Widget::FunctionOpenClose || (w == Field::Widget::VariablesOpenClose && l.title_row < 0)) {
      toggle_open(l, *h->placed);
      return;
    }
  }
  // Plain, Shift and Ctrl left clicks place the cursor and make selections. Every other
  // gesture is the keymap's: the cursor goes to the click and its command runs. The
  // right button is the context menu's.
  const Qt::KeyboardModifiers mods = event->modifiers() & (Qt::ControlModifier | Qt::AltModifier | Qt::ShiftModifier | Qt::MetaModifier);
  const bool selecting = event->button() == Qt::LeftButton && (mods == Qt::NoModifier || mods == Qt::ShiftModifier || mods == Qt::ControlModifier);
  if (!selecting) {
    if (event->button() != Qt::RightButton && gesture_handler_) {
      const bool moves = event->button() == Qt::LeftButton || event->button() == Qt::MiddleButton;
      if (moves) place_cursor(event->pos());
      gesture_handler_(mouse_gesture(event->button(), event->modifiers(), false));
    }
    return;
  }
  if (auto h = hit(event->pos())) {
    Cursor c;
    c.address = h->address;
    c.line = h->line;
    c.x = h->placed != nullptr ? h->placed->x : event->pos().x() + horizontalScrollBar()->value() - left();
    token_x_ = event->pos().x() + horizontalScrollBar()->value() - left();
    if (event->modifiers() & Qt::ShiftModifier) {
      if (!anchor_.valid()) anchor_ = cursor_.address;
    } else {
      // Ctrl adds a range to the selection; a plain click starts over.
      if (event->modifiers() & Qt::ControlModifier) {
        keep_range();
      } else {
        remember_selection();  // a plain click starts over: what was selected can be restored
        selection_.clear();
        anchor_ = {};
      }
      drag_from_ = h->address;
    }
    pressed_at_ = event->pos();
    dragging_ = false;
    clicked_x_ = token_x_;
    clicking_ = true;
    {
      const QScopedValueRollback<bool> extending(extending_, (event->modifiers() & Qt::ShiftModifier) != 0);
      set_cursor(c);
    }
    clicking_ = false;
  }
  setFocus();
}

void ListingView::mouseMoveEvent(QMouseEvent* event) {
  if (!(event->buttons() & Qt::LeftButton)) {
    const listing::Run* r = run_at(event->pos());
    const bool takes = r != nullptr && (r->style == listing::Style::Ghost || r->style == listing::Style::GhostKey);
    viewport()->setCursor(takes || (r != nullptr && r->link.valid()) ? Qt::PointingHandCursor : Qt::IBeamCursor);
    hover_moved(event->pos());
    return;
  }
  if (!drag_from_.valid()) return;
  // A click isn't a drag for the little a hand moves in it.
  if (!dragging_ && (event->pos() - pressed_at_).manhattanLength() < QApplication::startDragDistance()) return;
  dragging_ = true;
  if (auto h = hit(event->pos())) {
    if (h->address != drag_from_ || anchor_.valid()) anchor_ = drag_from_;
    Cursor c = cursor_;
    c.address = h->address;
    c.line = h->line;
    const QScopedValueRollback<bool> extending(extending_, true);
    set_cursor(c, false);
  }
}

void ListingView::mouseReleaseEvent(QMouseEvent* event) {
  dragging_ = false;
  QAbstractScrollArea::mouseReleaseEvent(event);
}

const listing::Run* ListingView::run_at(QPoint at) {
  auto h = hit(at);
  if (!h || h->placed == nullptr) return nullptr;
  const Placed& f = *h->placed;
  const int k = h->line - f.top;
  if (k < 0 || k >= static_cast<int>(f.lines.size())) return nullptr;
  const Line& line = f.lines[static_cast<std::size_t>(k)];
  const double x = at.x() + horizontalScrollBar()->value() - left() - painter_.text_left(laid(h->address), f, static_cast<std::size_t>(k));
  double w = 0;
  for (const listing::Run* r : line.runs) {
    w += metrics_->horizontalAdvance(QString::fromStdString(r->text));
    if (x < w) return r;
  }
  return nullptr;
}

std::optional<program::Address> ListingView::byte_in_field(program::Address unit, const Placed& f, int line, double x) const {
  const int k = line - f.top;
  if (k < 0 || k >= static_cast<int>(f.lines.size())) return std::nullopt;
  const auto hex = [](char ch) { return std::isxdigit(static_cast<unsigned char>(ch)) != 0; };
  // The digits on the field's lines before this one, then on this one up to `x`.
  std::uint64_t digits = 0;
  for (int i = 0; i < k; ++i) {
    for (const listing::Run* r : f.lines[static_cast<std::size_t>(i)].runs) {
      if (r->style == Style::Bytes) digits += static_cast<std::uint64_t>(std::ranges::count_if(r->text, hex));
    }
  }
  double at = 0;
  for (const listing::Run* r : f.lines[static_cast<std::size_t>(k)].runs) {
    const QString text = QString::fromStdString(r->text);
    const double w = metrics_->horizontalAdvance(text);
    if (x < at + w) {
      if (r->style != Style::Bytes) return std::nullopt;
      // The character under `x`; a space between bytes counts as the byte after it.
      for (qsizetype i = 0; i < text.size(); ++i) {
        const double cw = metrics_->horizontalAdvance(text.at(i));
        if (x < at + cw) break;
        if (text.at(i).isLetterOrNumber() && std::isxdigit(text.at(i).toLatin1()) != 0) ++digits;
        at += cw;
      }
      return program::Address{unit.space, unit.offset + digits / 2};
    }
    if (r->style == Style::Bytes) digits += static_cast<std::uint64_t>(std::ranges::count_if(r->text, hex));
    at += w;
  }
  return std::nullopt;
}

program::Address ListingView::cursor_byte_address() {
  if (!cursor_.address.valid()) return cursor_.address;
  if (const Placed* p = cursor_placed(laid(cursor_.address)); p != nullptr) {
    // Where it was clicked in the field, else the field's start (the line's first byte).
    if (auto b = byte_in_field(cursor_.address, *p, cursor_.line, std::max(0.0, clicked_x_ - p->x))) return *b;
  }
  return cursor_.address;
}

void ListingView::mouseDoubleClickEvent(QMouseEvent* event) {
  // The keymap's: following a label, an address or an xref, by default.
  if (gesture_handler_ && gesture_handler_(mouse_gesture(event->button(), event->modifiers(), true))) return;
  QAbstractScrollArea::mouseDoubleClickEvent(event);
}

bool ListingView::selected(Address first, Address last) const {
  if (selection_.intersects(first, last)) return true;
  if (!anchor_.valid()) return false;
  const Address lo = std::min(anchor_, cursor_.address), hi = std::max(anchor_, cursor_.address);
  return !(last < lo) && !(hi < first);
}

QString ListingView::selection_text() {
  QString out;
  for (const program::AddressSet::Range& r : selection().ranges()) {
    for (std::optional<Address> a = model_.containing(r.first); a && *a <= r.last; a = model_.after(*a)) {
      // Each line of each layout, its fields' text at their columns.
      // Every row as laid out, hidden ones too.
      const Laid& l = laid(*a);
      const bool over = !l.view.rows.empty();
      const double char_w = metrics_->horizontalAdvance(QLatin1Char('0'));
      for (int line = 0; line < (over ? l.all_lines : l.lines); ++line) {
        QString row;
        for (const Placed& f : over ? l.all_placed : l.placed) {
          if (line < f.top || line >= f.top + static_cast<int>(f.lines.size())) continue;
          const QString text = line_text(f.lines[static_cast<std::size_t>(line - f.top)]);
          if (text.isEmpty()) continue;
          const int col = static_cast<int>(std::lround(f.column / char_w));
          if (row.size() < col) row += QString(col - row.size(), QLatin1Char(' '));
          else if (!row.isEmpty()) row += QLatin1Char(' ');
          row += text;
        }
        if (!row.trimmed().isEmpty()) out += row + QLatin1Char('\n');
      }
    }
  }
  return out;
}

QString ListingView::line_text(const Line& line, bool with_symbols) const { return RowPainter::line_text(line, with_symbols); }

std::pair<Tip, QRect> ListingView::tip_at(QPoint at) {
  const auto q = [](const std::string& text) { return QString::fromStdString(text); };
  const int line = static_cast<int>(std::ceil(line_height_));
  if (const Pill* pill = pill_at(at)) return {Tip().add_code(pill->tip, font_), pill->rect.toAlignedRect()};
  if (at.x() < markers_) {
    // The marker margin: the row's bookmarks and comments, whichever its glyph is for, and what
    // the bar at its edge says.
    for (const auto& [a, y] : rows_) {
      if (std::abs(at.y() - y) > line_height_ / 2) continue;
      Tip tip;
      const auto end = model_.after(a);
      for (const listing::ListingModel::Mark& m : model_.marks(a, end ? Address{end->space, end->offset - 1} : a)) {
        tip.add(m.category.empty() ? q(m.type) : QStringLiteral("%1 · %2").arg(q(m.type), q(m.category))).add_code(q(m.comment), font_);
      }
      static const std::array kinds{QT_TR_NOOP("End of line"), QT_TR_NOOP("Before"), QT_TR_NOOP("After"), QT_TR_NOOP("Plate"), QT_TR_NOOP("Repeatable")};
      for (std::size_t kind = 0; kind < kinds.size(); ++kind) {
        if (const auto c = model_.comment_at(a, static_cast<int>(kind)); c && !c->empty()) {
          tip.add(tr(kinds[kind])).add_code(wrapped_lines(q(*c), font_, kCommentColumns * metrics_->horizontalAdvance(QLatin1Char('0')), kCommentLines).join(QLatin1Char('\n')), font_);
        }
      }
      const auto next = model_.unsaved().lower_bound(a);
      if (next != model_.unsaved().end() && !(model_.unit_end(a) < next->first)) tip.add(tr("Changed since it was saved"));
      return {tip, QRect(0, static_cast<int>(y - line_height_ / 2), static_cast<int>(markers_), line)};
    }
    return {};
  }
  // The overview bar: where that is, and what the value layers say there.
  if (at.x() >= viewport()->width() - overview_width() && model_.index_size() > 0 && viewport()->height() > 0) {
    const double fraction = std::clamp(static_cast<double>(at.y()) / viewport()->height(), 0.0, 1.0);
    const auto index = static_cast<std::uint64_t>(fraction * static_cast<double>(model_.index_size() - 1));
    const std::optional<Address> a = model_.address_at(index);
    if (!a) return {};
    QString where = q(program::ghidra_address_string(*a));
    if (const program::MemoryBlock* b = model_.program().block_at(*a)) where += QStringLiteral(" · ") + q(b->name);
    if (const QString kind = overview_kind(at.y()); !kind.isEmpty()) where += QStringLiteral(" · ") + kind;
    QStringList lines{where};
    int shown = 0;
    for (const auto& [y, m] : overview_bookmarks_) {
      if (std::abs(y - at.y()) > 2) continue;
      if (++shown > 3) {
        lines << QStringLiteral("…");
        break;
      }
      lines << (m.comment.empty() ? q(m.type) : QStringLiteral("%1: %2").arg(q(m.type), q(m.comment)));
    }
    if (overlays_ != nullptr) {
      for (const analysis::overlays::Layer* l : overlays_->stack().ordered()) {
        const std::optional<double> v = l->value_at(*a);
        if (!v) continue;
        const QString like = l->id == "entropy" ? ProgramOverlays::entropy_class(*v) : QString();
        lines << QStringLiteral("%1: %2").arg(q(l->name), QString::number(*v, 'g', 4)) + (like.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(like));
      }
    }
    return {lines.join(QLatin1Char('\n')), QRect(viewport()->width() - overview_width(), at.y() - 2, overview_width(), 5)};
  }
  // Clipped text shows whole on hover.
  const auto h = hit(at);
  if (!h || h->placed == nullptr || !h->placed->clipped) return {};
  const Laid& l = laid(h->address);
  const Field& f = l.layout.fields[static_cast<std::size_t>(h->placed->field)];
  const QRect box(static_cast<int>(left() + h->placed->x) - horizontalScrollBar()->value(), at.y() - line / 2, static_cast<int>(h->placed->width), line);
  if (f.name == "Bytes") {
    const std::uint64_t size = model_.unit_end(h->address).offset - h->address.offset + 1;
    const std::vector<std::uint8_t> bytes = model_.bytes(h->address, static_cast<int>(std::min<std::uint64_t>(size, 8 * 16)));
    if (!bytes.empty()) return {Tip().add_code(bytes_text(bytes, static_cast<std::size_t>(size)), font_), box};
  }
  QString text;
  for (std::size_t i = 0; i < f.elements.size(); ++i) {
    if (i > 0 && f.flow != Field::Flow::Single && f.flow != Field::Flow::Packed) text += QLatin1Char('\n');
    text += q(f.elements[i].text());
  }
  return {Tip().add_code(text, font_), box};
}

bool ListingView::event(QEvent* event) {
  if (event->type() == QEvent::ShortcutOverride && static_cast<QKeyEvent*>(event)->key() != Qt::Key_Control) hover_timer_->stop();  // the keys have it now
  return QAbstractScrollArea::event(event);
}

bool ListingView::viewportEvent(QEvent* event) {
  if (event->type() == QEvent::Leave) {
    // Onto a card, perhaps: it holds still for the mouse.
    hover_timer_->stop();
    hover_run_ = nullptr;
    if (hover_ != nullptr) hover_->hide_soon();
  }
  if (event->type() == QEvent::ToolTip) {
    const QPoint at = static_cast<QHelpEvent*>(event)->pos();
    const auto [tip, about] = hover_ != nullptr && hover_->isVisible() ? std::pair<Tip, QRect>() : tip_at(at);
    Tips::show(viewport(), tip, about);
    return true;
  }
  return QAbstractScrollArea::viewportEvent(event);
}

// --- Painting --------------------------------------------------------------------------------

void ListingView::paint_field(QPainter& p, const Laid& l, const Placed& f, double y0, const std::vector<double>& ends) {
  RowPainter::Marks marks;
  marks.ends = &ends;
  marks.indicators = indicators_;
  if (finder_) marks.find = [this](const QString& text) { return finder_->spans(text); };
  marks.pins = &pins_;
  if (!finder_) marks.highlight = highlight_;  // the find bar's matches alone while it's open
  marks.scope = scope_ ? &*scope_ : nullptr;
  const Address at = l.layout.address;
  const int cursor_line = at == cursor_.address ? cursor_.line - f.top : -1;  // of the field's lines
  if (finder_ && f.x == cursor_.x) marks.current_match = cursor_line;
  if (selected(at, {at.space, at.offset + std::max<std::uint64_t>(l.layout.index_size, 1) - 1})) {
    marks.ground = look("code.selection");
  } else if (p.background().style() != Qt::NoBrush) {
    marks.ground = p.background().color();  // an overlay's, set by paintEvent
  } else if (cursor_line >= 0) {
    marks.ground = look("code.current_line");
    marks.ground_line = cursor_line;
  }
  painter_.paint_field(p, l, f, left() - horizontalScrollBar()->value(), y0, marks);
}

QRectF ListingView::fold_box(const Laid& l, double top) const {
  if (l.fold.isEmpty()) return {};
  const QFontMetricsF fm(beside_code(role_font(TextRole::Small, font()), mark_height_));
  const double chevron = std::round(mark_height_ * 0.5);
  const double width = chevron + space(Space::XS) + fm.horizontalAdvance(l.fold);
  const double right = viewport()->width() - overview_width() - space(Space::M);
  return QRectF(right - width, top, width, line_height_);
}

void ListingView::paint_title(QPainter& p, Address a, const Laid& l, double y, double end) {
  auto* themes = ThemeManager::instance();
  const QColor ink = themes != nullptr ? themes->color("ui.secondary_text") : palette().color(QPalette::PlaceholderText);
  const QColor page = themes != nullptr ? themes->color("code.background") : palette().color(QPalette::Base);
  const double top = y + l.title_row * line_height_;
  const double x0 = left() - horizontalScrollBar()->value();
  p.save();
  p.setClipRect(QRectF(markers_ + arrows_, 0, viewport()->width(), viewport()->height()));
  p.setRenderHint(QPainter::Antialiasing);
  // The function's icon at the address column.
  const int size = static_cast<int>(std::round(mark_height_ * 0.72));
  const QPixmap mark = icon("square-function", "ui.accent").pixmap(QSize(size, size), devicePixelRatioF());
  p.drawPixmap(QPointF(x0 + l.title_icon_x, top + (line_height_ - size) / 2), mark);
  // The fold: a chevron, right when folded and down when not, and what it holds.
  const QRectF fold = fold_box(l, top);
  if (!fold.isNull()) {
    fold_rects_[a] = fold;
    const double chevron = std::round(mark_height_ * 0.5);
    const QPointF c(fold.left() + chevron / 2, top + line_height_ / 2);
    const double h = chevron * 0.3;
    QPen pen(ink, std::max(1.0, mark_height_ / 13));
    pen.setCapStyle(Qt::RoundCap);
    pen.setJoinStyle(Qt::RoundJoin);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    if (l.folded) {
      p.drawPolyline(QPolygonF({QPointF(c.x() - h / 2, c.y() - h), QPointF(c.x() + h / 2, c.y()), QPointF(c.x() - h / 2, c.y() + h)}));
    } else {
      p.drawPolyline(QPolygonF({QPointF(c.x() - h, c.y() - h / 2), QPointF(c.x(), c.y() + h / 2), QPointF(c.x() + h, c.y() - h / 2)}));
    }
    p.setFont(beside_code(role_font(TextRole::Small, font()), mark_height_));
    p.drawText(QRectF(fold.left() + chevron + space(Space::XS), top, fold.width(), line_height_), Qt::AlignLeft | Qt::AlignVCenter, l.fold);
  }
  // A rule from the signature to the fold.
  for (const Placed& f : l.placed) {
    if (f.top != l.title_row || l.layout.fields[static_cast<std::size_t>(f.field)].name != "Function Signature") continue;
    const double from = x0 + f.x + f.width + space(Space::L);
    const double to = end - space(Space::L);
    if (to > from) {
      p.setRenderHint(QPainter::Antialiasing, false);
      p.setPen(QPen(blend(ink, page, 0.35), 0));
      const double mid = std::floor(top + line_height_ / 2) + 0.5;
      p.drawLine(QPointF(from, mid), QPointF(to, mid));
    }
    break;
  }
  p.restore();
}

void ListingView::paint_view_rows(QPainter& p, Address a, const Laid& l, double y, std::map<int, QRect>& zones) {
  const auto it = unit_rows_.find(a);
  if (it == unit_rows_.end()) return;
  const QColor ink = ThemeManager::instance() != nullptr ? ThemeManager::instance()->color("ui.secondary_text") : palette().color(QPalette::PlaceholderText);
  const QColor page = ThemeManager::instance() != nullptr ? ThemeManager::instance()->color("code.background") : palette().color(QPalette::Base);
  const double right = viewport()->width() - overview_width() - space(Space::M);
  // The leftmost text on a row as laid out (the first row's for the top), where a zone under it lines up.
  const auto first_x = [this, &l](int line) {
    double x = std::numeric_limits<double>::max();
    for (const Placed& f : l.all_placed) {
      const int k = line - f.top;
      if (k >= 0 && k < static_cast<int>(f.lines.size()) && !line_text(f.lines[static_cast<std::size_t>(k)]).trimmed().isEmpty()) {
        x = std::min(x, painter_.text_left(l, f, static_cast<std::size_t>(k)));
      }
    }
    return x == std::numeric_limits<double>::max() ? 0.0 : x;
  };
  for (int r = 0; r < l.view.size(); ++r) {
    const ViewRow& row = l.view.rows[static_cast<std::size_t>(r)];
    const double top = y + r * line_height_;
    if (row.kind == ViewRow::Kind::Summary) {
      const auto run = it->second.runs().find(row.id);
      if (run == it->second.runs().end()) continue;
      // Where the first hidden row's first field was, a quiet pill that says what's there.
      const double x = first_x(row.line);
      const QString text = run->second.summary;
      const double char_w = metrics_->horizontalAdvance(QLatin1Char('0'));
      const QRectF pill = code_mark_rect(*metrics_, line_height_, left() - horizontalScrollBar()->value() + x, top, (text.size() + 2) * char_w).adjusted(0, 1, 0, -1);
      p.save();
      p.setClipRect(QRectF(markers_ + arrows_, 0, viewport()->width(), viewport()->height()));
      p.setRenderHint(QPainter::Antialiasing);
      p.setPen(Qt::NoPen);
      p.setBrush(blend(ink, page, 0.14));
      p.drawRoundedRect(pill, pill.height() / 2, pill.height() / 2);
      p.setPen(ink);
      p.drawText(pill, Qt::AlignCenter, text);
      p.restore();
      continue;
    }
    if (row.kind != ViewRow::Kind::Zone || row.part != 0) continue;
    const Zone* zone = it->second.zone(row.id);
    if (zone == nullptr) continue;
    const double x = left() + std::max(0.0, first_x(std::max(0, row.line)) - horizontalScrollBar()->value());
    const QRect rect(static_cast<int>(x), static_cast<int>(top), static_cast<int>(std::max(0.0, right - x)), zone_rows(*zone, line_height_) * static_cast<int>(line_height_));
    zones[row.id] = rect;
    if (zone->paint) {
      p.save();
      p.setClipRect(QRectF(0, 0, viewport()->width() - overview_width(), viewport()->height()));
      zone->paint(p, QRectF(rect));
      p.restore();
    }
  }
}

void ListingView::paintEvent(QPaintEvent*) {
  const bool show_colors = store_.get(keys::listing_show_colors);
  QPainter p(viewport());
  auto* themes = ThemeManager::instance();
  const QColor bg = themes != nullptr ? themes->color("code.background") : palette().color(QPalette::Base);
  p.fillRect(viewport()->rect(), bg);
  p.setFont(font_);
  if (!top_.valid()) return;
  double y = -top_line_ * line_height_;
  Address a = top_;
  bool widened = false;
  std::map<Address, double> rows;  // each code unit's row, for the arrows
  std::vector<QColor> fills;       // the overlays' over a row
  std::map<int, QRect> zones;      // the zones in view, where they are
  std::vector<double> ends;        // where a code unit's rows end, as scrolled
  fold_rects_.clear();
  pills_.clear();
  while (y < viewport()->height()) {
    const Laid& l = laid(a);
    for (const Placed& f : l.placed) {
      if (l.layout.fields[static_cast<std::size_t>(f.field)].name == "Address") rows[a] = y + (f.top + 0.5) * line_height_;
    }
    const Address unit_last{a.space, a.offset + std::max<std::uint64_t>(l.layout.index_size, 1) - 1};
    const bool in_selection = selected(a, unit_last);
    if (const auto color = model_.background_color(a); color && show_colors) {
      const QColor drawn = themes != nullptr ? themes->drawn_background(static_cast<QRgb>(*color)) : QColor::fromRgba(static_cast<QRgb>(*color));
      p.fillRect(QRectF(0, y, viewport()->width(), l.lines * line_height_), drawn);
    }
    if (a == cursor_.address && !in_selection && themes != nullptr) {
      fill_current_line(p, QRectF(0, y + cursor_.line * line_height_, viewport()->width(), line_height_), themes->color("code.current_line"), themes->color("ui.accent"));
    }
    // The overlays over its background and the cursor's line, which keeps their color.
    fills.clear();
    if (overlays_ != nullptr && !preview_) {
      overlays_->fills(a, unit_last, ProgramOverlays::View::Listing, fills);
      paint_overlays(p, QRectF(markers_, y, viewport()->width() - markers_, l.lines * line_height_), fills, metrics::tight);
    }
    p.setBackground(fills.empty() ? QBrush(Qt::NoBrush) : QBrush(overlay_ground(fills, bg)));  // what its text is on, for paint_field
    if (in_selection && themes != nullptr) {
      p.fillRect(QRectF(0, y, viewport()->width(), l.lines * line_height_), themes->color("code.selection"));
    }
    if (flash_level_ > 0 && a == flash_at_ && themes != nullptr) {  // where a jump landed, fading
      QColor tint = themes->color("ui.accent_tint");
      tint.setAlphaF(tint.alphaF() * flash_level_);
      p.fillRect(QRectF(0, y + flash_line_ * line_height_, viewport()->width(), line_height_), tint);
    }
    // The margins stay put: what scrolls goes under them.
    p.save();
    p.setClipRect(QRectF(markers_ + arrows_, 0, viewport()->width(), viewport()->height()));
    ends = l.ends;
    for (double& end : ends) end += horizontalScrollBar()->value();
    for (const Placed& f : l.placed) {
      const Field& field = l.layout.fields[static_cast<std::size_t>(f.field)];
      if (l.title_row >= 0 && field.widget == Field::Widget::VariablesOpenClose) continue;  // the title's fold does that
      if (!preview_ && is_xref(field.name)) continue;  // a pill instead
      paint_field(p, l, f, y, ends);
      paint_hints(p, l, f, y);
    }
    if (l.reach > horizontalScrollBar()->maximum() + shown_width()) widened = true;
    p.restore();
    for (Pill pill : l.pills) {
      pill.rect.translate(0, y);
      paint_pill(p, pill);
      pills_.push_back(std::move(pill));
    }
    if (l.title_row >= 0) paint_title(p, a, l, y, left() + l.ends[static_cast<std::size_t>(l.title_row)] + space(Space::L));
    if (!l.view.rows.empty()) paint_view_rows(p, a, l, y, zones);
    y += l.lines * line_height_;
    auto next = model_.after(a);
    if (!next) break;
    a = *next;
  }
  rows_ = rows;
  place_zones(zones);
  if (!preview_) {
    paint_arrows(p, rows);
    if (const auto cursor_row = rows.find(cursor_.address); cursor_row != rows.end()) row_of_cursor_ = static_cast<int>(cursor_row->second);
    paint_marks(p, rows);
    paint_overview(p, rows.empty() ? std::nullopt : std::optional(std::prev(rows.end())->first));
  }
  if (std::exchange(across_due_, false) || widened) update_scrollbars();
}

void ListingView::paint_overlay_marks(QPainter& p, const std::map<Address, double>& rows) {
  if (overlays_ == nullptr || !store_.get(keys::overlays_margin)) return;
  // The topmost layer down the margin's left edge; a coverage frontier block in its own color,
  // its last instruction (where it leaves for what didn't run) with a triangle as well.
  const double bar = std::max(2.0, std::round(margin_ * 0.4));  // a sliver, clear of the marks' glyphs
  const QColor frontier = overlays_->frontier_color();
  p.save();
  for (const auto& [a, y] : rows) {
    // The code unit's own line, the one its address is on.
    const double top = y - line_height_ / 2, height = line_height_;
    const Address end = model_.unit_end(a);
    if (overlays_->frontier(a, end)) {
      p.fillRect(QRectF(0, top, bar, height), frontier);
      if (overlays_->frontier_branch(a)) {
        QPainterPath tri;
        const double h = std::round(mark_height_ * 0.5);
        tri.moveTo(bar + 1, y - h / 2);
        tri.lineTo(bar + 1 + h * 0.8, y);
        tri.lineTo(bar + 1, y + h / 2);
        tri.closeSubpath();
        p.setRenderHint(QPainter::Antialiasing, true);
        p.fillPath(tri, frontier);
        p.setRenderHint(QPainter::Antialiasing, false);
      }
    } else if (const auto c = overlays_->top(a, end, ProgramOverlays::View::Listing)) {
      p.fillRect(QRectF(0, top, bar, height), *c);
    }
  }
  p.restore();
}

void ListingView::paint_marks(QPainter& p, const std::map<Address, double>& rows) {
  auto* themes = ThemeManager::instance();
  if (themes == nullptr || rows.empty()) return;
  paint_overlay_marks(p, rows);
  const Address first = rows.begin()->first, last = std::prev(rows.end())->first;
  // A glyph a row, in the column before the unsaved bar: a bookmark (the most pressing of a
  // code unit's), else a speech bubble where it has a comment.
  const int s = static_cast<int>(std::round(mark_height_ * 0.72));
  const double column = (indicators_ != nullptr && indicators_->use_margin() ? markers_ * 2.6 / 3.6 : markers_) - 3;
  const double left = std::round((column - s) / 2);
  const auto rank = [](const std::string& type) {
    return type == "Error" ? 0 : type == "Warning" ? 1 : type == "Note" ? 2 : type == "Analysis" ? 4 : 3;
  };
  std::map<Address, const listing::ListingModel::Mark*> booked;
  const std::vector<listing::ListingModel::Mark> marks = model_.marks(first, last);
  for (const listing::ListingModel::Mark& m : marks) {
    const auto start = model_.containing(m.address);
    if (!start || !rows.contains(*start)) continue;
    const auto [it, fresh] = booked.try_emplace(*start, &m);
    if (!fresh && rank(m.type) < rank(it->second->type)) it->second = &m;
  }
  const qreal dpr = devicePixelRatioF();
  for (const auto& [a, m] : booked) {
    p.drawPixmap(QPointF(left, std::round(rows.at(a) - s / 2.0)), bookmark_icon(m->type).pixmap(QSize(s, s), dpr));
  }
  const QPixmap bubble = icon("message-square", "ui.secondary_text").pixmap(QSize(s, s), dpr);
  for (const auto& [a, y] : rows) {
    if (booked.contains(a)) continue;
    for (int kind = 0; kind <= 4; ++kind) {
      if (const auto c = model_.comment_at(a, kind); c && !c->empty()) {
        p.drawPixmap(QPointF(left, std::round(y - s / 2.0)), bubble);
        break;
      }
    }
  }
  p.save();
  p.setRenderHint(QPainter::Antialiasing, true);
  // Names with an indicator, beside the bookmarks, for those who ask for it.
  if (indicators_ != nullptr && indicators_->use_margin()) {
    p.setFont(font_);
    for (const auto& [a, y] : rows) {
      const Indicator* mark = indicators_->of(laid(a).mark);
      if (mark == nullptr || !mark->margin || mark->symbol.isEmpty()) continue;
      p.setPen(mark->color);
      const double from = markers_ * 2.6 / 3.6 - 3;  // after the marks' glyphs
      p.drawText(QRectF(from, y - line_height_ / 2, markers_ - 3 - from, line_height_), Qt::AlignCenter, mark->symbol);
    }
  }
  // What isn't saved: a bar down the margin's edge.
  const auto& unsaved = model_.unsaved();
  if (!unsaved.empty()) {
    p.setPen(Qt::NoPen);
    p.setBrush(themes->color("listing.unsaved"));
    for (auto [a, y] : rows) {
      const auto next = unsaved.lower_bound(a);
      if (next == unsaved.end()) continue;
      const auto end = model_.unit_end(a);
      if (next->first > end) continue;
      p.drawRect(QRectF(markers_ - 3, y - line_height_ / 2, 3, line_height_));
    }
  }
  // Mark and Select's mark: a notch at its code unit, pointing in.
  if (mark_.valid()) {
    const Address unit = model_.containing(mark_).value_or(mark_);
    if (const auto it = rows.find(unit); it != rows.end()) {
      const double y = it->second, half = std::max(3.0, mark_height_ / 4);
      p.setPen(Qt::NoPen);
      p.setBrush(themes->color("ui.accent"));
      const QPointF notch[] = {{markers_ - 1, y}, {markers_ - 1 - half * 1.5, y - half}, {markers_ - 1 - half * 1.5, y + half}};
      p.drawPolygon(notch, 3);
    }
  }
  p.restore();
}

namespace {

/// The overview bar's name and color for what a stretch holds.
std::pair<QString, std::string_view> overview_look(listing::ListingModel::AddressType type) {
  using T = listing::ListingModel::AddressType;
  switch (type) {
    case T::Function: return {QObject::tr("Function"), "listing.overview_function"};
    case T::Instruction: return {QObject::tr("Instructions"), "listing.overview_instruction"};
    case T::Data: return {QObject::tr("Data"), "listing.overview_data"};
    case T::Uninitialized: return {QObject::tr("Uninitialized"), "listing.overview_uninitialized"};
    case T::External: return {QObject::tr("External"), "listing.overview_external"};
    case T::Undefined: break;
  }
  return {QObject::tr("Undefined bytes"), "listing.overview_undefined"};
}

/// A run's color on the bar: half strength, so that the marks over it stand out.
QColor overview_run(const ThemeManager& themes, listing::ListingModel::AddressType type) {
  return blend(themes.color(overview_look(type).second), themes.color("code.background"), 0.5);
}

/// The frame round what's in view.
QColor overview_frame(const ThemeManager& themes) {
  QColor c = themes.color("code.cursor");
  c.setAlphaF(c.alphaF() * 0.6);
  return c;
}

}  // namespace

void ListingView::paint_overview(QPainter& p, std::optional<Address> last) {
  auto* themes = ThemeManager::instance();
  const int h = viewport()->height();
  if (themes == nullptr || h <= 0) return;
  if (overview_height_ != h) {
    overview_.clear();
    for (const auto t : model_.overview(h)) overview_.push_back(static_cast<std::uint8_t>(t));
    overview_height_ = h;
    // The bookmarks, but analysis's own: those say what it did, not where to look.
    overview_bookmarks_.clear();
    const std::uint64_t n = model_.index_size();
    const auto lowest = n != 0 ? model_.address_at(0) : std::nullopt;
    const auto highest = n != 0 ? model_.address_at(n - 1) : std::nullopt;
    if (lowest && highest) {
      for (listing::ListingModel::Mark& m : model_.marks(*lowest, *highest)) {
        if (m.type == "Analysis") continue;
        if (const auto index = model_.index_of(m.address)) {
          overview_bookmarks_.emplace_back(static_cast<int>(static_cast<double>(*index) / static_cast<double>(n) * h), std::move(m));
        }
      }
    }
  }
  const double w = overview_width();
  const double x = viewport()->width() - w;
  const QColor page = themes->color("code.background");
  p.fillRect(QRectF(x - 1, 0, w + 1, h), page);
  // What each stretch holds, at half strength: rounded runs down the bar's middle.
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  const double pill = std::max(3.0, std::round((w - 3) * 0.6));
  const double pill_x = x + 2 + std::floor((w - 3 - pill) / 2);
  for (int y = 0; y < static_cast<int>(overview_.size());) {
    int run = y;
    while (run < static_cast<int>(overview_.size()) && overview_[static_cast<std::size_t>(run)] == overview_[static_cast<std::size_t>(y)]) ++run;
    const double gap = run - y > 3 && run < static_cast<int>(overview_.size()) ? 1 : 0;
    const QRectF box(pill_x, y, pill, run - y - gap);
    const double radius = std::min(pill / 2, box.height() / 2);
    p.setBrush(overview_run(*themes, static_cast<listing::ListingModel::AddressType>(overview_[static_cast<std::size_t>(y)])));
    p.drawRoundedRect(box, radius, radius);
    y = run;
  }
  p.restore();
  // The overlays, the topmost over the rest, down the bar's middle.
  overview_marks_.clear();
  if (overlays_ != nullptr && store_.get(keys::overlays_overview)) {
    overview_marks_ = overlays_->overview(model_, h);
    const double strip = std::max(2.0, std::round((w - 3) / 3));
    const double strip_x = x + 2 + std::floor((w - 3 - strip) / 2);
    for (int y = 0; y < static_cast<int>(overview_marks_.size());) {
      int run = y;
      while (run < static_cast<int>(overview_marks_.size()) && overview_marks_[static_cast<std::size_t>(run)] == overview_marks_[static_cast<std::size_t>(y)]) ++run;
      if (const auto& c = overview_marks_[static_cast<std::size_t>(y)]) p.fillRect(QRectF(strip_x, y, strip, run - y), *c);
      y = run;
    }
  }
  // The selection, down the bar's left half.
  for (const auto& [from, to] : selection_marks_) {
    const double y0 = from * h;
    p.fillRect(QRectF(x + 2, y0, (w - 3) / 2, std::max(to * h - y0, 1.0)), themes->color("code.selection"));
  }
  const std::uint64_t size = model_.index_size();
  // Names with an indicator, across the bar.
  if (size != 0 && indicators_ != nullptr) {
    for (const program::Symbol* s : model_.symbols().marked_symbols()) {
      const Indicator* mark = indicators_->of(model_.symbols().provenance(*s));
      if (mark == nullptr || !mark->overview || !s->address.valid()) continue;
      if (const auto index = model_.index_of(s->address)) {
        p.fillRect(QRectF(x + 2, static_cast<double>(*index) / static_cast<double>(size) * h, w - 3, 2), mark->color);
      }
    }
  }
  // The bookmarks, across the bar in their margin colors.
  for (const auto& [y, m] : overview_bookmarks_) p.fillRect(QRectF(x + 1, y, w - 2, 2), themes->color(bookmark_token(m.type)));
  // What isn't saved, down the bar's right half: a mark two pixels high at each change.
  if (size != 0 && !model_.unsaved().empty()) {
    const std::array<std::uint64_t, 3> key{static_cast<std::uint64_t>(h), size, model_.unsaved_generation() + 1};
    if (key != unsaved_key_) {
      unsaved_key_ = key;
      unsaved_rows_.assign(static_cast<std::size_t>(h), 0);
      for (const auto& [a, count] : model_.unsaved()) {
        const auto index = model_.index_of(a);
        if (!index) continue;
        const int y = static_cast<int>(static_cast<double>(*index) / static_cast<double>(size) * h);
        for (int r = std::max(y, 0); r < std::min(y + 2, h); ++r) unsaved_rows_[static_cast<std::size_t>(r)] = 1;
      }
    }
    const QColor color = themes->color("listing.unsaved");
    for (int y = 0; y < h;) {
      if (unsaved_rows_[static_cast<std::size_t>(y)] == 0) {
        ++y;
        continue;
      }
      int run = y;
      while (run < h && unsaved_rows_[static_cast<std::size_t>(run)] != 0) ++run;
      p.fillRect(QRectF(x + 2 + (w - 3) / 2, y, (w - 3) / 2, run - y), color);
      y = run;
    }
  }
  // Where the view is.
  if (size == 0 || !top_.valid()) return;
  const auto first = model_.index_of(top_);
  const auto end = last ? model_.index_of(*last) : first;
  if (!first || !end) return;
  const double y0 = static_cast<double>(*first) / static_cast<double>(size) * h;
  const double y1 = std::max(y0 + w - 1, static_cast<double>(*end) / static_cast<double>(size) * h);  // a box, at least
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(QPen(overview_frame(*themes), 1));
  p.setBrush(Qt::NoBrush);
  p.drawRoundedRect(QRectF(x + 0.5, y0 + 0.5, w - 1, y1 - y0 - 1), 2.5, 2.5);
  p.restore();
}

QString ListingView::overview_kind(int y) const {
  if (y < 0 || y >= static_cast<int>(overview_.size())) return {};
  return overview_look(static_cast<listing::ListingModel::AddressType>(overview_[static_cast<std::size_t>(y)])).first;
}

std::vector<ListingView::OverviewKey> ListingView::overview_legend() const {
  std::vector<OverviewKey> out;
  const ThemeManager* themes = ThemeManager::instance();
  if (themes == nullptr) return out;
  using T = listing::ListingModel::AddressType;
  for (const T type : {T::Function, T::Instruction, T::Data, T::Undefined, T::Uninitialized, T::External}) out.push_back({overview_look(type).first, overview_run(*themes, type), OverviewKey::Shape::Run});
  const auto mark = [&](const QString& name, const QColor& color) { out.push_back({name, color, OverviewKey::Shape::Mark}); };
  mark(tr("Bookmark"), themes->color(bookmark_token("Note")));
  mark(tr("Warning"), themes->color(bookmark_token("Warning")));
  mark(tr("Error"), themes->color(bookmark_token("Error")));
  for (const program::Provenance state : {program::Provenance::Guess, program::Provenance::AiUnreviewed, program::Provenance::AiReviewed}) {
    if (const Indicator* i = indicators_ != nullptr ? indicators_->of(state) : nullptr; i != nullptr && i->overview) mark(Indicators::label(state), i->color);
  }
  mark(tr("Unsaved change"), themes->color("listing.unsaved"));
  mark(tr("Selection"), themes->color("code.selection"));
  out.push_back({tr("Where you are"), overview_frame(*themes), OverviewKey::Shape::Frame});
  return out;
}

void ListingView::paint_arrows(QPainter& p, const std::map<Address, double>& rows) {
  if (rows.empty()) return;
  auto* themes = ThemeManager::instance();
  if (themes == nullptr) return;
  struct Arrow {
    double y0, y1;  // from, to (off-screen ends past the edges)
    bool conditional, active;
    bool out = false;  // from the cursor
    int column = 0;
  };
  const double top = -line_height_, bottom = viewport()->height() + line_height_;
  const Address first = rows.begin()->first, last = std::prev(rows.end())->first;
  const auto y_of = [&](Address a) -> double {
    if (auto it = rows.find(a); it != rows.end()) return it->second;
    if (auto start = model_.containing(a)) {
      if (auto it = rows.find(*start); it != rows.end()) return it->second;
    }
    return a < first ? top : bottom;
  };
  std::vector<Arrow> arrows;
  for (const listing::ListingModel::Flow& f : model_.flows(first, last)) {
    Arrow a{y_of(f.from), y_of(f.to), f.conditional, false};
    if ((a.y0 == top && a.y1 == top) || (a.y0 == bottom && a.y1 == bottom)) continue;
    a.out = f.from == cursor_.address;
    a.active = a.out || model_.containing(f.to) == std::optional<Address>(cursor_.address);
    arrows.push_back(a);
  }
  // Shorter arrows nearer the code; each column holds arrows that don't overlap.
  std::ranges::sort(arrows, {}, [](const Arrow& a) { return std::abs(a.y1 - a.y0); });
  std::vector<std::vector<std::pair<double, double>>> columns;
  for (Arrow& a : arrows) {
    const double lo = std::min(a.y0, a.y1) - 2, hi = std::max(a.y0, a.y1) + 2;
    std::size_t col = 0;
    for (; col < columns.size(); ++col) {
      const bool clash = std::ranges::any_of(columns[col], [&](const auto& span) { return lo <= span.second && span.first <= hi; });
      if (!clash) break;
    }
    if (col == columns.size()) columns.emplace_back();
    columns[col].emplace_back(lo, hi);
    a.column = static_cast<int>(col);
  }
  // The columns as far apart as there's room for them all, down to three pixels.
  constexpr double kNarrowest = 3;
  const double right = markers_ + arrows_ - 2, room = std::max(0.0, right - 6 - (markers_ + 2));
  double step = std::max(kNarrowest, std::round(margin_ * 0.6));
  if (const auto gaps = static_cast<double>(columns.size()) - 1; gaps * step > room) step = std::max(kNarrowest, std::floor(room / gaps * devicePixelRatioF()) / devicePixelRatioF());
  const int fit = 1 + static_cast<int>(room / step + 1e-6);
  // The cursor's arrows are drawn whole, in the outermost columns if they'd be past them: the one
  // out of it, and before that those into it, which end together.
  for (Arrow& a : arrows) {
    if (a.active && a.column >= fit) a.column = std::max(0, fit - (a.out ? 1 : 2));
  }
  // What has no column of its own is only its ends.
  const auto stub = [&](const Arrow& a) {
    if (a.active) return false;
    return a.column >= fit || std::ranges::any_of(arrows, [&](const Arrow& o) {
      return o.active && o.column == a.column && std::min(o.y0, o.y1) - 2 <= std::max(a.y0, a.y1) + 2 && std::min(a.y0, a.y1) - 2 <= std::max(o.y0, o.y1) + 2;
    });
  };
  p.save();
  p.setRenderHint(QPainter::Antialiasing, true);
  // Active arrows paint last, over the rest.
  std::ranges::stable_sort(arrows, {}, &Arrow::active);
  arrow_columns_ = {static_cast<int>(columns.size()), 0};
  for (const Arrow& a : arrows) {
    const double x = right - 6 - a.column * step;
    const bool ends_only = stub(a);
    if (ends_only) ++arrow_columns_.second;
    QPen pen(themes->color(a.active ? "listing.flow_arrow_active" : "listing.flow_arrow"), a.active ? 1.6 : 1.0);
    if (a.conditional && !ends_only) pen.setStyle(Qt::DashLine);
    p.setPen(pen);
    QPainterPath path;
    path.moveTo(right, a.y0);
    if (ends_only) {
      path.lineTo(right - 4, a.y0);  // short of the first column, joined to nothing
    } else {
      path.lineTo(x, a.y0);
      path.lineTo(x, a.y1);
      path.lineTo(right - 4, a.y1);
    }
    p.drawPath(path);
    if (a.y1 > top && a.y1 < bottom) {
      // The arrowhead, at the target.
      QPainterPath head;
      head.moveTo(right, a.y1);
      head.lineTo(right - 5, a.y1 - 3.5);
      head.lineTo(right - 5, a.y1 + 3.5);
      head.closeSubpath();
      p.fillPath(head, pen.color());
    }
  }
  p.restore();
}

}  // namespace geryon::ui
