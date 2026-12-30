#include "geryon/ui/compare_tab.hh"

#include <QAction>
#include <QFontMetricsF>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QPainter>
#include <QPlainTextEdit>
#include <QScrollBar>
#include <QSplitter>
#include <QStackedWidget>
#include <QStyledItemDelegate>
#include <QSyntaxHighlighter>
#include <QTabBar>
#include <QTableWidget>
#include <QTextBlock>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <array>
#include <iterator>
#include <map>

#include "compare/compare_parts.hh"
#include "decompiler/code_export.hh"
#include "live_fonts.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/graph/layout.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/bar_fit.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

/// A theme token's color, or none (no highlight) without a theme.
QColor themed(std::string_view token) {
  const ThemeManager* tm = ThemeManager::instance();
  return tm != nullptr && !token.empty() ? tm->color(token) : QColor();
}

QString address_text(program::Address a) { return QString::fromStdString(program::ghidra_address_string(a)); }

QString name_of(const ProgramDocument& d, program::Address entry) {
  listing::ListingModel& m = d.listing();
  const program::Function* f = m.function_at(entry);
  if (f != nullptr && f->symbol != nullptr) return QString::fromStdString(m.symbols().name(*f->symbol));
  return address_text(entry);
}

/// The color of an instruction one side has alone, or both have but not alike.
std::string_view fill_token_of(compare::DiffRow::Status status) {
  switch (status) {
    case compare::DiffRow::Status::Same: break;
    case compare::DiffRow::Status::Changed: return "compare.changed";
    case compare::DiffRow::Status::OnlyA: return "compare.only_a";
    case compare::DiffRow::Status::OnlyB: return "compare.only_b";
  }
  return {};
}

/// A line of a block in the Graph view: its code, and the color it's on where the sides differ.
struct GraphLine {
  std::vector<CodeRun> runs;
  std::string_view fill = {};
};

/// The Graph view's vertices: a block's lines in the listing's colors, or a fold's two.
class DiffGraphContent : public GraphContent {
 public:
  DiffGraphContent(std::vector<std::vector<GraphLine>> lines, std::vector<QString> names, QFont font, double line_height)
      : lines_(std::move(lines)), names_(std::move(names)), font_(std::move(font)), line_height_(line_height) {
    const QFontMetricsF m(font_);
    char_width_ = m.horizontalAdvance(QLatin1Char('M'));
    ascent_ = code_baseline(m, line_height_);
  }
  void paint_rows(QPainter& p, graph::Vertex v, const QRectF& rect) override {
    if (v >= lines_.size()) return;
    // A block that differs in some of its lines is on the color of a change, to be told from afar:
    // the lines both sides have alike are on the card's own again.
    const bool differs = std::ranges::any_of(lines_[v], [](const GraphLine& line) { return !line.fill.empty(); });
    double top = rect.top() + padding();
    for (const GraphLine& line : lines_[v]) {
      if (top > rect.bottom()) break;
      const QColor fill = themed(line.fill);
      const QColor under = fill.isValid() ? fill : differs ? themed("graph.vertex") : QColor();
      if (under.isValid()) p.fillRect(QRectF(rect.left(), top, rect.width(), line_height_), under);
      paint_runs(p, QPointF(rect.left() + padding(), top + ascent_), rect.width() - padding(), line.runs, font_, fill.isValid());
      top += line_height_;
    }
  }
  [[nodiscard]] std::vector<float> row_lengths(graph::Vertex v) override {
    std::vector<float> out;
    if (v >= lines_.size()) return out;
    const qsizetype most = std::max<qsizetype>(1, widest(v));
    for (const GraphLine& line : lines_[v]) out.push_back(static_cast<float>(text_of(line.runs).size()) / static_cast<float>(most));
    return out;
  }
  [[nodiscard]] double line_height() const override { return line_height_; }
  [[nodiscard]] double letter_height() const override { return std::ceil(QFontMetricsF(font_).height()); }
  [[nodiscard]] QString name(graph::Vertex v) override { return v < names_.size() ? names_[v] : QString(); }
  [[nodiscard]] QString text(graph::Vertex v) override {
    QStringList out;
    if (v < lines_.size()) {
      for (const GraphLine& line : lines_[v]) out << text_of(line.runs);
    }
    return out.join(QLatin1Char('\n'));
  }
  /// A vertex's size for its lines.
  [[nodiscard]] graph::Size size(graph::Vertex v) const {
    return {static_cast<double>(widest(v)) * char_width_ + 2 * padding(), static_cast<double>(std::max<std::size_t>(1, lines_[v].size())) * line_height_ + 2 * padding()};
  }

 private:
  [[nodiscard]] qsizetype widest(graph::Vertex v) const {
    qsizetype most = 0;
    for (const GraphLine& line : lines_[v]) most = std::max(most, text_of(line.runs).size());
    return most;
  }

  std::vector<std::vector<GraphLine>> lines_;
  std::vector<QString> names_;
  QFont font_;
  double line_height_ = 16, char_width_ = 8, ascent_ = 12;
};

}  // namespace

/// Draws the Listing view's rows as the listing does: the address, what the instruction does in a
/// column of its own, then what it does it to. The half of a side that differs is on its color,
/// edge to edge, so rows that differ alike read as one block.
class SideRows final : public QStyledItemDelegate {
 public:
  using Line = std::function<const CodeLine*(int row, int side)>;
  using Fill = std::function<std::string_view(int row)>;
  SideRows(QObject* parent, Line line, Fill fill) : QStyledItemDelegate(parent), line_(std::move(line)), fill_(std::move(fill)) {}

  /// How many characters the column of what the instructions do takes.
  void set_mnemonic_chars(int n) { mnemonic_chars_ = n; }

  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    const QRect& r = option.rect;
    const CodeLine* line = line_(index.row(), index.column() / 2);
    const std::string_view token = line != nullptr ? fill_(index.row()) : std::string_view();
    const bool selected = (option.state & QStyle::State_Selected) != 0;
    QColor fill = themed(token);
    if (selected) fill = fill.isValid() ? blend(themed("ui.text"), fill, 0.08) : themed("ui.highlight");
    if (fill.isValid()) p->fillRect(r, fill);
    if (selected && index.column() == 0) p->fillRect(QRect(r.left(), r.top(), metrics::tight, r.height()), themed("ui.accent"));
    if (line == nullptr) return;
    p->save();
    const QFontMetrics fm(option.font);
    const int one = fm.horizontalAdvance(QLatin1Char('M'));
    const double base = r.top() + (r.height() - fm.height()) / 2.0 + fm.ascent();
    const bool on_color = fill.isValid();
    if (index.column() % 2 == 0) {
      const double left = r.left() + space(Space::S);
      paint_runs(*p, {left, base}, r.right() + 1 - left, {{line->address, "listing.address"}}, option.font, on_color);
    } else {
      const double room = r.width() - space(Space::XS);
      paint_runs(*p, QPointF(r.left(), base), room, line->mnemonic, option.font, on_color);
      const double past = std::max(mnemonic_chars_, static_cast<int>(text_of(line->mnemonic).size())) * one + one;
      if (past < room) paint_runs(*p, QPointF(r.left() + past, base), room - past, line->operands, option.font, on_color);
    }
    p->restore();
  }

 private:
  Line line_;
  Fill fill_;
  int mnemonic_chars_ = 0;
};

/// Colors a side's C by its tokens, as the C view does.
class PaneHighlighter final : public QSyntaxHighlighter {
 public:
  explicit PaneHighlighter(QTextDocument* document) : QSyntaxHighlighter(document) {
    if (ThemeManager* tm = ThemeManager::instance()) connect(tm, &ThemeManager::changed, this, &QSyntaxHighlighter::rehighlight);
  }
  /// The function whose lines are the document's; none for a message.
  void set_function(std::shared_ptr<const decomp::DecodedFunction> function) { function_ = std::move(function); }

 protected:
  void highlightBlock(const QString& /*text*/) override {
    const auto n = static_cast<std::size_t>(currentBlock().blockNumber());
    const ThemeManager* tm = ThemeManager::instance();
    if (function_ == nullptr || n >= function_->lines.size() || tm == nullptr) return;
    int at = 0;
    for (const CodeRun& run : runs_of(function_->lines[n])) {
      const int length = static_cast<int>(run.text.size());
      const Theme::Style style = tm->active().style(run.token);
      QTextCharFormat format;
      format.setForeground(tm->color(run.token));
      if (style.bold) format.setFontWeight(QFont::Bold);  // lint:allow(raw-size): a syntax style's weight, from the theme
      if (style.italic) format.setFontItalic(true);
      setFormat(at, length, format);
      at += length;
    }
  }

 private:
  std::shared_ptr<const decomp::DecodedFunction> function_;
};

CompareTab::CompareTab(settings::Store& store, const QFont& code_font, QWidget* parent) : EditorTab(parent), store_(store), font_(code_font) {
  auto* bar = new QWidget(this);
  bar->setObjectName(QStringLiteral("CompareBar"));
  tools_ = new QHBoxLayout(bar);
  set_bar_metrics(tools_);
  views_ = new QTabBar(bar);
  views_->addTab(tr("Listing"));
  views_->addTab(tr("C"));
  views_->addTab(tr("Graph"));
  views_->setDrawBase(false);
  views_->setUsesScrollButtons(false);
  views_->setExpanding(false);
  // Every view in sight, however narrow the tab: a bar's width is taken from its buttons.
  views_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
  connect(views_, &QTabBar::currentChanged, this, [this](int i) { show_view(static_cast<View>(i)); });
  previous_ = bar_button("arrow-up", tr("Previous change"), bar);
  connect(previous_, &QToolButton::clicked, this, [this] {
    if (previous_->defaultAction() == nullptr) next_change(false);
  });
  next_ = bar_button("arrow-down", tr("Next change"), bar);
  connect(next_, &QToolButton::clicked, this, [this] {
    if (next_->defaultAction() == nullptr) next_change(true);
  });
  for (const QToolButton* b : {previous_, next_}) {
    // The commands act in the tab the focus is in: this one, or the one that shows it.
    connect(b, &QToolButton::pressed, this, [this] {
      const QWidget* tab = this;
      for (const QWidget* w = parentWidget(); w != nullptr; w = w->parentWidget()) {
        if (qobject_cast<const EditorTab*>(w) != nullptr) tab = w;
      }
      if (const QWidget* focus = window()->focusWidget(); focus == nullptr || !tab->isAncestorOf(focus)) setFocus();
    });
  }
  const auto button = [bar](std::string_view glyph, const QString& text, const QString& tip) {
    QToolButton* b = bar_button(glyph, tip, bar);
    b->setText(text);
    b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    return b;
  };
  side_by_side_ = button("columns-2", tr("Side by side"), tr("Each function's blocks in a graph of its own, matched ones at the same places"));
  side_by_side_->setCheckable(true);
  side_by_side_->setChecked(store_.get(keys::compare_graph_mode) == "side_by_side");
  connect(side_by_side_, &QToolButton::toggled, this, &CompareTab::set_side_by_side);
  fold_ = button("fold-vertical", tr("Fold all"), tr("Fold every region of identical blocks again"));
  connect(fold_, &QToolButton::clicked, this, &CompareTab::fold_all);

  auto* opts = button("sliders-horizontal", tr("Options"), tr("What two instructions may differ in and still count as the same"));
  opts->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(opts);
  const auto toggle = [&](const QString& text, const settings::Key<bool>& key) {
    QAction* a = menu->addAction(text);
    a->setCheckable(true);
    a->setChecked(store_.get(key));
    connect(a, &QAction::toggled, this, [this, name = std::string(key.name)](bool on) {
      (void)store_.set(name, settings::Value(on), settings::Scope::User);
      refresh(true);
    });
  };
  toggle(tr("Ignore Bytes"), keys::compare_ignore_bytes);
  toggle(tr("Ignore Constants and Addresses"), keys::compare_ignore_constants);
  toggle(tr("Ignore Registers of the Same Width"), keys::compare_ignore_registers);
  opts->setMenu(menu);

  auto* apply_button = button("import", tr("Apply"), tr("Take a function's name, signature, comments, labels, tags or variables from one side into the other"));
  apply_button->setObjectName(QStringLiteral("CompareApply"));
  apply_button->setPopupMode(QToolButton::InstantPopup);
  apply_menu_ = new ItemMenu(apply_button);
  connect(apply_menu_, &QMenu::aboutToShow, this, &CompareTab::fill_apply_menu);
  apply_button->setMenu(apply_menu_);
  swap_ = button("arrow-left-right", tr("Swap"), tr("A and B change places"));
  connect(swap_, &QToolButton::clicked, this, &CompareTab::swap);
  counts_ = new DiffCounts(bar);
  for (QWidget* w : std::initializer_list<QWidget*>{views_, previous_, next_, side_by_side_, fold_, opts, apply_button, swap_}) tools_->addWidget(w);
  tools_->addWidget(counts_, 1);
  fit_ = new BarFit(bar, tools_);
  for (QToolButton* b : {apply_button, opts, side_by_side_, swap_, fold_}) fit_->add(b);

  heads_ = new SideHeads(this);

  table_ = new QTableWidget(this);
  table_->setObjectName(QStringLiteral("CompareRows"));
  table_->setColumnCount(4);
  table_->horizontalHeader()->hide();
  table_->verticalHeader()->hide();
  table_->setFont(font_);
  table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  table_->setSelectionBehavior(QAbstractItemView::SelectRows);
  table_->setSelectionMode(QAbstractItemView::ContiguousSelection);
  table_->setShowGrid(false);
  table_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  table_->verticalHeader()->setMinimumSectionSize(1);
  table_->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
  table_->verticalHeader()->setDefaultSectionSize(static_cast<int>(code_line_height(store_, QFontMetricsF(font_))) + metrics::tight);
  table_->horizontalHeader()->setMinimumSectionSize(1);
  for (const int column : {0, 2}) table_->horizontalHeader()->setSectionResizeMode(column, QHeaderView::Fixed);
  for (const int column : {1, 3}) table_->horizontalHeader()->setSectionResizeMode(column, QHeaderView::Stretch);
  rows_ = new SideRows(
      table_, [this](int row, int side) { return row_line(row, side); }, [this](int row) { return fill_token_of(diff_->rows[static_cast<std::size_t>(row)].status); });
  table_->setItemDelegate(rows_);
  connect(table_, &QTableWidget::cellDoubleClicked, this, &CompareTab::row_activated);

  auto* c_split = new QSplitter(Qt::Horizontal, this);
  for (int side = 0; side < 2; ++side) {
    code_[side] = new QPlainTextEdit(c_split);
    code_[side]->setObjectName(QStringLiteral("CompareCode"));
    code_[side]->setReadOnly(true);
    code_[side]->setFont(font_);
    code_[side]->setLineWrapMode(QPlainTextEdit::NoWrap);
    code_[side]->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    colors_[side] = new PaneHighlighter(code_[side]->document());
    connect(code_[side], &QPlainTextEdit::cursorPositionChanged, this, [this, side] { c_clicked(side); });
    code_[side]->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(code_[side], &QPlainTextEdit::customContextMenuRequested, this, [this, side](const QPoint& at) { token_menu(side, at); });
  }

  // The Graph view: one union graph, or each side's blocks at its places.
  graph_stack_ = new QStackedWidget(this);
  graph_views_[0] = new GraphView(store_, graph_stack_);
  auto* panes = new QSplitter(Qt::Horizontal, graph_stack_);
  graph_views_[1] = new GraphView(store_, panes);
  graph_views_[2] = new GraphView(store_, panes);
  graph_views_[1]->set_satellite_allowed(false);  // half the width each: the overview would cover the blocks
  graph_views_[2]->set_satellite_allowed(false);
  graph_stack_->addWidget(graph_views_[0]);
  graph_stack_->addWidget(panes);
  graph_stack_->setCurrentIndex(side_by_side_->isChecked() ? 1 : 0);
  for (int pane = 0; pane < 3; ++pane) {
    GraphView* view = graph_views_[static_cast<std::size_t>(pane)];
    connect(view, &GraphView::vertex_activated, this, [this, pane](graph::Vertex v) { graph_activated(pane, v); });
    connect(view, &GraphView::context_menu_requested, this, [this](graph::Vertex v, QPoint global) { graph_menu(v, global); });
  }
  // Side by side, the panes move together: the same blocks are at the same places.
  for (int pane = 1; pane < 3; ++pane) {
    GraphView* view = graph_views_[static_cast<std::size_t>(pane)];
    GraphView* other = graph_views_[static_cast<std::size_t>(3 - pane)];
    connect(view, &GraphView::view_changed, this, [this, view, other] {
      if (syncing_) return;
      syncing_ = true;
      other->set_zoom(view->zoom());
      other->set_origin(view->origin());
      syncing_ = false;
    });
    connect(view, &GraphView::focus_changed, this, [this, other](graph::Vertex v) {
      if (syncing_) return;
      syncing_ = true;
      other->set_focused(v, false);
      syncing_ = false;
    });
  }

  stack_ = new QStackedWidget(this);
  stack_->addWidget(table_);
  stack_->addWidget(c_split);
  stack_->addWidget(graph_stack_);
  heads_->set_split([this] { return split_at(); }, {table_->viewport(), code_[1], graph_views_[2]});
  // The rows' columns take their widths after the table has its own.
  connect(table_->horizontalHeader(), &QHeaderView::sectionResized, heads_, &SideHeads::place);
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  layout->addWidget(bar);
  layout->addWidget(heads_);
  layout->addWidget(stack_, 1);
  if (ThemeManager* tm = ThemeManager::instance()) {
    connect(tm, &ThemeManager::changed, this, [this] {
      decorate_c();
      if (graph_) draw_graph();
    });
  }
  const std::string view = store_.get(keys::compare_view);
  show_view(view == "c" ? View::C : view == "graph" ? View::Graph : View::Listing);
}

CompareTab::~CompareTab() = default;

QString CompareTab::title() const {
  const auto& a = sides_[0];
  const auto& b = sides_[1];
  if (a.document == nullptr || b.document == nullptr) return tr("Compare");
  return tr("%1 ⇄ %2").arg(name_of(*a.document, a.entry), name_of(*b.document, b.entry));
}

QString CompareTab::tip() const {
  QStringList parts;
  for (const SideState& s : sides_) {
    if (s.document != nullptr) parts << s.document->path() + QStringLiteral(" · ") + name_of(*s.document, s.entry);
  }
  return parts.join(QStringLiteral("\n"));
}

void CompareTab::take_side(int side, std::shared_ptr<ProgramDocument> document, program::Address entry) {
  SideState& s = sides_[static_cast<std::size_t>(side)];
  s = {};
  s.document = std::move(document);
  s.entry = entry;
}

void CompareTab::watch() {
  for (const QMetaObject::Connection& c : watched_) disconnect(c);
  watched_.clear();
  for (const std::set<const ProgramDocument*> documents{sides_[0].document.get(), sides_[1].document.get()}; const ProgramDocument* d : documents) {
    if (d == nullptr) continue;
    watched_.push_back(connect(d, &ProgramDocument::edited, this, [this] { refresh(true); }));
    watched_.push_back(connect(d, &ProgramDocument::decompiler_changed, this, [this] { refresh(true); }));
  }
}

void CompareTab::set_side(int side, std::shared_ptr<ProgramDocument> document, program::Address entry) {
  take_side(side, std::move(document), entry);
  watch();
  refresh();
  Q_EMIT title_changed();
}

void CompareTab::set_sides(std::shared_ptr<ProgramDocument> a, program::Address fa, std::shared_ptr<ProgramDocument> b, program::Address fb) {
  take_side(0, std::move(a), fa);
  take_side(1, std::move(b), fb);
  watch();
  refresh();
  Q_EMIT title_changed();
}

compare::DiffOptions CompareTab::options() const {
  compare::DiffOptions o;
  o.ignore_bytes = store_.get(keys::compare_ignore_bytes);
  o.ignore_constants = store_.get(keys::compare_ignore_constants);
  o.ignore_registers = store_.get(keys::compare_ignore_registers);
  return o;
}

void CompareTab::refresh(bool keep_place) {
  diff_.reset();
  row_lines_.clear();
  for (int side = 0; side < 2; ++side) {
    const SideState& s = sides_[static_cast<std::size_t>(side)];
    lines_[static_cast<std::size_t>(side)] = s.document != nullptr && s.document->loaded() ? std::make_unique<CodeLines>(s.document->listing()) : nullptr;
    if (s.document != nullptr) {
      heads_->set_name(side, s.document->path(), name_of(*s.document, s.entry) + QStringLiteral(" · ") + address_text(s.entry));
    } else {
      heads_->set_name(side, tr("nothing yet"));
    }
  }
  const SideState& a = sides_[0];
  const SideState& b = sides_[1];
  if (a.document != nullptr && b.document != nullptr && a.document->loaded() && b.document->loaded()) {
    const program::Function* fa = a.document->listing().function_at(a.entry);
    const program::Function* fb = b.document->listing().function_at(b.entry);
    if (fa != nullptr && fb != nullptr) {
      auto d = compare::diff_functions({&a.document->listing(), fa}, {&b.document->listing(), fb}, options());
      if (d) diff_ = std::move(*d);
    }
  }
  // The rows are made again; where the table was stays.
  const int row = keep_place ? table_->currentRow() : -1, top = keep_place ? table_->verticalScrollBar()->value() : 0;
  fill_listing();
  if (row >= 0 && row < table_->rowCount()) table_->setCurrentCell(row, 1);
  table_->verticalScrollBar()->setValue(top);
  graph_.reset();
  if (!keep_place) open_folds_.clear();
  if (view() == View::Graph) build_graph(keep_place);
  decompile(keep_place);
}

QString CompareTab::summary() const {
  if (!diff_) return tr("Nothing to compare");
  return tr("%1% similar · %2 same · %3 changed · %4 only in A · %5 only in B")
      .arg(static_cast<int>(diff_->similarity() * 100 + 0.5))
      .arg(diff_->same)
      .arg(diff_->changed)
      .arg(diff_->only_a)
      .arg(diff_->only_b);
}

void CompareTab::show_counts() {
  using Part = DiffCounts::Part;
  if (view() == View::Listing) {
    if (!diff_) return counts_->set({Part{tr("Nothing to compare")}});
    const int percent = static_cast<int>(diff_->similarity() * 100 + 0.5);
    return counts_->set({Part{tr("%1% similar").arg(percent)}, Part{tr("%1 same").arg(diff_->same)}, changed_part(diff_->changed), only_a_part(diff_->only_a), only_b_part(diff_->only_b)});
  }
  if (view() == View::Graph) {
    if (!graph_) return counts_->set({Part{graph_error_.isEmpty() ? tr("Nothing to compare") : graph_error_}});
    return counts_->set({Part{tr("Blocks: %1 same").arg(graph_->identical)}, changed_part(graph_->changed), only_a_part(graph_->only_a), only_b_part(graph_->only_b)});
  }
  if (!bins_) {
    const bool both = sides_[0].decoded && sides_[1].decoded;
    const bool nothing = sides_[0].document == nullptr || sides_[1].document == nullptr;
    return counts_->set({Part{nothing ? tr("Nothing to compare") : answers_ < 2 ? tr("Decompiling…") : both ? tr("The two can't be matched") : tr("Couldn't decompile both sides")}});
  }
  // In words of the C, whose colors are the stronger ones.
  const auto count = [](const std::vector<compare::TokenBins::Bin>& bins, bool matched) {
    return static_cast<int>(std::ranges::count_if(bins, [matched](const compare::TokenBins::Bin& b) { return !b.tokens.empty() && b.partner.has_value() == matched; }));
  };
  Part only_a = only_a_part(count(bins_->left, false)), only_b = only_b_part(count(bins_->right, false));
  only_a.fill = "compare.unmatched";
  only_b.fill = "compare.unmatched_b";
  counts_->set({Part{tr("%1 matched").arg(count(bins_->left, true))}, std::move(only_a), std::move(only_b)});
}

int CompareTab::split_at() const {
  const auto left_of = [this](const QWidget* w, int x) { return w->mapTo(this, QPoint(x, 0)).x(); };
  switch (view()) {
    case View::Listing: return left_of(table_->viewport(), table_->columnViewportPosition(2));
    case View::C: return left_of(code_[1], 0);
    case View::Graph: break;
  }
  return graph_stack_->currentIndex() == 1 ? left_of(graph_views_[2], 0) : width() / 2;
}

const CodeLine* CompareTab::row_line(int row, int side) {
  const CodeLines* lines = lines_[static_cast<std::size_t>(side)].get();
  if (!diff_ || lines == nullptr || row < 0 || row >= static_cast<int>(diff_->rows.size())) return nullptr;
  const compare::DiffRow& r = diff_->rows[static_cast<std::size_t>(row)];
  const std::optional<program::Address>& at = side == 0 ? r.a : r.b;
  if (!at) return nullptr;
  const auto [it, fresh] = row_lines_.try_emplace({row, side});
  if (fresh) it->second = lines->at(*at);
  return &it->second;
}

void CompareTab::fill_listing() {
  table_->setRowCount(0);
  if (!diff_) return;
  const QFontMetrics fm(font_);
  // As wide as the longest of what the instructions do, short of a data type's long name.
  constexpr qsizetype kMostMnemonicChars = 12;
  qsizetype mnemonic = 0;
  std::array<int, 2> address_width{};
  table_->setRowCount(static_cast<int>(diff_->rows.size()));
  for (int r = 0; r < static_cast<int>(diff_->rows.size()); ++r) {
    const compare::DiffRow& row = diff_->rows[static_cast<std::size_t>(r)];
    const std::optional<program::Address> at[2] = {row.a, row.b};
    for (int side = 0; side < 2; ++side) {
      if (!at[side]) continue;
      listing::ListingModel& m = sides_[static_cast<std::size_t>(side)].document->listing();
      // What's drawn is SideRows'; the text is for whoever reads the table another way.
      auto* address = new QTableWidgetItem(address_text(*at[side]));
      auto* text = new QTableWidgetItem(QString::fromStdString(m.code_unit_text(*at[side])));
      if (row.bytes_differ) {
        address->setToolTip(tr("The bytes differ"));
        text->setToolTip(tr("The bytes differ"));
      }
      int& width = address_width[static_cast<std::size_t>(side)];
      width = std::max(width, fm.horizontalAdvance(address->text()));
      mnemonic = std::max(mnemonic, std::min(kMostMnemonicChars, text->text().section(QLatin1Char(' '), 0, 0).size()));
      table_->setItem(r, side * 2, address);
      table_->setItem(r, side * 2 + 1, text);
    }
  }
  rows_->set_mnemonic_chars(static_cast<int>(mnemonic));
  for (int side = 0; side < 2; ++side) table_->setColumnWidth(side * 2, address_width[static_cast<std::size_t>(side)] + space(Space::S) + space(Space::M));
  heads_->place();
}

void CompareTab::row_activated(int row, int column) {
  if (!diff_ || row < 0 || row >= static_cast<int>(diff_->rows.size())) return;
  const compare::DiffRow& r = diff_->rows[static_cast<std::size_t>(row)];
  const int side = column < 2 ? 0 : 1;
  const std::optional<program::Address> at = side == 0 ? r.a : r.b;
  if (at && sides_[static_cast<std::size_t>(side)].document != nullptr) sides_[static_cast<std::size_t>(side)].document->tell_cursor(this, *at);
}

int CompareTab::current_row() const { return table_->currentRow(); }

void CompareTab::show_view(View view) {
  if (stack_ == nullptr) return;  // the tab bar's first tab, as it's made
  const int i = static_cast<int>(view);
  const QWidget* focus = window()->focusWidget();
  const bool had_focus = focus != nullptr && stack_->isAncestorOf(focus);
  stack_->setCurrentIndex(i);
  if (views_->currentIndex() != i) views_->setCurrentIndex(i);
  static constexpr std::array<const char*, 3> kNames{"listing", "c", "graph"};
  (void)store_.set(keys::compare_view.name, settings::Value(std::string(kNames[static_cast<std::size_t>(i)])), settings::Scope::User);
  if (view == View::Graph && !graph_) build_graph();
  fit_->set_wanted(side_by_side_, view == View::Graph);
  fit_->set_wanted(fold_, view == View::Graph);
  QWidget* front = view == View::Listing ? static_cast<QWidget*>(table_) : view == View::C ? static_cast<QWidget*>(code_[0]) : graph_views_[side_by_side_->isChecked() ? 1 : 0];
  setFocusProxy(front);
  if (had_focus) front->setFocus();
  show_counts();
  heads_->place();
}

CompareTab::View CompareTab::view() const { return static_cast<View>(stack_->currentIndex()); }

void CompareTab::swap() {
  std::swap(sides_[0], sides_[1]);
  refresh();
  Q_EMIT title_changed();
}

// --- From change to change ------------------------------------------------------------------

void CompareTab::next_change(bool forward) {
  switch (view()) {
    case View::Listing: return next_listing_change(forward);
    case View::C: return next_c_change(forward);
    case View::Graph: return next_graph_change(forward);
  }
}

void CompareTab::no_more_changes(bool forward, bool any) {
  notify(this, !any ? tr("Nothing differs here") : forward ? tr("That was the last change") : tr("That was the first change"));
}

void CompareTab::next_listing_change(bool forward) {
  if (!diff_) return;
  using Status = compare::DiffRow::Status;
  const std::vector<compare::DiffRow>& rows = diff_->rows;
  // The runs of rows that differ the same way, and the one that starts after (or before) here.
  const int n = static_cast<int>(rows.size());
  const int here = table_->currentRow() < 0 && !forward ? n : table_->currentRow();
  std::optional<std::pair<int, int>> found;
  bool any = false;
  for (int first = 0; first < n;) {
    const Status status = rows[static_cast<std::size_t>(first)].status;
    int last = first;
    while (last + 1 < n && rows[static_cast<std::size_t>(last + 1)].status == status) ++last;
    if (status != Status::Same) {
      any = true;
      if (forward ? !found && first > here : first < here) found = std::pair{first, last};
    }
    first = last + 1;
  }
  if (!found) return no_more_changes(forward, any);
  const auto [first, last] = *found;
  table_->setCurrentCell(first, 1);
  table_->selectionModel()->select(QItemSelection(table_->model()->index(first, 0), table_->model()->index(last, table_->columnCount() - 1)), QItemSelectionModel::ClearAndSelect);
  // Its end in sight too, where all of it fits.
  table_->scrollTo(table_->model()->index(last, 1));
  table_->scrollTo(table_->model()->index(first, 1));
}

void CompareTab::next_graph_change(bool forward) {
  if (!graph_ || drawn_.graph.size() == 0) return;
  // The next drawn vertex, in the graph's order, that isn't identical.
  GraphView* view = graph_views_[side_by_side_->isChecked() ? 1 : 0];
  const auto n = static_cast<long>(drawn_.graph.size());
  long v = view->focused() == graph::kNoVertex ? (forward ? -1 : n) : static_cast<long>(view->focused());
  for (v += forward ? 1 : -1; v >= 0 && v < n; v += forward ? 1 : -1) {
    const auto drawn = static_cast<graph::Vertex>(v);
    if (drawn_.fold[drawn] >= 0 || graph_->blocks[drawn_.members[drawn].front()].status == compare::GraphDiff::Status::Identical) continue;
    view->set_focused(drawn);
    view->center_on(drawn);
    return;
  }
  no_more_changes(forward, graph_->changed + graph_->only_a + graph_->only_b > 0);
}

void CompareTab::find_c_runs() {
  c_runs_.clear();
  c_run_.reset();
  b_line_in_a_.clear();
  c_side_ = -1;
  if (!bins_) return;
  const auto lone_lines = [this](int side) {
    std::set<int> lines;
    for (const compare::TokenBins::Bin& b : side == 0 ? bins_->left : bins_->right) {
      if (b.partner) continue;
      for (const auto& [line, index] : b.tokens) {
        // One that's drawn: a token may be there without a word.
        if (const decomp::CToken* t = token(side, line, index); t != nullptr && t->text.find_first_not_of(' ') != std::string::npos) lines.insert(line);
      }
    }
    return lines;
  };
  // A bin that's on one line of each side puts those lines beside each other; a line with none
  // stands beside what the one before it does.
  b_line_in_a_.assign(sides_[1].decoded->lines.size(), -1);
  const auto one_line = [](const compare::TokenBins::Bin& b) {
    return !b.tokens.empty() && std::ranges::all_of(b.tokens, [&b](const auto& t) { return t.first == b.tokens.front().first; });
  };
  for (const compare::TokenBins::Bin& b : bins_->left) {
    if (!b.partner || !one_line(b)) continue;
    const compare::TokenBins::Bin& other = bins_->right[static_cast<std::size_t>(*b.partner)];
    if (one_line(other)) b_line_in_a_[static_cast<std::size_t>(other.tokens.front().first)] = b.tokens.front().first;
  }
  int beside = 0;
  for (int& line : b_line_in_a_) line = beside = line >= 0 ? line : beside;
  for (int side = 0; side < 2; ++side) {
    std::optional<CRun> run;
    for (const int line : lone_lines(side)) {
      if (run && run->last + 1 == line) {
        run->last = line;
        continue;
      }
      if (run) c_runs_.push_back(*run);
      run = CRun{side == 0 ? static_cast<double>(line) : b_line_in_a_[static_cast<std::size_t>(line)] + 0.5, side, line, line};
    }
    if (run) c_runs_.push_back(*run);
  }
  std::ranges::sort(c_runs_);
}

void CompareTab::next_c_change(bool forward) {
  if (!bins_) return;
  // From the run gone to last, else from the line clicked.
  const CRun* found = nullptr;
  if (c_run_) {
    const auto it = std::ranges::find(c_runs_, *c_run_);
    if (forward && it != c_runs_.end() && std::next(it) != c_runs_.end()) found = &*std::next(it);
    if (!forward && it != c_runs_.begin()) found = &*std::prev(it);
  } else {
    double here = forward ? -1 : static_cast<double>(sides_[0].decoded->lines.size() + 1);
    if (c_side_ >= 0) {
      const auto line = static_cast<std::size_t>(code_[c_side_]->textCursor().blockNumber());
      here = c_side_ == 0 || line >= b_line_in_a_.size() ? static_cast<double>(line) : b_line_in_a_[line] + 0.5;
    }
    for (const CRun& run : c_runs_) {
      if (forward ? found == nullptr && run.at > here : run.at < here) found = &run;
    }
  }
  if (found == nullptr) return no_more_changes(forward, !c_runs_.empty());
  c_run_ = *found;
  c_side_ = found->side;
  // Both sides go there: the other to the last line that stands before it.
  int beside = 0;
  if (found->side == 1) {
    beside = static_cast<int>(found->at);
  } else {
    for (std::size_t line = 0; line < b_line_in_a_.size(); ++line) {
      if (b_line_in_a_[line] <= found->first && b_line_in_a_[line] > b_line_in_a_[static_cast<std::size_t>(beside)]) beside = static_cast<int>(line);
    }
  }
  for (int side = 0; side < 2; ++side) {
    const QSignalBlocker quiet(code_[side]);
    code_[side]->setTextCursor(QTextCursor(code_[side]->document()->findBlockByNumber(side == found->side ? found->first : beside)));
    code_[side]->centerCursor();
  }
  lit_ = {};
  decorate_c();
}

// --- The C ----------------------------------------------------------------------------------

void CompareTab::decompile(bool keep_place) {
  ++generation_;
  answers_ = 0;
  bins_.reset();
  pinned_.reset();
  for (SideState& s : sides_) {
    s.decoded.reset();
    s.error.clear();
  }
  // Decompiled again for a change, the C from before stays in sight until it's there.
  if (keep_place) {
    show_counts();
  } else {
    render_c();
  }
  for (int side = 0; side < 2; ++side) {
    SideState& s = sides_[static_cast<std::size_t>(side)];
    if (s.document == nullptr || !s.document->loaded()) continue;
    const program::Function* f = s.document->listing().function_at(s.entry);
    if (f == nullptr) continue;
    const QPointer<CompareTab> self(this);
    const int generation = generation_;
    s.document->decompile(*f, [self, side, generation](std::shared_ptr<const DecompiledResult> result) {
      if (self == nullptr || generation != self->generation_) return;
      SideState& st = self->sides_[static_cast<std::size_t>(side)];
      if (result != nullptr) {
        st.decoded = result->function;
        st.error = result->error;
      }
      if (++self->answers_ == 2) self->decompiled();
    });
  }
}

void CompareTab::decompiled() {
  const SideState& a = sides_[0];
  const SideState& b = sides_[1];
  if (a.decoded && b.decoded && a.decoded->tree && b.decoded->tree) {
    const program::Program& pa = a.document->program();
    const program::Program& pb = b.document->program();
    compare::PinOptions o;
    o.exact_constants = store_.get(keys::compare_exact_constants);
    o.size_collapse = pa.language().size != pb.language().size;
    auto pinned = compare::pin({&*a.decoded->tree, pa.pointer_size(), pa.addresses().variable_space()},
                               {&*b.decoded->tree, pb.pointer_size(), pb.addresses().variable_space()}, o);
    if (pinned) {
      bins_ = compare::token_bins(*a.decoded, *b.decoded, *pinned);
      pinned_ = std::move(*pinned);
    }
  }
  render_c();
}

void CompareTab::render_c() {
  for (int side = 0; side < 2; ++side) {
    SideState& s = sides_[static_cast<std::size_t>(side)];
    s.spans.clear();
    QString text;
    if (s.decoded) {
      int line_number = 0;
      for (const decomp::CLine& line : s.decoded->lines) {
        QString row(line.indent, QLatin1Char(' '));
        for (std::size_t i = 0; i < line.tokens.size(); ++i) {
          const int start = static_cast<int>(text.size() + row.size());
          row += QString::fromStdString(line.tokens[i].text);
          s.spans.push_back({line_number, static_cast<int>(i), start, static_cast<int>(text.size() + row.size())});
        }
        text += row + QLatin1Char('\n');
        ++line_number;
      }
    } else if (!s.error.isEmpty()) {
      text = s.error;
    }
    const QSignalBlocker block(code_[side]);
    colors_[side]->set_function(s.decoded);
    const int line = code_[side]->textCursor().blockNumber(), top = code_[side]->verticalScrollBar()->value();
    code_[side]->setPlainText(text);
    code_[side]->setTextCursor(QTextCursor(code_[side]->document()->findBlockByNumber(std::min(line, code_[side]->blockCount() - 1))));
    code_[side]->verticalScrollBar()->setValue(top);
  }
  lit_ = {};
  find_c_runs();
  show_counts();
  decorate_c();
}

void CompareTab::decorate_c() {
  if (!bins_) {
    for (QPlainTextEdit* c : code_) c->setExtraSelections({});
    return;
  }
  const std::array<QColor, 2> lone{themed("compare.unmatched"), themed("compare.unmatched_b")};
  const QColor lit = themed("compare.partner");
  for (int side = 0; side < 2; ++side) {
    const auto i = static_cast<std::size_t>(side);
    const SideState& s = sides_[i];
    const std::vector<compare::TokenBins::Bin>& bins = side == 0 ? bins_->left : bins_->right;
    std::map<std::pair<int, int>, std::pair<int, int>> where;  // (line, index) -> (start, end)
    for (const auto& sp : s.spans) where[{sp[0], sp[1]}] = {sp[2], sp[3]};
    QList<QTextEdit::ExtraSelection> marks;
    const auto mark = [&](const std::pair<int, int>& token, const QColor& color) {
      const auto it = where.find(token);
      if (it == where.end() || it->second.first == it->second.second) return;
      QTextEdit::ExtraSelection sel;
      sel.cursor = QTextCursor(code_[side]->document());
      sel.cursor.setPosition(it->second.first);
      sel.cursor.setPosition(it->second.second, QTextCursor::KeepAnchor);
      if (!color.isValid()) return;
      sel.format.setBackground(color);
      marks.push_back(sel);
    };
    // The lines of the change gone to, under their words' marks.
    if (c_run_ && c_run_->side == side && themed("code.current_line").isValid()) {
      for (int line = c_run_->first; line <= c_run_->last; ++line) {
        QTextEdit::ExtraSelection sel;
        sel.cursor = QTextCursor(code_[side]->document()->findBlockByNumber(line));
        sel.format.setBackground(themed("code.current_line"));
        sel.format.setProperty(QTextFormat::FullWidthSelection, true);
        marks.push_back(sel);
      }
    }
    for (const compare::TokenBins::Bin& b : bins) {
      if (b.partner || b.tokens.empty()) continue;
      for (const auto& t : b.tokens) mark(t, lone[i]);
    }
    for (const auto& t : lit_[i]) mark(t, lit);
    code_[side]->setExtraSelections(marks);
  }
}

void CompareTab::c_clicked(int side) {
  c_side_ = side;
  c_run_.reset();
  if (!bins_) return;
  const SideState& s = sides_[static_cast<std::size_t>(side)];
  const int position = code_[side]->textCursor().position();
  for (const auto& sp : s.spans) {
    if (position >= sp[2] && position < sp[3]) {
      click_token(side, sp[0], sp[1]);
      return;
    }
  }
  decorate_c();
}

void CompareTab::click_token(int side, int line, int index) {
  lit_ = {};
  if (!bins_) return;
  const std::vector<compare::TokenBins::Bin>& mine = side == 0 ? bins_->left : bins_->right;
  const std::vector<compare::TokenBins::Bin>& theirs = side == 0 ? bins_->right : bins_->left;
  for (const compare::TokenBins::Bin& b : mine) {
    if (std::ranges::find(b.tokens, std::pair{line, index}) == b.tokens.end()) continue;
    lit_[static_cast<std::size_t>(side)] = b.tokens;
    if (b.partner) lit_[static_cast<std::size_t>(1 - side)] = theirs[static_cast<std::size_t>(*b.partner)].tokens;
    break;
  }
  decorate_c();
}

// --- Apply ----------------------------------------------------------------------------------

compare::ApplySide CompareTab::apply_side(int side) const {
  const SideState& s = sides_[static_cast<std::size_t>(side)];
  compare::ApplySide out;
  if (s.document == nullptr || !s.document->loaded()) return out;
  out.model = &s.document->listing();
  out.function = out.model->function_at(s.entry);
  out.decoded = s.decoded.get();
  out.name = s.document->path().toStdString();
  return out;
}

QString CompareTab::cannot_apply(int to) const {
  const SideState& s = sides_[static_cast<std::size_t>(to)];
  const SideState& o = sides_[static_cast<std::size_t>(1 - to)];
  if (s.document == nullptr || o.document == nullptr || !s.document->loaded() || !o.document->loaded()) return tr("Both sides need a function");
  if (!s.document->read_only_reason().isEmpty()) return tr("%1 can't be changed: %2").arg(side_name(to), s.document->read_only_reason());
  if (s.document->listing().function_at(s.entry) == nullptr || o.document->listing().function_at(o.entry) == nullptr) return tr("Both sides need a function");
  return {};
}

QString CompareTab::side_name(int side) const {
  const SideState& s = sides_[static_cast<std::size_t>(side)];
  const SideState& o = sides_[static_cast<std::size_t>(1 - side)];
  if (s.document == nullptr || o.document == nullptr) return side == 0 ? QStringLiteral("A") : QStringLiteral("B");
  if (s.document != o.document) return name_beside(*s.document, *o.document);
  const QString name = name_of(*s.document, s.entry);
  return name != name_of(*o.document, o.entry) ? name : address_text(s.entry);
}

void CompareTab::say_apply(const QString& text) {
  apply_status_ = text;
  notify(this, text);
}

void CompareTab::run_apply(int to, const changeset::ChangeSet& changes, const QString& what) {
  if (changes.items.empty()) return say_apply(tr("Nothing to apply: %1 has %2 already").arg(side_name(to), what));
  // The comparison's programs, by the names the items give them.
  const auto sources = [this](const std::string& name) -> listing::ListingModel* {
    for (const SideState& s : sides_) {
      if (s.document != nullptr && s.document->path().toStdString() == name) return &s.document->listing();
    }
    return nullptr;
  };
  // Named before: what's taken may be a function's name.
  const QString said = tr("Took %1 from %2 into %3").arg(what, side_name(1 - to), side_name(to));
  const QString failed = tr("Couldn't take %1 from %2 into %3").arg(what, side_name(1 - to), side_name(to));
  // The document refreshes this tab when it's edited; the items' decompiles are its own.
  const std::shared_ptr<ProgramDocument> document = sides_[static_cast<std::size_t>(to)].document;
  if (auto r = document->apply_changeset(changes, {}, sources); !r) {
    apply_status_ = failed;
    notify_error(this, failed, QString::fromStdString(r.error().message));
    return;
  }
  apply_status_ = said;
  Note note;
  note.undo = undo_last(this, document.get());
  notify(this, said, Tone::Success, std::move(note));
}

void CompareTab::apply(int to, Apply what) {
  if (const QString why = cannot_apply(to); !why.isEmpty()) return say_apply(why);
  const int from = 1 - to;
  const compare::ApplySide here = apply_side(to);
  const compare::ApplySide there = apply_side(from);
  const QString direction = to == 1 ? QStringLiteral("A → B") : QStringLiteral("B → A");
  changeset::ChangeSet changes;
  changes.origin = "compare";
  const auto add = [&](std::vector<changeset::Item> items) { std::ranges::move(items, std::back_inserter(changes.items)); };
  // The instructions' and the varnodes' matches, the other side's to this side's.
  std::map<program::Address, program::Address> matched;
  if (diff_) matched = to == 1 ? diff_->correlation.a_to_b : diff_->correlation.b_to_a;
  std::map<int, int> varnodes;
  if (pinned_) {
    for (const auto& [a, b] : pinned_->varnodes) {
      if (to == 1) {
        varnodes.emplace(a, b);
      } else {
        varnodes.emplace(b, a);
      }
    }
  }
  const auto comments = [&] { return compare::apply_comments(here, there, matched, comment_kinds(), store_.get(keys::compare_apply_keep_comments)); };
  QString taken;
  switch (what) {
    case Apply::Name:
      taken = tr("the name");
      changes.label = tr("Apply name %1").arg(direction).toStdString();
      changes.items.push_back(compare::apply_name(here, there));
      break;
    case Apply::Signature:
    case Apply::SignatureTypes:
      taken = what == Apply::Signature ? tr("the signature") : tr("the signature and its data types");
      changes.label = (what == Apply::Signature ? tr("Apply signature %1") : tr("Apply signature and data types %1")).arg(direction).toStdString();
      changes.items.push_back(compare::apply_signature(here, there, what == Apply::Signature));
      break;
    case Apply::Comments:
      taken = tr("the comments");
      changes.label = tr("Apply comments %1").arg(direction).toStdString();
      add(comments());
      break;
    case Apply::Labels:
      taken = tr("the labels");
      changes.label = tr("Apply labels %1").arg(direction).toStdString();
      add(compare::apply_labels(here, there, matched));
      break;
    case Apply::Tags:
      taken = tr("the tags");
      changes.label = tr("Apply tags %1").arg(direction).toStdString();
      add(compare::apply_tags(here, there));
      break;
    case Apply::Variables:
    case Apply::VariablesSkeleton:
      if (!pinned_) return say_apply(tr("The two functions' C isn't matched yet"));
      taken = tr("the matched variables");
      changes.label = tr("Apply matched variables %1").arg(direction).toStdString();
      add(compare::apply_all_variables(here, there, varnodes, what == Apply::VariablesSkeleton));
      break;
    case Apply::Everything:
      // The variables first, from the decompile as it is now; the signature, which renames the
      // parameters, last.
      taken = tr("everything");
      changes.label = tr("Apply everything %1").arg(direction).toStdString();
      if (pinned_) add(compare::apply_all_variables(here, there, varnodes, false));
      add(comments());
      add(compare::apply_labels(here, there, matched));
      add(compare::apply_tags(here, there));
      changes.items.push_back(compare::apply_signature(here, there, false));
      break;
  }
  run_apply(to, changes, taken);
}

void CompareTab::fill_apply_menu() {
  apply_menu_->clear();
  qDeleteAll(apply_menu_->findChildren<QMenu*>(QString(), Qt::FindDirectChildrenOnly));
  const bool sides = sides_[0].document != nullptr && sides_[1].document != nullptr;
  for (const int to : {0, 1}) {
    // Which one changes, by its letter and by its name.
    const auto named = [&](int side) {
      const QString letter = side == 0 ? QStringLiteral("A") : QStringLiteral("B");
      return sides ? tr("%1 (%2)").arg(letter, side_name(side).replace(QLatin1Char('&'), QStringLiteral("&&"))) : letter;
    };
    auto* into = new ItemMenu(tr("Take from %1 into %2").arg(named(1 - to), named(to)), apply_menu_);
    apply_menu_->addMenu(into);
    if (const QString why = cannot_apply(to); !why.isEmpty()) {
      into->addAction(why)->setEnabled(false);
      continue;
    }
    const auto entry = [&](const QString& text, Apply what, bool needs_c = false) {
      QAction* a = into->addAction(text);
      a->setEnabled(!needs_c || pinned_.has_value());
      connect(a, &QAction::triggered, this, [this, to, what] { apply(to, what); });
    };
    entry(tr("Name"), Apply::Name);
    entry(tr("Signature"), Apply::Signature);
    entry(tr("Signature and Data Types"), Apply::SignatureTypes);
    entry(tr("Comments"), Apply::Comments);
    entry(tr("Labels"), Apply::Labels);
    entry(tr("Tags"), Apply::Tags);
    entry(tr("Matched Variables"), Apply::Variables, true);
    entry(tr("Matched Variables, Skeleton Types"), Apply::VariablesSkeleton, true);
    into->addSeparator();
    entry(tr("Everything"), Apply::Everything);
  }
}

const decomp::CToken* CompareTab::token(int side, int line, int index) const {
  const SideState& s = sides_[static_cast<std::size_t>(side)];
  if (!s.decoded || line < 0 || static_cast<std::size_t>(line) >= s.decoded->lines.size()) return nullptr;
  const auto& tokens = s.decoded->lines[static_cast<std::size_t>(line)].tokens;
  if (index < 0 || static_cast<std::size_t>(index) >= tokens.size()) return nullptr;
  return &tokens[static_cast<std::size_t>(index)];
}

const decomp::CToken* CompareTab::partner(int side, int line, int index) const {
  const decomp::CToken* mine = token(side, line, index);
  if (mine == nullptr || !bins_) return nullptr;
  const std::vector<compare::TokenBins::Bin>& bins = side == 0 ? bins_->left : bins_->right;
  const std::vector<compare::TokenBins::Bin>& theirs = side == 0 ? bins_->right : bins_->left;
  for (const compare::TokenBins::Bin& b : bins) {
    if (std::ranges::find(b.tokens, std::pair{line, index}) == b.tokens.end()) continue;
    if (!b.partner) return nullptr;
    for (const auto& [l, i] : theirs[static_cast<std::size_t>(*b.partner)].tokens) {
      const decomp::CToken* t = token(1 - side, l, i);
      if (t != nullptr && t->kind == mine->kind) return t;
    }
    return nullptr;
  }
  return nullptr;
}

std::vector<CompareTab::TokenApply> CompareTab::token_applies(int to, int line, int index) const {
  std::vector<TokenApply> out;
  const decomp::CToken* here = token(to, line, index);
  const decomp::CToken* there = partner(to, line, index);
  if (here == nullptr || there == nullptr || !cannot_apply(to).isEmpty()) return out;
  const compare::ApplySide a = apply_side(to);
  const compare::ApplySide b = apply_side(1 - to);
  if (a.decoded == nullptr || b.decoded == nullptr) return out;
  const auto v = compare::variable_at(*a.decoded, *here, *a.model);
  const auto w = compare::variable_at(*b.decoded, *there, *b.model);
  if (v && w) {
    if (compare::can_apply(*v, *w, compare::VariableApply::Name)) out.push_back(TokenApply::VariableName);
    if (compare::can_apply(*v, *w, compare::VariableApply::Type)) {
      out.push_back(TokenApply::VariableType);
      out.push_back(TokenApply::VariableSkeletonType);
    }
  }
  if (compare::callee_at(*a.model, *a.decoded, *here) != nullptr && compare::callee_at(*b.model, *b.decoded, *there) != nullptr) {
    out.push_back(TokenApply::CalleeName);
    out.push_back(TokenApply::CalleeSignature);
    out.push_back(TokenApply::CalleeSignatureTypes);
  }
  return out;
}

void CompareTab::apply_token(int to, int line, int index, TokenApply what) {
  const decomp::CToken* here = token(to, line, index);
  const decomp::CToken* there = partner(to, line, index);
  if (const QString why = cannot_apply(to); !why.isEmpty()) return say_apply(why);
  if (here == nullptr || there == nullptr) return say_apply(tr("That word has no match on the other side"));
  compare::ApplySide a = apply_side(to);
  compare::ApplySide b = apply_side(1 - to);
  const QString direction = to == 1 ? QStringLiteral("A → B") : QStringLiteral("B → A");
  changeset::ChangeSet changes;
  changes.origin = "compare";
  if (what == TokenApply::CalleeName || what == TokenApply::CalleeSignature || what == TokenApply::CalleeSignatureTypes) {
    a.function = compare::callee_at(*a.model, *a.decoded, *here);
    b.function = compare::callee_at(*b.model, *b.decoded, *there);
    if (a.function == nullptr || b.function == nullptr) return;
    if (what == TokenApply::CalleeName) {
      changes.label = tr("Apply callee name %1").arg(direction).toStdString();
      changes.items.push_back(compare::apply_name(a, b));
    } else {
      changes.label = (what == TokenApply::CalleeSignature ? tr("Apply callee signature %1") : tr("Apply callee signature and data types %1")).arg(direction).toStdString();
      changes.items.push_back(compare::apply_signature(a, b, what == TokenApply::CalleeSignature));
    }
    run_apply(to, changes, what == TokenApply::CalleeName ? tr("the called function's name") : tr("the called function's signature"));
    return;
  }
  const auto v = compare::variable_at(*a.decoded, *here, *a.model);
  const auto w = compare::variable_at(*b.decoded, *there, *b.model);
  if (!v || !w) return;
  const compare::VariableApply kind = what == TokenApply::VariableName   ? compare::VariableApply::Name
                                      : what == TokenApply::VariableType ? compare::VariableApply::Type
                                                                         : compare::VariableApply::SkeletonType;
  auto item = compare::apply_variable(a, b, *v, *w, kind);
  if (!item) return say_apply(QString::fromStdString(item.error().message));
  changes.label = (kind == compare::VariableApply::Name ? tr("Apply variable name %1") : tr("Apply variable type %1")).arg(direction).toStdString();
  changes.items.push_back(std::move(*item));
  run_apply(to, changes, kind == compare::VariableApply::Name ? tr("the variable's name") : tr("the variable's type"));
}

void CompareTab::token_menu(int side, const QPoint& at) {
  const SideState& s = sides_[static_cast<std::size_t>(side)];
  const int position = code_[side]->cursorForPosition(at).position();
  for (const auto& sp : s.spans) {
    if (position < sp[2] || position >= sp[3]) continue;
    const std::vector<TokenApply> offered = token_applies(side, sp[0], sp[1]);
    if (offered.empty()) return;
    const QString from = side == 1 ? QStringLiteral("A") : QStringLiteral("B");
    ItemMenu menu(this);
    for (const TokenApply what : offered) {
      static const std::map<TokenApply, const char*> kText{{TokenApply::VariableName, QT_TR_NOOP("Take the Name from %1")},
                                                           {TokenApply::VariableType, QT_TR_NOOP("Take the Type from %1")},
                                                           {TokenApply::VariableSkeletonType, QT_TR_NOOP("Take the Skeleton Type from %1")},
                                                           {TokenApply::CalleeName, QT_TR_NOOP("Take the Called Function's Name from %1")},
                                                           {TokenApply::CalleeSignature, QT_TR_NOOP("Take the Called Function's Signature from %1")},
                                                           {TokenApply::CalleeSignatureTypes, QT_TR_NOOP("Take the Called Function's Signature and Data Types from %1")}};
      QAction* a = menu.addAction(tr(kText.at(what)).arg(from));
      connect(a, &QAction::triggered, this, [this, side, line = sp[0], index = sp[1], what] { apply_token(side, line, index, what); });
    }
    menu.exec(code_[side]->viewport()->mapToGlobal(at));
    return;
  }
}

std::vector<int> CompareTab::comment_kinds() const {
  std::vector<int> kinds;
  static constexpr std::array<const char*, 5> kNames{"EOL", "PRE", "POST", "PLATE", "REPEATABLE"};
  for (const std::string& k : store_.get(keys::compare_apply_comment_kinds)) {
    for (std::size_t i = 0; i < kNames.size(); ++i) {
      if (k == kNames[i]) kinds.push_back(static_cast<int>(i));
    }
  }
  return kinds;
}

// --- The Graph view -------------------------------------------------------------------------

void CompareTab::set_side_by_side(bool on) {
  {
    const QSignalBlocker quiet(side_by_side_);
    side_by_side_->setChecked(on);
  }
  graph_stack_->setCurrentIndex(on ? 1 : 0);
  (void)store_.set(keys::compare_graph_mode.name, settings::Value(std::string(on ? "side_by_side" : "combined")), settings::Scope::User);
  draw_graph();
  if (view() == View::Graph) show_view(View::Graph);  // its focus and the names' places
}

void CompareTab::unfold(int fold) {
  if (!graph_ || fold < 0 || fold >= static_cast<int>(graph_->folds.size())) return;
  open_folds_.insert(fold);
  draw_graph();
}

void CompareTab::fold_all() {
  open_folds_.clear();
  draw_graph();
}

void CompareTab::build_graph(bool keep_place) {
  struct Place {
    double zoom = 1;
    QPointF origin;
    graph::Vertex focused = graph::kNoVertex;
    std::size_t blocks = 0;
  };
  std::array<Place, 3> places;
  for (std::size_t i = 0; i < places.size(); ++i) {
    const GraphView* v = graph_views_[i];
    if (keep_place && v->scene() != nullptr) places[i] = {v->zoom(), v->origin(), v->focused(), v->scene()->graph.size()};
  }
  graph_.reset();
  graph_error_.clear();
  const SideState& a = sides_[0];
  const SideState& b = sides_[1];
  if (a.document != nullptr && b.document != nullptr && a.document->loaded() && b.document->loaded()) {
    const program::Function* fa = a.document->listing().function_at(a.entry);
    const program::Function* fb = b.document->listing().function_at(b.entry);
    if (fa != nullptr && fb != nullptr) {
      compare::GraphDiffOptions o;
      o.listing = options();
      o.structural_match = store_.get(keys::compare_graph_structural_match);
      o.fold_min_blocks = static_cast<int>(store_.get(keys::compare_graph_fold_min_blocks));
      auto d = compare::diff_graphs({&a.document->listing(), fa}, {&b.document->listing(), fb}, o);
      if (d) {
        graph_ = std::move(*d);
      } else {
        graph_error_ = QString::fromStdString(d.error().message);
      }
    }
  }
  if (graph_) std::erase_if(open_folds_, [n = static_cast<int>(graph_->folds.size())](int fold) { return fold >= n; });
  draw_graph();
  for (std::size_t i = 0; i < places.size(); ++i) {
    GraphView* v = graph_views_[i];
    if (places[i].blocks == 0 || v->scene() == nullptr || v->scene()->graph.size() != places[i].blocks) continue;
    v->set_focused(places[i].focused, false);
    v->set_zoom(places[i].zoom);
    v->set_origin(places[i].origin);
  }
}

void CompareTab::draw_graph() {
  if (!graph_) {
    drawn_ = {};
    for (GraphView* view : graph_views_) view->set_scene(nullptr, nullptr);
    show_counts();
    return;
  }
  const compare::GraphDiff& d = *graph_;
  drawn_ = compare::folded(d, open_folds_);
  const std::size_t n = drawn_.graph.size();
  // Each pane's lines: 0 the combined view's unified diff, 1 and 2 each side's own instructions.
  std::array<std::vector<std::vector<GraphLine>>, 3> lines;
  for (auto& pane : lines) pane.resize(n);
  std::vector<QString> names(n);
  // What's the matter with an instruction both sides have, one side has alone, or that's the same.
  const auto fill_of = [](const compare::DiffRow& row) -> std::string_view {
    return row.status == compare::DiffRow::Status::Same && row.bytes_differ ? "compare.changed" : fill_token_of(row.status);
  };
  const auto code = [&](int side, program::Address at, QString lead) {
    std::vector<CodeRun> runs;
    if (!lead.isEmpty()) runs.push_back({std::move(lead), "ui.secondary_text"});
    const CodeLine line = lines_[static_cast<std::size_t>(side)]->at(at);
    runs.push_back({line.address + QStringLiteral("  "), "listing.address"});
    std::ranges::copy(line.mnemonic, std::back_inserter(runs));
    // What it does it to starts at a column, as in the listing.
    constexpr qsizetype kMnemonicChars = 7;
    runs.push_back({QString(std::max<qsizetype>(1, kMnemonicChars - text_of(line.mnemonic).size()), QLatin1Char(' ')), "code.text"});
    std::ranges::copy(line.operands, std::back_inserter(runs));
    return runs;
  };
  for (graph::Vertex v = 0; v < n; ++v) {
    if (drawn_.fold[v] >= 0) {
      const compare::GraphDiff::Fold& f = d.folds[static_cast<std::size_t>(drawn_.fold[v])];
      const std::vector<GraphLine> text{{{{tr("%n identical blocks", "", static_cast<int>(f.blocks.size())), "code.text"}}},
                                        {{{tr("%n instructions · double-click to open", "", f.instructions), "ui.secondary_text"}}}};
      for (auto& pane : lines) pane[v] = text;
      names[v] = tr("Folded");
      continue;
    }
    const compare::GraphDiff::Block& block = d.blocks[drawn_.members[v].front()];
    names[v] = address_text(block.a != graph::kNoVertex ? d.a.blocks[block.a].first : d.b.blocks[block.b].first);
    // Side by side, each side's own instructions; an instruction's color, by its address, is the
    // combined view's too.
    std::array<std::map<program::Address, std::string_view>, 2> fills;
    const auto in = [&](const analysis::FlowGraph& g, graph::Vertex b, const std::optional<program::Address>& at) {
      return at && b != graph::kNoVertex && at->space == g.blocks[b].first.space && g.blocks[b].first <= *at && *at <= g.blocks[b].last;
    };
    for (const int r : block.rows) {
      const compare::DiffRow& row = d.rows.rows[static_cast<std::size_t>(r)];
      const bool a_here = in(d.a, block.a, row.a), b_here = in(d.b, block.b, row.b);
      // Matched, but its partner is in another block: this block has it alone.
      if (a_here) fills[0][*row.a] = b_here ? fill_of(row) : std::string_view("compare.only_a");
      if (b_here) fills[1][*row.b] = a_here ? fill_of(row) : std::string_view("compare.only_b");
      if (a_here) lines[1][v].push_back({code(0, *row.a, {}), fills[0][*row.a]});
      if (b_here) lines[2][v].push_back({code(1, *row.b, {}), fills[1][*row.b]});
    }
    // Combined, the unified diff, a line the same on both sides once.
    for (const compare::UnifiedLine& line : compare::unified_lines(d, drawn_.members[v].front())) {
      const auto side = static_cast<std::size_t>(line.a_side ? 0 : 1);
      const auto fill = fills[side].find(line.at);
      lines[0][v].push_back({code(static_cast<int>(side), line.at, QString(QLatin1Char(line.mark)) + QLatin1Char(' ')),
                             line.mark == ' ' || fill == fills[side].end() ? std::string_view() : fill->second});
    }
  }
  std::array<std::shared_ptr<DiffGraphContent>, 3> contents;
  for (std::size_t pane = 0; pane < 3; ++pane) contents[pane] = std::make_shared<DiffGraphContent>(std::move(lines[pane]), names, font_, code_line_height(store_, QFontMetricsF(font_)));
  const bool side_by_side = side_by_side_->isChecked();
  // Side by side, both panes are laid out alike: each vertex the size of the larger side's.
  std::vector<graph::Size> sizes(n);
  for (graph::Vertex v = 0; v < n; ++v) {
    if (side_by_side) {
      const graph::Size x = contents[1]->size(v), y = contents[2]->size(v);
      sizes[v] = {std::max(x.w, y.w), std::max(x.h, y.h)};
    } else {
      sizes[v] = contents[0]->size(v);
    }
  }
  auto base = std::make_shared<GraphScene>();
  base->graph = drawn_.graph;
  base->sizes = sizes;
  base->quiet_labels = true;  // the lines' colors say whose they are, not which way they go
  graph::LayoutInput input;
  input.graph = &base->graph;
  input.sizes = sizes;
  if (drawn_.entry != graph::kNoVertex) input.roots = {drawn_.entry};
  for (graph::EdgeId e = 0; e < drawn_.edges.size(); ++e) {
    const compare::GraphDiff::Edge& edge = d.edges[drawn_.edges[e]];
    const analysis::EdgeRole role = edge.a != graph::kNoEdge ? analysis::edge_role(d.a, edge.a) : analysis::edge_role(d.b, edge.b);
    graph::LayoutEdge le;
    le.straight = role == analysis::EdgeRole::Fall || role == analysis::EdgeRole::False;
    le.port = role == analysis::EdgeRole::True ? 1 : 0;
    input.edges.push_back(le);
    base->edge_labels.push_back(role == analysis::EdgeRole::True ? QStringLiteral("true") : role == analysis::EdgeRole::False ? QStringLiteral("false") : QString());
  }
  auto laid = graph::layered(input);
  if (!laid) {
    graph_error_ = QString::fromStdString(laid.error().message);
    graph_.reset();
    draw_graph();
    return;
  }
  base->layout = std::move(*laid);
  base->entries.assign(n, false);
  if (drawn_.entry != graph::kNoVertex) base->entries[drawn_.entry] = true;
  const QColor only_a = themed("compare.only_a"), only_b = themed("compare.only_b"), changed = themed("compare.changed");
  static constexpr std::array<const char*, 4> kEdgeTokens{"", "compare.edge_changed", "compare.edge_only_a", "compare.edge_only_b"};
  // pane 0 shows both sides; 1 A's alone, 2 B's.
  const auto scene_for = [&](std::size_t pane) {
    auto scene = std::make_shared<GraphScene>(*base);
    scene->vertex_colors.assign(n, std::nullopt);
    scene->groups.assign(n, false);
    scene->absent.assign(n, false);
    for (graph::Vertex v = 0; v < n; ++v) {
      if (drawn_.fold[v] >= 0) {
        scene->groups[v] = true;
        continue;
      }
      const compare::GraphDiff::Block& block = d.blocks[drawn_.members[v].front()];
      if ((pane == 1 && block.a == graph::kNoVertex) || (pane == 2 && block.b == graph::kNoVertex)) {
        scene->absent[v] = true;
      } else if (block.status == compare::GraphDiff::Status::OnlyA && only_a.isValid()) {
        scene->vertex_colors[v] = only_a;
      } else if (block.status == compare::GraphDiff::Status::OnlyB && only_b.isValid()) {
        scene->vertex_colors[v] = only_b;
      } else if (block.status == compare::GraphDiff::Status::Changed && changed.isValid()) {
        scene->vertex_colors[v] = changed;
      }
    }
    for (graph::EdgeId e = 0; e < drawn_.edges.size(); ++e) {
      const compare::GraphDiff::Edge& edge = d.edges[drawn_.edges[e]];
      scene->edge_tokens.push_back(QString::fromLatin1(kEdgeTokens[static_cast<std::size_t>(edge.status)]));
      const bool absent = (pane == 1 && edge.a == graph::kNoEdge) || (pane == 2 && edge.b == graph::kNoEdge);
      scene->edge_alpha.push_back(absent ? 0.2F : 1.0F);
    }
    return scene;
  };
  if (side_by_side) {
    graph_views_[1]->set_scene(scene_for(1), contents[1]);
    graph_views_[2]->set_scene(scene_for(2), contents[2]);
    graph_views_[0]->set_scene(nullptr, nullptr);
  } else {
    graph_views_[0]->set_scene(scene_for(0), contents[0]);
    graph_views_[1]->set_scene(nullptr, nullptr);
    graph_views_[2]->set_scene(nullptr, nullptr);
  }
  show_counts();
}

void CompareTab::graph_activated(int pane, unsigned vertex) {
  if (!graph_ || vertex >= drawn_.graph.size()) return;
  if (const int fold = drawn_.fold[vertex]; fold >= 0) {
    unfold(fold);
    return;
  }
  const compare::GraphDiff::Block& block = graph_->blocks[drawn_.members[vertex].front()];
  // The block's start on the pane's side; combined, A's where it has one.
  const int side = pane == 2 || (pane == 0 && block.a == graph::kNoVertex) ? 1 : 0;
  const graph::Vertex at = side == 0 ? block.a : block.b;
  if (at == graph::kNoVertex) return;
  const SideState& s = sides_[static_cast<std::size_t>(side)];
  if (s.document != nullptr) s.document->tell_cursor(this, (side == 0 ? graph_->a : graph_->b).blocks[at].first);
}

std::map<program::Address, program::Address> CompareTab::block_pairs(unsigned vertex, int from) const {
  std::map<program::Address, program::Address> out;
  if (!graph_ || vertex >= drawn_.graph.size()) return out;
  const auto& map = from == 0 ? graph_->rows.correlation.a_to_b : graph_->rows.correlation.b_to_a;
  for (const graph::Vertex u : drawn_.members[vertex]) {
    const compare::GraphDiff::Block& block = graph_->blocks[u];
    const graph::Vertex at = from == 0 ? block.a : block.b;
    if (at == graph::kNoVertex) continue;
    const analysis::CodeBlock& b = (from == 0 ? graph_->a : graph_->b).blocks[at];
    for (auto it = map.lower_bound(b.first); it != map.end() && it->first <= b.last; ++it) out.insert(*it);
  }
  return out;
}

void CompareTab::apply_block(int to, unsigned vertex, bool labels) {
  if (const QString why = cannot_apply(to); !why.isEmpty()) return say_apply(why);
  const int from = 1 - to;
  const compare::ApplySide here = apply_side(to);
  const compare::ApplySide there = apply_side(from);
  const std::map<program::Address, program::Address> matched = block_pairs(vertex, from);
  const QString direction = to == 1 ? QStringLiteral("A → B") : QStringLiteral("B → A");
  changeset::ChangeSet changes;
  changes.origin = "compare";
  if (labels) {
    changes.label = tr("Apply the block's labels %1").arg(direction).toStdString();
    changes.items = compare::apply_labels(here, there, matched);
  } else {
    changes.label = tr("Apply the block's comments %1").arg(direction).toStdString();
    changes.items = compare::apply_comments(here, there, matched, comment_kinds(), store_.get(keys::compare_apply_keep_comments));
  }
  run_apply(to, changes, labels ? tr("the block's labels") : tr("the block's comments"));
}

void CompareTab::graph_menu(unsigned vertex, const QPoint& global) {
  ItemMenu menu(this);
  if (graph_ && vertex < drawn_.graph.size()) {
    if (const int fold = drawn_.fold[vertex]; fold >= 0) {
      menu.addAction(tr("Unfold"), this, [this, fold] { unfold(fold); });
    } else {
      const compare::GraphDiff::Block& block = graph_->blocks[drawn_.members[vertex].front()];
      if (block.a != graph::kNoVertex) menu.addAction(tr("Go to It in A"), this, [this, vertex] { graph_activated(1, vertex); });
      if (block.b != graph::kNoVertex) menu.addAction(tr("Go to It in B"), this, [this, vertex] { graph_activated(2, vertex); });
      if (block.a != graph::kNoVertex && block.b != graph::kNoVertex) {
        menu.addSeparator();
        const auto take = [&](const QString& text, int to, bool labels) {
          menu.addAction(text, this, [this, to, vertex, labels] { apply_block(to, vertex, labels); })->setEnabled(cannot_apply(to).isEmpty());
        };
        take(tr("Take the Block's Comments from B into A"), 0, false);
        take(tr("Take the Block's Labels from B into A"), 0, true);
        take(tr("Take the Block's Comments from A into B"), 1, false);
        take(tr("Take the Block's Labels from A into B"), 1, true);
      }
    }
    menu.addSeparator();
  }
  menu.addAction(tr("Fold All"), this, &CompareTab::fold_all);
  menu.exec(global);
}

// --- The window's commands on the bar -------------------------------------------------------

void CompareTab::add_tool_action(QAction* action) {
  if (action == nullptr) return;
  QToolButton* button = bar_button(action, tools_->parentWidget());
  button->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  tools_->insertWidget(tools_->indexOf(swap_), button);
  fit_->add(button, 1);
  // A tool button takes its action's text and state, not whether it's shown (the AI master switch).
  fit_->set_wanted(button, action->isVisible());
  connect(action, &QAction::visibleChanged, button, [this, button, action] { fit_->set_wanted(button, action->isVisible()); });
}

void CompareTab::set_change_actions(QAction* previous, QAction* next) {
  previous_->setDefaultAction(previous);
  next_->setDefaultAction(next);
}

}  // namespace geryon::ui
