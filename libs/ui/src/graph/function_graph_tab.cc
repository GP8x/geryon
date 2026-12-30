// The function graph tab.

#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/function_graph_tab.hh"

#include <QApplication>
#include <QButtonGroup>
#include <QFile>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QPageSize>
#include <QPainter>
#include <QPdfWriter>
#include <QSaveFile>
#include <QSvgGenerator>
#include <QThreadPool>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <cmath>
#include <filesystem>
#include <numeric>
#include <set>
#include <tuple>

#include "geryon/base/paths.hh"
#include "geryon/settings/files.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/editor.hh"
#include "geryon/graph/analysis.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/graph/flowchart.hh"
#include "geryon/listing/format.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/row_painter.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "decompiler/code_export.hh"
#include "live_fonts.hh"

namespace geryon::ui {

using program::Address;

namespace {


QColor themed(std::string_view token) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return {};
}

/// A block's stored color as the theme draws it (a picked tint is the theme's).
QColor stored_background(std::int32_t rgba) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->drawn_background(static_cast<QRgb>(rgba));
  return QColor::fromRgba(static_cast<QRgb>(rgba));
}

// A block as a card, in scene units: its header's height, the room above and below its rows
// and to their sides, and its header's chips (entry, exit) and the gap between things in it.
constexpr double kHeader = 24;
constexpr double kPadY = 6;
constexpr double kInsetX = 9;
constexpr double kChipHeight = 16;
constexpr double kChipPad = 7;
constexpr double kHeaderGap = 8;
constexpr double kFoldIcon = 12;
constexpr double kFoldGap = 6;

const char* const kEdgeTokens[] = {"graph.edge_fall", "graph.edge_true", "graph.edge_false", "graph.edge_jump", "graph.edge_computed", "graph.edge_call"};
/// The switch's bodies, in its order: graph.function.view's values, the commands that show them,
/// and their names.
struct Body {
  std::string_view view, command;
  const char* name;
};
constexpr std::array kBodies{Body{"disassembly", "graph.view.disassembly", QT_TRANSLATE_NOOP("geryon::ui::FunctionGraphTab", "Assembly")},
                             Body{"c", "graph.view.c", QT_TRANSLATE_NOOP("geryon::ui::FunctionGraphTab", "C")},
                             Body{"raw-pcode", "graph.view.raw_pcode", QT_TRANSLATE_NOOP("geryon::ui::FunctionGraphTab", "P-code")},
                             Body{"high-pcode", "graph.view.high_pcode", QT_TRANSLATE_NOOP("geryon::ui::FunctionGraphTab", "High P-code")},
                             Body{"summary", "graph.view.summary", QT_TRANSLATE_NOOP("geryon::ui::FunctionGraphTab", "Summary")}};
constexpr int kCbranch = 5;  // p-code's conditional branch

/// High p-code's text in the listing's colors for p-code.
listing::Style high_style(decomp::HighRun::Kind kind) {
  using Kind = decomp::HighRun::Kind;
  switch (kind) {
    case Kind::Operation: return listing::Style::Mnemonic;
    case Kind::Register: return listing::Style::Register;
    case Kind::Number: return listing::Style::Scalar;
    case Kind::Unique: return listing::Style::LabelLocal;
    case Kind::Address: return listing::Style::Address;
    case Kind::Variable: return listing::Style::Variable;
    case Kind::Plain: break;
  }
  return listing::Style::Separator;
}

/// Text in lines of at most `width` characters, broken at spaces (a word longer goes alone).
std::vector<QString> wrapped(const QString& text, int width) {
  std::vector<QString> out;
  QString line;
  for (const QString& word : text.simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
    if (!line.isEmpty() && line.size() + 1 + word.size() > width) {
      out.push_back(line);
      line.clear();
    }
    line += (line.isEmpty() ? QString() : QStringLiteral(" ")) + word;
  }
  if (!line.isEmpty()) out.push_back(line);
  return out;
}

}  // namespace

/// The code's font, its lines as far apart as in the listing.
void set_code_font(RowPainter& painter, const settings::Store& store) {
  painter.set_font(code_font(store));
  painter.set_font(painter.font(), painter.scale(), painter.margin(), code_line_height(store, painter.metrics()));
}

/// What one block shows: listing rows (disassembly, raw p-code), or lines of text (C, high
/// p-code, a summary), each line's extent for rows drawn as bars, and its text for the search.
struct BlockContent {
  /// The formats its rows were laid out by: a row's fields name theirs by views into them.
  std::shared_ptr<const listing::Formats> formats;
  struct Row {
    Address address;
    LaidRow laid;
    int top = 0;  ///< its first line in the block
  };
  struct Run {
    QString text;
    QColor color;
  };
  std::vector<Row> rows;
  std::vector<std::vector<Run>> text;
  std::vector<std::optional<Address>> text_at;  ///< per text line
  int lines = 0;
  std::vector<double> extents;  ///< per line
  QString name, summary, search;
  /// Its header: its label (or address) in its color, then what else it says, dim; whether
  /// it's an entry or an exit. A fold's first line is its size, after an icon, in the
  /// interface's font, as the rest of its lines are.
  QString title, detail;
  QColor title_color;
  bool ai_detail = false;  ///< its detail is the AI's line on it
  bool entry = false, exit = false, fold = false;
  double indent = 0;  ///< where its rows' text starts, and so its title
};

/// A function graph's drawn vertices: each a block's content, or a fold's card.
class FunctionGraphContent : public GraphContent {
 public:
  explicit FunctionGraphContent(RowPainter painter) : painter_(std::move(painter)) {
    header_font_ = header_font(painter_.font());
    chip_font_ = chip_font();
    prose_font_ = role_font(TextRole::Small, QApplication::font());
  }

  /// The header's text: the code's font, a little smaller, as the rows' labels are drawn.
  static QFont header_font(const QFont& code) {
    QFont f = code;
    if (f.pointSizeF() > 0) f.setPointSizeF(f.pointSizeF() * (11.0 / 11.5));  // lint:allow(raw-size): the header's text against the rows', a scale of the code font
    return f;
  }
  /// A chip's text: the interface's small text, a step smaller.
  static QFont chip_font() {
    QFont f = role_font(TextRole::Small, QApplication::font());
    if (f.pointSizeF() > 0) f.setPointSizeF(f.pointSizeF() * (11.0 / 12.0));  // lint:allow(raw-size): a chip's text in a 16-unit chip, a scale of the small role
    return f;
  }
  /// How wide a block's header needs to be for its title, what follows it and its chips.
  [[nodiscard]] static double header_width(const BlockContent& b, const QFont& code) {
    const QFontMetricsF fm(header_font(code));
    double w = kInsetX + b.indent + fm.horizontalAdvance(b.title) + kInsetX;
    if (!b.detail.isEmpty()) w += kHeaderGap + fm.horizontalAdvance(b.detail);
    return w + chips_width(b, chip_font());
  }

  /// The next vertex: `b`, its rows `width` wide inside its card.
  void add(std::shared_ptr<const BlockContent> b, double width) {
    drawn_.push_back(std::move(b));
    widths_.push_back(width);
  }
  [[nodiscard]] const BlockContent* at(graph::Vertex v) const { return v < drawn_.size() ? drawn_[v].get() : nullptr; }

  [[nodiscard]] double header_height() const override { return kHeader; }
  [[nodiscard]] double padding() const override { return kPadY; }
  [[nodiscard]] double inset() const override { return kInsetX; }
  [[nodiscard]] double header_trailing(graph::Vertex v) override {
    const BlockContent* b = at(v);
    const double chips = b != nullptr ? chips_width(*b, chip_font_) : 0;
    return chips > 0 ? kInsetX + chips : 0;
  }

  void paint_header(QPainter& p, graph::Vertex v, const QRectF& rect) override {
    const BlockContent* b = at(v);
    if (b == nullptr) return;
    // The chips at the right end, entry before exit.
    double right = rect.right() - kInsetX;
    const QColor accent = themed("ui.accent");
    const auto chip = [&](const QString& text, const QColor& ink, const QColor& fill, const QColor& edge) {
      const QFontMetricsF fm(chip_font_);
      const double w = fm.horizontalAdvance(text) + 2 * kChipPad;
      const QRectF box(right - w, rect.top() + (rect.height() - kChipHeight) / 2, w, kChipHeight);
      p.setRenderHint(QPainter::Antialiasing, true);
      QPen pen(edge);
      pen.setWidthF(1);
      p.setPen(pen);
      p.setBrush(fill);
      p.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), kChipHeight / 2, kChipHeight / 2);
      p.setFont(chip_font_);
      p.setPen(ink);
      p.drawText(box, Qt::AlignCenter, text);
      right = box.left() - kFoldGap;
    };
    if (b->exit) chip(QObject::tr("exit"), themed("ui.text"), themed("graph.vertex_header"), themed("graph.vertex_border"));
    if (b->entry) chip(QObject::tr("entry"), accent, tinted(accent, 0.14), tinted(accent, 0.40));
    // The title, then the rest, dim; cut short to fit before the chips.
    p.setFont(header_font_);
    const QFontMetricsF fm(header_font_);
    const double base = rect.top() + (rect.height() - fm.height()) / 2 + fm.ascent();
    double x = rect.left() + kInsetX + b->indent;
    const double room = right - x;
    const QString title = fm.elidedText(b->title, Qt::ElideRight, room);
    p.setPen(b->title_color.isValid() ? b->title_color : themed("ui.secondary_text"));
    p.drawText(QPointF(x, base), title);
    x += fm.horizontalAdvance(title) + kHeaderGap;
    if (!b->detail.isEmpty() && x < right) {
      p.setPen(b->ai_detail ? themed("graph.ai_summary") : themed("ui.secondary_text"));
      p.drawText(QPointF(x, base), fm.elidedText(b->detail, Qt::ElideRight, right - x));
    }
  }

  void paint_rows(QPainter& p, graph::Vertex v, const QRectF& rect) override {
    const BlockContent* b = at(v);
    if (b == nullptr) return;
    const double lh = painter_.line_height(), pad = padding(), left = rect.left() + inset();
    p.setFont(painter_.font());
    const QColor cursor_line = themed("code.current_line");
    for (const BlockContent::Row& row : b->rows) {
      const double top = rect.top() + pad + row.top * lh;
      if (row.address == cursor_) p.fillRect(QRectF(rect.left() + 1, top, rect.width() - 2, row.laid.lines * lh), cursor_line);
      for (const RowField& f : row.laid.placed) painter_.paint_field(p, row.laid, f, left, top, {});
    }
    const QColor plain = themed("graph.vertex_text");
    if (b->fold) {
      // A fold: its size after an icon, then what an AI said of it, in the interface's font.
      p.setFont(prose_font_);
      const QFontMetricsF fm(prose_font_);
      for (std::size_t i = 0; i < b->text.size(); ++i) {
        const double top = rect.top() + pad + static_cast<double>(i) * lh;
        const double base = top + (lh - fm.height()) / 2 + fm.ascent();
        double x = left;
        if (i == 0) {
          const QRectF box(x, top + (lh - kFoldIcon) / 2, kFoldIcon, kFoldIcon);
          icon("chevrons-up-down").paint(&p, box.toAlignedRect());
          x += kFoldIcon + kFoldGap;
        }
        for (const BlockContent::Run& r : b->text[i]) {
          p.setPen(r.color.isValid() ? r.color : plain);
          p.drawText(QPointF(x, base), r.text);
          x += fm.horizontalAdvance(r.text);
        }
      }
      return;
    }
    const double stands = code_baseline(painter_.metrics(), lh);
    for (std::size_t i = 0; i < b->text.size(); ++i) {
      const double top = rect.top() + pad + static_cast<double>(i) * lh;
      if (i < b->text_at.size() && b->text_at[i] && *b->text_at[i] == cursor_) p.fillRect(QRectF(rect.left() + 1, top, rect.width() - 2, lh), cursor_line);
      double x = left;
      for (const BlockContent::Run& r : b->text[i]) {
        p.setPen(r.color.isValid() ? r.color : plain);
        p.drawText(QPointF(x, top + stands), r.text);
        x += painter_.metrics().horizontalAdvance(r.text);
      }
    }
  }

  [[nodiscard]] std::vector<float> row_lengths(graph::Vertex v) override {
    std::vector<float> out;
    if (const BlockContent* b = at(v)) {
      for (double e : b->extents) out.push_back(static_cast<float>(std::min(1.0, e / std::max(1.0, widths_[v]))));
    }
    return out;
  }
  [[nodiscard]] double line_height() const override { return painter_.line_height(); }
  [[nodiscard]] double letter_height() const override { return std::ceil(painter_.metrics().height()); }
  [[nodiscard]] QString name(graph::Vertex v) override { return at(v) != nullptr ? at(v)->name : QString(); }
  [[nodiscard]] QString summary(graph::Vertex v) override { return at(v) != nullptr ? at(v)->summary : QString(); }
  [[nodiscard]] QString text(graph::Vertex v) override { return at(v) != nullptr ? at(v)->search : QString(); }

  /// The address of the row or line at `y` in the vertex (from its top), or its last that has
  /// one; the header is its first row's.
  [[nodiscard]] std::optional<Address> address_at(graph::Vertex v, double y) const {
    const BlockContent* b = at(v);
    if (b == nullptr) return std::nullopt;
    const int line = std::max(0, static_cast<int>(std::floor((y - kHeader - padding()) / painter_.line_height())));
    for (const BlockContent::Row& row : b->rows) {
      if (line < row.top + row.laid.lines) return row.address;
    }
    if (!b->rows.empty()) return b->rows.back().address;
    std::optional<Address> last;
    for (std::size_t i = 0; i < b->text_at.size(); ++i) {
      if (b->text_at[i]) last = b->text_at[i];
      if (static_cast<int>(i) >= line && last) return last;
    }
    return last;
  }
  /// Whether `y` (from the vertex's top) is on a fold's first line, the one that opens it.
  [[nodiscard]] bool on_fold_row(graph::Vertex v, double y) const {
    const BlockContent* b = at(v);
    const double top = kHeader + padding();
    return b != nullptr && b->fold && y >= top && y < top + painter_.line_height();
  }

  void set_cursor(Address a) { cursor_ = a; }

 private:
  [[nodiscard]] static double chips_width(const BlockContent& b, const QFont& font) {
    const QFontMetricsF fm(font);
    double w = 0;
    if (b.entry) w += fm.horizontalAdvance(QObject::tr("entry")) + 2 * kChipPad + kFoldGap;
    if (b.exit) w += fm.horizontalAdvance(QObject::tr("exit")) + 2 * kChipPad + kFoldGap;
    return w;
  }
  [[nodiscard]] static QColor tinted(QColor c, double alpha) {
    c.setAlphaF(alpha);
    return c;
  }

  RowPainter painter_;
  std::vector<std::shared_ptr<const BlockContent>> drawn_;
  std::vector<double> widths_;  ///< inside each card, by vertex
  Address cursor_;
  QFont header_font_, chip_font_, prose_font_;
};

namespace {

/// Leaves out of a code unit's rows those its block's header says: at the block's start, its
/// label row when the label is all the row holds and its only one (`symbols`: those stored
/// there); a function's default banner
/// (not a plate comment someone wrote), its signature and its variables.
void drop_repeated_rows(LaidRow& laid, bool block_start, std::size_t symbols) {
  using Role = listing::Element::Role;
  std::vector<bool> hidden(static_cast<std::size_t>(laid.lines), false);
  const auto hide = [&](int first, int last) {
    for (int line = std::max(0, first); line <= last && line < laid.lines; ++line) hidden[static_cast<std::size_t>(line)] = true;
  };
  int label_first = -1, label_last = -1;
  for (const RowField& f : laid.placed) {
    const listing::Field& field = laid.layout.fields[static_cast<std::size_t>(f.field)];
    const int last = f.top + std::max(1, static_cast<int>(f.lines.size())) - 1;
    if (field.name == "Function Signature" || field.name.starts_with("Variable ") || field.widget == listing::Field::Widget::VariablesOpenClose) {
      hide(f.top, last);
    } else if (field.name == "Label" && !f.lines.empty()) {
      label_first = f.top;
      label_last = last;
    } else if (field.name == "Plate Comment") {
      bool own = false, banner = false;
      for (const RowLine& line : f.lines) {
        own = own || line.role == Role::PlateRow;
        banner = banner || (line.role == Role::PlateRowCentered && RowPainter::line_text(line).trimmed() == QStringLiteral("FUNCTION"));
      }
      if (banner && !own) hide(f.top, last);  // the banner and the blank lines round it
    }
  }
  if (block_start && label_first >= 0 && symbols <= 1) {  // one stored, or one made up (LAB_…)
    const bool alone = std::ranges::none_of(laid.placed, [&](const RowField& o) {
      if (laid.layout.fields[static_cast<std::size_t>(o.field)].name == "Label") return false;
      for (std::size_t k = 0; k < o.lines.size(); ++k) {
        const int line = o.top + static_cast<int>(k);
        if (line >= label_first && line <= label_last && !RowPainter::line_text(o.lines[k]).trimmed().isEmpty()) return true;
      }
      return false;
    });
    if (alone) {
      hide(label_first, label_last);
      // And the blank lines that set it apart above (Lines Before Labels): the header does that.
      const auto blank = [&](int line) {
        return std::ranges::none_of(laid.placed, [&](const RowField& o) {
          const int k = line - o.top;
          return k >= 0 && k < static_cast<int>(o.lines.size()) && !RowPainter::line_text(o.lines[static_cast<std::size_t>(k)]).trimmed().isEmpty();
        });
      };
      for (int line = label_first - 1; line >= 0 && blank(line); --line) hide(line, line);
    }
  }
  if (std::ranges::none_of(hidden, [](bool h) { return h; })) return;
  // Each field's lines on the rows left, a field cut in two by a hidden run in two pieces.
  std::vector<int> row_of(hidden.size(), -1);
  int rows = 0;
  for (std::size_t line = 0; line < hidden.size(); ++line) {
    if (!hidden[line]) row_of[line] = rows++;
  }
  if (rows == 0) return;  // a code unit keeps a row
  std::vector<RowField> shown;
  for (const RowField& f : laid.placed) {
    if (f.lines.empty()) {
      if (f.top >= 0 && f.top < laid.lines && !hidden[static_cast<std::size_t>(f.top)]) {
        shown.push_back(f);
        shown.back().top = row_of[static_cast<std::size_t>(f.top)];
      }
      continue;
    }
    std::optional<RowField> piece;
    int last = -2;
    for (std::size_t k = 0; k < f.lines.size(); ++k) {
      const auto line = static_cast<std::size_t>(f.top) + k;
      if (line >= hidden.size() || hidden[line]) continue;
      const int row = row_of[line];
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
  laid.placed = std::move(shown);
  laid.lines = rows;
}

/// Each block's header: its label (a function's name bright), with its address after it, dim,
/// where the label doesn't hold it; else just its address, dim. Whether it's an entry or exit.
void head_blocks(std::vector<std::shared_ptr<BlockContent>>& blocks, const analysis::FlowGraph& flow, listing::ListingModel& listing, const std::map<Address, QString>& lines) {
  const auto& entries = listing.functions().entries();
  for (std::size_t i = 0; i < blocks.size() && i < flow.blocks.size(); ++i) {
    BlockContent& b = *blocks[i];
    const Address a = flow.blocks[i].first;
    const QString address = QString::fromStdString(program::ghidra_address_string(a, {}, false));
    b.entry = flow.entries[i];
    b.exit = flow.exits[i];
    b.title = address;
    b.detail.clear();
    b.title_color = themed("ui.secondary_text");
    // A function's name, a label stored, or the one made up for a reference (LAB_…).
    std::string name;
    const auto function = entries.find(a);
    if (function != entries.end() && function->second != nullptr && function->second->symbol != nullptr) {
      name = listing.symbols().name(*function->second->symbol);
    } else if (const program::Symbol* sym = listing.primary_symbol(a)) {
      name = listing.symbols().name(*sym);
    } else if (listing.has_dynamic_symbol(a)) {
      name = listing.dynamic_name(a);
    }
    if (!name.empty()) {
      b.title = QString::fromStdString(name);
      b.title_color = function != entries.end() ? themed("ui.bright_text") : themed("code.label");
      if (!b.title.contains(address, Qt::CaseInsensitive)) b.detail = address;
    }
    // The AI's line on it: in its header, and its name zoomed out.
    b.ai_detail = false;
    if (const auto said = lines.find(a); said != lines.end()) {
      b.detail = QStringLiteral("✦ ") + said->second;
      b.ai_detail = true;
      b.name = b.detail;
    }
    b.search = b.title + QLatin1Char('\n') + b.search;
  }
}

}  // namespace

/// What's drawn's dominators, post-dominators, loops and control dependences, for highlights.
struct FunctionGraphTab::Analysis {
  graph::DominatorTree dominators, post;
  graph::LoopForest loops;
  std::vector<std::vector<graph::Vertex>> deps;
};

FunctionGraphTab::FunctionGraphTab(Workspace& workspace, QWidget* parent) : EditorTab(parent), workspace_(workspace), store_(workspace.store()) {
  setObjectName(QStringLiteral("FunctionGraphTab"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  view_ = new GraphView(store_, this);
  // What blocks show, on the canvas's bar: one setting for every function graph.
  {
    QStringList names;
    for (const Body& body : kBodies) names << tr(body.name);
    QWidget* bodies = segmented_switch(names, nullptr, bodies_);
    bodies->setObjectName(QStringLiteral("Segmented"));
    const QString tips[] = {tr("The blocks' instructions"), tr("The blocks' decompiled C; a branch's edges say its condition"),
                            tr("Each instruction's p-code under it"), tr("The decompiler's p-code, the C was made from"), tr("What each block does, in a line or two")};
    for (int i = 0; i < static_cast<int>(kBodies.size()); ++i) bodies_->button(i)->setToolTip(tips[i]);
    view_->add_choice(bodies, bodies_);
    connect(bodies_, &QButtonGroup::idClicked, this, [this](int id) {
      const std::string_view body = kBodies[static_cast<std::size_t>(id)].view;
      set_block_view(QString::fromLatin1(body.data(), static_cast<qsizetype>(body.size())));
    });
  }
  connect(view_, &GraphView::everything_requested, this, [this] { show_only({}); });
  // The overlays: each drawn vertex marked as its blocks are, a frontier block framed.
  new GraphOverlays(
      view_, [this]() -> ProgramOverlays* { return document_ != nullptr ? workspace_.overlays().of(document_) : nullptr; },
      [this](graph::Vertex v) -> std::optional<OverlayElement> {
        if (flow_ == nullptr || v >= drawn_.size()) return std::nullopt;
        OverlayElement e;
        e.blocks = true;
        for (const graph::Vertex b : drawn_[v].blocks) {
          if (b < flow_->blocks.size()) e.ranges.emplace_back(flow_->blocks[b].first, flow_->blocks[b].last);
        }
        return e;
      });
  message_ = new QLabel(this);
  message_->setObjectName(QStringLiteral("FunctionGraphMessage"));
  message_->setAlignment(Qt::AlignCenter);
  message_->setWordWrap(true);
  message_->hide();
  layout->addWidget(message_);
  stack_ = new EmptyStack(view_, this);
  layout->addWidget(stack_, 1);
  save_timer_ = new QTimer(this);
  save_timer_->setSingleShot(true);
  save_timer_->setInterval(300);
  connect(save_timer_, &QTimer::timeout, this, &FunctionGraphTab::save_arrangement);
  show_state(tr("No program open"), tr("Open a program to see its functions as graphs of their blocks."));
  connect(view_, &GraphView::vertex_clicked, this, [this](graph::Vertex v, QPointF at) {
    // A fold's size, under its header, opens it.
    if (content_ != nullptr && v < drawn_.size() && drawn_[v].group >= 0 && content_->on_fold_row(v, at.y())) {
      view_->set_focused(v, false);
      unfold();
      return;
    }
    if (content_ == nullptr || source_ == nullptr || source_->view() == nullptr) return;
    const std::optional<Address> a = content_->address_at(v, at.y());
    if (a) point_at(v, *a);
  });
  // Enter on a block, or a double click on one of its rows: where that goes (a call's function, a
  // branch's target), else to it in the listing.
  connect(view_, &GraphView::vertex_activated, this, [this](graph::Vertex v) {
    if (content_ == nullptr || flow_ == nullptr || source_ == nullptr || source_->view() == nullptr || v >= drawn_.size() || drawn_[v].blocks.empty()) return;
    const bool clicked = clicked_ && clicked_->first == v;
    const Address at = clicked ? clicked_->second : flow_->blocks[drawn_[v].blocks.front()].first;
    source_->view()->go_to(clicked ? clicked_target().value_or(at) : at);
  });
  // A vertex moved by hand: kept for this layout and view.
  connect(view_, &GraphView::vertex_moved, this, [this](graph::Vertex v, graph::Point at) {
    if (flow_ == nullptr || v >= drawn_.size() || drawn_[v].blocks.empty()) return;
    arrangement_.moved[moved_key()][flow_->blocks[drawn_[v].blocks.front()].first] = at;
    save_arrangement();
  });
  connect(view_, &GraphView::hovered_changed, this, [this] { update_highlights(); });
  connect(view_, &GraphView::focus_changed, this, [this](graph::Vertex v) {
    if (clicked_ && clicked_->first != v) clicked_.reset();
    update_highlights();
  });
  // A block's header buttons: its color, its fold, a group of it and the selection.
  view_->set_header_buttons({{"palette", tr("Set Block Color…")}, {"chevrons-down-up", tr("Fold the Region, or Unfold")}, {"group", tr("Group with the Selected Blocks…")}});
  const auto header_show = [this] {
    const std::string show = store_.get(keys::graph_function_header_buttons);
    view_->set_header_show(show == "always" ? GraphView::HeaderShow::Always : show == "never" ? GraphView::HeaderShow::Never : GraphView::HeaderShow::Hover);
  };
  header_show();
  connect(view_, &GraphView::header_clicked, this, [this](graph::Vertex v, int button) { header_clicked(v, button); });
  subscription_ = store_.subscribe([this, header_show](const std::vector<std::string>& changed_keys) {
    for (const std::string& key : changed_keys) {
      if (key == keys::graph_function_view.name) {
        QMetaObject::invokeMethod(this, [this] { view_setting_changed(); }, Qt::QueuedConnection);
        continue;
      }
      if (key == keys::graph_function_header_buttons.name) {
        QMetaObject::invokeMethod(this, header_show, Qt::QueuedConnection);
        return;
      }
      if (key.ends_with("_highlight")) {
        QMetaObject::invokeMethod(this, [this] { update_highlights(); }, Qt::QueuedConnection);
        return;
      }
      if (!key.starts_with("graph.function.") && !key.starts_with("graph.layout.") && !key.starts_with("appearance.code_font")) continue;
      QMetaObject::invokeMethod(this, [this] {
        // Built again with what's changed, kept where it was.
        if (shown_ != nullptr) load(*shown_, cursor_);
      }, Qt::QueuedConnection);
      return;
    }
  });
  // The AI's summaries on the folds, drawn while its switch is on.
  hold_ai_surface(workspace_.ai().surfaces(), this,
                  {"decoration:function_graph.summaries", AiSurfaceKind::Decoration, [this](bool on) {
                     // Off: the blocks' lines go with the rest.
                     if (!on && !block_lines_.empty()) return set_block_lines({});
                     if (flow_ != nullptr) arrange(true);
                   },
                   [this] { return summaries_drawn_ || !block_lines_.empty(); }});
}

void FunctionGraphTab::set_block_lines(std::map<Address, QString> lines) {
  block_lines_ = std::move(lines);
  if (shown_ == nullptr || flow_ == nullptr) return;
  keep_view_ = true;
  build_content();
}

void FunctionGraphTab::header_clicked(graph::Vertex v, int button) {
  if (v >= drawn_.size()) return;
  view_->set_focused(v, false);
  auto* window = qobject_cast<MainWindow*>(this->window());
  const auto run = [window](const char* id) {
    if (window == nullptr) return;
    if (QAction* a = window->commands().action(QString::fromLatin1(id))) a->trigger();
  };
  if (button == 0) return run("graph.block_color");
  if (button == 1) {
    drawn_[v].group >= 0 ? unfold() : fold();
    return;
  }
  if (button == 2) {
    // The selection with this block in it.
    std::vector<graph::Vertex> picked = view_->selected();
    if (std::ranges::find(picked, v) == picked.end()) picked.push_back(v);
    view_->set_selected(picked);
    run("graph.group");
  }
}

FunctionGraphTab::~FunctionGraphTab() {
  if (cancel_) cancel_->store(true);
  if (save_timer_->isActive()) save_arrangement();
}

QString FunctionGraphTab::title() const { return function_name_.isEmpty() ? tr("Function Graph") : tr("Graph: %1").arg(function_name_); }

QString FunctionGraphTab::short_title() const { return function_name_.isEmpty() ? title() : function_name_; }

QString FunctionGraphTab::tip() const {
  if (source_ == nullptr) return title();
  return source_->path() + (function_name_.isEmpty() ? QString() : QStringLiteral(" — ") + function_name_);
}

QJsonObject FunctionGraphTab::save() const {
  QJsonObject out;
  out[QStringLiteral("kind")] = QStringLiteral("function_graph");
  out[QStringLiteral("pinned")] = pinned();
  return out;
}

void FunctionGraphTab::point_at(graph::Vertex v, Address a) {
  clicked_ = {v, a};
  following_ = true;
  source_->view()->sync_to(a);
  following_ = false;
  focus_cursor(a);
}

bool FunctionGraphTab::point_at(QPoint global) {
  if (content_ == nullptr || source_ == nullptr || source_->view() == nullptr) return false;
  const QPointF at = view_->to_scene(QPointF(view_->mapFromGlobal(global)));
  const graph::Vertex v = view_->vertex_at(at);
  if (v >= drawn_.size() || drawn_[v].group >= 0) return false;
  const std::optional<Address> a = content_->address_at(v, (at - view_->vertex_rect(v).topLeft()).y());
  if (a) point_at(v, *a);
  return a.has_value();
}

std::optional<Address> FunctionGraphTab::clicked_target() const {
  if (!clicked_ || source_ == nullptr || source_->view() == nullptr) return std::nullopt;
  std::optional<Address> to;
  for (const listing::ListingModel::Xref& x : source_->view()->model().references_from(clicked_->second)) {
    if (x.type.find("CALL") != std::string::npos || x.type.find("JUMP") != std::string::npos) to = x.to;
  }
  return to;
}

void FunctionGraphTab::show_message(const QString& text) {
  message_->setText(text);
  message_->setVisible(!text.isEmpty());
}

void FunctionGraphTab::show_state(const QString& title, const QString& text, bool working) {
  state_title_ = title;
  if (title.isEmpty()) return stack_->show_content();
  if (working) return stack_->show_working(title, text);
  stack_->show_empty(EmptyPicture::Code, title, text);
}

void FunctionGraphTab::follow(ProgramTab* tab) {
  if (tab == source_ || pinned()) return;
  if (source_ != nullptr) disconnect(source_, nullptr, this, nullptr);
  if (source_ != nullptr && source_->view() != nullptr) disconnect(source_->view(), nullptr, this, nullptr);
  if (document_ != nullptr) disconnect(document_.get(), nullptr, this, nullptr);
  if (save_timer_->isActive()) save_arrangement();
  source_ = tab;
  shown_ = nullptr;
  shown_entry_.reset();
  document_ = tab != nullptr ? tab->document() : nullptr;
  if (tab == nullptr) {
    function_name_.clear();
    view_->set_scene(nullptr, nullptr);
    show_message({});
    show_state(tr("No program open"), tr("Open a program to see its functions as graphs of their blocks."));
    Q_EMIT title_changed();
    return;
  }
  const auto attach = [this, tab] {
    document_ = tab->document();
    connect(tab->view(), &ListingView::cursor_moved, this, &FunctionGraphTab::cursor_moved);
    // An edit that changes the function's code, flow, names or comments: built again, kept
    // where it was; colors alone repaint.
    connect(document_.get(), &ProgramDocument::edited, this, [this](const ProgramDocument::Touched& t) {
      if (shown_ == nullptr && !shown_entry_) return;
      if (t.colors) update_colors();
      if (!(t.code || t.memory || t.functions || t.references || t.symbols || t.comments || t.equates || t.types)) return;
      shown_ = nullptr;
      if (source_ != nullptr && source_->view() != nullptr) show_at(source_->view()->cursor_address());
    });
    show_at(tab->view()->cursor_address());
  };
  if (tab->view() != nullptr) {
    attach();
  } else {
    connect(tab, &ProgramTab::loaded, this, attach);
  }
}

void FunctionGraphTab::cursor_moved(Address a) {
  if (pinned() || following_) {
    if (following_) focus_cursor(a);
    return;
  }
  show_at(a);
}

graph::Vertex FunctionGraphTab::block_at(Address a) const {
  if (flow_ == nullptr) return graph::kNoVertex;
  for (graph::Vertex v = 0; v < flow_->blocks.size(); ++v) {
    const analysis::CodeBlock& b = flow_->blocks[v];
    if (b.first.space == a.space && b.first <= a && a <= b.last) return v;
  }
  return graph::kNoVertex;
}

graph::Vertex FunctionGraphTab::vertex_of(graph::Vertex block) const { return block < drawn_of_block_.size() ? drawn_of_block_[block] : graph::kNoVertex; }

std::vector<graph::Vertex> FunctionGraphTab::blocks_of(graph::Vertex vertex) const { return vertex < drawn_.size() ? drawn_[vertex].blocks : std::vector<graph::Vertex>{}; }

void FunctionGraphTab::focus_cursor(Address a) {
  cursor_ = a;
  if (content_ == nullptr) return;
  content_->set_cursor(a);
  const graph::Vertex v = vertex_of(block_at(a));
  if (cursor_vertex_ != graph::kNoVertex) view_->invalidate(cursor_vertex_);
  cursor_vertex_ = v;
  if (v != graph::kNoVertex) {
    view_->invalidate(v);
    view_->set_focused(v, !following_);
  }
}

void FunctionGraphTab::show_at(Address a) {
  if (document_ == nullptr) return;
  cursor_ = a;
  listing::ListingModel& listing = document_->listing();
  const program::Function* f = listing.function_containing(a);
  if (f == nullptr) {
    if (cancel_) cancel_->store(true);
    if (save_timer_->isActive()) save_arrangement();
    pending_ = decompiling_ = structuring_ = 0;
    structure_.reset();
    shown_ = nullptr;
    shown_entry_.reset();
    flow_.reset();
    content_.reset();
    drawn_.clear();
    drawn_of_block_.clear();
    function_name_.clear();
    view_->set_scene(nullptr, nullptr);
    show_message({});
    show_state(tr("No function here"), tr("Put the cursor in a function to see its blocks and how control flows between them."));
    Q_EMIT title_changed();
    return;
  }
  if (f == shown_) {
    focus_cursor(a);
    return;
  }
  load(*f, a);
}

// --- Building -------------------------------------------------------------------------------

void FunctionGraphTab::load(const program::Function& f, Address a) {
  listing::ListingModel& listing = document_->listing();
  const bool same = shown_entry_ && *shown_entry_ == f.entry;
  if (!same && save_timer_->isActive()) save_arrangement();
  shown_ = &f;
  shown_entry_ = f.entry;
  cursor_ = a;
  if (!same) show_message({});  // a note was about the function before
  function_name_ = f.symbol != nullptr ? QString::fromStdString(listing.symbols().name(*f.symbol)) : QString::fromStdString(f.entry.str());
  Q_EMIT title_changed();
  auto flow = analysis::function_flow_graph(listing, f);
  if (!flow) {
    if (cancel_) cancel_->store(true);
    pending_ = decompiling_ = structuring_ = 0;
    structure_.reset();
    flow_.reset();
    content_.reset();
    drawn_.clear();
    drawn_of_block_.clear();
    view_->set_scene(nullptr, nullptr);
    show_message({});
    show_state(tr("No instruction at %1's entry").arg(function_name_), tr("Disassemble its entry point to see its blocks."));
    return;
  }
  flow_ = std::make_shared<analysis::FlowGraph>(std::move(*flow));
  regions_known_ = false;
  // Nested Code's structure is of this graph: asked for again (the document keeps it by graph).
  structure_.reset();
  structure_error_.clear();
  structuring_ = 0;
  if (!same) load_arrangement();
  keep_view_ = same;
  build_content();
}

void FunctionGraphTab::build_content() {
  const QString view = arrangement_.view;
  conditions_.clear();
  if (view == QStringLiteral("c") || view == QStringLiteral("high-pcode")) {
    // From the decompile, which the program's pool does; the graph waits for it.
    const std::uint64_t request = ++next_request_;
    decompiling_ = request;
    Q_EMIT state_changed();
    if (view_->scene() == nullptr) show_state(tr("Decompiling %1").arg(function_name_), {}, true);
    QPointer<FunctionGraphTab> self(this);
    const bool c = view == QStringLiteral("c");
    (void)document_->decompile(*shown_, [self, request, c](std::shared_ptr<const DecompiledResult> result) {
      if (!self || self->decompiling_ != request) return;
      self->decompiling_ = 0;
      self->build_text(result, c);
      self->arrange(self->keep_view_);
    });
    return;
  }
  if (view == QStringLiteral("summary")) {
    build_summary();
  } else {
    build_rows(view == QStringLiteral("raw-pcode"));
  }
  arrange(keep_view_);
}

void FunctionGraphTab::build_rows(bool pcode) {
  listing::ListingModel& listing = document_->listing();
  RowPainter painter;
  set_code_font(painter, store_);
  // Kept by every block laid out by them: a laid row's fields name theirs by views into these.
  const settings::StringList fields = store_.get(keys::graph_function_fields);
  // The address column as wide as this program's addresses and a character and a half more, as
  // the listing fits its own (Ghidra's 50 cuts eight digits short).
  const int widest = listing::widest_address(listing.program());
  const int address_chars = widest > 0 ? widest : 8;
  const int address_width = static_cast<int>(std::ceil((address_chars + 1.5) * kGhidraCharWidth));
  // The mnemonic column as wide as this function's longest mnemonic (Ghidra's 37 cuts ENDBR64);
  // the spacer after it keeps the operands apart.
  double mnemonic = 0;
  program::InstructionReader& reader = listing.instruction_reader();
  for (const analysis::CodeBlock& block : flow_->blocks) {
    for (std::optional<Address> at = block.first; at && *at <= block.last; at = listing.next_instruction(*at)) {
      const program::InstructionReader::Stored* stored = reader.find(*at);
      if (stored == nullptr) continue;
      if (auto in = reader.view(*stored)) mnemonic = std::max(mnemonic, painter.metrics().horizontalAdvance(QString::fromStdString((*in)->mnemonic)));
    }
  }
  const listing::GraphWidths least{.address = address_width, .mnemonic = static_cast<int>(std::ceil(mnemonic / painter.scale()))};
  auto shared_formats =
      std::make_shared<listing::Formats>(listing::graph_formats(listing.formats(), std::vector<std::string>(fields.begin(), fields.end()), least));
  listing::Formats& formats = *shared_formats;
  if (pcode) {
    // Raw p-code: the listing's PCode field on a row of its own under each instruction, from
    // the mnemonic's column on.
    int x = 0;
    for (const listing::RowSpec& row : formats[listing::Formats::CodeUnit].rows) {
      for (const listing::FieldSpec& field : row.fields) {
        if (field.name == "Mnemonic") x = field.x;
      }
    }
    const int at = static_cast<int>(formats[listing::Formats::CodeUnit].rows.size());
    formats.insert_row(listing::Formats::CodeUnit, at);
    formats.insert_field(listing::Formats::CodeUnit, at, 0, listing::FieldSpec{.name = "PCode", .x = x, .width = 520});
  }
  width_ = 0;
  for (const listing::RowSpec& row : formats[listing::Formats::CodeUnit].rows) {
    if (!row.fields.empty() && row.fields.front().name != "PCode") width_ = std::max(width_, (row.fields.back().x + row.fields.back().width) * painter.scale());
  }
  blocks_.clear();
  const double columns = width_;
  const bool repeated = store_.get(keys::graph_function_repeated_rows);
  for (const analysis::CodeBlock& block : flow_->blocks) {
    auto b = std::make_shared<BlockContent>();
    b->formats = shared_formats;
    int instructions = 0;
    std::optional<double> indent;  // the leftmost its addresses start, which are right-justified
    for (std::optional<Address> at = block.first; at && *at <= block.last; at = listing.next_instruction(*at)) {
      std::optional<listing::Layout> layout = listing.layout_with(*at, formats);
      if (!layout) continue;
      BlockContent::Row& row = b->rows.emplace_back();
      row.address = *at;
      row.laid.layout = std::move(*layout);
      painter.place(row.laid);
      if (!repeated) drop_repeated_rows(row.laid, *at == block.first, listing.symbols_at(*at).size());
      // A text takes what's empty beside it, a space short of the next one.
      double edge = columns;
      for (const RowField& field : row.laid.placed) edge = std::max(edge, field.x + field.width);
      painter.give_room(row.laid, edge);
      row.top = b->lines;
      b->lines += row.laid.lines;
      ++instructions;
      std::vector<double> extent(static_cast<std::size_t>(row.laid.lines), 0);
      for (const RowField& field : row.laid.placed) {
        const bool address = row.laid.layout.fields[static_cast<std::size_t>(field.field)].name == "Address";
        for (std::size_t k = 0; k < field.lines.size(); ++k) {
          const QString text = RowPainter::line_text(field.lines[k]);
          if (text.trimmed().isEmpty()) continue;
          if (address) indent = std::min(indent.value_or(field.x + field.width), painter.text_left(row.laid, field, k));
          const double w = std::min(field.lines[k].room, painter.metrics().horizontalAdvance(text));
          auto& e = extent[static_cast<std::size_t>(field.top) + k];
          e = std::max(e, field.x + w);
          b->search += text + QLatin1Char(' ');
        }
      }
      for (double e : extent) {
        width_ = std::max(width_, e);
        b->extents.push_back(e);
      }
      b->search += QLatin1Char('\n');
    }
    b->indent = indent.value_or(0);
    b->name = QString::fromStdString(block.first.str());
    b->summary = tr("%n instruction(s)", nullptr, instructions);
    blocks_.push_back(std::move(b));
  }
  head_blocks(blocks_, *flow_, listing, block_lines_);
}

void FunctionGraphTab::build_text(const std::shared_ptr<const DecompiledResult>& result, bool c) {
  if (result == nullptr || result->function == nullptr) {
    // No C: the blocks as disassembly, and why.
    build_rows(false);
    show_message(tr("Can't decompile %1: its blocks are shown as disassembly").arg(function_name_));
    message_->setToolTip(result != nullptr ? result->error : QString());
    return;
  }
  const decomp::DecodedFunction& d = *result->function;
  const QFont font = code_font(store_);
  const QFontMetricsF metrics(font);
  blocks_.clear();
  for (const analysis::CodeBlock& block : flow_->blocks) {
    auto b = std::make_shared<BlockContent>();
    b->name = QString::fromStdString(block.first.str());
    blocks_.push_back(std::move(b));
  }
  const graph::Vertex entry = flow_->entry == graph::kNoVertex ? 0 : flow_->entry;
  const auto add_line = [&](graph::Vertex v, std::vector<BlockContent::Run> runs, std::optional<Address> at) {
    BlockContent& b = *blocks_[v];
    QString text;
    for (const BlockContent::Run& r : runs) text += r.text;
    b.search += text + QLatin1Char('\n');
    b.extents.push_back(metrics.horizontalAdvance(text));
    b.text.push_back(std::move(runs));
    b.text_at.push_back(at);
    ++b.lines;
  };
  if (c) {
    // Each line of C in every block it has code in, without its indent or the brace that opens
    // or closes a body; what's left of a line that was only those (an else, a do) goes. A
    // declaration has no code: they go in the entry, as many to a line as fit.
    const auto plain = [](const QString& text) { return text.trimmed(); };
    std::vector<std::vector<BlockContent::Run>> declarations;
    std::map<graph::Vertex, std::set<std::pair<QString, Address>>> shown_at;
    const auto flush_declarations = [&] {
      std::vector<BlockContent::Run> line;
      double extent = 0;
      const double room = metrics.horizontalAdvance(QLatin1Char('0')) * 48;
      for (std::vector<BlockContent::Run>& declared : declarations) {
        double e = 0;
        for (const BlockContent::Run& r : declared) e += metrics.horizontalAdvance(r.text);
        if (!line.empty() && extent + e > room) {
          add_line(entry, std::move(line), std::nullopt);
          line.clear();
          extent = 0;
        }
        if (!line.empty()) {
          line.push_back({QStringLiteral(" "), {}});
          extent += metrics.horizontalAdvance(QLatin1Char(' '));
        }
        for (BlockContent::Run& r : declared) line.push_back(std::move(r));
        extent += e;
      }
      if (!line.empty()) add_line(entry, std::move(line), std::nullopt);
      declarations.clear();
    };
    for (const decomp::CLine& line : d.lines) {
      std::size_t from = 0, to = line.tokens.size();
      const auto blank = [&](std::size_t i) { return plain(QString::fromStdString(line.tokens[i].text)).isEmpty(); };
      while (from < to && blank(from)) ++from;
      while (to > from && blank(to - 1)) --to;
      if (from < to && plain(QString::fromStdString(line.tokens[from].text)) == QStringLiteral("}")) ++from;
      if (from < to && plain(QString::fromStdString(line.tokens[to - 1].text)) == QStringLiteral("{")) --to;
      while (from < to && blank(from)) ++from;
      while (to > from && blank(to - 1)) --to;
      if (from == to) continue;
      std::vector<BlockContent::Run> runs;
      std::map<graph::Vertex, Address> in;  // the blocks it has code in, and its first address in each
      bool declares = false, labels = true;
      QString text;
      for (std::size_t i = from; i < to; ++i) {
        const decomp::CToken& t = line.tokens[i];
        runs.push_back({QString::fromStdString(t.text), themed(syntax_color_token(t))});
        text += runs.back().text;
        std::optional<Address> a = t.address;
        if (!a && d.tree && t.op >= 0) {
          const int op = d.tree->op(static_cast<std::uint32_t>(t.op));
          if (op >= 0) a = d.tree->ops[static_cast<std::size_t>(op)].address;
        }
        if (a) {
          if (const graph::Vertex v = block_at(*a); v != graph::kNoVertex) {
            auto [it, made] = in.try_emplace(v, *a);
            if (!made && *a < it->second) it->second = *a;
          }
        }
        declares = declares || t.symbol != 0;
        labels = labels && (t.kind == decomp::CToken::Kind::Label || plain(QString::fromStdString(t.text)).isEmpty() || plain(QString::fromStdString(t.text)) == QStringLiteral(":"));
      }
      const QString shown = plain(text);
      if (shown == QStringLiteral("else") || shown == QStringLiteral("do")) continue;
      if (labels) continue;  // a goto's target: its block's header names it
      if (in.empty()) {
        // A declaration, not the function's signature.
        if (declares && shown.endsWith(QLatin1Char(';'))) declarations.push_back(std::move(runs));
        continue;
      }
      if (!declarations.empty()) flush_declarations();
      for (const auto& [v, a] : in) {
        // Two statements of one instruction (two returns of one RET) show once.
        if (shown_at[v].emplace(shown, a).second) add_line(v, runs, a);
      }
    }
    if (!declarations.empty()) flush_declarations();
    find_conditions(d);
  } else if (d.tree) {
    // High p-code: each op in the block of its address, in address order.
    const decomp::HighTree& tree = *d.tree;
    decomp::HighFormat format;
    const listing::ListingModel* m = &document_->listing();
    format.register_name = [m](Address a, int size) {
      const program::Register* reg = m->program().registers().at(a.space, a.offset, size);
      return reg != nullptr ? reg->name : std::string();
    };
    format.symbol_name = [m](std::uint64_t id) {
      const program::Symbol* symbol = m->symbols().find(static_cast<std::int64_t>(id));
      return symbol != nullptr ? m->symbols().shown_name(*symbol) : std::string();
    };
    std::vector<int> order(tree.ops.size());
    std::iota(order.begin(), order.end(), 0);
    std::ranges::stable_sort(order, [&](int x, int y) {
      const decomp::HighOp& a = tree.ops[static_cast<std::size_t>(x)];
      const decomp::HighOp& b = tree.ops[static_cast<std::size_t>(y)];
      return a.address != b.address ? a.address < b.address : a.order < b.order;
    });
    for (int i : order) {
      const decomp::HighOp& op = tree.ops[static_cast<std::size_t>(i)];
      const graph::Vertex v = block_at(op.address);
      if (v == graph::kNoVertex) continue;
      std::vector<BlockContent::Run> runs;
      for (const decomp::HighRun& r : decomp::high_op_runs(tree, i, format)) runs.push_back({QString::fromStdString(r.text), themed(style_token(high_style(r.kind)))});
      add_line(v, std::move(runs), op.address);
    }
  }
  width_ = 0;
  for (const auto& b : blocks_) {
    const auto v = static_cast<graph::Vertex>(&b - blocks_.data());
    if (b->lines == 0 && c) {
      // No C of its own: a lone jump, or code the decompiler folded into another block.
      const std::optional<Address> second = document_->listing().next_instruction(flow_->blocks[v].first);
      bool jump = !second || *second > flow_->blocks[v].last;  // one instruction
      for (graph::EdgeId e : flow_->graph.out(v)) jump = jump && analysis::edge_role(*flow_, e) == analysis::EdgeRole::Jump;
      add_line(v, {{jump ? tr("jump only") : tr("no C of its own"), themed("graph.edge_label")}}, std::nullopt);
    } else if (b->lines == 0) {
      add_line(v, {{b->name, themed("graph.edge_label")}}, std::nullopt);
    }
    b->summary = tr("%n line(s)", nullptr, b->lines);
    for (double e : b->extents) width_ = std::max(width_, e);
  }
  width_ = std::max(width_, metrics.horizontalAdvance(QLatin1Char('0')) * 12);
  head_blocks(blocks_, *flow_, document_->listing(), block_lines_);
}

void FunctionGraphTab::find_conditions(const decomp::DecodedFunction& d) {
  conditions_.assign(flow_->blocks.size(), std::nullopt);
  if (!d.tree) return;
  const decomp::HighTree& tree = *d.tree;
  // The tokens in order, and where a conditional branch's keyword (if, while, for) is.
  std::vector<const decomp::CToken*> tokens;
  std::map<int, std::size_t> keyword;
  for (const decomp::CLine& line : d.lines) {
    for (const decomp::CToken& t : line.tokens) {
      const QString word = QString::fromStdString(t.text).trimmed().section(QLatin1Char(' '), -1);
      if (t.op >= 0 && (word == QStringLiteral("if") || word == QStringLiteral("while") || word == QStringLiteral("for"))) keyword.try_emplace(t.op, tokens.size());
      tokens.push_back(&t);
    }
  }
  // The text in the brackets after a keyword; a for's middle part.
  const auto condition = [&](std::size_t at) -> QString {
    const bool for_loop = QString::fromStdString(tokens[at]->text).trimmed() == QStringLiteral("for");
    std::size_t open = at + 1;
    while (open < tokens.size() && tokens[open]->open < 0) ++open;
    if (open >= tokens.size()) return {};
    QString part;
    std::vector<QString> parts;
    int depth = 0;
    for (std::size_t i = open + 1; i < tokens.size(); ++i) {
      const decomp::CToken& t = *tokens[i];
      if (t.close == tokens[open]->open) break;
      if (t.open >= 0) ++depth;
      if (t.close >= 0) --depth;
      if (for_loop && depth == 0 && QString::fromStdString(t.text).trimmed() == QStringLiteral(";")) {
        parts.push_back(part);
        part.clear();
        continue;
      }
      part += QString::fromStdString(t.text);
    }
    parts.push_back(part);
    return (for_loop ? (parts.size() == 3 ? parts[1] : QString()) : parts.front()).simplified();
  };
  for (const decomp::HighOp& op : tree.ops) {
    if (op.code != kCbranch || op.block < 0 || static_cast<std::size_t>(op.block) >= tree.blocks.size()) continue;
    const graph::Vertex from = block_at(op.address);
    if (from == graph::kNoVertex) continue;
    // The decompiler's second edge out is the one its condition, as the C prints it, holds on.
    const decomp::HighBlock& block = tree.blocks[static_cast<std::size_t>(op.block)];
    if (block.out.size() != 2 || block.out[1] < 0 || static_cast<std::size_t>(block.out[1]) >= tree.blocks.size()) continue;
    const decomp::HighBlock& holds = tree.blocks[static_cast<std::size_t>(block.out[1])];
    std::optional<Address> start;
    if (!holds.ops.empty()) start = tree.ops[static_cast<std::size_t>(holds.ops.front())].address;
    else if (!holds.cover.empty()) start = holds.cover.front().first;
    const graph::Vertex target = start ? block_at(*start) : graph::kNoVertex;
    graph::Vertex taken = graph::kNoVertex, fall = graph::kNoVertex;
    for (graph::EdgeId e : flow_->graph.out(from)) {
      const analysis::EdgeRole role = analysis::edge_role(*flow_, e);
      if (role == analysis::EdgeRole::True) taken = flow_->graph.edge(e).to;
      if (role == analysis::EdgeRole::False) fall = flow_->graph.edge(e).to;
    }
    if (taken == graph::kNoVertex || fall == graph::kNoVertex || taken == fall || target == graph::kNoVertex) continue;
    // Where an edge leads: on through blocks the decompiler left out (a lone NOP before a
    // shared exit), each with one way out.
    const auto left_out = [&](graph::Vertex v) {
      const Address a = flow_->blocks[v].first;
      return std::ranges::none_of(tree.blocks, [&](const decomp::HighBlock& b) {
        return std::ranges::any_of(b.cover, [&](const auto& range) { return range.first <= a && a <= range.second; });
      });
    };
    const auto leads_to = [&](graph::Vertex v) {
      for (int step = 0; step < 4 && v != target && left_out(v); ++step) {
        const auto out = flow_->graph.out(v);
        if (out.size() != 1) break;
        v = flow_->graph.edge(out.front()).to;
      }
      return v == target;
    };
    const bool on_taken = leads_to(taken), on_fall = leads_to(fall);
    if (on_taken == on_fall) continue;
    const auto at = keyword.find(static_cast<int>(op.uniq));
    conditions_[from] = Condition{at != keyword.end() ? condition(at->second) : QString(), on_taken};
  }
}

QString FunctionGraphTab::case_label(graph::Vertex block) const {
  const listing::ListingModel& listing = document_->listing();
  const auto& symbols = listing.symbols_by_address();
  const auto here = symbols.find(flow_->blocks[block].first);
  if (here == symbols.end()) return {};
  std::vector<std::string> cases;  // in hex, without the 0x
  bool other = false;
  for (const program::Symbol* sym : here->second) {
    const std::string name = listing.symbols().name(*sym);
    if (name.starts_with("caseD_")) cases.push_back(name.substr(6));
    other = other || name == "default";
  }
  std::ranges::sort(cases, [](const std::string& a, const std::string& b) { return a.size() != b.size() ? a.size() < b.size() : a < b; });
  cases.erase(std::unique(cases.begin(), cases.end()), cases.end());
  QStringList out;
  for (const std::string& value : cases) out << QStringLiteral("0x") + QString::fromStdString(value);
  const QString named = out.isEmpty() ? QString() : QStringLiteral("case ") + out.join(QStringLiteral(", "));
  if (!other) return named;
  return named.isEmpty() ? QStringLiteral("default") : named + QStringLiteral(", default");
}

void FunctionGraphTab::build_summary() {
  // A block's name, its size and what it calls.
  listing::ListingModel& listing = document_->listing();
  const QFont font = code_font(store_);
  const QFontMetricsF metrics(font);
  blocks_.clear();
  width_ = metrics.horizontalAdvance(QLatin1Char('0')) * 16;
  const auto& symbols = listing.symbols_by_address();
  // What the function calls, from the one call API: a thunk folded into its target.
  const analysis::calls::ListingReader reader(listing);
  std::vector<std::pair<Address, QString>> sites;  ///< each call site, and what it calls
  if (shown_ != nullptr) {
    for (const analysis::calls::Call& call : analysis::calls::callees(reader, *shown_, analysis::calls::Filter{})) {
      const QString called = call.callee == nullptr ? QString()
                             : call.callee->symbol != nullptr ? QString::fromStdString(listing.symbols().name(*call.callee->symbol))
                                                              : QString::fromStdString(call.callee->entry.str());
      for (const analysis::calls::Site& site : call.sites) sites.emplace_back(site.from, called);
    }
  }
  for (const analysis::CodeBlock& block : flow_->blocks) {
    auto b = std::make_shared<BlockContent>();
    QString name = QString::fromStdString(block.first.str());
    if (auto it = symbols.find(block.first); it != symbols.end() && !it->second.empty()) {
      name = QString::fromStdString(listing.symbols().name(*it->second.front())) + QStringLiteral("  ") + name;
    }
    int instructions = 0;
    QStringList calls;
    for (std::optional<Address> at = block.first; at && *at <= block.last; at = listing.next_instruction(*at)) ++instructions;
    for (const auto& [from, called] : sites) {
      if (from.space == block.first.space && block.first <= from && from <= block.last && !called.isEmpty() && !calls.contains(called)) calls << called;
    }
    // The name only where the header's rows are asked for too: the header says it.
    std::vector<QString> lines{name, tr("%n instruction(s)", nullptr, instructions)};
    if (!store_.get(keys::graph_function_repeated_rows)) lines.erase(lines.begin());
    if (!calls.isEmpty()) lines.push_back(tr("calls %1").arg(calls.size() > 3 ? calls.mid(0, 3).join(QStringLiteral(", ")) + tr(", +%1").arg(calls.size() - 3) : calls.join(QStringLiteral(", "))));
    for (std::size_t i = 0; i < lines.size(); ++i) {
      const bool named = i == 0 && lines.size() > 1 && lines[0] == name;
      b->text.push_back({{lines[i], named ? themed("listing.label_primary") : QColor()}});
      b->text_at.push_back(i == 0 ? std::optional<Address>(block.first) : std::nullopt);
      b->extents.push_back(metrics.horizontalAdvance(lines[i]));
      width_ = std::max(width_, b->extents.back());
      b->search += lines[i] + QLatin1Char('\n');
      ++b->lines;
    }
    b->name = name;
    b->summary = tr("%n instruction(s)", nullptr, instructions);
    blocks_.push_back(std::move(b));
  }
  head_blocks(blocks_, *flow_, listing, block_lines_);
}

// --- Regions, folds and groups ----------------------------------------------------------------

const std::vector<FunctionGraphTab::Region>& FunctionGraphTab::regions() {
  if (regions_known_ || flow_ == nullptr) return regions_;
  regions_known_ = true;
  regions_.clear();
  const graph::Digraph& g = flow_->graph;
  const std::vector<graph::Vertex> roots{flow_->entry == graph::kNoVertex ? 0 : flow_->entry};
  const graph::DominatorTree dom = graph::DominatorTree::build(g, roots);
  const graph::DominatorTree post = graph::DominatorTree::build_post(g);
  const graph::LoopForest loops = graph::find_loops(g, dom, roots);
  std::set<std::vector<graph::Vertex>> seen;
  for (const graph::Loop& loop : loops.loops) {
    if (loop.body.size() < 2 || !seen.insert(loop.body).second) continue;
    regions_.push_back({QStringLiteral("loop"), loop.header, loop.body, 0});
  }
  // A branch and what lies between it and its join (its immediate post-dominator): if/else,
  // or a switch when it's a computed jump or goes more than two ways.
  for (graph::Vertex e = 0; e < g.size(); ++e) {
    std::set<graph::Vertex> successors;
    bool computed = false;
    for (graph::EdgeId out : g.out(e)) {
      successors.insert(g.edge(out).to);
      computed = computed || analysis::edge_role(*flow_, out) == analysis::EdgeRole::Computed;
    }
    if (successors.size() < 2 || !dom.reached(e)) continue;
    const graph::Vertex join = post.idom(e);
    std::vector<graph::Vertex> blocks;
    for (graph::Vertex b = 0; b < g.size(); ++b) {
      if (b != join && dom.dominates(e, b) && (join == graph::kNoVertex || post.dominates(join, b))) blocks.push_back(b);
    }
    if (blocks.size() < 2 || !seen.insert(blocks).second) continue;
    regions_.push_back({computed || successors.size() > 2 ? QStringLiteral("switch") : QStringLiteral("if"), e, std::move(blocks), 0});
  }
  // Any other single-entry, single-exit region of the program structure tree: the layout draws
  // each as one box, so folding one moves the rest without re-flowing it.
  const graph::RegionTree tree = graph::program_structure_tree(g, roots);
  for (std::size_t r = 1; r < tree.regions.size(); ++r) {
    std::vector<graph::Vertex> blocks = tree.vertices(static_cast<int>(r));
    if (blocks.size() < 2 || !seen.insert(blocks).second) continue;
    const graph::Vertex head = tree.regions[r].entry_vertex != graph::kNoVertex ? tree.regions[r].entry_vertex : blocks.front();
    regions_.push_back({QStringLiteral("region"), head, std::move(blocks), 0});
  }
  std::ranges::stable_sort(regions_, [](const Region& a, const Region& b) { return a.blocks.size() < b.blocks.size(); });
  for (Region& r : regions_) {
    for (const Region& other : regions_) {
      if (other.blocks.size() > r.blocks.size() && std::ranges::includes(other.blocks, r.blocks)) ++r.depth;
    }
  }
  return regions_;
}

std::vector<graph::Vertex> FunctionGraphTab::group_blocks(const Group& g) const {
  // Each start's block now: one moved by an edit still finds the block over it.
  std::set<graph::Vertex> out;
  for (const Address& a : g.starts) {
    if (const graph::Vertex b = block_at(a); b != graph::kNoVertex) out.insert(b);
  }
  return {out.begin(), out.end()};
}

namespace {

QString region_label(const FunctionGraphTab::Region& r, const analysis::FlowGraph& flow) {
  const QString at = QString::fromStdString(flow.blocks[r.head].first.str());
  if (r.kind == QStringLiteral("loop")) return QObject::tr("loop at %1").arg(at);
  if (r.kind == QStringLiteral("switch")) return QObject::tr("switch at %1").arg(at);
  if (r.kind == QStringLiteral("region")) return QObject::tr("region at %1").arg(at);
  return QObject::tr("if/else at %1").arg(at);
}

}  // namespace

void FunctionGraphTab::changed() {
  // The focused vertex stays put, by its first block, unless the change named what should.
  if (!anchor_) {
    const graph::Vertex v = view_->focused();
    if (v < drawn_.size() && !drawn_[v].blocks.empty()) anchor_on(*std::ranges::min_element(drawn_[v].blocks));
  }
  save_arrangement();
  analysis_.reset();
  arrange(true);
}

void FunctionGraphTab::anchor_on(graph::Vertex block) {
  const graph::Vertex v = vertex_of(block);
  if (v == graph::kNoVertex || view_->scene() == nullptr || v >= view_->scene()->graph.size()) {
    anchor_.reset();
    return;
  }
  anchor_ = Anchor{block, view_->to_view(view_->vertex_rect(v).topLeft())};
}

bool FunctionGraphTab::fold() {
  const graph::Vertex v = view_->focused();
  if (flow_ == nullptr || v >= drawn_.size()) return false;
  std::vector<graph::Vertex> now = drawn_[v].blocks;
  std::ranges::sort(now);
  for (const Region& r : regions()) {
    if (r.blocks.size() <= now.size() || !std::ranges::includes(r.blocks, now)) continue;
    // That region folded: an existing group of it again, or a new one; its card where its first
    // block was.
    anchor_on(r.blocks.front());
    for (Group& g : arrangement_.groups) {
      if (group_blocks(g) == r.blocks) {
        g.folded = true;
        changed();
        return true;
      }
    }
    Group g;
    for (graph::Vertex b : r.blocks) g.starts.push_back(flow_->blocks[b].first);
    g.label = region_label(r, *flow_);
    g.kind = r.kind;
    arrangement_.groups.push_back(std::move(g));
    changed();
    return true;
  }
  return false;
}

bool FunctionGraphTab::unfold() {
  const graph::Vertex v = view_->focused();
  if (v >= drawn_.size() || drawn_[v].group < 0) return false;
  anchor_on(*std::ranges::min_element(drawn_[v].blocks));  // its first block where its card was
  arrangement_.groups[static_cast<std::size_t>(drawn_[v].group)].folded = false;
  changed();
  return true;
}

bool FunctionGraphTab::regroup() {
  const graph::Vertex v = view_->focused();
  if (flow_ == nullptr || v >= drawn_.size() || drawn_[v].blocks.empty()) return false;
  const graph::Vertex block = drawn_[v].blocks.front();
  // The smallest group of the block that's open.
  Group* best = nullptr;
  std::size_t size = 0;
  for (Group& g : arrangement_.groups) {
    if (g.folded) continue;
    const std::vector<graph::Vertex> blocks = group_blocks(g);
    if (!std::ranges::binary_search(blocks, block)) continue;
    if (best == nullptr || blocks.size() < size) {
      best = &g;
      size = blocks.size();
    }
  }
  if (best == nullptr) return false;
  best->folded = true;
  changed();
  return true;
}

void FunctionGraphTab::fold_to_depth(int depth) {
  if (flow_ == nullptr) return;
  for (const Region& r : regions()) {
    if (r.depth != depth) continue;
    bool there = false;
    for (Group& g : arrangement_.groups) {
      if (group_blocks(g) == r.blocks) {
        g.folded = there = true;
      }
    }
    if (there) continue;
    Group g;
    for (graph::Vertex b : r.blocks) g.starts.push_back(flow_->blocks[b].first);
    g.label = region_label(r, *flow_);
    g.kind = r.kind;
    arrangement_.groups.push_back(std::move(g));
  }
  changed();
}

bool FunctionGraphTab::fold_others() {
  const graph::Vertex v = view_->focused();
  if (flow_ == nullptr || v >= drawn_.size() || drawn_[v].blocks.empty()) return false;
  const graph::Vertex block = drawn_[v].blocks.front();
  // The biggest regions without the block, each folded unless a bigger one without it holds it.
  const std::vector<Region>& all = regions();
  const std::size_t groups = arrangement_.groups.size();
  for (const Region& r : all) {
    if (std::ranges::binary_search(r.blocks, block)) continue;
    const bool held = std::ranges::any_of(all, [&](const Region& o) {
      return o.blocks.size() > r.blocks.size() && !std::ranges::binary_search(o.blocks, block) && std::ranges::includes(o.blocks, r.blocks);
    });
    if (held) continue;
    Group g;
    for (graph::Vertex b : r.blocks) g.starts.push_back(flow_->blocks[b].first);
    g.label = region_label(r, *flow_);
    g.kind = r.kind;
    arrangement_.groups.push_back(std::move(g));
  }
  if (arrangement_.groups.size() == groups) return false;
  changed();
  return true;
}

bool FunctionGraphTab::unfold_all() {
  if (std::ranges::none_of(arrangement_.groups, &Group::folded)) return false;
  for (Group& g : arrangement_.groups) g.folded = false;
  changed();
  return true;
}

void FunctionGraphTab::group_selected(const QString& label) {
  if (flow_ == nullptr) return;
  std::vector<graph::Vertex> picked = view_->selected();
  if (picked.empty() && view_->focused() != graph::kNoVertex) picked.push_back(view_->focused());
  std::set<graph::Vertex> blocks;
  for (graph::Vertex v : picked) {
    if (v < drawn_.size()) blocks.insert(drawn_[v].blocks.begin(), drawn_[v].blocks.end());
  }
  if (blocks.size() < 2) return;
  Group g;
  for (graph::Vertex b : blocks) g.starts.push_back(flow_->blocks[b].first);
  g.label = label.isEmpty() ? tr("Group") : label;
  g.kind = QStringLiteral("group");
  arrangement_.groups.push_back(std::move(g));
  view_->set_selected({});
  changed();
}

bool FunctionGraphTab::add_to_group() {
  const graph::Vertex v = view_->focused();
  if (flow_ == nullptr || v >= drawn_.size() || drawn_[v].group < 0) return false;
  if (std::ranges::none_of(view_->selected(), [&](graph::Vertex picked) { return picked < drawn_.size() && picked != v; })) return false;
  Group& g = arrangement_.groups[static_cast<std::size_t>(drawn_[v].group)];
  for (graph::Vertex picked : view_->selected()) {
    if (picked >= drawn_.size() || picked == v) continue;
    for (graph::Vertex b : drawn_[picked].blocks) g.starts.push_back(flow_->blocks[b].first);
  }
  view_->set_selected({});
  changed();
  return true;
}

bool FunctionGraphTab::remove_from_group() {
  if (flow_ == nullptr) return false;
  std::vector<graph::Vertex> picked = view_->selected();
  if (picked.empty() && view_->focused() != graph::kNoVertex) picked.push_back(view_->focused());
  std::set<program::Address> gone;
  for (const graph::Vertex v : picked) {
    if (v >= drawn_.size()) continue;
    for (const graph::Vertex b : drawn_[v].blocks) gone.insert(flow_->blocks[b].first);
  }
  if (gone.empty()) return false;
  bool any = false;
  for (Group& g : arrangement_.groups) {
    const std::size_t before = g.starts.size();
    std::erase_if(g.starts, [&](program::Address a) { return gone.contains(a); });
    any = any || g.starts.size() != before;
  }
  if (!any) return false;
  std::erase_if(arrangement_.groups, [](const Group& g) { return g.starts.size() < 2; });
  view_->set_selected({});
  changed();
  return true;
}

bool FunctionGraphTab::reset_arrangement() {
  if (flow_ == nullptr) return false;
  if (arrangement_.groups.empty() && arrangement_.moved.empty() && arrangement_.only.kind.isEmpty()) return false;
  // Ghidra's Reset Graph: what was moved and grouped goes; how blocks show stays.
  arrangement_.groups.clear();
  arrangement_.moved.clear();
  arrangement_.only = Only{};
  keep_view_ = false;
  changed();
  return true;
}

void FunctionGraphTab::go_to_entry() {
  if (!shown_entry_ || source_ == nullptr || source_->view() == nullptr) return;
  source_->view()->go_to(*shown_entry_);
}

bool FunctionGraphTab::select_from_edges(bool hovered) {
  if (flow_ == nullptr || view_->scene() == nullptr || source_ == nullptr || source_->view() == nullptr) return false;
  const std::vector<graph::EdgeId> edges = view_->highlighted_edges(hovered);
  if (edges.empty()) return false;
  const graph::Digraph& drawn = view_->scene()->graph;
  program::AddressSet set;
  const auto add = [&](graph::Vertex v) {
    if (v >= drawn_.size()) return;
    for (const graph::Vertex b : drawn_[v].blocks) set.add(flow_->blocks[b].first, flow_->blocks[b].last);
  };
  for (const graph::EdgeId e : edges) {
    if (e >= drawn.edge_count()) continue;
    add(drawn.edge(e).from);
    add(drawn.edge(e).to);
  }
  if (set.empty()) return false;
  source_->view()->set_selection(std::move(set));
  return true;
}

bool FunctionGraphTab::show_only(const QString& kind) {
  if (flow_ == nullptr) return false;
  if (kind.isEmpty() && arrangement_.only.kind.isEmpty()) return false;
  Only only;
  only.kind = kind;
  const graph::Vertex v = view_->focused();
  if (!kind.isEmpty()) {
    if (v >= drawn_.size() || drawn_[v].blocks.empty()) return false;
    only.a = flow_->blocks[drawn_[v].blocks.front()].first;
    if (kind == QStringLiteral("paths")) {
      // From the other selected block, or else from the entry.
      for (graph::Vertex picked : view_->selected()) {
        if (picked != v && picked < drawn_.size() && !drawn_[picked].blocks.empty()) only.b = flow_->blocks[drawn_[picked].blocks.front()].first;
      }
      if (!only.b) only.b = flow_->blocks[flow_->entry == graph::kNoVertex ? 0 : flow_->entry].first;
    }
  }
  arrangement_.only = only;
  changed();
  return true;
}

QString FunctionGraphTab::showing() const { return arrangement_.only.kind; }

QString FunctionGraphTab::block_view() const { return arrangement_.view; }

bool FunctionGraphTab::set_block_view(const QString& view) {
  if (view == arrangement_.view) return false;
  arrangement_.view = view;
  sync_body_switch();
  // Remembered: every function graph shows it, and the next one opens in it.
  if (QString::fromStdString(store_.get(keys::graph_function_view)) != view && store_.set(keys::graph_function_view.name, view.toStdString(), settings::Scope::User)) {
    (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
  }
  if (shown_ == nullptr || flow_ == nullptr) return true;  // the next one drawn has it
  keep_view_ = false;
  build_content();
  return true;
}

void FunctionGraphTab::view_setting_changed() {
  const QString view = QString::fromStdString(store_.get(keys::graph_function_view));
  if (view == arrangement_.view) return;  // set here
  arrangement_.view = view;
  sync_body_switch();
  if (shown_ == nullptr || flow_ == nullptr) return;
  keep_view_ = false;
  build_content();
}

void FunctionGraphTab::sync_body_switch() {
  bodies_->setExclusive(false);
  for (std::size_t i = 0; i < kBodies.size(); ++i) bodies_->button(static_cast<int>(i))->setChecked(kBodies[i].view == arrangement_.view.toStdString());
  bodies_->setExclusive(true);
}

QString FunctionGraphTab::body_name(std::string_view command) {
  const auto* body = std::ranges::find(kBodies, command, &Body::command);
  return body != kBodies.end() ? tr(body->name) : QString();
}

bool FunctionGraphTab::showing_body(std::string_view command) const {
  const auto* body = std::ranges::find(kBodies, command, &Body::command);
  return body != kBodies.end() && body->view == arrangement_.view.toStdString();
}

bool FunctionGraphTab::applies(std::string_view command) {
  if (command == "graph.unfold_all") return std::ranges::any_of(arrangement_.groups, &Group::folded);
  if (command == "graph.show_all") return !arrangement_.only.kind.isEmpty();
  // The rest are about the block that has the focus.
  const graph::Vertex v = view_->focused();
  if (flow_ == nullptr || v >= drawn_.size() || drawn_[v].blocks.empty()) return true;
  std::vector<graph::Vertex> blocks = drawn_[v].blocks;
  std::ranges::sort(blocks);
  const std::vector<graph::Vertex> selected = view_->selected();
  const bool others = std::ranges::any_of(selected, [v](graph::Vertex o) { return o != v; });
  if (command == "graph.fold") return std::ranges::any_of(regions(), [&](const Region& r) { return r.blocks.size() > blocks.size() && std::ranges::includes(r.blocks, blocks); });
  if (command == "graph.unfold") return drawn_[v].group >= 0;
  if (command == "graph.regroup") {
    return std::ranges::any_of(arrangement_.groups, [&](const Group& g) { return !g.folded && std::ranges::binary_search(group_blocks(g), blocks.front()); });
  }
  if (command == "graph.group") return others;
  if (command == "graph.add_to_group") return others && drawn_[v].group >= 0;
  if (command == "graph.clear_block_color") return block_color().has_value();
  if (command == "graph.ai.comment") return focused_summary().has_value();
  return true;
}

QString FunctionGraphTab::moved_key() const { return QString::fromStdString(store_.get(keys::graph_function_layout)) + QLatin1Char('/') + arrangement_.view; }

// --- What's drawn -------------------------------------------------------------------------------

void FunctionGraphTab::request_structure(bool keep_view) {
  const std::uint64_t request = ++next_request_;
  structuring_ = request;
  Q_EMIT state_changed();
  if (view_->scene() == nullptr) show_state(tr("Structuring %1").arg(function_name_), {}, true);
  QPointer<FunctionGraphTab> self(this);
  (void)document_->structure(*shown_, flow_->blocks.size(), analysis::structure_edges(document_->listing(), *flow_),
                             [self, request, keep_view](std::shared_ptr<const graph::Structure> structure, const QString& error) {
    if (!self || self->structuring_ != request) return;
    self->structuring_ = 0;
    self->structure_ = std::move(structure);
    if (self->structure_ == nullptr) self->structure_error_ = error.isEmpty() ? tr("it gave none") : error;
    if (self->state_title_.startsWith(tr("Structuring"))) self->show_state({});
    self->arrange(keep_view);
  });
}

void FunctionGraphTab::arrange(bool keep_view) {
  if (flow_ == nullptr || blocks_.size() != flow_->blocks.size()) return;
  summaries_drawn_ = false;
  // Nested Code is laid out from the decompiler's structure of the graph, asked for first.
  const std::string layout_kind = store_.get(keys::graph_function_layout);
  const bool nested = layout_kind == "nested-code" && structure_error_.isEmpty();
  if (nested && structure_ == nullptr) {
    if (structuring_ == 0) request_structure(keep_view);
    return;
  }
  listing::ListingModel& listing = document_->listing();
  const graph::Digraph& g = flow_->graph;
  const std::size_t n = g.size();
  // What Show Only leaves in.
  std::vector<bool> visible(n, true);
  const Only& only = arrangement_.only;
  const graph::Vertex a = only.a ? block_at(*only.a) : graph::kNoVertex;
  if (!only.kind.isEmpty() && a != graph::kNoVertex) {
    const graph::Vertex one[] = {a};
    if (only.kind == QStringLiteral("reaching")) {
      visible = graph::reaching(g, one);
    } else if (only.kind == QStringLiteral("reachable")) {
      visible = graph::reachable_from(g, one);
    } else if (only.kind == QStringLiteral("paths")) {
      const graph::Vertex b = only.b ? block_at(*only.b) : graph::kNoVertex;
      visible.assign(n, false);
      if (b != graph::kNoVertex) {
        visible[a] = visible[b] = true;
        for (graph::EdgeId e : graph::edges_between(g, b, a)) visible[g.edge(e).from] = visible[g.edge(e).to] = true;
      }
    } else if (only.kind == QStringLiteral("region")) {
      visible.assign(n, false);
      visible[a] = true;
      for (const Region& r : regions()) {
        if (!std::ranges::binary_search(r.blocks, a)) continue;
        for (graph::Vertex b : r.blocks) visible[b] = true;
        break;
      }
    }
  }
  // Folded groups first, the biggest first, each taking what isn't taken; then a vertex for
  // each block left. Drawn in the order of their first blocks, which is address order.
  // Built here, on screen once laid out: till then the view's vertices are the last arrangement's.
  std::vector<Drawn> drawn;
  std::vector<graph::Vertex> drawn_of_block(n, graph::kNoVertex);
  std::vector<int> owner(n, -1);
  std::vector<std::pair<std::size_t, std::vector<graph::Vertex>>> folded;
  for (std::size_t i = 0; i < arrangement_.groups.size(); ++i) {
    if (arrangement_.groups[i].folded) folded.emplace_back(i, group_blocks(arrangement_.groups[i]));
  }
  std::ranges::stable_sort(folded, [](const auto& x, const auto& y) { return x.second.size() > y.second.size(); });
  for (const auto& [index, blocks] : folded) {
    Drawn d;
    d.group = static_cast<int>(index);
    for (graph::Vertex b : blocks) {
      if (visible[b] && owner[b] < 0) d.blocks.push_back(b);
    }
    if (d.blocks.size() < 2) continue;
    for (graph::Vertex b : d.blocks) owner[b] = 0;
    drawn.push_back(std::move(d));
  }
  for (graph::Vertex b = 0; b < n; ++b) {
    if (visible[b] && owner[b] < 0) drawn.push_back({{b}, -1});
  }
  std::ranges::stable_sort(drawn, [](const Drawn& x, const Drawn& y) { return *std::ranges::min_element(x.blocks) < *std::ranges::min_element(y.blocks); });
  for (graph::Vertex v = 0; v < drawn.size(); ++v) {
    for (graph::Vertex b : drawn[v].blocks) drawn_of_block[b] = v;
  }

  // The scene: drawn vertices, and an edge for each flow between two of them (one per kind).
  RowPainter painter;
  set_code_font(painter, store_);
  auto scene = std::make_shared<GraphScene>();
  auto content = std::make_shared<FunctionGraphContent>(painter);
  scene->graph = graph::Digraph(drawn.size());
  scene->partial.assign(drawn.size(), false);
  const std::string nested_labels = store_.get(keys::graph_function_nested_edge_labels);
  const bool labels = store_.get(keys::graph_function_edge_labels) && (!nested || nested_labels == "branch");
  const bool in_c = arrangement_.view == QStringLiteral("c");
  const double label_room = GraphView::label_room(store_);
  const bool taken_left = store_.get(keys::graph_taken_side) == "left";
  const bool not_taken_dotted = store_.get(keys::graph_function_not_taken_dotted);
  // Whether a block's C starts with the case it is.
  const auto says_its_case = [](const BlockContent& b) {
    return std::ranges::any_of(b.text, [](const std::vector<BlockContent::Run>& line) {
      const QString first = line.empty() ? QString() : line.front().text.trimmed();
      return first == QStringLiteral("case") || first == QStringLiteral("default");
    });
  };
  graph::LayoutInput in;
  std::set<std::tuple<graph::Vertex, graph::Vertex, int>> made;
  for (graph::EdgeId e = 0; e < g.edge_count(); ++e) {
    const graph::Vertex from = drawn_of_block[g.edge(e).from], to = drawn_of_block[g.edge(e).to];
    if (from == graph::kNoVertex || to == graph::kNoVertex) {
      if (from != graph::kNoVertex) scene->partial[from] = true;
      if (to != graph::kNoVertex) scene->partial[to] = true;
      continue;
    }
    if (from == to && drawn[from].group >= 0) continue;
    analysis::EdgeRole role = analysis::edge_role(*flow_, e);
    // The fall-through goes straight on in every view.
    const bool straight = role == analysis::EdgeRole::Fall || role == analysis::EdgeRole::False;
    const bool branch = role == analysis::EdgeRole::True || role == analysis::EdgeRole::False;
    // In C a branch's edges go by its condition, not by the jump, which a compiler often takes
    // where the condition doesn't hold.
    const graph::Vertex block = g.edge(e).from;
    const Condition* condition = branch && in_c && block < conditions_.size() && conditions_[block] ? &*conditions_[block] : nullptr;
    if (condition != nullptr) role = (role == analysis::EdgeRole::True) == condition->on_taken ? analysis::EdgeRole::True : analysis::EdgeRole::False;
    if (!made.emplace(from, to, static_cast<int>(role)).second) continue;
    scene->graph.add_edge(from, to);
    // A branch's edges say taken and not taken by their colors; in C its condition where it
    // holds, else. A switch's say their cases, unless the block's first line of C does.
    QString label;
    if (labels && condition != nullptr && drawn[from].group < 0 && !condition->text.isEmpty()) {
      label = role == analysis::EdgeRole::True ? condition->text : tr("else");
    } else if (labels && role == analysis::EdgeRole::Computed && drawn[to].group < 0 && !(in_c && says_its_case(*blocks_[g.edge(e).to]))) {
      label = case_label(g.edge(e).to);
    }
    const bool at_end = role == analysis::EdgeRole::Computed;
    const double room = label.isEmpty() ? 0 : label_room;
    const bool taken = role == analysis::EdgeRole::True;
    in.edges.push_back({.port = taken != taken_left ? 1 : 0, .straight = straight, .start_room = at_end ? 0 : room, .end_room = at_end ? room : 0});
    scene->edge_tokens.push_back(QString::fromLatin1(kEdgeTokens[static_cast<int>(role)]));
    scene->edge_dotted.push_back(not_taken_dotted && role == analysis::EdgeRole::False);
    scene->edge_labels.push_back(label);
    scene->edge_labels_at_end.push_back(at_end);
  }
  scene->key = {{QStringLiteral("graph.edge_true"), in_c ? tr("Condition holds") : tr("Branch taken")},
                {QStringLiteral("graph.edge_false"), in_c ? tr("Condition doesn't hold") : tr("Branch not taken")},
                {QStringLiteral("graph.edge_fall"), tr("Fall-through")},
                {QStringLiteral("graph.edge_jump"), tr("Jump")},
                {QStringLiteral("graph.edge_computed"), tr("Switch case")},
                {QStringLiteral("graph.edge_call"), tr("Call")}};
  // Each card as wide as its widest line, and its header as wide as its title, chips and the
  // buttons that show over it.
  const double lh = painter.line_height();
  const double buttons = view_->header_buttons_width();
  const auto card_width = [&](const BlockContent& b, double widest) {
    for (double e : b.extents) widest = std::max(widest, e);
    return std::max(widest + 2 * kInsetX, FunctionGraphContent::header_width(b, painter.font()) + buttons);
  };
  const QFont prose = role_font(TextRole::Small, QApplication::font());
  const QFontMetricsF prose_metrics(prose);
  const auto plural = [](int count, const QString& one, const QString& many) { return count == 1 ? one : many.arg(count); };
  for (const Drawn& d : drawn) {
    bool entry = false, exit = false;
    for (graph::Vertex b : d.blocks) {
      entry = entry || flow_->entries[b];
      exit = exit || flow_->exits[b];
    }
    scene->entries.push_back(entry);
    scene->exits.push_back(exit);
    scene->groups.push_back(d.group >= 0);  // drawn as a card like the rest
    if (d.group < 0) {
      const graph::Vertex b = d.blocks.front();
      const std::optional<std::int32_t> rgba = listing.background_color(flow_->blocks[b].first);
      scene->vertex_colors.push_back(rgba ? std::optional<QColor>(stored_background(*rgba)) : std::nullopt);
      const double w = card_width(*blocks_[b], 0);
      content->add(blocks_[b], w - 2 * kInsetX);
      scene->sizes.push_back({w, kHeader + std::max(1, blocks_[b]->lines) * lh + 2 * kPadY});
      continue;
    }
    // A fold: the header of its first block (or the name it was given), its size after an
    // icon, and an AI's summary of it under that, where there is one.
    const Group& group = arrangement_.groups[static_cast<std::size_t>(d.group)];
    const BlockContent& first = *blocks_[*std::ranges::min_element(d.blocks)];
    auto b = std::make_shared<BlockContent>();
    b->fold = true;
    b->entry = entry;
    b->exit = exit;
    if (group.kind == QStringLiteral("group")) {
      b->title = group.label;
      b->title_color = themed("ui.bright_text");
    } else {
      b->title = first.title;
      b->title_color = first.title_color;
      b->detail = group.kind == QStringLiteral("loop")     ? tr("loop")
                  : group.kind == QStringLiteral("switch") ? tr("switch")
                  : group.kind == QStringLiteral("region") ? tr("region")
                                                           : tr("if/else");
    }
    int lines_in = 0;
    for (graph::Vertex m : d.blocks) lines_in += blocks_[m]->lines;
    const int count = static_cast<int>(d.blocks.size());
    const QString size = plural(count, tr("1 block"), tr("%1 blocks")) + QStringLiteral(" · ") + plural(lines_in, tr("1 line"), tr("%1 lines"));
    std::vector<std::pair<QString, const char*>> lines{{size, "ui.secondary_text"}};
    // The AI's summary goes with its switch; the fold stays.
    const bool said = !group.summary.isEmpty() && workspace_.ai().surfaces().on();
    summaries_drawn_ = summaries_drawn_ || said;
    if (said) {
      const int wrap = std::max(32, static_cast<int>(std::max(width_ * 0.6, 240.0) / std::max(1.0, prose_metrics.horizontalAdvance(QLatin1Char('0')))));
      for (const QString& part : wrapped(QStringLiteral("✦ ") + group.summary, wrap)) lines.emplace_back(lines.size() == 1 ? part : QStringLiteral("  ") + part, "graph.ai_summary");
    }
    double widest = kFoldIcon + kFoldGap + prose_metrics.horizontalAdvance(size);
    for (const auto& [line, token] : lines) {
      b->text.push_back({{line, themed(token)}});
      b->text_at.push_back(flow_->blocks[d.blocks.front()].first);
      b->extents.push_back(prose_metrics.horizontalAdvance(line));
      widest = std::max(widest, b->extents.back());
      b->search += line + QLatin1Char('\n');
    }
    b->search = b->title + QLatin1Char('\n') + b->search;
    for (graph::Vertex m : d.blocks) b->search += blocks_[m]->search;
    b->lines = static_cast<int>(lines.size());
    // Zoomed out, its card says the summary where there is one.
    b->name = !said ? group.label : QStringLiteral("✦ ") + group.summary;
    b->summary = size;
    scene->vertex_colors.push_back(std::nullopt);
    const double w = card_width(*b, widest);
    content->add(b, w - 2 * kInsetX);
    scene->sizes.push_back({w, kHeader + b->lines * lh + 2 * kPadY});
  }
  content->set_cursor(cursor_);
  in.graph = &scene->graph;
  in.sizes = scene->sizes;
  const graph::Vertex entry_drawn = drawn_of_block[flow_->entry == graph::kNoVertex ? 0 : flow_->entry];
  if (entry_drawn != graph::kNoVertex) in.roots = {entry_drawn};

  graph::LayeredOptions options;
  options.structured = layout_kind != "layered";
  graph::NestedOptions nested_options;
  nested_options.condensed = store_.get(keys::graph_function_condensed);
  std::optional<graph::FlowChartOptions> flow_chart;
  if (layout_kind == "flow-chart" || layout_kind == "flow-chart-left") {
    const bool left = layout_kind == "flow-chart-left";
    flow_chart = store_.get(keys::graph_function_condensed) ? graph::FlowChartOptions{.left = left} : graph::FlowChartOptions::uncondensed(left);
  }
  nested_options.route_around = store_.get(keys::graph_function_nested_route_around);
  nested_options.dim_returns = store_.get(keys::graph_function_nested_dim_returns);
  const auto dim_alpha = static_cast<float>(store_.get(keys::graph_function_nested_dim_alpha));
  std::vector<std::vector<graph::Vertex>> blocks_drawn;
  if (nested) {
    for (const Drawn& d : drawn) blocks_drawn.push_back(d.blocks);
  }
  const std::shared_ptr<const graph::Structure> structure = nested ? structure_ : nullptr;
  const QString fallback = layout_kind == "nested-code" && !nested
                               ? tr("Nested Code needs the decompiler's structure of the graph (%1): laid out structured instead.").arg(structure_error_)
                               : QString();
  options.node_gap = store_.get(keys::graph_node_gap);
  options.layer_gap = store_.get(keys::graph_layer_gap);
  options.track_gap = store_.get(keys::graph_track_gap);
  options.concentrate = store_.get(keys::graph_concentrate);
  options.sweeps = static_cast<int>(store_.get(keys::graph_sweeps));
  options.regions = store_.get(keys::graph_regions);
  options.sliding = store_.get(keys::graph_sliding);
  // Blocks moved by hand in this layout and view, where they were put.
  std::vector<std::pair<graph::Vertex, graph::Point>> moved;
  if (auto it = arrangement_.moved.find(moved_key()); it != arrangement_.moved.end()) {
    for (graph::Vertex v = 0; v < drawn.size(); ++v) {
      const auto at = it->second.find(flow_->blocks[drawn[v].blocks.front()].first);
      if (at != it->second.end()) moved.emplace_back(v, at->second);
    }
  }

  // Laid out off the window's thread; the newest request wins.
  if (cancel_) cancel_->store(true);
  cancel_ = std::make_shared<std::atomic<bool>>(false);
  const std::uint64_t request = ++next_request_;
  pending_ = request;
  Q_EMIT state_changed();
  if (view_->scene() == nullptr) show_state(tr("Laying out %1").arg(function_name_), {}, true);
  QPointer<FunctionGraphTab> self(this);
  QThreadPool::globalInstance()->start([self, scene, in, options, nested_options, flow_chart, structure, blocks_drawn = std::move(blocks_drawn), nested_labels, dim_alpha,
                                        cancel = cancel_, request, content, moved, keep_view, fallback, drawn = std::move(drawn),
                                        drawn_of_block = std::move(drawn_of_block)]() mutable {
    in.graph = &scene->graph;
    Result<graph::Layout> layout = fail(Errc::Internal, "not laid out");
    if (structure != nullptr) {
      auto made = graph::nested(in, *structure, blocks_drawn, nested_options, cancel.get());
      if (made) {
        // Ghidra's labels, the structure each edge leaves; its return edges lighter.
        if (nested_labels == "structure") {
          for (std::size_t e = 0; e < made->labels.size() && e < scene->edge_labels.size(); ++e) scene->edge_labels[e] = QString::fromStdString(made->labels[e]);
        }
        scene->edge_alpha.assign(made->dimmed.size(), 1.0F);
        for (std::size_t e = 0; e < made->dimmed.size(); ++e) {
          if (made->dimmed[e]) scene->edge_alpha[e] = dim_alpha;
        }
        layout = std::move(made->layout);
      } else {
        layout = std::unexpected(made.error());
      }
    } else if (flow_chart) {
      layout = graph::flow_chart(in, *flow_chart, cancel.get());
    } else {
      layout = graph::layered(in, options, cancel.get());
    }
    if (layout) {
      for (const auto& [v, at] : moved) graph::move_vertex(*layout, scene->graph, scene->sizes, v, at);
    }
    QMetaObject::invokeMethod(qApp, [self, scene, layout = std::move(layout), request, content, keep_view, fallback, drawn = std::move(drawn),
                                     drawn_of_block = std::move(drawn_of_block)]() mutable {
      if (!self || self->pending_ != request) return;
      self->pending_ = 0;
      if (!layout) {
        if (layout.error().code != Errc::Canceled) self->show_state(tr("Can't lay the graph out"), QString::fromStdString(layout.error().message));
        return;
      }
      scene->layout = std::move(*layout);
      self->analysis_.reset();
      self->content_ = content;
      if (self->decompiling_ == 0 && self->state_title_.startsWith(tr("Laying out"))) self->show_state({});
      if (self->state_title_.startsWith(tr("Decompiling"))) self->show_state({});
      if (!fallback.isEmpty()) self->show_message(fallback);
      const double zoom = self->view_->zoom();
      const QPointF origin = self->view_->origin();
      const bool fitted = self->view_->fitted();
      self->drawn_ = std::move(drawn);
      self->drawn_of_block_ = std::move(drawn_of_block);
      self->view_->set_scene(scene, content);
      if (keep_view && fitted && !self->anchor_) {
        self->view_->fit();
      } else if (keep_view) {
        self->view_->set_zoom(zoom);
        self->view_->set_origin(origin);
        // What was folded or opened where it was on screen, the graph moved round it.
        const graph::Vertex now = self->anchor_ ? self->vertex_of(self->anchor_->block) : graph::kNoVertex;
        if (now != graph::kNoVertex) self->view_->set_origin(self->view_->vertex_rect(now).topLeft() - self->anchor_->at / self->view_->zoom());
      }
      self->anchor_.reset();
      self->show_part();
      const graph::Vertex v = self->cursor_vertex_ = self->vertex_of(self->block_at(self->cursor_));
      if (v != graph::kNoVertex) self->view_->set_focused(v, !keep_view);
      self->update_highlights();
      Q_EMIT self->shown();
    }, Qt::QueuedConnection);
  });
}

void FunctionGraphTab::show_part() {
  // The bar says so where Show Only leaves blocks out.
  const auto shown = static_cast<int>(std::ranges::count_if(drawn_of_block_, [](graph::Vertex v) { return v != graph::kNoVertex; }));
  const auto all = static_cast<int>(drawn_of_block_.size());
  if (shown < all) {
    view_->set_part_shown(shown, all, tr("blocks"));
  } else {
    view_->set_all_shown();
  }
}

// --- Highlights, colors, export ----------------------------------------------------------------

std::vector<graph::EdgeId> FunctionGraphTab::highlight(std::string_view mode, graph::Vertex v, graph::Vertex other) {
  std::vector<graph::EdgeId> out;
  const GraphScene* scene = view_->scene();
  if (scene == nullptr || v == graph::kNoVertex || v >= scene->graph.size() || mode == "none") return out;
  const graph::Digraph& g = scene->graph;
  if (analysis_ == nullptr) {
    graph::Vertex root = vertex_of(flow_->entry == graph::kNoVertex ? 0 : flow_->entry);
    if (root == graph::kNoVertex) root = 0;
    const std::vector<graph::Vertex> roots{root};
    auto a = std::make_unique<Analysis>(Analysis{graph::DominatorTree::build(g, roots), graph::DominatorTree::build_post(g), {}, {}});
    a->loops = graph::find_loops(g, a->dominators, roots);
    a->deps = graph::control_dependences(g, a->post);
    analysis_ = std::move(a);
  }
  const Analysis& a = *analysis_;
  const graph::Vertex one[] = {v};
  const auto each = [&](auto&& keep) {
    for (graph::EdgeId e = 0; e < g.edge_count(); ++e) {
      if (keep(g.edge(e))) out.push_back(e);
    }
  };
  if (mode == "in" || mode == "out" || mode == "in-out") {
    const std::vector<bool> to = graph::reaching(g, one), from = graph::reachable_from(g, one);
    const bool in = mode != "out", outward = mode != "in";
    each([&](const graph::Edge& e) { return (in && to[e.to]) || (outward && from[e.from]); });
  } else if (mode == "scoped-forward") {
    each([&](const graph::Edge& e) { return a.dominators.dominates(v, e.from) && a.dominators.dominates(v, e.to); });
  } else if (mode == "scoped-reverse") {
    each([&](const graph::Edge& e) { return a.post.dominates(v, e.from) && a.post.dominates(v, e.to); });
  } else if (mode == "loops" || mode == "all-loops") {
    for (const graph::Loop& loop : a.loops.loops) {
      if (mode == "loops" && !std::ranges::binary_search(loop.body, v)) continue;
      each([&](const graph::Edge& e) { return std::ranges::binary_search(loop.body, e.from) && std::ranges::binary_search(loop.body, e.to); });
    }
    std::ranges::sort(out);
    out.erase(std::unique(out.begin(), out.end()), out.end());
  } else if (mode == "paths") {
    if (other != graph::kNoVertex && other != v && other < g.size()) out = graph::edges_between(g, other, v);
  } else if (mode == "control") {
    // The branches that decide whether it runs: their edges on the way to it.
    const std::vector<bool> to = graph::reaching(g, one);
    const std::vector<graph::Vertex>& deps = a.deps[v];
    each([&](const graph::Edge& e) { return std::ranges::binary_search(deps, e.from) && (to[e.to] || e.to == v); });
  }
  return out;
}

void FunctionGraphTab::update_highlights() {
  if (view_->scene() == nullptr) return;
  const graph::Vertex hover = view_->hovered(), focus = view_->focused();
  view_->set_highlighted(hover != focus ? highlight(store_.get(keys::graph_function_hover_highlight), hover, focus) : std::vector<graph::EdgeId>{},
                         highlight(store_.get(keys::graph_function_focus_highlight), focus, graph::kNoVertex));
}

void FunctionGraphTab::update_colors() {
  if (flow_ == nullptr || document_ == nullptr) return;
  const listing::ListingModel& listing = document_->listing();
  for (graph::Vertex v = 0; v < drawn_.size(); ++v) {
    if (drawn_[v].group >= 0) continue;
    const std::optional<std::int32_t> rgba = listing.background_color(flow_->blocks[drawn_[v].blocks.front()].first);
    view_->set_vertex_color(v, rgba ? std::optional<QColor>(stored_background(*rgba)) : std::nullopt);
  }
}

bool FunctionGraphTab::color_block(std::optional<QColor> color) {
  const graph::Vertex v = view_->focused();
  if (flow_ == nullptr || document_ == nullptr || v >= drawn_.size()) return false;
  if (!color && !block_color()) return false;
  program::AddressSet range;
  for (graph::Vertex b : drawn_[v].blocks) range.add(flow_->blocks[b].first, flow_->blocks[b].last);
  const std::optional<std::int32_t> rgba = color ? std::optional<std::int32_t>(static_cast<std::int32_t>(color->rgba())) : std::nullopt;
  (void)document_->edit(color ? tr("Set Block Color") : tr("Clear Block Color"), [&](edit::Editor& e) { return e.set_color(range, rgba); });
  return true;
}

std::optional<QColor> FunctionGraphTab::block_color() const {
  const graph::Vertex v = view_->focused();
  if (flow_ == nullptr || document_ == nullptr || v >= drawn_.size()) return std::nullopt;
  const std::optional<std::int32_t> stored = document_->listing().background_color(flow_->blocks[drawn_[v].blocks.front()].first);
  if (!stored) return std::nullopt;
  return QColor::fromRgba(static_cast<QRgb>(*stored));
}

QPoint FunctionGraphTab::block_anchor() const {
  const graph::Vertex v = view_->focused();
  if (v >= drawn_.size()) return view_->mapToGlobal(view_->rect().center());
  return view_->mapToGlobal(view_->to_view(view_->vertex_rect(v).bottomLeft()).toPoint());
}

Result<void> FunctionGraphTab::export_to(const QString& path, const QString& format) {
  const GraphScene* scene = view_->scene();
  if (scene == nullptr || flow_ == nullptr || content_ == nullptr) return fail(Errc::InvalidArgument, "no graph to export");
  const QString lower = path.toLower();
  if (format.isEmpty() && (lower.endsWith(QStringLiteral(".png")) || lower.endsWith(QStringLiteral(".svg")) || lower.endsWith(QStringLiteral(".pdf")))) {
    return export_image(*view_, path, title());
  }
  const auto id = graph::format_by_id(format.toStdString());
  if (!id) return fail(Errc::InvalidArgument, "no graph format " + format.toStdString());
  graph::AttributedGraph a;
  a.name = function_name_.toStdString();
  a.type = "Code Flow Graph";
  for (graph::Vertex v = 0; v < drawn_.size(); ++v) {
    const analysis::CodeBlock& first = flow_->blocks[drawn_[v].blocks.front()];
    const graph::Vertex added = a.add_vertex(first.first.str(), content_->name(v).toStdString());
    a.vertices[added].set("VertexType", scene->groups[v] ? "Group" : scene->entries[v] ? "Entry" : scene->exits[v] ? "Exit" : "Body");
    a.vertices[added].set("Code", content_->text(v).trimmed().toStdString());
  }
  for (graph::EdgeId e = 0; e < scene->graph.edge_count(); ++e) {
    const graph::Edge& edge = scene->graph.edge(e);
    const graph::EdgeId added = a.add_edge(edge.from, edge.to);
    QString type = scene->edge_tokens[e];
    a.edges[added].set("EdgeType", type.remove(QStringLiteral("graph.edge_")).toStdString());
    if (!scene->edge_labels[e].isEmpty()) a.edges[added].set("Label", scene->edge_labels[e].toStdString());
  }
  QFile file(path);
  if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) return fail(Errc::Io, "couldn't write " + path.toStdString());
  const std::string text = graph::write(a, *id, &view_->layout(), &scene->sizes);
  file.write(text.data(), static_cast<qint64>(text.size()));
  return {};
}

// --- The arrangement, in the sidecar ----------------------------------------------------

QString FunctionGraphTab::state_file() const {
  ProjectSession& session = workspace_.session();
  if (session.is_open() && !session.is_archive()) return QString::fromStdString((session.project()->locator().sidecar() / "ui" / "function_graphs.json").string());
  return QString::fromStdString((paths::user_state_dir() / "function_graphs.json").string());
}

void FunctionGraphTab::load_arrangement() {
  arrangement_ = {};
  arrangement_.view = QString::fromStdString(store_.get(keys::graph_function_view));
  sync_body_switch();
  if (document_ == nullptr || !shown_entry_) return;
  QFile in(state_file());
  if (!in.open(QIODevice::ReadOnly)) return;
  const QJsonObject root = QJsonDocument::fromJson(in.readAll()).object();
  const QJsonObject state = root[QStringLiteral("programs")].toObject()[document_->path()].toObject()[QString::fromStdString(shown_entry_->str())].toObject();
  if (state.isEmpty()) return;
  const program::AddressFactory& spaces = document_->listing().program().addresses();
  const auto address = [&](const QJsonValue& v) { return spaces.parse(v.toString().toStdString()); };
  for (const QJsonValue& gv : state[QStringLiteral("groups")].toArray()) {
    const QJsonObject go = gv.toObject();
    Group g;
    for (const QJsonValue& s : go[QStringLiteral("starts")].toArray()) {
      if (auto a = address(s)) g.starts.push_back(*a);
    }
    g.label = go[QStringLiteral("label")].toString();
    g.kind = go[QStringLiteral("kind")].toString();
    g.folded = go[QStringLiteral("folded")].toBool(true);
    g.summary = go[QStringLiteral("summary")].toString();
    g.summary_model = go[QStringLiteral("summary_model")].toString();
    g.summary_profile = go[QStringLiteral("summary_profile")].toString();
    if (!g.starts.empty()) arrangement_.groups.push_back(std::move(g));
  }
  const QJsonObject only = state[QStringLiteral("only")].toObject();
  arrangement_.only.kind = only[QStringLiteral("kind")].toString();
  if (only.contains(QStringLiteral("a"))) arrangement_.only.a = address(only[QStringLiteral("a")]);
  if (only.contains(QStringLiteral("b"))) arrangement_.only.b = address(only[QStringLiteral("b")]);
  const QJsonObject moved = state[QStringLiteral("moved")].toObject();
  for (auto it = moved.begin(); it != moved.end(); ++it) {
    const QJsonObject places = it.value().toObject();
    for (auto p = places.begin(); p != places.end(); ++p) {
      const QJsonArray xy = p.value().toArray();
      if (auto a = spaces.parse(p.key().toStdString()); a && xy.size() == 2) arrangement_.moved[it.key()][*a] = {xy[0].toDouble(), xy[1].toDouble()};
    }
  }
}

void FunctionGraphTab::save_arrangement() {
  save_timer_->stop();
  if (document_ == nullptr || !shown_entry_) return;
  const QString file = state_file();
  QJsonObject root;
  {
    QFile in(file);
    if (in.open(QIODevice::ReadOnly)) root = QJsonDocument::fromJson(in.readAll()).object();
  }
  QJsonObject state;
  QJsonArray groups;
  for (const Group& g : arrangement_.groups) groups.append(group_json(g));
  if (!groups.isEmpty()) state[QStringLiteral("groups")] = groups;
  if (!arrangement_.only.kind.isEmpty()) {
    QJsonObject only{{QStringLiteral("kind"), arrangement_.only.kind}};
    if (arrangement_.only.a) only[QStringLiteral("a")] = QString::fromStdString(arrangement_.only.a->str());
    if (arrangement_.only.b) only[QStringLiteral("b")] = QString::fromStdString(arrangement_.only.b->str());
    state[QStringLiteral("only")] = only;
  }
  QJsonObject moved;
  for (const auto& [key, places] : arrangement_.moved) {
    QJsonObject o;
    for (const auto& [a, at] : places) o[QString::fromStdString(a.str())] = QJsonArray{at.x, at.y};
    if (!o.isEmpty()) moved[key] = o;
  }
  if (!moved.isEmpty()) state[QStringLiteral("moved")] = moved;
  QJsonObject programs = root[QStringLiteral("programs")].toObject();
  QJsonObject functions = programs[document_->path()].toObject();
  const QString entry = QString::fromStdString(shown_entry_->str());
  if (state.isEmpty()) {
    functions.remove(entry);
  } else {
    functions[entry] = state;
  }
  if (functions.isEmpty()) {
    programs.remove(document_->path());
  } else {
    programs[document_->path()] = functions;
  }
  root[QStringLiteral("version")] = 1;
  root[QStringLiteral("programs")] = programs;
  std::error_code ec;
  std::filesystem::create_directories(std::filesystem::path(file.toStdString()).parent_path(), ec);
  QSaveFile out(file);
  if (!out.open(QIODevice::WriteOnly)) return;
  out.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
  (void)out.commit();
}

QJsonObject FunctionGraphTab::group_json(const Group& g) {
  QJsonArray starts;
  for (const Address& a : g.starts) starts.append(QString::fromStdString(a.str()));
  QJsonObject o{{QStringLiteral("starts"), starts}, {QStringLiteral("label"), g.label}, {QStringLiteral("kind"), g.kind}, {QStringLiteral("folded"), g.folded}};
  if (!g.summary.isEmpty()) {
    o[QStringLiteral("summary")] = g.summary;
    o[QStringLiteral("summary_model")] = g.summary_model;
    o[QStringLiteral("summary_profile")] = g.summary_profile;
  }
  return o;
}

// --- The AI ----------------------------------------------------------------------------

std::optional<FunctionGraphTab::Picked> FunctionGraphTab::picked() const {
  if (flow_ == nullptr) return std::nullopt;
  const graph::Vertex v = view_->focused();
  Picked out;
  // The focused fold or group, as it's drawn.
  if (v < drawn_.size() && drawn_[v].group >= 0) {
    const Group& g = arrangement_.groups[static_cast<std::size_t>(drawn_[v].group)];
    out.blocks = drawn_[v].blocks;
    out.group = drawn_[v].group;
    out.kind = g.kind.isEmpty() ? QStringLiteral("group") : g.kind;
    out.label = g.label;
  } else {
    // Else the selection's blocks, else the focused block's.
    std::set<graph::Vertex> blocks;
    for (graph::Vertex picked : view_->selected()) {
      if (picked < drawn_.size()) blocks.insert(drawn_[picked].blocks.begin(), drawn_[picked].blocks.end());
    }
    if (blocks.empty() && v < drawn_.size()) blocks.insert(drawn_[v].blocks.begin(), drawn_[v].blocks.end());
    if (blocks.empty()) return std::nullopt;
    out.blocks.assign(blocks.begin(), blocks.end());
    out.kind = QStringLiteral("blocks");
    // A group of just these blocks, unfolded, is that group.
    for (std::size_t i = 0; i < arrangement_.groups.size(); ++i) {
      if (group_blocks(arrangement_.groups[i]) != out.blocks) continue;
      out.group = static_cast<int>(i);
      out.kind = arrangement_.groups[i].kind.isEmpty() ? QStringLiteral("group") : arrangement_.groups[i].kind;
      out.label = arrangement_.groups[i].label;
    }
  }
  std::ranges::sort(out.blocks);
  return out;
}

std::optional<FunctionGraphTab::PickedPath> FunctionGraphTab::picked_path() const {
  if (flow_ == nullptr) return std::nullopt;
  const graph::Vertex v = view_->focused();
  if (v >= drawn_.size() || drawn_[v].blocks.empty()) return std::nullopt;
  PickedPath out;
  out.to = drawn_[v].blocks.front();
  // From the other selected block, or else from the entry, as Show Only the Paths has it.
  for (graph::Vertex picked : view_->selected()) {
    if (picked != v && picked < drawn_.size() && !drawn_[picked].blocks.empty()) out.from = drawn_[picked].blocks.front();
  }
  if (out.from == graph::kNoVertex) out.from = flow_->entry == graph::kNoVertex ? 0 : flow_->entry;
  const graph::Digraph& g = flow_->graph;
  std::set<graph::Vertex> on{out.from, out.to};
  for (graph::EdgeId e : graph::edges_between(g, out.from, out.to)) {
    on.insert(g.edge(e).from);
    on.insert(g.edge(e).to);
  }
  out.blocks.assign(on.begin(), on.end());
  return out;
}

void FunctionGraphTab::set_summary(Address entry, const std::vector<Address>& starts, const QString& text, const QString& model, const QString& profile, const QString& kind,
                                   const QString& label) {
  if (starts.empty() || text.trimmed().isEmpty()) return;
  Group made;
  made.starts = starts;
  made.kind = kind.isEmpty() ? QStringLiteral("group") : kind;
  made.label = label.isEmpty() ? tr("Group") : label;
  made.summary = text.trimmed();
  made.summary_model = model;
  made.summary_profile = profile;
  if (!(shown_entry_ && *shown_entry_ == entry && flow_ != nullptr)) {
    store_summary(entry, made);
    return;
  }
  // The group of just these blocks, or a new one of them, folded (Ghidra's Group).
  std::set<graph::Vertex> wanted;
  for (const Address& a : starts) {
    if (const graph::Vertex b = block_at(a); b != graph::kNoVertex) wanted.insert(b);
  }
  if (wanted.empty()) return;
  const std::vector<graph::Vertex> blocks(wanted.begin(), wanted.end());
  for (Group& g : arrangement_.groups) {
    if (group_blocks(g) != blocks) continue;
    g.summary = made.summary;
    g.summary_model = model;
    g.summary_profile = profile;
    changed();
    return;
  }
  if (blocks.size() < 2) return;  // one block isn't a group: its summary stays in the AI panel
  arrangement_.groups.push_back(std::move(made));
  view_->set_selected({});
  changed();
}

std::optional<FunctionGraphTab::Summary> FunctionGraphTab::focused_summary() const {
  if (flow_ == nullptr) return std::nullopt;
  const graph::Vertex v = view_->focused();
  int group = v < drawn_.size() ? drawn_[v].group : -1;
  // A block of an unfolded group with a summary: the smallest such group's.
  if (group < 0 && v < drawn_.size() && !drawn_[v].blocks.empty()) {
    std::size_t size = 0;
    for (std::size_t i = 0; i < arrangement_.groups.size(); ++i) {
      const Group& g = arrangement_.groups[i];
      if (g.summary.isEmpty()) continue;
      const std::vector<graph::Vertex> blocks = group_blocks(g);
      if (!std::ranges::binary_search(blocks, drawn_[v].blocks.front()) || (group >= 0 && blocks.size() >= size)) continue;
      group = static_cast<int>(i);
      size = blocks.size();
    }
  }
  if (group < 0) return std::nullopt;
  const Group& g = arrangement_.groups[static_cast<std::size_t>(group)];
  const std::vector<graph::Vertex> blocks = group_blocks(g);
  if (g.summary.isEmpty() || blocks.empty()) return std::nullopt;
  Address first = flow_->blocks[blocks.front()].first;
  for (graph::Vertex b : blocks) first = std::min(first, flow_->blocks[b].first);
  return Summary{g.summary, g.summary_model, g.summary_profile, g.label, first};
}

void FunctionGraphTab::store_summary(Address entry, const Group& made) {
  if (document_ == nullptr) return;
  const QString file = state_file();
  QJsonObject root;
  {
    QFile in(file);
    if (in.open(QIODevice::ReadOnly)) root = QJsonDocument::fromJson(in.readAll()).object();
  }
  QJsonObject programs = root[QStringLiteral("programs")].toObject();
  QJsonObject functions = programs[document_->path()].toObject();
  const QString key = QString::fromStdString(entry.str());
  QJsonObject state = functions[key].toObject();
  QJsonArray groups = state[QStringLiteral("groups")].toArray();
  std::set<QString> wanted;
  for (const Address& a : made.starts) wanted.insert(QString::fromStdString(a.str()));
  bool found = false;
  for (qsizetype i = 0; i < groups.size(); ++i) {
    QJsonObject g = groups[i].toObject();
    std::set<QString> starts;
    for (const QJsonValue& s : g[QStringLiteral("starts")].toArray()) starts.insert(s.toString());
    if (starts != wanted) continue;
    g[QStringLiteral("summary")] = made.summary;
    g[QStringLiteral("summary_model")] = made.summary_model;
    g[QStringLiteral("summary_profile")] = made.summary_profile;
    groups[i] = g;
    found = true;
  }
  if (!found) {
    if (made.starts.size() < 2) return;
    groups.append(group_json(made));
  }
  state[QStringLiteral("groups")] = groups;
  functions[key] = state;
  programs[document_->path()] = functions;
  root[QStringLiteral("version")] = 1;
  root[QStringLiteral("programs")] = programs;
  std::error_code ec;
  std::filesystem::create_directories(std::filesystem::path(file.toStdString()).parent_path(), ec);
  QSaveFile out(file);
  if (!out.open(QIODevice::WriteOnly)) return;
  out.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
  (void)out.commit();
}

}  // namespace geryon::ui
