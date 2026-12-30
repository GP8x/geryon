// The generic graph tab: Ghidra's default graph display on the engine.

#include "geryon/ui/graph_tab.hh"

#include <QApplication>
#include <QCheckBox>
#include <QFile>
#include <QFontMetricsF>
#include <QLabel>
#include <QPainter>
#include <QPointer>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>
#include <QThreadPool>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <tuple>
#include <unordered_map>

#include "geryon/decomp/pcode_graphs.hh"
#include "geryon/graph/arrange.hh"
#include "geryon/graph/tiers.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "graph/graph_bar.hh"
#include "live_fonts.hh"

namespace geryon::ui {

namespace {

/// The Graph menu's vertex types (ProgramGraphType) and how ProgramGraphDisplayOptions draws
/// them; its edge types are RefType names as Ghidra writes them ("Fall Through").
struct ProgramType {
  const char* type;
  VertexShape shape;
  const char* token;
};
constexpr ProgramType kProgramVertices[] = {
    {"Body", VertexShape::Rectangle, "graph.program_vertex_body"},
    {"Entry", VertexShape::TriangleDown, "graph.program_vertex_entry"},
    {"Exit", VertexShape::TriangleUp, "graph.program_vertex_exit"},
    {"Switch", VertexShape::Diamond, "graph.program_vertex_switch"},
    {"External", VertexShape::Rectangle, "graph.program_vertex_external"},
    {"Bad", VertexShape::Ellipse, "graph.program_vertex_bad"},
    {"Data", VertexShape::Ellipse, "graph.program_vertex_data"},
    {"Entry-Nexus", VertexShape::Ellipse, "graph.program_vertex_entry_nexus"},
    {"Instruction", VertexShape::Hexagon, "graph.program_vertex_instruction"},
    {"Stack", VertexShape::Rectangle, "graph.program_vertex_stack"},
};
constexpr std::pair<const char*, const char*> kProgramEdges[] = {
    {"Entry", "entry"},
    {"Fall Through", "fall_through"},
    {"Unconditional Jump", "unconditional_jump"},
    {"Unconditional Call", "unconditional_call"},
    {"Terminator", "terminator"},
    {"Jump Terminator", "jump_terminator"},
    {"Indirection", "indirection"},
    {"Conditional Jump", "conditional_jump"},
    {"Conditional Call", "conditional_call"},
    {"Conditional Terminator", "conditional_terminator"},
    {"Conditional Call Terminator", "conditional_call_terminator"},
    {"Computed Jump", "computed_jump"},
    {"Computed Call", "computed_call"},
    {"Computed Call Terminator", "computed_call_terminator"},
    {"Conditional Computed Call", "conditional_computed_call"},
    {"Conditional Computed Jump", "conditional_computed_jump"},
    {"Call Override Unconditional", "call_override_unconditional"},
    {"Read", "read"},
    {"Write", "write"},
    {"Read Write", "read_write"},
    {"Data", "data"},
    {"External Ref", "external_ref"},
    {"Read Ind", "read_ind"},
    {"Write Ind", "write_ind"},
    {"Read Write Ind", "read_write_ind"},
    {"Data Ind", "data_ind"},
    {"Param", "param"},
    {"Thunk", "thunk"},
};

/// The not-taken way of a conditional jump that falls through, which its type doesn't say.
constexpr const char* kNotTaken = "graph.edge_false";

/// A type as a graph names it ("Unconditional Jump"), in sentence case.
QString sentence_case(const std::string& type) {
  const QString s = QString::fromStdString(type).toLower();
  return s.left(1).toUpper() + s.mid(1);
}

/// Each vertex's label, centered in its shape. Code (instructions, p-code) in the listing's colors.
class LabelContent : public GraphContent {
 public:
  using IsRegister = std::function<bool(const std::string&)>;
  /// `is_register`: the labels are code, whose registers it tells; none for plain labels.
  LabelContent(std::vector<QString> labels, std::vector<QString> texts, std::vector<VertexShape> shapes, QFont font, double line_height, IsRegister is_register)
      : labels_(std::move(labels)), texts_(std::move(texts)), shapes_(std::move(shapes)), font_(std::move(font)), line_height_(line_height), is_register_(std::move(is_register)) {}
  void paint_rows(QPainter& p, graph::Vertex v, const QRectF& rect) override {
    if (v >= labels_.size()) return;
    p.setFont(font_);
    // One line centered in its shape; several (a block's code) from the top left.
    const QStringList lines = labels_[v].split(QLatin1Char('\n'));
    const QFontMetricsF m(font_);
    const bool one = lines.size() == 1;
    double x = one ? rect.center().x() - m.horizontalAdvance(lines.front()) / 2 : rect.left() + padding();
    double base = one ? text_middle(v < shapes_.size() ? shapes_[v] : VertexShape::Rectangle, rect) - m.height() / 2 + m.ascent()
                      : rect.top() + padding() + code_baseline(m, line_height_);
    for (const QString& line : lines) {
      if (is_register_) {
        paint_code(p, line, x, base, m);
      } else {
        p.drawText(QPointF(x, base), line);
      }
      base += line_height_;
    }
  }
  [[nodiscard]] std::vector<float> row_lengths(graph::Vertex) override { return {0.6F}; }
  [[nodiscard]] double line_height() const override { return line_height_; }
  [[nodiscard]] double letter_height() const override { return std::ceil(QFontMetricsF(font_).height()); }
  [[nodiscard]] QString name(graph::Vertex v) override { return v < labels_.size() ? labels_[v] : QString(); }
  [[nodiscard]] QString text(graph::Vertex v) override { return v < texts_.size() ? texts_[v] : QString(); }

 private:
  /// `MOV RAX,0x1`, or p-code's `RAX = COPY #0x1`: the operation, numbers, addresses and
  /// registers in their colors, names in the text's.
  void paint_code(QPainter& p, const QString& line, double x, double base, const QFontMetricsF& m) const {
    static const QRegularExpression kWords(QStringLiteral(R"((?<number>#?-?0x[0-9A-Fa-f]+|#?\b[0-9]+\b)|(?<address>\w+:[0-9A-Fa-f]+)|(?<unique>\bu_[0-9A-Fa-f]+\b)|(?<word>[A-Za-z_.$][\w.$]*))"));
    const ThemeManager* themes = ThemeManager::instance();
    const auto color = [&](listing::Style style) { return themes != nullptr ? themes->color(style_token(style)) : QColor(); };
    const QPen plain = p.pen();
    const auto draw = [&](const QString& text, const QPen& pen) {
      p.setPen(pen);
      p.drawText(QPointF(x, base), text);
      x += m.horizontalAdvance(text);
    };
    const qsizetype operation_from = line.indexOf(QStringLiteral(" = ")) + 1;
    bool operation = true;
    qsizetype at = 0;
    for (auto it = kWords.globalMatch(line); it.hasNext();) {
      const QRegularExpressionMatch word = it.next();
      if (word.capturedStart() > at) draw(line.mid(at, word.capturedStart() - at), color(listing::Style::Separator));
      at = word.capturedEnd();
      const QString text = word.captured();
      if (word.capturedStart(u"number") >= 0) {
        draw(text, color(listing::Style::Scalar));
      } else if (word.capturedStart(u"address") >= 0) {
        draw(text, color(listing::Style::Address));
      } else if (word.capturedStart(u"unique") >= 0) {
        draw(text, color(listing::Style::LabelLocal));
      } else if (operation && word.capturedStart() >= operation_from) {
        operation = false;
        draw(text, color(listing::Style::Mnemonic));
      } else {
        draw(text, is_register_(text.toStdString()) ? QPen(color(listing::Style::Register)) : plain);
      }
    }
    if (at < line.size()) draw(line.mid(at), color(listing::Style::Separator));
    p.setPen(plain);
  }

  std::vector<QString> labels_, texts_;
  std::vector<VertexShape> shapes_;
  QFont font_;
  double line_height_;
  IsRegister is_register_;
};

/// How much bigger than its label a shape is drawn, so the label sits inside it.
graph::Size shape_size(VertexShape shape, double w, double h) {
  switch (shape) {
    case VertexShape::Rectangle: return {w, h};
    case VertexShape::Ellipse:
    case VertexShape::Octagon:
    case VertexShape::Hexagon: return {w * 1.35, h * 1.6};
    case VertexShape::Pentagon: return {w * 1.5, h * 1.8};
    case VertexShape::Diamond:
    case VertexShape::TriangleUp:
    case VertexShape::TriangleDown: return {w * 2, h * 2};
    case VertexShape::Star: return {w * 2.2, h * 2.4};
  }
  return {w, h};
}

}  // namespace

GraphStyle GraphStyle::program() {
  GraphStyle s;
  for (const ProgramType& t : kProgramVertices) s.vertices.push_back({t.type, t.shape, QString::fromLatin1(t.token)});
  for (const auto& [type, token] : kProgramEdges) s.edges.push_back({type, QStringLiteral("graph.program_edge_") + QString::fromLatin1(token)});
  s.default_shape = VertexShape::Ellipse;
  s.default_vertex = QStringLiteral("graph.program_vertex_default");
  s.default_edge = QStringLiteral("graph.program_edge_default");
  return s;
}

GraphStyle GraphStyle::pcode_control_flow() {
  // PCodeCfgGraphType is a ProgramGraphType, its display options ProgramGraphDisplayOptions with
  // the Code shown (PCodeCfgGraphTask.run); the true and false edges colored as the function
  // graph's are, by their Branch.
  GraphStyle s = program();
  s.edges = {{"true", QStringLiteral("graph.edge_true"), QObject::tr("True branch")}, {"false", QStringLiteral("graph.edge_false"), QObject::tr("False branch")}};
  s.default_edge = QStringLiteral("graph.edge_jump");
  s.default_edge_name = QObject::tr("Unconditional");
  s.label_attribute = "Code";
  s.edge_label_attribute = "Branch";
  s.edge_type_attribute = "Branch";
  return s;
}

GraphStyle GraphStyle::pcode_data_flow() {
  // PCodeDfgDisplayOptions: every type an ellipse in its color, an input's shape by its Shape.
  GraphStyle s;
  constexpr std::pair<const char*, const char*> kVertices[] = {{"Default", "default"},   {"Constant", "constant"},         {"Register", "register"}, {"Unique", "unique"},
                                                               {"Persistent", "persistent"}, {"Address Tied", "address_tied"}, {"Op", "op"}};
  for (const auto& [type, token] : kVertices) s.vertices.push_back({type, VertexShape::Ellipse, QStringLiteral("graph.pcode_vertex_") + QString::fromLatin1(token)});
  constexpr std::pair<const char*, const char*> kEdges[] = {{"Default", "default"}, {"Within Block", "within_block"}, {"Between Blocks", "between_blocks"}};
  for (const auto& [type, token] : kEdges) s.edges.push_back({type, QStringLiteral("graph.pcode_edge_") + QString::fromLatin1(token)});
  s.default_shape = VertexShape::Ellipse;
  s.default_vertex = QStringLiteral("graph.pcode_vertex_default");
  s.default_edge = QStringLiteral("graph.pcode_edge_default");
  s.shape_attribute = "Shape";
  s.label_attribute = "Label";
  s.edge_label_attribute = "Slot";
  s.edge_labels_at_end = true;
  return s;
}

GraphStyle GraphStyle::for_type(std::string_view graph_type) {
  if (graph_type == decomp::kPcodeControlFlowType) return pcode_control_flow();
  if (graph_type == decomp::kPcodeDataFlowType) return pcode_data_flow();
  // ProgramGraphType's names: Code Flow, Block Flow, Call Graph, Data Reference Graph.
  const bool calls = graph_type.find("Call") != std::string_view::npos;
  if (graph_type.find("Flow") != std::string_view::npos || calls || graph_type.find("Reference") != std::string_view::npos) {
    GraphStyle s = program();
    s.rows = calls;
    return s;
  }
  return {};
}

namespace {

/// What a graph's name says: what it's of, and which graph of it that is.
struct Named {
  QString of, kind;
};

Named named(const std::string& name) {
  // The names the analyses give theirs, Ghidra's.
  static const std::pair<QLatin1String, const char*> kKinds[] = {{QLatin1String("Block Flow Graph: "), QT_TRANSLATE_NOOP("geryon::ui::GraphTab", "block flow")},
                                                                 {QLatin1String("Code Flow Graph: "), QT_TRANSLATE_NOOP("geryon::ui::GraphTab", "code flow")},
                                                                 {QLatin1String("Call Graph: "), QT_TRANSLATE_NOOP("geryon::ui::GraphTab", "calls")},
                                                                 {QLatin1String("Data references for: "), QT_TRANSLATE_NOOP("geryon::ui::GraphTab", "references")},
                                                                 {QLatin1String("Graph of Type: "), QT_TRANSLATE_NOOP("geryon::ui::GraphTab", "type graph")}};
  const QString whole = QString::fromStdString(name);
  for (const auto& [starts, kind] : kKinds) {
    if (!whole.startsWith(starts)) continue;
    const QString of = whole.mid(starts.size());
    return {of == QStringLiteral("(Entire Program)") ? GraphTab::tr("Entire program") : of, GraphTab::tr(kind)};
  }
  if (whole == QStringLiteral("Class Hierarchy")) return {GraphTab::tr("Classes"), {}};
  return {whole, {}};
}

}  // namespace

GraphTab::GraphTab(Workspace& workspace, std::shared_ptr<const graph::AttributedGraph> graph, GraphStyle style, QWidget* parent)
    : EditorTab(parent), workspace_(workspace), store_(workspace.store()), graph_(std::move(graph)), style_(std::move(style)) {
  setObjectName(QStringLiteral("GraphTab"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  auto* bar = bar_layout();
  arrangements_ = named_choice(tr("How the graph is arranged"), this);
  arrangements_->setObjectName(QStringLiteral("GraphArrangement"));
  for (const graph::ArrangementInfo& a : graph::arrangements()) {
    const QString name = QString::fromStdString(std::string(a.name));
    arrangements_->add(name, QString::fromStdString(std::string(a.id)), tr("Arrangement: %1").arg(name));
  }
  bar->addWidget(arrangements_);
  // Filter is lit while something is filtered out, and there's a way back to all of it only then.
  filter_ = bar_icon("funnel", tr("Filter"), tr("Which kinds of blocks and edges are shown"), this);
  filter_->setObjectName(QStringLiteral("GraphFilterButton"));
  filter_->setCheckable(true);
  connect(filter_, &QToolButton::clicked, this, [this] { edit_filters(); });
  bar->addWidget(filter_);
  show_all_ = bar_icon("scan", tr("Show All"), tr("What was hidden and filtered out too"), this);
  show_all_->setObjectName(QStringLiteral("GraphShowAll"));
  connect(show_all_, &QToolButton::clicked, this, [this] { show_all(); });
  bar->addWidget(show_all_);
  add_graph_bar(this, layout, bar);
  view_ = new GraphView(store_, this);
  // The overlays, of the program in front: a vertex with an address (its Address
  // attribute, else its id) marked as its code unit is, or in a call graph as its function is.
  new GraphOverlays(
      view_,
      [this]() -> ProgramOverlays* {
        auto* w = qobject_cast<MainWindow*>(window());
        return w != nullptr ? workspace_.overlays().of(w->current_document()) : nullptr;
      },
      [this](graph::Vertex v) -> std::optional<OverlayElement> {
        auto* w = qobject_cast<MainWindow*>(window());
        const std::shared_ptr<ProgramDocument> doc = w != nullptr ? w->current_document() : nullptr;
        const graph::Vertex g = vertex_of(v);
        if (doc == nullptr || !doc->loaded() || graph_ == nullptr || g >= graph_->vertices.size()) return std::nullopt;
        const graph::AttributedGraph::Item& item = graph_->vertices[g];
        const auto named = item.get("Address");
        const std::optional<program::Address> a = doc->program().addresses().parse(named ? std::string(*named) : item.id);
        if (!a || !a->space->is_memory()) return std::nullopt;
        const listing::ListingModel& model = doc->listing();
        OverlayElement e;
        if (graph_->type.find("Call") != std::string::npos) e.function = model.function_at(*a);
        if (e.function == nullptr) {
          const program::Address unit = model.containing(*a).value_or(*a);
          e.ranges.emplace_back(unit, model.unit_end(unit));
        }
        return e;
      });
  layout->addWidget(view_, 1);
  foot_ = new TableFooter(this);
  layout->addWidget(foot_);
  arrangement_ = QString::fromStdString(store_.get(keys::graph_generic_arrangement));
  arrangements_->set_current(arrangements_->find(arrangement_));
  connect(arrangements_, &ChoiceChip::current_changed, this, [this](int i) { set_arrangement(arrangements_->data_of(i).toString()); });
  connect(view_, &GraphView::vertex_activated, this, [this](graph::Vertex v) {
    const graph::Vertex g = vertex_of(v);
    if (g != graph::kNoVertex) Q_EMIT vertex_activated(QString::fromStdString(graph_->vertices[g].id));
  });
  connect(view_, &GraphView::selection_changed, this, [this] {
    QStringList ids;
    for (graph::Vertex v : view_->selected()) {
      if (const graph::Vertex g = vertex_of(v); g != graph::kNoVertex) ids << QString::fromStdString(graph_->vertices[g].id);
    }
    Q_EMIT selection_changed(ids);
  });
  connect(view_, &GraphView::hovered_changed, this, &GraphTab::hovered);
  connect(view_, &GraphView::everything_requested, this, &GraphTab::show_all);
  hidden_.assign(graph_->graph.size(), false);
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& key : changed) {
      if (key.starts_with("graph.layout.") || key.starts_with("appearance.code_font")) {
        QMetaObject::invokeMethod(this, [this] { rebuild(); }, Qt::QueuedConnection);
        return;
      }
    }
  });
  rebuild();
}

GraphTab::~GraphTab() {
  if (cancel_) cancel_->store(true);
}

QString GraphTab::title() const { return graph_->name.empty() ? tr("Graph") : QString::fromStdString(graph_->name); }

QString GraphTab::short_title() const {
  const Named n = named(graph_->name);
  if (n.of.isEmpty()) return title();
  return n.kind.isEmpty() ? n.of : tr("%1 (%2)").arg(n.of, n.kind);
}

QString GraphTab::kind_word() const {
  const QString kind = named(graph_->name).kind;
  return kind.isEmpty() ? EditorTab::kind_word() : kind;
}

bool GraphTab::applies(std::string_view command) const {
  if (command == "graph.show_hidden") return std::ranges::find(hidden_, true) != hidden_.end();
  const bool of_selection = command == "graph.select_targets" || command == "graph.select_sources" || command == "graph.select_component" ||
                            command == "graph.hide_selected" || command == "graph.hide_unselected" || command == "graph.selection_as_graph";
  return !of_selection || !view_->selected().empty();
}

QString GraphTab::tip() const {
  return tr("%1: %n vertices", nullptr, static_cast<int>(graph_->graph.size())).arg(QString::fromStdString(graph_->type.empty() ? std::string("Graph") : graph_->type));
}

graph::Vertex GraphTab::vertex_of(graph::Vertex drawn) const { return drawn < drawn_.size() ? drawn_[drawn] : graph::kNoVertex; }

graph::Vertex GraphTab::drawn_of(graph::Vertex vertex) const { return vertex < drawn_of_.size() ? drawn_of_[vertex] : graph::kNoVertex; }

void GraphTab::replace(std::shared_ptr<const graph::AttributedGraph> graph, GraphStyle style) {
  graph_ = std::move(graph);
  style_ = std::move(style);
  hidden_.assign(graph_->graph.size(), false);
  filters_ = {};
  Q_EMIT title_changed();
  rebuild();
}

void GraphTab::append(const graph::AttributedGraph& more) {
  // AttributedGraph.addVertex by id: one already there takes the new attributes too.
  auto merged = std::make_shared<graph::AttributedGraph>(*graph_);
  std::unordered_map<std::string, graph::Vertex> by_id;
  for (graph::Vertex v = 0; v < merged->vertices.size(); ++v) by_id.emplace(merged->vertices[v].id, v);
  std::vector<graph::Vertex> mapped(more.vertices.size());
  for (graph::Vertex v = 0; v < more.vertices.size(); ++v) {
    auto it = by_id.find(more.vertices[v].id);
    if (it == by_id.end()) {
      const graph::Vertex added = merged->add_vertex(more.vertices[v].id);
      merged->vertices[added].attributes.clear();
      it = by_id.emplace(more.vertices[v].id, added).first;
    }
    for (const auto& [key, value] : more.vertices[v].attributes) merged->vertices[it->second].set(key, value);
    mapped[v] = it->second;
  }
  // An edge is the one already there when its id and its ends are (ids alone are often counts).
  std::set<std::tuple<std::string, graph::Vertex, graph::Vertex>> have;
  for (graph::EdgeId e = 0; e < merged->edges.size(); ++e) have.emplace(merged->edges[e].id, merged->graph.edge(e).from, merged->graph.edge(e).to);
  for (graph::EdgeId e = 0; e < more.edges.size(); ++e) {
    const graph::Edge& edge = more.graph.edge(e);
    if (have.contains({more.edges[e].id, mapped[edge.from], mapped[edge.to]})) continue;
    const graph::EdgeId added = merged->add_edge(mapped[edge.from], mapped[edge.to], more.edges[e].id);
    merged->edges[added].attributes = more.edges[e].attributes;
  }
  hidden_.resize(merged->graph.size(), false);
  graph_ = std::move(merged);
  rebuild();
}

void GraphTab::set_label_attribute(std::string attribute) {
  style_.label_attribute = std::move(attribute);
  rebuild();
}

void GraphTab::set_color_attribute(std::string attribute) {
  style_.color_attribute = std::move(attribute);
  rebuild();
}

void GraphTab::set_shape_attribute(std::string attribute) {
  style_.shape_attribute = std::move(attribute);
  rebuild();
}

void GraphTab::set_edge_label_attribute(std::string attribute) {
  style_.edge_label_attribute = std::move(attribute);
  rebuild();
}

void GraphTab::set_arrangement(const QString& id) {
  if (id == arrangement_ || !graph::arrangement_by_id(id.toStdString())) return;
  arrangement_ = id;
  arrangements_->set_current(arrangements_->find(id));
  rebuild();
}

// --- Selection ----------------------------------------------------------------------------------

namespace {

std::vector<graph::Vertex> to_drawn(const GraphTab& tab, const std::vector<bool>& chosen) {
  std::vector<graph::Vertex> out;
  for (graph::Vertex v = 0; v < chosen.size(); ++v) {
    if (!chosen[v]) continue;
    if (const graph::Vertex d = tab.drawn_of(v); d != graph::kNoVertex) out.push_back(d);
  }
  return out;
}

}  // namespace

void GraphTab::select_targets() {
  std::vector<bool> chosen(graph_->graph.size(), false);
  for (graph::Vertex d : view_->selected()) {
    const graph::Vertex v = vertex_of(d);
    if (v == graph::kNoVertex) continue;
    chosen[v] = true;
    for (graph::EdgeId e : graph_->graph.out(v)) chosen[graph_->graph.edge(e).to] = true;
  }
  view_->set_selected(to_drawn(*this, chosen));
}

void GraphTab::select_sources() {
  std::vector<bool> chosen(graph_->graph.size(), false);
  for (graph::Vertex d : view_->selected()) {
    const graph::Vertex v = vertex_of(d);
    if (v == graph::kNoVertex) continue;
    chosen[v] = true;
    for (graph::EdgeId e : graph_->graph.in(v)) chosen[graph_->graph.edge(e).from] = true;
  }
  view_->set_selected(to_drawn(*this, chosen));
}

void GraphTab::select_component() {
  // What's connected, either way, through what's shown.
  std::vector<bool> chosen(graph_->graph.size(), false);
  std::vector<graph::Vertex> stack;
  for (graph::Vertex d : view_->selected()) {
    if (const graph::Vertex v = vertex_of(d); v != graph::kNoVertex && !chosen[v]) {
      chosen[v] = true;
      stack.push_back(v);
    }
  }
  while (!stack.empty()) {
    const graph::Vertex v = stack.back();
    stack.pop_back();
    const auto visit = [&](graph::Vertex w) {
      if (chosen[w] || drawn_of(w) == graph::kNoVertex) return;
      chosen[w] = true;
      stack.push_back(w);
    };
    for (graph::EdgeId e : graph_->graph.out(v)) visit(graph_->graph.edge(e).to);
    for (graph::EdgeId e : graph_->graph.in(v)) visit(graph_->graph.edge(e).from);
  }
  view_->set_selected(to_drawn(*this, chosen));
}

void GraphTab::invert_selection() {
  std::vector<bool> selected(drawn_.size(), false);
  for (graph::Vertex d : view_->selected()) selected[d] = true;
  std::vector<graph::Vertex> out;
  for (graph::Vertex d = 0; d < drawn_.size(); ++d) {
    if (!selected[d]) out.push_back(d);
  }
  view_->set_selected(out);
}

void GraphTab::hide_selected() {
  for (graph::Vertex d : view_->selected()) {
    if (const graph::Vertex v = vertex_of(d); v != graph::kNoVertex) hidden_[v] = true;
  }
  rebuild();
}

void GraphTab::hide_unselected() {
  std::vector<bool> keep(graph_->graph.size(), false);
  for (graph::Vertex d : view_->selected()) {
    if (const graph::Vertex v = vertex_of(d); v != graph::kNoVertex) keep[v] = true;
  }
  for (graph::Vertex v = 0; v < keep.size(); ++v) {
    if (!keep[v]) hidden_[v] = true;
  }
  rebuild();
}

void GraphTab::show_all() {
  hidden_.assign(graph_->graph.size(), false);
  filters_ = {};
  rebuild();
}

std::shared_ptr<graph::AttributedGraph> GraphTab::selected_graph() const {
  auto out = std::make_shared<graph::AttributedGraph>();
  out->name = graph_->name + " (selection)";
  out->type = graph_->type;
  std::vector<graph::Vertex> made(graph_->graph.size(), graph::kNoVertex);
  for (graph::Vertex d : view_->selected()) {
    const graph::Vertex v = vertex_of(d);
    if (v == graph::kNoVertex) continue;
    made[v] = out->add_vertex(graph_->vertices[v].id);
    out->vertices[made[v]].attributes = graph_->vertices[v].attributes;
  }
  for (graph::EdgeId e = 0; e < graph_->graph.edge_count(); ++e) {
    const graph::Edge& edge = graph_->graph.edge(e);
    if (made[edge.from] == graph::kNoVertex || made[edge.to] == graph::kNoVertex) continue;
    const graph::EdgeId added = out->add_edge(made[edge.from], made[edge.to], graph_->edges[e].id);
    out->edges[added].attributes = graph_->edges[e].attributes;
  }
  return out;
}

// --- Filters ------------------------------------------------------------------------------------

namespace {

std::map<std::string, std::set<std::string>> values_of(const std::vector<graph::AttributedGraph::Item>& items, std::size_t limit) {
  std::map<std::string, std::set<std::string>> out;
  std::set<std::string> too_many;
  for (const auto& item : items) {
    for (const auto& [key, value] : item.attributes) {
      if (too_many.contains(key)) continue;
      auto& values = out[key];
      values.insert(value);
      if (values.size() > limit) {
        too_many.insert(key);
        out.erase(key);
      }
    }
  }
  return out;
}

bool filtered(const graph::AttributedGraph::Item& item, const std::map<std::string, std::set<std::string>>& hidden) {
  for (const auto& [key, values] : hidden) {
    if (const auto v = item.get(key); v && values.contains(std::string(*v))) return true;
  }
  return false;
}

}  // namespace

std::map<std::string, std::set<std::string>> GraphTab::vertex_attribute_values(std::size_t limit) const {
  auto out = values_of(graph_->vertices, limit);
  out.erase("Name");
  return out;
}

std::map<std::string, std::set<std::string>> GraphTab::edge_attribute_values(std::size_t limit) const { return values_of(graph_->edges, limit); }

void GraphTab::set_filters(Filters filters) {
  filters_ = std::move(filters);
  rebuild();
}

namespace {

/// An attribute's name in words ("VertexType": "vertex type").
QString words_of(const std::string& key) {
  QString out;
  for (const QChar c : QString::fromStdString(key)) {
    if (c.isUpper() && !out.isEmpty() && !out.back().isSpace()) out += QLatin1Char(' ');
    out += c == QLatin1Char('_') || c == QLatin1Char('-') ? QLatin1Char(' ') : c.toLower();
  }
  return out;
}

/// A value as a tick says it: a flow's type by what it does, another name in sentence case.
QString value_words(const std::string& key, const std::string& value) {
  if (value.empty()) return QObject::tr("(none)");
  static const std::map<std::string, const char*> flows = {
      {"Fall Through", QT_TRANSLATE_NOOP("QObject", "Falls through")},
      {"Conditional Jump", QT_TRANSLATE_NOOP("QObject", "Jump when taken")},
      {"Unconditional Jump", QT_TRANSLATE_NOOP("QObject", "Jump")},
      {"Conditional Call", QT_TRANSLATE_NOOP("QObject", "Call when taken")},
      {"Unconditional Call", QT_TRANSLATE_NOOP("QObject", "Call")},
  };
  if (key == "EdgeType") {
    if (const auto known = flows.find(value); known != flows.end()) return QObject::tr(known->second);
  }
  if (key != "EdgeType" && key != "VertexType") return QString::fromStdString(value);
  const QString words = QString::fromStdString(value);
  return words.left(1) + words.mid(1).toLower();
}

}  // namespace

void GraphTab::edit_filters() {
  say_shown();  // a click on the button checked it
  QWidget* anchor = filter_->isVisible() ? static_cast<QWidget*>(filter_) : view_;
  auto* pop = new Popover(anchor);
  pop->setObjectName(QStringLiteral("GraphFilter"));
  auto* list = new QWidget(pop);
  auto* column = new QVBoxLayout(list);
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(space(Space::S));
  bool any = false;
  const auto group = [&](const QString& what, const char* type, const std::map<std::string, std::set<std::string>>& values, bool vertex) {
    for (const auto& [key, set] : values) {
      any = true;
      // The type is what they're told apart by; another attribute is named with them.
      column->addWidget(form_heading(key == type ? what : tr("%1 by %2").arg(what, words_of(key)), list));
      const auto& hidden = vertex ? filters_.vertices : filters_.edges;
      for (const std::string& value : set) {
        auto* tick = new QCheckBox(value_words(key, value), list);
        const auto h = hidden.find(key);
        tick->setChecked(h == hidden.end() || !h->second.contains(value));
        connect(tick, &QCheckBox::toggled, this, [this, vertex, key, value](bool on) {
          Filters f = filters_;
          auto& of_kind = vertex ? f.vertices : f.edges;
          if (on) {
            of_kind[key].erase(value);
            if (of_kind[key].empty()) of_kind.erase(key);
          } else {
            of_kind[key].insert(value);
          }
          set_filters(std::move(f));
        });
        column->addWidget(tick);
      }
    }
  };
  group(tr("Blocks"), "VertexType", vertex_attribute_values(), true);
  group(tr("Edges"), "EdgeType", edge_attribute_values(), false);
  if (!any) column->addWidget(new QLabel(tr("Nothing here has attributes with few enough values to filter by."), list));
  // As tall as what's in it, and no taller than the graph.
  auto* scroll = new QScrollArea(pop);
  scroll->setFrameShape(QFrame::NoFrame);
  scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  scroll->setWidgetResizable(true);
  scroll->setWidget(list);
  const QSize wanted = list->sizeHint();
  scroll->setFixedSize(wanted.width() + scroll->verticalScrollBar()->sizeHint().width(), std::min(wanted.height(), std::max(view_->height(), 200)));  // lint:allow(raw-size): a few rows, in a graph squeezed low
  pop->padded()->addWidget(scroll);
  pop->open_at(anchor);
}

void GraphTab::say_shown() {
  const auto vertices = static_cast<qint64>(graph_->graph.size()), edges = static_cast<qint64>(graph_->graph.edge_count());
  const auto drawn = static_cast<qint64>(drawn_.size()), drawn_edges = static_cast<qint64>(drawn_edges_.size());
  shown_words_ = count_words(drawn, vertices, tr("vertices"), tr("vertex")) + QStringLiteral(" · ") + count_words(drawn_edges, edges, tr("edges"), tr("edge"));
  foot_->set_text(shown_words_);
  filter_->setChecked(!filters_.vertices.empty() || !filters_.edges.empty());
  show_all_->setVisible(drawn != vertices || drawn_edges != edges);
}

// --- Building and laying out --------------------------------------------------------------------

void GraphTab::hovered(graph::Vertex drawn) {
  const graph::Vertex v = vertex_of(drawn);
  if (v == graph::kNoVertex) {
    foot_->set_text(shown_words_);
    return;
  }
  // Ghidra's tooltip: the vertex's attributes, in the order they were set.
  QStringList parts;
  parts << QString::fromStdString(std::string(graph_->label(v)));
  for (const auto& [key, value] : graph_->vertices[v].attributes) {
    if (key == "Name" || value.size() > 120) continue;
    parts << QString::fromStdString(key + ": " + value);
  }
  foot_->set_text(parts.join(QStringLiteral(" · ")));
}

void GraphTab::rebuild() {
  const graph::AttributedGraph& g = *graph_;
  drawn_.clear();
  drawn_edges_.clear();
  drawn_of_.assign(g.graph.size(), graph::kNoVertex);
  for (graph::Vertex v = 0; v < g.graph.size(); ++v) {
    if (hidden_[v] || filtered(g.vertices[v], filters_.vertices)) continue;
    drawn_of_[v] = static_cast<graph::Vertex>(drawn_.size());
    drawn_.push_back(v);
  }
  auto scene = std::make_shared<GraphScene>();
  scene->graph = graph::Digraph(drawn_.size());
  scene->partial.assign(drawn_.size(), false);
  // Where a conditional jump leaves from, falling through is not taking it.
  std::vector<bool> conditional(g.graph.size(), false);
  for (graph::EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    if (g.edges[e].get("EdgeType") == "Conditional Jump") conditional[g.graph.edge(e).from] = true;
  }
  graph::LayoutInput in;
  const double label_room = GraphView::label_room(store_);
  for (graph::EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const graph::Edge& edge = g.graph.edge(e);
    const graph::Vertex from = drawn_of_[edge.from], to = drawn_of_[edge.to];
    if (from == graph::kNoVertex || to == graph::kNoVertex) {
      if (from != graph::kNoVertex) scene->partial[from] = true;
      if (to != graph::kNoVertex) scene->partial[to] = true;
      continue;
    }
    if (filtered(g.edges[e], filters_.edges)) continue;
    scene->graph.add_edge(from, to);
    drawn_edges_.push_back(e);
    QString token = style_.default_edge;
    if (const auto type = g.edges[e].get("EdgeType")) {
      for (const GraphStyle::EdgeType& t : style_.edges) {
        if (t.type == *type) token = t.token;
      }
      if (*type == "Fall Through" && conditional[edge.from]) token = QString::fromLatin1(kNotTaken);
    }
    if (!style_.edge_type_attribute.empty()) {
      if (const auto type = g.edges[e].get(style_.edge_type_attribute)) {
        for (const GraphStyle::EdgeType& t : style_.edges) {
          if (t.type == *type) token = t.token;
        }
      }
    }
    scene->edge_tokens.push_back(token);
    QString edge_label;
    if (!style_.edge_label_attribute.empty()) {
      if (const auto shown = g.edges[e].get(style_.edge_label_attribute)) edge_label = QString::fromStdString(std::string(*shown));
    }
    const double room = edge_label.isEmpty() ? 0 : label_room;
    in.edges.push_back({.start_room = style_.edge_labels_at_end ? 0 : room, .end_room = style_.edge_labels_at_end ? room : 0});
    scene->edge_labels.push_back(std::move(edge_label));
    scene->edge_labels_at_end.push_back(style_.edge_labels_at_end);
  }
  // The key: each kind of edge by its name, and each kind of vertex there is.
  scene->key.push_back({QString::fromLatin1(kNotTaken), tr("Conditional jump not taken")});
  for (const GraphStyle::EdgeType& t : style_.edges) scene->key.push_back({t.token, t.name.isEmpty() ? sentence_case(t.type) : t.name});
  if (!style_.default_edge_name.isEmpty()) scene->key.push_back({style_.default_edge, style_.default_edge_name});
  for (const GraphStyle::VertexType& t : style_.vertices) {
    if (std::ranges::any_of(drawn_, [&](graph::Vertex v) { return g.vertices[v].get("VertexType") == t.type; })) scene->key.push_back({t.token, sentence_case(t.type), true});
  }
  say_shown();
  const QFont font = code_font(store_);
  const QFontMetricsF metrics(font);
  const double line_height = code_line_height(store_, metrics);
  std::vector<QString> labels, texts;
  for (const graph::Vertex v : drawn_) {
    QString label = QString::fromStdString(std::string(g.label(v)));
    if (!style_.label_attribute.empty()) {
      if (const auto shown = g.vertices[v].get(style_.label_attribute); shown && !shown->empty()) label = QString::fromStdString(std::string(*shown));
    }
    QString text = label;
    for (const auto& [key, value] : g.vertices[v].attributes) text += QLatin1Char('\n') + QString::fromStdString(key + ": " + value);
    labels.push_back(label);
    texts.push_back(text);
    VertexShape shape = style_.vertices.empty() ? VertexShape::Rectangle : style_.default_shape;
    std::optional<QColor> color;
    if (const auto type = g.vertices[v].get("VertexType")) {
      for (const GraphStyle::VertexType& t : style_.vertices) {
        if (t.type == *type) shape = t.shape;
      }
    }
    if (!style_.shape_attribute.empty()) {
      if (const auto named = g.vertices[v].get(style_.shape_attribute)) {
        if (const auto own = vertex_shape_by_name(*named)) shape = *own;
      }
    }
    scene->shapes.push_back(shape);
    double widest = 0;
    const QStringList lines = label.split(QLatin1Char('\n'));
    for (const QString& line : lines) widest = std::max(widest, metrics.horizontalAdvance(line));
    const double w = std::max(40.0, widest + 16), h = (lines.size() > 1 ? line_height * static_cast<double>(lines.size()) : std::ceil(metrics.height())) + 12;
    scene->sizes.push_back(lines.size() > 1 ? graph::Size{w, h} : shape_size(shape, w, h));
    if (lines.size() > 1) scene->shapes.back() = VertexShape::Rectangle;
  }
  // A vertex's fill: its color attribute's (a Data References graph's start vertices), else its
  // type's color, as Ghidra's display options give it.
  if (!style_.vertices.empty() || !style_.color_attribute.empty()) {
    for (const graph::Vertex v : drawn_) {
      QString token = style_.default_vertex;
      if (const auto type = g.vertices[v].get("VertexType")) {
        for (const GraphStyle::VertexType& t : style_.vertices) {
          if (t.type == *type) token = t.token;
        }
      }
      const ThemeManager* themes = ThemeManager::instance();
      QColor c = themes != nullptr && !token.isEmpty() ? themes->color(token.toLatin1().constData()) : QColor();
      if (!style_.color_attribute.empty()) {
        if (const auto named = g.vertices[v].get(style_.color_attribute)) {
          if (const QColor own = QColor::fromString(QString::fromStdString(std::string(*named)).toLower()); own.isValid()) c = own;
        }
      }
      if (!c.isValid()) {
        scene->vertex_colors.emplace_back(std::nullopt);
        continue;
      }
      c.setAlphaF(kVertexTint);
      scene->vertex_colors.emplace_back(c);
    }
  }
  // Code shown in place of names: its registers are those of the program in front.
  LabelContent::IsRegister is_register;
  if (style_.label_attribute == "Code") {
    is_register = [self = QPointer<GraphTab>(this)](const std::string& name) {
      auto* w = self != nullptr ? qobject_cast<MainWindow*>(self->window()) : nullptr;
      const std::shared_ptr<ProgramDocument> doc = w != nullptr ? w->current_document() : nullptr;
      return doc != nullptr && doc->loaded() && doc->program().registers().find(name) != nullptr;
    };
  }
  auto content = std::make_shared<LabelContent>(std::move(labels), std::move(texts), scene->shapes, font, line_height, std::move(is_register));
  const auto arrangement = graph::arrangement_by_id(arrangement_.toStdString()).value_or(graph::Arrangement::Layered);
  graph::ArrangeOptions options;
  options.layered.node_gap = store_.get(keys::graph_node_gap);
  options.layered.layer_gap = store_.get(keys::graph_layer_gap);
  options.layered.track_gap = store_.get(keys::graph_track_gap);
  options.layered.concentrate = store_.get(keys::graph_concentrate);
  options.layered.sweeps = static_cast<int>(store_.get(keys::graph_sweeps));
  if (style_.rows) options.layered.row = graph::TiersOptions{}.row;
  if (cancel_) cancel_->store(true);
  cancel_ = std::make_shared<std::atomic<bool>>(false);
  const std::uint64_t request = ++next_request_;
  pending_ = request;
  Q_EMIT state_changed();
  QPointer<GraphTab> self(this);
  QThreadPool::globalInstance()->start([self, scene, content, in = std::move(in), arrangement, options, cancel = cancel_, request]() mutable {
    in.graph = &scene->graph;
    in.sizes = scene->sizes;
    auto layout = graph::arrange(in, arrangement, options, cancel.get());
    QMetaObject::invokeMethod(qApp, [self, scene, content, layout = std::move(layout), request]() mutable {
      if (!self || self->pending_ != request) return;
      self->pending_ = 0;
      if (!layout) {
        if (layout.error().code != Errc::Canceled) self->foot_->set_text(tr("Couldn't lay the graph out: %1").arg(QString::fromStdString(layout.error().message)));
        return;
      }
      scene->layout = std::move(*layout);
      self->view_->set_scene(scene, content);
      if (self->drawn_.size() < self->graph_->vertices.size()) {
        self->view_->set_part_shown(static_cast<int>(self->drawn_.size()), static_cast<int>(self->graph_->vertices.size()), tr("vertices"));
      } else {
        self->view_->set_all_shown();
      }
      Q_EMIT self->shown();
    }, Qt::QueuedConnection);
  });
}

Result<void> GraphTab::export_to(const QString& path, const QString& format) {
  const QString lower = path.toLower();
  if (format.isEmpty() && (lower.endsWith(QStringLiteral(".png")) || lower.endsWith(QStringLiteral(".svg")) || lower.endsWith(QStringLiteral(".pdf")))) {
    return export_image(*view_, path, title());
  }
  const auto id = graph::format_by_id(format.toStdString());
  if (!id) return fail(Errc::InvalidArgument, "no graph format " + format.toStdString());
  if (view_->scene() == nullptr) return fail(Errc::InvalidArgument, "no graph to export");
  // What's shown, as it's laid out.
  graph::AttributedGraph shown;
  shown.name = graph_->name;
  shown.type = graph_->type;
  for (const graph::Vertex v : drawn_) {
    const graph::Vertex added = shown.add_vertex(graph_->vertices[v].id);
    shown.vertices[added].attributes = graph_->vertices[v].attributes;
  }
  for (std::size_t i = 0; i < drawn_edges_.size(); ++i) {
    const graph::Edge& edge = view_->scene()->graph.edge(static_cast<graph::EdgeId>(i));
    const graph::EdgeId added = shown.add_edge(edge.from, edge.to, graph_->edges[drawn_edges_[i]].id);
    shown.edges[added].attributes = graph_->edges[drawn_edges_[i]].attributes;
  }
  const std::string text = graph::write(shown, *id, &view_->layout(), &view_->scene()->sizes);
  QFile file(path);
  if (!file.open(QIODevice::WriteOnly) || file.write(text.data(), static_cast<qint64>(text.size())) != static_cast<qint64>(text.size())) {
    return fail(Errc::Io, "couldn't write " + path.toStdString());
  }
  return {};
}

}  // namespace geryon::ui
