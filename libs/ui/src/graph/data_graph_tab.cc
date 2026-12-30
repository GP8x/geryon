// The Data Graph (Ghidra's DataGraphPlugin); libs/analysis/include/geryon/analysis/data_graph.hh
// says what it explores.

#include "geryon/ui/data_graph_tab.hh"

#include <QApplication>
#include <QFile>
#include <QFontMetricsF>
#include <QHelpEvent>
#include <QPainter>
#include <QSignalBlocker>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <functional>

#include "geryon/graph/attributed.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "graph/graph_bar.hh"
#include "live_fonts.hh"
#include "theme/tips.hh"

namespace geryon::ui {

using analysis::DataExploration;
using analysis::DataRow;
using program::Address;

namespace {

QColor themed(std::string_view token) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return {};
}

constexpr double kPad = 4;
constexpr double kIndent = 12;
constexpr double kToggle = 12;
constexpr double kGap = 10;
constexpr double kCodeLabel = 30;     // CircleWithLabelVertexShapeProvider's label length
constexpr double kVerticalGap = 50;   // DegLayout.VERTICAL_GAP
constexpr double kHorizontalGap = 100;  // DegLayout.HORIZONTAL_GAP
constexpr double kStub = 20;          // EgEdgeTransformer.OVERLAP_GAP
constexpr double kTrack = 8;          // between lines that run up or down side by side
constexpr double kLoop = 12;          // EgEdgeTransformer.LOOP_SIZE

/// The edge colors: the program graphs' reference types' tokens, a pointer's value its own.
QString edge_token(const std::string& type) {
  static const std::set<std::string> kKnown = {"DATA", "READ", "WRITE", "READ_WRITE", "DATA_IND", "READ_IND", "WRITE_IND", "READ_WRITE_IND", "PARAM",
                                               "EXTERNAL_REF", "THUNK", "UNCONDITIONAL_CALL", "CONDITIONAL_CALL", "UNCONDITIONAL_JUMP", "CONDITIONAL_JUMP",
                                               "COMPUTED_CALL", "COMPUTED_JUMP", "FALL_THROUGH"};
  if (type == "POINTER") return QStringLiteral("graph.data_pointer");
  if (!kKnown.contains(type)) return {};
  return QStringLiteral("graph.program_edge_") + QString::fromStdString(type).toLower();
}

/// An icon in a vertex: as sharp as the screen is, whatever the zoom.
void paint_icon(QPainter& p, std::string_view name, std::string_view token, const QRectF& at) {
  const QRect on = p.transform().mapRect(at).toRect();
  p.save();
  p.resetTransform();
  icon(name, token).paint(&p, on);
  p.restore();
}

/// An edge's label: its references' types, short.
QString edge_label(const DataExploration::Edge& e) {
  QStringList parts;
  for (const DataExploration::Reference& r : e.refs) {
    QString t = r.type == "POINTER" ? QStringLiteral("ptr") : QString::fromStdString(r.type).toLower().replace(QLatin1Char('_'), QLatin1Char(' '));
    if (!parts.contains(t)) parts << t;
  }
  return parts.join(QStringLiteral(", "));
}

}  // namespace

// --- What a vertex shows ----------------------------------------------------------------------

/// A data vertex's header buttons, in their order.
enum HeaderAct : int { kExpandAll, kCollapseAll, kRemove };

/// A drawn vertex: a data item's header and rows (DataVertexPanel), or code's circle and label.
struct DataItem {
  bool code = false;
  bool root = false;
  QString title;
  std::vector<DataRow> rows;  ///< shown
  std::size_t hidden = 0;     ///< rows past the vertex's limit
  bool compact = true;
  bool expandable = false;
  int selected = -1;
  // Where its columns start, from its left.
  double name_x = 0, value_x = 0, type_x = 0, pointer_x = 0;
  graph::Size size;
  QString card, search;
};

class DataGraphContent : public GraphContent {
 public:
  /// `buttons`: the room the view's header buttons take.
  DataGraphContent(const settings::Store& store, double buttons) : font_(code_font(store)), bold_(role_font(TextRole::Strong, font_)), buttons_(buttons) {
    const QFontMetricsF m(font_);
    line_height_ = code_line_height(store, m) + 2;
    ascent_ = code_baseline(m, line_height_ - 2);
    letters_ = std::ceil(m.height()) + 2;
  }

  // The header's own line and the buttons are as tall as the letters, however far apart the rows are.
  [[nodiscard]] double header() const { return letters_ + 6; }
  [[nodiscard]] double button() const { return letters_; }

  /// Lays out an item's columns and sizes it.
  void place(DataItem& item) const {
    const QFontMetricsF m(font_), b(bold_);
    if (item.code) {
      const double w = std::max(50.0, m.horizontalAdvance(item.title) + 16);
      item.size = {w, std::max(50.0, letters_ * 2)};
      return;
    }
    double name = 0, value = 0, type = 0;
    for (const DataRow& r : item.rows) {
      name = std::max(name, r.indent * kIndent + kToggle + m.horizontalAdvance(QString::fromStdString(name_text(item, r))));
      value = std::max(value, m.horizontalAdvance(QString::fromStdString(value_text(item, r))));
      if (!item.compact) type = std::max(type, m.horizontalAdvance(QString::fromStdString(r.type)));
    }
    name = std::min(name, 320.0);
    value = std::min(value, 360.0);
    type = std::min(type, 240.0);
    double x = kPad;
    if (!item.compact) {
      item.type_x = x;
      x += type + kGap;
    }
    item.name_x = x;
    x += name + kGap;
    item.value_x = x;
    x += value + kGap;
    item.pointer_x = x;
    x += button() + kPad;
    const double title = b.horizontalAdvance(item.title) + (item.root ? button() : 0) + 2 * kPad + buttons_;
    const double rows = static_cast<double>(item.rows.size() + (item.hidden > 0 ? 1 : 0));
    item.size = {std::ceil(std::max({x, title, 120.0})), std::ceil(header() + rows * line_height_ + kPad)};
  }

  /// The compact format's Name column (row 0 its type), the expanded one's.
  [[nodiscard]] static std::string name_text(const DataItem& item, const DataRow& r) {
    if (item.compact && r.indent == 0) return r.type;
    return r.name;
  }
  /// " = value", or (compact, inside) the type of what has none, under the values.
  [[nodiscard]] static std::string value_text(const DataItem& item, const DataRow& r) {
    if (!r.value.empty()) return " = " + r.value;
    if (item.compact && r.indent > 0) return "   " + r.type;
    return {};
  }

  void set(std::vector<DataItem> items) { items_ = std::move(items); }
  [[nodiscard]] const DataItem* at(graph::Vertex v) const { return v < items_.size() ? &items_[v] : nullptr; }

  /// What's at a point of a vertex.
  [[nodiscard]] DataGraphTab::Hit hit(graph::Vertex v, QPointF at) const {
    using Kind = DataGraphTab::Hit::Kind;
    const DataItem* item = this->at(v);
    if (item == nullptr || item->code || at.y() < header()) return {Kind::Header, -1};
    const int row = static_cast<int>(std::floor((at.y() - header()) / line_height_));
    if (row < 0) return {Kind::Header, -1};
    if (static_cast<std::size_t>(row) >= item->rows.size()) return {item->hidden > 0 && static_cast<std::size_t>(row) == item->rows.size() ? Kind::More : Kind::None, -1};
    const DataRow& r = item->rows[static_cast<std::size_t>(row)];
    const double toggle = item->name_x + r.indent * kIndent;
    if (r.expandable && at.x() >= toggle - 2 && at.x() < toggle + kToggle) return {Kind::Toggle, row};
    if (r.outgoing && at.x() >= item->pointer_x && at.x() < item->pointer_x + button()) return {Kind::Pointer, row};
    return {Kind::Row, row};
  }

  [[nodiscard]] std::optional<QPointF> point_of(graph::Vertex v, DataGraphTab::Hit::Kind kind, int row) const {
    using Kind = DataGraphTab::Hit::Kind;
    const DataItem* item = at(v);
    if (item == nullptr || item->code) return std::nullopt;
    const double y = header() + (row + 0.5) * line_height_;
    switch (kind) {
      case Kind::Toggle:
        if (row < 0 || static_cast<std::size_t>(row) >= item->rows.size()) return std::nullopt;
        return QPointF(item->name_x + item->rows[static_cast<std::size_t>(row)].indent * kIndent + kToggle / 2, y);
      case Kind::Pointer: return QPointF(item->pointer_x + button() / 2, y);
      case Kind::Row: return QPointF(item->name_x + kToggle + 20, y);
      case Kind::More: return QPointF(item->name_x + 20, header() + (static_cast<double>(item->rows.size()) + 0.5) * line_height_);
      default: return QPointF(kPad + 10, header() / 2);
    }
  }

  /// The y of a row's middle, from the vertex's top; past the limit, the "more" line's.
  [[nodiscard]] double row_y(const DataItem& item, std::size_t row) const {
    row = std::min(row, item.rows.size());
    return header() + (static_cast<double>(row) + 0.5) * line_height_;
  }

  [[nodiscard]] double header_height() const override { return header(); }
  [[nodiscard]] bool has_button(graph::Vertex v, int button) const override {
    const DataItem* item = at(v);
    if (item == nullptr || item->code) return false;
    return button == kRemove ? !item->root : item->expandable;
  }

  void paint_header(QPainter& p, graph::Vertex v, const QRectF& rect) override {
    const DataItem* item = at(v);
    if (item == nullptr) return;
    double x = rect.left() + kPad;
    if (item->root) {
      const double side = button() - 4;
      paint_icon(p, "house", "graph.vertex_text", QRectF(x, rect.center().y() - side / 2, side, side));
      x += button();
    }
    p.setFont(bold_);
    p.setPen(themed("graph.vertex_text"));
    p.drawText(QPointF(x, rect.top() + 3 + QFontMetricsF(font_).ascent()), item->title);
  }

  void paint_rows(QPainter& p, graph::Vertex v, const QRectF& rect) override {
    const DataItem* item = at(v);
    if (item == nullptr) return;
    const QColor text = themed("graph.vertex_text");
    if (item->code) {
      p.setFont(font_);
      p.setPen(text);
      p.drawText(rect, Qt::AlignCenter, item->title);
      return;
    }
    p.setFont(font_);
    const QColor value = themed("graph.data_value");
    QColor selected = themed("graph.selected");
    if (selected.isValid()) selected.setAlphaF(0.4);
    const QFontMetricsF m(font_);
    for (std::size_t i = 0; i < item->rows.size(); ++i) {
      const DataRow& r = item->rows[i];
      const double top = rect.top() + static_cast<double>(i) * line_height_;
      const double base = top + 1 + ascent_;
      if (static_cast<int>(i) == item->selected && selected.isValid()) p.fillRect(QRectF(rect.left(), top, rect.width(), line_height_), selected);
      p.setPen(text);
      const double x = rect.left() + item->name_x + r.indent * kIndent;
      if (r.expandable) paint_icon(p, r.expanded ? "chevron-down" : "chevron-right", "graph.vertex_text", QRectF(x - 1, top + (line_height_ - kToggle) / 2, kToggle, kToggle));
      const auto clipped = [&](const QString& s, double width) { return m.elidedText(s, Qt::ElideMiddle, std::max(8.0, width)); };
      if (!item->compact) p.drawText(QPointF(rect.left() + item->type_x, base), clipped(QString::fromStdString(r.type), item->name_x - item->type_x - kGap));
      p.drawText(QPointF(x + kToggle, base), clipped(QString::fromStdString(DataGraphContent::name_text(*item, r)), item->value_x - x - kToggle - kGap / 2));
      p.setPen(r.value.empty() ? text : (value.isValid() ? value : text));
      p.drawText(QPointF(rect.left() + item->value_x, base), clipped(QString::fromStdString(DataGraphContent::value_text(*item, r)), item->pointer_x - item->value_x - kGap / 2));
      if (r.outgoing) {
        const double side = std::min(button(), line_height_) - 4;
        paint_icon(p, "arrow-right", "graph.data_pointer", QRectF(rect.left() + item->pointer_x + (button() - side) / 2, top + (line_height_ - side) / 2, side, side));
      }
    }
    if (item->hidden > 0) {
      p.setPen(themed("graph.edge_label"));
      const double top = rect.top() + static_cast<double>(item->rows.size()) * line_height_;
      p.drawText(QPointF(rect.left() + item->name_x, top + 1 + ascent_), QObject::tr("+%n more row(s)", nullptr, static_cast<int>(item->hidden)));
    }
  }

  [[nodiscard]] std::vector<float> row_lengths(graph::Vertex v) override {
    std::vector<float> out;
    const DataItem* item = at(v);
    if (item == nullptr) return out;
    if (item->code) return {0.6f};
    for (std::size_t i = 0; i < item->rows.size(); ++i) out.push_back(0.6f);
    return out;
  }
  [[nodiscard]] double line_height() const override { return line_height_; }
  [[nodiscard]] double letter_height() const override { return letters_; }
  [[nodiscard]] double padding() const override { return kPad; }
  [[nodiscard]] QString name(graph::Vertex v) override { return at(v) != nullptr ? at(v)->card : QString(); }
  [[nodiscard]] QString text(graph::Vertex v) override { return at(v) != nullptr ? at(v)->search : QString(); }

 private:
  QFont font_, bold_;
  double buttons_ = 0;
  double line_height_ = 16, ascent_ = 12;
  double letters_ = 16;  ///< the font's own height, with the room a row has
  std::vector<DataItem> items_;
};

// --- The tab ------------------------------------------------------------------------------------

DataGraphTab::DataGraphTab(Workspace& workspace, ProgramTab* source, Address start, QWidget* parent)
    : EditorTab(parent), workspace_(workspace), store_(workspace.store()), source_(source) {
  setObjectName(QStringLiteral("DataGraphTab"));
  build_ui();
  if (source != nullptr && source->document() != nullptr && source->document()->loaded()) {
    document_ = source->document();
    reader_ = analysis::listing_data_graph_reader(document_->listing());
    graph_ = DataExploration::start(*reader_, start);
    connect(document_.get(), &ProgramDocument::edited, this, [this](const ProgramDocument::Touched& t) {
      if (t.code || t.types || t.symbols || t.references || t.memory || t.functions) program_edited(t.types);
    });
    if (source->view() != nullptr) connect(source->view(), &ListingView::cursor_moved, this, &DataGraphTab::cursor_moved);
  }
  if (graph_) {
    // The root opens at once (model.expandRow(0)).
    state(graph_->root()).expanded.insert(analysis::DataRowKey{});
  }
  sync_toolbar();
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& key : changed) {
      if (key.starts_with("graph.data.") || key.starts_with("appearance.code_font")) {
        QMetaObject::invokeMethod(this, [this] { settings_changed(); }, Qt::QueuedConnection);
        return;
      }
    }
  });
  rebuild(false);
}

DataGraphTab::~DataGraphTab() { view_->removeEventFilter(this); }

ProgramTab* DataGraphTab::source() const { return source_; }

void DataGraphTab::build_ui() {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  auto* bar = bar_layout();
  depth_ = level_chip(tr("How many levels Add All Outgoing and Add All Incoming References follow"), tr("Depth: %1"), 1, this);
  depth_->setObjectName(QStringLiteral("DataGraphDepth"));
  connect(depth_, &ChoiceChip::picked, this, [this] {
    if (store_.set(keys::graph_data_depth.name, static_cast<std::int64_t>(depth_->current_data().toInt()), settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  });
  bar->addWidget(depth_);
  const auto act = [this, bar](std::string_view glyph, const QString& name, const QString& does, auto&& what) {
    QToolButton* button = bar_icon(glyph, name, does, this);
    connect(button, &QToolButton::clicked, this, what);
    bar->addWidget(button);
    return button;
  };
  act("arrow-right", tr("Add All Outgoing References"), {}, [this] { add_all_outgoing(current_vertex()); });
  act("arrow-left", tr("Add All Incoming References"), {}, [this] { add_all_incoming(current_vertex()); });
  act("house", tr("Select Home Vertex"), tr("The one the graph started from"), [this] { select_home(); });
  act("rotate-ccw", tr("Relayout Graph"), tr("Puts back every vertex moved by hand"), [this] { relayout(); });
  // Settings, each said by its own button.
  const auto option = [&act](std::string_view glyph, const QString& name, const QString& does, auto&& what) {
    QToolButton* button = act(glyph, name, does, what);
    button->setCheckable(true);
    return button;
  };
  expanded_format_ = option("columns-3", tr("Show Expanded Format"), tr("Each row's type in a column of its own"), [this](bool on) { set_setting(keys::graph_data_compact.name, !on); });
  navigate_in_ = option("import", tr("Navigate on Incoming Location Changes"), tr("Selects the vertex the listing's cursor is in"), [this](bool on) { set_setting(keys::graph_data_navigate_in.name, on); });
  navigate_out_ = option("external-link", tr("Navigate the Listing"), tr("The listing goes to the vertex or the row selected"), [this](bool on) { set_setting(keys::graph_data_navigate_out.name, on); });
  popups_ = option("message-square", tr("Display Popup Windows"), tr("Each row's address, offset and type, under the pointer"), [this](bool on) { set_setting(keys::graph_data_popups.name, on); });
  add_graph_bar(this, layout, bar);
  view_ = new GraphView(store_, this);
  layout->addWidget(view_, 1);
  foot_ = new TableFooter(this);
  layout->addWidget(foot_);
  view_->installEventFilter(this);
  view_->set_header_buttons({{"chevrons-up-down", tr("Expand All")}, {"chevrons-down-up", tr("Collapse All")}, {"x", tr("Take Out of the Graph")}});
  connect(view_, &GraphView::header_clicked, this, [this](graph::Vertex drawn, int button) {
    const int v = vertex_of(drawn);
    if (v < 0) return;
    if (button == kExpandAll) expand_all(v);
    if (button == kCollapseAll) collapse_all(v);
    if (button == kRemove) delete_vertices({v});
  });
  connect(view_, &GraphView::vertex_clicked, this, [this](graph::Vertex drawn, QPointF at) {
    const int v = vertex_of(drawn);
    if (v < 0) return;
    const Hit h = hit(drawn, at);
    switch (h.kind) {
      case Hit::Kind::Toggle: {
        const std::vector<DataRow> shown = rows(v);
        if (h.row >= 0 && static_cast<std::size_t>(h.row) < shown.size()) set_expanded(v, h.row, !shown[static_cast<std::size_t>(h.row)].expanded);
        break;
      }
      case Hit::Kind::Pointer: follow_row(v, h.row); break;
      case Hit::Kind::Row: select_row(v, h.row); break;
      case Hit::Kind::More: {
        VertexState& s = state(v);
        s.row_limit = (s.row_limit > 0 ? s.row_limit : static_cast<int>(store_.get(keys::graph_data_rows))) + static_cast<int>(store_.get(keys::graph_data_rows));
        rebuild(true);
        break;
      }
      case Hit::Kind::Header:
        if (graph_ && graph_->vertices()[static_cast<std::size_t>(v)].code) navigate_out(graph_->vertices()[static_cast<std::size_t>(v)].address);
        break;
      case Hit::Kind::None: break;
    }
  });
  connect(view_, &GraphView::focus_changed, this, [this](graph::Vertex drawn) {
    // Selecting a vertex navigates out (DataVertexPanel.setFocused): its selected row, or row 0.
    const int v = vertex_of(drawn);
    if (v < 0 || !graph_ || following_) return;
    const auto& vertex = graph_->vertices()[static_cast<std::size_t>(v)];
    const std::vector<DataRow> shown = vertex.code ? std::vector<DataRow>{} : rows(v);
    const int row = selected_row(v);
    navigate_out(row >= 0 && static_cast<std::size_t>(row) < shown.size() ? shown[static_cast<std::size_t>(row)].address : vertex.address);
  });
  connect(view_, &GraphView::vertex_moved, this, [this](graph::Vertex drawn, graph::Point top_left) {
    const int v = vertex_of(drawn);
    if (v < 0) return;
    state(v).moved = top_left;
    rebuild(true);
  });
}

QString DataGraphTab::title() const {
  if (!graph_ || reader_ == nullptr) return tr("Data Graph");
  const auto& root = graph_->vertices()[static_cast<std::size_t>(graph_->root())];
  const std::string label = reader_->label(root.address);
  return tr("Data: %1").arg(QString::fromStdString(label.empty() ? reader_->address_text(root.address) : label));
}

QString DataGraphTab::short_title() const {
  if (!graph_ || reader_ == nullptr) return title();
  const auto& root = graph_->vertices()[static_cast<std::size_t>(graph_->root())];
  const std::string label = reader_->label(root.address);
  return QString::fromStdString(label.empty() ? reader_->address_text(root.address) : label);
}

QString DataGraphTab::kind_word() const { return tr("data graph"); }

QString DataGraphTab::tip() const {
  // DataGraphProvider's subtitle: "<program> @ <root address>".
  if (!graph_ || document_ == nullptr) return title();
  return document_->name() + QStringLiteral(" @ ") + QString::fromStdString(program::ghidra_address_string(graph_->vertices()[static_cast<std::size_t>(graph_->root())].address));
}

DataGraphTab::VertexState& DataGraphTab::state(int vertex) { return states_[vertex]; }

void DataGraphTab::set_setting(std::string_view key, bool on) {
  if (store_.set(key, on, settings::Scope::User)) (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
  sync_toolbar();
}

void DataGraphTab::sync_toolbar() {
  const QSignalBlocker a(expanded_format_), b(navigate_in_), c(navigate_out_), d(popups_);
  expanded_format_->setChecked(!store_.get(keys::graph_data_compact));
  navigate_in_->setChecked(store_.get(keys::graph_data_navigate_in));
  navigate_out_->setChecked(store_.get(keys::graph_data_navigate_out));
  popups_->setChecked(store_.get(keys::graph_data_popups));
  set_level(depth_, static_cast<int>(store_.get(keys::graph_data_depth)), tr("Depth: %1"));
}

void DataGraphTab::settings_changed() {
  sync_toolbar();
  rebuild(true);
}

int DataGraphTab::vertex_of(graph::Vertex drawn) const { return drawn < drawn_.size() ? drawn_[drawn] : -1; }

graph::Vertex DataGraphTab::drawn_of(int vertex) const {
  const auto it = drawn_of_.find(vertex);
  return it != drawn_of_.end() ? it->second : graph::kNoVertex;
}

int DataGraphTab::current_vertex() const {
  if (!graph_) return -1;
  const int v = vertex_of(view_->focused());
  return v >= 0 ? v : graph_->root();
}

std::vector<int> DataGraphTab::selected_vertices() const {
  std::vector<int> out;
  for (graph::Vertex d : view_->selected()) {
    if (const int v = vertex_of(d); v >= 0) out.push_back(v);
  }
  if (out.empty() && current_vertex() >= 0) out.push_back(current_vertex());
  return out;
}

std::vector<DataRow> DataGraphTab::rows(int vertex) const {
  if (!graph_ || reader_ == nullptr || vertex < 0 || static_cast<std::size_t>(vertex) >= graph_->vertices().size()) return {};
  const auto& v = graph_->vertices()[static_cast<std::size_t>(vertex)];
  if (v.code) return {};
  const auto it = states_.find(vertex);
  static const std::set<analysis::DataRowKey> kNone;
  std::vector<DataRow> all = analysis::data_rows(*reader_, v.address, it != states_.end() ? it->second.expanded : kNone);
  const int limit = it != states_.end() && it->second.row_limit > 0 ? it->second.row_limit : static_cast<int>(store_.get(keys::graph_data_rows));
  if (std::cmp_greater(all.size(), limit)) all.resize(static_cast<std::size_t>(limit));
  return all;
}

int DataGraphTab::selected_row(int vertex) const {
  const auto it = states_.find(vertex);
  return it != states_.end() ? it->second.selected_row : -1;
}

void DataGraphTab::after_adding(int vertex, const std::vector<int>& added, const QString& what) {
  (void)vertex;
  if (graph_ && graph_->ghidra_fails()) {
    status_text_ = tr("Ghidra can't follow these (%1); here they are all the same.").arg(QString::fromStdString(*graph_->ghidra_fails()));
    graph_->clear_ghidra_fails();
  } else {
    const auto count = static_cast<qint64>(added.size());
    status_text_ = added.empty() ? tr("No new %1 found").arg(what) : count_words(count, count, tr("vertices added"), tr("vertex added"));
  }
  rebuild(true);
  if (!added.empty()) {
    if (const graph::Vertex d = drawn_of(added.back()); d != graph::kNoVertex) view_->ensure_visible(d);
  }
}

bool DataGraphTab::add_all_outgoing(int vertex) {
  if (!graph_ || vertex < 0 || graph_->vertices()[static_cast<std::size_t>(vertex)].code) return false;
  const std::vector<int> added = graph_->add_all_outgoing(*reader_, vertex, static_cast<int>(store_.get(keys::graph_data_depth)));
  after_adding(vertex, added, tr("outgoing references"));
  return true;
}

bool DataGraphTab::add_all_incoming(int vertex) {
  if (!graph_ || vertex < 0 || graph_->vertices()[static_cast<std::size_t>(vertex)].code) return false;
  const std::vector<int> added = graph_->add_all_incoming(*reader_, vertex, static_cast<int>(store_.get(keys::graph_data_depth)));
  after_adding(vertex, added, tr("references"));
  return true;
}

void DataGraphTab::follow_row(int vertex, int row) {
  const std::vector<DataRow> shown = rows(vertex);
  if (!graph_ || row < 0 || static_cast<std::size_t>(row) >= shown.size() || shown[static_cast<std::size_t>(row)].key.group_start >= 0) return;
  const std::vector<int> added = graph_->add_outgoing(*reader_, vertex, shown[static_cast<std::size_t>(row)].key.path);
  after_adding(vertex, added, tr("references from the row"));
}

bool DataGraphTab::delete_vertices(const std::vector<int>& vertices) {
  if (!graph_) return false;
  const auto left = [this] { return std::ranges::count_if(graph_->vertices(), [](const auto& v) { return !v.removed; }); };
  const auto before = left();
  graph_->remove(vertices);
  if (left() == before) return false;
  for (auto it = states_.begin(); it != states_.end();) {
    it = graph_->vertices()[static_cast<std::size_t>(it->first)].removed ? states_.erase(it) : std::next(it);
  }
  rebuild(true);
  return true;
}

bool DataGraphTab::set_root(int vertex) {
  if (!graph_ || vertex < 0 || vertex == graph_->root() || graph_->vertices()[static_cast<std::size_t>(vertex)].code) return false;
  graph_->set_root(vertex);
  rebuild(true);
  if (const graph::Vertex d = drawn_of(vertex); d != graph::kNoVertex) view_->center_on(d);
  Q_EMIT title_changed();
  return true;
}

void DataGraphTab::select_home() {
  if (!graph_) return;
  if (const graph::Vertex d = drawn_of(graph_->root()); d != graph::kNoVertex) {
    view_->set_focused(d, false);
    view_->center_on(d);
  }
}

bool DataGraphTab::relayout() {
  if (std::ranges::none_of(states_, [](const auto& entry) { return entry.second.moved.has_value(); })) return false;
  for (auto& [v, s] : states_) s.moved.reset();
  rebuild(true);
  return true;
}

bool DataGraphTab::reset_location(int vertex) {
  if (!moved(vertex)) return false;
  states_.at(vertex).moved.reset();
  rebuild(true);
  return true;
}

bool DataGraphTab::moved(int vertex) const {
  const auto it = states_.find(vertex);
  return it != states_.end() && it->second.moved.has_value();
}

void DataGraphTab::set_expanded(int vertex, int row, bool open) {
  const std::vector<DataRow> shown = rows(vertex);
  if (row < 0 || static_cast<std::size_t>(row) >= shown.size() || !shown[static_cast<std::size_t>(row)].expandable) return;
  auto& expanded = state(vertex).expanded;
  const analysis::DataRowKey& key = shown[static_cast<std::size_t>(row)].key;
  if (open) {
    expanded.insert(key);
  } else {
    expanded.erase(key);
  }
  rebuild(true);
}

bool DataGraphTab::expand_all(int vertex) {
  if (!graph_ || graph_->vertices()[static_cast<std::size_t>(vertex)].code) return false;
  bool any = false;
  // GTrable.expandAll, within the vertex's rows' limit and then some.
  const std::size_t limit = static_cast<std::size_t>(std::max<std::int64_t>(1, store_.get(keys::graph_data_rows))) * 16;
  for (analysis::DataRowKey& k : analysis::data_row_descendants(*reader_, graph_->vertices()[static_cast<std::size_t>(vertex)].address, {}, limit)) any = state(vertex).expanded.insert(std::move(k)).second || any;
  if (any) rebuild(true);
  return any;
}

bool DataGraphTab::collapse_all(int vertex) {
  // The root counts as open from the start, though it may have nothing in it.
  const std::vector<DataRow> shown = rows(vertex);
  const bool any = std::ranges::any_of(shown, [](const DataRow& r) { return r.expandable && r.expanded; });
  state(vertex).expanded.clear();
  if (any) rebuild(true);
  return any;
}

bool DataGraphTab::expand_fully(int vertex) {
  if (!graph_) return false;
  const std::vector<DataRow> shown = rows(vertex);
  const int row = selected_row(vertex);
  if (row < 0 || static_cast<std::size_t>(row) >= shown.size()) return false;
  bool any = false;
  const std::size_t limit = static_cast<std::size_t>(std::max<std::int64_t>(1, store_.get(keys::graph_data_rows))) * 16;
  for (analysis::DataRowKey& k : analysis::data_row_descendants(*reader_, graph_->vertices()[static_cast<std::size_t>(vertex)].address, shown[static_cast<std::size_t>(row)].key, limit)) {
    any = state(vertex).expanded.insert(std::move(k)).second || any;
  }
  if (any) rebuild(true);
  return any;
}

void DataGraphTab::select_row(int vertex, int row) {
  state(vertex).selected_row = row;
  const std::vector<DataRow> shown = rows(vertex);
  if (row >= 0 && static_cast<std::size_t>(row) < shown.size()) navigate_out(shown[static_cast<std::size_t>(row)].address);
  if (content_ != nullptr) {
    // Only the vertex's drawing changes.
    rebuild(true);
  }
}

void DataGraphTab::navigate_out(Address a) {
  // DegController.navigateOut, when Navigate Out is on.
  if (!store_.get(keys::graph_data_navigate_out) || source_ == nullptr || source_->view() == nullptr || !a.valid()) return;
  following_ = true;
  source_->view()->go_to(a);
  following_ = false;
}

void DataGraphTab::cursor_moved(Address a) {
  // DegController.setLocation: with Navigate In on, the first vertex holding the location.
  if (following_ || !store_.get(keys::graph_data_navigate_in) || !graph_ || reader_ == nullptr) return;
  for (std::size_t i = 0; i < graph_->vertices().size(); ++i) {
    const auto& v = graph_->vertices()[i];
    if (v.removed) continue;
    const auto unit = reader_->unit_containing(v.address);
    if (!unit || a < unit->start || a > unit->last || a.space != unit->start.space) continue;
    if (const graph::Vertex d = drawn_of(static_cast<int>(i)); d != graph::kNoVertex) {
      view_->set_focused(d, false);
      view_->center_on(d);
    }
    return;
  }
}

void DataGraphTab::program_edited(bool types) {
  if (!graph_ || reader_ == nullptr) return;
  // refreshGraph: what's gone goes; titles and rows are read again in any case.
  graph_->refresh(*reader_, types);
  for (auto it = states_.begin(); it != states_.end();) {
    it = graph_->vertices()[static_cast<std::size_t>(it->first)].removed ? states_.erase(it) : std::next(it);
  }
  rebuild(true);
  Q_EMIT title_changed();
}

DataGraphTab::Hit DataGraphTab::hit(graph::Vertex drawn, QPointF at) const { return content_ != nullptr ? content_->hit(drawn, at) : Hit{}; }

std::optional<QPointF> DataGraphTab::point_of(graph::Vertex drawn, Hit::Kind kind, int row) const {
  return content_ != nullptr ? content_->point_of(drawn, kind, row) : std::nullopt;
}

namespace {

/// GraphLocationMap: where a subtree's vertices' centers are, and what it spans.
struct Box {
  double min_x = 0, max_x = 0, min_y = 0, max_y = 0;
  std::vector<std::pair<int, QPointF>> centers;
  [[nodiscard]] double height() const { return max_y - min_y; }
  void merge(const Box& b, double dx, double dy) {
    for (const auto& [v, c] : b.centers) centers.emplace_back(v, c + QPointF(dx, dy));
    min_x = std::min(min_x, b.min_x + dx);
    max_x = std::max(max_x, b.max_x + dx);
    min_y = std::min(min_y, b.min_y + dy);
    max_y = std::max(max_y, b.max_y + dy);
  }
};

}  // namespace

void DataGraphTab::rebuild(bool keep_view) {
  const double zoom = view_->zoom();
  const QPointF origin = view_->origin();
  const int focused = vertex_of(view_->focused());
  // What was clicked, or the start, stays where it is on screen as the rest makes room.
  const int held = focused >= 0 || !graph_ ? focused : graph_->root();
  const std::optional<QPointF> held_at = drawn_of(held) != graph::kNoVertex ? std::optional(view_->vertex_rect(drawn_of(held)).topLeft()) : std::nullopt;
  const std::vector<int> selected = [&] {
    std::vector<int> out;
    for (graph::Vertex d : view_->selected()) {
      if (const int v = vertex_of(d); v >= 0) out.push_back(v);
    }
    return out;
  }();
  drawn_.clear();
  drawn_of_.clear();
  if (!graph_ || reader_ == nullptr) {
    foot_->set_text(tr("There's no data here to graph"));
    return;
  }
  const DataExploration& g = *graph_;
  const bool compact = store_.get(keys::graph_data_compact);
  auto content = std::make_shared<DataGraphContent>(store_, view_->header_buttons_width());
  std::vector<DataItem> items;
  for (std::size_t i = 0; i < g.vertices().size(); ++i) {
    const auto& v = g.vertices()[i];
    if (v.removed) continue;
    const int id = static_cast<int>(i);
    drawn_of_[id] = static_cast<graph::Vertex>(drawn_.size());
    drawn_.push_back(id);
    DataItem item;
    item.code = v.code;
    item.root = id == g.root();
    if (v.code) {
      // CodeDegVertex's label, read again each time rather than once.
      QString label = QString::fromStdString(reader_->code_label(v.address));
      if (label.size() > kCodeLabel) label = label.left(static_cast<qsizetype>(kCodeLabel) - 1) + QStringLiteral("…");
      item.title = label;
      item.card = label;
      item.search = label + QLatin1Char('\n') + QString::fromStdString(program::ghidra_address_string(v.address));
    } else {
      // DataVertexPanel.updateTitle, likewise: "<label> @ <address>".
      const std::string label = reader_->label(v.address);
      item.title = QString::fromStdString((label.empty() ? std::string() : label + " ") + "@ " + reader_->address_text(v.address));
      item.card = item.title;
      const auto it = states_.find(id);
      static const std::set<analysis::DataRowKey> kNone;
      std::vector<DataRow> all = analysis::data_rows(*reader_, v.address, it != states_.end() ? it->second.expanded : kNone);
      const std::size_t limit = static_cast<std::size_t>(it != states_.end() && it->second.row_limit > 0 ? it->second.row_limit : std::max<std::int64_t>(1, store_.get(keys::graph_data_rows)));
      if (all.size() > limit) {
        item.hidden = all.size() - limit;
        all.resize(limit);
      }
      item.expandable = !all.empty() && all.front().expandable;
      // Data with no components shows compact whatever the format (setCompactFormat).
      item.compact = compact || !item.expandable;
      item.selected = it != states_.end() ? it->second.selected_row : -1;
      item.search = item.title;
      for (const DataRow& r : all) item.search += QLatin1Char('\n') + QString::fromStdString(r.name + " " + r.value + " " + r.type);
      item.rows = std::move(all);
    }
    content->place(item);
    items.push_back(std::move(item));
  }
  const std::size_t n = drawn_.size();
  auto scene = std::make_shared<GraphScene>();
  scene->graph = graph::Digraph(n);
  for (const DataItem& item : items) {
    scene->sizes.push_back(item.size);
    scene->shapes.push_back(item.code ? VertexShape::Ellipse : VertexShape::Rectangle);
    std::optional<QColor> fill;
    if (item.code) {
      QColor c = themed("graph.data_code");
      if (c.isValid()) {
        c.setAlphaF(0.45);
        fill = c;
      }
    }
    scene->vertex_colors.push_back(fill);
  }
  std::vector<const DataExploration::Edge*> edges;
  for (const DataExploration::Edge& e : g.edges()) {
    if (e.removed || drawn_of(e.from) == graph::kNoVertex || drawn_of(e.to) == graph::kNoVertex) continue;
    scene->graph.add_edge(drawn_of(e.from), drawn_of(e.to));
    edges.push_back(&e);
    scene->edge_tokens.push_back(e.refs.empty() ? QString() : edge_token(e.refs.front().type));
    scene->edge_labels.push_back(store_.get(keys::graph_data_edge_labels) ? edge_label(e) : QString());
    // Beside what it adds to the graph: at the end of an outgoing reference, the start of an incoming one.
    scene->edge_labels_at_end.push_back(g.vertices()[static_cast<std::size_t>(e.from)].source != e.to);
  }

  // DegLayout: the tree of sources, outgoing vertices to the right of what reached them in the
  // order of the rows that refer, incoming ones to the left by address.
  std::vector<std::vector<int>> out_children(g.vertices().size()), in_children(g.vertices().size());
  for (const int v : drawn_) {
    const int s = g.vertices()[static_cast<std::size_t>(v)].source;
    if (s < 0 || drawn_of(s) == graph::kNoVertex) continue;
    (g.edge_between(s, v) >= 0 ? out_children : in_children)[static_cast<std::size_t>(s)].push_back(v);
  }
  const auto first_path = [&](int from, int to) {
    const int e = g.edge_between(from, to);
    return e >= 0 && !g.edges()[static_cast<std::size_t>(e)].refs.empty() ? g.edges()[static_cast<std::size_t>(e)].refs.front().from_path : std::vector<int>{};
  };
  for (std::size_t s = 0; s < out_children.size(); ++s) {
    std::ranges::stable_sort(out_children[s], [&](int a, int b) {
      const auto pa = first_path(static_cast<int>(s), a), pb = first_path(static_cast<int>(s), b);
      if (pa != pb) return pa < pb;
      return g.vertices()[static_cast<std::size_t>(a)].address < g.vertices()[static_cast<std::size_t>(b)].address;
    });
    std::ranges::stable_sort(in_children[s], [&](int a, int b) { return g.vertices()[static_cast<std::size_t>(a)].address < g.vertices()[static_cast<std::size_t>(b)].address; });
  }
  // Between a vertex and what's on one side of it: room for a line up or down for each of its
  // edges there, and past them for the widest label.
  const QFontMetricsF label_metrics(code_font(store_));
  const auto gap = [&](int v, const std::vector<int>& kids, bool right) {
    std::size_t lines = 0;
    double label = 0;
    for (std::size_t i = 0; i < edges.size(); ++i) {
      const int here = right ? edges[i]->from : edges[i]->to, there = right ? edges[i]->to : edges[i]->from;
      if (here != v || std::ranges::find(kids, there) == kids.end()) continue;
      ++lines;
      label = std::max(label, label_metrics.horizontalAdvance(scene->edge_labels[i]));
    }
    return std::max(kHorizontalGap, 3 * kStub + static_cast<double>(lines > 0 ? lines - 1 : 0) * kTrack + label);
  };
  std::function<Box(int, int)> place = [&](int v, int depth) {
    const graph::Size size = items[drawn_of(v)].size;
    Box box;
    box.min_x = -size.w / 2;
    box.max_x = size.w / 2;
    box.min_y = -size.h / 2;
    box.max_y = size.h / 2;
    box.centers.emplace_back(v, QPointF(0, 0));
    if (depth > 512) return box;
    for (const bool right : {false, true}) {
      const std::vector<int>& kids = right ? out_children[static_cast<std::size_t>(v)] : in_children[static_cast<std::size_t>(v)];
      if (kids.empty()) continue;
      std::vector<Box> maps;
      double total = 0;
      for (const int k : kids) {
        maps.push_back(place(k, depth + 1));
        total += maps.back().height();
      }
      total += static_cast<double>(maps.size() - 1) * kVerticalGap;
      double y = -total / 2;
      const double aside = gap(v, kids, right);
      const double base_left = box.min_x - aside, base_right = box.max_x + aside;
      for (const Box& m : maps) {
        box.merge(m, right ? base_right - m.min_x : base_left - m.max_x, y - m.min_y);
        y += m.height() + kVerticalGap;
      }
    }
    return box;
  };
  graph::Layout layout;
  layout.positions.assign(n, graph::Point{});
  const Box all = place(g.root(), 0);
  std::vector<bool> placed(n, false);
  for (const auto& [v, c] : all.centers) {
    const graph::Vertex d = drawn_of(v);
    layout.positions[d] = {c.x() - items[d].size.w / 2, c.y() - items[d].size.h / 2};
    placed[d] = true;
  }
  // Anything the tree doesn't reach (its source closed) goes below.
  double below = all.max_y + kVerticalGap;
  for (graph::Vertex d = 0; d < n; ++d) {
    if (placed[d]) continue;
    layout.positions[d] = {all.min_x, below};
    below += items[d].size.h + kVerticalGap;
  }
  for (const int v : drawn_) {
    if (const auto it = states_.find(v); it != states_.end() && it->second.moved) layout.positions[drawn_of(v)] = *it->second.moved;
  }
  // Each edge from its row on the right of where it starts to the left of where it ends, at the
  // row its reference reaches (EgEdgeTransformer); code's halfway down its side.
  const auto anchor_out = [&](graph::Vertex d, const std::vector<int>& path) {
    const DataItem& item = items[d];
    if (item.code) return item.size.h / 2;
    // The deepest row shown that holds the item (a closed parent's, a group's), as
    // getOutgoingEdgeOffsetFromCenter finds it.
    std::size_t best = 0, best_depth = 0;
    for (std::size_t i = 0; i < item.rows.size(); ++i) {
      const analysis::DataRowKey& k = item.rows[i].key;
      if (k.path.size() > path.size() || !std::equal(k.path.begin(), k.path.end(), path.begin())) continue;
      std::size_t depth = 2 * k.path.size();
      if (k.group_start >= 0) {
        if (path.size() <= k.path.size()) continue;
        const int e = path[k.path.size()];
        if (e < k.group_start || e >= k.group_start + k.group_count) continue;
        ++depth;
      }
      if (depth >= best_depth) {
        best = i;
        best_depth = depth;
      }
    }
    return content->row_y(item, best);
  };
  const auto anchor_in = [&](graph::Vertex d, Address top, Address to) {
    const DataItem& item = items[d];
    if (item.code || to == top) return item.code ? item.size.h / 2 : content->header() / 2;
    std::size_t best = 0;
    bool found = false;
    for (std::size_t i = 0; i < item.rows.size(); ++i) {
      if (item.rows[i].address.space == to.space && item.rows[i].address <= to) {
        best = i;
        found = true;
      }
    }
    return found ? content->row_y(item, best) : content->header() / 2;
  };
  // An edge goes across from its start, up or down, and across to its end; no two run up or down
  // on each other.
  struct Line {
    graph::Vertex a = graph::kNoVertex, b = graph::kNoVertex;
    double xa = 0, ya = 0, xb = 0, yb = 0;
    [[nodiscard]] double top() const { return std::min(ya, yb); }
    [[nodiscard]] double bottom() const { return std::max(ya, yb); }
    [[nodiscard]] bool ahead() const { return a != b && xb >= xa + 2 * kStub; }
  };
  std::vector<Line> lines;
  // Those that part from one vertex, or meet at one, share the room beside it.
  std::map<std::pair<bool, graph::Vertex>, std::vector<std::size_t>> beside;
  for (std::size_t i = 0; i < edges.size(); ++i) {
    const DataExploration::Edge& e = *edges[i];
    Line l;
    l.a = drawn_of(e.from);
    l.b = drawn_of(e.to);
    const graph::Point pa = layout.positions[l.a], pb = layout.positions[l.b];
    const DataExploration::Reference* ref = e.refs.empty() ? nullptr : &e.refs.front();
    l.ya = pa.y + anchor_out(l.a, ref != nullptr ? ref->from_path : std::vector<int>{});
    l.yb = pb.y + anchor_in(l.b, g.vertices()[static_cast<std::size_t>(e.to)].address, ref != nullptr ? ref->to : Address{});
    l.xa = pa.x + items[l.a].size.w;
    l.xb = pb.x;
    const bool incoming = g.vertices()[static_cast<std::size_t>(e.from)].source == e.to;
    if (l.ahead()) beside[{incoming, incoming ? l.b : l.a}].push_back(i);
    lines.push_back(l);
  }
  struct Upright {
    double x = 0, top = 0, bottom = 0;
  };
  std::vector<Upright> uprights;
  const auto clear = [&](double x, double top, double bottom) {
    return std::ranges::none_of(uprights, [&](const Upright& u) { return std::abs(u.x - x) < kTrack - 0.5 && u.top < bottom && top < u.bottom; });
  };
  // From `x`, a step at a time to where there's none in the way.
  const auto upright = [&](double x, double top, double bottom, double step) {
    for (int i = 0; i < 64 && !clear(x, top, bottom); ++i) x += step;
    uprights.push_back({x, top, bottom});
    return x;
  };
  std::vector<double> turn(lines.size(), 0);
  for (auto& [side, group] : beside) {
    // From left to right so that none crosses another twice: of those going down the lowest
    // first, of those going up the highest.
    std::ranges::stable_sort(group, [&](std::size_t i, std::size_t j) {
      const bool down_i = lines[i].yb > lines[i].ya, down_j = lines[j].yb > lines[j].ya;
      if (down_i != down_j) return down_i;
      const auto a = std::pair(lines[i].ya, lines[i].yb), b = std::pair(lines[j].ya, lines[j].yb);
      return down_i ? a > b : a < b;
    });
    std::vector<std::size_t> track(group.size(), 0);
    std::size_t tracks = 0;
    for (std::size_t i = 0; i < group.size(); ++i) {
      const Line& l = lines[group[i]];
      for (std::size_t j = 0; j < i; ++j) {
        const Line& before = lines[group[j]];
        if (before.top() < l.bottom() && l.top() < before.bottom()) track[i] = std::max(track[i], track[j] + 1);
      }
      tracks = std::max(tracks, track[i] + 1);
    }
    // By the vertex they share, so that the rest of the way has room for their labels.
    double from = 0;
    for (const std::size_t i : group) from = side.first ? lines[i].xb - kStub - static_cast<double>(tracks - 1) * kTrack : lines[i].xa + kStub;
    for (std::size_t i = 0; i < group.size(); ++i) {
      const Line& l = lines[group[i]];
      const double x = std::clamp(from + static_cast<double>(track[i]) * kTrack, l.xa + kStub / 2, l.xb - kStub / 2);
      turn[group[i]] = l.top() < l.bottom() ? upright(x, l.top(), l.bottom(), side.first ? -kTrack : kTrack) : x;
    }
  }
  double under = 0;  // each of those that go round, below the last
  for (std::size_t i = 0; i < lines.size(); ++i) {
    const Line& l = lines[i];
    const graph::Point pa = layout.positions[l.a], pb = layout.positions[l.b];
    const graph::Size sa = items[l.a].size, sb = items[l.b].size;
    graph::EdgeRoute route;
    if (l.a == l.b) {
      route.points = {{l.xa, l.ya}, {l.xa + kLoop, l.ya}, {l.xa + kLoop, pa.y - kLoop}, {pa.x + sa.w / 2, pa.y - kLoop}, {pa.x + sa.w / 2, pa.y}};
    } else if (l.ahead()) {
      route.points = {{l.xa, l.ya}, {turn[i], l.ya}, {turn[i], l.yb}, {l.xb, l.yb}};
    } else {
      // The target isn't to the right: out, round and in, with stubs.
      const double y = std::max(pa.y + sa.h, pb.y + sb.h) + kStub + under;
      under += kTrack;
      const double out = upright(l.xa + kStub, l.ya, y, kTrack), in = upright(l.xb - kStub, l.yb, y, -kTrack);
      route.points = {{l.xa, l.ya}, {out, l.ya}, {out, y}, {in, y}, {in, l.yb}, {l.xb, l.yb}};
    }
    layout.routes.push_back(std::move(route));
  }
  double x0 = 0, y0 = 0, x1 = 0, y1 = 0;
  for (graph::Vertex d = 0; d < n; ++d) {
    const graph::Point p = layout.positions[d];
    if (d == 0) {
      x0 = p.x;
      y0 = p.y;
      x1 = p.x + items[d].size.w;
      y1 = p.y + items[d].size.h;
    }
    x0 = std::min(x0, p.x);
    y0 = std::min(y0, p.y);
    x1 = std::max(x1, p.x + items[d].size.w);
    y1 = std::max(y1, p.y + items[d].size.h);
  }
  for (const graph::EdgeRoute& r : layout.routes) {
    for (const graph::Point& p : r.points) {
      x0 = std::min(x0, p.x);
      y0 = std::min(y0, p.y);
      x1 = std::max(x1, p.x);
      y1 = std::max(y1, p.y);
    }
  }
  layout.bounds = {x0, y0, x1 - x0, y1 - y0};
  scene->layout = std::move(layout);
  content->set(std::move(items));
  content_ = content;
  view_->set_scene(scene, content);
  if (keep_view && zoom > 0) {
    view_->set_zoom(zoom);
    const graph::Vertex there = drawn_of(held);
    view_->set_origin(held_at && there != graph::kNoVertex ? origin + view_->vertex_rect(there).topLeft() - *held_at : origin);
  }
  std::vector<graph::Vertex> drawn_selected;
  for (const int v : selected) {
    if (const graph::Vertex d = drawn_of(v); d != graph::kNoVertex) drawn_selected.push_back(d);
  }
  if (!drawn_selected.empty()) view_->set_selected(drawn_selected);
  following_ = true;
  if (const graph::Vertex d = drawn_of(focused >= 0 ? focused : g.root()); d != graph::kNoVertex) view_->set_focused(d, false);
  following_ = false;
  const auto cards = static_cast<qint64>(n), joins = static_cast<qint64>(edges.size());
  QString text = count_words(cards, cards, tr("vertices"), tr("vertex")) + QStringLiteral(" · ") + count_words(joins, joins, tr("edges"), tr("edge"));
  if (!status_text_.isEmpty()) text += QStringLiteral(" · ") + status_text_;
  foot_->set_text(text);
  Q_EMIT shown();
}

QString DataGraphTab::status() const { return foot_->text(); }

bool DataGraphTab::eventFilter(QObject* watched, QEvent* event) {
  if (watched != view_ || event->type() != QEvent::ToolTip) return EditorTab::eventFilter(watched, event);
  // A row's tooltip when Show Popups is on (DataVertexPanel.getToolTipText): its address, its
  // offset in the item, its type.
  if (!store_.get(keys::graph_data_popups) || content_ == nullptr || !graph_) return true;
  const auto* help = static_cast<QHelpEvent*>(event);
  const QPointF at = view_->to_scene(QPointF(help->pos()));
  const graph::Vertex d = view_->vertex_at(at);
  const int v = vertex_of(d);
  if (v < 0) return false;
  const Hit h = hit(d, at - view_->vertex_rect(d).topLeft());
  const QRectF vertex = view_->vertex_rect(d);
  const QRect on_view = QRectF(view_->to_view(vertex.topLeft()), view_->to_view(vertex.bottomRight())).toAlignedRect();
  const DataItem* item = content_->at(d);
  if (item == nullptr || item->code || h.row < 0 || static_cast<std::size_t>(h.row) >= item->rows.size()) {
    Tips::show(view_, Tip().add_code(content_->text(d), code_font(store_)), on_view);
    return true;
  }
  const DataRow& r = item->rows[static_cast<std::size_t>(h.row)];
  const Address top = graph_->vertices()[static_cast<std::size_t>(v)].address;
  Tips::show(view_, tr("Address: %1\nOffset: 0x%2\nData type: %3")
                        .arg(QString::fromStdString(program::ghidra_address_string(r.address)))
                        .arg(QString::number(r.address.space == top.space ? r.address.offset - top.offset : 0, 16))
                        .arg(QString::fromStdString(r.type)),
             on_view);
  return true;
}

Result<void> DataGraphTab::export_to(const QString& path, const QString& format) {
  const QString lower = path.toLower();
  if (format.isEmpty() && (lower.endsWith(QStringLiteral(".png")) || lower.endsWith(QStringLiteral(".svg")) || lower.endsWith(QStringLiteral(".pdf")))) {
    return export_image(*view_, path, title());
  }
  if (!graph_ || reader_ == nullptr || view_->scene() == nullptr) return fail(Errc::InvalidArgument, "no graph to export");
  const auto id = graph::format_by_id(format.isEmpty() ? std::string("geryon") : format.toStdString());
  if (!id) return fail(Errc::InvalidArgument, "no graph format " + format.toStdString());
  const graph::AttributedGraph g = graph_->attributed(*reader_, title().toStdString());
  const std::string text = graph::write(g, *id, &view_->layout(), &view_->scene()->sizes);
  QFile file(path);
  if (!file.open(QIODevice::WriteOnly) || file.write(text.data(), static_cast<qint64>(text.size())) != static_cast<qint64>(text.size())) {
    return fail(Errc::Io, "couldn't write " + path.toStdString());
  }
  return {};
}

analysis::TypeGraphOptions type_graph_options(const settings::Store& store) {
  if (store.get(keys::graph_types_ghidra)) return analysis::TypeGraphOptions::ghidra();
  analysis::TypeGraphOptions o;
  o.by_category = store.get(keys::graph_types_by_category);
  o.arrays = store.get(keys::graph_types_arrays);
  o.typedefs = store.get(keys::graph_types_typedefs);
  o.function_pointers = store.get(keys::graph_types_function_pointers);
  o.field_names = store.get(keys::graph_types_field_names);
  o.class_hierarchy = store.get(keys::graph_types_class_hierarchy);
  o.max_depth = static_cast<int>(store.get(keys::graph_types_max_depth));
  return o;
}

GraphStyle type_graph_style() {
  GraphStyle s;
  s.vertices = {{"Structure", VertexShape::Rectangle, QStringLiteral("graph.type_vertex")},
                {"Union", VertexShape::Rectangle, QStringLiteral("graph.type_vertex")},
                {"Function", VertexShape::Ellipse, QStringLiteral("graph.type_function")},
                {"Typedef", VertexShape::Rectangle, QStringLiteral("graph.type_typedef")},
                {"Vtable", VertexShape::Hexagon, QStringLiteral("graph.type_vtable")}};
  s.edges = {{"Composite", QStringLiteral("graph.type_composite")}, {"Reference", QStringLiteral("graph.type_reference")},
             {"Array", QStringLiteral("graph.type_array")},         {"Typedef", QStringLiteral("graph.type_typedef")},
             {"Inherits", QStringLiteral("graph.type_inherits")},   {"Vtable", QStringLiteral("graph.type_vtable")}};
  s.default_vertex = QStringLiteral("graph.type_vertex");
  // The members each edge stands for (graph.types.field_names), on the edge.
  s.edge_label_attribute = "Field";
  return s;
}

}  // namespace geryon::ui
