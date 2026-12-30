// The call graph explorer and the program's call graph.

#include "geryon/ui/call_graph_tab.hh"

#include <QApplication>
#include <QCheckBox>
#include <QFile>
#include <QFontMetricsF>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHelpEvent>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QSaveFile>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QThreadPool>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <filesystem>

#include "geryon/base/paths.hh"
#include "geryon/graph/layout.hh"
#include "geryon/graph/tiers.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "graph/graph_bar.hh"
#include "live_fonts.hh"
#include "theme/tips.hh"

namespace geryon::ui {

using program::Address;
using program::Function;
namespace calls = analysis::calls;

namespace {

QColor themed(const char* token) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return {};
}

/// A vertex filled with a token's color, lightened as the generic graph's types are.
std::optional<QColor> fill_of(const char* token) {
  QColor c = themed(token);
  if (!c.isValid()) return std::nullopt;
  c.setAlphaF(0.35);
  return c;
}

/// Where a card's name breaks from its summary: QStaticText breaks plain text only there.
const QChar kBreak(QChar::LineSeparator);

constexpr double kPad = 6;
constexpr double kMinWidth = 96;
constexpr QMargins kEdgeTip{6, 6, 6, 6};  // round the pointer, how far an edge's tip holds
constexpr int kLevelRow = 12;             // cards side by side before a level takes another row

std::size_t body_size(const Function& f) {
  std::size_t n = 0;
  for (const auto& [first, last] : f.body) n += static_cast<std::size_t>(last.offset - first.offset + 1);
  return n;
}

QString address_text(const Address& a) { return QString::fromStdString(program::ghidra_address_string(a, std::nullopt, false)); }

bool same(const calls::Filter& a, const calls::Filter& b) {
  return a.calls == b.calls && a.computed == b.computed && a.externals == b.externals && a.fold_thunks == b.fold_thunks && a.tail_jumps == b.tail_jumps &&
         a.address_taken == b.address_taken;
}

bool same(const calls::GraphRequest::Open& a, const calls::GraphRequest::Open& b) {
  return a.callers == b.callers && a.callees == b.callees && a.more_callers == b.more_callers && a.more_callees == b.more_callees;
}

/// A Function ID match: the bookmark Function ID leaves at its entry (ApplyFidEntriesCommand),
/// or the one an XML import's LIBRARY_FUNCTION leaves.
bool library_function(const listing::ListingModel& listing, const Function& f) {
  if (f.external || !f.entry.valid()) return false;
  for (const listing::ListingModel::Mark& m : listing.marks(f.entry, f.entry)) {
    if (m.category == "Function ID Analyzer" || m.category == "Library Identification") return true;
  }
  return false;
}

/// FcgEdge.isDirectEdge by levels: it joins a level and the next one out on its side, or
/// touches the center.
bool direct(int a, int b) { return a == 0 || b == 0 || (static_cast<long>(a) * b > 0 && std::abs(a - b) == 1); }

/// A function as a vertex's second line says it: its address and size, or its library.
QString function_detail(const calls::Reader& r, const Function& f) {
  if (f.external) return QObject::tr("external · %1").arg(QString::fromStdString(r.library(f)));
  QString s = QObject::tr("%1 · %2").arg(address_text(f.entry), count_text(static_cast<std::int64_t>(body_size(f)), "byte(s)"));
  if (calls::thunked(r, f, false) != nullptr) s += QObject::tr(" · thunk");
  return s;
}

/// An edge's label for its calls, as graph.calls.edge_labels says.
QString count_label(std::size_t count, const std::string& mode) {
  if (mode == "none" || (mode == "many" && count < 2)) return {};
  return QStringLiteral("×%1").arg(count);
}

graph::LayeredOptions layered_options(const settings::Store& store) {
  graph::LayeredOptions o;
  o.node_gap = store.get(keys::graph_node_gap);
  o.layer_gap = store.get(keys::graph_layer_gap);
  o.track_gap = store.get(keys::graph_track_gap);
  o.concentrate = store.get(keys::graph_concentrate);
  o.sweeps = static_cast<int>(store.get(keys::graph_sweeps));
  // Calls aren't control flow: no dominators, and no regions, which would move a level's
  // vertices out of its row.
  o.structured = false;
  o.regions = false;
  o.sliding = false;
  return o;
}

/// The bounds of what's laid out: vertices and every route's points.
graph::Rect bounds_of(const graph::Layout& l, const std::vector<graph::Size>& sizes) {
  double x0 = 0, y0 = 0, x1 = 0, y1 = 0;
  bool any = false;
  const auto take = [&](double x, double y) {
    if (!any) {
      x0 = x1 = x;
      y0 = y1 = y;
      any = true;
      return;
    }
    x0 = std::min(x0, x);
    y0 = std::min(y0, y);
    x1 = std::max(x1, x);
    y1 = std::max(y1, y);
  };
  for (std::size_t v = 0; v < l.positions.size(); ++v) {
    take(l.positions[v].x, l.positions[v].y);
    take(l.positions[v].x + sizes[v].w, l.positions[v].y + sizes[v].h);
  }
  for (const graph::EdgeRoute& r : l.routes) {
    for (const graph::Point& p : r.points) take(p.x, p.y);
  }
  return {x0, y0, x1 - x0, y1 - y0};
}

/// Ghidra's bow tie (BowTieLayout, a row a level), on the layered layout: the center and its
/// callees' side laid out with the center the only root, so each level is a rank; the callers'
/// side the same way, then turned upside down and joined to it at the center. On a side an edge
/// goes from the level nearer the center to the one further out, turned round where the call
/// goes the other way; one within a level, from one side to the other, or a function's call of
/// itself is routed on its own afterwards (Ghidra's indirect edges are drawn apart too). A side
/// with a level too long for one row has its levels in several (graph::tiers). `label_room`: per
/// edge, what its count needs, kept at the end away from the center, where its line runs alone.
Result<graph::Layout> bow_tie(const graph::Digraph& g, const std::vector<graph::Size>& sizes, const std::vector<int>& levels, graph::Vertex center,
                              const std::vector<double>& label_room, const graph::LayeredOptions& options, const std::atomic<bool>* cancel) {
  const std::size_t n = g.size();
  graph::Layout out;
  out.positions.assign(n, {});
  out.layers.assign(n, 0);
  out.routes.assign(g.edge_count(), {});
  if (n == 0 || center >= n) return out;
  std::vector<bool> routed(g.edge_count(), false);
  graph::Point lower_center;
  for (int side = 0; side < 2; ++side) {
    const int sign = side == 0 ? 1 : -1;
    std::vector<graph::Vertex> local(n, graph::kNoVertex), global;
    for (graph::Vertex v = 0; v < n; ++v) {
      if (v == center || levels[v] * sign > 0) {
        local[v] = static_cast<graph::Vertex>(global.size());
        global.push_back(v);
      }
    }
    const auto depth = [&](graph::Vertex v) { return v == center ? 0 : levels[v] * sign; };
    graph::Digraph half(global.size());
    graph::LayoutInput in;
    in.graph = &half;
    for (const graph::Vertex v : global) in.sizes.push_back(sizes[v]);
    std::vector<graph::EdgeId> edge_of;  ///< per edge of the half: the graph's, or kNoEdge for one that only places
    std::vector<bool> against;
    // One port for all of a card's edges: they share a stem, which branches at each card.
    const auto add = [&](graph::Vertex u, graph::Vertex w, graph::EdgeId e, bool turned) {
      half.add_edge(u, w);
      in.edges.push_back({.end_room = e != graph::kNoEdge ? label_room[e] : 0});
      edge_of.push_back(e);
      against.push_back(turned);
    };
    for (graph::EdgeId e = 0; e < g.edge_count(); ++e) {
      const graph::Edge& edge = g.edge(e);
      if (edge.from == edge.to || local[edge.from] == graph::kNoVertex || local[edge.to] == graph::kNoVertex) continue;
      const int a = depth(edge.from), b = depth(edge.to);
      if (a == b) continue;
      const bool turned = a > b;
      add(local[turned ? edge.to : edge.from], local[turned ? edge.from : edge.to], e, turned);
    }
    // What nothing leads to from the center would share the center's row: an edge from the
    // center, only to place it, keeps it out on its side.
    const graph::Vertex c = local[center];
    std::vector<bool> reached(global.size(), false);
    std::vector<graph::Vertex> stack{c};
    reached[c] = true;
    while (!stack.empty()) {
      const graph::Vertex v = stack.back();
      stack.pop_back();
      for (const graph::EdgeId e : half.out(v)) {
        if (const graph::Vertex w = half.edge(e).to; !reached[w]) {
          reached[w] = true;
          stack.push_back(w);
        }
      }
    }
    for (graph::Vertex v = 0; v < global.size(); ++v) {
      if (!reached[v]) add(c, v, graph::kNoEdge, false);
    }
    in.roots = {c};
    std::vector<int> depths;
    std::map<int, int> at_depth;
    bool long_level = false;
    for (const graph::Vertex v : global) {
      depths.push_back(depth(v));
      long_level = long_level || ++at_depth[depths.back()] > kLevelRow;
    }
    Result<graph::Layout> laid = long_level ? graph::tiers(in, depths, {kLevelRow, options.node_gap, options.layer_gap, options.track_gap, options.edge_gap}, cancel)
                                            : graph::layered(in, options, cancel);
    if (!laid) return std::unexpected(laid.error());
    const graph::Layout& l = *laid;
    graph::Point shift{0, 0};
    if (side == 0) {
      lower_center = l.positions[c];
    } else {
      shift = {lower_center.x - l.positions[c].x, lower_center.y + (l.positions[c].y + sizes[center].h)};
    }
    const auto place = [&](graph::Point p) { return side == 0 ? p : graph::Point{p.x + shift.x, -p.y + shift.y}; };
    for (std::size_t i = 0; i < global.size(); ++i) {
      const graph::Vertex v = global[i];
      if (side == 1 && v == center) continue;
      graph::Point p = l.positions[i];
      if (side == 1) p = {p.x + shift.x, -(p.y + sizes[v].h) + shift.y};
      out.positions[v] = p;
    }
    for (std::size_t k = 0; k < edge_of.size(); ++k) {
      if (edge_of[k] == graph::kNoEdge) continue;
      graph::EdgeRoute r;
      for (const graph::Point& p : l.routes[k].points) r.points.push_back(place(p));
      if (against[k]) std::ranges::reverse(r.points);
      out.routes[edge_of[k]] = std::move(r);
      routed[edge_of[k]] = true;
    }
  }
  const auto rect = [&](graph::Vertex v) { return graph::Rect{out.positions[v].x, out.positions[v].y, sizes[v].w, sizes[v].h}; };
  for (graph::EdgeId e = 0; e < g.edge_count(); ++e) {
    if (routed[e]) continue;
    const graph::Edge& edge = g.edge(e);
    const graph::Rect from = rect(edge.from);
    if (edge.from == edge.to) {
      // A call of itself: a loop on its right.
      const double x = from.right(), top = from.y + from.h * 0.35, bottom = from.y + from.h * 0.65;
      out.routes[e].points = {{x, top}, {x + 14, top}, {x + 14, bottom}, {x, bottom}};
      continue;
    }
    out.routes[e] = graph::route_between(from, rect(edge.to), from.x + from.w / 2);
  }
  int lowest = 0;
  for (const int level : levels) lowest = std::min(lowest, level);
  for (graph::Vertex v = 0; v < n; ++v) out.layers[v] = levels[v] - lowest;
  out.bounds = bounds_of(out, sizes);
  return out;
}

/// A graph that isn't a bow tie (the paths, the program's clusters): layered, cycles broken by
/// a depth-first search from `roots`, a level too long for one row in several. `label_room` as
/// bow_tie()'s, where each edge arrives.
Result<graph::Layout> plain_layout(const graph::Digraph& g, const std::vector<graph::Size>& sizes, std::vector<graph::Vertex> roots, const std::vector<double>& label_room,
                                   graph::LayeredOptions options, const std::atomic<bool>* cancel) {
  graph::LayoutInput in;
  in.graph = &g;
  in.sizes = sizes;
  in.roots = std::move(roots);
  for (const double room : label_room) in.edges.push_back({.end_room = room});
  options.row = kLevelRow;
  return graph::layered(in, options, cancel);
}

/// The room a layout keeps for each edge's label: none for one that has none.
std::vector<double> label_rooms(const GraphScene& scene, settings::Store& store) {
  const double room = GraphView::label_room(store);
  std::vector<double> out;
  for (const QString& label : scene.edge_labels) out.push_back(label.isEmpty() ? 0 : room);
  return out;
}

/// The distance from a point to a segment.
double distance_to(QPointF p, const graph::Point& a, const graph::Point& b) {
  const QPointF d(b.x - a.x, b.y - a.y);
  const double len2 = d.x() * d.x() + d.y() * d.y();
  double t = len2 > 0 ? ((p.x() - a.x) * d.x() + (p.y() - a.y) * d.y()) / len2 : 0;
  t = std::clamp(t, 0.0, 1.0);
  const QPointF nearest(a.x + t * d.x(), a.y + t * d.y());
  return std::hypot(p.x() - nearest.x(), p.y() - nearest.y());
}

/// The filters' toggles: a state's field or its call filter's.
struct ToggleSpec {
  const char* id;
  const char* text;
  bool CallGraphTab::State::*state;
  bool calls::Filter::*filter;
};
constexpr ToggleSpec kToggles[] = {
    {"fold_thunks", QT_TR_NOOP("Fold Thunks Into What They Call"), nullptr, &calls::Filter::fold_thunks},
    {"externals", QT_TR_NOOP("External Functions"), nullptr, &calls::Filter::externals},
    {"group_externals", QT_TR_NOOP("Externals as Their Libraries"), &CallGraphTab::State::group_externals, nullptr},
    {"computed", QT_TR_NOOP("Computed Calls and Calls Through Pointers"), nullptr, &calls::Filter::computed},
    {"tail_jumps", QT_TR_NOOP("Tail Jumps"), nullptr, &calls::Filter::tail_jumps},
    {"address_taken", QT_TR_NOOP("Addresses Taken (Drawn Dashed)"), nullptr, &calls::Filter::address_taken},
    {"hide_library", QT_TR_NOOP("Hide Library Functions (Function ID)"), &CallGraphTab::State::hide_library, nullptr},
    {"data", QT_TR_NOOP("Globals and Strings Used"), &CallGraphTab::State::data, nullptr},
    {"strings_only", QT_TR_NOOP("Strings Only"), &CallGraphTab::State::strings_only, nullptr},
    {"fold_recursion", QT_TR_NOOP("Fold Recursion"), &CallGraphTab::State::fold_recursion, nullptr},
};

QJsonObject state_json(const CallGraphTab::State& s) {
  QJsonObject o;
  o[QStringLiteral("callers")] = s.caller_depth;
  o[QStringLiteral("callees")] = s.callee_depth;
  o[QStringLiteral("per_vertex")] = static_cast<qint64>(s.per_vertex);
  QJsonObject filter;
  for (const ToggleSpec& t : kToggles) {
    if (t.filter != nullptr) filter[QString::fromLatin1(t.id)] = s.filter.*t.filter;
    if (t.state != nullptr) o[QString::fromLatin1(t.id)] = s.*t.state;
  }
  filter[QStringLiteral("calls")] = s.filter.calls;
  o[QStringLiteral("filter")] = filter;
  o[QStringLiteral("hide_degree")] = static_cast<qint64>(s.hide_degree);
  QJsonObject opened;
  for (const auto& [entry, open] : s.opened) {
    QJsonObject x;
    if (open.callers) x[QStringLiteral("callers")] = *open.callers;
    if (open.callees) x[QStringLiteral("callees")] = *open.callees;
    if (open.more_callers != 0) x[QStringLiteral("more_callers")] = static_cast<qint64>(open.more_callers);
    if (open.more_callees != 0) x[QStringLiteral("more_callees")] = static_cast<qint64>(open.more_callees);
    if (!x.isEmpty()) opened[QString::fromStdString(entry.str())] = x;
  }
  if (!opened.isEmpty()) o[QStringLiteral("opened")] = opened;
  QJsonArray unfolded;
  for (const Address& a : s.unfolded) unfolded.append(QString::fromStdString(a.str()));
  if (!unfolded.isEmpty()) o[QStringLiteral("unfolded")] = unfolded;
  return o;
}

CallGraphTab::State state_from(const QJsonObject& o, const program::AddressFactory& spaces, CallGraphTab::State s) {
  s.caller_depth = o[QStringLiteral("callers")].toInt(s.caller_depth);
  s.callee_depth = o[QStringLiteral("callees")].toInt(s.callee_depth);
  s.per_vertex = static_cast<std::size_t>(std::max<qint64>(1, o[QStringLiteral("per_vertex")].toInteger(static_cast<qint64>(s.per_vertex))));
  const QJsonObject filter = o[QStringLiteral("filter")].toObject();
  for (const ToggleSpec& t : kToggles) {
    if (t.filter != nullptr) s.filter.*t.filter = filter[QString::fromLatin1(t.id)].toBool(s.filter.*t.filter);
    if (t.state != nullptr) s.*t.state = o[QString::fromLatin1(t.id)].toBool(s.*t.state);
  }
  s.filter.calls = filter[QStringLiteral("calls")].toBool(s.filter.calls);
  s.hide_degree = static_cast<std::size_t>(std::max<qint64>(0, o[QStringLiteral("hide_degree")].toInteger(static_cast<qint64>(s.hide_degree))));
  s.opened.clear();
  const QJsonObject opened = o[QStringLiteral("opened")].toObject();
  for (auto it = opened.begin(); it != opened.end(); ++it) {
    const std::optional<Address> a = spaces.parse(it.key().toStdString());
    if (!a) continue;
    const QJsonObject x = it.value().toObject();
    calls::GraphRequest::Open open;
    if (x.contains(QStringLiteral("callers"))) open.callers = x[QStringLiteral("callers")].toBool();
    if (x.contains(QStringLiteral("callees"))) open.callees = x[QStringLiteral("callees")].toBool();
    open.more_callers = static_cast<std::size_t>(std::max<qint64>(0, x[QStringLiteral("more_callers")].toInteger()));
    open.more_callees = static_cast<std::size_t>(std::max<qint64>(0, x[QStringLiteral("more_callees")].toInteger()));
    s.opened[*a] = open;
  }
  s.unfolded.clear();
  for (const QJsonValue& v : o[QStringLiteral("unfolded")].toArray()) {
    if (const std::optional<Address> a = spaces.parse(v.toString().toStdString())) s.unfolded.insert(*a);
  }
  return s;
}

}  // namespace

// --- What a vertex shows --------------------------------------------------------------------

/// A drawn vertex's rows, each led by its badges.
struct CallItem {
  struct Box {
    CallGraphTab::Badge badge = CallGraphTab::Badge::None;
    QString text;
    QRectF rect;  ///< from the vertex's top left
  };
  struct Row {
    QString text;
    const char* token = "graph.vertex_text";
    bool bold = false;
    std::vector<Box> boxes;
    double x = 0;      ///< where its text starts
    double width = 0;  ///< to the end of its text
  };
  std::vector<Row> rows;
  QString card, search;
  graph::Size size;
};

/// Call graphs' vertices: a function's name and what it is, its callers and callees as badges
/// that open or close them, "+N more" where a level is cut; a card of the name and summary
/// when zoomed out.
class CallGraphContent : public GraphContent {
 public:
  explicit CallGraphContent(const settings::Store& store) : font_(code_font(store)), bold_(role_font(TextRole::Strong, font_)) {
    const QFontMetricsF m(font_);
    line_height_ = code_line_height(store, m) + 4;
    ascent_ = code_baseline(m, line_height_ - 4);
    letters_ = std::ceil(m.height()) + 4;
    badge_ = std::min(letters_, line_height_);
  }

  /// Places an item's badges and text, and sizes it.
  void place(CallItem& item) const {
    const QFontMetricsF plain(font_), bold(bold_);
    double widest = 0;
    for (std::size_t i = 0; i < item.rows.size(); ++i) {
      CallItem::Row& row = item.rows[i];
      const double top = kPad + static_cast<double>(i) * line_height_;
      double x = kPad;
      for (CallItem::Box& b : row.boxes) {
        const double w = plain.horizontalAdvance(b.text) + 10;
        b.rect = QRectF(x, top + std::floor((line_height_ - badge_) / 2) + 1, w, badge_ - 2);
        x += w + 4;
      }
      row.x = x;
      row.width = x + (row.bold ? bold : plain).horizontalAdvance(row.text);
      widest = std::max(widest, row.width);
    }
    item.size = {std::max(kMinWidth, std::ceil(widest + kPad)), static_cast<double>(item.rows.size()) * line_height_ + 2 * kPad};
  }

  void add(CallItem item) { items_.push_back(std::move(item)); }
  [[nodiscard]] const CallItem* at(graph::Vertex v) const { return v < items_.size() ? &items_[v] : nullptr; }

  void paint_rows(QPainter& p, graph::Vertex v, const QRectF& rect) override {
    const CallItem* item = at(v);
    if (item == nullptr) return;
    const QColor text = themed("graph.vertex_text");
    QColor badge = themed("graph.call_badge");
    if (badge.isValid()) badge.setAlphaF(0.55);
    for (std::size_t i = 0; i < item->rows.size(); ++i) {
      const CallItem::Row& row = item->rows[i];
      const double top = rect.top() + kPad + static_cast<double>(i) * line_height_;
      p.setFont(font_);
      for (const CallItem::Box& b : row.boxes) {
        const QRectF r = b.rect.translated(rect.topLeft());
        p.setPen(Qt::NoPen);
        p.setBrush(badge);
        p.drawRoundedRect(r, 3, 3);
        p.setPen(text);
        p.drawText(r, Qt::AlignCenter, b.text);
      }
      if (row.text.isEmpty()) continue;
      p.setFont(row.bold ? bold_ : font_);
      const QColor c = themed(row.token);
      p.setPen(c.isValid() ? c : text);
      p.drawText(QPointF(rect.left() + row.x, top + 2 + ascent_), row.text);
    }
  }

  [[nodiscard]] std::vector<float> row_lengths(graph::Vertex v) override {
    std::vector<float> out;
    if (const CallItem* item = at(v)) {
      for (const CallItem::Row& row : item->rows) out.push_back(static_cast<float>(std::clamp(row.width / std::max(1.0, item->size.w), 0.0, 1.0)));
    }
    return out;
  }
  [[nodiscard]] double line_height() const override { return line_height_; }
  [[nodiscard]] double letter_height() const override { return letters_; }
  [[nodiscard]] double padding() const override { return kPad; }
  [[nodiscard]] QString name(graph::Vertex v) override { return at(v) != nullptr ? at(v)->card : QString(); }
  [[nodiscard]] QString summary(graph::Vertex v) override {
    const CallItem* item = at(v);
    return item != nullptr && !item->rows.empty() ? item->rows.back().text : QString();
  }
  [[nodiscard]] QString text(graph::Vertex v) override { return at(v) != nullptr ? at(v)->search : QString(); }

 private:
  QFont font_, bold_;
  double line_height_ = 18, ascent_ = 12;  // ascent_: where the letters stand in a row
  double letters_ = 18, badge_ = 18;       // the font's own height, and a badge's in a row, each with a row's room
  std::vector<CallItem> items_;
};

// --- The explorer ----------------------------------------------------------------------------

bool CallGraphTab::State::operator==(const State& o) const {
  if (caller_depth != o.caller_depth || callee_depth != o.callee_depth || per_vertex != o.per_vertex || !same(filter, o.filter) || group_externals != o.group_externals ||
      hide_library != o.hide_library || hide_degree != o.hide_degree || data != o.data || strings_only != o.strings_only || fold_recursion != o.fold_recursion ||
      unfolded != o.unfolded || opened.size() != o.opened.size()) {
    return false;
  }
  for (const auto& [entry, open] : opened) {
    const auto it = o.opened.find(entry);
    if (it == o.opened.end() || !same(open, it->second)) return false;
  }
  return true;
}

CallGraphTab::CallGraphTab(Workspace& workspace, QWidget* parent) : EditorTab(parent), workspace_(workspace), store_(workspace.store()) {
  setObjectName(QStringLiteral("CallGraphTab"));
  state_ = defaults();
  save_timer_ = new QTimer(this);
  save_timer_->setSingleShot(true);
  save_timer_->setInterval(300);
  connect(save_timer_, &QTimer::timeout, this, &CallGraphTab::save_state);
  // The AI's summaries on the cards: drawn again once those coming at once are in.
  cards_timer_ = new QTimer(this);
  cards_timer_->setSingleShot(true);
  cards_timer_->setInterval(150);
  card_summaries_ = [this](const Function& f) -> QString {
    AiHost& ai = workspace_.ai();
    if (document_ == nullptr || !ai.enabled()) return {};
    return ai.work().kept_answer(document_->path(), card_subject(f.entry)).value_or(QString());
  };
  connect(&workspace_.ai(), &AiHost::enabled_changed, this, [this] { refresh_cards(); });
  hold_ai_surface(workspace_.ai().surfaces(), this,
                  {"decoration:call_graph.summaries", AiSurfaceKind::Decoration, [this](bool) { refresh_cards(); }, [this] { return summaries_drawn_; }});
  connect(cards_timer_, &QTimer::timeout, this, [this] {
    if (showing_paths_) {
      lay_out_paths();
    } else if (graph_ != nullptr) {
      anchor_ = anchor_of(view_->focused());
      build_scene(true);
    }
  });
  build_ui();
  sync_toolbar();
  show_message(tr("No function here"), tr("Put the cursor in a function to see what it calls and what calls it."));
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed_keys) {
    std::vector<std::string> ours;
    for (const std::string& key : changed_keys) {
      if (key.starts_with("graph.calls.program.") || key.starts_with("graph.calls.paths.")) continue;
      if (key.starts_with("graph.calls.") || key.starts_with("graph.layout.") || key.starts_with("appearance.code_font")) ours.push_back(key);
    }
    if (!ours.empty()) QMetaObject::invokeMethod(this, [this, ours] { settings_changed(ours); }, Qt::QueuedConnection);
  });
}

CallGraphTab::~CallGraphTab() {
  view_->removeEventFilter(this);
  if (cancel_) cancel_->store(true);
  if (path_cancel_) path_cancel_->store(true);
  if (save_timer_->isActive()) save_state();
}

void CallGraphTab::build_ui() {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  auto* bar = bar_layout();
  caller_depth_ = level_chip(tr("How many levels of callers are opened from the function in the middle"), tr("Callers: %1"), 0, this);
  caller_depth_->setObjectName(QStringLiteral("CallerDepth"));
  bar->addWidget(caller_depth_);
  callee_depth_ = level_chip(tr("How many levels of callees are opened from the function in the middle"), tr("Callees: %1"), 0, this);
  callee_depth_->setObjectName(QStringLiteral("CalleeDepth"));
  bar->addWidget(callee_depth_);
  const auto deepen = [this](ChoiceChip* chip, int State::*depth) {
    connect(chip, &ChoiceChip::picked, this, [this, chip, depth] {
      const int levels = chip->current_data().toInt();
      if (levels == state_.*depth) return;
      state_.*depth = levels;
      changed(graph_ != nullptr && graph_->center < drawn_of_.size() ? drawn_of_[graph_->center] : graph::kNoVertex);
    });
  };
  deepen(caller_depth_, &State::caller_depth);
  deepen(callee_depth_, &State::callee_depth);
  QToolButton* filters = bar_icon("funnel", tr("Filters"), tr("What counts as a call, and what's left out"), this);
  filters->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(filters);
  for (const ToggleSpec& t : kToggles) {
    QAction* a = menu->addAction(tr(t.text));
    a->setCheckable(true);
    const ToggleSpec spec = t;
    connect(a, &QAction::triggered, this, [this, spec](bool on) {
      if (spec.filter != nullptr) state_.filter.*spec.filter = on;
      if (spec.state != nullptr) state_.*spec.state = on;
      changed(view_->focused());
    });
    toggles_[QString::fromLatin1(t.id)] = a;
  }
  menu->addSeparator();
  menu->addAction(tr("Hide Functions With More Callers Than…"), this, [this] {
    Prompt p;
    p.title = tr("Hide functions with more callers than how many?");
    p.hint = tr("Now %1; 0 hides none.").arg(state_.hide_degree);
    p.accept = tr("Hide");
    const std::optional<std::int64_t> n = prompt_number(this, p, static_cast<std::int64_t>(state_.hide_degree), 0, 1000000);
    if (!n) return;
    state_.hide_degree = static_cast<std::size_t>(*n);
    changed(view_->focused());
  });
  menu->addAction(tr("Callers and Callees Shown Before \"+N More\"…"), this, [this] {
    Prompt p;
    p.title = tr("How many callers and callees to show before \"+N more\"?");
    p.hint = tr("Now %1, 1 or more; for every function in the graph.").arg(state_.per_vertex);
    p.accept = tr("Set limit");
    const std::optional<std::int64_t> n = prompt_number(this, p, static_cast<std::int64_t>(state_.per_vertex), 1, 100000);
    if (!n) return;
    state_.per_vertex = static_cast<std::size_t>(*n);
    changed(view_->focused());
  });
  filters->setMenu(menu);
  bar->addWidget(filters);
  finder_button_ = bar_icon("route", tr("Path Finder"), tr("The ways from one function to another"), this);
  finder_button_->setCheckable(true);
  bar->addWidget(finder_button_);
  connect(finder_button_, &QToolButton::toggled, this, [this](bool on) { show_path_finder(on); });
  back_ = bar_icon("arrow-left", tr("Back to the Call Graph"), {}, this);
  back_->hide();
  bar->addWidget(back_);
  connect(back_, &QToolButton::clicked, this, [this] { show_calls(); });
  QToolButton* forget = bar_icon("rotate-ccw", tr("Reset"), tr("Forget what's been opened, closed and unfolded here"), this);
  bar->addWidget(forget);
  connect(forget, &QToolButton::clicked, this, [this] { reset(); });
  add_graph_bar(this, layout, bar);

  auto* split = new QSplitter(Qt::Horizontal, this);
  auto* left = new QWidget(split);
  auto* stack = new QVBoxLayout(left);
  stack->setContentsMargins(0, 0, 0, 0);
  stack->setSpacing(0);
  view_ = new GraphView(store_, left);
  // The overlays: a function's vertex marked as the function is.
  new GraphOverlays(
      view_, [this]() -> ProgramOverlays* { return document_ != nullptr ? workspace_.overlays().of(document_) : nullptr; },
      [this](graph::Vertex v) -> std::optional<OverlayElement> {
        const Function* f = function_of(v);
        if (f == nullptr || f->external) return std::nullopt;
        OverlayElement e;
        e.function = f;
        return e;
      });
  message_ = new EmptyStack(view_, left);
  stack->addWidget(message_, 1);
  split->addWidget(left);

  // The path finder: from, to, through and avoiding, how deep, the shortest only.
  finder_ = new QWidget(split);
  finder_->setObjectName(QStringLiteral("CallGraphPathFinder"));
  auto* finder = new QVBoxLayout(finder_);
  auto* form = new QFormLayout;
  from_ = new QLineEdit(finder_);
  to_ = new QLineEdit(finder_);
  through_ = new QLineEdit(finder_);
  excluded_ = new QLineEdit(finder_);
  from_->setPlaceholderText(tr("name or address"));
  to_->setPlaceholderText(tr("name or address"));
  through_->setPlaceholderText(tr("names, by commas"));
  through_->setToolTip(tr("Functions every path goes through, in this order"));
  excluded_->setPlaceholderText(tr("names, by commas"));
  excluded_->setToolTip(tr("Functions no path goes through"));
  path_depth_ = new QSpinBox(finder_);
  path_depth_->setRange(1, 64);
  path_depth_->setSuffix(tr(" calls"));
  path_depth_->setValue(static_cast<int>(store_.get(keys::graph_calls_path_depth)));
  shortest_ = new QCheckBox(tr("Only the shortest"), finder_);
  shortest_->setChecked(store_.get(keys::graph_calls_path_shortest));
  form->addRow(tr("From"), from_);
  form->addRow(tr("To"), to_);
  form->addRow(tr("Through"), through_);
  form->addRow(tr("Avoiding"), excluded_);
  form->addRow(tr("At most"), path_depth_);
  form->addRow(QString(), shortest_);
  finder->addLayout(form);
  auto* buttons = new QHBoxLayout;
  auto* find = new QPushButton(tr("Find paths"), finder_);
  auto* exports = new QPushButton(tr("From the exports"), finder_);
  exports->setToolTip(tr("What reaches the function in To from an export: a shortest path from each export that does"));
  buttons->addWidget(find);
  buttons->addWidget(exports);
  finder->addLayout(buttons);
  path_status_ = new QLabel(finder_);
  path_status_->setWordWrap(true);
  finder->addWidget(path_status_);
  path_list_ = new QListWidget(finder_);
  path_list_->setObjectName(QStringLiteral("CallGraphPaths"));
  finder->addWidget(path_list_, 1);
  connect(find, &QPushButton::clicked, this, [this] { path_query_from_fields(); });
  for (const QLineEdit* field : finder_->findChildren<QLineEdit*>()) connect(field, &QLineEdit::returnPressed, this, [this] { path_query_from_fields(); });
  connect(exports, &QPushButton::clicked, this, [this] {
    PathQuery q;
    q.to = to_->text();
    q.excluded = path_names(excluded_);
    q.max_depth = path_depth_->value();
    q.from_exports = true;
    find_paths(q);
  });
  connect(path_list_, &QListWidget::currentRowChanged, this, [this](int row) {
    if (row < 0) return;
    if (!showing_paths_) lay_out_paths();
    show_path(row);
  });
  split->addWidget(finder_);
  split->setStretchFactor(0, 1);
  finder_->hide();
  layout->addWidget(split, 1);
  foot_ = new TableFooter(this);
  layout->addWidget(foot_);

  view_->installEventFilter(this);
  connect(view_, &GraphView::vertex_clicked, this, [this](graph::Vertex v, QPointF at) {
    last_click_ = v;
    last_badge_ = showing_paths_ ? Badge::None : badge_at(v, at);
    if (showing_paths_) return;
    switch (last_badge_) {
      case Badge::Callers: toggle(v, calls::Direction::Callers); break;
      case Badge::Callees: toggle(v, calls::Direction::Callees); break;
      case Badge::MoreCallers: show_more(v, calls::Direction::Callers); break;
      case Badge::MoreCallees: show_more(v, calls::Direction::Callees); break;
      case Badge::Unfold: unfold_recursion(v); break;
      case Badge::None: break;
    }
  });
  connect(view_, &GraphView::vertex_activated, this, [this](graph::Vertex v) {
    if (showing_paths_) {
      go_to(v);
      return;
    }
    if (last_click_ == v && last_badge_ != Badge::None) return;  // the badge's click did it
    const std::string how = store_.get(keys::graph_calls_double_click);
    if (how == "open" && v < drawn_.size()) {
      const int level = drawn_[v].level;
      if (level <= 0) toggle(v, calls::Direction::Callers);
      if (level >= 0) toggle(v, calls::Direction::Callees);
    } else if (how == "center") {
      if (const Function* f = function_of(v)) set_center(f->entry);
    } else {
      go_to(v);
    }
  });
}

QString CallGraphTab::title() const {
  const Function* f = center();
  return f != nullptr && reader_ != nullptr ? tr("Calls: %1").arg(name_of(*f)) : tr("Call Graph");
}

QString CallGraphTab::kind_word() const { return tr("call graph"); }

QString CallGraphTab::short_title() const {
  const Function* f = center();
  return f != nullptr && reader_ != nullptr ? name_of(*f) : title();
}

QString CallGraphTab::tip() const {
  if (source_ == nullptr) return title();
  const Function* f = center();
  return source_->path() + (f != nullptr && reader_ != nullptr ? QStringLiteral(" — ") + name_of(*f) : QString());
}

QJsonObject CallGraphTab::save() const {
  QJsonObject out;
  out[QStringLiteral("kind")] = QStringLiteral("call_graph");
  out[QStringLiteral("pinned")] = pinned();
  if (pinned() && center_entry_) out[QStringLiteral("center")] = QString::fromStdString(center_entry_->str());
  return out;
}

void CallGraphTab::restore(const QJsonObject& state) {
  set_pinned(state[QStringLiteral("pinned")].toBool());
  restored_ = state[QStringLiteral("center")].toString();
  // A workspace saved before the key was spelled "center" has it as "centre".
  if (restored_.isEmpty()) restored_ = state[QStringLiteral("centre")].toString();
}

void CallGraphTab::set_pinned(bool pinned) {
  EditorTab::set_pinned(pinned);
  // Unpinned, it goes back to the listing's function.
  if (!pinned && source_ != nullptr && source_->view() != nullptr) show_at(source_->view()->cursor_address());
}

void CallGraphTab::show_message(const QString& title, const QString& text, bool working) {
  if (title.isEmpty()) return message_->show_content();
  if (working) return message_->show_working(title, text);
  message_->show_empty(EmptyPicture::Tree, title, text);
}

QString CallGraphTab::name_of(const Function& f) const {
  if (reader_ == nullptr) return QString::fromStdString(f.entry.str());
  return QString::fromStdString(reader_->name(f, store_.get(keys::graph_calls_namespaces)));
}

const Function* CallGraphTab::center() const { return graph_ != nullptr && graph_->center < graph_->vertices.size() ? graph_->vertices[graph_->center].function : nullptr; }

CallGraphTab::State CallGraphTab::defaults() const {
  State s;
  s.caller_depth = static_cast<int>(store_.get(keys::graph_calls_caller_depth));
  s.callee_depth = static_cast<int>(store_.get(keys::graph_calls_callee_depth));
  s.per_vertex = static_cast<std::size_t>(std::max<std::int64_t>(1, store_.get(keys::graph_calls_per_vertex)));
  s.filter.fold_thunks = store_.get(keys::graph_calls_fold_thunks);
  s.filter.externals = store_.get(keys::graph_calls_externals);
  s.filter.computed = store_.get(keys::graph_calls_computed);
  s.filter.tail_jumps = store_.get(keys::graph_calls_tail_jumps);
  s.filter.address_taken = store_.get(keys::graph_calls_address_taken);
  s.group_externals = store_.get(keys::graph_calls_group_externals);
  s.hide_library = store_.get(keys::graph_calls_hide_library);
  s.hide_degree = static_cast<std::size_t>(std::max<std::int64_t>(0, store_.get(keys::graph_calls_hide_degree)));
  s.data = store_.get(keys::graph_calls_data);
  s.strings_only = store_.get(keys::graph_calls_strings_only);
  s.fold_recursion = store_.get(keys::graph_calls_fold_recursion);
  return s;
}

void CallGraphTab::settings_changed(const std::vector<std::string>& keys) {
  // What was changed holds for the function in view too, over what was chosen for it here; the
  // rest of its own choices stay.
  const State now = defaults();
  const auto changed = [&keys](const char* name) { return std::ranges::find(keys, std::string("graph.calls.") + name) != keys.end(); };
  if (changed("caller_depth")) {
    state_.caller_depth = now.caller_depth;
    for (auto& [entry, open] : state_.opened) open.callers.reset();
  }
  if (changed("callee_depth")) {
    state_.callee_depth = now.callee_depth;
    for (auto& [entry, open] : state_.opened) open.callees.reset();
  }
  if (changed("per_vertex")) state_.per_vertex = now.per_vertex;
  if (changed("hide_degree")) state_.hide_degree = now.hide_degree;
  for (const ToggleSpec& t : kToggles) {
    if (!changed(t.id)) continue;
    if (t.filter != nullptr) state_.filter.*t.filter = now.filter.*t.filter;
    if (t.state != nullptr) state_.*t.state = now.*t.state;
  }
  if (dirty_) save_timer_->start();
  sync_toolbar();
  anchor_ = anchor_of(view_->focused());
  if (showing_paths_) {
    lay_out_paths();
  } else {
    rebuild(true);
  }
}

void CallGraphTab::sync_toolbar() {
  set_level(caller_depth_, state_.caller_depth, tr("Callers: %1"));
  set_level(callee_depth_, state_.callee_depth, tr("Callees: %1"));
  for (const ToggleSpec& t : kToggles) {
    QAction* a = toggles_[QString::fromLatin1(t.id)];
    const QSignalBlocker block(a);
    a->setChecked(t.filter != nullptr ? state_.filter.*t.filter : state_.*t.state);
  }
}

void CallGraphTab::set_state(State state) {
  state_ = std::move(state);
  sync_toolbar();
  changed(view_->focused());
}

// --- Following the listing ----------------------------------------------------------------------

void CallGraphTab::follow(ProgramTab* tab) {
  if (tab == source_ || (pinned() && source_ != nullptr)) return;
  if (source_ != nullptr) disconnect(source_, nullptr, this, nullptr);
  if (source_ != nullptr && source_->view() != nullptr) disconnect(source_->view(), nullptr, this, nullptr);
  if (save_timer_->isActive()) save_state();
  source_ = tab;
  if (tab == nullptr) return;
  const auto attach = [this, tab] {
    if (tab->document() != document_ || reader_ == nullptr) {
      if (document_ != nullptr) disconnect(document_.get(), nullptr, this, nullptr);
      if (cancel_) cancel_->store(true);
      if (path_cancel_) path_cancel_->store(true);
      pending_ = searching_ = 0;
      document_ = tab->document();
      reader_ = std::make_unique<calls::ListingReader>(document_->listing());
      index_.reset();
      center_entry_.reset();
      graph_.reset();
      drawn_.clear();
      drawn_of_.clear();
      drawn_edges_.clear();
      paths_ = {};
      path_functions_.clear();
      path_edges_.clear();
      path_list_->clear();
      showing_paths_ = false;
      back_->setVisible(false);
      connect(document_.get(), &ProgramDocument::edited, this, [this](const ProgramDocument::Touched& t) {
        if (t.functions || t.references || t.symbols || t.code || t.memory || t.bookmarks) program_edited();
      });
    }
    connect(tab->view(), &ListingView::cursor_moved, this, &CallGraphTab::cursor_moved);
    if (!restored_.isEmpty()) {
      const std::optional<Address> a = document_->listing().program().addresses().parse(restored_.toStdString());
      restored_.clear();
      if (a) {
        set_center(*a);
        return;
      }
    }
    if (!pinned() || !center_entry_) show_at(tab->view()->cursor_address());
  };
  if (tab->view() != nullptr) {
    attach();
  } else {
    connect(tab, &ProgramTab::loaded, this, attach);
  }
}

void CallGraphTab::cursor_moved(Address a) {
  if (pinned() || following_) return;
  show_at(a);
}

void CallGraphTab::show_at(Address a) {
  if (reader_ == nullptr || !a.valid()) return;
  const Function* f = calls::tree_function(*reader_, a);
  if (f == nullptr) {
    if (!center_entry_) show_message(tr("No function here"), tr("Put the cursor in a function to see what it calls and what calls it."));
    return;
  }
  const Function& target = state_.filter.fold_thunks ? calls::resolved(*reader_, *f) : *f;
  if (center() == &target || (center_entry_ && *center_entry_ == target.entry && graph_ != nullptr)) return;
  set_center(target.entry);
}

void CallGraphTab::set_center(Address entry) {
  if (center_entry_ && *center_entry_ == entry && graph_ != nullptr) return;
  if (dirty_ || save_timer_->isActive()) save_state();
  center_entry_ = entry;
  // Its own state from the sidecar, else what was shown last, nothing opened.
  if (std::optional<State> saved = load_state(entry)) {
    state_ = std::move(*saved);
    dirty_ = true;
  } else {
    state_.opened.clear();
    state_.unfolded.clear();
    dirty_ = false;
  }
  sync_toolbar();
  anchor_ = {};
  if (showing_paths_) {
    // The paths stay on show; the explorer behind them follows.
    std::optional<calls::CallGraph> made = calls::build_call_graph(*reader_, request());
    graph_ = made ? std::make_shared<const calls::CallGraph>(std::move(*made)) : nullptr;
    Q_EMIT title_changed();
    return;
  }
  rebuild(false);
}

void CallGraphTab::program_edited() {
  // What's read is out of date: the program's calls, the paths over them, and the graph.
  index_.reset();
  if (path_cancel_) path_cancel_->store(true);
  searching_ = 0;
  if (showing_paths_) {
    showing_paths_ = false;
    back_->setVisible(false);
    paths_ = {};
    path_functions_.clear();
    path_edges_.clear();
    path_list_->clear();
    path_status_->setText(tr("The program changed: find the paths again."));
  }
  if (!center_entry_) return;
  anchor_ = anchor_of(view_->focused());
  rebuild(true);
}

// --- Building and laying out --------------------------------------------------------------------

calls::GraphRequest CallGraphTab::request() const {
  calls::GraphRequest r;
  r.center = center_entry_.value_or(Address{});
  r.options.filter = state_.filter;
  r.options.caller_depth = state_.caller_depth;
  r.options.callee_depth = state_.callee_depth;
  r.options.per_vertex = std::max<std::size_t>(1, state_.per_vertex);
  r.options.group_externals = state_.group_externals;
  r.options.hide_degree = state_.hide_degree;
  if (state_.hide_library && document_ != nullptr) {
    const listing::ListingModel* listing = &document_->listing();
    r.options.hide = [listing](const Function& f) { return library_function(*listing, f); };
  }
  r.options.data = state_.data;
  r.options.strings_only = state_.strings_only;
  r.opened = state_.opened;
  return r;
}

void CallGraphTab::rebuild(bool keep_view) {
  if (reader_ == nullptr || !center_entry_) return;
  std::optional<calls::CallGraph> made = calls::build_call_graph(*reader_, request());
  if (!made) {
    if (cancel_) cancel_->store(true);
    pending_ = 0;
    graph_.reset();
    drawn_.clear();
    drawn_of_.clear();
    drawn_edges_.clear();
    content_.reset();
    if (!showing_paths_) view_->set_scene(nullptr, nullptr);
    show_message(tr("No function at %1").arg(address_text(*center_entry_)), tr("The function the graph was about is gone. Put the cursor in another."));
    Q_EMIT title_changed();
    update_status();
    return;
  }
  graph_ = std::make_shared<const calls::CallGraph>(std::move(*made));
  Q_EMIT title_changed();
  build_scene(keep_view);
}

namespace {

/// A recursion's head: the function nearest the center, the first met of those.
graph::Vertex head_of(const calls::CallGraph& g, const std::vector<graph::Vertex>& members) {
  graph::Vertex best = members.front();
  for (const graph::Vertex v : members) {
    if (std::abs(g.vertices[v].level) < std::abs(g.vertices[best].level) || (std::abs(g.vertices[v].level) == std::abs(g.vertices[best].level) && v < best)) best = v;
  }
  return best;
}

}  // namespace

void CallGraphTab::build_scene(bool keep_view) {
  const calls::CallGraph& g = *graph_;
  const std::size_t n = g.vertices.size();
  drawn_.clear();
  summaries_drawn_ = false;
  drawn_of_.assign(n, graph::kNoVertex);
  // The recursions folded, each into its head; a function calling itself only loses that edge.
  std::vector<int> fold(n, -1);
  std::vector<bool> self_folded(n, false);
  for (std::size_t i = 0; i < g.recursion.size(); ++i) {
    const std::vector<graph::Vertex>& members = g.recursion[i];
    const graph::Vertex head = head_of(g, members);
    if (!state_.fold_recursion || g.vertices[head].function == nullptr || state_.unfolded.contains(g.vertices[head].function->entry)) continue;
    if (members.size() == 1) {
      self_folded[head] = true;
      continue;
    }
    for (const graph::Vertex m : members) fold[m] = static_cast<int>(i);
  }
  for (graph::Vertex v = 0; v < n; ++v) {
    if (drawn_of_[v] != graph::kNoVertex) continue;
    Drawn d;
    if (fold[v] >= 0) {
      const std::vector<graph::Vertex>& members = g.recursion[static_cast<std::size_t>(fold[v])];
      const graph::Vertex head = head_of(g, members);
      d.members.push_back(head);
      for (const graph::Vertex m : members) {
        if (m != head) d.members.push_back(m);
      }
      d.recursion = fold[v];
      d.level = g.vertices[head].level;
    } else {
      d.members = {v};
      d.level = g.vertices[v].level;
    }
    for (const graph::Vertex m : d.members) drawn_of_[m] = static_cast<graph::Vertex>(drawn_.size());
    drawn_.push_back(std::move(d));
  }

  // An edge for each pair of drawn vertices with calls between them, one way.
  const bool indirect = store_.get(keys::graph_calls_indirect_edges);
  std::map<std::pair<graph::Vertex, graph::Vertex>, std::size_t> made;
  std::vector<std::pair<graph::Vertex, graph::Vertex>> ends;
  drawn_edges_.clear();
  for (graph::EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const graph::Edge& edge = g.graph.edge(e);
    const graph::Vertex from = drawn_of_[edge.from], to = drawn_of_[edge.to];
    if (from == to && (drawn_[from].recursion >= 0 || self_folded[edge.from])) continue;
    if (!indirect && !direct(drawn_[from].level, drawn_[to].level)) continue;
    const auto [it, fresh] = made.try_emplace({from, to}, drawn_edges_.size());
    if (fresh) {
      drawn_edges_.emplace_back();
      ends.emplace_back(from, to);
    }
    drawn_edges_[it->second].push_back(e);
  }

  auto scene = std::make_shared<GraphScene>();
  auto content = std::make_shared<CallGraphContent>(store_);
  scene->graph = graph::Digraph(drawn_.size());
  const std::string labels = store_.get(keys::graph_calls_edge_labels);
  std::vector<bool> dashed;
  for (std::size_t k = 0; k < ends.size(); ++k) {
    scene->graph.add_edge(ends[k].first, ends[k].second);
    std::size_t count = 0;
    bool uses = false, only_taken = true;
    for (const graph::EdgeId e : drawn_edges_[k]) {
      const calls::Call& c = g.edges[e].call;
      uses = uses || c.has(calls::Kind::Data);
      only_taken = only_taken && c.only(calls::Kind::AddressTaken);
      count += c.has(calls::Kind::Data) ? c.sites.size() : c.count();
    }
    const bool straight = direct(drawn_[ends[k].first].level, drawn_[ends[k].second].level);
    scene->edge_tokens.push_back(QString::fromLatin1(uses ? "graph.call_edge_data" : only_taken ? "graph.call_edge_address" : straight ? "graph.edge_call" : "graph.call_edge_indirect"));
    scene->edge_labels.push_back(count_label(count, labels));
    // At the card further out, where the line is this call's alone.
    scene->edge_labels_at_end.push_back(std::abs(drawn_[ends[k].second].level) >= std::abs(drawn_[ends[k].first].level));
    dashed.push_back(only_taken && !uses);
  }

  // Each drawn vertex's rows.
  const bool details = store_.get(keys::graph_calls_card_details);
  std::vector<int> levels;
  for (graph::Vertex d = 0; d < drawn_.size(); ++d) {
    const Drawn& drawn = drawn_[d];
    const calls::CallGraph::Vertex& head = g.vertices[drawn.members.front()];
    CallItem item;
    std::optional<QColor> color;
    const bool center_here = std::ranges::find(drawn.members, g.center) != drawn.members.end();
    if (head.kind == calls::CallGraph::Vertex::Kind::Function) {
      std::size_t callers = 0, callees = 0, more_callers = 0, more_callees = 0, more_data = 0;
      bool callers_open = false, callees_open = false;
      for (const graph::Vertex m : drawn.members) {
        const calls::CallGraph::Vertex& v = g.vertices[m];
        callers += v.callers;
        callees += v.callees;
        more_callers += v.more_callers;
        more_callees += v.more_callees;
        more_data += v.more_data;
        callers_open = callers_open || v.callers_open;
        callees_open = callees_open || v.callees_open;
      }
      const QString name = name_of(*head.function);
      if (callers > 0) {
        CallItem::Row row;
        row.token = "graph.edge_label";
        if (drawn.level <= 0) {
          row.boxes.push_back({Badge::Callers, (callers_open ? QStringLiteral("− ") : QStringLiteral("+ ")) + tr("%n caller(s)", nullptr, static_cast<int>(callers)), {}});
        } else {
          row.text = tr("%n caller(s)", nullptr, static_cast<int>(callers));
        }
        if (more_callers > 0) row.boxes.push_back({Badge::MoreCallers, tr("+%1 more").arg(more_callers), {}});
        item.rows.push_back(std::move(row));
      }
      CallItem::Row title;
      title.bold = true;
      if (drawn.recursion >= 0) {
        QStringList names;
        for (std::size_t i = 0; i < drawn.members.size() && i < 3; ++i) names << name_of(*g.vertices[drawn.members[i]].function);
        if (drawn.members.size() > 3) names << QStringLiteral("…");
        title.text = QStringLiteral("↻ ") + names.join(QStringLiteral(", "));
      } else {
        title.text = (head.recursion >= 0 ? QStringLiteral("↻ ") : QString()) + name;
      }
      item.rows.push_back(title);
      CallItem::Row detail;
      detail.token = "graph.edge_label";
      if (drawn.recursion >= 0) {
        detail.boxes.push_back({Badge::Unfold, tr("unfold"), {}});
        detail.text = tr("recursion of %n function(s)", nullptr, static_cast<int>(drawn.members.size()));
      } else {
        detail.text = function_detail(*reader_, *head.function);
      }
      item.rows.push_back(detail);
      // An AI's summary of it, kept from when it was asked.
      const QString said = drawn.recursion < 0 && card_summaries_ ? card_summaries_(*head.function) : QString();
      if (!said.isEmpty()) {
        CallItem::Row summary_row;
        summary_row.token = "graph.ai_summary";
        summary_row.text = QStringLiteral("✦ ") + said;
        item.rows.push_back(std::move(summary_row));
        summaries_drawn_ = true;
      }
      if (callees > 0 || more_data > 0) {
        CallItem::Row row;
        row.token = "graph.edge_label";
        if (callees > 0) {
          if (drawn.level >= 0) {
            row.boxes.push_back({Badge::Callees, (callees_open ? QStringLiteral("− ") : QStringLiteral("+ ")) + tr("%n callee(s)", nullptr, static_cast<int>(callees)), {}});
          } else {
            row.text = tr("%n callee(s)", nullptr, static_cast<int>(callees));
          }
        }
        if (more_callees > 0) row.boxes.push_back({Badge::MoreCallees, tr("+%1 more").arg(more_callees), {}});
        if (more_data > 0) row.text += (row.text.isEmpty() ? QString() : QStringLiteral("  ")) + tr("+%n more global(s) and string(s)", nullptr, static_cast<int>(more_data));
        item.rows.push_back(std::move(row));
      }
      const QString summary = tr("%1 · %2 in · %3 out").arg(count_text(static_cast<std::int64_t>(body_size(*head.function)), "byte(s)")).arg(callers).arg(callees);
      item.card = details ? title.text + kBreak + summary : title.text;
      if (!said.isEmpty()) item.card += kBreak + QStringLiteral("✦ ") + said;
      item.search = title.text + QLatin1Char('\n') + QString::fromStdString(reader_->name(*head.function, true)) + QLatin1Char('\n') + detail.text + QLatin1Char('\n') + summary;
      if (!said.isEmpty()) item.search += QLatin1Char('\n') + said;
      if (head.function->external) color = fill_of("graph.call_external");
    } else if (head.kind == calls::CallGraph::Vertex::Kind::Library) {
      CallItem::Row title;
      title.bold = true;
      title.text = QString::fromStdString(head.library);
      CallItem::Row detail;
      detail.token = "graph.edge_label";
      detail.text = tr("library: its functions called here");
      item.rows = {title, detail};
      item.card = title.text;
      item.search = title.text + QLatin1Char('\n') + detail.text;
      color = fill_of("graph.call_external");
    } else {
      CallItem::Row title;
      title.bold = true;
      const std::optional<calls::Reader::Symbol> symbol = reader_->primary_symbol(head.data);
      title.text = symbol ? QString::fromStdString(symbol->name) : address_text(head.data);
      CallItem::Row detail;
      detail.token = "graph.edge_label";
      detail.text = (head.string ? tr("string · %1") : tr("global · %1")).arg(address_text(head.data));
      item.rows = {title, detail};
      item.card = title.text;
      item.search = title.text + QLatin1Char('\n') + detail.text;
      color = fill_of(head.string ? "graph.call_string" : "graph.call_data");
    }
    if (center_here) color = fill_of("graph.call_center");
    content->place(item);
    scene->sizes.push_back(item.size);
    scene->vertex_colors.push_back(color);
    scene->groups.push_back(drawn.recursion >= 0);
    levels.push_back(drawn.level);
    content->add(std::move(item));
  }
  if (showing_paths_) return;

  const graph::Vertex middle = drawn_of_[g.center];
  const graph::LayeredOptions options = layered_options(store_);
  if (cancel_) cancel_->store(true);
  cancel_ = std::make_shared<std::atomic<bool>>(false);
  const std::uint64_t request = ++next_request_;
  pending_ = request;
  Q_EMIT state_changed();
  if (view_->scene() == nullptr && g.vertices[g.center].function != nullptr) show_message(tr("Laying out the calls of %1").arg(name_of(*g.vertices[g.center].function)), {}, true);
  QPointer<CallGraphTab> self(this);
  QThreadPool::globalInstance()->start([self, scene, content, levels = std::move(levels), middle, dashed = std::move(dashed), rooms = label_rooms(*scene, store_), options, cancel = cancel_,
                                        request, keep_view]() mutable {
    Result<graph::Layout> layout = bow_tie(scene->graph, scene->sizes, levels, middle, rooms, options, cancel.get());
    if (layout) {
      for (std::size_t e = 0; e < layout->routes.size() && e < dashed.size(); ++e) layout->routes[e].back = dashed[e];
    }
    QMetaObject::invokeMethod(qApp, [self, scene, content, layout = std::move(layout), request, keep_view]() mutable {
      if (!self || self->pending_ != request) return;
      self->pending_ = 0;
      if (!layout) {
        if (layout.error().code != Errc::Canceled) self->show_message(tr("Can't lay the graph out"), QString::fromStdString(layout.error().message));
        return;
      }
      scene->layout = std::move(*layout);
      self->content_ = content;
      const Anchor anchor = keep_view ? self->anchor_ : Anchor{};
      self->view_->set_scene(scene, content);
      self->show_message({});
      graph::Vertex focus = self->graph_ != nullptr && self->graph_->center < self->drawn_of_.size() ? self->drawn_of_[self->graph_->center] : graph::kNoVertex;
      if (keep_view) {
        self->view_->set_zoom(anchor.zoom);
        graph::Vertex at = graph::kNoVertex;
        if (anchor.entry && self->graph_ != nullptr) {
          const graph::Vertex v = self->graph_->vertex_of(*anchor.entry);
          if (v != graph::kNoVertex && v < self->drawn_of_.size()) at = self->drawn_of_[v];
        }
        if (at != graph::kNoVertex) {
          self->view_->set_origin(self->view_->vertex_rect(at).topLeft() - anchor.at / std::max(anchor.zoom, 0.01));
          focus = at;
        } else if (focus != graph::kNoVertex) {
          self->view_->center_on(focus);
        }
      }
      if (focus != graph::kNoVertex) self->view_->set_focused(focus, false);
      self->update_status();
      Q_EMIT self->shown();
    }, Qt::QueuedConnection);
  });
}

CallGraphTab::Anchor CallGraphTab::anchor_of(graph::Vertex drawn) const {
  Anchor a;
  a.zoom = view_->zoom();
  if (view_->scene() == nullptr || drawn == graph::kNoVertex || drawn >= view_->scene()->graph.size()) return a;
  if (const Function* f = function_of(drawn)) {
    a.entry = f->entry;
    a.at = view_->to_view(view_->vertex_rect(drawn).topLeft());
  }
  return a;
}

void CallGraphTab::changed(graph::Vertex anchor) {
  dirty_ = true;
  save_timer_->start();
  anchor_ = anchor_of(anchor);
  if (showing_paths_) return;
  rebuild(true);
}

void CallGraphTab::update_status() {
  if (showing_paths_) {
    // What was asked, whatever the fields say by now.
    const auto count = static_cast<int>(paths_.paths.size());
    foot_->set_text((asked_.from_exports ? tr("%n path(s) from the exports to %1", nullptr, count).arg(asked_.to) : tr("%n path(s) from %1 to %2", nullptr, count).arg(asked_.from, asked_.to)) +
                    (paths_.cut ? tr(", and maybe more") : QString()));
    return;
  }
  if (graph_ == nullptr) {
    foot_->clear();
    return;
  }
  std::size_t cut = 0;
  for (const calls::CallGraph::Vertex& v : graph_->vertices) cut += v.more_callers + v.more_callees;
  QStringList parts{tr("%n function(s)", nullptr, static_cast<int>(drawn_.size())), tr("%n call(s)", nullptr, static_cast<int>(drawn_edges_.size()))};
  if (!graph_->recursion.empty()) parts << tr("%n recursion(s)", nullptr, static_cast<int>(graph_->recursion.size()));
  if (cut > 0) parts << tr("%n more not shown", nullptr, static_cast<int>(cut));
  foot_->set_text(parts.join(QStringLiteral(" · ")));
}

QString CallGraphTab::status() const { return foot_->text(); }

// --- What's drawn ---------------------------------------------------------------------------

graph::Vertex CallGraphTab::drawn_of(const Function& f) const {
  if (showing_paths_) {
    for (graph::Vertex v = 0; v < path_functions_.size(); ++v) {
      if (path_functions_[v] == &f) return v;
    }
    return graph::kNoVertex;
  }
  if (graph_ == nullptr) return graph::kNoVertex;
  for (std::size_t v = 0; v < graph_->vertices.size(); ++v) {
    if (graph_->vertices[v].function == &f && v < drawn_of_.size()) return drawn_of_[v];
  }
  return graph::kNoVertex;
}

std::vector<graph::Vertex> CallGraphTab::members_of(graph::Vertex drawn) const { return drawn < drawn_.size() ? drawn_[drawn].members : std::vector<graph::Vertex>{}; }

std::vector<graph::EdgeId> CallGraphTab::calls_of(graph::EdgeId drawn) const { return drawn < drawn_edges_.size() ? drawn_edges_[drawn] : std::vector<graph::EdgeId>{}; }

int CallGraphTab::folded_recursion(graph::Vertex drawn) const { return drawn < drawn_.size() ? drawn_[drawn].recursion : -1; }

const Function* CallGraphTab::function_of(graph::Vertex drawn) const {
  if (showing_paths_) return drawn < path_functions_.size() ? path_functions_[drawn] : nullptr;
  if (graph_ == nullptr || drawn >= drawn_.size()) return nullptr;
  return graph_->vertices[drawn_[drawn].members.front()].function;
}

QRectF CallGraphTab::badge_rect(graph::Vertex drawn, Badge badge) const {
  const CallItem* item = content_ != nullptr ? content_->at(drawn) : nullptr;
  if (item == nullptr) return {};
  for (const CallItem::Row& row : item->rows) {
    for (const CallItem::Box& b : row.boxes) {
      if (b.badge == badge) return b.rect;
    }
  }
  return {};
}

QString CallGraphTab::badge_text(graph::Vertex drawn, Badge badge) const {
  const CallItem* item = content_ != nullptr ? content_->at(drawn) : nullptr;
  if (item == nullptr) return {};
  for (const CallItem::Row& row : item->rows) {
    for (const CallItem::Box& b : row.boxes) {
      if (b.badge == badge) return b.text;
    }
  }
  return {};
}

CallGraphTab::Badge CallGraphTab::badge_at(graph::Vertex drawn, QPointF at) const {
  const CallItem* item = content_ != nullptr ? content_->at(drawn) : nullptr;
  if (item == nullptr) return Badge::None;
  for (const CallItem::Row& row : item->rows) {
    for (const CallItem::Box& b : row.boxes) {
      if (b.rect.contains(at)) return b.badge;
    }
  }
  return Badge::None;
}

// --- Opening, closing, folding ------------------------------------------------------------------

bool CallGraphTab::applies(std::string_view command, graph::Vertex drawn) const {
  constexpr std::string_view kOwn = "graph.call_graph.";
  if (!command.starts_with(kOwn)) return true;
  command.remove_prefix(kOwn.size());
  if (command == "reset") return !showing_paths_ && (!state_.opened.empty() || !state_.unfolded.empty());
  if (command == "ai.summarize_visible") return true;
  if (command == "ai.summarize_selected") return view_->selected().size() > 1;
  if (command == "ai.explain_path") return showing_paths_;
  // The rest are about a function.
  if (drawn == graph::kNoVertex) return false;
  const bool opens = command == "callers" || command == "callees" || command == "more", folds = command == "fold" || command == "unfold";
  if (!opens && !folds) return function_of(drawn) != nullptr;
  if (showing_paths_ || graph_ == nullptr || drawn >= drawn_.size()) return false;
  const std::vector<graph::Vertex>& members = drawn_[drawn].members;
  if (folds) {
    const bool folded = members.size() > 1;
    return graph_->vertices[members.front()].recursion >= 0 && folded == (command == "unfold");
  }
  return std::ranges::any_of(members, [&](graph::Vertex m) {
    const calls::CallGraph::Vertex& v = graph_->vertices[m];
    if (v.function == nullptr) return false;
    if (command == "more") return v.more_callers + v.more_callees > 0;
    return command == "callers" ? v.callers > 0 && v.level <= 0 : v.callees > 0 && v.level >= 0;
  });
}

void CallGraphTab::toggle(graph::Vertex drawn, calls::Direction direction) {
  if (showing_paths_ || graph_ == nullptr || drawn >= drawn_.size()) return;
  const bool callers = direction == calls::Direction::Callers;
  bool open = false;
  for (const graph::Vertex m : drawn_[drawn].members) {
    const calls::CallGraph::Vertex& v = graph_->vertices[m];
    open = open || (callers ? v.callers_open : v.callees_open);
  }
  bool any = false;
  for (const graph::Vertex m : drawn_[drawn].members) {
    const calls::CallGraph::Vertex& v = graph_->vertices[m];
    // A bow tie's sides open outwards only.
    if (v.function == nullptr || (callers && v.level > 0) || (!callers && v.level < 0)) continue;
    calls::GraphRequest::Open& o = state_.opened[v.function->entry];
    (callers ? o.callers : o.callees) = !open;
    any = true;
  }
  if (any) changed(drawn);
}

void CallGraphTab::show_more(graph::Vertex drawn, calls::Direction direction) {
  if (showing_paths_ || graph_ == nullptr || drawn >= drawn_.size()) return;
  const bool callers = direction == calls::Direction::Callers;
  const auto step = static_cast<std::size_t>(std::max<std::int64_t>(1, store_.get(keys::graph_calls_more_step)));
  bool any = false;
  for (const graph::Vertex m : drawn_[drawn].members) {
    const calls::CallGraph::Vertex& v = graph_->vertices[m];
    if (v.function == nullptr || (callers ? v.more_callers : v.more_callees) == 0) continue;
    calls::GraphRequest::Open& o = state_.opened[v.function->entry];
    (callers ? o.more_callers : o.more_callees) += step;
    any = true;
  }
  if (any) changed(drawn);
}

bool CallGraphTab::unfold_recursion(graph::Vertex drawn) {
  if (showing_paths_ || graph_ == nullptr || drawn >= drawn_.size()) return false;
  const calls::CallGraph::Vertex& head = graph_->vertices[drawn_[drawn].members.front()];
  if (head.function == nullptr || head.recursion < 0) return false;
  if (!state_.unfolded.insert(head.function->entry).second) return false;
  changed(drawn);
  return true;
}

void CallGraphTab::fold_recursion(graph::Vertex drawn) {
  if (showing_paths_ || graph_ == nullptr || drawn >= drawn_.size()) return;
  const calls::CallGraph::Vertex& v = graph_->vertices[drawn_[drawn].members.front()];
  if (v.recursion < 0) return;
  const graph::Vertex head = head_of(*graph_, graph_->recursion[static_cast<std::size_t>(v.recursion)]);
  const Function* f = graph_->vertices[head].function;
  if (f == nullptr) return;
  if (!state_.fold_recursion) {
    // Folding one with folding off: folding on, every other one unfolded.
    state_.fold_recursion = true;
    for (const std::vector<graph::Vertex>& members : graph_->recursion) {
      if (const Function* other = graph_->vertices[head_of(*graph_, members)].function) state_.unfolded.insert(other->entry);
    }
    sync_toolbar();
  }
  state_.unfolded.erase(f->entry);
  // The head's drawn vertex stays where it is.
  changed(drawn_of_[head]);
}

void CallGraphTab::reset() {
  if (state_.opened.empty() && state_.unfolded.empty()) return;
  state_.opened.clear();
  state_.unfolded.clear();
  changed(graph_ != nullptr && graph_->center < drawn_of_.size() ? drawn_of_[graph_->center] : graph::kNoVertex);
}

// --- Going places ---------------------------------------------------------------------------

void CallGraphTab::go_to(graph::Vertex drawn) {
  if (source_ == nullptr || source_->view() == nullptr || reader_ == nullptr) return;
  if (!showing_paths_ && graph_ != nullptr && drawn < drawn_.size()) {
    const calls::CallGraph::Vertex& v = graph_->vertices[drawn_[drawn].members.front()];
    if (v.kind == calls::CallGraph::Vertex::Kind::Data) {
      go_to_site(v.data);
      return;
    }
  }
  const Function* f = function_of(drawn);
  if (f == nullptr) return;
  Address target = f->entry;
  if (f->external) {
    // An external is nowhere in memory: its thunk is, where it has one.
    bool found = false;
    for (const Function* thunk : reader_->thunks_of(*f)) {
      if (!thunk->external) {
        target = thunk->entry;
        found = true;
        break;
      }
    }
    if (!found) {
      notify_refusal(this, tr("%1 is external: it has no code here to go to").arg(name_of(*f)));
      return;
    }
  }
  source_->view()->go_to(target);
}

void CallGraphTab::go_to_site(Address site) {
  if (source_ == nullptr || source_->view() == nullptr) return;
  following_ = true;
  source_->view()->go_to(site);
  following_ = false;
}

graph::EdgeId CallGraphTab::edge_at(QPointF scene_point) const {
  if (view_->scene() == nullptr) return graph::kNoEdge;
  const double tolerance = 5 / std::max(view_->zoom(), 0.01);
  graph::EdgeId best = graph::kNoEdge;
  double nearest = tolerance;
  const std::vector<graph::EdgeRoute>& routes = view_->layout().routes;
  for (graph::EdgeId e = 0; e < routes.size(); ++e) {
    const std::vector<graph::Point>& points = routes[e].points;
    for (std::size_t i = 0; i + 1 < points.size(); ++i) {
      const double d = distance_to(scene_point, points[i], points[i + 1]);
      if (d <= nearest) {
        nearest = d;
        best = e;
      }
    }
  }
  return best;
}

std::vector<calls::Site> CallGraphTab::sites_of(graph::EdgeId drawn) const {
  std::vector<calls::Site> out;
  if (showing_paths_) {
    if (drawn >= path_edges_.size() || reader_ == nullptr) return out;
    const Function* from = path_functions_[path_edges_[drawn].first];
    const Function* to = path_functions_[path_edges_[drawn].second];
    for (const calls::Call& c : calls::callees(*reader_, *from, index_filter_)) {
      if (c.callee == to) out.insert(out.end(), c.sites.begin(), c.sites.end());
    }
  } else if (graph_ != nullptr && drawn < drawn_edges_.size()) {
    for (const graph::EdgeId e : drawn_edges_[drawn]) {
      const std::vector<calls::Site>& sites = graph_->edges[e].call.sites;
      out.insert(out.end(), sites.begin(), sites.end());
    }
  }
  std::ranges::stable_sort(out, {}, &calls::Site::from);
  return out;
}

void CallGraphTab::show_sites(graph::EdgeId drawn, QPoint global) {
  const std::vector<calls::Site> sites = sites_of(drawn);
  if (sites.empty() || document_ == nullptr) return;
  auto* menu = new ItemMenu(this);
  menu->setAttribute(Qt::WA_DeleteOnClose);
  const GraphScene* scene = view_->scene();
  if (scene != nullptr && drawn < scene->graph.edge_count() && content_ != nullptr) {
    const graph::Edge& edge = scene->graph.edge(drawn);
    const auto first_line = [&](graph::Vertex v) { return content_->name(v).section(kBreak, 0, 0); };
    menu->addAction(tr("%1 → %2").arg(first_line(edge.from), first_line(edge.to)))->setEnabled(false);
    menu->addSeparator();
  }
  listing::ListingModel& listing = document_->listing();
  for (const calls::Site& site : sites) {
    const QString code = site.from.space != nullptr && site.from.space->is_memory() ? QString::fromStdString(listing.code_unit_text(site.from)) : QString();
    const Address at = site.from;
    menu->addAction(address_text(site.from) + QStringLiteral("  ") + code, this, [this, at] { go_to_site(at); });
  }
  menu->popup(global);
}

bool CallGraphTab::eventFilter(QObject* watched, QEvent* event) {
  if (watched != view_) return EditorTab::eventFilter(watched, event);
  if (event->type() == QEvent::MouseButtonPress) {
    press_ = static_cast<QMouseEvent*>(event)->position().toPoint();
  } else if (event->type() == QEvent::MouseButtonRelease) {
    // A click on an edge: its call sites, to go to.
    const auto* m = static_cast<QMouseEvent*>(event);
    if (m->button() == Qt::LeftButton && m->modifiers() == Qt::NoModifier && (m->position().toPoint() - press_).manhattanLength() <= 3) {
      const QPointF at = view_->to_scene(m->position());
      if (view_->vertex_at(at) == graph::kNoVertex) {
        const graph::EdgeId e = edge_at(at);
        const QPoint global = m->globalPosition().toPoint();
        if (e != graph::kNoEdge) QMetaObject::invokeMethod(this, [this, e, global] { show_sites(e, global); }, Qt::QueuedConnection);
      }
    }
  } else if (event->type() == QEvent::ToolTip) {
    // An edge's calls; a badge's click; what a vertex doesn't say itself, or all of it where
    // it's too small to read.
    const QPoint pos = static_cast<QHelpEvent*>(event)->pos();
    const QPointF at = view_->to_scene(QPointF(pos));
    const graph::Vertex v = view_->vertex_at(at);
    if (v == graph::kNoVertex) {
      const graph::EdgeId e = edge_at(at);
      if (e == graph::kNoEdge) return false;
      const std::vector<calls::Site> sites = sites_of(e);
      if (sites.empty()) return false;
      Tips::show(view_, sites.size() == 1 ? tr("1 call, at %1: click to go there").arg(address_text(sites.front().from)) : tr("%1 calls: click to choose one").arg(sites.size()),
                 QRect(pos, QSize(1, 1)).marginsAdded(kEdgeTip));
      return true;
    }
    const QRectF vertex = view_->vertex_rect(v);
    const auto on_view = [&](const QRectF& r) { return QRectF(view_->to_view(r.topLeft()), view_->to_view(r.bottomRight())).toAlignedRect(); };
    const bool full = view_->detail() == GraphDetail::Full;
    if (const Badge badge = full ? badge_at(v, at - vertex.topLeft()) : Badge::None; badge != Badge::None) {
      const bool open = badge_text(v, badge).startsWith(QStringLiteral("−"));
      const QString words = badge == Badge::Callers   ? (open ? tr("Hide its callers") : tr("Show its callers"))
                            : badge == Badge::Callees ? (open ? tr("Hide its callees") : tr("Show its callees"))
                            : badge == Badge::Unfold  ? tr("Show each function of the recursion")
                                                      : tr("Show more of them");
      Tips::show(view_, words, on_view(badge_rect(v, badge).translated(vertex.topLeft())));
      return true;
    }
    if (!full && !store_.get(keys::graph_popups)) return false;
    if (const Function* f = function_of(v); f != nullptr && reader_ != nullptr && folded_recursion(v) < 0) {
      Tip tip;
      const QString whole = QString::fromStdString(reader_->name(*f, true));
      if (!full || whole != name_of(*f)) tip.add_code(whole, code_font(store_));
      if (!full) {
        const calls::CallGraph::Vertex* counts = !showing_paths_ && graph_ != nullptr ? &graph_->vertices[drawn_[v].members.front()] : nullptr;
        tip.add(counts != nullptr ? tr("%1 bytes · called by %2 · calls %3").arg(body_size(*f)).arg(counts->callers).arg(counts->callees) : tr("%1 bytes").arg(body_size(*f)));
      }
      Tips::show(view_, tip, on_view(vertex));
      return true;
    }
    if (!full && content_ != nullptr) {
      Tips::show(view_, content_->text(v), on_view(vertex));
      return true;
    }
  }
  return false;
}

// --- The path finder -------------------------------------------------------------------------

void CallGraphTab::show_path_finder(bool shown) {
  finder_->setVisible(shown);
  if (finder_button_->isChecked() != shown) {
    const QSignalBlocker block(finder_button_);
    finder_button_->setChecked(shown);
  }
  if (shown && from_->text().isEmpty()) {
    if (const Function* f = center()) from_->setText(name_of(*f));
  }
}

QStringList CallGraphTab::path_names(const QLineEdit* field) {
  QStringList names;
  for (const QString& name : field->text().split(QLatin1Char(','), Qt::SkipEmptyParts)) {
    if (!name.trimmed().isEmpty()) names << name.trimmed();
  }
  return names;
}

void CallGraphTab::paths_from(graph::Vertex drawn) {
  if (const Function* f = function_of(drawn)) from_->setText(name_of(*f));
  show_path_finder(true);
  to_->setFocus(Qt::ShortcutFocusReason);  // which is asked for next
}

void CallGraphTab::paths_to(graph::Vertex drawn) {
  if (const Function* f = function_of(drawn)) to_->setText(name_of(*f));
  show_path_finder(true);
  from_->setFocus(Qt::ShortcutFocusReason);
}

void CallGraphTab::paths_from_exports(graph::Vertex drawn) {
  const Function* f = function_of(drawn);
  if (f == nullptr) return;
  show_path_finder(true);
  PathQuery q;
  q.to = name_of(*f);
  q.excluded = path_names(excluded_);
  q.max_depth = path_depth_->value();
  q.from_exports = true;
  find_paths(q);
}

void CallGraphTab::path_query_from_fields() {
  PathQuery q;
  q.from = from_->text();
  q.to = to_->text();
  q.through = path_names(through_);
  q.excluded = path_names(excluded_);
  q.max_depth = path_depth_->value();
  q.shortest = shortest_->isChecked();
  find_paths(q);
}

const Function* CallGraphTab::function_named(const QString& text) const {
  const QString t = text.trimmed();
  if (t.isEmpty() || reader_ == nullptr || document_ == nullptr) return nullptr;
  const std::string s = t.toStdString();
  const listing::ListingModel& listing = document_->listing();
  // The listing's places first (kept, by full name), a function's name with or without its
  // namespaces; then an address; then every function's name, externals' too.
  for (const listing::ListingModel::Place& p : listing.places()) {
    if (p.kind != listing::ListingModel::Place::Kind::Function) continue;
    const std::size_t colons = p.name.rfind("::");
    if (p.name == s || (colons != std::string::npos && p.name.compare(colons + 2, std::string::npos, s) == 0)) {
      if (const Function* f = listing.function_at(p.address)) return f;
    }
  }
  if (const std::optional<Address> a = listing.find(s)) {
    if (const Function* f = listing.function_at(*a)) return f;
    if (const Function* f = listing.function_containing(*a)) return f;
  }
  for (const Function* f : reader_->functions()) {
    if (reader_->name(*f, false) == s || reader_->name(*f, true) == s) return f;
  }
  return nullptr;
}

std::shared_ptr<const calls::CallIndex> CallGraphTab::index() {
  if (reader_ == nullptr) return nullptr;
  if (index_ != nullptr && same(index_filter_, state_.filter)) return index_;
  // Every function's calls, read once per change of the program or the filter. Reading the
  // listing elsewhere than the window's thread isn't safe while it can change, so it's read
  // here, as Ghidra's graph tasks read a whole program.
  QApplication::setOverrideCursor(Qt::WaitCursor);
  index_ = std::make_shared<const calls::CallIndex>(calls::CallIndex::build(*reader_, state_.filter));
  index_filter_ = state_.filter;
  QApplication::restoreOverrideCursor();
  return index_;
}

void CallGraphTab::find_paths(const PathQuery& query) {
  path_error_.clear();
  const auto fill = [](QLineEdit* field, const QString& text) {
    if (field->text() != text) field->setText(text);
    set_field_problem(field, {});
  };
  if (!query.from_exports) fill(from_, query.from);
  fill(to_, query.to);
  if (path_names(through_) != query.through) fill(through_, query.through.join(QStringLiteral(", ")));
  if (path_names(excluded_) != query.excluded) fill(excluded_, query.excluded.join(QStringLiteral(", ")));
  if (reader_ == nullptr) {
    path_error_ = tr("No program");
    path_status_->setText(path_error_);
    return;
  }
  // Each function named; a thunk is what it calls when thunks are folded, as the calls have it.
  const auto named = [&](const QString& text, QLineEdit* field) -> const Function* {
    const Function* f = function_named(text);
    if (f == nullptr) {
      const QString why = text.trimmed().isEmpty() ? tr("Name a function") : tr("No function is named %1").arg(text.trimmed());
      if (field_problem(field).isEmpty()) set_field_problem(field, why);
      if (path_error_.isEmpty()) path_error_ = why;
      return nullptr;
    }
    return state_.filter.fold_thunks ? &calls::resolved(*reader_, *f) : f;
  };
  calls::PathQuery q;
  if (!query.from_exports) q.from = named(query.from, from_);
  q.to = named(query.to, to_);
  for (const QString& t : query.through) q.through.push_back(named(t, through_));
  for (const QString& t : query.excluded) q.excluded.push_back(named(t, excluded_));
  if (!path_error_.isEmpty()) {
    // Said under its field; the paths found before stay on show with what they answer.
    path_status_->clear();
    return;
  }
  asking_ = query;
  asking_.to = name_of(*q.to);
  if (q.from != nullptr) asking_.from = name_of(*q.from);
  q.max_depth = query.max_depth > 0 ? query.max_depth : static_cast<int>(store_.get(keys::graph_calls_path_depth));
  q.shortest = query.shortest;
  q.max_paths = static_cast<std::size_t>(std::max<std::int64_t>(1, store_.get(keys::graph_calls_path_count)));
  q.max_steps = static_cast<std::size_t>(std::max<std::int64_t>(1000, store_.get(keys::graph_calls_path_steps)));
  const std::shared_ptr<const calls::CallIndex> idx = index();
  if (idx == nullptr) return;
  if (path_cancel_) path_cancel_->store(true);
  path_cancel_ = std::make_shared<std::atomic<bool>>(false);
  const std::uint64_t request = ++next_request_;
  searching_ = request;
  Q_EMIT state_changed();
  path_status_->setText(tr("Finding paths…"));
  const bool exports = query.from_exports;
  QPointer<CallGraphTab> self(this);
  // The search reads only the program's calls, already read: it goes off the window's thread.
  QThreadPool::globalInstance()->start([self, idx, q, exports, cancel = path_cancel_, request] {
    calls::PathResult result = exports ? calls::paths_from_exports(*idx, *q.to, q.max_depth, q.max_paths, q.excluded) : calls::find_paths(*idx, q, cancel.get());
    QMetaObject::invokeMethod(qApp, [self, result = std::move(result), request]() mutable {
      if (!self || self->searching_ != request) return;
      self->searching_ = 0;
      self->paths_found(result);
    }, Qt::QueuedConnection);
  });
}

void CallGraphTab::paths_found(const calls::PathResult& result) {
  paths_ = result;
  asked_ = asking_;
  // An export has no way to itself to show: it's said instead.
  const bool itself = asked_.from_exports && std::erase_if(paths_.paths, [](const std::vector<const Function*>& path) { return path.size() < 2; }) > 0;
  const QString exported = itself ? tr("%1 is exported itself").arg(asked_.to) : QString();
  {
    const QSignalBlocker block(path_list_);
    path_list_->clear();
    for (const std::vector<const Function*>& path : paths_.paths) {
      QStringList names;
      for (const Function* f : path) names << name_of(*f);
      path_list_->addItem(tr("%n call(s): ", nullptr, static_cast<int>(path.size()) - 1) + names.join(QStringLiteral(" → ")));
    }
  }
  if (paths_.paths.empty()) {
    path_status_->setText(itself ? exported : tr("No paths, within %n call(s)", nullptr, path_depth_->value()));
    if (showing_paths_) show_calls();
    return;
  }
  path_status_->setText(tr("%n path(s)", nullptr, static_cast<int>(paths_.paths.size())) + (paths_.cut ? tr(", and maybe more") : QString()) +
                        (itself ? QStringLiteral("; ") + exported : QString()));
  shown_path_ = 0;
  lay_out_paths();
}

void CallGraphTab::lay_out_paths() {
  if (paths_.paths.empty() || reader_ == nullptr) return;
  path_functions_.clear();
  summaries_drawn_ = false;
  path_edges_.clear();
  std::map<const Function*, graph::Vertex> at;
  for (const std::vector<const Function*>& path : paths_.paths) {
    for (const Function* f : path) {
      if (at.try_emplace(f, static_cast<graph::Vertex>(path_functions_.size())).second) path_functions_.push_back(f);
    }
  }
  std::set<std::pair<graph::Vertex, graph::Vertex>> seen;
  for (const std::vector<const Function*>& path : paths_.paths) {
    for (std::size_t i = 0; i + 1 < path.size(); ++i) {
      const std::pair<graph::Vertex, graph::Vertex> e{at[path[i]], at[path[i + 1]]};
      if (seen.insert(e).second) path_edges_.push_back(e);
    }
  }
  auto scene = std::make_shared<GraphScene>();
  auto content = std::make_shared<CallGraphContent>(store_);
  scene->graph = graph::Digraph(path_functions_.size());
  const std::string labels = store_.get(keys::graph_calls_edge_labels);
  for (const auto& [from, to] : path_edges_) {
    scene->graph.add_edge(from, to);
    std::size_t count = 0;
    if (index_ != nullptr) {
      const graph::Vertex a = index_->vertex_of(*path_functions_[from]), b = index_->vertex_of(*path_functions_[to]);
      if (a != graph::kNoVertex) {
        for (const graph::EdgeId e : index_->graph().out(a)) {
          if (index_->graph().edge(e).to == b) count += index_->count(e);
        }
      }
    }
    scene->edge_tokens.push_back(QStringLiteral("graph.edge_call"));
    scene->edge_labels.push_back(count_label(count, labels));
    scene->edge_labels_at_end.push_back(true);
  }
  std::set<const Function*> starts, ends;
  for (const std::vector<const Function*>& path : paths_.paths) {
    starts.insert(path.front());
    ends.insert(path.back());
  }
  for (const Function* f : path_functions_) {
    CallItem item;
    CallItem::Row title;
    title.bold = true;
    title.text = name_of(*f);
    CallItem::Row detail;
    detail.token = "graph.edge_label";
    detail.text = function_detail(*reader_, *f);
    item.rows = {title, detail};
    item.card = title.text;
    item.search = title.text + QLatin1Char('\n') + detail.text;
    // An AI's summary of it.
    if (const QString said = card_summaries_ ? card_summaries_(*f) : QString(); !said.isEmpty()) {
      CallItem::Row summary_row;
      summary_row.token = "graph.ai_summary";
      summary_row.text = QStringLiteral("✦ ") + said;
      item.rows.push_back(std::move(summary_row));
      summaries_drawn_ = true;
      item.card += kBreak + QStringLiteral("✦ ") + said;
      item.search += QLatin1Char('\n') + said;
    }
    content->place(item);
    scene->sizes.push_back(item.size);
    scene->entries.push_back(starts.contains(f));
    scene->exits.push_back(ends.contains(f));
    scene->vertex_colors.push_back(f->external ? fill_of("graph.call_external") : std::nullopt);
    content->add(std::move(item));
  }
  showing_paths_ = true;
  back_->setVisible(true);
  const graph::LayeredOptions options = layered_options(store_);
  if (cancel_) cancel_->store(true);
  cancel_ = std::make_shared<std::atomic<bool>>(false);
  const std::uint64_t request = ++next_request_;
  pending_ = request;
  Q_EMIT state_changed();
  std::vector<graph::Vertex> roots;
  for (graph::Vertex v = 0; v < path_functions_.size(); ++v) {
    if (starts.contains(path_functions_[v])) roots.push_back(v);
  }
  QPointer<CallGraphTab> self(this);
  QThreadPool::globalInstance()->start([self, scene, content, roots, rooms = label_rooms(*scene, store_), options, cancel = cancel_, request]() mutable {
    Result<graph::Layout> layout = plain_layout(scene->graph, scene->sizes, roots, rooms, options, cancel.get());
    QMetaObject::invokeMethod(qApp, [self, scene, content, layout = std::move(layout), request]() mutable {
      if (!self || self->pending_ != request) return;
      self->pending_ = 0;
      if (!layout) {
        if (layout.error().code != Errc::Canceled) self->path_status_->setText(tr("Couldn't lay the paths out: %1").arg(QString::fromStdString(layout.error().message)));
        return;
      }
      scene->layout = std::move(*layout);
      self->content_ = content;
      self->view_->set_scene(scene, content);
      self->show_message({});
      self->show_path(std::max(0, self->shown_path_));
      self->update_status();
      Q_EMIT self->shown();
    }, Qt::QueuedConnection);
  });
}

void CallGraphTab::show_path(int index) {
  if (!showing_paths_ || index < 0 || static_cast<std::size_t>(index) >= paths_.paths.size()) return;
  shown_path_ = index;
  {
    const QSignalBlocker block(path_list_);
    path_list_->setCurrentRow(index);
  }
  const GraphScene* scene = view_->scene();
  if (pending_ != 0 || scene == nullptr || scene->graph.size() != path_functions_.size()) return;  // when it's laid out
  const std::vector<const Function*>& path = paths_.paths[static_cast<std::size_t>(index)];
  std::vector<graph::Vertex> vertices;
  for (const Function* f : path) vertices.push_back(drawn_of(*f));
  std::vector<graph::EdgeId> edges;
  for (std::size_t i = 0; i + 1 < vertices.size(); ++i) {
    for (graph::EdgeId e = 0; e < path_edges_.size(); ++e) {
      if (path_edges_[e] == std::pair{vertices[i], vertices[i + 1]}) edges.push_back(e);
    }
  }
  view_->set_highlighted({}, edges);
  view_->set_marked(vertices, vertices.front());
  view_->ensure_visible(vertices.front());
}

void CallGraphTab::show_calls() {
  if (!showing_paths_) return;
  showing_paths_ = false;
  shown_path_ = -1;
  back_->setVisible(false);
  view_->set_marked({}, graph::kNoVertex);
  view_->set_highlighted({}, {});
  {
    const QSignalBlocker block(path_list_);
    path_list_->setCurrentRow(-1);
  }
  if (graph_ != nullptr) {
    build_scene(false);
  } else {
    rebuild(false);
  }
}

// --- The AI ----------------------------------------------------------------------------

void CallGraphTab::set_card_summaries(CardSummaries summaries) {
  card_summaries_ = std::move(summaries);
  refresh_cards();
}

QString CallGraphTab::card_subject(Address entry) { return QStringLiteral("card:") + QString::fromStdString(entry.str()); }

void CallGraphTab::refresh_cards() {
  if (graph_ != nullptr || showing_paths_) cards_timer_->start();
}

std::vector<const Function*> CallGraphTab::selected_functions() const {
  std::vector<const Function*> out;
  for (const graph::Vertex v : view_->selected()) {
    const Function* f = function_of(v);
    if (f != nullptr && !f->external && std::ranges::find(out, f) == out.end()) out.push_back(f);
  }
  return out;
}

std::vector<const Function*> CallGraphTab::visible_functions() const {
  std::vector<const Function*> out;
  const GraphScene* scene = view_->scene();
  if (scene == nullptr) return out;
  const QRectF shown(view_->to_scene(QPointF(0, 0)), view_->to_scene(QPointF(view_->width(), view_->height())));
  // The one focused first, then the rest in the order they're drawn.
  std::vector<graph::Vertex> order;
  if (view_->focused() != graph::kNoVertex) order.push_back(view_->focused());
  for (graph::Vertex v = 0; v < scene->graph.size(); ++v) {
    if (v != view_->focused()) order.push_back(v);
  }
  for (const graph::Vertex v : order) {
    if (v >= scene->graph.size() || !view_->vertex_rect(v).intersects(shown)) continue;
    const Function* f = function_of(v);
    if (f != nullptr && !f->external && std::ranges::find(out, f) == out.end()) out.push_back(f);
  }
  return out;
}

std::vector<const Function*> CallGraphTab::shown_path_functions() const {
  if (!showing_paths_ || shown_path_ < 0 || static_cast<std::size_t>(shown_path_) >= paths_.paths.size()) return {};
  return paths_.paths[static_cast<std::size_t>(shown_path_)];
}

// --- Kept per function, in the sidecar ----------------------------------------------------------

QString CallGraphTab::state_file() const {
  ProjectSession& session = workspace_.session();
  if (session.is_open() && !session.is_archive()) return QString::fromStdString((session.project()->locator().sidecar() / "ui" / "call_graphs.json").string());
  return QString::fromStdString((paths::user_state_dir() / "call_graphs.json").string());
}

std::optional<CallGraphTab::State> CallGraphTab::load_state(Address entry) const {
  if (document_ == nullptr) return std::nullopt;
  QFile in(state_file());
  if (!in.open(QIODevice::ReadOnly)) return std::nullopt;
  const QJsonObject root = QJsonDocument::fromJson(in.readAll()).object();
  const QJsonObject state = root[QStringLiteral("programs")].toObject()[document_->path()].toObject()[QString::fromStdString(entry.str())].toObject();
  if (state.isEmpty()) return std::nullopt;
  return state_from(state, document_->listing().program().addresses(), defaults());
}

void CallGraphTab::save_state() {
  save_timer_->stop();
  if (document_ == nullptr || !center_entry_ || !dirty_) return;
  const QString file = state_file();
  QJsonObject root;
  {
    QFile in(file);
    if (in.open(QIODevice::ReadOnly)) root = QJsonDocument::fromJson(in.readAll()).object();
  }
  QJsonObject programs = root[QStringLiteral("programs")].toObject();
  QJsonObject functions = programs[document_->path()].toObject();
  const QString entry = QString::fromStdString(center_entry_->str());
  // A function shown as the settings say is kept as nothing.
  if (state_ == defaults()) {
    functions.remove(entry);
  } else {
    functions[entry] = state_json(state_);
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

Result<void> CallGraphTab::export_to(const QString& path) { return export_image(*view_, path, title()); }

// --- The program's call graph ---------------------------------------------------------------

namespace {

constexpr std::size_t kVertexBytes = 3 * 1024;  ///< a drawn vertex: its scene, layout, content and drawing's share
constexpr std::size_t kEdgeBytes = 1024;        ///< a drawn edge: its route, label and the layout's long-edge vertices

}  // namespace

ProgramCallGraphTab::ProgramCallGraphTab(Workspace& workspace, QWidget* parent) : EditorTab(parent), workspace_(workspace), store_(workspace.store()) {
  setObjectName(QStringLiteral("ProgramCallGraphTab"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  auto* bar = bar_layout();
  open_ = bar_icon("chevrons-up-down", tr("Open"), tr("The focused group, in place"), this);
  connect(open_, &QToolButton::clicked, this, [this] {
    if (const int c = cluster_of(view_->focused()); c >= 0) open_cluster(c);
  });
  close_ = bar_icon("chevrons-down-up", tr("Close"), tr("The group the focused vertex is in, to one vertex again"), this);
  connect(close_, &QToolButton::clicked, this, [this] {
    if (const int c = cluster_of(view_->focused()); c >= 0) close_cluster(c);
  });
  top_level_ = bar_icon("minus", tr("Top Level"), tr("Close every group"), this);
  connect(top_level_, &QToolButton::clicked, this, [this] {
    for (std::size_t c = 1; c < clusters_.size(); ++c) clusters_[c].open = false;
    rebuild(-1);
  });
  for (QToolButton* button : {open_, close_, top_level_}) bar->addWidget(button);
  add_graph_bar(this, layout, bar);
  view_ = new GraphView(store_, this);
  // The overlays: a function's vertex marked as the function is.
  new GraphOverlays(
      view_, [this]() -> ProgramOverlays* { return document_ != nullptr ? workspace_.overlays().of(document_) : nullptr; },
      [this](graph::Vertex v) -> std::optional<OverlayElement> {
        const int c = cluster_of(v);
        if (c < 0 || static_cast<std::size_t>(c) >= clusters_.size()) return std::nullopt;
        const Cluster& k = clusters_[static_cast<std::size_t>(c)];
        if (k.kind != Cluster::Kind::Function || k.function == nullptr || k.function->external) return std::nullopt;
        OverlayElement e;
        e.function = k.function;
        return e;
      });
  message_ = new EmptyStack(view_, this);
  layout->addWidget(message_, 1);
  foot_ = new TableFooter(this);
  layout->addWidget(foot_);
  show_message(tr("No program open"), tr("Open a program to see how its functions call each other."));
  sync_bar();
  connect(view_, &GraphView::focus_changed, this, [this] { sync_bar(); });
  connect(view_, &GraphView::vertex_activated, this, [this](graph::Vertex v) {
    const int c = cluster_of(v);
    if (c < 0) return;
    if (clusters_[static_cast<std::size_t>(c)].kind != Cluster::Kind::Function) {
      open_cluster(c);
      return;
    }
    const Function* f = clusters_[static_cast<std::size_t>(c)].function;
    if (f != nullptr && !f->external && source_ != nullptr && source_->view() != nullptr) source_->view()->go_to(f->entry);
  });
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed_keys) {
    for (const std::string& key : changed_keys) {
      const bool reread = key.starts_with("graph.calls.program.cluster") || key == keys::graph_calls_fold_thunks.name || key == keys::graph_calls_externals.name ||
                          key == keys::graph_calls_computed.name || key == keys::graph_calls_tail_jumps.name || key == keys::graph_calls_address_taken.name;
      if (reread) {
        QMetaObject::invokeMethod(this, [this] { load(); }, Qt::QueuedConnection);
        return;
      }
      if (key.starts_with("graph.layout.") || key.starts_with("appearance.code_font") || key == keys::graph_calls_edge_labels.name) {
        QMetaObject::invokeMethod(this, [this] { rebuild(-1); }, Qt::QueuedConnection);
        return;
      }
    }
  });
}

ProgramCallGraphTab::~ProgramCallGraphTab() {
  if (cancel_) cancel_->store(true);
}

QString ProgramCallGraphTab::title() const { return document_ != nullptr ? tr("Program Calls: %1").arg(document_->name()) : tr("Program Call Graph"); }

QString ProgramCallGraphTab::kind_word() const { return tr("call graph"); }
QString ProgramCallGraphTab::short_title() const { return document_ != nullptr ? document_->name() : title(); }

QString ProgramCallGraphTab::tip() const { return source_ != nullptr ? source_->path() : title(); }

QJsonObject ProgramCallGraphTab::save() const {
  QJsonObject out;
  out[QStringLiteral("kind")] = QStringLiteral("program_call_graph");
  out[QStringLiteral("pinned")] = pinned();
  QJsonArray open;
  for (std::size_t c = 1; c < clusters_.size(); ++c) {
    if (clusters_[c].open) open.append(clusters_[c].key);
  }
  if (!open.isEmpty()) out[QStringLiteral("open")] = open;
  return out;
}

void ProgramCallGraphTab::restore(const QJsonObject& state) {
  set_pinned(state[QStringLiteral("pinned")].toBool());
  for (const QJsonValue& v : state[QStringLiteral("open")].toArray()) restored_open_.insert(v.toString());
}

void ProgramCallGraphTab::show_message(const QString& title, const QString& text, bool working) {
  if (title.isEmpty()) return message_->show_content();
  if (working) return message_->show_working(title, text);
  message_->show_empty(EmptyPicture::Tree, title, text);
}

void ProgramCallGraphTab::follow(ProgramTab* tab) {
  if (tab == nullptr || tab == source_ || (pinned() && source_ != nullptr)) return;
  if (source_ != nullptr) disconnect(source_, nullptr, this, nullptr);
  source_ = tab;
  const auto attach = [this, tab] {
    if (tab->document() == document_ && index_ != nullptr) return;
    if (document_ != nullptr) disconnect(document_.get(), nullptr, this, nullptr);
    document_ = tab->document();
    connect(document_.get(), &ProgramDocument::edited, this, [this](const ProgramDocument::Touched& t) {
      if (t.functions || t.references || t.symbols || t.code || t.memory) load();
    });
    load();
  };
  if (tab->view() != nullptr) {
    attach();
  } else {
    connect(tab, &ProgramTab::loaded, this, attach);
  }
}

void ProgramCallGraphTab::load() {
  if (document_ == nullptr || !document_->loaded()) return;
  // What was open stays open, by its path of names.
  std::set<QString> open = std::move(restored_open_);
  restored_open_.clear();
  for (std::size_t c = 1; c < clusters_.size(); ++c) {
    if (clusters_[c].open) open.insert(clusters_[c].key);
  }
  if (cancel_) cancel_->store(true);
  pending_ = 0;
  reader_ = std::make_unique<calls::ListingReader>(document_->listing());
  calls::Filter filter;
  filter.fold_thunks = store_.get(keys::graph_calls_fold_thunks);
  filter.externals = store_.get(keys::graph_calls_externals);
  filter.computed = store_.get(keys::graph_calls_computed);
  filter.tail_jumps = store_.get(keys::graph_calls_tail_jumps);
  filter.address_taken = store_.get(keys::graph_calls_address_taken);
  // A whole program's calls, read here: the listing isn't safe to read elsewhere while it can
  // change (Ghidra's graph tasks read the program as a task too).
  QApplication::setOverrideCursor(Qt::WaitCursor);
  index_ = std::make_shared<const calls::CallIndex>(calls::CallIndex::build(*reader_, filter));
  QApplication::restoreOverrideCursor();
  build_tree();
  for (std::size_t c = 1; c < clusters_.size(); ++c) clusters_[c].open = clusters_[c].kind != Cluster::Kind::Function && open.contains(clusters_[c].key);
  Q_EMIT title_changed();
  rebuild(-1);
}

void ProgramCallGraphTab::build_tree() {
  clusters_.clear();
  if (index_ == nullptr || reader_ == nullptr) return;
  const listing::ListingModel& listing = document_->listing();
  const program::SymbolTable& symbols = listing.symbols();
  const bool by_namespace = store_.get(keys::graph_calls_program_cluster_by) == "namespace";
  const auto limit = static_cast<std::size_t>(std::max<std::int64_t>(2, store_.get(keys::graph_calls_program_cluster_size)));
  Cluster root;
  root.kind = Cluster::Kind::Root;
  root.name = document_->name();
  root.open = true;
  clusters_.push_back(root);
  const auto add = [&](Cluster c, int parent) {
    c.parent = parent;
    c.key = clusters_[static_cast<std::size_t>(parent)].key + QLatin1Char('/') + c.name;
    const int at = static_cast<int>(clusters_.size());
    clusters_.push_back(std::move(c));
    clusters_[static_cast<std::size_t>(parent)].children.push_back(at);
    return at;
  };
  std::map<std::int64_t, int> by_symbol;  ///< namespace symbols' clusters
  std::map<std::string, int> by_library;
  const auto library_cluster = [&](const std::string& name) {
    if (const auto it = by_library.find(name); it != by_library.end()) return it->second;
    Cluster c;
    c.kind = Cluster::Kind::Library;
    c.name = QString::fromStdString(name);
    return by_library[name] = add(std::move(c), 0);
  };
  const auto namespace_cluster = [&](const Function& f) -> int {
    if (!by_namespace || f.symbol == nullptr) return 0;
    std::vector<const program::Symbol*> chain;
    for (std::int64_t id = symbols.parent_namespace(*f.symbol); id != 0 && chain.size() < 64;) {
      const program::Symbol* s = symbols.find(id);
      if (s == nullptr) break;
      chain.push_back(s);
      id = s->parent;
    }
    int at = 0;
    for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
      if (const auto found = by_symbol.find((*it)->id); found != by_symbol.end()) {
        at = found->second;
        continue;
      }
      Cluster c;
      const std::string type = symbols.type_name(**it);
      c.kind = type == "Class" ? Cluster::Kind::Class : type == "Library" ? Cluster::Kind::Library : Cluster::Kind::Namespace;
      c.name = QString::fromStdString(symbols.name(**it));
      at = by_symbol[(*it)->id] = add(std::move(c), at);
    }
    return at;
  };
  const graph::Digraph& g = index_->graph();
  for (graph::Vertex v = 0; v < g.size(); ++v) {
    const Function* f = index_->function(v);
    // Folding thunks, a thunk is the function it calls: its calls are that one's.
    if (index_->filter().fold_thunks && calls::thunked(*reader_, *f, false) != nullptr) continue;
    if (f->external && !index_->filter().externals) continue;
    Cluster c;
    c.kind = Cluster::Kind::Function;
    c.function = f;
    c.index_vertex = v;
    c.functions = 1;
    c.name = QString::fromStdString(reader_->name(*f, false));
    const int parent = f->external ? library_cluster(reader_->library(*f)) : namespace_cluster(*f);
    const int at = add(std::move(c), parent);
    clusters_[static_cast<std::size_t>(at)].key = clusters_[static_cast<std::size_t>(parent)].key + QLatin1Char('/') + QString::fromStdString(f->entry.str());
  }
  // A cluster with too many functions has them in runs by address, never more than `limit` to
  // a cluster at any level.
  std::function<std::vector<int>(std::vector<int>, int)> runs = [&](std::vector<int> members, int parent) -> std::vector<int> {
    if (members.size() <= limit) return members;
    const std::size_t per = (members.size() + limit - 1) / limit;
    std::vector<int> out;
    for (std::size_t i = 0; i < members.size(); i += per) {
      std::vector<int> part(members.begin() + static_cast<std::ptrdiff_t>(i), members.begin() + static_cast<std::ptrdiff_t>(std::min(members.size(), i + per)));
      if (part.size() == 1) {
        out.push_back(part.front());
        continue;
      }
      Cluster c;
      c.kind = Cluster::Kind::Range;
      const Cluster& first = clusters_[static_cast<std::size_t>(part.front())];
      const Cluster& last = clusters_[static_cast<std::size_t>(part.back())];
      c.name = first.name + QStringLiteral(" … ") + last.name;
      c.parent = parent;
      c.key = clusters_[static_cast<std::size_t>(parent)].key + QLatin1Char('/') + first.key.section(QLatin1Char('/'), -1) + QLatin1Char('-') + last.key.section(QLatin1Char('/'), -1);
      const int at = static_cast<int>(clusters_.size());
      clusters_.push_back(std::move(c));
      std::vector<int> children = runs(std::move(part), at);
      for (const int child : children) clusters_[static_cast<std::size_t>(child)].parent = at;
      clusters_[static_cast<std::size_t>(at)].children = std::move(children);
      out.push_back(at);
    }
    return runs(std::move(out), parent);
  };
  const std::size_t made = clusters_.size();
  for (std::size_t c = 0; c < made; ++c) {
    std::vector<int> functions, others;
    for (const int child : clusters_[c].children) (clusters_[static_cast<std::size_t>(child)].kind == Cluster::Kind::Function ? functions : others).push_back(child);
    if (functions.size() <= limit) continue;
    std::vector<int> grouped = runs(std::move(functions), static_cast<int>(c));
    for (const int child : grouped) clusters_[static_cast<std::size_t>(child)].parent = static_cast<int>(c);
    others.insert(others.end(), grouped.begin(), grouped.end());
    clusters_[c].children = std::move(others);
  }
  // How many functions each holds, children before parents.
  std::function<std::size_t(int)> count = [&](int c) -> std::size_t {
    Cluster& k = clusters_[static_cast<std::size_t>(c)];
    if (k.kind == Cluster::Kind::Function) return k.functions = 1;
    std::size_t n = 0;
    for (const int child : k.children) n += count(child);
    return k.functions = n;
  };
  (void)count(0);
}

ProgramCallGraphTab::Frame ProgramCallGraphTab::frame(const std::vector<bool>& open) const {
  Frame f;
  if (clusters_.empty() || index_ == nullptr) return f;
  // Top down: a cluster is drawn where what holds it is open and it isn't (a function always
  // is); what's under one drawn is drawn as it.
  std::vector<int> rep(clusters_.size(), -1);
  std::vector<int> stack{0};
  while (!stack.empty()) {
    const int c = stack.back();
    stack.pop_back();
    const Cluster& k = clusters_[static_cast<std::size_t>(c)];
    const int above = k.parent >= 0 ? rep[static_cast<std::size_t>(k.parent)] : -1;
    if (above >= 0) {
      rep[static_cast<std::size_t>(c)] = above;
    } else if (c != 0 && (k.kind == Cluster::Kind::Function || !open[static_cast<std::size_t>(c)])) {
      rep[static_cast<std::size_t>(c)] = static_cast<int>(f.drawn.size());
      f.drawn.push_back(c);
    }
    for (auto it = k.children.rbegin(); it != k.children.rend(); ++it) stack.push_back(*it);
  }
  const graph::Digraph& g = index_->graph();
  std::vector<int> of_vertex(g.size(), -1);
  for (std::size_t c = 0; c < clusters_.size(); ++c) {
    if (clusters_[c].kind == Cluster::Kind::Function && clusters_[c].index_vertex < g.size()) of_vertex[clusters_[c].index_vertex] = rep[c];
  }
  for (graph::EdgeId e = 0; e < g.edge_count(); ++e) {
    const int a = of_vertex[g.edge(e).from], b = of_vertex[g.edge(e).to];
    if (a < 0 || b < 0 || a == b) continue;
    f.edges[{a, b}] += index_->count(e);
  }
  return f;
}

std::size_t ProgramCallGraphTab::estimate(std::size_t vertices, std::size_t edges) { return vertices * kVertexBytes + edges * kEdgeBytes; }

std::size_t ProgramCallGraphTab::cap_bytes() const { return static_cast<std::size_t>(std::max(0.01, store_.get(keys::graph_calls_program_memory_mb)) * (1 << 20)); }

int ProgramCallGraphTab::cluster_of(graph::Vertex drawn) const { return drawn < drawn_.size() ? drawn_[drawn] : -1; }

graph::Vertex ProgramCallGraphTab::drawn_of(int cluster) const {
  for (graph::Vertex v = 0; v < drawn_.size(); ++v) {
    if (drawn_[v] == cluster) return v;
  }
  return graph::kNoVertex;
}

bool ProgramCallGraphTab::can_open(int cluster) const {
  return cluster > 0 && static_cast<std::size_t>(cluster) < clusters_.size() && clusters_[static_cast<std::size_t>(cluster)].kind != Cluster::Kind::Function &&
         !clusters_[static_cast<std::size_t>(cluster)].open;
}

bool ProgramCallGraphTab::can_close(int cluster) const {
  // What's drawn is closed itself: it's what holds it that closes, unless that's the program.
  return cluster > 0 && static_cast<std::size_t>(cluster) < clusters_.size() && clusters_[static_cast<std::size_t>(cluster)].parent > 0;
}

void ProgramCallGraphTab::sync_bar() {
  const int focused = cluster_of(view_->focused());
  open_->setEnabled(can_open(focused));
  close_->setEnabled(can_close(focused));
  top_level_->setEnabled(std::ranges::any_of(clusters_, [](const Cluster& c) { return c.parent >= 0 && c.open; }));
}

bool ProgramCallGraphTab::open_cluster(int cluster) {
  if (cluster <= 0 || static_cast<std::size_t>(cluster) >= clusters_.size()) return false;
  Cluster& c = clusters_[static_cast<std::size_t>(cluster)];
  if (c.kind == Cluster::Kind::Function || c.open) return true;
  std::vector<bool> open(clusters_.size());
  for (std::size_t k = 0; k < clusters_.size(); ++k) open[k] = clusters_[k].open;
  open[static_cast<std::size_t>(cluster)] = true;
  const Frame after = frame(open);
  const std::size_t bytes = estimate(after.drawn.size(), after.edges.size());
  if (bytes > cap_bytes()) {
    notify(this, tr("Opening %1 would take about %2, and this graph may use %3. Close another group first.").arg(c.name, size_text(static_cast<qint64>(bytes)), size_text(static_cast<qint64>(cap_bytes()))),
           Tone::Warning, {.action = tr("Change the Limit"), .act = [w = QPointer<MainWindow>(workspace_.active_window())] {
             if (w != nullptr) w->show_setting(QString::fromUtf8(keys::graph_calls_program_memory_mb.name));
           }});
    return false;
  }
  c.open = true;
  rebuild(cluster);
  return true;
}

bool ProgramCallGraphTab::close_cluster(int cluster) {
  if (cluster <= 0 || static_cast<std::size_t>(cluster) >= clusters_.size()) return false;
  // A function, or a closed cluster, closes what holds it.
  if (clusters_[static_cast<std::size_t>(cluster)].kind == Cluster::Kind::Function || !clusters_[static_cast<std::size_t>(cluster)].open) cluster = clusters_[static_cast<std::size_t>(cluster)].parent;
  if (cluster <= 0) return false;
  std::vector<int> stack{cluster};
  while (!stack.empty()) {
    const int c = stack.back();
    stack.pop_back();
    clusters_[static_cast<std::size_t>(c)].open = false;
    for (const int child : clusters_[static_cast<std::size_t>(c)].children) stack.push_back(child);
  }
  rebuild(cluster);
  return true;
}

void ProgramCallGraphTab::say_what_shows() {
  const auto functions = static_cast<int>(std::ranges::count_if(drawn_, [this](int c) { return clusters_[static_cast<std::size_t>(c)].kind == Cluster::Kind::Function; }));
  const int groups = static_cast<int>(drawn_.size()) - functions;
  QStringList parts;
  if (groups > 0) parts << tr("%n group(s)", nullptr, groups);
  if (functions > 0) parts << tr("%n function(s)", nullptr, functions);
  parts << tr("%n call(s)", nullptr, static_cast<int>(edge_count_));
  foot_->set_text(parts.join(QStringLiteral(" · ")));
}

QString ProgramCallGraphTab::status() const { return foot_->text(); }

void ProgramCallGraphTab::rebuild(int anchor) {
  if (index_ == nullptr || clusters_.empty()) return;
  std::vector<bool> open(clusters_.size());
  for (std::size_t c = 0; c < clusters_.size(); ++c) open[c] = clusters_[c].open;
  const Frame f = frame(open);
  drawn_ = f.drawn;
  edge_count_ = f.edges.size();
  auto scene = std::make_shared<GraphScene>();
  auto content = std::make_shared<CallGraphContent>(store_);
  scene->graph = graph::Digraph(drawn_.size());
  const std::string labels = store_.get(keys::graph_calls_edge_labels);
  for (const auto& [ends, count] : f.edges) {
    scene->graph.add_edge(static_cast<graph::Vertex>(ends.first), static_cast<graph::Vertex>(ends.second));
    scene->edge_tokens.push_back(QStringLiteral("graph.edge_call"));
    scene->edge_labels.push_back(count_label(count, labels));
    scene->edge_labels_at_end.push_back(true);
  }
  for (const int c : drawn_) {
    const Cluster& k = clusters_[static_cast<std::size_t>(c)];
    CallItem item;
    CallItem::Row title;
    title.bold = true;
    CallItem::Row detail;
    detail.token = "graph.edge_label";
    std::optional<QColor> color;
    if (k.kind == Cluster::Kind::Function) {
      title.text = k.name;
      detail.text = function_detail(*reader_, *k.function);
      if (k.function->external) color = fill_of("graph.call_external");
    } else {
      title.text = QStringLiteral("▸ ") + k.name;
      const QString kind = k.kind == Cluster::Kind::Class ? tr("class") : k.kind == Cluster::Kind::Library ? tr("library") : k.kind == Cluster::Kind::Range ? tr("by address") : tr("namespace");
      detail.text = kind + QStringLiteral(" · ") + tr("%n function(s)", nullptr, static_cast<int>(k.functions));
      if (k.kind == Cluster::Kind::Library) color = fill_of("graph.call_external");
    }
    item.rows = {title, detail};
    item.card = title.text + kBreak + detail.text;
    item.search = title.text + QLatin1Char('\n') + detail.text;
    content->place(item);
    scene->sizes.push_back(item.size);
    scene->groups.push_back(k.kind != Cluster::Kind::Function);
    scene->vertex_colors.push_back(color);
    content->add(std::move(item));
  }
  const graph::LayeredOptions options = layered_options(store_);
  if (cancel_) cancel_->store(true);
  cancel_ = std::make_shared<std::atomic<bool>>(false);
  const std::uint64_t request = ++next_request_;
  pending_ = request;
  Q_EMIT state_changed();
  if (view_->scene() == nullptr) show_message(tr("Laying out the program's calls"), {}, true);
  const bool keep = anchor >= 0 && view_->scene() != nullptr;
  const double zoom = view_->zoom();
  QPointer<ProgramCallGraphTab> self(this);
  QThreadPool::globalInstance()->start([self, scene, content, rooms = label_rooms(*scene, store_), options, cancel = cancel_, request, anchor, keep, zoom]() mutable {
    Result<graph::Layout> layout = plain_layout(scene->graph, scene->sizes, {}, rooms, options, cancel.get());
    QMetaObject::invokeMethod(qApp, [self, scene, content, layout = std::move(layout), request, anchor, keep, zoom]() mutable {
      if (!self || self->pending_ != request) return;
      self->pending_ = 0;
      if (!layout) {
        if (layout.error().code != Errc::Canceled) self->show_message(tr("Can't lay the graph out"), QString::fromStdString(layout.error().message));
        return;
      }
      scene->layout = std::move(*layout);
      self->view_->set_scene(scene, content);
      self->show_message({});
      // Opened in place: the view stays as close, about the first of what was opened.
      if (keep) {
        self->view_->set_zoom(zoom);
        for (graph::Vertex v = 0; v < self->drawn_.size(); ++v) {
          int c = self->drawn_[v];
          while (c > 0 && c != anchor) c = self->clusters_[static_cast<std::size_t>(c)].parent;
          if (c != anchor) continue;
          self->view_->center_on(v);
          self->view_->set_focused(v, false);
          break;
        }
      }
      self->say_what_shows();
      self->sync_bar();
      Q_EMIT self->shown();
    }, Qt::QueuedConnection);
  });
}

Result<void> ProgramCallGraphTab::export_to(const QString& path) { return export_image(*view_, path, title()); }

}  // namespace geryon::ui
