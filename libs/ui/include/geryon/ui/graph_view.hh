#pragma once

#include <QColor>
#include <QFont>
#include <QPixmap>
#include <QPointer>
#include <QStaticText>
#include <QString>
#include <QWidget>

#include <cstdint>

#include <functional>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "geryon/graph/digraph.hh"
#include "geryon/base/error.hh"
#include "geryon/graph/layout.hh"
#include "geryon/settings/store.hh"

class QButtonGroup;
class QTimer;
class QVariantAnimation;

namespace geryon::ui {

class FindBar;

/// How much of a vertex there's room to draw: its rows as text, its rows as bars, a
/// card with its name and summary, or just its shape.
enum class GraphDetail { Full, Greeked, Card, Shape };

/// A graph to show, laid out: what a GraphView draws.
/// A vertex's outline: Ghidra's VertexShape's (the generic display's types), a rectangle by default.
enum class VertexShape : std::uint8_t { Rectangle, Ellipse, TriangleUp, TriangleDown, Star, Diamond, Pentagon, Hexagon, Octagon };
/// A shape by Ghidra's name for it (VertexShape.getName: "Rectangle", "Triangle Down" …), any
/// case, with spaces, underscores or neither.
[[nodiscard]] std::optional<VertexShape> vertex_shape_by_name(std::string_view name);

/// How much of a kind's color a vertex's fill takes, over a card's own.
inline constexpr float kVertexTint = 0.35F;

/// What a color of a graph means, for the key the bar opens. An edge's is shown while the graph
/// has an edge of that token; a vertex's fill, as given.
struct GraphKey {
  QString token;
  QString name;
  bool vertex = false;
};

struct GraphScene {
  graph::Digraph graph;
  graph::Layout layout;
  std::vector<graph::Size> sizes;                    ///< per vertex
  std::vector<QString> edge_tokens;                  ///< per edge: a theme token, empty for graph.edge
  std::vector<QString> edge_labels;                  ///< per edge (a case value, a slot), or empty
  std::vector<bool> edge_labels_at_end;              ///< per edge, or empty: labeled where it arrives (a switch's case), not where it leaves
  std::vector<float> edge_alpha;                     ///< per edge, or empty: how opaque (Nested Code's return edges are lighter)
  std::vector<bool> edge_dotted;                     ///< per edge, or empty: drawn dotted (a branch's not-taken edge, if asked)
  std::vector<bool> entries, exits;                  ///< per vertex, or empty
  std::vector<std::optional<QColor>> vertex_colors;  ///< per vertex: a fill of its own (a block's listing color)
  std::vector<bool> groups;   ///< per vertex, or empty: a group or a folded region, filled as one
  std::vector<bool> partial;  ///< per vertex, or empty: it has edges to what's left out (Show Only)
  std::vector<bool> absent;   ///< per vertex, or empty: not in this graph, its place kept: a dashed outline
  bool quiet_labels = false;  ///< the edges' labels in the quiet text color, their lines' saying something else
  std::vector<VertexShape> shapes;  ///< per vertex, or empty: rectangles
  std::vector<GraphKey> key;        ///< its colors' names, in the key's order; empty for no key
};

/// What the overlays draw on a vertex: their fills over its own, the bottom layer's
/// first, and a frame (a coverage frontier block's).
struct VertexOverlay {
  std::vector<QColor> fills;
  std::optional<QColor> frame;
  [[nodiscard]] bool empty() const { return fills.empty() && !frame; }
  friend bool operator==(const VertexOverlay&, const VertexOverlay&) = default;
};

/// What's inside each vertex, which the kind of graph decides: listing rows, C, a script's text.
class GraphContent {
 public:
  virtual ~GraphContent() = default;
  /// Draws vertex `v`'s rows as text in `rect`, in scene units: the painter is transformed.
  virtual void paint_rows(QPainter& p, graph::Vertex v, const QRectF& rect) = 0;
  /// Each row's length as a share of the vertex's text width (0 to 1), for rows drawn as bars.
  [[nodiscard]] virtual std::vector<float> row_lengths(graph::Vertex v) = 0;
  /// A row's height and the room around the rows, in scene units: above and below them, and
  /// left and right of them.
  [[nodiscard]] virtual double line_height() const = 0;
  /// As tall as a row is when it's as tall as its letters, in scene units: whether they can be
  /// read at a zoom, and how thick the bar for them is, go by it, however far apart the rows are.
  [[nodiscard]] virtual double letter_height() const { return line_height(); }
  [[nodiscard]] virtual double padding() const { return 4; }
  [[nodiscard]] virtual double inset() const { return padding(); }
  /// A header over each vertex's rows, this high in scene units (0: none), which the view
  /// draws as a band; what's in it is the content's, drawn in `rect` (from the vertex's top
  /// left). `trailing`: how much of its right end that takes, kept clear of the view's buttons.
  [[nodiscard]] virtual double header_height() const { return 0; }
  virtual void paint_header(QPainter& /*p*/, graph::Vertex /*v*/, const QRectF& /*rect*/) {}
  [[nodiscard]] virtual double header_trailing(graph::Vertex /*v*/) { return 0; }
  /// Whether the view's `button`th header button does anything on `v`: it's left out where not.
  [[nodiscard]] virtual bool has_button(graph::Vertex /*v*/, int /*button*/) const { return true; }
  /// A card's name (an address, a function's name) and second line (its size, its calls).
  [[nodiscard]] virtual QString name(graph::Vertex v) = 0;
  [[nodiscard]] virtual QString summary(graph::Vertex /*v*/) { return {}; }
  /// What the graph's search looks through.
  [[nodiscard]] virtual QString text(graph::Vertex v) = 0;
};

/// How far down a shape one line of text goes: its middle, but lower in a triangle on its base and
/// higher in one on its point, where they're wide enough for it.
[[nodiscard]] double text_middle(VertexShape shape, const QRectF& rect);

/// Lines of text in each vertex, in one font: program graphs', scripts' and tests' content.
class TextGraphContent : public GraphContent {
 public:
  TextGraphContent(std::vector<QStringList> lines, std::vector<QString> names, QFont font);
  void paint_rows(QPainter& p, graph::Vertex v, const QRectF& rect) override;
  [[nodiscard]] std::vector<float> row_lengths(graph::Vertex v) override;
  [[nodiscard]] double line_height() const override { return line_height_; }
  [[nodiscard]] QString name(graph::Vertex v) override;
  [[nodiscard]] QString text(graph::Vertex v) override;
  /// Each vertex's size for its lines, for the layout.
  [[nodiscard]] std::vector<graph::Size> sizes() const;

 private:
  std::vector<QStringList> lines_;
  std::vector<QString> names_;
  QFont font_;
  double line_height_ = 16, char_width_ = 8, ascent_ = 12;
};

/// A laid-out graph on screen, any graph's: drawn with QPainter, only what's in view
/// (a grid index), at the detail the zoom allows, its vertices' drawings cached; panned and
/// zoomed as Ghidra's options say (graph.view.*); a focused vertex, a selection, the one under
/// the mouse, highlighted edges, search hits; a floating bar of tools and a map in corners.
class GraphView : public QWidget {
  Q_OBJECT

 public:
  explicit GraphView(settings::Store& store, QWidget* parent = nullptr);
  ~GraphView() override;

  /// Shows a graph, as graph.view.on_open says. The view keeps both.
  void set_scene(std::shared_ptr<const GraphScene> scene, std::shared_ptr<GraphContent> content);
  [[nodiscard]] const GraphScene* scene() const { return scene_.get(); }
  /// Where things are now: the scene's layout, with vertices moved by hand since.
  [[nodiscard]] const graph::Layout& layout() const { return layout_; }
  /// Moves a vertex (its top left), its edges routed again simply.
  void move_vertex(graph::Vertex v, graph::Point top_left);
  [[nodiscard]] GraphContent* content() const { return content_.get(); }

  [[nodiscard]] double zoom() const { return scale_; }
  /// An edge's points as drawn: its route, with a jog too narrow for its two bends drawn straight.
  [[nodiscard]] const std::vector<graph::Point>& drawn_route(graph::EdgeId e) const { return routes_.at(e); }
  /// Zooms to `z` (clamped), keeping `anchor` (a point in the view) where it is.
  void set_zoom(double z, std::optional<QPointF> anchor = std::nullopt);
  void zoom_in();
  void zoom_out();
  /// The whole graph in view (no closer than actual size), and kept so as the view changes size,
  /// till it's zoomed or moved.
  void fit();
  [[nodiscard]] bool fitted() const { return fitted_; }
  /// Actual size, about the focused vertex or the middle of the view.
  void actual_size();
  /// Brings `v` to the middle of the view, smoothly if graph.view.animation is on.
  void center_on(graph::Vertex v);
  /// Scrolls just enough to bring `v` into view.
  void ensure_visible(graph::Vertex v);
  /// The scene point at the view's top left.
  [[nodiscard]] QPointF origin() const { return origin_; }
  /// Where the view is, or is on its way to.
  [[nodiscard]] QPointF destination() const;
  void set_origin(QPointF origin);

  [[nodiscard]] graph::Vertex focused() const { return focus_; }
  /// Whether a click lit the focused vertex, fading all but it, its neighbors and its edges:
  /// till Esc, a click on the empty canvas, another scene, or the focus moved from outside.
  [[nodiscard]] bool spotlit() const { return spotlight_ && focus_ != graph::kNoVertex; }
  void clear_spotlight();
  /// A vertex's header buttons (the function graph's color, fold and group), at the top
  /// right of the vertex the mouse is over or that has the focus (or of every vertex, or none),
  /// at full detail: Lucide icons with their tips, as big as the header has room for, and none
  /// once that's too small to hit. header_clicked() says which one was clicked.
  struct HeaderButton {
    std::string icon;
    QString tip;
  };
  enum class HeaderShow : std::uint8_t { Hover, Always, Never };
  void set_header_buttons(std::vector<HeaderButton> buttons);
  void set_header_show(HeaderShow show);
  /// Where a vertex's header button is in the view, while it's shown; an empty rectangle if not.
  [[nodiscard]] QRectF header_button_rect(graph::Vertex v, int button) const;
  /// How much of a header's right end its buttons take at actual size, a gap before them
  /// included (none where there are none): what a header leaves free for them.
  [[nodiscard]] double header_buttons_width() const;
  /// Moves the focus from outside the graph (the listing's cursor): another vertex ends the
  /// spotlight.
  void set_focused(graph::Vertex v, bool reveal = true);
  [[nodiscard]] std::vector<graph::Vertex> selected() const;
  void set_selected(const std::vector<graph::Vertex>& vertices);
  [[nodiscard]] graph::Vertex hovered() const { return hover_; }

  /// Edges to draw highlighted: those for the vertex under the mouse, and the focused one's.
  void set_highlighted(std::vector<graph::EdgeId> hover, std::vector<graph::EdgeId> focus);
  /// The edges drawn highlighted for the vertex under the mouse (`hovered`) or the focused one.
  [[nodiscard]] std::vector<graph::EdgeId> highlighted_edges(bool hovered) const;
  /// Vertices a search found, and the one stepped to.
  void set_marked(const std::vector<graph::Vertex>& hits, graph::Vertex current);
  /// The graph's own find bar, over its top right corner: it marks the vertices whose text has
  /// what's looked for, and steps through them.
  [[nodiscard]] FindBar& find_bar();
  void select_all();

  /// Moves the focus along an out-edge (the `which`th, or the straight one first), an in-edge,
  /// or to the next or previous vertex in the graph's order.
  void follow_out(int which = -1);
  void follow_in(int which = -1);
  void step(int by);

  [[nodiscard]] GraphDetail detail() const { return detail_at(scale_); }
  [[nodiscard]] GraphDetail detail_at(double scale) const;
  [[nodiscard]] QPointF to_scene(QPointF view) const { return view / scale_ + origin_; }
  [[nodiscard]] QPointF to_view(QPointF scene) const { return (scene - origin_) * scale_; }
  [[nodiscard]] QRectF vertex_rect(graph::Vertex v) const;
  /// The vertex at a point of the scene, or kNoVertex.
  [[nodiscard]] graph::Vertex vertex_at(QPointF scene_point) const;

  /// A vertex's own fill (a block's listing color), over the scene's; none for the theme's.
  void set_vertex_color(graph::Vertex v, std::optional<QColor> color);
  /// What the overlays draw on each vertex, over its fill; none for a vertex past the
  /// end. A new scene starts with none.
  void set_overlays(std::vector<VertexOverlay> overlays);
  [[nodiscard]] const VertexOverlay* overlay(graph::Vertex v) const { return v < overlays_.size() ? &overlays_[v] : nullptr; }
  /// Draws a vertex again, its cached drawing dropped (its content changed: the cursor's row).
  void invalidate(graph::Vertex v);
  /// Every vertex's drawing dropped (the content changed throughout).
  void invalidate_all();

  /// Where an edge's label is drawn, in the scene: clear of everything else, where its edge runs
  /// alone. Empty for one that has none, or no room.
  [[nodiscard]] QRectF label_rect(graph::EdgeId e);
  /// Whether labels are drawn at this zoom: they shrink with the graph, and go once they're too
  /// small to read (graph.view.label_px).
  [[nodiscard]] bool labels_shown(double scale) const;
  /// A label's height at actual size, and the room it needs over or under an edge's runs across:
  /// what a layout is asked to keep for one.
  [[nodiscard]] static double label_room(settings::Store& store);

  /// The key's rows: each color in the graph now and its name.
  struct KeyRow {
    QColor color;
    QString name;
    bool vertex = false, dashed = false;
  };
  [[nodiscard]] std::vector<KeyRow> key() const;

  /// Draws `scene_rect` of the graph onto `p` at `scale`, every vertex at the detail that scale
  /// allows, without the caches: for exporting the view or the whole graph.
  void render(QPainter& p, const QRectF& scene_rect, double scale);

  /// What the last paint drew, and how long it took: for tests and `--bench`.
  struct Stats {
    int vertices = 0, edges = 0, cached = 0, rendered = 0;
    double ms = 0, edges_ms = 0;
    bool overview = false;  ///< drawn from the zoomed-out image of the whole graph
  };
  [[nodiscard]] const Stats& last_paint() const { return stats_; }
  [[nodiscard]] QWidget* satellite() const;
  /// The floating bar on the canvas: zoom out, the zoom (a click: actual size), zoom in, fit, the
  /// map and the key; a tab puts its own controls first (add_tool). Where the view is too narrow
  /// for all of it, its parts go in turn, fit last.
  [[nodiscard]] QWidget* tools() const;
  /// `narrow`: what stands in for `w` where there's no room for it.
  void add_tool(QWidget* w, QWidget* narrow = nullptr);
  /// The buttons of `switched` (a segmented_switch) as a tool; in a narrow view, one button with
  /// a menu of them.
  void add_choice(QWidget* switched, QButtonGroup* buttons);
  /// Says at the bar's end that part of the graph is left out: how many of how many ("4", "16"),
  /// and of what ("blocks"), with a cross that asks for the rest (everything_requested).
  void set_part_shown(int shown, int total, const QString& what);
  void set_all_shown();
  /// Whether this view may show its satellite at all (graph.satellite still has the last word):
  /// off for a narrow view, as the Compare tab's side-by-side panes are.
  void set_satellite_allowed(bool on);

 Q_SIGNALS:
  void focus_changed(graph::Vertex v);
  /// One of a vertex's header buttons was clicked.
  void header_clicked(graph::Vertex v, int button);
  void vertex_activated(graph::Vertex v);
  /// A click in a vertex, where in it (from its top left, in scene units).
  void vertex_clicked(graph::Vertex v, QPointF at);
  /// A vertex dragged to a new place by hand (its top left).
  void vertex_moved(graph::Vertex v, graph::Point top_left);
  void selection_changed();
  void hovered_changed(graph::Vertex v);
  void context_menu_requested(graph::Vertex v, QPoint global);
  void view_changed();
  /// set_scene showed another scene (or none).
  void scene_changed();
  /// The bar's "4 of 16 blocks" was clicked: all of them.
  void everything_requested();

 protected:
  void paintEvent(QPaintEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mouseReleaseEvent(QMouseEvent* event) override;
  void mouseDoubleClickEvent(QMouseEvent* event) override;
  void wheelEvent(QWheelEvent* event) override;
  void leaveEvent(QEvent* event) override;
  void contextMenuEvent(QContextMenuEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  bool event(QEvent* event) override;

 private:
  class Satellite;
  friend class Satellite;
  class Tools;
  friend class Tools;
  struct Cached {
    int bucket = 0;
    QPixmap pixmap;
    std::list<graph::Vertex>::iterator lru;
  };

  void read_settings();
  /// The focus moved within the graph (a click, a key): the spotlight, if on, goes with it.
  void move_focus(graph::Vertex v, bool reveal);
  /// Per vertex, while spotlit: the focused vertex and its neighbors, drawn in full.
  [[nodiscard]] std::vector<char> lit_vertices() const;
  /// A floating thing's soft shadow, round `r` (in the view).
  void paint_float_shadow(QPainter& p, const QRectF& r);
  /// The bar, the map and the find bar, each in its corner.
  void place_floats();
  void place_find_bar();
  /// The whole graph is in the view.
  [[nodiscard]] bool whole_in_view() const;
  /// The find bar's: marks what has its text (what's wrong with an expression that can't be read,
  /// empty otherwise), and steps through what's marked.
  QString find(const QString& text, bool case_sensitive, bool regex);
  void mark_found();
  void find_next(bool forward, bool from_focus);
  /// What the edge or the label at a point of the scene is, for its tip.
  [[nodiscard]] QString edge_tip(QPointF scene_point) const;
  /// How far down the graph starts, in pixels, to clear the bar.
  [[nodiscard]] double top_margin() const;
  void build_index();
  void straighten_routes();
  /// Puts the edges' labels in their places, once a scene and again after a vertex moves.
  void place_labels();
  [[nodiscard]] graph::EdgeId edge_at(QPointF scene_point, double within) const;
  void clamp_origin();
  [[nodiscard]] QPointF clamped(QPointF origin) const;
  [[nodiscard]] double min_zoom() const;
  [[nodiscard]] double fit_zoom() const;
  void animate_to(QPointF origin);
  void interacting();
  void set_hover(graph::Vertex v);
  [[nodiscard]] QColor color(const char* token) const;
  /// The theme's graph colors, resolved once per theme and scene rather than every frame.
  void refresh_colors();
  /// The height of the header `v` has: a card's, where the content gives it one.
  [[nodiscard]] double header_of(graph::Vertex v) const;
  /// What's drawn inside vertex `v` at full detail, its header and its rows, in `rect` (the
  /// vertex at its top left).
  void paint_inside(QPainter& p, graph::Vertex v, const QRectF& rect);
  /// The canvas's dots, a fixed size on screen, every so many scene units.
  void paint_canvas(QPainter& p);
  /// The vertices' soft shadows, under all of them.
  void paint_shadows(QPainter& p, const std::vector<graph::Vertex>& vertices, double scale);
  [[nodiscard]] const QPixmap& shadow_pixmap();
  /// Calls `f` once for each vertex (edge) whose cells meet `r`.
  template <class F>
  void for_vertices(const QRectF& r, F&& f) const;
  template <class F>
  void for_edges(const QRectF& r, F&& f) const;
  /// Which edges, and whether the view's state (focus, selection, highlights) shows.
  enum class Layer { All, Plain, Marked };
  /// `spot`: the spotlight's fading, on screen only.
  void paint_scene(QPainter& p, const QRectF& visible, double scale, bool use_cache, Layer layer = Layer::All, bool spot = false);
  void paint_edges(QPainter& p, const QRectF& visible, double scale, GraphDetail detail, Layer layer = Layer::All, bool spot = false);
  void paint_vertex(QPainter& p, graph::Vertex v, double scale, GraphDetail detail, bool use_cache, bool plain = false);
  /// Zoomed out: the whole graph drawn once as an image at this zoom, what's marked drawn over
  /// it. False when the image would be too big.
  [[nodiscard]] bool paint_overview(QPainter& p, GraphDetail detail);
  [[nodiscard]] const QPixmap* cached_rows(graph::Vertex v, double scale);
  /// The focus to the next vertex that way, along an edge where one goes; with none, the canvas moves.
  void step_focus(int across, int down);
  void drop_cache();

  settings::Store& store_;
  settings::Store::Subscription subscription_;
  std::shared_ptr<const GraphScene> scene_;
  graph::Layout layout_;  ///< the scene's, as vertices are moved
  std::vector<std::vector<graph::Point>> routes_;  ///< each edge as drawn: its route, a jog narrower than its bends straightened
  std::vector<QRectF> label_rects_;                ///< per edge, or empty: not placed yet
  QFont label_font_;                               ///< at actual size
  std::shared_ptr<GraphContent> content_;
  double scale_ = 1;
  QPointF origin_;
  bool fitted_ = false;  ///< fitted, and neither zoomed nor moved since
  graph::Vertex focus_ = graph::kNoVertex, hover_ = graph::kNoVertex, current_hit_ = graph::kNoVertex;
  int hot_button_ = -1;  ///< the hovered vertex's header button under the mouse
  std::vector<char> selected_, hits_, hover_edges_, focus_edges_;
  std::vector<std::optional<QColor>> vertex_colors_;  ///< fills set since the scene, over its own
  std::vector<VertexOverlay> overlays_;               ///< per vertex, or fewer: the overlays' marks

  // The grid index: square cells of kCell scene units.
  std::unordered_map<std::int64_t, std::vector<graph::Vertex>> vertex_cells_;
  std::unordered_map<std::int64_t, std::vector<graph::EdgeId>> edge_cells_;
  mutable std::vector<std::uint32_t> vertex_stamp_, edge_stamp_;
  mutable std::uint32_t stamp_ = 0;

  struct Colors {
    QColor background, vertex, border, text, entry, exit, focus, selected, hover, greek, quiet, hit, current, satellite, satellite_view, band, group, header, rule, dot, shadow;
  };
  Colors colors_;
  QPixmap shadow_, dot_;  ///< a vertex's shadow to stretch, and a canvas dot, for the colors now
  std::vector<QColor> edge_colors_;  ///< per edge, its token's color
  std::uint64_t colors_generation_ = ~std::uint64_t{0};
  std::unordered_map<graph::Vertex, QStaticText> card_text_;  ///< cards' names, laid out once
  QFont card_font_;

  struct Overview {
    QPixmap pixmap;
    double scale = 0;
    std::uint64_t generation = 0;
  };
  Overview overview_;

  // Cached drawings of vertices' rows, most recently used first.
  std::unordered_map<graph::Vertex, Cached> cache_;
  std::list<graph::Vertex> lru_;
  std::size_t cache_bytes_ = 0;
  std::uint64_t theme_generation_ = 0;
  bool interacting_ = false;
  QTimer* settle_ = nullptr;
  QVariantAnimation* animation_ = nullptr;

  // Mouse.
  enum class Drag { None, Pan, Band, Move, Header };
  std::vector<HeaderButton> header_buttons_;
  HeaderShow header_show_ = HeaderShow::Hover;
  [[nodiscard]] bool shows_header(graph::Vertex v) const;
  graph::Vertex dragged_ = graph::kNoVertex;
  graph::Point dragged_from_;
  Drag drag_ = Drag::None;
  QPoint press_;
  QPointF press_origin_;
  QRect band_;
  bool moved_ = false;

  // Settings, read when they change.
  bool animation_on_ = true, mouse_relative_ = true, wheel_pans_ = false, popups_ = true, satellite_on_ = true, satellite_allowed_ = true, tools_on_ = true;
  bool spotlight_ = false;
  QString on_open_ = QStringLiteral("fit");
  double readable_px_ = 7, greek_px_ = 1.5, label_px_ = 9, max_zoom_ = 4, edge_width_ = 1.5;
  int card_px_ = 48, satellite_size_ = 200;
  QString satellite_corner_ = QStringLiteral("bottom-right");
  std::size_t cache_limit_ = 64u << 20;

  Satellite* satellite_ = nullptr;
  Tools* tools_ = nullptr;
  FindBar* find_bar_ = nullptr;
  std::function<bool(const QString&)> finds_;  ///< whether a vertex's text has what's looked for; none for nothing
  QPixmap float_shadow_;  ///< the floats' shadow to stretch, for the colors now
  Stats stats_;
};

/// Writes what `view` shows, the whole graph at actual size as the view draws it, as an image
/// by the path's extension: .png, .svg or .pdf.
[[nodiscard]] Result<void> export_image(GraphView& view, const QString& path, const QString& title);

}  // namespace geryon::ui
