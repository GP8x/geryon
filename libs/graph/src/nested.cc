#include "geryon/graph/nested.hh"

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>

namespace geryon::graph {

namespace {

using Kind = Structure::Kind;

constexpr std::array<std::string_view, 15> kNames = {"plain",     "basic",    "graph",   "copy",   "goto",
                                                     "multigoto", "list",     "condition", "properif", "ifelse",
                                                     "ifgoto",    "whiledo",  "dowhile", "switch", "infloop"};

// DecompilerNestedLayout's constants.
constexpr double kEdgeSpacing = 5;                                     // EDGE_SPACING
constexpr double kArticulationPadding = 20;                            // VERTEX_TO_EDGE_ARTICULATION_PADDING
constexpr double kAvoidancePadding = kArticulationPadding - kEdgeSpacing;  // VERTEX_TO_EDGE_AVOIDANCE_PADDING
constexpr double kDistanceMultiplier = 20;                             // EDGE_ENDPOINT_DISTANCE_MULTIPLIER
constexpr double kBorder = kEdgeSpacing;                               // VERTEX_BORDER_THICKNESS
constexpr double kIncomingFromLeft = kEdgeSpacing;                     // EDGE_OFFSET_INCOMING_FROM_LEFT
constexpr double kCondenseFactor = .3;                                 // getCondenseFactor
constexpr double kClosenessHeight = 50;
// GraphViewerUtils' spacing of a grid's rows and columns.
constexpr double kRowSpacing = 50, kRowSpacingCondensed = 25, kColumnSpacing = 50, kColumnSpacingCondensed = 10;

struct Canceled {};

/// The tree as DecompilerNestedLayout builds it from the decompiler's (its DecompilerBlock
/// classes): Copy leaves and the graph kinds; a plain or basic leaf isn't a BlockGraph or a
/// BlockCopy there, so it's dropped.
class Tree {
 public:
  explicit Tree(const Structure& s) : s_(s), row_(s.nodes.size(), -1), col_(s.nodes.size(), -1) {
    if (s.nodes.empty()) return;
    set_col(0, 0);
    int row = 0;
    set_rows(0, row);
  }

  [[nodiscard]] std::vector<int> kids(int n) const {
    std::vector<int> out;
    for (const int c : s_.nodes[static_cast<std::size_t>(n)].children) {
      const Kind k = s_.nodes[static_cast<std::size_t>(c)].kind;
      if (k != Kind::Plain && k != Kind::Basic) out.push_back(c);
    }
    return out;
  }
  [[nodiscard]] bool leaf(int n) const { return s_.nodes[static_cast<std::size_t>(n)].kind == Kind::Copy; }
  [[nodiscard]] int row(int n) const { return row_[static_cast<std::size_t>(n)]; }
  [[nodiscard]] int col(int n) const { return col_[static_cast<std::size_t>(n)]; }
  [[nodiscard]] int parent(int n) const { return s_.nodes[static_cast<std::size_t>(n)].parent; }
  [[nodiscard]] Vertex vertex(int n) const { return s_.nodes[static_cast<std::size_t>(n)].vertex; }
  /// The leaves in the tree's order (getBlock's search order, and the rows').
  [[nodiscard]] std::vector<int> leaves() const {
    std::vector<int> out;
    if (!s_.nodes.empty()) collect(0, out);
    return out;
  }
  /// getParentLoop: the nearest while or do loop holding it. The root is a plain graph whatever
  /// the decompiler's root is, as DecompilerNestedLayout makes it.
  [[nodiscard]] int parent_loop(int n) const {
    for (int p = leaf(n) ? parent(n) : n; p > 0; p = parent(p)) {
      const Kind k = s_.nodes[static_cast<std::size_t>(p)].kind;
      if (k == Kind::WhileDo || k == Kind::DoWhile) return p;
    }
    return -1;
  }
  /// getName, for labeling edges: a list goes by its parent's.
  [[nodiscard]] std::string name(int n) const {
    while (n > 0) {
      switch (s_.nodes[static_cast<std::size_t>(n)].kind) {
        case Kind::List: n = parent(n); continue;
        case Kind::Condition: return "Condition";
        case Kind::WhileDo: return "While Loop";
        case Kind::DoWhile: return "Do Loop";
        case Kind::ProperIf:
        case Kind::IfGoto: return "If";
        case Kind::IfElse: return "If / Else";
        case Kind::Switch: return "Switch";
        default: return {};
      }
    }
    return {};
  }

 private:
  void collect(int n, std::vector<int>& out) const {
    for (const int c : kids(n)) {
      if (leaf(c)) {
        out.push_back(c);
      } else {
        collect(c, out);
      }
    }
  }
  // setCol: a list's children level with it, a condition's each one further in, a do-loop's all
  // in, and anything else's first level and the rest in.
  void set_col(int n, int col) {
    col_[static_cast<std::size_t>(n)] = col;
    if (leaf(n)) return;
    const Kind k = n == 0 ? Kind::Graph : s_.nodes[static_cast<std::size_t>(n)].kind;
    const std::vector<int> children = kids(n);
    for (std::size_t i = 0; i < children.size(); ++i) {
      int c = col;
      if (k == Kind::Condition) {
        c = col + static_cast<int>(i);
      } else if (k == Kind::DoWhile) {
        c = col + 1;
      } else if (k != Kind::List) {
        c = i == 0 ? col : col + 1;
      }
      set_col(children[i], c);
    }
  }
  void set_rows(int n, int& row) {
    for (const int c : kids(n)) {
      if (leaf(c)) {
        row_[static_cast<std::size_t>(c)] = row++;
      } else {
        set_rows(c, row);
      }
    }
  }

  const Structure& s_;
  std::vector<int> row_, col_;
};

/// Vertex2d: a vertex's place, centered.
struct Box {
  int row = 0, col = 0;
  double cx = 0, cy = 0, w = 0, h = 0;
  [[nodiscard]] double left() const { return cx - w / 2; }
  [[nodiscard]] double right() const { return cx + w / 2; }
  [[nodiscard]] double top() const { return cy - h / 2; }
  [[nodiscard]] double bottom() const { return cy + h / 2; }
  [[nodiscard]] Rect rect() const { return {left(), top(), w, h}; }
};

bool inside(const Rect& r, Point p) { return p.x >= r.x && p.x <= r.right() && p.y >= r.y && p.y <= r.bottom(); }

/// Where the segment from `p` (inside `r`) to `q` (outside) leaves `r`.
Point exit_point(Point p, Point q, const Rect& r) {
  double t = 1;
  const double dx = q.x - p.x, dy = q.y - p.y;
  if (dx > 0) t = std::min(t, (r.right() - p.x) / dx);
  if (dx < 0) t = std::min(t, (r.x - p.x) / dx);
  if (dy > 0) t = std::min(t, (r.bottom() - p.y) / dy);
  if (dy < 0) t = std::min(t, (r.y - p.y) / dy);
  t = std::clamp(t, 0.0, 1.0);
  return {p.x + dx * t, p.y + dy * t};
}

class Router {
 public:
  Router(std::vector<Box>& boxes, std::vector<std::vector<Vertex>>& grid, std::vector<double>& col_x, std::vector<double>& col_w,
         const NestedOptions& options)
      : boxes_(boxes), grid_(grid), col_x_(col_x), col_w_(col_w), options_(options) {
    // The articulations' distance from a vertex, less by the share condensing takes back.
    edge_offset_ = options.condensed ? static_cast<int>(kArticulationPadding * (1 - kCondenseFactor)) : kArticulationPadding;
  }

  [[nodiscard]] bool simple() const { return !options_.route_around; }

  /// Vertex2dFactory.get(row, column): what's in that cell.
  [[nodiscard]] const Box* at(int row, int col) const {
    if (row < 0 || col < 0 || row >= static_cast<int>(grid_.size())) return nullptr;
    const auto& cells = grid_[static_cast<std::size_t>(row)];
    if (col >= static_cast<int>(cells.size()) || cells[static_cast<std::size_t>(col)] == kNoVertex) return nullptr;
    return &boxes_[cells[static_cast<std::size_t>(col)]];
  }
  /// LayoutLocationMap.getColumnContaining: the last column starting at or before `x`.
  [[nodiscard]] int column_containing(double x) const {
    int found = 0;
    for (std::size_t i = 0; i < col_x_.size(); ++i) {
      if (static_cast<int>(x) < col_x_[i]) break;
      found = static_cast<int>(i);
    }
    return found;
  }
  [[nodiscard]] double padded_width(int col) const {
    const double w = col >= 0 && col < static_cast<int>(col_w_.size()) ? col_w_[static_cast<std::size_t>(col)] : 0;
    return w + (options_.condensed ? kColumnSpacingCondensed : kColumnSpacing);
  }
  [[nodiscard]] double column_x(int col) const {
    if (col < static_cast<int>(col_x_.size())) return col_x_[static_cast<std::size_t>(col)];
    // LayoutLocationMap.nextColumn: one past the last starts where it ends.
    return column_x(col - 1) + padded_width(col - 1);
  }

  /// routeUpwardLoop: up the right of the whole loop, past anything in its way.
  std::vector<Point> upward_loop(const Box& start, const Box& end, const std::vector<Vertex>& loop_vertices) {
    const Box* rightmost_loop = nullptr;
    for (const Vertex v : loop_vertices) {
      if (rightmost_loop == nullptr || boxes_[v].right() > rightmost_loop->right()) rightmost_loop = &boxes_[v];
    }
    const int first_row = std::min(start.row, end.row), last_row = std::max(start.row, end.row);
    const int first_col = std::min(start.col, end.col);
    int last_col = std::max(start.col, end.col);
    if (rightmost_loop != nullptr) last_col = std::max(last_col, rightmost_loop->col);
    // Anything inside the loop's bounds but not of it (the decompiler's gotos) moves the line too.
    const Box* rightmost = nullptr;
    for (int r = first_row; r <= last_row; ++r) {
      for (int c = first_col; c <= last_col; ++c) {
        const Box* b = at(r, c);
        if (b != nullptr && (rightmost == nullptr || b->right() > rightmost->right())) rightmost = b;
      }
    }
    if (rightmost == nullptr) rightmost = &start;
    const double right_side = rightmost->right() + kColumnSpacing;
    double x = std::min(right_side, column_x(rightmost->col + 1) - kColumnSpacingCondensed);
    // routeLoopEdge
    x += last_row - first_row;
    return {{x, start.cy}, {x, end.cy}};
  }

  /// routeToTheRightGoingUpwards: out of the start's right, into the end's right.
  void right_upwards(const Box& start, const Box& end, std::vector<Point>& a) {
    const int delta = start.row - end.row;
    double spacing = delta * (simple() ? 1 : kDistanceMultiplier);
    if (options_.condensed) spacing *= 2;
    const double x1 = start.cx;
    const double y1 = std::min(start.top() + kBorder + spacing, start.cy - kBorder);
    a.push_back({x1, y1});
    const double x2 = start.right() + kBorder + spacing;
    a.push_back({x2, y1});
    around_column(start, end, a, x2);
    const double y3 = std::max(end.bottom() - kBorder - spacing, end.cy + kBorder);
    a.push_back({x2, y3});
    a.push_back({end.cx, y3});
  }

  /// routeDownward: straight down the left, back to the code's main line.
  void downward(const Box& start, const Box& end, std::vector<Point>& a) {
    const int delta = end.row - start.row;
    const double spacing = delta * kDistanceMultiplier;
    const double x1 = start.cx - spacing;
    a.push_back({x1, start.cy});
    a.push_back({x1, end.cy});
    const double x3 = end.cx - spacing;
    around_column(start, end, a, x3);
    a.push_back({x3, end.cy});
    a.push_back({end.cx, end.cy});
  }

  /// routeToTheLeft: out of the start's bottom, into the end's top towards its right.
  void left(const Box& start, const Box& end, std::vector<Point>& a) {
    const int delta = end.row - start.row;
    const double spacing = delta * (simple() ? 1 : kDistanceMultiplier);
    double x1 = start.cx - kBorder - spacing;
    x1 = std::max(x1, start.left() + kBorder);
    const double end_right = end.right() - kBorder;
    x1 = std::max(x1, end_right);
    a.push_back({x1, start.cy});
    const double y2 = start.bottom() + edge_offset_;
    a.push_back({x1, y2});
    double x3 = end_right - kBorder - spacing;
    // usesEdgeArticulations is always true here, so the offset always applies.
    x3 = std::max(x3, end.cx + kBorder + kIncomingFromLeft);
    a.push_back({x3, y2});
    around_column(start, end, a, x3);
    a.push_back({x3, end.cy});
  }

  /// routeToTheRight: out of the start's right, down, into the end's left.
  void right(const Box& start, const Box& end, std::vector<Point>& a) {
    const int delta = std::abs(end.row - start.row);
    const double spacing = delta * (simple() ? 1 : kDistanceMultiplier);
    double x1 = start.right() - kBorder - spacing;
    x1 = std::min(x1, end.left() - edge_offset_);
    x1 = std::max(x1, start.cx + kBorder);
    a.push_back({x1, start.cy});
    double y2 = end.top() + kBorder + spacing;
    y2 = std::min(y2, end.cy - kBorder);
    a.push_back({x1, y2});
    around_column(start, end, a, x1);
    a.push_back({x1, end.cy});
    a.push_back({end.cx, end.cy});
  }

 private:
  /// routeAroundColumnVertices: with Route Edges Around Vertices, round each vertex in the
  /// edge's way.
  void around_column(const Box& start, const Box& end, std::vector<Point>& a, double edge_x) {
    if (simple()) return;
    bool down = true;
    int first_row = start.row, last_row = end.row;
    if (first_row > last_row) {
      down = false;
      std::swap(first_row, last_row);
    }
    const int first_col = std::min(start.col, end.col);
    int last_col = std::max(start.col, end.col);
    if (down) {
      last_row -= 1;
      last_col -= 1;
      if (start.col <= end.col) first_row += 1;
    } else {
      // Going up swings out to the right: take in the column out there.
      last_col = column_containing(edge_x);
    }
    std::vector<const Box*> check;
    for (int r = first_row; r <= last_row; ++r) {
      for (int c = first_col; c <= last_col; ++c) {
        if (const Box* b = at(r, c)) check.push_back(b);
      }
    }
    // From the start vertex, so the articulations' adjustments are right.
    if (!down) std::ranges::reverse(check);
    const int delta = last_row - first_row;
    for (const Box* other : check) {
      const double spacing = kAvoidancePadding + delta;
      const double to_edge = edge_offset_;
      const double exaggeration = options_.condensed ? 4 : 1;
      // An edge going up always goes round to the right.
      const bool going_left = down && edge_x < other->cx;
      const double side = going_left ? other->left() : other->right();
      const bool clips = going_left ? edge_x >= side : edge_x < side;
      if (!clips) continue;
      double y = down ? other->top() - to_edge : other->bottom() + to_edge;
      a.push_back({edge_x, y});
      if (a.size() > 2) {
        // Close to the last bend: drop that bend and the one before, so the edge moves out whole.
        const double previous_y = a[a.size() - 2].y;
        const double gap = down ? y - previous_y : previous_y - y;
        if (gap < kClosenessHeight) {
          a.pop_back();
          a.pop_back();
          y = a.back().y;
        }
      }
      const double offset = std::max(to_edge, spacing) * exaggeration;
      const double x = going_left ? side - offset : side + offset;
      a.push_back({x, y});
      y = down ? other->bottom() + to_edge : other->top() - to_edge;
      a.push_back({x, y});
      a.push_back({edge_x, y});
    }
  }

  std::vector<Box>& boxes_;
  std::vector<std::vector<Vertex>>& grid_;
  std::vector<double>& col_x_;
  std::vector<double>& col_w_;
  const NestedOptions& options_;
  double edge_offset_ = kArticulationPadding;
};

/// The polyline from center to center cut to run from the source's border to the target's.
std::optional<std::vector<Point>> clip(const std::vector<Point>& points, const Rect& from, const Rect& to) {
  std::size_t i = 0;
  while (i + 1 < points.size() && inside(from, points[i + 1])) ++i;
  std::size_t j = points.size() - 1;
  while (j > 0 && inside(to, points[j - 1])) --j;
  if (i + 1 >= points.size() || j == 0 || i >= j) return std::nullopt;
  std::vector<Point> out;
  out.push_back(exit_point(points[i], points[i + 1], from));
  for (std::size_t k = i + 1; k < j; ++k) out.push_back(points[k]);
  out.push_back(exit_point(points[j], points[j - 1], to));
  // No repeats, and no points in the middle of a straight run.
  std::vector<Point> tidy;
  for (const Point& p : out) {
    if (!tidy.empty() && std::abs(tidy.back().x - p.x) < 1e-9 && std::abs(tidy.back().y - p.y) < 1e-9) continue;
    if (tidy.size() >= 2) {
      const Point& a = tidy[tidy.size() - 2];
      const Point& b = tidy.back();
      const bool vertical = std::abs(a.x - b.x) < 1e-9 && std::abs(b.x - p.x) < 1e-9;
      const bool horizontal = std::abs(a.y - b.y) < 1e-9 && std::abs(b.y - p.y) < 1e-9;
      if (vertical || horizontal) tidy.pop_back();
    }
    tidy.push_back(p);
  }
  if (tidy.size() < 2) return std::nullopt;
  return tidy;
}

}  // namespace

std::string_view kind_name(Structure::Kind kind) { return kNames[static_cast<std::size_t>(kind)]; }

std::optional<Structure::Kind> kind_by_name(std::string_view name) {
  for (std::size_t i = 0; i < kNames.size(); ++i) {
    if (kNames[i] == name) return static_cast<Structure::Kind>(i);
  }
  return std::nullopt;
}

std::string to_text(const Structure& structure) {
  std::string out;
  const auto write = [&](const auto& self, int n) -> void {
    const Structure::Node& node = structure.nodes[static_cast<std::size_t>(n)];
    if (node.kind == Kind::Copy) {
      out += std::to_string(node.vertex);
      return;
    }
    out += kind_name(node.kind);
    out += '(';
    for (std::size_t i = 0; i < node.children.size(); ++i) {
      if (i != 0) out += ',';
      self(self, node.children[i]);
    }
    out += ')';
  };
  if (!structure.nodes.empty()) write(write, 0);
  return out;
}

Result<NestedLayout> nested(const LayoutInput& input, const Structure& structure, const std::vector<std::vector<Vertex>>& blocks,
                            const NestedOptions& options, const std::atomic<bool>* cancel) {
  if (input.graph == nullptr || input.sizes.size() != input.graph->size()) {
    return fail(Errc::InvalidArgument, "a size for each vertex is needed");
  }
  const Digraph& g = *input.graph;
  const std::size_t n = g.size();
  const auto check = [&] {
    if (cancel != nullptr && cancel->load(std::memory_order_relaxed)) throw Canceled{};
  };
  try {
    NestedLayout out;
    out.cells.resize(n);
    out.labels.resize(g.edge_count());
    out.dimmed.resize(g.edge_count(), false);
    out.layout.positions.resize(n);
    out.layout.layers.resize(n, 0);
    out.layout.routes.resize(g.edge_count());
    if (n == 0) return out;

    // What each drawn vertex stands for, and the first in address order (its address).
    Vertex structure_vertices = 0;
    for (const Structure::Node& node : structure.nodes) {
      if (node.kind == Kind::Copy && node.vertex != kNoVertex) structure_vertices = std::max(structure_vertices, node.vertex + 1);
    }
    std::vector<Vertex> drawn_of(std::max<std::size_t>(structure_vertices, blocks.empty() ? n : 0), kNoVertex);
    std::vector<Vertex> rank(n);
    for (Vertex v = 0; v < n; ++v) {
      rank[v] = v;
      if (blocks.empty()) {
        if (v < drawn_of.size()) drawn_of[v] = v;
        continue;
      }
      if (v >= blocks.size() || blocks[v].empty()) continue;
      rank[v] = *std::ranges::min_element(blocks[v]);
      for (const Vertex b : blocks[v]) {
        if (b >= drawn_of.size()) drawn_of.resize(b + 1, kNoVertex);
        drawn_of[b] = v;
      }
    }

    // The grid: a vertex takes its first leaf's cell (getBlock's search).
    const Tree tree(structure);
    std::vector<int> leaf_of(n, -1);
    for (const int leaf : tree.leaves()) {
      const Vertex b = tree.vertex(leaf);
      if (b == kNoVertex || b >= drawn_of.size() || drawn_of[b] == kNoVertex) continue;
      if (leaf_of[drawn_of[b]] < 0) leaf_of[drawn_of[b]] = leaf;
    }
    int rows = 0, cols = 0;
    for (Vertex v = 0; v < n; ++v) {
      if (leaf_of[v] < 0) continue;
      out.cells[v] = {tree.row(leaf_of[v]), tree.col(leaf_of[v])};
      rows = std::max(rows, out.cells[v].row + 1);
      cols = std::max(cols, out.cells[v].column + 1);
    }
    // Not in the structure (it's out of date): below the rest, at the left.
    for (Vertex v = 0; v < n; ++v) {
      if (leaf_of[v] >= 0) continue;
      out.cells[v] = {rows++, 0};
      cols = std::max(cols, 1);
    }
    std::vector<std::vector<Vertex>> grid(static_cast<std::size_t>(rows), std::vector<Vertex>(static_cast<std::size_t>(cols), kNoVertex));
    std::vector<double> row_h(static_cast<std::size_t>(rows), 0), col_w(static_cast<std::size_t>(cols), 0);
    for (Vertex v = 0; v < n; ++v) {
      const auto r = static_cast<std::size_t>(out.cells[v].row), c = static_cast<std::size_t>(out.cells[v].column);
      grid[r][c] = v;
      row_h[r] = std::max(row_h[r], input.sizes[v].h);
      col_w[c] = std::max(col_w[c], input.sizes[v].w);
      out.layout.layers[v] = out.cells[v].row;
    }

    // LayoutLocationMap: rows and columns one after another, each as big as its biggest vertex
    // and padded (a condensed layout's empty rows taking no room).
    std::vector<double> row_y(row_h.size()), col_x(col_w.size());
    double offset = 0;
    for (std::size_t r = 0; r < row_h.size(); ++r) {
      row_y[r] = offset;
      offset += options.condensed ? (row_h[r] == 0 ? 0 : row_h[r] + kRowSpacingCondensed) : row_h[r] + kRowSpacing;
    }
    offset = 0;
    for (std::size_t c = 0; c < col_w.size(); ++c) {
      col_x[c] = offset;
      offset += col_w[c] + (options.condensed ? kColumnSpacingCondensed : kColumnSpacing);
    }
    // getCenteredVertexLocation: condensed, a vertex is centered on its column's start.
    std::vector<Box> boxes(n);
    for (Vertex v = 0; v < n; ++v) {
      Box& b = boxes[v];
      b.row = out.cells[v].row;
      b.col = out.cells[v].column;
      b.w = input.sizes[v].w;
      b.h = input.sizes[v].h;
      const auto c = static_cast<std::size_t>(b.col);
      b.cx = options.condensed ? col_x[c] : col_x[c] + std::floor((col_w[c] + kColumnSpacing) / 2);
      b.cy = row_y[static_cast<std::size_t>(b.row)] + b.h / 2;
    }
    if (options.condensed) {
      // condenseVertices: each pulled towards the middle. A row holds one vertex here, so
      // nothing can come to overlap in one (unclip has nothing to do).
      double lo = std::numeric_limits<double>::max(), hi = std::numeric_limits<double>::lowest();
      for (const Box& b : boxes) {
        lo = std::min(lo, b.left());
        hi = std::max(hi, b.right());
      }
      const double center = (lo + hi) / 2;
      for (Box& b : boxes) b.cx += (center - b.cx) * kCondenseFactor;
    }

    // The edges, routed as Ghidra routes them, then cut to the vertices' borders.
    Router router(boxes, grid, col_x, col_w, options);
    std::vector<int> loop_of(n, -1);
    for (Vertex v = 0; v < n; ++v) {
      if (leaf_of[v] >= 0) loop_of[v] = tree.parent_loop(leaf_of[v]);
    }
    std::vector<std::vector<Vertex>> loop_vertices(structure.nodes.size());
    const auto vertices_of = [&](int loop) -> const std::vector<Vertex>& {
      auto& found = loop_vertices[static_cast<std::size_t>(loop)];
      if (!found.empty()) return found;
      const auto walk = [&](const auto& self, int node) -> void {
        for (const int c : tree.kids(node)) {
          if (!tree.leaf(c)) {
            self(self, c);
            continue;
          }
          const Vertex b = tree.vertex(c);
          if (b != kNoVertex && b < drawn_of.size() && drawn_of[b] != kNoVertex) found.push_back(drawn_of[b]);
        }
      };
      walk(walk, loop);
      std::ranges::sort(found);
      const auto [first, last] = std::ranges::unique(found);
      found.erase(first, last);
      return found;
    };
    for (EdgeId e = 0; e < g.edge_count(); ++e) {
      check();
      const Edge& edge = g.edge(e);
      const Box& start = boxes[edge.from];
      const Box& end = boxes[edge.to];
      EdgeRoute& route = out.layout.routes[e];
      route.back = start.row > end.row;
      if (edge.from == edge.to) {
        // Ghidra draws nothing useful for a block that jumps to itself: a loop on its right.
        const double x = start.right() + kArticulationPadding, y1 = start.cy + start.h / 4, y2 = start.cy - start.h / 4;
        route.points = {{start.right(), y1}, {x, y1}, {x, y2}, {start.right(), y2}};
        route.back = true;
        continue;
      }
      std::vector<Point> bends;
      const int loop = route.back ? loop_of[edge.to] : -1;
      if (loop >= 0) {
        bends = router.upward_loop(start, end, vertices_of(loop));
      } else if (start.col < end.col) {
        router.right(start, end, bends);
      } else if (start.col > end.col) {
        if (start.row < end.row) {
          router.left(start, end, bends);
          out.dimmed[e] = options.dim_returns;
        } else {
          router.right_upwards(start, end, bends);
        }
      } else {
        router.downward(start, end, bends);
        out.dimmed[e] = options.dim_returns;
      }
      std::vector<Point> points;
      points.reserve(bends.size() + 2);
      points.push_back({start.cx, start.cy});
      points.insert(points.end(), bends.begin(), bends.end());
      points.push_back({end.cx, end.cy});
      if (auto cut = clip(points, start.rect(), end.rect())) {
        route.points = std::move(*cut);
      } else {
        route = route_between(start.rect(), end.rect(), start.cx);
        route.back = start.row > end.row;
      }

      // labelEdges: an edge back up a loop is named for the structure it leaves; so is any
      // other, except a fall-through (level or back out) from a block that branches.
      if (leaf_of[edge.from] < 0 || leaf_of[edge.to] < 0) continue;
      const int start_parent = tree.parent(leaf_of[edge.from]);
      if (rank[edge.from] > rank[edge.to] && loop_of[edge.to] >= 0) {
        out.labels[e] = tree.name(start_parent);
        continue;
      }
      const bool fall_through = start.col >= end.col;
      if (fall_through && g.out(edge.from).size() > 1) continue;
      out.labels[e] = tree.name(start_parent);
    }

    // To the origin.
    double min_x = std::numeric_limits<double>::max(), min_y = std::numeric_limits<double>::max();
    double max_x = std::numeric_limits<double>::lowest(), max_y = std::numeric_limits<double>::lowest();
    const auto take = [&](Point p) {
      min_x = std::min(min_x, p.x);
      min_y = std::min(min_y, p.y);
      max_x = std::max(max_x, p.x);
      max_y = std::max(max_y, p.y);
    };
    for (const Box& b : boxes) {
      take({b.left(), b.top()});
      take({b.right(), b.bottom()});
    }
    for (const EdgeRoute& r : out.layout.routes) {
      for (const Point& p : r.points) take(p);
    }
    for (Vertex v = 0; v < n; ++v) out.layout.positions[v] = {boxes[v].left() - min_x, boxes[v].top() - min_y};
    for (EdgeRoute& r : out.layout.routes) {
      for (Point& p : r.points) p = {p.x - min_x, p.y - min_y};
    }
    out.layout.bounds = {0, 0, max_x - min_x, max_y - min_y};
    return out;
  } catch (const Canceled&) {
    return fail(Errc::Canceled, "canceled");
  }
}

}  // namespace geryon::graph
