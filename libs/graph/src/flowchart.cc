// Ghidra's Flow Chart and Flow Chart (Left), ported from its function graph's
// `graph/layout/flowchart` package and what it uses of the visual-graph framework
// (GraphToTreeAlgorithm, GridLocationMap). The phases follow the Java's classes:
//
// - to_tree: GraphToTreeAlgorithm, with FGFlowChartLayout's edge comparator;
// - place: AbstractFlowChartLayout.computeGridLocationMap and its jigsaw merge;
// - route: OrthogonalEdgeRouter, with AbstractFlowChartLayout.getExcludedCols;
// - offsets: EdgeSegmentMap, RowSegment(List) and ColumnSegment / ColSegmentList;
// - size_grid and finish: OrthogonalGridSizer and OrthogonalGridToLayoutMapper.
//
// Where the Java leans on JUNG, Swing or hash order, the comments say what's done instead.

#include "geryon/graph/flowchart.hh"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <tuple>
#include <utility>
#include <vector>

namespace geryon::graph {
namespace {

struct Canceled {};

/// A place on the grid (Ghidra's GridPoint). Vertices sit on odd rows and edges' horizontal runs
/// on even ones; column 0 has no vertex, so an edge can always go round that way.
struct Cell {
  int row = 0, col = 0;
};

/// A span of columns (Ghidra's GridRange), empty until something is added.
struct Span {
  int min = std::numeric_limits<int>::max();
  int max = std::numeric_limits<int>::min();
  void add(int v) {
    min = std::min(min, v);
    max = std::max(max, v);
  }
  [[nodiscard]] bool empty() const { return min > max; }
  [[nodiscard]] bool contains(int v) const { return v >= min && v <= max; }
};

/// A subtree's grid as the jigsaw needs it: each row's leftmost and rightmost vertex column.
/// Ghidra copies a subtree's whole grid into its parent's, quadratic in a deep tree; this keeps
/// the rows bottom first (a parent's rows go on the end), its columns relative to `offset` (a
/// shift is one addition), and merges the shorter of two into the taller.
struct Outline {
  std::vector<Span> rows;  ///< the grid's rows from the bottom up, row 0 (always empty) last
  int offset = 0;
};

// Ghidra's computeShift: how far right `right` must go for an empty column between it and
// `left` in every row they share, both aligned at their top row. It never goes left.
int jigsaw_shift(const Outline& left, const Outline& right) {
  int shift = 0;
  const std::size_t common = std::min(left.rows.size(), right.rows.size());
  for (std::size_t i = 0; i < common; ++i) {
    const Span& l = left.rows[left.rows.size() - 1 - i];
    const Span& r = right.rows[right.rows.size() - 1 - i];
    if (l.empty() || r.empty()) continue;
    const int my_max = l.max + left.offset, other_min = r.min + right.offset;
    if (my_max >= other_min - 1) shift = std::max(shift, my_max - other_min + 2);
  }
  return shift;
}

void unite(Span& into, const Span& from, int delta) {
  if (from.empty()) return;
  into.min = std::min(into.min, from.min + delta);
  into.max = std::max(into.max, from.max + delta);
}

// `right`, moved right by `shift`, merged into `left` (GridLocationMap.add); `left`'s columns
// stay where they were.
void merge(Outline& left, Outline&& right, int shift) {
  if (left.rows.size() < right.rows.size()) {
    right.offset += shift;
    const int delta = left.offset - right.offset;
    for (std::size_t i = 0; i < left.rows.size(); ++i) unite(right.rows[right.rows.size() - 1 - i], left.rows[left.rows.size() - 1 - i], delta);
    left = std::move(right);
    return;
  }
  const int delta = right.offset + shift - left.offset;
  for (std::size_t i = 0; i < right.rows.size(); ++i) unite(left.rows[left.rows.size() - 1 - i], right.rows[right.rows.size() - 1 - i], delta);
}

/// One of an edge's segments: its `index`th, from its `index`th grid point to the next. A route
/// starts and ends with a vertical segment, so even indexes are vertical (Ghidra's
/// ColumnSegment) and odd ones horizontal (RowSegment).
struct Seg {
  EdgeId edge = 0;
  int index = 0;
};

// Where a vertical segment's end turns (Ghidra's RowOrientation; the order is the enum's) and
// where a horizontal one's does (ColumnOrientation).
enum Side { kLeft = 0, kTerminal = 1, kRight = 2 };
enum Turn { kUp = 0, kDown = 1 };

// A stable merge sort by a three-way comparison, as Java's List.sort is stable. The segment
// comparisons follow edges' shapes and Ghidra doesn't prove them a strict weak order, which
// std::stable_sort assumes; this stays in bounds whatever they say.
template <class Compare>
void stable_sort_by(std::vector<Seg>& items, Compare compare) {
  std::vector<Seg> buffer(items.size());
  for (std::size_t width = 1; width < items.size(); width *= 2) {
    for (std::size_t lo = 0; lo < items.size(); lo += 2 * width) {
      const std::size_t mid = std::min(lo + width, items.size()), hi = std::min(lo + 2 * width, items.size());
      std::size_t a = lo, b = mid, out = lo;
      while (a < mid && b < hi) buffer[out++] = compare(items[b], items[a]) < 0 ? items[b++] : items[a++];
      while (a < mid) buffer[out++] = items[a++];
      while (b < hi) buffer[out++] = items[b++];
    }
    items.swap(buffer);
  }
}

class FlowChart {
 public:
  FlowChart(const LayoutInput& input, const FlowChartOptions& options, const std::atomic<bool>* cancel)
      : in_(input), g_(*input.graph), o_(options), cancel_(cancel), n_(g_.size()) {}

  Layout run() {
    find_roots();
    order_edges();
    to_tree();
    place();
    route();
    offsets();
    size_grid();
    return finish();
  }

 private:
  /// An out-edge in the order the tree takes them; `edge` is kNoEdge from the virtual root.
  struct Arc {
    EdgeId edge;
    Vertex to;
  };

  void check() const {
    if (cancel_ != nullptr && cancel_->load(std::memory_order_relaxed)) throw Canceled{};
  }

  [[nodiscard]] LayoutEdge edge_info(EdgeId e) const { return e < in_.edges.size() ? in_.edges[e] : LayoutEdge{}; }
  [[nodiscard]] Size size_of(Vertex v) const { return v < in_.sizes.size() ? in_.sizes[v] : Size{}; }

  // Ghidra lays out from the function's entry alone; a vertex it doesn't reach gets JUNG's lazy
  // default cell, (0, 0), on top of every other one. Here the roots are the input's (or the
  // vertices nothing leads to, or vertex 0), then each vertex they don't reach in vertex order,
  // and when there's more than one they hang under a virtual root, so the jigsaw puts each
  // tree beside the others as siblings; the virtual root is dropped after placing.
  void find_roots() {
    std::vector<char> reached(n_, 0);
    const auto add_root = [&](Vertex r) {
      if (r >= n_ || std::ranges::find(roots_, r) != roots_.end()) return;
      roots_.push_back(r);
    };
    for (Vertex r : in_.roots) add_root(r);
    if (roots_.empty()) {
      for (Vertex v = 0; v < n_; ++v) {
        bool entered = false;
        for (EdgeId e : g_.in(v)) entered = entered || g_.edge(e).from != v;
        if (!entered) add_root(v);
      }
    }
    if (roots_.empty()) add_root(0);
    std::vector<Vertex> queue;
    const auto reach = [&](Vertex r) {
      if (reached[r]) return;
      reached[r] = 1;
      queue.assign(1, r);
      for (std::size_t i = 0; i < queue.size(); ++i) {
        for (EdgeId e : g_.out(queue[i])) {
          const Vertex w = g_.edge(e).to;
          if (!reached[w]) {
            reached[w] = 1;
            queue.push_back(w);
          }
        }
      }
    };
    for (Vertex r : roots_) reach(r);
    for (Vertex v = 0; v < n_; ++v) {
      if (!reached[v]) {
        roots_.push_back(v);
        reach(v);
      }
    }
    virtual_ = roots_.size() > 1;
    top_ = virtual_ ? static_cast<Vertex>(n_) : roots_.front();
    count_ = n_ + (virtual_ ? 1 : 0);
  }

  // FGFlowChartLayout's comparator: fall-throughs (priority 1) before other edges (10). Ghidra's
  // ties keep JUNG's out-edge order, a hash map's; here they go by port, then edge number. The
  // virtual root's edges go in the roots' order.
  void order_edges() {
    out_.assign(count_, {});
    for (Vertex v = 0; v < n_; ++v) {
      std::vector<Arc>& arcs = out_[v];
      for (EdgeId e : g_.out(v)) arcs.push_back({e, g_.edge(e).to});
      const auto key = [&](const Arc& a) {
        const LayoutEdge info = edge_info(a.edge);
        return std::tuple(info.straight ? 1 : 10, info.port, a.edge);
      };
      std::ranges::sort(arcs, [&](const Arc& a, const Arc& b) { return key(a) < key(b); });
    }
    if (virtual_) {
      for (Vertex r : roots_) out_[n_].push_back({kNoEdge, r});
    }
  }

  // GraphToTreeAlgorithm.toTree: a depth-first search from the root, each vertex's edges taken
  // least preferred first, gives a topological order (its reverse postorder); each vertex's
  // depth is its longest path from the root over the edges going forward in that order; and
  // each vertex hangs under the first vertex in that order one level above it with an edge to
  // it. A parent's children are in the comparator's order. Ghidra claims children taking a
  // vertex's edges in JUNG's order; here it's the comparator's, which only matters for
  // parallel edges, which JUNG's graph doesn't have.
  void to_tree() {
    check();
    std::vector<char> visited(count_, 0);
    std::vector<std::pair<Vertex, std::size_t>> stack;
    stack.emplace_back(top_, 0);
    visited[top_] = 1;
    while (!stack.empty()) {
      const Vertex v = stack.back().first;
      const std::vector<Arc>& arcs = out_[v];
      if (stack.back().second < arcs.size()) {
        const Vertex child = arcs[arcs.size() - 1 - stack.back().second++].to;
        if (!visited[child]) {
          visited[child] = 1;
          stack.emplace_back(child, 0);
        }
      } else {
        order_.push_back(v);
        stack.pop_back();
      }
    }
    std::ranges::reverse(order_);

    depth_.assign(count_, 0);
    std::vector<char> done(count_, 0);
    for (Vertex p : order_) {
      done[p] = 1;
      for (const Arc& a : out_[p]) {
        if (!done[a.to]) depth_[a.to] = std::max(depth_[a.to], depth_[p] + 1);
      }
    }

    parent_.assign(count_, kNoVertex);
    children_.assign(count_, {});
    std::vector<char> claimed(count_, 0);
    claimed[top_] = 1;
    for (Vertex p : order_) {
      for (const Arc& a : out_[p]) {
        if (claimed[a.to] || depth_[a.to] != depth_[p] + 1) continue;
        claimed[a.to] = 1;
        parent_[a.to] = p;
        children_[p].push_back(a.to);
      }
    }
  }

  // computeGridLocationMap, bottom up (a parent always comes before its children in the
  // topological order, so that order backwards). A leaf's grid has it at row 1, column 1. A
  // parent's: its first child's grid, each further child's merged in as far right as the jigsaw
  // needs, all two rows down, and the parent on row 1, centered between its first and last
  // child (rounding down) or, for Flow Chart (Left), at column 1, over its first. Ghidra
  // recurses here; this is iterative, so any depth is fine.
  void place() {
    check();
    root_col_.assign(count_, 1);
    shift_.assign(count_, 0);
    std::vector<Outline> outlines(count_);
    for (auto it = order_.rbegin(); it != order_.rend(); ++it) {
      check();
      const Vertex v = *it;
      const std::vector<Vertex>& kids = children_[v];
      if (kids.empty()) {
        outlines[v].rows = {Span{1, 1}, Span{}};
        continue;
      }
      Outline merged = std::move(outlines[kids.front()]);
      outlines[kids.front()] = {};
      const int left_root = root_col_[kids.front()];
      int right_root = left_root;
      for (std::size_t i = 1; i < kids.size(); ++i) {
        const Vertex c = kids[i];
        const int shift = jigsaw_shift(merged, outlines[c]);
        merge(merged, std::move(outlines[c]), shift);
        outlines[c] = {};
        shift_[c] = shift;
        right_root = root_col_[c] + shift;
      }
      const int root = o_.left ? 1 : (left_root + right_root) / 2;
      root_col_[v] = root;
      merged.rows.push_back(Span{root - merged.offset, root - merged.offset});
      merged.rows.push_back(Span{});
      outlines[v] = std::move(merged);
    }
    // Top down: each child's grid two rows below its parent's, moved right by its shift.
    cells_.assign(n_, Cell{});
    std::vector<Cell> origin(count_);
    const int lift = virtual_ ? 2 : 0;  // the virtual root's rows go
    for (Vertex v : order_) {
      const Cell o = origin[v];
      if (v < n_) cells_[v] = {o.row + 1 - lift, o.col + root_col_[v]};
      for (Vertex c : children_[v]) origin[c] = {o.row + 2, o.col + shift_[c]};
    }
  }

  [[nodiscard]] Vertex tree_parent(Vertex v) const {
    const Vertex p = parent_[v];
    return p < n_ ? p : kNoVertex;
  }

  // Column.isOpenBetween: no vertex in the column from `start_row` to `end_row`.
  [[nodiscard]] bool open(int col, int start_row, int end_row) const {
    if (col < 0 || static_cast<std::size_t>(col) >= column_rows_.size()) return true;
    const std::vector<int>& rows = column_rows_[static_cast<std::size_t>(col)];
    const auto it = std::ranges::lower_bound(rows, start_row);
    return it == rows.end() || *it > end_row;
  }

  // getExcludedCols: for an edge whose target isn't below its source, the columns of the
  // children of each of the source's ancestors, from its parent up until the next one up would
  // be the target. A tree's root has no parent here (the virtual root isn't one). As in Ghidra,
  // when the target is the source's own parent (or no ancestor) the walk goes to the root.
  [[nodiscard]] Span excluded_columns(EdgeId e) const {
    const Edge& edge = g_.edge(e);
    const Vertex ancestor = edge.to;
    Span span;
    if (cells_[edge.from].row < cells_[ancestor].row) return span;
    for (Vertex p = tree_parent(edge.from); p != kNoVertex;) {
      span.add(child_cols_[p].min);
      span.add(child_cols_[p].max);
      p = tree_parent(p);
      if (p == ancestor) break;
    }
    return span;
  }

  // OrthogonalEdgeRouter.findRoutingColumn: the column an edge's middle runs down (or up).
  [[nodiscard]] int routing_column(EdgeId e, Cell p1, Cell p2) const {
    if (p2.row == p1.row + 2) return p1.col;  // a direct child
    const int start_row = std::min(p1.row + 1, p2.row - 1), end_row = std::max(p1.row + 1, p2.row - 1);
    const int start_col = std::min(p1.col, p2.col), end_col = std::max(p1.col, p2.col);
    // Back edges never run between their ends, so they're C shapes, not Z shapes.
    if (p2.row > p1.row) {
      if (open(p1.col, start_row, end_row)) return p1.col;
      if (open(p2.col, start_row, end_row)) return p2.col;
      for (int col = start_col + 1; col <= end_col - 1; ++col) {
        if (open(col, start_row, end_row)) return col;
      }
    }
    // Outwards from the ends, left preferred going down and right going up.
    const Span excluded = excluded_columns(e);
    for (int i = 1; i <= start_col; ++i) {
      const int left = start_col - i, right = end_col + i;
      const bool left_ok = !excluded.contains(left) && open(left, start_row, end_row);
      const bool right_ok = !excluded.contains(right) && open(right, start_row, end_row);
      if (left_ok) return !right_ok || p1.row < p2.row ? left : right;
      if (right_ok) return right;
    }
    return 0;
  }

  // OrthogonalEdgeRouter.getEdgePoints: down from the source, across, down or up the routing
  // column, across, down into the target, without the parts that aren't needed.
  [[nodiscard]] static std::vector<Cell> edge_points(Cell p1, Cell p2, int col) {
    std::vector<Cell> points{p1};
    if (col == p1.col) {
      if (col != p2.col) {
        points.push_back({p2.row - 1, p1.col});
        points.push_back({p2.row - 1, p2.col});
      }
    } else {
      points.push_back({p1.row + 1, p1.col});
      points.push_back({p1.row + 1, col});
      if (col != p2.col) {
        points.push_back({p2.row - 1, col});
        points.push_back({p2.row - 1, p2.col});
      }
    }
    points.push_back(p2);
    return points;
  }

  void route() {
    check();
    // The grid's extent, as GridBounds keeps it: from (0, 0), over vertices and edges' points.
    for (Vertex v = 0; v < n_; ++v) {
      max_row_ = std::max(max_row_, cells_[v].row);
      max_col_ = std::max(max_col_, cells_[v].col);
    }
    column_rows_.assign(static_cast<std::size_t>(max_col_) + 1, {});
    for (Vertex v = 0; v < n_; ++v) column_rows_[static_cast<std::size_t>(cells_[v].col)].push_back(cells_[v].row);
    for (std::vector<int>& rows : column_rows_) std::ranges::sort(rows);
    child_cols_.assign(n_, Span{});
    for (Vertex v = 0; v < n_; ++v) {
      if (const Vertex p = tree_parent(v); p != kNoVertex) child_cols_[p].add(cells_[v].col);
    }
    points_.assign(g_.edge_count(), {});
    for (EdgeId e = 0; e < g_.edge_count(); ++e) {
      check();
      const Edge& edge = g_.edge(e);
      const Cell p1 = cells_[edge.from], p2 = cells_[edge.to];
      points_[e] = edge_points(p1, p2, routing_column(e, p1, p2));
      for (const Cell& c : points_[e]) {
        max_row_ = std::max(max_row_, c.row);
        max_col_ = std::max(max_col_, c.col);
      }
    }
  }

  // --- Segments --------------------------------------------------------------------------

  [[nodiscard]] const Cell& point(Seg s, int k) const { return points_[s.edge][static_cast<std::size_t>(s.index + k)]; }
  [[nodiscard]] int offset(Seg s) const { return offsets_[s.edge][static_cast<std::size_t>(s.index)]; }
  void set_offset(Seg s, int value) { offsets_[s.edge][static_cast<std::size_t>(s.index)] = value; }
  [[nodiscard]] static Seg next(Seg s) { return {s.edge, s.index + 1}; }
  [[nodiscard]] static Seg prev(Seg s) { return {s.edge, s.index - 1}; }
  [[nodiscard]] bool first(Seg s) const { return s.index == 0; }
  [[nodiscard]] bool last(Seg s) const { return static_cast<std::size_t>(s.index) + 2 >= points_[s.edge].size(); }

  // A vertical segment: its column, the rows it runs from and to.
  [[nodiscard]] int vcol(Seg s) const { return point(s, 0).col; }
  [[nodiscard]] int vstart(Seg s) const { return point(s, 0).row; }
  [[nodiscard]] int vend(Seg s) const { return point(s, 1).row; }
  [[nodiscard]] bool upward(Seg s) const { return vstart(s) > vend(s); }
  [[nodiscard]] Seg top_of(Seg s) const { return upward(s) ? next(s) : prev(s); }
  [[nodiscard]] Seg bottom_of(Seg s) const { return upward(s) ? prev(s) : next(s); }

  // A horizontal segment: its row, the columns it runs from and to, the vertical segments at
  // its left and right.
  [[nodiscard]] int hrow(Seg s) const { return point(s, 0).row; }
  [[nodiscard]] int hstart(Seg s) const { return point(s, 0).col; }
  [[nodiscard]] int hend(Seg s) const { return point(s, 1).col; }
  [[nodiscard]] int hleft(Seg s) const { return std::min(hstart(s), hend(s)); }
  [[nodiscard]] int hright(Seg s) const { return std::max(hstart(s), hend(s)); }
  [[nodiscard]] bool leftward(Seg s) const { return hstart(s) > hend(s); }
  [[nodiscard]] Seg left_column(Seg s) const { return leftward(s) ? next(s) : prev(s); }
  [[nodiscard]] Seg right_column(Seg s) const { return leftward(s) ? prev(s) : next(s); }

  [[nodiscard]] int top_side(Seg s) const {
    if (first(s)) return kTerminal;
    const Seg top = top_of(s);
    const int other = upward(s) ? hend(top) : hstart(top);
    return other < vcol(s) ? kLeft : kRight;
  }
  [[nodiscard]] int bottom_side(Seg s) const {
    if (last(s)) return kTerminal;
    const Seg bottom = bottom_of(s);
    const int other = upward(s) ? hstart(bottom) : hend(bottom);
    return other < vcol(s) ? kLeft : kRight;
  }
  [[nodiscard]] int left_turn(Seg s) const {
    const Seg c = left_column(s);
    const int other = leftward(s) ? vend(c) : vstart(c);
    return other < hrow(s) ? kUp : kDown;
  }
  [[nodiscard]] int right_turn(Seg s) const {
    const Seg c = right_column(s);
    const int other = leftward(s) ? vstart(c) : vend(c);
    return other < hrow(s) ? kUp : kDown;
  }

  // ColumnSegment.compareTops: vertical segments in a column, left to right, by where they turn
  // at the top: turning left before ending at a vertex before turning right; turning the same
  // way, by those turns' own order, so shapes nest rather than cross.
  [[nodiscard]] int compare_tops(Seg a, Seg b) const {
    if (const int d = vcol(a) - vcol(b); d != 0) return d;
    const int sa = top_side(a), sb = top_side(b);
    if (sa != sb) return sa - sb;
    if (sa == kLeft) return -compare_lefts(top_of(a), top_of(b));
    if (sa == kRight) return compare_rights(top_of(a), top_of(b));
    return 0;
  }
  // ColumnSegment.compareBottoms: the same at the bottom.
  [[nodiscard]] int compare_bottoms(Seg a, Seg b) const {
    if (const int d = vcol(a) - vcol(b); d != 0) return d;
    const int sa = bottom_side(a), sb = bottom_side(b);
    if (sa != sb) return sa - sb;
    if (sa == kLeft) return compare_lefts(bottom_of(a), bottom_of(b));
    if (sa == kRight) return -compare_rights(bottom_of(a), bottom_of(b));
    return 0;
  }
  // RowSegment.compareLefts: horizontal segments in a row, top to bottom, by where they turn at
  // the left: up before down; turning the same way, by those turns' own order.
  [[nodiscard]] int compare_lefts(Seg a, Seg b) const {
    if (const int d = hrow(a) - hrow(b); d != 0) return d;
    const int ta = left_turn(a), tb = left_turn(b);
    if (ta != tb) return ta - tb;
    if (ta == kUp) return -compare_tops(left_column(a), left_column(b));
    return compare_bottoms(left_column(a), left_column(b));
  }
  // RowSegment.compareRights: the same at the right.
  [[nodiscard]] int compare_rights(Seg a, Seg b) const {
    if (const int d = hrow(a) - hrow(b); d != 0) return d;
    const int ta = right_turn(a), tb = right_turn(b);
    if (ta != tb) return ta - tb;
    if (ta == kUp) return compare_tops(right_column(a), right_column(b));
    return -compare_bottoms(right_column(a), right_column(b));
  }

  // RowSegment.overlaps: sharing columns, unless they only touch where both end at a vertex.
  [[nodiscard]] bool terminal(Seg column) const { return first(column) || last(column); }
  [[nodiscard]] bool rows_overlap(Seg a, Seg b) const {
    if (hleft(a) > hright(b) || hright(a) < hleft(b)) return false;
    if (hleft(a) == hright(b)) return !(terminal(left_column(a)) && terminal(right_column(b)));
    if (hright(a) == hleft(b)) return !(terminal(right_column(a)) && terminal(left_column(b)));
    return true;
  }

  // ColumnSegment.getVirtualMinY / MaxY: the rows a million apart, plus the offsets of the runs
  // at either end; a first segment starts a little low and a last one ends a little high, so
  // edges into and out of one vertex don't meet. Ghidra's arithmetic is int and wraps past
  // row 2147; this is 64-bit.
  [[nodiscard]] std::int64_t virtual_start(Seg s) const { return std::int64_t{vstart(s)} * 1000000 + (first(s) ? 1 : offset(prev(s))); }
  [[nodiscard]] std::int64_t virtual_end(Seg s) const { return std::int64_t{vend(s)} * 1000000 + (last(s) ? -1 : offset(next(s))); }
  [[nodiscard]] std::int64_t virtual_min(Seg s) const { return std::min(virtual_start(s), virtual_end(s)); }
  [[nodiscard]] std::int64_t virtual_max(Seg s) const { return std::max(virtual_start(s), virtual_end(s)); }
  [[nodiscard]] bool columns_overlap(Seg a, Seg b) const { return virtual_min(a) <= virtual_max(b) && virtual_max(a) >= virtual_min(b); }

  // EdgeSegmentMap: every edge's segments into its rows' and columns' lists, edges in number
  // order (Ghidra's are in hash order, which only breaks ties in the sorts below); then each
  // row's offsets, then each column's, which depend on the rows'.
  void offsets() {
    check();
    row_lists_.assign(static_cast<std::size_t>(max_row_) + 1, {});
    col_lists_.assign(static_cast<std::size_t>(max_col_) + 1, {});
    offsets_.assign(g_.edge_count(), {});
    for (EdgeId e = 0; e < g_.edge_count(); ++e) {
      const std::vector<Cell>& p = points_[e];
      offsets_[e].assign(p.size() - 1, 0);
      for (std::size_t i = 0; i + 1 < p.size(); ++i) {
        const Seg s{e, static_cast<int>(i)};
        if (i % 2 == 0) {
          col_lists_[static_cast<std::size_t>(p[i].col)].push_back(s);
        } else {
          row_lists_[static_cast<std::size_t>(p[i].row)].push_back(s);
        }
      }
    }
    for (std::vector<Seg>& list : row_lists_) {
      check();
      assign_row(list);
    }
    for (std::vector<Seg>& list : col_lists_) {
      check();
      assign_column(list);
    }
  }

  // RowSegmentList.assignOffsets: top to bottom, each run takes the first offset (0, 2, 4 …)
  // where it overlaps nothing. When every run in the row goes the same way, each compares by
  // the end it comes from first; else always by its left end first, which keeps the order
  // consistent.
  void assign_row(std::vector<Seg>& list) {
    if (list.empty()) return;
    const bool uniform = std::ranges::all_of(list, [&](Seg s) { return leftward(s) == leftward(list.front()); });
    stable_sort_by(list, [&](Seg a, Seg b) {
      const bool rights_first = uniform && leftward(a);
      int r = rights_first ? compare_rights(a, b) : compare_lefts(a, b);
      if (r == 0) r = rights_first ? compare_lefts(a, b) : compare_rights(a, b);
      return r;
    });
    std::vector<std::vector<Seg>> groups;
    for (Seg s : list) {
      std::size_t k = 0;
      while (k < groups.size() && std::ranges::any_of(groups[k], [&](Seg t) { return rows_overlap(s, t); })) ++k;
      if (k == groups.size()) groups.emplace_back();
      set_offset(s, 2 * static_cast<int>(k));
      groups[k].push_back(s);
    }
  }

  // ColSegmentList.assignOffsets: the column's runs in groups that overlap (by the span of the
  // group so far, newest run first, as Ghidra merges them), then each group on its own.
  void assign_column(const std::vector<Seg>& list) {
    struct Group {
      std::vector<Seg> segs;
      std::int64_t lo, hi;
    };
    std::vector<Group> groups;
    for (Seg s : list) {
      Group fresh{{s}, virtual_min(s), virtual_max(s)};
      for (std::size_t i = groups.size(); i-- > 0;) {
        if (fresh.lo > groups[i].hi || groups[i].lo > fresh.hi) continue;
        fresh.segs.insert(fresh.segs.end(), groups[i].segs.begin(), groups[i].segs.end());
        fresh.lo = std::min(fresh.lo, groups[i].lo);
        fresh.hi = std::max(fresh.hi, groups[i].hi);
        groups.erase(groups.begin() + static_cast<std::ptrdiff_t>(i));
      }
      groups.push_back(std::move(fresh));
    }
    for (Group& group : groups) assign_group(group.segs);
  }

  // Left to right; a straight vertex-to-vertex run (the first, if several) stays on the line
  // at offset 0, or failing one the middle run does; runs left of it take offsets -2, -4 …
  // and runs right of it 2, 4 …, each the nearest to the line that overlaps nothing at or
  // beyond it; without a straight run the whole group is then centered on the line.
  void assign_group(std::vector<Seg>& segs) {
    const bool uniform = std::ranges::all_of(segs, [&](Seg s) { return upward(s) == upward(segs.front()); });
    stable_sort_by(segs, [&](Seg a, Seg b) {
      const bool bottoms_first = uniform && upward(a);
      int r = bottoms_first ? compare_bottoms(a, b) : compare_tops(a, b);
      if (r == 0) r = bottoms_first ? compare_tops(a, b) : compare_bottoms(a, b);
      return r;
    });
    int natural = -1;
    for (std::size_t i = 0; i < segs.size() && natural < 0; ++i) {
      if (points_[segs[i].edge].size() == 2) natural = static_cast<int>(i);
    }
    const int center = natural >= 0 ? natural : static_cast<int>(segs.size() / 2);
    std::vector<std::vector<Seg>> lists;  // per offset step from the line
    const auto place_at = [&](Seg s, int step) {
      std::size_t i = lists.size();
      while (i > 0 && !std::ranges::any_of(lists[i - 1], [&](Seg t) { return columns_overlap(s, t); })) --i;
      if (i >= lists.size()) lists.emplace_back();
      set_offset(s, static_cast<int>(i) * step);
      lists[i].push_back(s);
    };
    for (int i = center; i >= 0; --i) place_at(segs[static_cast<std::size_t>(i)], -2);
    lists.resize(1);
    for (std::size_t i = static_cast<std::size_t>(center) + 1; i < segs.size(); ++i) place_at(segs[i], 2);
    if (natural < 0) {
      int lo = 0, hi = 0;
      for (Seg s : segs) {
        lo = std::min(lo, offset(s));
        hi = std::max(hi, offset(s));
      }
      const int adjustment = -(hi + lo) / 2;
      for (Seg s : segs) set_offset(s, offset(s) + adjustment);
    }
  }

  // OrthogonalGridSizer: a row as tall as its tallest vertex, or its runs' spread; padding
  // above each, the edge rows' and vertex rows' own. Vertices are centered on their column's
  // line, so the room between two lines is the most of: the left one's runs to its right and
  // half the right one's vertices, the right one's runs to its left and half the left one's
  // vertices, and both lines' runs; any side's runs count as the column padding at least.
  // That packs a column's outermost run against the next column's widest vertex, nothing
  // between. Ghidra's sizes are whole pixels, so the run lies exactly on the vertex's side; so
  // here each vertex is given whole pixels, its size rounded up, and sums and differences of
  // whole and half pixels are exact: a vertex centered in its room can only fall short of it.
  // (Fractional sizes summed as they are once put a run 1e-14 inside a vertex.) Half a vertex
  // is half its pixels; Ghidra's rounds down, so its odd widths reach a pixel into the room
  // on their right.
  void size_grid() {
    check();
    const auto rows = static_cast<std::size_t>(max_row_) + 1, cols = static_cast<std::size_t>(max_col_) + 1;
    std::vector<double> height(rows, 0), vertex_width(cols, 0), before(cols, 0), after(cols, 0);
    // A size a hair under a whole pixel gets the next one too, so rounding can't eat the margin.
    const auto pixels = [](double v) { return std::ceil(v) == v ? v : std::ceil(v + 1e-6); };
    for (Vertex v = 0; v < n_; ++v) {
      const auto r = static_cast<std::size_t>(cells_[v].row), c = static_cast<std::size_t>(cells_[v].col);
      height[r] = std::max(height[r], pixels(size_of(v).h));
      vertex_width[c] = std::max(vertex_width[c], pixels(size_of(v).w));
    }
    const auto spread = [&](const std::vector<Seg>& list) {
      int lo = 0, hi = 0;
      for (Seg s : list) {
        lo = std::min(lo, offset(s));
        hi = std::max(hi, offset(s));
      }
      return std::pair(lo, hi);
    };
    for (std::size_t r = 0; r < rows; ++r) {
      if (row_lists_[r].empty()) continue;
      const auto [lo, hi] = spread(row_lists_[r]);
      height[r] = std::max(height[r], (hi - lo) * o_.edge_spacing);
    }
    for (std::size_t c = 0; c < cols; ++c) {
      if (col_lists_[c].empty()) continue;
      const auto [lo, hi] = spread(col_lists_[c]);
      before[c] = std::max(before[c], -lo * o_.edge_spacing);
      after[c] = std::max(after[c], hi * o_.edge_spacing);
    }
    row_y_.assign(rows + 1, 0);
    for (std::size_t r = 1; r <= rows; ++r) row_y_[r] = row_y_[r - 1] + height[r - 1] + (r % 2 == 0 ? o_.edge_row_padding : o_.vertex_row_padding);
    col_x_.assign(cols + 1, 0);
    for (std::size_t c = 1; c <= cols; ++c) {
      const std::size_t left = c - 1;
      const double left_edges = std::max(after[left], o_.column_padding), left_vertex = vertex_width[left] / 2;
      double right_edges = 0, right_vertex = 0;
      if (c < cols) {
        right_edges = std::max(before[c], o_.column_padding);
        right_vertex = vertex_width[c] / 2;
      }
      const double width = std::max({left_edges + right_vertex, right_edges + left_vertex, left_edges + right_edges});
      col_x_[c] = col_x_[left] + width;
    }
  }

  // OrthogonalGridToLayoutMapper: a vertex centered on its column's line, its top on its row's;
  // an edge's points on the lines, each segment moved off its line by its offset. Ghidra's
  // edges run from vertex center to vertex center and its renderer clips them to the shapes;
  // here a route starts on the source's bottom and ends on the target's top, or, where an
  // offset puts the run beyond a narrow vertex, at its side level with its center, as the
  // clipped line would.
  Layout finish() {
    check();
    Layout out;
    out.positions.resize(n_);
    out.layers.resize(n_);
    out.routes.resize(g_.edge_count());
    for (Vertex v = 0; v < n_; ++v) {
      const Cell c = cells_[v];
      out.positions[v] = {col_x_[static_cast<std::size_t>(c.col)] - size_of(v).w / 2, row_y_[static_cast<std::size_t>(c.row)]};
      out.layers[v] = (c.row - 1) / 2;
    }
    for (EdgeId e = 0; e < g_.edge_count(); ++e) {
      check();
      const Edge& edge = g_.edge(e);
      const std::vector<Cell>& cells = points_[e];
      const std::vector<int>& offs = offsets_[e];
      EdgeRoute& path = out.routes[e];
      path.back = cells.back().row <= cells.front().row;
      const Point from = out.positions[edge.from], to = out.positions[edge.to];
      const Size from_size = size_of(edge.from), to_size = size_of(edge.to);
      std::vector<Point> p;
      double x = col_x_[static_cast<std::size_t>(cells.front().col)] + offs.front() * o_.edge_spacing;
      double y = from.y + from_size.h / 2;
      if (x >= from.x && x <= from.x + from_size.w) {
        p.push_back({x, from.y + from_size.h});
      } else {
        p.push_back({x < from.x ? from.x : from.x + from_size.w, y});
        p.push_back({x, y});
      }
      for (std::size_t i = 1; i + 1 < cells.size(); ++i) {
        if (i % 2 == 0) {
          x = col_x_[static_cast<std::size_t>(cells[i].col)] + offs[i] * o_.edge_spacing;
        } else {
          y = row_y_[static_cast<std::size_t>(cells[i].row)] + offs[i] * o_.edge_spacing;
        }
        p.push_back({x, y});
      }
      if (x >= to.x && x <= to.x + to_size.w) {
        p.push_back({x, to.y});
      } else {
        y = to.y + to_size.h / 2;
        p.push_back({x, y});
        p.push_back({x < to.x ? to.x : to.x + to_size.w, y});
      }
      // Corners only: drop points in a line with their neighbors.
      std::vector<Point>& simple = path.points;
      for (const Point& q : p) {
        if (!simple.empty() && simple.back() == q) continue;
        if (simple.size() >= 2) {
          const Point& a = simple[simple.size() - 2];
          const Point& b = simple.back();
          if ((a.x == b.x && b.x == q.x) || (a.y == b.y && b.y == q.y)) simple.pop_back();
        }
        simple.push_back(q);
      }
    }
    double lo_x = std::numeric_limits<double>::infinity(), lo_y = lo_x, hi_x = -lo_x, hi_y = -lo_x;
    for (Vertex v = 0; v < n_; ++v) {
      lo_x = std::min(lo_x, out.positions[v].x);
      lo_y = std::min(lo_y, out.positions[v].y);
      hi_x = std::max(hi_x, out.positions[v].x + size_of(v).w);
      hi_y = std::max(hi_y, out.positions[v].y + size_of(v).h);
    }
    for (const EdgeRoute& r : out.routes) {
      for (const Point& q : r.points) {
        lo_x = std::min(lo_x, q.x);
        lo_y = std::min(lo_y, q.y);
        hi_x = std::max(hi_x, q.x);
        hi_y = std::max(hi_y, q.y);
      }
    }
    if (lo_x <= hi_x) out.bounds = {lo_x, lo_y, hi_x - lo_x, hi_y - lo_y};
    return out;
  }

  const LayoutInput& in_;
  const Digraph& g_;
  const FlowChartOptions& o_;
  const std::atomic<bool>* cancel_;
  std::size_t n_;
  std::vector<Vertex> roots_;
  bool virtual_ = false;  ///< several roots under a virtual one, numbered n_
  Vertex top_ = 0;        ///< the tree's root: the only root, or the virtual one
  std::size_t count_ = 0;  ///< vertices with the virtual root
  std::vector<std::vector<Arc>> out_;  ///< per vertex, its out-edges in the tree's order
  std::vector<Vertex> order_;          ///< topological, from top_
  std::vector<int> depth_;
  std::vector<Vertex> parent_;  ///< in the tree; kNoVertex for top_
  std::vector<std::vector<Vertex>> children_;
  std::vector<int> root_col_;  ///< a subtree's root's column in its own grid
  std::vector<int> shift_;     ///< a subtree's grid's shift from its parent's children's
  std::vector<Cell> cells_;    ///< per vertex
  int max_row_ = 0, max_col_ = 0;
  std::vector<std::vector<int>> column_rows_;  ///< per column, its vertices' rows, sorted
  std::vector<Span> child_cols_;               ///< per vertex, its tree children's columns
  std::vector<std::vector<Cell>> points_;      ///< per edge, its grid points
  std::vector<std::vector<int>> offsets_;      ///< per edge, per segment
  std::vector<std::vector<Seg>> row_lists_, col_lists_;
  std::vector<double> row_y_, col_x_;  ///< where each grid line is
};

}  // namespace

Result<Layout> flow_chart(const LayoutInput& input, const FlowChartOptions& options, const std::atomic<bool>* cancel) {
  if (input.graph == nullptr) return fail(Errc::InvalidArgument, "no graph to lay out");
  if (input.graph->size() == 0) return Layout{};
  try {
    return FlowChart(input, options, cancel).run();
  } catch (const Canceled&) {
    return fail(Errc::Canceled, "the layout was canceled");
  }
}

}  // namespace geryon::graph
