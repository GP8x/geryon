// How a layout reads: crossings, bends, edges through vertices, overlaps, area.

#include <algorithm>
#include <cmath>
#include <unordered_map>
#include <vector>

#include "geryon/graph/layout.hh"

namespace geryon::graph {
namespace {

struct Segment {
  double fixed;   ///< x of a vertical one, y of a horizontal one
  double lo, hi;  ///< its extent along the other axis
  EdgeId edge;
};

/// Vertices bucketed in square cells, for what overlaps a segment or another vertex.
class Grid {
 public:
  Grid(const std::vector<Rect>& rects, double cell) : rects_(rects), cell_(cell) {
    for (std::size_t i = 0; i < rects.size(); ++i) {
      for_cells(rects[i].x, rects[i].y, rects[i].right(), rects[i].bottom(), [&](long long key) { cells_[key].push_back(i); });
    }
  }

  template <class F>
  void near(double x0, double y0, double x1, double y1, F&& f) {
    ++stamp_;
    seen_.resize(rects_.size(), 0);
    for_cells(x0, y0, x1, y1, [&](long long key) {
      auto it = cells_.find(key);
      if (it == cells_.end()) return;
      for (std::size_t i : it->second) {
        if (seen_[i] == stamp_) continue;
        seen_[i] = stamp_;
        f(i);
      }
    });
  }

 private:
  template <class F>
  void for_cells(double x0, double y0, double x1, double y1, F&& f) const {
    const auto c0 = static_cast<long long>(std::floor(x0 / cell_)), c1 = static_cast<long long>(std::floor(x1 / cell_));
    const auto r0 = static_cast<long long>(std::floor(y0 / cell_)), r1 = static_cast<long long>(std::floor(y1 / cell_));
    for (long long r = r0; r <= r1; ++r) {
      for (long long c = c0; c <= c1; ++c) f(r * 1000003LL + c);
    }
  }

  const std::vector<Rect>& rects_;
  double cell_;
  std::unordered_map<long long, std::vector<std::size_t>> cells_;
  std::vector<unsigned> seen_;
  unsigned stamp_ = 0;
};

}  // namespace

EdgeRoute route_between(const Rect& from, const Rect& to, double port_x) {
  EdgeRoute r;
  const double sx = std::clamp(port_x, from.x, from.right()), tx = to.x + to.w / 2;
  const double sb = from.bottom(), tt = to.y;
  if (tt > sb + 8) {
    const double mid = (sb + tt) / 2;
    r.points = {{sx, sb}, {sx, mid}, {tx, mid}, {tx, tt}};
  } else {
    const double side = std::max(from.right(), to.right()) + 24;
    r.points = {{sx, sb}, {sx, sb + 12}, {side, sb + 12}, {side, tt - 12}, {tx, tt - 12}, {tx, tt}};
    r.back = true;
  }
  // Corners only.
  std::vector<Point> simple;
  for (const Point& q : r.points) {
    if (!simple.empty() && simple.back() == q) continue;
    if (simple.size() >= 2) {
      const Point& a = simple[simple.size() - 2];
      const Point& b = simple.back();
      if ((a.x == b.x && b.x == q.x) || (a.y == b.y && b.y == q.y)) simple.pop_back();
    }
    simple.push_back(q);
  }
  r.points = std::move(simple);
  return r;
}

void move_vertex(Layout& layout, const Digraph& g, const std::vector<Size>& sizes, Vertex v, Point top_left) {
  if (v >= layout.positions.size()) return;
  const Point was = layout.positions[v];
  layout.positions[v] = top_left;
  const auto rect_of = [&](Vertex w) {
    const Size s = w < sizes.size() ? sizes[w] : Size{};
    return Rect{layout.positions[w].x, layout.positions[w].y, s.w, s.h};
  };
  const auto reroute = [&](EdgeId e) {
    if (e >= layout.routes.size()) return;
    const Edge& edge = g.edge(e);
    const auto& old = layout.routes[e].points;
    const Rect from = rect_of(edge.from);
    double port = from.x + from.w / 2;
    if (!old.empty()) port = old.front().x + (edge.from == v ? top_left.x - was.x : 0);
    layout.routes[e] = route_between(from, rect_of(edge.to), port);
  };
  for (EdgeId e : g.out(v)) reroute(e);
  for (EdgeId e : g.in(v)) {
    if (g.edge(e).from != v) reroute(e);
  }
  const Rect r = rect_of(v);
  const double lo_x = std::min(layout.bounds.x, r.x - 24), lo_y = std::min(layout.bounds.y, r.y - 24);
  const double hi_x = std::max(layout.bounds.right(), r.right() + 48), hi_y = std::max(layout.bounds.bottom(), r.bottom() + 24);
  layout.bounds = {lo_x, lo_y, hi_x - lo_x, hi_y - lo_y};
}

LayoutQuality measure(const LayoutInput& input, const Layout& layout) {
  LayoutQuality q;
  q.area = layout.bounds.w * layout.bounds.h;
  std::vector<Segment> horizontal, vertical;
  for (EdgeId e = 0; e < layout.routes.size(); ++e) {
    const std::vector<Point>& p = layout.routes[e].points;
    if (p.size() > 2) q.bends += static_cast<int>(p.size() - 2);
    for (std::size_t i = 0; i + 1 < p.size(); ++i) {
      if (p[i].y == p[i + 1].y) {
        horizontal.push_back({p[i].y, std::min(p[i].x, p[i + 1].x), std::max(p[i].x, p[i + 1].x), e});
      } else {
        vertical.push_back({p[i].x, std::min(p[i].y, p[i + 1].y), std::max(p[i].y, p[i + 1].y), e});
      }
    }
  }
  std::ranges::sort(vertical, {}, &Segment::fixed);
  for (const Segment& h : horizontal) {
    auto it = std::ranges::upper_bound(vertical, h.lo, {}, &Segment::fixed);
    for (; it != vertical.end() && it->fixed < h.hi; ++it) {
      if (it->edge != h.edge && it->lo < h.fixed && h.fixed < it->hi) ++q.crossings;
    }
  }

  std::vector<Rect> rects;
  double cell = 0;
  for (Vertex v = 0; v < layout.positions.size(); ++v) {
    const Size s = v < input.sizes.size() ? input.sizes[v] : Size{};
    rects.push_back({layout.positions[v].x, layout.positions[v].y, s.w, s.h});
    cell = std::max({cell, s.w, s.h});
  }
  Grid grid(rects, std::max(cell, 64.0));
  // Through a vertex: into its open interior, not along or onto its border.
  for (const Segment& s : vertical) {
    grid.near(s.fixed, s.lo, s.fixed, s.hi, [&](std::size_t i) {
      const Rect& r = rects[i];
      if (r.x < s.fixed && s.fixed < r.right() && std::max(r.y, s.lo) < std::min(r.bottom(), s.hi)) ++q.edges_through_vertices;
    });
  }
  for (const Segment& s : horizontal) {
    grid.near(s.lo, s.fixed, s.hi, s.fixed, [&](std::size_t i) {
      const Rect& r = rects[i];
      if (r.y < s.fixed && s.fixed < r.bottom() && std::max(r.x, s.lo) < std::min(r.right(), s.hi)) ++q.edges_through_vertices;
    });
  }
  for (std::size_t i = 0; i < rects.size(); ++i) {
    const Rect& r = rects[i];
    if (r.w <= 0 || r.h <= 0) continue;
    grid.near(r.x, r.y, r.right(), r.bottom(), [&](std::size_t j) {
      if (j <= i || rects[j].w <= 0 || rects[j].h <= 0) return;
      const Rect& o = rects[j];
      if (std::max(r.x, o.x) < std::min(r.right(), o.right()) && std::max(r.y, o.y) < std::min(r.bottom(), o.bottom())) ++q.overlapping_vertices;
    });
  }
  return q;
}

}  // namespace geryon::graph
