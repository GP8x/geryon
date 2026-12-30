// The arrangements for graphs that aren't control flow.

#include "geryon/graph/arrange.hh"

#include <algorithm>
#include <array>
#include <cmath>
#include <numbers>
#include <numeric>

#include "geryon/graph/analysis.hh"

namespace geryon::graph {

const std::vector<ArrangementInfo>& arrangements() {
  static const std::vector<ArrangementInfo> all = {
      {Arrangement::Layered, "layered", "Layered"},
      {Arrangement::Tree, "tree", "Tree"},
      {Arrangement::TreeCompact, "tree-compact", "Tree, compact"},
      {Arrangement::Radial, "radial", "Radial"},
      {Arrangement::RadialCompact, "radial-compact", "Radial, compact"},
      {Arrangement::Balloon, "balloon", "Balloon"},
      {Arrangement::Circle, "circle", "Circle"},
      {Arrangement::Force, "force", "Force-directed"},
      {Arrangement::ForceBalanced, "force-balanced", "Force-directed, balanced"},
      {Arrangement::FlowChart, "flow-chart", "Flow Chart"},
      {Arrangement::FlowChartLeft, "flow-chart-left", "Flow Chart (Left)"},
  };
  return all;
}

std::optional<Arrangement> arrangement_by_id(std::string_view id) {
  for (const ArrangementInfo& a : arrangements()) {
    if (a.id == id) return a.arrangement;
  }
  return std::nullopt;
}

namespace {

struct Canceled {};

class Arranger {
 public:
  Arranger(const LayoutInput& in, const ArrangeOptions& o, const std::atomic<bool>* cancel) : in_(in), g_(*in.graph), o_(o), cancel_(cancel) {
    n_ = g_.size();
    for (Vertex v = 0; v < n_; ++v) sizes_.push_back(v < in.sizes.size() ? in.sizes[v] : Size{});
    centers_.assign(n_, Point{});
    depth_.assign(n_, 0);
  }

  Layout run(Arrangement a) {
    spanning_tree();
    switch (a) {
      case Arrangement::Tree: tree(false); break;
      case Arrangement::TreeCompact: tree(true); break;
      case Arrangement::Radial: radial(false); break;
      case Arrangement::RadialCompact: radial(true); break;
      case Arrangement::Balloon: balloon(); break;
      case Arrangement::Circle: circle(); break;
      case Arrangement::Force: force(); break;
      case Arrangement::ForceBalanced: stress(); break;
      case Arrangement::Layered:
      case Arrangement::FlowChart:
      case Arrangement::FlowChartLeft: break;
    }
    if (a != Arrangement::Tree && a != Arrangement::TreeCompact) separate();
    return finish(a == Arrangement::Tree || a == Arrangement::TreeCompact);
  }

 private:
  void check() const {
    if (cancel_ != nullptr && cancel_->load(std::memory_order_relaxed)) throw Canceled{};
  }

  [[nodiscard]] double radius(Vertex v) const { return std::hypot(sizes_[v].w, sizes_[v].h) / 2; }

  // A breadth-first spanning forest: from the roots, then from anything they don't reach, in
  // vertex order; children in edge order.
  void spanning_tree() {
    std::vector<Vertex> roots = in_.roots;
    if (roots.empty()) {
      for (Vertex v = 0; v < n_; ++v) {
        bool entered = false;
        for (EdgeId e : g_.in(v)) entered = entered || g_.edge(e).from != v;
        if (!entered) roots.push_back(v);
      }
    }
    parent_.assign(n_, kNoVertex);
    children_.assign(n_, {});
    std::vector<char> seen(n_, 0);
    const auto grow = [&](Vertex root) {
      if (seen[root]) return;
      seen[root] = 1;
      forest_.push_back(root);
      std::vector<Vertex> queue{root};
      for (std::size_t i = 0; i < queue.size(); ++i) {
        const Vertex v = queue[i];
        for (EdgeId e : g_.out(v)) {
          const Vertex w = g_.edge(e).to;
          if (seen[w]) continue;
          seen[w] = 1;
          parent_[w] = v;
          depth_[w] = depth_[v] + 1;
          children_[v].push_back(w);
          queue.push_back(w);
        }
      }
    };
    for (Vertex r : roots) grow(r);
    for (Vertex v = 0; v < n_; ++v) grow(v);
    // Post-order, for bottom-up passes.
    for (Vertex root : forest_) {
      std::vector<std::pair<Vertex, std::size_t>> stack{{root, 0}};
      while (!stack.empty()) {
        auto& [v, i] = stack.back();
        if (i < children_[v].size()) {
          const Vertex c = children_[v][i++];
          stack.emplace_back(c, 0);
        } else {
          post_.push_back(v);
          stack.pop_back();
        }
      }
    }
  }

  // Levels top down, each as tall as its tallest vertex; x by subtree widths, or packed by the
  // subtrees' outlines level by level (Reingold and Tilford).
  void tree(bool compact) {
    int depth = 0;
    for (Vertex v = 0; v < n_; ++v) depth = std::max(depth, depth_[v]);
    std::vector<double> level_h(static_cast<std::size_t>(depth) + 1, 0), level_y(static_cast<std::size_t>(depth) + 1, 0);
    for (Vertex v = 0; v < n_; ++v) level_h[static_cast<std::size_t>(depth_[v])] = std::max(level_h[static_cast<std::size_t>(depth_[v])], sizes_[v].h);
    for (std::size_t d = 1; d < level_y.size(); ++d) level_y[d] = level_y[d - 1] + level_h[d - 1] + o_.level_gap;
    // Each subtree's outline: per level below its root, its leftmost and rightmost extent
    // relative to the root's center.
    std::vector<std::vector<std::pair<double, double>>> outline(n_);
    std::vector<double> offset(n_, 0);  // a child's center relative to its parent's
    for (Vertex v : post_) {
      check();
      const double half = sizes_[v].w / 2;
      std::vector<std::pair<double, double>> mine{{-half, half}};
      if (!children_[v].empty()) {
        // Children side by side, each as far left as the ones before allow.
        std::vector<std::pair<double, double>> row;  // the children's combined outline, levels below v
        std::vector<double> at;
        double widths = 0;
        for (Vertex c : children_[v]) {
          const auto& co = outline[c];
          double shift = 0;
          if (!row.empty()) {
            if (compact) {
              shift = -1e300;
              for (std::size_t d = 0; d < std::min(row.size(), co.size()); ++d) shift = std::max(shift, row[d].second - co[d].first + o_.gap);
            } else {
              shift = widths - co[0].first + o_.gap;
              for (const auto& [l, r] : co) shift = std::max(shift, widths - l + o_.gap);
            }
          }
          at.push_back(shift);
          for (std::size_t d = 0; d < co.size(); ++d) {
            if (d < row.size()) {
              row[d].first = std::min(row[d].first, co[d].first + shift);
              row[d].second = std::max(row[d].second, co[d].second + shift);
            } else {
              row.emplace_back(co[d].first + shift, co[d].second + shift);
            }
          }
          for (const auto& [l, r] : row) widths = std::max(widths, r);
        }
        // The parent centered over its first and last child.
        const double middle = (at.front() + at.back()) / 2;
        for (std::size_t i = 0; i < children_[v].size(); ++i) offset[children_[v][i]] = at[i] - middle;
        for (const auto& [l, r] : row) mine.emplace_back(l - middle, r - middle);
      }
      outline[v] = std::move(mine);
    }
    // Absolute: forest roots side by side.
    double left = 0;
    for (Vertex root : forest_) {
      double lo = 0;
      for (const auto& [l, r] : outline[root]) lo = std::min(lo, l);
      double hi = 0;
      for (const auto& [l, r] : outline[root]) hi = std::max(hi, r);
      const double x = left - lo;
      std::vector<Vertex> stack{root};
      centers_[root].x = x;
      while (!stack.empty()) {
        const Vertex v = stack.back();
        stack.pop_back();
        centers_[v].y = level_y[static_cast<std::size_t>(depth_[v])] + sizes_[v].h / 2;
        for (Vertex c : children_[v]) {
          centers_[c].x = centers_[v].x + offset[c];
          stack.push_back(c);
        }
      }
      left = x + hi + o_.gap;
    }
  }

  // Rings a depth apart; around them by depth-first order, or each subtree a wedge as wide as
  // its share of the leaves.
  void radial(bool compact) {
    double biggest = 0;
    for (Vertex v = 0; v < n_; ++v) biggest = std::max(biggest, 2 * radius(v));
    const double ring = biggest + o_.level_gap;
    std::vector<double> leaves(n_, 1);
    for (Vertex v : post_) {
      if (!children_[v].empty()) leaves[v] = 0;
      for (Vertex c : children_[v]) leaves[v] += leaves[c];
    }
    double total = 0;
    for (Vertex r : forest_) total += leaves[r];
    std::vector<double> start(n_, 0), span(n_, 0);
    double at = 0;
    for (Vertex r : forest_) {
      start[r] = at;
      span[r] = 2 * std::numbers::pi * leaves[r] / total;
      at += span[r];
    }
    // Depth-first order for the plain variant: each depth's vertices evenly round.
    std::vector<int> count;
    for (Vertex v = 0; v < n_; ++v) {
      if (static_cast<std::size_t>(depth_[v]) >= count.size()) count.resize(static_cast<std::size_t>(depth_[v]) + 1, 0);
    }
    std::vector<int> seen_at(count.size(), 0);
    for (Vertex v = 0; v < n_; ++v) ++count[static_cast<std::size_t>(depth_[v])];
    std::vector<Vertex> order;
    for (Vertex root : forest_) {
      std::vector<Vertex> stack{root};
      while (!stack.empty()) {
        const Vertex v = stack.back();
        stack.pop_back();
        order.push_back(v);
        for (auto it = children_[v].rbegin(); it != children_[v].rend(); ++it) stack.push_back(*it);
      }
    }
    for (Vertex v : order) {
      double angle = 0;
      if (compact) {
        double child_at = start[v];
        for (Vertex c : children_[v]) {
          start[c] = child_at;
          span[c] = span[v] * leaves[c] / leaves[v];
          child_at += span[c];
        }
        angle = start[v] + span[v] / 2;
      } else {
        const auto d = static_cast<std::size_t>(depth_[v]);
        angle = 2 * std::numbers::pi * (seen_at[d]++ + 0.5) / count[d];
      }
      const double r = depth_[v] * ring;
      centers_[v] = {r * std::cos(angle), r * std::sin(angle)};
    }
    // Several roots: each its own center would pile them up, so a ring of them round the middle.
    if (forest_.size() > 1) {
      for (Vertex v : order) {
        if (depth_[v] == 0) {
          const double angle = start[v] + span[v] / 2;
          centers_[v] = {ring * 0.5 * std::cos(angle), ring * 0.5 * std::sin(angle)};
        }
      }
    }
  }

  // Each subtree on a circle round its parent, big enough for the children's own balloons.
  void balloon() {
    std::vector<double> extent(n_, 0);  // a subtree's radius about its root
    std::vector<std::vector<double>> angle(n_);
    std::vector<double> ring(n_, 0);
    for (Vertex v : post_) {
      check();
      const double own = radius(v);
      if (children_[v].empty()) {
        extent[v] = own;
        continue;
      }
      double around = 0, widest = 0;
      for (Vertex c : children_[v]) {
        around += 2 * extent[c] + o_.gap;
        widest = std::max(widest, extent[c]);
      }
      ring[v] = std::max(around / (2 * std::numbers::pi), own + widest + o_.gap);
      double at = 0;
      for (Vertex c : children_[v]) {
        const double share = 2 * std::numbers::pi * (2 * extent[c] + o_.gap) / around;
        angle[v].push_back(at + share / 2);
        at += share;
      }
      extent[v] = ring[v] + widest;
    }
    double left = 0;
    for (Vertex root : forest_) {
      centers_[root] = {left + extent[root], extent[root]};
      std::vector<Vertex> stack{root};
      while (!stack.empty()) {
        const Vertex v = stack.back();
        stack.pop_back();
        for (std::size_t i = 0; i < children_[v].size(); ++i) {
          const Vertex c = children_[v][i];
          centers_[c] = {centers_[v].x + ring[v] * std::cos(angle[v][i]), centers_[v].y + ring[v] * std::sin(angle[v][i])};
          stack.push_back(c);
        }
      }
      left += 2 * extent[root] + o_.gap;
    }
  }

  // One circle, in depth-first order so neighbors tend to sit together.
  void circle() {
    std::vector<Vertex> order;
    for (Vertex root : forest_) {
      std::vector<Vertex> stack{root};
      while (!stack.empty()) {
        const Vertex v = stack.back();
        stack.pop_back();
        order.push_back(v);
        for (auto it = children_[v].rbegin(); it != children_[v].rend(); ++it) stack.push_back(*it);
      }
    }
    double around = 0;
    for (Vertex v : order) around += 2 * radius(v) + o_.gap;
    const double r = std::max(around / (2 * std::numbers::pi), 1.0);
    double at = 0;
    for (Vertex v : order) {
      const double share = 2 * std::numbers::pi * (2 * radius(v) + o_.gap) / around;
      centers_[v] = {r * std::cos(at + share / 2), r * std::sin(at + share / 2)};
      at += share;
    }
  }

  // Fruchterman and Reingold, repulsion through a Barnes-Hut quadtree; from the circle, so the
  // result is the same each time.
  void force() {
    circle();
    if (n_ < 2) return;
    double average = 0;
    for (Vertex v = 0; v < n_; ++v) average += 2 * radius(v);
    average /= static_cast<double>(n_);
    const double k = average + o_.gap;
    double temperature = k * std::sqrt(static_cast<double>(n_));
    const int rounds = std::max(1, o_.iterations);
    std::vector<Point> shift(n_);
    for (int round = 0; round < rounds; ++round) {
      check();
      std::ranges::fill(shift, Point{});
      Quad tree(centers_);
      for (Vertex v = 0; v < n_; ++v) {
        const Point f = tree.repulsion(centers_[v], k * k, 0.8);
        shift[v].x += f.x;
        shift[v].y += f.y;
      }
      for (const Edge& e : g_.edges()) {
        if (e.from == e.to) continue;
        const double dx = centers_[e.to].x - centers_[e.from].x, dy = centers_[e.to].y - centers_[e.from].y;
        const double d = std::max(std::hypot(dx, dy), 0.01);
        const double pull = d * d / k;
        shift[e.from].x += dx / d * pull;
        shift[e.from].y += dy / d * pull;
        shift[e.to].x -= dx / d * pull;
        shift[e.to].y -= dy / d * pull;
      }
      for (Vertex v = 0; v < n_; ++v) {
        const double d = std::hypot(shift[v].x, shift[v].y);
        if (d <= 0) continue;
        const double step = std::min(d, temperature);
        centers_[v].x += shift[v].x / d * step;
        centers_[v].y += shift[v].y / d * step;
      }
      temperature *= 0.97;
    }
  }

  // Stress majorization (SMACOF): the drawing's distances near the graph's, each a vertex's
  // breadth apart per edge. Quadratic, so past 1,500 vertices it's the force-directed one.
  void stress() {
    if (n_ > 1500) {
      force();
      return;
    }
    circle();
    if (n_ < 2) return;
    const Digraph undirected = [&] {
      Digraph u(n_);
      for (const Edge& e : g_.edges()) {
        u.add_edge(e.from, e.to);
        u.add_edge(e.to, e.from);
      }
      return u;
    }();
    double average = 0;
    for (Vertex v = 0; v < n_; ++v) average += 2 * radius(v);
    const double unit = average / static_cast<double>(n_) + o_.gap;
    // Shortest paths, unreached pairs as far as the longest found plus one.
    std::vector<std::vector<double>> dist(n_, std::vector<double>(n_, -1));
    double longest = 1;
    for (Vertex s = 0; s < n_; ++s) {
      check();
      std::vector<Vertex> queue{s};
      dist[s][s] = 0;
      for (std::size_t i = 0; i < queue.size(); ++i) {
        for (EdgeId e : undirected.out(queue[i])) {
          const Vertex w = undirected.edge(e).to;
          if (dist[s][w] >= 0) continue;
          dist[s][w] = dist[s][queue[i]] + 1;
          longest = std::max(longest, dist[s][w]);
          queue.push_back(w);
        }
      }
    }
    for (auto& row : dist) {
      for (double& d : row) d = (d < 0 ? longest + 1 : d) * unit;
    }
    const int rounds = std::min(std::max(1, o_.iterations), n_ > 500 ? 60 : 200);
    std::vector<Point> next(n_);
    for (int round = 0; round < rounds; ++round) {
      check();
      for (Vertex i = 0; i < n_; ++i) {
        double wx = 0, wy = 0, ws = 0;
        for (Vertex j = 0; j < n_; ++j) {
          if (i == j) continue;
          const double dij = dist[i][j];
          const double w = 1 / (dij * dij);
          const double dx = centers_[i].x - centers_[j].x, dy = centers_[i].y - centers_[j].y;
          const double now = std::max(std::hypot(dx, dy), 1e-6);
          wx += w * (centers_[j].x + dij * dx / now);
          wy += w * (centers_[j].y + dij * dy / now);
          ws += w;
        }
        next[i] = {wx / ws, wy / ws};
      }
      centers_.swap(next);
    }
  }

  /// A Barnes-Hut quadtree of points, for repulsion from far groups as from their center.
  class Quad {
   public:
    explicit Quad(const std::vector<Point>& points) {
      double lo_x = 1e300, lo_y = 1e300, hi_x = -1e300, hi_y = -1e300;
      for (const Point& p : points) {
        lo_x = std::min(lo_x, p.x);
        lo_y = std::min(lo_y, p.y);
        hi_x = std::max(hi_x, p.x);
        hi_y = std::max(hi_y, p.y);
      }
      const double size = std::max({hi_x - lo_x, hi_y - lo_y, 1.0});
      nodes_.push_back(make(lo_x, lo_y, size));
      for (const Point& p : points) insert(0, p, 0);
    }

    [[nodiscard]] Point repulsion(const Point& at, double k2, double theta) const {
      Point f{};
      std::vector<std::size_t> stack{0};
      while (!stack.empty()) {
        const Node& node = nodes_[stack.back()];
        stack.pop_back();
        if (node.count == 0) continue;
        const double cx = node.sx / node.count, cy = node.sy / node.count;
        double dx = at.x - cx, dy = at.y - cy;
        double d = std::hypot(dx, dy);
        const bool leaf = node.child[0] == 0;
        if (leaf || node.size / std::max(d, 1e-9) < theta) {
          if (leaf && d < 1e-9) {
            // The point itself, or one at the same place: pushed apart along a fixed direction.
            const double others = node.count - (d < 1e-9 ? 1 : 0);
            if (others <= 0) continue;
            dx = 1e-3 * others;
            dy = 7e-4 * others;
            d = std::hypot(dx, dy);
          }
          const double push = node.count * k2 / d;
          f.x += dx / d * push;
          f.y += dy / d * push;
          continue;
        }
        for (std::size_t c : node.child) stack.push_back(c);
      }
      return f;
    }

   private:
    struct Node {
      double x, y, size;
      double sx = 0, sy = 0, count = 0;
      std::array<std::size_t, 4> child{};
      std::optional<Point> only;
    };
    static Node make(double x, double y, double size) {
      Node n{};
      n.x = x;
      n.y = y;
      n.size = size;
      return n;
    }

    void insert(std::size_t at, const Point& p, int depth) {
      for (;;) {
        Node& node = nodes_[at];
        node.sx += p.x;
        node.sy += p.y;
        node.count += 1;
        if (node.child[0] == 0) {
          if (!node.only || depth > 40) {
            if (!node.only) node.only = p;
            return;
          }
          // Split: four children, the one point there moved down.
          const Point old = *node.only;
          node.only.reset();
          const double h = node.size / 2;
          const double x = node.x, y = node.y;
          for (int i = 0; i < 4; ++i) {
            nodes_[at].child[static_cast<std::size_t>(i)] = nodes_.size();
            nodes_.push_back(make(x + (i % 2) * h, y + (i / 2) * h, h));
          }
          const std::size_t c = quadrant(at, old);
          Node& down = nodes_[c];
          down.sx += old.x;
          down.sy += old.y;
          down.count += 1;
          down.only = old;
        }
        at = quadrant(at, p);
        ++depth;
      }
    }

    [[nodiscard]] std::size_t quadrant(std::size_t at, const Point& p) const {
      const Node& node = nodes_[at];
      const double h = node.size / 2;
      const int i = (p.x >= node.x + h ? 1 : 0) + (p.y >= node.y + h ? 2 : 0);
      return node.child[static_cast<std::size_t>(i)];
    }

    std::vector<Node> nodes_;
  };

  // No two vertices overlapping: the whole drawing spread about its middle until none do,
  // keeping its shape (vertices at one place first moved apart a little).
  void separate() {
    if (n_ < 2) return;
    for (Vertex v = 1; v < n_; ++v) {
      for (Vertex u = 0; u < v && u < 64; ++u) {
        if (std::abs(centers_[u].x - centers_[v].x) < 1e-6 && std::abs(centers_[u].y - centers_[v].y) < 1e-6) {
          centers_[v].x += 0.5 * (v % 7 + 1);
          centers_[v].y += 0.37 * (v % 5 + 1);
        }
      }
    }
    double scale = 1;
    // Each pair needs the drawing scaled until it's apart along x or along y.
    const std::size_t limit = 4000;
    for (Vertex v = 0; v < n_; ++v) {
      if (v % 64 == 0) check();
      for (Vertex u = v + 1; u < n_ && (n_ <= limit || u < v + limit); ++u) {
        const double dx = std::abs(centers_[u].x - centers_[v].x), dy = std::abs(centers_[u].y - centers_[v].y);
        const double need_x = dx > 1e-9 ? ((sizes_[u].w + sizes_[v].w) / 2 + o_.gap / 2) / dx : 1e300;
        const double need_y = dy > 1e-9 ? ((sizes_[u].h + sizes_[v].h) / 2 + o_.gap / 2) / dy : 1e300;
        scale = std::max(scale, std::min(need_x, need_y));
      }
    }
    if (scale > 1) {
      for (Point& c : centers_) {
        c.x *= scale;
        c.y *= scale;
      }
    }
  }

  // Positions from centers, and straight edges border to border.
  Layout finish(bool tree) {
    Layout out;
    out.positions.resize(n_);
    out.layers.assign(depth_.begin(), depth_.end());
    double lo_x = 1e300, lo_y = 1e300;
    for (Vertex v = 0; v < n_; ++v) {
      lo_x = std::min(lo_x, centers_[v].x - sizes_[v].w / 2);
      lo_y = std::min(lo_y, centers_[v].y - sizes_[v].h / 2);
    }
    for (Vertex v = 0; v < n_; ++v) {
      centers_[v].x -= lo_x;
      centers_[v].y -= lo_y;
      out.positions[v] = {centers_[v].x - sizes_[v].w / 2, centers_[v].y - sizes_[v].h / 2};
    }
    // Where the line from a vertex's center towards `to` leaves its rectangle.
    const auto border = [&](Vertex v, Point to) {
      const Point c = centers_[v];
      const double dx = to.x - c.x, dy = to.y - c.y;
      const double hw = sizes_[v].w / 2, hh = sizes_[v].h / 2;
      if (std::abs(dx) < 1e-12 && std::abs(dy) < 1e-12) return c;
      const double tx = std::abs(dx) > 1e-12 ? hw / std::abs(dx) : 1e300, ty = std::abs(dy) > 1e-12 ? hh / std::abs(dy) : 1e300;
      const double t = std::min({tx, ty, 1.0});
      return Point{c.x + dx * t, c.y + dy * t};
    };
    out.routes.resize(g_.edge_count());
    for (EdgeId e = 0; e < g_.edge_count(); ++e) {
      const Edge& edge = g_.edge(e);
      std::vector<Point>& p = out.routes[e].points;
      if (edge.from == edge.to) {
        // A self-loop round the right side.
        const Point c = centers_[edge.from];
        const double hw = sizes_[edge.from].w / 2, hh = sizes_[edge.from].h / 2, r = std::max(8.0, o_.gap / 3);
        p = {{c.x + hw, c.y - hh / 2}, {c.x + hw + r, c.y - hh / 2}, {c.x + hw + r, c.y + hh / 2}, {c.x + hw, c.y + hh / 2}};
        out.routes[e].back = true;
        continue;
      }
      if (tree && parent_[edge.to] == edge.from) {
        p = {{centers_[edge.from].x, centers_[edge.from].y + sizes_[edge.from].h / 2}, {centers_[edge.to].x, centers_[edge.to].y - sizes_[edge.to].h / 2}};
        continue;
      }
      p = {border(edge.from, centers_[edge.to]), border(edge.to, centers_[edge.from])};
      out.routes[e].back = tree && depth_[edge.to] <= depth_[edge.from];
    }
    double hi_x = 0, hi_y = 0;
    for (Vertex v = 0; v < n_; ++v) {
      hi_x = std::max(hi_x, out.positions[v].x + sizes_[v].w);
      hi_y = std::max(hi_y, out.positions[v].y + sizes_[v].h);
    }
    double min_x = 0, min_y = 0;
    for (const EdgeRoute& r : out.routes) {
      for (const Point& q : r.points) {
        hi_x = std::max(hi_x, q.x);
        hi_y = std::max(hi_y, q.y);
        min_x = std::min(min_x, q.x);
        min_y = std::min(min_y, q.y);
      }
    }
    out.bounds = {min_x, min_y, hi_x - min_x, hi_y - min_y};
    return out;
  }

  const LayoutInput& in_;
  const Digraph& g_;
  const ArrangeOptions& o_;
  const std::atomic<bool>* cancel_;
  std::size_t n_ = 0;
  std::vector<Size> sizes_;
  std::vector<Point> centers_;
  std::vector<int> depth_;
  std::vector<Vertex> parent_, forest_, post_;
  std::vector<std::vector<Vertex>> children_;
};

}  // namespace

Result<Layout> arrange(const LayoutInput& input, Arrangement arrangement, const ArrangeOptions& options, const std::atomic<bool>* cancel) {
  if (input.graph == nullptr) return fail(Errc::InvalidArgument, "no graph to arrange");
  if (arrangement == Arrangement::Layered) {
    LayeredOptions o = options.layered;
    o.structured = false;
    o.regions = false;  // single-entry, single-exit regions are control flow's
    return layered(input, o, cancel);
  }
  if (arrangement == Arrangement::FlowChart || arrangement == Arrangement::FlowChartLeft) {
    FlowChartOptions o = options.flow_chart;
    o.left = arrangement == Arrangement::FlowChartLeft;
    return flow_chart(input, o, cancel);
  }
  if (input.graph->size() == 0) return Layout{};
  try {
    return Arranger(input, options, cancel).run(arrangement);
  } catch (const Canceled&) {
    return fail(Errc::Canceled, "the arrangement was canceled");
  }
}

}  // namespace geryon::graph
