// Where the labels of edges go: each on or beside a stretch its edge has alone, clear of
// everything else that's drawn.

#include "geryon/graph/labels.hh"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <unordered_map>
#include <utility>

namespace geryon::graph {
namespace {

constexpr double kCell = 128;   // the index's cells
constexpr double kOneLine = 1;  // runs nearer than this are drawn as one line
constexpr int kTries = 8;       // places tried along a run, half a label apart

using Span = std::pair<double, double>;

struct Run {
  Point a, b;  ///< in the edge's direction
  EdgeId edge;
  std::size_t index;  ///< which run of its route it is
  [[nodiscard]] bool upright() const { return a.x == b.x; }
  [[nodiscard]] bool across() const { return a.y == b.y; }
};

/// Things by the cells they're in.
class Cells {
 public:
  void add(const Rect& r, std::size_t id) {
    each(r, [&](std::int64_t key) { cells_[key].push_back(id); });
    if (id >= seen_.size()) seen_.resize(id + 1, 0);
  }
  /// Calls `f` once for each thing whose cells meet `r`.
  template <class F>
  void near(const Rect& r, F&& f) {
    ++stamp_;
    each(r, [&](std::int64_t key) {
      const auto it = cells_.find(key);
      if (it == cells_.end()) return;
      for (const std::size_t id : it->second) {
        if (seen_[id] == stamp_) continue;
        seen_[id] = stamp_;
        f(id);
      }
    });
  }

 private:
  template <class F>
  static void each(const Rect& r, F&& f) {
    const auto x0 = static_cast<std::int64_t>(std::floor(r.x / kCell)), x1 = static_cast<std::int64_t>(std::floor(r.right() / kCell));
    const auto y0 = static_cast<std::int64_t>(std::floor(r.y / kCell)), y1 = static_cast<std::int64_t>(std::floor(r.bottom() / kCell));
    for (std::int64_t y = y0; y <= y1; ++y) {
      for (std::int64_t x = x0; x <= x1; ++x) f((y << 32) ^ (x & 0xffffffff));
    }
  }
  std::unordered_map<std::int64_t, std::vector<std::size_t>> cells_;
  std::vector<std::uint32_t> seen_;
  std::uint32_t stamp_ = 0;
};

Rect bounds_of(const Point& a, const Point& b) { return {std::min(a.x, b.x), std::min(a.y, b.y), std::abs(a.x - b.x), std::abs(a.y - b.y)}; }

Rect grown(const Rect& r, double by) { return {r.x - by, r.y - by, r.w + 2 * by, r.h + 2 * by}; }

/// The part of `run` inside `r`, as the stretch across it takes; none where it stays outside.
std::optional<Span> inside(const Run& run, const Rect& r) {
  double from = 0, to = 1;
  const double dx = run.b.x - run.a.x, dy = run.b.y - run.a.y;
  const auto cut = [&](double d, double before, double after) {
    if (d == 0) return before > 0 && after > 0;
    double in = -before / d, out = after / d;
    if (in > out) std::swap(in, out);
    from = std::max(from, in);
    to = std::min(to, out);
    return from < to;
  };
  if (!cut(dx, run.a.x - r.x, r.right() - run.a.x) || !cut(dy, run.a.y - r.y, r.bottom() - run.a.y)) return std::nullopt;
  const double x0 = run.a.x + from * dx, x1 = run.a.x + to * dx;
  return Span{std::min(x0, x1), std::max(x0, x1)};
}

class Placer {
 public:
  Placer(const Digraph& g, const std::vector<std::vector<Point>>& routes, const std::vector<Rect>& vertices, const std::vector<EdgeLabel>& labels, const LabelOptions& options)
      : g_(g), routes_(routes), labels_(labels), o_(options) {
    for (const Rect& r : vertices) block(r);
    first_run_.reserve(routes.size() + 1);
    for (EdgeId e = 0; e < routes.size(); ++e) {
      first_run_.push_back(runs_.size());
      const std::vector<Point>& p = routes[e];
      for (std::size_t i = 0; i + 1 < p.size(); ++i) {
        run_cells_.add(bounds_of(p[i], p[i + 1]), runs_.size());
        runs_.push_back({p[i], p[i + 1], e, i});
      }
      if (p.size() >= 2) block(arrowhead(p, o_.arrow));
    }
    first_run_.push_back(runs_.size());
  }

  std::vector<std::optional<Rect>> place() {
    std::vector<std::optional<Rect>> out(routes_.size());
    for (EdgeId e = 0; e < routes_.size() && e < labels_.size(); ++e) {
      if (labels_[e].size.w <= 0 || routes_[e].size() < 2) continue;
      out[e] = place(e);
      if (out[e]) block(*out[e]);
    }
    return out;
  }

 private:
  /// A place a label could have, with how much of its width there's room for.
  struct Place {
    Rect at;
    bool by_its_end;  ///< on the two runs nearest the end it belongs to
  };

  void block(const Rect& r) {
    rect_cells_.add(r, rects_.size());
    rects_.push_back(r);
  }

  [[nodiscard]] std::optional<Rect> place(EdgeId e) {
    const EdgeLabel& label = labels_[e];
    const std::size_t runs = routes_[e].size() - 1;
    std::vector<Place> places;
    for (std::size_t k = 0; k < runs; ++k) {
      const std::size_t i = label.at_end ? runs - 1 - k : k;
      const Run& run = runs_[first_run_[e] + i];
      const std::size_t before = places.size();
      if (run.upright()) {
        beside(run, label, places);
      } else if (run.across()) {
        along(run, label, places);
      } else {
        on_slope(run, label, places);
      }
      for (std::size_t p = before; p < places.size(); ++p) places[p].by_its_end = k < 2;
      // Whole by its end: nothing further along is better.
      if (k < 2 && std::ranges::any_of(places, [&](const Place& p) { return p.at.w >= label.size.w; })) break;
    }
    // Whole by its end, or cut a little there; whole further along; then as little as will do.
    const auto best = [&](bool by_its_end, double least) -> const Place* {
      for (const Place& p : places) {
        if ((p.by_its_end || !by_its_end) && p.at.w >= std::max(least, label.least)) return &p;
      }
      return nullptr;
    };
    const double w = label.size.w;
    for (const auto& [by_its_end, least] : {std::pair{true, w}, std::pair{true, w * 0.6}, std::pair{false, w}, std::pair{true, 0.0}, std::pair{false, 0.0}}) {
      if (const Place* p = best(by_its_end, least)) return p->at;
    }
    return std::nullopt;
  }

  /// The stretches of a run no other edge shares, along it from low to high.
  [[nodiscard]] std::vector<Span> alone(const Run& run) {
    const bool up = run.upright();
    const Rect r = bounds_of(run.a, run.b);
    const double at = up ? r.x : r.y, lo = up ? r.y : r.x, hi = up ? r.bottom() : r.right();
    std::vector<Span> shared;
    run_cells_.near(grown(r, kOneLine), [&](std::size_t id) {
      const Run& other = runs_[id];
      if (other.edge == run.edge || !(up ? other.upright() : other.across())) return;
      const Rect o = bounds_of(other.a, other.b);
      if (std::abs((up ? o.x : o.y) - at) >= kOneLine) return;
      const Span both{std::max(lo, up ? o.y : o.x), std::min(hi, up ? o.bottom() : o.right())};
      if (both.first < both.second) shared.push_back(both);
    });
    return left_over({lo, hi}, std::move(shared));
  }

  /// `whole` without what's `taken`.
  [[nodiscard]] static std::vector<Span> left_over(Span whole, std::vector<Span> taken) {
    std::ranges::sort(taken);
    std::vector<Span> out;
    double from = whole.first;
    for (const auto& [lo, hi] : taken) {
      if (lo > from) out.emplace_back(from, std::min(lo, whole.second));
      from = std::max(from, hi);
    }
    if (from < whole.second) out.emplace_back(from, whole.second);
    return out;
  }

  /// Calls `f` with the stretch across taken by each thing that comes within reach of `r`, all
  /// but `own` itself.
  template <class F>
  void in_the_way(const Rect& r, const Run& own, F&& f) {
    const Rect reach = grown(r, o_.clear);
    rect_cells_.near(reach, [&](std::size_t id) {
      const Rect& o = rects_[id];
      if (o.x < reach.right() && reach.x < o.right() && o.y < reach.bottom() && reach.y < o.bottom()) f(Span{o.x - o_.clear, o.right() + o_.clear});
    });
    run_cells_.near(reach, [&](std::size_t id) {
      if (&runs_[id] == &own) return;
      if (const auto part = inside(runs_[id], reach)) f(Span{part->first - o_.clear, part->second + o_.clear});
    });
  }

  /// Beside an upright run: from the end it belongs to on, on the side away from the edge's
  /// neighbor first.
  void beside(const Run& run, const EdgeLabel& label, std::vector<Place>& out) {
    const double h = label.size.h, x = run.a.x;
    const bool down = run.b.y > run.a.y;
    const bool from_top = down != label.at_end;
    std::vector<Span> stretches = alone(run);
    if (!from_top) std::ranges::reverse(stretches);
    const bool left_first = !label.at_end && neighbor_right(run.edge);
    for (const auto& [lo, hi] : stretches) {
      for (const bool left : {left_first, !left_first}) {
        for (int k = 0; k < kTries; ++k) {
          const double by = o_.clear + k * h / 2;
          const double top = from_top ? lo + by : hi - by - h;
          if (top + h / 2 < lo || top + h / 2 > hi) break;
          double room = label.size.w;
          const Rect whole{left ? x - o_.gap - room : x + o_.gap, top, room, h};
          in_the_way(whole, run, [&](const Span& s) { room = std::min(room, left ? x - o_.gap - s.second : s.first - x - o_.gap); });
          if (room < label.least) continue;
          out.push_back({{left ? x - o_.gap - room : x + o_.gap, top, room, h}, true});
          if (room >= label.size.w) return;
        }
      }
    }
  }

  /// On a run across: in the first gap that holds it, from the end it belongs to on, else in the
  /// widest.
  void along(const Run& run, const EdgeLabel& label, std::vector<Place>& out) {
    const double h = label.size.h, y = run.a.y;
    const bool from_left = (run.b.x > run.a.x) != label.at_end;
    std::vector<Span> gaps;
    for (const auto& [lo, hi] : alone(run)) {
      const Span room{lo + o_.bend, hi - o_.bend};
      if (room.second - room.first < label.least) continue;
      std::vector<Span> taken;
      in_the_way({room.first, y - h / 2, room.second - room.first, h}, run, [&](const Span& s) { taken.push_back(s); });
      for (const Span& gap : left_over(room, std::move(taken))) gaps.push_back(gap);
    }
    if (!from_left) std::ranges::reverse(gaps);
    const Span* widest = nullptr;
    for (const Span& gap : gaps) {
      if (widest == nullptr || gap.second - gap.first > widest->second - widest->first) widest = &gap;
      if (gap.second - gap.first >= label.size.w) {
        widest = &gap;
        break;
      }
    }
    if (widest == nullptr || widest->second - widest->first < label.least) return;
    const double w = std::min(label.size.w, widest->second - widest->first);
    out.push_back({{from_left ? widest->first : widest->second - w, y - h / 2, w, h}, true});
  }

  /// On a slanting line, about its middle.
  void on_slope(const Run& run, const EdgeLabel& label, std::vector<Place>& out) {
    for (const double t : {0.5, 0.42, 0.58, 0.34, 0.66, 0.26, 0.74}) {
      const double at = label.at_end ? 1 - t : t;
      const Point c{run.a.x + (run.b.x - run.a.x) * at, run.a.y + (run.b.y - run.a.y) * at};
      const Rect r{c.x - label.size.w / 2, c.y - label.size.h / 2, label.size.w, label.size.h};
      bool free = true;
      in_the_way(r, run, [&](const Span&) { free = false; });
      if (!free) continue;
      out.push_back({r, true});
      return;
    }
  }

  /// Whether its source's other edges leave to the right of it.
  [[nodiscard]] bool neighbor_right(EdgeId e) const {
    double by = 0;
    for (const EdgeId other : g_.out(g_.edge(e).from)) {
      if (other != e && other < routes_.size() && !routes_[other].empty()) by += routes_[other].front().x - routes_[e].front().x;
    }
    return by > 0;
  }

  const Digraph& g_;
  const std::vector<std::vector<Point>>& routes_;
  const std::vector<EdgeLabel>& labels_;
  const LabelOptions& o_;
  std::vector<Rect> rects_;  ///< vertices, arrowheads and the labels placed so far
  std::vector<Run> runs_;
  std::vector<std::size_t> first_run_;  ///< per edge, in `runs_`
  Cells rect_cells_, run_cells_;
};

}  // namespace

Rect arrowhead(const std::vector<Point>& route, double size) {
  if (route.size() < 2) return {};
  const Point& tip = route.back();
  const Point& from = route[route.size() - 2];
  const double length = std::hypot(tip.x - from.x, tip.y - from.y);
  if (length <= 0) return {tip.x, tip.y, 0, 0};
  const double ux = (tip.x - from.x) / length, uy = (tip.y - from.y) / length;
  // The triangle's corners: its tip, and half its width to either side of its base's middle.
  const Point base{tip.x - ux * size, tip.y - uy * size};
  const double sx = std::abs(uy) * size / 2, sy = std::abs(ux) * size / 2;
  const double x0 = std::min(tip.x, base.x - sx), x1 = std::max(tip.x, base.x + sx);
  const double y0 = std::min(tip.y, base.y - sy), y1 = std::max(tip.y, base.y + sy);
  return {x0, y0, x1 - x0, y1 - y0};
}

std::vector<std::optional<Rect>> place_labels(const Digraph& g, const std::vector<std::vector<Point>>& routes, const std::vector<Rect>& vertices,
                                              const std::vector<EdgeLabel>& labels, const LabelOptions& options) {
  return Placer(g, routes, vertices, labels, options).place();
}

}  // namespace geryon::graph
