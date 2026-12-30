#include "geryon/graph/tiers.hh"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <map>
#include <utility>

namespace geryon::graph {

namespace {

/// One row of a level, and the room for runs across over it.
struct Row {
  std::vector<Vertex> cells;
  double aisle = 0;    ///< the width left free in its middle for the edges that go on down
  double y = 0;        ///< its vertices' tops
  double tracks_y = 0;  ///< the first run across over it
};

/// A vertex's edges: one stem, its runs across and its way down.
struct Stem {
  Vertex from = kNoVertex;
  std::size_t first = 0, last = 0;  ///< the rows it has targets in: the one under it, or on from there
  double port = 0;                  ///< where it leaves
  double lane = 0;                  ///< where it goes down past a row
  bool goes_down = false;
  std::map<std::size_t, std::vector<Vertex>> targets;  ///< by row
  std::map<std::size_t, int> track;                    ///< its run over each row it has one over
};

/// The points of a route without those in the middle of a straight run.
std::vector<Point> simplified(const std::vector<Point>& points) {
  std::vector<Point> out;
  for (const Point& p : points) {
    if (!out.empty() && out.back() == p) continue;
    if (out.size() >= 2) {
      const Point& a = out[out.size() - 2];
      const Point& b = out.back();
      if ((a.x == b.x && b.x == p.x) || (a.y == b.y && b.y == p.y)) out.pop_back();
    }
    out.push_back(p);
  }
  return out;
}

}  // namespace

Result<Layout> tiers(const LayoutInput& input, const std::vector<int>& levels, const TiersOptions& options, const std::atomic<bool>* cancel) {
  const Digraph& g = *input.graph;
  const std::size_t n = g.size();
  const auto canceled = [&] { return cancel != nullptr && cancel->load(std::memory_order_relaxed); };
  Layout out;
  out.positions.assign(n, {});
  out.layers.assign(n, 0);
  out.routes.assign(g.edge_count(), {});
  if (n == 0) return out;
  const auto width = [&](Vertex v) { return input.sizes[v].w; };

  // The rows: each level's vertices by what leads to them first, cut into rows as long as each
  // other.
  std::vector<Row> rows;
  std::vector<std::size_t> row_of(n, 0), place(n, 0);
  std::map<int, std::vector<Vertex>> by_level;
  for (Vertex v = 0; v < n; ++v) by_level[levels[v]].push_back(v);
  std::size_t placed = 0;
  for (auto& [level, vertices] : by_level) {
    if (canceled()) return fail(Errc::Canceled, "canceled");
    std::vector<std::size_t> first(n, std::numeric_limits<std::size_t>::max());
    for (const Vertex v : vertices) {
      for (const EdgeId e : g.in(v)) {
        if (const Vertex u = g.edge(e).from; levels[u] < level) first[v] = std::min(first[v], place[u]);
      }
    }
    std::ranges::stable_sort(vertices, {}, [&](Vertex v) { return std::pair(first[v], first[v] == std::numeric_limits<std::size_t>::max() && !g.out(v).empty()); });
    const std::size_t count = vertices.size(), least = static_cast<std::size_t>(std::max(1, options.row));
    const std::size_t most = count <= least ? least : std::max(least, static_cast<std::size_t>(std::ceil(std::sqrt(1.1 * static_cast<double>(count)))));
    const std::size_t split = (count + most - 1) / most;
    std::size_t next = 0;
    for (std::size_t r = 0; r < split; ++r) {
      Row row;
      const std::size_t take = count / split + (r < count % split ? 1 : 0);
      for (std::size_t i = 0; i < take; ++i, ++next) {
        row.cells.push_back(vertices[next]);
        row_of[vertices[next]] = rows.size();
        place[vertices[next]] = placed++;
      }
      rows.push_back(std::move(row));
    }
  }

  // The stems, and the lanes of those that go past a row: beside the middle, one taken again
  // further down once it's free.
  std::vector<Stem> stems;
  std::vector<std::size_t> stem_of(n, 0);
  for (Vertex v = 0; v < n; ++v) {
    Stem s;
    s.from = v;
    for (const EdgeId e : g.out(v)) {
      const Vertex to = g.edge(e).to;
      if (row_of[to] <= row_of[v]) return fail(Errc::InvalidArgument, "an edge that doesn't go to a deeper level");
      s.targets[row_of[to]].push_back(to);
    }
    if (s.targets.empty()) continue;
    s.first = row_of[v] + 1;
    s.last = s.targets.rbegin()->first;
    s.goes_down = s.last > s.first;
    stem_of[v] = stems.size();
    stems.push_back(std::move(s));
  }
  std::vector<std::size_t> by_row(stems.size());
  for (std::size_t i = 0; i < stems.size(); ++i) by_row[i] = i;
  std::ranges::stable_sort(by_row, {}, [&](std::size_t i) { return stems[i].first; });
  std::vector<std::size_t> busy_to;  // per lane: the last row its stem has a run over
  for (const std::size_t i : by_row) {
    Stem& s = stems[i];
    if (!s.goes_down) continue;
    std::size_t lane = 0;
    while (lane < busy_to.size() && busy_to[lane] >= s.first) ++lane;
    if (lane == busy_to.size()) busy_to.push_back(0);
    busy_to[lane] = s.last;
    // 0, then a step right, a step left, two right …
    s.lane = static_cast<double>((lane + 1) / 2) * options.track_gap * (lane % 2 == 1 ? 1 : -1);
    if (lane == 0) s.lane = 0;
    for (std::size_t r = s.first; r < s.last; ++r) rows[r].aisle = std::max(rows[r].aisle, 2 * (std::abs(s.lane) + options.edge_gap));
    ++out.dummies;
  }

  // Across: a row about its middle, its vertices by where what leads to them is.
  std::vector<double> middle(n, 0);
  for (Row& row : rows) {
    if (canceled()) return fail(Errc::Canceled, "canceled");
    std::ranges::stable_sort(row.cells, {}, [&](Vertex v) {
      double sum = 0;
      int count = 0;
      for (const EdgeId e : g.in(v)) {
        sum += middle[g.edge(e).from];
        ++count;
      }
      return count > 0 ? sum / count : 0.0;
    });
    const auto lay = [&](std::size_t from, std::size_t to, double x) {
      for (std::size_t i = from; i < to; ++i) {
        const Vertex v = row.cells[i];
        out.positions[v].x = x;
        middle[v] = x + width(v) / 2;
        x += width(v) + options.node_gap;
      }
    };
    const auto length = [&](std::size_t from, std::size_t to) {
      double sum = 0;
      for (std::size_t i = from; i < to; ++i) sum += width(row.cells[i]) + (i > from ? options.node_gap : 0);
      return sum;
    };
    const std::size_t count = row.cells.size();
    if (row.aisle > 0) {
      const double aside = std::max(row.aisle, options.node_gap) / 2;
      const std::size_t half = count / 2;
      lay(0, half, -aside - length(0, half));
      lay(half, count, aside);
    } else {
      lay(0, count, -length(0, count) / 2);
    }
  }

  // Where each leaves: the middle of its bottom, or as near it as is clear of the other lines
  // up and down over the row under it.
  std::vector<std::vector<std::pair<double, Vertex>>> down(rows.size());  // per row: the middles of its vertices
  std::vector<std::vector<std::pair<double, Vertex>>> through(rows.size());  // and the lanes over it, by their stems' vertices
  for (std::size_t r = 0; r < rows.size(); ++r) {
    for (const Vertex v : rows[r].cells) {
      if (!g.in(v).empty()) down[r].emplace_back(middle[v], v);
    }
  }
  for (const Stem& s : stems) {
    for (std::size_t r = s.first; s.goes_down && r <= s.last; ++r) through[r].emplace_back(s.lane, s.from);
  }
  for (Stem& s : stems) {
    if (canceled()) return fail(Errc::Canceled, "canceled");
    const std::vector<Vertex>* own = s.targets.contains(s.first) ? &s.targets[s.first] : nullptr;
    const auto clear = [&](double x) {
      for (const auto& [at, v] : down[s.first]) {
        if (std::abs(at - x) < options.track_gap && (own == nullptr || std::ranges::find(*own, v) == own->end())) return false;
      }
      return std::ranges::none_of(through[s.first], [&](const auto& lane) { return lane.second != s.from && std::abs(lane.first - x) < options.track_gap; });
    };
    const double left = out.positions[s.from].x + options.track_gap, right = left + width(s.from) - 2 * options.track_gap;
    s.port = middle[s.from];
    for (int step = 0; step < 64; ++step) {
      const double x = middle[s.from] + static_cast<double>((step + 1) / 2) * options.track_gap * (step % 2 == 1 ? 1 : -1);
      if (x < left || x > right || !clear(x)) continue;
      s.port = x;
      break;
    }
  }

  // The runs across over each row, those that would lie on each other on tracks of their own;
  // then the rows' heights.
  std::vector<double> end_room(rows.size(), 0), start_room(rows.size(), 0);
  for (EdgeId e = 0; e < g.edge_count() && e < input.edges.size(); ++e) {
    end_room[row_of[g.edge(e).to]] = std::max(end_room[row_of[g.edge(e).to]], input.edges[e].end_room);
    start_room[row_of[g.edge(e).from] + 1] = std::max(start_room[row_of[g.edge(e).from] + 1], input.edges[e].start_room);
  }
  double y = 0;
  for (std::size_t r = 0; r < rows.size(); ++r) {
    if (canceled()) return fail(Errc::Canceled, "canceled");
    struct Run {
      double from = 0, to = 0;
      std::size_t stem = 0;
    };
    std::vector<Run> runs;
    for (std::size_t i = 0; i < stems.size(); ++i) {
      const Stem& s = stems[i];
      if (r < s.first || r > s.last || (r > s.first && !s.targets.contains(r))) continue;
      const double in = r == s.first ? s.port : s.lane;
      Run run{in, in, i};
      const auto take = [&run](double x) {
        run.from = std::min(run.from, x);
        run.to = std::max(run.to, x);
      };
      if (s.goes_down && r < s.last) take(s.lane);
      if (const auto it = s.targets.find(r); it != s.targets.end()) {
        for (const Vertex v : it->second) take(middle[v]);
      }
      runs.push_back(run);
    }
    std::ranges::stable_sort(runs, {}, &Run::from);
    std::vector<double> ends;  // per track: where its last run ends
    for (const Run& run : runs) {
      std::size_t track = 0;
      while (track < ends.size() && ends[track] + options.track_gap > run.from) ++track;
      if (track == ends.size()) ends.push_back(0);
      ends[track] = run.to;
      stems[run.stem].track[r] = static_cast<int>(track);
    }
    if (r > 0) {
      rows[r].tracks_y = y + std::max(options.layer_gap / 2, start_room[r]);
      y = rows[r].tracks_y + static_cast<double>(ends.empty() ? 0 : ends.size() - 1) * options.track_gap + std::max(options.layer_gap / 2, end_room[r]);
    }
    rows[r].y = y;
    double height = 0;
    for (const Vertex v : rows[r].cells) {
      out.positions[v].y = y;
      out.layers[v] = static_cast<int>(r);
      height = std::max(height, input.sizes[v].h);
    }
    y += height;
  }

  // The routes: down from the port, across, and down the middle to the run over the target's row.
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    const Edge& edge = g.edge(e);
    const Stem& s = stems[stem_of[edge.from]];
    const std::size_t r = row_of[edge.to];
    const auto run_y = [&](std::size_t row) { return rows[row].tracks_y + static_cast<double>(s.track.at(row)) * options.track_gap; };
    std::vector<Point> points{{s.port, out.positions[edge.from].y + input.sizes[edge.from].h}, {s.port, run_y(s.first)}};
    if (r > s.first) {
      points.push_back({s.lane, run_y(s.first)});
      points.push_back({s.lane, run_y(r)});
    }
    points.push_back({middle[edge.to], run_y(r)});
    points.push_back({middle[edge.to], out.positions[edge.to].y});
    out.routes[e].points = simplified(points);
  }

  double x0 = std::numeric_limits<double>::max(), x1 = std::numeric_limits<double>::lowest();
  for (Vertex v = 0; v < n; ++v) {
    x0 = std::min(x0, out.positions[v].x);
    x1 = std::max(x1, out.positions[v].x + width(v));
  }
  for (const EdgeRoute& route : out.routes) {
    for (const Point& p : route.points) {
      x0 = std::min(x0, p.x);
      x1 = std::max(x1, p.x);
    }
  }
  out.bounds = {x0, 0, x1 - x0, y};
  return out;
}

}  // namespace geryon::graph
