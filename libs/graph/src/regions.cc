// The region layout: the program structure tree's regions laid out bottom up,
// each by the layered layout's phases with its child regions standing in it as single vertices
// the size of their drawings, then each drawing put in its box. A region's entry edge comes down
// through the top of its box onto its entry vertex, and its exit edge leaves from the bottom of
// the box where it leaves the region's drawing, which gives that edge a column down to a vertex
// of no size below everything else (the sink). No other edge enters a box, so folding a region
// into one vertex changes only the boxes around it: their contents keep their layers and order.

#include <algorithm>
#include <atomic>
#include <cmath>
#include <vector>

#include "geryon/graph/analysis.hh"
#include "layered_core.hh"

namespace geryon::graph::detail {
namespace {

/// What a region's drawing holds: a vertex directly in it, or a child region's box.
struct Item {
  Vertex vertex = kNoVertex;
  int box = -1;
};

/// A region drawn as a box (the whole graph included), and where it went.
struct Box {
  int region = 0;
  int parent = -1;   ///< the box around it
  int item = -1;     ///< its place among the parent's items
  Vertex min = kNoVertex;  ///< its first vertex, which orders it among its parent's items
  std::vector<Item> items;
  Digraph graph;                  ///< over the items, and the sink last if it has one
  std::vector<EdgeId> edges;      ///< per edge of `graph`: the edge it stands for
  Vertex entry = kNoVertex;       ///< the item the region's entry edge comes into
  Vertex sink = kNoVertex;
  EdgeId to_sink = kNoEdge;       ///< the edge of `graph` that stands for the region's exit edge
  Layout layout;
  double in_port = 0, out_port = 0;  ///< from the drawing's left
  Point offset;                      ///< added to the drawing's points to place them
};

/// Points in a line, or repeated, dropped: corners only.
void simplify(std::vector<Point>& p) {
  std::vector<Point> out;
  for (const Point& q : p) {
    if (!out.empty() && out.back() == q) continue;
    if (out.size() >= 2) {
      const Point& a = out[out.size() - 2];
      const Point& b = out.back();
      if ((a.x == b.x && b.x == q.x) || (a.y == b.y && b.y == q.y)) out.pop_back();
    }
    out.push_back(q);
  }
  p = std::move(out);
}

}  // namespace

Layout layered_regions(const LayoutInput& input, const LayeredOptions& options, const std::atomic<bool>* cancel) {
  const Digraph& g = *input.graph;
  const std::size_t n = g.size();
  const auto check = [&] {
    if (cancel != nullptr && cancel->load(std::memory_order_relaxed)) throw Canceled{};
  };
  const std::vector<Vertex> roots = layout_roots(input);
  const RegionTree tree = program_structure_tree(g, roots);
  check();

  // A box for the whole graph and for each region of two vertices or more; a region of one
  // vertex is just that vertex. Parents come before children, as in the tree.
  std::vector<Box> boxes;
  std::vector<int> box_of(tree.regions.size(), -1);  // the box a region is in (its own, if it has one)
  for (std::size_t r = 0; r < tree.regions.size(); ++r) {
    const Region& region = tree.regions[r];
    if (r == 0 || region.size >= 2) {
      Box b;
      b.region = static_cast<int>(r);
      b.parent = r == 0 ? -1 : box_of[static_cast<std::size_t>(region.parent)];
      box_of[r] = static_cast<int>(boxes.size());
      boxes.push_back(std::move(b));
    } else {
      box_of[r] = box_of[static_cast<std::size_t>(region.parent)];
    }
  }
  std::vector<int> home(n);
  for (Vertex v = 0; v < n; ++v) {
    home[v] = box_of[static_cast<std::size_t>(tree.innermost[v])];
    Box& b = boxes[static_cast<std::size_t>(home[v])];
    b.min = std::min(b.min, v);
  }
  for (std::size_t i = boxes.size(); i-- > 1;) {
    Box& parent = boxes[static_cast<std::size_t>(boxes[i].parent)];
    parent.min = std::min(parent.min, boxes[i].min);
  }
  // Each box's items in the order of their first vertices, which is the order the vertices
  // came in: a region folded into one vertex takes its place.
  std::vector<Vertex> item_of(n);
  for (Vertex v = 0; v < n; ++v) boxes[static_cast<std::size_t>(home[v])].items.push_back({v, -1});
  for (std::size_t i = 1; i < boxes.size(); ++i) boxes[static_cast<std::size_t>(boxes[i].parent)].items.push_back({kNoVertex, static_cast<int>(i)});
  for (std::size_t i = 0; i < boxes.size(); ++i) {
    Box& b = boxes[i];
    const auto first = [&](const Item& it) { return it.box < 0 ? it.vertex : boxes[static_cast<std::size_t>(it.box)].min; };
    std::ranges::sort(b.items, {}, first);
    b.graph = Digraph(b.items.size());
    for (std::size_t k = 0; k < b.items.size(); ++k) {
      if (b.items[k].box < 0) {
        item_of[b.items[k].vertex] = static_cast<Vertex>(k);
      } else {
        boxes[static_cast<std::size_t>(b.items[k].box)].item = static_cast<int>(k);
      }
    }
  }

  // Each edge goes in the box holding both its ends: between two of its items, an end in a
  // child box standing for that box, for the child's region's exit or entry edge is the only
  // edge that leaves or enters it.
  std::vector<int> edge_box(g.edge_count(), -1);
  std::vector<EdgeId> edge_at(g.edge_count(), kNoEdge);  // its edge in that box's graph
  std::vector<int> leaves(g.edge_count(), -1), enters(g.edge_count(), -1);  // the child boxes it leaves and enters
  bool sound = true;
  for (EdgeId e = 0; e < g.edge_count() && sound; ++e) {
    const Edge& edge = g.edge(e);
    int a = home[edge.from], b = home[edge.to], at = a;
    Vertex from = item_of[edge.from], to = item_of[edge.to];
    if (a != b) {
      const int pa = boxes[static_cast<std::size_t>(a)].parent, pb = boxes[static_cast<std::size_t>(b)].parent;
      if (pa == b) {
        at = b;
        leaves[e] = a;
      } else if (pb == a) {
        at = a;
        enters[e] = b;
      } else if (pa == pb && pa >= 0) {
        at = pa;
        leaves[e] = a;
        enters[e] = b;
      } else {
        sound = false;
        break;
      }
      if (leaves[e] >= 0) {
        const Box& child = boxes[static_cast<std::size_t>(leaves[e])];
        sound = sound && tree.regions[static_cast<std::size_t>(child.region)].exit == e;
        from = static_cast<Vertex>(child.item);
      }
      if (enters[e] >= 0) {
        const Box& child = boxes[static_cast<std::size_t>(enters[e])];
        sound = sound && tree.regions[static_cast<std::size_t>(child.region)].entry == e;
        to = static_cast<Vertex>(child.item);
      }
    }
    Box& box = boxes[static_cast<std::size_t>(at)];
    edge_box[e] = at;
    edge_at[e] = box.graph.add_edge(from, to);
    box.edges.push_back(e);
  }
  // A region's entry and exit vertices are its own, not in a child's box (an edge enters or
  // leaves one region at most); the exit edge's copy goes down to the sink.
  for (std::size_t i = 1; i < boxes.size() && sound; ++i) {
    Box& b = boxes[i];
    const Region& region = tree.regions[static_cast<std::size_t>(b.region)];
    sound = home[region.entry_vertex] == static_cast<int>(i);
    b.entry = item_of[region.entry_vertex];
    if (region.exit != kNoEdge) {
      sound = sound && home[region.exit_vertex] == static_cast<int>(i);
      b.sink = b.graph.add_vertex();
      b.to_sink = b.graph.add_edge(item_of[region.exit_vertex], b.sink);
      b.edges.push_back(region.exit);
    }
  }
  if (!sound) return layered_flat(input, options, cancel);  // not a tree of regions: never so

  // Bottom up: each box laid out with its children's drawings as its vertices' sizes.
  for (std::size_t i = boxes.size(); i-- > 0;) {
    check();
    Box& b = boxes[i];
    LayoutInput local;
    local.graph = &b.graph;
    const std::size_t count = b.graph.size();
    local.sizes.assign(count, Size{});
    local.in_ports.assign(count, -1);
    local.out_ports.assign(count, -1);
    for (std::size_t k = 0; k < b.items.size(); ++k) {
      const Item& it = b.items[k];
      if (it.box < 0) {
        if (it.vertex < input.sizes.size()) local.sizes[k] = input.sizes[it.vertex];
        continue;
      }
      const Box& child = boxes[static_cast<std::size_t>(it.box)];
      local.sizes[k] = {child.layout.bounds.w, child.layout.bounds.h};
      local.in_ports[k] = child.in_port;
      if (child.sink != kNoVertex) local.out_ports[k] = child.out_port;
    }
    for (EdgeId e : b.edges) local.edges.push_back(e < input.edges.size() ? input.edges[e] : LayoutEdge{});
    // Room for the exit edge's label is kept where it goes on, under the box.
    if (b.to_sink != kNoEdge) local.edges[b.to_sink].start_room = local.edges[b.to_sink].end_room = 0;
    if (i == 0) {
      for (Vertex r : roots) {
        if (r >= n) continue;
        const int h = home[r];
        Vertex at = item_of[r];
        if (h != 0) {
          // A root inside a child's box: that box, the one of its line under the whole graph's.
          int c = h;
          while (boxes[static_cast<std::size_t>(c)].parent != 0) c = boxes[static_cast<std::size_t>(c)].parent;
          at = static_cast<Vertex>(boxes[static_cast<std::size_t>(c)].item);
        }
        if (std::ranges::find(local.roots, at) == local.roots.end()) local.roots.push_back(at);
      }
    } else {
      local.roots = {b.entry};
    }
    b.layout = layered_flat(local, options, cancel, b.sink);
    // The drawing moved to start at 0, 0, so its box's ports are plain offsets.
    const Rect at = b.layout.bounds;
    for (Point& p : b.layout.positions) p = {p.x - at.x, p.y - at.y};
    for (EdgeRoute& r : b.layout.routes) {
      for (Point& p : r.points) p = {p.x - at.x, p.y - at.y};
    }
    b.layout.bounds = {0, 0, at.w, at.h};
    if (i > 0) {
      b.in_port = b.layout.positions[b.entry].x + local.sizes[b.entry].w / 2;
      if (b.sink != kNoVertex) b.out_port = b.layout.positions[b.sink].x;
    }
  }

  // Top down: each child's drawing in its box.
  for (std::size_t i = 1; i < boxes.size(); ++i) {
    Box& b = boxes[i];
    const Box& parent = boxes[static_cast<std::size_t>(b.parent)];
    const Point at = parent.layout.positions[static_cast<std::size_t>(b.item)];
    b.offset = {parent.offset.x + at.x, parent.offset.y + at.y};
  }
  Layout out;
  out.positions.resize(n);
  for (Vertex v = 0; v < n; ++v) {
    const Box& b = boxes[static_cast<std::size_t>(home[v])];
    const Point p = b.layout.positions[item_of[v]];
    out.positions[v] = {b.offset.x + p.x, b.offset.y + p.y};
  }
  const auto placed = [](const Box& b, const std::vector<Point>& points) {
    std::vector<Point> moved;
    moved.reserve(points.size());
    for (const Point& p : points) moved.push_back({b.offset.x + p.x, b.offset.y + p.y});
    return moved;
  };
  out.routes.resize(g.edge_count());
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    check();
    const Box& box = boxes[static_cast<std::size_t>(edge_box[e])];
    const EdgeRoute& route = box.layout.routes[edge_at[e]];
    std::vector<Point> points;
    std::vector<Point> middle = placed(box, route.points);
    if (leaves[e] >= 0) {
      // From the exit vertex down to the bottom of its region's box, then on; the run out of
      // the box kept in the column the run inside ends in, which sums made a hair apart.
      const Box& child = boxes[static_cast<std::size_t>(leaves[e])];
      points = placed(child, child.layout.routes[child.to_sink].points);
      const double was = middle.front().x;
      for (Point& p : middle) {
        if (std::abs(p.x - was) > 1e-6) break;
        p.x = points.back().x;
      }
    }
    points.insert(points.end(), middle.begin(), middle.end());
    if (enters[e] >= 0) {
      // Down through the top of the box onto the entry vertex.
      const Box& child = boxes[static_cast<std::size_t>(enters[e])];
      points.push_back({points.back().x, child.offset.y + child.layout.positions[child.entry].y});
    }
    // The ends on the borders exactly as the vertices' positions put them.
    const Edge& edge = g.edge(e);
    const double source_h = edge.from < input.sizes.size() ? input.sizes[edge.from].h : 0;
    points.front().y = out.positions[edge.from].y + source_h;
    points.back().y = out.positions[edge.to].y;
    simplify(points);
    out.routes[e].points = std::move(points);
    out.routes[e].back = route.back;
  }
  for (const Box& b : boxes) out.dummies += b.layout.dummies;
  // Layers: the vertices' rows, by their tops.
  std::vector<double> tops;
  for (const Point& p : out.positions) tops.push_back(p.y);
  std::ranges::sort(tops);
  tops.erase(std::unique(tops.begin(), tops.end()), tops.end());
  out.layers.resize(n);
  for (Vertex v = 0; v < n; ++v) out.layers[v] = static_cast<int>(std::ranges::lower_bound(tops, out.positions[v].y) - tops.begin());
  // Bounds.
  double lo_x = 0, lo_y = 0, hi_x = 0, hi_y = 0;
  bool any = false;
  const auto take = [&](double x0, double y0, double x1, double y1) {
    if (!any) {
      lo_x = x0, lo_y = y0, hi_x = x1, hi_y = y1;
      any = true;
      return;
    }
    lo_x = std::min(lo_x, x0);
    lo_y = std::min(lo_y, y0);
    hi_x = std::max(hi_x, x1);
    hi_y = std::max(hi_y, y1);
  };
  for (Vertex v = 0; v < n; ++v) {
    const Size s = v < input.sizes.size() ? input.sizes[v] : Size{};
    take(out.positions[v].x, out.positions[v].y, out.positions[v].x + s.w, out.positions[v].y + s.h);
  }
  for (const EdgeRoute& r : out.routes) {
    for (const Point& q : r.points) take(q.x, q.y, q.x, q.y);
  }
  if (any) out.bounds = {lo_x, lo_y, hi_x - lo_x, hi_y - lo_y};
  return out;
}

}  // namespace geryon::graph::detail
