// Organize: Ghidra's modularization commands (ghidra.app.cmd.module) and Geryon's own
// groupings, found from the listing and written as tree ops.

#include "geryon/changeset/organize.hh"

#include <algorithm>
#include <cctype>
#include <functional>
#include <map>
#include <set>
#include <string>

#include "geryon/analysis/block_models.hh"
#include "geryon/graph/analysis.hh"
#include "geryon/graph/digraph.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::changeset {

namespace {

using program::Address;
using program::AddressSet;

constexpr std::pair<OrganizeKind, std::string_view> kKinds[] = {
    {OrganizeKind::Subroutine, "subroutine"}, {OrganizeKind::Dominance, "dominance"}, {OrganizeKind::ComplexityDepth, "complexity_depth"},
    {OrganizeKind::SourceFile, "source_file"}, {OrganizeKind::Namespace, "namespace"},  {OrganizeKind::Library, "library"},
    {OrganizeKind::Tag, "tag"},
};

AddressSet memory_of(const listing::ListingModel& model) { return model.memory(); }

AddressSet body_of(const program::Function& f) {
  AddressSet s;
  for (const auto& [first, last] : f.body) s.add(first, last);
  return s;
}

OrganizeNode fragment(std::string name, AddressSet set) {
  OrganizeNode n;
  n.name = std::move(name);
  n.fragment = true;
  n.set = std::move(set);
  return n;
}

OrganizeNode folder(std::string name) {
  OrganizeNode n;
  n.name = std::move(name);
  return n;
}

// The call graph of the subroutine model's blocks (AbstractModularizationCmd.createCallGraph):
// a vertex per block, an edge per call to a block within the addresses.
struct CallGraph {
  graph::Digraph g;
  std::vector<const analysis::ModelBlock*> blocks;
  std::vector<std::string> names;
};

Result<CallGraph> call_graph(analysis::BlockModel& model, const std::optional<AddressSet>& within, const std::function<bool()>& stop) {
  CallGraph out;
  std::map<const analysis::ModelBlock*, graph::Vertex> index;
  const auto vertex = [&](const analysis::ModelBlock* b) {
    auto [it, fresh] = index.try_emplace(b, 0);
    if (fresh) {
      it->second = out.g.add_vertex();
      out.blocks.push_back(b);
      out.names.push_back(model.block_name(*b));
    }
    return it->second;
  };
  std::unique_ptr<analysis::BlockIterator> it = within ? model.blocks_overlapping(*within) : model.blocks();
  while (it->has_next()) {
    if (stop && stop()) return fail(Errc::Canceled, "Organize was stopped");
    const analysis::ModelBlock* block = it->next();
    if (block == nullptr) continue;
    const graph::Vertex from = vertex(block);
    for (const analysis::BlockReference& ref : model.destinations(*block)) {
      const analysis::ModelBlock* target = model.first_block_containing(analysis::destination_address(ref));
      if (target == nullptr) continue;  // an external, or no code
      if (within && !within->contains(target->first_start())) continue;
      const graph::Vertex to = vertex(target);
      out.g.add_edge(from, to);
    }
  }
  return out;
}

// GraphAlgorithms.getEntryPoints: the sources, and one vertex of each strongly connected part
// nothing outside it reaches.
std::vector<graph::Vertex> entry_points(const CallGraph& cg) {
  const graph::Digraph& g = cg.g;
  std::vector<graph::Vertex> sources;
  for (graph::Vertex v = 0; v < g.size(); ++v) {
    if (g.in(v).empty()) sources.push_back(v);
  }
  const std::vector<bool> reached = graph::reachable_from(g, sources);
  const graph::Components parts = graph::strongly_connected(g);
  std::map<int, graph::Vertex> first_of;  // an unreached part's lowest vertex, if nothing outside flows in
  std::set<int> fed;
  for (graph::Vertex v = 0; v < g.size(); ++v) {
    if (reached[v]) continue;
    for (const graph::EdgeId e : g.in(v)) {
      if (parts.of[g.edge(e).from] != parts.of[v]) fed.insert(parts.of[v]);
    }
    const auto [at, fresh] = first_of.try_emplace(parts.of[v], v);
    if (!fresh && cg.blocks[v]->first_start() < cg.blocks[at->second]->first_start()) at->second = v;
  }
  for (const auto& [part, v] : first_of) {
    if (!fed.contains(part)) sources.push_back(v);
  }
  std::ranges::sort(sources, {}, [&](graph::Vertex v) { return cg.blocks[v]->first_start(); });
  return sources;
}

Result<std::vector<OrganizeNode>> by_subroutine(listing::ListingModel& model, const OrganizeOptions& o, const std::function<bool()>& stop) {
  auto base = analysis::make_block_model(model, analysis::kMultipleEntryModel);
  std::unique_ptr<analysis::BlockModel> own;
  analysis::BlockModel* part = base.get();
  if (!o.model.empty() && o.model != analysis::kMultipleEntryModel) {
    own = analysis::make_block_model(model, o.model);
    if (own == nullptr || !analysis::is_subroutine_model(o.model)) return fail(Errc::InvalidArgument, "no subroutine model called " + o.model);
    part = own.get();
  }
  std::vector<OrganizeNode> out;
  std::unique_ptr<analysis::BlockIterator> it = o.within ? base->blocks_overlapping(*o.within) : base->blocks();
  while (it->has_next()) {
    if (stop && stop()) return fail(Errc::Canceled, "Organize was stopped");
    const analysis::ModelBlock* cb = it->next();
    if (cb == nullptr) continue;
    std::vector<OrganizeNode> parts;
    std::unique_ptr<analysis::BlockIterator> in = part->blocks_overlapping(cb->body);
    while (in->has_next()) {
      if (const analysis::ModelBlock* p = in->next()) parts.push_back(fragment(part->block_name(*p), p->body));
    }
    if (parts.size() > 1) {
      OrganizeNode f = folder(base->block_name(*cb));
      f.children = std::move(parts);
      out.push_back(std::move(f));
    } else {
      for (OrganizeNode& p : parts) out.push_back(std::move(p));
    }
  }
  return out;
}

Result<std::vector<OrganizeNode>> by_dominance(listing::ListingModel& model, const OrganizeOptions& o, const std::function<bool()>& stop) {
  auto sub = analysis::make_block_model(model, analysis::kMultipleEntryModel);
  auto cg = call_graph(*sub, o.within, stop);
  if (!cg) return std::unexpected(cg.error());
  if (cg->g.size() == 0) return std::vector<OrganizeNode>{};
  std::vector<graph::Vertex> entries = entry_points(*cg);
  // createRoot: the one entry, or a "Dominance" vertex before all of them.
  std::optional<graph::Vertex> dummy;
  graph::Vertex root = entries.empty() ? 0 : entries.front();
  if (entries.size() != 1) {
    dummy = cg->g.add_vertex();
    for (const graph::Vertex e : entries) cg->g.add_edge(*dummy, e);
    root = *dummy;
  }
  const std::vector<graph::Vertex> roots{root};
  const graph::DominatorTree tree = graph::DominatorTree::build(cg->g, roots);
  const auto name = [&](graph::Vertex v) { return dummy && v == *dummy ? std::string("Dominance") : cg->names[v]; };
  // rebuildProgramTree: a vertex with children is a folder of its own fragment and theirs.
  std::function<void(graph::Vertex, std::vector<OrganizeNode>&, int)> rebuild = [&](graph::Vertex v, std::vector<OrganizeNode>& into, int depth) {
    std::vector<graph::Vertex> kids(tree.children(v).begin(), tree.children(v).end());
    std::ranges::sort(kids, {}, [&](graph::Vertex k) { return cg->blocks[k]->first_start(); });
    const bool real = !(dummy && v == *dummy);
    if (kids.empty() || depth > 4096) {
      if (real) into.push_back(fragment(name(v), cg->blocks[v]->body));
      return;
    }
    OrganizeNode f = folder(name(v));
    if (real) f.children.push_back(fragment(name(v), cg->blocks[v]->body));
    for (const graph::Vertex k : kids) rebuild(k, f.children, depth + 1);
    into.push_back(std::move(f));
  };
  std::vector<OrganizeNode> out;
  rebuild(root, out, 0);
  return out;
}

Result<std::vector<OrganizeNode>> by_complexity(listing::ListingModel& model, const OrganizeOptions& o, const std::function<bool()>& stop) {
  auto sub = analysis::make_block_model(model, analysis::kMultipleEntryModel);
  auto cg = call_graph(*sub, o.within, stop);
  if (!cg) return std::unexpected(cg.error());
  const graph::Digraph& g = cg->g;
  // getComplexityDepth: in post order, one more than the deepest child already given a level.
  std::vector<int> level(g.size(), -1);
  std::vector<bool> seen(g.size(), false);
  std::vector<graph::Vertex> order;
  for (const graph::Vertex start : entry_points(*cg)) {
    if (seen[start]) continue;
    std::vector<std::pair<graph::Vertex, std::size_t>> stack{{start, 0}};
    seen[start] = true;
    while (!stack.empty()) {
      auto& [v, next] = stack.back();
      const auto out_edges = g.out(v);
      if (next < out_edges.size()) {
        const graph::Vertex w = g.edge(out_edges[next++]).to;
        if (!seen[w]) {
          seen[w] = true;
          stack.emplace_back(w, 0);
        }
        continue;
      }
      order.push_back(v);
      stack.pop_back();
    }
  }
  int top = -1;
  for (const graph::Vertex v : order) {
    int deepest = -1;
    for (const graph::EdgeId e : g.out(v)) deepest = std::max(deepest, level[g.edge(e).to]);
    level[v] = deepest + 1;
    top = std::max(top, level[v]);
  }
  // partitionVerticesByReverseLevel: Level 0 is the deepest.
  std::vector<OrganizeNode> out;
  for (int i = 0; i <= top; ++i) out.push_back(folder("Level " + std::to_string(i)));
  for (const graph::Vertex v : order) out[static_cast<std::size_t>(top - level[v])].children.push_back(fragment(cg->names[v], cg->blocks[v]->body));
  for (OrganizeNode& f : out) {
    std::ranges::sort(f.children, {}, [](const OrganizeNode& n) { return n.set.empty() ? Address{} : n.set.first(); });
  }
  return out;
}

// The function nodes of Geryon's own groupings: each in the folders `place` gives it (none: left
// where it is).
Result<std::vector<OrganizeNode>> by_function(listing::ListingModel& model, const OrganizeOptions& o,
                                              const std::function<std::vector<std::string>(const program::Function&)>& place) {
  std::vector<OrganizeNode> out;
  const program::SymbolTable& symbols = model.symbols();
  const AddressSet memory = memory_of(model);
  std::vector<const program::Function*> functions;
  for (const program::Function& f : model.functions().all()) {
    if (!f.external && f.symbol != nullptr) functions.push_back(&f);
  }
  std::ranges::sort(functions, {}, &program::Function::entry);
  for (const program::Function* f : functions) {
    AddressSet set = body_of(*f).intersection(memory);
    if (o.within) set = set.intersection(*o.within);
    if (set.empty()) continue;
    const std::vector<std::string> path = place(*f);
    if (path.empty()) continue;
    std::vector<OrganizeNode>* at = &out;
    for (const std::string& part : path) {
      auto it = std::ranges::find_if(*at, [&](const OrganizeNode& n) { return !n.fragment && n.name == part; });
      if (it == at->end()) {
        at->push_back(folder(part));
        it = std::prev(at->end());
      }
      at = &it->children;
    }
    at->push_back(fragment(symbols.name(*f->symbol), std::move(set)));
  }
  return out;
}

std::vector<std::string> split(const std::string& path, std::string_view by) {
  std::vector<std::string> out;
  std::size_t from = 0;
  while (true) {
    const std::size_t to = path.find(by, from);
    out.push_back(path.substr(from, to == std::string::npos ? std::string::npos : to - from));
    if (to == std::string::npos) break;
    from = to + by.size();
  }
  return out;
}

Result<std::vector<OrganizeNode>> by_kind(listing::ListingModel& model, const OrganizeOptions& o, const std::function<bool()>& stop) {
  const program::SymbolTable& symbols = model.symbols();
  switch (o.kind) {
    case OrganizeKind::Subroutine: return by_subroutine(model, o, stop);
    case OrganizeKind::Dominance: return by_dominance(model, o, stop);
    case OrganizeKind::ComplexityDepth: return by_complexity(model, o, stop);
    case OrganizeKind::Namespace:
      return by_function(model, o, [&](const program::Function& f) {
        std::vector<std::string> parts = split(symbols.path(*f.symbol), "::");
        parts.pop_back();  // the function's own name
        return parts;      // the global namespace's functions stay where they are
      });
    case OrganizeKind::Tag:
      return by_function(model, o, [](const program::Function& f) { return f.tags.empty() ? std::vector<std::string>{} : std::vector<std::string>{f.tags.front()}; });
    case OrganizeKind::Library:
      return by_function(model, o, [&](const program::Function& f) {
        // A thunk, followed to the external it ends at: that external's library.
        const program::Function* at = &f;
        for (int guard = 0; at != nullptr && at->thunked && guard < 64; ++guard) at = model.functions().find(*at->thunked);
        if (at == nullptr || at == &f || !at->external || at->symbol == nullptr) return std::vector<std::string>{};
        const std::vector<std::string> parts = split(symbols.path(*at->symbol), "::");
        return parts.size() > 1 ? std::vector<std::string>{parts.front()} : std::vector<std::string>{"<EXTERNAL>"};
      });
    case OrganizeKind::SourceFile: {
      auto files = model.program().source_files();
      if (!files) return std::unexpected(files.error());
      auto entries = model.program().source_map();
      if (!entries) return std::unexpected(entries.error());
      std::map<std::int64_t, std::string> names;
      for (const program::SourceFile& sf : *files) names[sf.id] = sf.path.substr(sf.path.find_last_of('/') + 1);
      std::map<Address, std::int64_t> by_base;  // the first file whose entry starts at an address
      for (const program::SourceMapEntry& e : *entries) by_base.try_emplace(e.base, e.file_id);
      return by_function(model, o, [&](const program::Function& f) {
        // The file of the entry holding the function's entry, else of the first entry in its body.
        for (const program::SourceMapEntry& e : *entries) {
          if (e.base.space == f.entry.space && !(f.entry < e.base) && f.entry.offset - e.base.offset < std::max<std::uint64_t>(e.length, 1)) {
            if (auto n = names.find(e.file_id); n != names.end()) return std::vector<std::string>{n->second};
          }
        }
        for (const auto& [first, last] : f.body) {
          if (auto it = by_base.lower_bound(first); it != by_base.end() && !(last < it->first)) {
            if (auto n = names.find(it->second); n != names.end()) return std::vector<std::string>{n->second};
          }
        }
        return std::vector<std::string>{};
      });
    }
  }
  return fail(Errc::InvalidArgument, "no such way to organize");
}

}  // namespace

std::string_view organize_kind_name(OrganizeKind kind) {
  for (const auto& [k, n] : kKinds) {
    if (k == kind) return n;
  }
  return {};
}

std::optional<OrganizeKind> organize_kind_named(std::string_view name) {
  for (const auto& [k, n] : kKinds) {
    if (n == name) return k;
  }
  return std::nullopt;
}

std::string organize_tree_name(OrganizeKind kind, std::string_view model) {
  switch (kind) {
    case OrganizeKind::Subroutine: return model.empty() ? "By Subroutine" : "By Subroutine (" + std::string(model) + ")";
    case OrganizeKind::Dominance: return "By Dominance";
    case OrganizeKind::ComplexityDepth: return "By Complexity Depth";
    case OrganizeKind::SourceFile: return "By Source File";
    case OrganizeKind::Namespace: return "By Namespace";
    case OrganizeKind::Library: return "By Library";
    case OrganizeKind::Tag: return "By Tag";
  }
  return "Organized";
}

Result<std::vector<OrganizeNode>> organize(listing::ListingModel& model, const OrganizeOptions& options, const std::function<bool()>& stop) {
  auto found = by_kind(model, options, stop);
  if (!found) return found;
  // Empty fragments and folders go, as cleanEmpty takes them away.
  std::function<void(std::vector<OrganizeNode>&)> prune = [&](std::vector<OrganizeNode>& nodes) {
    for (OrganizeNode& n : nodes) prune(n.children);
    std::erase_if(nodes, [](const OrganizeNode& n) { return n.fragment ? n.set.empty() : n.children.empty(); });
  };
  prune(*found);
  return found;
}

Result<ChangeSet> organize_changeset(listing::ListingModel& model, const OrganizeOptions& o, const std::vector<OrganizeNode>& nodes) {
  const program::Program& p = model.program();
  auto trees = p.program_trees();
  if (!trees) return std::unexpected(trees.error());
  ChangeSet cs;
  std::set<std::string> taken;
  std::string tree;
  // What the tree holds before: each fragment's addresses and the folders holding it.
  struct Existing {
    std::string name;
    AddressSet set;
    std::vector<std::optional<std::string>> parents;
  };
  std::vector<Existing> existing;
  if (o.in_place) {
    const auto it = std::ranges::find_if(*trees, [&](const program::ProgramTree& t) { return o.tree ? t.name == *o.tree : true; });
    if (it == trees->end()) return fail(Errc::NotFound, "no tree " + o.tree.value_or(""));
    tree = it->name;
    for (const auto& [id, n] : it->modules) taken.insert(n);
    for (const auto& [id, n] : it->fragments) taken.insert(n);
    for (const auto& [id, n] : it->fragments) {
      Existing e{n, {}, {}};
      if (auto r = it->ranges.find(id); r != it->ranges.end()) {
        for (const auto& [first, last] : r->second) e.set.add(first, last);
      }
      for (const auto& [parent, kids] : it->children) {
        if (std::ranges::find(kids, -id) == kids.end()) continue;
        e.parents.push_back(parent == 0 ? std::nullopt : std::optional(it->modules.at(parent)));
      }
      existing.push_back(std::move(e));
    }
    if (o.into && !taken.contains(*o.into)) return fail(Errc::NotFound, "no folder " + *o.into + " in " + tree);
  } else {
    // A new tree, named as asked or for the kind, "(n)" while that's taken.
    const std::string base = o.tree.value_or(organize_tree_name(o.kind, o.model));
    tree = base;
    for (int n = 1; std::ranges::any_of(*trees, [&](const program::ProgramTree& t) { return t.name == tree; }); ++n) tree = base + "(" + std::to_string(n) + ")";
    cs.items.push_back(Item{"tree_create", {{"name", Value::text(tree)}}});
    // createRootModule: the root, named for the program, and a fragment for each block's name.
    taken.insert(p.name());
    std::map<std::string, AddressSet> blocks;
    for (const program::MemoryBlock& b : p.blocks()) {
      std::string name = b.name;
      if (name == p.name()) name += ".1";
      blocks[name].add(b.start, b.end());
    }
    for (auto& [name, set] : blocks) {
      taken.insert(name);
      existing.push_back({name, std::move(set), {std::nullopt}});
    }
  }
  const auto unique = [&](const std::string& base) {
    std::string name = base;
    for (int n = 1; taken.contains(name); ++n) name = base + "(" + std::to_string(n) + ")";
    taken.insert(name);
    return name;
  };
  AddressSet moved;
  std::function<void(const OrganizeNode&, const std::optional<std::string>&)> emit = [&](const OrganizeNode& n, const std::optional<std::string>& parent) {
    if (n.fragment) {
      const std::string name = unique(n.name);
      Value::Object f{{"name", Value::text(name)}};
      if (parent) f.emplace_back("module", Value::text(*parent));
      f.emplace_back("tree", Value::text(tree));
      cs.items.push_back(Item{"fragment_create", std::move(f)});
      for (const AddressSet::Range& r : n.set.ranges()) {
        cs.items.push_back(Item{"fragment_move_into", {{"name", Value::text(name)}, {"address", Value::text(r.first.str())}, {"end", Value::text(r.last.str())}, {"tree", Value::text(tree)}}});
      }
      moved.add(n.set);
      return;
    }
    const std::string name = unique(o.counts_in_names ? n.name + "   [" + std::to_string(n.children.size()) + "]" : n.name);
    Value::Object f{{"name", Value::text(name)}};
    if (parent) f.emplace_back("parent", Value::text(*parent));
    f.emplace_back("tree", Value::text(tree));
    cs.items.push_back(Item{"module_create", std::move(f)});
    for (const OrganizeNode& c : n.children) emit(c, name);
  };
  for (const OrganizeNode& n : nodes) emit(n, o.in_place ? o.into : std::nullopt);
  // cleanEmpty: the fragments the moves leave with nothing, out of every folder.
  for (const Existing& e : existing) {
    AddressSet left = e.set;
    left.remove(moved);
    if (!left.empty() || e.set.empty()) continue;
    for (const std::optional<std::string>& parent : e.parents) {
      Value::Object f{{"name", Value::text(e.name)}};
      if (parent) f.emplace_back("parent", Value::text(*parent));
      f.emplace_back("tree", Value::text(tree));
      cs.items.push_back(Item{"group_remove", std::move(f)});
    }
  }
  cs.label = (o.in_place ? "Organize " : "Organize into ") + tree;
  for (Item& item : cs.items) item.source = Source::User;
  return cs;
}

namespace {

// Names with their digits taken as numbers: "frag2" before "frag10".
bool natural_less(const std::string& a, const std::string& b) {
  std::size_t i = 0, j = 0;
  while (i < a.size() && j < b.size()) {
    const bool da = std::isdigit(static_cast<unsigned char>(a[i])) != 0, db = std::isdigit(static_cast<unsigned char>(b[j])) != 0;
    if (da && db) {
      std::size_t ei = i, ej = j;
      while (ei < a.size() && std::isdigit(static_cast<unsigned char>(a[ei])) != 0) ++ei;
      while (ej < b.size() && std::isdigit(static_cast<unsigned char>(b[ej])) != 0) ++ej;
      std::string na = a.substr(i, ei - i), nb = b.substr(j, ej - j);
      na.erase(0, std::min(na.find_first_not_of('0'), na.size()));
      nb.erase(0, std::min(nb.find_first_not_of('0'), nb.size()));
      if (na.size() != nb.size()) return na.size() < nb.size();
      if (na != nb) return na < nb;
      i = ei;
      j = ej;
      continue;
    }
    if (a[i] != b[j]) return a[i] < b[j];
    ++i;
    ++j;
  }
  return a.size() - i < b.size() - j;
}

}  // namespace

std::optional<SortBy> sort_by_named(std::string_view name) {
  if (name == "address") return SortBy::Address;
  if (name == "name") return SortBy::Name;
  if (name == "natural") return SortBy::Natural;
  return std::nullopt;
}

Result<ChangeSet> sort_changeset(const listing::ListingModel& model, const std::string& tree_name, const std::string& module_path, SortBy by) {
  auto trees = model.program().program_trees();
  if (!trees) return std::unexpected(trees.error());
  const auto t = std::ranges::find(*trees, tree_name, &program::ProgramTree::name);
  if (t == trees->end()) return fail(Errc::NotFound, "no tree " + tree_name);
  const auto name_of = [&](std::int64_t g) {
    const auto& names = g < 0 ? t->fragments : t->modules;
    const auto it = names.find(g < 0 ? -g : g);
    return it != names.end() ? it->second : std::string();
  };
  // The module at the path.
  std::int64_t start = 0;
  for (const std::string& part : split(module_path, "/")) {
    if (part.empty()) continue;
    const auto kids = t->children.find(start);
    if (kids == t->children.end()) return fail(Errc::NotFound, "no folder " + module_path);
    const auto it = std::ranges::find_if(kids->second, [&](std::int64_t c) { return c > 0 && name_of(c) == part; });
    if (it == kids->second.end()) return fail(Errc::NotFound, "no folder " + module_path);
    start = *it;
  }
  // The lowest address under each group, worked out once each.
  std::map<std::int64_t, std::optional<Address>> lowest;
  std::function<std::optional<Address>(std::int64_t, int)> low = [&](std::int64_t g, int depth) -> std::optional<Address> {
    if (auto it = lowest.find(g); it != lowest.end()) return it->second;
    std::optional<Address> out;
    if (g < 0) {
      if (auto r = t->ranges.find(-g); r != t->ranges.end() && !r->second.empty()) out = std::ranges::min(r->second, {}, &std::pair<Address, Address>::first).first;
    } else if (depth < 256) {
      if (auto c = t->children.find(g); c != t->children.end()) {
        for (const std::int64_t k : c->second) {
          if (const auto a = low(k, depth + 1); a && (!out || *a < *out)) out = a;
        }
      }
    }
    return lowest[g] = out;
  };
  ChangeSet cs;
  cs.label = std::string(by == SortBy::Address ? "Sort by Address" : "Sort by Name");
  std::set<std::int64_t> done;  // a folder in several places is sorted once
  std::function<void(std::int64_t, int)> sort = [&](std::int64_t module, int depth) {
    if (!done.insert(module).second || depth > 256) return;
    const auto c = t->children.find(module);
    if (c == t->children.end()) return;
    for (const std::int64_t k : c->second) {
      if (k > 0) sort(k, depth + 1);
    }
    std::vector<std::int64_t> order = c->second;
    std::ranges::stable_sort(order, [&](std::int64_t a, std::int64_t b) {
      if (by == SortBy::Address) {
        const auto la = low(a, 0), lb = low(b, 0);
        if (la && lb) return *la < *lb;
        if (la || lb) return la.has_value();
        return name_of(a) < name_of(b);
      }
      return by == SortBy::Natural ? natural_less(name_of(a), name_of(b)) : name_of(a) < name_of(b);
    });
    // moveChild for each that isn't already where it goes, in order.
    std::vector<std::int64_t> now = c->second;
    for (std::size_t i = 0; i < order.size(); ++i) {
      if (now[i] == order[i]) continue;
      Value::Object f{{"name", Value::text(name_of(order[i]))}, {"index", Value::integer(static_cast<std::int64_t>(i))}};
      if (module != 0) f.emplace_back("parent", Value::text(name_of(module)));
      f.emplace_back("tree", Value::text(tree_name));
      cs.items.push_back(Item{"group_move", std::move(f)});
      now.erase(std::ranges::find(now, order[i]));
      now.insert(now.begin() + static_cast<std::ptrdiff_t>(i), order[i]);
    }
  };
  sort(start, 0);
  return cs;
}

Result<ChangeSet> auto_rename_changeset(const listing::ListingModel& model, const std::string& tree_name, const std::vector<std::string>& fragments, bool prefer_function) {
  auto trees = model.program().program_trees();
  if (!trees) return std::unexpected(trees.error());
  const auto t = std::ranges::find(*trees, tree_name, &program::ProgramTree::name);
  if (t == trees->end()) return fail(Errc::NotFound, "no tree " + tree_name);
  std::set<std::string> taken;
  for (const auto& [id, n] : t->modules) taken.insert(n);
  for (const auto& [id, n] : t->fragments) taken.insert(n);
  const program::SymbolTable& symbols = model.symbols();
  ChangeSet cs;
  cs.label = "Auto Rename Fragment(s)";
  for (const std::string& name : fragments) {
    const auto f = std::ranges::find_if(t->fragments, [&](const auto& e) { return e.second == name; });
    if (f == t->fragments.end()) return fail(Errc::NotFound, "no fragment " + name + " in " + tree_name);
    const auto r = t->ranges.find(f->first);
    if (r == t->ranges.end() || r->second.empty()) continue;  // empty
    const Address at = std::ranges::min(r->second, {}, &std::pair<Address, Address>::first).first;
    const program::Symbol* s = model.primary_symbol(at);
    if (s == nullptr) continue;
    std::string wanted = symbols.name(*s);
    if (prefer_function && s->source == symbols.default_source && s->type != symbols.function_type) {
      if (const program::Function* fn = model.functions().containing(at); fn != nullptr && fn->symbol != nullptr) wanted = symbols.name(*fn->symbol);
    }
    if (wanted == name) continue;
    if (taken.contains(wanted)) {
      if (fragments.size() == 1) return fail(Errc::InvalidArgument, wanted + " already exists");
      continue;  // RenameCmd's ignoreDuplicateNames
    }
    taken.erase(name);
    taken.insert(wanted);
    cs.items.push_back(Item{"group_rename", {{"name", Value::text(name)}, {"new_name", Value::text(wanted)}, {"tree", Value::text(tree_name)}}});
  }
  return cs;
}

}  // namespace geryon::changeset
