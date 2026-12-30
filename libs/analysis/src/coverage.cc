#include "geryon/analysis/coverage.hh"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>

#include "geryon/graph/analysis.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis::coverage {

namespace fc = formats::coverage;
using program::Address;

namespace {

std::string lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

/// A name without its extension and version: up to its first dot, in lower case.
std::string stem(std::string_view name) { return lower(name.substr(0, name.find('.'))); }

Likeness likeness(std::string_view module, std::span<const std::string> names) {
  Likeness best = Likeness::None;
  for (const std::string& n : names) {
    if (n.empty() || module.empty()) continue;
    if (module == n) return Likeness::Exact;
    if (lower(module) == lower(n)) {
      best = std::max(best, Likeness::Caseless);
    } else if (const std::string s = stem(module); !s.empty() && s == stem(n)) {
      best = std::max(best, Likeness::Similar);
    }
  }
  return best;
}

std::string base_name(std::string_view path) {
  const std::size_t slash = path.find_last_of("/\\");
  return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

std::string grouped(std::size_t n) {
  std::string digits = std::to_string(n), out;
  for (std::size_t i = 0; i < digits.size(); ++i) {
    if (i != 0 && (digits.size() - i) % 3 == 0) out += ',';
    out += digits[i];
  }
  return out;
}

}  // namespace

std::vector<std::string> program_names(const program::Program& program) {
  std::vector<std::string> out{program.name()};
  if (const auto location = program.option("Program Information", "Executable Location")) {
    std::string file = base_name(*location);
    if (!file.empty() && file != "unknown" && file != program.name()) out.push_back(std::move(file));
  }
  return out;
}

Matching match_modules(const fc::File& file, std::span<const std::string> names) {
  Matching out;
  if (file.modules.empty()) return out;
  // Each module's blocks, then each path's candidate: every family of that path, segments and all.
  std::vector<std::size_t> blocks(file.modules.size());
  for (const fc::Block& b : file.blocks) {
    if (b.module >= 0 && static_cast<std::size_t>(b.module) < blocks.size()) ++blocks[static_cast<std::size_t>(b.module)];
  }
  std::map<std::string, std::size_t> by_path;
  for (std::size_t i = 0; i < file.modules.size(); ++i) {
    const std::size_t family = fc::family_of(file, i);
    const fc::Module& head = file.modules[family];
    auto [it, made] = by_path.emplace(head.path, out.candidates.size());
    if (made) {
      Candidate c;
      c.module = family;
      c.likeness = likeness(head.name, names);
      out.candidates.push_back(std::move(c));
    }
    Candidate& c = out.candidates[it->second];
    c.segments.push_back(i);
    c.blocks += blocks[i];
  }
  std::ranges::stable_sort(out.candidates, [](const Candidate& a, const Candidate& b) {
    if (a.likeness != b.likeness) return a.likeness > b.likeness;
    return a.blocks > b.blocks;
  });
  const Likeness top = out.candidates.front().likeness;
  if (top != Likeness::None) {
    out.chosen = static_cast<std::size_t>(std::ranges::count_if(out.candidates, [&](const Candidate& c) { return c.likeness == top; }));
  }
  return out;
}

std::vector<std::string> Mapped::report() const {
  std::vector<std::string> out;
  const auto of = [](std::size_t n, std::string_view one, std::string_view many) { return n == 1 ? "1 " + std::string(one) : grouped(n) + " " + std::string(many); };
  if (!module.empty()) out.push_back(of(blocks, "block", "blocks") + " of " + module);
  if (outside != 0) out.push_back(of(outside, "block falls", "blocks fall") + " outside the program's memory");
  if (spaces != 0) out.push_back(of(spaces, "address names", "addresses name") + " a space the program doesn't have");
  for (const Unmatched& u : unmatched) out.push_back(of(u.blocks, "block", "blocks") + " of " + u.module + (u.blocks == 1 ? " isn't" : " aren't") + " this program's");
  return out;
}

Result<Mapped> map_to_program(const fc::File& file, std::optional<std::size_t> module, const listing::ListingModel& model) {
  const program::Program& program = model.program();
  const program::AddressSpace* space = program.addresses().default_space();
  if (space == nullptr) return fail(Errc::Internal, "the program has no default space");
  Mapped out;
  const program::AddressSet memory = model.memory();
  // The stretch a block covers: its size, else the instruction there, else a byte.
  const auto add = [&](const program::AddressSpace* s, std::uint64_t at, std::uint32_t size) {
    const std::uint64_t max = s->max_offset();
    if (at > max) return false;
    std::uint64_t last = at;
    if (size != 0) {
      last = size - 1 > max - at ? max : at + size - 1;
    } else if (const auto start = model.instruction_over(Address{s, at})) {
      const int length = model.instruction_length(*start);
      if (length > 0 && start->offset + static_cast<std::uint64_t>(length) - 1 >= at) last = start->offset + static_cast<std::uint64_t>(length) - 1;
    }
    if (!memory.intersects(Address{s, at}, Address{s, last})) return false;
    out.addresses.add(Address{s, at}, Address{s, last});
    return true;
  };
  if (file.slide) {
    // A Tenet trace with its slide: the offsets go at the program's image base, as TenetLoader
    // maps the trace's [slide, slide + memory) to it.
    const program::AddressSpace* s = program.image_base().valid() && program.image_base().space != nullptr ? program.image_base().space : space;
    const std::uint64_t base = program.image_base().valid() ? program.image_base().offset : 0;
    for (const fc::Block& b : file.blocks) {
      ++out.blocks;
      if (b.offset > s->max_offset() - base || !add(s, base + b.offset, b.size)) ++out.outside;
    }
    out.addresses = out.addresses.intersection(memory);
    return out;
  }
  if (file.modules.empty()) {
    // An address list (or a Tenet trace without a slide): the program's own addresses.
    std::vector<const program::AddressSpace*> spaces;
    for (const std::string& name : file.spaces) spaces.push_back(program.addresses().find(name));
    for (const fc::Block& b : file.blocks) {
      const program::AddressSpace* s = space;
      if (b.space >= 0) {
        s = static_cast<std::size_t>(b.space) < spaces.size() ? spaces[static_cast<std::size_t>(b.space)] : nullptr;
        if (s == nullptr) {
          ++out.spaces;
          continue;
        }
      }
      ++out.blocks;
      if (!add(s, b.offset, b.size)) ++out.outside;
    }
    out.addresses = out.addresses.intersection(memory);
    return out;
  }
  if (!module || *module >= file.modules.size()) return fail(Errc::InvalidArgument, "say which of the file's modules is the program");
  // Every module of the chosen one's path is it (each family of segments), the rest aren't.
  const std::string& path = file.modules[fc::family_of(file, *module)].path;
  std::vector<bool> ours(file.modules.size());
  std::vector<std::uint64_t> delta(file.modules.size());
  std::map<std::string, std::size_t> others;
  for (std::size_t i = 0; i < file.modules.size(); ++i) {
    const fc::Module& head = file.modules[fc::family_of(file, i)];
    ours[i] = head.path == path;
    // A segment's start from its module's first, where both are known.
    const fc::Module& m = file.modules[i];
    delta[i] = m.mapped && head.mapped && m.base >= head.base ? m.base - head.base : 0;
  }
  out.module = path;
  const std::uint64_t base = program.image_base().valid() ? program.image_base().offset : 0;
  const program::AddressSpace* base_space = program.image_base().valid() && program.image_base().space != nullptr ? program.image_base().space : space;
  for (const fc::Block& b : file.blocks) {
    if (b.module < 0 || static_cast<std::size_t>(b.module) >= file.modules.size()) continue;
    const auto m = static_cast<std::size_t>(b.module);
    if (!ours[m]) {
      ++others[file.modules[fc::family_of(file, m)].path];
      continue;
    }
    ++out.blocks;
    if (!add(base_space, base + delta[m] + b.offset, b.size)) ++out.outside;
  }
  for (const auto& [name, count] : others) out.unmatched.push_back({name, count});
  std::ranges::stable_sort(out.unmatched, [](const Mapped::Unmatched& a, const Mapped::Unmatched& b) { return a.blocks > b.blocks; });
  out.addresses = out.addresses.intersection(memory);
  return out;
}

double FunctionCoverage::percent(bool by_blocks) const {
  const std::size_t all = by_blocks ? blocks : instructions;
  const std::size_t covered = by_blocks ? covered_blocks : covered_instructions;
  return all == 0 ? 0.0 : 100.0 * static_cast<double>(covered) / static_cast<double>(all);
}

BlockCoverage block_coverage(const FlowGraph& g, const program::AddressSet& covered) {
  BlockCoverage out;
  out.covered.resize(g.blocks.size());
  out.frontier.resize(g.blocks.size());
  for (graph::Vertex v = 0; v < g.blocks.size(); ++v) out.covered[v] = covered.intersects(g.blocks[v].first, g.blocks[v].last);
  for (graph::Vertex v = 0; v < g.blocks.size(); ++v) {
    if (!out.covered[v]) continue;
    for (const graph::EdgeId e : g.graph.out(v)) {
      if (!out.covered[g.graph.edge(e).to]) {
        out.frontier[v] = true;
        break;
      }
    }
  }
  return out;
}

FunctionCoverage function_coverage(listing::ListingModel& model, const program::Function& f, const program::AddressSet& covered) {
  FunctionCoverage out;
  bool any = false;
  for (const auto& [first, last] : f.body) {
    for (const listing::ListingModel::DefinedUnit& u : model.defined_units(first, last)) {
      if (!u.instruction) continue;
      ++out.instructions;
      if (covered.contains(u.first)) {
        ++out.covered_instructions;
        any = true;
      }
    }
  }
  // A function nothing of which ran needs no flow graph: none of its blocks did either.
  const bool touched = any || std::ranges::any_of(f.body, [&](const auto& r) { return covered.intersects(r.first, r.second); });
  if (!touched) return out;
  const std::optional<FlowGraph> g = function_flow_graph(model, f);
  if (!g) return out;
  out.blocks = g->blocks.size();
  const BlockCoverage blocks = block_coverage(*g, covered);
  for (graph::Vertex v = 0; v < g->blocks.size(); ++v) {
    if (!blocks.covered[v]) continue;
    ++out.covered_blocks;
    out.covered_block_ranges.add(g->blocks[v].first, g->blocks[v].last);
    if (!blocks.frontier[v]) continue;
    out.frontier.add(g->blocks[v].first, g->blocks[v].last);
    if (const auto last = model.instruction_over(g->blocks[v].last)) out.frontier_branches.push_back(*last);
  }
  return out;
}

}  // namespace geryon::analysis::coverage

namespace geryon::analysis {

Complexity complexity(const listing::ListingModel& model, const FlowGraph& g) {
  Complexity out;
  std::vector<graph::Vertex> roots;
  if (g.entry != graph::kNoVertex) roots.push_back(g.entry);
  for (graph::Vertex v = 0; v < g.entries.size(); ++v) {
    if (g.entries[v] && v != g.entry) roots.push_back(v);
  }
  if (roots.empty() && g.graph.size() != 0) roots.push_back(0);
  const graph::DominatorTree dominators = graph::DominatorTree::build(g.graph, roots);
  const graph::LoopForest loops = graph::find_loops(g.graph, dominators, roots);
  for (graph::Vertex v = 0; v < g.blocks.size(); ++v) {
    Complexity::Block b;
    b.first = g.blocks[v].first;
    b.last = g.blocks[v].last;
    for (const listing::ListingModel::DefinedUnit& u : model.defined_units(b.first, b.last)) {
      if (!u.instruction) continue;
      ++b.instructions;
      if (const auto flow = model.flow_type_at(u.first); flow && program::flow_type_info(*flow).call) ++b.calls;
    }
    if (v < loops.innermost.size() && loops.innermost[v] >= 0) b.loop_depth = loops.loops[static_cast<std::size_t>(loops.innermost[v])].depth;
    out.instructions += b.instructions;
    out.calls += b.calls;
    out.loop_depth = std::max(out.loop_depth, b.loop_depth);
    out.blocks.push_back(b);
  }
  return out;
}

Complexity complexity(listing::ListingModel& model, const program::Function& f) {
  const std::optional<FlowGraph> g = function_flow_graph(model, f);
  return g ? complexity(model, *g) : Complexity{};
}

}  // namespace geryon::analysis
