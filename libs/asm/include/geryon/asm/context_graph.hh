#pragma once

// Prefixes: AssemblyContextGraph. An instruction's prefix constructors
// (`:^instruction is … instruction [ ctx = … ]`) change the context the rest decodes under; the
// assembler works out which chains of them take the input context to the one an encoding needs,
// as the fewest prefixes, by Dijkstra over (context, table) vertices.

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "geryon/asm/grammar.hh"

namespace geryon::assembler {

class ContextGraph {
 public:
  /// The pure-recursive `instruction` production's semantics; the default context's distances.
  ContextGraph(const Language& language, const Grammar& grammar);

  /// computeOptimalApplications from `src` to any context matching `dst` (both in "instruction"):
  /// each optimal chain of prefix semantics, outermost first. Java returns them in an order of
  /// object identities; here by length, then by the constructors' ids along the chain.
  [[nodiscard]] std::vector<std::vector<const Semantic*>> optimal_applications(const PatternBlock& src, const PatternBlock& dst) const;
  [[nodiscard]] bool empty() const { return semantics_.empty(); }

 private:
  struct Vertex {
    PatternBlock ctx;
    std::string table;
  };
  struct Edge {
    const Semantic* sem = nullptr;
    int op = 0;
    int from = 0, to = 0;
  };
  struct Source {
    std::map<int, int> distance;          ///< visited vertices
    std::map<int, std::vector<int>> best_ins;  ///< each vertex's optimal in-edges
  };

  int vertex(const PatternBlock& ctx, const std::string& table) const;
  const std::vector<int>& out_edges(int v) const;
  const Source& source(int v) const;

  const Grammar& grammar_;
  std::string start_;
  std::vector<const Semantic*> semantics_;  ///< the start table's prefixes
  mutable std::vector<Vertex> vertices_;
  mutable std::multimap<std::int32_t, int> by_hash_;  ///< HashMap<Vertex>: the context's hash, then equality
  mutable std::vector<Edge> edges_;
  mutable std::map<int, std::vector<int>> out_;
  mutable std::map<int, Source> sources_;
};

}  // namespace geryon::assembler
