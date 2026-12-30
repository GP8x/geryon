#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct DataGraphArgs {
  std::string target;   ///< a project (.gpr), an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  /// A type to graph by its path ("/net/addr"), repeatable: Display as Graph's graph of each.
  std::vector<std::string> types;
  bool additions = false;  ///< the type graph with Geryon's additions, not Ghidra's
  /// A data item to explore from, "[space:]hex", and what to do: out, in, row:<i.j…>, out2, in2.
  std::string start;
  std::vector<std::string> ops;
  std::string cases;  ///< OracleDataGraphs.java's records: each one's graph instead
  std::string output;
};

/// `geryon-cli data-graph`, for tools/oracle/graphs/data-graph-check.py: Display as Graph's type
/// graph (analysis::type_graph) as its title, type, vertices and edges with their attributes in
/// order; or the Data Graph's vertices and edges (analysis::DataExploration) from a start after
/// its expansions, each a JSON line. With --cases, one line for each case, in their order.
[[nodiscard]] int run_data_graph(const settings::Store& store, const DataGraphArgs& args);

}  // namespace geryon::cli
