#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct ProgramGraphArgs {
  std::string target;   ///< a project (.gpr), an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  std::string graph = "block";       ///< block, code, call or data
  std::string model;                 ///< a block model by Ghidra's name; none: the graph's default
  std::string direction = "both";    ///< Data References': both, to or from
  std::vector<std::string> selection;  ///< ranges "first-last" (or one address), "[space:]hex"
  std::string location;
  bool nexus = false;   ///< Graph Entry Point Nexus
  int code_lines = 10;  ///< Max Code Lines Displayed
  int depth = 1;        ///< Max Reference Depth
  std::string cases;    ///< OracleProgramGraphs.java's records: each one's graph instead
  std::string output;
};

/// `geryon-cli program-graph`, for tools/oracle/graphs/program-graph-check.py: a Graph menu graph
/// (analysis::block_flow_graph and the rest) as one JSON line: its title, type, vertices and
/// edges with their attributes in order, the focused and selected vertices, and where Ghidra
/// fails. With --cases, one line for each of the cases' graphs, in their order.
[[nodiscard]] int run_program_graph(const settings::Store& store, const ProgramGraphArgs& args);

}  // namespace geryon::cli
