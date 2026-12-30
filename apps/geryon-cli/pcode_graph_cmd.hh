#pragma once

#include <string>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct PcodeGraphArgs {
  std::string target;   ///< a project (.gpr), an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  std::string function;  ///< an entry "[space:]hex" or a name
  std::string graph = "cfg";  ///< cfg, dfg, combined, selected or slice
  std::string style = "decompile";
  std::string at;        ///< cfg's location, selected's address
  int varnode = -1;      ///< slice's varnode, by the decompiler's reference
  bool backward = false;  ///< slice backward
  bool improved = false;  ///< with Geryon's additions, not Ghidra's graph exactly
  int code_lines = 10;    ///< Max Code Lines Displayed
  std::string cases;      ///< OraclePcodeGraphs.java's records: each one's graph instead
  std::string output;
  int jobs = 2;
  int timeout = 60;
};

/// `geryon-cli pcode-graph`, for tools/oracle/graphs/pcode-graph-check.py: a p-code graph
/// (decomp::pcode_control_flow_graph and the rest) of a function as one JSON line: its title,
/// type, vertices and edges with their attributes in order, and the focused vertex. With --cases,
/// one line for each of the cases' graphs, in their order, as Ghidra's would be (no additions),
/// with each control flow graph's true and false edges and how a stage graph's ops are found in
/// the next style's.
[[nodiscard]] int run_pcode_graph(const settings::Store& store, const PcodeGraphArgs& args);

}  // namespace geryon::cli
