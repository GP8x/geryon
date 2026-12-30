#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct GraphArgs {
  std::string target;   ///< a project (.gpr), an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  std::vector<std::string> functions;  ///< entries (hex) or names; empty with --all: every one
  bool all = false;
  std::string format = "stats";  ///< stats (JSON lines), svg
  std::string output;
  std::string layout = "structured";  ///< structured, or an arrangement's id: layered, tree …
  int repeat = 1;      ///< lay each out this many times, for timing
};

/// `geryon-cli graph`: functions' control flow graphs (Ghidra's Function Graph's blocks and
/// edges) laid out by the engine, as SVG, or as a line of measures each, for the layout and
/// timing checks.
[[nodiscard]] int run_graph(const settings::Store& store, const GraphArgs& args);

}  // namespace geryon::cli
