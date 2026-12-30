#pragma once

#include <string>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct CallsArgs {
  std::string target;   ///< a project (.gpr), an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  int max = 60;         ///< functions the trees start from at most (every Nth)
  int depth = 3;        ///< levels of children under each, with Ghidra's default options
  std::string output;
};

/// `geryon-cli calls`, for tools/oracle/graphs/calltree-check.py: every function's
/// getCallingFunctions and getCalledFunctions (the Function Call Graph's sets), then the Function
/// Call Trees' incoming and outgoing children of every Nth function and of what they show, to
/// `depth` levels with Ghidra's default options and to two levels with others, one JSON line per
/// node opened, each function's children once. OracleCallTrees.java asks Ghidra the same.
[[nodiscard]] int run_calls(const settings::Store& store, const CallsArgs& args);

}  // namespace geryon::cli
