#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct BlocksArgs {
  std::string target;   ///< a project (.gpr), an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  std::vector<std::string> models;  ///< Ghidra's names; none: every one
  bool externals = false;  ///< each model again with externals as blocks of their own
  int max = 400;           ///< blocks described per model at most (every Nth)
  std::string cases;       ///< Ghidra's records, whose addresses the lookups and selections start from
  std::string output;
};

/// `geryon-cli blocks`, for tools/oracle/graphs/blockmodel-check.py: each model's blocks over the
/// program in Ghidra's order and every Nth block described, one JSON line each; or, with
/// --cases, the lookups and selections from the cases' addresses. Both ask the models in the
/// order OracleBlockModels.java asks Ghidra's.
[[nodiscard]] int run_blocks(const settings::Store& store, const BlocksArgs& args);

}  // namespace geryon::cli
