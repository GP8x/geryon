#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct EvidenceArgs {
  std::string project;  ///< a .gpr (a copy: the program is opened for writing)
  std::string program;  ///< the program's path in it
  std::vector<std::string> types;  ///< types' paths
  int pick = 0;          ///< or this many structures, unions and enums with users, by path
  int max_functions = 40;  ///< what --pick passes over: types with more functions than this
  int depth = -1;        ///< call depth (-1: the setting's)
  int jobs = 2;
  int timeout = 0;
  std::string output;
  std::string dump;  ///< a function's entry: its decompile's tokens written out, and nothing else
  bool ghidra_options = false;  ///< decompile as `new DecompileOptions()` does: no EOL or POST comments
};

/// `geryon-cli evidence`: the evidence view's search on types of a program, as JSON lines.
[[nodiscard]] int run_evidence(const settings::Store& store, const EvidenceArgs& args);

}  // namespace geryon::cli
