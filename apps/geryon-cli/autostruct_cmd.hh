#pragma once

#include <string>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct AutoStructArgs {
  std::string project;  ///< a .gpr (a copy: the program is opened for writing)
  std::string program;  ///< the program's path in it
  std::string output;
  int limit = 0;        ///< at most this many parameters (0: all)
  int depth = -1;       ///< call depth (-1: Ghidra's, 1)
  long long cut_off = -1;  ///< the size cut-off (-1: Ghidra's, 0x1000)
  int timeout = 0;      ///< seconds a decompile may take; 0: as the settings say
};

/// `geryon-cli auto-struct`: Auto Create Structure on every pointer-sized parameter, each undone.
[[nodiscard]] int run_auto_struct(const settings::Store& store, const AutoStructArgs& args);

}  // namespace geryon::cli
