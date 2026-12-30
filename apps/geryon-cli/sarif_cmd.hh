#pragma once

#include <string>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct SarifArgs {
  std::string target;   ///< a project (.gpr), a program item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  std::string log;      ///< the SARIF file
  bool json = false;
  bool source_lines = true;  ///< off: placed only as Ghidra places them
};

/// SARIF results placed in a program: each result's rule, level, message, where it
/// is (address, function) or why it isn't, and its code flows' steps. Nothing is applied.
int run_sarif(const settings::Store& store, const SarifArgs& args);

}  // namespace geryon::cli
