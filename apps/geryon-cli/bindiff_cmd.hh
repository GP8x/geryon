#pragma once

#include <string>

#include "geryon/settings/store.hh"

namespace geryon::cli {

struct BinDiffArgs {
  std::string action;   ///< export, read
  std::string target;   ///< export: a project (.gpr) or .gzf; read: a .BinExport file
  std::string program;  ///< export: the program's path in the project
  std::string output;   ///< export: the .BinExport to write
  bool json = false;    ///< read: a JSON object
};

/// `geryon-cli bindiff`: BinExport files written and read.
[[nodiscard]] int run_bindiff(const settings::Store& store, const BinDiffArgs& args);

}  // namespace geryon::cli
