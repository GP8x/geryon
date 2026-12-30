#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct ExportArgs {
  std::string target;   ///< a project (.gpr), an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  std::string format;   ///< gzf, original, raw, ihex, srec, text, html, xml, c
  std::string output;
  std::vector<std::string> within;  ///< FIRST..LAST ranges, or single addresses
  std::vector<std::string> set;     ///< format options: key=value
  bool list = false;                ///< list the formats instead
};

/// `geryon-cli export`: a program written out in an export format.
[[nodiscard]] int run_export(const settings::Store& store, const ExportArgs& args);

}  // namespace geryon::cli
