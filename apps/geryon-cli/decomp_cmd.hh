#pragma once

#include <string>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct DecompArgs {
  std::string target;   ///< a project, an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  std::string function;
  std::string output;
  bool trace = false;
  bool json = false;  ///< one record a function, as tools/oracle/java/OracleDecompile.java writes
  int jobs = 0;       ///< decompiler processes; 0: as the settings say
  int timeout = 0;    ///< seconds a function may take; 0: as the settings say
  bool tree = false;  ///< have the decompiler send its syntax tree too, and read it
  bool ghidra_comments = false;  ///< show only the comments Ghidra shows by default
  std::string debug_xml;  ///< write --function's Debug Function Decompilation file here
};

/// `geryon-cli decompile`: decompiles functions with the installed decompiler.
[[nodiscard]] int run_decompile(const settings::Store& store, const DecompArgs& args);

}  // namespace geryon::cli
