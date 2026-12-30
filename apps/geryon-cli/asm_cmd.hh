#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct AsmArgs {
  std::string action;    ///< model, solve
  std::string cases;     ///< solve: OracleAssembler.java's cases
  std::string at = "0";  ///< line: the address, in the default space
  std::string line;      ///< line: the assembly
  std::string language;  ///< a language id, e.g. x86:LE:64:default
  std::string output;    ///< a file, or stdout
  bool wild = false;     ///< line, grammar, parse: the wildcard assembler's
};

/// `geryon-cli asm`: Ghidra's assembler, ported: what it reads of a language, and lines
/// assembled.
[[nodiscard]] int run_asm(const settings::Store& store, const AsmArgs& args);

}  // namespace geryon::cli
