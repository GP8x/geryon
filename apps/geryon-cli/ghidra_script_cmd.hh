#pragma once

#include <string>
#include <vector>

#include "geryon/settings/store.hh"

namespace geryon::cli {

struct GhidraScriptArgs {
  std::string project;  ///< the .gpr (closed: the run takes its lock)
  std::string program;  ///< its path in the project, /folder/name
  std::string script;   ///< a .java or .py GhidraScript
  std::vector<std::string> script_args;  ///< getScriptArgs
  std::vector<std::string> properties;   ///< KEY=VALUE, for ask*()
  std::string address;                   ///< currentAddress, as Ghidra writes it
  bool read_only = false;                ///< -readOnly: what it changes isn't saved
  bool verbose = false;                  ///< all of Ghidra's log, to stderr
  int timeout_minutes = 0;               ///< 0: a day
};

/// `geryon-cli ghidra-script`: a legacy Ghidra script run on a program by headless Ghidra,
/// what it prints on stdout; the version from before kept for `project revert`.
int run_ghidra_script(settings::Store& store, const GhidraScriptArgs& args);

}  // namespace geryon::cli
