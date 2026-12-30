#pragma once

#include <string>
#include <vector>

#include "geryon/settings/files.hh"
#include "geryon/settings/store.hh"

namespace geryon::cli {

struct ConfigArgs {
  std::string action;  ///< list, get, set, reset, reference, paths
  std::string key;
  std::string value;
  std::string scope = "user";
  bool all = false;
  bool json = false;
};

/// `geryon-cli config …`. Returns a process exit code.
int run_config(settings::Store& store, const settings::StandardDirs& dirs,
               const std::vector<settings::Diagnostic>& diags, const ConfigArgs& args);

}  // namespace geryon::cli
