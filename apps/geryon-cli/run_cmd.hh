#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct RunArgs {
  /// The script's path, then what it finds in sys.argv after it.
  std::vector<std::string> script_and_args;
};

/// Runs a Python script with the `geryon` package, as `python script.py` would. Gives the
/// script's exit code: what it passed to sys.exit, or 1 after an exception nothing caught.
int run_script(const settings::Store& store, const RunArgs& args);

}  // namespace geryon::cli
