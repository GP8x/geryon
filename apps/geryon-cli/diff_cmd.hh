#pragma once

#include <string>
#include <vector>

#include "geryon/settings/store.hh"

namespace geryon::cli {

struct DiffArgs {
  std::string target;    ///< a project (.gpr), or a .gzf (`a` empty)
  std::string a, b;      ///< the programs' paths
  std::string b_target;  ///< b's project or .gzf, where it isn't `target`'s
  int b_version = -1;    ///< b as this version of its versioned file
  int b_backup = -1;     ///< b as the version a Save kept
  std::vector<std::string> kinds;   ///< "bytes", "labels" …; none: all
  std::string align = "same";       ///< same, image-base or blocks
  std::vector<std::string> within;  ///< a's addresses or FIRST..LAST ranges to look at
  bool geryon_maps = false;         ///< Geryon's own property maps as Properties differences
  bool json = false;
  std::string output;
};

/// `geryon-cli diff`: where two programs differ, kind by kind. Exits 0 where they
/// don't, 1 where they do, 2 on an error.
[[nodiscard]] int run_diff(const settings::Store& store, const DiffArgs& args);

}  // namespace geryon::cli
