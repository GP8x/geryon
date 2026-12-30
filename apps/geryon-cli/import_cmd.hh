#pragma once

#include <string>
#include <vector>

#include "geryon/settings/store.hh"

namespace geryon::cli {

struct ImportArgs {
  std::string project;
  std::vector<std::string> files;
  std::string folder = "/";
  std::string name;
  std::string loader;
  std::string language;
  std::string compiler_spec;
  /// analyzeHeadless's loader arguments as `arg=value`: "-loader-baseAddr=0x1000".
  std::vector<std::string> args;
  bool overwrite = false;
  bool keep_both = false;  ///< a taken name: saved beside it as "name.0" …
  std::string inside;  ///< a file in the container FILE is, by its path there; FILE may also be an FSRL
  bool create = false;
  bool list_specs = false;
  bool json = false;  ///< with list_specs: a JSON line a file, every spec (the load-spec oracle's)
  /// analyzeHeadless -recursive [depth]: directories' subdirectories, and what's in the
  /// containers a native file system opens, `depth` deep (-1 for its default).
  bool recursive = false;
  int depth = -1;
  /// analyzeHeadless -librarySearchPaths: "path;path…", for this import only.
  std::string library_search_paths;
  /// Add to Program: the program in the project to load the file into, in place of
  /// making one.
  std::string into;
  /// Load Libraries: the program in the project whose libraries to load, in place of
  /// importing files; with `preview`, how each would be found, nothing loaded.
  std::string libraries_for;
  bool preview = false;
  /// Loader options by their names, as `name=value`.
  std::vector<std::string> options;
  /// Where to write each import's MessageLog, a JSON line each.
  std::string log;
};

/// `geryon-cli import`: imports files with the native loaders, as analyzeHeadless -import
/// does with Ghidra's.
int run_import(const settings::Store& store, const ImportArgs& args);

}  // namespace geryon::cli
