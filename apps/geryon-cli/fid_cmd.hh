#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct FidArgs {
  /// create, populate, ls, find, flags, repack or dump.
  std::string action;
  std::string file;  ///< the database: a packed .fidb, or a raw .fidbf to read
  // populate: the library, and where its programs come from (a project folder, or files).
  std::string family, version, variant, language, compiler_specs, source_languages;
  std::string common_symbols;  ///< a file of names, one a line
  std::string base_library;    ///< "family version variant" of a library already in the database
  std::string project, folder = "/";
  std::vector<std::string> inputs;
  std::string report;  ///< the populate's result as JSON
  /// In place of analysis.default_off for the files' analysis, where given ("" for none: Ghidra's
  /// defaults).
  std::optional<std::string> default_off;  ///< comma-separated
  // find
  std::string name, regex, path;
  std::optional<std::string> id, full_hash, specific_hash;
  bool json = false;
  // flags: the records find picks, these set and cleared
  std::vector<std::string> set, clear;
  // repack: the raw copy
  std::string out;
  // dump
  bool relations = true;
};

/// Function ID databases: create one, populate a library in it from a project folder or
/// from files, list and search it, set its records' flags, write a read-only copy, or dump it
/// for the oracle.
int run_fid(const settings::Store& store, const FidArgs& args);

}  // namespace geryon::cli
