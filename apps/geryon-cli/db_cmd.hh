#pragma once

#include <string>
#include <vector>

#include "geryon/compat/compat.hh"
#include "geryon/settings/store.hh"

namespace geryon::cli {

struct DbArgs {
  std::string action;  ///< dump, info, check
  std::vector<std::string> paths;
  std::string output;  ///< dump: file to write instead of stdout
  std::vector<std::string> tables;
  std::string profile;  ///< Ghidra version whose table layouts to check against
  bool schema_only = false;
  bool full_binary = false;
  int version = -1;  ///< dump, info: this version of a versioned item; -1 for its current
  bool stats = false;  ///< info: what the scan met on disk (node types, indirect records …)
  bool notes = false;  ///< check: also list on-demand tables
  std::string log;     ///< replay: the operation log
  std::string input;   ///< replay: the database to start from, else a new one
  int block_size = 16384;
  std::string recovery_dir;  ///< replay: leave a recovery snapshot here
  std::string recover_dir;   ///< replay: start by recovering from here
};

/// `geryon-cli db …`: reads Ghidra databases (buffer files, item directories or packed
/// archives). Returns 0 when everything read cleanly.
/// The compatibility profile of `wanted`, else the active Ghidra install's, else the newest.
[[nodiscard]] const compat::Profile* choose_profile(const settings::Store& store, const std::string& wanted);

int run_db(const settings::Store& store, const DbArgs& args);
/// `geryon-cli db replay`: applies an operation log (tools/oracle/db/README.md) and writes the
/// result, for the write oracle.
int run_db_replay(const DbArgs& args);

}  // namespace geryon::cli
