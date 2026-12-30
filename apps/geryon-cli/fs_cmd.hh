#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct FsArgs {
  /// `geryon-cli fs FILE...`: every file in each, with its size and SHA-256 (import-check --fs).
  std::vector<std::string> files;
  bool json = false;
  /// ls, cat, extract, find or info, on `container` (a file, or an FSRL) at `path`, which
  /// walks into the containers in it as folders ("/rootfs.cpio/bin").
  std::string action;
  std::string container;
  std::string path;
  std::string out;  ///< extract: the folder to write into
  bool force = false;
  bool recursive = false;
  std::string name;  ///< find: a glob over the file's name
  std::string kind;  ///< find: kinds, comma-separated; "program" and "container" stand for theirs
  int depth = 8;     ///< find: how many containers deep
  std::string password_file;
};

/// The native file systems' view of containers: what's in them, a file's bytes,
/// extraction, a search through nested containers, and a file's details.
int run_fs(const settings::Store& store, const FsArgs& args);

}  // namespace geryon::cli
