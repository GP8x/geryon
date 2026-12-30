#pragma once

#include <string>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct PatchArgs {
  std::string action;   ///< list, export or apply
  std::string target;   ///< list, export: a project (.gpr), an item directory or a .gzf; apply: a project
  std::string program;  ///< with a project: the program's path in it
  std::string file;     ///< apply: a .1337 patch file or a ChangeSet
  std::string format = "changeset";  ///< export: changeset or 1337
  std::string offsets = "rva";       ///< a .1337 file's addresses: rva (from the image base, as x64dbg's) or file (offsets in the file)
  bool recorded_only = false, unrecorded_only = false;
  bool force = false;   ///< apply: even where the bytes there aren't the file's "old" ones
  std::string note;     ///< apply: each patch's note
  std::string output;
};

/// `geryon-cli patch`: a program's patches as JSON lines, exported as a ChangeSet or an
/// x64dbg .1337 file, or such a file applied as one step of undo.
[[nodiscard]] int run_patch(const settings::Store& store, const PatchArgs& args);

}  // namespace geryon::cli
