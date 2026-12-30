#pragma once

#include <string>
#include <vector>

#include "geryon/settings/store.hh"

namespace geryon::cli {

struct ProjectArgs {
  std::string action;  ///< ls, info, archive, restore, recent, create, mkdir, rename, move, rm
  std::string path;    ///< a project (.gpr, .rep, <dir>/<name>) or, for ls/info/restore, a .gar
  std::string output;  ///< ls --dump: file to write instead of stdout
  std::string dir;     ///< restore, create: where to create the project
  std::string name;    ///< restore: the new project's name; create: its name; rename: the new name
  std::string item;    ///< mkdir, rename, move, rm: a project path ("/folder/name")
  std::string target;  ///< move: the folder to move into
  int version = -1;    ///< revert: the version to bring back
  bool dump = false;   ///< ls: the oracle's JSON lines instead of a tree
  bool overwrite = false;          ///< archive: replace an archive already there
  bool no_sidecar = false;         ///< archive, restore: Ghidra's archive alone
  std::vector<std::string> parts;  ///< archive, restore: the sidecar parts, over the setting
};

/// `geryon-cli project …`: reads Ghidra projects (never taking Ghidra's lock) and edits their
/// project trees (taking it, as Ghidra does).
int run_project(settings::Store& store, const ProjectArgs& args);

}  // namespace geryon::cli
