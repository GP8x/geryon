#pragma once

#include <vector>

#include "geryon/base/error.hh"
#include "geryon/project/project.hh"
#include "geryon/project/recent.hh"
#include "geryon/settings/store.hh"

namespace geryon::app {

/// Geryon's recent projects, newest first, then (with project.show_ghidra_recent) the ones
/// Ghidra opened recently that Geryon's list lacks, marked as Ghidra's.
[[nodiscard]] std::vector<project::RecentProject> recent_projects(const settings::Store& store);

/// Puts a project at the front of Geryon's list.
[[nodiscard]] Result<void> remember_project(const settings::Store& store, const project::Locator& locator);

/// Removes a project from Geryon's list (Ghidra's is never changed).
[[nodiscard]] Result<void> forget_project(const settings::Store& store, const project::Locator& locator);

}  // namespace geryon::app
