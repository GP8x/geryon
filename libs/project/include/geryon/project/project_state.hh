#pragma once

// A project's saved state (DefaultProject's projectState file): the SaveStates Ghidra keeps by
// key, such as the loaders' (LOADER_OPTIONS) with LibrarySearchPathManager's "Library Search
// Paths" and the options the import dialog remembers. Geryon never makes a
// projectState (Ghidra's own needs its tool manager's state), so what it saves also goes to a
// copy in the project's sidecar, read when there's no projectState.

#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/project/project.hh"

namespace geryon::project {

/// The key the loaders keep their state under (Loader.OPTIONS_PROJECT_SAVE_STATE_KEY).
inline constexpr std::string_view kLoaderOptionsState = "LOADER_OPTIONS";
/// LibrarySearchPathManager's array in it.
inline constexpr std::string_view kLibrarySearchPaths = "Library Search Paths";

/// A string array a project's saved state holds under `key` (a SaveState's ARRAY of TYPE
/// "string"), or none: no projectState, no such key or no such array.
[[nodiscard]] Result<std::optional<std::vector<std::string>>> saved_strings(const Locator& project, std::string_view key, std::string_view name);

/// One entry of a SaveState: a STATE's value or an ARRAY's values, with their TYPE.
struct SavedValue {
  std::string type;  ///< "boolean", "string", "int" …
  std::optional<std::string> value;
  std::optional<std::vector<std::string>> values;
  friend bool operator==(const SavedValue&, const SavedValue&) = default;
};

/// The SaveState a project keeps under `key`, its entries by name: projectState's, else the
/// sidecar's copy; empty for none.
[[nodiscard]] Result<std::map<std::string, SavedValue>> saved_state(const Locator& project, std::string_view key);

/// Puts entries in the SaveState under `key`: in projectState, if there is one, everything else
/// in it left as it was, and in the sidecar's copy.
[[nodiscard]] Result<void> save_state(const Locator& project, std::string_view key, const std::map<std::string, SavedValue>& entries);

}  // namespace geryon::project
