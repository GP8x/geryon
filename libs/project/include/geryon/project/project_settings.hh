#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::project {

namespace keys {
/// What to do when Ghidra holds a project's lock: "offer" a read-only snapshot,
/// open "read_only" without asking, or "refuse".
inline constexpr settings::Key<std::string> locked_open{"project.locked_open"};
/// Also list the projects Ghidra opened recently.
inline constexpr settings::Key<bool> show_ghidra_recent{"project.show_ghidra_recent"};
inline constexpr settings::Key<std::int64_t> recent_limit{"project.recent_limit"};
/// Largest .gar content, in MiB, Geryon restores or browses.
inline constexpr settings::Key<std::int64_t> max_archive_size{"project.max_archive_size"};
/// Where what Geryon knows about a program is kept: in the "program" (its Ghidra database,
/// where it travels with it) or in the project's "sidecar".
inline constexpr settings::Key<std::string> program_data{"project.program_data"};
/// An archive carries the sidecar's parts (project.archive.sidecar_parts) under save/, and a
/// restore puts back the parts it names.
inline constexpr settings::Key<bool> archive_sidecar{"project.archive.sidecar"};
inline constexpr settings::Key<settings::StringList> archive_sidecar_parts{"project.archive.sidecar_parts"};
}  // namespace keys

/// The sidecar parts an archive carries or a restore puts back, as the settings have them.
[[nodiscard]] std::vector<std::string> archive_parts(const settings::Store& store, const settings::Context& context = {});

[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

}  // namespace geryon::project
