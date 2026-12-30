#pragma once

#include <filesystem>
#include <optional>

#include "geryon/settings/store.hh"

namespace geryon::app {

/// Ghidra's per-user settings directory for the Ghidra install Geryon uses, if it has one.
[[nodiscard]] std::optional<std::filesystem::path> ghidra_settings_dir(const settings::Store& store);

/// Reads that install's preferences once and lets them stand in for the settings that name one,
/// unless ghidra.read_preferences is off.
void use_ghidra_preferences(settings::Store& store);

}  // namespace geryon::app
