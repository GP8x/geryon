#pragma once

#include "geryon/base/error.hh"
#include "geryon/settings/registry.hh"

namespace geryon::app {

/// Registers every module's settings. Every app calls the same function, so the generated
/// reference (geryon-cli config reference) covers all of them.
[[nodiscard]] Result<void> register_all_settings(settings::Registry& registry);

}  // namespace geryon::app
