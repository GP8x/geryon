#pragma once

#include <string>

#include "geryon/settings/registry.hh"

namespace geryon::settings {

/// Markdown reference of every registered setting, as the settings window has them: by section,
/// page and card, each with its title. Deterministic, so CI can check
/// docs/reference/settings.md is current.
[[nodiscard]] std::string render_reference_markdown(const Registry& registry);

}  // namespace geryon::settings
