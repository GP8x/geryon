#pragma once

#include <chrono>
#include <cstdint>

#include "geryon/base/error.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/spec.hh"

namespace geryon::settings {

namespace keys {
inline constexpr Key<std::string> log_level{"log.level"};
inline constexpr Key<std::int64_t> log_kept_lines{"log.kept_lines"};
inline constexpr Key<std::chrono::milliseconds> reload_debounce{"settings.reload_debounce"};
}  // namespace keys

/// Settings owned by the settings library itself and by geryon::base (logging).
[[nodiscard]] Result<void> register_builtin_settings(Registry& registry);

}  // namespace geryon::settings
