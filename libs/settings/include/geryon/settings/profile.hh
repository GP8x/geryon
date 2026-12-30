#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"

namespace geryon::settings {

/// A settings profile: the values one person set, to carry to another
/// machine or share. Exports the `scope` layer's values whose keys start with one of
/// `prefixes` ("appearance", "input" …; all when empty), as documented TOML.
[[nodiscard]] std::string export_profile(const Store& store, Scope scope, const std::vector<std::string>& prefixes = {});

/// Applies a profile's values to `scope`, each validated as set() does. Returns what was
/// skipped (invalid, locked, not allowed at that scope, unknown) as diagnostics.
[[nodiscard]] Result<std::vector<Diagnostic>> import_profile(Store& store, std::string_view toml_text, std::string source,
                                                             Scope scope, std::string_view context_id = {});

}  // namespace geryon::settings
