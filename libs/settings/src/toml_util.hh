#pragma once

#include <string>
#include <string_view>

#include "geryon/base/error.hh"
#include "geryon/settings/spec.hh"

namespace geryon::settings::detail {

/// TOML literal for a stored value: true, 42, 1.5, "text", ["a", "b"].
[[nodiscard]] std::string toml_literal(const Value& value);

/// TOML basic-string literal with escapes.
[[nodiscard]] std::string toml_quote(std::string_view s);

/// Parses a TOML array of strings such as ["a", "b"].
[[nodiscard]] Result<StringList> parse_toml_string_array(std::string_view text);

}  // namespace geryon::settings::detail
