#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace geryon {

[[nodiscard]] std::string_view trim(std::string_view s);
[[nodiscard]] std::vector<std::string_view> split(std::string_view s, char sep);
[[nodiscard]] std::string to_lower(std::string_view s);

/// Accepts true/false, yes/no, on/off and 1/0, in any case.
[[nodiscard]] std::optional<bool> parse_bool(std::string_view s);

/// Shell-style glob matching with `*` and `?` (no character classes).
[[nodiscard]] bool glob_match(std::string_view pattern, std::string_view text);

}  // namespace geryon
