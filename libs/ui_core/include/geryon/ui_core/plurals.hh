#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace geryon::ui {

/// A message's plurals settled by `n`, as English says them: each word marked "(s)", "(es)" or
/// "(ies)" ("function(s)", "match(es)", "librar(ies)", "entry(ies)") whose nearest number before it
/// is `%n` (or `%Ln`) becomes singular when n is 1 and plural otherwise. Words that go with another number
/// (%1, %2 …) or with none are left as they are. nullopt where nothing changes.
[[nodiscard]] std::optional<std::string> english_plurals(std::string_view message, int n);

}  // namespace geryon::ui
