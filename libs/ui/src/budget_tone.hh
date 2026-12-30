#pragma once

namespace geryon::ui {

/// The color of how much of a budget or a window is spent, `fraction` of it: the AI's, the
/// warning's from three quarters on, the error's past all of it.
[[nodiscard]] constexpr const char* budget_token(double fraction) { return fraction > 1.0 ? "ui.error" : fraction > 0.75 ? "ui.warning" : "ui.ai"; }

}  // namespace geryon::ui
