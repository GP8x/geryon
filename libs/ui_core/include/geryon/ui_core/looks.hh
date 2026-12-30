#pragma once

#include "geryon/ui_core/theme.hh"

namespace geryon::ui {

/// `over` laid on `under` at `share` (0 to 1), opaque.
[[nodiscard]] Rgba mixed(Rgba over, Rgba under, double share);
/// `color` where it reads on `background` at `least` (4.5 for words, 3 for icons); else as little
/// darker or lighter as makes it read.
[[nodiscard]] Rgba legible(Rgba color, Rgba background, double least = 4.5);

/// A control with no fill of its own answers the pointer with a layer of the text's color over
/// whatever it stands on, so it shows on any surface: under the pointer, and pressed.
inline constexpr double kHoverLayer = 0.09;
inline constexpr double kPressLayer = 0.18;
/// A button filled with a tone: under the pointer it's farther from its words' color, pressed it's
/// darker than at rest. `ink` is the words' color, which reads on all three.
[[nodiscard]] Rgba hovered(Rgba fill, Rgba ink);
[[nodiscard]] Rgba pressed(Rgba fill, Rgba ink);

/// Code on a colored ground (a selection, a found word, the cursor's line): what's drawn quiet on
/// the page (bytes, addresses, comments) goes halfway to the text there, as it would fade into the
/// ground, or as much further as it takes to have 3:1 on it; what reads on it stays as it is.
[[nodiscard]] Rgba on_ground(Rgba color, Rgba ground, Rgba text);

}  // namespace geryon::ui
