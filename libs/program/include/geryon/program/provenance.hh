#pragma once

#include <cstdint>

namespace geryon::program {

/// Where a name comes from and how far to trust it. Views show the last three
/// with indicators, each state set up on its own under `indicators.<state>`.
enum class Provenance : std::uint8_t {
  Default,
  Analysis,
  Imported,
  Human,
  Guess,         ///< a person's guess: a user-defined name ending in `?`
  AiUnreviewed,  ///< SourceType.AI, or its review record is out of date
  AiReviewed,    ///< accepted in review
};

/// True for the states that views mark.
[[nodiscard]] constexpr bool marked(Provenance p) { return p >= Provenance::Guess; }

}  // namespace geryon::program
