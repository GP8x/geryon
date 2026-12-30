#include "geryon/ui_core/looks.hh"

#include <algorithm>
#include <cmath>

namespace geryon::ui {

namespace {
constexpr Rgba kBlack{0, 0, 0, 255};
constexpr Rgba kWhite{255, 255, 255, 255};
/// Whether what's written on `fill` is the darker of the two.
bool dark_ink(Rgba fill, Rgba ink) { return contrast(ink, kWhite) > contrast(fill, kWhite); }
}  // namespace

Rgba mixed(Rgba over, Rgba under, double share) {
  share = std::clamp(share, 0.0, 1.0);
  const auto mix = [share](std::uint8_t a, std::uint8_t b) { return static_cast<std::uint8_t>(std::lround(a * share + b * (1.0 - share))); };
  return {mix(over.r, under.r), mix(over.g, under.g), mix(over.b, under.b), 255};
}

Rgba legible(Rgba color, Rgba background, double least) {
  if (contrast(color, background) >= least) return color;
  const Rgba toward = contrast(kWhite, background) >= contrast(kBlack, background) ? kWhite : kBlack;
  for (double share = 0.04; share < 1.0; share += 0.04) {
    if (const Rgba c = mixed(toward, color, share); contrast(c, background) >= least) return c;
  }
  return toward;
}

Rgba hovered(Rgba fill, Rgba ink) { return mixed(dark_ink(fill, ink) ? kWhite : kBlack, fill, 0.12); }

Rgba pressed(Rgba fill, Rgba ink) { return mixed(kBlack, fill, dark_ink(fill, ink) ? 0.12 : 0.24); }

Rgba on_ground(Rgba color, Rgba ground, Rgba text) {
  if (contrast(color, ground) >= 4.5) return color;
  for (double share = 0.5; share < 1.0; share += 0.1) {
    if (const Rgba c = mixed(text, color, share); contrast(c, ground) >= 3.0) return c;
  }
  return text;
}

}  // namespace geryon::ui
