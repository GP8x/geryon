#include "geryon/ui_core/design.hh"

#include <algorithm>
#include <cmath>

namespace geryon::ui {

Radii radii_for(int card) {
  card = std::max(0, card);
  const auto part = [card](double f) { return static_cast<int>(std::lround(card * f)); };
  return {part(0.4), part(0.7), card, part(1.4)};
}

namespace {
int g_card = 10;  // the GUI thread's
}  // namespace

Radii current_radii() { return radii_for(g_card); }

void set_current_radii(int card) { g_card = std::max(0, card); }

namespace {
MotionLevel g_motion = MotionLevel::Flash;  // the GUI thread's
Density g_density = Density::Compact;       // the GUI thread's
}  // namespace

MotionLevel current_motion() { return g_motion; }
Density current_density() { return g_density; }
void set_current_density(Density d) { g_density = d; }
Density density_of(std::string_view setting) {
  if (setting == "regular") return Density::Regular;
  if (setting == "comfortable") return Density::Comfortable;
  return Density::Compact;
}
void set_current_motion(MotionLevel level) { g_motion = level; }
MotionLevel motion_level(std::string_view setting) {
  return setting == "none" ? MotionLevel::None : setting == "all" ? MotionLevel::All : MotionLevel::Flash;
}

int row_height(Density d) {
  switch (d) {
    case Density::Compact: return 22;
    case Density::Regular: return 25;
    case Density::Comfortable: return 28;
  }
  return 22;
}

std::string_view density_name(Density d) {
  switch (d) {
    case Density::Compact: return "compact";
    case Density::Regular: return "regular";
    case Density::Comfortable: return "comfortable";
  }
  return "compact";
}

TextStyle text_style(TextRole role) {
  switch (role) {
    case TextRole::Title: return {1.45, 600, false};
    case TextRole::Heading: return {1.15, 600, false};
    case TextRole::Body: return {1.0, 400, false};
    case TextRole::Strong: return {1.0, 600, false};
    case TextRole::Small: return {0.92, 400, false};
    case TextRole::Label: return {0.85, 600, true};
  }
  return {};
}

int motion_ms(Motion m) {
  switch (m) {
    case Motion::Instant: return 0;
    case Motion::Quick: return 80;
    case Motion::Standard: return 140;
    case Motion::Emphasis: return 220;
    case Motion::Flash: return 450;
  }
  return 0;
}

}  // namespace geryon::ui
