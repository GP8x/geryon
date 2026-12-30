#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace geryon::ui {

/// Rounding by the size of the thing. `card` is the appearance.corner_radius setting; the
/// others follow it (4 / 7 / 10 / 14 at the default of 10); 0 squares everything.
struct Radii {
  int small = 0;    ///< chips, key caps, rows, menu items, tooltips
  int control = 0;  ///< buttons, fields, tabs, segmented controls
  int card = 0;     ///< panels, cards, menus, popovers
  int dialog = 0;   ///< dialogs and floating windows
  friend bool operator==(const Radii&, const Radii&) = default;
};
[[nodiscard]] Radii radii_for(int card);
/// The radii in use: appearance.corner_radius as the window last applied it (10 until then).
[[nodiscard]] Radii current_radii();
void set_current_radii(int card);

/// Spacing on a 4 px grid: the six steps every margin and gap is one of.
inline constexpr std::array<int, 6> kSpacing = {4, 8, 12, 16, 24, 32};
enum class Space : std::uint8_t { XS, S, M, L, XL, XXL };
[[nodiscard]] constexpr int space(Space s) { return kSpacing[static_cast<std::size_t>(s)]; }

/// Icons: Lucide's drawn at a 1.5 stroke (of its 24 grid) to sit with the interface text, and
/// three sizes only.
inline constexpr double kIconStroke = 1.5;
enum class IconSize : std::uint8_t { Chip, Row, Rail };
[[nodiscard]] constexpr int icon_px(IconSize s) { return s == IconSize::Chip ? 14 : s == IconSize::Row ? 16 : 18; }

/// Row heights of tables, trees and lists at each density (appearance.density), at the least:
/// a larger font makes them taller.
enum class Density : std::uint8_t { Compact, Regular, Comfortable };
[[nodiscard]] int row_height(Density d);
[[nodiscard]] std::string_view density_name(Density d);
[[nodiscard]] Density density_of(std::string_view setting);  ///< "compact", "regular" or "comfortable"
/// The density in use: the window sets it from appearance.density (compact until then).
[[nodiscard]] Density current_density();
void set_current_density(Density d);

/// The type scale: six roles for interface text, sized from the interface font, plus code.
enum class TextRole : std::uint8_t { Title, Heading, Body, Strong, Small, Label };
struct TextStyle {
  double scale = 1.0;  ///< of the interface font's size
  int weight = 400;    ///< CSS weight: 400 regular, 600 semibold
  bool caps = false;   ///< capitals with a little letter spacing (labels over groups)
};
[[nodiscard]] TextStyle text_style(TextRole role);

/// Motion: the few timings anything moves at, in milliseconds. Nothing moves while typing or
/// scrolling, and appearance.motion none stops all of it.
enum class Motion : std::uint8_t { Instant, Quick, Standard, Emphasis, Flash };
[[nodiscard]] int motion_ms(Motion m);
/// What appearance.motion lets move: nothing, the flash on a jump's line (and marks that show work
/// under way), or everything. The window sets it; widgets read it when they would move.
enum class MotionLevel : std::uint8_t { None, Flash, All };
[[nodiscard]] MotionLevel current_motion();
void set_current_motion(MotionLevel level);
[[nodiscard]] MotionLevel motion_level(std::string_view setting);  ///< "none", "flash" or "all"

}  // namespace geryon::ui
