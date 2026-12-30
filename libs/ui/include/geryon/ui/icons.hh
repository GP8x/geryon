#pragma once

#include <QIcon>

#include <string_view>

class QStyle;

namespace geryon::ui {

/// A Lucide icon, or one of Geryon's own for its views (icon_resource), drawn in a theme
/// token's color. The icon follows theme changes:
/// it is drawn at paint time from the active theme, never baked. Disabled icons use
/// ui.icon_disabled and selected ones ui.highlighted_text. `name` must be one of the icons
/// compiled in (GERYON_ICONS and the view icons in libs/ui/CMakeLists.txt); an unknown one is logged and draws
/// nothing.
[[nodiscard]] QIcon icon(std::string_view name, std::string_view token = "ui.icon");
/// The same, drawn in `on_token` where it shows checked (QIcon::On): a rail button's open panel.
[[nodiscard]] QIcon icon(std::string_view name, std::string_view token, std::string_view on_token);

/// Whether `name` is compiled in.
[[nodiscard]] bool has_icon(std::string_view name);

/// The built-in SVG an icon name stands for: Geryon's own for its views ("view-listing",
/// "view-decompiler", "view-function-graph", "view-bytes", "view-references",
/// "view-memory-map"), otherwise Lucide's.
[[nodiscard]] QString icon_resource(std::string_view name);

/// Geryon's own icon, as built in: PNGs drawn from resources/icons/geryon.svg at each size, since
/// Qt's SVG renderer before 6.7 leaves out its blur.
[[nodiscard]] QIcon app_icon();

/// The application's style: Fusion, with Lucide's icons wherever a style or the desktop
/// would give its own (message boxes, a field's clear button, title bars, file views, arrows)
/// and none on dialog buttons, whose words say enough. Without it the desktop's icon theme,
/// or Qt's built-in pictures, show (a red circled cross on Cancel, a green arrow on Save).
[[nodiscard]] QStyle* make_style();
/// Whether menus, buttons and labels underline the letter Alt goes with (the mnemonic;
/// appearance.mnemonic_underlines). Off unless set: the keys work either way.
void set_mnemonic_underlines(bool shown);

}  // namespace geryon::ui
