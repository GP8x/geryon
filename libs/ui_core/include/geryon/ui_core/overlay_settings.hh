#pragma once

// The overlays' settings: each built-in layer's switch and order, and how layers draw.
// Qt-free, so geryon-cli lists them too; register_settings registers them with the rest.

#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::ui {

/// A layer every program has: its id, its name in the Overlays panel, the theme token of its
/// color, where it draws by default (the lowest order at the bottom), whether it's on, and
/// whether it has a column in the function table.
struct BuiltinLayer {
  std::string_view id, name, token;
  int order = 0;
  bool show = false;
  bool column = false;
  std::string_view doc;
  std::string_view column_name = {};  ///< the function table's column, when shorter than the name
};
/// The built-in layers, from the bottom up as they draw by default.
[[nodiscard]] const std::vector<BuiltinLayer>& builtin_layers();
[[nodiscard]] const BuiltinLayer* builtin_layer(std::string_view id);
/// "overlays.<id>.show" and "overlays.<id>.order".
[[nodiscard]] std::string overlay_show_key(std::string_view id);
[[nodiscard]] std::string overlay_order_key(std::string_view id);
/// The order a script's layer draws at unless it says: over the built-in ones.
inline constexpr int kScriptLayerOrder = 200;
/// The theme tokens a script's layers take in turn, unless one names its own.
inline constexpr std::string_view kScriptLayerTokens[] = {"overlay.script_1", "overlay.script_2", "overlay.script_3",
                                                         "overlay.script_4", "overlay.script_5", "overlay.script_6"};

namespace keys {
inline constexpr settings::Key<double> overlays_opacity{"overlays.opacity"};
inline constexpr settings::Key<bool> overlays_margin{"overlays.margin"};
inline constexpr settings::Key<bool> overlays_overview{"overlays.overview"};
inline constexpr settings::Key<std::string> overlays_heat_by{"overlays.heat.by"};
inline constexpr settings::Key<bool> overlays_heat_log{"overlays.heat.log_scale"};
inline constexpr settings::Key<std::int64_t> overlays_entropy_chunk{"overlays.entropy.chunk"};
inline constexpr settings::Key<std::string> overlays_coverage_measure{"overlays.coverage.measure"};
inline constexpr settings::Key<bool> overlays_coverage_frontier{"overlays.coverage.frontier"};
inline constexpr settings::Key<settings::StringList> overlays_columns_hidden{"overlays.columns.hidden"};
inline constexpr settings::Key<settings::StringList> overlays_bookmark_types{"overlays.bookmarks.types"};
inline constexpr settings::Key<std::string> overlays_import_format{"overlays.coverage.import_format"};
inline constexpr settings::Key<std::int64_t> overlays_import_max_mb{"overlays.coverage.max_file_mb"};
}  // namespace keys

[[nodiscard]] Result<void> register_overlay_settings(settings::Registry& registry);

}  // namespace geryon::ui
