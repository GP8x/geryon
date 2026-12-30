#pragma once

#include <string_view>
#include <vector>

class QWidget;

namespace geryon::settings {
struct Spec;
class Registry;
class Store;
}  // namespace geryon::settings

namespace geryon::ui {
class MainWindow;
class Popover;

/// A code view's options: the settings its tab row's sliders button shows. The views are
/// "listing", "decompiler", "function_graph", "call_graph", "hex", and "graph" for any other
/// graph, which shows the canvas's own few and has no list to choose.
struct ViewOptions {
  std::string_view id;
  std::string_view list_key;  ///< the list setting of what shows; none for a fixed few
  const char* name;           ///< "Listing", as "All Listing Settings…" has it
  std::string_view page;      ///< the settings page its settings are on
  std::vector<std::string_view> groups;  ///< its cards on that page; none for all of them
  std::vector<std::string_view> fixed;   ///< what shows without a list
  std::string_view at;        ///< where All … Settings opens: a setting's row; none for the page
};

[[nodiscard]] const ViewOptions* view_options(std::string_view id);
/// The view whose options can show a setting, for "Show in Listing Options"; none for a setting
/// of no view with a list.
[[nodiscard]] const ViewOptions* view_options_of(const settings::Spec& spec);
/// Every setting of a view, in the window's order.
[[nodiscard]] std::vector<const settings::Spec*> view_settings(const ViewOptions& view, const settings::Registry& registry);
/// What a view's options show, in order: its list's keys that are settings.
[[nodiscard]] std::vector<const settings::Spec*> view_shown(const ViewOptions& view, const settings::Store& store);

/// Opens a view's options under `anchor`: a row for each setting shown, the view's own
/// commands, All … Settings, and Choose What Shows Here.
Popover* open_view_options(MainWindow& window, const ViewOptions& view, QWidget* anchor);

}  // namespace geryon::ui
