// The first start's page: the theme, the keys your fingers know, the text size and AI (now,
// later or never), each an ordinary setting of yours, applied as it's picked. Skip puts them
// back. When no Ghidra is found, it says so first, with the way to point at one.
#pragma once

#include <functional>
#include <filesystem>

#include "geryon/settings/files.hh"

namespace geryon::settings {
class Store;
}

namespace geryon::ui {

class MainWindow;

/// What the page knows of the Ghidra install, when there's none: ways to choose one and to see
/// the checks. `choose` returns whether one was found after.
struct FirstRunGhidra {
  bool missing = false;
  std::function<bool()> choose;
  std::function<void()> details;
};

/// Whether the first start's page is due: you have no settings.toml and it hasn't shown before.
[[nodiscard]] bool first_run_due(const settings::StandardDirs& dirs);
/// Where it's kept that the page has shown.
[[nodiscard]] std::filesystem::path first_run_marker();

/// Shows the page over `window`, modal; it's marked shown however it ends. Started with AI's
/// "Now", the Settings window opens at AI ▸ Profiles after.
void show_first_run(MainWindow& window, settings::Store& store, const settings::StandardDirs& dirs, const FirstRunGhidra& ghidra = {});

}  // namespace geryon::ui
