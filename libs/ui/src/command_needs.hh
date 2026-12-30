// What the window's commands need of what's open before they can run: a program, the C, a graph.
// Without it a command is dimmed wherever it's listed and says what it needs when it's run
// (CommandRegistry::set_need). A panel's own commands say what they need of its rows themselves.
#pragma once

#include "geryon/ui/editor_area.hh"
#include "geryon/ui/editor_tab.hh"

namespace geryon::ui {

class CommandRegistry;
class MainWindow;

/// The tab of a kind a command is about: the one in front, else one in sight beside it. None where
/// it's behind another: what a command does must show.
template <typename Tab>
[[nodiscard]] Tab* shown_tab(const EditorArea& editor) {
  if (auto* front = qobject_cast<Tab*>(editor.current_page())) return front;
  for (EditorTab* page : editor.all_tabs()) {
    if (auto* tab = qobject_cast<Tab*>(page); tab != nullptr && tab->isVisibleTo(tab->window())) return tab;
  }
  return nullptr;
}

/// The same, or the first of its kind that's open at all.
template <typename Tab>
[[nodiscard]] Tab* open_tab_of(const EditorArea& editor) {
  if (Tab* shown = shown_tab<Tab>(editor)) return shown;
  for (EditorTab* page : editor.all_tabs()) {
    if (auto* tab = qobject_cast<Tab*>(page)) return tab;
  }
  return nullptr;
}

void set_command_needs(MainWindow& window, CommandRegistry& commands);

}  // namespace geryon::ui
