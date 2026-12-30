#pragma once

// The commands of comparisons and of matched pairs: their keys work in those tabs alone, and the
// tabs' buttons are the same commands.

class QWidget;

namespace geryon::ui {

class CommandRegistry;
class CompareTab;
class MatchesTab;

/// Adds them, for the tabs `window` has the focus in.
void add_compare_commands(CommandRegistry& commands, QWidget* window);
/// Gives a tab's keys and buttons their commands.
void watch_compare(CommandRegistry& commands, CompareTab* tab);
void watch_matches(CommandRegistry& commands, MatchesTab* tab);

}  // namespace geryon::ui
