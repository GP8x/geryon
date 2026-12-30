#pragma once

#include <QAbstractItemView>
#include <QLineEdit>

#include "geryon/settings/store.hh"

class QToolButton;

namespace geryon::ui {

/// The keys every panel with a filter over a list takes. In the list: Find, or /, goes to the
/// filter. In the filter: Escape clears it and, clear already, goes back to the list; Down goes
/// into the list, choosing its current row, or its first.
void use_panel_keys(QLineEdit* filter, QAbstractItemView* list);

/// Whether a click on a row goes to it, leaving the keys in the panel (panels.single_click): not
/// one with a modifier, which is about what's selected.
[[nodiscard]] bool click_goes(const settings::Store& store);

/// "Follow the Cursor" for a panel that can show what the listing's cursor is on: `key` turned on
/// and off, and kept. Add it to the panel's bar, which puts it under the panel's ···.
[[nodiscard]] QToolButton* follow_toggle(settings::Store& store, const settings::Key<bool>& key, QWidget* parent);

}  // namespace geryon::ui
