#pragma once

#include <QBoxLayout>
#include <QString>

#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/shell_style.hh"

namespace geryon::ui {

/// Puts a graph tab's bar over its canvas: the parts of `bar` (from bar_layout()), chips first and
/// icons after them, from the left; what there's no room for is under its ··· button. The bar.
QWidget* add_graph_bar(QWidget* tab, QVBoxLayout* layout, QHBoxLayout* bar);

/// A chip that says what it's about and which of a few is chosen ("Callees: 2"), on the bar and
/// under its ··· button alike.
[[nodiscard]] ChoiceChip* named_choice(const QString& tip, QWidget* parent);

/// One for a number of levels, from `least` up; `says` as "Callees: %1".
[[nodiscard]] ChoiceChip* level_chip(const QString& tip, const QString& says, int least, QWidget* parent);
/// Shows `levels` on it, more than its list has too.
void set_level(ChoiceChip* chip, int levels, const QString& says);

}  // namespace geryon::ui
