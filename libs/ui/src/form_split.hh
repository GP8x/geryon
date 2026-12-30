// A flush form in two (FormDialog::set_body_flush): a list to choose from, and beside it what's
// chosen.
#pragma once

class QBoxLayout;
class QLineEdit;
class QTreeWidget;
class QWidget;

namespace geryon::ui {

/// Puts `list` at the left of a row of its own in `into`, under `filter` where there is one, then a
/// hairline and `details`. The filter and the rows' words stand on the card's line (Space::XL); the
/// block of the row chosen reaches out from it. `left` and `right` share the width, `stretch` is
/// the row's share of the height.
void form_split(QBoxLayout* into, QTreeWidget* list, QLineEdit* filter, QWidget* details, int left, int right, int stretch = 1);
/// A row of such a list that's a widget begins its words this far in, for them to stand there.
[[nodiscard]] int split_row_pad();
/// The hairline over the next part of a flush form.
void form_rule(QBoxLayout* into);

}  // namespace geryon::ui
