#pragma once

// A type as C before and after its changes, side by side: what the type editors' reviews show.

class QBoxLayout;
class QSize;
class QString;
class QWidget;

namespace geryon::ui {

/// Puts the two in `into`, as read-only C in color, each under its heading ("Before" and "After")
/// where `headed`. The lines only one of them has are on red or green; one that differs only in its
/// comments' offsets and sizes, as every line after a new field does, isn't marked.
void add_before_after(QBoxLayout* into, const QString& before, const QString& after, const QSize& least, bool headed, QWidget* parent);

}  // namespace geryon::ui
