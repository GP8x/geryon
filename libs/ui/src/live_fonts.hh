#pragma once

#include <QFontMetricsF>
#include <QRectF>

#include "geryon/settings/store.hh"

namespace geryon::ui {

/// How tall a line of code is in the views that draw their own: the font's height, as many times
/// as appearance.code_font.line_spacing says.
[[nodiscard]] double code_line_height(const settings::Store& store, const QFontMetricsF& metrics);

/// Where the letters stand in a line `height` tall, from its top: the room a line has over the
/// font's own is the same above them and below.
[[nodiscard]] double code_baseline(const QFontMetricsF& metrics, double height);

/// How tall what's beside the letters of a line `height` tall is at most (an icon, a chip, a
/// match): as tall as they are. Lines further apart have more room between them, nothing bigger on them.
[[nodiscard]] double code_mark_height(const QFontMetricsF& metrics, double height);

/// That, `width` wide from `x`, on the letters of the line from `top`.
[[nodiscard]] QRectF code_mark_rect(const QFontMetricsF& metrics, double height, double x, double top, double width);

/// Gives the application the interface font, and what's open with it: words with a size of their
/// own (a heading, small print) grow or shrink in proportion, those in the code font stay.
void apply_ui_font(const settings::Store& store);

}  // namespace geryon::ui
