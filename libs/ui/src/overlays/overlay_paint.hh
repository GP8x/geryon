#pragma once

// How a row of code, or a graph's block, shows the overlays over it: the topmost layer's color
// over all of it, thin enough to read through; the layers under that one, which it would mix with
// into a color that's none of theirs, as bars at the left.

#include <QColor>

#include <vector>

class QPainter;
class QRectF;

namespace geryon::ui {

/// Draws `fills`, the bottom layer's first (ProgramOverlays::fills), over `row`; the bars `bar`
/// wide, the layer next under the topmost first.
void paint_overlays(QPainter& p, const QRectF& row, const std::vector<QColor>& fills, double bar);
/// The same bars for every layer, the topmost first: where no margin has its color already.
void paint_overlay_bars(QPainter& p, const QRectF& row, const std::vector<QColor>& fills, double bar);
/// What the code in such a row is on, where the row is on `page`: what its text is drawn to read
/// on (on_ground).
[[nodiscard]] QColor overlay_ground(const std::vector<QColor>& fills, const QColor& page);

}  // namespace geryon::ui
