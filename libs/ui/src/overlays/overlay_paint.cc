#include "overlays/overlay_paint.hh"

#include <QPainter>
#include <QRectF>

#include <algorithm>
#include <cstddef>

#include "geryon/ui/components.hh"

namespace geryon::ui {

namespace {

/// Bars from the row's left, the layer at `from` below the top first.
void bars(QPainter& p, const QRectF& row, const std::vector<QColor>& fills, std::size_t from, double bar) {
  double x = row.left();
  for (std::size_t under = from; under < fills.size(); ++under) {
    QColor solid = fills[fills.size() - 1 - under];
    solid.setAlpha(255);
    p.fillRect(QRectF(x, row.top(), bar, row.height()), solid);
    x += bar * 1.5;
  }
}

}  // namespace

void paint_overlays(QPainter& p, const QRectF& row, const std::vector<QColor>& fills, double bar) {
  if (fills.empty()) return;
  p.fillRect(row, fills.back());
  bars(p, row, fills, 1, bar);
}

void paint_overlay_bars(QPainter& p, const QRectF& row, const std::vector<QColor>& fills, double bar) { bars(p, row, fills, 0, bar); }

QColor overlay_ground(const std::vector<QColor>& fills, const QColor& page) {
  if (fills.empty()) return page;
  QColor solid = fills.back();
  const double share = solid.alphaF();
  solid.setAlpha(255);
  return blend(solid, page, share);
}

}  // namespace geryon::ui
