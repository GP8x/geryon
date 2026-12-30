#include "theme/shadow.hh"

#include <QPainter>
#include <QVariant>
#include <QWidget>

#include <algorithm>
#include <cmath>
#include <vector>

#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

constexpr char kFloats[] = "geryon_floats";
constexpr char kImage[] = "geryon_shadow_image";  // the shadow as last drawn, and what for
constexpr char kImageKey[] = "geryon_shadow_key";

/// One pass of a box blur of `r` along rows (`step` 1) or columns (`step` w), outside as 0.
void box(const std::vector<int>& in, std::vector<int>& out, int w, int h, int r, bool rows) {
  const int lines = rows ? h : w;
  const int length = rows ? w : h;
  const int stride = rows ? 1 : w;
  const int span = 2 * r + 1;
  for (int l = 0; l < lines; ++l) {
    const int base = rows ? l * w : l;
    int sum = 0;
    for (int i = 0; i <= std::min(r, length - 1); ++i) sum += in[base + i * stride];
    for (int i = 0; i < length; ++i) {
      out[base + i * stride] = sum / span;
      if (const int add = i + r + 1; add < length) sum += in[base + add * stride];
      if (const int drop = i - r; drop >= 0) sum -= in[base + drop * stride];
    }
  }
}

QColor themed(std::string_view token, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return w->palette().color(fallback);
}

}  // namespace

QImage drop_shadow(QSize size, QRect shape, double radius, int blur, int drop, const QColor& color, qreal dpr) {
  QImage image((QSizeF(size) * dpr).toSize(), QImage::Format_ARGB32_Premultiplied);
  image.fill(Qt::transparent);
  {
    QPainter p(&image);
    p.setRenderHint(QPainter::Antialiasing);
    p.scale(dpr, dpr);
    p.setPen(Qt::NoPen);
    p.setBrush(QColor(0, 0, 0));  // lint:allow(raw-color): a mask; the color comes after
    p.drawRoundedRect(QRectF(shape).translated(0, drop), radius, radius);
  }
  const int w = image.width();
  const int h = image.height();
  if (w == 0 || h == 0) return image;
  std::vector<int> a(static_cast<std::size_t>(w) * h);
  std::vector<int> t(a.size());
  for (int y = 0; y < h; ++y) {
    const auto* line = reinterpret_cast<const QRgb*>(image.constScanLine(y));
    for (int x = 0; x < w; ++x) a[static_cast<std::size_t>(y) * w + x] = qAlpha(line[x]);
  }
  // Three box passes each way come close to a Gaussian; one of sigma blur / 2.
  const double sigma = blur * dpr / 2.0;
  const int r = std::max(1, static_cast<int>(std::lround(std::sqrt(sigma * sigma + 0.25) - 0.5)));
  for (int pass = 0; pass < 3; ++pass) {
    box(a, t, w, h, r, true);
    box(t, a, w, h, r, false);
  }
  for (int y = 0; y < h; ++y) {
    auto* line = reinterpret_cast<QRgb*>(image.scanLine(y));
    for (int x = 0; x < w; ++x) {
      const int alpha = a[static_cast<std::size_t>(y) * w + x] * color.alpha() / 255;
      line[x] = qRgba(color.red() * alpha / 255, color.green() * alpha / 255, color.blue() * alpha / 255, alpha);
    }
  }
  image.setDevicePixelRatio(dpr);
  return image;
}

bool float_on_shadow(QWidget* w) {
  if (!floats(*w)) {
    if (w->testAttribute(Qt::WA_WState_Created)) return false;
    w->setAttribute(Qt::WA_TranslucentBackground);
    w->setProperty(kFloats, true);
  }
  return true;
}

bool floats(const QWidget& w) { return w.property(kFloats).toBool(); }

void paint_float_card(QWidget* w, const QRect& card, std::string_view edge) {
  const qreal dpr = w->devicePixelRatioF();
  const double radius = floats(*w) ? current_radii().card : 0;
  QPainter p(w);
  if (floats(*w)) {
    const QColor color = themed("ui.drop_shadow", w, QPalette::Shadow);
    const QString key = QStringLiteral("%1x%2@%3 %4 %5").arg(w->width()).arg(w->height()).arg(dpr).arg(color.name(QColor::HexArgb)).arg(radius);
    if (w->property(kImageKey).toString() != key) {
      w->setProperty(kImage, drop_shadow(w->size(), card, radius, kMenuShadowBlur, kMenuShadowDrop, color, dpr));
      w->setProperty(kImageKey, key);
    }
    p.drawImage(QPoint(0, 0), w->property(kImage).value<QImage>());
  }
  p.setRenderHint(QPainter::Antialiasing);
  const double half = metrics::hairline / 2.0;
  p.setPen(QPen(themed(edge, w, QPalette::Mid), metrics::hairline));
  p.setBrush(themed("ui.floating", w, QPalette::Window));
  p.drawRoundedRect(QRectF(card).adjusted(half, half, -half, -half), radius, radius);
}

}  // namespace geryon::ui
