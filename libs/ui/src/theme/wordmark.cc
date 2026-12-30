// The wordmark, drawn from its blocks: any look, over the surface it sits on.

#include "geryon/ui/wordmark.hh"

#include <QImage>
#include <QPainter>
#include <QPainterPath>
#include <QPixmapCache>
#include <QVariantAnimation>

#include <algorithm>
#include <array>
#include <cmath>

#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

#include "wordmark_blocks.inc"

constexpr double kBlockHigh = 10;

// The brand's colors, fixed: the blocks' syntax colors on dark and on light, the lens ring, and
// the block color of each look.
constexpr std::array<const char*, 6> kDarkSyntax = {"#f2b33d", "#c2c9e0", "#6fd3ff", "#f27fa5", "#c2c9e0", "#6fd3ff"};
constexpr std::array<const char*, 6> kLightSyntax = {"#d48a0c", "#7b86a3", "#1f9ad6", "#dc4a7c", "#7b86a3", "#1f9ad6"};

QColor syntax_color(const WordmarkLook& look, int i) {
  return QColor(QLatin1String((look.dark ? kDarkSyntax : kLightSyntax)[static_cast<std::size_t>(std::clamp(i, 0, 5))]));
}
QColor ring_color(const WordmarkLook& look) { return QColor(QLatin1String(look.dark ? "#6fd3ff" : "#1f9ad6")); }
QColor block_color(const WordmarkLook& look) {
  if (look.lens) return QColor(QLatin1String("#4f78a8"));
  return QColor(QLatin1String(look.dark ? "#888b92" : "#80838a"));
}

QColor mix(const QColor& a, const QColor& b, double t) {
  return QColor::fromRgbF(static_cast<float>(a.redF() + (b.redF() - a.redF()) * t), static_cast<float>(a.greenF() + (b.greenF() - a.greenF()) * t),
                          static_cast<float>(a.blueF() + (b.blueF() - a.blueF()) * t));
}

/// Three box blurs, near enough a Gaussian of deviation `sigma` (pixels), over a premultiplied image.
void blur(QImage& image, double sigma) {
  const int r = std::max(1, static_cast<int>(std::lround(std::sqrt(12.0 * sigma * sigma / 3.0 + 1.0) / 2.0)));
  const int w = image.width();
  const int h = image.height();
  std::vector<std::array<int, 4>> line;
  const auto pass = [&](bool across) {
    const int n = across ? w : h;
    const int lines = across ? h : w;
    line.resize(static_cast<std::size_t>(n));
    for (int l = 0; l < lines; ++l) {
      const auto at = [&](int i) -> QRgb* {
        return across ? reinterpret_cast<QRgb*>(image.scanLine(l)) + i : reinterpret_cast<QRgb*>(image.scanLine(i)) + l;
      };
      for (int i = 0; i < n; ++i) {
        const QRgb c = *at(i);
        line[static_cast<std::size_t>(i)] = {qAlpha(c), qRed(c), qGreen(c), qBlue(c)};
      }
      std::array<int, 4> sum{};
      for (int i = -r; i <= r; ++i) {
        const auto& c = line[static_cast<std::size_t>(std::clamp(i, 0, n - 1))];
        for (std::size_t k = 0; k < 4; ++k) sum[k] += c[k];
      }
      const int span = 2 * r + 1;
      for (int i = 0; i < n; ++i) {
        *at(i) = qRgba(sum[1] / span, sum[2] / span, sum[3] / span, sum[0] / span);
        const auto& out = line[static_cast<std::size_t>(std::clamp(i - r, 0, n - 1))];
        const auto& in = line[static_cast<std::size_t>(std::clamp(i + r + 1, 0, n - 1))];
        for (std::size_t k = 0; k < 4; ++k) sum[k] += in[k] - out[k];
      }
    }
  };
  for (int k = 0; k < 3; ++k) {
    pass(true);
    pass(false);
  }
}

void draw_block(QPainter& p, const WordmarkBlock& b) {
  p.drawRoundedRect(QRectF(b.x, b.y, b.w, kBlockHigh), kBlockHigh / 2, kBlockHigh / 2);
}

/// The muted blocks, blurred, at a scale (device pixels per unit): drawn once per size and color.
QPixmap muted_layer(double scale, const QColor& ink) {
  const QString key = QStringLiteral("geryon-wordmark-%1-%2").arg(scale, 0, 'f', 4).arg(ink.rgba(), 0, 16);
  QPixmap cached;
  if (QPixmapCache::find(key, &cached)) return cached;
  const double pad = 4 * kWordmarkBlur;
  QImage image(static_cast<int>(std::ceil((kWordmarkBox[2] + 2 * pad) * scale)), static_cast<int>(std::ceil((kWordmarkBox[3] + 2 * pad) * scale)),
               QImage::Format_ARGB32_Premultiplied);
  image.fill(Qt::transparent);
  {
    QPainter p(&image);
    p.setRenderHint(QPainter::Antialiasing);
    p.scale(scale, scale);
    p.translate(pad - kWordmarkBox[0], pad - kWordmarkBox[1]);
    p.setPen(Qt::NoPen);
    p.setBrush(ink);
    for (const WordmarkBlock& b : kWordmarkBlocks) draw_block(p, b);
  }
  blur(image, kWordmarkBlur * scale);
  cached = QPixmap::fromImage(std::move(image));
  QPixmapCache::insert(key, cached);
  return cached;
}

}  // namespace

WordmarkLook wordmark_look(const QColor& surface) {
  WordmarkLook look;
  look.dark = surface.lightness() < 128;
  // On dark, the lens only with a blue cast; neutral grays take the gray plain one.
  const int hue = surface.hslHue();
  look.lens = !look.dark || (surface.hslSaturation() > 40 && hue >= 190 && hue <= 260);
  return look;
}

double wordmark_width(double height) { return height * kWordmarkBox[2] / kWordmarkBox[3]; }

std::size_t wordmark_block_count() { return std::size(kWordmarkBlocks); }

double wordmark_block_place(std::size_t i) {
  if (i >= std::size(kWordmarkBlocks)) return 0;
  const WordmarkBlock& b = kWordmarkBlocks[i];
  return std::clamp((b.x + b.w / 2 - kWordmarkBox[0]) / kWordmarkBox[2], 0.0, 1.0);
}

void paint_wordmark(QPainter& p, QPointF origin, double height, const WordmarkLook& look, const QColor& surface, std::span<const double> lit) {
  const double unit = height / kWordmarkBox[3];
  const QColor ink = block_color(look);
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  if (look.lens) {
    // The muted blocks, blurred (once per size), then the lens: the surface, the G's blocks sharp
    // in their colors inside it, the ring and the handle.
    const double dpr = p.device() != nullptr ? p.device()->devicePixelRatioF() : 1.0;
    QPixmap layer = muted_layer(unit * dpr, ink);
    layer.setDevicePixelRatio(dpr);
    const double pad = 4 * kWordmarkBlur * unit;
    p.drawPixmap(QPointF(origin.x() - pad, origin.y() - pad), layer);
  }
  p.translate(origin);
  p.scale(unit, unit);
  p.translate(-kWordmarkBox[0], -kWordmarkBox[1]);
  p.setPen(Qt::NoPen);
  if (look.lens) {
    const QPointF center(kWordmarkLens[0], kWordmarkLens[1]);
    const double r = kWordmarkLens[2];
    p.setBrush(surface);
    p.drawEllipse(center, r, r);
    QPainterPath lens;
    lens.addEllipse(center, r, r);
    p.save();
    p.setClipPath(lens);
    for (int i = 0; i < kWordmarkG; ++i) {
      p.setBrush(syntax_color(look, kWordmarkBlocks[i].color));
      draw_block(p, kWordmarkBlocks[i]);
    }
    p.restore();
    QPen ring(ring_color(look), kWordmarkRing);
    p.setBrush(Qt::NoBrush);
    p.setPen(ring);
    p.drawEllipse(center, r, r);
    ring.setWidthF(kWordmarkHandle[4]);
    ring.setCapStyle(Qt::RoundCap);
    p.setPen(ring);
    p.drawLine(QPointF(kWordmarkHandle[0], kWordmarkHandle[1]), QPointF(kWordmarkHandle[2], kWordmarkHandle[3]));
  } else {
    for (std::size_t i = 0; i < std::size(kWordmarkBlocks); ++i) {
      const double level = i < lit.size() ? std::clamp(lit[i], 0.0, 1.0) : 0.0;
      p.setBrush(level <= 0 ? ink : mix(ink, syntax_color(look, kWordmarkBlocks[i].color), level));
      draw_block(p, kWordmarkBlocks[i]);
    }
  }
  p.restore();
}

Wordmark::Wordmark(int height, QWidget* parent) : QWidget(parent), height_(height), lit_(wordmark_block_count(), 0.0) {
  setObjectName(QStringLiteral("Wordmark"));
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
  setAccessibleName(QStringLiteral("Geryon"));
  turn_ = new QVariantAnimation(this);
  turn_->setStartValue(0.0);
  turn_->setEndValue(1.0);
  turn_->setDuration(1800);
  turn_->setLoopCount(-1);
  connect(turn_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) {
    // A band of light passing left to right, wider than a letter, each block lit as it passes.
    const double front = v.toDouble() * 1.4 - 0.2;
    for (std::size_t i = 0; i < lit_.size(); ++i) lit_[i] = std::clamp(1.0 - std::fabs(wordmark_block_place(i) - front) / 0.12, 0.0, 1.0);
    update();
  });
}

QSize Wordmark::sizeHint() const { return {static_cast<int>(std::ceil(wordmark_width(height_))), height_}; }

bool Wordmark::moving() const { return turn_->state() == QAbstractAnimation::Running; }

void Wordmark::set_working(bool on) {
  if (working_ == on) return;
  working_ = on;
  restart();
  update();
}

void Wordmark::restart() {
  std::ranges::fill(lit_, 0.0);
  if (working_ && isVisible() && current_motion() != MotionLevel::None) {
    turn_->start();
  } else {
    turn_->stop();
  }
}

void Wordmark::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const ThemeManager* tm = ThemeManager::instance();
  const QColor surface = tm != nullptr ? tm->color(surface_) : palette().color(QPalette::Window);
  WordmarkLook look = wordmark_look(surface);
  if (working_) look.lens = false;  // the loading mark is the plain one
  const QSize s = sizeHint();
  paint_wordmark(p, QPointF((width() - s.width()) / 2.0, (height() - s.height()) / 2.0), height_, look, surface, working_ ? std::span<const double>(lit_) : std::span<const double>());
}

void Wordmark::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  restart();
}

void Wordmark::hideEvent(QHideEvent* event) {
  QWidget::hideEvent(event);
  turn_->stop();
}

}  // namespace geryon::ui
