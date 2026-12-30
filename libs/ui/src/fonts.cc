#include "geryon/ui/fonts.hh"

#include <QApplication>
#include <QFontDatabase>
#include <QFontInfo>
#include <QFontMetricsF>
#include <QPointer>
#include <QWidget>

#include <algorithm>
#include <cmath>
#include <vector>

#include "geryon/base/log.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "live_fonts.hh"

namespace geryon::ui {

namespace {
constexpr const char* kBundledFamily = "JetBrains Mono";
}

bool register_bundled_fonts() {
  bool ok = true;
  for (const char* file : {":/geryon/fonts/JetBrainsMono-Variable.ttf", ":/geryon/fonts/JetBrainsMono-Italic-Variable.ttf"}) {
    if (QFontDatabase::addApplicationFont(QString::fromLatin1(file)) < 0) {
      log_error("ui", "bundled font {} is missing from this build", file);
      ok = false;
    }
  }
  return ok;
}

QFont code_font(const settings::Store& store) {
  const std::string source = store.get(keys::code_font_source);
  QFont f;
  if (source == "system") {
    f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
  } else if (source == "custom" && !store.get(keys::code_font_family).empty()) {
    f = QFont(QString::fromStdString(store.get(keys::code_font_family)));
  } else {
    f = QFont(QString::fromLatin1(kBundledFamily));
  }
  f.setStyleHint(QFont::Monospace);
  f.setFixedPitch(true);
  f.setPointSizeF(std::max(4.0, store.get(keys::code_font_size) + CodeZoom::instance().points()));
  f.setWeight(static_cast<QFont::Weight>(store.get(keys::code_font_weight)));
#if QT_VERSION >= QT_VERSION_CHECK(6, 7, 0)
  if (!store.get(keys::code_font_ligatures)) {
    f.setFeature(QFont::Tag("liga"), 0);
    f.setFeature(QFont::Tag("calt"), 0);  // JetBrains Mono's ligatures are contextual alternates
  }
#endif
  return f;
}

QFont code_font() {
  if (const ThemeManager* themes = ThemeManager::instance()) return code_font(themes->store());
  return QFontDatabase::systemFont(QFontDatabase::FixedFont);
}

QString with_code_font(QString html) {
  QStringList families;
  for (const QString& family : code_font().families()) families << QLatin1Char('\'') + family + QLatin1Char('\'');
  html.replace(QLatin1String("<code>"), QStringLiteral("<span style=\"font-family:%1\">").arg(families.join(QLatin1Char(','))));
  html.replace(QLatin1String("</code>"), QLatin1String("</span>"));
  return html;
}

QFont code_face(const QFont& text) {
  QFont f = text;
  f.setFamilies(code_font().families());
  return f;
}

double code_line_height(const settings::Store& store, const QFontMetricsF& metrics) {
  return std::max(1.0, std::round(std::ceil(metrics.height()) * store.get(keys::code_font_line_spacing)));
}

double code_baseline(const QFontMetricsF& metrics, double height) {
  return metrics.ascent() + std::floor((height - std::ceil(metrics.height())) / 2);
}

double code_mark_height(const QFontMetricsF& metrics, double height) { return std::min(height, std::ceil(metrics.height())); }

QRectF code_mark_rect(const QFontMetricsF& metrics, double height, double x, double top, double width) {
  const double tall = code_mark_height(metrics, height);
  return {x, top + std::floor((height - tall) / 2), width, tall};
}

QFont ui_font(const settings::Store& store) {
  static const QFont system_font = QGuiApplication::font();  // before Geryon changes it
  QFont f = system_font;
  if (const double size = store.get(keys::ui_font_size); size > 0) f.setPointSizeF(size);
  return f;
}

void apply_ui_font(const settings::Store& store) {
  const QFont now = ui_font(store), before = QApplication::font();
  const double from = QFontInfo(before).pointSizeF(), to = QFontInfo(now).pointSizeF();
  if (now == before || from <= 0 || to <= 0) return;
  // Those with a size of their own, before the rest follow the application's.
  std::vector<QPointer<QWidget>> sized;
  for (QWidget* w : QApplication::allWidgets()) {
    const QFont f = w->font();
    if (w->testAttribute(Qt::WA_SetFont) && (f.resolveMask() & QFont::SizeResolved) != 0 && f.pointSizeF() > 0 && !f.fixedPitch()) sized.emplace_back(w);
  }
  std::vector<double> sizes;
  for (const QPointer<QWidget>& w : sized) sizes.push_back(w->font().pointSizeF());
  QApplication::setFont(now);
  for (std::size_t i = 0; i < sized.size(); ++i) {
    if (sized[i].isNull()) continue;  // what follows the font may be made again meanwhile
    QFont f = sized[i]->font();
    f.setPointSizeF(sizes[i] * to / from);
    sized[i]->setFont(f);
  }
}

QFont beside_code(QFont base, double row) {
  const double scale = std::min(1.0, row / std::max(1.0, QFontMetricsF(base).height()));
  if (scale >= 1) return base;
  if (base.pointSizeF() > 0) {
    base.setPointSizeF(std::max(1.0, base.pointSizeF() * scale));  // lint:allow(raw-size): as small as the code beside it
  } else {
    base.setPixelSize(std::max(1, static_cast<int>(base.pixelSize() * scale)));  // lint:allow(raw-size): as small as the code beside it
  }
  return base;
}

CodeZoom& CodeZoom::instance() {
  static CodeZoom zoom;
  return zoom;
}

void CodeZoom::zoom_in() { set(points_ + 1); }
void CodeZoom::zoom_out() { set(points_ - 1); }
void CodeZoom::reset() { set(0); }

void CodeZoom::set(int points) {
  points = std::clamp(points, -6, 36);
  if (points == points_) return;
  points_ = points;
  Q_EMIT changed();
}

}  // namespace geryon::ui
