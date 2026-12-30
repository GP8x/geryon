#include "name_chip.hh"

#include <QFontMetricsF>
#include <QPainter>

#include <algorithm>
#include <cmath>

#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

/// The mark's side: a little under the words' height.
double mark_side(const QFontMetricsF& fm) { return std::round(fm.height() * 0.8); }

/// How much of a chip isn't its words.
double around(const NameLook& look, const QFontMetricsF& fm) {
  const int end = space(Space::XS) + metrics::tight;
  return look.icon.empty() ? 2 * end : space(Space::XS) + mark_side(fm) + metrics::tight + end;
}

/// The letters a chip keeps however little room there is: enough to know it by.
constexpr int kLeast = 7;

}  // namespace

NameLook name_look(answer::Entity kind) {
  switch (kind) {
    case answer::Entity::Function: return {"code.function", "square-function"};
    case answer::Entity::Label: return {"code.label", "tag"};
    case answer::Entity::Type: return {"code.type", "braces"};
    case answer::Entity::Variable: return {"code.variable", "variable"};
    case answer::Entity::String: return {"code.string", "quote"};
    case answer::Entity::Citation: return {"ui.ai"};
    case answer::Entity::Address: return {"ui.secondary_text", "map-pin"};
    case answer::Entity::None: break;
  }
  return {"ui.secondary_text"};
}

QFont name_chip_font(const QFont& code, const QFont& text) {
  QFont f = code;
  if (text.pointSizeF() > 0) {
    f.setPointSizeF(text.pointSizeF());  // lint:allow(raw-size): the size of the words it's in
  } else if (text.pixelSize() > 0) {
    f.setPixelSize(text.pixelSize());  // lint:allow(raw-size): the size of the words it's in
  }
  return role_font(TextRole::Small, f);
}

QSizeF name_chip_size(const QString& text, const NameLook& look, const QFont& font) {
  const QFontMetricsF fm(font);
  return {fm.horizontalAdvance(text) + around(look, fm), fm.height() + 2 * metrics::tight};
}

void paint_name_chip(QPainter& p, const QRectF& box, const QString& text, const NameLook& look, const QFont& font, double baseline) {
  const ThemeManager* tm = ThemeManager::instance();
  const QColor ink = tm != nullptr ? tm->color(look.token) : p.pen().color();
  QColor fill = ink, edge = ink;
  fill.setAlphaF(0.12);
  edge.setAlphaF(0.32);
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  const double radius = current_radii().small;
  p.setPen(QPen(edge, metrics::hairline));
  p.setBrush(fill);
  p.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), radius, radius);
  QFont f = font;
  f.setStrikeOut(look.struck);
  const QFontMetricsF fm(f);
  if (baseline < 0) baseline = box.center().y() - fm.height() / 2 + fm.ascent();
  double x = box.left() + space(Space::XS) + metrics::tight;
  if (!look.icon.empty()) {
    const double side = mark_side(fm);
    const QRectF mark(box.left() + space(Space::XS), box.center().y() - side / 2, side, side);
    icon(look.icon, look.token).paint(&p, mark.toRect());
    x = mark.right() + metrics::tight;
  }
  p.setFont(f);
  p.setPen(ink);
  p.drawText(QPointF(x, baseline), text);
  p.restore();
}

NameChip::NameChip(const QString& text, const NameLook& look, const QFont& code, QWidget* parent) : QWidget(parent), text_(text), look_(look) {
  setFont(name_chip_font(code, parent->font()));
  setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
  setAccessibleName(text);
}

QSize NameChip::sizeHint() const {
  const QSizeF s = name_chip_size(text_, look_, font());
  return {static_cast<int>(std::ceil(s.width())), static_cast<int>(std::ceil(s.height()))};
}

QSize NameChip::minimumSizeHint() const {
  const QFontMetricsF fm(font());
  const QSize whole = sizeHint();
  return {std::min(whole.width(), static_cast<int>(std::ceil(around(look_, fm) + kLeast * fm.averageCharWidth()))), whole.height()};
}

QString NameChip::shown() const {
  const QFontMetricsF fm(font());
  return width() >= sizeHint().width() ? text_ : fm.elidedText(text_, Qt::ElideMiddle, width() - around(look_, fm));
}

void NameChip::set_about(const QString& about) {
  about_ = about;
  setToolTip(shown() == text_ ? about_ : about_.isEmpty() ? text_ : text_ + QLatin1Char('\n') + about_);
}

void NameChip::resizeEvent(QResizeEvent* event) {
  QWidget::resizeEvent(event);
  set_about(about_);
}

void NameChip::paintEvent(QPaintEvent*) {
  QPainter p(this);
  paint_name_chip(p, QRectF(rect()), shown(), look_, font());
}

}  // namespace geryon::ui
