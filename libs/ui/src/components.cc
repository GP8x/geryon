#include "geryon/ai/probe.hh"
#include "geryon/ui/components.hh"

#include <QSlider>
#include <QComboBox>
#include <QApplication>
#include <QAbstractSpinBox>
#include <QAction>
#include <QButtonGroup>
#include <QMenu>
#include <QStyleOptionButton>
#include <QEnterEvent>
#include <QResizeEvent>
#include <QGuiApplication>
#include <QKeyEvent>
#include <QScopeGuard>
#include <QScreen>
#include <QVBoxLayout>
#include <QFontMetrics>
#include <QGraphicsOpacityEffect>
#include <QGridLayout>
#include <QPointer>
#include <QHBoxLayout>
#include <QLabel>
#include <QLayout>
#include <QMainWindow>
#include <QPushButton>
#include <QStatusBar>
#include <QTimer>
#include <QToolButton>
#include <QPainter>
#include <QPainterPath>
#include <QVariantAnimation>

#include <algorithm>
#include <cmath>
#include <iterator>
#include <memory>

#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/design.hh"
#include "budget_tone.hh"
#include "icon_label.hh"
#include "card_frame.hh"
#include "theme/shadow.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

QColor token(std::string_view name, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w->palette().color(fallback);
}

/// The font of small text (chips, badges, key caps) for a widget's font: small, or small and
/// semibold (a label's size without its capitals).
QFont small_font(const QWidget* w, bool strong = false) {
  QFont f = role_font(strong ? TextRole::Label : TextRole::Small, w->font());
  f.setCapitalization(QFont::MixedCase);
  f.setLetterSpacing(QFont::PercentageSpacing, 100);
  return f;
}

}  // namespace

QFont role_font(TextRole role, const QFont& base) {
  QFont f = base;
  const TextStyle s = text_style(role);
  if (f.pointSizeF() > 0) {
    f.setPointSizeF(f.pointSizeF() * s.scale);  // lint:allow(raw-size): the type scale itself
  } else if (f.pixelSize() > 0) {
    f.setPixelSize(std::max(1, static_cast<int>(std::lround(f.pixelSize() * s.scale))));  // lint:allow(raw-size): the type scale itself
  }
  f.setWeight(s.weight >= 600 ? QFont::DemiBold : QFont::Normal);  // lint:allow(raw-size): the type scale's two weights
  if (s.caps) {
    f.setCapitalization(QFont::AllUppercase);
    f.setLetterSpacing(QFont::PercentageSpacing, 106);
  }
  return f;
}

void set_text_role(QWidget* w, TextRole role) { w->setFont(role_font(role, w->font())); }

std::string_view tone_token(Tone tone) {
  switch (tone) {
    case Tone::Neutral: return "ui.text";
    case Tone::Accent: return "ui.accent";
    case Tone::Ai: return "ui.ai";
    case Tone::Success: return "ui.success";
    case Tone::Warning: return "ui.warning";
    case Tone::Error: return "ui.error";
  }
  return "ui.text";
}

QString short_count(qint64 n) {
  const auto trimmed = [](double v, int decimals, const char* unit) {
    QString s = QString::number(v, 'f', decimals);
    while (s.contains(QLatin1Char('.')) && (s.endsWith(QLatin1Char('0')) || s.endsWith(QLatin1Char('.')))) s.chop(1);
    return s + QLatin1String(unit);
  };
  if (n < 1000) return QString::number(n);
  if (n < 99950) return trimmed(static_cast<double>(n) / 1e3, 1, "k");
  if (n < 999500) return QString::number((n + 500) / 1000) + QStringLiteral("k");
  return trimmed(static_cast<double>(n) / 1e6, 2, "M");
}

QString usage_line(qint64 tokens, qint64 budget, double cost, qint64 ms) {
  QStringList parts;
  if (budget > 0) {
    parts << QObject::tr("%1 of %2 tokens").arg(short_count(tokens), short_count(budget));
  } else {
    parts << (tokens == 1 ? QObject::tr("1 token") : QObject::tr("%1 tokens").arg(short_count(tokens)));
  }
  if (cost >= 0) parts << QString::fromStdString(ai::cost_text(cost));
  if (ms >= 0) {
    const qint64 s = ms / 1000;
    parts << (s >= 3600 ? QStringLiteral("%1:%2:%3").arg(s / 3600).arg(s / 60 % 60, 2, 10, QLatin1Char('0')).arg(s % 60, 2, 10, QLatin1Char('0'))
                        : QStringLiteral("%1:%2").arg(s / 60).arg(s % 60, 2, 10, QLatin1Char('0')));
  }
  return parts.join(QStringLiteral(" · "));
}

QColor blend(const QColor& over, const QColor& under, double alpha) {
  alpha = std::clamp(alpha, 0.0, 1.0);
  const auto mix = [alpha](int a, int b) { return static_cast<int>(std::lround(a * alpha + b * (1.0 - alpha))); };
  return QColor(mix(over.red(), under.red()), mix(over.green(), under.green()), mix(over.blue(), under.blue()));
}

void fill_token(QPainter& p, const QRectF& box, const QColor& color) {
  if (box.width() <= 0 || box.height() <= 0) return;
  const double radius = std::min(box.height() * 0.16, box.width() / 2);
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  p.setBrush(color);
  p.drawRoundedRect(box, radius, radius);
  p.restore();
}

void fill_current_line(QPainter& p, const QRectF& row, const QColor& band, const QColor& accent) {
  p.fillRect(row, band);
  p.fillRect(QRectF(row.left(), row.top(), 2, row.height()), accent);
}

// --- Switch ----------------------------------------------------------------------------------

Switch::Switch(QWidget* parent) : QAbstractButton(parent) {
  setCheckable(true);
  setFocusPolicy(Qt::StrongFocus);
  setCursor(Qt::PointingHandCursor);
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

QSize Switch::sizeHint() const {
  // The same wherever it stands: with the interface's font, not that of the row it's in.
  const int h = std::max(16, QFontMetrics(QApplication::font()).height());
  return {h * 11 / 6, h};
}

void Switch::enterEvent(QEnterEvent* event) {
  hover_ = true;
  update();
  QAbstractButton::enterEvent(event);
}

void Switch::leaveEvent(QEvent* event) {
  hover_ = false;
  update();
  QAbstractButton::leaveEvent(event);
}

void Switch::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  const QRectF track = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
  const double r = track.height() / 2;
  const bool on = isChecked();
  const bool down = isDown() && isEnabled();
  const bool lit = hover_ && isEnabled();
  if (!isEnabled()) p.setOpacity(0.45);
  p.setPen(on ? Qt::NoPen : QPen(token("ui.control_border", this, QPalette::Mid), 1));
  p.setBrush(look(on ? (down ? "ui.accent:press" : lit ? "ui.accent:hover" : "ui.accent") : (down ? "ui.text/26@ui.midlight" : lit ? "ui.text/12@ui.midlight" : "ui.midlight")));
  p.drawRoundedRect(track, r, r);
  // The knob, longer while it's pressed: it's about to go across.
  const double d = track.height() - 6;
  const double length = down ? d + 3 : d;
  const double x = on ? track.right() - 3 - length : track.left() + 3;
  p.setPen(Qt::NoPen);
  p.setBrush(look(on ? "ui.accent:ink" : lit || down ? "ui.text" : "ui.secondary_text"));
  p.drawRoundedRect(QRectF(x, track.top() + 3, length, d), d / 2, d / 2);
}

// --- Chip --------------------------------------------------------------------------------------

Chip::Chip(QString text, Tone tone, QWidget* parent) : QWidget(parent), text_(std::move(text)), tone_(tone) {
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

void Chip::set_text(const QString& text) {
  text_ = text;
  updateGeometry();
  update();
}

void Chip::set_tone(Tone tone) {
  tone_ = tone;
  update();
}

QFont chip_font(const QFont& base) {
  QFont f = role_font(TextRole::Small, base);
  f.setCapitalization(QFont::MixedCase);
  f.setLetterSpacing(QFont::PercentageSpacing, 100);
  return f;
}

QSize chip_size(const QString& text, const QFont& base) {
  const QFontMetrics fm(chip_font(base));
  return {fm.horizontalAdvance(text) + 2 * space(Space::S), fm.height() + 6};
}

namespace {

void draw_chip(QPainter& p, const QRectF& area, const QString& text, const QColor& fg, const QColor& bg, const QColor& border, const QFont& base) {
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  const QRectF box = area.adjusted(0.5, 0.5, -0.5, -0.5);
  const double r = box.height() / 2;
  p.setPen(QPen(border, 1));
  p.setBrush(bg);
  p.drawRoundedRect(box, r, r);
  p.setFont(chip_font(base));
  p.setPen(fg);
  p.drawText(area, Qt::AlignCenter, text);
  p.restore();
}

}  // namespace

void paint_chip(QPainter& p, const QRectF& area, const QString& text, Tone tone, const QFont& base, const QColor& surface) {
  const ThemeManager* t = ThemeManager::instance();
  const auto color = [t, &surface](std::string_view name) { return t != nullptr ? t->color(name) : surface; };
  if (tone == Tone::Neutral) return draw_chip(p, area, text, color("ui.text"), color("ui.raised"), color("ui.control_border"), base);
  const QColor fg = color(tone_token(tone));
  draw_chip(p, area, text, fg, blend(fg, surface, 0.14), blend(fg, surface, 0.40), base);
}

void paint_chip(QPainter& p, const QRectF& area, const QString& text, const QColor& tint, const QFont& base, const QColor& surface) {
  const ThemeManager* t = ThemeManager::instance();
  const QColor fg = t != nullptr ? t->color("ui.text") : QGuiApplication::palette().color(QPalette::Text);
  draw_chip(p, area, text, fg, blend(tint, surface, 0.22), blend(tint, surface, 0.60), base);
}

QSize Chip::sizeHint() const { return chip_size(text_, font()); }

void Chip::paintEvent(QPaintEvent*) {
  QPainter p(this);
  paint_chip(p, QRectF(rect()), text_, tone_, font(), token("ui.panel", this, QPalette::Base));
}

// --- Kind marks ------------------------------------------------------------------------------

QString kind_letter(Kind kind) {
  switch (kind) {
    case Kind::Function: return QStringLiteral("\u0192");  // ƒ
    case Kind::Thunk: return QStringLiteral("T");
    case Kind::Import: return QStringLiteral("I");
    case Kind::Label: return QStringLiteral("L");
    case Kind::Data: return QStringLiteral("D");
    case Kind::String: return QStringLiteral("\"");
    case Kind::Struct: return QStringLiteral("S");
    case Kind::Enum: return QStringLiteral("E");
    case Kind::Type: return QStringLiteral("\u03c4");  // τ
    case Kind::Parameter: return QStringLiteral("P");
    case Kind::Variable: return QStringLiteral("V");
    case Kind::Namespace: return QStringLiteral("N");
    case Kind::Command: return QStringLiteral("\u203a");  // ›
  }
  return {};
}

std::string_view kind_token(Kind kind) {
  switch (kind) {
    case Kind::Function: return "kind.function";
    case Kind::Thunk: return "kind.thunk";
    case Kind::Import: return "kind.import";
    case Kind::Label: return "kind.label";
    case Kind::Data: return "kind.data";
    case Kind::String: return "kind.string";
    case Kind::Struct: return "kind.struct";
    case Kind::Enum: return "kind.enum";
    case Kind::Type: return "kind.type";
    case Kind::Parameter: return "kind.parameter";
    case Kind::Variable: return "kind.variable";
    case Kind::Namespace: return "kind.namespace";
    case Kind::Command: return "kind.command";
  }
  return "kind.command";
}

void paint_kind_mark(QPainter& p, const QRectF& box, Kind kind, const QFont& font, const QColor& surface) {
  const ThemeManager* t = ThemeManager::instance();
  const QColor ink = t != nullptr ? t->color(kind_token(kind)) : surface.lightness() > 128 ? surface.darker(300) : surface.lighter(300);
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  p.setBrush(blend(ink, surface, 0.18));
  const double r = std::min<double>(current_radii().small, box.height() / 3);
  p.drawRoundedRect(box, r, r);
  QFont f = font;
  f.setPixelSize(std::max(8, static_cast<int>(std::lround(box.height() * 0.68))));  // lint:allow(raw-size): the letter fills its square
  f = role_font(TextRole::Strong, f);
  p.setFont(f);
  p.setPen(ink);
  p.drawText(box, Qt::AlignCenter, kind_letter(kind));
  p.restore();
}

KindMark::KindMark(Kind kind, QWidget* parent) : QWidget(parent), kind_(kind) {
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
  setToolTip(QString::fromLatin1(kind_token(kind).substr(5).data(), static_cast<qsizetype>(kind_token(kind).size() - 5)));
}

QSize KindMark::sizeHint() const {
  const int s = icon_px(IconSize::Row);
  return {s, s};
}

void KindMark::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const double s = std::min(width(), height());
  paint_kind_mark(p, QRectF((width() - s) / 2, (height() - s) / 2, s, s), kind_, font(), token("ui.panel", this, QPalette::Window));
}

// --- The motif -----------------------------------------------------------------------------

QSizeF motif_size(std::span<const MotifRow> rows, double height) {
  double wide = 0;
  for (const MotifRow& row : rows) {
    double x = row.indent;
    for (std::size_t i = 0; i < row.blocks.size(); ++i) x += row.blocks[i].width + (i + 1 < row.blocks.size() ? kMotifGap : 0);
    wide = std::max(wide, x);
  }
  const double tall = rows.empty() ? 0 : (static_cast<double>(rows.size() - 1) * kMotifPitch + 1);
  return {wide * height, tall * height};
}

void paint_motif(QPainter& p, QPointF origin, double height, std::span<const MotifRow> rows, const QColor& surface, double level) {
  const ThemeManager* t = ThemeManager::instance();
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  double y = origin.y();
  for (const MotifRow& row : rows) {
    double x = origin.x() + row.indent * height;
    for (const MotifBlock& b : row.blocks) {
      const QColor color = t != nullptr ? t->color(b.token) : surface.lightness() > 128 ? surface.darker(160) : surface.lighter(220);
      p.setBrush(blend(color, surface, level));
      p.drawRoundedRect(QRectF(x, y, b.width * height, height), height / 2, height / 2);
      x += (b.width + kMotifGap) * height;
    }
    y += kMotifPitch * height;
  }
  p.restore();
}

Blocks::Blocks(std::vector<MotifRow> rows, double height, QWidget* parent) : QWidget(parent), rows_(std::move(rows)), height_(height) {
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

QSize Blocks::sizeHint() const { return motif_size(rows_, height_).toSize() + QSize(1, 1); }

void Blocks::paintEvent(QPaintEvent*) {
  QPainter p(this);
  paint_motif(p, QPointF(0, 0), height_, rows_, token("ui.panel", this, QPalette::Window));
}

namespace {

/// The progress mark's blocks: the logo's three colors, short, long, shorter.
const std::array<MotifBlock, 3> kMarkBlocks{MotifBlock{1.6, "ui.motif_1"}, MotifBlock{2.6, "ui.motif_2"}, MotifBlock{1.0, "ui.motif_3"}};
constexpr double kMarkWidth = 1.6 + 2.6 + 1.0 + 2 * kMotifGap;  // in block heights
constexpr int kMarkTurnMs = 1200;                               // once along all three
constexpr double kMarkDim = 0.28;                               // a block not lit, over the surface

}  // namespace

ProgressMark::ProgressMark(QWidget* parent) : QWidget(parent), turn_(new QVariantAnimation(this)) {
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
  setAccessibleName(tr("Working"));
  turn_->setStartValue(0.0);
  turn_->setEndValue(3.0);
  turn_->setDuration(kMarkTurnMs);
  turn_->setLoopCount(-1);
  connect(turn_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) {
    phase_ = v.toDouble();
    update();
  });
}

QSize ProgressMark::sizeHint() const {
  const int row = icon_px(IconSize::Row);
  const double block = row * 0.375;  // 6 px in a 16 px row
  return {static_cast<int>(std::ceil(block * kMarkWidth)) + 1, row};
}

bool ProgressMark::moving() const { return turn_->state() == QAbstractAnimation::Running; }

std::array<double, 3> ProgressMark::levels() const {
  std::array<double, 3> out{1, 1, 1};
  if (!moving()) return out;
  for (std::size_t i = 0; i < out.size(); ++i) {
    // How far the lit point is from this block's middle, round the three.
    double d = std::fabs(phase_ - (static_cast<double>(i) + 0.5));
    d = std::min(d, 3.0 - d);
    out[i] = std::clamp(1.0 - d, 0.0, 1.0);
  }
  return out;
}

void ProgressMark::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const QColor surface = token("ui.panel", this, QPalette::Window);
  const double block = std::min(height() * 0.375, (width() - 1) / kMarkWidth);
  const std::array<double, 3> lit = levels();
  double x = (width() - block * kMarkWidth) / 2;
  const double y = (height() - block) / 2;
  for (std::size_t i = 0; i < kMarkBlocks.size(); ++i) {
    const MotifRow one{0, {kMarkBlocks[i]}};
    paint_motif(p, QPointF(x, y), block, std::span(&one, 1), surface, kMarkDim + (1 - kMarkDim) * lit[i]);
    x += (kMarkBlocks[i].width + kMotifGap) * block;
  }
}

void ProgressMark::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  if (current_motion() != MotionLevel::None) turn_->start();
}

void ProgressMark::hideEvent(QHideEvent* event) {
  QWidget::hideEvent(event);
  turn_->stop();
}

// --- Badge -------------------------------------------------------------------------------------

Badge::Badge(int count, Tone tone, QWidget* parent) : QWidget(parent), count_(count), tone_(tone) {
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

void Badge::set_count(int count) {
  count_ = count;
  updateGeometry();
  update();
}

QString Badge::label(int count) { return count > 99 ? QStringLiteral("99+") : QString::number(std::max(0, count)); }

QSize Badge::sizeHint() const {
  const QFontMetrics fm(small_font(this, true));
  const int h = fm.height() + 2;
  return {std::max(h, fm.horizontalAdvance(label(count_)) + 8), h};
}

void Badge::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  const QRectF box = QRectF(rect());
  p.setPen(Qt::NoPen);
  p.setBrush(token(tone_token(tone_), this, QPalette::Highlight));
  p.drawRoundedRect(box, box.height() / 2, box.height() / 2);
  p.setFont(small_font(this, true));
  p.setPen(tone_ == Tone::Accent ? token("ui.accent_text", this, QPalette::HighlightedText) : token("ui.window", this, QPalette::Window));
  p.drawText(rect(), Qt::AlignCenter, label(count_));
}

// --- FlatTab -----------------------------------------------------------------------------------

namespace {
constexpr int kFlatTabPad = 9;    ///< either side of a flat tab's content
constexpr int kFlatTabTight = 5;  ///< and where its row is short
constexpr int kFlatTabGap = 5;    ///< between its icon, its name and its count
constexpr int kFlatTabIcon = 14;
/// What a flat tab draws, its count with each: set by its row, the same for all its tabs.
enum class FlatForm { Whole, Name, Icon };
constexpr const char* kFlatForm = "form";
constexpr const char* kFlatGlyph = "glyph";  ///< it has an icon
}  // namespace

BudgetBar::BudgetBar(QWidget* parent) : QWidget(parent) {
  setFixedHeight(metrics::bar_margin);
  setMinimumWidth(space(Space::XL) * 3);
}

void BudgetBar::set(double fraction) {
  fraction_ = fraction;
  update();
}

void BudgetBar::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  const QRectF r(rect());
  const double radius = r.height() / 2;
  p.setBrush(token("ui.border", this, QPalette::Mid));
  p.drawRoundedRect(r, radius, radius);
  if (fraction_ > 0) {
    p.setBrush(token(budget_token(fraction_), this, QPalette::Highlight));
    p.drawRoundedRect(QRectF(r.left(), r.top(), std::max(r.height(), r.width() * std::min(fraction_, 1.0)), r.height()), radius, radius);
  }
}

FlatTab::FlatTab(const QString& text, std::string_view icon_name, QWidget* parent) : QAbstractButton(parent), icon_name_(icon_name) {
  setText(text);
  setCheckable(true);
  setFocusPolicy(Qt::TabFocus);
  setAttribute(Qt::WA_Hover);
  setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
  setProperty(kFlatGlyph, !icon_name_.empty());
}

void FlatTab::set_count(int count, Tone tone) {
  count = std::max(0, count);
  if (count == count_ && tone == tone_) return;
  count_ = count;
  tone_ = tone;
  setAccessibleName(count_ > 0 ? QStringLiteral("%1, %2").arg(text()).arg(count_) : QString());
  updateGeometry();
  update();
}

QSize FlatTab::badge_size() const {
  if (count_ <= 0) return {};
  const QFontMetrics fm(small_font(this, true));
  const int h = fm.height() + 2;
  return {std::max(h, fm.horizontalAdvance(Badge::label(count_)) + 8), h};
}

QSize FlatTab::minimumSizeHint() const {
  // Its icon, or the start of its name, and its count.
  int w = 2 * kFlatTabTight + (icon_name_.empty() ? std::min(4 * fontMetrics().averageCharWidth(), fontMetrics().horizontalAdvance(text())) : kFlatTabIcon);
  if (count_ > 0) w += kFlatTabGap + badge_size().width();
  return {w, control_height(font())};
}

QSize FlatTab::sizeHint() const {
  int w = 2 * kFlatTabPad + fontMetrics().horizontalAdvance(text());
  if (!icon_name_.empty()) w += kFlatTabIcon + kFlatTabGap;
  if (count_ > 0) w += kFlatTabGap + badge_size().width();
  return {w, control_height(font())};
}

void FlatTab::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  const bool on = isChecked();
  const QRectF box = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
  const double radius = std::min(6.0, box.height() / 4);
  const bool hot = underMouse() && isEnabled();
  if (on || hot || isDown()) {
    p.setPen(Qt::NoPen);
    p.setBrush(look(on ? (hot ? "ui.text/9@ui.tab_active" : "ui.tab_active") : isDown() ? "press" : "hover"));
    p.drawRoundedRect(box, radius, radius);
  }
  const std::string_view ink = !isEnabled() ? "ui.disabled_text" : on ? "ui.bright_text" : hot ? "ui.text" : "ui.secondary_text";
  const auto form = static_cast<FlatForm>(property(kFlatForm).toInt());
  const bool glyph = !icon_name_.empty() && form != FlatForm::Name;
  const int beside = (glyph ? kFlatTabIcon + kFlatTabGap : 0) + (count_ > 0 ? kFlatTabGap + badge_size().width() : 0);
  const QString name = glyph && form == FlatForm::Icon ? QString() : fontMetrics().elidedText(text(), Qt::ElideRight, width() - 2 * kFlatTabTight - beside);
  const int text_width = fontMetrics().horizontalAdvance(name);
  // In the middle of the room it has.
  int x = (width() - beside - text_width + (name.isEmpty() ? kFlatTabGap : 0)) / 2;
  if (glyph) {
    geryon::ui::icon(icon_name_, ink).paint(&p, QRect(x, (height() - kFlatTabIcon) / 2, kFlatTabIcon, kFlatTabIcon));
    x += kFlatTabIcon + kFlatTabGap;
  }
  p.setPen(token(ink, this, QPalette::WindowText));
  p.setFont(font());
  p.drawText(QRect(x, 0, text_width, height()), Qt::AlignLeft | Qt::AlignVCenter, name);
  if (!name.isEmpty()) x += text_width + kFlatTabGap;
  if (count_ > 0) {
    const QSize b = badge_size();
    const QRectF pill(x, (height() - b.height()) / 2.0, b.width(), b.height());
    p.setPen(Qt::NoPen);
    p.setBrush(token(tone_token(tone_), this, QPalette::Highlight));
    p.drawRoundedRect(pill, pill.height() / 2, pill.height() / 2);
    p.setFont(small_font(this, true));
    p.setPen(tone_ == Tone::Accent ? token("ui.accent_text", this, QPalette::HighlightedText) : token("ui.window", this, QPalette::Window));
    p.drawText(pill, Qt::AlignCenter, Badge::label(count_));
  }
}

ChipButton::ChipButton(const QString& text, std::string_view icon_name, QWidget* parent) : QAbstractButton(parent), icon_(icon_name) {
  setText(text);
  setCheckable(true);
  setFocusPolicy(Qt::TabFocus);
  setAttribute(Qt::WA_Hover);
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

namespace {
constexpr int kChipMark = 12;  ///< a chip's icon
constexpr int kChipMarkGap = 4;
}  // namespace

void ChipButton::set_menu(QMenu* menu) {
  menu_ = menu;
  setCheckable(false);
  connect(this, &QAbstractButton::clicked, this, [this] {
    if (menu_ != nullptr) menu_->exec(mapToGlobal(QPoint(0, height())));
  });
  updateGeometry();
}

QSize ChipButton::sizeHint() const {
  const QFontMetrics fm(font());
  const int mark = icon_.empty() ? 0 : kChipMark + kChipMarkGap;
  const int chevron = menu_ == nullptr ? 0 : kChipMarkGap + kChipMark;
  return {fm.horizontalAdvance(text()) + mark + chevron + 2 * 9 + 2, fm.height() + 8};
}

void ChipButton::paintEvent(QPaintEvent*) {
  // A pill: outlined, in the accent's tint while on.
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  const QRectF box = QRectF(rect()).adjusted(1.5, 1.5, -1.5, -1.5);
  const bool on = isChecked() || (menu_ != nullptr && property("on").toBool());
  const bool down = isDown() && isEnabled();
  const bool hot = underMouse() && isEnabled();
  std::string_view ink;
  if (on) {
    p.setPen(QPen(look(isEnabled() ? "ui.accent/55@ui.panel" : "ui.accent/30@ui.panel"), 1));
    p.setBrush(look(!isEnabled() ? "ui.accent/7@ui.panel" : down ? "ui.accent/34@ui.panel" : hot ? "ui.accent/25@ui.panel" : "ui.accent/15@ui.panel"));
    ink = isEnabled() ? "ui.accent:on@ui.panel" : "ui.disabled_text";
  } else {
    p.setPen(QPen(token("ui.control_border", this, QPalette::Mid), 1));
    p.setBrush(down ? QBrush(look("press")) : hot ? QBrush(look("hover")) : QBrush(Qt::NoBrush));
    ink = !isEnabled() ? "ui.disabled_text" : hot || down ? "ui.text" : "ui.secondary_text";
  }
  p.drawRoundedRect(box, box.height() / 2, box.height() / 2);
  const QFontMetrics fm(font());
  const int mark = icon_.empty() ? 0 : kChipMark + kChipMarkGap;
  const int chevron = menu_ == nullptr ? 0 : kChipMarkGap + kChipMark;
  int x = static_cast<int>(box.center().x()) - (fm.horizontalAdvance(text()) + mark + chevron) / 2;
  if (!icon_.empty()) {
    geryon::ui::icon(icon_, ink).paint(&p, QRect(x, static_cast<int>(box.center().y()) - kChipMark / 2, kChipMark, kChipMark));
    x += mark;
  }
  p.setPen(look(ink));
  p.drawText(QRect(x, 0, width() - x, height()), Qt::AlignVCenter | Qt::AlignLeft, text());
  if (menu_ != nullptr) {
    x += fm.horizontalAdvance(text()) + kChipMarkGap;
    geryon::ui::icon("chevron-down", ink).paint(&p, QRect(x, static_cast<int>(box.center().y()) - kChipMark / 2, kChipMark, kChipMark));
  }
}

namespace {

/// Flat tabs in a row, all drawn alike in the room there is: icons and names, their padding giving
/// way first; then names alone; then icons with their counts, the names in the tooltips.
class FlatTabRow final : public QWidget {
 public:
  explicit FlatTabRow(QWidget* parent) : QWidget(parent) { setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed); }
  void add(FlatTab* tab) { tabs_.push_back(tab); }
  [[nodiscard]] QSize sizeHint() const override { return sum(&FlatTab::sizeHint); }
  [[nodiscard]] QSize minimumSizeHint() const override { return sum(&FlatTab::minimumSizeHint); }

 protected:
  bool event(QEvent* event) override {
    if (event->type() == QEvent::LayoutRequest) {  // a count came or went, a tab was hidden
      updateGeometry();
      place();
    }
    return QWidget::event(event);
  }
  void resizeEvent(QResizeEvent* event) override {
    QWidget::resizeEvent(event);
    place();
  }

 private:
  [[nodiscard]] std::vector<FlatTab*> shown() const {
    std::vector<FlatTab*> out;
    std::ranges::copy_if(tabs_, std::back_inserter(out), [](const FlatTab* t) { return !t->isHidden(); });
    return out;
  }
  template <typename Hint>
  [[nodiscard]] QSize sum(Hint hint) const {
    QSize all;
    for (const FlatTab* t : shown()) {
      const QSize s = (t->*hint)();
      all = {(all.isEmpty() ? 0 : all.width() + metrics::tight) + s.width(), std::max(all.height(), s.height())};
    }
    return all.isValid() ? all : QSize(0, 0);
  }
  /// The least width a tab has in a form.
  static int least(const FlatTab& tab, FlatForm form) {
    const int whole = tab.sizeHint().width() - 2 * (kFlatTabPad - kFlatTabTight);
    if (form == FlatForm::Whole) return whole;
    if (form == FlatForm::Name) return whole - (tab.property(kFlatGlyph).toBool() ? kFlatTabIcon + kFlatTabGap : 0);
    return tab.minimumSizeHint().width();
  }
  void place() {
    const std::vector<FlatTab*> tabs = shown();
    if (tabs.empty()) return;
    const int n = static_cast<int>(tabs.size());
    const auto spare = [&](FlatForm form) {
      int left = width() - metrics::tight * (n - 1);
      for (const FlatTab* t : tabs) left -= least(*t, form);
      return left;
    };
    const FlatForm form = spare(FlatForm::Whole) >= 0 ? FlatForm::Whole : spare(FlatForm::Name) >= 0 ? FlatForm::Name : FlatForm::Icon;
    const int more = std::max(0, spare(form)) / n;
    int x = 0;
    for (FlatTab* t : tabs) {
      const bool named = form != FlatForm::Icon || !t->property(kFlatGlyph).toBool();
      const int most = named ? t->sizeHint().width() : least(*t, form) + 2 * (kFlatTabPad - kFlatTabTight);
      const int w = std::min(least(*t, form) + more, most);
      t->setProperty(kFlatForm, static_cast<int>(form));
      if (!named || t->toolTip() == t->text()) t->setToolTip(named ? QString() : t->text());
      t->setGeometry(QStyle::visualRect(layoutDirection(), rect(), QRect(x, 0, w, height())));
      t->update();
      x += w + metrics::tight;
    }
  }

  std::vector<FlatTab*> tabs_;
};

}  // namespace

QWidget* flat_tabs(const std::vector<std::pair<std::string_view, QString>>& tabs, QWidget* parent, QButtonGroup*& group) {
  auto* frame = new FlatTabRow(parent);
  group = new QButtonGroup(frame);
  group->setExclusive(true);
  int id = 0;
  for (const auto& [icon_name, label] : tabs) {
    auto* tab = new FlatTab(label, icon_name, frame);
    group->addButton(tab, id++);
    frame->add(tab);
  }
  if (QAbstractButton* first = group->button(0)) first->setChecked(true);
  return frame;
}

// --- KeyCaps -----------------------------------------------------------------------------------

KeyCaps::KeyCaps(const QKeySequence& keys, QWidget* parent) : QWidget(parent), caps_(caps(keys)) {
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

void KeyCaps::set_keys(const QKeySequence& keys) {
  caps_ = caps(keys);
  updateGeometry();
  update();
}

QStringList KeyCaps::caps(const QKeySequence& keys) {
  QStringList out;
  for (int i = 0; i < keys.count(); ++i) {
    if (i > 0) out << QString();
    const QString text = QKeySequence(keys[i]).toString(QKeySequence::NativeText);
    // "Ctrl+Shift++" names the plus key last: split on the separators, not on that.
    QStringList parts = text.split(QLatin1Char('+'));
    QStringList joined;
    for (int k = 0; k < parts.size(); ++k) {
      if (parts[k].isEmpty() && k + 1 < parts.size() && parts[k + 1].isEmpty()) {
        joined << QStringLiteral("+");
        ++k;
      } else if (!parts[k].isEmpty()) {
        joined << parts[k];
      }
    }
    out << joined;
  }
  return out;
}

QSize KeyCaps::sizeHint() const {
  const QSizeF size = key_caps_size(caps_, small_font(this));
  return {static_cast<int>(std::ceil(size.width())), static_cast<int>(size.height())};
}

void KeyCaps::paintEvent(QPaintEvent*) {
  QPainter p(this);
  paint_key_caps(p, QPointF(0.5, 0.5), height() - 1.0, caps_, small_font(this), token("ui.raised", this, QPalette::Button),
                 token("ui.control_border", this, QPalette::Mid), token("ui.status_text", this, QPalette::Text));
}

QSizeF key_caps_size(const QStringList& caps, const QFont& font) {
  const QFontMetrics fm(font);
  double w = 0;
  for (const QString& c : caps) w += c.isEmpty() ? space(Space::XS) : std::max(fm.height() + 2, fm.horizontalAdvance(c) + 10) + 3;
  return {std::max(0.0, w - 3), static_cast<double>(fm.height() + 6)};
}

void paint_key_caps(QPainter& p, QPointF origin, double height, const QStringList& caps, const QFont& font, const QColor& face, const QColor& edge,
                    const QColor& ink) {
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setFont(font);
  const QFontMetrics fm(font);
  const double small = current_radii().small;
  double x = origin.x();
  for (const QString& c : caps) {
    if (c.isEmpty()) {
      x += space(Space::XS);
      continue;
    }
    const double w = std::max(fm.height() + 2, fm.horizontalAdvance(c) + 10);
    const QRectF cap(x, origin.y(), w, height);
    p.setPen(Qt::NoPen);
    p.setBrush(edge);  // the cap's deeper bottom edge
    p.drawRoundedRect(cap, small, small);
    p.setBrush(face);
    p.drawRoundedRect(cap.adjusted(1, 1, -1, -2), small - 1, small - 1);
    p.setPen(ink);
    p.drawText(cap.adjusted(0, 0, 0, -1), Qt::AlignCenter, c);
    x += w + 3;
  }
  p.restore();
}

// --- Skeletons ---------------------------------------------------------------------------------

void paint_skeleton(QPainter& p, QPointF origin, double char_width, double line_height, double letters, std::span<const SkeletonLine> lines,
                    const QColor& surface, double band, double width) {
  const ThemeManager* t = ThemeManager::instance();
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  const double tall = std::round(letters * 0.5);
  double y = origin.y() + (line_height - tall) / 2;
  for (const SkeletonLine& line : lines) {
    double x = origin.x() + line.indent * char_width;
    for (const SkeletonBlock& b : line.blocks) {
      const QRectF block(x, y, b.chars * char_width, tall);
      const QColor color = t != nullptr ? t->color(b.token) : surface.lightness() > 128 ? surface.darker(160) : surface.lighter(220);
      // Dim, and lit up to twice as bright as the band passes.
      double level = 0.28;
      if (band >= 0 && width > 0) {
        const double off = std::abs((block.center().x() - origin.x()) / width - band);
        level += 0.30 * std::clamp(1.0 - off / 0.22, 0.0, 1.0);
      }
      p.setBrush(blend(color, surface, level));
      p.drawRoundedRect(block, tall / 2, tall / 2);
      x += (b.chars + 1) * char_width;
    }
    y += line_height;
  }
  p.restore();
}

Shimmer::Shimmer(QWidget* target) : QObject(target), target_(target), run_(new QVariantAnimation(this)) {
  run_->setStartValue(-0.25);
  run_->setEndValue(1.25);
  run_->setDuration(1600);
  run_->setLoopCount(-1);
  connect(run_, &QVariantAnimation::valueChanged, target_, [this] { target_->update(); });
}

void Shimmer::start() {
  if (current_motion() == MotionLevel::None) return;
  if (run_->state() != QAbstractAnimation::Running) run_->start();
}

void Shimmer::stop() { run_->stop(); }

double Shimmer::band() const { return run_->state() == QAbstractAnimation::Running ? run_->currentValue().toDouble() : -1; }

// --- Action buttons and empty states --------------------------------------------------------

ActionButton::ActionButton(QAction* action, bool primary, QWidget* parent)
    : QPushButton(parent), action_(action), caps_(action != nullptr ? KeyCaps::caps(action->shortcut()) : QStringList()) {
  setAutoDefault(false);
  setProperty("primary", primary);
  setCursor(Qt::PointingHandCursor);
  if (action_ == nullptr) return;
  QString words = action_->text();
  words.remove(QLatin1Char('&'));
  setText(words);
  setToolTip(action_->toolTip() != words ? action_->toolTip() : QString());
  setEnabled(action_->isEnabled());
  connect(action_, &QAction::changed, this, [this] {
    if (action_ == nullptr) return;
    setEnabled(action_->isEnabled());
    caps_ = KeyCaps::caps(action_->shortcut());
    updateGeometry();
    update();
  });
  connect(this, &QPushButton::clicked, this, [this] {
    if (action_ != nullptr) action_->trigger();
  });
}

QSize ActionButton::sizeHint() const {
  QSize size = QPushButton::sizeHint();
  if (!caps_.isEmpty()) size.rwidth() += static_cast<int>(std::ceil(key_caps_size(caps_, small_font(this)).width())) + space(Space::S);
  return size;
}

void ActionButton::paintEvent(QPaintEvent*) {
  // The style's button with no words; the words and the caps after them, centered together.
  QPainter p(this);
  QStyleOptionButton opt;
  initStyleOption(&opt);
  const QString words = opt.text;
  opt.text.clear();
  style()->drawControl(QStyle::CE_PushButton, &opt, &p, this);
  const QFontMetrics fm(font());
  const QFont small = small_font(this);
  const QSizeF caps = caps_.isEmpty() ? QSizeF() : key_caps_size(caps_, small);
  const double gap = caps_.isEmpty() ? 0 : space(Space::S);
  const double total = fm.horizontalAdvance(words) + gap + caps.width();
  double x = (width() - total) / 2;
  const QColor ink = button_ink(this);
  p.setFont(font());
  p.setPen(ink);
  p.drawText(QRectF(x, 0, fm.horizontalAdvance(words) + 1, height()), Qt::AlignVCenter | Qt::AlignLeft, words);
  if (caps_.isEmpty()) return;
  x += fm.horizontalAdvance(words) + gap;
  const CapColors c = cap_colors(this);
  paint_key_caps(p, QPointF(x, (height() - caps.height()) / 2), caps.height() - 1, caps_, small, c.face, c.edge, c.ink);
}

ProgressButton::ProgressButton(const QString& text, QWidget* parent) : QPushButton(text, parent), after_(new QTimer(this)), sweep_(new QVariantAnimation(this)) {
  after_->setSingleShot(true);
  after_->setInterval(300);
  connect(after_, &QTimer::timeout, this, [this] {
    shown_ = done_.has_value();
    if (shown_ && *done_ < 0 && current_motion() != MotionLevel::None) sweep_->start();
    update();
  });
  sweep_->setStartValue(0.0);
  sweep_->setEndValue(1.0);
  sweep_->setDuration(1200);
  sweep_->setLoopCount(-1);
  connect(sweep_, &QVariantAnimation::valueChanged, this, [this] { update(); });
}

void ProgressButton::set_progress(std::optional<double> done) {
  const bool was = done_.has_value();
  done_ = done;
  if (!done) {
    after_->stop();
    sweep_->stop();
    shown_ = false;
  } else if (!was) {
    after_->start();
  } else if (shown_) {
    if (*done < 0 && current_motion() != MotionLevel::None && sweep_->state() != QAbstractAnimation::Running) sweep_->start();
    if (*done >= 0) sweep_->stop();
  }
  update();
}

void ProgressButton::paintEvent(QPaintEvent* event) {
  QPushButton::paintEvent(event);
  if (!showing_progress()) return;
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  // Inside the border, along the foot.
  const double r = current_radii().small;
  const QRectF track = QRectF(rect()).adjusted(r, height() - 3.0, -r, -1.0);
  QColor accent = token("ui.accent", this, QPalette::Highlight);
  QColor faint = accent;
  faint.setAlphaF(0.25);
  p.setPen(Qt::NoPen);
  p.setBrush(faint);
  p.drawRoundedRect(track, 1, 1);
  QRectF lit = track;
  if (*done_ >= 0) {
    lit.setWidth(track.width() * std::clamp(*done_, 0.0, 1.0));
  } else if (sweep_->state() == QAbstractAnimation::Running) {
    // A third of the track, to and fro.
    const double t = sweep_->currentValue().toDouble();
    const double along = t < 0.5 ? t * 2 : (1 - t) * 2;
    lit.setWidth(track.width() / 3);
    lit.moveLeft(track.left() + along * (track.width() - lit.width()));
  } else {
    lit = QRectF();  // still: the faint track says it's under way
  }
  p.setBrush(accent);
  if (!lit.isEmpty()) p.drawRoundedRect(lit, 1, 1);
}

namespace {

/// The empty state's picture rows, by kind, in block heights.
std::vector<MotifRow> picture_rows(EmptyPicture picture) {
  switch (picture) {
    case EmptyPicture::Code:
      return {{0, {{1.6, "ui.motif_1"}, {3.2}}},
              {1.1, {{0.8}, {2.4, "ui.motif_2"}, {1.6}}},
              {2.2, {{0.8}, {1.6, "ui.motif_3"}}},
              {1.1, {{1.6}, {2.4}}},
              {0, {{0.8}}}};
    case EmptyPicture::Table:
      return {{0, {{1.6, "ui.motif_1"}, {4.0}}}, {0, {{1.6}, {3.2}}}, {0, {{1.6}, {4.4}}}, {0, {{1.6}, {2.6}}}};
    case EmptyPicture::Tree:
      return {{0, {{2.4, "ui.motif_1"}}}, {1.6, {{1.6}, {2.4}}}, {1.6, {{2.4}, {1.6}}}, {1.6, {{1.6}, {1.6}}}};
    case EmptyPicture::Search:
      return {{0, {{2.4}, {1.6}, {3.2}}}, {0, {{1.6}, {2.4}, {1.6}}}, {0, {{3.2}, {1.6}, {1.6}}}};
    case EmptyPicture::Listing:
      return {{0, {{5.6}}}, {0, {{4.4}, {1.6}}}, {0, {{2.4}, {1.6, "ui.motif_2"}, {2.4}}}, {0, {{5.2}, {0.8}}}};
  }
  return {};
}

}  // namespace

/// The blocks, and for a tree its stem, for a search a lens over them.
class EmptyState::Picture : public QWidget {
 public:
  explicit Picture(QWidget* parent) : QWidget(parent) { setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed); }
  void set(EmptyPicture kind) {
    kind_ = kind;
    rows_ = picture_rows(kind);
    updateGeometry();
    update();
  }
  [[nodiscard]] QSize sizeHint() const override {
    const QSizeF size = motif_size(rows_, kBlock);
    return QSize(static_cast<int>(std::ceil(size.width())) + 2, static_cast<int>(std::ceil(size.height())) + 2);
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    const QColor surface = token("ui.panel", this, QPalette::Window);
    paint_motif(p, QPointF(1, 1), kBlock, rows_, surface);
    p.setRenderHint(QPainter::Antialiasing);
    const QColor accent = token("ui.accent", this, QPalette::Highlight);
    if (kind_ == EmptyPicture::Tree) {
      // A stem down from the top block to the rows under it.
      const QColor stem = blend(token("ui.motif_plain", this, QPalette::Mid), surface, 1.0);
      p.fillRect(QRectF(1 + kBlock * 0.6, 1 + kBlock * 1.4, 1.5, kBlock * (kMotifPitch * 3 - 0.4)), stem);
    }
    if (kind_ == EmptyPicture::Search) {
      // A lens over the lines.
      const double r = kBlock * 1.9;
      const QPointF center(width() * 0.62, height() * 0.46);
      p.setPen(QPen(accent, kBlock * 0.45, Qt::SolidLine, Qt::RoundCap));
      p.setBrush(Qt::NoBrush);
      p.drawEllipse(center, r, r);
      const QPointF from = center + QPointF(r * 0.72, r * 0.72);
      p.drawLine(from, from + QPointF(r * 0.6, r * 0.6));
    }
  }

 private:
  static constexpr double kBlock = 7;
  EmptyPicture kind_ = EmptyPicture::Code;
  std::vector<MotifRow> rows_;
};

EmptyState::EmptyState(QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("EmptyState"));
  auto* column = new QVBoxLayout(this);
  column->setSizeConstraint(QLayout::SetNoConstraint);  // a pane may be smaller than all of it
  column->setContentsMargins(space(Space::L), space(Space::L), space(Space::L), space(Space::L));
  column->setSpacing(space(Space::S));
  column->addStretch(1);
  picture_ = new Picture(this);
  column->addWidget(picture_, 0, Qt::AlignHCenter);
  mark_ = new ProgressMark(this);
  column->addWidget(mark_, 0, Qt::AlignHCenter);
  column->addSpacing(space(Space::S));
  title_ = new QLabel(this);
  title_->setObjectName(QStringLiteral("EmptyTitle"));
  title_->setFont(role_font(TextRole::Heading, font()));
  title_->setAlignment(Qt::AlignHCenter);
  title_->setWordWrap(true);
  column->addWidget(title_, 0, Qt::AlignHCenter);
  text_ = new QLabel(this);
  text_->setObjectName(QStringLiteral("EmptyText"));
  text_->setAlignment(Qt::AlignHCenter);
  text_->setWordWrap(true);
  text_->setTextFormat(Qt::PlainText);
  column->addWidget(text_, 0, Qt::AlignHCenter);
  actions_ = new QWidget(this);
  auto* row = new QHBoxLayout(actions_);
  row->setContentsMargins(0, space(Space::S), 0, 0);
  row->setSpacing(space(Space::S));
  column->addWidget(actions_, 0, Qt::AlignHCenter);
  column->addStretch(2);
  set_empty(EmptyPicture::Code, QString());
}

void EmptyState::set_empty(EmptyPicture picture, const QString& title, const QString& text, const QList<QAction*>& actions, bool primary) {
  // The same again (a view saying it at each move of the cursor): nothing to lay out anew.
  if (shown_ && !working_ && picture == picture_kind_ && title == title_->text() && text == text_->text() && actions == shown_actions_ &&
      primary == shown_primary_ && buttons().size() == actions.size() - actions.count(nullptr)) {
    return;
  }
  shown_ = true;
  shown_actions_ = actions;
  shown_primary_ = primary;
  working_ = false;
  picture_kind_ = picture;
  picture_->set(picture);
  title_->setText(title);
  text_->setText(text);
  for (ActionButton* b : buttons()) delete b;
  auto* row = static_cast<QHBoxLayout*>(actions_->layout());
  bool first = true;
  for (QAction* a : actions) {
    if (a == nullptr) continue;
    row->addWidget(new ActionButton(a, primary && first, actions_));
    first = false;
  }
  actions_->setVisible(!buttons().isEmpty());
  fit();
}

void EmptyState::set_working(const QString& title, const QString& text) {
  set_empty(picture_kind_, title, text);
  working_ = true;
  fit();
}

void EmptyState::resizeEvent(QResizeEvent* event) {
  fit();
  QWidget::resizeEvent(event);
}

QSize EmptyState::sizeHint() const {
  const QFontMetrics fm(font());
  return {fm.averageCharWidth() * 30, fm.height() * 8};
}

void EmptyState::fit() {
  if (fitting_) {
    refit_ = true;
    return;
  }
  fitting_ = true;
  const auto done = qScopeGuard([this] { fitting_ = false; });
  // Showing the picture can lay the pane out and size this anew: then fit again, at that size.
  for (int i = 0; i < 4; ++i) {
    refit_ = false;
    fit_once();
    if (!refit_) break;
  }
}

void EmptyState::fit_once() {
  const QMargins m = layout()->contentsMargins();
  // About fifty characters a line, or the room there is.
  const int line = std::max(0, std::min(width() - m.left() - m.right(), QFontMetrics(font()).averageCharWidth() * 52));
  // As tall as the words wrap at that width (a box layout would ask for the height at its own,
  // wider width), measured from the words: a label's own measure never goes below its height.
  for (QLabel* l : {title_, text_}) {
    const QMargins lm = l->contentsMargins();
    const auto tall = [l](int wide) { return l->fontMetrics().boundingRect(QRect(0, 0, std::max(1, wide), 1 << 20), int(l->alignment()) | Qt::TextWordWrap, l->text()).height(); };
    int wide = line - lm.left() - lm.right();
    const int words = tall(wide);
    // Its lines about as long as each other: as narrow as the same number of them allows.
    if (words > l->fontMetrics().height()) {
      int least = wide / 2;
      while (least < wide) {
        const int half = (least + wide) / 2;
        if (tall(half) > words) {
          least = half + 1;
        } else {
          wide = half;
        }
      }
    }
    l->setFixedWidth(wide + lm.left() + lm.right());
    l->setFixedHeight(l->text().isEmpty() ? 0 : words + lm.top() + lm.bottom());
  }
  QWidget* figure = working_ ? static_cast<QWidget*>(mark_) : picture_;
  (working_ ? static_cast<QWidget*>(picture_) : mark_)->hide();
  // What the layout needs, the words wrapped to their width, against the room there is.
  const auto fits = [this] {
    layout()->invalidate();
    const int need = layout()->hasHeightForWidth() ? layout()->totalHeightForWidth(width()) : layout()->totalSizeHint().height();
    return need <= height();
  };
  figure->show();
  title_->show();
  text_->setVisible(!text_->text().isEmpty());
  if (fits()) return;
  figure->hide();
  if (fits()) return;
  text_->hide();
  // What can be done is worth more than what it's called.
  title_->setVisible(fits() || actions_->isHidden());
}

namespace {

/// A notice's mark, its words and its buttons in a row. Where the words would have too little of
/// it, the buttons go under them, at the right, on as many rows as they need.
class NoticeLayout final : public QLayout {
 public:
  explicit NoticeLayout(QWidget* parent) : QLayout(parent) {}
  ~NoticeLayout() override {
    while (QLayoutItem* item = NoticeLayout::takeAt(0)) delete item;
  }
  void set_words(QLayout* words) {
    addChildLayout(words);
    addItem(words);
  }
  void addItem(QLayoutItem* item) override { items_.push_back(item); }
  [[nodiscard]] int count() const override { return static_cast<int>(items_.size()); }
  [[nodiscard]] QLayoutItem* itemAt(int i) const override { return i >= 0 && i < count() ? items_[static_cast<std::size_t>(i)] : nullptr; }
  QLayoutItem* takeAt(int i) override {
    QLayoutItem* item = itemAt(i);
    if (item != nullptr) items_.erase(items_.begin() + i);
    return item;
  }
  [[nodiscard]] Qt::Orientations expandingDirections() const override { return Qt::Horizontal; }
  [[nodiscard]] bool hasHeightForWidth() const override { return true; }
  [[nodiscard]] int heightForWidth(int width) const override { return arrange(QRect(0, 0, width, 0), false); }
  [[nodiscard]] QSize minimumSize() const override {
    int w = 0;
    for (std::size_t i = kButtons; i < items_.size(); ++i) w = std::max(w, items_[i]->sizeHint().width());
    const QMargins m = contentsMargins();
    return {w + m.left() + m.right(), items_[kMark]->sizeHint().height() + m.top() + m.bottom()};
  }
  [[nodiscard]] QSize sizeHint() const override {
    const QMargins m = contentsMargins();
    const int w = m.left() + items_[kMark]->sizeHint().width() + spacing() + items_[kWords]->sizeHint().width() + buttons_width() + m.right();
    return {w, heightForWidth(w)};
  }
  void setGeometry(const QRect& r) override {
    QLayout::setGeometry(r);
    arrange(r, true);
  }

 private:
  static constexpr std::size_t kMark = 0, kWords = 1, kButtons = 2;

  /// Each with the gap before it.
  [[nodiscard]] int buttons_width() const {
    int w = 0;
    for (std::size_t i = kButtons; i < items_.size(); ++i) w += spacing() + items_[i]->sizeHint().width();
    return w;
  }
  int arrange(const QRect& r, bool place) const {
    const QRect in = r.marginsRemoved(contentsMargins());
    const QSize mark = items_[kMark]->sizeHint();
    const int left = in.left() + mark.width() + spacing();
    const int whole = in.right() + 1 - left;
    const int least = parentWidget()->fontMetrics().averageCharWidth() * 32;  // of words beside the buttons
    const bool beside = whole - buttons_width() >= std::min(least, items_[kWords]->sizeHint().width());
    const int words_w = std::max(1, beside ? whole - buttons_width() : whole);
    const int words_h = items_[kWords]->hasHeightForWidth() ? items_[kWords]->heightForWidth(words_w) : items_[kWords]->sizeHint().height();
    int tall = std::max(mark.height(), words_h);
    if (beside) {
      for (std::size_t i = kButtons; i < items_.size(); ++i) tall = std::max(tall, items_[i]->sizeHint().height());
      int x = in.right() + 1;
      for (std::size_t i = items_.size(); place && i-- > kButtons;) {
        const QSize b = items_[i]->sizeHint();
        x -= b.width();
        items_[i]->setGeometry(QRect(QPoint(x, in.top() + (tall - b.height()) / 2), b));
        x -= spacing();
      }
    }
    if (place) {
      items_[kMark]->setGeometry(QRect(in.topLeft(), mark));
      items_[kWords]->setGeometry(QRect(left, in.top() + (beside ? (tall - words_h) / 2 : 0), words_w, words_h));
    }
    if (!beside) tall += under(in, in.top() + tall + space(Space::S), place);
    return tall + contentsMargins().top() + contentsMargins().bottom();
  }
  /// The buttons' rows from `y` down, each at the right; how much they add to the height.
  int under(const QRect& in, int y, bool place) const {
    const int top = y;
    for (std::size_t i = kButtons; i < items_.size();) {
      int w = 0, h = 0;
      std::size_t end = i;
      for (; end < items_.size(); ++end) {
        const QSize b = items_[end]->sizeHint();
        const int more = b.width() + (end > i ? space(Space::S) : 0);
        if (end > i && w + more > in.width()) break;
        w += more;
        h = std::max(h, b.height());
      }
      for (int x = in.right() + 1 - w; i < end; ++i) {
        const QSize b = items_[i]->sizeHint();
        if (place) items_[i]->setGeometry(QRect(QPoint(x, y), b));
        x += b.width() + space(Space::S);
      }
      y += h + space(Space::XS);
    }
    return y - top + space(Space::S) - space(Space::XS);
  }

  std::vector<QLayoutItem*> items_;
};

}  // namespace

NoticeBar::NoticeBar(std::string_view glyph, const QString& title, const QString& text, const QList<QAction*>& actions, bool quiet_last, QWidget* parent)
    : QFrame(parent) {
  setObjectName(QStringLiteral("NoticeBar"));
  auto* row = new NoticeLayout(this);
  row->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  row->setSpacing(space(Space::M));
  auto* mark = new QLabel(this);
  mark->setObjectName(QStringLiteral("NoticeMark"));
  const int px = icon_px(IconSize::Row);
  set_label_icon(mark, glyph, px, "ui.accent");
  row->addWidget(mark);
  auto* words = new QVBoxLayout();
  words->setSpacing(0);
  title_ = new QLabel(title, this);
  title_->setObjectName(QStringLiteral("NoticeTitle"));
  title_->setWordWrap(true);
  title_->setFont(role_font(TextRole::Strong, font()));
  words->addWidget(title_);
  text_ = new QLabel(text, this);
  text_->setObjectName(QStringLiteral("NoticeText"));
  text_->setWordWrap(true);
  text_->setTextFormat(Qt::PlainText);
  text_->setVisible(!text.isEmpty());
  words->addWidget(text_);
  row->set_words(words);
  for (qsizetype i = 0; i < actions.size(); ++i) {
    if (actions[i] == nullptr) continue;
    auto* b = new ActionButton(actions[i], i == 0, this);
    if (quiet_last && i > 0 && i == actions.size() - 1) b->setProperty("quiet", true);
    row->addWidget(b);
  }
}

QString NoticeBar::title() const { return title_->text(); }
QString NoticeBar::text() const { return text_->text(); }
QList<ActionButton*> NoticeBar::buttons() const { return findChildren<ActionButton*>(QString(), Qt::FindDirectChildrenOnly); }

EmptyStack::EmptyStack(QWidget* content, QWidget* parent) : QStackedWidget(parent), content_(content), state_(new EmptyState(this)) {
  addWidget(state_);
  addWidget(content_);
  setCurrentWidget(content_);
}

void EmptyStack::show_content() { setCurrentWidget(content_); }

void EmptyStack::show_empty(EmptyPicture picture, const QString& title, const QString& text, const QList<QAction*>& actions, bool primary) {
  state_->set_empty(picture, title, text, actions, primary);
  setCurrentWidget(state_);
}

void EmptyStack::show_working(const QString& title, const QString& text) {
  state_->set_working(title, text);
  setCurrentWidget(state_);
}

QString EmptyState::title() const { return title_->text(); }
bool EmptyState::showing_picture() const { return (working_ ? static_cast<QWidget*>(mark_) : picture_)->isVisibleTo(this); }
bool EmptyState::showing_text() const { return text_->isVisibleTo(this); }
QString EmptyState::text() const { return text_->text(); }
QList<ActionButton*> EmptyState::buttons() const { return actions_->findChildren<ActionButton*>(QString(), Qt::FindDirectChildrenOnly); }

// --- Tooltips with keys --------------------------------------------------------------------

TipCard::TipCard(const QString& text, const QKeySequence& keys, QWidget* parent) : QWidget(parent), keys_(keys) {
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
  // The words and their keys on the first row; further parts go under them.
  auto* grid = new QGridLayout(this);
  grid->setContentsMargins(space(Space::S), space(Space::XS), keys.isEmpty() ? space(Space::S) : space(Space::XS), space(Space::XS));
  grid->setHorizontalSpacing(space(Space::S));
  grid->setVerticalSpacing(space(Space::XS));
  label_ = new TipText(text, this);
  grid->addWidget(label_, 0, 0, Qt::AlignVCenter);
  if (!keys.isEmpty()) grid->addWidget(new KeyCaps(keys, this), 0, 1, Qt::AlignRight | Qt::AlignTop);
}

QString TipCard::text() const { return label_->text(); }

void TipCard::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(token("ui.control_border", this, QPalette::Mid));
  p.setBrush(token("ui.tooltip_base", this, QPalette::ToolTipBase));
  const double r = current_radii().control;
  p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
}

// --- Toast ---------------------------------------------------------------------------------

namespace {

class WheelGuard final : public QObject {
 public:
  using QObject::QObject;

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    const auto* control = qobject_cast<QWidget*>(watched);
    const QWidget* keys = QApplication::focusWidget();
    if (event->type() != QEvent::Wheel || control == nullptr || control == keys || (keys != nullptr && control->isAncestorOf(keys))) return QObject::eventFilter(watched, event);
    event->ignore();  // on to what it's in
    return true;
  }
};

}  // namespace

void guard_wheels(QWidget* inside) {
  constexpr const char* kGuarded = "wheel_guarded";
  QList<QWidget*> all = inside->findChildren<QWidget*>();
  all.prepend(inside);
  for (QWidget* w : all) {
    if (qobject_cast<QComboBox*>(w) == nullptr && qobject_cast<QAbstractSpinBox*>(w) == nullptr && qobject_cast<QSlider*>(w) == nullptr) continue;
    if (w->property(kGuarded).toBool()) continue;
    w->setProperty(kGuarded, true);
    if (w->focusPolicy() == Qt::WheelFocus) w->setFocusPolicy(Qt::StrongFocus);  // the wheel doesn't give it the keys either
    w->installEventFilter(new WheelGuard(w));
  }
}

Toast::Toast(const QString& text, Tone tone, QWidget* parent) : QWidget(parent), timer_(new QTimer(this)), tone_(tone) {
  setObjectName(QStringLiteral("Toast"));
  setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
  timer_->setSingleShot(true);
  connect(timer_, &QTimer::timeout, this, [this] { finish(); });
  auto* row = new QHBoxLayout(this);
  const QMargins room = kMenuShadowRoom;
  row->setContentsMargins(room.left() + space(Space::M), room.top() + space(Space::S), room.right() + space(Space::S), room.bottom() + space(Space::S));
  row->setSpacing(space(Space::S));
  auto* mark = new QLabel(this);
  const char* name = tone == Tone::Success ? "circle-check" : tone == Tone::Error ? "circle-x" : tone == Tone::Warning ? "triangle-alert" : "info";
  const int px = icon_px(IconSize::Row);
  set_label_icon(mark, name, px, tone == Tone::Neutral ? "ui.icon" : tone_token(tone));
  row->addWidget(mark);
  // What happened, and in a text of two lines, quieter under it, why.
  const qsizetype end = text.indexOf(QLatin1Char('\n'));
  auto* words = new QVBoxLayout;
  words->setSpacing(0);
  const auto line = [&](const QString& says, const char* name) {
    auto* l = new QLabel(says, this);
    l->setObjectName(QLatin1String(name));
    l->setTextFormat(Qt::PlainText);
    l->setToolTip(says);
    words->addWidget(l);
    return l;
  };
  label_ = line(text.left(end), "ToastText");
  if (end >= 0) line(text.mid(end + 1), "ToastReason")->setProperty("quiet", true);
  row->addLayout(words, 1);
  action_ = new QPushButton(this);
  action_->setObjectName(QStringLiteral("ToastAction"));
  action_->hide();
  connect(action_, &QPushButton::clicked, this, [this] {
    const std::function<void()> act = act_;
    finish();
    if (act) act();
  });
  row->addWidget(action_);
  close_ = card_close(this, tr("Close"));
  close_->setObjectName(QStringLiteral("ToastClose"));
  close_->setIconSize(QSize(px - 2, px - 2));
  // The keys never come here by themselves, as they would when what had them goes away.
  action_->setFocusPolicy(Qt::NoFocus);
  close_->setFocusPolicy(Qt::NoFocus);
  connect(close_, &QToolButton::clicked, this, [this] { finish(); });
  row->addWidget(close_);
}

void Toast::add_action(const QString& label, std::function<void()> act) {
  auto* more = new QPushButton(label, this);
  more->setObjectName(QStringLiteral("ToastAction"));
  more->setFocusPolicy(Qt::NoFocus);
  connect(more, &QPushButton::clicked, this, [this, act = std::move(act)] {
    const std::function<void()> run = act;
    finish();
    if (run) run();
  });
  auto* row = static_cast<QHBoxLayout*>(layout());
  row->insertWidget(row->indexOf(close_), more);
  // Shown now (a widget added to a showing one's layout shows later), so the size counts it.
  if (isVisible()) more->show();
  row->invalidate();
  if (floating_) place();
}

void Toast::set_action(const QString& label, std::function<void()> act) {
  action_->setText(label);
  action_->setVisible(!label.isEmpty());
  act_ = std::move(act);
}

void Toast::set_duration(int ms) {
  duration_ = std::max(0, ms);
  timer_->stop();
  if (duration_ > 0 && isVisible() && !underMouse()) timer_->start(duration_);
}

QString Toast::text() const { return label_->text(); }

bool Toast::counting() const { return timer_->isActive(); }

QRect Toast::card() const { return rect().marginsRemoved(kMenuShadowRoom); }

void Toast::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const QRect frame = card();
  const double r = current_radii().card;
  const qreal dpr = devicePixelRatioF();
  p.drawImage(QPoint(0, 0), drop_shadow(size(), frame, r, kMenuShadowBlur, kMenuShadowDrop, token("ui.drop_shadow", this, QPalette::Shadow), dpr));
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(token("ui.control_border", this, QPalette::Mid));
  p.setBrush(token("ui.floating", this, QPalette::Window));
  p.drawRoundedRect(QRectF(frame).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
}

void Toast::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  motion_in(this, Motion::Standard, QPoint(0, space(Space::M)));  // up into its place
  if (duration_ > 0 && !underMouse()) timer_->start(duration_);
}

void Toast::enterEvent(QEnterEvent* event) {
  QWidget::enterEvent(event);
  timer_->stop();  // the pointer on it holds it
}

void Toast::leaveEvent(QEvent* event) {
  QWidget::leaveEvent(event);
  if (duration_ > 0 && isVisible()) timer_->start(duration_);
}

bool Toast::eventFilter(QObject* watched, QEvent* event) {
  if (floating_ && watched == parentWidget() && event->type() == QEvent::Resize) place();
  return QWidget::eventFilter(watched, event);
}

void Toast::place() {
  QWidget* over = parentWidget();
  if (over == nullptr) return;
  const QMargins room = kMenuShadowRoom;
  // One line where it fits (and one for why); else as wide as it may be, each on up to three, what's
  // past them in its tooltip.
  const int most = std::min(over->contentsRect().width() - 2 * space(Space::XL), fontMetrics().averageCharWidth() * kWidestToast) + room.left() + room.right();
  std::vector<QLabel*> lines{label_};
  if (auto* reason = findChild<QLabel*>(QStringLiteral("ToastReason"))) lines.push_back(reason);
  int longest = 0;
  for (QLabel* l : lines) {
    l->setWordWrap(false);
    l->setMinimumHeight(0);
    l->setMaximumHeight(QWIDGETSIZE_MAX);
    longest = std::max(longest, l->sizeHint().width());
  }
  layout()->invalidate();
  QSize want = sizeHint();
  if (want.width() > most) {
    const int words = std::max(fontMetrics().averageCharWidth() * 12, longest - (want.width() - most));
    for (QLabel* l : lines) {
      l->setWordWrap(true);
      l->setFixedHeight(std::min(l->heightForWidth(words), l->fontMetrics().lineSpacing() * 3));
    }
    layout()->invalidate();
    want = QSize(most, layout()->sizeHint().height());
  }
  resize(want);
  // The card's bottom a step above the window's (and its status bar), or the card's that a window
  // with a shadow of its own draws.
  const QRect inside = over->contentsRect();
  int bottom = space(Space::L);
  if (auto* main = qobject_cast<QMainWindow*>(over)) {
    if (const auto* bar = main->findChild<QStatusBar*>(QString(), Qt::FindDirectChildrenOnly); bar != nullptr && bar->isVisible()) bottom += bar->height();
  }
  move(inside.x() + (inside.width() - width()) / 2, inside.bottom() + 1 - bottom - height() + room.bottom());
}

bool Toast::dismiss_newest(QWidget* window) {
  for (Toast* t : window->window()->findChildren<Toast*>(QString(), Qt::FindDirectChildrenOnly)) {
    if (!t->floating_ || t->isHidden()) continue;
    t->finish();
    return true;
  }
  return false;
}

void Toast::finish() {
  timer_->stop();
  hide();
  if (floating_) deleteLater();
}

Toast* Toast::pop(QWidget* window, const QString& text, Tone tone, const QString& action, std::function<void()> act) {
  QWidget* over = window->window();
  for (Toast* old : over->findChildren<Toast*>(QString(), Qt::FindDirectChildrenOnly)) {
    if (old->floating_) old->finish();
  }
  auto* t = new Toast(text, tone, over);
  t->floating_ = true;
  t->set_action(action, std::move(act));
  // What failed stays until it's been seen: closed, acted on, or said something over.
  t->set_duration(tone == Tone::Error ? 0 : kDefaultMs);
  over->installEventFilter(t);
  t->place();
  t->show();
  t->raise();
  return t;
}

// --- StatusSegment ------------------------------------------------------------------------

StatusSegment::StatusSegment(QWidget* parent) : QAbstractButton(parent) {
  hide();  // until it has something to say: what's never been hidden, the layout it goes into shows
  setCursor(Qt::PointingHandCursor);
  setFocusPolicy(Qt::NoFocus);
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

void StatusSegment::set_glyph(std::string glyph, std::string tone) {
  glyph_ = std::move(glyph);
  glyph_tone_ = std::move(tone);
  updateGeometry();
  update();
}

void StatusSegment::set_content(const QString& text, const QString& quiet, std::string tone) {
  if (text == this->text() && quiet == quiet_ && tone == tone_) return;
  const bool resized = text != this->text() || quiet != quiet_;
  setText(text);
  quiet_ = quiet;
  tone_ = std::move(tone);
  if (resized) updateGeometry();
  update();
  refresh_shown();
}

void StatusSegment::set_text_font(const QFont& font) {
  text_font_ = font;
  updateGeometry();
  update();
}

void StatusSegment::set_in_use(bool on) {
  in_use_ = on;
  refresh_shown();
}

void StatusSegment::set_divided(bool on) {
  if (divided_ == on) return;
  divided_ = on;
  updateGeometry();
  update();
}

void StatusSegment::refresh_shown() {
  const bool show = in_use_ && has_content() && give_ != Give::Whole;
  if (show == !isHidden()) return;
  setVisible(show);
  Q_EMIT shown_changed();
}

QRect StatusSegment::inner() const {
  const int line = divided_ ? metrics::hairline + metrics::tight : 0;
  return rect().adjusted(line + space(Space::S), 0, -space(Space::S), 0);
}

int StatusSegment::width_giving(Give give, std::optional<int> most) const {
  if (!in_use_ || !has_content() || give == Give::Whole) return 0;
  const int words = words_width(text(), text_font_.value_or(font()));
  const int cut = most.value_or(most_);
  int w = cut > 0 ? std::min(cut, words) : words;
  if (!glyph_.empty()) w += icon_px(IconSize::Chip) + space(Space::XS);
  if (!quiet_.isEmpty() && give == Give::Nothing) w += space(Space::XS) + words_width(quiet_, font());
  return (divided_ ? metrics::hairline + metrics::tight : 0) + 2 * space(Space::S) + w;
}

void StatusSegment::set_give(Give give) {
  if (give == give_) return;
  give_ = give;
  updateGeometry();
  update();
  refresh_shown();
}

QSize StatusSegment::sizeHint() const {
  // As high with words as with an address: the bar never grows or shrinks as they come and go.
  const int line_height = std::max(QFontMetrics(font()).height(), QFontMetrics(code_face(font())).height());
  return {width_giving(give_ == Give::Quiet ? Give::Quiet : Give::Nothing), line_height + 2 * metrics::tight};
}

void StatusSegment::paint_frame(QPainter& p) {
  if (divided_) {
    const int inset = space(Space::XS);
    p.fillRect(QRect(0, inset, metrics::hairline, height() - 2 * inset), token("ui.border", this, QPalette::Mid));
  }
  if (hover_ || isDown()) {
    p.save();
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(token("ui.button", this, QPalette::Button));
    const int line = divided_ ? metrics::hairline + metrics::tight : 0;
    const double r = current_radii().control;
    p.drawRoundedRect(QRectF(rect().adjusted(line, 1, 0, -1)), r, r);
    p.restore();
  }
}

void StatusSegment::paintEvent(QPaintEvent*) {
  QPainter p(this);
  paint_frame(p);
  QRect r = inner();
  if (!glyph_.empty()) {
    const int px = icon_px(IconSize::Chip);
    p.drawPixmap(QRect(r.left(), (height() - px) / 2, px, px), ui::icon(glyph_, glyph_tone_).pixmap(QSize(px, px), devicePixelRatioF()));
    r.setLeft(r.left() + px + space(Space::XS));
  }
  const QFont face = text_font_.value_or(font());
  p.setFont(face);
  p.setPen(token(tone_, this, QPalette::WindowText));
  QRect used;
  const QString shown = most_ > 0 ? QFontMetrics(face).elidedText(text(), Qt::ElideMiddle, most_) : text();
  p.drawText(r, Qt::AlignLeft | Qt::AlignVCenter, shown, &used);
  if (!quiet_.isEmpty() && give_ == Give::Nothing) {
    p.setFont(font());
    p.setPen(token("ui.placeholder_text", this, QPalette::PlaceholderText));
    p.drawText(r.adjusted(used.width() + space(Space::XS), 0, 0, 0), Qt::AlignLeft | Qt::AlignVCenter, quiet_);
  }
}

void StatusSegment::enterEvent(QEnterEvent* event) {
  QAbstractButton::enterEvent(event);
  hover_ = true;
  update();
}

void StatusSegment::leaveEvent(QEvent* event) {
  QAbstractButton::leaveEvent(event);
  hover_ = false;
  update();
}

// --- Popover ------------------------------------------------------------------------------

Popover::Popover(QWidget* anchor) : QWidget(anchor, Qt::Popup | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint) {
  setAttribute(Qt::WA_TranslucentBackground);
  setAttribute(Qt::WA_DeleteOnClose);
  body_ = new QVBoxLayout(this);
  body_->setContentsMargins(kMenuShadowRoom);
  body_->setSpacing(0);
  body_->setSizeConstraint(QLayout::SetFixedSize);
}

QVBoxLayout* Popover::padded() {
  auto* inside = findChild<QWidget*>(QStringLiteral("PopoverInside"), Qt::FindDirectChildrenOnly);
  if (inside == nullptr) {
    inside = new QWidget(this);
    inside->setObjectName(QStringLiteral("PopoverInside"));
    auto* col = new QVBoxLayout(inside);
    col->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
    col->setSpacing(space(Space::S));
    body_->addWidget(inside);
  }
  return static_cast<QVBoxLayout*>(inside->layout());
}

QRect Popover::card() const { return rect().marginsRemoved(kMenuShadowRoom); }

void motion_in(QWidget* w, Motion m, QPoint from) {
  if (w == nullptr || current_motion() != MotionLevel::All || motion_ms(m) <= 0) return;
  for (QVariantAnimation* running : w->findChildren<QVariantAnimation*>(QStringLiteral("MotionIn"), Qt::FindDirectChildrenOnly)) running->stop();
  struct State {
    QPointer<QGraphicsOpacityEffect> effect;
    QPoint end, last;
    QPoint from;
  };
  auto state = std::make_shared<State>();
  state->end = state->last = w->pos();
  state->from = from;
  if (w->isWindow()) {
    w->setWindowOpacity(0.0);
  } else if (w->graphicsEffect() == nullptr) {
    state->effect = new QGraphicsOpacityEffect(w);
    state->effect->setOpacity(0.0);
    w->setGraphicsEffect(state->effect);
  }
  const auto at = [w, state](double t) {
    if (w->isWindow()) {
      w->setWindowOpacity(t);
    } else if (state->effect != nullptr) {
      state->effect->setOpacity(t);
    }
    if (state->from.isNull()) return;
    if (w->pos() != state->last) {  // placed again meanwhile: it stays where it was put
      state->from = {};
      return;
    }
    state->last = state->end + QPoint(qRound(state->from.x() * (1.0 - t)), qRound(state->from.y() * (1.0 - t)));
    w->move(state->last);
  };
  at(0.0);
  auto* move = new QVariantAnimation(w);
  move->setObjectName(QStringLiteral("MotionIn"));
  move->setDuration(motion_ms(m));
  move->setStartValue(0.0);
  move->setEndValue(1.0);
  move->setEasingCurve(QEasingCurve::OutCubic);
  QObject::connect(move, &QVariantAnimation::valueChanged, w, [at](const QVariant& v) { at(v.toDouble()); });
  QObject::connect(move, &QAbstractAnimation::finished, w, [w, state, at] {
    at(1.0);
    if (state->effect != nullptr && w->graphicsEffect() == state->effect) w->setGraphicsEffect(nullptr);
  });
  move->start(QAbstractAnimation::DeleteWhenStopped);
}

void Popover::open_at(QWidget* anchor, Qt::Alignment align) { open_at(anchor, anchor->rect(), align); }

void Popover::open_at(QWidget* anchor, const QRect& part, Qt::Alignment align) {
  adjustSize();
  // The place on screen, not in the anchor: that may change its width or move while this is open,
  // and what's under the pointer here must not move with it.
  at_ = {anchor, QRect(anchor->mapToGlobal(part.topLeft()), part.size()), align};
  move(place_at(anchor, part, align));
  show();
  motion_in(this, Motion::Quick, QPoint(0, -space(Space::XS)));  // down from what opened it
}

void Popover::resizeEvent(QResizeEvent* event) {
  QWidget::resizeEvent(event);
  // Its contents grew or shrank: still against what it was opened at.
  if (isVisible() && at_.anchor != nullptr) move(place_at(at_.anchor, QRect(at_.anchor->mapFromGlobal(at_.part.topLeft()), at_.part.size()), at_.align));
}

QPoint Popover::place_at(const QWidget* anchor, const QRect& part, Qt::Alignment align) const {
  const QRect a(anchor->mapToGlobal(part.topLeft()), part.size());
  const QScreen* screen = anchor->screen() != nullptr ? anchor->screen() : QGuiApplication::primaryScreen();
  const QRect room = screen != nullptr ? screen->availableGeometry() : QRect(QPoint(0, 0), QSize(1 << 20, 1 << 20));
  const int gap = space(Space::XS);
  const int card_w = width() - kMenuShadowRoom.left() - kMenuShadowRoom.right();
  const int card_h = height() - kMenuShadowRoom.top() - kMenuShadowRoom.bottom();
  int x = (align & Qt::AlignRight) ? a.right() + 1 - card_w : a.left();
  int y = a.bottom() + 1 + gap;
  if (y + card_h > room.bottom() && a.top() - gap - card_h >= room.top()) y = a.top() - gap - card_h;  // over it
  x = std::clamp(x, room.left(), std::max(room.left(), room.right() + 1 - card_w));
  return {x - kMenuShadowRoom.left(), y - kMenuShadowRoom.top()};
}

void Popover::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const QRect frame = card();
  const double r = current_radii().card;
  p.drawImage(QPoint(0, 0), drop_shadow(size(), frame, r, kMenuShadowBlur, kMenuShadowDrop, token("ui.drop_shadow", this, QPalette::Shadow), devicePixelRatioF()));
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(token("ui.control_border", this, QPalette::Mid));
  p.setBrush(token("ui.floating", this, QPalette::Window));
  p.drawRoundedRect(QRectF(frame).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
}

void Popover::keyPressEvent(QKeyEvent* event) {
  if (event->key() == Qt::Key_Escape) {
    close();
    return;
  }
  QWidget::keyPressEvent(event);
}

}  // namespace geryon::ui
