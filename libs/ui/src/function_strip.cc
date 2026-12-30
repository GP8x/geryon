#include "geryon/ui/function_strip.hh"

#include <QHelpEvent>
#include <QMouseEvent>
#include <QPainter>

#include <algorithm>
#include <cmath>

#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

QColor themed(std::string_view token, const QColor& fallback) {
  if (const ThemeManager* tm = ThemeManager::instance()) return tm->color(token);
  return fallback;
}

/// What a chip's icon takes of its width.
double icon_width(const FunctionStrip::Chip& chip) { return chip.icon.empty() ? 0 : icon_px(IconSize::Chip) + space(Space::XS); }

}  // namespace

FunctionStrip::FunctionStrip(QWidget* parent) : QWidget(parent), code_(font()) {
  setMouseTracking(true);
  setAttribute(Qt::WA_OpaquePaintEvent);
}

void FunctionStrip::set(std::string icon, std::string icon_token, std::vector<Piece> pieces, std::vector<Chip> chips) {
  icon_ = std::move(icon);
  icon_token_ = std::move(icon_token);
  pieces_ = std::move(pieces);
  chips_ = std::move(chips);
  update();
}

void FunctionStrip::clear() { set({}, {}, {}, {}); }

void FunctionStrip::set_code_font(const QFont& font) {
  code_ = font;
  updateGeometry();
  update();
}

int FunctionStrip::wanted_height() const { return static_cast<int>(std::ceil(QFontMetricsF(code_).lineSpacing())) + 2 * space(Space::S); }

QString FunctionStrip::text() const {
  QString out;
  for (const Piece& p : pieces_) out += p.mark ? p.text + p.mark->symbol : p.text;
  const std::vector<QRectF> boxes = chip_boxes();
  for (std::size_t i = 0; i < chips_.size(); ++i) {
    if (!boxes[i].isEmpty()) out += QStringLiteral(" [") + chips_[i].text + QLatin1Char(']');
  }
  return out;
}

double FunctionStrip::piece_width(const Piece& piece) const {
  const QFontMetricsF metrics(code_);
  return metrics.horizontalAdvance(piece.text) + (piece.mark ? metrics.horizontalAdvance(QLatin1Char('0')) : 0);
}

double FunctionStrip::name_width() const { return pieces_.empty() ? 0 : piece_width(pieces_.front()); }

double FunctionStrip::text_width() const {
  double width = 0;
  for (const Piece& p : pieces_) width += piece_width(p);
  return width;
}

double FunctionStrip::text_left() const {
  if (icon_.empty()) return space(Space::M);
  const QFontMetricsF metrics(code_);
  return space(Space::M) + std::round(metrics.lineSpacing() * 0.72) + metrics.horizontalAdvance(QLatin1Char(' '));
}

QFont FunctionStrip::chip_words() const { return beside_code(font(), QFontMetricsF(code_).lineSpacing()); }

std::vector<QRectF> FunctionStrip::chip_boxes() const {
  std::vector<double> widths;
  const QFont words = chip_words();
  for (const Chip& c : chips_) widths.push_back(chip_size(c.text, words).width() + icon_width(c));
  std::vector<bool> shown(chips_.size(), true);
  // What's shown, with a gap before each.
  const auto taken = [&] {
    double sum = 0;
    for (std::size_t i = 0; i < chips_.size(); ++i) sum += shown[i] ? widths[i] + space(Space::S) : 0;
    return sum;
  };
  const double room = width() - space(Space::M) - space(Space::L) - text_left();
  const double cut = pieces_.size() > 1 ? QFontMetricsF(code_).horizontalAdvance(QChar(0x2026)) : 0;
  for (const Gives gives : {Gives::Sentence, Gives::Detail, Gives::Count}) {
    const double text = gives == Gives::Sentence ? text_width() : name_width() + cut;
    for (std::size_t i = chips_.size(); i-- > 0;) {
      if (chips_[i].gives == gives && text + taken() > room) shown[i] = false;
    }
  }
  std::vector<QRectF> boxes(chips_.size());
  double right = width() - space(Space::M);
  for (std::size_t i = chips_.size(); i-- > 0;) {
    if (!shown[i]) continue;
    const double height = chip_size(chips_[i].text, words).height();
    boxes[i] = QRectF(right - widths[i], (this->height() - height) / 2.0, widths[i], height);
    right -= widths[i] + space(Space::S);
  }
  return boxes;
}

QRect FunctionStrip::chip_rect(int id) const {
  const std::vector<QRectF> boxes = chip_boxes();
  for (std::size_t i = 0; i < chips_.size(); ++i) {
    if (chips_[i].id == id) return boxes[i].toAlignedRect();
  }
  return {};
}

int FunctionStrip::chip_at(QPointF at) const {
  const std::vector<QRectF> boxes = chip_boxes();
  for (std::size_t i = 0; i < chips_.size(); ++i) {
    if (boxes[i].contains(at)) return static_cast<int>(i);
  }
  return -1;
}

void FunctionStrip::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const QColor surface = themed("ui.panel", palette().color(QPalette::Window));
  p.fillRect(rect(), surface);
  p.fillRect(QRectF(0, height() - 1, width(), 1), themed("ui.border", palette().color(QPalette::Mid)));
  if (pieces_.empty()) return;
  const QFontMetricsF metrics(code_);
  double x = text_left();
  if (!icon_.empty()) {
    const double size = std::round(metrics.lineSpacing() * 0.72);
    const QPixmap mark = icon(icon_, icon_token_).pixmap(QSize(static_cast<int>(size), static_cast<int>(size)), devicePixelRatioF());
    p.drawPixmap(QPointF(space(Space::M), std::round((height() - size) / 2)), mark);
  }
  // The text, cut with an ellipsis before the chips.
  const std::vector<QRectF> boxes = chip_boxes();
  double limit = width() - space(Space::M);
  for (const QRectF& box : boxes) {
    if (!box.isEmpty()) limit = std::min(limit, box.left() - space(Space::L));
  }
  const double top = std::round((height() - metrics.height()) / 2);
  const double baseline = std::round(top + metrics.ascent());
  p.setFont(code_);
  const double ellipsis = metrics.horizontalAdvance(QChar(0x2026));
  for (const Piece& piece : pieces_) {
    const double w = piece_width(piece);
    p.setPen(piece.color);
    if (x + w <= limit) {
      p.drawText(QPointF(x, baseline), piece.text);
      if (piece.mark) Indicators::symbol(p, *piece.mark, code_, x + metrics.horizontalAdvance(piece.text), top, baseline);
      x += w;
      continue;
    }
    const QString cut = metrics.elidedText(piece.text, Qt::ElideRight, std::max(ellipsis, limit - x));
    p.drawText(QPointF(x, baseline), cut);
    break;
  }
  const QFont words = chip_words();
  for (std::size_t i = 0; i < chips_.size(); ++i) {
    if (boxes[i].isEmpty()) continue;
    const Chip& chip = chips_[i];
    const Tone tone = chip.ai ? Tone::Ai : Tone::Neutral;
    if (chip.icon.empty()) {
      paint_chip(p, boxes[i], chip.text, tone, words, surface);
      continue;
    }
    paint_chip(p, boxes[i], QString(), tone, words, surface);
    const std::string token(chip.ai ? tone_token(tone) : "ui.text");
    const int px = icon_px(IconSize::Chip);
    const double left = boxes[i].left() + space(Space::S);
    p.drawPixmap(QPointF(left, std::round(boxes[i].center().y() - px / 2.0)), icon(chip.icon, token).pixmap(QSize(px, px), devicePixelRatioF()));
    p.setFont(chip_font(words));
    p.setPen(themed(token, palette().color(QPalette::Text)));
    p.drawText(boxes[i].adjusted(space(Space::S) + icon_width(chip), 0, 0, 0), Qt::AlignLeft | Qt::AlignVCenter, chip.text);
  }
}

void FunctionStrip::mousePressEvent(QMouseEvent* event) {
  if (event->button() != Qt::LeftButton) return QWidget::mousePressEvent(event);
  if (const int i = chip_at(event->position()); i >= 0 && chips_[static_cast<std::size_t>(i)].id >= 0) Q_EMIT chip_clicked(chips_[static_cast<std::size_t>(i)].id);
}

void FunctionStrip::mouseMoveEvent(QMouseEvent* event) {
  const int i = chip_at(event->position());
  setCursor(i >= 0 && chips_[static_cast<std::size_t>(i)].id >= 0 ? Qt::PointingHandCursor : Qt::ArrowCursor);
  QWidget::mouseMoveEvent(event);
}

bool FunctionStrip::event(QEvent* event) {
  if (event->type() == QEvent::ToolTip) {
    const int i = chip_at(static_cast<QHelpEvent*>(event)->pos());
    Tips::show(this, i >= 0 ? chips_[static_cast<std::size_t>(i)].tip : QString(), i >= 0 ? chip_boxes()[static_cast<std::size_t>(i)].toAlignedRect() : QRect());
    return true;
  }
  return QWidget::event(event);
}

}  // namespace geryon::ui
