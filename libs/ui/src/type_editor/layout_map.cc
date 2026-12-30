// The layout map: bytes left to right, a line of them at a time, the members drawn over.

#include "type_editor/layout_map.hh"

#include <set>

#include <QHelpEvent>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <algorithm>
#include <cmath>

#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/theme_manager.hh"
#include "theme/tips.hh"

namespace geryon::ui {

using changeset::EditorRow;

namespace {

constexpr int kLeft = 56;       // the offsets' column
constexpr int kTop = 18;        // the byte numbers' row
constexpr int kLine = 34;       // a line of bytes
constexpr int kLane = 24;       // a union's lane
constexpr int kMinCell = 26;    // the narrowest byte

QColor token(std::string_view name, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(name) : fallback;
}

QString number(int n, bool hex) {
  if (!hex) return QString::number(n);
  return n < 0 ? QStringLiteral("-0x%1").arg(-static_cast<qint64>(n), 0, 16) : QStringLiteral("0x%1").arg(n, 0, 16);
}

}  // namespace

LayoutMap::LayoutMap(QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("TypeEditorMap"));
  setFocusPolicy(Qt::ClickFocus);
  setMouseTracking(true);
}

void LayoutMap::show_rows(std::vector<EditorRow> rows, int length, Look look) {
  rows_ = std::move(rows);
  length_ = length;
  look_ = std::move(look);
  range_.reset();
  updateGeometry();
  update();
}

void LayoutMap::set_selected(const std::set<int>& rows) {
  selected_ = rows;
  update();
}

int LayoutMap::per_row() const {
  // As many bytes as fit, a power of two from 8 to 32, and no more than the type needs.
  const int room = std::max(1, width() - kLeft - 8);
  int n = 32;
  while (n > 8 && (room / n < kMinCell || n / 2 >= std::max(length_, 1))) n /= 2;
  return n;
}

int LayoutMap::lines() const {
  if (look_.laned) return std::max<int>(1, static_cast<int>(std::count_if(rows_.begin(), rows_.end(), [](const EditorRow& r) { return !r.blank; })));
  return std::max(1, (std::max(length_, 1) + per_row() - 1) / per_row());
}

QSize LayoutMap::sizeHint() const {
  const int each = look_.laned ? kLane : kLine;
  return {kLeft + 16 * kMinCell + 8, kTop + std::min(lines(), 8) * each + 6};
}

QSize LayoutMap::minimumSizeHint() const { return {kLeft + 8 * kMinCell, kTop + (look_.laned ? kLane : kLine) + 6}; }

void LayoutMap::resizeEvent(QResizeEvent* event) {
  QWidget::resizeEvent(event);
  updateGeometry();
}

QRectF LayoutMap::span_rect(int line, int from, int to, int lane) const {
  const double cell = static_cast<double>(width() - kLeft - 8) / per_row();
  const int each = look_.laned ? kLane : kLine;
  const double y = kTop + (look_.laned ? lane : line) * each + 3;
  return {kLeft + from * cell, y, std::max(2.0, (to - from) * cell), each - 6.0};
}

QRect LayoutMap::byte_rect(int offset) const {
  const int n = per_row();
  return span_rect(offset / n, offset % n, offset % n + 1).toRect();
}

int LayoutMap::offset_at(QPoint at) const {
  const int n = per_row();
  const double cell = static_cast<double>(width() - kLeft - 8) / n;
  const int column = std::clamp(static_cast<int>(std::floor((at.x() - kLeft) / cell)), 0, n - 1);
  const int line = std::max(0, (at.y() - kTop) / kLine);
  return line * n + column;
}

LayoutMap::Hit LayoutMap::hit(QPoint at) const {
  Hit h;
  if (look_.laned) {
    const int lane = (at.y() - kTop) / kLane;
    int i = 0;
    for (int r = 0; r < static_cast<int>(rows_.size()); ++r) {
      if (rows_[static_cast<std::size_t>(r)].blank) continue;
      if (i++ == lane) {
        h.row = r;
        break;
      }
    }
    return h;
  }
  h.offset = offset_at(at);
  const int n = per_row();
  for (int r = 0; r < static_cast<int>(rows_.size()); ++r) {
    const EditorRow& m = rows_[static_cast<std::size_t>(r)];
    if (m.blank) continue;
    const int end = m.offset + std::max(m.length, 1);
    if (h.offset >= m.offset && h.offset < end) {
      // A defined member wins over the undefined byte it might share a byte with.
      if (h.row < 0 || !m.undefined) h.row = r;
      if (!m.undefined) {
        const QRectF last = span_rect((end - 1) / n, (end - 1) % n, (end - 1) % n + 1);
        h.edge = std::abs(at.x() - last.right()) <= 4 && (end - 1) / n == h.offset / n;
      }
    }
  }
  return h;
}

void LayoutMap::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  const QPalette& pal = palette();
  p.fillRect(rect(), pal.color(QPalette::Base));
  const int n = per_row();
  const QColor faint = token("ui.placeholder_text", pal.color(QPalette::PlaceholderText));
  p.setFont(role_font(TextRole::Small, font()));
  p.setPen(faint);
  // The byte numbers along the top, the line's offset at the left.
  for (int c = 0; c < n; ++c) {
    const QRectF r = span_rect(0, c, c + 1);
    p.drawText(QRectF(r.left(), 0, r.width(), kTop), Qt::AlignCenter, QString::number(c, 16));
  }
  if (look_.laned) {
    int lane = 0;
    for (const EditorRow& m : rows_) {
      if (m.blank) continue;
      p.setPen(faint);
      p.drawText(QRectF(0, kTop + lane * kLane, kLeft - 6, kLane), Qt::AlignRight | Qt::AlignVCenter, QString::number(m.ordinal));
      ++lane;
    }
  } else {
    for (int line = 0; line < lines(); ++line) {
      p.drawText(QRectF(0, kTop + line * kLine, kLeft - 6, kLine), Qt::AlignRight | Qt::AlignVCenter, number(look_.base + line * n, look_.hex));
    }
  }
  const QColor gap = token("types.gap", pal.color(QPalette::AlternateBase));
  const QColor highlight = pal.color(QPalette::Highlight);
  p.setFont(font());
  int lane = -1;
  for (int r = 0; r < static_cast<int>(rows_.size()); ++r) {
    const EditorRow& m = rows_[static_cast<std::size_t>(r)];
    if (m.blank) continue;
    ++lane;
    const bool chosen = selected_.contains(r);
    const int from = look_.laned ? 0 : m.offset;
    const int to = from + std::max(m.length, m.length == 0 ? 0 : 1);
    if (m.undefined) {
      // Hatched, and a range dragged over shown as chosen.
      const bool in_range = range_ && r >= range_->first && r < range_->first + range_->second;
      const QRectF cell = span_rect(from / n, from % n, from % n + 1);
      p.fillRect(cell.adjusted(1, 1, -1, -1), QBrush(gap, Qt::BDiagPattern));
      if (in_range || chosen) {
        p.setPen(QPen(highlight, 1.5));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(cell.adjusted(1, 1, -1, -1), 3, 3);
      }
      continue;
    }
    const QColor kind = look_.color ? look_.color(m.type) : pal.color(QPalette::Text);
    QColor fill = kind;
    fill.setAlphaF(chosen ? 0.45 : 0.22);
    // A member wraps from line to line; a zero-length one is a thin mark.
    for (int at = from; at < std::max(to, from + 1); at = (at / n + 1) * n) {
      const int line = at / n;
      const int end = std::min(std::max(to, from + 1), (line + 1) * n);
      QRectF box = look_.laned ? span_rect(0, 0, std::min(m.length, n), lane) : span_rect(line, at % n, end - line * n);
      if (look_.laned && m.length > n) box.setRight(span_rect(0, n - 1, n).right());
      if (m.length == 0) box.setWidth(3);
      if (m.bitfield && m.length > 0) {
        // A slice of its bytes: where its bits are.
        const double bits = 8.0 * m.length;
        const double left = box.left() + box.width() * (m.bit_offset / bits);
        box = QRectF(left, box.top() + box.height() * 0.35, std::max(3.0, box.width() * (m.bit_size / bits)), box.height() * 0.6);
      }
      p.setPen(QPen(chosen ? token("ui.focus_border", highlight) : kind, chosen ? 2.0 : 1.0));
      p.setBrush(fill);
      p.drawRoundedRect(box.adjusted(1, 1, -1, -1), 5, 5);
      // Its name, where at least three letters of it have room: "…" alone says nothing.
      if (at == from && box.width() - 10 >= p.fontMetrics().horizontalAdvance(QStringLiteral("mmm"))) {
        p.setPen(pal.color(QPalette::Text));
        const QString label = m.name ? QString::fromStdString(*m.name) : QString::fromStdString(m.type_name);
        p.drawText(box.adjusted(6, 0, -4, 0), Qt::AlignVCenter | Qt::AlignLeft, p.fontMetrics().elidedText(label, Qt::ElideRight, static_cast<int>(box.width() - 10)));
      }
      if (look_.laned) break;
    }
  }
  // The evidence: a bar under each byte read or written, the conflicts' over them.
  if (!look_.laned) {
    const auto bars = [&](const std::vector<std::pair<int, int>>& ranges, const QColor& color) {
      std::set<int> bytes;
      for (const auto& [from, to] : ranges) {
        for (int b = std::max(0, from); b < std::min(to, std::max(length_, from + 1)) && b < from + 4096; ++b) bytes.insert(b);
      }
      p.setPen(Qt::NoPen);
      p.setBrush(color);
      for (const int b : bytes) {
        const QRectF cell = span_rect(b / n, b % n, b % n + 1);
        p.drawRoundedRect(QRectF(cell.left() + 2, cell.bottom() - 4, cell.width() - 4, 3), 1.5, 1.5);
      }
    };
    bars(look_.accessed, token("types.accessed", highlight));
    bars(look_.conflicts, token("types.conflict", highlight));
  }
  // The marks: a line before the byte, its word above it.
  for (const auto& [at, word] : look_.marks) {
    if (look_.laned || at < 0 || at > length_) continue;
    const int line = at / n, column = at % n;
    const QRectF cell = span_rect(line, column, column + 1);
    const QColor mark = token("ui.accent", highlight);
    p.setPen(QPen(mark, 2.0));
    p.drawLine(QPointF(cell.left(), cell.top()), QPointF(cell.left(), cell.bottom()));
    p.setFont(role_font(TextRole::Small, font()));
    p.drawText(QRectF(cell.left() + 2, cell.top() - 1, 80, 12), Qt::AlignLeft | Qt::AlignTop, word);
    p.setFont(font());
  }
  // A move or resize under way: where it would go.
  if ((drag_ == Drag::Move || drag_ == Drag::Resize) && drag_row_ >= 0 && drag_now_ >= 0) {
    const EditorRow& m = rows_[static_cast<std::size_t>(drag_row_)];
    const int from = drag_ == Drag::Move ? drag_now_ : m.offset;
    const int to = drag_ == Drag::Move ? drag_now_ + std::max(m.length, 1) : drag_now_ + 1;
    QPen dashed(highlight, 1.5, Qt::DashLine);
    p.setPen(dashed);
    p.setBrush(Qt::NoBrush);
    for (int at = from; at < to; at = (at / n + 1) * n) {
      const int line = at / n;
      const int end = std::min(to, (line + 1) * n);
      p.drawRoundedRect(span_rect(line, at % n, end - line * n).adjusted(1, 1, -1, -1), 5, 5);
    }
  }
}

bool LayoutMap::event(QEvent* event) {
  if (event->type() != QEvent::ToolTip) return QWidget::event(event);
  const auto* help = static_cast<QHelpEvent*>(event);
  const Hit h = hit(help->pos());
  if (h.row < 0) {
    Tips::hide();
    return true;
  }
  const EditorRow& m = rows_[static_cast<std::size_t>(h.row)];
  const int offset = look_.base + m.offset;
  const QString at = look_.hex ? QStringLiteral("%1%2").arg(offset < 0 ? QStringLiteral("-0x") : QStringLiteral("0x"), QString::number(std::abs(offset), 16)) : QString::number(offset);
  const QString type = QString::fromStdString(m.type_name), size = tr("%n byte(s)", nullptr, m.length);
  Tip tip;
  if (m.name) tip.add_code(QString::fromStdString(*m.name), code_font());
  tip.add(tr("%1 at %2, %3").arg(type, at, size));
  // About the member's part in the line pointed at.
  const int n = per_row(), line = look_.laned ? 0 : h.offset / n, lane = (help->pos().y() - kTop) / kLane;
  const int from = std::max(m.offset, line * n) - line * n, to = std::min(m.offset + std::max(m.length, 1), (line + 1) * n) - line * n;
  Tips::show(this, tip, span_rect(line, from, to, lane).toRect());
  return true;
}

void LayoutMap::mousePressEvent(QMouseEvent* event) {
  if (event->button() != Qt::LeftButton) return QWidget::mousePressEvent(event);
  setFocus(Qt::MouseFocusReason);
  const Hit h = hit(event->position().toPoint());
  press_ = event->position().toPoint();
  drag_ = Drag::None;
  if (h.row < 0) return;
  const EditorRow& m = rows_[static_cast<std::size_t>(h.row)];
  Q_EMIT row_clicked(h.row, (event->modifiers() & Qt::ShiftModifier) != 0);
  if (m.undefined) {
    drag_ = Drag::Range;
    drag_start_ = h.row;
    range_ = std::make_pair(h.row, 1);
  } else if (look_.movable) {
    drag_ = h.edge && look_.resizable ? Drag::Resize : Drag::Move;
    drag_row_ = h.row;
    range_.reset();
  }
  update();
}

void LayoutMap::mouseMoveEvent(QMouseEvent* event) {
  const QPoint at = event->position().toPoint();
  if (drag_ == Drag::None) {
    const Hit h = hit(at);
    setCursor(h.edge && look_.movable && look_.resizable ? Qt::SizeHorCursor : Qt::ArrowCursor);
    return;
  }
  if (drag_ == Drag::Range) {
    const Hit h = hit(at);
    if (h.row < 0) return;
    // Only over undefined bytes in a run.
    int first = std::min(drag_start_, h.row), last = std::max(drag_start_, h.row);
    for (int r = first; r <= last; ++r) {
      if (!rows_[static_cast<std::size_t>(r)].undefined) return;
    }
    range_ = std::make_pair(first, last - first + 1);
    update();
    return;
  }
  if ((at - press_).manhattanLength() < 4) return;
  const EditorRow& m = rows_[static_cast<std::size_t>(drag_row_)];
  if (drag_ == Drag::Move) {
    // Snapped to its alignment.
    const int grab = offset_at(press_) - m.offset;
    int to = std::max(0, offset_at(at) - grab);
    const int align = look_.alignment ? std::max(1, look_.alignment(m.type)) : 1;
    to = (to + align / 2) / align * align;
    drag_now_ = to;
  } else {
    drag_now_ = std::max(m.offset, offset_at(at));
  }
  update();
}

void LayoutMap::mouseReleaseEvent(QMouseEvent* event) {
  const Drag was = std::exchange(drag_, Drag::None);
  const int row = drag_row_, now = drag_now_;
  drag_row_ = drag_now_ = -1;
  update();
  if (row < 0 || now < 0) return;
  const EditorRow& m = rows_[static_cast<std::size_t>(row)];
  if (was == Drag::Move && now != m.offset) Q_EMIT moved(row, now, (event->modifiers() & Qt::ShiftModifier) != 0);
  if (was == Drag::Resize && now + 1 - m.offset != m.length) Q_EMIT resized(row, now + 1 - m.offset);
}

void LayoutMap::keyPressEvent(QKeyEvent* event) {
  // Typing over a range of undefined bytes starts a type for it.
  if (range_ && !event->text().isEmpty() && event->text().front().isPrint()) {
    Q_EMIT type_wanted(range_->first, range_->second, event->text());
    return;
  }
  QWidget::keyPressEvent(event);
}

}  // namespace geryon::ui
