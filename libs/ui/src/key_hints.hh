#pragma once

#include <QFont>
#include <QFontMetrics>
#include <QPainter>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <algorithm>
#include <cmath>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

/// The keys an edit takes and what they do, a dot between each: "Enter rename · Esc cancel".
class KeyHints final : public QWidget {
 public:
  using Hints = std::vector<std::pair<QStringList, QString>>;

  explicit KeyHints(QWidget* parent) : QWidget(parent) { setFocusPolicy(Qt::NoFocus); }

  void set_hints(Hints hints) {
    hints_ = std::move(hints);
    QStringList words;
    for (const auto& [caps, act] : hints_) words << caps.join(QLatin1Char('+')) + QLatin1Char(' ') + act;
    setAccessibleName(words.join(QStringLiteral(", ")));
    updateGeometry();
    update();
  }

  [[nodiscard]] QSize sizeHint() const override {
    const QFont small = caps_font();
    const QFontMetrics fm(small);
    double w = 0, h = fm.height();
    for (std::size_t i = 0; i < hints_.size(); ++i) {
      const QSizeF caps = key_caps_size(hints_[i].first, small);
      w += caps.width() + space(Space::XS) + fm.horizontalAdvance(hints_[i].second);
      if (i + 1 < hints_.size()) w += fm.horizontalAdvance(separator());
      h = std::max(h, caps.height());
    }
    return {static_cast<int>(std::ceil(w)), static_cast<int>(std::ceil(h))};
  }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, sizeHint().height()}; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QFont small = caps_font();
    const QFontMetrics fm(small);
    const QColor words = color("ui.secondary_text", QPalette::PlaceholderText);
    double x = 0;
    for (std::size_t i = 0; i < hints_.size(); ++i) {
      const auto& [caps, act] = hints_[i];
      const QSizeF size = key_caps_size(caps, small);
      paint_key_caps(p, QPointF(x, (height() - size.height()) / 2), size.height() - 1, caps, small, color("ui.raised", QPalette::Button),
                     color("ui.control_border", QPalette::Mid), color("ui.status_text", QPalette::Text));
      x += size.width() + space(Space::XS);
      QString text = act;
      if (i + 1 < hints_.size()) text += separator();
      p.setFont(small);
      p.setPen(words);
      p.drawText(QRectF(x, 0, fm.horizontalAdvance(text) + 1, height()), Qt::AlignVCenter | Qt::AlignLeft, text);
      x += fm.horizontalAdvance(text);
    }
  }

 private:
  static QString separator() { return QStringLiteral("  ·  "); }

  [[nodiscard]] QFont caps_font() const {
    QFont f = role_font(TextRole::Small, font());
    f.setCapitalization(QFont::MixedCase);
    return f;
  }
  [[nodiscard]] QColor color(std::string_view name, QPalette::ColorRole fallback) const {
    if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
    return palette().color(fallback);
  }

  Hints hints_;
};

}  // namespace geryon::ui
