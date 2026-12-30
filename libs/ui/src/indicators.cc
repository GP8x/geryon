#include "geryon/ui/indicators.hh"

#include <QFont>
#include <QFontMetricsF>
#include <QGuiApplication>
#include <QMetaObject>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QPen>

#include <algorithm>
#include <cmath>

#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

std::size_t slot_of(program::Provenance state) {
  return static_cast<std::size_t>(state) - static_cast<std::size_t>(program::Provenance::Guess);
}

Indicator::Line line_of(const std::string& text) {
  if (text == "dotted") return Indicator::Line::Dotted;
  if (text == "dashed") return Indicator::Line::Dashed;
  if (text == "solid") return Indicator::Line::Solid;
  if (text == "wavy") return Indicator::Line::Wavy;
  return Indicator::Line::None;
}

Indicator::Glyph glyph_of(const std::string& text) {
  if (text == "superscript") return Indicator::Glyph::Superscript;
  if (text == "inline") return Indicator::Glyph::Inline;
  return Indicator::Glyph::None;
}

}  // namespace

Indicators::Indicators(settings::Store& store, QObject* parent) : QObject(parent), store_(store) {
  read();
  subscription_ = store_.subscribe([this](const std::vector<std::string>& names) {
    if (std::ranges::none_of(names, [](const std::string& key) { return key.starts_with("indicators."); })) return;
    QMetaObject::invokeMethod(this, [this] {
      read();
      Q_EMIT changed();
    }, Qt::QueuedConnection);
  });
  if (auto* themes = ThemeManager::instance()) {
    connect(themes, &ThemeManager::changed, this, [this] {
      read();
      Q_EMIT changed();
    });
  }
}

void Indicators::read() {
  struct Source {
    const keys::IndicatorKeys& keys;
    std::string_view token;
  };
  const Source sources[] = {{keys::indicators_guess, "provenance.guess"},
                            {keys::indicators_ai_unreviewed, "ai.unreviewed"},
                            {keys::indicators_ai_reviewed, "ai.reviewed"}};
  const ThemeManager* themes = ThemeManager::instance();
  for (std::size_t i = 0; i < states_.size(); ++i) {
    const keys::IndicatorKeys& k = sources[i].keys;
    Indicator& state = states_[i];
    state.underline = line_of(store_.get(k.underline));
    state.glyph = glyph_of(store_.get(k.glyph));
    state.symbol = QString::fromStdString(store_.get(k.symbol));
    state.margin = store_.get(k.margin);
    state.overview = store_.get(k.overview);
    state.tree_badge = store_.get(k.tree_badge);
    state.tint = store_.get(k.tint);
    state.background = store_.get(k.background);
    state.status_count = store_.get(k.status_count);
    state.color = themes != nullptr ? themes->color(sources[i].token) : QGuiApplication::palette().color(QPalette::Text);
  }
}

bool Indicators::shown() const { return store_.get(keys::indicators_show); }

const Indicator* Indicators::of(program::Provenance state) const {
  if (!program::marked(state) || !shown()) return nullptr;
  return &states_[slot_of(state)];
}

bool Indicators::use_margin() const {
  return shown() && std::ranges::any_of(states_, [](const Indicator& state) { return state.margin && !state.symbol.isEmpty(); });
}

void Indicators::underline(QPainter& p, const Indicator& indicator, double x, double y, double width) {
  if (indicator.underline == Indicator::Line::None || width <= 0) return;
  QPen pen(indicator.color, 1);
  if (indicator.underline == Indicator::Line::Wavy) {
    QPainterPath wave(QPointF(x, y));
    constexpr double kStep = 2;
    for (int i = 1; i * kStep <= width + kStep; ++i) wave.lineTo(x + std::min(i * kStep, width), y + (i % 2 == 0 ? 0.0 : 1.5));
    p.save();
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    p.drawPath(wave);
    p.restore();
    return;
  }
  pen.setStyle(indicator.underline == Indicator::Line::Dotted   ? Qt::DotLine
               : indicator.underline == Indicator::Line::Dashed ? Qt::DashLine
                                                                : Qt::SolidLine);
  p.save();
  p.setPen(pen);
  p.drawLine(QPointF(x, y), QPointF(x + width, y));
  p.restore();
}

QColor Indicators::background(const Indicator& indicator) {
  QColor faint = indicator.color;
  faint.setAlpha(48);
  return faint;
}

bool Indicators::has_symbol(const Indicator& indicator) {
  return indicator.glyph != Indicator::Glyph::None && !indicator.symbol.isEmpty();
}

void Indicators::symbol(QPainter& p, const Indicator& indicator, const QFont& font, double x, double top, double baseline) {
  QFont small = font;
  if (font.pointSizeF() > 0) {
    small.setPointSizeF(font.pointSizeF() * 0.75);  // lint:allow(raw-size): a mark in the code font's line
  } else {
    small.setPixelSize(std::max(6, font.pixelSize() * 3 / 4));  // lint:allow(raw-size): a mark in the code font's line
  }
  const QFontMetricsF metrics(small);
  p.save();
  p.setFont(small);
  p.setPen(indicator.color);
  p.drawText(QPointF(x, indicator.glyph == Indicator::Glyph::Superscript ? top + metrics.ascent() : baseline), indicator.symbol);
  p.restore();
}

QString Indicators::label(program::Provenance state) {
  switch (state) {
    case program::Provenance::Default: return tr("Default");
    case program::Provenance::Analysis: return tr("Analysis");
    case program::Provenance::Imported: return tr("Imported");
    case program::Provenance::Human: return tr("Human");
    case program::Provenance::Guess: return tr("Guess");
    case program::Provenance::AiUnreviewed: return tr("AI · unreviewed");
    case program::Provenance::AiReviewed: return tr("AI · reviewed");
  }
  return {};
}

QString Indicators::count(program::Provenance state, int names) {
  if (state == program::Provenance::Guess) return tr("%n guess(es)", nullptr, static_cast<int>(names));
  return tr("%1 %2").arg(names).arg(state == program::Provenance::AiReviewed ? tr("reviewed") : tr("unreviewed"));
}

QString Indicators::description(program::Provenance state) {
  switch (state) {
    case program::Provenance::Guess: return tr("A guess. Ghidra shows this name with a ?");
    case program::Provenance::AiUnreviewed: return tr("Named by AI · unreviewed");
    case program::Provenance::AiReviewed: return tr("Named by AI · reviewed");
    default: return {};
  }
}

}  // namespace geryon::ui
