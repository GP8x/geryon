#include "geryon/ui/looks.hh"

#include <QAbstractButton>
#include <QApplication>
#include <QPalette>
#include <QPushButton>
#include <QStyle>
#include <QVariant>

#include <charconv>
#include <string>

#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/looks.hh"

namespace geryon::ui {

namespace {

Rgba rgba(const QColor& c) {
  return {static_cast<std::uint8_t>(c.red()), static_cast<std::uint8_t>(c.green()), static_cast<std::uint8_t>(c.blue()), static_cast<std::uint8_t>(c.alpha())};
}
QColor qcolor(Rgba c) { return QColor(c.r, c.g, c.b, c.a); }

/// The strongest tint of a color that words in it are read on: what is on, under the pointer.
constexpr double kOnTint = 0.25;

/// What's written on a fill in the token's color: the theme's own on the accent, else the window's
/// color, or black or white where that reads better.
Rgba ink_on(const ThemeManager& t, std::string_view token) {
  return token == "ui.accent" ? rgba(t.color("ui.accent_text")) : readable_on(rgba(t.color(token)), rgba(t.color("ui.window")));
}

std::string_view tone_of(ButtonKind kind) {
  switch (kind) {
    case ButtonKind::Primary: return "ui.accent";
    case ButtonKind::Ai: return "ui.ai";
    case ButtonKind::Danger: return "ui.error";
    default: return {};
  }
}

}  // namespace

QColor look(std::string_view how) {
  const ThemeManager* t = ThemeManager::instance();
  return t != nullptr ? look(*t, how) : QColor();
}

QColor look(const ThemeManager& t, std::string_view how) {
  if (how == "hover" || how == "press") {
    QColor layer = t.color("ui.text");
    layer.setAlphaF(static_cast<float>(how == "hover" ? kHoverLayer : kPressLayer));
    return layer;
  }
  const std::size_t under_at = how.find('@');
  const std::string_view under = under_at == std::string_view::npos ? std::string_view() : how.substr(under_at + 1);
  how = how.substr(0, under_at);
  if (const std::size_t colon = how.find(':'); colon != std::string_view::npos) {
    const std::string_view token = how.substr(0, colon);
    const std::string_view as = how.substr(colon + 1);
    const Rgba fill = rgba(t.color(token));
    if (as == "hover") return qcolor(hovered(fill, ink_on(t, token)));
    if (as == "press") return qcolor(pressed(fill, ink_on(t, token)));
    if (as == "on") return qcolor(legible(fill, mixed(fill, rgba(t.color(under)), kOnTint)));
    return qcolor(ink_on(t, token));
  }
  const std::size_t slash = how.find('/');
  QColor c = t.color(how.substr(0, slash));
  if (slash != std::string_view::npos) {
    int percent = 100;
    std::from_chars(how.data() + slash + 1, how.data() + how.size(), percent);
    c.setAlphaF(static_cast<float>(c.alphaF() * percent / 100.0));
  }
  return under.empty() ? c : qcolor(mixed(rgba(c), rgba(t.color(under)), c.alphaF()));
}

QColor on_ground(const QColor& color, const QColor& ground) {
  const ThemeManager* t = ThemeManager::instance();
  return t != nullptr ? qcolor(on_ground(rgba(color), rgba(ground), rgba(t->color("code.text")))) : color;
}

QWidget* code_corner(QWidget* view) {
  auto* corner = new QWidget(view);
  corner->setObjectName(QStringLiteral("CodeCorner"));
  corner->setAttribute(Qt::WA_StyledBackground);
  return corner;
}

void restyle(QWidget* w) {
  w->style()->unpolish(w);
  w->style()->polish(w);
  w->update();
}

void set_kind(QPushButton* button, ButtonKind kind) {
  const auto flag = [&](const char* name, bool on) {
    if (on || button->property(name).isValid()) button->setProperty(name, on);
  };
  flag("primary", kind == ButtonKind::Primary);
  flag("quiet", kind == ButtonKind::Quiet);
  flag("link", kind == ButtonKind::Link);
  const char* tone = kind == ButtonKind::Ai ? "ai" : kind == ButtonKind::Danger ? "danger" : kind == ButtonKind::Lose ? "lose" : nullptr;
  button->setProperty("tone", tone != nullptr ? QVariant(QString::fromLatin1(tone)) : QVariant());
  restyle(button);
}

ButtonKind button_kind(const QAbstractButton* button) {
  // With more than one of them, the one whose rules come last in the sheet, as there.
  if (const QVariant link = button->property("link"); link.userType() == QMetaType::Bool && link.toBool()) return ButtonKind::Link;
  if (button->property("quiet").toBool()) return ButtonKind::Quiet;
  const QString tone = button->property("tone").toString();
  if (tone == QLatin1String("lose")) return ButtonKind::Lose;
  if (tone == QLatin1String("danger")) return ButtonKind::Danger;
  if (tone == QLatin1String("ai")) return ButtonKind::Ai;
  if (button->property("primary").toBool()) return ButtonKind::Primary;
  const auto* push = qobject_cast<const QPushButton*>(button);
  return push != nullptr && push->isDefault() ? ButtonKind::Primary : ButtonKind::Plain;
}

std::string_view icon_ink(ButtonKind kind) {
  switch (kind) {
    case ButtonKind::Primary: return "ui.accent:ink";
    case ButtonKind::Ai: return "ui.ai:ink";
    case ButtonKind::Danger: return "ui.error:ink";
    case ButtonKind::Lose: return "ui.error";
    case ButtonKind::Link: return "ui.link";
    default: return "ui.icon";
  }
}

void set_primary(QPushButton* button, bool primary) { set_kind(button, primary ? ButtonKind::Primary : ButtonKind::Plain); }

QColor button_fill(const QAbstractButton* button) {
  const std::string_view tone = tone_of(button_kind(button));
  const ThemeManager* t = ThemeManager::instance();
  if (tone.empty() || t == nullptr) return {};
  if (!button->isEnabled()) return look(*t, std::string(tone) + "/45@ui.floating");
  return look(*t, std::string(tone) + (button->isDown() ? ":press" : button->underMouse() ? ":hover" : "/100"));
}

QColor button_ink(const QAbstractButton* button) {
  const ThemeManager* t = ThemeManager::instance();
  if (t == nullptr) return button->palette().color(QPalette::ButtonText);
  const ButtonKind kind = button_kind(button);
  if (const std::string_view tone = tone_of(kind); !tone.empty()) {
    const QColor ink = look(*t, std::string(tone) + ":ink");
    return button->isEnabled() ? ink : qcolor(mixed(rgba(ink), rgba(button_fill(button)), 0.6));
  }
  if (!button->isEnabled()) return t->color("ui.disabled_text");
  const bool lit = button->underMouse() || button->isDown();
  switch (kind) {
    case ButtonKind::Lose: return t->color("ui.error");
    case ButtonKind::Quiet: return t->color(lit ? "ui.text" : "ui.secondary_text");
    case ButtonKind::Link: return t->color("ui.link");
    default: return t->color("ui.button_text");
  }
}

CapColors cap_colors(const QAbstractButton* button) {
  const QColor ink = button_ink(button);
  if (const QColor fill = button_fill(button); fill.isValid()) return {qcolor(mixed(rgba(ink), rgba(fill), 0.16)), qcolor(mixed(rgba(ink), rgba(fill), 0.34)), ink};
  return {look("ui.raised"), look("ui.control_border"), look(button->isEnabled() ? "ui.secondary_text" : "ui.disabled_text")};
}

}  // namespace geryon::ui
