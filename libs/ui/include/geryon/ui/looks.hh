#pragma once

#include <QColor>
#include <QIcon>

#include <cstdint>
#include <string_view>

class QAbstractButton;
class QPushButton;
class QWidget;

namespace geryon::ui {

class ThemeManager;

/// A color as it's used, the way the style sheet writes it between braces, so what the sheet
/// draws and what a widget paints itself are the same:
///   ui.accent               the theme's token
///   ui.accent/18            at 18 % opacity
///   ui.accent/18@ui.panel   that laid over another token, opaque
///   ui.accent:hover         a fill in that color under the pointer; ":press", pressed
///   ui.accent:ink           what's written on such a fill
///   ui.accent:on@ui.panel   words in that color, readable on a tint of it (to 25 %) over the other
///   hover, press            the layer a control without a fill of its own gets
[[nodiscard]] QColor look(std::string_view how);
[[nodiscard]] QColor look(const ThemeManager& theme, std::string_view how);

/// A color of the code's text on something else than its page (what's selected, a match, the
/// current line): itself where it reads there, else halfway to the code's plain text.
[[nodiscard]] QColor on_ground(const QColor& color, const QColor& ground);

/// The corner between a code view's two scroll bars, in the page's color.
[[nodiscard]] QWidget* code_corner(QWidget* view);

/// What a push button is for. Each kind has its five looks (at rest, under the pointer, pressed, on
/// and off) in the style sheet, by the properties set_kind() gives the button.
enum class ButtonKind : std::uint8_t {
  Plain,    ///< outlined: one of the acts there are
  Primary,  ///< filled with the accent: the act a form or a card is for, one of them at most
  Ai,       ///< filled with the Assistant's color, in Primary's place where the act is the AI's
  Danger,   ///< filled red: what can't be taken back
  Lose,     ///< outlined red: beside another, the act that loses something
  Quiet,    ///< words alone: the way out, or what's seldom used
  Link,     ///< words in the accent, in a line of text or at a list's foot
};
void set_kind(QPushButton* button, ButtonKind kind);
/// The color of an icon on a button of the kind, as icon() takes it.
[[nodiscard]] std::string_view icon_ink(ButtonKind kind);
[[nodiscard]] ButtonKind button_kind(const QAbstractButton* button);
/// The one button a form or a card is for (Enter's), or plain again.
void set_primary(QPushButton* button, bool primary = true);

/// The color of what's written on a button now, for one that paints its own words, icon or keys.
[[nodiscard]] QColor button_ink(const QAbstractButton* button);
/// The fill of a filled button (Primary, Ai, Danger) as it is now; invalid for the others.
[[nodiscard]] QColor button_fill(const QAbstractButton* button);
/// A button's key caps (paint_key_caps()): on a filled one a shade off its fill, dim with it while
/// it's off; on another, raised.
struct CapColors {
  QColor face, edge, ink;
};
[[nodiscard]] CapColors cap_colors(const QAbstractButton* button);

/// An icon that takes another color under the pointer, on a flat button whose fill changes there
/// (Close, which turns red). The colors are look()'s.
[[nodiscard]] QIcon icon_with_hover(std::string_view name, std::string_view color, std::string_view hovered);

/// Reads the style sheet again for a widget whose property a rule depends on has changed.
void restyle(QWidget* w);

}  // namespace geryon::ui
