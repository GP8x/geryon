#pragma once

#include <QImage>
#include <QMargins>
#include <string_view>

class QWidget;

namespace geryon::ui {

/// Room round a menu, or any card that drops down, for its shadow.
inline constexpr QMargins kMenuShadowRoom{12, 6, 12, 16};
inline constexpr int kMenuShadowBlur = 12;  ///< px the shadow fades over
inline constexpr int kMenuShadowDrop = 4;   ///< px it falls below what casts it

/// A soft shadow for a widget of `size`: the rounded rectangle `shape` (in the widget's
/// coordinates) moved down by `drop`, blurred over `blur` px, in `color`, at `dpr`.
[[nodiscard]] QImage drop_shadow(QSize size, QRect shape, double radius, int blur, int drop, const QColor& color, qreal dpr);

/// Makes `w`, a window of its own, see-through outside its card, for a shadow there. It has to be
/// asked for before the window is made: false once it is, and the card fills the window then.
bool float_on_shadow(QWidget* w);
[[nodiscard]] bool floats(const QWidget& w);
/// Paints a card that floats: its shadow in the room round it, the floating surface, its edge in
/// the color `edge`.
void paint_float_card(QWidget* w, const QRect& card, std::string_view edge = "ui.control_border");

}  // namespace geryon::ui
