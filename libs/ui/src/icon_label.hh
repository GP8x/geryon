#pragma once

#include <QIcon>
#include <QLabel>
#include <QString>
#include <QVariant>

#include <string_view>

#include "geryon/ui/icons.hh"
#include "geryon/ui/theme_manager.hh"

namespace geryon::ui {

/// Puts the icon `name` in `label`, `px` a side, in the color `token` names, and paints it again
/// in the new color when the theme changes: a label's picture doesn't follow it by itself. Called
/// again, it changes the icon.
inline void set_label_icon(QLabel* label, std::string_view name, int px, std::string_view token = "ui.icon") {
  const auto text = [](std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); };
  const bool first = !label->property("icon_name").isValid();
  label->setProperty("icon_name", text(name));
  label->setProperty("icon_token", text(token));
  label->setProperty("icon_px", px);
  const auto paint = [label] {
    const int side = label->property("icon_px").toInt();
    const QIcon glyph = icon(label->property("icon_name").toString().toStdString(), label->property("icon_token").toString().toStdString());
    label->setPixmap(glyph.pixmap(QSize(side, side), label->devicePixelRatioF()));
  };
  paint();
  if (ThemeManager* tm = ThemeManager::instance(); first && tm != nullptr) QObject::connect(tm, &ThemeManager::changed, label, paint);
}

/// The same for an icon that's made already, as a command's is.
inline void set_label_icon(QLabel* label, const QIcon& glyph, int px) {
  const auto paint = [label, glyph, px] { label->setPixmap(glyph.pixmap(QSize(px, px), label->devicePixelRatioF())); };
  paint();
  if (ThemeManager* tm = ThemeManager::instance(); tm != nullptr) QObject::connect(tm, &ThemeManager::changed, label, paint);
}

}  // namespace geryon::ui
