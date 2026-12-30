#pragma once

#include <QString>

#include <functional>
#include <string>
#include <string_view>

#include "geryon/ui_core/ai_surfaces.hh"

class QAction;
class QObject;
class QWidget;

namespace geryon::ui {

/// Registers a surface of the AI for as long as `owner` lives.
void hold_ai_surface(AiSurfaces& surfaces, QObject* owner, AiSurfaces::Surface surface);

/// Registers a widget of the AI: hidden while the AI is off; while it's on, shown as `wanted` says
/// (always, without it). Whatever else shows it should check that the registry is on.
void hold_ai_widget(AiSurfaces& surfaces, QWidget* widget, std::string id, AiSurfaceKind kind = AiSurfaceKind::Control, std::function<bool()> wanted = {});

/// Registers a command of the AI: hidden while the AI is off, and its keys with it.
void hold_ai_command(AiSurfaces& surfaces, QAction* action);

/// Whether a widget shows: its window is shown, and nothing between hides it.
[[nodiscard]] bool shows(const QWidget* widget);

/// Whether a setting is the AI's, and so absent while it's off: those of the AI's section but for
/// the switch itself, and the layer the AI highlights with. The marks of AI work stay, as the
/// marks do.
[[nodiscard]] bool is_ai_setting(std::string_view key);

/// Whether a command belongs to the AI, and so goes with the switch: those of the AI's category
/// but for the ones that act on the marks of AI work already in the program (which stay, as the
/// marks do); the AI's commands filed under another category; and the AI's settings, but for the
/// switch itself. `ai_category` is the AI's category as the window titles it.
[[nodiscard]] bool is_ai_command(const QString& id, const QString& category, const QString& ai_category);

}  // namespace geryon::ui
