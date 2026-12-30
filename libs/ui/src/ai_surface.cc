#include "geryon/ui/ai_surface.hh"

#include <QAction>
#include <QPointer>
#include <QWidget>

#include <utility>

#include "geryon/ui/commands.hh"

namespace geryon::ui {

namespace {

/// Holds a registration: a child of what it registers, so it goes when that does.
class HeldSurface final : public QObject {
 public:
  HeldSurface(QObject* parent, AiSurfaces::Registration registration) : QObject(parent), registration_(std::move(registration)) {}

 private:
  AiSurfaces::Registration registration_;
};

}  // namespace

void hold_ai_surface(AiSurfaces& surfaces, QObject* owner, AiSurfaces::Surface surface) {
  if (owner == nullptr) return;
  new HeldSurface(owner, surfaces.add(std::move(surface)));
}

void hold_ai_widget(AiSurfaces& surfaces, QWidget* widget, std::string id, AiSurfaceKind kind, std::function<bool()> wanted) {
  if (widget == nullptr) return;
  const QPointer<QWidget> w(widget);
  hold_ai_surface(surfaces, widget,
                  {std::move(id), kind,
                   [w, wanted = std::move(wanted)](bool on) {
                     if (w != nullptr) w->setVisible(on && (!wanted || wanted()));
                   },
                   [w] { return shows(w); }});
}

void hold_ai_command(AiSurfaces& surfaces, QAction* action) {
  if (action == nullptr) return;
  const QPointer<QAction> a(action);
  hold_ai_surface(surfaces, action,
                  {"command:" + CommandRegistry::id_of(action).toStdString(), AiSurfaceKind::Command,
                   [a](bool on) {
                     if (a != nullptr) a->setVisible(on);
                   },
                   [a] { return a != nullptr && a->isVisible(); }});
}

bool shows(const QWidget* widget) {
  if (widget == nullptr) return false;
  // A closed panel is a window of its own, hidden.
  const QWidget* window = widget->window();
  return !window->isHidden() && (window == widget || widget->isVisibleTo(window));
}

bool is_ai_setting(std::string_view key) {
  return (key.starts_with("ai.") && key != "ai.enabled") || key.starts_with("overlays.ai_highlight.");
}

bool is_ai_command(const QString& id, const QString& category, const QString& ai_category) {
  // What acts on the marks: they describe the program, and reach nothing outside it.
  static const QStringList marks{QStringLiteral("ai.mark_reviewed"), QStringLiteral("ai.mark_mine"), QStringLiteral("ai.revert"),
                                 QStringLiteral("ai.next_unreviewed"), QStringLiteral("ai.previous_unreviewed")};
  if (category == ai_category) return !marks.contains(id);
  // The Assistant's own (its toggle, Review, Float) show with Review alone too: AiCommands says.
  static const QStringList elsewhere{QStringLiteral("edit.translate_ai"), QStringLiteral("type_editor.ask_ai"), QStringLiteral("enum_editor.ask_ai"),
                                     QStringLiteral("nav.next_range.ai_highlight"), QStringLiteral("nav.previous_range.ai_highlight")};
  if (elsewhere.contains(id)) return true;
  // A setting's: "settings.toggle.<key>", "settings.set.<key>.<value>".
  for (const QLatin1String prefix : {QLatin1String("settings.toggle."), QLatin1String("settings.set.")}) {
    if (id.startsWith(prefix)) return is_ai_setting(id.sliced(prefix.size()).toStdString());
  }
  return false;
}

}  // namespace geryon::ui
