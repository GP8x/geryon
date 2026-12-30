#include "geryon/ui/commands.hh"

#include <QAbstractSpinBox>
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLineEdit>
#include <QMenuBar>
#include <QPlainTextEdit>
#include <QTextEdit>
#include <QWidget>

#include <algorithm>
#include <map>

#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"

namespace geryon::ui {

namespace {
constexpr const char* kIdProperty = "geryon.command";
constexpr const char* kCategoryProperty = "geryon.category";
constexpr const char* kRegistryProperty = "geryon.registry";

/// Whether `w` is being typed in and has a use for the key itself: a letter, Delete, Home.
bool typed_there(QWidget* w, const QKeyEvent& key) {
  bool typing = false;
  if (const auto* line = qobject_cast<const QLineEdit*>(w)) typing = !line->isReadOnly();
  if (const auto* text = qobject_cast<const QPlainTextEdit*>(w)) typing = !text->isReadOnly();
  if (const auto* text = qobject_cast<const QTextEdit*>(w)) typing = !text->isReadOnly();
  if (const auto* number = qobject_cast<const QAbstractSpinBox*>(w)) typing = !number->isReadOnly();
  if (const auto* choice = qobject_cast<const QComboBox*>(w)) typing = choice->isEditable();
  if (!typing) return false;
  // Asked as Qt asks it, with a key of its own.
  QKeyEvent asked(QEvent::ShortcutOverride, key.key(), key.modifiers(), key.text(), key.isAutoRepeat());
  asked.ignore();
  static_cast<QObject*>(w)->event(&asked);
  return asked.isAccepted();
}
}  // namespace

CommandRegistry::CommandRegistry(QWidget* host) : QObject(host), host_(host) {
  if (qApp == nullptr) return;
  // Panel commands ahead of window-wide ones with their keys: see eventFilter.
  qApp->installEventFilter(this);
  connect(qApp, &QApplication::focusChanged, this, [this](QWidget* was, QWidget* now) {
    if (qobject_cast<QMenuBar*>(now) != nullptr) before_menu_ = was;
  });
}

QWidget* CommandRegistry::keys() const {
  QWidget* has = QApplication::focusWidget();
  return qobject_cast<QMenuBar*>(has) != nullptr ? before_menu_.data() : has;
}

bool CommandRegistry::eventFilter(QObject* watched, QEvent* event) {
  const QEvent::Type type = event->type();
  if (type != QEvent::ShortcutOverride && type != QEvent::KeyPress) return false;
  auto* w = qobject_cast<QWidget*>(watched);
  if (w == nullptr || w != QApplication::focusWidget() || host_ == nullptr || w->window() != host_->window()) return false;
  auto* key = static_cast<QKeyEvent*>(event);
  const int combined = key->keyCombination().toCombined();
  if (type == QEvent::KeyPress) {
    if (pending_ == nullptr) say_why_off(w, *key);
    // The key Qt was told the panel wants: its command runs.
    if (pending_ == nullptr || combined != pending_key_) return false;
    const QPointer<QAction> run = std::exchange(pending_, nullptr);
    if (run != nullptr && run->isEnabled()) run->trigger();
    return true;
  }
  pending_ = nullptr;
  // Typing in a field comes before any command: "char" in a cell isn't Clear, then the rest.
  if (typed_there(w, *key)) return false;
  const QKeySequence pressed(key->keyCombination());
  // The command of the innermost scope holding the focus that has the key: a type editor tab's
  // ahead of the editor area's, which holds it.
  QAction* local = nullptr;
  int deepest = -1, matching = 0;
  for (const auto& [a, scope] : scoped_) {
    if (a == nullptr || scope == nullptr || !a->isEnabled() || (scope != w && !scope->isAncestorOf(w))) continue;
    if (!a->shortcuts().contains(pressed)) continue;
    ++matching;
    int depth = 0;
    for (const QWidget* up = scope; up != nullptr; up = up->parentWidget()) ++depth;
    if (depth > deepest) {
      deepest = depth;
      local = a;
    }
  }
  if (local == nullptr) return false;
  // Only where another command has the key too (window-wide, or of a scope around this one), which
  // Qt would find ambiguous; otherwise Qt's own shortcuts run it.
  const bool shadowed = matching > 1 || std::ranges::any_of(actions_, [&](const QAction* g) {
                          return g != local && g->shortcutContext() == Qt::WindowShortcut && g->shortcuts().contains(pressed);
                        });
  if (!shadowed) return false;
  pending_ = local;
  pending_key_ = combined;
  event->accept();  // the focus widget is sent the key press, which runs the panel's command
  return true;
}

QAction* CommandRegistry::add(const QString& id, const QString& title, const QString& category,
                              std::function<void()> run, std::string_view icon_name, QWidget* scope) {
  auto* a = new QAction(title, scope != nullptr ? scope : host_);
  if (!icon_name.empty()) a->setIcon(icon(icon_name));
  connect(a, &QAction::triggered, this, [this, a, run = std::move(run)] {
    if (const QString why = missing(a, keys()); !why.isEmpty()) {
      if (a->isCheckable()) a->setChecked(!a->isChecked());  // it stays as it was
      return refuse(*a, why);
    }
    const QPointer<QAction> still(a);
    run();
    if (still != nullptr && a->property(kSaysState).toBool()) notify(host_, a->isChecked() ? tr("%1: on").arg(name_of(a)) : tr("%1: off").arg(name_of(a)));
  });
  add_action(id, category, a, scope);
  return a;
}

void CommandRegistry::add_action(const QString& id, const QString& category, QAction* a, QWidget* scope) {
  a->setProperty(kIdProperty, id);
  a->setProperty(kCategoryProperty, category);
  a->setProperty(kRegistryProperty, QVariant::fromValue<QObject*>(this));
  if (scope != nullptr) {
    a->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    scope->addAction(a);  // its keys work while focus is in the scope
    scoped_.emplace_back(a, scope);
  } else {
    a->setShortcutContext(Qt::WindowShortcut);
    host_->addAction(a);  // its keys work wherever focus is in the window
  }
  actions_.push_back(a);
  Q_EMIT added(a);
}

void CommandRegistry::extend_scope(const QString& id, QWidget* scope) {
  QAction* a = action(id);
  if (a == nullptr || scope == nullptr) return;
  a->setShortcutContext(Qt::WidgetWithChildrenShortcut);
  scope->addAction(a);
  std::erase_if(scoped_, [](const auto& entry) { return entry.first == nullptr || entry.second == nullptr; });
  scoped_.emplace_back(a, scope);
}

QAction* CommandRegistry::action(const QString& id) const {
  for (QAction* a : actions_) {
    if (id_of(a) == id) return a;
  }
  // A command renamed, named by its former id (a setting's menu, a script, --command).
  const std::string named = id.toStdString();
  const std::string_view current = current_command_id(named);
  if (current == named) return nullptr;
  const QString now = QString::fromUtf8(current.data(), static_cast<qsizetype>(current.size()));
  for (QAction* a : actions_) {
    if (id_of(a) == now) return a;
  }
  return nullptr;
}

void CommandRegistry::remove(const QString& id) {
  for (auto it = actions_.begin(); it != actions_.end(); ++it) {
    if (id_of(*it) != id) continue;
    QAction* gone = *it;
    actions_.erase(it);
    delete gone;  // it leaves every menu and toolbar it was in
    return;
  }
}

QString CommandRegistry::id_of(const QAction* a) { return a->property(kIdProperty).toString(); }
QString CommandRegistry::category_of(const QAction* a) { return a->property(kCategoryProperty).toString(); }

QString CommandRegistry::name_of(const QAction* a) {
  QString name = a->text().remove(QLatin1Char('&'));
  if (name.endsWith(QChar(0x2026))) name.chop(1);
  return name;
}

void CommandRegistry::set_need(const QString& ids, const QString& need, std::function<bool(QWidget* keys)> met) {
  const auto after = std::ranges::upper_bound(needs_, ids.size(), {}, [](const Need& n) { return n.ids.size(); });
  needs_.insert(after, {ids, need, std::move(met)});
}

void CommandRegistry::set_needs(std::initializer_list<const char*> ids, const QString& need, const std::function<bool()>& met) {
  for (const char* id : ids) set_need(QString::fromLatin1(id), need, [met](QWidget*) { return met(); });
}

QString CommandRegistry::missing(const QAction* action, QWidget* keys) const {
  const QString id = id_of(action);
  for (const Need& n : needs_) {
    const bool all = n.ids.endsWith(QLatin1Char('.')) || n.ids.endsWith(QLatin1Char('_'));
    if ((all ? id.startsWith(n.ids) : id == n.ids) && !n.met(keys)) return n.words;
  }
  return {};
}

QString CommandRegistry::why_off(const QAction* action, QWidget* keys) const {
  if (action->isEnabled()) return missing(action, keys);
  if (const QString why = action->property(kWhyOff).toString(); !why.isEmpty()) return why;
  const QString why = why_ ? why_(action) : QString();
  return why.isEmpty() ? tr("not now") : why;
}

QString CommandRegistry::why_off(const QAction* action) {
  const auto* of = qobject_cast<const CommandRegistry*>(action->property(kRegistryProperty).value<QObject*>());
  return of != nullptr ? of->why_off(action, of->keys()) : QString();
}

void CommandRegistry::refuse(const QAction& action, const QString& why) const { notify_refusal(host_, tr("%1: %2").arg(name_of(&action), why)); }

void CommandRegistry::say_why_off(QWidget* pressed_in, const QKeyEvent& key) const {
  // A plain letter or an arrow has uses of its own in a list; a function key and one held with
  // Ctrl or Alt are for a command.
  const bool command = (key.modifiers() & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier)) != 0 || (key.key() >= Qt::Key_F1 && key.key() <= Qt::Key_F35);
  if (!command || key.isAutoRepeat() || typed_there(pressed_in, key)) return;
  const QKeySequence pressed(key.keyCombination());
  for (const QAction* a : actions_) {
    if (a->isEnabled() || !a->isVisible() || !a->shortcuts().contains(pressed)) continue;
    const bool here = a->shortcutContext() == Qt::WindowShortcut || std::ranges::any_of(scoped_, [&](const auto& entry) {
                        return entry.first == a && entry.second != nullptr && (entry.second == pressed_in || entry.second->isAncestorOf(pressed_in));
                      });
    if (here) return refuse(*a, why_off(a, pressed_in));
  }
}

std::vector<std::string> CommandRegistry::apply(const Bindings& bindings) {
  std::vector<std::string> problems;
  struct User {
    QString id;
    const QObject* scope;  // null for the whole window
  };
  std::map<QString, std::vector<User>> users;  // portable key text -> commands
  for (QAction* a : actions_) {
    const QString id = id_of(a);
    QList<QKeySequence> keys;
    if (auto it = bindings.find(id.toStdString()); it != bindings.end()) {
      for (const std::string& text : it->second) {
        const QKeySequence k = QKeySequence::fromString(QString::fromStdString(text), QKeySequence::PortableText);
        if (k.isEmpty()) {
          problems.push_back(id.toStdString() + ": can't read key \"" + text + "\"");
          continue;
        }
        keys.push_back(k);
        users[k.toString(QKeySequence::PortableText)].push_back({id, a->shortcutContext() == Qt::WindowShortcut ? nullptr : a->parent()});
      }
    }
    a->setShortcuts(keys);
  }
  for (const auto& [key, those] : users) {
    // Commands of different panels share keys: only one of them has the focus. A panel's own
    // command shadows a window-wide one while the panel has it.
    const bool clash = std::ranges::any_of(those, [&](const User& u) {
      return std::ranges::any_of(those, [&](const User& v) { return u.id != v.id && u.scope == v.scope; });
    });
    if (!clash) continue;
    std::string list;
    for (const User& u : those) list += (list.empty() ? "" : ", ") + u.id.toStdString();
    problems.push_back(key.toStdString() + " is bound to several commands: " + list);
  }
  Q_EMIT keys_changed();
  return problems;
}

}  // namespace geryon::ui
