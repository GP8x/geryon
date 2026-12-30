#pragma once

#include <QObject>
#include <QPointer>
#include <QString>

#include <functional>
#include <initializer_list>
#include <string_view>
#include <vector>

#include "geryon/ui_core/keymap.hh"

class QAction;
class QKeyEvent;
class QWidget;

namespace geryon::ui {

/// Every command the GUI offers: menus, toolbars, the rail and Go to anything's list of commands
/// all use the same QActions, and the keymap gives them their keys. Command ids are dotted and
/// stable ("app.command_palette"); keymap files and scripts refer to them. A panel's own command
/// (one with a scope) takes its key while focus is in the panel, ahead of a window-wide command
/// with the same key, as Ghidra's local actions do.
class CommandRegistry : public QObject {
  Q_OBJECT

 public:
  /// A command's property: more words that find it in a list of commands, shown quiet beside its
  /// name ("listing.hover.enabled" for Toggle: Previews on hover).
  static constexpr const char* kAside = "aside";
  /// A command's property: why it's turned off now ("nothing to undo"), said wherever it's listed.
  static constexpr const char* kWhyOff = "why";
  /// A switch's property: nothing on the screen shows its state, so it says it when it's run.
  static constexpr const char* kSaysState = "says_state";

  /// Shortcuts work anywhere in `host`'s window.
  explicit CommandRegistry(QWidget* host);

  /// Registers a command. `icon` is a Lucide icon name, or empty. With a `scope`, its keys
  /// only work while focus is in that widget (a panel's own commands, such as Delete).
  QAction* add(const QString& id, const QString& title, const QString& category, std::function<void()> run,
               std::string_view icon = {}, QWidget* scope = nullptr);
  /// Registers an action created elsewhere (such as a dock panel's toggle).
  void add_action(const QString& id, const QString& category, QAction* action, QWidget* scope = nullptr);
  /// Gives a scoped command another widget its keys work in (each tab of a kind that has its own
  /// commands, such as a type editor's): it goes when the widget does.
  void extend_scope(const QString& id, QWidget* scope);

  /// A command by its id, or by an id it had before it was renamed (current_command_id).
  [[nodiscard]] QAction* action(const QString& id) const;
  /// Takes a command away (a script's, once the script is gone), and deletes its action.
  void remove(const QString& id);
  /// Every command, in registration order.
  [[nodiscard]] const std::vector<QAction*>& actions() const { return actions_; }
  [[nodiscard]] static QString id_of(const QAction* action);
  [[nodiscard]] static QString category_of(const QAction* action);

  /// What the command `ids` needs, or every one whose id starts with it where it ends in "." or
  /// "_", in words that say what to do about it ("open a graph first"), and whether it's there:
  /// `met` is asked with the widget that has the keyboard, or had it until a list of commands or a
  /// menu took it. A command can need several things: what the shortest `ids` ask for is said
  /// first, then in the order they were set, and the rest isn't asked. Run without what it needs,
  /// a command says so and does nothing.
  void set_need(const QString& ids, const QString& need, std::function<bool(QWidget* keys)> met);
  /// The same for several that need one thing.
  void set_needs(std::initializer_list<const char*> ids, const QString& need, const std::function<bool()>& met);
  /// What a command needs that isn't there; empty when it has all it needs.
  [[nodiscard]] QString missing(const QAction* action, QWidget* keys) const;
  /// Says why a command is turned off where its kWhyOff doesn't.
  void set_why(std::function<QString(const QAction*)> why) { why_ = std::move(why); }
  /// Why a command can't run now: what it needs that isn't there, or why it's turned off. Empty
  /// when it can.
  [[nodiscard]] QString why_off(const QAction* action, QWidget* keys) const;
  /// The same for a menu's row, whichever registry the action is of; empty for an action of none.
  [[nodiscard]] static QString why_off(const QAction* action);
  /// The widget with the keyboard; what had it, while the menu bar is worked with the keys.
  [[nodiscard]] QWidget* keys() const;
  /// A command's name in a sentence: without the "…" of one that asks for more.
  [[nodiscard]] static QString name_of(const QAction* action);

  /// Gives every registered command its keys from `bindings`; commands not mentioned get
  /// none. Returns problems: key text Qt can't read, and keys bound to several commands of one
  /// scope (a panel's own key shadowing a window-wide one is no problem).
  /// Bindings for commands not registered (yet) are ignored.
  std::vector<std::string> apply(const Bindings& bindings);

 Q_SIGNALS:
  void keys_changed();
  /// A command was registered, now or after the window was made.
  void added(QAction* action);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  struct Need {
    QString ids, words;
    std::function<bool(QWidget* keys)> met;
  };
  /// Says that a command can't run, and why.
  void refuse(const QAction& action, const QString& why) const;
  /// Says why the command a key press is for is turned off, if one is.
  void say_why_off(QWidget* pressed_in, const QKeyEvent& key) const;

  QWidget* host_;
  std::vector<QAction*> actions_;
  std::vector<Need> needs_;  ///< by the length of their ids: the widest first
  std::function<QString(const QAction*)> why_;
  QPointer<QWidget> before_menu_;  ///< what had the keyboard when the menu bar took it
  std::vector<std::pair<QPointer<QAction>, QPointer<QWidget>>> scoped_;  ///< panel commands and their panels
  QPointer<QAction> pending_;  ///< the panel command a key press is about to run
  int pending_key_ = 0;
};

}  // namespace geryon::ui
