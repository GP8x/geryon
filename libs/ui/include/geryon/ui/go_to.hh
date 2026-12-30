#pragma once

#include <QFrame>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

#include "geryon/program/address.hh"

class QAction;
class QLabel;
class QLineEdit;
class QListWidget;

namespace geryon::ui {

class CommandRegistry;
class ListingView;
struct GoToTarget;

/// A script, as Go to anything lists it.
struct GoToScript {
  QString title;
  QString folder;    ///< after the title, quiet
  QString detail;    ///< at the right: its category, or why it can't run
  QStringList keys;  ///< at the right end, as caps (KeyCaps::caps)
  QString tip;       ///< over the row: its file and what it does
  std::function<void()> run;
};

/// Go to anything: a list under the box in the top bar of what the words typed there fit, the best
/// first (fit_row()): the program's functions, labels and strings, its bookmarks, an address, the
/// other open programs' names, and commands. A sign typed first narrows it: ">" commands (all of
/// them, settings too: the command palette is this box opened with it), "@" functions and labels,
/// "#" types, "\"" strings, ":" an address, "$" scripts. Without one, commands come after every
/// name, only those with a word that starts so, and never a setting; and where nothing has the
/// name typed, the list says so and nothing is chosen until an arrow key is pressed.
///
/// Enter or a click goes to a row or runs it, Alt+Enter goes there and keeps the list (a peek),
/// Tab steps to the next kind. The foot offers the keys that work on the row chosen, and says how
/// many were found. What can't run now is listed under ">" with why.
///
/// A command acts on what has the keyboard, so that gets it back before the command runs.
class GoToPopup : public QFrame {
  Q_OBJECT

 public:
  /// `current` gives the listing in front, if any.
  GoToPopup(QLineEdit& omnibox, CommandRegistry& commands, std::function<ListingView*()> current, QWidget* window);
  ~GoToPopup() override;
  /// The other open programs, each once: their listings by name, whose matches are offered below
  /// the program in front's; choosing one is `go`'s to do (its tab to the front, then there). None
  /// when navigation.go_to.other_programs is never.
  struct Other {
    QString name, path;
    ListingView* view = nullptr;
  };
  void set_other_programs(std::function<std::vector<Other>()> others, std::function<void(const QString& path, program::Address a)> go) {
    others_ = std::move(others);
    go_other_ = std::move(go);
  }
  /// "#" finds the program's data types: choosing one is `open`'s (the Data Types panel shows it).
  void set_type_opener(std::function<void(const std::string& path)> open) { open_type_ = std::move(open); }
  /// "$" finds the scripts: `scripts` gives them all, in the order to list them with nothing typed
  /// after it. They're read as the sign is typed, and again on refresh().
  void set_scripts(std::function<std::vector<GoToScript>()> scripts) { read_scripts_ = std::move(scripts); }
  void refresh();
  /// The categories of the commands for what's in front, or for `keys`, which had the keyboard:
  /// they come first after ">" with nothing typed, after the commands used last.
  void set_front(std::function<QStringList(QWidget* keys)> front) { front_ = std::move(front); }

  /// Opens it from anywhere: the keyboard to the box, with `text` in it (">" makes it the command
  /// palette). Opened with a text, one Escape closes it and gives the keyboard back. With none, the
  /// box keeps what it has.
  void open(const QString& text = {});
  static constexpr int kWidth = 560;  ///< its least width, under a narrower box
  /// For tests: what the list holds now, each "kind\ttitle\tdetail" (its own words: no kind).
  [[nodiscard]] QStringList rows() const;
  /// For tests: a row's quiet text (a function's signature).
  [[nodiscard]] QString quiet(int row) const;

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;
  void paintEvent(QPaintEvent* event) override;

 private:
  void refilter();
  void refilter_scripts(const QString& typed);
  /// Shows the list, or what the signs find in its place, as big as it is.
  void reveal(bool signs);
  void place();
  void update_foot();
  void accept(int row, bool peek = false);
  void step_kind(int step);
  void dismiss();
  /// The keyboard back to what had it before the box took it, if that still shows, else to the
  /// listing in front, then `then`. `editor`: having gone somewhere, to an editor's tab rather than
  /// a panel. Never to a view that's hidden, where what's typed would do things unseen.
  void hand_back(const std::function<void()>& then = {}, bool editor = false);
  /// The commands used last from this list, the last first; kept between runs.
  [[nodiscard]] const QStringList& used();
  void remember(const QString& id);

  QLineEdit& omnibox_;
  CommandRegistry& commands_;
  std::function<ListingView*()> current_;
  std::function<std::vector<Other>()> others_;
  std::function<void(const QString&, program::Address)> go_other_;
  std::function<void(const std::string&)> open_type_;
  std::function<std::vector<GoToScript>()> read_scripts_;
  std::function<QStringList(QWidget*)> front_;
  QListWidget* list_ = nullptr;
  std::vector<GoToTarget> targets_;  ///< the list's rows, in its order
  QWidget* signs_ = nullptr;  ///< in the list's place with nothing typed: each sign, and what it finds
  QWidget* foot_ = nullptr;
  QWidget* enter_ = nullptr;  ///< Enter's caps and word
  QLabel* does_ = nullptr;    ///< that word
  QWidget* peek_ = nullptr;   ///< Alt+Enter's
  QWidget* kinds_ = nullptr;  ///< Tab's
  QLabel* count_ = nullptr;
  QPointer<QWidget> back_;  ///< what had the keyboard before the box
  bool asked_ = false;      ///< opened with a text: it closes at once
  QString last_;            ///< what was typed to go where it last went
  std::optional<std::vector<GoToScript>> scripts_;  ///< read while "$" is typed
  std::optional<QStringList> used_;
};

}  // namespace geryon::ui
