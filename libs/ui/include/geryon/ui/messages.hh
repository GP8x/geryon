// What the app says and asks, in one frame: toasts for what happened, a card over the dimmed
// window for what must be decided, a compact prompt for one value, and a quick pick for one of
// a list. Every message box, prompt and picker of the app goes through these.
#pragma once

#include <QColor>
#include <QObject>
#include <QPoint>
#include <QPointer>
#include <QPushButton>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui_core/tasks.hh"

namespace geryon::ui {

class TaskRegistry;

// --- Toasts -------------------------------------------------------------------------------

/// What a toast can carry beyond its text: one action, or Undo, or the raw message behind
/// Details (an action wins over Details).
struct Note {
  QString action = {};              ///< the button's words ("Show in Folder", "Retry")
  std::function<void()> act = {};   ///< what it does
  QString also = {};                     ///< a second button after it ("Save As…")
  std::function<void()> also_act = {};
  QString details = {};             ///< the raw message, a path or a list: behind "Details", copyable
  std::function<void()> undo = {};  ///< takes the act back: the button reads "Undo"
};

/// Something happened and there's nothing to decide: a toast at the bottom of `where`'s window,
/// gone by itself. Errors and warnings are kept in the window's task list (the notification
/// list) until dismissed, with their action and details.
void notify(QWidget* where, const QString& text, Tone tone = Tone::Neutral, Note note = {});
/// An error toast: what failed, with the raw message behind Details.
void notify_error(QWidget* where, const QString& text, const QString& details = {}, Note note = {});
/// What was asked can't be done here, and nothing is lost by it: a warning's toast that says why
/// ("Couldn't rename main: that name is taken", refusal_text), kept in no list.
void notify_refusal(QWidget* where, const QString& text);

/// A toast's Undo after an act on `doc` (a program or an archive document), made right after the
/// act: takes back the document's last step while it's still the step the act made, and else
/// says it isn't.
template <typename Doc>
std::function<void()> undo_last(QWidget* where, Doc* doc) {
  QPointer<Doc> d(doc);
  QPointer<QWidget> w(where);
  const QString name = doc != nullptr ? doc->undo_name() : QString();
  return [d, w, name] {
    if (d == nullptr) return;
    if (!d->can_undo() || d->undo_name() != name) {
      notify(w, QObject::tr("%1 isn't the last change any more: undo it from the Edit menu").arg(name));
      return;
    }
    if (auto done = d->undo(); !done) notify_error(w, QObject::tr("Couldn't undo %1").arg(name), QString::fromStdString(done.error().message));
  };
}

/// Where errors and warnings are kept; none (the default) keeps nothing. The workspace sets its
/// task registry.
void keep_notifications(TaskRegistry* tasks);
[[nodiscard]] TaskRegistry* kept_notifications();

// --- Why it failed ------------------------------------------------------------------------

/// Why something failed, in one plain sentence, for the raw messages people meet: a full or
/// read-only disk, no permission, a read-only project, a file or folder that's gone, a name
/// that's taken, a program or project open in Ghidra or another Geryon window, too many open
/// files, too little memory, a file that's damaged or isn't a Ghidra file, a newer format, a
/// Ghidra install that's missing or can't be used. Empty for any other message: the raw message
/// says it then.
[[nodiscard]] QString plain_cause(const QString& raw);
/// The same for an error, its code telling apart what its words alone don't.
[[nodiscard]] QString plain_cause(const Error& error);
/// True where the raw message says the Ghidra install is missing or can't be used: what helps
/// then is Settings, at the install's folder.
[[nodiscard]] bool about_ghidra_install(const QString& raw);
/// Why a file couldn't be written at `path`, found by looking where the raw message doesn't say:
/// its folder is gone, can't be written, or is on a read-only or full disk. Empty when none is so.
[[nodiscard]] QString unwritable_cause(const QString& path);
/// What failed writing `path`, in plain words: plain_cause(raw), else unwritable_cause(path).
[[nodiscard]] QString write_cause(const QString& raw, const QString& path);
/// A toast's Retry: `again`, done while `owner` is still there.
/// A note whose button opens the folder `file` is in ("Exported x · Show in Folder").
[[nodiscard]] Note folder_note(const QString& file);
[[nodiscard]] Note retry_note(QObject* owner, std::function<void()> again);

/// An error that helps: what failed as the toast's words, naming the thing ("Couldn't save
/// heap_lists"); why in plain words; what can be done as its button (`note.action`: "Retry");
/// and the raw message, copyable. What's kept in the task list starts with the why, the raw
/// message under it. Without an action the button is Details: the error card, the why as its
/// body and the raw message folded open under it. An empty why is notify_error's toast.
/// `keep` false: the work's own row in the task list says it already, so only the toast shows.
void notify_failure(QWidget* where, const QString& what, const QString& why, const QString& raw, Note note = {}, bool keep = true);

// --- The card -----------------------------------------------------------------------------

/// What a card asks, by the color of its tile and its accent button.
enum class AskKind : std::uint8_t {
  Question,     ///< accent
  Warning,      ///< amber tile, accent button
  Destructive,  ///< red tile and a red button that is never the default: Enter cancels
  Assistant,    ///< pink: the AI
  Error,        ///< red tile, an error that waits on an answer (what failed, why, what to do)
};

/// The card's width: 400, 520 or 680 px; the height comes from the content.
enum class AskWidth : std::uint8_t { Small, Medium, Large };

/// One way to go on, as a row with its consequence under it; the accent button carries out the
/// row selected.
struct AskRow {
  QString title = {};
  QString consequence = {};
  bool red = false;       ///< the accent button turns red (and Enter cancels) while this row is chosen
  QString accept = {};    ///< the accent button's words while this row is chosen ("Replace 3 files"); Ask::accept when empty
};

/// A card over the dimmed window. The title is the question and names the thing; the body (rich
/// text, names in <b>) says what happens next in two lines at most.
struct Ask {
  AskKind kind = AskKind::Question;
  QString title;
  QString body;
  QString details;               ///< folded under the body, copyable; the card is Medium at the least
  bool details_open = false;
  QString accept;                ///< the accent button, named for the act; empty for none
  QString cancel;                ///< Cancel's words ("Cancel" when empty); Close when there's no accept
  QString lose;                  ///< on the left: the way out that loses something ("Don't Save"), outlined red
  std::vector<AskRow> rows;      ///< choices as rows
  int row = 0;                   ///< the row chosen at first
  QString tick;                  ///< "Don't ask again", naming what it stops: on the footer's left, or
                                 ///< under the body with its setting
  QString tick_setting;          ///< the setting the tick changes, by key: shown under it, quiet, as where to
                                 ///< turn it back ("Settings › Navigation › navigation.confirm_urls")
  bool ticked = false;
  AskWidth width = AskWidth::Small;
  const char* icon = nullptr;    ///< the tile's glyph; by kind when null
  QWidget* content = nullptr;    ///< more under the body (a list, a form); the card takes it
  bool enter_cancels = false;    ///< Enter takes Cancel (always so for Destructive)
  QStringList chips;             ///< what goes with it, counted ("23 functions"), as chips under the body
  QString details_title;         ///< the fold's words, a noun that reads right open or folded ("Changes"); "Details" when empty
  QString other;                 ///< on the left, quiet: another way on that loses nothing ("Skip this library")
  /// Called once the buttons are made, with the accent button (null without one): content that
  /// must hold or rename it connects to it here ("Save 2 and close", a required field).
  std::function<void(QPushButton* accept)> wire;
};

enum class Answer : std::uint8_t { Cancel, Accept, Lose, Other };

struct Answered {
  Answer answer = Answer::Cancel;
  int row = -1;       ///< the row chosen, with rows
  bool ticked = false;
  [[nodiscard]] bool accepted() const { return answer == Answer::Accept; }
};

/// Puts the card up over `parent`'s window and waits for the answer. Escape and closing it are
/// Cancel.
Answered ask(QWidget* parent, const Ask& ask);

/// An error that something waits on (most errors are toasts): what failed as the title, why as
/// the body, the raw message folded under it, and Close.
void show_error_card(QWidget* parent, const QString& title, const QString& why, const QString& details = {});

// --- One value ----------------------------------------------------------------------------

/// What follows a prompt's typing without refusing it (see Prompt::live).
struct PromptLive {
  QString note;       ///< quiet under the field
  QString accept;     ///< the button's words for this value; Prompt::accept when empty
  bool red = false;   ///< the button turns red and Enter waits for a click
  bool hold = false;  ///< the button waits, with no reason shown (the value as it was)
};

/// A compact prompt for one value: a sentence naming the thing as the title, the field as wide
/// as the card, a hint under it, and a button named for the act that waits for a good value.
struct Prompt {
  QString title;     ///< "Rename the project"
  QString subject;   ///< quiet under the title: what's being changed, as it is now
  QString value;     ///< the field's starting text
  /// Under the field: what else changes ("The folder on disk is renamed too"), or what can be
  /// typed. One that checks its value has one always, as a refusal takes its place there.
  QString hint;
  QString accept;    ///< "Rename"
  QString placeholder;
  /// Checked as you type: "" for a good value, else why not (shown red; the button waits).
  std::function<QString(const QString&)> check;
  bool multiline = false;
  bool select_all = true;      ///< the starting text selected, so typing replaces it
  bool allow_empty = false;    ///< an empty field is a good value
  QStringList completions;
  /// The completions are only suggestions: Enter keeps what's typed, whatever it is.
  bool suggestions = false;
  AskKind kind = AskKind::Question;
  AskWidth width = AskWidth::Small;
  /// What follows the typing without refusing it, asked after `check` passes: a quiet note under
  /// the field ("Saved as main 2: main exists"), the button's words for this value ("Merge into
  /// parser"), red for a value that loses something, or a hold that waits without a reason.
  std::function<PromptLive(const QString&)> live;
  bool password = false;       ///< the field shows dots
};


/// The value, or none for Cancel.
std::optional<QString> prompt(QWidget* parent, const Prompt& prompt);

/// A number in [min, max], with a stepper; none for Cancel. `prompt.value` is ignored.
std::optional<std::int64_t> prompt_number(QWidget* parent, const Prompt& prompt, std::int64_t value, std::int64_t min, std::int64_t max,
                                          std::int64_t step = 1);

/// One field of a prompt for two values that go together (prompt_pair).
struct PromptField {
  QString label;            ///< quiet over the field ("Name")
  QString value;            ///< the field's starting text
  QString placeholder;
  QStringList completions;
  /// Checked as you type, as Prompt::check: "" for a good value, else why not.
  std::function<QString(const QString&)> check;
};

/// A compact prompt for two values that go together (a typedef's name and the type it names):
/// `prompt`'s title, subject, hint, button, kind and width, then `first` and `second`, one under
/// the other. Each field is checked as it's typed in, as prompt() checks its one: the first
/// refusal shows red under the fields and the button waits, as it does while either is empty
/// (unless `prompt.allow_empty`). Enter in either field takes the button. The prompt's own field
/// settings (value, placeholder, completions, check, live …) aren't used. Both values, or none
/// for Cancel.
std::optional<std::pair<QString, QString>> prompt_pair(QWidget* parent, const Prompt& prompt, const PromptField& first, const PromptField& second);

// --- One of a list ------------------------------------------------------------------------

/// A row of a quick pick: the title first, what tells it apart after it, quiet, in a column of
/// its own, and a trail at the right (an architecture, "in front", a count).
struct PickRow {
  QString title = {};
  QString quiet = {};
  QString trail = {};
  std::optional<Kind> kind = std::nullopt;
  bool path = false;  ///< `quiet` is a path: cut in its middle where it's too long, not at its end
};

/// A quick pick: a list open from the start, filtered as you type with what fits best first (by
/// the titles, then what's beside them, as Go to anything's list), Enter or a click to choose,
/// number keys 1 to 9 while nothing is typed. For lists with no consequence.
struct Pick {
  QString title;           ///< what is being chosen ("Go to an open program")
  QString placeholder;     ///< in the field ("Type to filter")
  std::vector<PickRow> rows;
  int current = 0;         ///< the row lit at first
  QString footer;          ///< quiet at the bottom in place of the count while nothing is typed
  QString what;            ///< what the rows are, for the count at the bottom ("open program(s)")
  const char* icon = nullptr;  ///< beside the title
  bool code = false;           ///< the rows' titles in the code face (names, paths in a program)
  /// A row made from the typed text ("New structure pair_2"), first, none while its title is
  /// empty. Chosen, the pick returns `rows.size()`, and the last call was with the text as chosen.
  std::function<PickRow(const QString& typed)> offer;
  bool offer_last = false;      ///< the typed text's row after the others
  QString go;                  ///< Enter's word in the footer ("open"); "go" when empty
  QString text;                ///< typed in the field at first
  QString tick;                ///< an option under the list; "" for none
  bool* ticked = nullptr;      ///< whether it's on: at first, and as a row was chosen
};

/// The row chosen (its index in `rows`), or none for Escape.
std::optional<int> pick(QWidget* parent, const Pick& pick);

// --- A picker dialog ----------------------------------------------------------------------

/// A column of a picker dialog's table.
struct PickerColumn {
  QString title;
  bool code = false;  ///< its cells in the code face (ids, paths, names in a program)
};

/// A row of a picker dialog: its cells, one per column. `choices` (compilers of a language,
/// say) are drawn as chips in the last column; a click or Tab picks one.
struct PickerRow {
  QStringList cells = {};
  QStringList choices = {};
  int choice = 0;           ///< the chip chosen at first
  int now = -1;             ///< the chip in use now, marked so
  QString search = {};      ///< more words the filter matches ("little endian")
  bool fits = true;         ///< shown under the first scope (`Picker::scopes`)
};

/// What the footer says for the row chosen: its consequence, the accept button's words, red
/// (Enter cancels then) or held (the button off, the note saying why).
struct PickerLive {
  QString note = {};
  QString accept = {};
  bool red = false;
  bool hold = false;
  /// An act the row offers, as a quiet button in the footer beside the note ("Open for
  /// editing"); none while empty. `act` does it and gives back the row's cells as they are after
  /// it (empty: as they were); the footer is asked for again then.
  QString action = {};
  std::function<QStringList()> act = {};
};

/// A picker dialog: choosing one of many when the choice changes something, its consequence
/// beside the button that causes it. The list filters as you type; Enter takes the row lit.
struct Picker {
  AskKind kind = AskKind::Question;
  QString title;               ///< "Change the language of heap_lists"
  QString body;                ///< rich, under the title ("Now <b>x86</b> with <b>gcc</b>")
  const char* icon = nullptr;  ///< the tile's glyph
  std::vector<PickerColumn> columns;
  std::vector<PickerRow> rows;
  int current = 0;             ///< the row lit at first
  QString placeholder;         ///< in the field ("Type to filter")
  QStringList scopes;          ///< a switch beside the field ("Fits this file", "All"): the first shows the rows that fit
  QString accept;              ///< the accept button's words when `live` gives none
  QString note;                ///< the footer's note when `live` gives none
  /// The footer for the row and chip chosen; after `settle_ms` of quiet when it's slow to work out.
  std::function<PickerLive(int row, int choice)> live;
  int settle_ms = 0;
  /// More under the list (a field the choice needs), and how to have `live` asked again.
  std::function<void(QVBoxLayout* under, std::function<void()> recheck)> wire;
};

struct PickedRow {
  int row = -1;
  int choice = 0;
};

/// The row (its index in `rows`) and chip chosen, or none for Cancel or Escape.
std::optional<PickedRow> pick_in_dialog(QWidget* parent, const Picker& picker);

// --- A wait -------------------------------------------------------------------------------

/// What a progress card says: the act and its thing, where it goes, what its steps count.
struct Progress {
  QString title;               ///< "Archiving firmware"
  QString subject;             ///< quiet under it: "Into ~/backups/firmware.gar"
  const char* icon = nullptr;  ///< the tile's glyph
  QString what;                ///< what's counted, in "14 of 37 programs"
};

/// A progress card, for a wait that holds the project: over the dimmed window from 0.3 s on,
/// until finish(). Stop (or Escape) asks the work to stop; the card stays until it has.
class ProgressCard {
 public:
  ProgressCard(QWidget* parent, const Progress& progress);
  ~ProgressCard();
  ProgressCard(const ProgressCard&) = delete;
  ProgressCard& operator=(const ProgressCard&) = delete;
  /// The step it's on and how far along, from any thread.
  void step(const QString& doing, std::int64_t done, std::int64_t total);
  /// The work is done, from any thread: wait() returns.
  void finish();
  /// Asks the work to stop, as Stop does: for another Stop, the task list's.
  void stop();
  /// False for work that can't be asked to stop: no Stop, and Escape and closing the window
  /// leave the card as it is. Stoppable until this says otherwise.
  void set_stoppable(bool stoppable);
  /// Waits for finish(), the card up once 0.3 s have gone by.
  void wait();
  [[nodiscard]] const std::atomic<bool>& stopped() const;

 private:
  friend class ProgressJob;  // a card that can be hidden is this card with Hide
  class Dialog;
  std::unique_ptr<Dialog> dialog_;
};

/// How work under a card that can be hidden ended, as its `done` says: what a toast says, and
/// what its task row keeps once it was hidden.
struct ProgressEnd {
  TaskState state = TaskState::Succeeded;  ///< Succeeded, Failed or Canceled
  QString text;       ///< the toast's words: "Archived Tiny: 12 files, 4.1 MB"; a failure's "Couldn't archive Tiny"
  QString why;        ///< a failure's cause in plain words: the row's result then
  QString raw;        ///< a failure's raw message
  Note note;          ///< the act the toast and the row offer ("Show in Folder", "Open"), or Details
  bool toast = true;  ///< false: nothing to say (a stop that was asked for)
};

/// Work on a worker under a progress card that can be hidden, for a wait that needn't hold the
/// window. Hide (or Escape) sends the work to the task list, a row with the same progress and
/// Stop, and gives the window back. Once the work is over, `done` runs on the window's thread:
/// a toast says what it gave when the card was up to the end or the window is in front, and the
/// row (once hidden) keeps it, with its act. The job is the window's child and goes by itself once
/// `done` has run; if the window goes first, it asks the work to stop (if it can) and waits for it.
class ProgressJob final : public QObject {
 public:
  using Work = std::function<void(ProgressJob&)>;
  using Done = std::function<ProgressEnd()>;
  /// Starts `work` on a worker the job owns, under a card over `parent`'s window (modal from the
  /// start, seen once 0.3 s have gone by) with Stop unless `stoppable` is false, and Hide; returns
  /// at once. `tasks` gets the row on Hide (none: Hide only closes the card).
  static ProgressJob* start(QWidget* parent, TaskRegistry* tasks, TaskKind kind, const Progress& progress, Work work, Done done,
                            bool stoppable = true);
  ~ProgressJob() override;
  ProgressJob(const ProgressJob&) = delete;
  ProgressJob& operator=(const ProgressJob&) = delete;
  /// The step it's on and how far along, from any thread: the card's, and the row's once hidden.
  void step(const QString& doing, std::int64_t done, std::int64_t total);
  /// Whether Stop was asked for, by the card or the row; read it from any thread.
  [[nodiscard]] const std::atomic<bool>& stopped() const;
  /// Asks the work to stop, as Stop does; nothing for work that can't be stopped.
  void stop();
  /// As Hide does: the card goes and the row comes, the window given back.
  void hide();
  /// Asks the work to stop (if it can) and waits here until it has ended; `done` runs now.
  void stop_and_wait();
  [[nodiscard]] bool hidden() const { return hidden_; }
  /// The work has ended and `done` has run.
  [[nodiscard]] bool over() const { return ended_; }
  /// The task row, once hidden; 0 before.
  [[nodiscard]] TaskRegistry::Id task() const { return row_; }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  ProgressJob(QWidget* parent, TaskRegistry* tasks, TaskKind kind, const Progress& progress, bool stoppable);
  /// The step as the row shows it, on the window's thread.
  void take_step(const QString& doing, std::int64_t done, std::int64_t total);
  [[nodiscard]] QString row_status() const;
  /// The work is over: the card goes, `done` runs, the row and the toast say how it went.
  void end();

  ProgressCard card_;
  QPointer<QWidget> window_;
  TaskRegistry* tasks_ = nullptr;
  TaskKind kind_;
  Progress progress_;
  bool stoppable_ = true;
  Done done_;
  std::thread worker_;
  TaskRegistry::Id row_ = 0;
  bool hidden_ = false;
  bool ended_ = false;
  QString doing_;  ///< the last step, for the row made on Hide
  std::int64_t done_count_ = 0, total_ = 0;
  /// The row's act, known once the work is over; the row's control reads it then.
  std::shared_ptr<std::function<void()>> act_ = std::make_shared<std::function<void()>>();
};

// --- A tint -------------------------------------------------------------------------------

/// A swatch popover's question: what is being colored, and the color it has now.
struct Tint {
  QString title;                  ///< "Background color"
  QString subject;                ///< quiet beside the title: "4 lines · 0010133d–00101348"
  std::optional<QColor> current;  ///< none: it has no color
  /// Shows a color while the pointer is on its swatch (none: without one), and the current
  /// color again when it leaves; nothing is changed until one is chosen.
  std::function<void(std::optional<QColor>)> preview;
};

/// What a swatch popover gave back.
struct TintChoice {
  bool chosen = false;          ///< false: Escape or a click away, nothing changes
  std::optional<QColor> color;  ///< the color chosen; none: None, the color cleared
};

/// The theme's eight tints as swatches at `at` (global, the popover's top left), with None and a
/// custom color: keys 1 to 8 choose a tint, 0 None. A tint is stored as the color itself and
/// drawn through the theme (ThemeManager::drawn_background), so it reads in every theme.
TintChoice pick_tint(QWidget* anchor, QPoint at, const Tint& tint);

// --- The card's parts, for frames of their own (form_dialog.hh) ---------------------------

/// The card's tile: `glyph` (an icon() name; the kind's own when null) on a faint square of the
/// kind's color.
[[nodiscard]] QWidget* card_tile(AskKind kind, const char* glyph, QWidget* parent);
/// Text folded away (a raw message, a list): `title`'s words alone, a click opening it under them
/// in the code face, with Copy. Named "CardDetails", its words "CardDetailsToggle"; what it's in
/// grows and shrinks with it.
[[nodiscard]] QWidget* details_fold(const QString& title, const QString& text, bool open, QWidget* parent);
/// A footer button as the card's: its words and, while it's the button Enter takes, the Enter
/// key cap after them. That's the one set_enter_cap() names, until the keyboard goes to another.
[[nodiscard]] QPushButton* card_button(const QString& words, QWidget* parent);
/// Shows or takes away a card_button's Enter cap.
void set_enter_cap(QPushButton* button, bool on);
/// For the frame's focusNextPrevChild(), after the base's: Tab or an arrow key moved the focus. A
/// card_button it went to is pressed by Enter, and has the cap, until the focus leaves it. Qt
/// moves the focus the same way off a control that's hidden or turned off (`from` then is): no
/// key did that, and Enter stays where it was.
void key_moved_focus(const QWidget* from, QWidget* to);

}  // namespace geryon::ui
