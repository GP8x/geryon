#pragma once

#include <QAbstractButton>
#include <QFont>
#include <QScrollArea>
#include <QStringList>
#include <QUrl>

#include "geryon/ui/answer_blocks.hh"

#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <vector>

class QHBoxLayout;
class QLabel;
class QPushButton;
class QToolButton;
class QVBoxLayout;

namespace geryon::ui {

class AnswerView;
class ToolCalls;

/// A button laid out as a row of widgets (an icon, words, a count) and drawn by the style sheet:
/// a prompt to try, a folded line. Space and Enter press it.
class RowButton : public QAbstractButton {
  Q_OBJECT

 public:
  explicit RowButton(QWidget* parent = nullptr);
  [[nodiscard]] QHBoxLayout* row() const { return row_; }

 protected:
  void paintEvent(QPaintEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;

 private:
  QHBoxLayout* row_ = nullptr;
};

/// A button under a piece of the conversation: what it says, and the link it tells.
struct ChatButton {
  QString text;
  QUrl link;
  QString name;  ///< its object name
  bool primary = false;  ///< the one the card is for
  QString icon = {};  ///< its glyph, if any
  bool quiet = false;  ///< at the row's end, words alone
  bool ai = false;  ///< primary, and it takes what the AI proposed: in the AI's color
  bool operator==(const ChatButton&) const = default;
};

/// A change an agent turn proposed, as its card shows it.
struct ChatChange {
  QString kind;  ///< "Rename variable", "EOL comment" …
  QString now, proposed;
  int confidence = -1;  ///< percent; -1 for none given
  QString run;          ///< waiting in review: its run, its index in it, and whether it's ticked
  int item = -1;        ///< (Review's tick: ticked here, ticked there); -1 for none
  bool checked = false;
  QString reason = {};  ///< why, as the model said
  bool fresh = false;   ///< a tag new to the program
  QString missing = {};  ///< the type it takes that the program hasn't got: it waits till it has
  QString flag = {};    ///< a word in a warning chip: whose what it replaces was ("imported")
  bool operator==(const ChatChange&) const = default;
};

/// A line of a card's code: C, or what a proposal would add to it (ghost text).
struct ChatCodeLine {
  QString text;
  bool ghost = false;
  QString note = {};   ///< said beside it, quietly: why its change isn't ticked
  QString after = {};  ///< ghost text at its end: an EOL comment to come
  bool operator==(const ChatCodeLine&) const = default;
};

/// A changes card's rows, as the chat's card and Runs' entries show them: each change (its
/// tick, where it has one, calls `ticked`), then "and N more" while `total` is more, then the
/// reason of the row the mouse is on (the first with one, to begin with). No margins.
[[nodiscard]] QWidget* change_rows(const std::vector<ChatChange>& changes, int total, const QFont& code, QWidget* parent,
                                   const std::function<void(const QString& run, int item, bool on)>& ticked);

/// A piece of the conversation as shown.
struct ChatPiece {
  enum class Kind : std::uint8_t {
    User,       ///< your message (plain text), and what went with it
    Answer,     ///< the assistant's words (Markdown)
    Reasoning,  ///< its reasoning (Markdown), folded
    Tool,       ///< a tool call: its name, and its arguments and result; a run of them folds into one line
    Note,       ///< said between turns (Markdown)
    Ask,        ///< an external tool waiting to be let run (Markdown), with its buttons
    Failed,     ///< a turn that failed (Markdown)
    Proposals,  ///< what an agent turn proposed, waiting in Review: its title, the first changes, how many
    Earlier,    ///< an answer asked again (Markdown), folded above the new one; `detail` its time
    Finding,    ///< a finding a run told (Markdown): `detail` its few words, `chips` the addresses it rests on
    Limit,      ///< a turn that stopped at a limit: `detail` which, the words what was spent
    Unshaped,   ///< an answer that should have been a card and came as words: `detail` so, the words why
  };
  Kind kind = Kind::Note;
  QString text;
  QString detail;      ///< a tool's arguments, and what it gave; a card's title (Failed, Limit, Unshaped)
  QString result = {};   ///< a tool's: what it gave, as JSON or text; a failure's raw words
  bool writes = false;   ///< a tool's: it changes the program (staged, for review)
  int staged = -1;       ///< and how many changes it staged; -1 not known
  bool suggested = false;  ///< a tool's: a move of the view it suggests, rather than made
  int ms = -1;           ///< a tool's: how long it took; -1 not known
  QStringList chips;   ///< what went with your message: the function, the selection
  QStringList mentions = {};  ///< what your message mentions with @, marked in its words
  bool running = false;  ///< a tool not answered yet; an answer not begun
  bool live = false;     ///< a tool of the run under way: a run of them is drawn as its steps
  QString arguments = {};  ///< a tool's arguments, as JSON
  bool failed = false;   ///< a tool that gave an error
  std::vector<ChatButton> buttons;
  std::vector<ChatChange> changes;  ///< proposals: the first few
  int total = 0;                    ///< proposals: how many
  QString who = {};  ///< an action's answer: what ran ("Explain · local-vllm"), after the assistant's name
  QString card = {};       ///< a card's answer: its action ("explain", "vulnerabilities"), drawn as its card
  QString card_json = {};  ///< and its JSON
  QString about = {};      ///< what the card's on ("parse_record"); your message's: the function that went with it
  int card_answer = 0;     ///< the card's AiAnswer, which its outcomes name
  QString stats = {};      ///< an answer's: what it took ("1.9k in · 240 out · 2.3 s")
  int entry = -1;          ///< an answer's place in its thread: Branch from here; your message's: Edit
  bool retry = false;      ///< the thread's last answer: Retry
  QStringList follow_ups = {};  ///< the newest answer's next questions
  QString shape = {};                 ///< proposals: "tags" (chips), "code" (a structure's C, or the C with comments to come); else rows
  std::vector<ChatCodeLine> code = {};  ///< proposals, as code: its lines
  QStringList warnings = {};          ///< proposals, as code: what to look at first ("+0x24 is never touched")
  bool operator==(const ChatPiece&) const = default;
};

/// The conversation as messages: yours at the right in a bubble, with what went with them; the
/// assistant's under its name, a run of tool calls as cards under one line, what waits on you as
/// buttons; under each answer its actions and what it took. Shown again, it keeps what didn't
/// change: each part of a turn is set in place, so nothing above what comes in moves, and folds
/// and cards stay open. Links and buttons are told as `link`.
class ChatTranscript : public QScrollArea {
  Q_OBJECT

 public:
  explicit ChatTranscript(QWidget* parent = nullptr);

  void set_code_font(const QFont& font) { code_ = font; }
  /// What names in answers name in the program: their chips.
  void set_resolver(answer::Resolve resolve) { resolve_ = std::move(resolve); }
  /// Where answers' code blocks are from, when they're the program's C.
  void set_locator(answer::Locate locate) { locate_ = std::move(locate); }
  /// The C at addresses, as the thread sent it: the lines a card's finding rests on.
  void set_excerpt(std::function<std::optional<QString>(const QStringList&)> excerpt) { excerpt_ = std::move(excerpt); }
  /// The conversation's pieces, what the whole of it took (shown under it where it has more than
  /// one answer), and whether its last turn is under way.
  void show_pieces(const std::vector<ChatPiece>& pieces, const QString& footer, bool running = false);
  /// Another conversation: nothing kept from this one's.
  void clear_pieces();
  /// What the turn under way is doing ("1.9k tokens sent · 0:04"), in a row under it where its
  /// foot will be.
  void set_status(const QString& text);
  /// To the end, and following what comes in again.
  void follow();

  [[nodiscard]] QString plain_text() const;
  /// As Markdown, links and buttons too: what Copy gives.
  [[nodiscard]] QString markdown() const;

 Q_SIGNALS:
  void link(const QUrl& url);
  /// A change on a card ticked or unticked: its run, its index in it.
  void ticked(const QString& run, int item, bool checked);
  /// The mouse rests on a chip in an answer (an empty URL: it left it).
  void peek(const QUrl& url, QPoint global);

 protected:
  void resizeEvent(QResizeEvent* event) override;

 private:
  /// A part of the assistant's turn as it's drawn: a piece, or a run of tool calls.
  struct Part {
    ChatPiece::Kind kind = ChatPiece::Kind::Note;
    std::size_t first = 0, count = 0;
    QWidget* widget = nullptr;  ///< none for an answer not begun
    AnswerView* answer = nullptr;
    ToolCalls* tools = nullptr;
    QString key = {};  ///< which of its turn's kind it is: what's open in it is kept by it
  };
  struct Turn {
    QWidget* widget = nullptr;
    std::size_t first = 0, count = 0;
    bool user = false;
    QVBoxLayout* col = nullptr;  ///< the assistant's: its name, its parts, its foot
    QLabel* who = nullptr;
    std::vector<Part> parts = {};
    QWidget* foot = nullptr;
    QWidget* next = nullptr;  ///< the questions it suggests
    ChatPiece foot_of = {};   ///< what the foot was drawn from
  };
  static std::vector<Part> parts_of(const std::vector<ChatPiece>& pieces, std::size_t from, std::size_t to);
  static std::vector<ChatButton> buttons_of(const std::vector<ChatPiece>& pieces, const Part& part);
  Turn user_turn(const ChatPiece& piece, std::size_t index);
  Turn assistant_turn();
  /// Its parts as the pieces have them now: kept, set in place, or made.
  void update_turn(std::size_t index, const std::vector<ChatPiece>& pieces, std::size_t from, std::size_t to);
  /// Sets a part in place; false where it has to be made again.
  bool set_part(const Part& old, const Part& now, const std::vector<ChatPiece>& pieces);
  void make_part(Part& part, const std::vector<ChatPiece>& pieces, QWidget* parent);
  QWidget* proposals_card(const ChatPiece& piece, QWidget* parent);
  void drop_turns(std::size_t from);
  QLabel* words(const QString& text, Qt::TextFormat format, QWidget* parent);
  AnswerView* answer_view(const QString& markdown, const char* name, QWidget* parent);
  QWidget* buttons(const std::vector<ChatButton>& list, QWidget* parent);
  QWidget* with_buttons(QWidget* body, const std::vector<ChatButton>& list, QWidget* parent);
  QPushButton* button(const ChatButton& b, QWidget* parent);
  static void show_on_hover(QWidget* on, QWidget* shown);
  /// A turn's foot: its answer's actions and what it took, then the questions it suggests; none
  /// without an answer, or while it's under way.
  void foot(Turn& turn, const ChatPiece* answer, bool last);
  [[nodiscard]] int foot_height() const;
  void place_latest();

  QWidget* column_ = nullptr;
  QVBoxLayout* layout_ = nullptr;
  QLabel* footer_ = nullptr;
  QWidget* status_ = nullptr;
  QLabel* status_text_ = nullptr;
  QPushButton* latest_ = nullptr;  ///< Jump to latest, over the end while it's scrolled away
  std::vector<Turn> turns_;
  std::vector<ChatPiece> shown_;
  std::map<QString, bool> open_;                       ///< the folds a person, or a run, opened or closed
  std::map<QString, std::set<std::size_t>> open_calls_;  ///< the tool cards open, by their run's key
  std::size_t last_answering_ = 0;  ///< the last of the assistant's turns
  QFont code_;
  answer::Resolve resolve_;
  answer::Locate locate_;
  std::function<std::optional<QString>(const QStringList&)> excerpt_;
  bool running_ = false;
  bool follow_ = true;  ///< at the end: it follows what comes in
};

}  // namespace geryon::ui
