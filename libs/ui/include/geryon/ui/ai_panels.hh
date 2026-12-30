#pragma once

#include <map>
#include <QMargins>
#include <QPointer>
#include <QUrl>
#include <QString>
#include <QWidget>

#include <memory>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/ui/answer_blocks.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/review_list.hh"
#include "geryon/ui/chat_transcript.hh"

class QCheckBox;
class QIcon;
class QFrame;
class QAbstractButton;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QListWidgetItem;
class QTimer;
class QPlainTextEdit;
class QPushButton;
class QButtonGroup;
class QStackedWidget;
class QTextBrowser;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;
class QVBoxLayout;

namespace geryon::program {
struct Function;
}

class QLayout;

namespace geryon::ui {

class AiSetupCard;
class AiTrustCard;
class ContextChip;
struct ContextRow;
class ChatTranscript;
struct ChatPiece;
struct DecompiledResult;

class AiWork;
class EmptyStack;
class MainWindow;
class ProgramDocument;

/// Markdown with the addresses in it (00101190, 0x101190) made links to `geryon:<address>`,
/// leaving code spans and fenced blocks as they are.
[[nodiscard]] QString link_addresses(const QString& markdown);

/// What to do about a run that's asked to stop.
enum class StopRun : std::uint8_t {
  No,    ///< it goes on
  Drop,  ///< stop it; what it has staged goes
  Keep,  ///< stop it; what it has staged goes to review
};
/// Asks, where the agent run going in a thread has staged changes; else Drop, unasked.
[[nodiscard]] StopRun ask_to_stop(QWidget* parent, const AiWork& work, const QString& thread);

/// The Assistant's chat: the thread in front as it streams in, the tools it calls, and the prompt
/// box, with the context chips and Agent, which lets it change the program for review, under it.
/// An action's answer is a thread of its own (Explain · parse_record): what was asked, the answer
/// as it comes, then whatever's asked after it; Keep as Plate Comment and Ask afresh act on it. The chips are the function the cursor is in and
/// what's selected, of the chat's program: each attaches by itself (ai.chat.chips.function,
/// ai.chat.chips.selection), ✕ takes it off until the cursor's function or the selection changes,
/// and + puts back one that's off.
class AiPanel : public QWidget {
  Q_OBJECT

 public:
  AiPanel(AiWork& work, MainWindow& window, QWidget* parent = nullptr);
  /// Shows an action's answer: its thread, in front.
  void show_answer(int id);
  /// The action the thread in front was opened for, if it was.
  [[nodiscard]] int shown() const;
  /// That action's answer as it stands (Markdown), for tests.
  [[nodiscard]] QString text() const;
  /// That answer asked again, not from the cache (a graph's): false, saying why, if it can't be.
  bool ask_afresh();
  /// What's known of that answer: model, cost, what was left out, how it failed (for tests).
  [[nodiscard]] QString about() const;

  /// The keyboard to the prompt box, or to the set-up's first field while there's no model to ask.
  void show_chat();
  /// Sends what's in the prompt box: about the program in front, with what the chips attach. While
  /// an agent run goes in the thread, it steers it at its next step; while an answer comes, it
  /// waits to be sent when that ends.
  void send();
  /// Steers the run going now, cutting off the request in flight (Ctrl+Enter, Now).
  void steer_now();
  /// Now, beside Send while a run goes and the box has words.
  [[nodiscard]] QToolButton* steer_now_button() const { return now_; }
  [[nodiscard]] QToolButton* send_button() const { return send_; }
  /// The conversation as shown, as plain text (for tests).
  [[nodiscard]] QString chat_text() const;
  [[nodiscard]] QPlainTextEdit* prompt() const { return prompt_; }
  /// Agent, in the composer's Ask | Agent switch.
  [[nodiscard]] QAbstractButton* agent() const { return agent_; }
  /// The actions `/` offers as you type it, over the transcript, while it's shown.
  [[nodiscard]] QListWidget* slash_list() const { return slash_list_; }
  /// Runs an action from the composer: on the function chip's function, in this thread with
  /// what was said in it (a thread of its own while this one's empty). False after saying why not.
  bool run_slash(const QString& action, const QString& also = {}, const QString& profile = {});
  /// Asks in the thread before anything goes to the host of `profile` (a name or a role), where
  /// that has to be asked: `go` runs once it's allowed, with the profile chosen instead, if one
  /// was. False where nothing needs asking.
  bool ask_first(const QString& profile, const QString& program, std::function<void(const QString& instead)> go);
  /// The model's reasoning shown, where it gave it apart; off to begin with.
  void set_reasoning(bool on);
  [[nodiscard]] bool reasoning() const { return reasoning_; }
  /// What goes with the next message, and what each part takes: a card at the meter.
  void open_meter();
  /// Whether the composer's meter says its count; its ring stays, which opens the card.
  void set_meter_shown(bool shown);
  /// The conversation, as Markdown, to the clipboard.
  void copy_conversation();
  /// Starts a new conversation: in Ask, on the chat role's profile, the chips as the settings have them.
  void new_thread();
  /// The chips, shown while they attach.
  [[nodiscard]] QWidget* function_chip() const;
  [[nodiscard]] QWidget* selection_chip() const;
  /// What a chip says: the function's name, the selection's ranges.
  [[nodiscard]] QString function_chip_text() const;
  /// The function the cursor is in, of the program in front, chip or not.
  [[nodiscard]] QString function_in_front() const { return function_chip_text(); }
  [[nodiscard]] QString selection_chip_text() const;
  /// Takes a chip off, or puts it back: as its ✕ and the + menu do.
  /// Adds it to what goes with the thread's messages (one already there takes its form).
  void attach(ContextItem item);
  void toggle_function_chip();
  void toggle_selection_chip();
  /// Add to the Assistant's Chat: the selection's chip attached, or with nothing selected the
  /// chip of the function the cursor is in. Empty when it's attached; else why it can't be.
  [[nodiscard]] QString attach_here();
  /// Follows the program in front again: its cursor and selection (the chips).
  void follow_front();
  /// Ask AI About the Selected Blocks: the selection is these blocks of a function's
  /// graph, its chip attached; while it stays so, their disassembly and C go with the message.
  void attach_blocks(const std::shared_ptr<ProgramDocument>& document, const AiBlocks& blocks, const program::AddressSet& selection);
  /// Whether the selection's chip is blocks of a graph now.
  [[nodiscard]] bool blocks_attached() const;
  /// The meter's estimate: the tokens that would go with the message, and the context window (0
  /// when it isn't known).
  [[nodiscard]] std::pair<int, int> meter() const { return {meter_total_, meter_window_}; }

 Q_SIGNALS:
  /// The meter's estimate changed.
  void meter_changed();
  /// Another function is in front: what function_in_front() gives.
  void function_changed();

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void refresh_chat();
  void refresh_chips();
  /// Nothing asked yet: what the program in front is, and prompts to try.
  void refresh_welcome();
  /// What the chips would attach now, shown or not: the program, the function the cursor is in,
  /// what's selected; none of a program the chat isn't about.
  struct Front {
    std::shared_ptr<ProgramDocument> document;
    const program::Function* function = nullptr;
    program::AddressSet selection;
  };
  [[nodiscard]] Front front() const;
  /// What stands of a run in its program, if it's open: accepted in review, applied without
  /// it (their AI records), and rejected (kept to restore).
  struct Standing {
    int accepted = 0;
    int applied = 0;
    int rejected = 0;
  };
  [[nodiscard]] Standing standing(const QString& run, const QString& program) const;
  /// A waiting card's shape from what its run proposes: tags as chips, a structure as its C, comments
  /// in the C where they'll land; rows otherwise.
  void shape_card(ChatPiece& card, const ReviewRun& run) const;
  /// The program, if it's open and loaded.
  [[nodiscard]] std::shared_ptr<ProgramDocument> open_document(const QString& program) const;
  /// The thread's context, its flips this program's.
  [[nodiscard]] ChatContext flips_for(const Front& f) const;
  [[nodiscard]] ContextItem function_item(const ProgramDocument& document, const program::Function& f) const;
  [[nodiscard]] int item_index(const ContextItem& item) const;
  void detach(int index);
  /// The form of an item, or (index -1) of the cursor's function; and whether it follows the cursor.
  void set_form(int index, ai::FunctionForm form);
  void set_following(int index, bool follow);
  void open_form_menu(int index, QPoint global);
  /// +'s menu: at the cursor, from the program, about the program.
  void fill_add_menu();
  void pick_functions();
  void pick_type();
  /// Adds those picked from `rows` to the thread's context; functions with how they're sent.
  void pick_items(const QString& filter, std::vector<ContextRow> rows, bool functions);
  void pick_string();
  void pick_range();
  void count_items(const Front& f);
  QWidget* chips_row_ = nullptr;
  std::vector<ContextChip*> item_chips_;
  QStringList items_shown_;  ///< what the item chips were made of
  std::map<std::int64_t, std::shared_ptr<const DecompiledResult>> items_c_;  ///< by entry, for the count
  std::pair<QString, std::uint64_t> items_state_;
  [[nodiscard]] bool function_attached(const Front& f) const;
  [[nodiscard]] bool selection_attached(const Front& f) const;
  void follow_chat(const QUrl& link);
  /// Does a navigation tool's action, while its program is in front.
  [[nodiscard]] Result<std::string> navigate(const nlohmann::json& action);

  AiWork& work_;
  MainWindow& window_;
  // The thread.
  QLabel* chat_about_ = nullptr;  ///< above the composer: why what was typed can't be sent
  QFrame* read_only_ = nullptr;   ///< in the composer's place, for a thread that's to read
  QWidget* welcome_ = nullptr;
  QLabel* welcome_title_ = nullptr;
  QPushButton* welcome_open_ = nullptr;  ///< with nothing open: the way to a program
  QLabel* welcome_stats_ = nullptr;
  QVBoxLayout* welcome_tries_ = nullptr;
  QLabel* welcome_try_ = nullptr;
  QWidget* welcome_about_ = nullptr;
  QLabel* welcome_rule_ = nullptr;
  AiSetupCard* setup_ = nullptr;  ///< while no profile exists
  AiTrustCard* trust_card_ = nullptr;  ///< the question before sending to a host that isn't trusted
  ChatTranscript* chat_view_ = nullptr;
  QString shown_chat_;  ///< the conversation the transcript shows, by id
  QPlainTextEdit* prompt_ = nullptr;
  ContextChip* function_chip_ = nullptr;
  ContextChip* selection_chip_ = nullptr;
  QToolButton* add_chip_ = nullptr;
  ContextChip* brief_chip_ = nullptr;  ///< the brief that goes with the next message
  QFrame* composer_ = nullptr;
  QToolButton* profile_ = nullptr;
  /// What differs from the settings' own: a function, or a selection, taken off where it would
  /// attach by itself, or put back where it wouldn't.
  /// The selection as blocks of a graph: of which program, the blocks, and the
  /// selection they were, which they stay while it does.
  QString blocks_program_;
  std::optional<AiBlocks> blocks_;
  program::AddressSet blocks_selection_;
  std::pair<QString, std::optional<program::Address>> front_was_;  ///< the program and the function last said to be in front
  std::vector<QMetaObject::Connection> following_;
  QAbstractButton* ask_ = nullptr;
  QAbstractButton* agent_ = nullptr;
  bool reasoning_ = false;
  QToolButton* send_ = nullptr;  ///< Send, or Stop while it answers and the box is empty
  QToolButton* stop_ = nullptr;  ///< Stop, beside Send while it answers and the box has words
  QToolButton* now_ = nullptr;   ///< steers the run at once
  std::function<void(const QString& instead)> held_;  ///< what waits on the question about its host
  bool sending_next_ = false;
  int recalled_ = -1;            ///< which of your messages the box holds, brought back with Up
  void update_send();
  /// Says why what was typed can't be sent, above the box; empty: nothing to say.
  void refuse(const QString& why);
  /// Sends words, the box's or not (a suggested question): true where they went, or wait.
  bool send_text(const QString& text, bool box);
  /// The first message waiting for the answer to end, sent now that it has.
  void send_next();
  /// Up and Down in the box: your messages in this thread. False where the key is the box's own.
  bool recall(bool older);
  QTimer* stream_timer_ = nullptr;  ///< the thread drawn again, while words come
  std::vector<int> shown_shape_;    ///< what was drawn last but for the words: the rest is drawn at once
  [[nodiscard]] static std::vector<int> shape_of(const AiChat& chat);
  /// A failure in plain words: what it was, where, and what helps.
  struct FailureSaid {
    QString title, where;
    std::optional<ChatButton> help;
  };
  [[nodiscard]] FailureSaid say_failure(const QString& raw, const AiChat& chat) const;
  /// A turn's ending short as its card: what was spent, and the ways on while nothing was said after it.
  void say_ending(ChatPiece& piece, const AiChatEntry& entry, std::size_t index, bool newest) const;
  /// The setting behind a limit ("tokens", "steps", "length") twice what it was, with Undo.
  void double_limit(const QString& which);
  bool branch_from(std::size_t entry);
  /// The profile's key asked for and kept.
  void set_key();
  /// Stop: what answers stops; a message waiting for it comes back to the box.
  void stop_here();
  /// What the next message would send, against the context window: a ring and the count; a
  /// click lists it, with the project's pinned notes.
  QToolButton* meter_ = nullptr;
  bool meter_shown_ = true;
  int meter_total_ = 0, meter_window_ = 0;
  QTimer* meter_timer_ = nullptr;
  QTimer* cards_timer_ = nullptr;  ///< the thread again after the program in front is edited
  std::shared_ptr<const DecompiledResult> meter_c_;  ///< the C counted, of meter_program_ at meter_entry_
  QString meter_program_;
  std::optional<program::Address> meter_entry_;
  void refresh_meter();
  /// + ▸ Pin a note: a note asked for, pinned to the project's chats.
  void pin_note();
  QFrame* slash_ = nullptr;  ///< the actions `/` offers, over the transcript
  QWidget* glow_ = nullptr;  ///< the composer's ring while it has the keys
  QFrame* elsewhere_ = nullptr;  ///< the thread's program isn't in front: says so, and brings it
  QLabel* elsewhere_text_ = nullptr;
  QPushButton* elsewhere_go_ = nullptr;
  void refresh_elsewhere();
  QListWidget* slash_list_ = nullptr;
  /// The `/` list as the prompt has it: shown while it's a `/` and a word, filtered by the word.
  void refresh_slash();
  /// The `@` list's rows for `typed`, from the thread's program: true where it offered some.
  bool offer_mentions(const QString& typed);
  /// The row picked from the `@` list, in the words; what it stands for is kept with them.
  void put_mention(const QListWidgetItem& row);
  std::map<QString, answer::Named> picked_;  ///< by the words that were put
  QString picked_in_;                        ///< the program they're of
  /// What a mention's words name: what was picked for them, else what has that name.
  [[nodiscard]] answer::Named mention_of(const QString& words, bool quoted);
  /// The mentions in what's typed, as they resolve in the thread's program.
  [[nodiscard]] std::vector<AiWork::Mention> mentions_in(const QString& text);
  int mention_from_ = -1;  ///< where the `@` being typed is, while the list offers mentions
  int mention_cursor_ = -1;  ///< where the cursor was when the list was made
  void place_slash();
  /// Esc with nothing to stop: the focus back in the code in front.
  void return_to_code();
  QString said_;  ///< why what was typed couldn't be sent
  /// What words in an answer name in the thread's program (its chips).
  [[nodiscard]] answer::Named name_of(const QString& words, bool quoted);
  /// Where a code block's lines are from: the C of a function as the thread sent it.
  [[nodiscard]] std::optional<answer::CodeFrom> code_from(const QString& code) const;
  /// The functions' C the thread sent, the latest first: each line, and its address where it has one.
  struct SentC {
    QString function, entry;
    QStringList lines;
    std::vector<QString> addresses;
  };
  [[nodiscard]] std::vector<SentC> sent_c() const;
  /// The C at those addresses, as the thread sent it (a statement's lines after its first too).
  [[nodiscard]] std::optional<QString> excerpt(const QStringList& addresses) const;
  /// A citation's lines lit in the decompiler (and the listing at the first), its function shown.
  void light(const QUrl& cite, bool go);
  struct Names;  ///< the program's names and strings, read once
  std::shared_ptr<Names> names_;
  /// The code views' card for a chip the mouse rests on, after the hover's delay.
  void peek_at(const QUrl& url);
  class HoverPopup* peek_card_ = nullptr;
  QString peek_program_;
  QTimer* peek_timer_ = nullptr;
  /// What the turn under way is doing, under it: said again each second while it is.
  void refresh_state();
  QTimer* state_timer_ = nullptr;
  QUrl peek_url_;
  [[nodiscard]] QIcon reach_icon(const QString& profile) const;
  /// The first profile other than the thread's that's local or trusted: none where there's none.
  [[nodiscard]] QString other_profile() const;
  void refresh_profile();
  void fill_profiles();
};

/// The Review panel: every proposal waiting, grouped by the run that made it, each with
/// its old and new value, confidence and reason; what the overwrite policy protects arrives
/// unchecked and marked. Accept checked, Reject checked, Accept all, and auto-apply for the
/// session.
class ReviewPanel : public QWidget {
  Q_OBJECT

 public:
  ReviewPanel(AiWork& work, MainWindow& window, QWidget* parent = nullptr);
  void accept_checked();
  void reject_checked();
  void accept_all();
  /// One run's proposals alone (a chat's card's Review).
  void show_run(const QString& run);
  /// The rows alone, grouped by function with Accept on each group, for one run only: none at all
  /// while `run` is empty or done (the AI layout's Changes from this run).
  void set_compact(bool on);
  void show_only_run(const QString& run);
  [[nodiscard]] ReviewList* tree() const { return list_; }
  [[nodiscard]] QString status() const;

 private:
  /// What the chips show: what's listed, and what Accept and Reject act on.
  [[nodiscard]] ReviewFilter filter() const;
  /// The confidence the chip asks for (ai.review.confident), in percent.
  [[nodiscard]] int sure_from() const;
  void update_counts();
  QLabel* hidden_ = nullptr;  ///< how many more are ticked that the filters hide
  void refresh();
  /// What's round the list, as its rows changed.
  void listed();
  void say(const QString& text);
  void go_to(const QTreeWidgetItem* row);
  /// Accepts what `pick` picks out, run by run.
  void accept_where(const std::function<bool(const QString& run, int index, const ai::Proposal& p)>& pick);
  /// Accepts what's ticked in a function's group.
  void accept_group(QTreeWidgetItem* group);
  /// The box under the list: the row in front's run and what to know about it.
  void refresh_from();
  void refresh_drafts();

  AiWork& work_;
  MainWindow& window_;
  bool refreshing_ = false;
  QString said_;  ///< what the last thing done came to
  QButtonGroup* kinds_ = nullptr;  ///< All, Names, Types, Comments, Other
  QAbstractButton* sure_ = nullptr;  ///< ≥ 80%
  QAbstractButton* run_chip_ = nullptr;  ///< which run, while more than one waits
  QString run_filter_;
  bool compact_ = false;
  bool only_run_ = false;  ///< run_filter_ stays, whatever comes of it
  std::vector<std::pair<QPointer<QLayout>, QMargins>> margins_;  ///< its rows' own, while compact
  ReviewList* list_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the proposals, or with none waiting the empty state
  QLabel* from_ = nullptr;
  QPushButton* accept_ = nullptr;
  QPushButton* reject_ = nullptr;
  QLabel* status_ = nullptr;
  QWidget* drafts_row_ = nullptr;
  QLabel* drafts_ = nullptr;
  QPushButton* take_drafts_ = nullptr;
};

}  // namespace geryon::ui
