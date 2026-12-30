#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <QObject>
#include <QSet>
#include <QString>

#include <string>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/ui/assistant.hh"

class QAction;
class QMenu;

namespace ads {
class CDockWidget;
}

namespace geryon::ui {

class AiChangesPanel;
class AiPanel;
class RunChangesPanel;
class RunFollower;
class ThreadsPanel;
class AiWork;
class CommandRegistry;
class MainWindow;
class ProgramDocument;
class ReviewPanel;
struct GraphAsk;

/// A window's AI commands: an action on the function where the keyboard is (ai.action.<id>, all of
/// them under ai.actions, the AI submenu of the listing's and the decompiler's context menus), the
/// Assistant and its sections (assistant.*); and the AI in the graphs: graph.ai.*,
/// graph.call_graph.ai.* and ai.ask_afresh.
class AiCommands : public QObject {
  Q_OBJECT

 public:
  AiCommands(MainWindow& window, CommandRegistry& commands, AiWork& work);
  /// The Assistant shown, at an answer in Chat.
  void reveal_answer(int answer);
  /// The Assistant shown at a section.
  void reveal(Assistant::Section section);
  /// Says why the AI couldn't be asked: with no model connected, that, and the way to connect one.
  void cannot_ask(const Error& why);
  /// The Assistant shown at Review, at a page.
  void reveal_review(Assistant::ReviewPage page = Assistant::ReviewPage::Waiting);

  /// Runs an action where the keyboard is: false after saying why it can't.
  bool run(const QString& action);
  /// Starts an action on the function where the keyboard is, in `thread` with its conversation
  /// (none: a thread of its own): its answer's id, or why not (said already where the message
  /// is empty).
  [[nodiscard]] Result<int> start(const QString& action, const QString& thread = {}, const QString& also = {}, const QString& profile = {});
  /// The program in front's triage, in `thread` (none: a thread of its own).
  [[nodiscard]] Result<int> start_triage(const QString& thread = {}, const QString& profile = {});
  /// Asks in the Assistant's chat, shown for it, before anything about `program` goes to the
  /// host of `profile` (a name or a role), where that has to be asked: `go` runs once it's
  /// allowed, with the profile chosen instead, if one was. False where nothing needs asking.
  bool ask_first(const std::string& profile, const QString& program, std::function<void(const QString& instead)> go);
  [[nodiscard]] Assistant* assistant() const { return assistant_; }
  [[nodiscard]] ads::CDockWidget* assistant_dock() const { return assistant_dock_; }
  /// Its sections' panels: Chat, Review's Waiting and Applied.
  [[nodiscard]] AiPanel* panel() const { return assistant_->chat(); }
  [[nodiscard]] ReviewPanel* review() const { return assistant_->waiting(); }
  [[nodiscard]] AiChangesPanel* changes() const { return assistant_->applied(); }
  /// The AI layout's panels: the threads at its left, the run's changes under its code; and its
  /// code following the run.
  [[nodiscard]] ThreadsPanel* threads() const { return threads_; }
  [[nodiscard]] ads::CDockWidget* threads_dock() const { return threads_dock_; }
  [[nodiscard]] RunChangesPanel* run_changes() const { return run_changes_; }
  [[nodiscard]] ads::CDockWidget* run_changes_dock() const { return run_changes_dock_; }
  [[nodiscard]] RunFollower* follower() const { return follower_; }
  /// The master switch and the review settings say what shows: the Assistant, Review alone
  /// while a run that isn't the AI's waits with the AI off, or nothing.
  void update_visibility(bool ai_on);
  /// Floats the Assistant, or docks it again.
  void toggle_float();

  /// What an AI changed at the cursor: the name, a variable's name and type, the function's
  /// signature and comments there, each by its record's address and what it's about. Only what
  /// has an AI record.
  [[nodiscard]] std::vector<std::pair<program::Address, std::string>> changes_here();
  /// Mark Reviewed, Mark as Mine, Revert: on what an AI changed at the cursor.
  void mark(bool reviewed);
  /// The same commands and Open Transcript, by their ids, on one change of `document`, wherever
  /// the cursor is: the one at `at` about `about`, or a type's, without an address, by its path.
  void act_on(const QString& command, const std::shared_ptr<ProgramDocument>& document, program::Address at, const QString& about);
  /// The default name under the cursor of the code view in front that the AI suggests a name
  /// for: its program, its function's entry, the name.
  struct Ghost {
    QString program;
    program::Address entry;
    QString name;
  };
  [[nodiscard]] std::optional<Ghost> ghost_here() const;
  bool told_of_ghosts_ = false;  ///< the first name taken in a session says so, with Undo
  void revert();
  /// The conversation, or the action's prompt and answer, an AI change at the cursor came from.
  void open_transcript();
  /// Goes to the next (or previous) AI change nobody has reviewed.
  void next_unreviewed(bool forward);

  // The AI in the graphs (graph_ai_commands.cc), on the function graph and the call graph
  // explorer the commands act on. Each says why it can't, if it can't.
  /// Summarize with AI: the focused fold or group, else the selected blocks (grouped by the
  /// summary), else the focused block; the summary labels it.
  bool summarize_blocks();
  /// The focused graph's block summaries: on (kept, or asked once), or off.
  void block_summaries();
  /// The focused group's summary as the pre-comment at its first address, to review or applied.
  bool comment_summary();
  /// Explain the Path with AI: from the other selected block (else the entry) to the focused one.
  bool explain_block_path();
  /// Ask AI About the Selected Blocks: the chat, their disassembly and C its selection's chip.
  bool ask_about_blocks();
  /// The cards' one-line summaries: the focused function's, the selected ones', or those in view.
  enum class Cards { Focused, Selected, Visible };
  bool summarize_cards(Cards which);
  /// Explain the Call Path with AI: the path the path finder picks out.
  bool explain_call_path();
  /// Explain the Change: the Compare tab in front's two functions, their C and its diff,
  /// asked of the AI; the answer in the AI panel, kept as the graphs' are.
  bool explain_change();
  /// The AI panel's answer asked again, not from the answers kept.
  bool ask_afresh();

  /// A suggested name taken (`name` empty: all of the function's, as one change) or dropped.
  void answer_ghost(const QString& program, program::Address entry, const QString& name, bool take);

 private:
  QSet<QString> tab_opened_for_;  ///< runs whose size opened review as a tab
  void add_graph_commands(CommandRegistry& commands);
  void say(const QString& text);
  /// What an action would run on, from where the keyboard is.
  struct Subject {
    std::shared_ptr<ProgramDocument> document;
    program::Address function;
    QString target;  ///< the variable it's about, where the action has one
  };
  [[nodiscard]] Result<Subject> subject(const QString& action) const;
  /// Shows what was started in the Assistant, or says why it didn't start.
  bool began(const Result<int>& answer);
  /// Asks a graph's question, once its host may be asked.
  bool ask(GraphAsk ask, bool in_the_graph = false);
  /// Shows an ask's answer, or says why it didn't start.
  /// Shown in the Assistant, or (`in_the_graph`) left to the graph that draws it; false, said, if it
  /// couldn't start.
  bool started(Result<int> answer, bool in_the_graph = false);
  MainWindow& window_;
  AiWork& work_;
  /// Opens the Assistant if it's closed, in front where it is.
  void open_assistant();
  QMenu* menu_ = nullptr;
  Assistant* assistant_ = nullptr;
  ads::CDockWidget* assistant_dock_ = nullptr;
  ThreadsPanel* threads_ = nullptr;
  ads::CDockWidget* threads_dock_ = nullptr;
  RunChangesPanel* run_changes_ = nullptr;
  ads::CDockWidget* run_changes_dock_ = nullptr;
  RunFollower* follower_ = nullptr;
  bool ai_on_ = true;  ///< as update_visibility was last told
  /// The change a card's command is for, while it runs; without one, what's at the cursor.
  struct Picked {
    std::shared_ptr<ProgramDocument> document;
    program::Address at;
    std::string about;
  };
  std::optional<Picked> picked_;
  [[nodiscard]] std::shared_ptr<ProgramDocument> document_here() const;
};

}  // namespace geryon::ui
