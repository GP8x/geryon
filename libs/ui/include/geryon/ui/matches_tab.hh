#pragma once

// The Matches tab: the functions of two programs paired by the
// program match, a table of the pairs (both names, the matcher, similarity, confidence, the user's
// decision, and Triage's kind, interest and line), filters, the functions each program has alone,
// and the selected pair's Compare views below. Accept and Reject decide every pair selected and go
// on to the next one, Pair by Hand pairs two functions left alone, each with a key that works in
// this tab; the decisions are kept with the matches in the project's sidecar where both
// programs are in it, and the next match takes them. Port… sends what the other program's
// side carries into this one's to the Review panel; Triage asks the AI about the changed
// pairs as a batch.
//
// Matching and porting run in the background over copies of both programs, the window free
// meanwhile: the tab shows the work in place (the first match where the pairs will be, a later one
// over the last pairs, shown out of date) and its button becomes Stop. The match runs again by
// itself a few seconds after the last edit of either program.

#include <QPointer>
#include <QString>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "geryon/compare/match_store.hh"
#include "geryon/compare/port.hh"
#include "geryon/compare/program_match.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/editor_tab.hh"

class QAction;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QTableWidget;
class QTimer;
class QToolButton;

namespace geryon::project {
class Project;
}
namespace geryon::settings {
class Store;
}

namespace geryon::ui {

class AiWork;
class BarFit;
class CompareTab;
class EmptyStack;
class ProgramDocument;
class ProgressButton;
class RowsFilter;
class TextFilter;

class MatchesTab : public EditorTab {
  Q_OBJECT

 public:
  /// What the tab is given of the window: the project (for kept matches), the AI's work (the
  /// Review panel and Triage's batches) and its way of saying that it can't be asked.
  struct Host {
    std::function<const project::Project*()> project;
    AiWork* work = nullptr;
    std::function<void(const Error&)> cannot_ask;  ///< says why the AI couldn't be asked
  };
  /// `a` is the program ported into, `b` the one ported from.
  MatchesTab(settings::Store& store, Host host, const QFont& code_font, std::shared_ptr<ProgramDocument> a, std::shared_ptr<ProgramDocument> b,
             QWidget* parent = nullptr);
  ~MatchesTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Table; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override { return {}; }
  [[nodiscard]] bool working() const override { return matching() || porting(); }
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document(int side) const { return side == 0 ? a_ : b_; }

  /// How long after the last edit of either program the match runs again by itself.
  static constexpr int kRematchAfterEditMs = 3000;

  /// Matches the programs again in the background, the kept decisions taken (`fresh` leaves them
  /// out), with a row in the task list. A match under way is stopped first. The last pairs stay,
  /// shown out of date, until the new ones land.
  void rematch(bool fresh = false);
  /// A match under way: its task (none, 0, between matches).
  [[nodiscard]] bool matching() const { return match_task_ != 0; }
  [[nodiscard]] CopyTaskId match_task() const { return match_task_; }
  /// Stops the match under way, as its Stop does.
  void stop_match();
  /// The decisions on the pairs selected: taken first whenever they're matched again, or never
  /// made. The next pair in the list is the one selected then.
  void accept();
  void reject();
  /// Pairs the functions chosen in the two lists of those left alone.
  void pair_by_hand();
  /// The window's commands for those three, whose keys work in the tab: its buttons' and menus'.
  void set_pair_actions(QAction* accept, QAction* reject, QAction* pair);
  /// Port…: the dialog, then the Review panel.
  void port();
  /// Triage the Changes: the changed pairs, none rejected, as a batch.
  void triage();

  enum class Filter { All, Confident, NotConfident, Accepted, Rejected, Changed };
  void set_filter(Filter filter, const QString& text = {});

  /// Which pairs Port takes.
  enum class PortPairs { ConfidentAndAccepted, Selected, AllNotRejected };
  /// What came of a port: what went to the Review panel, or why nothing did.
  using PortDone = std::function<void(const Result<QString>& said)>;
  /// Port without the dialog, as it would choose: for the dialog's Review, and tests. It runs in
  /// the background over copies of both programs (with the variables, each pair decompiled there),
  /// and its changes go to the Review panel when it's done: then `done` hears what was said. An
  /// error at once if there's nothing to port, or a port is under way.
  [[nodiscard]] Result<void> port_with(PortPairs pairs, const compare::PortOptions& options, PortDone done = {});
  [[nodiscard]] bool porting() const { return port_task_ != 0; }
  [[nodiscard]] CopyTaskId port_task() const { return port_task_; }
  /// Stops the port under way, as its Stop does.
  void stop_port();

  // For tests.
  [[nodiscard]] const compare::KeptMatches& matches() const { return kept_; }
  [[nodiscard]] QTableWidget* table() const { return table_; }
  [[nodiscard]] QListWidget* only_a() const { return only_a_; }
  [[nodiscard]] QListWidget* only_b() const { return only_b_; }
  [[nodiscard]] CompareTab* compare() const { return compare_; }
  /// The pairs and the lists of those left alone, or in their place the first match at work, or
  /// why there are none.
  [[nodiscard]] EmptyStack* pairs_view() const { return pairs_; }
  /// Match Again, Stop while a match runs; Port…, Stop while a port runs.
  [[nodiscard]] QPushButton* match_button() const;
  [[nodiscard]] QPushButton* port_button() const;
  /// The line under the pairs: how many there are, or the work under way.
  [[nodiscard]] QString status() const;
  /// Whether the pairs shown are out of date: a match runs over them.
  [[nodiscard]] bool out_of_date() const;
  [[nodiscard]] int visible_rows() const;
  /// The row showing the pair whose a-side entry is `a`, made current; false if it isn't shown.
  bool select(program::Address a);
  /// Triage's answer for a pair, by a's entry, from the newest triage batch: kind, interest, line.
  struct Triaged {
    std::string kind, line;
    int interest = 0;
    double confidence = 0;
  };
  [[nodiscard]] std::optional<Triaged> triaged(program::Address a) const;

 Q_SIGNALS:
  void message(const QString& text);

 private:
  /// Starts a match over copies of both programs, a task under way stopped first. `by_hand`: the
  /// user's, with a row in the task list and a toast if it fails; else quiet, the tab alone shows it.
  void start_match(bool fresh, bool by_hand);
  /// What a match started from, for its result.
  struct MatchStart {
    std::uint64_t run = 0;  ///< match_run_ as it started
    bool fresh = false, by_hand = false;
    int decisions = 0;  ///< decisions_ as it started
    std::optional<compare::KeptMatches> before;  ///< the decisions it took
    std::optional<std::pair<std::string, std::string>> ids;
  };
  /// A match's result, in the programs' own addresses, on the window's thread: the pairs it
  /// found with the decisions kept, unless another match has started since.
  void take_match(const MatchStart& start, CopyDone<compare::ProgramMatch>& done);
  /// A port's ChangeSet to the Review panel, on the window's thread; `done` told what came of it.
  void take_port(CopyDone<compare::Ported>& over, const PortDone& done);
  /// The buttons, the pairs' look and the status line as the work under way is.
  void show_work();
  /// The status line: the work under way, else what the pairs come to.
  void show_status();
  void fill();
  /// Shows the pairs the filters let by, and returns how many.
  int refilter(const TextFilter& text);
  void show_current();
  void decide(compare::PairState state);
  /// The rows selected that show, from the top.
  [[nodiscard]] std::vector<int> selected_rows() const;
  [[nodiscard]] compare::KeptPair& pair_at(int row);
  [[nodiscard]] const compare::KeptPair& pair_at(int row) const;
  [[nodiscard]] int row_of(program::Address a) const;
  /// How many pairs there are and show, into the line under them.
  void count();
  /// A menu of the buttons' commands.
  void show_menu(std::initializer_list<const QToolButton*> buttons, const QPoint& global);
  /// The matches kept in the project's sidecar, keyed by both programs, where both are in it.
  void keep();
  void load_triage();
  [[nodiscard]] std::optional<std::pair<std::string, std::string>> keys() const;
  [[nodiscard]] std::filesystem::path sidecar() const;
  [[nodiscard]] const compare::KeptPair* current() const;
  [[nodiscard]] QString name_of(int side, program::Address at) const;

  settings::Store& store_;
  Host host_;
  std::shared_ptr<ProgramDocument> a_, b_;
  compare::KeptMatches kept_;
  std::map<program::Address, Triaged> triage_;
  QString triage_batch_;  ///< the batch Triage now runs, whose answers fill in as they come
  Filter filter_ = Filter::All;
  QComboBox* filters_ = nullptr;
  QLineEdit* search_ = nullptr;
  RowsFilter* filtering_ = nullptr;
  QToolButton* accept_ = nullptr;
  QToolButton* reject_ = nullptr;
  QToolButton* pair_ = nullptr;
  QTableWidget* table_ = nullptr;
  QLabel* only_a_title_ = nullptr;
  QLabel* only_b_title_ = nullptr;
  QListWidget* only_a_ = nullptr;
  QListWidget* only_b_ = nullptr;
  CompareTab* compare_ = nullptr;
  EmptyStack* pairs_ = nullptr;
  QLabel* status_ = nullptr;
  QString summary_;  ///< the status line while nothing runs
  ProgressButton* match_button_ = nullptr;
  ProgressButton* port_button_ = nullptr;
  QAction* match_again_ = nullptr;  ///< the empty state's way on, once a first match didn't land
  QPushButton* triage_button_ = nullptr;
  /// Starts the match again once the edits settle.
  QTimer* rematch_after_edit_ = nullptr;
  CopyTaskId match_task_ = 0, port_task_ = 0;
  std::uint64_t match_run_ = 0;  ///< counts the matches started: what a superseded one's result is told apart by
  bool match_by_hand_ = false;   ///< the match under way is the user's
  bool matched_ = false;         ///< a match has landed: the pairs shown are one
  int decisions_ = 0;            ///< counts the decisions made, for a match that ran over them
  int porting_pairs_ = 0;  ///< the port under way's, for the status line
};

}  // namespace geryon::ui
