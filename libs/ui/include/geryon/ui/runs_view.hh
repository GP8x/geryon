#pragma once

#include <QFrame>
#include <QPointer>
#include <QString>

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/ui/chat_transcript.hh"
#include "geryon/ui_core/runs.hh"

class QFont;
class QGridLayout;
class QLabel;
class QPushButton;
class QTimer;
class QVBoxLayout;

namespace geryon::ai {
struct RunRecord;
}  // namespace geryon::ai

namespace geryon::ui {

class AiWork;
class Chip;
class MainWindow;

struct ReviewRun;
/// A run waiting for review as its changes card says it: "7 names proposed", "1 change proposed".
[[nodiscard]] QString proposed_title(const ReviewRun& run);
/// Its first changes as the card lists them, each with its tick.
[[nodiscard]] std::vector<ChatChange> card_changes(const ReviewRun& run, std::size_t most = 4);

/// A run's changes card rows on a Runs entry while it waits: made again only when they change.
struct RunChanges {
  QPointer<QWidget> rows;
  std::vector<ChatChange> changes;
  int total = 0;
  /// Shows run's rows at `at` in `col` (none once it's no longer waiting).
  void show(AiWork& work, const QString& run, QVBoxLayout* col, int at, const QFont& code, QWidget* parent);
};

/// A batch's functions as cells, in the batch's order: done, failed, under way or waiting.
/// Hovering a cell names its function; clicking it says what it came to.
class BatchGrid : public QWidget {
  Q_OBJECT

 public:
  explicit BatchGrid(QWidget* parent = nullptr);
  /// The cells, and what a cell's tooltip says.
  void set_cells(std::vector<GridCell> cells, std::function<QString(const GridCell&)> describe);
  [[nodiscard]] const std::vector<GridCell>& cells() const { return cells_; }
  /// Where a cell is drawn, and the cell at a point.
  [[nodiscard]] QRect cell_rect(std::size_t i) const;
  [[nodiscard]] std::optional<std::size_t> cell_at(QPoint at) const;

  [[nodiscard]] bool hasHeightForWidth() const override { return true; }
  [[nodiscard]] int heightForWidth(int width) const override;
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;

 Q_SIGNALS:
  void cell_clicked(std::size_t index);

 protected:
  bool event(QEvent* event) override;
  void paintEvent(QPaintEvent* event) override;
  void mouseReleaseEvent(QMouseEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;

 private:
  int front_ = 0;  ///< the cell the keyboard is on
  [[nodiscard]] int columns(int width) const;
  std::vector<GridCell> cells_;
  std::function<QString(const GridCell&)> describe_;
};

/// One batch in Runs. Running: its grid, how many are done, failed, under way and waiting, its
/// tokens against the budget, its pace and what it has made, with Pause and Stop. Finished: what
/// it came to in a line, its tokens and how long it took, and Review where its proposals wait.
class BatchCard : public QFrame {
  Q_OBJECT

 public:
  BatchCard(AiWork& work, MainWindow& window, const QString& id, QWidget* parent = nullptr);
  [[nodiscard]] const QString& id() const { return id_; }
  /// Drawn again from the batch as it is now.
  void refresh();
  [[nodiscard]] BatchGrid* grid() const { return grid_; }
  /// Opens what one of its cells came to, as a click does.
  void open_cell(std::size_t index);
  /// Raw Events: each function, its state, tokens and what it came to, as a table.
  void raw_events();

 private:
  void raise_budget(std::int64_t tokens, double cost);
  void ask_budget();
  /// Review, at its proposals.
  void show_review();
  /// A toast that says so (`%1` the program's name), with the button that opens it.
  void offer_program(const QString& words);
  QPushButton* raise_ = nullptr;   ///< stopped at its limit: on with as much again
  QPushButton* budget_ = nullptr;  ///< or with another limit
  QPushButton* finish_ = nullptr;  ///< or not on: what it has proposed goes to Review
  [[nodiscard]] QString function_name(const std::string& entry) const;
  void go_to(const std::string& entry);
  void retry_failed();

  AiWork& work_;
  MainWindow& window_;
  QString id_;
  QLabel* icon_ = nullptr;
  QLabel* title_ = nullptr;
  Chip* state_ = nullptr;
  QFrame* rule_ = nullptr;  ///< under the head, while it runs
  QWidget* body_ = nullptr;
  QPushButton* pause_ = nullptr;
  QPushButton* stop_ = nullptr;
  BatchGrid* grid_ = nullptr;
  QWidget* counts_ = nullptr;
  QWidget* facts_ = nullptr;
  QLabel* tokens_ = nullptr;
  QWidget* meter_ = nullptr;
  double spent_ = -1;  ///< of the budget, for the meter; -1 for none
  QLabel* speed_label_ = nullptr;
  QLabel* speed_ = nullptr;
  QLabel* result_ = nullptr;
  QLabel* line_ = nullptr;  ///< finished: what it came to
  RunChanges changes_;      ///< finished, its proposals waiting: the first of them, ticked as in Review
  QLabel* meta_ = nullptr;  ///< finished: its tokens and how long it took
  QPushButton* review_ = nullptr;
  QPushButton* retry_ = nullptr;
  QPushButton* raw_ = nullptr;
};

/// Runs: the AI's work. Running work first, then what finished, under the day it ended, for a
/// week. Kept in the project's sidecar, so it's there after a restart.
/// How a run ended, in a line: an agent turn's ("1 change in 2 steps"), or an MCP client's
/// changes' ("1 change, sent to Review").
[[nodiscard]] QString run_line(const ai::RunRecord& record);

/// An agent's step: its tool, its arguments (JSON), how it went.
struct StepLine {
  QString tool, arguments;
  StepState state = StepState::Done;
};
/// How a tool's call went: `staged`, how many changes it staged (-1 not known), where it `writes`.
[[nodiscard]] StepState step_state(bool running, bool failed, bool suggested, bool writes, int staged);
/// Steps one under another, a line joining their marks: each done, failed or under way, in words,
/// what it's about as code. Runs' agent turns have them, and the conversation while a run goes.
[[nodiscard]] QWidget* step_timeline(const std::vector<StepLine>& steps, const QFont& code, QWidget* parent);

/// An agent turn's card: under way, its latest steps as they go; ended, how it ended. Either
/// opens its thread.
class AgentCard : public QFrame {
  Q_OBJECT

 public:
  /// An agent turn, by its run: under way, then as its record has it once it ended.
  AgentCard(AiWork& work, MainWindow& window, const QString& run, QWidget* parent = nullptr);
  [[nodiscard]] const QString& run() const { return run_; }
  void refresh();
  /// Opens the conversation it's in, in the Assistant's Chat.
  void open_thread();
  /// Raw Events: what the user said, each tool call with its arguments and result, each answer
  /// and note, as a table; from its kept conversation if it isn't the chat's now.
  void raw_events();

 private:
  AiWork& work_;
  MainWindow& window_;
  QString run_;
  QLabel* icon_ = nullptr;
  QLabel* title_ = nullptr;
  QLabel* step_ = nullptr;
  Chip* state_ = nullptr;
  QPushButton* stop_ = nullptr;
  QFrame* rule_ = nullptr;
  QWidget* body_ = nullptr;
  QWidget* steps_ = nullptr;
  QLabel* line_ = nullptr;
  QLabel* meta_ = nullptr;
  QPushButton* open_ = nullptr;
  QPushButton* raw_ = nullptr;
  QTimer* clock_ = nullptr;  ///< its time, a second at a time while it runs
  QString steps_shown_;      ///< what its steps were drawn from: drawn again when that changes
};

/// The changes an MCP client sent: where they went, with Review while they wait there.
class McpCard : public QFrame {
  Q_OBJECT

 public:
  McpCard(AiWork& work, MainWindow& window, const QString& run, QWidget* parent = nullptr);
  [[nodiscard]] const QString& run() const { return run_; }
  void refresh();

 private:
  AiWork& work_;
  MainWindow& window_;
  QString run_;
  QLabel* icon_ = nullptr;
  QLabel* title_ = nullptr;
  Chip* state_ = nullptr;
  QLabel* line_ = nullptr;
  RunChanges changes_;  ///< while its changes wait: the first of them, ticked as in Review
  QVBoxLayout* col_ = nullptr;
  QLabel* meta_ = nullptr;
  QPushButton* review_ = nullptr;
};

class RunsView : public QWidget {
  Q_OBJECT

 public:
  RunsView(AiWork& work, MainWindow& window, QWidget* parent = nullptr);
  void refresh();
  /// The runs shown, and those of them finished.
  [[nodiscard]] int count() const { return static_cast<int>(cards_.size()); }
  [[nodiscard]] int finished_count() const { return finished_; }
  /// Ghost names' line under Today ("Ghost names · 42 functions · 120k tokens"), if there's one.
  [[nodiscard]] QString ghost_line() const;
  [[nodiscard]] BatchCard* card(const QString& id) const;
  /// An agent turn's card: the one under way (`run` empty), or one that ended.
  /// An agent turn's card; with no run, the oldest under way's.
  [[nodiscard]] AgentCard* agent_card(const QString& run = {}) const;
  [[nodiscard]] McpCard* mcp_card(const QString& run) const;
  /// Clear Finished Runs: what's finished now leaves the list, for this session.
  void clear_finished();

 Q_SIGNALS:
  void counted();

 private:
  AiWork& work_;
  MainWindow& window_;
  QVBoxLayout* list_ = nullptr;
  std::map<QString, QPointer<QFrame>> cards_;  ///< by "batch:<id>", "turn:<run>", "mcp:<run>"; "turn:" is the one under way
  std::map<RunDay, QLabel*> days_;
  QLabel* ghosts_ = nullptr;  ///< ghost names' background requests today, a line under Today
  std::set<std::string> cleared_;
  int finished_ = 0;
  QFrame* paused_ = nullptr;  ///< over the cards while all AI work is paused, with Resume
};

}  // namespace geryon::ui
