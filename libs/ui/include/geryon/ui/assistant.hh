#pragma once

#include <QPointer>
#include <QWidget>

#include <cstdint>
#include <map>

#include "geryon/ui_core/tasks.hh"

class QAbstractButton;
class QIcon;
class QButtonGroup;
class QAction;
class QToolButton;
class QLabel;
class QLineEdit;
class QListWidgetItem;
class QListWidget;
class QPushButton;
class QStackedWidget;
class QTreeWidget;
class QVBoxLayout;

namespace geryon::ui {

class ItemMenu;
class AiChangesPanel;
class AiPanel;
class AiWork;
class EmptyStack;
class MainWindow;
class ReviewPanel;
class RunsView;
class ThreadList;

/// The Assistant: the AI's one home in the window, a sidebar at its right with four sections.
/// Chat is where actions answer and conversations happen; Review is the proposals waiting, the
/// AI's work applied, and what was rejected; Runs is the AI's work running and done; History is
/// the conversations kept in the project. With the AI off it is Review alone, there while a run
/// that isn't the AI's (a port, a diff) waits.
class Assistant : public QWidget {
  Q_OBJECT

 public:
  enum class Section : std::uint8_t { Chat, Review, Runs, History };
  enum class ReviewPage : std::uint8_t { Waiting, Applied, Rejected };

  Assistant(AiWork& work, MainWindow& window, QWidget* parent = nullptr);

  void show_section(Section section);
  [[nodiscard]] Section section() const;
  /// Review, at one of its pages.
  void show_review(ReviewPage page);
  [[nodiscard]] ReviewPage review_page() const;
  /// Review alone: no other section, nothing of the AI's look or name (the AI off).
  void set_review_only(bool only);
  [[nodiscard]] bool review_only() const { return review_only_; }
  /// Whether Review has Waiting: not while review is inline only (ai.review.panel).
  void set_waiting_shown(bool shown);
  /// What its tab says and shows: "Assistant" and its mark, or "Review" and Review's while
  /// it's Review alone; in the AI layout the thread in front ("Agent: name the parser").
  [[nodiscard]] QString title() const;
  [[nodiscard]] QIcon mark() const;
  /// The AI layout: the conversation alone, under its tab, which names the thread in front, with
  /// the context meter beside it ("18.2k of 200k tokens": a run's spend against its budget while
  /// one goes, else what the next message would take against the context window). Its sections,
  /// New thread, the layout's button and Float are the layout's other panels' there. With another
  /// section in front its header has that one's name and the way back, as Escape does.
  void set_agent_layout(bool on);
  [[nodiscard]] bool agent_layout() const { return agent_layout_; }
  /// The meter's words, as shown in the AI layout (for tests).
  [[nodiscard]] QString meter_text() const;

  [[nodiscard]] AiPanel* chat() const { return chat_; }
  [[nodiscard]] ReviewPanel* waiting() const { return waiting_; }
  [[nodiscard]] AiChangesPanel* applied() const { return applied_; }
  [[nodiscard]] QTreeWidget* rejected_tree() const { return rejected_tree_; }
  /// The section switch's button for a section, and Review's for a page (for tests).
  [[nodiscard]] QAbstractButton* section_button(Section section) const;
  [[nodiscard]] QAbstractButton* review_button(ReviewPage page) const;
  /// Restore and Clear Rejected: on what Rejected has ticked.
  void restore_checked();
  void clear_rejected();
  /// The conversations History lists, as filtered now.
  [[nodiscard]] int history_count() const;
  /// Opens one of them in Chat, by its place in the list (counting only the conversations).
  bool open_history(int row);
  /// A History row's right-click menu: Rename…, Pin (Unpin), Delete….
  void fill_history_menu(ItemMenu& menu, int row);
  /// Rename… (asking for the title), Pin or Unpin, Delete… (asking first): false if it didn't.
  bool rename_history(int row);
  bool pin_history(int row);
  bool delete_history(int row);
  /// What History lists as filtered now, headings too ("Pinned", a title …), for tests.
  [[nodiscard]] QStringList history_rows() const;
  [[nodiscard]] QLineEdit* history_filter() const { return history_filter_; }
  /// The runs Runs lists.
  [[nodiscard]] int runs_count() const;
  [[nodiscard]] RunsView* runs_view() const { return runs_view_; }

 Q_SIGNALS:
  void title_changed();
  /// ⤢ in the bar: out of the window, or back in.
  void float_requested();
  /// The agent view's button: the window's other layout, or back.
  void agent_view_requested();

 protected:
  void showEvent(QShowEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;

 private:
  /// The header's parts, as the layout and the section in front have them.
  void update_header();
  /// In the AI layout, with another section where the conversation goes.
  [[nodiscard]] bool away() const;
  void go_back();
  QToolButton* back_ = nullptr;
  QLabel* place_ = nullptr;  ///< the section's name, beside the way back
  bool metered_ = false;     ///< there's a limit for the meter's bar to show
  /// Restore, as many as are ticked.
  void update_restore();
  /// New thread, or in Runs a new batch.
  void update_new_buttons();
  QToolButton* new_batch_ = nullptr;
  QAction* new_run_ = nullptr;
  void update_counts();
  void refresh_rejected();
  void fill_history();
  /// The row'th thread History lists, past the headings.
  [[nodiscard]] QListWidgetItem* history_item(int row) const;
  void refresh_runs();
  /// What takes the keyboard when the Assistant's opened: the section's own control.
  void update_focus();
  /// In the AI layout: its title and the meter, as the thread in front has them now.
  void refresh_head();

  AiWork& work_;
  MainWindow& window_;
  bool review_only_ = false;
  bool agent_layout_ = false;
  QString head_title_;  ///< the thread in front's, while in the AI layout
  bool head_agent_ = false;
  QAbstractButton* agent_view_ = nullptr;
  QLabel* meter_text_ = nullptr;
  QWidget* meter_bar_ = nullptr;
  bool waiting_shown_ = true;
  QButtonGroup* sections_ = nullptr;
  QWidget* sections_frame_ = nullptr;
  QLabel* mark_ = nullptr;  ///< the Assistant's mark, at its header's start
  /// The AI layout's header: the thread's name, and the field that changes it in its place.
  QLabel* thread_title_ = nullptr;
  QLineEdit* thread_edit_ = nullptr;
  QAbstractButton* thread_pencil_ = nullptr;
  [[nodiscard]] QString thread_name() const;
  void rename_here();
  void end_rename(bool keep);
  void update_thread_actions();
  QAbstractButton* pin_thread_ = nullptr;
  QAbstractButton* delete_thread_ = nullptr;
  QAbstractButton* copy_thread_ = nullptr;  ///< under the ⋯, as are the ones below
  QAbstractButton* accept_all_ = nullptr;  ///< under the ⋯, as is the one below
  QAbstractButton* auto_apply_ = nullptr;
  QAbstractButton* new_thread_ = nullptr;
  QAbstractButton* float_ = nullptr;
  QStackedWidget* pages_ = nullptr;
  AiPanel* chat_ = nullptr;
  // Review.
  QButtonGroup* review_pages_ = nullptr;
  QWidget* review_pages_frame_ = nullptr;
  QStackedWidget* review_stack_ = nullptr;
  ReviewPanel* waiting_ = nullptr;
  AiChangesPanel* applied_ = nullptr;
  EmptyStack* rejected_ = nullptr;
  QTreeWidget* rejected_tree_ = nullptr;
  QLineEdit* rejected_filter_ = nullptr;
  class RowsFilter* rejected_filtering_ = nullptr;
  QPushButton* restore_ = nullptr;
  QAbstractButton* rejected_more_ = nullptr;
  // Runs.
  EmptyStack* runs_ = nullptr;
  RunsView* runs_view_ = nullptr;
  QAbstractButton* clear_runs_ = nullptr;  ///< under the ⋯: the finished runs go
  // History.
  EmptyStack* history_ = nullptr;
  QLineEdit* history_filter_ = nullptr;
  class RowsFilter* history_filtering_ = nullptr;
  ThreadList* history_list_ = nullptr;
};

}  // namespace geryon::ui
