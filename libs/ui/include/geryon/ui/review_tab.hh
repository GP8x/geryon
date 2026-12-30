#pragma once

#include "geryon/ui/editor_tab.hh"
#include "geryon/ui/review_list.hh"

class QHBoxLayout;
class QLabel;
class QPushButton;
class QSlider;

namespace geryon::ui {

class AiWork;
class DecompilerTab;
class EmptyStack;
class MainWindow;

/// Review as a tab: the waiting proposals grouped by their function, as Review lists them, the
/// reason of the row in front under them; beside them the function in the decompiler with its
/// inline diff, unless the window shows it there already. All of them, or a run's or a function's
/// alone; what it counts, ticks, accepts and rejects is what it lists. A confidence threshold
/// ticks what's at or above it. J and K step, A and R accept and reject the row in front, Space
/// ticks it.
class ReviewTab final : public EditorTab {
  Q_OBJECT

 public:
  explicit ReviewTab(MainWindow& window, QWidget* parent = nullptr);

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] std::string_view glyph() const override { return "list-checks"; }
  /// {"kind": "review"}.
  [[nodiscard]] QJsonObject save() const override;
  /// Lists what `filter` shows, and says so; the default filter lists everything.
  void show_only(const ReviewFilter& filter);
  [[nodiscard]] ReviewList* tree() const { return list_; }
  [[nodiscard]] int threshold() const;
  /// Ticks what it lists at or above `percent`, and nothing else of it.
  void tick_from(int percent);
  void accept_ticked();
  void reject_ticked();

 protected:
  void resizeEvent(QResizeEvent* event) override;
  void showEvent(QShowEvent* event) override;

 private:
  /// What's round the list, as its rows changed.
  void listed();
  /// Narrow: "Tick from" goes, then the threshold, then Reject and Accept show their icons alone.
  void fit_bar();
  /// The row in front: its reason, and its function beside.
  void show_current();
  void step(int by);
  void decide_current(bool accept);

  MainWindow& window_;
  AiWork& work_;
  ReviewList* list_ = nullptr;
  EmptyStack* stack_ = nullptr;
  QLabel* reason_ = nullptr;
  QLabel* only_ = nullptr;  ///< what it lists, where that isn't everything
  QString run_title_;       ///< the run's it lists, once it's gone too
  QLabel* counts_ = nullptr;
  QPushButton* all_ = nullptr;  ///< "All 31": back to everything
  QSlider* slider_ = nullptr;
  QLabel* sure_ = nullptr;
  bool says_sure_ = false;  ///< what it lists says how sure it is: there's a threshold
  QPushButton* accept_ = nullptr;
  QPushButton* reject_ = nullptr;
  QHBoxLayout* bar_ = nullptr;
  QLabel* from_ = nullptr;
  QString accept_text_, reject_text_;  ///< their words, icons alone or not
  DecompilerTab* decompiler_ = nullptr;
  QString gone_to_;  ///< the proposal the code was last shown for: it's gone to once
};

}  // namespace geryon::ui
