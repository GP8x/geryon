#pragma once

#include <QString>
#include <QWidget>

class QPushButton;
class QTimer;

namespace geryon::ui {

class AiWork;
class EmptyStack;
class MainWindow;
class ReviewPanel;

/// The AI layout's panel under the code, Changes from this run: what the thread in front's latest
/// agent turn changed, waiting for review, as Review's rows for that run alone (Accept on each
/// function's group); Review N opens the review tab. While a run goes, or before any, it says so.
class RunChangesPanel : public QWidget {
  Q_OBJECT

 public:
  RunChangesPanel(AiWork& work, MainWindow& window, QWidget* parent = nullptr);
  /// The run it shows: the thread in front's latest with changes; none for none.
  [[nodiscard]] QString run() const { return run_; }
  [[nodiscard]] ReviewPanel* review() const { return review_; }
  /// How many of the run's changes wait.
  [[nodiscard]] int waiting() const { return waiting_; }
  /// Review N, in its bar (which rides beside its tab).
  [[nodiscard]] QPushButton* review_button() const { return open_; }
  void refresh();

 protected:
  void showEvent(QShowEvent* event) override;

 private:
  AiWork& work_;
  MainWindow& window_;
  QString run_;
  int waiting_ = 0;
  QPushButton* open_ = nullptr;
  ReviewPanel* review_ = nullptr;
  EmptyStack* stack_ = nullptr;
  QTimer* later_ = nullptr;
};

}  // namespace geryon::ui
