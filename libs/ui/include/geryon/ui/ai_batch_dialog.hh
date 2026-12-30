#pragma once

#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "geryon/ui/form_dialog.hh"

class QAbstractButton;
class QComboBox;
class QDoubleSpinBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QScrollArea;
class QSpinBox;
class QTimer;

namespace geryon::ui {

class AiTrustCard;
class AiWork;
class MainWindow;
class OptionCard;
class ProgramDocument;
class Stepper;
class Switch;

/// Run an AI Action on Functions: an action, the functions of the program in front it runs on,
/// what it may spend, then the check, as four steps or all on one page (ai.batch.one_page), with
/// an estimate beside every step. It runs as a task; Runs has its card.
class AiBatchDialog : public FormDialog {
  Q_OBJECT

 public:
  AiBatchDialog(AiWork& work, MainWindow& window, QWidget* parent = nullptr);
  /// The functions chosen now: their entries, without those skipped.
  [[nodiscard]] std::vector<std::string> chosen() const;
  /// Starts the batch (Run's work): its id, or none with why shown.
  QString start();
  /// The batch started, once one was.
  [[nodiscard]] const QString& started() const { return started_; }
  void set_action(const QString& id);
  [[nodiscard]] QString action() const;
  /// The functions (entries) chosen already, as a table's rows: a choice of their own, chosen.
  void set_functions(std::vector<std::string> entries);
  /// The estimate's words, as shown.
  [[nodiscard]] QString estimate_text() const;
  [[nodiscard]] int step() const { return step_; }
  void go_to_step(int i) { show_step(i); }
  void choose_all();
  void choose_named(const QString& text);
  /// What it may spend: tokens, or dollars, or neither (it runs to the end); how many at once.
  void set_budget(std::int64_t tokens, double cost, int concurrency);
  [[nodiscard]] QString said() const;

 private:
  QWidget* action_page();
  QWidget* functions_page();
  QWidget* limits_page();
  QWidget* run_page();
  QWidget* estimate_card();
  /// Shows step `i` (0 the action, 1 the functions, 2 the limits, 3 the check), or every step at
  /// once on one page.
  void show_step(int i);
  /// The pane as wide as its widest page, whatever the text's size: nothing in it is cut.
  void fit_pane();
  void refresh();
  /// Why the step shown can't be left, or the batch run; empty when it can.
  [[nodiscard]] QString held() const;
  /// The estimate again, once the choices have settled.
  void update_estimate();
  void set_profile(const QString& name);
  /// The functions of the choice made, before any are skipped.
  [[nodiscard]] std::vector<std::string> picked() const;
  [[nodiscard]] QString picked_words() const;
  [[nodiscard]] std::vector<std::string> selected() const;

  AiWork& work_;
  MainWindow& window_;
  std::shared_ptr<ProgramDocument> document_;
  int step_ = 0;
  bool one_page_ = false;
  Stepper* stepper_ = nullptr;
  QScrollArea* scroll_ = nullptr;
  QWidget* pages_[4] = {};
  std::map<QString, OptionCard*> actions_;
  OptionCard* given_card_ = nullptr;
  OptionCard* default_ = nullptr;
  OptionCard* selection_ = nullptr;
  OptionCard* named_ = nullptr;
  OptionCard* tagged_ = nullptr;
  OptionCard* called_ = nullptr;
  OptionCard* all_ = nullptr;
  QLineEdit* filter_ = nullptr;
  QComboBox* tag_ = nullptr;
  QSpinBox* limit_ = nullptr;
  Switch* skip_ = nullptr;
  QLabel* skip_words_ = nullptr;
  QWidget* skip_row_ = nullptr;
  QComboBox* profile_box_ = nullptr;
  QSpinBox* concurrency_ = nullptr;
  OptionCard* by_tokens_ = nullptr;
  OptionCard* by_cost_ = nullptr;
  OptionCard* never_ = nullptr;
  QSpinBox* tokens_ = nullptr;
  QDoubleSpinBox* cost_ = nullptr;
  bool budget_set_ = false;  ///< by a person: it no longer follows the estimate
  QLabel* summary_ = nullptr;
  QLabel* total_ = nullptr;
  QLabel* estimate_ = nullptr;
  QLabel* first_heading_ = nullptr;
  QLabel* first_ = nullptr;
  QLabel* error_ = nullptr;
  AiTrustCard* trust_ = nullptr;  ///< the question about the batch profile's host, before Run
  QPushButton* back_ = nullptr;
  QPushButton* page_button_ = nullptr;
  QTimer* estimate_timer_ = nullptr;
  std::string profile_;  ///< the profile picked instead of the batch role's, if one was
  bool asking_ = false;
  std::vector<std::string> given_;    ///< the functions a table chose
  std::string from_;                  ///< the function whose calls are followed: its entry
  mutable std::map<std::string, std::vector<std::string>> calls_;  ///< by entry, once followed
  std::set<std::string> answered_;    ///< those an earlier batch of this action answered
  QString started_;
};

}  // namespace geryon::ui
