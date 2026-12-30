#pragma once

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/rule_bisect.hh"
#include "geryon/program/functions.hh"
#include "geryon/ui/form_dialog.hh"

class QComboBox;
class QLabel;
class QPushButton;
class QTextBrowser;
class QTimer;
class QTreeWidget;

namespace geryon::ui {

class ProgramDocument;
class Workspace;
struct DecompiledResult;

/// A/B compare: one function as it stands against the same function decompiled with
/// another root action and rules off, as a diff of the C and of the high p-code. Apply keeps
/// what was tried, at the function's scope; Discard leaves things as they were. Shown, it compares
/// at once and again as each rule is ticked.
class DecompilerCompare : public FormDialog {
  Q_OBJECT

 public:
  DecompilerCompare(Workspace& workspace, std::shared_ptr<ProgramDocument> document, const program::Function& function, QWidget* parent = nullptr);

  /// What to try: rules to turn off, and the root action.
  void set_trial(const std::vector<std::string>& rules_off, const QString& root = QStringLiteral("decompile"));
  void run();
  [[nodiscard]] bool running() const { return pending_ != 0; }
  [[nodiscard]] QString text() const;

 Q_SIGNALS:
  void finished_run();

 protected:
  void showEvent(QShowEvent* event) override;

 private:
  void show_diff();
  /// Keeps what was tried; false when it couldn't, having said why.
  bool apply();
  /// Something's ticked or chosen: what the footer's buttons say of it.
  void changed();
  [[nodiscard]] std::vector<std::string> rules_off() const;

  Workspace& workspace_;
  std::shared_ptr<ProgramDocument> document_;
  const program::Function& function_;
  QComboBox* root_ = nullptr;
  QTreeWidget* rules_ = nullptr;
  QTextBrowser* diff_ = nullptr;
  QTimer* later_ = nullptr;
  bool high_ = false;  ///< the high p-code is on show, not the C
  bool keeps_ = true;  ///< a project's settings can keep the function's options
  std::shared_ptr<const DecompiledResult> base_, trial_;
  int pending_ = 0;
  std::uint64_t request_ = 0;
};

/// "Which Rule Did This?": bisects the active rules over a piece of the C, running both halves of
/// each round side by side, and offers the result as an A/B. A heuristic, and it says so.
class RuleBisectDialog : public FormDialog {
  Q_OBJECT

 public:
  RuleBisectDialog(Workspace& workspace, std::shared_ptr<ProgramDocument> document, const program::Function& function, QString piece, QWidget* parent = nullptr);

  void start();
  [[nodiscard]] bool running() const { return running_; }
  [[nodiscard]] const std::vector<std::string>& found() const { return bisect_.found(); }
  [[nodiscard]] bool only_failed() const { return bisect_.only_failed(); }
  [[nodiscard]] QString status() const;

 Q_SIGNALS:
  void finished_bisect();

 private:
  void round();
  void end();
  [[nodiscard]] decomp::RuleBisect::Outcome outcome(const DecompiledResult& result) const;

  Workspace& workspace_;
  std::shared_ptr<ProgramDocument> document_;
  const program::Function& function_;
  QString piece_;
  decomp::RuleBisect bisect_;
  QLabel* status_ = nullptr;
  QPushButton* compare_ = nullptr;
  std::optional<decomp::RuleBisect::Outcome> first_, second_;
  bool running_ = false;
  std::uint64_t generation_ = 0;
};

}  // namespace geryon::ui
