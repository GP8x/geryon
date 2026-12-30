#pragma once

#include <QObject>
#include <QStringList>
#include <filesystem>
#include <functional>
#include <memory>
#include <vector>
#include <utility>

#include "geryon/analysis/pdb_load.hh"
#include "geryon/program/address.hh"

class QAction;
class QLabel;

namespace geryon::settings {
class Store;
}

namespace geryon::ui {

class CommandRegistry;
class MainWindow;
class ProgramDocument;

/// The analyzers known by name (the native ones and Ghidra's common ones), sorted: for completing one.
[[nodiscard]] QStringList known_analyzers();

/// The Analysis menu: the analyzers' options, running them, and how it's going.
class AnalysisCommands : public QObject {
  Q_OBJECT

 public:
  AnalysisCommands(MainWindow& window, CommandRegistry& commands, settings::Store& store);

  /// What can be done now follows the document in front.
  void update();
  /// Chooses for One Shot, in place of asking.
  void set_one_shot_chooser(std::function<QString(const QStringList&)> chooser) { one_shot_chooser_ = std::move(chooser); }
  /// A program has opened: asks about analyzing it, if it never has been and its "Should Ask To
  /// Analyze" doesn't say not to (shouldAskToAnalyze). Just imported, it asks whatever
  /// analysis.ask_on_open says, as import.analyze's "ask" does.
  void offer(const std::shared_ptr<ProgramDocument>& document, bool imported = false);
  /// Analyzes a program now, with the options it has (import.analyze's "always").
  void analyze(const std::shared_ptr<ProgramDocument>& document);
  /// analyzeCallback: the analysis options for a program, then analysis if they say so (Add To
  /// Program's Analyze).
  void options_then_analyze(const std::shared_ptr<ProgramDocument>& document) { options_of(document); }
  /// Shows how a run's going.
  void set_status_label(QLabel* label) { status_ = label; }
  /// Load PDB without its sheet: `file` applied to the program as LoadPdbTask applies it,
  /// as a run of its own; "" or why not.
  QString load_pdb_with(const std::shared_ptr<ProgramDocument>& document, const std::filesystem::path& file, const analysis::PdbLoadOptions& options);
  /// Demangle Symbol (DemangleSymbolScript's DemanglerCmd): the primary symbol's name at `at`
  /// demangled and applied there, as a run of its own; "" or why not. What came of it is said
  /// when the run's done.
  QString demangle_with(const std::shared_ptr<ProgramDocument>& document, program::Address at);
  /// Create PIC Switch (CreatePICSwitch): the switch after the computed jump at `at`, its
  /// cases referred to and disassembled, as a run of its own; "" or why not.
  QString pic_switch_with(const std::shared_ptr<ProgramDocument>& document, program::Address at);

 private:
  [[nodiscard]] std::shared_ptr<ProgramDocument> document() const;
  void options() { options_of(document()); }
  void options_of(const std::shared_ptr<ProgramDocument>& doc);
  void again();
  void one_shot();
  void load_pdb();
  void demangle();
  void pic_switch();
  void overwritten();
  void cancel();
  void run(const std::shared_ptr<ProgramDocument>& document);
  void watch(const std::shared_ptr<ProgramDocument>& document);
  void native(const std::shared_ptr<ProgramDocument>& document);
  /// Ghidra's part, one job: the program's closed for it, and opened again for `next`.
  void ghidra(const std::shared_ptr<ProgramDocument>& document, bool early, std::function<void(std::shared_ptr<ProgramDocument>)> next);
  void say(const QString& message);
  /// What was tried and failed: an error's notice, kept in the list of tasks.
  void failed(const QString& what, const Error& error);
  /// Analyze All Open: the native analyzers on each open program, one after another.
  void analyze_all_open();
  void next_in_queue();

  MainWindow& window_;
  settings::Store& store_;
  QAction* auto_ = nullptr;
  QAction* again_ = nullptr;
  QAction* one_shot_ = nullptr;
  QAction* load_pdb_ = nullptr;
  QAction* demangle_ = nullptr;
  std::shared_ptr<std::string> demangled_;  ///< what Demangle Symbol's run says when it's done
  QAction* pic_switch_ = nullptr;
  std::shared_ptr<std::string> pic_said_;  ///< what Create PIC Switch's run says when it's done
  std::function<QString(const QStringList&)> one_shot_chooser_;
  QAction* cancel_ = nullptr;
  QLabel* status_ = nullptr;
  bool late_wanted_ = false;  ///< Ghidra's later analyzers follow the native ones
  std::vector<std::weak_ptr<ProgramDocument>> queue_;  ///< Analyze All Open's programs still to go
};

}  // namespace geryon::ui
