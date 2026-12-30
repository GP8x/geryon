#pragma once

#include <QString>

#include <string>
#include <utility>
#include <vector>

#include "geryon/fallback/ghidra_scripts.hh"
#include "geryon/ui/form_dialog.hh"

class QLineEdit;
class QTableWidget;

namespace geryon::ui {

class Switch;

/// Run with Ghidra: what a legacy Ghidra script is run with on the program in front, by
/// headless Ghidra through the fallback: its arguments (getScriptArgs), the answers its ask*()
/// calls read (<Script>.properties), and whether what it changes is kept (or -readOnly).
class GhidraScriptDialog : public FormDialog {
  Q_OBJECT

 public:
  GhidraScriptDialog(const fallback::GhidraScript& script, const QString& program, QWidget* parent = nullptr);

  [[nodiscard]] std::vector<std::string> args() const;
  [[nodiscard]] std::vector<std::pair<std::string, std::string>> properties() const;
  [[nodiscard]] bool keep_changes() const;
  /// For tests: as typed.
  void set_args(const QString& text);
  void add_property(const QString& key, const QString& value);
  void set_keep_changes(bool keep);

 private:
  QLineEdit* args_ = nullptr;
  QTableWidget* properties_ = nullptr;
  Switch* keep_ = nullptr;
};

}  // namespace geryon::ui
