#pragma once

#include <QList>

#include <filesystem>

#include "geryon/settings/files.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/form_dialog.hh"

class QAction;
class QLabel;
class QPushButton;
class QTreeWidget;

namespace geryon::gui {

/// First-run setup: what `doctor` finds, and where to point Geryon at a Ghidra install
/// when it found none. Choosing a folder saves ghidra.install_dir in the user's settings.
class SetupDialog : public ui::FormDialog {
  Q_OBJECT

 public:
  SetupDialog(settings::Store& store, settings::StandardDirs dirs, QWidget* parent = nullptr);
  /// Asks for Ghidra's folder: kept when it's an install this Geryon can use, else the dialog
  /// says why (shown or not).
  void choose_install();

 private:
  void run_checks();
  /// Keeps the install's folder as ghidra.install_dir in the user's settings, or says why not.
  void save_install(const std::filesystem::path& root);
  /// What's wrong with the folder chosen, in a strip at the top while it's so, `actions` its
  /// buttons; none for an empty title.
  void show_notice(const QString& title, const QString& text, const QList<QAction*>& actions);

  settings::Store& store_;
  settings::StandardDirs dirs_;
  QLabel* missing_ = nullptr;  ///< what Ghidra is for, while none is found
  QTreeWidget* checks_ = nullptr;
  QPushButton* choose_ = nullptr;
  QWidget* notice_ = nullptr;
};

}  // namespace geryon::gui
