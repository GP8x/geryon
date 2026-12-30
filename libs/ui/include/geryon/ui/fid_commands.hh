#pragma once

// Function ID's commands: the databases in use, a new database or one opened in a tab, and
// Explain Function ID for the function at the cursor.

#include <QObject>
#include <QString>
#include <filesystem>
#include <memory>

#include "geryon/program/address.hh"

class QAction;

namespace geryon::settings {
class Store;
}

namespace geryon::ui {

class CommandRegistry;
class FidTab;
class MainWindow;
class ProgramDocument;

class FidCommands : public QObject {
  Q_OBJECT

 public:
  FidCommands(MainWindow& window, CommandRegistry& commands, settings::Store& store);

  /// What can be done now follows the tab in front.
  void update();
  /// A database in a tab (one already open is brought to the front).
  FidTab* open(const std::filesystem::path& file);
  /// Explain Function ID for the function holding `at`, in a dialog; "" or why not.
  QString explain(const std::shared_ptr<ProgramDocument>& document, program::Address at);

 private:
  void databases();
  void create();
  void open_asked();
  void explain_here();

  MainWindow& window_;
  settings::Store& store_;
  QAction* explain_ = nullptr;
};

}  // namespace geryon::ui
