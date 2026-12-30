#pragma once

#include <QPointer>
#include <QString>
#include <QWidget>

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "geryon/program/address.hh"

class QLabel;
class QLineEdit;
class QPushButton;
class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::ui {

class EmptyStack;
class MainWindow;
class ProgramDocument;

/// The AI changes table: every change an AI made to the program in front, from its
/// records: its state (AI · unreviewed, AI · reviewed, or edited since), what and where
/// it is, its value now and before, the model, confidence and reason. Mark Reviewed, Mark as
/// Mine and Revert act on the rows chosen; a row's double-click goes there.
class AiChangesPanel : public QWidget {
  Q_OBJECT

 public:
  AiChangesPanel(MainWindow& window, QWidget* parent = nullptr);
  /// Reads the records again, of the program in front.
  void refresh();
  [[nodiscard]] QTreeWidget* tree() const { return tree_; }
  /// The rows chosen, by their records' addresses and what they're about.
  [[nodiscard]] std::vector<std::pair<program::Address, std::string>> chosen() const;
  void mark(bool reviewed);
  void revert();

 private:
  /// The buttons, as what is chosen allows.
  void update_acts();
  void follow_document();
  void say(const QString& text);

  MainWindow& window_;
  std::weak_ptr<ProgramDocument> document_;
  QMetaObject::Connection edited_;
  QMetaObject::Connection ready_;
  QLineEdit* filter_ = nullptr;
  class RowsFilter* filtering_ = nullptr;
  QTreeWidget* tree_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the rows, or the empty state: no program, or no AI changes in it
  QPushButton* reviewed_ = nullptr;
  QPushButton* mine_ = nullptr;
  QPushButton* revert_ = nullptr;
  QPushButton* transcript_ = nullptr;  ///< the first chosen change's run's
  QLabel* status_ = nullptr;
};

}  // namespace geryon::ui
