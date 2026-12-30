#pragma once

#include <QObject>
#include <QPointer>
#include <QString>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/settings/store.hh"
#include "geryon/ui/table_panel.hh"

namespace geryon::changeset {
struct ChangeSet;
}

namespace geryon::ui {

class ListingView;
class MainWindow;
class ProgramDocument;
struct Prompt;

/// The Libraries panel (Ghidra's External Programs): the libraries the program names, in their
/// search order, each with the program of the project it's linked to and how many external
/// locations it holds. Its commands (libraries.*) add a name, delete those that hold nothing, set
/// and clear the program a name stands for, and move a library up or down the order; each is a
/// ChangeSet op, stored as Ghidra stores it.
class LibrariesPanel : public QObject {
  Q_OBJECT

 public:
  LibrariesPanel(settings::Store& store, TablePanel& panel, MainWindow& window, QObject* parent = nullptr);
  ~LibrariesPanel() override;

  [[nodiscard]] TableRows rows(ListingView& view, std::shared_ptr<ProgramDocument> document);
  /// Called before one of its commands runs, to have its rows be the program in front's: they work
  /// with the panel closed too.
  void set_fresh(std::function<void()> fresh) { fresh_ = std::move(fresh); }
  /// For tests: the next question's answer in place of a dialog; an empty one cancels.
  void answer_next(const QString& text) { answers_.push_back(text); }

  /// Each says what went wrong, empty when it worked.
  QString add();
  QString remove();
  QString set_program();
  QString clear_program();
  QString move(bool up);
  /// Whether the one selected library can move that way: <EXTERNAL> keeps the first place.
  [[nodiscard]] bool can_move(bool up) const;

 Q_SIGNALS:
  void message(const QString& text);

 private:
  struct Row {
    std::string name;
    std::string path;
    int ordinal = 0;
    int locations = 0;
  };
  [[nodiscard]] std::vector<const Row*> selected() const;
  QString apply(const changeset::ChangeSet& cs);
  /// The next test answer, else the prompt's value ("" for Cancel).
  QString ask(const Prompt& p);

  settings::Store& store_;
  TablePanel& panel_;
  MainWindow& window_;
  std::function<void()> fresh_;
  QPointer<ListingView> view_;
  std::weak_ptr<ProgramDocument> document_;
  std::shared_ptr<std::vector<Row>> rows_ = std::make_shared<std::vector<Row>>();
  std::vector<QString> answers_;
  std::optional<std::string> reselect_;  ///< the library moved, selected again once it's shown
};

}  // namespace geryon::ui
