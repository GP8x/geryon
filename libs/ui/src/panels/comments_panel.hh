#pragma once

#include <QObject>
#include <QStringList>
#include <memory>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"

class QMenu;

namespace geryon::ui {

class ChipButton;
class ListingView;
class ProgramDocument;
class TablePanel;
struct TableRows;

/// The Comments panel: every comment of the program in the shared table, the listing's
/// five kinds and the parameters' and variables' comments, each kind hidden or shown by a chip or
/// in the menu of one (`panels.comments.kinds`). A row says the comment's function, who made it (the AI's, as its
/// review left it), whether the listing shows it there, and its newest history entry's author
/// and date; Edit Comment… sets it through the `comment` op, Show History lists its versions.
class CommentsPanel : public QObject {
  Q_OBJECT

 public:
  CommentsPanel(settings::Store& store, TablePanel& panel, QObject* parent = nullptr);
  ~CommentsPanel() override;

  struct Row {
    program::Address address;
    std::string kind;  ///< eol, pre, post, plate, repeatable, parameter, variable
    std::string text;
    std::string variable;  ///< a parameter's or variable's name
    std::int64_t symbol = 0;  ///< a parameter's or variable's symbol
  };

  [[nodiscard]] TableRows rows(ListingView& view, std::shared_ptr<ProgramDocument> document);
  [[nodiscard]] const std::vector<Row>& all() const { return *rows_; }
  /// The selected row's comment set to `text` (cleared for empty), one step; why not, or "".
  QString edit_selected(const QString& text);
  /// The selected row's versions, newest first, as text (Show History's).
  [[nodiscard]] QString history_selected() const;
  /// For tests: the kinds the chips show.
  [[nodiscard]] std::vector<std::string> kinds_shown() const;

 Q_SIGNALS:
  void message(const QString& text);
  /// A chip was turned on or off: the rows are wanted again.
  void kinds_changed();

 private:
  [[nodiscard]] const Row* selected() const;
  /// A listing comment's versions, newest first, each its date, author and text; none kept is
  /// an empty list.
  [[nodiscard]] Result<QStringList> versions_of(const Row& r) const;
  void show_menu();
  void show_kind(const std::string& kind, bool on);
  /// The chips and the menu as the setting has them.
  void show_kinds();

  settings::Store& store_;
  TablePanel& panel_;
  std::shared_ptr<ProgramDocument> document_;
  std::shared_ptr<std::vector<Row>> rows_;
  std::vector<ChipButton*> chips_;
  ChipButton* more_kinds_ = nullptr;
  QMenu* others_ = nullptr;  ///< its kinds
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
