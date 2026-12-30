#pragma once

#include <QObject>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/messages.hh"

namespace geryon::ui {

class ListingView;
class ProgramDocument;
class TablePanel;
struct TableRows;

/// The Function Tags panel: every tag with how many functions have it, its comment and
/// color (functions.tags.colors), Ghidra's predefined tags (functions.tags.predefined) shown
/// until one is used. New, Rename (onto a taken name: merged after asking), Comment and Delete
/// are the tag ops; Scope to Tag makes its functions the program's scope, Show as Layer draws
/// them, and Tag Selection / Untag Selection put a tag on or take it off every function in the
/// listing's selection (the cursor's for none), one step.
class TagsPanel : public QObject {
  Q_OBJECT

 public:
  TagsPanel(settings::Store& store, TablePanel& panel, QObject* parent = nullptr);
  ~TagsPanel() override;

  struct Row {
    std::string name, comment;
    int count = 0;
    bool stored = true;  ///< false: predefined, not in the program until used
  };
  [[nodiscard]] TableRows rows(ListingView& view, std::shared_ptr<ProgramDocument> document);
  [[nodiscard]] const std::vector<Row>& all() const { return *rows_; }

  /// The panel's actions on the selected tag; `ask` answers their questions (a name, a comment,
  /// a yes): the window's prompts and cards, or a test's. A null answer is Cancel; an empty
  /// comment clears it. Delete asks nothing (Undo on its toast takes it back). Each gives "" or
  /// why not.
  using Ask = std::function<QString(const QString& question, const QString& value)>;
  QString create(const Ask& ask);
  QString rename_selected(const Ask& ask);
  QString comment_selected(const Ask& ask);
  QString delete_selected(const Ask& ask);
  /// `tag` put on (or taken off) the functions in the listing's selection, or the cursor's.
  QString tag_selection(const std::string& tag, bool on);
  [[nodiscard]] program::AddressSet functions_of(const std::string& tag) const;

 Q_SIGNALS:
  void message(const QString& text);
  void scope_wanted(const program::AddressSet& set, const QString& label);

 private:
  [[nodiscard]] const Row* selected() const;
  QString apply(const std::string& label, std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> items, bool merge = false);

  /// What the window's prompts and cards show beyond the question, set by the action asking: the
  /// button's words, a yes's body, the field's check, whether it may be left empty, what it leads to.
  struct Asking {
    QString accept;
    QString words;  ///< a yes: what it does; a prompt: the hint under its field
    std::function<QString(const QString&)> check;
    bool allow_empty = false;
    std::function<PromptLive(const QString&)> live = {};  ///< what the field's value leads to, as typed
  };

  settings::Store& store_;
  TablePanel& panel_;
  Asking asking_;
  ListingView* view_ = nullptr;
  std::shared_ptr<ProgramDocument> document_;
  std::shared_ptr<std::vector<Row>> rows_;
};

}  // namespace geryon::ui
