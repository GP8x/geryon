#pragma once

// The Duplicates view: a tab beside the editors listing the types of a
// program or archive that have copies (.conflict names, and by a setting the same name in other
// categories), the chosen copies side by side in the Compare view, and merges: the one kept stays,
// the others' uses take it and they go, as one step.

#include <QPointer>
#include <memory>
#include <string>
#include <vector>

#include "geryon/changeset/changeset.hh"
#include "geryon/edit/duplicates.hh"
#include "geryon/ui/editor_tab.hh"
#include "geryon/ui/type_editor_tab.hh"

class QCheckBox;
class QLabel;
class QPushButton;
class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::settings {
class Store;
}

namespace geryon::ui {

class TypeCompareView;

class DuplicatesTab : public EditorTab {
  Q_OBJECT

 public:
  /// The duplicates of `target`'s types under `category` ("/" for all).
  DuplicatesTab(TypeEditorTab::Target target, std::string category, settings::Store& store, const QFont& code_font, QWidget* parent = nullptr);

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Table; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override { return {}; }
  [[nodiscard]] const TypeEditorTab::Target& target() const { return target_; }
  [[nodiscard]] const std::string& category() const { return category_; }

  /// The groups found again (the target changed, or a setting did).
  void refresh();
  /// The current row's type kept, its group's others merged into it.
  void keep_current();
  /// Every group whose copies are all equivalent merged, as one step.
  void merge_all_equivalent();

  /// For tests: the groups shown.
  [[nodiscard]] const std::vector<edit::DuplicateGroup>& groups() const { return groups_; }
  /// For tests: make a group's type the current row.
  void choose(std::size_t group, std::size_t type);

 Q_SIGNALS:
  void message(const QString& text);

 private:
  void show_current();
  /// The items merging a group into its `kept` type: the others' names taken where it has none
  /// (by the checkbox), then each other replaced by it everywhere and removed.
  [[nodiscard]] Result<std::vector<changeset::Item>> merge_items(const edit::DuplicateGroup& group, std::size_t kept);
  [[nodiscard]] Result<void> apply(const std::string& label, std::vector<changeset::Item> items);

  TypeEditorTab::Target target_;
  std::string category_;
  settings::Store& store_;
  std::vector<edit::DuplicateGroup> groups_;
  QTreeWidget* tree_ = nullptr;
  TypeCompareView* compare_ = nullptr;
  QCheckBox* fill_ = nullptr;
  QCheckBox* across_ = nullptr;
  QCheckBox* plain_ = nullptr;
  QPushButton* keep_ = nullptr;
  QPushButton* all_ = nullptr;
  QLabel* status_ = nullptr;
};

}  // namespace geryon::ui
