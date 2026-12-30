#pragma once

// The bar offering a field's rename in its type's copies: the same type by its
// universal id in the open archives and programs, and its .conflict copies. Each copy whose field
// there had the old name is ticked; Rename There renames it in each one ticked, a step in each.

#include <QFrame>
#include <QString>
#include <vector>

#include "geryon/ui/type_editor_tab.hh"

class QLabel;
class QListWidget;
class QPushButton;

namespace geryon::ui {

class CopiesBar : public QFrame {
  Q_OBJECT

 public:
  /// A field of a copy to rename.
  struct Copy {
    TypeEditorTab::Target target;
    std::string type;    ///< its path there
    int ordinal = 0;     ///< the field's
    QString where;       ///< the program's or archive's name
    QString now;         ///< the field's name there now
    QString from, to;    ///< the rename
    QString blocked;     ///< why the copy can't be changed; empty if it can
    bool ticked = false;
  };
  explicit CopiesBar(QWidget* parent = nullptr);

  /// The copies of the fields renamed in `type` of `where`: its .conflict copies there, and the
  /// type of its universal id in each of `open`. A copy's field is the one at the old offset (a
  /// union's: ordinal); ticked when its name there is the old one, left out when it's the new one.
  [[nodiscard]] static std::vector<Copy> find(const TypeEditorTab::Target& where, std::int64_t type, const std::vector<TypeEditorTab::FieldRename>& renames,
                                              const std::vector<TypeEditorTab::Target>& open);
  /// Shows the copies; nothing to show hides it.
  void offer(std::vector<Copy> copies);
  /// Renames the fields in each copy ticked, a step in each; what was done, or why not.
  [[nodiscard]] static QString rename(const std::vector<Copy>& copies);
  [[nodiscard]] const std::vector<Copy>& copies() const { return copies_; }
  /// For tests: tick or untick one.
  void tick(int index, bool on);
  /// Rename There.
  void rename_ticked();

 Q_SIGNALS:
  void message(const QString& text);

 private:
  std::vector<Copy> copies_;
  QLabel* text_ = nullptr;
  QListWidget* list_ = nullptr;
  QPushButton* rename_ = nullptr;
};

}  // namespace geryon::ui
