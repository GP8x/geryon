#pragma once

#include <QPointer>
#include <QString>
#include <QWidget>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/analysis/classes.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/components.hh"

class QLabel;
class QLineEdit;
class QPushButton;
class QSortFilterProxyModel;
class QStandardItemModel;
class QTabWidget;
class QTextBrowser;
class QTimer;
class QTreeView;
class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::db {
struct Changes;
}
namespace geryon::listing {
class ListingModel;
}

namespace geryon::ui {

class FilterPlace;

class CommandRegistry;
class ListingView;
class ProgramDocument;

/// One line of what a run changed, for its review: its group ("Types made or changed",
/// "Functions renamed or given a signature", "Functions made by the fixup", "Labels and data",
/// "Comments", "Bookmarks", "Kept by the overwrite policy"), what it says, and where it is.
struct ClassChange {
  QString group;
  QString text;
  std::optional<program::Address> at;
};

/// The Classes panel: the program's class namespaces as a tree by namespace, filtered,
/// and the class picked below it: Overview (its parents, structure and RTTI), Vftables (each with
/// its slots), Members (its structure's) and Functions (each role, the step that gave it, the
/// reason and what it speaks of). The classes come from the records the recovery keeps;
/// a class not recovered yet shows its namespace alone. A run waiting for review fills it from
/// its result, with a strip at the top (Show changes, Discard, Apply) and its changes.
class ClassesPanel : public QWidget {
  Q_OBJECT

 public:
  explicit ClassesPanel(settings::Store& store, QWidget* parent = nullptr);
  ~ClassesPanel() override;

  /// The program in front and its listing, or none.
  void set_document(const std::shared_ptr<ProgramDocument>& document, ListingView* view);
  /// With no program: the name of the program being opened, or empty for none.
  void set_opening(const QString& name) {
    opening_ = name;
    rebuild();
  }
  /// What a program with no classes offers: Recover Classes.
  void set_recover(QAction* recover);
  /// Reads the classes again, keeping the class shown.
  void refresh();
  void add_commands(CommandRegistry& commands);

  /// A run waiting for review, or none: its classes in place of the records, and its
  /// changes.
  struct Review {
    analysis::ClassRecoveryResult result;
    std::vector<ClassChange> changes;
  };
  void show_review(std::optional<Review> review);
  [[nodiscard]] bool reviewing() const { return review_.has_value(); }
  /// What the run under review changed, over the panel's whole height, or its classes again.
  void show_changes(bool on);

  // For tests.
  /// Every class's path ("geometry::Circle"), as the tree lists them, filtered.
  [[nodiscard]] QStringList class_paths() const;
  bool select_class(const QString& path);
  [[nodiscard]] QString current_class() const;
  /// A details tab's rows as text, one a line, columns tab-separated: "Overview", "Vftables",
  /// "Members", "Functions" or "Changes".
  [[nodiscard]] QString tab_text(const QString& tab) const;
  [[nodiscard]] QString banner_text() const;
  void set_filter(const QString& text);
  [[nodiscard]] QTreeView* view() const { return tree_; }

  /// Export C++ Header: which classes.
  enum class HeaderScope { All, Hierarchy, Class };
  /// Writes the recovered classes (all, the current class's connected hierarchy, or it alone,
  /// with their ancestors) as a C++ header to `file`. What went wrong, or "".
  QString export_header(const QString& file, HeaderScope scope);
  /// Asks which (only while a recovered class is picked; every one else) and where, then writes it.
  void export_header_dialog();

 Q_SIGNALS:
  void activated(program::Address a);
  void picked(program::Address a);
  void apply_wanted();
  void discard_wanted();
  /// Recover Classes: for the whole program (0), or for that class namespace's hierarchy.
  void recover_wanted(std::int64_t ns);
  /// The class hierarchy as a graph, the class (0 for none) in front.
  void graph_wanted(std::int64_t ns);
  void message(const QString& text);

 private:
  void rebuild();
  void show_count();
  void show_class(std::int64_t ns);
  void fill_overview(const analysis::ClassInfo* info, std::int64_t ns);
  void fill_vftables(const analysis::ClassInfo* info);
  void fill_members(const analysis::ClassInfo* info);
  void fill_functions(const analysis::ClassInfo* info);
  void fill_changes();
  void show_menu(const QPoint& at);
  [[nodiscard]] std::int64_t current_ns() const;
  /// Whether the class chosen can be recovered: it isn't yet, and no run waits for review.
  [[nodiscard]] bool recoverable() const;
  [[nodiscard]] const analysis::ClassInfo* info_of(std::int64_t ns) const;
  [[nodiscard]] QString address_text(program::Address a) const;
  [[nodiscard]] QString function_name(program::Address a) const;
  void go(QTreeWidgetItem* item, bool activate);

  settings::Store& store_;
  std::weak_ptr<ProgramDocument> document_;
  QPointer<ListingView> listing_;
  std::vector<analysis::ClassInfo> stored_;  ///< the program's records
  std::optional<Review> review_;
  QWidget* banner_ = nullptr;
  QLabel* banner_text_ = nullptr;
  QPushButton* turn_ = nullptr;  ///< from the classes to the changes and back
  FilterPlace* unfiltered_ = nullptr;  ///< what was open before the filter
  QLineEdit* filter_ = nullptr;
  class RowsFilter* filtering_ = nullptr;
  class TableFooter* footer_ = nullptr;
  QStandardItemModel* model_ = nullptr;
  QSortFilterProxyModel* proxy_ = nullptr;
  QTreeView* tree_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the classes, or why there are none
  QAction* recover_ = nullptr;
  QString opening_;
  QTabWidget* tabs_ = nullptr;
  QTextBrowser* overview_ = nullptr;
  QTreeWidget* vftables_ = nullptr;
  QTreeWidget* members_ = nullptr;
  QTreeWidget* functions_ = nullptr;
  QTreeWidget* changes_ = nullptr;
};

/// A run's changes, for review: from the record changes its undo made (each `before` is the run's,
/// each `after` what was there), grouped as the panel shows them; `model` (the program as it
/// is, the run undone) reads the tables' columns, addresses and names.
[[nodiscard]] std::vector<ClassChange> class_changes(const listing::ListingModel& model, const analysis::ClassRecoveryResult& result,
                                                     const db::Changes& undone);

}  // namespace geryon::ui
