#pragma once

#include <QWidget>

#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "geryon/project/project.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/components.hh"

class QLabel;
class QLineEdit;
class QModelIndex;
class QStandardItem;
class QStandardItemModel;
class QTreeView;

namespace geryon::ui {

class ProjectSession;
class TableFooter;

/// The Project panel (the rail's first entry): the open project's folders and files as Ghidra
/// lists them, filtered as you type, with why it is read-only and each item's properties.
/// In a writable project: new folders, renaming in place, delete and drag-and-drop moves.
class ProjectPanel : public QWidget {
  Q_OBJECT

 public:
  ProjectPanel(ProjectSession& session, settings::Store& store, QWidget* parent = nullptr);
  /// What it offers with no project (Open Project, New Project) and with nothing in one (Import).
  void set_empty_actions(QList<QAction*> no_project, QList<QAction*> no_files) {
    no_project_ = std::move(no_project);
    no_files_ = std::move(no_files);
    rebuild();
  }
  [[nodiscard]] EmptyState* empty_state() const { return empty_; }

  [[nodiscard]] QTreeView* tree() const { return tree_; }

  /// The selected file's or folder's project path.
  [[nodiscard]] std::optional<std::string> current_path() const;
  /// Creates "New Folder" in the selected folder (or the selected file's) and starts renaming it.
  void new_folder();
  /// Starts renaming the selected file or folder in place.
  void rename_current();
  /// Deletes the selected file or folder after asking (permanently).
  void delete_current();
  /// Several at once, asked about once.
  void delete_several(const std::vector<std::string>& paths);
  /// Moves project paths into a folder (drag and drop).
  void move_into(const std::vector<std::string>& paths, const std::string& folder);
  /// Selects a file or folder (what an import made), renaming it in place with `edit`.
  void select_path(const std::string& path, bool edit = false);

 Q_SIGNALS:
  /// A file was double-clicked (or Enter pressed on it); `path` is its project path.
  void file_activated(const QString& path);
  /// Activated with Shift: to open the way windows.open_programs_in doesn't say.
  void file_activated_other(const QString& path);
  /// From the menu: to open in a tab, or a new window.
  void open_requested(const QString& path, bool new_window);
  /// Diff the program in front against this one.
  void diff_requested(const QString& path);
  /// Set Language… on a program: opened, then the command run on it.
  void language_requested(const QString& path);
  /// Load Libraries… on the programs selected.
  void libraries_requested(const QStringList& paths);
  /// Files should be imported into `folder` ("Import Files Here", or files dropped from a
  /// file manager); `files` may be empty (then the dialog asks).
  void import_requested(const QString& folder, const QStringList& files);

 private:
  void rebuild();
  void update_count();
  /// Renames a file or folder where its name is in the tree, saying what else the new name
  /// changes, or why it won't do. With the tree out of view, or too narrow to show the name: in a
  /// prompt if `or_prompt`, else not.
  void rename_in_place(const QModelIndex& proxy_index, bool or_prompt);
  [[nodiscard]] std::optional<std::string> path_at(const QModelIndex& proxy_index) const;
  [[nodiscard]] bool is_folder_at(const QModelIndex& proxy_index) const;
  [[nodiscard]] std::set<std::string> expanded_paths() const;
  void show_context_menu(const QPoint& pos);
  void show_properties(const project::FileEntry& file);
  /// Takes a move back: each of `moved`, where it is now, into the folder it was in.
  void move_back(const std::vector<std::pair<std::string, std::string>>& moved);
  [[nodiscard]] const project::FileEntry* file_at(const QModelIndex& proxy_index) const;

  ProjectSession& session_;
  QLabel* banner_ = nullptr;
  EmptyState* empty_ = nullptr;  ///< instead of the tree: no project, or nothing in it
  QList<QAction*> no_project_, no_files_;
  QLineEdit* filter_ = nullptr;
  TableFooter* footer_ = nullptr;
  QTreeView* tree_ = nullptr;
  QStandardItemModel* model_ = nullptr;
  class TextFilterProxy* proxy_ = nullptr;
  class RowsFilter* filtering_ = nullptr;
  class FilterPlace* unfiltered_ = nullptr;  ///< what was open before the filter
  std::vector<project::FileEntry> files_;
  bool rebuilding_ = false;
};

}  // namespace geryon::ui
