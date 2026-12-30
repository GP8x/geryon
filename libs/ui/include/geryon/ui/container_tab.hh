#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <atomic>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/loaders/container.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/editor_tab.hh"

class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QTimer;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::ui {

class TablePanel;

/// A container's files: a zip, tar, cpio or 7z archive, a compressed file, an ar archive
/// or a dyld cache, browsed as folders, the containers in it opened in place. Its tree shows the
/// folders of the container the folder is in; its table (the shared table's filter, sorting and
/// columns) a folder's files with their kind told by their bytes (worked out in the background),
/// size, mode, link and the project's program imported from it; the preview shows the
/// current file as text, a picture or hex with its details, and asks for the password an encrypted
/// file wants. Its files import through the import dialog, and extract to a folder.
class ContainerTab : public EditorTab {
  Q_OBJECT

 public:
  /// `where` is a file on disk, or an FSRL to a file; `path` a folder in it (walking into the
  /// containers in it as folders, a container file with a slash after it).
  ContainerTab(settings::Store& store, QString where, QString path = {}, QWidget* parent = nullptr);
  ~ContainerTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Other; }
  [[nodiscard]] std::string_view glyph() const override { return "archive"; }
  [[nodiscard]] QString tip() const override;
  /// {"kind": "container", "where", "path"}.
  [[nodiscard]] QJsonObject save() const override;

  [[nodiscard]] const QString& where() const { return where_; }
  [[nodiscard]] const QString& path() const { return path_; }
  /// Shows a folder, or a container file's files: false, the bar saying why, if it isn't there.
  bool open_path(const QString& path);
  /// The folder above, or the container this one is in.
  void up();
  /// The file read again from disk (or its FSRL found again), its containers mounted again, and
  /// the folder shown again where it still is.
  void refresh();

  struct Row {
    QString name;
    QString path;  ///< to open it by: a folder's, or a container file's with a slash after it
    bool directory = false;
    QString kind;  ///< "" until it's known
    quint64 size = 0;
    bool size_known = true;
    QString mode;
    QString link;
    bool encrypted = false;
    bool special = false;
    QString fsrl;
    QString in_project;     ///< the project's program imported from it, by its project path
    std::size_t entry = 0;  ///< its entry in the folder's container
  };
  [[nodiscard]] const std::vector<Row>& rows() const { return rows_; }
  [[nodiscard]] TablePanel& table() const { return *table_; }
  /// Goes into a row: a folder, or a file that's a container.
  void enter(int row);
  /// The FSRLs of the files selected (else the current one).
  [[nodiscard]] QStringList selected_fsrls() const;
  /// The selected rows (else the folder) written into `into`, folders with what's in them: how many
  /// files were written, or why none could be.
  Result<int> extract_selected(const std::filesystem::path& into);
  /// The files extract_selected would write over in `into`.
  [[nodiscard]] std::vector<std::filesystem::path> extract_clashes(const std::filesystem::path& into) const;
  /// A password for this session's encrypted files (add_container_passwords): whether the current
  /// file opens with it.
  bool unlock(const QString& password);
  /// Whether the preview asks for a password: the current file is encrypted and none known opens it.
  [[nodiscard]] bool password_wanted() const;
  /// Whether the preview shows the current file as a picture (tests).
  [[nodiscard]] bool picture_shown() const;
  /// Whether every file's kind in this container is known (the background pass ended).
  [[nodiscard]] bool kinds_known() const { return kinds_done_; }
  /// The preview's text (tests).
  [[nodiscard]] QString preview_text() const;
  /// What it says under its rows: why something couldn't be shown, what was extracted.
  [[nodiscard]] QString status() const;
  /// Whether it shows a container: else status() says why not.
  [[nodiscard]] bool opened() const { return container_ != nullptr; }
  /// Whether that's because its file is of another kind.
  [[nodiscard]] bool plain_file() const { return plain_file_; }
  /// The folder tree (tests).
  [[nodiscard]] QTreeWidget& tree() const { return *tree_; }

  /// A program of the project: its project path and its item's folder.
  struct ProjectProgram {
    QString path;
    std::filesystem::path item_dir;
  };
  /// The project's programs, whose FSRLs (Program Information's) say which of the container's
  /// files each was imported from: read in the background, then shown in the In Project column.
  void set_project_programs(std::vector<ProjectProgram> programs);
  /// Whether the programs given were all read (tests).
  [[nodiscard]] bool origins_known() const { return origins_done_; }

 Q_SIGNALS:
  /// Import wanted for these files, by their FSRLs: the import dialog's to take.
  void import_requested(const QStringList& fsrls);

 private:
  bool open_base();
  void say(const QString& text);
  /// The preview with no file chosen.
  void show_nothing();
  void update_buttons();
  void show_rows();
  void show_preview(int row);
  void extract_chosen();
  void start_kinds();
  void stop_kinds();
  void take_kinds();
  void update_crumbs();
  void update_tree();
  void stop_origins();
  void take_origins();
  [[nodiscard]] std::vector<int> chosen_rows() const;
  /// The rows extract writes: those selected, else the folder's.
  [[nodiscard]] std::vector<int> rows_to_write() const;

  settings::Store& store_;
  QString where_;
  QString path_;
  std::optional<loaders::ByteProvider> base_;
  std::shared_ptr<const loaders::Container> container_;  ///< the one the folder is in
  const loaders::Container::Entry* folder_ = nullptr;
  std::vector<Row> rows_;
  TablePanel* table_ = nullptr;
  class FoldingRow* bar_ = nullptr;
  std::vector<QToolButton*> crumbs_;
  QToolButton* import_ = nullptr;
  QToolButton* copy_ = nullptr;
  class EmptyState* no_choice_ = nullptr;
  bool plain_file_ = false;
  QLabel* status_ = nullptr;
  QPlainTextEdit* preview_ = nullptr;
  QTreeWidget* tree_ = nullptr;
  const loaders::Container* tree_for_ = nullptr;  ///< the container the tree shows
  QString container_prefix_;                      ///< the path to the root of the folder's container
  std::map<QString, QTreeWidgetItem*> tree_items_;
  QLabel* picture_ = nullptr;
  QWidget* password_row_ = nullptr;
  QLabel* password_label_ = nullptr;
  QLineEdit* password_ = nullptr;
  QTimer* kinds_timer_ = nullptr;
  QMetaObject::Connection preview_follows_;
  /// The outermost container, and those opened inside it, by how many path parts reach their
  /// root (and those parts): each mounted once while the tab browses.
  std::shared_ptr<const loaders::Container> chain_root_;
  std::map<std::size_t, std::shared_ptr<const loaders::Container>> nested_;
  std::map<std::size_t, std::vector<std::string>> nested_paths_;
  /// Kinds by a container's root FSRL and entry, worked out once a container (in the background).
  std::map<std::string, std::vector<QString>> kinds_;
  std::thread kinds_thread_;
  std::atomic<bool> kinds_stop_{false};
  std::mutex kinds_lock_;
  std::optional<std::vector<QString>> kinds_found_;  ///< the thread's, until taken
  std::string kinds_for_key_;
  bool kinds_done_ = false;
  /// The project's programs by the FSRL they came from (origin_key), read in the background.
  std::map<std::string, QString> origins_;
  std::thread origins_thread_;
  std::atomic<bool> origins_stop_{false};
  std::mutex origins_lock_;
  std::optional<std::map<std::string, QString>> origins_found_;
  bool origins_done_ = true;
  QTimer* origins_timer_ = nullptr;
};

}  // namespace geryon::ui
