#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/project/properties.hh"

namespace geryon::project {

/// The storage schemes of Ghidra's local file systems (LocalFileSystem.getLocalFileSystem).
enum class FsKind {
  IndexedV1,  ///< ~index.dat "VERSION=1": items "storage:name:file-id" (every current project)
  IndexedV0,  ///< ~index.dat without file ids
  Mangled,    ///< no index: folders are directories, item names mangled (pre-index projects)
};

/// Java's class name for a kind ("IndexedV1LocalFileSystem" …), as the oracle reports it.
[[nodiscard]] std::string_view fs_kind_name(FsKind kind);

enum class ItemKind { Database, DataFile, Link, Unknown };
[[nodiscard]] std::string_view item_kind_name(ItemKind kind);

/// What a folder item's property file and storage say (LocalFolderItem and subclasses).
struct ItemInfo {
  ItemKind kind = ItemKind::Unknown;
  int file_type = -1;  ///< FILE_TYPE: 0 database, 1 data file, 2 link; -1 unreadable/unknown
  std::optional<std::string> file_id;
  std::string content_type;  ///< "Program", "Archive", "FolderLink" … ("Unknown-File" when absent)
  int content_type_version = 1;
  bool read_only = false;
  int version = -1;  ///< current version: the highest db.N.gbf for a database, 1 for links
  std::int64_t checkout_id = -1;
  int checkout_version = -1;
  int local_checkout_version = -1;
  std::int64_t length = 0;  ///< the current buffer file's size, or the data file's
  std::optional<std::string> text;  ///< a link's target
  std::filesystem::path property_file;
  std::filesystem::path data_dir;  ///< ~<storage>.db
};

/// One of a project's local file systems (idata, versioned, user).
///
/// Indexed file systems load ~index.dat and replay ~journal.dat in memory, as Ghidra does
/// for a read-only open; a damaged index is an error (Ghidra rebuilds it only when it can
/// write). Item properties are read on demand. Paths are '/'-separated from the root "/".
///
/// Writing works on IndexedV1, the layout Ghidra creates. Each change updates the
/// index in memory and rewrites ~index.dat as Java's writeIndex does (the old index and
/// journal become ~index.bak and ~journal.bak), so Ghidra reads the result as its own. The
/// caller holds the project's lock (ProjectLock).
class LocalFileSystem {
 public:
  ~LocalFileSystem();
  LocalFileSystem(const LocalFileSystem&) = delete;
  LocalFileSystem& operator=(const LocalFileSystem&) = delete;

  [[nodiscard]] static Result<std::unique_ptr<LocalFileSystem>> open(const std::filesystem::path& root);

  [[nodiscard]] FsKind kind() const { return kind_; }
  [[nodiscard]] const std::filesystem::path& root() const { return root_; }

  /// Subfolder and item names of a folder, sorted by code point. Items whose names start
  /// with ".ghidra." (Ghidra's temporary items) are left out unless `include_hidden`.
  [[nodiscard]] Result<std::vector<std::string>> folder_names(std::string_view folder_path) const;
  [[nodiscard]] Result<std::vector<std::string>> item_names(std::string_view folder_path,
                                                            bool include_hidden = false) const;
  [[nodiscard]] bool folder_exists(std::string_view folder_path) const;
  /// An item's properties; NotFound if there is no such item or its property file is gone.
  [[nodiscard]] Result<ItemInfo> item(std::string_view folder_path, std::string_view name) const;

  /// The file id the index records for an item (IndexedV1 only).
  [[nodiscard]] std::optional<std::string> indexed_file_id(std::string_view folder_path, std::string_view name) const;

  /// Creates an empty IndexedV1 file system in `root` (created if missing, must be empty).
  [[nodiscard]] static Result<void> create(const std::filesystem::path& root);
  /// Rebuilds a damaged IndexedV1 index from the item property files, as Java's rebuildIndex
  /// does: folders come back from the items' PARENT paths (empty folders, which lived only in
  /// the index, are lost), and of two items claiming one path the newer storage wins. Returns
  /// the problems found, which also go to ~rebuild.err as in Java.
  [[nodiscard]] static Result<std::vector<std::string>> rebuild_index(const std::filesystem::path& root);
  /// Creates a folder, and missing parents (IndexedLocalFileSystem.createFolder); an
  /// existing one is fine. Names follow check_item_name.
  [[nodiscard]] Result<void> create_folder(std::string_view parent_path, std::string_view name);
  /// Deletes an empty folder; a missing one is fine. Not the root.
  [[nodiscard]] Result<void> delete_folder(std::string_view folder_path);
  /// Moves and/or renames a folder (moveFolder, renameFolder); the property files of every
  /// item under it get their new parent path.
  [[nodiscard]] Result<void> move_folder(std::string_view folder_path, std::string_view new_parent_path,
                                         std::string_view new_name);
  /// Moves and/or renames an item (moveItem); its storage stays, its property file gets the
  /// new NAME and PARENT.
  [[nodiscard]] Result<void> move_item(std::string_view folder_path, std::string_view name,
                                       std::string_view new_folder_path, std::string_view new_name);
  /// Makes a database item, and missing parent folders (IndexedLocalFileSystem.allocateItemStorage
  /// and LocalDatabaseItem): new storage, a new file id, and a property file saying what it holds.
  /// Its data directory is left for the database's first save to make.
  [[nodiscard]] Result<ItemInfo> create_database_item(std::string_view folder_path, std::string_view name,
                                                      std::string_view content_type);
  /// Makes a text item (LocalFileSystem.createTextDataItem, which LinkHandler.createLink calls for
  /// a link file): the content type and the text in its property file, and no data.
  [[nodiscard]] Result<ItemInfo> create_text_item(std::string_view folder_path, std::string_view name, std::string_view content_type,
                                                  std::string_view text);
  /// Deletes an item's storage (property file and data directory) and its index entry.
  [[nodiscard]] Result<void> delete_item(std::string_view folder_path, std::string_view name);

 private:
  struct Folder;
  LocalFileSystem() = default;
  [[nodiscard]] Result<void> load_index(int expected_version);
  /// allocateItemStorage and the property file every item has, with `fill` adding its own.
  [[nodiscard]] Result<ItemInfo> create_item(std::string_view folder_path, std::string_view name, std::string_view content_type, int file_type,
                                             const std::function<void(PropertyFile&)>& fill);
  [[nodiscard]] Result<void> replay_journal();
  [[nodiscard]] Result<Folder*> folder(std::string_view path, bool create, bool create_all) const;
  [[nodiscard]] Result<std::filesystem::path> mangled_dir(std::string_view folder_path) const;
  [[nodiscard]] Result<std::pair<std::filesystem::path, std::string>> storage(std::string_view folder_path,
                                                                              std::string_view name) const;
  [[nodiscard]] Result<void> check_writable() const;
  [[nodiscard]] Result<void> write_index();
  [[nodiscard]] Result<void> set_item_path(const std::filesystem::path& property_file, std::string_view parent_path,
                                           std::string_view name);
  [[nodiscard]] Result<void> update_item_paths(const Folder& folder);
  [[nodiscard]] static std::string folder_path_of(const Folder& folder);

  std::filesystem::path root_;
  FsKind kind_ = FsKind::IndexedV1;
  std::unique_ptr<Folder> index_root_;
  std::uint64_t next_id_ = 0;  ///< NEXT-ID: the next storage name
};

/// Splits "/a/b/c" into its parent "/a/b" and name "c".
[[nodiscard]] std::pair<std::string, std::string> split_path(std::string_view path);
[[nodiscard]] std::string join_path(std::string_view folder, std::string_view name);

}  // namespace geryon::project
