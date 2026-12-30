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
#include "geryon/project/filesystem.hh"

namespace geryon::project {

/// Where a project lives: <dir>/<name>.gpr (an empty marker file) beside <dir>/<name>.rep.
struct Locator {
  std::filesystem::path dir;
  std::string name;

  /// Accepts the .gpr marker, the .rep directory, or <dir>/<name> without extension.
  [[nodiscard]] static Result<Locator> from_path(const std::filesystem::path& path);

  [[nodiscard]] std::filesystem::path marker() const { return dir / (name + ".gpr"); }
  [[nodiscard]] std::filesystem::path rep() const { return dir / (name + ".rep"); }
  [[nodiscard]] std::filesystem::path lock_file() const { return dir / (name + ".lock"); }
  /// Geryon's own state for the project, beside it; Ghidra never looks there.
  [[nodiscard]] std::filesystem::path sidecar() const { return dir / (name + ".geryon"); }
  [[nodiscard]] bool exists() const;
};

/// The state of a project's lock (ProjectLock / LockFactory). Ghidra writes <name>.lock as
/// a Java properties file and, for a "Channel Lock", holds an OS lock on <name>.lock~ while
/// the project is open. Inspecting never takes or breaks a lock.
struct LockInfo {
  enum class State {
    None,   ///< no lock file
    Stale,  ///< a channel lock file nobody holds (Ghidra would take it over)
    Held,   ///< Ghidra has the project open, or a plain file lock exists
  };
  State state = State::None;
  std::string type;  ///< "Channel Lock" or "File Lock"
  std::map<std::string, std::string> properties;  ///< Username, Hostname, Timestamp, OS …
  std::optional<long> pid;  ///< holder of the OS lock, when the kernel reports one
};
[[nodiscard]] LockInfo inspect_lock(const Locator& locator);
[[nodiscard]] std::string describe_lock(const LockInfo& lock);

/// A file in the project tree, as Ghidra presents it (GhidraFile): the private item, or the
/// versioned one for a file that only exists under version control.
struct FileEntry {
  std::string path;  ///< "/folder/name"
  std::string name;
  ItemInfo item;
  bool versioned = false;
  int latest_version = 0;
  struct Link {
    std::string path;  ///< a project path or a ghidra:// URL
    bool folder = false;
    bool external = false;
  };
  std::optional<Link> link;
};

struct OpenOptions {
  /// Opening never writes and never takes Ghidra's lock; this only says why (shown to users).
  std::string read_only_reason;
};

class ProjectLock;

/// A Ghidra project: opened read-only, or for writing its project tree.
class Project {
 public:
  ~Project();
  [[nodiscard]] static Result<std::unique_ptr<Project>> open(const Locator& locator, const OpenOptions& options = {});

  /// Where a new project may be: where Ghidra would put one, or anywhere (a project of Geryon's
  /// own that Ghidra is never pointed at, such as the one gy.load makes under the cache
  /// directory, which Ghidra's rule about directories starting with a dot would refuse).
  enum class Place { AsGhidra, Anywhere };
  /// Creates a project as Ghidra's DefaultProjectData does: <name>.gpr, <name>.rep with
  /// project.prp (OWNER) and empty idata, user and versioned file systems, under Ghidra's
  /// name and location rules. It comes back open for writing.
  [[nodiscard]] static Result<std::unique_ptr<Project>> create(const Locator& locator, Place place = Place::AsGhidra);
  /// Opens for writing: takes Ghidra's project lock (Errc::Locked while Ghidra has it) and
  /// refuses a project owned by someone else (Errc::PermissionDenied), as Ghidra does.
  [[nodiscard]] static Result<std::unique_ptr<Project>> open_for_write(const Locator& locator);
  /// Renames and/or moves a whole project (its .gpr, .rep and Geryon's sidecar) under Ghidra's name and
  /// location rules, holding its lock meanwhile so Ghidra can't open it half-moved.
  /// Across file systems it copies, then deletes the original.
  [[nodiscard]] static Result<void> relocate(const Locator& from, const Locator& to);
  /// Rebuilds the indexes that don't read (LocalFileSystem::rebuild_index), holding the lock;
  /// what Ghidra does when it opens such a project for writing. Returns the problems found.
  [[nodiscard]] static Result<std::vector<std::string>> rebuild_damaged_indexes(const Locator& locator);
  [[nodiscard]] bool writable() const { return held_lock_ != nullptr; }

  // Project-tree edits, as DomainFolder/DomainFile do them, on the project's files (idata).
  // Paths are project paths ("/folder/name"); names follow check_item_name.
  [[nodiscard]] Result<void> create_folder(std::string_view parent_path, std::string_view name);
  /// Renames a file or folder in place.
  [[nodiscard]] Result<void> rename(std::string_view path, std::string_view new_name);
  /// Moves a file or folder into another folder.
  [[nodiscard]] Result<void> move(std::string_view path, std::string_view new_parent_path);
  /// Makes a database file (a program, an archive) for its first save to fill, in a folder made if
  /// missing. Errc::InvalidArgument if the name is taken.
  [[nodiscard]] Result<FileEntry> create_database_file(std::string_view parent_path, std::string_view name,
                                                       std::string_view content_type);
  /// Makes a link file to a path in this project (GhidraFolderData.createLinkFile): a folder link
  /// or a program link, its path relative to the folder when asked, under a name made unique as
  /// getUniqueName makes it ("name.1" …). The folder is made if missing.
  [[nodiscard]] Result<FileEntry> create_link_file(std::string_view parent_path, std::string_view name, std::string_view target, bool relative,
                                                   bool folder);
  /// Deletes a file, and its per-user data, permanently.
  [[nodiscard]] Result<void> delete_file(std::string_view path);
  /// Deletes a folder and everything in it, permanently.
  [[nodiscard]] Result<void> delete_folder(std::string_view path);

  /// Why Geryon can't change `file`'s contents, or nothing: it writes private files,
  /// in a project it holds the lock of.
  [[nodiscard]] std::optional<std::string> why_read_only(const FileEntry& file) const;
  /// Where the sidecar keeps what it knows of a program's names.
  [[nodiscard]] std::filesystem::path provenance_file(const FileEntry& file) const;
  /// Where the sidecar keeps the values analysis replaced in a program.
  [[nodiscard]] std::filesystem::path overwritten_file(const FileEntry& file) const;
  /// What the window keeps of a program between sessions (the tree shown, the scope, the
  /// highlight, where the cursor was), in the sidecar by the file's id.
  [[nodiscard]] std::filesystem::path ui_state_file(const FileEntry& file) const;
  /// Where a Save keeps the versions of `file` it replaces, in the sidecar.
  [[nodiscard]] std::filesystem::path backup_dir(const FileEntry& file) const;
  /// The versions of `file` held there, oldest first.
  [[nodiscard]] std::vector<int> backups(const FileEntry& file) const;
  /// Brings back a kept version as `file`'s next version. What was current is kept in its
  /// place, so this can be undone the same way.
  [[nodiscard]] Result<void> restore_backup(const FileEntry& file, int version);

  [[nodiscard]] const Locator& locator() const { return locator_; }
  /// project.prp OWNER; empty for projects older than ownership.
  [[nodiscard]] const std::string& owner() const { return owner_; }
  [[nodiscard]] const LockInfo& lock() const { return lock_; }

  /// The file systems under <name>.rep: "idata" (the project's files), "versioned" (shared
  /// projects' checkout cache) and "user" (per-user data such as ProgramUserData).
  [[nodiscard]] const LocalFileSystem* file_system(std::string_view name) const;

  /// A file's per-user data (ProgramUserData …): the "user" file system's item
  /// "/udf_<file id>" (DefaultProjectData), when there is one.
  [[nodiscard]] std::optional<ItemInfo> user_data(const FileEntry& file) const;

  /// The folder a project path names, its folder links followed (ProjectData.getFolder, whose
  /// filter takes internal folder links): the real folder's path, or nothing if the path doesn't
  /// lead to one.
  [[nodiscard]] std::optional<std::string> real_folder(std::string_view path) const;
  /// The file a project path names as opening it finds it (ProjectData.getFile, then a program
  /// link's getDomainObject): its folder reached through folder links, a link file followed to
  /// what it points to; nothing if that isn't there.
  [[nodiscard]] std::optional<FileEntry> real_file(std::string_view path) const;
  /// Subfolders and files of a folder, sorted by name (code points).
  [[nodiscard]] Result<std::vector<std::string>> folders(std::string_view folder_path) const;
  [[nodiscard]] Result<std::vector<FileEntry>> files(std::string_view folder_path) const;
  /// Visits every folder (depth first, sorted) with its files.
  [[nodiscard]] Result<void> walk(const std::function<void(std::string_view folder, const std::vector<FileEntry>& files)>& visit) const;

 private:
  Project() = default;
  [[nodiscard]] Result<void> check_writable() const;
  Locator locator_;
  std::string owner_;
  LockInfo lock_;
  std::unique_ptr<ProjectLock> held_lock_;
  std::unique_ptr<LocalFileSystem> private_fs_, versioned_fs_, user_fs_;
};

}  // namespace geryon::project
