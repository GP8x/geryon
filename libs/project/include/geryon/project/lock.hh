#pragma once

#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"
#include "geryon/project/project.hh"

namespace geryon::project {

/// Ghidra's project lock, taken as Ghidra takes it (ChannelLocker): <name>.lock, a Java
/// properties file saying who holds it, plus an fcntl write lock on <name>.lock~ for as long
/// as this object lives. A channel lock nobody holds (Ghidra crashed) is taken over, as
/// Ghidra does; one held by Ghidra, or a plain file lock, is Errc::Locked. Destruction
/// releases the OS lock and removes both files.
class ProjectLock {
 public:
  [[nodiscard]] static Result<std::unique_ptr<ProjectLock>> acquire(const Locator& locator);
  ~ProjectLock();
  ProjectLock(const ProjectLock&) = delete;
  ProjectLock& operator=(const ProjectLock&) = delete;

 private:
  ProjectLock() = default;
  Locator locator_;
  int fd_ = -1;
  std::map<std::string, std::string> written_;  ///< what we wrote, to only remove our own file
};

/// Ghidra's LockFile as PackedDatabase takes one beside a packed file (a file data type
/// archive): <dir>/<mangled file name>.<type>lock, holding "<user> <number>". It's held by
/// renewing its time (every 13 seconds, from a thread of its own); one not renewed for 15 is
/// stale and taken over, as Ghidra takes it. Type "u" is the update lock Ghidra's Open for
/// Editing holds for as long as the archive is open for editing; "" the one held while a
/// packed file is read or written. Destruction removes the file if it's still ours.
class FileLock {
 public:
  static constexpr int kLeaseMs = 15000;
  static constexpr int kRenewMs = 13000;

  /// Takes the lock, or Errc::Locked saying who holds it.
  [[nodiscard]] static Result<std::unique_ptr<FileLock>> acquire(const std::filesystem::path& file, std::string_view type);
  /// Who holds it, if someone does and it isn't stale.
  [[nodiscard]] static std::optional<std::string> holder(const std::filesystem::path& file, std::string_view type);
  /// The lock file's path.
  [[nodiscard]] static std::filesystem::path lock_path(const std::filesystem::path& file, std::string_view type);
  ~FileLock();
  FileLock(const FileLock&) = delete;
  FileLock& operator=(const FileLock&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const { return path_; }

 private:
  FileLock() = default;
  struct Renewer;
  std::filesystem::path path_;
  std::string written_;
  std::unique_ptr<Renewer> renewer_;
};

}  // namespace geryon::project
