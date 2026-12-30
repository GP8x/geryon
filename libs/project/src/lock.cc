#include "geryon/project/lock.hh"

#include <fcntl.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <sys/stat.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <optional>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <random>
#include <thread>
#include <set>
#include <cstdio>
#include <ctime>
#include <fstream>

#include "geryon/project/archive.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/properties.hh"

namespace geryon::project {

namespace fs = std::filesystem;

namespace {

constexpr const char* kLockTypeKey = "<META> Supports File Channel Locking";
constexpr std::array kIdentityKeys = {"Username", "Hostname", "Timestamp", "OS Name", "OS Architecture", "OS Version"};

// fcntl locks belong to the process, so this process's own locks look free to it; they
// are tracked here instead.
std::mutex g_held_mutex;
std::set<std::string> g_held;

/// Properties.store's escaping (keys also escape spaces); non-ASCII as \uXXXX of UTF-16.
std::string escape_property(std::string_view s, bool key) {
  std::string out;
  std::u32string cps;
  if (!decode_utf8(s, cps)) cps.assign(s.begin(), s.end());
  for (std::size_t i = 0; i < cps.size(); ++i) {
    const char32_t c = cps[i];
    switch (c) {
      case ' ': out += (key || i == 0) ? "\\ " : " "; break;
      case '\t': out += "\\t"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\f': out += "\\f"; break;
      case '=': case ':': case '#': case '!': case '\\': out += '\\'; out += static_cast<char>(c); break;
      default:
        if (c >= 0x20 && c < 0x7f) {
          out += static_cast<char>(c);
        } else {
          const auto unit = [&](char32_t u) {
            char buf[8];
            std::snprintf(buf, sizeof buf, "\\u%04X", static_cast<unsigned>(u));
            out += buf;
          };
          if (c >= 0x10000) {
            unit(0xd800 + ((c - 0x10000) >> 10));
            unit(0xdc00 + ((c - 0x10000) & 0x3ff));
          } else {
            unit(c);
          }
        }
    }
  }
  return out;
}

/// What Java reports: os.arch uses its own names for x86.
std::string java_arch(std::string machine) {
  if (machine == "x86_64") return "amd64";
  if (machine == "i686" || machine == "i386") return "x86";
  return machine;
}

std::string hostname() {
  char buf[256] = {};
  if (::gethostname(buf, sizeof buf - 1) != 0) return "<Unknown>";
  return buf;
}

std::tm now_local() {
  const std::time_t t = std::time(nullptr);
  std::tm tm{};
  ::localtime_r(&t, &tm);
  return tm;
}

/// SimpleDateFormat's default pattern, as the lock's Timestamp.
std::string lock_timestamp() {
  const std::tm tm = now_local();
  const int hour = tm.tm_hour % 12 == 0 ? 12 : tm.tm_hour % 12;
  char buf[64];
  std::snprintf(buf, sizeof buf, "%d/%d/%02d, %d:%02d %s", tm.tm_mon + 1, tm.tm_mday, tm.tm_year % 100, hour, tm.tm_min,
                tm.tm_hour < 12 ? "AM" : "PM");
  return buf;
}

/// Date.toString, as Properties.store's comment.
std::string date_comment() {
  const std::tm tm = now_local();
  char buf[64];
  std::strftime(buf, sizeof buf, "%a %b %d %H:%M:%S %Z %Y", &tm);
  return buf;
}

}  // namespace

Result<std::unique_ptr<ProjectLock>> ProjectLock::acquire(const Locator& locator) {
  std::scoped_lock guard(g_held_mutex);
  if (g_held.contains(locator.lock_file().string())) return fail(Errc::Locked, "the project is already open for writing in Geryon");
  const LockInfo existing = inspect_lock(locator);
  if (existing.state == LockInfo::State::Held) return fail(Errc::Locked, describe_lock(existing));
  std::unique_ptr<ProjectLock> lock(new ProjectLock);
  lock->locator_ = locator;
  struct utsname u {};
  ::uname(&u);
  lock->written_ = {
      {"Username", current_user_name()},
      {"Hostname", hostname()},
      {"Timestamp", lock_timestamp()},
      {"OS Name", u.sysname},
      {"OS Architecture", java_arch(u.machine)},
      {"OS Version", u.release},
      {kLockTypeKey, "Channel Lock"},
  };
  {
    std::ofstream out(locator.lock_file(), std::ios::binary | std::ios::trunc);
    out << "#Ghidra Lock File\n#" << date_comment() << "\n";
    for (const auto& [k, v] : lock->written_) out << escape_property(k, true) << '=' << escape_property(v, false) << '\n';
    if (!out) return fail(Errc::Io, "can't write " + locator.lock_file().string());
  }
  const fs::path channel = locator.lock_file().string() + "~";
  lock->fd_ = ::open(channel.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  struct flock fl {};
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  if (lock->fd_ < 0 || ::fcntl(lock->fd_, F_SETLK, &fl) != 0) {
    // Someone took it between the check and now.
    if (lock->fd_ >= 0) ::close(lock->fd_);
    lock->fd_ = -1;
    return fail(Errc::Locked, "the project's lock is held by another process");
  }
  g_held.insert(locator.lock_file().string());
  return lock;
}

ProjectLock::~ProjectLock() {
  std::scoped_lock guard(g_held_mutex);
  g_held.erase(locator_.lock_file().string());
  // As FileLocker.release: only remove a lock file that is still ours.
  if (auto now = read_java_properties(locator_.lock_file()); now) {
    bool ours = true;
    for (const char* k : kIdentityKeys) {
      auto a = written_.find(k);
      auto b = now->find(k);
      if (a == written_.end() || b == now->end() || a->second != b->second) ours = false;
    }
    std::error_code ec;
    if (ours) fs::remove(locator_.lock_file(), ec);
  }
  if (fd_ >= 0) {
    std::error_code ec;
    fs::remove(locator_.lock_file().string() + "~", ec);
    ::close(fd_);
  }
}

// --- FileLock (Ghidra's LockFile) ---------------------------------------------------------------

namespace {

/// The file's whole text, or nothing if it can't be read.
std::optional<std::string> read_small(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return std::nullopt;
  std::string text(64, '\0');
  in.read(text.data(), static_cast<std::streamsize>(text.size()));
  text.resize(static_cast<std::size_t>(in.gcount()));
  return text;
}

/// Its modification time's age in milliseconds, or nothing if it's not there.
std::optional<std::int64_t> age_ms(const fs::path& path) {
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0) return std::nullopt;
  timespec now {};
  ::clock_gettime(CLOCK_REALTIME, &now);
  return (static_cast<std::int64_t>(now.tv_sec) - st.st_mtim.tv_sec) * 1000 + (now.tv_nsec - st.st_mtim.tv_nsec) / 1000000;
}

/// LockFile.getLockOwner: what's before the first space.
std::string owner_of(const std::string& text) {
  const auto space = text.find(' ');
  return space == std::string::npos || space == 0 ? text : text.substr(0, space);
}

}  // namespace

struct FileLock::Renewer {
  std::mutex mutex;
  std::condition_variable wake;
  bool stop = false;
  std::thread thread;
};

fs::path FileLock::lock_path(const fs::path& file, std::string_view type) {
  return file.parent_path() / (mangle(file.filename().string()) + "." + std::string(type) + "lock");
}

std::optional<std::string> FileLock::holder(const fs::path& file, std::string_view type) {
  const fs::path path = lock_path(file, type);
  const auto age = age_ms(path);
  if (!age || *age > kLeaseMs) return std::nullopt;
  const auto text = read_small(path);
  return text ? owner_of(*text) : std::string("<Unknown>");
}

Result<std::unique_ptr<FileLock>> FileLock::acquire(const fs::path& file, std::string_view type) {
  std::unique_ptr<FileLock> lock(new FileLock());
  lock->path_ = lock_path(file, type);
  std::random_device random;
  lock->written_ = current_user_name() + " " + std::to_string(random() % 1000000000U);
  for (int attempt = 0; attempt < 2; ++attempt) {
    const int fd = ::open(lock->path_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd >= 0) {
      const ssize_t wrote = ::write(fd, lock->written_.data(), lock->written_.size());
      ::close(fd);
      if (wrote != static_cast<ssize_t>(lock->written_.size())) {
        std::error_code ec;
        fs::remove(lock->path_, ec);
        return fail(Errc::Io, "can't write " + lock->path_.string());
      }
      break;
    }
    if (errno != EEXIST) return fail(Errc::Io, "can't make " + lock->path_.string() + ": " + std::strerror(errno));
    // LockFile.createLockFileNoWait: one whose lease has run out is removed and made again.
    const auto age = age_ms(lock->path_);
    if (attempt == 0 && age && *age > kLeaseMs) {
      std::error_code ec;
      fs::remove(lock->path_, ec);
      continue;
    }
    if (attempt == 0 && !age) continue;  // gone meanwhile
    const auto text = read_small(lock->path_);
    return fail(Errc::Locked, "the file is in use by " + (text ? owner_of(*text) : std::string("<Unknown>")) + " ('" +
                                  lock->path_.filename().string() + "')");
  }
  lock->renewer_ = std::make_unique<Renewer>();
  lock->renewer_->thread = std::thread([r = lock->renewer_.get(), path = lock->path_, written = lock->written_] {
    std::unique_lock guard(r->mutex);
    while (!r->wake.wait_for(guard, std::chrono::milliseconds(kRenewMs), [r] { return r->stop; })) {
      // Renewed only while it's still ours, as LockFile.holdLock.
      if (read_small(path) == written) ::utimensat(AT_FDCWD, path.c_str(), nullptr, 0);
    }
  });
  return lock;
}

FileLock::~FileLock() {
  if (renewer_) {
    {
      std::scoped_lock guard(renewer_->mutex);
      renewer_->stop = true;
    }
    renewer_->wake.notify_all();
    if (renewer_->thread.joinable()) renewer_->thread.join();
  }
  if (!path_.empty() && read_small(path_) == written_) {
    std::error_code ec;
    fs::remove(path_, ec);
  }
}

}  // namespace geryon::project
