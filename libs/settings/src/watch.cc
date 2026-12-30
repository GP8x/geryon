#include "geryon/settings/watch.hh"

#include <poll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <thread>

#include "geryon/base/log.hh"
#include "geryon/settings/files.hh"

namespace geryon::settings {

namespace fs = std::filesystem;

struct ConfigWatcher::Impl {
  int inotify_fd = -1;
  int stop_fd = -1;
  std::chrono::milliseconds debounce{};
  Callback on_change;
  std::jthread thread;

  ~Impl() {
    if (stop_fd >= 0) {
      const std::uint64_t one = 1;
      [[maybe_unused]] auto n = ::write(stop_fd, &one, sizeof one);
    }
    if (thread.joinable()) thread.join();
    if (inotify_fd >= 0) ::close(inotify_fd);
    if (stop_fd >= 0) ::close(stop_fd);
  }

  void run() {
    char buf[4096];
    bool pending = false;
    for (;;) {
      pollfd fds[2] = {{inotify_fd, POLLIN, 0}, {stop_fd, POLLIN, 0}};
      const int timeout = pending ? static_cast<int>(debounce.count()) : -1;
      const int n = ::poll(fds, 2, timeout);
      if (n < 0) {
        if (errno == EINTR) continue;
        log_error("settings", "watcher poll failed: {}", std::strerror(errno));
        return;
      }
      if (fds[1].revents != 0) return;  // stop requested
      if (n == 0) {                     // quiet for `debounce`
        pending = false;
        on_change();
        continue;
      }
      if ((fds[0].revents & POLLIN) != 0) {
        while (::read(inotify_fd, buf, sizeof buf) > 0) {
        }
        pending = true;
      }
    }
  }
};

ConfigWatcher::ConfigWatcher(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
ConfigWatcher::~ConfigWatcher() = default;

Result<std::unique_ptr<ConfigWatcher>> ConfigWatcher::start(std::vector<fs::path> dirs,
                                                            std::chrono::milliseconds debounce,
                                                            Callback on_change) {
  auto impl = std::make_unique<Impl>();
  impl->debounce = debounce;
  impl->on_change = std::move(on_change);
  impl->inotify_fd = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
  impl->stop_fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (impl->inotify_fd < 0 || impl->stop_fd < 0) {
    return fail(Errc::Io, std::string("cannot start settings watcher: ") + std::strerror(errno));
  }

  constexpr std::uint32_t mask =
      IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_CREATE | IN_ONLYDIR;
  std::error_code ec;
  for (const fs::path& dir : dirs) {
    for (const fs::path& d : {dir, dir / kFragmentDirName}) {
      if (!fs::is_directory(d, ec)) continue;
      if (::inotify_add_watch(impl->inotify_fd, d.c_str(), mask) < 0) {
        log_warn("settings", "cannot watch {}: {}", d.string(), std::strerror(errno));
      }
    }
  }

  Impl* raw = impl.get();
  impl->thread = std::jthread([raw] { raw->run(); });
  return std::unique_ptr<ConfigWatcher>(new ConfigWatcher(std::move(impl)));
}

}  // namespace geryon::settings
