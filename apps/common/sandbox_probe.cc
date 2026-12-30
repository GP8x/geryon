#include "sandbox_probe.hh"

#include <fcntl.h>
#include <linux/landlock.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <fstream>
#include <string>

#include "geryon/base/file.hh"
#include "geryon/base/strings.hh"

namespace geryon::app {

namespace {

bool proc_status_flag(std::string_view field) {
  auto text = read_text_file("/proc/self/status");
  if (!text) return false;
  for (std::string_view line : split(*text, '\n')) {
    if (line.starts_with(field)) return trim(line.substr(field.size())) == "1";
  }
  return false;
}

std::string read_sysctl(const char* path) {
  auto text = read_text_file(path);
  return text ? std::string(trim(*text)) : std::string();
}

bool write_proc(const char* path, const std::string& text) {
  const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return false;
  const bool ok = ::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
  ::close(fd);
  return ok;
}

// Child exit codes for the user-namespace probe.
constexpr int kUsernsUsable = 0;
constexpr int kUsernsCreateFailed = 1;
constexpr int kUsernsNoCapabilities = 2;

/// Runs in a forked child: creates user + mount namespaces as a sandbox made of them would, then
/// tries an operation that needs CAP_SYS_ADMIN inside them. Ubuntu's AppArmor restriction
/// allows creating the namespace but strips its capabilities, which only this step detects.
[[noreturn]] void userns_probe_child(uid_t uid, gid_t gid) {
  if (::unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) _exit(kUsernsCreateFailed);
  write_proc("/proc/self/setgroups", "deny");
  if (!write_proc("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1") ||
      !write_proc("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1")) {
    _exit(kUsernsNoCapabilities);
  }
  if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) _exit(kUsernsNoCapabilities);
  _exit(kUsernsUsable);
}

}  // namespace

SandboxCapabilities probe_sandbox() {
  SandboxCapabilities caps;

  // PR_GET_SECCOMP fails with EINVAL on kernels built without seccomp.
  caps.seccomp = ::prctl(PR_GET_SECCOMP, 0, 0, 0, 0) >= 0;

#ifdef LANDLOCK_CREATE_RULESET_VERSION
  const long abi = ::syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
  caps.landlock_abi = abi > 0 ? static_cast<int>(abi) : 0;
#endif

  caps.no_new_privs = proc_status_flag("NoNewPrivs:");

  // Try it for real, in a child.
  const uid_t uid = ::getuid();
  const gid_t gid = ::getgid();
  int result = kUsernsCreateFailed;
  const pid_t pid = ::fork();
  if (pid == 0) userns_probe_child(uid, gid);
  if (pid > 0) {
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(status)) result = WEXITSTATUS(status);
  }
  caps.user_namespaces = result == kUsernsUsable;
  if (!caps.user_namespaces) {
    const bool apparmor = read_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == "1";
    if (result == kUsernsNoCapabilities) {
      caps.user_namespace_note = apparmor
          ? "can be created but have no capabilities (AppArmor: kernel.apparmor_restrict_unprivileged_userns=1)"
          : "can be created but have no capabilities";
    } else if (apparmor) {
      caps.user_namespace_note = "restricted by AppArmor (kernel.apparmor_restrict_unprivileged_userns=1)";
    } else if (read_sysctl("/proc/sys/kernel/unprivileged_userns_clone") == "0") {
      caps.user_namespace_note = "disabled (kernel.unprivileged_userns_clone=0)";
    } else {
      caps.user_namespace_note = "not permitted for this process";
    }
  }
  return caps;
}

}  // namespace geryon::app
