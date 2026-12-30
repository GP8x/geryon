#include "geryon/base/process.hh"

#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <thread>

#include "geryon/base/confine.hh"
#include "geryon/base/strings.hh"

extern char** environ;

namespace geryon {

namespace fs = std::filesystem;

std::optional<fs::path> find_executable(const std::string& name) {
  if (name.empty()) return std::nullopt;
  if (name.find('/') != std::string::npos) {
    return ::access(name.c_str(), X_OK) == 0 ? std::optional<fs::path>(name) : std::nullopt;
  }
  const char* path_env = std::getenv("PATH");
  for (std::string_view dir : split(path_env ? path_env : "/usr/bin:/bin", ':')) {
    if (dir.empty()) continue;
    fs::path candidate = fs::path(dir) / name;
    if (::access(candidate.c_str(), X_OK) == 0) return candidate;
  }
  return std::nullopt;
}

Result<ProcessOutput> run_capture(const std::vector<std::string>& argv,
                                  std::chrono::milliseconds timeout, std::size_t max_output) {
  if (argv.empty()) return fail(Errc::InvalidArgument, "empty command");
  const auto exe = find_executable(argv[0]);
  if (!exe) return fail(Errc::NotFound, argv[0] + " not found");

  int pipefd[2];
  if (::pipe2(pipefd, O_CLOEXEC) != 0) {
    return fail(Errc::Io, std::string("pipe: ") + std::strerror(errno));
  }

  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);

  std::vector<char*> args;
  args.reserve(argv.size() + 1);
  for (const std::string& a : argv) args.push_back(const_cast<char*>(a.c_str()));
  args.push_back(nullptr);

  pid_t pid = -1;
  const int rc = ::posix_spawn(&pid, exe->c_str(), &actions, nullptr, args.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  ::close(pipefd[1]);
  if (rc != 0) {
    ::close(pipefd[0]);
    return fail(Errc::Io, "cannot start " + argv[0] + ": " + std::strerror(rc));
  }

  ProcessOutput out;
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  char buf[4096];
  for (;;) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now());
    if (left.count() <= 0) {
      out.timed_out = true;
      ::kill(pid, SIGKILL);
      break;
    }
    pollfd pfd{pipefd[0], POLLIN, 0};
    const int n = ::poll(&pfd, 1, static_cast<int>(left.count()));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) continue;  // timeout handled at the top of the loop
    const ssize_t got = ::read(pipefd[0], buf, sizeof buf);
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) break;  // EOF
    if (out.output.size() < max_output) {
      out.output.append(buf, std::min<std::size_t>(static_cast<std::size_t>(got),
                                                   max_output - out.output.size()));
    }
  }
  ::close(pipefd[0]);

  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
  if (WIFEXITED(status)) {
    out.exit_code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    out.exit_code = 128 + WTERMSIG(status);
  }
  return out;
}

namespace {

struct Spawn {
  const char* path;
  char* const* argv;
  int in, out;
  const Confinement* confinement;
  sigset_t mask;  ///< the parent's, which the program starts with
};

/// The child, on a stack of its own in the parent's memory: only system calls, which touch
/// nothing of the parent but this thread's errno, until the program replaces it.
__attribute__((no_sanitize("address"))) int spawned(void* p) {
  const Spawn& s = *static_cast<const Spawn*>(p);
  // A handler of the parent's would run in its memory: the defaults, before any signal gets in.
  struct sigaction plain {};
  plain.sa_handler = SIG_DFL;
  for (int sig = 1; sig < NSIG; ++sig) {
    struct sigaction was {};
    if (::sigaction(sig, nullptr, &was) == 0 && was.sa_handler != SIG_DFL && was.sa_handler != SIG_IGN) ::sigaction(sig, &plain, nullptr);
  }
  const int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  ::dup2(s.in >= 0 ? s.in : null, 0);
  ::dup2(s.out >= 0 ? s.out : null, 1);
  ::dup2(null, 2);
  if (s.confinement != nullptr && !s.confinement->enter()) ::_exit(126);
  ::pthread_sigmask(SIG_SETMASK, &s.mask, nullptr);
  ::execv(s.path, s.argv);
  ::_exit(127);
}

}  // namespace

Result<int> spawn(const std::vector<std::string>& argv, int in, int out, const Confinement* confinement) {
  if (argv.empty()) return fail(Errc::InvalidArgument, "nothing to run");
  std::vector<char*> args;
  for (const std::string& a : argv) args.push_back(const_cast<char*>(a.c_str()));
  args.push_back(nullptr);
  Spawn s{args[0], args.data(), in, out, confinement, {}};
  // Nothing is delivered to the child before it has its handlers back to the defaults.
  sigset_t all;
  ::sigfillset(&all);
  ::pthread_sigmask(SIG_BLOCK, &all, &s.mask);
  constexpr std::size_t kStack = 256 * 1024;
  void* stack = ::mmap(nullptr, kStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
  int pid = -1, error = 0;
  if (stack == MAP_FAILED) {
    error = errno;
  } else {
    // This thread waits until the child runs the program or ends: then its stack is free.
    pid = ::clone(spawned, static_cast<char*>(stack) + kStack, CLONE_VM | CLONE_VFORK | SIGCHLD, &s);
    error = errno;
    ::munmap(stack, kStack);
  }
  ::pthread_sigmask(SIG_SETMASK, &s.mask, nullptr);
  if (pid < 0) return fail(Errc::Io, std::string("clone: ") + std::strerror(error));
  return pid;
}

int usable_cpus() {
#ifdef __linux__
  cpu_set_t set;
  CPU_ZERO(&set);
  if (::sched_getaffinity(0, sizeof(set), &set) == 0) return std::max(CPU_COUNT(&set), 1);
#endif
  return std::max(static_cast<int>(std::thread::hardware_concurrency()), 1);
}

}  // namespace geryon
