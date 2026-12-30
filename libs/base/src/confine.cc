#include "geryon/base/confine.hh"

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstring>
#include <iterator>
#include <string>
#include <utility>

namespace geryon {

namespace {

// Landlock's ABI, spelled out: the baseline's headers stop short of its later versions.
constexpr std::uint64_t kExecute = 1ULL << 0, kReadFile = 1ULL << 2, kReadDir = 1ULL << 3;
constexpr int kFsRights[] = {13, 14, 15, 15, 16, 16};  // by ABI version: how many rights it knows
constexpr int kRulePathBeneath = 1;
constexpr int kCreateRulesetVersion = 1;

struct RulesetAttr {
  std::uint64_t handled_access_fs = 0;
  std::uint64_t handled_access_net = 0;
  std::uint64_t scoped = 0;
};

struct [[gnu::packed]] PathBeneathAttr {
  std::uint64_t allowed_access = 0;
  std::int32_t parent_fd = -1;
};

#if defined(__x86_64__)
constexpr std::uint32_t kAuditArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
constexpr std::uint32_t kAuditArch = AUDIT_ARCH_AARCH64;
#else
#error "no seccomp architecture for this target"
#endif

// What a program needs to be loaded by ld.so and to run single-threaded over its streams.
constexpr int kAllowed[] = {
    SYS_read, SYS_pread64, SYS_write, SYS_close, SYS_lseek, SYS_openat, SYS_fstat, SYS_newfstatat, SYS_readlinkat, SYS_faccessat,
    SYS_mmap, SYS_mprotect, SYS_munmap, SYS_mremap, SYS_brk, SYS_madvise,
    SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn, SYS_sigaltstack,
    SYS_exit, SYS_exit_group, SYS_futex, SYS_getrandom, SYS_set_tid_address, SYS_set_robust_list, SYS_rseq,
    SYS_prlimit64, SYS_getpid, SYS_gettid, SYS_tgkill, SYS_uname, SYS_clock_gettime, SYS_getcwd,
    SYS_execve,
#ifdef SYS_faccessat2
    SYS_faccessat2,
#endif
#ifdef SYS_arch_prctl
    SYS_arch_prctl,
#endif
#ifdef SYS_open
    SYS_open, SYS_stat, SYS_lstat, SYS_access, SYS_readlink,
#endif
};

std::uint64_t packed(sock_filter f) {
  std::uint64_t out = 0;
  std::memcpy(&out, &f, sizeof f);
  return out;
}

std::vector<std::uint64_t> allow_list() {
  static_assert(sizeof(sock_filter) == sizeof(std::uint64_t));
  std::vector<std::uint64_t> out;
  const auto op = [&](std::uint16_t code, std::uint8_t on_true, std::uint8_t on_false, std::uint32_t k) { out.push_back(packed({code, on_true, on_false, k})); };
  op(BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(seccomp_data, arch));
  op(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, kAuditArch);
  op(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
  op(BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(seccomp_data, nr));
  for (const int nr : kAllowed) {
    op(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, static_cast<std::uint32_t>(nr));
    op(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
  }
  op(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
  return out;
}

}  // namespace

Result<Confinement> Confinement::prepare(const ConfineSpec& spec) {
  Confinement out;
  out.memory_limit_ = spec.memory_limit;
  out.filter_ = allow_list();
  const int abi = static_cast<int>(::syscall(SYS_landlock_create_ruleset, nullptr, 0, kCreateRulesetVersion));
  if (abi < 1) return out;  // an older or a differently configured kernel
  const int known = kFsRights[std::min<std::size_t>(static_cast<std::size_t>(abi), std::size(kFsRights)) - 1];
  RulesetAttr attr;
  attr.handled_access_fs = (1ULL << known) - 1;
  std::size_t attr_size = sizeof attr.handled_access_fs;
  if (abi >= 4) {
    attr.handled_access_net = 3;  // binding and connecting
    attr_size += sizeof attr.handled_access_net;
  }
  if (abi >= 6) {
    attr.scoped = 3;  // abstract sockets and signals
    attr_size += sizeof attr.scoped;
  }
  out.ruleset_ = static_cast<int>(::syscall(SYS_landlock_create_ruleset, &attr, attr_size, 0));
  if (out.ruleset_ < 0) return fail(Errc::Io, std::string("landlock: ") + std::strerror(errno));
  for (const std::filesystem::path& path : spec.readable) {
    PathBeneathAttr rule;
    rule.parent_fd = ::open(path.c_str(), O_PATH | O_CLOEXEC);
    if (rule.parent_fd < 0) continue;  // not on this system: there's nothing to allow
    struct stat st {};
    const bool directory = ::fstat(rule.parent_fd, &st) == 0 && S_ISDIR(st.st_mode);
    rule.allowed_access = kExecute | kReadFile | (directory ? kReadDir : 0);
    const long added = ::syscall(SYS_landlock_add_rule, out.ruleset_, kRulePathBeneath, &rule, 0);
    const int error = errno;
    ::close(rule.parent_fd);
    if (added != 0) return fail(Errc::Io, "landlock: " + path.string() + ": " + std::strerror(error));
  }
  return out;
}

Confinement::Confinement(Confinement&& other) noexcept
    : ruleset_(std::exchange(other.ruleset_, -1)), memory_limit_(other.memory_limit_), filter_(std::move(other.filter_)) {}

Confinement& Confinement::operator=(Confinement&& other) noexcept {
  if (this != &other) {
    if (ruleset_ >= 0) ::close(ruleset_);
    ruleset_ = std::exchange(other.ruleset_, -1);
    memory_limit_ = other.memory_limit_;
    filter_ = std::move(other.filter_);
  }
  return *this;
}

Confinement::~Confinement() {
  if (ruleset_ >= 0) ::close(ruleset_);
}

bool Confinement::enter() const noexcept {
  const auto limit = [](int resource, rlim_t value) {
    const rlimit r{value, value};
    return ::setrlimit(resource, &r) == 0;
  };
  // A crash leaves no core to read, and files can't grow. It can't outlive its parent.
  if (!limit(RLIMIT_CORE, 0) || !limit(RLIMIT_FSIZE, 0) || !limit(RLIMIT_MEMLOCK, 0)) return false;
  if (memory_limit_ != 0 && !limit(RLIMIT_AS, memory_limit_)) return false;
  if (::prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) return false;
  if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
  if (ruleset_ >= 0 && ::syscall(SYS_landlock_restrict_self, ruleset_, 0) != 0) return false;
  if (::syscall(SYS_close_range, 3U, ~0U, 0U) != 0) return false;
  // Inherited by what it runs: exec remains, so that it can start, but brings nothing back.
  sock_fprog program{};
  program.len = static_cast<unsigned short>(filter_.size());
  program.filter = reinterpret_cast<sock_filter*>(const_cast<std::uint64_t*>(filter_.data()));
  return ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}

}  // namespace geryon
