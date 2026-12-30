#pragma once

#include <cstdint>
#include <filesystem>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon {

/// What a confined child may still do. Whatever isn't here is gone: other files, sockets,
/// new processes, and any way back.
struct ConfineSpec {
  /// Files and directories it may read and run, its own binary and libraries among them.
  std::vector<std::filesystem::path> readable;
  std::uint64_t memory_limit = 0;  ///< of its address space, in bytes; 0: no limit
};

/// A sandbox for child processes: rlimits, no_new_privs, Landlock where the
/// kernel has it, and a seccomp allow-list. Forbidden system calls kill the child. It is made in
/// the parent, as a child may only make async-signal-safe calls before it runs its program, and
/// each child enters it then (spawn()). One Confinement can serve any number of children.
class Confinement {
 public:
  [[nodiscard]] static Result<Confinement> prepare(const ConfineSpec& spec);
  Confinement(Confinement&& other) noexcept;
  Confinement& operator=(Confinement&& other) noexcept;
  Confinement(const Confinement&) = delete;
  Confinement& operator=(const Confinement&) = delete;
  ~Confinement();

  /// In the child, once its standard streams are in place: closes every other descriptor and
  /// locks it down. If this fails the child must not go on to exec.
  [[nodiscard]] bool enter() const noexcept;
  /// Whether files are confined too: the kernel may not have Landlock.
  [[nodiscard]] bool landlocked() const { return ruleset_ >= 0; }

 private:
  Confinement() = default;

  int ruleset_ = -1;
  std::uint64_t memory_limit_ = 0;
  std::vector<std::uint64_t> filter_;  ///< a sock_filter each
};

}  // namespace geryon
