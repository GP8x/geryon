#pragma once

#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon {

struct ProcessOutput {
  int exit_code = -1;  ///< exit status, or 128 + signal number if killed
  std::string output;  ///< stdout and stderr interleaved
  bool timed_out = false;
};

/// Runs `argv` directly (no shell; argv[0] is looked up on PATH unless it contains '/'),
/// captures combined output up to `max_output` bytes, and kills it after `timeout`.
/// For short informational commands such as `java -version`; not for sandboxed workers.
[[nodiscard]] Result<ProcessOutput> run_capture(const std::vector<std::string>& argv,
                                                std::chrono::milliseconds timeout,
                                                std::size_t max_output = 64 * 1024);

/// Resolves a program name against PATH (or returns it if it contains '/'), if executable.
[[nodiscard]] std::optional<std::filesystem::path> find_executable(const std::string& name);

class Confinement;

/// Starts `argv` (its first a path to the program) as a child of this process: `in` and `out` as
/// its standard input and output (-1: /dev/null), its errors to /dev/null, confined if asked, and
/// its other descriptors left behind. It shares this process's memory until it runs the program
/// (clone with CLONE_VM | CLONE_VFORK, as posix_spawn does): a fork copies a large process's page
/// tables, and its other threads wait on any page fault until that's done (10 ms on a program of
/// 2 GB). The child's pid; it ends with 126 if it couldn't be confined, 127 if the program
/// couldn't be run.
[[nodiscard]] Result<int> spawn(const std::vector<std::string>& argv, int in, int out, const Confinement* confinement = nullptr);

/// How many CPUs the calling thread may run on: its affinity, as taskset or a container's
/// cpuset limits it, where the system says; else std::thread::hardware_concurrency(). At least 1.
[[nodiscard]] int usable_cpus();

}  // namespace geryon
