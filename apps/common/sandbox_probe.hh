#pragma once

#include <string>

namespace geryon::app {

/// What this kernel offers for confining a process, as the decompiler's are.
struct SandboxCapabilities {
  bool seccomp = false;               ///< seccomp filter mode available
  int landlock_abi = 0;               ///< 0 = Landlock unavailable
  bool user_namespaces = false;       ///< an unprivileged process can create a *usable* user namespace
  std::string user_namespace_note;    ///< why not, when it is restricted
  bool no_new_privs = false;          ///< this process already runs with no_new_privs
};

[[nodiscard]] SandboxCapabilities probe_sandbox();

}  // namespace geryon::app
