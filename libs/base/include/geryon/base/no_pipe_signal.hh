#pragma once

#include <pthread.h>
#include <signal.h>
#include <time.h>

namespace geryon {

/// While this stands, the calling thread's write to a pipe nobody reads any more fails with EPIPE
/// instead of raising SIGPIPE. A process stopped from another thread, or by itself, can be gone by
/// the time it's written to: that's an error to report, not a signal that takes the whole
/// application with it, and the signal's disposition is the application's. So it's held back for
/// this thread, and swallowed if raised.
class NoPipeSignal {
 public:
  NoPipeSignal() {
    sigemptyset(&pipe_);
    sigaddset(&pipe_, SIGPIPE);
    sigset_t pending;
    sigpending(&pending);
    was_pending_ = sigismember(&pending, SIGPIPE) == 1;
    pthread_sigmask(SIG_BLOCK, &pipe_, &old_);
  }
  ~NoPipeSignal() {
    if (!was_pending_) {
      const timespec none{};
      while (sigtimedwait(&pipe_, nullptr, &none) == SIGPIPE) {
      }
    }
    pthread_sigmask(SIG_SETMASK, &old_, nullptr);
  }
  NoPipeSignal(const NoPipeSignal&) = delete;
  NoPipeSignal& operator=(const NoPipeSignal&) = delete;

 private:
  sigset_t pipe_{}, old_{};
  bool was_pending_ = false;
};

}  // namespace geryon
