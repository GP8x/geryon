/* Raw Linux system calls through syscall(2): the shape syscall annotation has to handle. */
#define _GNU_SOURCE
#include <sys/syscall.h>
#include <unistd.h>

#include "corpus.h"

NOINLINE static long my_getpid(void) { return syscall(SYS_getpid); }
NOINLINE static long my_write(const char *s, size_t n) { return syscall(SYS_write, 1, s, n); }

int corpus_main(int n) {
  static const char msg[] = "raw syscalls\n";
  SINK(my_getpid());
  return (int)my_write(msg, sizeof msg - 1 + (size_t)(n & 0));
}
