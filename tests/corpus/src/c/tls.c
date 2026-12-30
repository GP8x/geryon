/* Thread-local storage: initialised and zero-initialised, local and global dynamic. */
#include "corpus.h"

__thread int tls_counter = 42;
__thread char tls_buffer[64];
static __thread long tls_private;

NOINLINE static int bump(int by) {
  tls_counter += by;
  tls_private ^= by;
  return tls_counter;
}

NOINLINE static char *scratch(int n) {
  tls_buffer[n & 63] = (char)n;
  return tls_buffer;
}

int corpus_main(int n) {
  SINK(scratch(n)[n & 63]);
  SINK(tls_private);
  return bump(n);
}
