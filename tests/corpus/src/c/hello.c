/* Hosted baseline: libc calls through the PLT/IAT, a format string, a string constant. */
#include "corpus.h"

int corpus_main(int n) {
  puts("Hello from the Geryon corpus");
  printf("n=%d hex=%#x str=%s\n", n, n * 3, n > 3 ? "big" : "small");
  return 0;
}
