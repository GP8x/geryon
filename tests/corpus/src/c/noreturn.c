/* Functions that never return: analysis must stop flow after calls to them. */
#include "corpus.h"

__attribute__((noreturn)) NOINLINE static void fatal(int code) {
#if CORPUS_HOSTED
  fprintf(stderr, "fatal error %d\n", code);
  exit(code);
#else
  SINK(code);
  for (;;) {
  }
#endif
}

__attribute__((noreturn)) NOINLINE static void check_failed(const char *what) {
#if CORPUS_HOSTED
  fputs(what, stderr);
  abort();
#else
  SINK(what[0]);
  fatal(99);
#endif
}

NOINLINE static int parse(int n) {
  if (n < 0) fatal(1);
  if (n > 1000) check_failed("too large");
  return n * 2;
}

int corpus_main(int n) {
  int v = parse(n);
  if (v == 13) fatal(13);
  return v;
}
