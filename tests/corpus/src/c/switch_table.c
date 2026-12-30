/* Dense switches (jump tables), sparse switches (compare trees) and switches on chars. */
#include "corpus.h"

NOINLINE static int dense(int x) {
  switch (x) {
    case 0: return 10;
    case 1: return 21;
    case 2: return 32;
    case 3: return 43;
    case 4: return 54;
    case 5: return 65;
    case 6: return 76;
    case 7: return 87;
    case 8: return 98;
    case 9: return 109;
    default: return -1;
  }
}

NOINLINE static int sparse(long x) {
  switch (x) {
    case 3: return 1;
    case 97: return 2;
    case 1000: return 3;
    case 40000: return 4;
    case -12: return 5;
    default: return 0;
  }
}

NOINLINE static int on_char(char c) {
  switch (c) {
    case 'a': case 'e': case 'i': case 'o': case 'u': return 1;
    case '0': case '1': case '2': case '3': case '4':
    case '5': case '6': case '7': case '8': case '9': return 2;
    case ' ': case '\t': case '\n': return 3;
    default: return 0;
  }
}

NOINLINE static int fallthrough(int x) {
  int r = 0;
  switch (x & 7) {
    case 0: r += 1; /* fall through */
    case 1: r += 2; /* fall through */
    case 2: r += 4; break;
    case 3: r = 100; break;
    default: r = -r;
  }
  return r;
}

int corpus_main(int n) {
  SINK(dense(n % 12));
  SINK(sparse(n * 31L));
  SINK(on_char((char)(n + 'a')));
  return fallthrough(n);
}
