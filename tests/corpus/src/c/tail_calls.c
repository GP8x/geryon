/* Tail and sibling calls, which -O2 turns into jumps, and thunk-like forwarders. */
#include "corpus.h"

NOINLINE static int target_a(int x) { return x * 3 + 1; }
NOINLINE static int target_b(int x, int y) { return x - y; }

NOINLINE static int forward_a(int x) { return target_a(x + 1); }
NOINLINE static int forward_b(int x) { return target_b(x, 5); }
NOINLINE static int choose(int x) { return x & 1 ? forward_a(x) : forward_b(x); }

NOINLINE static int count_down(int x, int acc) { return x <= 0 ? acc : count_down(x - 1, acc + x); }

int corpus_main(int n) {
  SINK(count_down(n, 0));
  return choose(n);
}
