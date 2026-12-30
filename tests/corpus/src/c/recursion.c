/* Direct, mutual and deep recursion. */
#include "corpus.h"

NOINLINE static long fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

NOINLINE static int ackermann(int m, int n) {
  if (m == 0) return n + 1;
  if (n == 0) return ackermann(m - 1, 1);
  return ackermann(m - 1, ackermann(m, n - 1));
}

NOINLINE static int is_odd(unsigned n);
NOINLINE static int is_even(unsigned n) { return n == 0 ? 1 : is_odd(n - 1); }
NOINLINE static int is_odd(unsigned n) { return n == 0 ? 0 : is_even(n - 1); }

NOINLINE static int depth(const int *tree, int idx, int size) {
  if (idx >= size || tree[idx] == 0) return 0;
  int l = depth(tree, 2 * idx + 1, size);
  int r = depth(tree, 2 * idx + 2, size);
  return 1 + (l > r ? l : r);
}

int corpus_main(int n) {
  static const int tree[15] = {1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0};
  SINK(fib(n % 20));
  SINK(ackermann(2, n % 4));
  SINK(is_even((unsigned)n));
  return depth(tree, 0, 15);
}
