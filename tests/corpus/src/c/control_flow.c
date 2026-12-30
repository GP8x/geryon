/* Branches, loops of every shape, break/continue, goto and early returns. */
#include "corpus.h"

NOINLINE static int classify(int x) {
  if (x < 0) return -1;
  else if (x == 0) return 0;
  else if (x < 10) return 1;
  else if (x < 100) return 2;
  return 3;
}

NOINLINE static int loops(int n) {
  int acc = 0;
  for (int i = 0; i < n; ++i) {
    if (i % 3 == 0) continue;
    if (acc > 1000) break;
    acc += i * classify(i - 5);
  }
  int j = n;
  while (j > 0) acc ^= j--;
  do { acc += 7; } while (acc % 5 != 0);
  return acc;
}

NOINLINE static int nested(int n) {
  int count = 0;
  for (int a = 0; a < n; ++a)
    for (int b = 0; b < a; ++b) {
      if ((a ^ b) == 5) goto done;
      count += a * b;
    }
done:
  return count;
}

NOINLINE static int ternaries(int a, int b) {
  return a > b ? (a - b) : (a == b ? 0 : (b - a) * 2);
}

int corpus_main(int n) {
  SINK(loops(n));
  SINK(nested(n + 3));
  SINK(ternaries(n, CORPUS_INPUT));
  return classify(n);
}
