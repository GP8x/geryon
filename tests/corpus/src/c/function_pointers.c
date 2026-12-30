/* Callbacks, dispatch tables, function pointers in structs, and qsort comparators. */
#include "corpus.h"

typedef int (*binop)(int, int);

NOINLINE static int add(int a, int b) { return a + b; }
NOINLINE static int sub(int a, int b) { return a - b; }
NOINLINE static int mul(int a, int b) { return a * b; }
NOINLINE static int divide(int a, int b) { return b ? a / b : 0; }

static const binop ops[] = {add, sub, mul, divide};

struct handler { const char *name; int (*fn)(int); };

NOINLINE static int twice(int x) { return 2 * x; }
NOINLINE static int square(int x) { return x * x; }
static const struct handler handlers[] = {{"twice", twice}, {"square", square}};

NOINLINE static int apply(binop f, int a, int b) { return f(a, b); }
NOINLINE static int fold(const int *v, int n, binop f) {
  int acc = v[0];
  for (int i = 1; i < n; ++i) acc = f(acc, v[i]);
  return acc;
}

#if CORPUS_HOSTED
static int compare_ints(const void *a, const void *b) {
  return (*(const int *)a > *(const int *)b) - (*(const int *)a < *(const int *)b);
}
#endif

int corpus_main(int n) {
  int values[6] = {n, 4, 8, 15, 16, 23};
#if CORPUS_HOSTED
  qsort(values, 6, sizeof values[0], compare_ints);
#endif
  SINK(apply(ops[n & 3], n, 3));
  SINK(handlers[n & 1].fn(n));
  return fold(values, 6, ops[(n >> 2) & 3]);
}
