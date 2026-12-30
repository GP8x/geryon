/* Loops the compiler vectorises, and GCC vector extensions (emulated where there is no SIMD). */
#include "corpus.h"

typedef int v4i __attribute__((vector_size(16)));
typedef float v4f __attribute__((vector_size(16)));

static float a[256], b[256], c[256];

NOINLINE static void saxpy(float k, int n) {
  for (int i = 0; i < n; ++i) c[i] = k * a[i] + b[i];
}

NOINLINE static v4i vadd(v4i x, v4i y) { return x + y * 2; }
NOINLINE static v4f vscale(v4f x, float k) { return x * k; }

NOINLINE static int dot(const int *x, const int *y, int n) {
  int s = 0;
  for (int i = 0; i < n; ++i) s += x[i] * y[i];
  return s;
}

int corpus_main(int n) {
  static int xs[64], ys[64];
  for (int i = 0; i < 64; ++i) {
    xs[i] = i + n;
    ys[i] = 64 - i;
    a[i] = (float)i;
    b[i] = (float)n;
  }
  saxpy(1.5f, 256);
  v4i r = vadd((v4i){n, 1, 2, 3}, (v4i){4, 5, 6, n});
  v4f f = vscale((v4f){1, 2, 3, 4}, (float)n);
  SINK(r[0] + r[3] + (int)f[2] + (int)c[10]);
  return dot(xs, ys, 64);
}
