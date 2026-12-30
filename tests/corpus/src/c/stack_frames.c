/* Large frames, alloca, many parameters (registers then stack) and address-taken locals. */
#include "corpus.h"

NOINLINE static long many_args(long a, long b, long c, long d, long e, long f, long g, long h,
                               long i, long j, double x, double y) {
  return a + b * c - d + e * f - g + h * i - j + (long)(x * y);
}

NOINLINE static int big_frame(int n) {
  int buf[512];
  for (int i = 0; i < 512; ++i) buf[i] = i ^ n;
  int s = 0;
  for (int i = 0; i < 512; i += 7) s += buf[i];
  return s;
}

NOINLINE static int dynamic(int n) {
  int count = (n & 63) + 1;
  int *tmp = __builtin_alloca(sizeof(int) * (size_t)count);
  for (int i = 0; i < count; ++i) tmp[i] = i * n;
  return tmp[count - 1];
}

NOINLINE static void out_params(int n, int *q, int *r) {
  *q = n / 7;
  *r = n % 7;
}

int corpus_main(int n) {
  int q, r;
  out_params(n, &q, &r);
  SINK(many_args(n, 2, 3, 4, 5, 6, 7, 8, 9, 10, 1.5, 2.5));
  SINK(dynamic(n));
  return big_frame(n) + q + r;
}
