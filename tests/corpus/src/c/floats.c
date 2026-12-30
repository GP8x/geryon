/* Single, double and long double arithmetic, conversions and comparisons. Soft-float
 * targets turn these into helper calls, which is part of what makes them interesting. */
#include "corpus.h"
#if CORPUS_HOSTED
#include <math.h>
#endif

NOINLINE static double poly(double x) { return ((3.5 * x - 2.25) * x + 1.0) * x - 0.5; }
NOINLINE static float lerp(float a, float b, float t) { return a + (b - a) * t; }
NOINLINE static long double precise(long double x) { return x * x / 3.0L; }

NOINLINE static int classify(double x) {
  if (x != x) return 0;  /* NaN */
  if (x > 1e300 || x < -1e300) return 1;
  return x < 0 ? 2 : 3;
}

NOINLINE static long round_trip(double x) { return (long)(float)x + (long)(x * 1000.0); }

int corpus_main(int n) {
  double x = n / 7.0;
#if CORPUS_HOSTED
  x = sqrt(x) + sin(x) * cos(x);
#endif
  SINK(round_trip(poly(x)));
  SINK((long)lerp(1.0f, (float)n, 0.25f));
  SINK((long)precise((long double)n));
  return classify(x - 3.0);
}
