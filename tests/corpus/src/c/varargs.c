/* Variadic functions: va_list handling differs per ABI and is hard to decompile. */
#include <stdarg.h>

#include "corpus.h"

NOINLINE static long sum_ints(int count, ...) {
  va_list ap;
  va_start(ap, count);
  long total = 0;
  for (int i = 0; i < count; ++i) total += va_arg(ap, int);
  va_end(ap);
  return total;
}

NOINLINE static double mix(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  double acc = 0;
  for (; *fmt; ++fmt) {
    switch (*fmt) {
      case 'i': acc += va_arg(ap, int); break;
      case 'l': acc += (double)va_arg(ap, long); break;
      case 'd': acc += va_arg(ap, double); break;
      case 'p': acc += (double)(__SIZE_TYPE__)va_arg(ap, void *); break;
    }
  }
  va_end(ap);
  return acc;
}

NOINLINE static long forward(int count, va_list ap) {
  long t = 0;
  while (count-- > 0) t ^= va_arg(ap, long);
  return t;
}

NOINLINE static long wrapper(int count, ...) {
  va_list ap;
  va_start(ap, count);
  long r = forward(count, ap);
  va_end(ap);
  return r;
}

int corpus_main(int n) {
  SINK(sum_ints(5, n, 2, 3, 4, 5));
  SINK((long)mix("ildp", n, 10L, 2.5, (void *)0));
  return (int)wrapper(3, (long)n, 7L, 9L);
}
