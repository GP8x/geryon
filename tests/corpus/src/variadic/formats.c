/* printf and scanf calls whose format strings ask for every kind of argument, for the
 * Variadic Function Signature Override analyzer: conversions, lengths, widths and precisions,
 * positional arguments, scanf's pointers and suppressed fields, wide formats, a format that is the
 * tail of another string, formats too short to be found as strings, and formats its parser can't
 * read. Never run: what the calls would do doesn't matter, only the formats at the call sites.
 * The calls must reach printf and scanf by those names, which Apply Data Archives has signatures
 * for: not glibc's fortified __printf_chk nor its C99 __isoc99_scanf. */
#undef _FORTIFY_SOURCE
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <wchar.h>

#include "corpus.h"

static char text[256];
static wchar_t wide[64];

NOINLINE static int outputs(int n) {
  long l = n;
  long long ll = n;
  short h = (short)n;
  signed char hh = (signed char)n;
  double d = n / 3.0;
  long double ld = d;
  size_t z = (size_t)n;
  ptrdiff_t t = n;
  intmax_t j = n;
  int count = 0;
  printf("ints: %d %i %u %o %x %X %c\n", n, n, n, n, n, n, n);
  printf("floats: %f %e %E %g %G %a %A %Lf\n", d, d, d, d, d, d, d, ld);
  printf("lengths: %hd %hhu %ld %lu %lld %llu %qd %jd %ju %zu %zd %td %tu\n", h, hh, l, l, ll, ll, ll, j, j, z, z, t, t);
  printf("odd lengths: %lf %ls %lc %lp\n", d, L"wide", (wint_t)n, (void *)&n);
  printf("widths: %5d %-8s %+05.2f %#o %.*s %*.*d\n", n, "left", d, n, 3, "precision", 6, 2, n);
  printf("pointers: %p %s%n\n", (void *)&n, "counted", &count);
  printf("counts: %hn %hhn %ln %lln %jn %zn %tn\n", &h, &hh, &l, &ll, &j, &z, &t);
  printf("wide chars: %S %C\n", L"upper", (wint_t)n);
  printf("positional: %2$s %1$d\n", n, "second");
  printf("positional width: %1$*2$d|\n", n, 8);
  printf("positional precision: %1$.*2$f|\n", d, 3);
  printf("gap: %3$s %1$d\n", n, 0, "third");
  printf("leading zero: %01$d\n", n);
  printf("positional hh: %1$hhd\n", n);
  printf("unrecognized: %F\n", d);
  printf("errno: %m %d\n", n);
  printf("percent: 100%% of %d\n", n);
  printf("tail value=%d\n", n);
  printf("value=%d\n", n + 1);
  printf("%d\n", n);
  printf("%s=%d", "x", n);
  fprintf(stderr, "stream: %s=%d\n", "n", n);
  sprintf(text, "sprintf: %08.3f\n", d);
  snprintf(text, sizeof text, "snprintf: %s %c\n", "x", 'y');
  return count + (int)l + (int)h + hh + (int)ll + (int)j + (int)z + (int)t;
}

NOINLINE static int inputs(int n) {
  long l = 0;
  double d = 0;
  size_t z = 0;
  signed char hh = 0;
  void *p = NULL;
  int count = 0;
  int r = scanf("scan: %d %s", &n, text);
  r += sscanf(text, "skip: %*d %ld %5s %p", &l, text, &p);
  r += sscanf(text, "more: %lf %zu %hhd %n", &d, &z, &hh, &count);
  r += sscanf(text, "set: %[a-z] %d", text, &n);
  r += sscanf(text, "flag: %-d", &n);
  r += sscanf(text, "positional: %2$d %1$s", text, &n);
  r += sscanf(text, "both: %**d", &n);
  r += fscanf(stdin, "chars: %c%c", text, text + 1);
  r += sscanf(text, "%d%d", &n, &count);
  return r + n + (int)l + (int)d + (int)z + hh + count + (p != NULL);
}

NOINLINE static int wides(int n) {
  int r = wprintf(L"wide: %ls %d\n", L"text", n);
  r += swprintf(wide, 64, L"swprintf: %S %c\n", L"x", 'y');
  r += swscanf(wide, L"wscan: %d %ls", &n, wide);
  return r;
}

int corpus_main(int n) {
  SINK(outputs(n));
  SINK(inputs(n));
  return wides(n);
}
