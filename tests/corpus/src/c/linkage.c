/* Static and weak functions, aliases, constructors and destructors, and section placement. */
#include "corpus.h"

static int ctor_ran;

__attribute__((constructor)) static void init_hook(void) { ctor_ran = 1; }
__attribute__((destructor)) static void fini_hook(void) { SINK(ctor_ran); }

__attribute__((weak)) int weak_hook(int x) { return x + 100; }

NOINLINE static int internal_helper(int x) { return x * 5; }

#if !defined(_WIN32)
int real_impl(int x) { return internal_helper(x) - 1; }
int alias_impl(int x) __attribute__((alias("real_impl")));
#else
int alias_impl(int x) { return internal_helper(x) - 1; }
#endif

__attribute__((section(".text.geryon_custom"))) NOINLINE int in_custom_section(int x) { return x ^ 0x5a; }

int corpus_main(int n) {
  SINK(weak_hook(n));
  SINK(in_custom_section(n));
  return alias_impl(n) + ctor_ran;
}
