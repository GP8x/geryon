/* A dylib that needs plib.c's, for libraries loaded from a dyld shared cache: a call
   through a stub, a bound data pointer and a rebased one, and a local the cache moves out. */
int lib_compute(int);
extern int lib_counter;

static int q_local(int x) { return x ^ 0x5a; }
int *q_counter = &lib_counter;
int (*q_hook)(int) = q_local;

int q_twice(int x) { return lib_compute(x) + q_hook(x + *q_counter); }
