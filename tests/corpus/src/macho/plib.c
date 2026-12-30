/* A dylib for the dyld info tables: rebases, binds with and without addends, a weak import,
   lazy binds through stubs and a weak definition. No headers: the stub libSystem is enough. */
typedef unsigned long size_t;
int printf(const char *, ...);
void *malloc(size_t);
size_t strlen(const char *);
extern char **environ;
extern void maybe_missing(void) __attribute__((weak_import));

int lib_counter = 3;
const char *lib_names[] = {"alpha", "beta", "gamma"};
static int helper(int x) { return x * 3 + lib_counter; }
int (*lib_ops[])(int) = {helper, 0};
char ***lib_env = &environ;
char *lib_env_past = (char *)&environ + 8;
void *(*lib_alloc_fn)(size_t) = malloc;

__attribute__((weak)) int lib_weak(int x) { return x + 1; }

int lib_compute(int x) {
  if (maybe_missing) maybe_missing();
  printf("%d\n", helper(x));
  return lib_weak(x) + lib_ops[0](x);
}

char *lib_dup(const char *s) {
  size_t n = strlen(s);
  char *p = lib_alloc_fn(n + 1);
  for (size_t i = 0; i <= n; i++) p[i] = s[i];
  return p;
}
