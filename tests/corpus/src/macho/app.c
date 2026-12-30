/* An executable against lib.c's dylib: stubs for its functions and printf, binds for its data. */
int printf(const char *, ...);
void exit(int);
int lib_compute(int);
char *lib_dup(const char *);
extern int lib_counter;
extern const char *lib_names[];

int (*app_fn)(int) = lib_compute;
int *app_counter = &lib_counter;

int main(int argc, char **argv) {
  char *d = lib_dup(argv[0]);
  printf("%s %d %s\n", d, lib_compute(argc) + *app_counter, lib_names[1]);
  if (argc > 3) exit(2);
  return app_fn(argc);
}
