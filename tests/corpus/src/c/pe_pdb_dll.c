/* A DLL with a PDB: exported functions and data, a static helper, a function pointer table
 * and a callback type, freestanding and linked by lld-link /dll. */
typedef int (*combine_fn)(int, int);

struct counter {
  int count;
  short step;
  const char *label;
};

enum mode { MODE_ADD, MODE_MUL, MODE_MAX };

static int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
static int max(int a, int b) { return a > b ? a : b; }

static const combine_fn table[MODE_MAX + 1] = {add, mul, max};

__declspec(dllexport) struct counter dll_counter = {0, 2, "dll"};
__declspec(dllexport) volatile int dll_mode = MODE_ADD;

__declspec(noinline) static int clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }

__declspec(dllexport) int dll_combine(int a, int b) { return table[clamp(dll_mode, MODE_ADD, MODE_MAX)](a, b); }

__declspec(dllexport) int dll_tick(struct counter *c) {
  c->count += c->step;
  return c->count;
}

__declspec(dllexport) combine_fn dll_pick(enum mode m) { return table[clamp((int)m, MODE_ADD, MODE_MAX)]; }

/* The entry point a DLL's loader calls (DllMain's shape), with nothing to set up. */
int __stdcall dll_entry(void *instance, unsigned reason, void *reserved) {
  (void)instance;
  (void)reserved;
  if (reason == 1) dll_counter.count = dll_combine(1, 2);
  return 1;
}
