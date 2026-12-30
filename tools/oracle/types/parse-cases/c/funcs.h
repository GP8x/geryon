/* Functions: prototypes, pointers, conventions, qualifiers and bodies. */
int add(int a, int b);
int vfn(int n, ...);
void noargs(void);
void unspecified();
int __cdecl cfn(void);
int __stdcall sfn(int);
int __fastcall ffn(int, int);
int __vectorcall vfn2(double);
__declspec(dllimport) int __stdcall imp_fn(int);
__declspec(noreturn) void die0(void);
void __attribute__((noreturn)) die(const char *);
_Noreturn void die2(void);
__attribute__((__noreturn__)) void die3(void);
typedef int (__stdcall *STDPROC)(void *);
typedef void (*callback)(void *ctx, const char *msg, ...);
struct withcb { callback cb; int (*fn)(long); STDPROC p; };
int (*fparr[4])(int);
char *(*fret(int))(double);
typedef int func_t(int);
func_t declared_by_typedef;
int knr(a, b) int a; int b; { return a + b; }
static inline int body(int x) { int y = x * 2; if (y > 3) { return y; } else return 0; }
void loops(void) { int i; for (i = 0; i < 10; i++) { continue; } while (0) break; do { } while (0); }
int arrparam(int a[], int b[4], char *argv[]);
void fnptr_param(void (*cb)(int), int (*)(void));
int __pascal pfn(int);
