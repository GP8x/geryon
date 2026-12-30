#define ONE 1
#define TWO (ONE + ONE)
#define EMPTY
#define STR "text"
#define NEG -5
#define HEXV 0x10UL
#define FLT 1.5f
#define CAST ((unsigned short)7)
#define SHIFTED (1 << 4)
#define EXPR (TWO * 3 + ONE)
#define ADD(a, b) ((a) + (b))
#define CAT(a, b) a ## b
#define STRINGIFY(x) #x
#define VA(fmt, ...) printf(fmt, __VA_ARGS__)
#define VAOPT(fmt, ...) f(fmt __VA_OPT__(,) __VA_ARGS__)
#define SELF SELF
#define LOOP_A LOOP_B
#define LOOP_B LOOP_A
#define NESTED ADD(ONE, TWO)
int a = ADD(ONE, 2);
int CAT(var, 1) = 3;
const char *n = STRINGIFY(hello);
void g(void) { VA("%d", 1); VAOPT("x"); VAOPT("y", 2); }
int self = SELF;
int loop = LOOP_A;
int nested = NESTED;
#undef ONE
int after = ONE;
#define ONE 11
int again = ONE;
#define ONE 12
int redefined = ONE;
