/* Composites: nesting, forward declarations, anonymous members, bit-fields, packing. */
struct base { int a; };
struct derived { struct base b; int c; };
struct fwd;
typedef struct fwd FWD;
struct fwd { FWD *self; struct fwd *next; };
struct fwd2 *use_before_define;
struct fwd2 { int v; };
union { int x; } anon_union_var;
typedef struct { int x; struct { int y; } inner; union { char c; short s; }; } nested_t;
typedef struct { char a; } *PANON, ANON;
typedef union { long l; double d; } UNION_T;
struct bits { unsigned a : 1; unsigned : 0; unsigned b : 7; int c : 3; char d : 2; long long e : 40; };
struct zero_width { char a; int : 0; char b; };
struct flex { int n; char data[]; };
struct arrays { int a[4]; char b[2][3]; struct base c[2]; };
#pragma pack(push, 2)
struct p2 { char c; int i; double d; };
#pragma pack(push, id1, 1)
struct p1 { char c; int i; };
#pragma pack(pop, id1)
struct p2b { char c; long long l; };
#pragma pack(pop)
#pragma pack(4)
struct p4 { char c; double d; };
#pragma pack()
struct pdefault { char c; double d; };
struct __attribute__((packed)) attr_packed { char a; int b; };
struct attr_aligned { char a; } __attribute__((aligned(16)));
struct redefined { int a; };
struct redefined { int a; };
struct empty_s { };
union empty_u { };
struct self_ref { struct self_ref *l, *r; int v; };
struct uses_typedef_ptr { PANON p; ANON a; nested_t n; };
struct base2 { int z; };
struct child : base2 { int y; };
