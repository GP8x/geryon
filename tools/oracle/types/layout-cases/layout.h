/* The standards mode's layout cases: structures and unions every target compiler lays out,
 * compared with what the parser makes by tools/oracle/types/layout-check.py. Valid C17 for GCC,
 * clang and MSVC (through clang); the MSVC spellings are used where _MSC_VER says so. */

#if defined(_MSC_VER)
#define ALIGNED(n) __declspec(align(n))
#define PACKED_STRUCT(name) __pragma(pack(push, 1)) struct name
#define END_PACKED __pragma(pack(pop))
#else
#define ALIGNED(n) __attribute__((aligned(n)))
#define PACKED_STRUCT(name) struct __attribute__((packed)) name
#define END_PACKED
#endif

/* Plain layouts: padding before and after members, arrays, nesting. */
struct plain_padding { char c; int i; char d; double x; short s; };
struct plain_tail { double d; char c; };
struct plain_arrays { char a[3]; int b[2]; short c[2][3]; struct plain_tail t[2]; };
struct plain_nested { char c; struct plain_padding p; char d; };
struct plain_pointers { char c; void *p; char d; int (*fn)(int); };
union plain_union { char c; int i; double d; char a[13]; };
struct plain_empty_array { int n; int zero[0]; };
struct plain_flexible { short n; char c; int data[]; };
struct plain_long_double { char c; long double ld; char d; };
#if defined(__SIZEOF_INT128__)
struct plain_int128 { char c; __int128 i; unsigned __int128 u; };
#endif
struct plain_long_long { char c; long long ll; unsigned long long ull; };
struct plain_wide { char c; long l; unsigned long ul; char d; };
enum small_enum { SMALL_A, SMALL_B };
enum big_enum { BIG_A = 0x7fffffff, BIG_B = -1 };
struct plain_enums { char c; enum small_enum s; char d; enum big_enum b; };
struct plain_bool { _Bool a; char c; _Bool b; };

/* Anonymous members (C11) and anonymous types used once. */
struct anon_members {
  int head;
  union { int as_int; float as_float; };
  struct { short lo; short hi; };
  char tail;
};
struct anon_named_inner { struct { char a; double b; } inner; union { char c[3]; short s; } u; int n; };
struct anon_nested { struct { struct { char a; int b; }; char c; }; long long d; };

/* #pragma pack: push and pop, named entries, a value that changes in between. */
#pragma pack(push, 1)
struct pack1 { char c; int i; double d; short s; };
#pragma pack(push, 2)
struct pack2 { char c; int i; double d; };
#pragma pack(pop)
struct pack1_again { char c; long long l; };
#pragma pack(pop)
#pragma pack(4)
struct pack4 { char c; double d; long long l; short s; };
struct pack4_nested { char c; struct plain_tail t; };
#pragma pack()
struct pack_default { char c; double d; };
#pragma pack(push, 8)
struct pack8 { char c; long double ld; };
#pragma pack(pop)
#pragma pack(push, 1)
union pack1_union { char c; int i; double d; };
#pragma pack(pop)

/* Alignment on structures, members and typedefs. */
struct ALIGNED(16) aligned_struct { char c; };
struct aligned_member { char c; ALIGNED(8) int i; char d; };
struct aligned_member_big { char c; ALIGNED(32) char d; };
typedef struct ALIGNED(8) { char c; short s; } aligned_typedef_struct;
struct holds_aligned { char c; struct aligned_struct a; char d; };
struct holds_aligned_typedef { char c; aligned_typedef_struct t; };
union ALIGNED(16) aligned_union { char c; int i; };
struct alignas_member { char c; _Alignas(16) char d; short e; };

/* Packed structures and members. */
PACKED_STRUCT(packed_struct) { char c; int i; double d; };
END_PACKED
struct holds_packed { char c; struct packed_struct p; char d; };
#if !defined(_MSC_VER)
struct packed_member { char c; int i __attribute__((packed)); char d; };
struct packed_aligned { char c; int i; } __attribute__((packed, aligned(4)));
#endif

/* Bit-fields: one unit and across units, mixed sizes, signed and unsigned. */
struct bits_one_unit { unsigned a : 3; unsigned b : 5; unsigned c : 8; };
struct bits_across { unsigned a : 30; unsigned b : 4; unsigned c : 31; };
struct bits_mixed_sizes { char a : 3; short b : 9; int c : 17; long long d : 40; char e : 2; };
struct bits_signed { int a : 1; signed char b : 7; short c : 15; };
struct bits_bool_enum { _Bool a : 1; enum small_enum e : 2; unsigned b : 5; };
struct bits_then_field { unsigned a : 4; char c; unsigned b : 4; short s; };
struct bits_field_then { char c; unsigned a : 4; unsigned b : 12; double d; unsigned e : 3; };
struct bits_long_long { unsigned long long a : 1; unsigned long long b : 63; unsigned long long c : 2; };
struct bits_char_run { unsigned char a : 3; unsigned char b : 3; unsigned char c : 3; unsigned char d : 7; };
struct bits_type_change { char a : 2; int b : 2; char c : 2; short d : 2; };

/* Zero-width bit-fields: after bit-fields, after a plain member, at the start, between types. */
struct zero_after_bits { unsigned a : 3; unsigned : 0; unsigned b : 3; };
struct zero_after_field { char a; int : 0; char b; };
struct zero_first { int : 0; char a; };
struct zero_between_types { char a : 3; long long : 0; char b : 3; };
struct zero_short { char a : 3; short : 0; char b : 3; };
struct zero_last { char a; unsigned b : 4; unsigned : 0; };

/* Bit-fields in unions, and in packed and aligned surroundings. */
union bits_union { unsigned a : 3; unsigned long long b : 40; char c; };
union bits_union_zero { char c; unsigned : 0; unsigned a : 5; };
#pragma pack(push, 1)
struct bits_packed { char c; unsigned a : 3; unsigned b : 30; short s : 9; };
#pragma pack(pop)
#pragma pack(push, 2)
struct bits_pack2 { char c; unsigned a : 20; long long b : 33; };
#pragma pack(pop)
struct bits_aligned_member { char c; ALIGNED(8) unsigned a : 3; };

/* Typedefs of what's laid out. */
typedef struct plain_padding plain_padding_t;
typedef union plain_union plain_union_t;
typedef struct { int x; int y; } point_t;
typedef struct { point_t origin; point_t size; } rect_t;
struct uses_typedefs { plain_padding_t p; plain_union_t u; rect_t r; point_t pts[3]; };
