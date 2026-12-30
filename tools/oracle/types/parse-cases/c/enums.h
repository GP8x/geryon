/* Enumerations: values, expressions, sizes, packing and underlying types. */
enum color { RED, GREEN = 5, BLUE };
typedef enum { A1 = -1, A2 } signed_e;
enum flags { F1 = 1 << 0, F2 = 1 << 1, F3 = F1 | F2, FNEG = -5, FCH = 'A', FSIZE = sizeof(long), FHEX = 0x7fffffff };
enum big_e { BIG = 0x100000000, BIGGER = 0xffffffffffffffff };
enum __attribute__((packed)) small_e { S1, S2 };
enum small2 { T1, T2 } __attribute__((packed));
enum typed_e : unsigned char { U1, U2 };
enum typed_s : short { V1 = -3 };
enum dup { D1 = 1, D2 = 1, D1b = 2 };
enum fwd_e;
enum fwd_e { E1 };
enum color another;
typedef enum color color_t;
enum { ANON1 = 7 };
enum trailing { TR1, TR2, };
