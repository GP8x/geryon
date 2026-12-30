#define A 4
#define B 2
#define Z 0
#if A + B == 6
int add_ok;
#endif
#if A - B == 2
int sub_ok;
#endif
#if A * B == 8
int mul_ok;
#endif
#if A / B == 2
int div_true;
#else
int div_false;
#endif
#if A % 3 == 1
int mod_true;
#else
int mod_false;
#endif
#if (A ^ B) == 6
int xor_true;
#else
int xor_false;
#endif
#if (A & B) == 0 && (A | B) == 6
int bits_ok;
#endif
#if (1 << 3) == 8 && (16 >> 2) == 4
int shift_ok;
#endif
#if A > B && B < A && A >= 4 && B <= 2 && A != B
int rel_ok;
#endif
#if Z ? 0 : 1
int cond_ok;
#endif
#if !Z
int not_ok;
#endif
#if defined(A) && defined B && !defined(NOT_DEFINED)
int defined_ok;
#endif
#ifdef A
int ifdef_ok;
#elif defined(B)
int elif_wrong;
#else
int else_wrong;
#endif
#ifndef NOT_DEFINED
int ifndef_ok;
#endif
#if Z
int z_wrong;
#elif B == 2
int elif_ok;
#endif
#if UNDEFINED_NAME == 0
int undefined_is_zero;
#endif
#if 0x10 == 16 && 10L == 10 && 'a' == 97
int literal_ok;
#endif
#if -1 < 0
int negative_ok;
#endif
#if 1.5 > 1
int float_ok;
#endif
#if 1
#  if 0
int nested_wrong;
#  else
int nested_ok;
#  endif
#endif
#if 0
#error not reached
#warning not reached either
#endif
#warning a warning
#if __has_include(<stdio.h>)
int has_include_true;
#else
int has_include_false;
#endif
