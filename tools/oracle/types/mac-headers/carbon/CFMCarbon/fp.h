/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __FP_H__
#define __FP_H__
#include "ConditionalMacros.h"
typedef double double_t;
typedef float float_t;
#define SIGDIGLEN 36
#define DECSTROUTLEN 80
struct decimal {
  char sgn;
  char unused;
  short exp;
  struct {
    unsigned char length;
    unsigned char text[SIGDIGLEN];
    unsigned char unused;
  } sig;
};
typedef struct decimal decimal;
struct decform { char style; char unused; short digits; };
typedef struct decform decform;
enum { FLOATDECIMAL = 0, FIXEDDECIMAL = 1 };
EXTERN_API_C(double_t) copysign(double_t x, double_t y);
EXTERN_API_C(double_t) dec2num(const decimal *x);
EXTERN_API_C(void) num2dec(const decform *f, double_t x, decimal *d);
EXTERN_API_C(long) rinttol(double_t x);
EXTERN_API_C(double_t) scalb(double_t x, long n);
#endif
