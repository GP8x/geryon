/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __MATH64_H__
#define __MATH64_H__
#include "MacTypes.h"
EXTERN_API_C(SInt64) S64Max(void);
EXTERN_API_C(SInt64) S64Add(SInt64 left, SInt64 right);
EXTERN_API_C(SInt64) S64Divide(SInt64 dividend, SInt64 divisor, SInt64 *remainder);
EXTERN_API_C(UInt64) U64Multiply(UInt64 left, UInt64 right);
EXTERN_API_C(Boolean) S64Compare(SInt64 left, SInt64 right);
EXTERN_API_C(wide) SInt64ToWide(SInt64 value);
#endif
