/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __FOUNDATION_NSOBJCRUNTIME_H__
#define __FOUNDATION_NSOBJCRUNTIME_H__
#include <objc/objc.h>
#include <stdarg.h>
#define FOUNDATION_EXPORT extern
#define FOUNDATION_STATIC_INLINE static __inline__
#define NS_INLINE static __inline__
#define NS_REQUIRES_NIL_TERMINATION
#if __LP64__ || NS_BUILD_32_LIKE_64
typedef long NSInteger;
typedef unsigned long NSUInteger;
#else
typedef int NSInteger;
typedef unsigned int NSUInteger;
#endif
#define NSIntegerMax LONG_MAX
#define NSUIntegerMax ULONG_MAX
enum _NSComparisonResult { NSOrderedAscending = -1, NSOrderedSame, NSOrderedDescending };
typedef NSInteger NSComparisonResult;
enum { NSNotFound = 0x7fffffff };
FOUNDATION_EXPORT double NSFoundationVersionNumber;
FOUNDATION_EXPORT void NSLog(id format, ...);
FOUNDATION_EXPORT void NSLogv(id format, va_list args);
FOUNDATION_EXPORT const char *NSGetSizeAndAlignment(const char *typePtr, NSUInteger *sizep, NSUInteger *alignp);
#endif
