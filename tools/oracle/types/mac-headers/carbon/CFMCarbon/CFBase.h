/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __CFBASE_H__
#define __CFBASE_H__
#include <TargetConditionals.h>
#include "MacTypes.h"
#define CF_EXPORT extern
#define CF_INLINE static __inline__
typedef unsigned long CFTypeID;
typedef unsigned long CFOptionFlags;
typedef unsigned long CFHashCode;
typedef signed long CFIndex;
typedef const void *CFTypeRef;
typedef const struct __CFString *CFStringRef;
typedef struct __CFString *CFMutableStringRef;
typedef CFTypeRef CFPropertyListRef;
enum { kCFCompareLessThan = -1, kCFCompareEqualTo = 0, kCFCompareGreaterThan = 1 };
typedef CFIndex CFComparisonResult;
typedef CFComparisonResult (*CFComparatorFunction)(const void *val1, const void *val2, void *context);
enum { kCFNotFound = -1 };
typedef struct { CFIndex location; CFIndex length; } CFRange;
CF_INLINE CFRange CFRangeMake(CFIndex loc, CFIndex len) { CFRange range; range.location = loc; range.length = len; return range; }
typedef const struct __CFAllocator *CFAllocatorRef;
typedef const void *(*CFAllocatorRetainCallBack)(const void *info);
typedef void (*CFAllocatorReleaseCallBack)(const void *info);
typedef void *(*CFAllocatorAllocateCallBack)(CFIndex allocSize, CFOptionFlags hint, void *info);
typedef struct {
  CFIndex version; void *info; CFAllocatorRetainCallBack retain; CFAllocatorReleaseCallBack release;
  void *copyDescription; CFAllocatorAllocateCallBack allocate; void *reallocate; void *deallocate; void *preferredSize;
} CFAllocatorContext;
CF_EXPORT const CFAllocatorRef kCFAllocatorDefault;
CF_EXPORT CFTypeRef CFRetain(CFTypeRef cf);
CF_EXPORT void CFRelease(CFTypeRef cf);
CF_EXPORT CFIndex CFGetRetainCount(CFTypeRef cf);
CF_EXPORT Boolean CFEqual(CFTypeRef cf1, CFTypeRef cf2);
CF_EXPORT CFTypeID CFGetTypeID(CFTypeRef cf);
#endif
