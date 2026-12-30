/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __COREFOUNDATION_CFBASE_H__
#define __COREFOUNDATION_CFBASE_H__
#include <TargetConditionals.h>
#include <stddef.h>
#if !defined(__MACTYPES__)
typedef unsigned char Boolean;
typedef unsigned char UInt8;
typedef signed char SInt8;
typedef unsigned short UInt16;
typedef signed short SInt16;
typedef unsigned long UInt32;
typedef signed long SInt32;
typedef unsigned long long UInt64;
typedef signed long long SInt64;
typedef float Float32;
typedef double Float64;
typedef unsigned short UniChar;
typedef unsigned long UTF32Char;
typedef UInt32 OptionBits;
typedef SInt32 OSStatus;
typedef UInt32 FourCharCode;
typedef FourCharCode OSType;
#endif
#define CF_EXPORT extern
#define CF_INLINE static __inline__
#define CF_EXTERN_C_BEGIN
#define CF_EXTERN_C_END
typedef unsigned long CFTypeID;
typedef unsigned long CFOptionFlags;
typedef unsigned long CFHashCode;
typedef signed long CFIndex;
typedef const void *CFTypeRef;
typedef const struct __CFString *CFStringRef;
typedef struct __CFString *CFMutableStringRef;
typedef CFTypeRef CFPropertyListRef;
typedef const struct __CFAllocator *CFAllocatorRef;
typedef const struct __CFNull *CFNullRef;
typedef const struct __CFBoolean *CFBooleanRef;
typedef enum { kCFCompareLessThan = -1, kCFCompareEqualTo = 0, kCFCompareGreaterThan = 1 } CFComparisonResult;
typedef CFComparisonResult (*CFComparatorFunction)(const void *val1, const void *val2, void *context);
enum { kCFNotFound = -1 };
typedef struct { CFIndex location; CFIndex length; } CFRange;
CF_INLINE CFRange __CFRangeMake(CFIndex loc, CFIndex len) { CFRange range; range.location = loc; range.length = len; return range; }
#define CFRangeMake(LOC, LEN) __CFRangeMake((CFIndex)(LOC), (CFIndex)(LEN))
CF_EXPORT const CFAllocatorRef kCFAllocatorDefault;
CF_EXPORT const CFAllocatorRef kCFAllocatorSystemDefault;
CF_EXPORT const CFBooleanRef kCFBooleanTrue;
CF_EXPORT CFTypeRef CFRetain(CFTypeRef cf);
CF_EXPORT void CFRelease(CFTypeRef cf);
CF_EXPORT CFTypeID CFGetTypeID(CFTypeRef cf);
CF_EXPORT CFStringRef CFCopyDescription(CFTypeRef cf);
#endif
