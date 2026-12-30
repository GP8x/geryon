/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __FOUNDATION_NSZONE_H__
#define __FOUNDATION_NSZONE_H__
#import <Foundation/NSObjCRuntime.h>
typedef struct _NSZone NSZone;
FOUNDATION_EXPORT NSZone *NSDefaultMallocZone(void);
FOUNDATION_EXPORT NSZone *NSCreateZone(NSUInteger startSize, NSUInteger granularity, BOOL canFree);
FOUNDATION_EXPORT void *NSZoneMalloc(NSZone *zone, NSUInteger size);
FOUNDATION_EXPORT void NSZoneFree(NSZone *zone, void *ptr);
enum { NSScannedOption = (1UL << 0), NSCollectorDisabledOption = (1UL << 1) };
FOUNDATION_EXPORT NSUInteger NSPageSize(void);
#endif
