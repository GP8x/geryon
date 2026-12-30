/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __FOUNDATION_NSDICTIONARY_H__
#define __FOUNDATION_NSDICTIONARY_H__
#import <Foundation/NSObject.h>
#import <Foundation/NSEnumerator.h>
@class NSArray, NSString;
@interface NSDictionary : NSObject <NSCopying, NSFastEnumeration>
- (NSUInteger)count;
- (id)objectForKey:(id)aKey;
- (NSEnumerator *)keyEnumerator;
@end
@interface NSMutableDictionary : NSDictionary
- (void)removeObjectForKey:(id)aKey;
- (void)setObject:(id)anObject forKey:(id)aKey;
@end
#endif
