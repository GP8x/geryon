/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __FOUNDATION_NSENUMERATOR_H__
#define __FOUNDATION_NSENUMERATOR_H__
#import <Foundation/NSObject.h>
typedef struct {
  unsigned long state;
  id *itemsPtr;
  unsigned long *mutationsPtr;
  unsigned long extra[5];
} NSFastEnumerationState;
@protocol NSFastEnumeration
- (NSUInteger)countByEnumeratingWithState:(NSFastEnumerationState *)state objects:(id *)stackbuf count:(NSUInteger)len;
@end
@interface NSEnumerator : NSObject <NSFastEnumeration>
- (id)nextObject;
@end
#endif
