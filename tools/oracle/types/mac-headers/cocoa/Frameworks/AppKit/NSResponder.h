/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __APPKIT_NSRESPONDER_H__
#define __APPKIT_NSRESPONDER_H__
#import <Foundation/NSObject.h>
@class NSEvent, NSMenu;
@interface NSResponder : NSObject {
  id _nextResponder;
}
- (NSResponder *)nextResponder;
- (void)mouseDown:(NSEvent *)theEvent;
- (void)keyDown:(NSEvent *)theEvent;
@end
#endif
