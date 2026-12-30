/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __APPKIT_NSWINDOW_H__
#define __APPKIT_NSWINDOW_H__
#import <AppKit/NSResponder.h>
#import <AppKit/NSGraphics.h>
@class NSView, NSScreen;
enum { NSBorderlessWindowMask = 0, NSTitledWindowMask = 1 << 0, NSClosableWindowMask = 1 << 1,
       NSMiniaturizableWindowMask = 1 << 2, NSResizableWindowMask = 1 << 3, NSTexturedBackgroundWindowMask = 1 << 8 };
enum { NSDisplayWindowRunLoopOrdering = 600000, NSResetCursorRectsRunLoopOrdering = 700000 };
enum { NSNormalWindowLevel = 0, NSFloatingWindowLevel = 3, NSModalPanelWindowLevel = 8, NSMainMenuWindowLevel = 24 };
typedef NSUInteger NSBackingStoreType;
enum { NSBackingStoreRetained = 0, NSBackingStoreNonretained = 1, NSBackingStoreBuffered = 2 };
typedef struct NSWindowAuxiliary NSWindowAuxiliary;
@interface NSWindow : NSResponder {
  NSRect _frame;
  id _contentView;
  id _delegate;
  NSInteger _windowNum;
  struct __wFlags { unsigned int backing:2; unsigned int visible:1; unsigned int isMainWindow:1; unsigned int isKeyWindow:1; unsigned int reserved:27; } _wFlags;
}
- (id)initWithContentRect:(NSRect)contentRect styleMask:(NSUInteger)aStyle backing:(NSBackingStoreType)bufferingType defer:(BOOL)flag;
- (void)makeKeyAndOrderFront:(id)sender;
@end
APPKIT_EXTERN NSString *NSWindowDidBecomeKeyNotification;
#endif
