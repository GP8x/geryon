/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __APPKIT_NSGRAPHICS_H__
#define __APPKIT_NSGRAPHICS_H__
#import <Foundation/NSObject.h>
#import <Foundation/NSGeometry.h>
#import <AppKit/AppKitDefines.h>
@class NSColor, NSView;
enum {
  NSCompositeClear = 0, NSCompositeCopy = 1, NSCompositeSourceOver = 2, NSCompositeSourceIn = 3, NSCompositeSourceOut = 4,
  NSCompositeSourceAtop = 5, NSCompositeDestinationOver = 6, NSCompositeDestinationIn = 7, NSCompositeDestinationOut = 8,
  NSCompositeDestinationAtop = 9, NSCompositeXOR = 10, NSCompositePlusDarker = 11, NSCompositeHighlight = 12, NSCompositePlusLighter = 13
};
typedef NSUInteger NSCompositingOperation;
typedef int NSWindowDepth;
enum { NSWindowAbove = 1, NSWindowBelow = -1, NSWindowOut = 0 };
typedef NSInteger NSWindowOrderingMode;
APPKIT_EXTERN const CGFloat NSWhite;
APPKIT_EXTERN const CGFloat NSBlack;
APPKIT_EXTERN void NSRectFill(NSRect aRect);
APPKIT_EXTERN void NSRectFillList(const NSRect *rects, NSInteger count);
APPKIT_EXTERN void NSFrameRectWithWidth(NSRect aRect, CGFloat frameWidth);
APPKIT_EXTERN NSWindowDepth NSBestDepth(NSString *colorSpace, NSInteger bps, NSInteger bpp, BOOL planar, BOOL *exactMatch);
APPKIT_EXTERN void NSBeep(void);
#endif
