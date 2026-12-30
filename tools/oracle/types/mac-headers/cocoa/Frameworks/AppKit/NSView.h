/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __APPKIT_NSVIEW_H__
#define __APPKIT_NSVIEW_H__
#import <AppKit/NSResponder.h>
#import <AppKit/NSGraphics.h>
@class NSWindow;
enum { NSViewNotSizable = 0, NSViewMinXMargin = 1, NSViewWidthSizable = 2, NSViewMaxXMargin = 4,
       NSViewMinYMargin = 8, NSViewHeightSizable = 16, NSViewMaxYMargin = 32 };
enum { NSNoBorder = 0, NSLineBorder = 1, NSBezelBorder = 2, NSGrooveBorder = 3 };
typedef NSUInteger NSBorderType;
typedef NSInteger NSTrackingRectTag;
typedef struct __VFlags {
  unsigned int rotatedFromBase:1;
  unsigned int rotatedOrScaledFromBase:1;
  unsigned int autosizing:6;
  unsigned int autoresizeSubviews:1;
  unsigned int wantsGState:1;
  unsigned int needsDisplay:1;
  unsigned int validGState:1;
  unsigned int newGState:1;
  unsigned int noVerticalAutosizing:1;
  unsigned int frameChangeNotesSuspended:1;
  unsigned int needsFrameChangeNote:1;
  unsigned int focusChangeNotesSuspended:1;
  unsigned int boundsChangeNotesSuspended:1;
  unsigned int needsBoundsChangeNote:1;
  unsigned int removingWithoutInvalidation:1;
  unsigned int interfaceStyle0:1;
  unsigned int needsDisplayForBounds:1;
  unsigned int specialArchiving:1;
  unsigned int interfaceStyle1:1;
  unsigned int retainCount:6;
  unsigned int retainCountOverMax:1;
  unsigned int aboutToResize:1;
} _VFlags;
@interface NSView : NSResponder {
  NSRect _frame;
  NSRect _bounds;
  id _superview;
  id _subviews;
  NSWindow *_window;
  id _gState;
  id _frameMatrix;
  id _drawMatrix;
  id _dragTypes;
  struct _NSViewAuxiliary *_viewAuxiliary;
  _VFlags _vFlags;
}
- (id)initWithFrame:(NSRect)frameRect;
- (void)drawRect:(NSRect)rect;
@end
#endif
