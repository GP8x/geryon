/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __APPKIT_NSEVENT_H__
#define __APPKIT_NSEVENT_H__
#import <Foundation/NSObject.h>
#import <Foundation/NSGeometry.h>
#import <AppKit/AppKitDefines.h>
enum {
  NSLeftMouseDown = 1, NSLeftMouseUp = 2, NSRightMouseDown = 3, NSRightMouseUp = 4, NSMouseMoved = 5,
  NSLeftMouseDragged = 6, NSRightMouseDragged = 7, NSMouseEntered = 8, NSMouseExited = 9, NSKeyDown = 10,
  NSKeyUp = 11, NSFlagsChanged = 12, NSAppKitDefined = 13, NSSystemDefined = 14, NSApplicationDefined = 15,
  NSPeriodic = 16, NSCursorUpdate = 17, NSScrollWheel = 22, NSOtherMouseDown = 25, NSOtherMouseUp = 26
};
typedef NSUInteger NSEventType;
enum {
  NSLeftMouseDownMask = 1 << NSLeftMouseDown, NSLeftMouseUpMask = 1 << NSLeftMouseUp, NSRightMouseDownMask = 1 << NSRightMouseDown,
  NSMouseMovedMask = 1 << NSMouseMoved, NSKeyDownMask = 1 << NSKeyDown, NSKeyUpMask = 1 << NSKeyUp,
  NSFlagsChangedMask = 1 << NSFlagsChanged, NSScrollWheelMask = 1 << NSScrollWheel, NSAnyEventMask = 0xffffffffU
};
enum {
  NSAlphaShiftKeyMask = 1 << 16, NSShiftKeyMask = 1 << 17, NSControlKeyMask = 1 << 18, NSAlternateKeyMask = 1 << 19,
  NSCommandKeyMask = 1 << 20, NSNumericPadKeyMask = 1 << 21, NSHelpKeyMask = 1 << 22, NSFunctionKeyMask = 1 << 23,
  NSDeviceIndependentModifierFlagsMask = 0xffff0000U
};
typedef struct _NSEventFlags {
  unsigned int isARepeat:1;
  unsigned int keyTranslated:1;
  unsigned int keyTranslatedNeedsUpdate:1;
  unsigned int subtype:8;
  unsigned int reserved:21;
} NSEventFlags;
@interface NSEvent : NSObject <NSCopying> {
  NSEventType _type;
  NSPoint _location;
  unsigned int _modifierFlags;
  int _WSTimestamp;
  id _context;
  NSEventFlags _eventFlags;
}
- (NSEventType)type;
- (NSPoint)locationInWindow;
@end
APPKIT_EXTERN NSUInteger NSEventMaskFromType(NSEventType type);
#endif
