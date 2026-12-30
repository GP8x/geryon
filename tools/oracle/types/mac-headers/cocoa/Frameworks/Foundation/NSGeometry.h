/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __FOUNDATION_NSGEOMETRY_H__
#define __FOUNDATION_NSGEOMETRY_H__
#import <Foundation/NSObjCRuntime.h>
#if __LP64__
typedef double CGFloat;
#else
typedef float CGFloat;
#endif
typedef struct _NSPoint { CGFloat x; CGFloat y; } NSPoint;
typedef NSPoint *NSPointPointer;
typedef NSPoint *NSPointArray;
typedef struct _NSSize { CGFloat width; CGFloat height; } NSSize;
typedef NSSize *NSSizePointer;
typedef struct _NSRect { NSPoint origin; NSSize size; } NSRect;
typedef NSRect *NSRectPointer;
typedef NSRect *NSRectArray;
enum { NSMinXEdge = 0, NSMinYEdge = 1, NSMaxXEdge = 2, NSMaxYEdge = 3 };
typedef NSUInteger NSRectEdge;
FOUNDATION_EXPORT const NSPoint NSZeroPoint;
FOUNDATION_EXPORT const NSSize NSZeroSize;
FOUNDATION_EXPORT const NSRect NSZeroRect;
FOUNDATION_STATIC_INLINE NSPoint NSMakePoint(CGFloat x, CGFloat y) { NSPoint p; p.x = x; p.y = y; return p; }
FOUNDATION_STATIC_INLINE NSSize NSMakeSize(CGFloat w, CGFloat h) { NSSize s; s.width = w; s.height = h; return s; }
FOUNDATION_STATIC_INLINE NSRect NSMakeRect(CGFloat x, CGFloat y, CGFloat w, CGFloat h) { NSRect r; r.origin.x = x; r.origin.y = y; r.size.width = w; r.size.height = h; return r; }
FOUNDATION_STATIC_INLINE CGFloat NSMaxX(NSRect aRect) { return (aRect.origin.x + aRect.size.width); }
FOUNDATION_EXPORT BOOL NSEqualRects(NSRect aRect, NSRect bRect);
FOUNDATION_EXPORT NSRect NSInsetRect(NSRect aRect, CGFloat dX, CGFloat dY);
FOUNDATION_EXPORT void NSDivideRect(NSRect inRect, NSRect *slice, NSRect *rem, CGFloat amount, NSRectEdge edge);
#endif
