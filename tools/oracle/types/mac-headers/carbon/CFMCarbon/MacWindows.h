/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __MACWINDOWS_H__
#define __MACWINDOWS_H__
#include "MacTypes.h"
#include "Quickdraw.h"
#include "Events.h"
typedef WindowPtr WindowRef;
typedef UInt32 WindowClass;
typedef UInt32 WindowAttributes;
enum { kAlertWindowClass = 1, kMovableAlertWindowClass = 2, kModalWindowClass = 3, kMovableModalWindowClass = 4,
       kFloatingWindowClass = 5, kDocumentWindowClass = 6, kUtilityWindowClass = 8, kHelpWindowClass = 10,
       kSheetWindowClass = 11, kToolbarWindowClass = 12, kPlainWindowClass = 13, kOverlayWindowClass = 14 };
enum { kWindowNoAttributes = 0L, kWindowCloseBoxAttribute = (1L << 0), kWindowHorizontalZoomAttribute = (1L << 1),
       kWindowVerticalZoomAttribute = (1L << 2), kWindowFullZoomAttribute = (kWindowVerticalZoomAttribute | kWindowHorizontalZoomAttribute),
       kWindowCollapseBoxAttribute = (1L << 3), kWindowResizableAttribute = (1L << 4), kWindowSideTitlebarAttribute = (1L << 5),
       kWindowStandardHandlerAttribute = (1L << 25), kWindowCompositingAttribute = (1L << 19) };
typedef UInt16 WindowRegionCode;
typedef SInt16 WindowPartCode;
struct WindowDefSpec { UInt32 defType; union { void *defProc; void *classRef; short procID; void *rootView; } u; };
typedef struct WindowDefSpec WindowDefSpec;
typedef WindowDefSpec *WindowDefSpecPtr;
EXTERN_API(OSStatus) CreateNewWindow(WindowClass windowClass, WindowAttributes attributes, const Rect *contentBounds, WindowRef *outWindow);
EXTERN_API(void) ShowWindow(WindowRef window);
EXTERN_API(void) DisposeWindow(WindowRef window);
EXTERN_API(OSStatus) SetWindowTitleWithCFString(WindowRef inWindow, const void *inString);
EXTERN_API(WindowPartCode) FindWindow(Point thePoint, WindowRef *window);
#endif
