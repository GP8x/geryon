/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __CONTROLS_H__
#define __CONTROLS_H__
#include "MacTypes.h"
#include "Quickdraw.h"
#include "Menus.h"
typedef struct OpaqueControlRef *ControlRef;
typedef ControlRef ControlHandle;
typedef SInt16 ControlPartCode;
typedef SInt16 ControlContentType;
typedef UInt32 ControlKeyFilterResult;
typedef void *CIconHandle;
typedef struct OpaqueIconRef *IconRef;
enum { kControlContentTextOnly = 0, kControlNoContent = 0, kControlContentIconSuiteRes = 1, kControlContentCIconRes = 2,
       kControlContentPictRes = 3, kControlContentICONRes = 4, kControlContentIconSuiteHandle = 129, kControlContentCIconHandle = 130,
       kControlContentPictHandle = 131, kControlContentIconRef = 132, kControlContentICON = 133 };
struct ControlButtonContentInfo {
  ControlContentType contentType;
  union { SInt16 resID; CIconHandle cIconHandle; Handle iconSuite; IconRef iconRef; PicHandle picture; Handle ICONHandle; } u;
};
typedef struct ControlButtonContentInfo ControlButtonContentInfo;
typedef ControlButtonContentInfo *ControlButtonContentInfoPtr;
struct ControlFontStyleRec { SInt16 flags; SInt16 font; SInt16 size; SInt16 style; SInt16 mode; SInt16 just; RGBColor foreColor; RGBColor backColor; };
typedef struct ControlFontStyleRec ControlFontStyleRec;
typedef CALLBACK_API(void, ControlActionProcPtr)(ControlRef theControl, ControlPartCode partCode);
typedef CALLBACK_API(ControlKeyFilterResult, ControlKeyFilterProcPtr)(ControlRef theControl, SInt16 *keyCode, SInt16 *charCode, EventModifiers *modifiers);
EXTERN_API(ControlRef) NewControl(WindowPtr owningWindow, const Rect *boundsRect, ConstStr255Param controlTitle, Boolean initiallyVisible, SInt16 initialValue, SInt16 minimumValue, SInt16 maximumValue, SInt16 procID, SInt32 controlReference);
EXTERN_API(void) SetControlValue(ControlRef theControl, SInt16 newValue);
EXTERN_API(ControlPartCode) TrackControl(ControlRef theControl, Point startPoint, ControlActionProcPtr actionProc);
#endif
