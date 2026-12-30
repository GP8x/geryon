/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __CARBONEVENTS_H__
#define __CARBONEVENTS_H__
#include "CarbonEventsCore.h"
#include "MacWindows.h"
#include "Menus.h"
#include "Controls.h"
enum { kEventClassMouse = 0x6D6F7573, kEventClassKeyboard = 0x6B657962, kEventClassTextInput = 0x74657874,
       kEventClassApplication = 0x6170706C, kEventClassMenu = 0x6D656E75, kEventClassWindow = 0x77696E64, kEventClassControl = 0x636E746C,
       kEventClassCommand = 0x636D6473 };
enum { kEventMouseDown = 1, kEventMouseUp = 2, kEventMouseMoved = 5, kEventMouseDragged = 6, kEventMouseWheelMoved = 10 };
typedef UInt16 EventMouseButton;
enum { kEventMouseButtonPrimary = 1, kEventMouseButtonSecondary = 2, kEventMouseButtonTertiary = 3 };
struct HICommand { UInt32 attributes; UInt32 commandID; struct { MenuRef menuRef; MenuItemIndex menuItemIndex; } menu; };
typedef struct HICommand HICommand;
struct HICommandExtended {
  UInt32 attributes; UInt32 commandID;
  union { ControlRef control; WindowRef window; struct { MenuRef menuRef; MenuItemIndex menuItemIndex; } menu; } source;
};
typedef struct HICommandExtended HICommandExtended;
EXTERN_API(EventTargetRef) GetWindowEventTarget(WindowRef inWindow);
EXTERN_API(EventTargetRef) GetApplicationEventTarget(void);
EXTERN_API(void) RunApplicationEventLoop(void);
EXTERN_API(void) QuitApplicationEventLoop(void);
#endif
