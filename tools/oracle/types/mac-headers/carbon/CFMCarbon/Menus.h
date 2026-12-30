/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __MENUS_H__
#define __MENUS_H__
#include "MacTypes.h"
#include "Events.h"
typedef struct OpaqueMenuRef *MenuRef;
typedef MenuRef MenuHandle;
typedef SInt16 MenuID;
typedef UInt16 MenuItemIndex;
typedef UInt32 MenuCommand;
typedef UInt32 MenuAttributes;
typedef UInt32 MenuItemAttributes;
enum { kMenuNoModifiers = 0, kMenuShiftModifier = (1 << 0), kMenuOptionModifier = (1 << 1), kMenuControlModifier = (1 << 2), kMenuNoCommandModifier = (1 << 3) };
enum { kHICommandOK = 0x6F6B2020, kHICommandCancel = 0x6E6F7420, kHICommandQuit = 0x71756974 };
struct MenuTrackingData { MenuRef menu; MenuItemIndex itemSelected; MenuItemIndex itemUnderMouse; Rect itemRect; SInt32 virtualMenuTop; SInt32 virtualMenuBottom; };
typedef struct MenuTrackingData MenuTrackingData;
struct MenuItemDataRec {
  UInt64 whichData; StringPtr text; UniChar mark; UniChar cmdKey; UInt32 cmdKeyGlyph; UInt32 cmdKeyModifiers;
  Style style; Boolean enabled; Boolean iconEnabled; UInt8 filler1; SInt32 iconID; UInt32 iconType;
  Handle iconHandle; MenuCommand cmdID; UInt32 encoding; MenuID submenuID; MenuRef submenuHandle;
  SInt32 fontID; UInt32 refcon; OptionBits attr; void *cfText; Handle properties; UInt32 indent; SInt16 cmdVirtualKey;
};
typedef struct MenuItemDataRec MenuItemDataRec;
typedef MenuItemDataRec *MenuItemDataPtr;
EXTERN_API(MenuRef) NewMenu(MenuID menuID, ConstStr255Param menuTitle);
EXTERN_API(void) AppendMenu(MenuRef menu, ConstStr255Param data);
EXTERN_API(long) MenuSelect(Point startPt);
EXTERN_API(OSStatus) GetMenuItemCommandID(MenuRef inMenu, MenuItemIndex inItem, MenuCommand *outCommandID);
#endif
