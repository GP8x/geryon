/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __EVENTS_H__
#define __EVENTS_H__
#include "MacTypes.h"
#include "Quickdraw.h"
typedef UInt16 EventKind;
typedef UInt16 EventMask;
typedef UInt16 EventModifiers;
enum { nullEvent = 0, mouseDown = 1, mouseUp = 2, keyDown = 3, keyUp = 4, autoKey = 5, updateEvt = 6,
       diskEvt = 7, activateEvt = 8, osEvt = 15, kHighLevelEvent = 23 };
enum { mDownMask = 1 << mouseDown, mUpMask = 1 << mouseUp, keyDownMask = 1 << keyDown, keyUpMask = 1 << keyUp,
       autoKeyMask = 1 << autoKey, updateMask = 1 << updateEvt, diskMask = 1 << diskEvt, activMask = 1 << activateEvt,
       highLevelEventMask = 0x0400, osMask = 1 << osEvt, everyEvent = 0xFFFF };
enum { charCodeMask = 0x000000FF, keyCodeMask = 0x0000FF00, adbAddrMask = 0x00FF0000 };
enum { activeFlagBit = 0, btnStateBit = 7, cmdKeyBit = 8, shiftKeyBit = 9, alphaLockBit = 10, optionKeyBit = 11,
       controlKeyBit = 12, rightShiftKeyBit = 13, rightOptionKeyBit = 14, rightControlKeyBit = 15 };
enum { activeFlag = 1 << activeFlagBit, btnState = 1 << btnStateBit, cmdKey = 1 << cmdKeyBit, shiftKey = 1 << shiftKeyBit,
       alphaLock = 1 << alphaLockBit, optionKey = 1 << optionKeyBit, controlKey = 1 << controlKeyBit };
#pragma pack(push, 2)
struct EventRecord { EventKind what; UInt32 message; UInt32 when; Point where; EventModifiers modifiers; };
typedef struct EventRecord EventRecord;
#pragma pack(pop)
typedef UInt32 KeyMap[4];
typedef UInt8 KeyMapByteArray[16];
struct EvQEl { QElemPtr qLink; SInt16 qType; EventKind evtQWhat; UInt32 evtQMessage; UInt32 evtQWhen; Point evtQWhere; EventModifiers evtQModifiers; };
typedef struct EvQEl EvQEl;
typedef CALLBACK_API(void, GetNextEventFilterProcPtr)(EventRecord *theEvent, Boolean *result);
EXTERN_API(Boolean) GetNextEvent(EventMask eventMask, EventRecord *theEvent);
EXTERN_API(Boolean) WaitNextEvent(EventMask eventMask, EventRecord *theEvent, UInt32 sleep, RgnHandle mouseRgn);
EXTERN_API(void) GetKeys(KeyMap theKeys);
EXTERN_API(UInt32) KeyTranslate(const void *transData, UInt16 keycode, UInt32 *state);
EXTERN_API(Boolean) Button(void);
#endif
