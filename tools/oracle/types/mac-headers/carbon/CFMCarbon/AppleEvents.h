/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __APPLEEVENTS_H__
#define __APPLEEVENTS_H__
#include "MacTypes.h"
#include "AEDataModel.h"
enum { kCoreEventClass = 0x61657674, kAEOpenApplication = 0x6F617070, kAEOpenDocuments = 0x6F646F63, kAEQuitApplication = 0x71756974 };
typedef CALLBACK_API(OSErr, AEEventHandlerProcPtr)(const AppleEvent *theAppleEvent, AppleEvent *reply, long handlerRefcon);
typedef AEEventHandlerProcPtr AEEventHandlerUPP;
EXTERN_API(OSErr) AEInstallEventHandler(AEEventClass theAEEventClass, AEEventID theAEEventID, AEEventHandlerUPP handler, long handlerRefcon, Boolean isSysHandler);
EXTERN_API(OSErr) AEProcessAppleEvent(const void *theEventRecord);
#endif
