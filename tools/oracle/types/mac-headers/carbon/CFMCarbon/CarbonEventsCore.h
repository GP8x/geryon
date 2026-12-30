/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __CARBONEVENTSCORE_H__
#define __CARBONEVENTSCORE_H__
#include "MacTypes.h"
#include "CFBase.h"
typedef struct OpaqueEventRef *EventRef;
typedef struct OpaqueEventHandlerRef *EventHandlerRef;
typedef struct OpaqueEventHandlerCallRef *EventHandlerCallRef;
typedef struct OpaqueEventTargetRef *EventTargetRef;
typedef struct OpaqueEventLoopRef *EventLoopRef;
typedef double EventTime;
typedef EventTime EventTimeout;
typedef EventTime EventTimerInterval;
typedef OSType EventParamName;
typedef OSType EventParamType;
typedef UInt16 EventPriority;
enum { kEventPriorityLow = 0, kEventPriorityStandard = 1, kEventPriorityHigh = 2 };
struct EventTypeSpec { UInt32 eventClass; UInt32 eventKind; };
typedef struct EventTypeSpec EventTypeSpec;
typedef CALLBACK_API(OSStatus, EventHandlerProcPtr)(EventHandlerCallRef inHandlerCallRef, EventRef inEvent, void *inUserData);
typedef EventHandlerProcPtr EventHandlerUPP;
typedef CALLBACK_API(void, EventLoopTimerProcPtr)(void *inTimer, void *inUserData);
EXTERN_API(OSStatus) InstallEventHandler(EventTargetRef inTarget, EventHandlerUPP inHandler, ItemCount inNumTypes, const EventTypeSpec *inList, void *inUserData, EventHandlerRef *outRef);
EXTERN_API(OSStatus) GetEventParameter(EventRef inEvent, EventParamName inName, EventParamType inDesiredType, EventParamType *outActualType, UInt32 inBufferSize, UInt32 *outActualSize, void *outData);
EXTERN_API(EventTime) GetCurrentEventTime(void);
#endif
