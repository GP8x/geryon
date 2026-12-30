/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __OSUTILS_H__
#define __OSUTILS_H__
#include "MacTypes.h"
#include "MixedMode.h"
enum { useFree = 0, useATalk = 1, useAsync = 2, useExtClk = 3, useMIDI = 4 };
enum { false32b = 0, true32b = 1 };
typedef struct QElem QElem;
typedef QElem *QElemPtr;
struct QElem { struct QElem *qLink; short qType; short qData[1]; };
struct QHdr { volatile short qFlags; volatile QElemPtr qHead; volatile QElemPtr qTail; };
typedef struct QHdr QHdr;
typedef QHdr *QHdrPtr;
struct SysEnvRec {
  short environsVersion; short machineType; short systemVersion; short processor;
  Boolean hasFPU; Boolean hasColorQD; short keyBoardType; short atDrvrVersNum; short sysVRefNum;
};
typedef struct SysEnvRec SysEnvRec;
#pragma pack(push, 2)
struct MachineLocation {
  Fract latitude;
  Fract longitude;
  union {
    long gmtDelta;
    struct { char pad[3]; signed char Delta; } dls;
  } u;
};
#pragma pack(pop)
typedef struct MachineLocation MachineLocation;
typedef CALLBACK_API(void, DeferredTaskProcPtr)(long dtParam);
struct DeferredTask { volatile QElemPtr qLink; short qType; volatile short dtFlags; DeferredTaskProcPtr dtAddr; long dtParam; long dtReserved; };
typedef struct DeferredTask DeferredTask;
EXTERN_API(void) Enqueue(QElemPtr qElement, QHdrPtr qHeader);
EXTERN_API(OSErr) Dequeue(QElemPtr qElement, QHdrPtr qHeader);
EXTERN_API(void) ReadLocation(MachineLocation *loc);
EXTERN_API(UInt32) TickCount(void);
#endif
