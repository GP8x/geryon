/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __MACMEMORY_H__
#define __MACMEMORY_H__
#include "MacTypes.h"
#include "MixedMode.h"
enum { maxSize = 0x7FFFFFF0 };
enum { defaultPhysicalEntryCount = 8 };
typedef struct Zone Zone;
typedef Zone *THz;
typedef CALLBACK_API(long, GrowZoneProcPtr)(Size cbNeeded);
typedef CALLBACK_API(void, PurgeProcPtr)(Handle blockToPurge);
typedef CALLBACK_API_C(void, UserFnProcPtr)(void *parameter);
typedef GrowZoneProcPtr GrowZoneUPP;
typedef PurgeProcPtr PurgeUPP;
typedef UserFnProcPtr UserFnUPP;
struct MemoryBlock { void *address; unsigned long count; };
typedef struct MemoryBlock MemoryBlock;
struct LogicalToPhysicalTable { MemoryBlock logical; MemoryBlock physical[defaultPhysicalEntryCount]; };
typedef struct LogicalToPhysicalTable LogicalToPhysicalTable;
EXTERN_API(Handle) NewHandle(Size byteCount);
EXTERN_API(Handle) NewHandleClear(Size byteCount);
EXTERN_API(Ptr) NewPtr(Size byteCount);
EXTERN_API(void) DisposePtr(Ptr p);
EXTERN_API(void) DisposeHandle(Handle h);
EXTERN_API(void) SetHandleSize(Handle h, Size newSize);
EXTERN_API(Size) GetHandleSize(Handle h);
EXTERN_API(OSErr) MemError(void);
EXTERN_API(void) BlockMove(const void *srcPtr, void *destPtr, Size byteCount);
EXTERN_API(void) HLock(Handle h);
EXTERN_API(void) HUnlock(Handle h);
#endif
