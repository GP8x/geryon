/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __RESOURCES_H__
#define __RESOURCES_H__
#include "MacTypes.h"
#include "Files.h"
typedef SInt16 ResID;
typedef SInt16 ResAttributes;
typedef SInt16 ResFileAttributes;
typedef SInt16 ResFileRefNum;
enum { resSysHeap = 64, resPurgeable = 32, resLocked = 16, resProtected = 8, resPreload = 4, resChanged = 2 };
typedef CALLBACK_API(void, ResErrProcPtr)(OSErr thrownResErr);
EXTERN_API(Handle) GetResource(ResType theType, short theID);
EXTERN_API(Handle) Get1Resource(ResType theType, short theID);
EXTERN_API(void) ReleaseResource(Handle theResource);
EXTERN_API(short) FSpOpenResFile(const FSSpec *spec, SInt8 permission);
EXTERN_API(OSErr) ResError(void);
#endif
