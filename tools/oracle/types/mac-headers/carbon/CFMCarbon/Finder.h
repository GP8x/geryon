/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __FINDER_H__
#define __FINDER_H__
#include "MacTypes.h"
enum { kIsOnDesk = 0x0001, kColor = 0x000E, kIsShared = 0x0040, kHasNoINITs = 0x0080, kHasBeenInited = 0x0100,
       kHasCustomIcon = 0x0400, kIsStationery = 0x0800, kNameLocked = 0x1000, kHasBundle = 0x2000, kIsInvisible = 0x4000, kIsAlias = 0x8000 };
#pragma pack(push, 2)
struct FInfo { OSType fdType; OSType fdCreator; UInt16 fdFlags; Point fdLocation; SInt16 fdFldr; };
typedef struct FInfo FInfo;
struct FXInfo { SInt16 fdIconID; SInt16 fdReserved[3]; SInt8 fdScript; SInt8 fdXFlags; SInt16 fdComment; SInt32 fdPutAway; };
typedef struct FXInfo FXInfo;
struct DInfo { Rect frRect; UInt16 frFlags; Point frLocation; SInt16 frView; };
typedef struct DInfo DInfo;
#pragma pack(pop)
#endif
