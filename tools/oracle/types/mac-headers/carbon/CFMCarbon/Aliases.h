/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __ALIASES_H__
#define __ALIASES_H__
#include "MacTypes.h"
#include "Files.h"
typedef UInt32 FSAliasInfoBitmap;
enum { kARMMountVol = 0x00000001, kARMNoUI = 0x00000002, kARMMultVols = 0x00000008, kARMSearch = 0x00000100 };
struct AliasRecord { OSType userType; unsigned short aliasSize; };
typedef struct AliasRecord AliasRecord;
typedef AliasRecord *AliasPtr;
typedef AliasPtr *AliasHandle;
typedef short AliasInfoType;
EXTERN_API(OSErr) NewAlias(const FSSpec *fromFile, const FSSpec *target, AliasHandle *alias);
EXTERN_API(OSErr) FSNewAlias(const FSRef *fromFile, const FSRef *target, AliasHandle *inAlias);
EXTERN_API(OSErr) FSResolveAlias(const FSRef *fromFile, AliasHandle alias, FSRef *target, Boolean *wasChanged);
#endif
