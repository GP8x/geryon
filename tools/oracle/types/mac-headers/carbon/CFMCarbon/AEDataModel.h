/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __AEDATAMODEL_H__
#define __AEDATAMODEL_H__
#include "MacTypes.h"
#include "MixedMode.h"
typedef FourCharCode AEEventClass;
typedef FourCharCode AEEventID;
typedef FourCharCode AEKeyword;
typedef ResType DescType;
typedef struct OpaqueAEDataStorageType *AEDataStorageType;
typedef AEDataStorageType *AEDataStorage;
enum { typeBoolean = 0x626F6F6C, typeChar = 0x54455854, typeSInt16 = 0x73686F72, typeSInt32 = 0x6C6F6E67, typeAEList = 0x6C697374, typeAERecord = 0x7265636F, typeNull = 0x6E756C6C };
struct AEDesc { DescType descriptorType; AEDataStorage dataHandle; };
typedef struct AEDesc AEDesc;
typedef AEDesc *AEDescPtr;
struct AEKeyDesc { AEKeyword descKey; AEDesc descContent; };
typedef struct AEKeyDesc AEKeyDesc;
typedef AEDesc AEDescList;
typedef AEDescList AERecord;
typedef AEDesc AEAddressDesc;
typedef AERecord AppleEvent;
typedef AppleEvent *AppleEventPtr;
typedef SInt16 AEReturnID;
typedef SInt32 AETransactionID;
typedef CALLBACK_API(OSErr, AECoerceDescProcPtr)(const AEDesc *fromDesc, DescType toType, long handlerRefcon, AEDesc *toDesc);
typedef CALLBACK_API(void, AEDisposeExternalProcPtr)(const void *dataPtr, Size dataLength, long refcon);
EXTERN_API(OSErr) AECreateDesc(DescType typeCode, const void *dataPtr, Size dataSize, AEDesc *result);
EXTERN_API(OSErr) AEDisposeDesc(AEDesc *theAEDesc);
EXTERN_API(OSErr) AECountItems(const AEDescList *theAEDescList, long *theCount);
EXTERN_API(OSErr) AEGetNthPtr(const AEDescList *theAEDescList, long index, DescType desiredType, AEKeyword *theAEKeyword, DescType *typeCode, void *dataPtr, Size maximumSize, Size *actualSize);
#endif
