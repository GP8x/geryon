/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __FILES_H__
#define __FILES_H__
#include "MacTypes.h"
#include "MixedMode.h"
#include "OSUtils.h"
#include "Finder.h"
enum { fsCurPerm = 0x00, fsRdPerm = 0x01, fsWrPerm = 0x02, fsRdWrPerm = 0x03, fsRdWrShPerm = 0x04 };
enum { fsAtMark = 0, fsFromStart = 1, fsFromLEOF = 2, fsFromMark = 3 };
#pragma pack(push, 2)
struct FSSpec { short vRefNum; long parID; Str63 name; };
typedef struct FSSpec FSSpec;
typedef FSSpec *FSSpecPtr;
typedef FSSpecPtr *FSSpecHandle;
struct FSRef { UInt8 hidden[80]; };
typedef struct FSRef FSRef;
typedef FSRef *FSRefPtr;
struct HFSUniStr255 { UInt16 length; UniChar unicode[255]; };
typedef struct HFSUniStr255 HFSUniStr255;
struct UTCDateTime { UInt16 highSeconds; UInt32 lowSeconds; UInt16 fraction; };
typedef struct UTCDateTime UTCDateTime;
typedef UInt32 FSCatalogInfoBitmap;
enum { kFSCatInfoNone = 0x00000000, kFSCatInfoTextEncoding = 0x00000001, kFSCatInfoNodeFlags = 0x00000002,
       kFSCatInfoVolume = 0x00000004, kFSCatInfoParentDirID = 0x00000008, kFSCatInfoNodeID = 0x00000010,
       kFSCatInfoAllDates = 0x000003E0, kFSCatInfoGettableInfo = 0x0003FFFF };
struct FSPermissionInfo { UInt32 userID; UInt32 groupID; UInt8 reserved1; UInt8 userAccess; UInt16 mode; UInt32 reserved2; };
typedef struct FSPermissionInfo FSPermissionInfo;
struct FSCatalogInfo {
  UInt16 nodeFlags; short volume; UInt32 parentDirID; UInt32 nodeID;
  UInt8 sharingFlags; UInt8 userPrivileges; UInt8 reserved1; UInt8 reserved2;
  UTCDateTime createDate; UTCDateTime contentModDate; UTCDateTime attributeModDate;
  UTCDateTime accessDate; UTCDateTime backupDate;
  UInt32 permissions[4]; UInt8 finderInfo[16]; UInt8 extFinderInfo[16];
  UInt64 dataLogicalSize; UInt64 dataPhysicalSize; UInt64 rsrcLogicalSize; UInt64 rsrcPhysicalSize;
  UInt32 valence; UInt32 textEncodingHint;
};
typedef struct FSCatalogInfo FSCatalogInfo;
typedef FSCatalogInfo *FSCatalogInfoPtr;
typedef union ParamBlockRec ParamBlockRec;
typedef ParamBlockRec *ParmBlkPtr;
typedef CALLBACK_API(void, IOCompletionProcPtr)(ParmBlkPtr paramBlock);
typedef IOCompletionProcPtr IOCompletionUPP;
#define PBHEADER QElemPtr qLink; short qType; short ioTrap; Ptr ioCmdAddr; IOCompletionUPP ioCompletion; volatile OSErr ioResult; StringPtr ioNamePtr; short ioVRefNum
struct IOParam { PBHEADER; short ioRefNum; SInt8 ioVersNum; SInt8 ioPermssn; Ptr ioMisc; Ptr ioBuffer; long ioReqCount; long ioActCount; short ioPosMode; long ioPosOffset; };
typedef struct IOParam IOParam;
struct FileParam { PBHEADER; short ioFRefNum; SInt8 ioFVersNum; SInt8 filler1; short ioFDirIndex; SInt8 ioFlAttrib; SInt8 ioFlVersNum; FInfo ioFlFndrInfo; unsigned long ioFlNum; unsigned short ioFlStBlk; long ioFlLgLen; long ioFlPyLen; unsigned short ioFlRStBlk; long ioFlRLgLen; long ioFlRPyLen; unsigned long ioFlCrDat; unsigned long ioFlMdDat; };
typedef struct FileParam FileParam;
struct VolumeParam { PBHEADER; long filler2; short ioVolIndex; unsigned long ioVCrDate; unsigned long ioVLsBkUp; unsigned short ioVAtrb; unsigned short ioVNmFls; unsigned short ioVDirSt; short ioVBlLn; unsigned short ioVNmAlBlks; unsigned long ioVAlBlkSiz; unsigned long ioVClpSiz; unsigned short ioAlBlSt; unsigned long ioVNxtFNum; unsigned short ioVFrBlk; };
typedef struct VolumeParam VolumeParam;
union ParamBlockRec { IOParam ioParam; FileParam fileParam; VolumeParam volumeParam; };
#pragma pack(pop)
typedef SInt16 FSIORefNum;
EXTERN_API(OSErr) FSMakeFSSpec(short vRefNum, long dirID, ConstStr255Param fileName, FSSpec *spec);
EXTERN_API(OSErr) FSpOpenDF(const FSSpec *spec, SInt8 permission, short *refNum);
EXTERN_API(OSErr) FSRead(short refNum, long *count, void *buffPtr);
EXTERN_API(OSErr) FSClose(short refNum);
EXTERN_API(OSErr) FSGetCatalogInfo(const FSRef *ref, FSCatalogInfoBitmap whichInfo, FSCatalogInfo *catalogInfo, HFSUniStr255 *outName, FSSpecPtr fsSpec, FSRef *parentRef);
EXTERN_API(OSErr) PBGetCatInfoSync(ParmBlkPtr paramBlock);
#endif
