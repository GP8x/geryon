/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __PROCESSES_H__
#define __PROCESSES_H__
#include "MacTypes.h"
#include "Files.h"
struct ProcessSerialNumber { unsigned long highLongOfPSN; unsigned long lowLongOfPSN; };
typedef struct ProcessSerialNumber ProcessSerialNumber;
typedef ProcessSerialNumber *ProcessSerialNumberPtr;
enum { kNoProcess = 0, kSystemProcess = 1, kCurrentProcess = 2 };
typedef unsigned short LaunchFlags;
enum { launchContinue = 0x4000, launchNoFileFlags = 0x0800, launchUseMinimum = 0x0400, launchDontSwitch = 0x0200, launchInhibitDaemon = 0x0080 };
struct AppParameters { struct { UInt16 what; UInt32 message; UInt32 when; Point where; UInt16 modifiers; } theMsgEvent; unsigned long eventRefCon; unsigned long messageLength; };
typedef struct AppParameters AppParameters;
typedef AppParameters *AppParametersPtr;
struct LaunchParamBlockRec {
  unsigned long reserved1; unsigned short reserved2; unsigned short launchBlockID; unsigned long launchEPBLength;
  unsigned short launchFileFlags; LaunchFlags launchControlFlags; FSSpecPtr launchAppSpec;
  ProcessSerialNumber launchProcessSN; unsigned long launchPreferredSize; unsigned long launchMinimumSize;
  unsigned long launchAvailableSize; AppParametersPtr launchAppParameters;
};
typedef struct LaunchParamBlockRec LaunchParamBlockRec;
struct ProcessInfoRec {
  unsigned long processInfoLength; StringPtr processName; ProcessSerialNumber processNumber; unsigned long processType;
  OSType processSignature; unsigned long processMode; Ptr processLocation; unsigned long processSize; unsigned long processFreeMem;
  ProcessSerialNumber processLauncher; unsigned long processLaunchDate; unsigned long processActiveTime; FSSpecPtr processAppSpec;
};
typedef struct ProcessInfoRec ProcessInfoRec;
EXTERN_API(OSErr) GetCurrentProcess(ProcessSerialNumber *PSN);
EXTERN_API(OSErr) GetNextProcess(ProcessSerialNumber *PSN);
EXTERN_API(OSErr) GetProcessInformation(const ProcessSerialNumber *PSN, ProcessInfoRec *info);
EXTERN_API(OSErr) LaunchApplication(LaunchParamBlockRec *LaunchParams);
#endif
