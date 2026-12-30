/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __MIXEDMODE_H__
#define __MIXEDMODE_H__
#include "MacTypes.h"
typedef unsigned long ProcInfoType;
typedef unsigned short RoutineFlagsType;
typedef SInt8 ISAType;
typedef unsigned short CallingConventionType;
enum { kPascalStackBased = 0, kCStackBased = 1, kRegisterBased = 2, kD0DispatchedPascalStackBased = 8,
       kD1DispatchedPascalStackBased = 12, kD0DispatchedCStackBased = 9, kStackDispatchedPascalStackBased = 14,
       kThinkCStackBased = 5 };
enum { kNoByteCode = 0, kOneByteCode = 1, kTwoByteCode = 2, kFourByteCode = 3 };
enum { kCallingConventionWidth = 4, kCallingConventionPhase = 0,
       kCallingConventionMask = 0xF, kResultSizeWidth = 2, kResultSizePhase = kCallingConventionWidth,
       kResultSizeMask = 0x30 };
struct RoutineRecord {
  ProcInfoType procInfo;
  SInt8 reserved1;
  ISAType ISA;
  RoutineFlagsType routineFlags;
  ProcPtr procDescriptor;
  UInt32 reserved2;
  UInt32 selector;
};
typedef struct RoutineRecord RoutineRecord;
struct RoutineDescriptor {
  UInt16 goMixedModeTrap;
  SInt8 version;
  SInt8 routineDescriptorFlags;
  UInt32 reserved1;
  UInt8 reserved2;
  UInt8 selectorInfo;
  UInt16 routineCount;
  RoutineRecord routineRecords[1];
};
typedef struct RoutineDescriptor RoutineDescriptor;
typedef RoutineDescriptor *RoutineDescriptorPtr;
typedef RoutineDescriptorPtr *RoutineDescriptorHandle;
#endif
