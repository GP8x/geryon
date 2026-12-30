/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __THREADS_H__
#define __THREADS_H__
#include "MacTypes.h"
typedef unsigned long ThreadState;
enum { kReadyThreadState = 0, kStoppedThreadState = 1, kRunningThreadState = 2 };
typedef unsigned long ThreadStyle;
enum { kCooperativeThread = 1L << 0, kPreemptiveThread = 1L << 1 };
typedef unsigned long ThreadID;
enum { kNoThreadID = 0, kCurrentThreadID = 1, kApplicationThreadID = 2 };
typedef unsigned long ThreadOptions;
typedef void *ThreadTaskRef;
typedef CALLBACK_API(void *, ThreadEntryProcPtr)(void *threadParam);
typedef CALLBACK_API(void, ThreadTerminationProcPtr)(ThreadID threadTerminated, void *terminationProcParam);
struct SchedulerInfoRec { UInt32 InfoRecSize; ThreadID CurrentThreadID; ThreadID SuggestedThreadID; ThreadID InterruptedCoopThreadID; };
typedef struct SchedulerInfoRec SchedulerInfoRec;
EXTERN_API(OSErr) NewThread(ThreadStyle threadStyle, ThreadEntryProcPtr threadEntry, void *threadParam, Size stackSize, ThreadOptions options, void **threadResult, ThreadID *threadMade);
EXTERN_API(OSErr) YieldToAnyThread(void);
#endif
