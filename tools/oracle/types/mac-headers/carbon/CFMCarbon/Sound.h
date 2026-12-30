/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __SOUND_H__
#define __SOUND_H__
#include "MacTypes.h"
#include "MixedMode.h"
enum { nullCmd = 0, quietCmd = 3, flushCmd = 4, reInitCmd = 5, waitCmd = 10, pauseCmd = 11, resumeCmd = 12,
       callBackCmd = 13, syncCmd = 14, freqDurationCmd = 40, ampCmd = 43, volumeCmd = 46, bufferCmd = 81 };
enum { stdQLength = 128 };
#pragma pack(push, 2)
struct SndCommand { unsigned short cmd; short param1; long param2; };
typedef struct SndCommand SndCommand;
typedef struct SndChannel SndChannel;
typedef SndChannel *SndChannelPtr;
typedef CALLBACK_API(void, SndCallBackProcPtr)(SndChannelPtr chan, SndCommand *cmd);
struct SndChannel {
  SndChannelPtr nextChan; Ptr firstMod; SndCallBackProcPtr callBack; long userInfo; long wait;
  SndCommand cmdInProgress; short flags; short qLength; short qHead; short qTail; SndCommand queue[stdQLength];
};
#pragma pack(pop)
typedef unsigned long UnsignedFixedPoint;
EXTERN_API(OSErr) SndNewChannel(SndChannelPtr *chan, short synth, long init, SndCallBackProcPtr userRoutine);
EXTERN_API(OSErr) SndDoCommand(SndChannelPtr chan, const SndCommand *cmd, Boolean noWait);
#endif
