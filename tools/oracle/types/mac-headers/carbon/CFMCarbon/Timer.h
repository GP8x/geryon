/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __TIMER_H__
#define __TIMER_H__
#include "MacTypes.h"
#include "OSUtils.h"
typedef struct TMTask TMTask;
typedef TMTask *TMTaskPtr;
typedef CALLBACK_API(void, TimerProcPtr)(TMTaskPtr tmTaskPtr);
struct TMTask { QElemPtr qLink; short qType; TimerProcPtr tmAddr; long tmCount; long tmWakeUp; long tmReserved; };
EXTERN_API(void) InsTime(QElemPtr tmTaskPtr);
EXTERN_API(void) PrimeTime(QElemPtr tmTaskPtr, long count);
EXTERN_API(void) Microseconds(UnsignedWide *microTickCount);
#endif
