/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __DEBUGGING_H__
#define __DEBUGGING_H__
#include "MacTypes.h"
#define DEBUG_LEVEL_PRODUCTION 0
#define DEBUG_LEVEL_BREAK_ONLY 1
#define DEBUG_LEVEL_EXTERNAL 3
#define DEBUG_LEVEL_INTERNAL 4
#define DEBUGLEVEL DEBUG_LEVEL_PRODUCTION
typedef CALLBACK_API(void, DebugAssertOutputHandlerProcPtr)(OSType componentSignature, UInt32 options, const char *assertionString, const char *exceptionString, const char *errorString, const char *fileName, long lineNumber, void *value, ConstStr255Param outputMsg);
EXTERN_API(void) DebugAssert(OSType componentSignature, UInt32 options, const char *assertionString, const char *exceptionString, const char *errorString, const char *fileName, long lineNumber, void *value);
EXTERN_API(UInt32) TaskLevel(void);
#endif
