/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __ENDIAN_H__
#define __ENDIAN_H__
#include "MacTypes.h"
#define EndianS16_BtoN(value) (value)
#define EndianU16_BtoN(value) (value)
#define EndianS32_BtoN(value) (value)
#define Endian16_Swap(value) ((((UInt16)((value) & 0x00FF)) << 8) | (((UInt16)((value) & 0xFF00)) >> 8))
EXTERN_API_C(UInt16) Endian16_Swap_func(UInt16 value);
EXTERN_API_C(UInt32) Endian32_Swap(UInt32 value);
EXTERN_API_C(SInt64) Endian64_Swap(SInt64 value);
enum { kCoreEndianResourceManagerDomain = 0x72737263, kCoreEndianAppleEventManagerDomain = 0x61657674 };
typedef OSStatus (*CoreEndianFlipProc)(OSType dataDomain, OSType dataType, short id, void *dataPtr, ByteCount dataSize, Boolean currentlyNative, void *refcon);
#endif
