/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __QDOFFSCREEN_H__
#define __QDOFFSCREEN_H__
#include "Quickdraw.h"
typedef unsigned long GWorldFlags;
enum { pixPurgeBit = 0, noNewDeviceBit = 1, useTempMemBit = 2, keepLocalBit = 3, useDistantHdwrMemBit = 4,
       pixelsPurgeableBit = 6, pixelsLockedBit = 7, mapPixBit = 16, newDepthBit = 17 };
enum { pixPurge = 1L << pixPurgeBit, noNewDevice = 1L << noNewDeviceBit, useTempMem = 1L << useTempMemBit,
       keepLocal = 1L << keepLocalBit, pixelsPurgeable = 1L << pixelsPurgeableBit, pixelsLocked = 1L << pixelsLockedBit,
       mapPix = 1L << mapPixBit, newDepth = 1L << newDepthBit };
EXTERN_API(OSErr) NewGWorld(GWorldPtr *offscreenGWorld, short PixelDepth, const Rect *boundsRect, CTabHandle cTable, void *aGDevice, GWorldFlags flags);
EXTERN_API(void) DisposeGWorld(GWorldPtr offscreenGWorld);
#endif
