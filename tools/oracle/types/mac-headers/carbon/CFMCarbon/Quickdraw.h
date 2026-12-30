/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __QUICKDRAW_H__
#define __QUICKDRAW_H__
#include "MacTypes.h"
#include "MixedMode.h"
#include "QuickdrawText.h"
enum { invalColReq = -1 };
enum { srcCopy = 0, srcOr = 1, srcXor = 2, srcBic = 3, notSrcCopy = 4, notSrcOr = 5, notSrcXor = 6, notSrcBic = 7,
       patCopy = 8, patOr = 9, patXor = 10, patBic = 11, blend = 32, addPin = 33, addOver = 34, transparent = 36, ditherCopy = 64 };
enum { normalBit = 0, inverseBit = 1, redBit = 4, greenBit = 3, blueBit = 2, cyanBit = 8, magentaBit = 7, yellowBit = 6, blackBit = 5 };
enum { blackColor = 33, whiteColor = 30, redColor = 205, greenColor = 341, blueColor = 409 };
typedef SInt8 GrafVerb;
enum { kQDGrafVerbFrame = 0, kQDGrafVerbPaint = 1, kQDGrafVerbErase = 2, kQDGrafVerbInvert = 3, kQDGrafVerbFill = 4 };
struct RGBColor { unsigned short red; unsigned short green; unsigned short blue; };
typedef struct RGBColor RGBColor;
typedef RGBColor *RGBColorPtr;
struct Pattern { UInt8 pat[8]; };
typedef struct Pattern Pattern;
typedef const Pattern *ConstPatternParam;
typedef Pattern *PatPtr;
typedef PatPtr *PatHandle;
typedef short Bits16[16];
struct Cursor { Bits16 data; Bits16 mask; Point hotSpot; };
typedef struct Cursor Cursor;
typedef Cursor *CursPtr;
typedef CursPtr *CursHandle;
struct PenState { Point pnLoc; Point pnSize; short pnMode; Pattern pnPat; };
typedef struct PenState PenState;
typedef struct OpaqueRgnHandle *RgnHandle;
struct BitMap { Ptr baseAddr; short rowBytes; Rect bounds; };
typedef struct BitMap BitMap;
typedef BitMap *BitMapPtr;
typedef BitMapPtr *BitMapHandle;
struct ColorSpec { short value; RGBColor rgb; };
typedef struct ColorSpec ColorSpec;
typedef ColorSpec *ColorSpecPtr;
typedef ColorSpec CSpecArray[1];
struct ColorTable { long ctSeed; short ctFlags; short ctSize; CSpecArray ctTable; };
typedef struct ColorTable ColorTable;
typedef ColorTable *CTabPtr;
typedef CTabPtr *CTabHandle;
struct PixMap {
  Ptr baseAddr; short rowBytes; Rect bounds; short pmVersion; short packType; long packSize;
  Fixed hRes; Fixed vRes; short pixelType; short pixelSize; short cmpCount; short cmpSize;
  OSType pixelFormat; CTabHandle pmTable; void *pmExt;
};
typedef struct PixMap PixMap;
typedef PixMap *PixMapPtr;
typedef PixMapPtr *PixMapHandle;
struct Picture { short picSize; Rect picFrame; };
typedef struct Picture Picture;
typedef Picture *PicPtr;
typedef PicPtr *PicHandle;
typedef struct OpaqueGrafPtr *GrafPtr;
typedef struct OpaqueWindowPtr *WindowPtr;
typedef struct OpaqueDialogPtr *DialogPtr;
typedef GrafPtr CGrafPtr;
typedef CGrafPtr GWorldPtr;
typedef void *QDRegionToRectsUPP;
typedef CALLBACK_API(void, QDTextProcPtr)(short byteCount, const void *textBuf, Point numer, Point denom);
typedef CALLBACK_API(void, QDLineProcPtr)(Point newPt);
typedef CALLBACK_API(void, QDRectProcPtr)(GrafVerb verb, const Rect *r);
typedef CALLBACK_API(short, QDTxMeasProcPtr)(short byteCount, const void *textAddr, Point *numer, Point *denom, FontInfo *info);
struct QDProcs { QDTextProcPtr textProc; QDLineProcPtr lineProc; QDRectProcPtr rectProc; QDTxMeasProcPtr txMeasProc; };
typedef struct QDProcs QDProcs;
typedef QDProcs *QDProcsPtr;
EXTERN_API(void) SetPort(GrafPtr port);
EXTERN_API(void) GetPort(GrafPtr *port);
EXTERN_API(void) SetRect(Rect *r, short left, short top, short right, short bottom);
EXTERN_API(Boolean) SectRect(const Rect *src1, const Rect *src2, Rect *dstRect);
EXTERN_API(RgnHandle) NewRgn(void);
EXTERN_API(void) RGBForeColor(const RGBColor *color);
EXTERN_API(void) CopyBits(const BitMap *srcBits, const BitMap *dstBits, const Rect *srcRect, const Rect *dstRect, short mode, RgnHandle maskRgn);
EXTERN_API(PixMapHandle) GetPortPixMap(CGrafPtr port);
#endif
