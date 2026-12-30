/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __QUICKDRAWTEXT_H__
#define __QUICKDRAWTEXT_H__
#include "MacTypes.h"
struct FontInfo { short ascent; short descent; short widMax; short leading; };
typedef struct FontInfo FontInfo;
typedef short FormatOrder[1];
typedef FormatOrder *FormatOrderPtr;
enum { leftCaret = 0, rightCaret = -1, kHilite = 1 };
EXTERN_API(short) TextWidth(const void *textBuf, short firstByte, short byteCount);
EXTERN_API(void) GetFontInfo(FontInfo *info);
EXTERN_API(short) StringWidth(ConstStr255Param s);
#endif
