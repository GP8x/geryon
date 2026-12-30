/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __CGCONTEXT_H__
#define __CGCONTEXT_H__
#include "CGAffineTransform.h"
typedef struct CGContext *CGContextRef;
enum CGLineJoin { kCGLineJoinMiter, kCGLineJoinRound, kCGLineJoinBevel };
typedef enum CGLineJoin CGLineJoin;
enum CGLineCap { kCGLineCapButt, kCGLineCapRound, kCGLineCapSquare };
typedef enum CGLineCap CGLineCap;
enum CGPathDrawingMode { kCGPathFill, kCGPathEOFill, kCGPathStroke, kCGPathFillStroke, kCGPathEOFillStroke };
typedef enum CGPathDrawingMode CGPathDrawingMode;
CG_EXTERN void CGContextSaveGState(CGContextRef c);
CG_EXTERN void CGContextSetLineWidth(CGContextRef c, float width);
CG_EXTERN void CGContextFillRect(CGContextRef c, CGRect rect);
CG_EXTERN void CGContextConcatCTM(CGContextRef c, CGAffineTransform transform);
#endif
