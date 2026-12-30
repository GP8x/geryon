/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __CGGEOMETRY_H__
#define __CGGEOMETRY_H__
#include "CGBase.h"
struct CGPoint { float x; float y; };
typedef struct CGPoint CGPoint;
struct CGSize { float width; float height; };
typedef struct CGSize CGSize;
struct CGRect { CGPoint origin; CGSize size; };
typedef struct CGRect CGRect;
enum CGRectEdge { CGRectMinXEdge, CGRectMinYEdge, CGRectMaxXEdge, CGRectMaxYEdge };
typedef enum CGRectEdge CGRectEdge;
CG_EXTERN const CGPoint CGPointZero;
CG_EXTERN const CGRect CGRectZero;
CG_EXTERN float CGRectGetMinX(CGRect rect);
CG_EXTERN CGRect CGRectInset(CGRect rect, float dx, float dy);
CG_EXTERN void CGRectDivide(CGRect rect, CGRect *slice, CGRect *remainder, float amount, CGRectEdge edge);
CG_INLINE CGPoint CGPointMake(float x, float y) { CGPoint p; p.x = x; p.y = y; return p; }
#endif
