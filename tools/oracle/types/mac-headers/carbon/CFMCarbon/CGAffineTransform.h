/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __CGAFFINETRANSFORM_H__
#define __CGAFFINETRANSFORM_H__
#include "CGGeometry.h"
struct CGAffineTransform { float a, b, c, d; float tx, ty; };
typedef struct CGAffineTransform CGAffineTransform;
CG_EXTERN const CGAffineTransform CGAffineTransformIdentity;
CG_EXTERN CGAffineTransform CGAffineTransformMake(float a, float b, float c, float d, float tx, float ty);
CG_EXTERN CGPoint CGPointApplyAffineTransform(CGPoint point, CGAffineTransform t);
#endif
