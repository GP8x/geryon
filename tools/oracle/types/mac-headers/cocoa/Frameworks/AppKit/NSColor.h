/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __APPKIT_NSCOLOR_H__
#define __APPKIT_NSCOLOR_H__
#import <Foundation/NSObject.h>
#import <AppKit/AppKitDefines.h>
@interface NSColor : NSObject <NSCopying>
+ (NSColor *)colorWithCalibratedRed:(CGFloat)red green:(CGFloat)green blue:(CGFloat)blue alpha:(CGFloat)alpha;
- (void)set;
@end
typedef struct { CGFloat red; CGFloat green; CGFloat blue; CGFloat alpha; } NSColorComponents;
APPKIT_EXTERN NSString *NSSystemColorsDidChangeNotification;
#endif
