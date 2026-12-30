/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __FOUNDATION_NSSTRING_H__
#define __FOUNDATION_NSSTRING_H__
#import <Foundation/NSObject.h>
#import <Foundation/NSRange.h>
#include <stdarg.h>
typedef unsigned short unichar;
@class NSData, NSArray, NSDictionary, NSCharacterSet, NSURL, NSError, NSLocale;
enum {
  NSCaseInsensitiveSearch = 1, NSLiteralSearch = 2, NSBackwardsSearch = 4, NSAnchoredSearch = 8,
  NSNumericSearch = 64, NSDiacriticInsensitiveSearch = 128, NSWidthInsensitiveSearch = 256, NSForcedOrderingSearch = 512
};
typedef NSUInteger NSStringCompareOptions;
enum {
  NSASCIIStringEncoding = 1, NSNEXTSTEPStringEncoding = 2, NSJapaneseEUCStringEncoding = 3, NSUTF8StringEncoding = 4,
  NSISOLatin1StringEncoding = 5, NSSymbolStringEncoding = 6, NSNonLossyASCIIStringEncoding = 7, NSShiftJISStringEncoding = 8,
  NSUnicodeStringEncoding = 10, NSWindowsCP1252StringEncoding = 12, NSMacOSRomanStringEncoding = 30,
  NSUTF16BigEndianStringEncoding = 0x90000100, NSUTF16LittleEndianStringEncoding = 0x94000100
};
typedef NSUInteger NSStringEncoding;
@interface NSString : NSObject <NSCopying>
- (NSUInteger)length;
- (unichar)characterAtIndex:(NSUInteger)index;
@end
@interface NSString (NSStringExtensionMethods)
- (NSComparisonResult)compare:(NSString *)string options:(NSStringCompareOptions)mask range:(NSRange)compareRange;
- (const char *)UTF8String;
+ (id)stringWithFormat:(NSString *)format, ...;
@end
@interface NSMutableString : NSString
- (void)replaceCharactersInRange:(NSRange)range withString:(NSString *)aString;
@end
FOUNDATION_EXPORT NSString *const NSParseErrorException;
FOUNDATION_EXPORT NSString *const NSCharacterConversionException;
#endif
