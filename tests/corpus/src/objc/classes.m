/* Objective-C 2 classes for the objc family: a root class with instance variables of
 * every kind of type encoding, properties, class and instance methods; a subclass adopting a
 * protocol that inherits another, with required and optional methods of both kinds; categories
 * on each, one adopting a protocol, one with a property. Methods take and return what the
 * type-encoding parser reads (structures, unions, arrays, bit fields, qualifiers, blocks) and the
 * x86-64 stret, fpret and fp2ret returns. */
#include "objc_rt.h"

typedef struct {
  int x, y;
} Point2;
typedef struct {
  double x, y, w, h;
} Rect4;
typedef union {
  int i;
  float f;
} Num;
typedef struct {
  unsigned lo : 4, hi : 12;
  char tag[3];
} Packed;

@protocol Named
- (const char *)name;
@property(readonly) int tag;
@optional
- (void)setName:(const char *)name;
+ (id)named:(const char *)name;
@end

@protocol Shape <Named>
- (double)area;
+ (int)sides;
@optional
- (double)perimeter;
+ (BOOL)isRegular;
- (oneway void)fire;
- (void)fill:(inout int *)totals into:(out Point2 *)at from:(in const char *)text;
@end

__attribute__((objc_root_class))
@interface Base <Named> {
  Class isa;
  int _tag;
  const char *_name;
  double ratio;
  Point2 origin;
  Num num;
  unsigned flagA : 1;
  unsigned flagB : 3;
  char buffer[8];
  id peer;
  SEL action;
  Class kind;
  long long big;
  unsigned short small;
  unsigned char byte;
  float scale;
  BOOL enabled;
  _Bool truth;
  void *opaque;
  Base *next;
  id<Named> named;
  Point2 *where;
  int (*callback)(int);
  Packed packed;
  long counts[2][3];
}
@property(readonly) int tag;
@property(nonatomic, assign) double ratio;
@property(nonatomic) Point2 origin;
@property(atomic, retain) id peer;
@property(nonatomic, copy) id label;
+ (id)alloc;
+ (id)named:(const char *)name;
+ (Class)class;
- (id)init;
- (const char *)name;
- (void)setName:(const char *)name;
- (int)addTo:(int)a times:(int)b;
- (void)reset;
- (Point2)corner;
- (Rect4)bounds;
- (long double)precise;
- (_Complex long double)wave;
- (Num)number:(Num)n packed:(Packed)p;
- (void)each:(void (^)(int))fn;
- (id)perform:(SEL)sel with:(id)arg;
- (void)log:(CFStringRef)text count:(unsigned long)n;
- (BOOL)isEqualTo:(Base *)other;
/* Selectors mixed dispatch sends through message refs (objc_msgSend_fixup). */
- (unsigned long)count;
- (unsigned long)hash;
- (unsigned long)length;
- (BOOL)isEqual:(id)other;
@end

@interface Square : Base <Shape> {
  double side;
}
- (id)initWithSide:(double)s;
@end

@interface Base (Extras)
@property(nonatomic, readonly) int doubled;
+ (int)version;
- (int)doubled;
@end

@interface Square (Drawing) <Named>
- (void)drawAt:(Point2)p scale:(float)s;
@end

@implementation Base
@synthesize tag = _tag;
@synthesize ratio, origin, peer;
@synthesize label = _label_storage;

+ (id)alloc {
  Class *obj = malloc(64);
  *obj = (Class)self;
  return (id)obj;
}
+ (id)named:(const char *)name {
  Base *b = [[self alloc] init];
  [b setName:name];
  return b;
}
+ (Class)class {
  return self;
}
- (id)init {
  _tag = 7;
  ratio = 1.5;
  return self;
}
- (const char *)name {
  return _name;
}
- (void)setName:(const char *)name {
  _name = name;
}
- (int)addTo:(int)a times:(int)b {
  return (a + _tag) * b;
}
- (void)reset {
  _tag = 0;
  flagA = 1;
  flagB = 5;
}
- (Point2)corner {
  return origin;
}
- (Rect4)bounds {
  Rect4 r = {origin.x, origin.y, ratio, scale};
  return r;
}
- (long double)precise {
  return (long double)ratio * 3;
}
- (_Complex long double)wave {
  return ratio;
}
- (Num)number:(Num)n packed:(Packed)p {
  n.i += p.lo + p.hi;
  return n;
}
- (void)each:(void (^)(int))fn {
  for (int i = 0; i < _tag; i++) fn(i);
}
- (id)perform:(SEL)sel with:(id)arg {
  action = sel;
  peer = arg;
  return self;
}
- (void)log:(CFStringRef)text count:(unsigned long)n {
  SINK(text);
  SINK(n);
}
- (BOOL)isEqualTo:(Base *)other {
  return other->_tag == _tag;
}
- (unsigned long)count {
  return (unsigned long)_tag;
}
- (unsigned long)hash {
  return (unsigned long)_tag * 31;
}
- (unsigned long)length {
  return 8;
}
- (BOOL)isEqual:(id)other {
  return (id)self == other;
}
@end

@implementation Square
- (id)initWithSide:(double)s {
  self = [super init];
  side = s;
  return self;
}
- (double)area {
  return side * side;
}
+ (int)sides {
  return 4;
}
- (double)perimeter {
  return 4 * side;
}
+ (BOOL)isRegular {
  return YES;
}
- (oneway void)fire {
  [super reset];
}
- (void)fill:(inout int *)totals into:(out Point2 *)at from:(in const char *)text {
  totals[0] += text[0];
  *at = [super corner];
}
- (const char *)name {
  return [super name];
}
- (unsigned long)count {
  return [super count] + (unsigned long)side;
}
- (Rect4)bounds {
  Rect4 r = [super bounds];
  r.w = side;
  return r;
}
@end

@implementation Base (Extras)
+ (int)version {
  return 3;
}
- (int)doubled {
  return _tag * 2;
}
@end

@implementation Square (Drawing)
- (void)drawAt:(Point2)p scale:(float)s {
  SINK(p.x * s + side);
}
@end
