/* Objective-C 1 (the fragile runtime's __OBJC segment) for the objc family: modules,
 * symbol tables, classes and metaclasses with instance variables and method lists, a category,
 * a protocol and message sends. Ghidra 12.2's Objc1Constants.isObjectiveC looks for a block named
 * OBJC_SECTION_ (it tests the section names' values for the prefix their field names have), so
 * built with -DOBJC1_MARKER the program gets one, an empty section of that name. */
#include "objc_rt.h"

volatile long objc_sink;

typedef struct {
  short w, h;
} Size2;

@protocol Counter
- (int)count;
+ (id)counter;
@end

__attribute__((objc_root_class))
@interface Thing <Counter> {
  Class isa;
  int count;
  const char *title;
  Size2 size;
  id other;
  double weight;
}
+ (id)alloc;
+ (id)counter;
- (id)init;
- (int)count;
- (void)setTitle:(const char *)t size:(Size2)s;
- (double)weigh:(double)scale;
@end

@interface Box : Thing {
  Thing *inside;
}
- (void)put:(Thing *)t;
@end

@interface Thing (Labels)
- (const char *)title;
+ (int)labels;
@end

@implementation Thing
+ (id)alloc {
  Class *obj = malloc(64);
  *obj = (Class)self;
  return (id)obj;
}
+ (id)counter {
  return [[self alloc] init];
}
- (id)init {
  count = 1;
  return self;
}
- (int)count {
  return count;
}
- (void)setTitle:(const char *)t size:(Size2)s {
  title = t;
  size = s;
}
- (double)weigh:(double)scale {
  return weight * scale;
}
@end

@implementation Box
- (void)put:(Thing *)t {
  inside = t;
  [super setTitle:"box" size:(Size2){2, 3}];
  [t setTitle:"inside" size:(Size2){1, 1}];
}
- (int)count {
  return [super count] + [inside count];
}
@end

@implementation Thing (Labels)
- (const char *)title {
  return title;
}
+ (int)labels {
  return 2;
}
@end

void start(void) {
  Box *b = [[Box alloc] init];
  [b put:[Thing counter]];
  SINK([b count] + [Thing labels]);
  SINK([b weigh:2.0]);
  SINK([b title]);
  for (;;) {
  }
}

#ifdef OBJC1_MARKER
__asm__(".section __OBJC,OBJC_SECTION_,regular,no_dead_strip\n.long 0\n");
#endif
