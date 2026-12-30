/* Message sends of each kind for the objc family: to classes and instances, to the
 * results of other sends and to instance variables, with integer, string, CFString, selector,
 * structure and object arguments; struct and floating returns (stret, fpret and fp2ret on
 * x86-64); sends to super (objc_msgSendSuper2); and to a class only the stub libobjc defines
 * (ExtObject). Included by app.m after classes.m, whose declarations it uses; stubs.m has the
 * sends through the selector stubs. */

volatile long objc_sink;

/* Only the stub libobjc defines it: its methods aren't in the program. */
__attribute__((objc_root_class))
@interface ExtObject
+ (id)alloc;
- (id)init;
+ (id)shared;
- (int)ping:(int)n;
- (void)attach:(id)other;
@end

/* A subclass of the outside class, its superclass an external symbol. Only outside() sends to
 * ExtObject: Ghidra lays its methods down in the EXTERNAL block in the order its decompiler threads
 * reach them, so sends from two functions would race. */
@interface Local : ExtObject {
  Base *owner;
  int hits;
}
- (int)ping:(int)n;
- (void)remember:(Base *)b;
@end

@implementation Local
- (int)ping:(int)n {
  hits += n;
  return hits + [owner addTo:n times:2];
}
- (void)remember:(Base *)b {
  owner = b;
  [owner reset];
  [self attach:b];
}
@end

NOINLINE int make_and_use(int n) {
  Base *b = [[Base alloc] init];
  [b setName:"first"];
  int r = [b addTo:n times:3];
  [b reset];
  Square *s = [[Square alloc] initWithSide:2.5];
  r += (int)[s area];
  r += [Square sides];
  r += [Base version];
  r += [s doubled];
  Point2 p = {n, r};
  [s drawAt:p scale:1.5f];
  return r + [b isEqualTo:s];
}

NOINLINE long chains(const char *name) {
  Base *b = [Base named:name];
  const char *again = [[Base named:[b name]] name];
  id copy = [b perform:@selector(reset) with:b];
  [b log:CFSTR("chained") count:2];
  [b log:CFSTR("\\escaped") count:3];
  [copy setPeer:[b peer]];
  return (long)again + [b ratio];
}

NOINLINE double returns(Base *b) {
  Point2 c = [b corner];
  Rect4 r = [b bounds];
  long double ld = [b precise];
  _Complex long double w = [b wave];
  return c.x + r.w + (double)ld + (double)__real__ w;
}

NOINLINE int outside(int n) {
  ExtObject *e = [ExtObject shared];
  int r = [e ping:n];
  [e attach:[ExtObject shared]];
  Local *l = [[Local alloc] init];
  [l remember:[Base named:"owner"]];
  return r + [l ping:n + 1];
}

int stubs(Base *b);

/* Sent through message refs with -fobjc-dispatch-method=mixed (Square's count sends to super). */
NOINLINE unsigned long fixups(Base *b, Square *s) {
  return [b count] + [b hash] + [s length] + [b isEqual:s];
}


void start(void) {
  SINK(make_and_use(7));
  SINK(chains("chain"));
  SINK(returns([Base named:"r"]));
  SINK(outside(3));
  SINK(stubs([[Base alloc] init]));
  SINK(fixups([Base named:"f"], [[Square alloc] initWithSide:1.0]));
  for (;;) {
  }
}
