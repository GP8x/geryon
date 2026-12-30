/* Sends through the selector stubs ld64 makes (__objc_stubs) for calls to
 * _objc_msgSend$<selector>, which clang 21 doesn't emit itself, so they're called by name. On
 * its own as an object: Ghidra's message analyzer takes these externals for _objc_msgSend, finds
 * no selector argument and throws (ArrayIndexOutOfBoundsException), ending its decompiles, so
 * nothing else shares the object with them. */
#include "objc_rt.h"

@class Base;
extern volatile long objc_sink;

int stub_doubled(id self) __asm__("_objc_msgSend$doubled");
void stub_setName(id self, const char *name) __asm__("_objc_msgSend$setName:");
int stub_addTo(id self, int a, int b) __asm__("_objc_msgSend$addTo:times:");

int stubs(Base *b) {
  stub_setName(b, "stubbed");
  // A selector reference, so the object has Objective-C sections for the analyzers to look at.
  SEL sel = @selector(doubled);
  objc_sink = *(long *)&sel;
  return stub_doubled(b) + stub_addTo(b, 4, 5);
}
