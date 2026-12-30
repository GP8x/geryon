/* Mach-O's __cfstring, __constructor and __destructor sections, for the CFStrings and Mach-O
   Constructor/Destructor analyzers. The CFStrings are clang's own, no CoreFoundation needed: ones
   the analyzer's label keeps whole, ones it drops characters from, its whitespace-only and empty
   cases, two strings that give the same label, labels Ghidra refuses (an invalid character, and
   one past the 2,000 characters a symbol name may have) and a UTF-16 one (in __ustring, which the
   analyzer reads as a C string). The constructor and destructor sections hold function pointers,
   the destructors' with a 4-byte tail no pointer fits in. Built for the Mach-O targets only. */
#include "corpus.h"

typedef const struct __CFString *CFStringRef;
#define CFSTR(s) ((CFStringRef)__builtin___CFStringMakeConstantString(s))
#define X10(s) s s s s s s s s s s

static CFStringRef const strings[] = {
    CFSTR("hello"),
    CFSTR("Hello, world!\n"),
    CFSTR("tab\there\r\n"),
    CFSTR(""),
    CFSTR("\t\t"),
    CFSTR("\n"),
    CFSTR("\r\r\r"),
    CFSTR("   "),
    CFSTR("\x01\x01"),
    CFSTR(" \t\n"),
    CFSTR("a b"),
    CFSTR("ab"),
    CFSTR("rub\x7fout"),
    CFSTR(X10(X10(X10("ab")))),
    CFSTR("Grüße"),
};

NOINLINE static void setup(void) { SINK(1); }
NOINLINE static void setup_more(void) { SINK(2); }
NOINLINE static void teardown(void) { SINK(3); }

typedef void (*hook)(void);
USED __attribute__((section("__DATA,__constructor"))) static hook constructors[] = {setup, setup_more};
USED __attribute__((section("__DATA,__destructor"))) static struct {
  hook first;
  u32 tail;
} __attribute__((packed)) destructors = {teardown, 7};

int corpus_main(int n) {
  SINK(strings[(unsigned)n % (sizeof strings / sizeof strings[0])]);
  SINK(constructors[n & 1]);
  SINK(destructors.tail);
  return n;
}
