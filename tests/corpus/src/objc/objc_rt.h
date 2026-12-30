/* The little of the Objective-C runtime the objc family needs, as there's no Apple SDK here:
 * the types the compiler expects, the CFString literal builtin, and the selector
 * stubs ld64 makes (__objc_stubs) for calls to _objc_msgSend$<selector>, which clang 21 doesn't
 * emit itself, so they're called by name. The functions are exported by libobjc.tbd. */
#ifndef OBJC_RT_H
#define OBJC_RT_H

typedef signed char BOOL;
typedef struct objc_class *Class;
typedef struct objc_object {
  Class isa;
} *id;
typedef struct objc_selector *SEL;
typedef const struct __CFString *CFStringRef;
typedef __SIZE_TYPE__ size_t;

#define YES ((BOOL)1)
#define NO ((BOOL)0)
#define nil ((id)0)
#define CFSTR(s) ((CFStringRef)__builtin___CFStringMakeConstantString("" s ""))
#define NOINLINE __attribute__((noinline))

void *malloc(size_t);
void free(void *);
id objc_getProperty(id self, SEL _cmd, long offset, BOOL atomic);
void objc_setProperty(id self, SEL _cmd, long offset, id value, BOOL atomic, signed char copy);

/* What the program leaves to be read, so the optimiser keeps it. */
extern volatile long objc_sink;
#define SINK(x) (objc_sink = (long)(x))

#endif
