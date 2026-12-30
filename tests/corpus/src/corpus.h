/* Shared by every corpus program. The programs are compiled for many targets
 * and analysed by Ghidra, never run. CORPUS_INPUT and CORPUS_SINK keep the optimiser from
 * folding computations away, so the code that reaches the binary is the code written. */
#ifndef CORPUS_H
#define CORPUS_H

/* Fixed widths that also hold on 16-bit-int targets such as MSP430 and AVR. */
typedef __UINT32_TYPE__ u32;
typedef __INT32_TYPE__ i32;

#define NOINLINE __attribute__((noinline))
#define USED __attribute__((used))

#ifdef GERYON_FREESTANDING
typedef __SIZE_TYPE__ size_t;
#define CORPUS_HOSTED 0
#else
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CORPUS_HOSTED 1
#endif

#ifdef __cplusplus
extern "C" {
#endif
extern volatile int corpus_input;
extern volatile long corpus_sink;
int corpus_main(int n);
#ifdef __cplusplus
}
#endif

#define CORPUS_INPUT (corpus_input)
#define SINK(x) (corpus_sink = (long)(x))

#endif
