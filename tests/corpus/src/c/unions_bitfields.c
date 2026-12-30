/* Unions, bit fields and packed structs: layouts the type recovery has to get right. */
#include "corpus.h"

struct flags {
  unsigned ready : 1;
  unsigned mode : 3;
  unsigned count : 12;
  signed delta : 8;
  unsigned : 0;
  unsigned high : 4;
};

union number { int i; float f; unsigned char bytes[4]; };

struct __attribute__((packed)) header {
  unsigned char kind;
  unsigned int length;
  unsigned short checksum;
};

struct tagged { int kind; union { long l; double d; char s[8]; } u; };

NOINLINE static int pack(int n) {
  struct flags f = {0};
  f.ready = n & 1;
  f.mode = (unsigned)(n >> 1) & 7;
  f.count = (unsigned)n * 3u;
  f.delta = (signed char)(-n);
  f.high = 9;
  return (int)(f.ready + f.mode + f.count + f.delta + f.high);
}

NOINLINE static unsigned char low_byte(float v) {
  union number u;
  u.f = v;
  return u.bytes[0];
}

NOINLINE static unsigned header_sum(const struct header *h) { return h->kind + h->length + h->checksum; }

NOINLINE static long tagged_value(const struct tagged *t) {
  switch (t->kind) {
    case 0: return t->u.l;
    case 1: return (long)t->u.d;
    default: return t->u.s[0];
  }
}

int corpus_main(int n) {
  struct header h = {(unsigned char)n, (unsigned)n * 100u, 0xbeef};
  struct tagged t = {n % 3, {.l = n * 1000L}};
  SINK(low_byte((float)n));
  SINK(header_sum(&h));
  SINK(tagged_value(&t));
  return pack(n);
}
