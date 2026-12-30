/* Nested structs, arrays of structs, pointer chasing, pass/return by value and pointer. */
#include "corpus.h"

struct point { int x, y; };
struct rect { struct point origin; struct point size; };
struct node { int value; struct node *next; struct rect bounds; char tag[12]; };
struct big { long a, b, c, d; double e; };

static struct node nodes[4];

NOINLINE static int area(const struct rect *r) { return r->size.x * r->size.y; }

NOINLINE static struct rect grow(struct rect r, int by) {
  r.origin.x -= by;
  r.origin.y -= by;
  r.size.x += 2 * by;
  r.size.y += 2 * by;
  return r;
}

NOINLINE static struct big make_big(int seed) {
  struct big b = {seed, seed * 2L, seed * 3L, seed * 4L, seed / 2.0};
  return b;
}

NOINLINE static int walk(const struct node *n) {
  int total = 0;
  for (; n; n = n->next) total += n->value + area(&n->bounds) + n->tag[0];
  return total;
}

int corpus_main(int n) {
  for (int i = 0; i < 4; ++i) {
    nodes[i].value = n + i;
    nodes[i].next = i < 3 ? &nodes[i + 1] : 0;
    nodes[i].bounds = grow((struct rect){{i, i}, {n, n + 1}}, i);
    nodes[i].tag[0] = (char)('A' + i);
  }
  struct big b = make_big(n);
  SINK(b.a + b.d + (long)b.e);
  return walk(&nodes[0]);
}
