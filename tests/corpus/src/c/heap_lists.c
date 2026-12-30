/* Heap allocation, a linked list, a growable array and memcpy/memset. */
#include "corpus.h"

struct item { int key; char label[16]; struct item *next; };
struct vec { int *data; size_t len, cap; };

NOINLINE static struct item *push(struct item *head, int key) {
  struct item *it = malloc(sizeof *it);
  if (!it) return head;
  it->key = key;
  memset(it->label, 0, sizeof it->label);
  memcpy(it->label, "item", 4);
  it->next = head;
  return it;
}

NOINLINE static void vec_push(struct vec *v, int x) {
  if (v->len == v->cap) {
    size_t cap = v->cap ? v->cap * 2 : 4;
    int *p = realloc(v->data, cap * sizeof *p);
    if (!p) return;
    v->data = p;
    v->cap = cap;
  }
  v->data[v->len++] = x;
}

NOINLINE static int drain(struct item *head) {
  int sum = 0;
  while (head) {
    struct item *next = head->next;
    sum += head->key;
    free(head);
    head = next;
  }
  return sum;
}

int corpus_main(int n) {
  struct item *head = 0;
  struct vec v = {0, 0, 0};
  for (int i = 0; i < n; ++i) {
    head = push(head, i);
    vec_push(&v, i * i);
  }
  SINK(v.len ? v.data[v.len - 1] : 0);
  free(v.data);
  return drain(head);
}
