/* eBPF helper calls by id, made as BPF programs make them, through constant function pointers:
   helpers the language's pspec labels, ones only the eBPF Syscall Functions analyzer's table
   knows (its signatures applied), and ids past its table (named bpf_undef_0x...). Some are
   called twice, from more than one function. Built for the eBPF targets only. */
#include "corpus.h"

struct bpf_map;
struct bpf_dynptr;

#define HELPER(ret, name, id, ...) static ret (*const name)(__VA_ARGS__) = (void *)(id)

HELPER(void *, map_lookup, 1, struct bpf_map *, const void *);
HELPER(long, trace_printk, 6, const char *, unsigned, ...);
HELPER(long, get_xfrm_state, 66, void *, unsigned, void *, unsigned, unsigned long long);
HELPER(long, load_bytes_relative, 68, const void *, unsigned, void *, unsigned, unsigned);
HELPER(void *, skc_lookup_tcp, 99, void *, void *, unsigned, unsigned long long, unsigned long long);
HELPER(long, ringbuf_output, 130, void *, void *, unsigned long long, unsigned long long);
HELPER(long, snprintf_btf, 149, char *, unsigned, void *, unsigned, unsigned long long);
HELPER(void, ringbuf_submit_dynptr, 199, struct bpf_dynptr *, unsigned long long);
HELPER(void *, dynptr_data, 203, const struct bpf_dynptr *, unsigned, unsigned);
HELPER(unsigned long long, ktime_get_tai_ns, 208, void);
HELPER(long, cgrp_storage_delete, 211, struct bpf_map *, void *);
HELPER(long, past_table, 212, int);
HELPER(long, last_id, 1023, int);

static char buffer[64];
static struct bpf_map *map;

NOINLINE static long lookups(int key) {
  void *v = map_lookup(map, &key);
  long r = load_bytes_relative(v, (unsigned)key, buffer, sizeof buffer, 1);
  r += get_xfrm_state(v, 0, buffer, 16, 0);
  return r + (long)skc_lookup_tcp(v, buffer, 12, 0, 0);
}

NOINLINE static long rings(int n) {
  struct bpf_dynptr *p = (struct bpf_dynptr *)buffer;
  long r = ringbuf_output(map, buffer, (unsigned long long)n, 0);
  void *d = dynptr_data(p, 0, 8);
  ringbuf_submit_dynptr(p, 0);
  return r + (d != 0) + snprintf_btf(buffer, sizeof buffer, d, 8, 0);
}

int corpus_main(int n) {
  static const char fmt[] = "n=%d\n";
  long r = lookups(n) + rings(n);
  r += trace_printk(fmt, sizeof fmt, n);
  r += (long)ktime_get_tai_ns();
  r += cgrp_storage_delete(map, buffer);
  r += past_table(n) + last_id(n);
  r += get_xfrm_state(buffer, 1, buffer, 8, 0);
  SINK(r);
  return (int)r;
}
