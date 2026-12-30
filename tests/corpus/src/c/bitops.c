/* Shifts, rotates, bit counts and 64-bit arithmetic, which becomes helper calls on 32-bit
 * targets. */
#include "corpus.h"

typedef unsigned long long u64;

NOINLINE static unsigned rotl32(unsigned x, int k) { return (x << (k & 31)) | (x >> ((32 - k) & 31)); }
NOINLINE static u64 rotr64(u64 x, int k) { return (x >> (k & 63)) | (x << ((64 - k) & 63)); }
NOINLINE static int bits(u64 x) { return __builtin_popcountll(x) + (x ? __builtin_ctzll(x) : 0); }
NOINLINE static u64 mulmod(u64 a, u64 b, u64 m) { return m ? (a * b) % m : 0; }
NOINLINE static long long sdiv(long long a, long long b) { return b ? a / b : 0; }
NOINLINE static unsigned bswap(unsigned x) { return __builtin_bswap32(x); }
NOINLINE static int sign_extend(unsigned v, int bits_) { return (int)(v << (32 - bits_)) >> (32 - bits_); }

int corpus_main(int n) {
  u64 big = 0x0123456789abcdefULL * (u64)n;
  SINK(rotl32((unsigned)n, n));
  SINK(rotr64(big, n));
  SINK(mulmod(big, 0xfedcba9876543210ULL, 1000000007ULL));
  SINK(sdiv((long long)big, -7));
  SINK(bswap((unsigned)big));
  SINK(sign_extend((unsigned)n, 5));
  return bits(big);
}
