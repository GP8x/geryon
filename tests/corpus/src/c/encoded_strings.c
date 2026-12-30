/* Benign stand-in: strings stored XOR-encoded and decoded at run time, the way
 * malware hides them. The encoded bytes spell harmless messages. */
#include "corpus.h"

static const unsigned char secret1[] = {0x1d, 0x30, 0x39, 0x39, 0x3a, 0x75, 0x22, 0x3a, 0x27, 0x39, 0x31, 0x55};  /* "Hello world" ^ 0x55 */
static const unsigned char secret2[] = {0x12, 0x3b, 0x2c, 0x3f, 0x7a, 0x3b, 0x7a, 0x34, 0x33, 0x39, 0x3f, 0x7a, 0x3e, 0x3b, 0x23, 0x5a};  /* "Have a nice day" ^ 0x5a */

NOINLINE static void decode(char *out, const unsigned char *in, size_t n, unsigned char key) {
  for (size_t i = 0; i < n; ++i) out[i] = (char)(in[i] ^ key);
}

NOINLINE static void rc4ish(unsigned char *buf, size_t n, unsigned seed) {
  unsigned char s[64];
  for (int i = 0; i < 64; ++i) s[i] = (unsigned char)(i * 7 + seed);
  unsigned char j = 0;
  for (size_t i = 0; i < n; ++i) {
    j = (unsigned char)(j + s[i & 63]);
    unsigned char t = s[i & 63];
    s[i & 63] = s[j & 63];
    s[j & 63] = t;
    buf[i] ^= s[(s[i & 63] + s[j & 63]) & 63];
  }
}

int corpus_main(int n) {
  char a[sizeof secret1], b[sizeof secret2];
  decode(a, secret1, sizeof secret1, 0x55);
  decode(b, secret2, sizeof secret2, 0x5a);
  rc4ish((unsigned char *)b, sizeof b - 1, (unsigned)n);
#if CORPUS_HOSTED
  puts(a);
#endif
  return a[0] + b[0];
}
