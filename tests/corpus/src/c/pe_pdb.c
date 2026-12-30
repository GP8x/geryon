/* PE + PDB without a Windows SDK: freestanding code linked by lld-link with debug info.
 * Exercises the PDB loader on structs, enums, unions and function signatures. */
typedef unsigned long long u64;

enum colour { RED = 1, GREEN = 2, BLUE = 4 };
struct pixel { unsigned char r, g, b; enum colour tag; };
union value { u64 raw; double d; struct pixel px; };
struct image { int width, height; struct pixel *data; union value meta; };

/* No CRT: the compiler still lowers struct initialisation and copies to memset/memcpy, so
 * supply them, as CRT-less Windows programs do. */
void *memset(void *dst, int c, __SIZE_TYPE__ n) {
  unsigned char *d = dst;
  while (n--) *d++ = (unsigned char)c;
  return dst;
}

void *memcpy(void *dst, const void *src, __SIZE_TYPE__ n) {
  unsigned char *d = dst;
  const unsigned char *s = src;
  while (n--) *d++ = *s++;
  return dst;
}

volatile int pe_input = 3;
volatile long pe_sink;
static struct pixel buffer[16];

__declspec(noinline) static int brightness(const struct pixel *p) { return (p->r * 3 + p->g * 6 + p->b) / 10; }

__declspec(noinline) static long scan(const struct image *img) {
  long total = 0;
  for (int i = 0; i < img->width * img->height; ++i) total += brightness(&img->data[i]);
  return total + (long)img->meta.raw;
}

int entry(void) {
  struct image img = {4, 4, buffer, {.raw = 0x1234}};
  for (int i = 0; i < 16; ++i) buffer[i] = (struct pixel){(unsigned char)(i * pe_input), 2, 3, GREEN};
  pe_sink = scan(&img);
  return 0;
}
