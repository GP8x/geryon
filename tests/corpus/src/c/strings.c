/* Strings in several encodings and string tables, plus a hand-written strlen so the
 * freestanding builds still reference them. */
#include "corpus.h"

typedef __CHAR16_TYPE__ c16;
typedef __CHAR32_TYPE__ c32;

static const char *const greetings[] = {"hello", "bonjour", "hola", "guten tag", "ciao", "olá"};
static const char utf8[] = "Grüße aus Γεράκι — 日本語";
static const c16 utf16[] = u"UTF-16: Ελληνικά and Кириллица";
static const c32 utf32[] = U"UTF-32: 🐉 dragon";
static const __WCHAR_TYPE__ wide[] = L"wide string literal";
static const char escaped[] = "tab\there\nnewline \"quoted\" \\ backslash";

NOINLINE static size_t len8(const char *s) {
  size_t n = 0;
  while (s[n]) ++n;
  return n;
}

NOINLINE static size_t len16(const c16 *s) {
  size_t n = 0;
  while (s[n]) ++n;
  return n;
}

NOINLINE static size_t len32(const c32 *s) {
  size_t n = 0;
  while (s[n]) ++n;
  return n;
}

int corpus_main(int n) {
  size_t total = len8(greetings[n % 6]) + len8(utf8) + len16(utf16) + len32(utf32) + len8(escaped);
  SINK(wide[n % 5]);
#if CORPUS_HOSTED
  printf("%s %zu\n", greetings[n % 6], total);
#endif
  return (int)total;
}
