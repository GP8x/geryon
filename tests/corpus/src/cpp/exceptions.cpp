// throw/catch, rethrow, RAII destructors during unwinding, noexcept: exception tables.
#include <stdexcept>

#include "corpus.h"

struct Guard {
  explicit Guard(int *c) : count(c) { ++*count; }
  ~Guard() { --*count; }
  int *count;
};

struct ParseError : std::runtime_error {
  ParseError(const char *what, int where) : std::runtime_error(what), where(where) {}
  int where;
};

NOINLINE static int parse(int n, int *live) {
  Guard g(live);
  if (n < 0) throw ParseError("negative", n);
  if (n > 1000) throw std::out_of_range("too big");
  return n * 2;
}

NOINLINE static int safe_parse(int n, int *live) {
  try {
    return parse(n, live);
  } catch (const ParseError &e) {
    return -e.where;
  } catch (const std::exception &) {
    return -1;
  }
}

NOINLINE static int rethrower(int n, int *live) {
  try {
    return parse(n, live);
  } catch (...) {
    ++*live;
    throw;
  }
}

NOINLINE static int never_throws(int n) noexcept { return n + 1; }

extern "C" int corpus_main(int n) {
  int live = 0;
  SINK(safe_parse(n - 20, &live));
  try {
    SINK(rethrower(n * 1000, &live));
  } catch (...) {
    SINK(live);
  }
  return never_throws(live);
}
