// Namespaces, overloading (distinct mangled names), operator overloading and static members.
#include "corpus.h"

namespace geom {
namespace detail {
NOINLINE inline int clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
}  // namespace detail

struct Vec2 {
  int x, y;
  static int instances;
  Vec2(int x_, int y_) : x(x_), y(y_) { ++instances; }
  Vec2 operator+(const Vec2 &o) const { return {x + o.x, y + o.y}; }
  Vec2 &operator*=(int k) {
    x *= k;
    y *= k;
    return *this;
  }
  bool operator==(const Vec2 &o) const { return x == o.x && y == o.y; }
  int operator[](int i) const { return i ? y : x; }
};
int Vec2::instances = 0;

NOINLINE int length2(const Vec2 &v) { return v.x * v.x + v.y * v.y; }
NOINLINE int length2(int x, int y) { return length2(Vec2(x, y)); }
NOINLINE double length2(double x, double y) { return x * x + y * y; }
}  // namespace geom

extern "C" int corpus_main(int n) {
  geom::Vec2 a(n, 2), b(3, n);
  geom::Vec2 c = a + b;
  c *= 2;
  SINK(geom::length2(1.5, 2.5));
  SINK(c == a);
  SINK(geom::detail::clamp(n, 0, 10));
  return geom::length2(c) + geom::length2(n, n) + c[1] + geom::Vec2::instances;
}
