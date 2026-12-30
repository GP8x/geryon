// PE + PDB from C++ without a Windows SDK or CRT: freestanding code built by clang for
// the MSVC ABI with RTTI and exceptions, linked by lld-link with debug info. Exercises the PDB
// reader's and applicator's C++ records: classes with single, multiple and virtual bases, virtual
// and pure methods, overloads, static and const members, nested types, bit-fields, templates,
// member pointers, references, enum classes, unions, throw and catch.

typedef unsigned long long u64;
typedef __SIZE_TYPE__ size_t;

// What the CRT would supply: the runtime pieces the compiler's code refers to, as stubs.
extern "C" {
int _fltused = 0;
void *memset(void *dst, int c, size_t n) {
  unsigned char *d = static_cast<unsigned char *>(dst);
  while (n--) *d++ = static_cast<unsigned char>(c);
  return dst;
}
void *memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = static_cast<unsigned char *>(dst);
  const unsigned char *s = static_cast<const unsigned char *>(src);
  while (n--) *d++ = *s++;
  return dst;
}
// The exception runtime: never reached, since nothing here throws at run time.
int __CxxFrameHandler3(void *, void *, void *, void *) { return 1; }
int __CxxFrameHandler4(void *, void *, void *, void *) { return 1; }
int __C_specific_handler(void *, void *, void *, void *) { return 1; }
void _CxxThrowException(void *, void *) {
  for (;;) {
  }
}
}

// RTTI's type descriptors point at type_info's vftable, which the CRT would define: a stand-in.
class type_info {
 public:
  virtual ~type_info();
  const char *name() const { return raw; }

 private:
  void *data = nullptr;
  char raw[1] = {0};
};
namespace std {
using ::type_info;
}
extern "C" const void *type_info_vftable[2] = {nullptr, nullptr};
#if defined(_M_IX86)
#pragma comment(linker, "/alternatename:??_7type_info@@6B@=_type_info_vftable")
#else
#pragma comment(linker, "/alternatename:??_7type_info@@6B@=type_info_vftable")
#endif

// RTTI's runtime: dynamic_cast, typeid of a polymorphic object, a pure call.
extern "C" void *__RTDynamicCast(void *object, long, void *, void *, int) { return object; }
extern "C" void *__RTtypeid(void *) { return type_info_vftable; }
extern "C" int _purecall() {
  for (;;) {
  }
}

void operator delete(void *, size_t) noexcept {}
void operator delete(void *) noexcept {}

volatile int pe_input = 3;
volatile long pe_sink;

namespace geometry {

enum class Axis : unsigned char { X = 1, Y = 2, Z = 4 };

struct Flags {
  unsigned visible : 1;
  unsigned layer : 4;
  unsigned : 0;
  signed weight : 7;
  Axis axis;
};

union Packed {
  u64 raw;
  struct {
    unsigned lo, hi;
  } parts;
  double real;
};

class Shape {
 public:
  enum Kind { Circle, Square, Composite };
  struct Bounds {
    int x0, y0, x1, y1;
  };

  explicit Shape(Kind k) : kind_(k), id_(++count_) {}
  virtual ~Shape() {}
  virtual long area() const = 0;
  virtual const char *label() const { return "shape"; }
  Kind kind() const { return kind_; }
  static int count() { return count_; }

 protected:
  Kind kind_;
  Bounds bounds_ = {0, 0, 0, 0};

 private:
  int id_;
  static int count_;
  friend long total_area(Shape **shapes, int n);
};
int Shape::count_ = 0;

class Circle : public Shape {
 public:
  explicit Circle(int r) : Shape(Shape::Circle), radius_(r) {}
  long area() const override { return 3L * radius_ * radius_; }
  const char *label() const override { return "circle"; }
  int radius() const { return radius_; }
  int radius(int scale) const { return radius_ * scale; }

 private:
  int radius_;
};

class Square final : public Shape {
 public:
  explicit Square(int side) : Shape(Shape::Square), side_(side) {}
  long area() const override { return static_cast<long>(side_) * side_; }

 private:
  int side_;
  Flags flags_ = {1, 3, -2, Axis::Y};
};

struct Named {
  virtual ~Named() {}
  virtual const char *name() const { return "named"; }
  char tag[8] = {'n', 'a', 'm', 'e', 'd', 0, 0, 0};
};

class Badge : public Circle, public Named {
 public:
  Badge(int r, int level) : Circle(r), level_(level) {}
  const char *name() const override { return "badge"; }
  long area() const override { return Circle::area() + level_; }

 private:
  int level_;
};

// Virtual inheritance: a diamond.
struct Base {
  virtual ~Base() {}
  int base_value = 7;
};
struct Left : virtual Base {
  int left = 1;
};
struct Right : virtual Base {
  int right = 2;
};
struct Diamond : Left, Right {
  int bottom = 3;
  int sum() const { return left + right + bottom + base_value; }
};

long total_area(Shape **shapes, int n) {
  long total = 0;
  for (int i = 0; i < n; ++i) total += shapes[i]->area() + shapes[i]->id_;
  return total;
}

}  // namespace geometry

template <typename T, int N>
struct Ring {
  T items[N];
  int head = 0;
  void push(const T &v) {
    items[head] = v;
    head = (head + 1) % N;
  }
  T sum() const {
    T total = T();
    for (int i = 0; i < N; ++i) total += items[i];
    return total;
  }
};

struct Error {
  int code;
  const char *what;
};

__declspec(noinline) static int may_fail(int v) {
  if (v < 0) throw Error{v, "negative"};
  if (v > 1000) throw v;
  return v * 2;
}

__declspec(noinline) static int guarded(int v) {
  try {
    return may_fail(v);
  } catch (const Error &e) {
    return e.code;
  } catch (int code) {
    return -code;
  } catch (...) {
    return 0;
  }
}

struct Counter {
  int value = 0;
  int bump(int by) { return value += by; }
  int peek() const { return value; }
};

__declspec(noinline) static int through_pointers(Counter &c, int Counter::*field, int (Counter::*method)(int), int &&extra) {
  (c.*method)(extra);
  return c.*field;
}

using Callback = long (*)(const geometry::Shape &);

__declspec(noinline) static long call(Callback cb, const geometry::Shape &s) { return cb(s); }

static long shape_area(const geometry::Shape &s) { return s.area(); }

int entry() {
  geometry::Circle circle(pe_input);
  geometry::Square square(pe_input + 1);
  geometry::Badge badge(2, pe_input);
  geometry::Shape *shapes[] = {&circle, &square, &badge};
  long total = geometry::total_area(shapes, 3);
  geometry::Diamond diamond;
  total += diamond.sum();
  Ring<long, 4> ring;
  for (int i = 0; i < 4; ++i) ring.push(i * pe_input);
  total += ring.sum();
  Ring<short, 3> small{};
  small.push(static_cast<short>(pe_input));
  total += small.sum();
  total += guarded(pe_input) + guarded(-pe_input);
  Counter counter;
  total += through_pointers(counter, &Counter::value, &Counter::bump, pe_input + 0);
  total += call(shape_area, circle);
  geometry::Packed packed;
  packed.raw = static_cast<u64>(total);
  total += packed.parts.hi;
  total += dynamic_cast<geometry::Named *>(static_cast<geometry::Shape *>(&badge)) != nullptr;
  total += typeid(square).name()[0];
  pe_sink = total + geometry::Shape::count();
  return 0;
}
