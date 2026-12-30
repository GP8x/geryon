// Classes, single and multiple inheritance, virtual functions (vtables) and RTTI.
#include <typeinfo>

#include "corpus.h"

struct Shape {
  virtual ~Shape() = default;
  virtual double area() const = 0;
  virtual const char *name() const { return "shape"; }
};

struct Circle : Shape {
  explicit Circle(double r) : r_(r) {}
  double area() const override { return 3.14159 * r_ * r_; }
  const char *name() const override { return "circle"; }
  double r_;
};

struct Rect : Shape {
  Rect(double w, double h) : w_(w), h_(h) {}
  double area() const override { return w_ * h_; }
  double w_, h_;
};

struct Printable {
  virtual ~Printable() = default;
  virtual int print() const = 0;
};

struct LabelledRect : Rect, Printable {
  LabelledRect(double w, double h, int id) : Rect(w, h), id_(id) {}
  int print() const override { return id_ + static_cast<int>(area()); }
  int id_;
};

NOINLINE static double total(Shape *const *shapes, int n) {
  double t = 0;
  for (int i = 0; i < n; ++i) t += shapes[i]->area();
  return t;
}

NOINLINE static int inspect(Shape *s) {
  if (auto *p = dynamic_cast<Printable *>(s)) return p->print();
  return typeid(*s) == typeid(Circle) ? 1 : 2;
}

extern "C" int corpus_main(int n) {
  Circle c(n);
  Rect r(n, 2);
  LabelledRect l(3, n, 7);
  Shape *all[] = {&c, &r, &l};
  SINK(total(all, 3));
  SINK(all[n % 3]->name()[0]);
  return inspect(all[n % 3]);
}
