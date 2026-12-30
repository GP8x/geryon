// The Itanium C++ ABI's harder shapes for class recovery: virtual and diamond
// inheritance (VTTs, construction vtables, virtual base offsets, virtual thunks), a polymorphic
// class whose first base isn't, a base from the C++ library (std::runtime_error: an imported
// typeinfo where libstdc++ is shared), a class template, a class in an anonymous namespace (its
// typeinfo name starts with '*'), an abstract base, a deleted virtual function and a covariant
// return. Built with and without RTTI: without, only the thrown class keeps a typeinfo.
#include <stdexcept>
#include <typeinfo>

#include "corpus.h"

namespace zoo {

struct Animal {  // the virtual base of the diamond
  explicit Animal(int legs) : legs_(legs) {}
  virtual ~Animal() {}
  virtual int legs() const { return legs_; }
  virtual const char *sound() const = 0;
  virtual Animal *self() { return this; }
  int legs_;
};

struct Mammal : virtual Animal {
  Mammal() : Animal(4), fur_(1) {}
  const char *sound() const override { return "..."; }
  virtual int fur() const { return fur_; }
  int fur_;
};

struct Winged : virtual Animal {
  Winged() : Animal(2), span_(3) {}
  const char *sound() const override { return "flap"; }
  virtual int span() const { return span_; }
  int span_;
};

struct Bat final : Mammal, Winged {  // one Animal between them
  Bat() : Animal(2) {}
  const char *sound() const override { return "squeak"; }
  int legs() const override { return 2; }
  int span() const override { return span_ * 2 + fur_; }
  Bat *self() override { return this; }  // covariant through a virtual base
};

struct Tag {  // not polymorphic: the derived class gets a vptr of its own first
  int tag = 7;
};

struct Tagged : Tag, Animal {
  Tagged() : Animal(0) {}
  const char *sound() const override { return "beep"; }
};

class ZooError : public std::runtime_error {  // a base from the C++ library
 public:
  ZooError(const char *what, int code) : std::runtime_error(what), code_(code) {}
  int code() const noexcept { return code_; }

 private:
  int code_;
};

template <typename T>
struct Cage : Animal {
  explicit Cage(T size) : Animal(0), size_(size) {}
  const char *sound() const override { return "rattle"; }
  virtual T size() const { return size_; }
  T size_;
};

struct Sealed {
  virtual ~Sealed() {}
  virtual int open() const { return 1; }
  virtual int gone() const = delete;  // its slot holds __cxa_deleted_virtual
};

}  // namespace zoo

namespace {

struct Hidden : zoo::Animal {  // internal linkage: GCC writes its typeinfo name as "*N12_GLOBAL__N_16HiddenE"
  Hidden() : Animal(6) {}
  const char *sound() const override { return "buzz"; }
};

}  // namespace

NOINLINE static int noise(zoo::Animal *a) { return a->sound()[0] + a->legs(); }

NOINLINE static int check(int n) {
  if (n > 1000) throw zoo::ZooError("too many", n);
  return n;
}

extern "C" int corpus_main(int n) {
  zoo::Bat bat;
  zoo::Mammal mammal;
  zoo::Winged bird;
  zoo::Tagged tagged;
  zoo::Cage<int> small(n);
  zoo::Cage<double> large(n * 1.5);
  zoo::Sealed sealed;
  Hidden hidden;
  zoo::Animal *all[] = {&bat, &mammal, &bird, &tagged, &small, &large, &hidden};
  int sum = 0;
  for (zoo::Animal *a : all) sum += noise(a);
  sum += bat.span() + bat.fur() + bat.self()->legs() + small.size() + static_cast<int>(large.size()) + sealed.open() + tagged.tag;
#ifdef __GXX_RTTI
  if (auto *w = dynamic_cast<zoo::Winged *>(all[n % 7])) sum += w->span();
  sum += typeid(*all[n % 7]) == typeid(zoo::Bat);
#endif
  try {
    sum += check(n);
  } catch (const zoo::ZooError &e) {
    sum -= e.code();
  }
  SINK(sum);
  return sum & 0xff;
}
