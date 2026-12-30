// Templates, std::vector/std::string/std::map, lambdas and std::function: the heavy,
// inlined code real C++ binaries are full of.
#include <algorithm>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "corpus.h"

template <typename T>
NOINLINE static T sum(const std::vector<T> &v) {
  T s{};
  for (const T &x : v) s += x;
  return s;
}

template <typename T, int N>
struct Ring {
  T items[N];
  int head = 0;
  void push(T x) { items[head++ % N] = x; }
};

NOINLINE static int word_lengths(const std::string &text) {
  std::map<std::string, int> counts;
  std::string word;
  for (char ch : text) {
    if (ch == ' ') {
      if (!word.empty()) counts[word] += static_cast<int>(word.size());
      word.clear();
    } else {
      word += ch;
    }
  }
  if (!word.empty()) counts[word] += static_cast<int>(word.size());
  return static_cast<int>(counts.size());
}

NOINLINE static int apply(const std::function<int(int)> &f, int x) { return f(x); }

extern "C" int corpus_main(int n) {
  std::vector<int> v;
  for (int i = 0; i < n; ++i) v.push_back(i * i);
  std::sort(v.begin(), v.end(), [](int a, int b) { return a > b; });
  Ring<double, 4> ring;
  ring.push(n * 0.5);
  int offset = n;
  SINK(apply([offset](int x) { return x + offset; }, 3));
  SINK(sum(std::vector<double>{1.5, ring.items[0]}));
  return sum(v) + word_lengths("the quick brown fox jumps over the lazy dog");
}
