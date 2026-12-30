#pragma once

// Java's hash codes and HashMap's iteration order, for loaders whose Java walks a HashMap and
// whose results depend on the order it gives.

#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace geryon::loaders::detail {

/// String.hashCode over the UTF-16 a UTF-8 string decodes to.
[[nodiscard]] inline std::int32_t java_string_hash(std::string_view s) {
  std::uint32_t h = 0;
  const auto unit = [&](std::uint32_t u) { h = 31 * h + u; };
  for (std::size_t i = 0; i < s.size();) {
    const auto b = static_cast<unsigned char>(s[i]);
    const std::size_t n = b < 0x80 ? 1 : b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : 2;
    std::uint32_t cp = b < 0x80 ? b : b & (0xffU >> (n + 1));
    for (std::size_t k = 1; k < n && i + k < s.size(); ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3fU);
    if (cp >= 0x10000) {
      cp -= 0x10000;
      unit(0xd800 + (cp >> 10));
      unit(0xdc00 + (cp & 0x3ff));
    } else {
      unit(cp);
    }
    i += n;
  }
  return static_cast<std::int32_t>(h);
}

/// Comparable as HashMap's tree bins compare keys (comparableClassFor, compareComparables):
/// String's compareTo over UTF-16, Long's. Other keys aren't, and fall to tieBreakOrder.
template <typename K>
struct JavaComparable {
  static constexpr bool kComparable = false;
  static int compare(const K&, const K&) { return 0; }
};

template <>
struct JavaComparable<std::string> {
  static constexpr bool kComparable = true;
  /// String.compareTo: the first UTF-16 unit that differs, else the shorter first.
  static int compare(const std::string& a, const std::string& b) {
    const auto units = [](const std::string& s) {
      std::vector<std::uint16_t> out;
      for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i]);
        const std::size_t n = c < 0x80 ? 1 : c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : 2;
        std::uint32_t cp = c < 0x80 ? c : c & (0xffU >> (n + 1));
        for (std::size_t k = 1; k < n && i + k < s.size(); ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3fU);
        if (cp >= 0x10000) {
          cp -= 0x10000;
          out.push_back(static_cast<std::uint16_t>(0xd800 + (cp >> 10)));
          out.push_back(static_cast<std::uint16_t>(0xdc00 + (cp & 0x3ff)));
        } else {
          out.push_back(static_cast<std::uint16_t>(cp));
        }
        i += n;
      }
      return out;
    };
    const auto ua = units(a), ub = units(b);
    const std::size_t n = std::min(ua.size(), ub.size());
    for (std::size_t i = 0; i < n; ++i) {
      if (ua[i] != ub[i]) return ua[i] < ub[i] ? -1 : 1;
    }
    return ua.size() == ub.size() ? 0 : ua.size() < ub.size() ? -1 : 1;
  }
};

template <>
struct JavaComparable<std::int64_t> {
  static constexpr bool kComparable = true;
  static int compare(std::int64_t a, std::int64_t b) { return a < b ? -1 : a > b ? 1 : 0; }
};

/// A HashMap's keys and values as put() puts them, its table, bins and tree bins as Java's: so
/// it iterates in the order Java's would, a bin that grows past eight nodes made a red-black tree
/// (or, below 64 buckets, the table doubled instead), a tree that falls to six untreeified as the
/// table splits it. Where tree bins compare keys that aren't Comparable, Java's tieBreakOrder uses
/// identity hash codes, which no run can repeat: they're taken as in order here.
template <typename K, typename V>
class JavaHashMap {
 public:
  /// put: a key already there keeps its place and takes the new value.
  void put(const K& key, V value, std::int32_t hash) {
    if (const auto it = index_.find(key); it != index_.end()) {
      nodes_[it->second].value = std::move(value);
      return;
    }
    const auto h = static_cast<std::int32_t>(static_cast<std::uint32_t>(hash) ^ (static_cast<std::uint32_t>(hash) >> 16));
    const int x = static_cast<int>(nodes_.size());
    nodes_.push_back({key, std::move(value), h});
    index_.emplace(key, x);
    insert(x);
  }
  /// HashSet.add: a key already there stays as it is.
  void add(const K& key, V value, std::int32_t hash) {
    if (!index_.contains(key)) put(key, std::move(value), hash);
  }
  [[nodiscard]] bool empty() const { return nodes_.empty(); }
  [[nodiscard]] std::size_t size() const { return nodes_.size(); }

  /// The entries in iteration order: the table's buckets in turn, each bin by its next links.
  [[nodiscard]] std::vector<std::pair<K, V>> ordered() const {
    std::vector<std::pair<K, V>> out;
    out.reserve(nodes_.size());
    for (const int head : table_) {
      for (int e = head; e >= 0; e = nodes_[static_cast<std::size_t>(e)].next) out.emplace_back(nodes_[static_cast<std::size_t>(e)].key, nodes_[static_cast<std::size_t>(e)].value);
    }
    return out;
  }

 private:
  static constexpr int kTreeifyThreshold = 8, kUntreeifyThreshold = 6, kMinTreeifyCapacity = 64;

  struct Node {
    K key;
    V value;
    std::int32_t hash;  ///< spread: h ^ (h >>> 16)
    int next = -1;
    // A tree bin's (TreeNode): its links and color, `prev` its place in the next list.
    bool tree = false, red = false;
    int prev = -1, parent = -1, left = -1, right = -1;
  };
  Node& at(int i) { return nodes_[static_cast<std::size_t>(i)]; }
  [[nodiscard]] std::size_t bucket(std::int32_t h) const { return static_cast<std::uint32_t>(h) & (table_.size() - 1); }

  /// putVal for a key not there yet: into its bin (as a tree's node, or at a list's end, the list
  /// treeified once it's past eight), then the table doubled once past its threshold.
  void insert(int x) {
    if (table_.empty()) resize();
    const std::size_t i = bucket(at(x).hash);
    int p = table_[i];
    if (p < 0) {
      table_[i] = x;
    } else if (at(p).tree) {
      put_tree(p, x);
    } else {
      for (int bin_count = 0;; ++bin_count) {
        if (at(p).next < 0) {
          at(p).next = x;
          if (bin_count >= kTreeifyThreshold - 1) treeify_bin(at(x).hash);
          break;
        }
        p = at(p).next;
      }
    }
    if (++size_ > threshold_) resize();
  }

  /// HashMap.resize: twice the buckets (16 at first), each bin split in two in its order, a tree's
  /// halves treeified again or, at six or fewer, made lists.
  void resize() {
    const std::size_t old_cap = table_.size();
    const std::size_t cap = old_cap == 0 ? 16 : old_cap * 2;
    threshold_ = cap * 3 / 4;
    std::vector<int> old = std::move(table_);
    table_.assign(cap, -1);
    for (std::size_t j = 0; j < old_cap; ++j) {
      const int e = old[j];
      if (e < 0) continue;
      if (at(e).next < 0) {
        table_[bucket(at(e).hash)] = e;
        continue;
      }
      const bool tree = at(e).tree;
      std::vector<int> lo, hi;
      for (int n = e; n >= 0; n = at(n).next) ((static_cast<std::uint32_t>(at(n).hash) & old_cap) == 0 ? lo : hi).push_back(n);
      const auto relink = [&](const std::vector<int>& list) {
        for (std::size_t k = 0; k < list.size(); ++k) {
          at(list[k]).next = k + 1 < list.size() ? list[k + 1] : -1;
          at(list[k]).prev = k > 0 ? list[k - 1] : -1;
        }
      };
      relink(lo);
      relink(hi);
      const auto place = [&](const std::vector<int>& half, std::size_t index, bool other) {
        if (half.empty()) return;
        if (!tree) {
          table_[index] = half.front();
        } else if (static_cast<int>(half.size()) <= kUntreeifyThreshold) {
          for (const int n : half) at(n).tree = false;  // untreeify
          table_[index] = half.front();
        } else {
          table_[index] = half.front();
          if (other) treeify(index);  // a tree all of whose nodes stayed keeps its shape
        }
      };
      place(lo, j, !hi.empty());
      place(hi, j + old_cap, !lo.empty());
    }
  }

  /// treeifyBin: a small table doubles instead; otherwise the bin becomes a tree.
  void treeify_bin(std::int32_t h) {
    if (table_.size() < static_cast<std::size_t>(kMinTreeifyCapacity)) {
      resize();
      return;
    }
    const std::size_t index = bucket(h);
    int prev = -1;
    for (int n = table_[index]; n >= 0; n = at(n).next) {
      at(n).tree = true;
      at(n).prev = prev;
      at(n).parent = at(n).left = at(n).right = -1;
      at(n).red = false;
      prev = n;
    }
    treeify(index);
  }

  /// The direction from p a key goes: by hash, then compareTo, then tieBreakOrder.
  int direction(int x, int p) {
    const std::int32_t h = at(x).hash, ph = at(p).hash;
    if (ph > h) return -1;
    if (ph < h) return 1;
    if constexpr (JavaComparable<K>::kComparable) {
      if (const int d = JavaComparable<K>::compare(at(x).key, at(p).key); d != 0) return d;
    }
    return -1;  // tieBreakOrder: identityHashCode, unknowable
  }

  /// TreeNode.treeify: the bin's nodes put in a tree in their next order, its root moved first.
  void treeify(std::size_t index) {
    int root = -1;
    for (int x = table_[index]; x >= 0; x = at(x).next) {
      at(x).left = at(x).right = -1;
      at(x).tree = true;
      if (root < 0) {
        at(x).parent = -1;
        at(x).red = false;
        root = x;
        continue;
      }
      for (int p = root;;) {
        const int dir = direction(x, p);
        const int xp = p;
        p = dir <= 0 ? at(p).left : at(p).right;
        if (p < 0) {
          at(x).parent = xp;
          (dir <= 0 ? at(xp).left : at(xp).right) = x;
          root = balance_insertion(root, x);
          break;
        }
      }
    }
    move_root_to_front(index, root);
  }

  /// TreeNode.putTreeVal for a new key: under its parent in the tree, after it in the next list.
  void put_tree(int head, int x) {
    int root = head;
    while (at(root).parent >= 0) root = at(root).parent;
    at(x).tree = true;
    for (int p = root;;) {
      // A key equal by compareTo but not equals is searched for among both subtrees in Java;
      // keys are only put once here, so the search finds nothing and tieBreakOrder decides.
      const int dir = direction(x, p);
      const int xp = p;
      p = dir <= 0 ? at(p).left : at(p).right;
      if (p < 0) {
        const int xpn = at(xp).next;
        at(x).next = xpn;
        (dir <= 0 ? at(xp).left : at(xp).right) = x;
        at(xp).next = x;
        at(x).parent = at(x).prev = xp;
        if (xpn >= 0) at(xpn).prev = x;
        move_root_to_front(bucket(at(x).hash), balance_insertion(root, x));
        return;
      }
    }
  }

  void move_root_to_front(std::size_t index, int root) {
    const int first = table_[index];
    if (root == first) return;
    table_[index] = root;
    const int rp = at(root).prev, rn = at(root).next;
    if (rn >= 0) at(rn).prev = rp;
    if (rp >= 0) at(rp).next = rn;
    if (first >= 0) at(first).prev = root;
    at(root).next = first;
    at(root).prev = -1;
  }

  int rotate_left(int root, int p) {
    if (p < 0) return root;
    const int r = at(p).right;
    if (r < 0) return root;
    const int rl = at(p).right = at(r).left;
    if (rl >= 0) at(rl).parent = p;
    const int pp = at(r).parent = at(p).parent;
    if (pp < 0) {
      root = r;
      at(r).red = false;
    } else if (at(pp).left == p) {
      at(pp).left = r;
    } else {
      at(pp).right = r;
    }
    at(r).left = p;
    at(p).parent = r;
    return root;
  }

  int rotate_right(int root, int p) {
    if (p < 0) return root;
    const int l = at(p).left;
    if (l < 0) return root;
    const int lr = at(p).left = at(l).right;
    if (lr >= 0) at(lr).parent = p;
    const int pp = at(l).parent = at(p).parent;
    if (pp < 0) {
      root = l;
      at(l).red = false;
    } else if (at(pp).right == p) {
      at(pp).right = l;
    } else {
      at(pp).left = l;
    }
    at(l).right = p;
    at(p).parent = l;
    return root;
  }

  /// TreeNode.balanceInsertion.
  int balance_insertion(int root, int x) {
    at(x).red = true;
    for (int xp, xpp, xppl, xppr;;) {
      if ((xp = at(x).parent) < 0) {
        at(x).red = false;
        return x;
      }
      if (!at(xp).red || (xpp = at(xp).parent) < 0) return root;
      if (xp == (xppl = at(xpp).left)) {
        if ((xppr = at(xpp).right) >= 0 && at(xppr).red) {
          at(xppr).red = false;
          at(xp).red = false;
          at(xpp).red = true;
          x = xpp;
        } else {
          if (x == at(xp).right) {
            root = rotate_left(root, x = xp);
            xpp = (xp = at(x).parent) < 0 ? -1 : at(xp).parent;
          }
          if (xp >= 0) {
            at(xp).red = false;
            if (xpp >= 0) {
              at(xpp).red = true;
              root = rotate_right(root, xpp);
            }
          }
        }
      } else {
        if (xppl >= 0 && at(xppl).red) {
          at(xppl).red = false;
          at(xp).red = false;
          at(xpp).red = true;
          x = xpp;
        } else {
          if (x == at(xp).left) {
            root = rotate_right(root, x = xp);
            xpp = (xp = at(x).parent) < 0 ? -1 : at(xp).parent;
          }
          if (xp >= 0) {
            at(xp).red = false;
            if (xpp >= 0) {
              at(xpp).red = true;
              root = rotate_left(root, xpp);
            }
          }
        }
      }
    }
  }

  std::vector<Node> nodes_;
  std::vector<int> table_;
  std::map<K, int> index_;
  std::size_t size_ = 0, threshold_ = 0;
};

/// QueryResult.hashCode: of its LanguageCompilerSpecPair, from the two ids' strings.
[[nodiscard]] inline std::int32_t query_result_hash(std::string_view language, std::string_view compiler_spec) {
  const std::uint32_t language_hash = 31U + static_cast<std::uint32_t>(java_string_hash(language));
  const std::uint32_t compiler_hash = 31U + static_cast<std::uint32_t>(java_string_hash(compiler_spec));
  const std::uint32_t pair = 31U * (31U + compiler_hash) + language_hash;
  return static_cast<std::int32_t>(31U + pair);
}

}  // namespace geryon::loaders::detail
