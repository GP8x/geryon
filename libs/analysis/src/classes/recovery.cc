#include "classes/recovery.hh"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <memory>

#include "geryon/analysis/commands.hh"
#include "geryon/base/json_line.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/edit/types.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::classes {

namespace {

constexpr std::string_view kClassDataFolder = "ClassDataTypes";  // DTM_CLASS_DATA_FOLDER_NAME
constexpr std::string_view kBaseClassArrayLabel = "RTTI_Base_Class_Array";
constexpr std::string_view kClassHierarchyDescriptorLabel = "RTTI_Class_Hierarchy_Descriptor";
constexpr int kChdMultinh = 0x1, kChdVirtinh = 0x2, kChdAmbiguous = 0x4;
constexpr int kNone = -1;

[[nodiscard]] bool contains_ref(const std::vector<ClassRef>& list, ClassRef c) { return std::ranges::find(list, c) != list.end(); }

/// Array.getElementLength: the element type's length; the stored one for a dynamic element.
[[nodiscard]] int element_length(const program::DataTypeManager& types, const program::DataTypeRecord& array) {
  const int el = types.length(array.target);
  if (el > 0) return el;
  return array.length > 0 ? array.length : 1;
}

}  // namespace

std::int32_t JavaHashOrder::hash(Address a) {
  // GenericAddress.hashCode, its space's GenericAddressSpace.computeHashCode. An address with no
  // space is Address.EXT_FROM_ADDRESS, where an exported entry point's reference comes from: a
  // SpecialAddress, its space "Entry Point" of TYPE_NONE (15).
  constexpr std::uint32_t kTypeNone = 15;
  const std::string_view name = a.space != nullptr ? std::string_view(a.space->name) : std::string_view("Entry Point");
  std::uint32_t space = 0;
  for (const char c : name) space = space * 31 + static_cast<unsigned char>(c);
  space ^= a.space != nullptr ? static_cast<std::uint32_t>(a.space->type) : kTypeNone;
  const auto low = static_cast<std::uint32_t>(a.offset), high = static_cast<std::uint32_t>(a.offset >> 32);
  return static_cast<std::int32_t>((space << 16) ^ high ^ low);
}

// java.util.HashMap's order, as JDK 26's HashMap and its TreeNode keep it. Keys are new to the map
// when added (AddressHashMap looks first). Address isn't Comparable to itself as comparableClassFor
// asks, so a tree orders by hash, and equal hashes by identity (tieBreakOrder): Java's own order
// isn't fixed there, and here the newer goes left.
namespace {
constexpr int kTreeifyThreshold = 8, kUntreeifyThreshold = 6;
constexpr std::size_t kMinTreeifyCapacity = 64;
std::int32_t spread(std::int32_t h) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(h) ^ (static_cast<std::uint32_t>(h) >> 16)); }
}  // namespace

int JavaHashOrder::make(std::int32_t hash, Address key) {
  Node n;
  n.hash = hash;
  n.key = key;
  nodes_.push_back(n);
  return static_cast<int>(nodes_.size() - 1);
}

int JavaHashOrder::root_of(int node) const {
  for (int r = node;;) {
    const int p = nodes_[static_cast<std::size_t>(r)].parent;
    if (p < 0) return r;
    r = p;
  }
}

void JavaHashOrder::move_root_to_front(int root) {
  if (root < 0 || table_.empty()) return;
  Node& r = nodes_[static_cast<std::size_t>(root)];
  const std::size_t index = static_cast<std::uint32_t>(r.hash) & (table_.size() - 1);
  const int first = table_[index];
  if (root == first) return;
  table_[index] = root;
  const int rp = r.prev, rn = r.next;
  if (rn >= 0) nodes_[static_cast<std::size_t>(rn)].prev = rp;
  if (rp >= 0) nodes_[static_cast<std::size_t>(rp)].next = rn;
  if (first >= 0) nodes_[static_cast<std::size_t>(first)].prev = root;
  r.next = first;
  r.prev = -1;
}

int JavaHashOrder::rotate_left(int root, int p) {
  if (p < 0) return root;
  Node& pn = nodes_[static_cast<std::size_t>(p)];
  const int r = pn.right;
  if (r < 0) return root;
  Node& rn = nodes_[static_cast<std::size_t>(r)];
  const int rl = pn.right = rn.left;
  if (rl >= 0) nodes_[static_cast<std::size_t>(rl)].parent = p;
  const int pp = rn.parent = pn.parent;
  if (pp < 0) {
    root = r;
    rn.red = false;
  } else if (nodes_[static_cast<std::size_t>(pp)].left == p) {
    nodes_[static_cast<std::size_t>(pp)].left = r;
  } else {
    nodes_[static_cast<std::size_t>(pp)].right = r;
  }
  rn.left = p;
  pn.parent = r;
  return root;
}

int JavaHashOrder::rotate_right(int root, int p) {
  if (p < 0) return root;
  Node& pn = nodes_[static_cast<std::size_t>(p)];
  const int l = pn.left;
  if (l < 0) return root;
  Node& ln = nodes_[static_cast<std::size_t>(l)];
  const int lr = pn.left = ln.right;
  if (lr >= 0) nodes_[static_cast<std::size_t>(lr)].parent = p;
  const int pp = ln.parent = pn.parent;
  if (pp < 0) {
    root = l;
    ln.red = false;
  } else if (nodes_[static_cast<std::size_t>(pp)].right == p) {
    nodes_[static_cast<std::size_t>(pp)].right = l;
  } else {
    nodes_[static_cast<std::size_t>(pp)].left = l;
  }
  ln.right = p;
  pn.parent = l;
  return root;
}

int JavaHashOrder::balance_insertion(int root, int x) {
  auto N = [&](int i) -> Node& { return nodes_[static_cast<std::size_t>(i)]; };
  N(x).red = true;
  for (;;) {
    int xp = N(x).parent;
    if (xp < 0) {
      N(x).red = false;
      return x;
    }
    int xpp = N(xp).parent;
    if (!N(xp).red || xpp < 0) return root;
    const int xppl = N(xpp).left;
    if (xp == xppl) {
      const int xppr = N(xpp).right;
      if (xppr >= 0 && N(xppr).red) {
        N(xppr).red = false;
        N(xp).red = false;
        N(xpp).red = true;
        x = xpp;
      } else {
        if (x == N(xp).right) {
          x = xp;
          root = rotate_left(root, x);
          xp = N(x).parent;
          xpp = xp < 0 ? -1 : N(xp).parent;
        }
        if (xp >= 0) {
          N(xp).red = false;
          if (xpp >= 0) {
            N(xpp).red = true;
            root = rotate_right(root, xpp);
          }
        }
      }
    } else {
      if (xppl >= 0 && N(xppl).red) {
        N(xppl).red = false;
        N(xp).red = false;
        N(xpp).red = true;
        x = xpp;
      } else {
        if (x == N(xp).left) {
          x = xp;
          root = rotate_right(root, x);
          xp = N(x).parent;
          xpp = xp < 0 ? -1 : N(xp).parent;
        }
        if (xp >= 0) {
          N(xp).red = false;
          if (xpp >= 0) {
            N(xpp).red = true;
            root = rotate_left(root, xpp);
          }
        }
      }
    }
  }
}

int JavaHashOrder::balance_deletion(int root, int x) {
  auto N = [&](int i) -> Node& { return nodes_[static_cast<std::size_t>(i)]; };
  const auto red = [&](int i) { return i >= 0 && N(i).red; };
  for (;;) {
    if (x < 0 || x == root) return root;
    int xp = N(x).parent;
    if (xp < 0) {
      N(x).red = false;
      return x;
    }
    if (N(x).red) {
      N(x).red = false;
      return root;
    }
    int xpl = N(xp).left;
    if (xpl == x) {
      int xpr = N(xp).right;
      if (red(xpr)) {
        N(xpr).red = false;
        N(xp).red = true;
        root = rotate_left(root, xp);
        xp = N(x).parent;
        xpr = xp < 0 ? -1 : N(xp).right;
      }
      if (xpr < 0) {
        x = xp;
      } else {
        int sl = N(xpr).left, sr = N(xpr).right;
        if (!red(sr) && !red(sl)) {
          N(xpr).red = true;
          x = xp;
        } else {
          if (!red(sr)) {
            if (sl >= 0) N(sl).red = false;
            N(xpr).red = true;
            root = rotate_right(root, xpr);
            xp = N(x).parent;
            xpr = xp < 0 ? -1 : N(xp).right;
          }
          if (xpr >= 0) {
            N(xpr).red = xp < 0 ? false : N(xp).red;
            sr = N(xpr).right;
            if (sr >= 0) N(sr).red = false;
          }
          if (xp >= 0) {
            N(xp).red = false;
            root = rotate_left(root, xp);
          }
          x = root;
        }
      }
    } else {
      if (red(xpl)) {
        N(xpl).red = false;
        N(xp).red = true;
        root = rotate_right(root, xp);
        xp = N(x).parent;
        xpl = xp < 0 ? -1 : N(xp).left;
      }
      if (xpl < 0) {
        x = xp;
      } else {
        int sl = N(xpl).left, sr = N(xpl).right;
        if (!red(sl) && !red(sr)) {
          N(xpl).red = true;
          x = xp;
        } else {
          if (!red(sl)) {
            if (sr >= 0) N(sr).red = false;
            N(xpl).red = true;
            root = rotate_left(root, xpl);
            xp = N(x).parent;
            xpl = xp < 0 ? -1 : N(xp).left;
          }
          if (xpl >= 0) {
            N(xpl).red = xp < 0 ? false : N(xp).red;
            sl = N(xpl).left;
            if (sl >= 0) N(sl).red = false;
          }
          if (xp >= 0) {
            N(xp).red = false;
            root = rotate_right(root, xp);
          }
          x = root;
        }
      }
    }
  }
}

void JavaHashOrder::treeify(int head) {
  // TreeNode.treeify: the list's nodes put in a tree in its order, then its root first.
  auto N = [&](int i) -> Node& { return nodes_[static_cast<std::size_t>(i)]; };
  int root = -1;
  for (int x = head, next; x >= 0; x = next) {
    next = N(x).next;
    N(x).left = N(x).right = -1;
    if (root < 0) {
      N(x).parent = -1;
      N(x).red = false;
      root = x;
      continue;
    }
    const std::int32_t h = N(x).hash;
    for (int p = root;;) {
      const std::int32_t ph = N(p).hash;
      const int dir = ph > h ? -1 : ph < h ? 1 : -1;  // tieBreakOrder
      const int xp = p;
      p = dir <= 0 ? N(p).left : N(p).right;
      if (p < 0) {
        N(x).parent = xp;
        if (dir <= 0) {
          N(xp).left = x;
        } else {
          N(xp).right = x;
        }
        root = balance_insertion(root, x);
        break;
      }
    }
  }
  move_root_to_front(root);
}

void JavaHashOrder::untreeify(int head) {
  for (int x = head; x >= 0; x = nodes_[static_cast<std::size_t>(x)].next) {
    Node& n = nodes_[static_cast<std::size_t>(x)];
    n.tree = false;
    n.parent = n.left = n.right = n.prev = -1;
    n.red = false;
  }
}

void JavaHashOrder::treeify_bin(std::size_t index) {
  if (table_.size() < kMinTreeifyCapacity) {
    resize();
    return;
  }
  int prev = -1;
  for (int x = table_[index]; x >= 0; x = nodes_[static_cast<std::size_t>(x)].next) {
    Node& n = nodes_[static_cast<std::size_t>(x)];
    n.tree = true;
    n.prev = prev;
    prev = x;
  }
  if (table_[index] >= 0) treeify(table_[index]);
}

void JavaHashOrder::split(std::size_t index, std::size_t bit) {
  // TreeNode.split: the bin's list in two by the new bit, each a tree again if it's more than 6,
  // left as it is if all of it stays together.
  auto N = [&](int i) -> Node& { return nodes_[static_cast<std::size_t>(i)]; };
  int lo_head = -1, lo_tail = -1, hi_head = -1, hi_tail = -1, lc = 0, hc = 0;
  for (int e = table_[index], next; e >= 0; e = next) {
    next = N(e).next;
    N(e).next = -1;
    if ((static_cast<std::uint32_t>(N(e).hash) & bit) == 0) {
      if ((N(e).prev = lo_tail) < 0) lo_head = e; else N(lo_tail).next = e;
      lo_tail = e;
      ++lc;
    } else {
      if ((N(e).prev = hi_tail) < 0) hi_head = e; else N(hi_tail).next = e;
      hi_tail = e;
      ++hc;
    }
  }
  table_[index] = -1;
  if (lo_head >= 0) {
    table_[index] = lo_head;
    if (lc <= kUntreeifyThreshold) {
      untreeify(lo_head);
    } else if (hi_head >= 0) {
      treeify(lo_head);
    }
  }
  if (hi_head >= 0) {
    table_[index + bit] = hi_head;
    if (hc <= kUntreeifyThreshold) {
      untreeify(hi_head);
    } else if (lo_head >= 0) {
      treeify(hi_head);
    }
  }
}

void JavaHashOrder::resize() {
  const std::size_t old_capacity = table_.size();
  const std::size_t capacity = old_capacity == 0 ? 16 : old_capacity * 2;
  std::vector<int> old = std::move(table_);
  table_.assign(capacity, -1);
  for (std::size_t j = 0; j < old_capacity; ++j) {
    const int e = old[j];
    if (e < 0) continue;
    Node& first = nodes_[static_cast<std::size_t>(e)];
    if (first.next < 0) {
      table_[static_cast<std::uint32_t>(first.hash) & (capacity - 1)] = e;
    } else if (first.tree) {
      table_[j] = e;
      split(j, old_capacity);
    } else {
      // Each bucket splits into the same index and index + old capacity, keeping its order.
      int lo_head = -1, lo_tail = -1, hi_head = -1, hi_tail = -1;
      for (int x = e, next; x >= 0; x = next) {
        next = nodes_[static_cast<std::size_t>(x)].next;
        nodes_[static_cast<std::size_t>(x)].next = -1;
        if ((static_cast<std::uint32_t>(nodes_[static_cast<std::size_t>(x)].hash) & old_capacity) == 0) {
          if (lo_tail < 0) lo_head = x; else nodes_[static_cast<std::size_t>(lo_tail)].next = x;
          lo_tail = x;
        } else {
          if (hi_tail < 0) hi_head = x; else nodes_[static_cast<std::size_t>(hi_tail)].next = x;
          hi_tail = x;
        }
      }
      table_[j] = lo_head;
      table_[j + old_capacity] = hi_head;
    }
  }
}

void JavaHashOrder::put_tree_val(std::size_t index, std::int32_t h, Address key) {
  // TreeNode.putTreeVal: under the tree's leaf it goes to, and after that node in the list.
  auto N = [&](int i) -> Node& { return nodes_[static_cast<std::size_t>(i)]; };
  const int root = root_of(table_[index]);
  for (int p = root;;) {
    const std::int32_t ph = N(p).hash;
    const int dir = ph > h ? -1 : ph < h ? 1 : -1;  // tieBreakOrder
    const int xp = p;
    p = dir <= 0 ? N(p).left : N(p).right;
    if (p < 0) {
      const int xpn = N(xp).next;
      const int x = make(h, key);
      N(x).tree = true;
      N(x).next = xpn;
      if (dir <= 0) {
        N(xp).left = x;
      } else {
        N(xp).right = x;
      }
      N(xp).next = x;
      N(x).parent = N(x).prev = xp;
      if (xpn >= 0) N(xpn).prev = x;
      move_root_to_front(balance_insertion(root, x));
      return;
    }
  }
}

void JavaHashOrder::add(Address k) {
  if (table_.empty()) resize();
  const std::int32_t h = spread(hash(k));
  const std::size_t i = static_cast<std::uint32_t>(h) & (table_.size() - 1);
  const int first = table_[i];
  if (first < 0) {
    table_[i] = make(h, k);
  } else if (nodes_[static_cast<std::size_t>(first)].tree) {
    put_tree_val(i, h, k);
  } else {
    int count = 0;
    int p = first;
    for (;; ++count) {
      const int e = nodes_[static_cast<std::size_t>(p)].next;
      if (e < 0) {
        const int x = make(h, k);
        nodes_[static_cast<std::size_t>(p)].next = x;
        if (count >= kTreeifyThreshold - 1) treeify_bin(i);
        break;
      }
      p = e;
    }
  }
  if (++size_ > table_.size() * 3 / 4) resize();
}

void JavaHashOrder::remove_tree_node(int node) {
  // TreeNode.removeTreeNode(map, tab, movable): out of the list, then out of the tree, or the
  // bin a list again where the tree's too small.
  auto N = [&](int i) -> Node& { return nodes_[static_cast<std::size_t>(i)]; };
  const std::size_t index = static_cast<std::uint32_t>(N(node).hash) & (table_.size() - 1);
  int first = table_[index], root = first;
  const int succ = N(node).next, pred = N(node).prev;
  if (pred < 0) {
    table_[index] = first = succ;
  } else {
    N(pred).next = succ;
  }
  if (succ >= 0) N(succ).prev = pred;
  if (first < 0) return;
  if (N(root).parent >= 0) root = root_of(root);
  int rl = -1;
  if (root < 0 || N(root).right < 0 || (rl = N(root).left) < 0 || N(rl).left < 0) {
    untreeify(first);
    return;
  }
  const int p = node, pl = N(p).left, pr = N(p).right;
  int replacement;
  if (pl >= 0 && pr >= 0) {
    int s = pr;
    for (int sl; (sl = N(s).left) >= 0;) s = sl;
    std::swap(N(s).red, N(p).red);
    const int sr = N(s).right;
    const int pp = N(p).parent;
    if (s == pr) {
      N(p).parent = s;
      N(s).right = p;
    } else {
      const int sp = N(s).parent;
      if ((N(p).parent = sp) >= 0) {
        if (s == N(sp).left) N(sp).left = p; else N(sp).right = p;
      }
      if ((N(s).right = pr) >= 0) N(pr).parent = s;
    }
    N(p).left = -1;
    if ((N(p).right = sr) >= 0) N(sr).parent = p;
    if ((N(s).left = pl) >= 0) N(pl).parent = s;
    if ((N(s).parent = pp) < 0) {
      root = s;
    } else if (p == N(pp).left) {
      N(pp).left = s;
    } else {
      N(pp).right = s;
    }
    replacement = sr >= 0 ? sr : p;
  } else if (pl >= 0) {
    replacement = pl;
  } else if (pr >= 0) {
    replacement = pr;
  } else {
    replacement = p;
  }
  if (replacement != p) {
    const int pp = N(replacement).parent = N(p).parent;
    if (pp < 0) {
      root = replacement;
      N(replacement).red = false;
    } else if (p == N(pp).left) {
      N(pp).left = replacement;
    } else {
      N(pp).right = replacement;
    }
    N(p).left = N(p).right = N(p).parent = -1;
  }
  const int r = N(p).red ? root : balance_deletion(root, replacement);
  if (replacement == p) {
    const int pp = N(p).parent;
    N(p).parent = -1;
    if (pp >= 0) {
      if (p == N(pp).left) {
        N(pp).left = -1;
      } else if (p == N(pp).right) {
        N(pp).right = -1;
      }
    }
  }
  move_root_to_front(r);
}

void JavaHashOrder::remove(Address k) {
  if (table_.empty()) return;
  const std::int32_t h = spread(hash(k));
  const std::size_t i = static_cast<std::uint32_t>(h) & (table_.size() - 1);
  int prev = -1;
  for (int x = table_[i]; x >= 0; prev = x, x = nodes_[static_cast<std::size_t>(x)].next) {
    if (nodes_[static_cast<std::size_t>(x)].key != k) continue;
    if (nodes_[static_cast<std::size_t>(x)].tree) {
      remove_tree_node(x);
    } else if (prev < 0) {
      table_[i] = nodes_[static_cast<std::size_t>(x)].next;
    } else {
      nodes_[static_cast<std::size_t>(prev)].next = nodes_[static_cast<std::size_t>(x)].next;
    }
    --size_;
    return;
  }
}

std::vector<Address> JavaHashOrder::keys() const {
  std::vector<Address> out;
  out.reserve(size_);
  for (const int head : table_) {
    for (int x = head; x >= 0; x = nodes_[static_cast<std::size_t>(x)].next) out.push_back(nodes_[static_cast<std::size_t>(x)].key);
  }
  return out;
}

std::vector<int> java_int_order(const std::vector<int>& added) {
  std::vector<std::int32_t> hashes(added.begin(), added.end());
  std::vector<int> out;
  for (const std::size_t i : program::java_hash_set_order(hashes)) out.push_back(added[i]);
  return out;
}

// RecoveredClass.

void RecoveredClass::add_parent(ClassRef c) {
  if (!contains_ref(parent_list, c)) parent_list.push_back(c);
}

void RecoveredClass::add_vftable_vfunctions_mapping(Address vftable, std::vector<std::optional<Address>> vfunctions) {
  all_virtual_functions.insert(all_virtual_functions.end(), vfunctions.begin(), vfunctions.end());
  vftable_to_vfunctions[vftable] = std::move(vfunctions);
}

std::optional<Address> RecoveredClass::class_offset_vftable(int offset) const {
  for (const auto& [o, a] : class_offset_to_vftable) {
    if (o == offset) return a;
  }
  return std::nullopt;
}

void RecoveredClass::add_class_offset_to_vftable_mapping(int offset, Address vftable) {
  if (const std::optional<Address> at = class_offset_vftable(offset)) {
    // A different vftable at the same offset is only logged (Msg.debug).
    return;
  }
  for (const auto& [o, a] : class_offset_to_vftable) {
    if (a == vftable) throw JavaException("java.lang.Exception", name + " trying to add same vftable address to new offset");
  }
  class_offset_to_vftable.emplace_back(offset, vftable);
}

void RecoveredClass::add_child_class(ClassRef c) {
  if (!contains_ref(child_classes, c)) child_classes.push_back(c);
}

void RecoveredClass::add_class_hierarchy_mapping(ClassRef c, const std::vector<ClassRef>* hierarchy) {
  if (!class_hierarchy_map.contains(c)) class_hierarchy_map.put(c, hierarchy);
}

void RecoveredClass::add_unique(std::vector<Address>& list, Address f) {
  if (std::ranges::find(list, f) == list.end()) list.push_back(f);
}

void RecoveredClass::remove(std::vector<Address>& list, Address f) {
  if (auto it = std::ranges::find(list, f); it != list.end()) list.erase(it);
}

void RecoveredClass::add_constructor_destructor_list(const std::vector<Address>& list) {
  for (const Address f : list) add_unique(constructor_and_destructor_list, f);
}

void RecoveredClass::add_indeterminate_constructor_or_destructor_list(const std::vector<Address>& list) {
  for (const Address f : list) add_unique(indeterminate_list, f);
}

// The run.

Recovery::Recovery(Manager& manager, Options options) : m_(manager), options_(std::move(options)), pointer_size_(manager.program().pointer_size()) {}


listing::ListingModel& Recovery::model() { return m_.model(); }

void Recovery::check_canceled() {
  if (m_.monitor().canceled()) throw JavaException("ghidra.util.exception.CancelledException", "canceled");
}

std::string Recovery::symbol_name(const program::Symbol& s) const { return m_.model().symbols().name(s); }

std::int64_t Recovery::parent_namespace(const program::Symbol& s) const { return m_.model().symbols().parent_namespace(s); }

std::string Recovery::namespace_name(std::int64_t ns, bool full) const {
  const program::SymbolTable& table = m_.model().symbols();
  const program::Symbol* s = table.find(ns);
  if (s == nullptr) return "Global";
  return full ? table.path(*s) : table.name(*s);
}

std::vector<std::string> Recovery::namespace_path_list(std::int64_t ns) const {
  // Namespace.getPathList(true): its names from the outermost, the global namespace and a
  // library left out.
  const program::SymbolTable& table = m_.model().symbols();
  std::vector<std::string> out;
  for (std::int64_t at = ns; at != 0;) {
    const program::Symbol* s = table.find(at);
    if (s == nullptr) break;
    if (s->type != table.library_type) out.push_back(table.name(*s));
    at = table.parent_namespace(*s);
  }
  std::ranges::reverse(out);
  return out;
}

int Recovery::symbol_type(std::int64_t id) const {
  const program::Symbol* s = m_.model().symbols().find(id);
  return s == nullptr ? m_.model().symbols().namespace_type : s->type;
}

std::vector<const program::Symbol*> Recovery::symbols_in(std::int64_t ns) const {
  std::vector<const program::Symbol*> out;
  for (const program::Symbol& s : m_.model().symbols().all()) {
    if (s.parent == ns) out.push_back(&s);
  }
  return out;
}

std::vector<const program::Symbol*> Recovery::symbols_named_in(const std::string& name, std::int64_t ns, bool exact) const {
  std::vector<const program::Symbol*> out;
  for (const program::Symbol* s : symbols_in(ns)) {
    const std::string n = symbol_name(*s);
    if (exact ? n == name : n.find(name) != std::string::npos) out.push_back(s);
  }
  return out;
}

std::vector<const program::Symbol*> Recovery::labels_in_initialized_memory(const std::string& name, bool exact) const {
  // getSymbols(initialized memory, LABEL, true): by address, then by id.
  const program::SymbolTable& table = m_.model().symbols();
  std::vector<const program::Symbol*> out;
  for (const auto& [a, at] : m_.model().symbols_by_address()) {
    const program::MemoryBlock* b = m_.program().block_at(a);
    if (b == nullptr || !b->initialized()) continue;
    std::vector<const program::Symbol*> here;
    for (const program::Symbol* s : at) {
      if (s->type == table.label_type) here.push_back(s);
    }
    std::ranges::sort(here, {}, &program::Symbol::id);
    for (const program::Symbol* s : here) {
      const std::string n = symbol_name(*s);
      if (exact ? n == name : n.find(name) != std::string::npos) out.push_back(s);
    }
  }
  return out;
}

std::vector<Address> Recovery::reference_from_addresses(Address a) {
  std::vector<Address> out;
  const auto& from = m_.model().references().from();
  if (auto it = from.find(a); it != from.end()) {
    for (const program::Reference& r : it->second) {
      if (r.to.space != nullptr && r.to.space->is_memory()) out.push_back(r.to);
    }
  }
  return out;
}

std::optional<Address> Recovery::single_referenced_address(Address a) {
  const std::vector<Address> refs = reference_from_addresses(a);
  if (refs.size() != 1) return std::nullopt;
  return refs[0];
}

std::vector<Address> Recovery::references_to(Address a) {
  std::vector<Address> out;
  const auto& to = m_.model().references().to();
  if (auto it = to.find(a); it != to.end()) {
    for (const program::ReferenceTable::Source& s : it->second) out.push_back(s.from);
  }
  return out;
}

std::optional<Address> Recovery::function_containing(Address a) {
  const program::Function* f = m_.model().function_containing(a);
  return f == nullptr ? std::nullopt : std::optional<Address>(f->entry);
}

std::optional<Address> Recovery::function_at(Address a) {
  const program::Function* f = m_.model().function_at(a);
  return f == nullptr ? std::nullopt : std::optional<Address>(f->entry);
}

const program::DefinedData* Recovery::defined_data_at(Address a) {
  const auto& data = m_.model().defined_data();
  auto it = data.find(a);
  return it == data.end() ? nullptr : &it->second;
}

std::optional<std::int32_t> Recovery::read_int(Address a) {
  const std::vector<std::uint8_t> b = m_.model().bytes(a, 4);
  if (b.size() != 4) return std::nullopt;
  std::uint32_t v = 0;
  if (m_.program().big_endian()) {
    for (const std::uint8_t x : b) v = (v << 8) | x;
  } else {
    for (int i = 3; i >= 0; --i) v = (v << 8) | b[static_cast<std::size_t>(i)];
  }
  return static_cast<std::int32_t>(v);
}

void Recovery::create_data(Address a, const std::string& what) {
  // FlatProgramAPI.createData: data that's there already is kept when it's equivalent, else
  // "Data conflict"; Listing.createData's CodeUnitInsertionException where the room isn't free.
  // Only the default pointer is made here (`what` == "pointer").
  if (const program::DefinedData* d = defined_data_at(a)) {
    const program::DataTypeRecord* t = m_.model().types().find(d->type);
    if (what == "pointer" && t != nullptr && t->kind == program::TypeKind::Pointer && t->target < 0 && t->length < 0) return;
    throw JavaException("ghidra.program.model.util.CodeUnitInsertionException", "Data conflict at address " + program::ghidra_address_string(a));
  }
  edit::TypeSpec pointer;
  pointer.kind = edit::TypeSpec::Kind::Pointer;
  auto r = write("Create Data", [&]() -> Result<void> { return m_.editor().create_data(a, pointer, m_.model()); });
  if (!r) throw JavaException("ghidra.program.model.util.CodeUnitInsertionException", r.error().message);
}

void Recovery::create_data_of(Address a, const edit::TypeSpec& type) {
  if (const program::DefinedData* d = defined_data_at(a)) {
    if (type.kind == edit::TypeSpec::Kind::Stored && d->type == type.id) return;
    throw JavaException("ghidra.program.model.util.CodeUnitInsertionException", "Data conflict at address " + program::ghidra_address_string(a));
  }
  auto r = write("Create Data", [&]() -> Result<void> { return m_.editor().create_data(a, type, m_.model()); });
  if (!r) throw JavaException("ghidra.program.model.util.CodeUnitInsertionException", r.error().message);
}

void Recovery::clear_listing(Address first, Address last) {
  auto r = write("Clear Listing", [&]() -> Result<void> { return m_.editor().clear_code_units(first, last, false, m_.model()); });
  if (!r) throw JavaException("java.lang.RuntimeException", r.error().message);
}

std::optional<Address> Recovery::create_function(Address a) {
  // CreateFunctionCmd(null, entry, null, DEFAULT).applyTo, then getFunctionAt.
  auto made = analysis::create_function(m_, a);
  if (!made) throw JavaException("java.lang.RuntimeException", made.error().message);
  if (!*made) return std::nullopt;
  return function_at(a);
}

bool Recovery::has_num_zeros(Address a, int n) {
  const std::vector<std::uint8_t> b = m_.model().bytes(a, n);
  if (static_cast<int>(b.size()) != n) return false;  // MemoryAccessException: not zeros
  return std::ranges::all_of(b, [](std::uint8_t x) { return x == 0; });
}

bool Recovery::code_block(const program::MemoryBlock& b) {
  if ((b.flags & program::MemoryBlock::Execute) == 0) return false;
  return b.name != ".rodata" && !b.name.starts_with(".rodata.");
}

bool Recovery::is_null_pointer(Address a) {
  if (!has_num_zeros(a, pointer_size_)) return false;
  const program::DefinedData* d = defined_data_at(a);
  if (d == nullptr) {
    try {
      create_data(a, "pointer");
    } catch (const JavaException&) {
      return false;
    }
    d = defined_data_at(a);
    if (d == nullptr) return false;
  }
  // isEquivalent(new PointerDataType()): a default pointer to nothing.
  const program::DataTypeRecord* t = m_.model().types().find(d->type);
  return t != nullptr && t->kind == program::TypeKind::Pointer && t->target < 0 && t->length < 0;
}

std::optional<Address> Recovery::referenced_function(Address a) {
  const std::vector<Address> refs = reference_from_addresses(a);
  if (refs.size() != 1) return std::nullopt;
  Address target = refs[0];
  if (m_.program().registers().find("LowBitCodeMode") != nullptr) target = {target.space, target.offset & ~std::uint64_t{1}};
  if (defined_data_at(target) != nullptr) return std::nullopt;
  std::optional<Address> f = function_at(target);
  if (!f) {
    f = create_function(target);
    if (!f) return std::nullopt;
  }
  // getThunkedFunction(true): the end of the thunk chain.
  const program::FunctionManager& functions = m_.model().functions();
  const program::SymbolTable& table = m_.model().symbols();
  for (int depth = 0; depth < 64; ++depth) {
    const program::Function* fn = m_.model().function_at(*f);
    if (fn == nullptr || !fn->thunked) break;
    const program::Function* next = functions.find(*fn->thunked);
    if (next == nullptr) {
      const program::Symbol* s = table.find(*fn->thunked);
      if (s == nullptr) return std::nullopt;
      f = s->address;
      break;
    }
    f = next->entry;
  }
  return f;
}

bool Recovery::is_function_pointer(Address a, bool allow_null) {
  if (is_null_pointer(a) && allow_null) return true;
  if (const program::DefinedData* d = defined_data_at(a)) {
    const program::DataTypeRecord* t = m_.model().types().find(m_.model().types().typedef_base(d->type));
    return t != nullptr && t->kind == program::TypeKind::Pointer && referenced_function(a).has_value();
  }
  try {
    create_data(a, "pointer");
    if (referenced_function(a)) return true;
    clear_listing(a, a);
    return false;
  } catch (const JavaException& e) {
    if (e.type == "ghidra.util.exception.CancelledException") throw;
    return false;
  }
}

std::optional<Address> Recovery::referenced_address(Address a) {
  // getReferencedAddress(address, false): a pointer of the address's size read there, if memory
  // holds what it points to.
  const int size = a.space->bits;
  const std::vector<std::uint8_t> b = m_.model().bytes(a, size / 8);
  if (size != 32 && size != 64) return std::nullopt;
  if (static_cast<int>(b.size()) != size / 8) return std::nullopt;
  std::uint64_t v = 0;
  if (m_.program().big_endian()) {
    for (const std::uint8_t x : b) v = (v << 8) | x;
  } else {
    for (auto it = b.rbegin(); it != b.rend(); ++it) v = (v << 8) | *it;
  }
  // memory.getInt's value is sign-extended, and getNewAddress takes it back: makeValidOffset
  // recovers an unsigned space's accidental sign extension, so the 32 bits are the offset.
  if (v > a.space->max_offset()) throw JavaException("ghidra.program.model.address.AddressOutOfBoundsException", "Offset is outside the space");
  const Address to{a.space, v};
  if (m_.program().block_at(to) == nullptr) return std::nullopt;
  return to;
}

// Classes and their vftables.

std::vector<std::string> Recovery::data_type_category_path(std::int64_t ns) const {
  std::vector<std::string> out{std::string(kClassDataFolder)};
  for (std::string& n : namespace_path_list(ns)) out.push_back(std::move(n));
  return out;
}

bool Recovery::data_type_category_exists(std::int64_t ns) const {
  std::string path;
  for (const std::string& e : data_type_category_path(ns)) path += "/" + e;
  for (const std::string& p : m_.model().types().category_paths()) {
    if (p == path) return true;
  }
  return false;
}

ClassRef Recovery::class_of(std::int64_t ns) const {
  const ClassRef* c = namespace_to_class_.get(ns);
  return c == nullptr ? nullptr : *c;
}

ClassRef Recovery::create_new_class(std::int64_t ns, bool has_vftable) {
  RecoveredClass& c = classes_.emplace_back();
  c.name = namespace_name(ns, false);
  c.class_path = data_type_category_path(ns);
  c.ns = ns;
  c.has_vftable = has_vftable;
  namespace_to_class_.put(ns, &c);
  return &c;
}

std::vector<const program::Symbol*> Recovery::list_of_vftable_symbols() const {
  // getSymbolIterator("*vftable*", true): every symbol by id whose name holds "vftable"; the
  // first at an address taken, if it's "vftable" or its name after the first character starts so.
  std::vector<const program::Symbol*> out;
  std::set<Address> found;
  for (const program::Symbol& s : m_.model().symbols().all()) {
    const std::string n = symbol_name(s);
    if (n.find("vftable") == std::string::npos) continue;
    if (found.contains(s.address)) continue;
    if (n == "vftable" || n.substr(1).starts_with("vftable")) {
      out.push_back(&s);
      found.insert(s.address);
    }
  }
  return out;
}

std::vector<const program::Symbol*> Recovery::class_vftable_symbols(std::int64_t ns) const {
  std::vector<const program::Symbol*> out;
  std::set<Address> found;
  for (const program::Symbol* s : symbols_in(ns)) {
    if (found.contains(s->address)) continue;
    const std::string n = symbol_name(*s);
    if (n == "vftable" || n.substr(1).starts_with("vftable") || n.find("vftable_for_") != std::string::npos || n.find("vftable{for") != std::string::npos) {
      out.push_back(s);
      found.insert(s->address);
    }
  }
  return out;
}

std::optional<int> Recovery::create_vftable(Address vftable, bool allow_null, bool allow_default_refs_in_middle) {
  int count = 0;
  const program::MemoryBlock* block = m_.program().block_at(vftable);
  if (block == nullptr) return std::nullopt;
  if (block->name == "EXTERNAL" || !block->initialized()) return std::nullopt;
  Address a = vftable;
  bool still = true;
  const auto in_block = [&](Address x) { return x.space == block->start.space && x.offset >= block->start.offset && x.offset <= block->end().offset; };
  while (in_block(a) && still && is_function_pointer(a, allow_null)) {
    ++count;
    a = {a.space, a.offset + static_cast<std::uint64_t>(pointer_size_)};
    // getPrimarySymbol: a stored one, else the dynamic (DEFAULT) one references make.
    const program::Symbol* primary = m_.model().primary_symbol(a);
    if (primary == nullptr && !m_.model().has_dynamic_symbol(a)) continue;
    if (primary != nullptr && primary->source != m_.model().symbols().default_source) still = false;
    if (!allow_default_refs_in_middle) still = false;
  }
  return count;
}

bool Recovery::create_vftable_array(Address vftable, int count) {
  clear_listing(vftable, {vftable.space, vftable.offset + static_cast<std::uint64_t>(count * pointer_size_ - 1)});
  edit::TypeSpec pointer;
  pointer.kind = edit::TypeSpec::Kind::Pointer;
  const edit::TypeSpec array = edit::TypeSpec::array(pointer, count);
  auto r = write("Create Data", [&]() -> Result<void> { return m_.editor().create_data(vftable, array, m_.model()); });
  return r.has_value();
}

std::optional<std::vector<std::optional<Address>>> Recovery::functions_from_vftable(Address vftable, bool allow_null, bool allow_default_refs_in_middle) {
  std::vector<std::optional<Address>> out;
  const program::DataTypeManager& types = m_.model().types();
  const auto all_pointers = [&](const program::DefinedData* d) -> bool {
    // isArrayOrStructureOfAllPointers.
    if (d == nullptr) return false;
    const program::DataTypeRecord* t = types.find(types.typedef_base(d->type));
    if (t == nullptr) return false;
    if (t->kind == program::TypeKind::Array) {
      const program::DataTypeRecord* e = types.find(types.typedef_base(t->target));
      return t->count == 0 || (e != nullptr && e->kind == program::TypeKind::Pointer);
    }
    if (t->kind == program::TypeKind::Composite && !t->is_union) {
      for (const program::TypeComponent& c : t->components) {
        const program::DataTypeRecord* ct = types.find(types.typedef_base(c.type));
        if (ct == nullptr || ct->kind != program::TypeKind::Pointer) return false;
      }
      return true;
    }
    return false;
  };
  const program::DefinedData* data = defined_data_at(vftable);
  if (!all_pointers(data)) {
    const std::optional<int> count = create_vftable(vftable, allow_null, allow_default_refs_in_middle);
    if (!count || *count == 0) return std::nullopt;
    if (!create_vftable_array(vftable, *count)) return std::nullopt;
    data = defined_data_at(vftable);
    if (data == nullptr) return std::nullopt;
  }
  const program::DataTypeRecord* t = types.find(types.typedef_base(data->type));
  if (t == nullptr) return std::nullopt;
  std::vector<Address> slots;
  if (t->kind == program::TypeKind::Composite) {
    const std::string category = types.type_category(t->id);
    if (category == "/" + std::string(kClassDataFolder) || category.starts_with("/" + std::string(kClassDataFolder) + "/")) return std::nullopt;
    for (const program::TypeComponent& c : t->components) slots.push_back({vftable.space, vftable.offset + static_cast<std::uint64_t>(c.offset)});
  } else {
    const int element = element_length(types, *t);
    for (int i = 0; i < t->count; ++i) slots.push_back({vftable.space, vftable.offset + static_cast<std::uint64_t>(i * element)});
  }
  for (const Address slot : slots) {
    check_canceled();
    // A zero pointer inside the vftable's data is a null slot too. isNullPointer reads only
    // data that starts there, so Java drops an array's null elements and the slots after them move
    // up (an abstract Itanium class's destructor slots: its structure then misplaces every member).
    if (allow_null && (is_null_pointer(slot) || has_num_zeros(slot, pointer_size_))) {
      out.emplace_back(std::nullopt);
      continue;
    }
    if (const std::optional<Address> f = referenced_function(slot)) out.emplace_back(*f);
  }
  // A vftable doesn't end with a null slot (a pure or deleted one points to a function); the
  // zeros counted after its last function are what follows it (padding, the next vtable's offsets).
  while (!out.empty() && !out.back()) out.pop_back();
  return out;
}

std::vector<ClassRef> Recovery::recover_classes_from_vftables(const std::vector<const program::Symbol*>& vftables, bool allow_null,
                                                              bool allow_default_refs_in_middle) {
  std::vector<ClassRef> recovered;
  for (const program::Symbol* vs : vftables) {
    check_canceled();
    const Address vftable = vs->address;
    const std::int64_t ns = parent_namespace(*vs);
    if (ns == 0) continue;
    auto vfunctions = functions_from_vftable(vftable, allow_null, allow_default_refs_in_middle);
    if (!vfunctions) continue;
    ClassRef c = class_of(ns);
    if (c == nullptr) {
      c = create_new_class(ns, true);
      c->add_vftable_address(vftable);
      c->add_vftable_vfunctions_mapping(vftable, std::move(*vfunctions));
      recovered.push_back(c);
    } else {
      c->add_vftable_address(vftable);
      c->add_vftable_vfunctions_mapping(vftable, std::move(*vfunctions));
      if (!contains_ref(recovered, c)) recovered.push_back(c);
    }
    if (!vftable_to_class_.contains(vftable)) vftable_to_class_.put(vftable, c);
    const std::vector<Address> refs = references_to(vftable);
    for (const Address r : refs) vftable_ref_to_vftable_.put(r, vftable);
    // createVftableReferenceToFunctionMapping: a HashMap by reference address.
    AddressHashMap<Address> ref_to_function;
    for (const Address r : refs) {
      check_canceled();
      if (const std::optional<Address> f = function_containing(r)) ref_to_function.put(r, *f);
    }
    const std::vector<Address> keys = ref_to_function.keys();
    std::vector<Address> possible;  // findPossibleConstructorDestructors
    for (const Address r : keys) RecoveredClass::add_unique(possible, *ref_to_function.get(r));
    // addFunctionsToClassMapping.
    for (const Address f : possible) {
      if (std::vector<ClassRef>* list = function_to_classes_.get(f)) {
        if (!contains_ref(*list, c)) list->push_back(c);
      } else {
        function_to_classes_.put(f, {c});
      }
    }
    // addFunctionToVftableReferencesMapping.
    for (const Address r : keys) {
      const Address f = *ref_to_function.get(r);
      if (std::vector<Address>* list = function_to_vftable_refs_.get(f)) {
        RecoveredClass::add_unique(*list, r);
      } else {
        function_to_vftable_refs_.put(f, {r});
      }
    }
    c->add_constructor_destructor_list(possible);
    c->add_indeterminate_constructor_or_destructor_list(possible);
  }
  return recovered;
}

void Recovery::update_class_with_parent(ClassRef parent, ClassRef child) {
  if (contains_ref(parent->child_classes, child) && contains_ref(child->parent_list, parent)) return;
  child->add_parent(parent);
  child->has_parent_class = true;
  parent->has_child_class = true;
  parent->add_child_class(child);
}

std::int64_t Recovery::promote_to_class_namespace(std::int64_t ns) {
  // NamespaceUtils.convertNamespaceToClass.
  std::int64_t made = ns;
  auto r = write("Convert To Class", [&]() -> Result<void> {
    auto id = m_.editor().convert_to_class(ns);
    if (!id) return std::unexpected(id.error());
    made = *id;
    return {};
  });
  if (!r) throw JavaException("ghidra.util.exception.InvalidInputException", r.error().message);
  return made;
}

// RTTIWindowsClassRecoverer.

std::vector<ClassRef> Recovery::recover_classes_from_class_hierarchy_descriptors() {
  std::vector<ClassRef> recovered;
  // A class hierarchy descriptor with two labels (the RTTI analyzer's and a PDB's) is one.
  std::vector<const program::Symbol*> descriptors;
  std::set<Address> seen;
  for (const program::Symbol* s : labels_in_initialized_memory(std::string(kClassHierarchyDescriptorLabel), false)) {
    if (seen.insert(s->address).second) descriptors.push_back(s);
  }
  const program::SymbolTable& table = m_.model().symbols();
  for (const program::Symbol* chd : descriptors) {
    check_canceled();
    std::int64_t ns = parent_namespace(*chd);
    if (ns == 0) {
      warnings_.push_back("ClassHierarchyDescriptor at " + program::ghidra_address_string(chd->address) + " is unexpectedly in the Global namespace");
      continue;
    }
    // Recovered already (or by a run of Geryon's, which keeps a record of it).
    if (class_recorded(ns)) continue;
    if (symbol_type(ns) != table.class_type) {
      ns = promote_to_class_namespace(ns);
      if (symbol_type(ns) != table.class_type) continue;
    }
    const std::vector<const program::Symbol*> vftables = class_vftable_symbols(ns);
    if (vftables.empty()) {
      if (class_of(ns) == nullptr) {
        ClassRef c = create_new_class(ns, false);
        recovered.push_back(c);
      }
    } else {
      const std::vector<ClassRef> with_vftables = recover_classes_from_vftables(vftables, false, false);
      if (with_vftables.size() != 1) continue;
      // A class already recovered isn't listed twice.
      if (!contains_ref(recovered, with_vftables[0])) recovered.push_back(with_vftables[0]);
    }
  }
  return recovered;
}

void Recovery::determine_vftable_offsets_from_rtti(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    for (const Address vftable : c->vftable_addresses) {
      check_canceled();
      const Address col_pointer{vftable.space, vftable.offset - static_cast<std::uint64_t>(pointer_size_)};
      if (defined_data_at(vftable) == nullptr) create_data(col_pointer, "pointer");
      const std::optional<Address> col = referenced_address(col_pointer);
      if (!col) continue;
      const std::optional<std::int32_t> offset = read_int({col->space, col->offset + 4});
      if (!offset) throw JavaException("ghidra.program.model.mem.MemoryAccessException", "Unable to read bytes at " + program::ghidra_address_string(*col));
      c->add_class_offset_to_vftable_mapping(*offset, vftable);
    }
  }
}

int Recovery::class_inheritance_flag(std::int64_t ns) {
  const std::vector<const program::Symbol*> symbols = symbols_named_in(std::string(kClassHierarchyDescriptorLabel), ns, false);
  if (symbols.empty()) return kNone;
  const Address at{symbols[0]->address.space, symbols[0]->address.offset + 4};
  const std::optional<std::int32_t> v = read_int(at);
  if (!v) throw JavaException("ghidra.program.model.mem.MemoryAccessException", "Unable to read bytes at " + program::ghidra_address_string(at));
  return *v;
}

void Recovery::set_class_inheritance_type(ClassRef c, int flag) {
  if ((flag & kChdMultinh) == 0) {
    c->single_inheritance = true;
    c->multiple_inheritance = false;
    c->inherits_virtual_ancestor = (flag & kChdVirtinh) != 0;
  } else {
    c->single_inheritance = false;
    c->multiple_inheritance = true;
    c->multiple_virtual_inheritance = (flag & kChdVirtinh) != 0;
  }
  if ((flag & kChdAmbiguous) == kChdAmbiguous) {
    c->single_inheritance = false;
    c->multiple_inheritance = true;
  }
}

void Recovery::assign_class_inheritance_and_hierarchies(std::vector<ClassRef>& classes) {
  for (auto it = classes.begin(); it != classes.end();) {
    check_canceled();
    const int flag = class_inheritance_flag((*it)->ns);
    if (flag == kNone) {
      it = classes.erase(it);
      continue;
    }
    set_class_inheritance_type(*it, flag);
    ++it;
  }
  class_hierarchy_from_rtti(classes);
}

std::vector<ClassRef> Recovery::class_hierarchy_from_rtti(ClassRef c) {
  std::vector<ClassRef> hierarchy;
  // The base class array's labels counted by address (the RTTI analyzer's and a PDB's at
  // one place are one array), where Java throws "More than one Base Class Array".
  std::vector<const program::Symbol*> arrays;
  std::set<Address> seen;
  for (const program::Symbol* s : symbols_named_in(std::string(kBaseClassArrayLabel), c->ns, false)) {
    if (seen.insert(s->address).second) arrays.push_back(s);
  }
  if (arrays.size() > 1) throw JavaException("java.lang.IllegalArgumentException", "More than one Base Class Array for " + class_name(*c));
  if (arrays.empty()) return hierarchy;
  const Address array = arrays[0]->address;
  const program::DefinedData* data = defined_data_at(array);
  if (data == nullptr) throw JavaException("java.lang.NullPointerException", "no Base Class Array data at " + program::ghidra_address_string(array));
  const program::DataTypeManager& types = m_.model().types();
  const program::DataTypeRecord* t = types.find(types.typedef_base(data->type));
  std::vector<Address> pointers;
  if (t != nullptr && t->kind == program::TypeKind::Array) {
    const int element = element_length(types, *t);
    for (int i = 0; i < t->count; ++i) pointers.push_back({array.space, array.offset + static_cast<std::uint64_t>(i * element)});
  } else if (t != nullptr && t->kind == program::TypeKind::Composite) {
    for (const program::TypeComponent& comp : t->components) pointers.push_back({array.space, array.offset + static_cast<std::uint64_t>(comp.offset)});
  }
  for (const Address pointer : pointers) {
    check_canceled();
    const std::optional<Address> bcd = single_referenced_address(pointer);
    if (!bcd) throw JavaException("java.lang.IllegalArgumentException", "Missing expected pointer at " + program::ghidra_address_string(pointer));
    const program::Symbol* primary = m_.model().primary_symbol(*bcd);
    if (primary == nullptr) throw JavaException("java.lang.IllegalArgumentException", "Missing expected BaseClassDescriptor symbol at " + program::ghidra_address_string(*bcd));
    const std::int64_t ns = parent_namespace(*primary);
    if (class_of(ns) == nullptr) create_new_class(ns, false);
    const ClassRef pointed = class_of(ns);
    if (!hierarchy.empty() && hierarchy.back() == pointed) continue;
    hierarchy.push_back(pointed);
  }
  return hierarchy;
}

void Recovery::assign_single_inheritance_ancestors(const std::vector<ClassRef>& hierarchy) {
  ClassRef current = hierarchy[0];
  for (std::size_t i = 1; i < hierarchy.size(); ++i) {
    check_canceled();
    const ClassRef parent = hierarchy[i];
    if (!current->has_parent_class) update_class_with_parent(parent, current);
    current = parent;
  }
}

void Recovery::class_hierarchy_from_rtti(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    std::vector<ClassRef> hierarchy = class_hierarchy_from_rtti(c);
    if (hierarchy.empty()) throw JavaException("java.lang.IllegalArgumentException", "Unexpected empty class hierarchy for " + class_name(*c));
    // setClassHierarchy: addAll to the class's own list.
    c->class_hierarchy.insert(c->class_hierarchy.end(), hierarchy.begin(), hierarchy.end());
    if (c->single_inheritance) {
      assign_single_inheritance_ancestors(hierarchy);
      if (c->parent_list.size() == 1) {
        const ClassRef parent = c->parent_list[0];
        c->add_class_hierarchy_mapping(parent, &parent->class_hierarchy);
      }
    }
  }
  for (const ClassRef c : classes) {
    check_canceled();
    if (!c->multiple_inheritance) continue;
    const std::vector<ClassRef> hierarchy = c->class_hierarchy;
    if (hierarchy.size() <= 1) throw JavaException("java.lang.IllegalArgumentException", "Class hierarchy for class should be more than 1 since it has multiple inheritance" + class_name(*c));
    std::size_t index = 1;
    while (index < hierarchy.size()) {
      check_canceled();
      const ClassRef parent = hierarchy[index];
      const std::vector<ClassRef> parent_hierarchy = parent->class_hierarchy;
      if (parent_hierarchy.empty()) throw JavaException("java.lang.IllegalArgumentException", "Parent class has empty class hierarchy " + class_name(*parent));
      c->add_class_hierarchy_mapping(parent, &parent->class_hierarchy);
      update_class_with_parent(parent, c);
      index += parent_hierarchy.size();
    }
  }
}

// The driver.

Result<std::vector<ClassRef>> Recovery::run() {
  try {
    // Roles, members and signatures come from the decompiler; without one the run reads RTTI and
    // vftables alone, which is said rather than passed over.
    if (m_.decompiler().binary.empty()) {
      warnings_.push_back("No decompiler is set: constructors, destructors, data members and signatures weren't recovered");
    }
    // The script's checks, in its order. Where the RTTI analyzer hasn't run, Java runs it; here
    // the user is asked to (no analysis behind their back).
    {
      const program::Program& p = m_.program();
      std::string compiler_spec = p.compiler_spec_id();
      std::ranges::transform(compiler_spec, compiler_spec.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      const std::string compiler = p.option("Program Information", "Compiler").value_or("");
      if (compiler_spec == "gcc" || compiler.find("gcc") != std::string::npos || compiler_spec.find("windows") == std::string::npos) {
        // The Itanium ABI's side: Java's isGcc programs, ELF and MinGW PE; an ELF is taken by its
        // ABI too (a clang ELF Java refuses). Mach-O's C++ isn't supported yet.
        const std::string format = p.option("Program Information", "Executable Format").value_or("");
        const bool elf = format.find("Executable and Linking Format") != std::string::npos;
        const bool pe = format == "Portable Executable (PE)";
        if (!((pe || elf) && (gcc_is_gcc() || elf))) return fail(Errc::Unsupported, "This script will not work on this program type");
        if (elf) {
          // hasDwarf() && !isDwarfLoadedInProgram().
          const bool dwarf = std::ranges::any_of(p.blocks(), [](const program::MemoryBlock& b) { return b.name == ".debug_info" || b.name == ".zdebug_info"; });
          if (dwarf && p.option("Program Information", "DWARF Loaded").value_or("false") != "true") {
            return fail(Errc::Unsupported, "The program contains DWARF but the DWARF analyzer has not been run. Please run the DWARF analyzer to get best results from this script.");
          }
        }
        return run_gcc();
      }
      if (!p.option("Program Information", "RTTI Found")) {
        return fail(Errc::Unsupported, "The RTTI analyzer hasn't been run on this program: run Windows x86 PE RTTI Analyzer first");
      }
      // containsRTTI: a vftable of type_info.
      if (std::ranges::none_of(list_of_vftable_symbols(), [&](const program::Symbol* s) {
            const program::Symbol* parent = m_.model().symbols().find(parent_namespace(*s));
            return parent != nullptr && symbol_name(*parent) == "type_info";
          })) {
        return fail(Errc::Unsupported, "This program does not appear to contain any processed RTTI information. Either it does not contain any or the RTTI Analyzer was not run.");
      }
      // isValidProgramType: a Visual Studio or clang PE.
      if (p.option("Program Information", "Executable Format").value_or("") != "Portable Executable (PE)" ||
          (compiler != "visualstudio:unknown" && compiler != "clang:unknown")) {
        return fail(Errc::Unsupported, "This script will not work on this program type");
      }
      if (pointer_size_ != 4 && pointer_size_ != 8) return fail(Errc::Unsupported, "This program is not a valid program address size.");
    }
    // The script's setPreferredRootNamespaceCategoryPath("/ClassDataTypes"), before anything else:
    // a class's `this` finds its structure there (findPreferredDataType) and a placeholder goes there.
    {
      const auto string_type = compat::Profile::lookup(m_.program().profile().option_types, "STRING_TYPE");
      if (!string_type) return fail(Errc::Unsupported, "the profile has no option types");
      auto r = write("Set Option", [&]() -> Result<void> {
        return m_.editor().set_option("Program Information", "Preferred Root Namespace Category", *string_type, "/" + std::string(kClassDataFolder));
      });
      if (!r) return std::unexpected(r.error());
    }
    // AnalysisMode.SUSPENDED: what the recovery writes isn't analyzed, but for the fixup's.
    const bool ignoring = m_.set_ignore_changes(true);
    struct Restore {
      Manager& m;
      bool ignoring;
      ~Restore() { (void)m.set_ignore_changes(ignoring); }
    } restore{m_, ignoring};
    if (options_.fixup_program) fix_up_program();
    read_records();
    std::vector<ClassRef> classes = recover_classes_from_class_hierarchy_descriptors();
    determine_vftable_offsets_from_rtti(classes);
    if (classes.empty()) return classes;
    assign_class_inheritance_and_hierarchies(classes);
    // One class's hierarchy, or those not recovered yet.
    if (auto r = limit_scope(classes); !r) return std::unexpected(r.error());
    if (classes.empty()) return classes;
    if (has_debug_symbols()) {
      // With a PDB, its structures and names: what processConstructorAndDestructors works out.
      retrieve_existing_class_structures(classes);
      record_evidence(classes, "00-discovery");
      assign_constructors_and_destructors_using_existing_name(classes);
      record_evidence(classes, "00-pdb");
    } else {
      process_constructors_and_destructors(classes);
    }
    create_vftable_order_map(classes);
    determine_parent_class_info_from_base_class_array(classes);
    assign_parent_class_to_vftables(classes);
    if (options_.data_members) figure_out_class_data_members(classes);
    if (!options_.trace_file.empty()) {
      if (std::FILE* f = std::fopen(options_.trace_file.c_str(), "w")) {
        const std::string text = trace(classes);
        std::fwrite(text.data(), 1, text.size(), f);
        std::fclose(f);
      }
    }
    if (options_.short_template_names) create_shortened_template_names_for_classes(classes);
    create_and_apply_class_structures(classes);
    fixup_purecall_function_defs();
    if (!has_debug_symbols()) {
      update_multi_vftable_labels(classes);
      // removeEmptyClassesAndStructures removes only what the Function ID cleanup found, which
      // isn't done, so there's nothing for it.
      fix_up_deleting_destructors(classes);
    }
    if (options_.bookmark_found_functions) bookmark_functions(classes);
    last_summary_ = summary(classes);
    if (options_.records) write_records(last_summary_);
    if (!options_.trace_file.empty()) {
      if (std::FILE* f = std::fopen(options_.trace_file.c_str(), "w")) {
        const std::string text = trace(classes);
        std::fwrite(text.data(), 1, text.size(), f);
        std::fclose(f);
      }
    }
    return classes;
  } catch (const JavaException& e) {
    return fail(Errc::Internal, e.type + ": " + e.what());
  }
}

std::string Recovery::trace(const std::vector<ClassRef>& classes) const {
  std::string out;
  const auto addr = [](Address a) { return program::ghidra_address_string(a); };
  for (const ClassRef c : classes) {
    std::string line = "{";
    const auto key = [&](const char* k) {
      if (line.size() > 1) line += ",";
      line += "\"";
      line += k;
      line += "\":";
    };
    const auto str = [&](const std::string& s) {
      line += "\"";
      for (const char ch : s) {
        if (ch == '"' || ch == '\\') line += '\\';
        line += ch;
      }
      line += "\"";
    };
    const auto names = [&](const std::vector<ClassRef>& list) {
      line += "[";
      for (std::size_t i = 0; i < list.size(); ++i) {
        if (i > 0) line += ",";
        str(class_name(*list[i]));
      }
      line += "]";
    };
    const auto entries = [&](const std::vector<Address>& list) {
      line += "[";
      for (std::size_t i = 0; i < list.size(); ++i) {
        if (i > 0) line += ",";
        str(addr(list[i]));
      }
      line += "]";
    };
    key("class"), str(class_name(*c));
    std::string category;
    for (const std::string& e : c->class_path) category += "/" + e;
    key("category"), str(category);
    key("parents"), names(c->parent_list);
    key("base_types");
    line += "[";
    for (std::size_t i = 0; i < c->parent_to_base_type.entries().size(); ++i) {
      const auto& [p, v] = c->parent_to_base_type.entries()[i];
      if (i > 0) line += ",";
      line += "[";
      str(class_name(*p));
      line += v ? ",true]" : ",false]";
    }
    line += "]";
    key("hierarchy"), names(c->class_hierarchy);
    key("children"), names(c->child_classes);
    key("hierarchy_map");
    line += "[";
    for (std::size_t i = 0; i < c->class_hierarchy_map.entries().size(); ++i) {
      const auto& [p, list] = c->class_hierarchy_map.entries()[i];
      if (i > 0) line += ",";
      line += "[";
      str(class_name(*p));
      line += ",";
      names(*list);
      line += "]";
    }
    line += "]";
    key("vftables");
    line += "[";
    for (std::size_t i = 0; i < c->vftable_addresses.size(); ++i) {
      const Address v = c->vftable_addresses[i];
      if (i > 0) line += ",";
      line += "{\"a\":";
      str(addr(v));
      line += ",\"base\":";
      if (const ClassRef* b = c->vftable_to_base_class.get(v)) {
        str(class_name(**b));
      } else {
        line += "null";
      }
      line += ",\"slots\":[";
      if (const auto* slots = c->virtual_functions(v)) {
        for (std::size_t j = 0; j < slots->size(); ++j) {
          if (j > 0) line += ",";
          if ((*slots)[j]) {
            str(addr(*(*slots)[j]));
          } else {
            line += "null";
          }
        }
      }
      line += "]}";
    }
    line += "]";
    const auto int_map = [&](const std::vector<std::pair<int, Address>>& map) {
      std::vector<std::pair<std::string, Address>> sorted;  // a TreeMap of the decimal keys
      for (const auto& [k, v] : map) sorted.emplace_back(std::to_string(k), v);
      std::ranges::sort(sorted);
      line += "{";
      for (std::size_t i = 0; i < sorted.size(); ++i) {
        if (i > 0) line += ",";
        str(sorted[i].first);
        line += ":";
        str(addr(sorted[i].second));
      }
      line += "}";
    };
    key("vftable_offsets"), int_map(c->class_offset_to_vftable);
    key("vftable_order"), int_map(c->order_to_vftable);
    key("vbtable");
    if (c->vbtable_address) {
      str(addr(*c->vbtable_address));
    } else {
      line += "null";
    }
    key("vbtable_offset"), line += std::to_string(c->vbtable_offset);
    key("flags");
    line += "[";
    for (const bool b : {c->has_vftable, c->single_inheritance, c->multiple_inheritance, c->multiple_virtual_inheritance, c->inherits_virtual_ancestor,
                         c->diamond_shaped, c->public_class}) {
      if (line.back() != '[') line += ",";
      line += b ? "true" : "false";
    }
    line += "]";
    key("constructors"), entries(c->constructor_list);
    key("inlined_constructors"), entries(c->inlined_constructor_list);
    key("destructors"), entries(c->destructor_list);
    key("inlined_destructors"), entries(c->inlined_destructor_list);
    key("nonthis_destructors"), entries(c->non_this_destructors);
    key("deleting_destructors"), entries(c->deleting_destructors);
    key("clones"), entries(c->clone_functions);
    key("vbase_destructor");
    if (c->vbase_destructor) {
      str(addr(*c->vbase_destructor));
    } else {
      line += "null";
    }
    key("indeterminate"), entries(c->indeterminate_list);
    key("indeterminate_inline"), entries(c->indeterminate_inline_list);
    key("cd_functions"), entries(c->constructor_and_destructor_list);
    key("members");
    line += "[";
    if (c->computed_structure != nullptr) {
      bool first = true;
      for (const edit::DataType::Component& comp : c->computed_structure->components) {
        if (comp.type == nullptr || comp.type->kind == edit::DataType::Kind::Default) continue;  // getDefinedComponents
        if (!first) line += ",";
        first = false;
        line += "[" + std::to_string(comp.offset) + "," + std::to_string(comp.length) + ",";
        str(path_name(*comp.type));
        line += ",";
        str(comp.name.value_or(""));
        line += "]";
      }
    }
    line += "]";
    // Geryon's own: which step gave each role (the reference has no such field).
    key("evidence");
    line += "[";
    for (std::size_t i = 0; i < c->evidence.size(); ++i) {
      if (i > 0) line += ",";
      line += "[";
      str(c->evidence[i].role);
      line += ",";
      str(addr(c->evidence[i].function));
      line += ",";
      str(c->evidence[i].step);
      line += "]";
    }
    line += "]";
    line += "}\n";
    out += line;
  }
  return out;
}

}  // namespace geryon::analysis::classes
