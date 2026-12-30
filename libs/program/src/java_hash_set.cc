// java.util.HashMap, as far as the order it iterates in: bins of 8 or more turn into red-black
// trees in tables of 64 or more, whose root goes to the front of the chain, and tree nodes join
// the chain right after their parent.
#include <cstdint>
#include <deque>
#include <vector>

#include "geryon/program/address.hh"

namespace geryon::program {

namespace {

constexpr int kTreeify = 8, kUntreeify = 6, kMinTreeifyCapacity = 64;

struct Node {
  std::int32_t hash = 0;
  std::size_t key = 0;
  Node* next = nullptr;
  Node* parent = nullptr;
  Node* left = nullptr;
  Node* right = nullptr;
  Node* prev = nullptr;
  bool red = false, tree = false;
};

class HashSet {
 public:
  explicit HashSet(const std::vector<std::int32_t>& hashes) : hashes_(hashes) {}

  void add(std::size_t key) {
    if (table_.empty()) resize();
    const std::int32_t h = spread(hashes_[key]);
    Node*& head = slot(h);
    if (head == nullptr) {
      head = make(h, key);
    } else if (head->tree) {
      put_tree(head, h, key);
    } else {
      Node* p = head;
      for (int count = 0;; ++count) {
        if (p->next == nullptr) {
          p->next = make(h, key);
          if (count >= kTreeify - 1) treeify_bin(h);
          break;
        }
        p = p->next;
      }
    }
    if (++size_ > threshold_) resize();
  }

  [[nodiscard]] std::vector<std::size_t> order() const {
    std::vector<std::size_t> out;
    for (Node* head : table_) {
      for (Node* n = head; n != nullptr; n = n->next) out.push_back(n->key);
    }
    return out;
  }

 private:
  static std::int32_t spread(std::int32_t h) {
    const auto u = static_cast<std::uint32_t>(h);
    return static_cast<std::int32_t>(u ^ (u >> 16));
  }
  [[nodiscard]] std::size_t index(std::int32_t h) const { return static_cast<std::uint32_t>(h) & (table_.size() - 1); }
  Node*& slot(std::int32_t h) { return table_[index(h)]; }
  Node* make(std::int32_t h, std::size_t key) {
    Node& n = nodes_.emplace_back();
    n.hash = h;
    n.key = key;
    return &n;
  }

  void resize() {
    const std::size_t old_capacity = table_.size();
    const std::size_t capacity = old_capacity == 0 ? 16 : old_capacity * 2;
    threshold_ = capacity * 3 / 4;
    std::vector<Node*> old(capacity, nullptr);
    old.swap(table_);
    for (std::size_t j = 0; j < old_capacity; ++j) {
      Node* e = old[j];
      if (e == nullptr) continue;
      if (e->next == nullptr) {
        slot(e->hash) = e;
      } else if (e->tree) {
        split(e, j, old_capacity);
      } else {
        Node* lo_head = nullptr;
        Node* lo_tail = nullptr;
        Node* hi_head = nullptr;
        Node* hi_tail = nullptr;
        for (Node* n = e; n != nullptr; n = n->next) {
          if ((static_cast<std::uint32_t>(n->hash) & old_capacity) == 0) {
            (lo_tail == nullptr ? lo_head : lo_tail->next) = n;
            lo_tail = n;
          } else {
            (hi_tail == nullptr ? hi_head : hi_tail->next) = n;
            hi_tail = n;
          }
        }
        if (lo_tail != nullptr) lo_tail->next = nullptr;
        if (hi_tail != nullptr) hi_tail->next = nullptr;
        table_[j] = lo_head;
        table_[j + old_capacity] = hi_head;
      }
    }
  }

  void treeify_bin(std::int32_t h) {
    if (table_.size() < kMinTreeifyCapacity) {
      resize();
      return;
    }
    Node* head = slot(h);
    Node* tail = nullptr;
    for (Node* n = head; n != nullptr; n = n->next) {
      n->tree = true;
      n->prev = tail;
      tail = n;
    }
    treeify(head);
  }

  void treeify(Node* first) {
    Node* root = nullptr;
    for (Node* x = first; x != nullptr; x = x->next) {
      x->left = x->right = nullptr;
      if (root == nullptr) {
        x->parent = nullptr;
        x->red = false;
        root = x;
        continue;
      }
      for (Node* p = root;;) {
        const bool to_left = p->hash >= x->hash;
        Node* const xp = p;
        p = to_left ? p->left : p->right;
        if (p == nullptr) {
          x->parent = xp;
          (to_left ? xp->left : xp->right) = x;
          root = balance(root, x);
          break;
        }
      }
    }
    root_to_front(root);
  }

  void root_to_front(Node* root) {
    Node*& head = slot(root->hash);
    Node* const first = head;
    if (root == first) return;
    head = root;
    Node* const previous = root->prev;
    if (root->next != nullptr) root->next->prev = previous;
    if (previous != nullptr) previous->next = root->next;
    if (first != nullptr) first->prev = root;
    root->next = first;
    root->prev = nullptr;
  }

  void put_tree(Node* head, std::int32_t h, std::size_t key) {
    Node* root = head;
    while (root->parent != nullptr) root = root->parent;
    for (Node* p = root;;) {
      const bool to_left = p->hash >= h;
      Node* const xp = p;
      p = to_left ? p->left : p->right;
      if (p == nullptr) {
        Node* const following = xp->next;
        Node* x = make(h, key);
        x->tree = true;
        x->next = following;
        (to_left ? xp->left : xp->right) = x;
        xp->next = x;
        x->parent = x->prev = xp;
        if (following != nullptr) following->prev = x;
        root_to_front(balance(root, x));
        return;
      }
    }
  }

  static Node* rotate_left(Node* root, Node* p) {
    Node* const r = p != nullptr ? p->right : nullptr;
    if (r == nullptr) return root;
    p->right = r->left;
    if (p->right != nullptr) p->right->parent = p;
    r->parent = p->parent;
    if (r->parent == nullptr) {
      root = r;
      root->red = false;
    } else if (r->parent->left == p) {
      r->parent->left = r;
    } else {
      r->parent->right = r;
    }
    r->left = p;
    p->parent = r;
    return root;
  }

  static Node* rotate_right(Node* root, Node* p) {
    Node* const l = p != nullptr ? p->left : nullptr;
    if (l == nullptr) return root;
    p->left = l->right;
    if (p->left != nullptr) p->left->parent = p;
    l->parent = p->parent;
    if (l->parent == nullptr) {
      root = l;
      root->red = false;
    } else if (l->parent->right == p) {
      l->parent->right = l;
    } else {
      l->parent->left = l;
    }
    l->right = p;
    p->parent = l;
    return root;
  }

  static Node* balance(Node* root, Node* x) {
    x->red = true;
    for (;;) {
      Node* xp = x->parent;
      if (xp == nullptr) {
        x->red = false;
        return x;
      }
      Node* xpp = xp->parent;
      if (!xp->red || xpp == nullptr) return root;
      Node* const xppl = xpp->left;
      if (xp == xppl) {
        Node* const xppr = xpp->right;
        if (xppr != nullptr && xppr->red) {
          xppr->red = false;
          xp->red = false;
          xpp->red = true;
          x = xpp;
          continue;
        }
        if (x == xp->right) {
          x = xp;
          root = rotate_left(root, x);
          xp = x->parent;
          xpp = xp == nullptr ? nullptr : xp->parent;
        }
        if (xp != nullptr) {
          xp->red = false;
          if (xpp != nullptr) {
            xpp->red = true;
            root = rotate_right(root, xpp);
          }
        }
      } else {
        if (xppl != nullptr && xppl->red) {
          xppl->red = false;
          xp->red = false;
          xpp->red = true;
          x = xpp;
          continue;
        }
        if (x == xp->left) {
          x = xp;
          root = rotate_right(root, x);
          xp = x->parent;
          xpp = xp == nullptr ? nullptr : xp->parent;
        }
        if (xp != nullptr) {
          xp->red = false;
          if (xpp != nullptr) {
            xpp->red = true;
            root = rotate_left(root, xpp);
          }
        }
      }
    }
  }

  void split(Node* first, std::size_t at, std::size_t bit) {
    Node* lo_head = nullptr;
    Node* lo_tail = nullptr;
    Node* hi_head = nullptr;
    Node* hi_tail = nullptr;
    int lo = 0, hi = 0;
    for (Node* e = first; e != nullptr;) {
      Node* const next = e->next;
      e->next = nullptr;
      if ((static_cast<std::uint32_t>(e->hash) & bit) == 0) {
        e->prev = lo_tail;
        (lo_tail == nullptr ? lo_head : lo_tail->next) = e;
        lo_tail = e;
        ++lo;
      } else {
        e->prev = hi_tail;
        (hi_tail == nullptr ? hi_head : hi_tail->next) = e;
        hi_tail = e;
        ++hi;
      }
      e = next;
    }
    const auto place = [&](Node* head, int count, std::size_t slot_at, bool other) {
      if (head == nullptr) return;
      table_[slot_at] = head;
      if (count <= kUntreeify) {
        for (Node* n = head; n != nullptr; n = n->next) n->tree = false;
      } else if (other) {
        treeify(head);
      }
    };
    place(lo_head, lo, at, hi_head != nullptr);
    place(hi_head, hi, at + bit, lo_head != nullptr);
  }

  const std::vector<std::int32_t>& hashes_;
  std::vector<Node*> table_;
  std::deque<Node> nodes_;
  std::size_t size_ = 0, threshold_ = 0;
};

}  // namespace

std::vector<std::size_t> java_hash_set_order(const std::vector<std::int32_t>& hashes) {
  HashSet set(hashes);
  for (std::size_t i = 0; i < hashes.size(); ++i) set.add(i);
  return set.order();
}

}  // namespace geryon::program
