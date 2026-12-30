#include "geryon/compare/pinning.hh"

#include <algorithm>
#include <cstdint>
#include <deque>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>

#include "crc.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/program/address.hh"
#include "geryon/program/functions.hh"

namespace geryon::compare {

namespace {

using detail::hash_two;
using decomp::HighTree;
using decomp::HighVarnode;

// PcodeOp's opcodes, as many as Pinning reads.
constexpr int kCall = 7, kIntEqual = 11, kIntNotEqual = 12, kIntAdd = 19, kIntCarry = 21, kIntScarry = 22, kIntXor = 26, kIntAnd = 27,
              kIntOr = 28, kIntMult = 32, kBoolXor = 38, kBoolAnd = 39, kBoolOr = 40, kFloatEqual = 41, kFloatNotEqual = 42, kFloatAdd = 47,
              kFloatMult = 49, kMultiequal = 60, kCast = 64, kPtrsub = 66;

/// PcodeOp.isCommutative.
bool commutative_opcode(int opc) {
  switch (opc) {
    case kIntEqual:
    case kIntNotEqual:
    case kIntAdd:
    case kIntXor:
    case kIntAnd:
    case kIntOr:
    case kIntMult:
    case kBoolXor:
    case kBoolAnd:
    case kBoolOr:
    case kFloatEqual:
    case kFloatNotEqual:
    case kFloatAdd:
    case kFloatMult:
    case kIntCarry:
    case kIntScarry: return true;
    default: return false;
  }
}

/// A varnode as Java's VarnodeAST reads: a LOAD's, STORE's or INDIRECT's special input is a constant.
bool is_constant(const HighVarnode& v) { return v.special.has_value() || (v.space != nullptr && v.space->type == program::SpaceType::Constant); }
bool is_unique(const HighVarnode& v) { return v.space != nullptr && !v.special && v.space->type == program::SpaceType::Unique; }
std::int64_t offset_of(const HighVarnode& v) { return static_cast<std::int64_t>(v.special ? *v.special : v.offset); }

enum Side { kLeft = 0, kRight = 1 };

struct DataGraph;
struct DataVertex;
struct CtrlGraph;
struct CtrlVertex;

struct DataNGram {
  int weight = 1, depth = 0;
  std::int32_t hash = 0;
  DataVertex* root = nullptr;
};

struct DataVertex {
  int uid = 0;
  int op = -1;  ///< the tree's op, by index
  int vn = -1;  ///< the tree's varnode, by index
  DataGraph* graph = nullptr;
  std::vector<DataVertex*> sources, sinks;
  std::vector<DataNGram> ngrams;
  int pass_complete = -1;
  bool paired = false;

  [[nodiscard]] bool is_op() const { return op >= 0; }
  [[nodiscard]] bool collapsed() const { return ngrams.empty(); }
  [[nodiscard]] int opcode() const;
  [[nodiscard]] bool commutative() const {
    if (!is_op()) return false;
    const int opc = opcode();
    return opc == kMultiequal || commutative_opcode(opc);  // MULTIEQUAL counts as commutative here
  }
  void collapse() {
    sinks.clear();
    sources.clear();
    ngrams.clear();
  }
  void next_ngram_source(int index) {
    int size = 1;
    const DataNGram& zero = ngrams[0];
    std::int32_t final_hash;
    if (commutative()) {
      std::uint32_t sum = 0;
      for (DataVertex* n : sources) {
        const DataNGram& g = n->ngrams[static_cast<std::size_t>(index)];
        sum += static_cast<std::uint32_t>(g.hash);
        size += g.weight;
      }
      final_hash = hash_two(zero.hash, static_cast<std::int32_t>(sum));
    } else {
      final_hash = zero.hash;
      for (DataVertex* n : sources) {
        const DataNGram& g = n->ngrams[static_cast<std::size_t>(index)];
        final_hash = hash_two(final_hash, g.hash);
        size += g.weight;
      }
    }
    const int depth = static_cast<int>(ngrams.size());
    ngrams.push_back({size, depth, final_hash, this});
  }
};

/// Associate: a collapsed vertex's partner and the input slot through which it's tied.
struct AssocKey {
  int uid = 0, slot = 0;
  friend auto operator<=>(const AssocKey&, const AssocKey&) = default;
};

struct DataGraph {
  Side side = kLeft;
  const HighTree* tree = nullptr;
  std::deque<DataVertex> nodes;  ///< nodeList
  std::vector<DataVertex*> by_op, by_vn;  ///< opToVert, vnToVert (none: null)
  /// associates, with their keys in the order they were first made (a HashMap's iteration).
  std::map<AssocKey, std::pair<DataVertex*, std::vector<DataVertex*>>> associates;
  std::vector<AssocKey> associate_order;
  bool const_caring = false, ram_caring = true, size_collapse = false;
  int pointer_size = 4;
  std::int64_t pointer_min = 0xffff;

  [[nodiscard]] bool constant_non_pointer(const HighVarnode& v) const {
    if (!is_constant(v)) return false;
    if (v.size != pointer_size) return true;
    const std::int64_t off = offset_of(v);
    return off >= 0 && off <= pointer_min;
  }

  [[nodiscard]] std::int32_t zero_hash(const DataVertex& d) const {
    std::uint32_t encoding = 0;
    if (d.is_op()) {
      const int opc = tree->ops[static_cast<std::size_t>(d.op)].code;
      encoding = static_cast<std::uint32_t>(opc == kPtrsub ? kIntAdd : opc);  // PTRSUB hashed as INT_ADD
      encoding |= 0xc0000000u;
    } else {
      const HighVarnode& v = tree->varnodes[static_cast<std::size_t>(d.vn)];
      const std::uint32_t ram = (ram_caring && v.persists) ? 1 : 0;
      const std::uint32_t constant = is_constant(v) ? 1 : 0;
      int size = v.size;
      if (size_collapse && size > 4) size = 4;
      const auto size_code = static_cast<std::uint32_t>((size << 4) >> 4);
      encoding |= ram << 29;
      encoding |= constant << 28;
      encoding |= size_code;
      encoding |= 1u << 31;
      if (const_caring && constant_non_pointer(v)) return hash_two(static_cast<std::int32_t>(encoding), static_cast<std::int32_t>(offset_of(v)));
    }
    return hash_two(static_cast<std::int32_t>(encoding), 0);
  }

  DataVertex* make(int op, int vn, int id) {
    DataVertex& d = nodes.emplace_back();
    d.op = op;
    d.vn = vn;
    d.graph = this;
    d.uid = id * 2 + side;
    d.ngrams.push_back({1, 0, zero_hash(d), &d});
    return &d;
  }

  void make_association(DataVertex* op, DataVertex* var, DataVertex* assoc, int slot) {
    const AssocKey key{assoc->uid, slot};
    auto [it, made] = associates.try_emplace(key, assoc, std::vector<DataVertex*>{});
    if (made) associate_order.push_back(key);
    it->second.second.push_back(op);
    it->second.second.push_back(var);
  }
  static void replace_in_out_edges(DataVertex* node, DataVertex* replacement) {
    for (DataVertex* out : node->sinks) {
      for (DataVertex*& s : out->sources) {
        if (s == node) s = replacement;
      }
      replacement->sinks.push_back(out);
    }
    node->sinks.clear();
  }
  static void remove_in_edge(DataVertex* node, int in_edge) {
    DataVertex* in = node->sources.at(static_cast<std::size_t>(in_edge));
    std::size_t out_edge = 0;
    for (; out_edge < in->sinks.size(); ++out_edge) {
      if (in->sinks[out_edge] == node) break;
    }
    node->sources.erase(node->sources.begin() + in_edge);
    if (!in->sinks.empty()) in->sinks.erase(in->sinks.begin() + static_cast<std::ptrdiff_t>(out_edge));
  }

  void eliminate_ptrsubs(const std::vector<DataVertex*>& ptrsubs) {
    for (DataVertex* sub : ptrsubs) {
      DataVertex* in0 = sub->sources.at(0);
      const HighVarnode& v0 = tree->varnodes[static_cast<std::size_t>(in0->vn)];
      if (is_constant(v0) && offset_of(v0) == 0) {
        DataVertex* in1 = sub->sources.at(1);
        DataVertex* out = sub->sinks.at(0);
        in1->sinks.clear();
        replace_in_out_edges(out, in1);
        in0->collapse();
        sub->collapse();
        out->collapse();
        make_association(sub, out, in1, 0);
      }
    }
  }

  void eliminate_casts(const std::vector<DataVertex*>& casts) {
    for (DataVertex* cast : casts) {
      DataVertex* in = cast->sources.at(0);
      DataVertex* out = cast->sinks.at(0);
      DataVertex* assoc = nullptr;
      int slot = 0;
      if (out->sinks.size() == 1) {
        assoc = out->sinks.at(0);  // the reading op, preferably
        for (slot = 0; slot < static_cast<int>(assoc->sources.size()); ++slot) {
          if (assoc->sources[static_cast<std::size_t>(slot)] == out) break;
        }
      }
      if (in->sources.size() == 1 && in->sinks.size() == 1 && is_unique(tree->varnodes[static_cast<std::size_t>(in->vn)])) {
        DataVertex* top = in->sources.at(0);
        top->sinks.clear();
        out->sources.clear();
        top->sinks.push_back(out);
        out->sources.push_back(top);
        in->collapse();
        if (assoc == nullptr) assoc = out;
        make_association(cast, in, assoc, slot);
      } else {
        remove_in_edge(cast, 0);
        replace_in_out_edges(out, in);
        out->collapse();
        if (assoc == nullptr) assoc = in;
        make_association(cast, out, assoc, slot);
      }
      cast->collapse();
    }
  }

  void make_ngrams(int count) {
    for (int i = 0; i < count - 1; ++i) {
      for (DataVertex& d : nodes) {
        if (!d.collapsed()) d.next_ngram_source(i);
      }
    }
  }
};

int DataVertex::opcode() const { return graph->tree->ops[static_cast<std::size_t>(op)].code; }

/// The tree's varnodes in VarnodeBank's location order (LocComparator), less the free ones
/// nothing reads.
std::vector<int> varnodes_by_location(const HighTree& t, const program::AddressSpace* variable) {
  // Java's join addresses: each storage of pieces once, at the next offset rounded to 16 bytes.
  std::map<std::vector<std::tuple<const program::AddressSpace*, std::uint64_t, int>>, std::uint64_t> join_offsets;
  std::vector<std::uint64_t> join_at(t.varnodes.size(), 0);
  std::uint64_t allocate = 0;
  for (std::size_t i = 0; i < t.varnodes.size(); ++i) {
    const HighVarnode& v = t.varnodes[i];
    if (!v.join) continue;
    std::vector<std::tuple<const program::AddressSpace*, std::uint64_t, int>> key;
    for (const program::Varnode& p : v.join->varnodes) key.emplace_back(p.address.space, p.address.offset, p.size);
    auto [it, made] = join_offsets.try_emplace(std::move(key), allocate);
    if (made) allocate += static_cast<std::uint64_t>((v.join->size() + 15) & ~15);
    join_at[i] = it->second;
  }
  std::vector<int> order;
  for (std::size_t i = 0; i < t.varnodes.size(); ++i) {
    const HighVarnode& v = t.varnodes[i];
    if (v.def < 0 && v.reads.empty()) continue;
    order.push_back(static_cast<int>(i));
  }
  const auto address = [&](int i) {
    const HighVarnode& v = t.varnodes[static_cast<std::size_t>(i)];
    if (v.special) return program::Address{nullptr, *v.special};  // sorted with the constants below
    if (v.join) return program::Address{variable, join_at[static_cast<std::size_t>(i)]};
    return program::Address{v.space, v.offset};
  };
  const auto compare = [&](int x, int y) -> int {
    const HighVarnode& a = t.varnodes[static_cast<std::size_t>(x)];
    const HighVarnode& b = t.varnodes[static_cast<std::size_t>(y)];
    const program::Address aa = address(x), ba = address(y);
    if (aa.space != ba.space) {
      // A special input decodes to the constant space, which sorts first (its ID is 0).
      if (aa.space == nullptr || ba.space == nullptr) {
        const bool a_const = aa.space == nullptr || aa.space->type == program::SpaceType::Constant;
        const bool b_const = ba.space == nullptr || ba.space->type == program::SpaceType::Constant;
        if (a_const != b_const) return a_const ? -1 : 1;
        if (aa.offset != ba.offset) return aa.offset < ba.offset ? -1 : 1;
      } else {
        const auto c = aa <=> ba;
        if (c != 0) return c < 0 ? -1 : 1;
      }
    } else if (aa.offset != ba.offset) {
      const auto c = aa <=> ba;
      if (c != 0) return c < 0 ? -1 : 1;
    }
    if (a.size != b.size) return a.size < b.size ? -1 : 1;
    if (a.input) return b.input ? 0 : -1;
    if (b.input) return 1;
    if (a.def >= 0) {
      if (b.def < 0) return -1;
      const decomp::HighOp& da = t.ops[static_cast<std::size_t>(a.def)];
      const decomp::HighOp& db = t.ops[static_cast<std::size_t>(b.def)];
      const auto c = da.address <=> db.address;
      if (c != 0) return c < 0 ? -1 : 1;
      if (da.uniq != db.uniq) return da.uniq < db.uniq ? -1 : 1;
      return 0;
    }
    if (b.def >= 0) return 1;
    if (a.unique == b.unique) return 0;
    return a.unique < b.unique ? -1 : 1;
  };
  std::stable_sort(order.begin(), order.end(), [&](int x, int y) { return compare(x, y) < 0; });
  // A TreeSet keeps the first of those it finds equal.
  std::vector<int> out;
  for (const int i : order) {
    if (!out.empty() && compare(out.back(), i) == 0) continue;
    out.push_back(i);
  }
  return out;
}

/// The tree's ops by SequenceNumber: address, then the time.
std::vector<int> ops_in_order(const HighTree& t) {
  std::vector<int> order(t.ops.size());
  for (std::size_t i = 0; i < order.size(); ++i) order[i] = static_cast<int>(i);
  std::stable_sort(order.begin(), order.end(), [&](int x, int y) {
    const decomp::HighOp& a = t.ops[static_cast<std::size_t>(x)];
    const decomp::HighOp& b = t.ops[static_cast<std::size_t>(y)];
    const auto c = a.address <=> b.address;
    if (c != 0) return c < 0;
    return a.uniq < b.uniq;
  });
  return order;
}

void build_data_graph(DataGraph& g, const PinSide& s, Side side, const PinOptions& o) {
  g.side = side;
  g.tree = s.tree;
  g.const_caring = o.exact_constants;
  g.ram_caring = true;  // matchRamSpace
  g.size_collapse = o.size_collapse;
  g.pointer_size = s.pointer_size;
  g.pointer_min = s.pointer_size < 3 ? 0xff : 0xffff;
  const HighTree& t = *s.tree;
  g.by_op.assign(t.ops.size(), nullptr);
  g.by_vn.assign(t.varnodes.size(), nullptr);
  int uid = 0;
  for (const int v : varnodes_by_location(t, s.variable_space)) g.by_vn[static_cast<std::size_t>(v)] = g.make(-1, v, uid++);
  std::vector<DataVertex*> ptrsubs, casts;
  const std::vector<int> ops = ops_in_order(t);
  for (const int i : ops) {
    DataVertex* d = g.make(i, -1, uid++);
    g.by_op[static_cast<std::size_t>(i)] = d;
    const int opc = t.ops[static_cast<std::size_t>(i)].code;
    if (opc == kPtrsub) ptrsubs.push_back(d);
    if (opc == kCast) casts.push_back(d);
  }
  for (const int i : ops) {
    const decomp::HighOp& op = t.ops[static_cast<std::size_t>(i)];
    DataVertex* node = g.by_op[static_cast<std::size_t>(i)];
    for (const int in : op.inputs) {
      DataVertex* src = in >= 0 ? g.by_vn[static_cast<std::size_t>(in)] : nullptr;
      if (src != nullptr) {
        node->sources.push_back(src);
        src->sinks.push_back(node);
      }
    }
    DataVertex* sink = op.output >= 0 ? g.by_vn[static_cast<std::size_t>(op.output)] : nullptr;
    if (sink != nullptr) {
      node->sinks.push_back(sink);
      sink->sources.push_back(node);
    }
  }
  g.eliminate_ptrsubs(ptrsubs);
  g.eliminate_casts(casts);  // castCollapse
}

struct CtrlNGram {
  int weight = 1, depth = 0;
  std::int32_t hash = 0;
  CtrlVertex* root = nullptr;
  [[nodiscard]] bool equal_hash(const CtrlNGram& o) const { return weight == o.weight && depth == o.depth && hash == o.hash; }
};

struct CtrlVertex {
  int block = -1;
  int uid = 0;
  std::vector<CtrlVertex*> sources, sinks;
  std::vector<CtrlNGram> ngrams;
  CtrlGraph* graph = nullptr;

  [[nodiscard]] std::int32_t zero_hash(int flavor, const HighTree& t) const {
    const decomp::HighBlock& b = t.blocks[static_cast<std::size_t>(block)];
    std::int32_t e = 1;
    e = hash_two(e, static_cast<std::int32_t>(b.in.size()));
    e = hash_two(e, static_cast<std::int32_t>(b.out.size()));
    e = hash_two(e, flavor);
    return e;
  }
  void next_source(int index) {
    int size = 1;
    std::uint32_t master = 0;
    for (CtrlVertex* n : sources) {
      const CtrlNGram& g = n->ngrams[static_cast<std::size_t>(index)];
      master += static_cast<std::uint32_t>(g.hash);
      size += g.weight;
    }
    const std::int32_t entry = hash_two(ngrams[0].hash, static_cast<std::int32_t>(master));
    ngrams.push_back({size, ngrams[static_cast<std::size_t>(index)].depth + 1, entry, this});
  }
  void next_sink(int index) {
    int size = 1;
    std::uint32_t master = 0xfabcd;
    for (CtrlVertex* n : sinks) {
      const CtrlNGram& g = n->ngrams[static_cast<std::size_t>(index)];
      master += static_cast<std::uint32_t>(g.hash);
      size += g.weight;
    }
    const std::int32_t entry = hash_two(ngrams[0].hash, static_cast<std::int32_t>(master));
    ngrams.push_back({size, ngrams[static_cast<std::size_t>(index)].depth + 1, entry, this});
  }
  void add_edge_color() {
    if (sources.size() != 1) return;
    CtrlVertex* src = sources[0];
    int color = 0;
    for (; color < static_cast<int>(src->sinks.size()); ++color) {
      if (src->sinks[static_cast<std::size_t>(color)] == this) break;
    }
    ngrams[0].hash = hash_two(ngrams[0].hash, color);
  }
};

struct CtrlGraph {
  Side side = kLeft;
  const HighTree* tree = nullptr;
  std::deque<CtrlVertex> nodes;
  std::vector<CtrlVertex*> by_block;

  void build(const HighTree& t, Side s) {
    side = s;
    tree = &t;
    by_block.assign(t.blocks.size(), nullptr);
    for (std::size_t i = 0; i < t.blocks.size(); ++i) {
      CtrlVertex& v = nodes.emplace_back();
      v.block = static_cast<int>(i);
      v.uid = static_cast<int>(i) * 2 + s;
      v.graph = this;
      v.ngrams.push_back({1, 0, v.zero_hash(0, t), &v});
      by_block[i] = &v;
    }
    for (std::size_t i = 0; i < t.blocks.size(); ++i) {
      CtrlVertex* cur = by_block[i];
      for (const int o : t.blocks[i].out) {
        CtrlVertex* n = by_block[static_cast<std::size_t>(o)];
        n->sources.push_back(cur);
        cur->sinks.push_back(n);
      }
    }
  }
  void clear_ngrams() {
    for (CtrlVertex& v : nodes) v.ngrams.resize(1);
  }
  void add_edge_color() {
    for (CtrlVertex& v : nodes) v.add_edge_color();
  }
  void make_ngrams(int count) {
    const int source_size = (count - 1) / 2 + 1;
    for (int i = 0; i < source_size; ++i) {
      for (CtrlVertex& v : nodes) v.next_source(i);
    }
    for (CtrlVertex& v : nodes) v.next_sink(0);
    for (int i = source_size + 1; i < count - 1; ++i) {
      for (CtrlVertex& v : nodes) v.next_sink(i);
    }
  }
};

/// DataNGram.compareTo: bigger weights, depths and hashes first, then the root's uid, then side.
bool fragment_before(const DataNGram* a, const DataNGram* b) {
  if (a->weight != b->weight) return a->weight > b->weight;
  if (a->depth != b->depth) return a->depth > b->depth;
  if (a->hash != b->hash) return a->hash > b->hash;
  if (a->root->uid != b->root->uid) return a->root->uid > b->root->uid;
  return a->root->graph->side > b->root->graph->side;
}

bool equal_hash(const DataNGram& a, const DataNGram& b) { return a.weight == b.weight && a.depth == b.depth && a.hash == b.hash; }

struct DataCtrl {
  DataVertex* data = nullptr;
  const CtrlNGram* ctrl = nullptr;
};

class Pinner {
 public:
  Pinner(const PinSide& left, const PinSide& right, const PinOptions& o) : o_(o) {
    build_data_graph(left_, left, kLeft, o);
    build_data_graph(right_, right, kRight, o);
    cleft_.build(*left.tree, kLeft);
    cright_.build(*right.tree, kRight);
    left_.make_ngrams(o.depth);
    right_.make_ngrams(o.depth);
    cleft_.make_ngrams(o.depth);
    cright_.make_ngrams(o.depth);
    for (DataGraph* g : {&left_, &right_}) {
      for (DataVertex& d : g->nodes) {
        for (const DataNGram& n : d.ngrams) fragments_.push_back(&n);
      }
    }
    std::stable_sort(fragments_.begin(), fragments_.end(), fragment_before);
  }

  void run() {
    pass_ = 0;
    pin_main(2, false);
    cleft_.add_edge_color();
    cright_.add_edge_color();
    for (bool again = true; again;) {
      ++pass_;
      const std::size_t last = pins_.size();
      update_ctrl_hashes();
      pin_main(0, false);
      again = last != pins_.size();
    }
    if (o_.break_symmetry) {
      for (bool again = true; again;) {
        ++pass_;
        const std::size_t last = pins_.size();
        pin_main(0, true);
        again = last != pins_.size();
      }
    }
    pin_associates();
  }

  [[nodiscard]] Pinned result() const {
    Pinned out;
    for (const auto& [l, r] : pins_) {
      if (l->is_op()) {
        out.ops[l->op] = r->op;
      } else {
        out.varnodes[l->vn] = r->vn;
      }
    }
    return out;
  }

 private:
  void establish(DataVertex* l, DataVertex* r) {
    if (pins_.emplace(l, r).second) pin_order_.push_back(l);
    l->paired = true;
    r->paired = true;
  }

  /// The pinMap's keys in a Java HashMap's order: by the uid, as DataVertex.hashCode is.
  [[nodiscard]] std::vector<DataVertex*> pins_in_hash_order() const {
    std::vector<std::int32_t> hashes;
    hashes.reserve(pin_order_.size());
    for (const DataVertex* d : pin_order_) hashes.push_back(d->uid);
    std::vector<DataVertex*> out;
    for (const std::size_t i : program::java_hash_set_order(hashes)) out.push_back(pin_order_[i]);
    return out;
  }

  [[nodiscard]] CtrlVertex* data_to_ctrl(const DataVertex* d) {
    const int block = d->graph->tree->ops[static_cast<std::size_t>(d->op)].block;
    CtrlGraph& g = d->graph == &left_ ? cleft_ : cright_;
    return block >= 0 && static_cast<std::size_t>(block) < g.by_block.size() ? g.by_block[static_cast<std::size_t>(block)] : nullptr;
  }

  void update_ctrl_hashes() {
    cleft_.clear_ngrams();
    cright_.clear_ngrams();
    std::set<CtrlVertex*> seen;
    for (DataVertex* node : pins_in_hash_order()) {
      if (!node->is_op()) continue;
      CtrlVertex* c = data_to_ctrl(node);
      if (c == nullptr || seen.contains(c)) continue;
      CtrlVertex* side = data_to_ctrl(pins_.at(node));
      seen.insert(c);
      const int flavor = c->uid;
      c->ngrams[0].hash = c->zero_hash(flavor, *cleft_.tree);
      if (side != nullptr) side->ngrams[0].hash = side->zero_hash(flavor, *cright_.tree);
    }
    cleft_.make_ngrams(o_.depth);
    cright_.make_ngrams(o_.depth);
  }

  void pin_associates() {
    std::vector<std::int32_t> hashes;
    for (const AssocKey& k : left_.associate_order) hashes.push_back(static_cast<std::int32_t>(static_cast<std::uint32_t>(k.uid) * 31u + static_cast<std::uint32_t>(k.slot)));
    for (const std::size_t i : program::java_hash_set_order(hashes)) {
      const AssocKey& key = left_.associate_order[i];
      const auto& [node, side0] = left_.associates.at(key);
      const auto pin = pins_.find(node);
      if (pin == pins_.end()) continue;
      const auto other = right_.associates.find(AssocKey{pin->second->uid, key.slot});
      if (other == right_.associates.end()) continue;
      const std::vector<DataVertex*>& side1 = other->second.second;
      if (side0.size() != side1.size() || side0.size() > 4) continue;
      bool matching = true;
      for (std::size_t k = 0; k < side0.size(); k += 2) {
        if (side0[k]->opcode() != side1[k]->opcode()) {
          matching = false;
          break;
        }
      }
      if (!matching) continue;
      for (std::size_t k = 0; k < side0.size(); ++k) {
        if (side0[k]->paired || side1[k]->paired) continue;
        establish(side0[k], side1[k]);
      }
    }
  }

  void pinner(DataVertex* left, DataVertex* right, int depth) {
    if (depth < 0 || left == nullptr || left->paired || right->paired) return;
    establish(left, right);
    const auto hashes_agree = [](const DataVertex* a, const DataVertex* b, int upto) {
      for (int i = 0; i < std::max(1, upto); ++i) {
        if (a->ngrams[static_cast<std::size_t>(i)].hash != b->ngrams[static_cast<std::size_t>(i)].hash) return false;
      }
      return true;
    };
    const auto deepest = [](const DataVertex* a, const DataVertex* b, int from) {
      int d = from;
      while (-1 < d && d < static_cast<int>(a->ngrams.size()) && a->ngrams[static_cast<std::size_t>(d)].hash == b->ngrams[static_cast<std::size_t>(d)].hash) ++d;
      return d;
    };
    if (left->commutative()) {
      if (left->opcode() != kMultiequal) {
        DataVertex* l0 = left->sources.at(0);
        DataVertex* l1 = left->sources.at(1);
        DataVertex* r0 = right->sources.at(0);
        DataVertex* r1 = right->sources.at(1);
        const std::size_t last = left->ngrams.size() - 1;
        if (l0->ngrams[last].hash == l1->ngrams[last].hash || r0->ngrams[last].hash == r1->ngrams[last].hash) return;
      }
      for (DataVertex* sl : left->sources) {
        if (sl->paired) continue;
        for (DataVertex* sr : right->sources) {
          if (sr->paired) continue;
          if (hashes_agree(sl, sr, depth)) {
            pinner(sl, sr, deepest(sl, sr, std::max(depth - 1, 0)) - 1);
            break;
          }
        }
      }
    } else if (left->sources.size() == right->sources.size()) {
      for (std::size_t n = 0; n < left->sources.size(); ++n) {
        DataVertex* sl = left->sources[n];
        DataVertex* sr = right->sources[n];
        if (hashes_agree(sl, sr, depth)) pinner(sl, sr, deepest(sl, sr, std::max(depth - 1, 0)) - 1);
      }
    }
  }

  std::size_t collect_equal_hash(std::size_t i, std::vector<const DataNGram*>& match, int min_weight) {
    const DataNGram* first = nullptr;
    match.clear();
    for (;;) {
      if (i >= fragments_.size()) return i;
      first = fragments_[i++];
      if (first->weight < min_weight) {
        if (!first->root->is_op() || first->root->opcode() != kCall) continue;
      }
      if (!first->root->paired && first->root->pass_complete < pass_) break;
    }
    match.push_back(first);
    for (;;) {
      if (i >= fragments_.size()) return i;
      const DataNGram* g = fragments_[i];
      if (!equal_hash(*first, *g)) break;
      ++i;
      if (!g->root->paired && g->root->pass_complete < pass_) match.push_back(g);
    }
    return i;
  }

  static bool compare_hashes(const DataCtrl& a, const DataCtrl& b) {
    const CtrlNGram& x = *a.ctrl;
    const CtrlNGram& y = *b.ctrl;
    if (x.weight != y.weight) return x.weight > y.weight;
    if (x.depth != y.depth) return x.depth > y.depth;
    if (x.hash != y.hash) return x.hash < y.hash;
    if (x.root->graph->side != y.root->graph->side) return x.root->graph->side < y.root->graph->side;
    return x.root->uid < y.root->uid;
  }

  [[nodiscard]] int order_of(const DataVertex* d) const {
    const HighTree& t = *d->graph->tree;
    const int op = d->is_op() ? d->op : t.varnodes[static_cast<std::size_t>(d->vn)].def;
    return op >= 0 ? t.ops[static_cast<std::size_t>(op)].order : 0;
  }

  bool within_block(const DataCtrl& a, const DataCtrl& b) const {
    if (a.ctrl->hash != b.ctrl->hash) return a.ctrl->hash < b.ctrl->hash;
    const CtrlVertex* x = a.ctrl->root;
    const CtrlVertex* y = b.ctrl->root;
    if (x->graph->side != y->graph->side) return x->graph->side < y->graph->side;
    if (x->uid != y->uid) return x->uid < y->uid;
    return order_of(a.data) < order_of(b.data);
  }

  static bool is_block_pair(const std::vector<DataCtrl>& frags, std::size_t start, std::size_t stop) {
    int left_count = 0, right_count = 0, left_uid = -1, right_uid = -1;
    for (std::size_t i = start; i < stop; ++i) {
      const DataVertex* v = frags[i].data;
      if (!v->sinks.empty() && (!v->is_op() || v->opcode() != kMultiequal)) return false;
      const CtrlVertex* c = frags[i].ctrl->root;
      if (c->graph->side == kLeft) {
        if (++left_count == 1) {
          left_uid = c->uid;
        } else if (left_uid != c->uid) {
          return false;
        }
      } else {
        if (++right_count == 1) {
          right_uid = c->uid;
        } else if (right_uid != c->uid) {
          return false;
        }
      }
    }
    return left_count == right_count;
  }

  void break_tie_using_order(std::vector<DataCtrl>& frags, std::size_t start, std::size_t stop, const DataNGram& first) {
    if (!is_block_pair(frags, start, stop)) return;
    std::stable_sort(frags.begin() + static_cast<std::ptrdiff_t>(start), frags.begin() + static_cast<std::ptrdiff_t>(stop),
                     [&](const DataCtrl& a, const DataCtrl& b) { return within_block(a, b); });
    const std::size_t size = (stop - start) / 2;
    for (std::size_t i = 0; i < size; ++i) pinner(frags[start + i].data, frags[start + i + size].data, first.depth);
  }

  void break_tie_with_ctrl_flow(const std::vector<const DataNGram*>& match, bool use_order) {
    const DataNGram& current = *match[0];
    if (current.weight <= 1) return;
    std::vector<DataCtrl> frags;
    for (const DataNGram* m : match) {
      DataVertex* tied = m->root;
      tied->pass_complete = pass_;
      if (!current.root->is_op() && tied->sources.empty()) continue;  // Java's get(0) would throw
      DataVertex* op_vertex = current.root->is_op() ? tied : tied->sources.at(0);
      CtrlVertex* c = data_to_ctrl(op_vertex);
      if (c == nullptr) continue;
      for (const CtrlNGram& g : c->ngrams) frags.push_back({tied, &g});
    }
    std::stable_sort(frags.begin(), frags.end(), compare_hashes);
    std::size_t j = 0;
    while (j < frags.size()) {
      const DataCtrl& cur = frags[j];
      if (cur.data->paired) {
        ++j;
        continue;
      }
      std::size_t bar = j + 1;
      while (bar < frags.size() && cur.ctrl->equal_hash(*frags[bar].ctrl)) ++bar;
      if (bar - j == 2) {
        const DataCtrl& next = frags[j + 1];
        if (cur.ctrl->root->graph->side != next.ctrl->root->graph->side) pinner(cur.data, next.data, current.depth);
      } else if (use_order && bar - j > 2) {
        break_tie_using_order(frags, j, bar, current);
      }
      j = bar;
    }
  }

  void match_via_operator(const std::vector<const DataNGram*>& grams) {
    const DataNGram& first = *grams[0];
    for (const DataNGram* g : grams) {
      DataVertex* vl = g->root;
      if (vl->graph->side != kLeft) continue;
      for (std::size_t j = 0; j < vl->sinks.size(); ++j) {
        DataVertex* opl = vl->sinks[j];
        if (!opl->is_op() || !opl->commutative() || !opl->paired) continue;
        const auto it = pins_.find(opl);
        if (it == pins_.end()) continue;  // paired, but as a right side
        DataVertex* opr = it->second;
        if (opl->sources.size() != opr->sources.size()) continue;
        for (std::size_t i = 0; i < opl->sources.size(); ++i) {
          DataVertex* tl = opl->sources[i];
          DataVertex* tr = opr->sources[i];
          if (tl->paired || tr->paired) continue;
          const std::size_t index = tl->ngrams.size() - 1;
          if (!equal_hash(tl->ngrams[index], first) || !equal_hash(tr->ngrams[index], first)) continue;
          pinner(tl, tr, first.depth);
        }
      }
    }
  }

  void pin_main(int min_weight, bool use_order) {
    std::size_t i = 0;
    std::vector<const DataNGram*> match;
    while (i < fragments_.size()) {
      i = collect_equal_hash(i, match, min_weight);
      if (match.size() == 2) {
        const DataNGram* g0 = match[0];
        const DataNGram* g1 = match[1];
        if (g0->root->graph != g1->root->graph) {
          DataVertex* l = g0->root->graph->side == kLeft ? g0->root : g1->root;
          DataVertex* r = g0->root->graph->side == kRight ? g0->root : g1->root;
          pinner(l, r, g0->depth);
        }
      } else if (match.size() > 2) {
        break_tie_with_ctrl_flow(match, use_order);
        if (use_order) match_via_operator(match);
      }
    }
  }

  PinOptions o_;
  DataGraph left_, right_;
  CtrlGraph cleft_, cright_;
  std::vector<const DataNGram*> fragments_;
  std::map<DataVertex*, DataVertex*> pins_;  ///< pinMap
  std::vector<DataVertex*> pin_order_;       ///< its keys as put
  int pass_ = 0;
};

}  // namespace

Result<Pinned> pin(const PinSide& left, const PinSide& right, const PinOptions& options) {
  if (left.tree == nullptr || right.tree == nullptr) return fail(Errc::InvalidArgument, "Pinning needs both functions' syntax trees");
  try {
    Pinner p(left, right, options);
    p.run();
    return p.result();
  } catch (const std::out_of_range&) {
    // Where Java's would throw (an edge a graph doesn't have), there's no pinning.
    return fail(Errc::Unsupported, "Pinning failed: a vertex lacks an edge it should have");
  }
}

namespace {

/// The input varnode of a parameter whose declaration is in the prototype (getVarnodeRef's
/// ClangVariableDecl in a ClangFuncProto).
int parameter_varnode(const decomp::DecodedFunction& d, std::uint64_t symbol) {
  const decomp::HighSymbol* s = d.locals.find(symbol);
  if (s == nullptr || s->variable < 0 || !d.tree) return -1;
  for (const int i : d.tree->variables[static_cast<std::size_t>(s->variable)].instances) {
    if (d.tree->varnodes[static_cast<std::size_t>(i)].input) return i;
  }
  return -1;
}

}  // namespace

TokenBins token_bins(const decomp::DecodedFunction& left, const decomp::DecodedFunction& right, const Pinned& pinned) {
  TokenBins out;
  using Key = std::pair<int, int>;  // the op and the varnode each token stands for, by index (-1: none)
  std::map<Key, int> by_key[2];
  for (int side = 0; side < 2; ++side) {
    const decomp::DecodedFunction& d = side == 0 ? left : right;
    std::vector<TokenBins::Bin>& bins = side == 0 ? out.left : out.right;
    if (!d.tree) continue;
    const HighTree& t = *d.tree;
    // The prototype: the lines from the one with the function's name to the body's brace.
    int proto_first = -1, proto_last = -1;
    for (std::size_t l = 0; l < d.lines.size() && proto_last < 0; ++l) {
      for (const decomp::CToken& tok : d.lines[l].tokens) {
        if (proto_first < 0 && tok.kind == decomp::CToken::Kind::FunctionName) proto_first = static_cast<int>(l);
        if (proto_first >= 0 && tok.kind == decomp::CToken::Kind::Syntax && tok.text == "{") {
          proto_last = static_cast<int>(l);
          break;
        }
      }
    }
    for (std::size_t l = 0; l < d.lines.size(); ++l) {
      const auto& tokens = d.lines[l].tokens;
      for (std::size_t k = 0; k < tokens.size(); ++k) {
        const decomp::CToken& tok = tokens[k];
        // filterToken: nothing, a space or comma, a type.
        if (tok.text.empty() || tok.text == " " || tok.text == "," || tok.kind == decomp::CToken::Kind::Type) continue;
        int vn = -1;
        if (tok.kind == decomp::CToken::Kind::Variable && tok.varnode >= 0) vn = t.varnode(tok.varnode);
        const bool in_proto = proto_first >= 0 && static_cast<int>(l) >= proto_first && (proto_last < 0 || static_cast<int>(l) <= proto_last);
        if (vn < 0 && in_proto && tok.kind == decomp::CToken::Kind::Variable && tok.symbol != 0) vn = parameter_varnode(d, tok.symbol);
        const int op = tok.op >= 0 ? t.op(static_cast<std::uint32_t>(tok.op)) : -1;
        // Only a varnode the graph has a vertex for counts (DataGraph's vnToVert).
        if (vn >= 0) {
          const HighVarnode& v = t.varnodes[static_cast<std::size_t>(vn)];
          if (v.def < 0 && v.reads.empty()) vn = -1;
        }
        const Key key{op, vn};
        auto [it, made] = by_key[side].try_emplace(key, static_cast<int>(bins.size()));
        if (made) bins.emplace_back();
        bins[static_cast<std::size_t>(it->second)].tokens.emplace_back(static_cast<int>(l), static_cast<int>(k));
      }
    }
  }
  // A bin pairs with the bin of what its op and varnode were pinned to.
  for (const auto& [key, index] : by_key[0]) {
    const auto [lop, lvn] = key;
    int rop = -1, rvn = -1;
    if (lop >= 0) {
      if (const auto it = pinned.ops.find(lop); it != pinned.ops.end()) rop = it->second;
    }
    if (lvn >= 0) {
      if (const auto it = pinned.varnodes.find(lvn); it != pinned.varnodes.end()) rvn = it->second;
    }
    if ((lop < 0) != (rop < 0) || (lvn < 0) != (rvn < 0)) continue;
    if ((rop < 0 && rvn < 0) || (lop < 0 && lvn < 0)) continue;
    const auto rb = by_key[1].find(Key{rop, rvn});
    if (rb == by_key[1].end()) continue;
    out.left[static_cast<std::size_t>(index)].partner = rb->second;
    out.right[static_cast<std::size_t>(rb->second)].partner = index;
  }
  // The tokens that stand for nothing are no bin.
  for (int side = 0; side < 2; ++side) {
    const auto none = by_key[side].find(Key{-1, -1});
    if (none == by_key[side].end()) continue;
    std::vector<TokenBins::Bin>& bins = side == 0 ? out.left : out.right;
    bins[static_cast<std::size_t>(none->second)].tokens.clear();
  }
  return out;
}

}  // namespace geryon::compare
