#include "dynamic_hash.hh"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <set>

#include "geryon/decomp/high.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"

namespace geryon::decomp {

namespace {

// DynamicHash.transtable: alike operators hash alike. Zero skips the op.
constexpr std::array<std::uint8_t, 75> kHashOp = {
    0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 11, 13, 13, 15, 15, 17, 18, 19, 19, 21, 22, 23, 24,
    25, 26, 27, 28, 32, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 41, 43, 43, 0,  46, 47, 48, 49,
    47, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 0,  19, 19, 67, 68, 69, 70, 71, 72, 73, 74};

constexpr std::array<std::uint32_t, 256> kCrcTable = [] {
  std::array<std::uint32_t, 256> table{};
  for (std::uint32_t i = 0; i < 256; ++i) {
    std::uint32_t c = i;
    for (int bit = 0; bit < 8; ++bit) c = (c & 1) != 0 ? 0xedb88320U ^ (c >> 1) : c >> 1;
    table[i] = c;
  }
  return table;
}();

std::uint32_t hash_byte(std::uint32_t reg, std::uint64_t value) { return kCrcTable[(reg ^ value) & 0xff] ^ (reg >> 8); }

/// matchWithPossibleExtension: a negative value may be the constant sign-extended.
bool matches(std::uint64_t constant, int size, std::int64_t value) {
  if (value >= 0) return constant == static_cast<std::uint64_t>(value);
  const std::uint64_t mask = ~std::uint64_t{0} >> (((8 - size) * 8) & 63);
  const auto complement = static_cast<std::uint64_t>(static_cast<std::int64_t>(~mask) >> 1);
  const auto extended = static_cast<std::uint64_t>(value);
  if ((extended & complement) != complement) return false;
  return constant == (mask & extended);
}

/// new DynamicHash(op, slot): a constant is its value and the one op that reads it.
std::uint64_t hash_of_constant(const lang::PcodeOpData& op, std::size_t slot, program::Address at) {
  const auto opcode = static_cast<std::size_t>(op.code);
  const std::uint64_t kind = opcode < kHashOp.size() ? kHashOp[opcode] : 0;
  if (kind == 0) return 0;
  const lang::PcodeVarnode& root = op.inputs[slot];
  std::uint32_t reg = 0x3ba0fe06;
  reg = hash_byte(reg, static_cast<std::uint64_t>(root.size));
  std::uint64_t value = root.offset;
  for (int i = 0; i < root.size; ++i) {
    reg = hash_byte(reg, value);
    value >>= 8;
  }
  reg = hash_byte(reg, slot);
  reg = hash_byte(reg, kind);
  std::uint64_t target = at.offset;
  for (int bit = 0; bit < at.space->bits; bit += 8) {
    reg = hash_byte(reg, target);
    target >>= 8;
  }
  return (kind << 37) | ((slot & 0x1f) << 32) | reg;
}

}  // namespace

namespace {

/// DynamicHash, over a syntax tree.
class TreeHash {
 public:
  explicit TreeHash(const HighTree& tree) : tree_(tree) {}

  std::uint64_t hash = 0;
  std::optional<program::Address> address;

  void unique(int root);
  void constant(int root) { calculate(root, 0); }
  /// DynamicHash(op, slot, fd): the op's input in `slot`, or its output for -1.
  void unique_op(int op, int slot);

 private:
  struct Edge {
    int op = -1;
    int slot = 0;
    [[nodiscard]] std::uint32_t mix(const HighTree& tree, std::uint32_t reg) const {
      const HighOp& o = tree.ops[static_cast<std::size_t>(op)];
      reg = hash_byte(reg, static_cast<std::uint64_t>(static_cast<std::int64_t>(slot)));
      reg = hash_byte(reg, translated(o.code));
      std::uint64_t value = o.address.offset;
      for (int bit = 0; bit < o.address.space->bits; bit += 8) {
        reg = hash_byte(reg, value);
        value >>= 8;
      }
      return reg;
    }
  };

  static std::uint64_t translated(int code) {
    return static_cast<std::size_t>(code) < kHashOp.size() ? kHashOp[static_cast<std::size_t>(code)] : 0;
  }
  [[nodiscard]] const HighOp& op_at(int op) const { return tree_.ops[static_cast<std::size_t>(op)]; }
  [[nodiscard]] const HighVarnode& varnode_at(int v) const { return tree_.varnodes[static_cast<std::size_t>(v)]; }
  [[nodiscard]] int lone_read(int v) const {
    const std::vector<int>& reads = varnode_at(v).reads;
    return reads.size() == 1 ? reads.front() : -1;
  }
  [[nodiscard]] int slot_of(int op, int v) const {
    const std::vector<int>& inputs = op_at(op).inputs;
    return static_cast<int>(std::ranges::find(inputs, v) - inputs.begin());
  }

  void clear() {
    mark_ops_.clear();
    mark_vars_.clear();
    var_edges_.clear();
    op_edges_.clear();
  }
  void calculate(int root, int method);
  void calculate_op(int op, int slot, int method);
  [[nodiscard]] std::optional<Edge> move_off_skip(int op, int slot) const;
  void piece_together(int root, int method);
  void build_var_up(int v);
  void build_var_down(int v);
  void build_op_up(int op);
  void build_op_down(int op);
  void gather_vars();
  void gather_ops();
  void first_level_vars(std::vector<int>& out, program::Address at, std::uint64_t h) const;

  const HighTree& tree_;
  std::size_t var_done_ = 0, op_done_ = 0, edge_done_ = 0;
  std::vector<int> mark_ops_, mark_vars_, var_edges_;
  std::vector<Edge> op_edges_;
  std::set<int> marked_vars_, marked_ops_;
};

void TreeHash::build_var_up(int v) {
  for (;;) {
    const int def = varnode_at(v).def;
    if (def < 0) return;
    if (translated(op_at(def).code) != 0) {
      op_edges_.push_back({def, -1});
      return;
    }
    v = op_at(def).inputs.front();
  }
}

void TreeHash::build_var_down(int v) {
  std::vector<Edge> fresh;
  for (int op : varnode_at(v).reads) {
    int from = v;
    while (translated(op_at(op).code) == 0) {
      from = op_at(op).output;
      if (from < 0) {
        op = -1;
        break;
      }
      op = lone_read(from);
      if (op < 0) break;
    }
    if (op < 0) continue;
    fresh.push_back({op, slot_of(op, from)});
  }
  std::ranges::stable_sort(fresh, [&](const Edge& a, const Edge& b) {
    const HighOp& x = op_at(a.op);
    const HighOp& y = op_at(b.op);
    if (x.address != y.address) return x.address < y.address;
    if (x.order != y.order) return x.order < y.order;
    return a.slot < b.slot;
  });
  op_edges_.insert(op_edges_.end(), fresh.begin(), fresh.end());
}

void TreeHash::build_op_up(int op) {
  for (const int input : op_at(op).inputs) var_edges_.push_back(input);
}

void TreeHash::build_op_down(int op) {
  if (op_at(op).output >= 0) var_edges_.push_back(op_at(op).output);
}

void TreeHash::gather_vars() {
  for (const int v : var_edges_) {
    if (v >= 0 && marked_vars_.insert(v).second) mark_vars_.push_back(v);
  }
  var_edges_.clear();
}

void TreeHash::gather_ops() {
  for (; edge_done_ < op_edges_.size(); ++edge_done_) {
    const int op = op_edges_[edge_done_].op;
    if (marked_ops_.insert(op).second) mark_ops_.push_back(op);
  }
}

void TreeHash::calculate(int root, int method) {
  var_done_ = op_done_ = edge_done_ = 0;
  marked_vars_.clear();
  marked_ops_.clear();
  var_edges_.push_back(root);
  gather_vars();
  for (std::size_t i = var_done_; i < mark_vars_.size(); ++i) build_var_up(mark_vars_[i]);
  for (; var_done_ < mark_vars_.size(); ++var_done_) build_var_down(mark_vars_[var_done_]);
  const auto ops_up = [&] {
    gather_ops();
    for (; op_done_ < mark_ops_.size(); ++op_done_) build_op_up(mark_ops_[op_done_]);
  };
  const auto ops_down = [&] {
    gather_ops();
    for (; op_done_ < mark_ops_.size(); ++op_done_) build_op_down(mark_ops_[op_done_]);
  };
  const auto vars_up = [&] {
    gather_vars();
    for (; var_done_ < mark_vars_.size(); ++var_done_) build_var_up(mark_vars_[var_done_]);
  };
  const auto vars_down = [&] {
    gather_vars();
    for (; var_done_ < mark_vars_.size(); ++var_done_) build_var_down(mark_vars_[var_done_]);
  };
  if (method == 1) {
    ops_up();
    vars_up();
  } else if (method == 2) {
    ops_down();
    vars_down();
  } else if (method == 3) {
    ops_up();
    vars_down();
  }
  piece_together(root, method);
}

void TreeHash::piece_together(int root, int method) {
  if (op_edges_.empty()) {
    hash = 0;
    address.reset();
    return;
  }
  const HighVarnode& r = varnode_at(root);
  std::uint32_t reg = 0x3ba0fe06;
  reg = hash_byte(reg, static_cast<std::uint64_t>(r.size));
  // A LOAD's or STORE's space, or an INDIRECT's op, is a constant to Java (AddressXML.decode).
  if (r.special || (r.space != nullptr && r.space->type == program::SpaceType::Constant)) {
    std::uint64_t value = r.special.value_or(r.offset);
    for (int i = 0; i < r.size; ++i) {
      reg = hash_byte(reg, value);
      value >>= 8;
    }
  }
  for (const Edge& edge : op_edges_) reg = edge.mix(tree_, reg);
  int op = -1, slot = 0;
  bool attached = false;
  for (const Edge& edge : op_edges_) {
    op = edge.op;
    slot = edge.slot;
    if (slot < 0 ? op_at(op).output == root : op_at(op).inputs[static_cast<std::size_t>(slot)] == root) {
      attached = true;
      break;
    }
  }
  if (!attached) {
    op = op_edges_.front().op;
    slot = op_edges_.front().slot;
  }
  hash = attached ? 0 : 1;
  hash <<= 4;
  hash |= static_cast<std::uint64_t>(method);
  hash <<= 7;
  hash |= translated(op_at(op).code);
  hash <<= 5;
  hash |= static_cast<std::uint64_t>(slot) & 0x1f;
  hash <<= 32;
  hash |= reg;
  address = op_at(op).address;
}

void TreeHash::first_level_vars(std::vector<int>& out, program::Address at, std::uint64_t h) const {
  const std::uint64_t code = (h >> 37) & 0x7f;
  int slot = static_cast<int>((h >> 32) & 0x1f);
  if (slot == 31) slot = -1;
  const bool not_attached = ((h >> 48) & 1) != 0;
  // PcodeOpBank.allOrdered: in order of creation, where the tree has them in block order.
  std::vector<int> here;
  for (int index = 0; index < static_cast<int>(tree_.ops.size()); ++index) {
    if (op_at(index).address == at && translated(op_at(index).code) == code) here.push_back(index);
  }
  std::ranges::stable_sort(here, {}, [&](int index) { return op_at(index).uniq; });
  for (const int index : here) {
    const HighOp& op = op_at(index);
    if (slot < 0) {
      int v = op.output;
      if (v < 0) continue;
      if (not_attached) {
        const int next = lone_read(v);
        if (next >= 0 && translated(op_at(next).code) == 0) {
          v = op_at(next).output;
          if (v < 0) continue;
        }
      }
      out.push_back(v);
    } else if (slot < static_cast<int>(op.inputs.size())) {
      int v = op.inputs[static_cast<std::size_t>(slot)];
      if (not_attached && v >= 0) {
        const int def = varnode_at(v).def;
        if (def >= 0 && translated(op_at(def).code) == 0) v = op_at(def).inputs.front();
      }
      out.push_back(v);
    }
  }
  std::set<int> seen;
  std::erase_if(out, [&](int v) { return !seen.insert(v).second; });
}

// DynamicHash.getComparable.
constexpr std::uint32_t comparable(std::uint64_t h) { return static_cast<std::uint32_t>(h); }

std::optional<TreeHash::Edge> TreeHash::move_off_skip(int op, int slot) const {
  // moveOffSkip: off a skipped op (a CAST), along the slot's flow to one that isn't; op -1 where
  // the flow ends first.
  if (translated(op_at(op).code) != 0) return std::nullopt;
  do {
    if (slot >= 0) {
      const int v = op_at(op).output;
      op = v >= 0 ? lone_read(v) : -1;
      if (op < 0) return Edge{-1, 0};
      slot = slot_of(op, v);
    } else {
      const std::vector<int>& inputs = op_at(op).inputs;
      op = inputs.empty() || inputs.front() < 0 ? -1 : varnode_at(inputs.front()).def;
      if (op < 0) return Edge{-1, 0};
    }
  } while (translated(op_at(op).code) == 0);
  return Edge{op, slot};
}

void TreeHash::calculate_op(int op, int slot, int method) {
  // calcHash(PcodeOp, slot, method): methods 4 to 6.
  const HighOp& o = op_at(op);
  int root = -1;
  if (slot < 0) {
    root = o.output;
  } else if (slot < static_cast<int>(o.inputs.size())) {
    root = o.inputs[static_cast<std::size_t>(slot)];
  }
  if (root < 0) {
    hash = 0;
    address.reset();
    return;
  }
  var_done_ = op_done_ = edge_done_ = 0;
  marked_vars_.clear();
  marked_ops_.clear();
  op_edges_.push_back({op, slot});
  if (method == 5) {
    gather_ops();
    for (; op_done_ < mark_ops_.size(); ++op_done_) build_op_up(mark_ops_[op_done_]);
    gather_vars();
    for (; var_done_ < mark_vars_.size(); ++var_done_) build_var_up(mark_vars_[var_done_]);
  } else if (method == 6) {
    gather_ops();
    for (; op_done_ < mark_ops_.size(); ++op_done_) build_op_down(mark_ops_[op_done_]);
    gather_vars();
    for (; var_done_ < mark_vars_.size(); ++var_done_) build_var_down(mark_vars_[var_done_]);
  }
  piece_together(root, method);
}

void TreeHash::unique_op(int op, int slot) {
  // uniqueHash(PcodeOp, slot, fd).
  if (const std::optional<Edge> moved = move_off_skip(op, slot)) {
    op = moved->op;
    slot = moved->slot;
    if (op < 0) {
      hash = 0;
      address.reset();
      return;
    }
  }
  // gatherOpsAtAddress: the ops at its address, in the order they were made.
  std::vector<int> list;
  for (int index = 0; index < static_cast<int>(tree_.ops.size()); ++index) {
    if (op_at(index).address == op_at(op).address) list.push_back(index);
  }
  std::ranges::stable_sort(list, {}, [&](int index) { return op_at(index).uniq; });
  std::vector<int> list2, champion;
  std::uint64_t kept = 0;
  std::optional<program::Address> kept_address;
  constexpr std::size_t kMaxDuplicates = 8;
  for (int method = 4; method < 7; ++method) {
    clear();
    calculate_op(op, slot, method);
    if (hash == 0) return;
    kept = hash;
    kept_address = address;
    list2.clear();
    for (const int other : list) {
      if (slot >= static_cast<int>(op_at(other).inputs.size())) continue;
      clear();
      calculate_op(other, slot, method);
      if (comparable(hash) == comparable(kept)) {
        list2.push_back(other);
        if (list2.size() > kMaxDuplicates) break;
      }
    }
    if (list2.size() <= kMaxDuplicates && (champion.empty() || list2.size() < champion.size())) {
      champion = std::move(list2);
      list2.clear();
      if (champion.size() == 1) break;
    }
  }
  // As Java has it, the last method's hash, with the champion's position and count.
  const auto found = std::ranges::find(champion, op);
  if (champion.empty() || found == champion.end()) {
    hash = 0;
    address.reset();
    return;
  }
  hash = kept | (static_cast<std::uint64_t>(found - champion.begin()) << 49) | (static_cast<std::uint64_t>(champion.size() - 1) << 52);
  address = kept_address;
}

void TreeHash::unique(int root) {
  std::vector<int> list, list2, champion;
  std::uint64_t kept = 0;
  std::optional<program::Address> kept_address;
  constexpr std::size_t kMaxDuplicates = 8;
  for (int method = 0; method < 4; ++method) {
    clear();
    calculate(root, method);
    if (hash == 0) return;
    kept = hash;
    kept_address = address;
    list.clear();
    list2.clear();
    first_level_vars(list, *kept_address, kept);
    for (const int v : list) {
      clear();
      calculate(v, method);
      if (comparable(hash) == comparable(kept)) {
        list2.push_back(v);
        if (list2.size() > kMaxDuplicates) break;
      }
    }
    if (list2.size() <= kMaxDuplicates && (champion.empty() || list2.size() < champion.size())) {
      champion = std::move(list2);
      list2.clear();
      if (champion.size() == 1) break;
    }
  }
  const auto found = std::ranges::find(champion, root);
  if (found == champion.end()) {
    hash = 0;
    address.reset();
    return;
  }
  hash = kept | (static_cast<std::uint64_t>(found - champion.begin()) << 49) | (static_cast<std::uint64_t>(champion.size() - 1) << 52);
  address = kept_address;
}

}  // namespace

DynamicHash constant_hash(const HighTree& tree, int varnode) {
  TreeHash hasher(tree);
  hasher.constant(varnode);
  return {hasher.hash, hasher.address};
}

std::uint64_t single_constant_hash(const std::vector<lang::PcodeOpData>& ops, program::Address at, std::int64_t value) {
  std::uint64_t found = 0;
  int count = 0;
  for (const lang::PcodeOpData& op : ops) {
    for (std::size_t slot = 0; slot < op.inputs.size(); ++slot) {
      const lang::PcodeVarnode& input = op.inputs[slot];
      if (input.space != "const" || !matches(input.offset, input.size, value)) continue;
      if (const std::uint64_t hash = hash_of_constant(op, slot, at); hash != 0) {
        found = hash;
        ++count;
      }
    }
  }
  return count == 1 ? found : 0;
}

DynamicHash dynamic_hash(const HighTree& tree, int varnode) {
  TreeHash hasher(tree);
  hasher.unique(varnode);
  return {hasher.hash, hasher.address};
}

DynamicHash op_hash(const HighTree& tree, int op, int slot) {
  TreeHash hasher(tree);
  if (op < 0 || op >= static_cast<int>(tree.ops.size())) return {};
  hasher.unique_op(op, slot);
  return {hasher.hash, hasher.address};
}

std::vector<std::uint64_t> constant_hashes(const std::vector<lang::PcodeOpData>& ops, program::Address at, std::int64_t value) {
  std::vector<std::uint64_t> out;
  for (const lang::PcodeOpData& op : ops) {
    for (std::size_t slot = 0; slot < op.inputs.size(); ++slot) {
      const lang::PcodeVarnode& input = op.inputs[slot];
      if (input.space != "const" || !matches(input.offset, input.size, value)) continue;
      if (const std::uint64_t hash = hash_of_constant(op, slot, at); hash != 0) out.push_back(hash);
    }
  }
  std::ranges::sort(out, {}, [](std::uint64_t h) { return static_cast<std::int64_t>(h); });
  const auto [first, last] = std::ranges::unique(out);
  out.erase(first, last);
  return out;
}

std::string_view equate_format(std::string_view name) {
  std::size_t pos = 0;
  if (name.empty()) return {};
  char first = name[pos++];
  if (first == '-') {
    if (name.size() <= pos) return {};
    first = name[pos++];
  }
  if (first == '\'' || first == '"') return "char";
  if (first == '0' && name.size() >= pos + 1 && name[pos] == 'x') return "hex";
  if (first >= 'A' && first <= 'F') {
    if (name.size() >= 3 && name[2] == 'h') {
      const char second = name[1];
      if ((second >= '0' && second <= '9') || (second >= 'A' && second <= 'F')) return "char";
    }
    return {};
  }
  if (first < '0' || first > '9') return {};
  switch (name.back()) {
    case 'b': return "bin";
    case 'o': return "oct";
    case '\'':
    case '"':
    case 'h': return "char";
    default: return "dec";
  }
}

namespace {

constexpr std::string_view kFacetBase = "unionfacet";

}  // namespace

int facet_field(std::string_view name) {
  std::size_t pos = name.find(kFacetBase);
  if (pos == std::string_view::npos) return -1;
  pos += kFacetBase.size();
  if (pos < name.size() && name[pos] == 'a') ++pos;
  const std::size_t end = name.find('_', pos);
  if (end == std::string_view::npos) return -1;
  return static_cast<int>(std::strtol(std::string(name.substr(pos, end - pos)).c_str(), nullptr, 0)) - 1;
}

bool facet_at_address(std::string_view name) {
  const std::size_t pos = name.find(kFacetBase);
  return pos != std::string_view::npos && pos + kFacetBase.size() < name.size() && name[pos + kFacetBase.size()] == 'a';
}

}  // namespace geryon::decomp
