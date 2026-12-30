// The decompiler's p-code graphs: Ghidra's PCodeCfgGraphTask, PCodeDfgGraphTask,
// PCodeCombinedGraphTask and SelectedPCodeDfgGraphTask, ported, and the slice graph.

#include "geryon/decomp/pcode_graphs.hh"

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
#include <unordered_map>
#include <utility>

#include "geryon/decomp/high_text.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"

namespace geryon::decomp {

namespace {

using graph::EdgeId;
using graph::Vertex;
using program::Address;
using program::SpaceType;

// PcodeOp's opcodes, as the decompiler numbers them.
constexpr int kLoad = 2, kStore = 3, kBranch = 4, kCbranch = 5, kBranchInd = 6, kCall = 7, kCallInd = 8, kReturn = 10, kIndirect = 61;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// NumericUtilities.toHexString(value, size): the value cut to its size, "0x" and hex.
std::string hex_of_size(std::uint64_t v, int size) {
  if (size > 0 && size < 8) v &= ~std::uint64_t{0} >> (8 * (8 - size));
  return "0x" + hex(v);
}

/// NumericUtilities.toSignedHexString.
std::string signed_hex(std::uint64_t v) {
  const auto s = static_cast<std::int64_t>(v);
  return s < 0 ? "-0x" + hex(-static_cast<std::uint64_t>(s)) : "0x" + hex(v);
}

/// Address.toString(true): the space's name always, as GenericAddress writes it (a stack
/// address as "Stack[-0x10]" whatever is asked).
std::string with_space(Address a) {
  if (!a.valid()) return "NO ADDRESS";
  if (a.space->is_stack()) return program::ghidra_address_string(a);
  return a.space->name + (a.space->is_overlay() ? "::" : ":") + program::ghidra_address_string(a, {}, false);
}

std::int32_t java_hash(std::string_view s) {
  std::uint32_t h = 0;
  for (const char c : s) h = 31 * h + static_cast<unsigned char>(c);
  return static_cast<std::int32_t>(h);
}

/// The graph as Ghidra's AttributedGraph builds it: one vertex per id (addVertex again names it
/// again), one edge per pair of vertices (another counts up its "Weight"), edges numbered from
/// "1" as they're made.
class Builder {
 public:
  Builder(PcodeGraphKind kind, std::string name, std::string_view type) {
    out_.kind = kind;
    out_.graph.name = std::move(name);
    out_.graph.type = std::string(type);
  }
  [[nodiscard]] std::optional<Vertex> find(const std::string& id) const {
    const auto it = ids_.find(id);
    return it != ids_.end() ? std::optional(it->second) : std::nullopt;
  }
  /// addVertex(id, name).
  Vertex vertex(const std::string& id, std::string name, PcodeGraph::Item item) {
    if (const auto known = find(id)) {
      out_.graph.vertices[*known].set("Name", std::move(name));
      return *known;
    }
    const Vertex v = out_.graph.add_vertex(id);
    out_.graph.vertices[v].set("Name", std::move(name));
    out_.items.push_back(item);
    ids_.emplace(id, v);
    return v;
  }
  /// addEdge(from, to): the edge, and whether it's new.
  std::pair<EdgeId, bool> edge(Vertex from, Vertex to) {
    const std::uint64_t key = (std::uint64_t{from} << 32) | to;
    if (const auto it = pairs_.find(key); it != pairs_.end()) {
      graph::AttributedGraph::Item& e = out_.graph.edges[it->second];
      const auto weight = e.get("Weight");
      e.set("Weight", std::to_string(weight ? std::stoi(std::string(*weight)) + 1 : 2));
      return {it->second, false};
    }
    const EdgeId e = out_.graph.add_edge(from, to, std::to_string(out_.graph.edges.size() + 1));
    pairs_.emplace(key, e);
    return {e, true};
  }
  graph::AttributedGraph::Item& vertex_item(Vertex v) { return out_.graph.vertices[v]; }
  graph::AttributedGraph::Item& edge_item(EdgeId e) { return out_.graph.edges[e]; }
  PcodeGraph& graph() { return out_; }
  PcodeGraph finish() {
    for (auto& v : out_.graph.vertices) pcode_hash_order(v.attributes);
    for (auto& e : out_.graph.edges) pcode_hash_order(e.attributes);
    return std::move(out_);
  }

 private:
  PcodeGraph out_;
  std::unordered_map<std::string, Vertex> ids_;
  std::unordered_map<std::uint64_t, EdgeId> pairs_;
};

/// Where Java's tree puts each join: PcodeSyntaxTree.getJoinStorage hands out offsets in the
/// VARIABLE space as joins are first read, the scope's before the syntax tree's, each rounded up
/// to 16 bytes.
class Joins {
 public:
  Joins(const HighTree& tree, const HighLocals& locals) {
    std::vector<const HighSymbol*> scope;
    for (const HighSymbol& s : locals.symbols) scope.push_back(&s);
    std::ranges::sort(scope, {}, &HighSymbol::order);
    for (const HighSymbol* s : scope) {
      if (s->storage.kind == program::VariableStorage::Kind::Varnodes && s->storage.varnodes.size() > 1) (void)offset_of(s->storage);
    }
    for (std::size_t v = 0; v < tree.varnodes.size(); ++v) {
      if (tree.varnodes[v].join) at_[static_cast<int>(v)] = offset_of(*tree.varnodes[v].join);
    }
  }
  [[nodiscard]] std::uint64_t at(int varnode) const {
    const auto it = at_.find(varnode);
    return it != at_.end() ? it->second : 0;
  }

 private:
  std::uint64_t offset_of(const program::VariableStorage& storage) {
    std::vector<std::tuple<const program::AddressSpace*, std::uint64_t, int>> key;
    for (const program::Varnode& v : storage.varnodes) key.emplace_back(v.address.space, v.address.offset, v.size);
    if (const auto it = offsets_.find(key); it != offsets_.end()) return it->second;
    const std::uint64_t at = next_;
    next_ += static_cast<std::uint64_t>((storage.size() + 15) & ~15);
    offsets_.emplace(std::move(key), at);
    return at;
  }
  std::map<std::vector<std::tuple<const program::AddressSpace*, std::uint64_t, int>>, std::uint64_t> offsets_;
  std::unordered_map<int, std::uint64_t> at_;
  std::uint64_t next_ = 0;
};

/// What the tasks read of the tree, as Ghidra's Java model gives it.
class Reader {
 public:
  Reader(const PcodeGraphSource& source) : s_(source), tree_(source.tree), joins_(source.tree, source.locals) {}

  [[nodiscard]] const HighTree& tree() const { return tree_; }
  [[nodiscard]] const HighVarnode& node(int v) const { return tree_.varnodes[static_cast<std::size_t>(v)]; }
  [[nodiscard]] const HighOp& op(int o) const { return tree_.ops[static_cast<std::size_t>(o)]; }

  /// The register a varnode is (Program.getRegister(address, size)), or none.
  [[nodiscard]] std::string register_of(const HighVarnode& n, int size) const {
    if (n.space == nullptr || n.space->type != SpaceType::Register || !s_.register_name) return {};
    return s_.register_name({n.space, n.offset}, size);
  }

  /// Varnode.toString: "(space, 0xoffset, size)".
  [[nodiscard]] std::string java_string(int v) const {
    const HighVarnode& n = node(v);
    if (n.space == nullptr && n.join) return "(VARIABLE, 0x" + hex(joins_.at(v)) + ", " + std::to_string(n.size) + ")";
    const std::string space = n.space != nullptr ? n.space->name : std::string("const");
    return "(" + space + ", 0x" + hex(n.special ? *n.special : n.offset) + ", " + std::to_string(n.size) + ")";
  }

  /// The varnode's address, as Address.toString(true) writes it.
  [[nodiscard]] std::string address_text(int v) const {
    const HighVarnode& n = node(v);
    if (n.space == nullptr) {
      if (n.join) {
        char buf[24];
        std::snprintf(buf, sizeof buf, "VARIABLE:%08llx", static_cast<unsigned long long>(joins_.at(v)));
        return buf;
      }
      // A <spaceid> or <iop> read as a constant (AddressXML.decode).
      return "const:" + std::string(std::max<int>(0, 8 - static_cast<int>(hex(n.special.value_or(0)).size())), '0') + hex(n.special.value_or(0));
    }
    return with_space({n.space, n.offset});
  }

  /// PCodeCfgGraphTask.translateVarnode.
  [[nodiscard]] std::string translate(int v, bool use_variable_name) const {
    if (v < 0) return "null";
    const HighVarnode& n = node(v);
    if (n.special) return "#" + hex_of_size(*n.special, n.size);
    if (n.space == nullptr) return java_string(v);
    switch (n.space->type) {
      case SpaceType::Constant: return "#" + hex_of_size(n.offset, n.size);
      case SpaceType::Unique: return "u_" + hex(n.offset);
      case SpaceType::Register: {
        std::string r = register_of(n, n.size);
        if (r.empty()) r = register_of(n, 0);
        if (!r.empty()) return r;
        return java_string(v);
      }
      case SpaceType::Stack:
        if (use_variable_name && n.high >= 0) {
          const std::string name = pcode_variable_name(s_, n.high);
          return name.empty() ? std::string("null") : name;
        }
        return "Stack[" + signed_hex(n.offset) + "]";
      default:
        if (n.space->is_memory()) return with_space({n.space, n.offset});
        return java_string(v);
    }
  }

  /// PCodeCfgGraphTask.formatOpMnemonic: the mnemonic, and its output's size as .b .w .d .q.
  [[nodiscard]] std::string mnemonic_sized(const HighOp& o) const {
    std::string out(lang::pcode_op_name(o.code));
    if (o.output >= 0) {
      switch (node(o.output).size) {
        case 1: out += ".b"; break;
        case 2: out += ".w"; break;
        case 4: out += ".d"; break;
        case 8: out += ".q"; break;
        default: break;
      }
    }
    return out;
  }

  /// PCodeCfgGraphTask.formatOp.
  [[nodiscard]] std::string format_op(const HighOp& o) const {
    std::string out;
    if (o.output >= 0) out = translate(o.output, true) + " = ";
    out += mnemonic_sized(o) + " ";
    for (std::size_t i = 0; i < o.inputs.size(); ++i) {
      if (i != 0) out += ",";
      out += translate(o.inputs[i], true);
    }
    return out;
  }

  /// PCodeDfgGraphTask.createOpVertex's name: the mnemonic, a LOAD's or STORE's space, the op an
  /// INDIRECT is for.
  [[nodiscard]] std::string op_name(const HighOp& o) const {
    std::string name(lang::pcode_op_name(o.code));
    if ((o.code == kLoad || o.code == kStore) && !o.inputs.empty() && o.inputs[0] >= 0) {
      const HighVarnode& space = node(o.inputs[0]);
      const std::uint64_t id = space.special ? *space.special : space.offset;
      for (const auto& candidate : s_.spaces.spaces()) {
        if (static_cast<std::uint64_t>(static_cast<std::uint32_t>(candidate->space_id())) == id) {
          name += " " + candidate->name;
          break;
        }
      }
    } else if (o.code == kIndirect && o.inputs.size() > 1 && o.inputs[1] >= 0) {
      const HighVarnode& iop = node(o.inputs[1]);
      const int for_op = tree_.op(static_cast<std::uint32_t>(iop.special ? *iop.special : iop.offset));
      if (for_op >= 0) name += " (" + std::string(lang::pcode_op_name(op(for_op).code)) + ")";
    }
    return name;
  }

  /// PCodeDfgGraphTask.getOpKey.
  [[nodiscard]] std::string op_key(const HighOp& o) const { return with_space(o.address) + " o " + std::to_string(o.uniq); }
  /// getVarnodeKey.
  [[nodiscard]] std::string varnode_key(int v) const {
    const HighVarnode& n = node(v);
    if (n.def >= 0) return with_space(op(n.def).address) + " v " + std::to_string(n.ref);
    return "i v " + std::to_string(n.ref);
  }

  /// Geryon's label of a varnode: its variable, then what it is and its size.
  [[nodiscard]] std::string variable_of(int v) const {
    const HighVarnode& n = node(v);
    if (n.high < 0) return {};
    const HighVariable& var = tree_.variables[static_cast<std::size_t>(n.high)];
    if (var.symbol == 0) return {};
    std::string name;
    if (const HighSymbol* local = s_.locals.find(var.symbol)) {
      name = local->name;
    } else if (s_.global_name) {
      name = s_.global_name(var.symbol);
    }
    if (name.empty()) return {};
    if (var.offset >= 0) name += "+" + std::to_string(var.offset);
    return name;
  }
  [[nodiscard]] std::string short_text(int v) const {
    const HighVarnode& n = node(v);
    std::string what;
    if (n.special) {
      what = hex_of_size(*n.special, n.size);
    } else if (n.space == nullptr) {
      what = "?";
      if (n.join) {
        what.clear();
        for (const program::Varnode& piece : n.join->varnodes) {
          std::string name = piece.address.space != nullptr && piece.address.space->type == SpaceType::Register && s_.register_name ? s_.register_name(piece.address, piece.size) : std::string();
          if (name.empty()) name = program::ghidra_address_string(piece.address);
          what += (what.empty() ? "" : ",") + name;
        }
      }
    } else if (n.space->type == SpaceType::Constant) {
      what = hex_of_size(n.offset, n.size);
    } else if (n.space->type == SpaceType::Unique) {
      what = "u_" + hex(n.offset);
    } else if (const std::string r = register_of(n, n.size); !r.empty()) {
      what = r;
    } else {
      what = program::ghidra_address_string({n.space, n.offset});
    }
    return what + ":" + std::to_string(n.size);
  }

 private:
  const PcodeGraphSource& s_;
  const HighTree& tree_;
  Joins joins_;
};

/// The data flow graphs' shared part (PCodeDfgGraphTask.buildGraph and its helpers).
class DataFlow {
 public:
  DataFlow(const Reader& r, Builder& b, const PcodeGraphOptions& options) : r_(r), b_(b), options_(options) {}

  /// getVarnodeVertex: the varnode's vertex, made the first time.
  Vertex varnode(int v) {
    if (const auto it = made_.find(v); it != made_.end()) return it->second;
    const HighVarnode& n = r_.node(v);
    std::string name = r_.address_text(v);
    const char* type = "Default";
    const bool constant = n.special || (n.space != nullptr && n.space->type == SpaceType::Constant);
    if (constant) {
      type = "Constant";
    } else if (n.space != nullptr && n.space->type == SpaceType::Register) {
      type = "Register";
      if (const std::string reg = r_.register_of(n, n.size); !reg.empty()) name = reg;
    } else if (n.space != nullptr && n.space->type == SpaceType::Unique) {
      type = "Unique";
    } else if (n.persists) {
      type = "Persistent";
    } else if (n.addr_tied) {
      type = "Address Tied";
    }
    const Vertex out = b_.vertex(r_.varnode_key(v), name, {PcodeGraph::Item::Kind::Varnode, v});
    graph::AttributedGraph::Item& item = b_.vertex_item(out);
    item.set("VertexType", type);
    if (n.input) item.set("Shape", "Triangle Down");
    if (options_.variables) {
      const std::string variable = r_.variable_of(v);
      if (!variable.empty()) item.set("Variable", variable);
      item.set("Size", std::to_string(n.size));
      item.set("Label", (variable.empty() ? std::string() : variable + " \xc2\xb7 ") + r_.short_text(v));
    }
    made_.emplace(v, out);
    return out;
  }

  /// createOpVertex.
  Vertex op(int o) {
    const HighOp& op = r_.op(o);
    const Vertex v = b_.vertex(r_.op_key(op), r_.op_name(op), {PcodeGraph::Item::Kind::Op, o});
    b_.vertex_item(v).set("VertexType", "Op");
    return v;
  }

  /// createEdge: typed Default, its slot noted.
  EdgeId edge(Vertex from, Vertex to, const std::string& slot, const char* type = "Default") {
    const auto [e, added] = b_.edge(from, to);
    b_.edge_item(e).set("EdgeType", type);
    if (options_.slots && !slot.empty()) slots_[e].push_back(slot);
    return e;
  }

  /// The edges of one op: from what it reads, to what it writes. `keep` says which varnodes
  /// are graphed (a slice's), and `op_kept` whether the op is.
  template <class Keep>
  void op_edges(int o, Vertex at, Keep keep) {
    const HighOp& op = r_.op(o);
    for (std::size_t i = 0; i < op.inputs.size(); ++i) {
      if (i == 0 && (op.code == kLoad || op.code == kStore)) continue;
      if (i == 1 && op.code == kIndirect) continue;
      const int vn = op.inputs[i];
      if (vn < 0 || !keep(vn)) continue;
      edge(varnode(vn), at, std::to_string(i));
    }
    if (op.output >= 0 && keep(op.output)) edge(at, varnode(op.output), "out");
  }

  void finish() {
    for (const auto& [e, slots] : slots_) {
      std::string text;
      for (const std::string& s : slots) text += (text.empty() ? "" : ",") + s;
      b_.edge_item(e).set("Slot", text);
    }
  }

 private:
  const Reader& r_;
  Builder& b_;
  const PcodeGraphOptions& options_;
  std::unordered_map<int, Vertex> made_;
  std::map<EdgeId, std::vector<std::string>> slots_;
};

void data_flow_style(PcodeGraph& g, const PcodeGraphOptions& options) {
  g.shape_attribute = "Shape";
  if (options.variables) g.label_attribute = "Label";
  if (options.slots) g.edge_label_attribute = "Slot";
}

std::string data_flow_title(const PcodeGraphSource& source) { return "AST Data Flow Graph For " + source.function_name; }

/// The data flow graph of the ops `ops` (PCodeDfgGraphTask.buildGraph over getPcodeOpIterator).
PcodeGraph data_flow_of(const PcodeGraphSource& source, const PcodeGraphOptions& options, const std::vector<int>& ops, PcodeGraphKind kind) {
  const Reader r(source);
  Builder b(kind, data_flow_title(source), kPcodeDataFlowType);
  DataFlow flow(r, b, options);
  for (const int o : ops) {
    const Vertex at = flow.op(o);
    flow.op_edges(o, at, [](int) { return true; });
  }
  flow.finish();
  PcodeGraph out = b.finish();
  data_flow_style(out, options);
  return out;
}

/// A block's start, or for one that covers nothing, its lone successor's (a block the decompiler
/// split off a jump), a few steps on.
std::optional<Address> effective_start(const HighTree& tree, int block) {
  for (int step = 0; step < 8 && block >= 0; ++step) {
    if (const auto bounds = pcode_block_bounds(tree, block)) return bounds->first;
    const HighBlock& b = tree.blocks[static_cast<std::size_t>(block)];
    if (b.out.size() != 1 || !b.ops.empty()) return std::nullopt;
    block = b.out.front();
  }
  return std::nullopt;
}

/// Whether one of a block's ranges holds `a`.
bool covers(const HighTree& tree, int block, Address a) {
  if (block < 0 || static_cast<std::size_t>(block) >= tree.blocks.size()) return false;
  return std::ranges::any_of(tree.blocks[static_cast<std::size_t>(block)].cover, [&](const auto& r) { return a >= r.first && a <= r.second; });
}

}  // namespace

std::function<std::string(Address, int)> pcode_register_names(const program::Program& program) {
  return [&program](Address a, int size) {
    const program::Register* r = program.registers().at(a.space, a.offset, size);
    return r != nullptr ? r->name : std::string();
  };
}

std::optional<Vertex> PcodeGraph::vertex_of(Item::Kind what, int index) const {
  for (Vertex v = 0; v < items.size(); ++v) {
    if (items[v].kind == what && items[v].index == index) return v;
  }
  return std::nullopt;
}

void pcode_hash_order(std::vector<std::pair<std::string, std::string>>& attributes) {
  std::size_t buckets = 16;
  while (attributes.size() > buckets * 3 / 4) buckets *= 2;
  const auto bucket = [&](const std::string& key) {
    const auto h = static_cast<std::uint32_t>(java_hash(key));
    return (h ^ (h >> 16)) & (buckets - 1);
  };
  std::ranges::stable_sort(attributes, {}, [&](const auto& kv) { return bucket(kv.first); });
}

std::vector<int> pcode_ops_in_order(const HighTree& tree) {
  std::vector<int> out(tree.ops.size());
  for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<int>(i);
  std::ranges::stable_sort(out, [&](int a, int b) {
    const HighOp& x = tree.ops[static_cast<std::size_t>(a)];
    const HighOp& y = tree.ops[static_cast<std::size_t>(b)];
    if (const auto c = x.address <=> y.address; c != 0) return c < 0;
    return x.uniq < y.uniq;
  });
  // A TreeMap keyed by SequenceNumber: a second op with the same address and time replaces the
  // first (the decompiler gives each op a time of its own, so this is only for bad input).
  const auto same = [&](int a, int b) {
    const HighOp& x = tree.ops[static_cast<std::size_t>(a)];
    const HighOp& y = tree.ops[static_cast<std::size_t>(b)];
    return x.address == y.address && x.uniq == y.uniq;
  };
  std::vector<int> kept;
  for (const int o : out) {
    if (!kept.empty() && same(kept.back(), o)) {
      kept.back() = o;
    } else {
      kept.push_back(o);
    }
  }
  return kept;
}

std::optional<std::pair<Address, Address>> pcode_block_bounds(const HighTree& tree, int block) {
  if (block < 0 || static_cast<std::size_t>(block) >= tree.blocks.size()) return std::nullopt;
  const HighBlock& b = tree.blocks[static_cast<std::size_t>(block)];
  if (b.cover.empty()) return std::nullopt;
  Address first = b.cover.front().first, last = b.cover.front().second;
  for (const auto& [from, to] : b.cover) {
    first = std::min(first, from);
    last = std::max(last, to);
  }
  return std::pair{first, last};
}

int pcode_block_at(const HighTree& tree, Address a) {
  for (std::size_t b = 0; b < tree.blocks.size(); ++b) {
    const auto bounds = pcode_block_bounds(tree, static_cast<int>(b));
    if (bounds && a >= bounds->first && a <= bounds->second) return static_cast<int>(b);
  }
  return -1;
}

std::vector<std::string> pcode_branch_labels(const HighTree& tree, int block) {
  if (block < 0 || static_cast<std::size_t>(block) >= tree.blocks.size()) return {};
  const HighBlock& b = tree.blocks[static_cast<std::size_t>(block)];
  if (b.ops.empty() || b.out.size() != 2) return {};
  const HighOp& last = tree.ops[static_cast<std::size_t>(b.ops.back())];
  if (last.code != kCbranch || last.inputs.empty() || last.inputs[0] < 0) return {};
  const HighVarnode& dest = tree.varnodes[static_cast<std::size_t>(last.inputs[0])];
  if (dest.space == nullptr || !dest.space->is_memory()) return {};
  const Address to{dest.space, dest.offset};
  const std::optional<Address> first = effective_start(tree, b.out[0]), second = effective_start(tree, b.out[1]);
  bool a = first == to, c = second == to;
  if (b.out[0] == b.out[1]) return a || covers(tree, b.out[0], to) ? std::vector<std::string>{"true", "false"} : std::vector<std::string>{};
  // Where neither starts there (the decompiler moved code into the block before it), the one
  // that holds the destination.
  if (!a && !c) {
    a = covers(tree, b.out[0], to);
    c = covers(tree, b.out[1], to);
  }
  if (a == c) return {};
  return a ? std::vector<std::string>{"true", "false"} : std::vector<std::string>{"false", "true"};
}

int pcode_matching_op(const HighTree& tree, Address address, std::uint32_t uniq) {
  int best = -1;
  std::uint64_t distance = 0;
  for (std::size_t i = 0; i < tree.ops.size(); ++i) {
    const HighOp& o = tree.ops[i];
    if (o.address != address) continue;
    const std::uint64_t d = o.uniq > uniq ? o.uniq - uniq : uniq - o.uniq;
    if (best < 0 || d < distance || (d == distance && o.uniq < tree.ops[static_cast<std::size_t>(best)].uniq)) {
      best = static_cast<int>(i);
      distance = d;
    }
  }
  return best;
}

std::vector<int> pcode_variable_instances(const HighTree& tree, int varnode) {
  if (varnode < 0 || static_cast<std::size_t>(varnode) >= tree.varnodes.size()) return {};
  const int high = tree.varnodes[static_cast<std::size_t>(varnode)].high;
  if (high < 0 || tree.variables[static_cast<std::size_t>(high)].instances.empty()) return {varnode};
  return tree.variables[static_cast<std::size_t>(high)].instances;
}

std::string pcode_variable_name(const PcodeGraphSource& source, int variable) {
  if (variable < 0 || static_cast<std::size_t>(variable) >= source.tree.variables.size()) return {};
  const HighVariable& v = source.tree.variables[static_cast<std::size_t>(variable)];
  using Kind = HighVariable::Kind;
  switch (v.kind) {
    case Kind::Local:
    case Kind::Param: {
      // HighLocal.decode: the symbol's name, or "UNNAMED" for a piece of it.
      if (v.offset >= 0) return "UNNAMED";
      const HighSymbol* s = source.locals.find(v.symbol);
      return s != nullptr ? s->name : std::string();
    }
    case Kind::Other: {
      const HighSymbol* s = v.symbol != 0 ? source.locals.find(v.symbol) : nullptr;
      return s != nullptr && v.offset < 0 ? s->name : std::string("UNNAMED");
    }
    case Kind::Global:
      if (v.offset >= 0 || !source.global_name) return {};
      return source.global_name(v.symbol);
    case Kind::Constant: return {};
  }
  return {};
}

PcodeGraph pcode_control_flow_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options, std::optional<Address> location) {
  const Reader r(source);
  const HighTree& tree = source.tree;
  Builder b(PcodeGraphKind::ControlFlow, "AST Control Flow for " + source.function_name, kPcodeControlFlowType);
  // getBlockVertex: each block's vertex the first time it's met, as a source or as a target.
  const auto block_vertex = [&](int index) {
    const std::string key = std::to_string(index);
    if (const auto known = b.find(key)) return *known;
    const Vertex v = b.vertex(key, key, {PcodeGraph::Item::Kind::Block, index});
    const HighBlock& block = tree.blocks[static_cast<std::size_t>(index)];
    std::string code;
    int count = 0;
    for (const int o : block.ops) {
      if (!code.empty()) code += '\n';
      code += r.format_op(r.op(o));
      if (++count == options.max_code_lines) {
        code += "\n...";
        break;
      }
    }
    graph::AttributedGraph::Item& item = b.vertex_item(v);
    item.set("Code", code);
    const char* type = "Body";
    if (block.in.empty()) {
      type = "Entry";
    } else if (block.out.empty()) {
      type = "Exit";
    } else if (block.out.size() > 1) {
      type = "Switch";
    }
    item.set("VertexType", type);
    return v;
  };
  std::map<EdgeId, std::vector<std::string>> branches;
  for (std::size_t i = 0; i < tree.blocks.size(); ++i) {
    const Vertex from = block_vertex(static_cast<int>(i));
    const HighBlock& block = tree.blocks[i];
    const std::vector<std::string> labels = options.branches ? pcode_branch_labels(tree, static_cast<int>(i)) : std::vector<std::string>{};
    for (std::size_t k = 0; k < block.out.size(); ++k) {
      const Vertex to = block_vertex(block.out[k]);
      const EdgeId e = b.edge(from, to).first;
      if (k < labels.size()) branches[e].push_back(labels[k]);
    }
  }
  for (const auto& [e, labels] : branches) {
    std::string text;
    for (const std::string& l : labels) text += (text.empty() ? "" : "/") + l;
    b.edge_item(e).set("Branch", text);
  }
  PcodeGraph out = b.finish();
  out.label_attribute = "Code";
  if (options.branches) {
    out.edge_label_attribute = "Branch";
    out.edge_type_attribute = "Branch";
  }
  if (location) {
    if (const int block = pcode_block_at(tree, *location); block >= 0) out.focus = out.vertex_of(PcodeGraph::Item::Kind::Block, block);
  }
  return out;
}

PcodeGraph pcode_data_flow_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options) {
  return data_flow_of(source, options, pcode_ops_in_order(source.tree), PcodeGraphKind::DataFlow);
}

PcodeGraph pcode_selected_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options, Address at) {
  std::vector<int> ops;
  for (const int o : pcode_ops_in_order(source.tree)) {
    if (source.tree.ops[static_cast<std::size_t>(o)].address == at) ops.push_back(o);
  }
  return data_flow_of(source, options, ops, PcodeGraphKind::Selected);
}

PcodeGraph pcode_combined_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options) {
  const Reader r(source);
  const HighTree& tree = source.tree;
  Builder b(PcodeGraphKind::Combined, data_flow_title(source), kPcodeDataFlowType);
  DataFlow flow(r, b, options);
  const std::vector<int> ops = pcode_ops_in_order(tree);
  std::unordered_map<int, Vertex> of_op;
  for (const int o : ops) {
    const Vertex at = flow.op(o);
    of_op.emplace(o, at);
    flow.op_edges(o, at, [](int) { return true; });
  }
  // Within each block, in the order its ops' first one is met; then between blocks.
  std::set<int> seen;
  std::map<int, Vertex> first, last;
  for (const int o : ops) {
    const int parent = tree.ops[static_cast<std::size_t>(o)].block;
    if (parent < 0 || !seen.insert(parent).second) continue;
    const HighBlock& block = tree.blocks[static_cast<std::size_t>(parent)];
    int prev = -1;
    for (const int next : block.ops) {
      if (prev < 0 && of_op.contains(next)) first[parent] = of_op.at(next);
      if (prev >= 0 && of_op.contains(prev) && of_op.contains(next)) flow.edge(of_op.at(prev), of_op.at(next), {}, "Within Block");
      prev = next;
    }
    if (prev >= 0 && of_op.contains(prev)) last[parent] = of_op.at(prev);
  }
  for (const auto& [block, to] : first) {
    for (const int in : tree.blocks[static_cast<std::size_t>(block)].in) {
      if (const auto it = last.find(in); it != last.end()) flow.edge(it->second, to, {}, "Between Blocks");
    }
  }
  flow.finish();
  PcodeGraph out = b.finish();
  data_flow_style(out, options);
  return out;
}

PcodeGraph pcode_slice_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options, const std::vector<int>& varnodes, bool forward,
                             const std::string& what) {
  const Reader r(source);
  const HighTree& tree = source.tree;
  HighSlice slice;
  for (const int v : varnodes) {
    if (v < 0 || static_cast<std::size_t>(v) >= tree.varnodes.size()) continue;
    const HighSlice part = high_slice(tree, v, forward);
    slice.varnodes.insert(part.varnodes.begin(), part.varnodes.end());
    slice.ops.insert(part.ops.begin(), part.ops.end());
  }
  Builder b(PcodeGraphKind::Slice, std::string(forward ? "Forward" : "Backward") + " Slice of " + what + " in " + source.function_name, kPcodeDataFlowType);
  DataFlow flow(r, b, options);
  for (const int o : pcode_ops_in_order(tree)) {
    if (!slice.ops.contains(o)) continue;
    const Vertex at = flow.op(o);
    flow.op_edges(o, at, [&](int v) { return slice.varnodes.contains(v); });
  }
  // What it starts from, even where nothing flows.
  for (const int v : varnodes) {
    if (v >= 0 && static_cast<std::size_t>(v) < tree.varnodes.size() && !tree.varnodes[static_cast<std::size_t>(v)].special) (void)flow.varnode(v);
  }
  flow.finish();
  PcodeGraph out = b.finish();
  data_flow_style(out, options);
  return out;
}

}  // namespace geryon::decomp
