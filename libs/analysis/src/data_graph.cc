#include "geryon/analysis/data_graph.hh"

#include <algorithm>
#include <cstdio>
#include <deque>
#include <utility>

#include "geryon/base/java_char.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;

namespace {

/// Ghidra groups an array's elements in hundreds, and the groups in hundreds again.
constexpr int kArrayGroupSize = 100;

std::string hex(std::uint64_t v) {
  char b[24];
  std::snprintf(b, sizeof b, "%llx", static_cast<unsigned long long>(v));
  return b;
}

/// The listing's data as the Data Graph reads it: DataDB's and DataComponent's components, as
/// the listing lays them out (an unpacked structure's undefined bytes among them).
class ListingDataReader final : public DataGraphReader {
 public:
  explicit ListingDataReader(const listing::ListingModel& listing) : l_(listing) {}

  std::optional<Unit> unit_containing(Address a) const override {
    if (!a.valid()) return std::nullopt;
    if (a.space->type == program::SpaceType::External) {
      // CodeManager.instantiateDataForExternalAddress: an external location that's data (its
      // primary symbol a label, not a function) is a byte of undefined data.
      const program::Symbol* s = l_.primary_symbol(a);
      if (s != nullptr && s->type == l_.symbols().label_type) return Unit{a, a, false};
      return std::nullopt;
    }
    const std::optional<Address> start = l_.containing(a);
    if (!start) return std::nullopt;
    return Unit{*start, l_.unit_end(*start), l_.is_instruction(*start)};
  }

  std::optional<Item> item(Address top, const std::vector<int>& path, bool text) const override {
    std::optional<Node> n = top_node(top);
    if (!n) return std::nullopt;
    for (const int index : path) {
      n = child(*n, index);
      if (!n) return std::nullopt;
    }
    return to_item(*n, text);
  }

  std::vector<Item> children(Address top, const std::vector<int>& path, bool text) const override {
    std::optional<Node> n = top_node(top);
    if (!n) return {};
    for (const int index : path) {
      n = child(*n, index);
      if (!n) return {};
    }
    std::vector<Item> out;
    for (const Node& c : nodes_under(*n)) out.push_back(to_item(c, text));
    return out;
  }

  std::vector<Ref> references_from(Address a) const override {
    std::vector<Ref> out;
    const auto& from = l_.references().from();
    const auto it = from.find(a);
    if (it == from.end()) return out;
    for (const program::Reference& r : it->second) out.push_back({r.from, r.to, l_.ref_type_name(r.type)});
    return out;
  }

  std::vector<Ref> references_to(Address a) const override {
    std::vector<Ref> out;
    const auto& to = l_.references().to();
    const auto it = to.find(a);
    if (it == to.end()) return out;
    for (const program::ReferenceTable::Source& s : it->second) out.push_back({s.from, a, l_.ref_type_name(s.type)});
    return out;
  }

  std::vector<Address> referenced(Address first, Address last) const override {
    std::vector<Address> out;
    const auto& to = l_.references().to();
    for (auto it = to.lower_bound(first); it != to.end() && it->first <= last; ++it) {
      if (it->first.space == first.space && !it->second.empty()) out.push_back(it->first);
    }
    return out;
  }

  std::string label(Address a) const override {
    if (const program::Symbol* s = l_.primary_symbol(a)) return l_.symbols().name(*s);
    if (l_.has_dynamic_symbol(a)) return l_.dynamic_name(a);
    return {};
  }

  std::string code_label(Address a) const override {
    // CodeDegVertex.getVertexLabel.
    if (const program::Function* f = l_.function_containing(a); f != nullptr && f->symbol != nullptr) {
      std::string name = l_.symbols().name(*f->symbol);
      if (f->entry != a && f->entry.space == a.space) name += " + " + std::to_string(static_cast<std::int64_t>(a.offset - f->entry.offset));
      return name;
    }
    return program::ghidra_address_string(a);
  }

  std::string address_text(Address a) const override { return program::ghidra_address_string(a, std::nullopt, false); }

  std::uint64_t type_hash(Address top) const override {
    const auto& data = l_.defined_data();
    const auto it = data.find(top);
    return hash_of(it != data.end() ? it->second.type : 0, 0);
  }

 private:
  /// An item as DataDB and DataComponent are: where, of what type, how long, where its settings
  /// are, and its name.
  struct Node {
    Address address;
    std::int64_t type = 0;
    int length = 1;
    Address settings;
    std::int64_t key = 0;
    std::string name;
    bool array_parent = false;
  };

  std::uint64_t hash_of(std::int64_t type, int depth) const {
    const program::DataTypeManager& types = l_.types();
    std::uint64_t h = static_cast<std::uint64_t>(static_cast<std::int64_t>(types.length(type)) * 31 + java_char::string_hash(types.name(type)));
    const program::DataTypeRecord* t = types.find(type);
    if (t != nullptr && t->kind == program::TypeKind::Composite && depth < 16) {
      for (const program::TypeComponent& c : t->components) h = 31 * h + hash_of(c.type, depth + 1);
    }
    return h;
  }

  std::optional<Node> top_node(Address top) const {
    const std::optional<Unit> u = unit_containing(top);
    if (!u || u->instruction || u->start != top) return std::nullopt;
    Node n;
    n.address = top;
    n.settings = top;
    const auto& data = l_.defined_data();
    if (const auto it = data.find(top); it != data.end()) {
      n.type = it->second.type;
      n.length = it->second.length;
    }
    return n;
  }

  /// DataDB.getNumComponents: none where the data is shorter than its type.
  int component_count(const Node& n) const {
    const program::DataTypeManager& types = l_.types();
    if (const int full = types.length(n.type); full > 0 && n.length < full) return 0;
    const program::DataTypeRecord* t = types.find(types.typedef_base(n.type));
    if (t == nullptr) return 0;
    if (t->kind == program::TypeKind::Array) return std::max(0, t->count);
    if (t->kind == program::TypeKind::Composite || t->kind == program::TypeKind::Builtin) return static_cast<int>(nodes_under(n).size());
    return 0;
  }

  std::optional<Node> child(const Node& n, int index) const {
    const program::DataTypeManager& types = l_.types();
    if (const int full = types.length(n.type); full > 0 && n.length < full) return std::nullopt;
    const program::DataTypeRecord* t = types.find(types.typedef_base(n.type));
    if (t != nullptr && t->kind == program::TypeKind::Array) {
      if (index < 0 || index >= t->count) return std::nullopt;
      return element(n, *t, index);
    }
    std::vector<Node> all = nodes_under(n);
    if (index < 0 || static_cast<std::size_t>(index) >= all.size()) return std::nullopt;
    return std::move(all[static_cast<std::size_t>(index)]);
  }

  Node element(const Node& n, const program::DataTypeRecord& t, int index) const {
    const int el = std::max(1, n.length / std::max(1, t.count));
    Node e;
    e.address = Address{n.address.space, n.address.offset + static_cast<std::uint64_t>(index) * static_cast<std::uint64_t>(el)};
    e.type = t.target;
    e.length = el;
    e.settings = n.settings;
    e.key = n.key;
    e.name = "[" + std::to_string(index) + "]";
    e.array_parent = true;
    return e;
  }

  /// DataDB.getComponent of each index, as the listing lays them out.
  std::vector<Node> nodes_under(const Node& n) const {
    std::vector<Node> out;
    const program::DataTypeManager& types = l_.types();
    if (const int full = types.length(n.type); full > 0 && n.length < full) return out;
    const program::DataTypeRecord* t = types.find(types.typedef_base(n.type));
    if (t == nullptr) return out;
    const auto at = [&](std::uint64_t offset) { return Address{n.address.space, n.address.offset + offset}; };
    const auto member = [&](const program::TypeComponent& c, std::uint64_t offset) {
      Node m;
      m.address = at(offset);
      m.type = c.type;
      m.length = c.length;
      m.settings = m.address;
      m.key = c.key;
      // DataComponent.getFieldName: its own, else getDefaultFieldName (a union's has no offset).
      const auto bits = types.bitfield(c.type);
      if (c.name && !java_char::is_blank(*c.name) && !(bits && bits->bit_size == 0)) {
        m.name = *c.name;
      } else {
        m.name = "field" + std::to_string(c.ordinal) + (t->is_union ? std::string() : "_0x" + hex(static_cast<std::uint64_t>(c.offset)));
      }
      out.push_back(std::move(m));
    };
    if (t->kind == program::TypeKind::Array) {
      for (int i = 0; i < t->count; ++i) out.push_back(element(n, *t, i));
      return out;
    }
    if (t->kind == program::TypeKind::Composite) {
      if (t->is_union || t->packing >= 0) {
        for (const program::TypeComponent& c : t->components) member(c, t->is_union ? 0 : static_cast<std::uint64_t>(c.offset));
        return out;
      }
      // An unpacked structure: its defined components, and an undefined byte for each gap.
      std::vector<const program::TypeComponent*> defined;
      for (const program::TypeComponent& c : t->components) defined.push_back(&c);
      std::ranges::stable_sort(defined, {}, &program::TypeComponent::offset);
      const int total = types.length(t->id);
      int offset = 0, index = 0;
      std::size_t next = 0;
      while (offset < total || next < defined.size()) {
        if (next < defined.size() && defined[next]->offset <= offset) {
          const program::TypeComponent& c = *defined[next++];
          member(c, static_cast<std::uint64_t>(c.offset));
          ++index;
          offset = std::max(offset, c.offset + c.length);
          continue;
        }
        if (offset >= total) break;
        Node f;
        f.address = at(static_cast<std::uint64_t>(offset));
        f.settings = f.address;
        f.name = "field" + std::to_string(index) + "_0x" + hex(static_cast<std::uint64_t>(offset));
        out.push_back(std::move(f));
        ++index;
        ++offset;
      }
      return out;
    }
    if (t->kind == program::TypeKind::Builtin) {
      const program::DefinedData d{n.address, n.type, n.length};
      if (auto dyn = program::dynamic_components(l_.program(), types, d)) {
        for (const program::DynamicComponent& dc : *dyn) {
          Node c;
          c.address = at(static_cast<std::uint64_t>(dc.offset));
          c.length = dc.length;
          c.settings = c.address;
          c.name = dc.name;
          out.push_back(std::move(c));
        }
      }
    }
    return out;
  }

  Item to_item(const Node& n, bool text) const {
    const program::DataTypeManager& types = l_.types();
    Item out;
    out.address = n.address;
    out.length = n.length;
    out.type = n.type;
    out.components = component_count(n);
    const program::DataTypeRecord* t = types.find(n.type);
    out.array = t != nullptr && t->kind == program::TypeKind::Array;
    program::DefinedData d{n.address, n.type, n.length};
    if (n.settings != n.address) d.settings_at = n.settings;
    d.component_key = n.key;
    out.pointer = program::is_pointer(types, n.type);
    if (out.pointer || program::is_image_base_offset(types, n.type)) {
      out.value_address = program::pointer_value(l_.program(), types, l_.data_settings(), d);
    }
    if (text) {
      out.name = n.name;
      out.type_name = types.display_name(n.type);
      if (auto v = program::value_representation(l_.program(), types, l_.data_settings(), l_.guids(), d)) out.value = std::move(*v);
    }
    return out;
  }

  const listing::ListingModel& l_;
};

}  // namespace

std::unique_ptr<DataGraphReader> listing_data_graph_reader(const listing::ListingModel& listing) { return std::make_unique<ListingDataReader>(listing); }

// --- Rows ---------------------------------------------------------------------------------------

namespace {

/// OpenDataChildren.getGroupSize: the smallest power of 100 that makes at most 100 groups.
int group_size(int count) {
  int size = kArrayGroupSize;
  while ((count + size - 1) / size > kArrayGroupSize) size *= kArrayGroupSize;
  return size;
}

struct RowWalk {
  const DataGraphReader& reader;
  Address top;
  const std::set<DataRowKey>& expanded;
  std::vector<DataRow> rows;

  DataRow row_of(const DataGraphReader::Item& item, std::vector<int> path, int indent) {
    DataRow r;
    r.key.path = std::move(path);
    r.indent = indent;
    r.name = item.name;
    r.value = item.value;
    r.type = item.type_name;
    r.address = item.address;
    r.expandable = item.components > 0;
    r.expanded = r.expandable && expanded.contains(r.key);
    const bool points = item.pointer && item.value_address && reader.unit_containing(*item.value_address);
    r.outgoing = points || !reader.references_from(item.address).empty();
    return r;
  }

  void item(const DataGraphReader::Item& it, const std::vector<int>& path, int indent) {
    rows.push_back(row_of(it, path, indent));
    if (!rows.back().expanded) return;
    if (it.array && it.components > kArrayGroupSize) {
      groups(path, 0, it.components, indent + 1);
      return;
    }
    const std::vector<DataGraphReader::Item> kids = reader.children(top, path);
    for (std::size_t i = 0; i < kids.size(); ++i) {
      std::vector<int> p = path;
      p.push_back(static_cast<int>(i));
      item(kids[i], p, indent + 1);
    }
  }

  void groups(const std::vector<int>& path, int start, int count, int indent) {
    const int size = group_size(count);
    std::vector<DataGraphReader::Item> kids;
    for (int g = 0; g * size < count; ++g) {
      const int first = start + g * size;
      const int length = std::min(size, count - g * size);
      DataRow r;
      r.key.path = path;
      r.key.group_start = first;
      r.key.group_count = length;
      r.indent = indent;
      r.name = "[" + std::to_string(first) + " - " + std::to_string(first + length - 1) + "]";
      r.expandable = true;
      r.expanded = expanded.contains(r.key);
      if (auto it = reader.item(top, [&] {
            std::vector<int> p = path;
            p.push_back(first);
            return p;
          }(), false)) {
        r.address = it->address;
      }
      rows.push_back(r);
      if (!r.expanded) continue;
      if (size == kArrayGroupSize) {
        if (kids.empty()) kids = reader.children(top, path);
        for (int i = first; i < first + length && static_cast<std::size_t>(i) < kids.size(); ++i) {
          std::vector<int> p = path;
          p.push_back(i);
          item(kids[static_cast<std::size_t>(i)], p, indent + 1);
        }
      } else {
        groups(path, first, length, indent + 1);
      }
    }
  }
};

}  // namespace

std::vector<DataRow> data_rows(const DataGraphReader& reader, Address top, const std::set<DataRowKey>& expanded) {
  RowWalk walk{reader, top, expanded, {}};
  if (const auto it = reader.item(top, {})) walk.item(*it, {}, 0);
  return std::move(walk.rows);
}

std::vector<DataRowKey> data_row_descendants(const DataGraphReader& reader, Address top, const DataRowKey& from, std::size_t limit) {
  std::vector<DataRowKey> out;
  std::deque<DataRowKey> todo{from};
  while (!todo.empty() && out.size() < limit) {
    DataRowKey k = std::move(todo.front());
    todo.pop_front();
    if (k.group_start >= 0) {
      out.push_back(k);
      const int size = group_size(k.group_count);
      if (size == kArrayGroupSize) {
        for (int i = k.group_start; i < k.group_start + k.group_count; ++i) {
          DataRowKey e;
          e.path = k.path;
          e.path.push_back(i);
          todo.push_back(std::move(e));
        }
      } else {
        for (int g = 0; g * size < k.group_count; ++g) todo.push_back({k.path, k.group_start + g * size, std::min(size, k.group_count - g * size)});
      }
      continue;
    }
    const std::optional<DataGraphReader::Item> it = reader.item(top, k.path, false);
    if (!it || it->components <= 0) continue;
    out.push_back(k);
    if (it->array && it->components > kArrayGroupSize) {
      const int size = group_size(it->components);
      for (int g = 0; g * size < it->components; ++g) todo.push_back({k.path, g * size, std::min(size, it->components - g * size)});
      continue;
    }
    for (int i = 0; i < it->components; ++i) {
      DataRowKey c;
      c.path = k.path;
      c.path.push_back(i);
      todo.push_back(std::move(c));
    }
  }
  return out;
}

// --- The exploration ----------------------------------------------------------------------------

std::optional<DataExploration> DataExploration::start(const DataGraphReader& reader, Address a) {
  // getTopLevelData: the code unit holding the data at `a`; an instruction isn't data.
  const std::optional<DataGraphReader::Unit> u = reader.unit_containing(a);
  if (!u || u->instruction) return std::nullopt;
  DataExploration g;
  bool added = false;
  g.root_ = g.vertex_for(*u, -1, added);
  g.type_hashes_[g.root_] = reader.type_hash(u->start);
  return g;
}

int DataExploration::find(Address a) const {
  const auto it = by_address_.find(a);
  return it != by_address_.end() ? it->second : -1;
}

int DataExploration::edge_between(int from, int to) const {
  const auto it = by_pair_.find({from, to});
  return it != by_pair_.end() ? it->second : -1;
}

std::size_t DataExploration::live_vertices() const {
  return static_cast<std::size_t>(std::ranges::count_if(vertices_, [](const Vertex& v) { return !v.removed; }));
}

int DataExploration::vertex_for(const DataGraphReader::Unit& unit, int source, bool& added) {
  added = false;
  if (const int v = find(unit.start); v >= 0) return v;
  Vertex v;
  v.address = unit.start;
  v.code = unit.instruction;
  v.source = source;
  vertices_.push_back(v);
  const int id = static_cast<int>(vertices_.size()) - 1;
  by_address_[unit.start] = id;
  added = true;
  return id;
}

int DataExploration::edge_for(int from, int to, bool& added) {
  added = false;
  if (const int e = edge_between(from, to); e >= 0) return e;
  edges_.push_back({from, to, {}, false});
  const int id = static_cast<int>(edges_.size()) - 1;
  by_pair_[{from, to}] = id;
  added = true;
  return id;
}

int DataExploration::destination(const DataGraphReader& reader, int source, const std::vector<int>& path, Address from, Address to, const std::string& type,
                                 std::vector<int>& added) {
  const std::optional<DataGraphReader::Unit> u = reader.unit_containing(to);
  if (!u) return -1;  // getCodeUnitContaining is null: skipped
  bool new_vertex = false, new_edge = false;
  const int v = vertex_for(*u, source, new_vertex);
  const int e = edge_for(source, v, new_edge);
  Reference r{path, from, to, type};
  auto& refs = edges_[static_cast<std::size_t>(e)].refs;
  if (std::ranges::none_of(refs, [&](const Reference& x) { return x.from_path == r.from_path && x.to == r.to && x.type == r.type; })) refs.push_back(std::move(r));
  if (new_vertex) {
    added.push_back(v);
    if (!vertices_[static_cast<std::size_t>(v)].code) type_hashes_[v] = reader.type_hash(u->start);
  }
  return v;
}

void DataExploration::outgoing_of(const DataGraphReader& reader, int v, const std::vector<int>& path, const DataGraphReader::Item& item, std::vector<int>& added) {
  // getOutgoingReferenceAddresses: the references from the item's address, and a pointer's
  // value, a set of addresses (followed in its HashSet's order).
  std::vector<Address> order;
  std::vector<std::pair<Address, std::string>> typed;
  for (const DataGraphReader::Ref& r : reader.references_from(item.address)) {
    if (!r.to.valid()) continue;
    if (std::ranges::find(order, r.to) == order.end()) order.push_back(r.to);
    typed.emplace_back(r.to, r.type);
  }
  if (item.value_address && item.value_address->valid()) {
    if (std::ranges::find(order, *item.value_address) == order.end()) {
      order.push_back(*item.value_address);
      typed.emplace_back(*item.value_address, "POINTER");
    }
  }
  for (const Address to : program::java_hash_order(order)) {
    for (const auto& [a, type] : typed) {
      if (a == to) destination(reader, v, path, item.address, to, type, added);
    }
  }
}

std::vector<int> DataExploration::add_outgoing(const DataGraphReader& reader, int v, const std::vector<int>& path) {
  std::vector<int> added;
  if (v < 0 || static_cast<std::size_t>(v) >= vertices_.size() || vertices_[static_cast<std::size_t>(v)].code) return added;
  if (const auto item = reader.item(vertices_[static_cast<std::size_t>(v)].address, path, false)) outgoing_of(reader, v, path, *item, added);
  return added;
}

void DataExploration::all_outgoing(const DataGraphReader& reader, int v, std::vector<int>& added) {
  // showAllOutgoingReferencesRecursively: every leaf's (an item with no components), in order.
  const Address top = vertices_[static_cast<std::size_t>(v)].address;
  const std::optional<DataGraphReader::Item> root = reader.item(top, {}, false);
  if (!root) return;
  struct Frame {
    std::vector<int> path;
    std::vector<DataGraphReader::Item> kids;
    std::size_t next = 0;
  };
  if (root->components == 0) {
    outgoing_of(reader, v, {}, *root, added);
    return;
  }
  std::vector<Frame> stack;
  stack.push_back({{}, reader.children(top, {}, false), 0});
  while (!stack.empty()) {
    Frame& f = stack.back();
    if (f.next >= f.kids.size()) {
      stack.pop_back();
      continue;
    }
    const std::size_t i = f.next++;
    std::vector<int> path = f.path;
    path.push_back(static_cast<int>(i));
    const DataGraphReader::Item item = f.kids[i];
    if (item.components == 0) {
      outgoing_of(reader, v, path, item, added);
      continue;
    }
    std::vector<DataGraphReader::Item> kids = reader.children(top, path, false);
    stack.push_back({std::move(path), std::move(kids), 0});
  }
}

std::vector<int> DataExploration::add_all_outgoing(const DataGraphReader& reader, int v, int depth) {
  std::vector<int> added, frontier{v};
  for (int level = 0; !frontier.empty() && (depth <= 0 || level < depth); ++level) {
    std::vector<int> next;
    for (const int f : frontier) {
      if (f < 0 || static_cast<std::size_t>(f) >= vertices_.size() || vertices_[static_cast<std::size_t>(f)].code || vertices_[static_cast<std::size_t>(f)].removed) continue;
      std::vector<int> now;
      all_outgoing(reader, f, now);
      for (const int n : now) {
        added.push_back(n);
        if (!vertices_[static_cast<std::size_t>(n)].code) next.push_back(n);
      }
    }
    frontier = std::move(next);
  }
  return added;
}

std::vector<int> DataExploration::path_at(const DataGraphReader& reader, Address top, Address a) {
  // findComponentPath: down through the components holding `a` to the one starting at it; none
  // (the item's own row) where it's inside a component that holds no other at it.
  std::vector<int> path;
  Address at = top;
  for (int guard = 0; guard < 64; ++guard) {
    if (a == at) return path;
    if (a.space != at.space || a.offset < at.offset) return {};
    bool found = false;
    const std::vector<DataGraphReader::Item> kids = reader.children(top, path, false);
    for (std::size_t i = 0; i < kids.size(); ++i) {
      const DataGraphReader::Item& k = kids[i];
      const std::uint64_t len = static_cast<std::uint64_t>(std::max(k.length, 1));
      if (k.length > 0 && a.offset >= k.address.offset && a.offset < k.address.offset + len) {
        path.push_back(static_cast<int>(i));
        at = k.address;
        found = true;
        break;
      }
    }
    if (!found) return {};
  }
  return path;
}

void DataExploration::all_incoming(const DataGraphReader& reader, int v, std::vector<int>& added) {
  const Vertex target = vertices_[static_cast<std::size_t>(v)];
  const std::optional<DataGraphReader::Unit> unit = reader.unit_containing(target.address);
  if (!unit) return;
  // getXReferences, then getOffcutXReferences: to its start, then to each address inside it.
  std::vector<DataGraphReader::Ref> refs = reader.references_to(unit->start);
  if (unit->last != unit->start) {
    for (const Address a : reader.referenced(Address{unit->start.space, unit->start.offset + 1}, unit->last)) {
      for (DataGraphReader::Ref& r : reader.references_to(a)) refs.push_back(std::move(r));
    }
  }
  for (const DataGraphReader::Ref& r : refs) {
    const std::optional<DataGraphReader::Unit> from = reader.unit_containing(r.from);
    if (!from) {
      // Ghidra makes a code vertex of no instruction and throws a NullPointerException.
      if (!fails_) fails_ = "no code unit at " + (r.from.valid() ? program::ghidra_address_string(r.from) : std::string("Entry Point"));
      continue;
    }
    bool new_vertex = false, new_edge = false;
    const int w = vertex_for(*from, v, new_vertex);
    const int e = edge_for(w, v, new_edge);
    Reference ref{from->instruction ? std::vector<int>{} : path_at(reader, from->start, r.from), r.from, r.to, r.type};
    auto& list = edges_[static_cast<std::size_t>(e)].refs;
    if (std::ranges::none_of(list, [&](const Reference& x) { return x.from == ref.from && x.to == ref.to && x.type == ref.type; })) list.push_back(std::move(ref));
    if (new_vertex) {
      added.push_back(w);
      if (!from->instruction) type_hashes_[w] = reader.type_hash(from->start);
    }
  }
}

std::vector<int> DataExploration::add_all_incoming(const DataGraphReader& reader, int v, int depth) {
  std::vector<int> added, frontier{v};
  for (int level = 0; !frontier.empty() && (depth <= 0 || level < depth); ++level) {
    std::vector<int> next;
    for (const int f : frontier) {
      if (f < 0 || static_cast<std::size_t>(f) >= vertices_.size() || vertices_[static_cast<std::size_t>(f)].code || vertices_[static_cast<std::size_t>(f)].removed) continue;
      std::vector<int> now;
      all_incoming(reader, f, now);
      for (const int n : now) {
        added.push_back(n);
        if (!vertices_[static_cast<std::size_t>(n)].code) next.push_back(n);
      }
    }
    frontier = std::move(next);
  }
  return added;
}

std::vector<int> DataExploration::descendants(int v) const {
  std::vector<std::vector<int>> children(vertices_.size());
  for (std::size_t w = 0; w < vertices_.size(); ++w) {
    if (!vertices_[w].removed && vertices_[w].source >= 0) children[static_cast<std::size_t>(vertices_[w].source)].push_back(static_cast<int>(w));
  }
  std::vector<int> out, stack{v};
  while (!stack.empty()) {
    const int x = stack.back();
    stack.pop_back();
    for (const int c : children[static_cast<std::size_t>(x)]) {
      out.push_back(c);
      stack.push_back(c);
    }
  }
  return out;
}

void DataExploration::remove(const std::vector<int>& vs) {
  std::set<int> gone;
  for (const int v : vs) {
    if (v < 0 || static_cast<std::size_t>(v) >= vertices_.size() || v == root_ || vertices_[static_cast<std::size_t>(v)].removed) continue;
    gone.insert(v);
    for (const int d : descendants(v)) gone.insert(d);
  }
  gone.erase(root_);
  for (const int v : gone) {
    Vertex& x = vertices_[static_cast<std::size_t>(v)];
    x.removed = true;
    by_address_.erase(x.address);
    type_hashes_.erase(v);
  }
  for (std::size_t e = 0; e < edges_.size(); ++e) {
    Edge& edge = edges_[e];
    if (edge.removed || (!gone.contains(edge.from) && !gone.contains(edge.to))) continue;
    edge.removed = true;
    by_pair_.erase({edge.from, edge.to});
  }
}

void DataExploration::set_root(int v) {
  if (v < 0 || static_cast<std::size_t>(v) >= vertices_.size() || vertices_[static_cast<std::size_t>(v)].removed) return;
  // AbstractExplorationGraph.setRoot: breadth first from the new root, out-edges then in-edges.
  std::vector<std::vector<int>> out(vertices_.size()), in(vertices_.size());
  for (const Edge& e : edges_) {
    if (e.removed) continue;
    out[static_cast<std::size_t>(e.from)].push_back(e.to);
    in[static_cast<std::size_t>(e.to)].push_back(e.from);
  }
  std::vector<bool> seen(vertices_.size(), false);
  for (Vertex& x : vertices_) x.source = -1;
  std::deque<int> queue{v};
  seen[static_cast<std::size_t>(v)] = true;
  while (!queue.empty()) {
    const int x = queue.front();
    queue.pop_front();
    for (const auto* list : {&out[static_cast<std::size_t>(x)], &in[static_cast<std::size_t>(x)]}) {
      for (const int w : *list) {
        if (seen[static_cast<std::size_t>(w)]) continue;
        seen[static_cast<std::size_t>(w)] = true;
        vertices_[static_cast<std::size_t>(w)].source = x;
        queue.push_back(w);
      }
    }
  }
  root_ = v;
}

bool DataExploration::refresh(const DataGraphReader& reader, bool check_types) {
  std::vector<int> missing, changed;
  for (std::size_t i = 0; i < vertices_.size(); ++i) {
    const Vertex& v = vertices_[i];
    if (v.removed) continue;
    const std::optional<DataGraphReader::Unit> u = reader.unit_containing(v.address);
    // A data vertex whose data isn't there (getDataAt is null), and, as Ghidra means but doesn't
    // do, a code vertex whose instruction isn't.
    if (!u || u->start != v.address || u->instruction != v.code) {
      missing.push_back(static_cast<int>(i));
      continue;
    }
    if (!v.code && check_types) {
      const std::uint64_t h = reader.type_hash(v.address);
      const auto it = type_hashes_.find(static_cast<int>(i));
      if (it == type_hashes_.end() || it->second != h) {
        type_hashes_[static_cast<int>(i)] = h;
        changed.push_back(static_cast<int>(i));
      }
    }
  }
  std::set<int> gone;
  for (const int v : missing) {
    gone.insert(v);
    for (const int d : descendants(v)) gone.insert(d);
  }
  for (const int v : changed) {
    // removeOutgoingEdges: what an edge out leads to goes if it was reached from here, else this
    // vertex does (it was reached from there).
    for (const Edge& e : edges_) {
      if (e.removed || e.from != v) continue;
      const int other = e.to;
      if (vertices_[static_cast<std::size_t>(other)].source == v) {
        gone.insert(other);
        for (const int d : descendants(other)) gone.insert(d);
      } else {
        gone.insert(v);
        for (const int d : descendants(v)) gone.insert(d);
      }
    }
  }
  if (gone.contains(root_)) {
    // The root's data is gone: nothing is left to explore from but the root itself.
    gone.erase(root_);
  }
  if (gone.empty()) return false;
  remove(std::vector<int>(gone.begin(), gone.end()));
  return true;
}

graph::AttributedGraph DataExploration::attributed(const DataGraphReader& reader, const std::string& title) const {
  graph::AttributedGraph g;
  g.name = title;
  g.type = "Data Exploration Graph";
  std::vector<graph::Vertex> made(vertices_.size(), graph::kNoVertex);
  for (std::size_t i = 0; i < vertices_.size(); ++i) {
    const Vertex& v = vertices_[i];
    if (v.removed) continue;
    const std::string address = program::ghidra_address_string(v.address);
    made[i] = g.add_vertex(address);
    graph::AttributedGraph::Item& item = g.vertices[made[i]];
    if (v.code) {
      item.set("Name", reader.code_label(v.address));
      item.set("VertexType", "Instruction");
    } else {
      const std::string label = reader.label(v.address);
      item.set("Name", (label.empty() ? std::string() : label + " ") + "@ " + reader.address_text(v.address));
      item.set("VertexType", "Data");
      if (const auto it = reader.item(v.address, {})) item.set("DataType", it->type_name);
    }
    item.set("Address", address);
  }
  for (const Edge& e : edges_) {
    if (e.removed || made[static_cast<std::size_t>(e.from)] == graph::kNoVertex || made[static_cast<std::size_t>(e.to)] == graph::kNoVertex) continue;
    const graph::EdgeId id = g.add_edge(made[static_cast<std::size_t>(e.from)], made[static_cast<std::size_t>(e.to)], std::to_string(g.edges.size() + 1));
    std::string types, fields;
    for (const Reference& r : e.refs) {
      if (types.find(r.type) == std::string::npos) types += (types.empty() ? "" : ", ") + r.type;
      std::string path;
      for (const int p : r.from_path) path += (path.empty() ? "" : ".") + std::to_string(p);
      if (!path.empty() && fields.find(path) == std::string::npos) fields += (fields.empty() ? "" : ", ") + path;
    }
    g.edges[id].set("EdgeType", types);
    if (!fields.empty()) g.edges[id].set("Fields", fields);
  }
  return g;
}

}  // namespace geryon::analysis
