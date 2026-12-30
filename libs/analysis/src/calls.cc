// Calls: who calls whom, one way for every view; Ghidra's call trees and Function Call
// Graph exactly; the call graph explorer and the path finder.

#include "geryon/analysis/calls.hh"

#include <algorithm>
#include <deque>
#include <limits>
#include <set>
#include <utility>

#include "geryon/graph/analysis.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::calls {

// --- ListingReader ------------------------------------------------------------------------------

struct ListingReader::Types {
  struct Flags {
    bool call = false, jump = false, computed = false, flow = false, write = false;
  };
  std::map<int, Flags> by_value;
};

ListingReader::ListingReader(const listing::ListingModel& listing) : listing_(listing), types_(std::make_unique<Types>()) {
  for (const compat::IdEntry& e : listing.program().profile().ref_types) {
    const program::FlowTypeInfo info = program::flow_type_info(e.name);
    types_->by_value[e.id] = {info.call, info.jump, info.computed, program::is_flow_ref_type(e.name), program::is_write_ref_type(e.name)};
  }
}

ListingReader::~ListingReader() = default;

Ref ListingReader::ref(const Address& from, const Address& to, int op, int type, bool primary) const {
  Ref r{from, to, op, type, primary};
  if (const auto it = types_->by_value.find(type); it != types_->by_value.end()) {
    r.call = it->second.call;
    r.jump = it->second.jump;
    r.computed = it->second.computed;
    r.flow = it->second.flow;
    r.write = it->second.write;
  }
  return r;
}

std::vector<const Function*> ListingReader::functions() const {
  std::vector<const Function*> out;
  for (const Function& f : listing_.functions().all()) out.push_back(&f);
  return out;
}

const Function* ListingReader::function(std::int64_t id) const { return listing_.functions().find(id); }

const Function* ListingReader::function_at(Address a) const { return a.valid() ? listing_.function_at(a) : nullptr; }

const Function* ListingReader::function_containing(Address a) const { return a.valid() ? listing_.function_containing(a) : nullptr; }

std::vector<const Function*> ListingReader::thunks_of(const Function& f) const {
  std::vector<const Function*> out;
  const std::vector<std::int64_t>* ids = listing_.symbols().thunks_to(f.id);
  if (ids == nullptr) return out;
  std::vector<std::int64_t> sorted = *ids;  // the Thunk Functions index's order, by id
  std::ranges::sort(sorted);
  for (const std::int64_t id : sorted) {
    if (const Function* t = listing_.functions().find(id)) out.push_back(t);
  }
  return out;
}

std::string ListingReader::name(const Function& f, bool full) const {
  if (f.symbol == nullptr) return program::ghidra_address_string(f.entry);
  return full ? listing_.symbols().path(*f.symbol) : listing_.symbols().name(*f.symbol);
}

std::string ListingReader::library(const Function& f) const {
  if (!f.external || f.symbol == nullptr) return {};
  const program::SymbolTable& symbols = listing_.symbols();
  std::int64_t parent = f.symbol->parent;
  for (int depth = 0; parent != 0 && depth < 64; ++depth) {
    const program::Symbol* s = symbols.find(parent);
    if (s == nullptr) break;
    if (s->type == symbols.library_type) return symbols.name(*s);
    parent = s->parent;
  }
  return "<EXTERNAL>";
}

std::vector<Address> ListingReader::exports() const { return listing_.entry_points(); }

void ListingReader::references_from(Address first, Address last, const std::function<bool(const Ref&)>& visit) const {
  const auto& from = listing_.references().from();
  for (auto it = from.lower_bound(first); it != from.end() && it->first.space == first.space && it->first <= last; ++it) {
    for (const program::Reference& r : it->second) {
      if (!visit(ref(r.from, r.to, r.op, r.type, r.primary))) return;
    }
  }
}

std::vector<Ref> ListingReader::references_to(Address a) const {
  std::vector<Ref> out;
  const program::ReferenceTable& table = listing_.references();
  const auto to = table.to().find(a);
  if (to == table.to().end()) return out;
  for (const program::ReferenceTable::Source& source : to->second) {
    if (!source.from.valid()) continue;  // an entry point's
    bool primary = false;
    if (const auto from = table.from().find(source.from); from != table.from().end()) {
      for (const program::Reference& full : from->second) {
        if (full.to == a && full.op == source.op) {
          primary = full.primary;
          break;
        }
      }
    }
    out.push_back(ref(source.from, a, source.op, source.type, primary));
  }
  return out;
}

std::optional<Ref> ListingReader::primary_reference(Address a, int op) const {
  const auto& from = listing_.references().from();
  const auto it = from.find(a);
  if (it == from.end()) return std::nullopt;
  for (const program::Reference& r : it->second) {
    if (r.op == op && r.primary) return ref(r.from, r.to, r.op, r.type, r.primary);
  }
  return std::nullopt;
}

bool ListingReader::is_call_instruction(Address a) const {
  const std::optional<std::string> flow = listing_.flow_type_at(a);
  return flow && program::flow_type_info(*flow).call;
}

bool ListingReader::in_instruction(Address a) const { return listing_.instruction_over(a).has_value(); }

std::optional<Reader::Data> ListingReader::data_at(Address a) const {
  const program::DefinedData* d = listing_.defined_data_containing(a);
  if (d == nullptr || d->address != a) return std::nullopt;
  return Data{d->address, program::is_pointer(listing_.types(), d->type)};
}

std::optional<Reader::Data> ListingReader::data_containing(Address a) const {
  const program::DefinedData* d = listing_.defined_data_containing(a);
  if (d == nullptr) return std::nullopt;
  return Data{d->address, program::is_pointer(listing_.types(), d->type)};
}

bool ListingReader::has_string(Address start) const {
  const program::DefinedData* d = listing_.defined_data_containing(start);
  if (d == nullptr || d->address != start) return false;
  return program::string_data(listing_.program(), listing_.types(), listing_.data_settings(), *d).has_string_value;
}

std::optional<Reader::Symbol> ListingReader::primary_symbol(Address a) const {
  if (const program::Symbol* s = listing_.primary_symbol(a)) return Symbol{listing_.symbols().name(*s), s->type == listing_.symbols().function_type};
  if (listing_.has_dynamic_symbol(a)) return Symbol{listing_.dynamic_name(a), false};
  return std::nullopt;
}

// --- Thunks ---------------------------------------------------------------------------------------

const Function* thunked(const Reader& r, const Function& f, bool recursive) {
  if (!f.thunked) return nullptr;
  const Function* next = r.function(*f.thunked);
  if (next == nullptr || !recursive) return next;
  // Ghidra won't make a cycle of thunks; a bound keeps a damaged program from looping.
  for (int steps = 0; next->thunked && steps < 256; ++steps) {
    const Function* further = r.function(*next->thunked);
    if (further == nullptr) break;
    next = further;
  }
  return next;
}

const Function& resolved(const Reader& r, const Function& f) {
  const Function* end = thunked(r, f, true);
  return end != nullptr ? *end : f;
}

namespace {

/// A function's body's ranges, in address order.
std::vector<std::pair<Address, Address>> ranges_of(const Function& f) {
  std::vector<std::pair<Address, Address>> body = f.body;
  std::ranges::sort(body);
  return body;
}

/// Every thunk that goes on to `f`, however many steps away, each once.
std::vector<const Function*> all_thunks(const Reader& r, const Function& f) {
  std::vector<const Function*> out;
  std::set<std::int64_t> seen{f.id};
  std::vector<const Function*> pending{&f};
  while (!pending.empty()) {
    const Function* next = pending.back();
    pending.pop_back();
    for (const Function* t : r.thunks_of(*next)) {
      if (!seen.insert(t->id).second) continue;
      out.push_back(t);
      pending.push_back(t);
    }
  }
  return out;
}

/// The function a pointer at `a` points to: its primary reference's, as FunctionManager
/// .getReferencedFunction reads one.
const Function* pointed_function(const Reader& r, Address a) {
  if (!r.data_containing(a)) return nullptr;
  const std::optional<Ref> p = r.primary_reference(a, 0);
  return p ? r.function_at(p->to) : nullptr;
}

bool wanted(const Filter& filter, Kind kind) {
  switch (kind) {
    case Kind::Direct:
      return filter.calls;
    case Kind::Computed:
    case Kind::Pointer:
      return filter.computed;
    case Kind::Jump:
      return filter.tail_jumps;
    case Kind::AddressTaken:
      return filter.address_taken;
    case Kind::Thunk:
    case Kind::Data:
      return true;
  }
  return true;
}

/// Calls gathered by the function at their other end, in the order first met.
class Gather {
 public:
  void add(const Function* caller, const Function* callee, const Site& site, bool by_caller) {
    const Function* key = by_caller ? caller : callee;
    auto [it, fresh] = at_.try_emplace(key, calls_.size());
    if (fresh) calls_.push_back(Call{caller, callee, {}});
    calls_[it->second].sites.push_back(site);
  }
  /// The calls, each one's sites in address order; by first site if `by_site`.
  std::vector<Call> take(bool by_site) {
    for (Call& c : calls_) std::ranges::stable_sort(c.sites, {}, &Site::from);
    if (by_site) std::ranges::stable_sort(calls_, [](const Call& a, const Call& b) { return a.sites.front().from < b.sites.front().from; });
    return std::move(calls_);
  }

 private:
  std::vector<Call> calls_;
  std::map<const Function*, std::size_t> at_;
};

}  // namespace

std::size_t Call::count() const {
  std::size_t n = 0;
  for (std::size_t i = 0; i < sites.size(); ++i) {
    if (i == 0 || !(sites[i].from == sites[i - 1].from)) ++n;
  }
  return n;
}

bool Call::only(Kind kind) const {
  return !sites.empty() && std::ranges::all_of(sites, [&](const Site& s) { return s.kind == kind; });
}

bool Call::has(Kind kind) const {
  return std::ranges::any_of(sites, [&](const Site& s) { return s.kind == kind; });
}

// --- Calls ----------------------------------------------------------------------------------------

std::vector<Call> callees(const Reader& r, const Function& f, const Filter& filter) {
  const Function& g = f;
  // Not folding, a thunk's one call is the function it thunks, its reference on that call.
  // Folding, that reference is the thunk's link and no call.
  const Function* link = filter.fold_thunks ? nullptr : thunked(r, g, false);
  const Function* end_of = filter.fold_thunks ? thunked(r, g, true) : nullptr;
  Gather out;
  bool linked = false;
  const auto add = [&](const Function* callee, Site site) {
    if (callee == nullptr || !wanted(filter, site.kind)) return;
    if (filter.fold_thunks) {
      const Function& end = resolved(r, *callee);
      if (&end != callee) {
        site.via = callee;
        callee = &end;
      }
      if (callee == end_of) return;
    }
    if (callee->external && (!filter.externals || site.kind == Kind::AddressTaken)) return;
    out.add(&g, callee, site, false);
  };
  for (const auto& [first, last] : ranges_of(g)) {
    r.references_from(first, last, [&](const Ref& ref) {
      Site site{ref.from, ref.to, ref.op, ref.type};
      if (link != nullptr && ref.flow && ref.to == link->entry) {
        site.kind = Kind::Thunk;
        linked = true;
        add(link, site);
        return true;
      }
      if (ref.call) {
        if (const Function* callee = r.function_at(ref.to)) {
          site.kind = ref.computed ? Kind::Computed : Kind::Direct;
          add(callee, site);
        } else if (const Function* pointed = pointed_function(r, ref.to)) {
          site.kind = Kind::Pointer;
          add(pointed, site);
        }
        return true;
      }
      if (ref.write) return true;
      if (ref.jump) {
        const Function* callee = r.function_at(ref.to);
        if (callee != nullptr && callee != &g) {
          site.kind = Kind::Jump;
          add(callee, site);
        }
        return true;
      }
      if (ref.flow) return true;
      // A data reference: from a call, what it calls through; else an address taken.
      if (r.is_call_instruction(ref.from)) {
        if (const Function* callee = r.function_at(ref.to)) {
          site.kind = Kind::Direct;
          add(callee, site);
        } else if (const Function* pointed = pointed_function(r, ref.to)) {
          site.kind = Kind::Pointer;
          add(pointed, site);
        }
        return true;
      }
      if (const Function* taken = r.function_at(ref.to); taken != nullptr && !taken->external) {
        site.kind = Kind::AddressTaken;
        add(taken, site);
      }
      return true;
    });
  }
  if (link != nullptr && !linked) add(link, Site{g.entry, link->entry, 0, -1, Kind::Thunk});
  return out.take(false);
}

std::vector<Call> callers(const Reader& r, const Function& f, const Filter& filter) {
  const Function& g = f;
  if (g.external && !filter.externals) return {};
  std::vector<const Function*> thunks = filter.fold_thunks ? all_thunks(r, g) : r.thunks_of(g);
  std::set<std::int64_t> folded;  // the thunks whose entries are g's, folding
  if (filter.fold_thunks) {
    for (const Function* t : thunks) folded.insert(t->id);
  }
  std::vector<std::pair<Address, const Function*>> entries{{g.entry, nullptr}};
  if (filter.fold_thunks) {
    for (const Function* t : thunks) entries.emplace_back(t->entry, t);
  }
  Gather out;
  std::set<std::int64_t> linked;
  const auto add = [&](const Function* caller, const Site& site) {
    if (wanted(filter, site.kind)) out.add(caller, &g, site, true);
  };
  for (const auto& [entry, via] : entries) {
    for (const Ref& ref : r.references_to(entry)) {
      const Function* caller = r.function_containing(ref.from);
      if (caller != nullptr && folded.contains(caller->id)) continue;  // a thunk's jump on
      Site site{ref.from, ref.to, ref.op, ref.type, Kind::Direct, via};
      if (!filter.fold_thunks && caller != nullptr && ref.flow && thunked(r, *caller, false) == &g) {
        site.kind = Kind::Thunk;
        linked.insert(caller->id);
        add(caller, site);
        continue;
      }
      if (ref.call) {
        site.kind = ref.computed ? Kind::Computed : Kind::Direct;
        add(caller, site);
        continue;
      }
      if (ref.write) continue;
      if (ref.jump) {
        if (caller != &g) {
          site.kind = Kind::Jump;
          add(caller, site);
        }
        continue;
      }
      if (ref.flow) continue;
      if (r.is_call_instruction(ref.from)) {
        add(caller, site);
        continue;
      }
      // A pointer to it: the calls through the pointer, and its address taken.
      if (ref.op == 0 && ref.primary && r.data_containing(ref.from)) {
        for (const Ref& through : r.references_to(ref.from)) {
          if (through.write || (!through.call && (through.flow || !r.is_call_instruction(through.from)))) continue;
          const Function* by = r.function_containing(through.from);
          if (by != nullptr && folded.contains(by->id)) continue;
          add(by, Site{through.from, through.to, through.op, through.type, Kind::Pointer, via});
        }
      }
      if (!g.external) {
        site.kind = Kind::AddressTaken;
        add(caller, site);
      }
    }
  }
  if (!filter.fold_thunks) {
    for (const Function* t : thunks) {
      if (!linked.contains(t->id)) add(t, Site{t->entry, g.entry, 0, -1, Kind::Thunk});
    }
  }
  return out.take(true);
}

// --- Function Call Trees ------------------------------------------------------------------------

namespace {

/// CallNode.addNode over a LazyMap of nodes by remote function. Ghidra's HashMap gives the dead
/// ends' list (the null key's) first; the functions' come in the order they're met here.
class TreeBuilder {
 public:
  explicit TreeBuilder(const TreeOptions& options) : options_(options) {}

  void add(TreeNode node) {
    if (!node.call && options_.filter_non_calls) return;  // ignoreNonCallReference
    std::vector<TreeNode>& nodes = list(node.function);
    if (nodes.empty()) {
      node.sites = {node.source};
      nodes.push_back(std::move(node));
      return;
    }
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
      if (equal(*it, node)) return;  // never two equal nodes
      // resovleConflictingReferenceTypes: a call and a non-call from one address, the call kept.
      if (it->source == node.source && it->call != node.call) {
        if (!it->call) {
          node.sites = std::move(it->sites);
          nodes.erase(it);
          nodes.push_back(std::move(node));
        }
        return;
      }
    }
    if (!options_.filter_duplicates) {
      node.sites = {node.source};
      nodes.push_back(std::move(node));
      return;
    }
    nodes.front().sites.push_back(node.source);  // Unify Functions drops it; its site is kept
  }

  /// Every list in the map's order, then CallNodeComparator's stable sort.
  std::vector<TreeNode> take() {
    std::vector<TreeNode> out = std::move(dead_ends_);
    for (std::vector<TreeNode>& nodes : lists_) std::ranges::move(nodes, std::back_inserter(out));
    std::ranges::stable_sort(out, [](const TreeNode& a, const TreeNode& b) {
      if (a.source != b.source) return a.source < b.source;
      return !a.call && b.call;
    });
    for (TreeNode& n : out) {
      std::ranges::sort(n.sites);
      n.sites.erase(std::unique(n.sites.begin(), n.sites.end()), n.sites.end());
    }
    return out;
  }

 private:
  /// CallNode.equals: the class, the name (GTreeNode's), the source, call or not, the function.
  static bool equal(const TreeNode& a, const TreeNode& b) {
    return a.kind == b.kind && a.name == b.name && a.source == b.source && a.call == b.call && a.function == b.function;
  }

  std::vector<TreeNode>& list(const Function* f) {
    if (f == nullptr) return dead_ends_;
    auto [it, fresh] = at_.try_emplace(f, lists_.size());
    if (fresh) lists_.emplace_back();
    return lists_[it->second];
  }

  const TreeOptions& options_;
  std::vector<TreeNode> dead_ends_;
  std::vector<std::vector<TreeNode>> lists_;
  std::map<const Function*, std::size_t> at_;
};

TreeNode node_for(const Reader& r, NodeKind kind, const Function& f, Address source, bool call, const TreeOptions& options) {
  TreeNode n;
  n.kind = kind;
  n.function = &f;
  n.source = source;
  n.target = f.entry;
  n.call = call;
  n.name = r.name(f, kind != NodeKind::External && options.show_namespace);
  return n;
}

/// OutgoingCallNode.isReferencingFunction.
bool referencing_function(const Reader& r, const Ref& ref, std::optional<std::string>& fails) {
  if (ref.call) return true;
  if (ref.write) return false;
  if (!r.is_call_instruction(ref.from)) return false;
  if (r.function_at(ref.to) != nullptr) return true;
  if (!r.data_at(ref.to)) return false;
  const std::optional<Ref> primary = r.primary_reference(ref.to, 0);
  if (!primary || !primary->external()) return false;
  const std::optional<Reader::Symbol> symbol = r.primary_symbol(primary->to);
  if (!symbol) {
    if (!fails) fails = "NullPointerException: no symbol at " + primary->to.str() + " (isReferencingFunction)";
    return false;
  }
  return symbol->function;
}

/// OutgoingCallNode.getExternalFunctionTempHackWorkaround.
const Function* external_through_pointer(const Reader& r, const Ref& ref, std::optional<std::string>& fails) {
  const std::optional<Reader::Data> data = r.data_at(ref.to);
  if (!data || !data->pointer) return nullptr;
  const std::optional<Ref> primary = r.primary_reference(ref.to, 0);
  if (!primary) {
    // Ghidra reads the pointer's reference without asking whether there is one.
    if (!fails) fails = "NullPointerException: no reference from the pointer at " + ref.to.str() + " (getExternalFunctionTempHackWorkaround)";
    return nullptr;
  }
  return primary->external() ? r.function_at(primary->to) : nullptr;
}

/// OutgoingCallNode.createNode.
void outgoing_node(const Reader& r, TreeBuilder& b, TreeChildren& out, const Ref& ref, const Function* called, const TreeOptions& options) {
  if (called != nullptr) {
    b.add(node_for(r, called->external ? NodeKind::External : NodeKind::Outgoing, *called, ref.from, ref.call, options));
    return;
  }
  if (!referencing_function(r, ref, out.ghidra_fails)) return;
  if (const Function* external = external_through_pointer(r, ref, out.ghidra_fails)) {
    b.add(node_for(r, NodeKind::External, *external, ref.from, ref.call, options));
    return;
  }
  // A call, but to no function: DeadEndNode, named by the symbol there.
  TreeNode n;
  n.kind = NodeKind::DeadEnd;
  n.source = ref.from;
  n.target = ref.to;
  n.call = ref.call;
  const std::optional<Reader::Symbol> symbol = r.primary_symbol(ref.to);
  n.name = symbol ? symbol->name : program::ghidra_address_string(ref.to);
  b.add(std::move(n));
}

/// getFunctionThunkAddresses: the thunks' entries, by id, each followed by its own when
/// `recursive`.
void thunk_addresses(const Reader& r, const Function& f, bool recursive, std::vector<Address>& out, int depth = 0) {
  for (const Function* t : r.thunks_of(f)) {
    out.push_back(t->entry);
    if (recursive && depth < 256) thunk_addresses(r, *t, true, out, depth + 1);
  }
}

}  // namespace

TreeChildren outgoing_children(const Reader& r, const Function& f, const TreeOptions& options) {
  TreeBuilder b(options);
  TreeChildren out;
  if (const Function* target = thunked(r, f, options.filter_thunks)) {
    // A synthetic ThunkReference from the thunk's entry: RefType.THUNK, which isn't a call.
    Ref link{f.entry, target->entry};
    outgoing_node(r, b, out, link, target, options);
  } else {
    for (const auto& [first, last] : ranges_of(f)) {
      r.references_from(first, last, [&](const Ref& ref) {
        const Function* called = r.function_at(ref.to);
        if (called != nullptr && options.filter_thunks) {
          if (const Function* end = thunked(r, *called, true)) called = end;
        }
        outgoing_node(r, b, out, ref, called, options);
        return true;
      });
    }
  }
  out.nodes = b.take();
  return out;
}

TreeChildren incoming_children(const Reader& r, const Function& f, const TreeOptions& options) {
  TreeBuilder b(options);
  TreeChildren out;
  const Address address = f.entry;
  std::set<Address> thunk_set;
  const auto collect = [&](Address a) {
    for (const Ref& ref : r.references_to(a)) {
      const Function* caller = r.function_containing(ref.from);
      if (caller == nullptr || thunk_set.contains(caller->entry)) continue;  // a thunk relationship's
      b.add(node_for(r, NodeKind::Incoming, *caller, ref.from, ref.call, options));
    }
  };
  if (const Function* current = r.function_at(address)) {
    if (options.filter_thunks) {
      if (const Function* end = thunked(r, *current, true)) current = end;
    }
    std::vector<Address> thunks;
    thunk_addresses(r, *current, options.filter_thunks, thunks);
    thunk_set.insert(thunks.begin(), thunks.end());
    for (const Address t : thunks) {
      if (t == address) continue;
      if (!options.filter_thunks) {
        if (const Function* thunk = r.function_at(t)) b.add(node_for(r, NodeKind::Incoming, *thunk, t, true, options));
      } else {
        collect(t);
      }
    }
  }
  collect(address);
  out.nodes = b.take();
  return out;
}

std::string incoming_root_name(const Reader& r, const Function& f) { return "Incoming References - " + r.name(f, false); }

std::string outgoing_root_name(const Reader& r, const Function& f, const TreeOptions& options) {
  return "Outgoing References - " + r.name(f, options.show_namespace);
}

bool in_path(const std::vector<const Function*>& path, const Function* f) { return std::ranges::find(path, f) != path.end(); }

namespace {

/// CallTreePlugin.getReferencedFunction: the first reference from `a` to a function's entry.
const Function* referenced(const Reader& r, Address a) {
  const Function* found = nullptr;
  r.references_from(a, a, [&](const Ref& ref) {
    found = r.function_at(ref.to);
    return found == nullptr;
  });
  return found;
}

}  // namespace

const Function* tree_function(const Reader& r, Address a) {
  if (const Function* f = r.function_containing(a)) return f;
  return referenced(r, a);
}

const Function* popup_tree_function(const Reader& r, Address a) {
  if (const Function* f = referenced(r, a)) return f;
  return r.function_containing(a);
}

// --- Function Call Graph ------------------------------------------------------------------------

namespace {

std::vector<const Function*> by_entry(std::set<const Function*> functions) {
  std::vector<const Function*> out(functions.begin(), functions.end());
  std::ranges::sort(out, [](const Function* a, const Function* b) { return a->entry < b->entry; });
  return out;
}

}  // namespace

std::vector<const Function*> calling_functions(const Reader& r, const Function& f) {
  std::set<const Function*> out;
  for (const Ref& ref : r.references_to(f.entry)) {
    if (!ref.call) continue;
    if (const Function* caller = r.function_containing(ref.from)) out.insert(caller);
  }
  return by_entry(std::move(out));
}

std::vector<const Function*> called_functions(const Reader& r, const Function& f) {
  std::set<const Function*> out;
  for (const auto& [first, last] : ranges_of(f)) {
    r.references_from(first, last, [&](const Ref& ref) {
      if (ref.call) {
        if (const Function* callee = r.function_at(ref.to)) out.insert(callee);
      }
      return true;
    });
  }
  return by_entry(std::move(out));
}

BowTie bow_tie(const Reader& r, const Function& source, int caller_levels, int callee_levels) {
  BowTie tie;
  std::set<const Function*> placed{&source};
  std::vector<const Function*> in{&source}, out{&source};
  const auto check = [&](const Function& f) {
    if (calling_functions(r, f).size() > kGhidraLimit) tie.too_many_callers.push_back(&f);
    if (called_functions(r, f).size() > kGhidraLimit) tie.too_many_callees.push_back(&f);
  };
  check(source);
  const auto level = [&](const std::vector<const Function*>& from, bool callers) {
    std::set<const Function*> next;
    for (const Function* f : from) {
      for (const Function* g : callers ? calling_functions(r, *f) : called_functions(r, *f)) {
        if (!placed.contains(g)) next.insert(g);
      }
    }
    placed.insert(next.begin(), next.end());
    std::vector<const Function*> sorted = by_entry(std::move(next));
    for (const Function* g : sorted) check(*g);
    return sorted;
  };
  for (int k = 1; k <= std::max(caller_levels, callee_levels); ++k) {
    if (k <= caller_levels) {
      in = level(in, true);
      tie.callers.push_back(in);
    }
    if (k <= callee_levels) {
      out = level(out, false);
      tie.callees.push_back(out);
    }
  }
  return tie;
}

// --- Globals and strings ------------------------------------------------------------------------

std::vector<DataUse> data_uses(const Reader& r, const Function& f, bool strings, bool globals) {
  std::vector<DataUse> out;
  std::map<Address, std::size_t> at;
  const std::vector<std::pair<Address, Address>> body = ranges_of(f);
  const auto own = [&](Address a) {
    return std::ranges::any_of(body, [&](const auto& range) { return a.space == range.first.space && range.first <= a && a <= range.second; });
  };
  for (const auto& [first, last] : body) {
    r.references_from(first, last, [&](const Ref& ref) {
      // Calls, jumps and calls through pointers aren't uses; nor is code, or the function's own.
      if (ref.flow || !ref.to.valid() || !ref.to.space->is_memory() || r.is_call_instruction(ref.from)) return true;
      if (r.in_instruction(ref.to) || own(ref.to)) return true;
      Address where = ref.to;
      bool string = false;
      if (const std::optional<Reader::Data> d = r.data_containing(ref.to)) {
        where = d->start;
        string = r.has_string(d->start);
      }
      if (string ? !strings : !globals) return true;
      auto [it, fresh] = at.try_emplace(where, out.size());
      if (fresh) out.push_back(DataUse{where, string, {}});
      out[it->second].sites.push_back(ref.from);
      return true;
    });
  }
  for (DataUse& u : out) {
    std::ranges::sort(u.sites);
    u.sites.erase(std::unique(u.sites.begin(), u.sites.end()), u.sites.end());
  }
  return out;
}

// --- The call graph explorer --------------------------------------------------------------------

graph::Vertex CallGraph::vertex_of(Address entry) const {
  for (std::size_t v = 0; v < vertices.size(); ++v) {
    if (vertices[v].function != nullptr && vertices[v].function->entry == entry) return static_cast<graph::Vertex>(v);
  }
  return graph::kNoVertex;
}

namespace {

/// The explorer's reads, each once.
class Calls {
 public:
  Calls(const Reader& r, const Filter& filter) : r_(r), filter_(filter) {}

  /// Its calls with a caller, as callers() orders them.
  const std::vector<Call>& callers_of(const Function& f) {
    auto [it, fresh] = callers_.try_emplace(&f);
    if (fresh) {
      for (Call& c : callers(r_, f, filter_)) {
        if (c.caller != nullptr) it->second.push_back(std::move(c));
      }
    }
    return it->second;
  }
  const std::vector<Call>& callees_of(const Function& f) {
    auto [it, fresh] = callees_.try_emplace(&f);
    if (fresh && !f.external) it->second = callees(r_, f, filter_);
    return it->second;
  }

 private:
  const Reader& r_;
  const Filter& filter_;
  std::map<const Function*, std::vector<Call>> callers_, callees_;
};

}  // namespace

std::optional<CallGraph> build_call_graph(const Reader& r, const GraphRequest& request) {
  const Function* at = r.function_at(request.center);
  if (at == nullptr) return std::nullopt;
  const ExplorerOptions& o = request.options;
  const Function& center = o.filter.fold_thunks ? resolved(r, *at) : *at;
  Calls reads(r, o.filter);
  CallGraph g;
  std::map<const Function*, graph::Vertex> by_function;
  std::map<std::string, graph::Vertex> by_library;
  std::map<Address, graph::Vertex> by_data;

  const auto add_vertex = [&](CallGraph::Vertex v) {
    g.vertices.push_back(std::move(v));
    return g.graph.add_vertex();
  };
  const auto hidden = [&](const Function& f) {
    if (&f == &center) return false;
    if (o.hide && o.hide(f)) return true;
    return o.hide_degree > 0 && reads.callers_of(f).size() > o.hide_degree;
  };
  const auto grouped = [&](const Function& f) { return o.group_externals && f.external; };
  const auto open = [&](const Function& f, int level, Direction d) {
    if (level < 0 && d == Direction::Callees) return false;  // a bow tie's sides open outwards only
    if (level > 0 && d == Direction::Callers) return false;
    if (const auto it = request.opened.find(f.entry); it != request.opened.end()) {
      const std::optional<bool>& said = d == Direction::Callers ? it->second.callers : it->second.callees;
      if (said) return *said;
    }
    const int depth = d == Direction::Callers ? o.caller_depth : o.callee_depth;
    return std::abs(level) < depth;
  };
  const auto more = [&](const Function& f, Direction d) -> std::size_t {
    const auto it = request.opened.find(f.entry);
    if (it == request.opened.end()) return 0;
    return d == Direction::Callers ? it->second.more_callers : it->second.more_callees;
  };

  CallGraph::Vertex first;
  first.function = &center;
  first.library = r.library(center);
  g.center = add_vertex(std::move(first));
  by_function[&center] = g.center;

  // A level of callers, then a level of callees, outwards.
  std::vector<graph::Vertex> in{g.center}, out{g.center};
  for (int k = 1; !in.empty() || !out.empty(); ++k) {
    for (const Direction d : {Direction::Callers, Direction::Callees}) {
      const bool callers = d == Direction::Callers;
      std::vector<graph::Vertex> next;
      for (const graph::Vertex v : callers ? in : out) {
        const Function& f = *g.vertices[v].function;
        if (!open(f, g.vertices[v].level, d)) continue;
        (callers ? g.vertices[v].callers_open : g.vertices[v].callees_open) = true;
        const std::size_t limit = o.per_vertex + more(f, d);
        std::size_t shown = 0, cut = 0;
        std::set<std::string> libraries;  // met here already
        for (const Call& c : callers ? reads.callers_of(f) : reads.callees_of(f)) {
          const Function& other = callers ? *c.caller : *c.callee;
          if (hidden(other)) continue;
          if (!callers && grouped(other)) {
            const std::string library = r.library(other);
            if (!libraries.insert(library).second) continue;
            if (by_library.contains(library)) continue;
            if (shown >= limit) {
              ++cut;
              continue;
            }
            ++shown;
            CallGraph::Vertex lib;
            lib.kind = CallGraph::Vertex::Kind::Library;
            lib.library = library;
            lib.level = k;
            by_library[library] = add_vertex(std::move(lib));
            continue;
          }
          if (by_function.contains(&other)) continue;  // drawn already: an edge only
          if (shown >= limit) {
            ++cut;
            continue;
          }
          ++shown;
          CallGraph::Vertex nv;
          nv.function = &other;
          nv.library = r.library(other);
          nv.level = callers ? -k : k;
          const graph::Vertex w = add_vertex(std::move(nv));
          by_function[&other] = w;
          next.push_back(w);
        }
        (callers ? g.vertices[v].more_callers : g.vertices[v].more_callees) = cut;
      }
      (callers ? in : out) = std::move(next);
    }
  }

  // Every call between drawn functions; to a library, every call to its functions as one edge.
  const auto direct = [](int a, int b) { return a == 0 || b == 0 || (static_cast<long>(a) * b > 0 && std::abs(a - b) == 1); };
  const std::size_t functions = g.vertices.size();
  for (std::size_t v = 0; v < functions; ++v) {
    if (g.vertices[v].kind != CallGraph::Vertex::Kind::Function) continue;
    const Function& f = *g.vertices[v].function;
    std::map<graph::Vertex, std::size_t> to_library;  // the edge to each library vertex
    for (const Call& c : reads.callees_of(f)) {
      Call call = c;
      graph::Vertex w = graph::kNoVertex;
      if (grouped(*c.callee)) {
        const auto lib = by_library.find(r.library(*c.callee));
        if (lib == by_library.end()) continue;
        w = lib->second;
        if (const auto e = to_library.find(w); e != to_library.end()) {
          std::vector<Site>& sites = g.edges[e->second].call.sites;
          std::ranges::copy(c.sites, std::back_inserter(sites));
          std::ranges::stable_sort(sites, {}, &Site::from);
          continue;
        }
        call.callee = nullptr;
        to_library[w] = g.edges.size();
      } else {
        const auto it = by_function.find(c.callee);
        if (it == by_function.end()) continue;
        w = it->second;
      }
      g.graph.add_edge(static_cast<graph::Vertex>(v), w);
      g.edges.push_back({std::move(call), direct(g.vertices[v].level, g.vertices[w].level)});
    }
  }

  // The globals and strings of each function whose callees are open.
  if (o.data) {
    for (std::size_t v = 0; v < functions; ++v) {
      CallGraph::Vertex& fv = g.vertices[v];
      if (fv.kind != CallGraph::Vertex::Kind::Function || !fv.callees_open) continue;
      const Function& f = *fv.function;
      std::size_t shown = 0;
      for (const DataUse& use : data_uses(r, f, true, !o.strings_only)) {
        graph::Vertex w = graph::kNoVertex;
        if (const auto it = by_data.find(use.address); it != by_data.end()) {
          w = it->second;
        } else if (shown < o.per_vertex) {
          CallGraph::Vertex dv;
          dv.kind = CallGraph::Vertex::Kind::Data;
          dv.data = use.address;
          dv.string = use.string;
          dv.level = g.vertices[v].level + 1;
          w = add_vertex(std::move(dv));
          by_data[use.address] = w;
        } else {
          ++g.vertices[v].more_data;
          continue;
        }
        ++shown;
        Call call{&f, nullptr, {}};
        for (const Address s : use.sites) call.sites.push_back(Site{s, use.address, 0, -1, Kind::Data});
        g.graph.add_edge(static_cast<graph::Vertex>(v), w);
        g.edges.push_back({std::move(call), true});
      }
    }
  }

  for (std::size_t v = 0; v < functions; ++v) {
    CallGraph::Vertex& fv = g.vertices[v];
    if (fv.kind != CallGraph::Vertex::Kind::Function) continue;
    fv.callers = reads.callers_of(*fv.function).size();
    fv.callees = reads.callees_of(*fv.function).size();
  }

  // Recursion: the components with a cycle.
  const graph::Components components = graph::strongly_connected(g.graph);
  std::vector<std::vector<graph::Vertex>> members(static_cast<std::size_t>(components.count));
  for (graph::Vertex v = 0; v < g.graph.size(); ++v) members[static_cast<std::size_t>(components.of[v])].push_back(v);
  std::vector<bool> self(g.graph.size(), false);
  for (const graph::Edge& e : g.graph.edges()) {
    if (e.from == e.to) self[e.from] = true;
  }
  std::vector<std::vector<graph::Vertex>> cycles;
  for (std::vector<graph::Vertex>& m : members) {
    if (m.size() > 1 || (m.size() == 1 && self[m.front()])) cycles.push_back(std::move(m));
  }
  std::ranges::sort(cycles, {}, [](const std::vector<graph::Vertex>& m) { return m.front(); });
  for (std::size_t i = 0; i < cycles.size(); ++i) {
    for (const graph::Vertex v : cycles[i]) g.vertices[v].recursion = static_cast<int>(i);
  }
  g.recursion = std::move(cycles);
  return g;
}

// --- The whole program --------------------------------------------------------------------------

CallIndex CallIndex::build(const Reader& r, const Filter& filter, const std::atomic<bool>* cancel) {
  CallIndex index;
  index.filter_ = filter;
  index.functions_ = r.functions();
  index.graph_ = graph::Digraph(index.functions_.size());
  index.exported_.assign(index.functions_.size(), false);
  for (std::size_t v = 0; v < index.functions_.size(); ++v) index.by_id_[index.functions_[v]->id] = static_cast<graph::Vertex>(v);
  for (const Address a : r.exports()) {
    if (const Function* f = r.function_at(a)) {
      if (const auto it = index.by_id_.find(f->id); it != index.by_id_.end()) index.exported_[it->second] = true;
    }
  }
  for (std::size_t v = 0; v < index.functions_.size(); ++v) {
    if (cancel != nullptr && cancel->load(std::memory_order_relaxed)) break;
    const Function& f = *index.functions_[v];
    if (f.external || (filter.fold_thunks && thunked(r, f, false) != nullptr)) continue;
    for (const Call& c : callees(r, f, filter)) {
      const auto it = index.by_id_.find(c.callee->id);
      if (it == index.by_id_.end()) continue;
      index.graph_.add_edge(static_cast<graph::Vertex>(v), it->second);
      index.counts_.push_back(c.count());
    }
  }
  return index;
}

graph::Vertex CallIndex::vertex_of(const Function& f) const {
  const auto it = by_id_.find(f.id);
  return it != by_id_.end() ? it->second : graph::kNoVertex;
}

namespace {

constexpr int kFar = std::numeric_limits<int>::max() / 4;

/// Each vertex's distance in calls to `to`, never passing an excluded one.
std::vector<int> distances_to(const graph::Digraph& g, graph::Vertex to, const std::vector<bool>& excluded) {
  std::vector<int> d(g.size(), kFar);
  std::deque<graph::Vertex> queue{to};
  d[to] = 0;
  while (!queue.empty()) {
    const graph::Vertex v = queue.front();
    queue.pop_front();
    for (const graph::EdgeId e : g.in(v)) {
      const graph::Vertex u = g.edge(e).from;
      if (excluded[u] || d[u] != kFar) continue;
      d[u] = d[v] + 1;
      queue.push_back(u);
    }
  }
  return d;
}

}  // namespace

PathResult find_paths(const CallIndex& index, const PathQuery& query, const std::atomic<bool>* cancel) {
  PathResult result;
  if (query.from == nullptr || query.to == nullptr) return result;
  const graph::Digraph& g = index.graph();
  std::vector<bool> excluded(g.size(), false);
  for (const Function* f : query.excluded) {
    if (const graph::Vertex v = index.vertex_of(*f); v != graph::kNoVertex) excluded[v] = true;
  }
  const graph::Vertex from = index.vertex_of(*query.from);
  // The waypoints, then `to`: the targets of the path's segments.
  std::vector<graph::Vertex> targets;
  for (const Function* f : query.through) targets.push_back(f != nullptr ? index.vertex_of(*f) : graph::kNoVertex);
  targets.push_back(index.vertex_of(*query.to));
  if (from == graph::kNoVertex || excluded[from]) return result;
  for (const graph::Vertex t : targets) {
    if (t == graph::kNoVertex || excluded[t]) return result;
  }
  std::vector<std::vector<int>> dist;
  for (const graph::Vertex t : targets) dist.push_back(distances_to(g, t, excluded));
  // The fewest calls left after reaching target k.
  const std::size_t last = targets.size() - 1;
  std::vector<int> after(targets.size(), 0);
  for (std::size_t k = last; k-- > 0;) after[k] = std::min(kFar, after[k + 1] + dist[k + 1][targets[k]]);
  // A later target met before its turn would be met twice: kept off the path until then.
  const auto later = [&](graph::Vertex w, std::size_t k) {
    if (w == targets[k]) return false;
    for (std::size_t j = k + 1; j < targets.size(); ++j) {
      if (targets[j] == w) return true;
    }
    return false;
  };

  std::size_t start_k = 0;
  while (start_k < last && from == targets[start_k]) ++start_k;
  const int shortest = std::min(kFar, dist[start_k][from] + after[start_k]);
  if (shortest >= kFar || shortest > query.max_depth) return result;

  std::vector<graph::Vertex> path{from};
  std::vector<bool> on(g.size(), false);
  on[from] = true;
  std::size_t steps = 0;
  bool stop = false;
  int length = 0;
  // Depth-first from `v` with `k` the next target to meet, keeping paths of exactly `length` calls.
  std::function<void(graph::Vertex, std::size_t)> walk = [&](graph::Vertex v, std::size_t k) {
    while (k < last && v == targets[k]) ++k;
    const int depth = static_cast<int>(path.size()) - 1;
    if (k == last && v == targets[last]) {
      if (depth == length) {
        std::vector<const Function*> found;
        for (const graph::Vertex p : path) found.push_back(index.function(p));
        result.paths.push_back(std::move(found));
        if (result.paths.size() >= query.max_paths) stop = true;
      }
      return;  // a path ends at `to`
    }
    for (const graph::EdgeId e : g.out(v)) {
      if (stop) return;
      const graph::Vertex w = g.edge(e).to;
      if (on[w] || excluded[w] || later(w, k)) continue;
      if (depth + 1 + dist[k][w] + after[k] > length) continue;
      if (++steps > query.max_steps || (cancel != nullptr && (steps & 0x3ff) == 0 && cancel->load(std::memory_order_relaxed))) {
        stop = true;
        result.cut = true;
        return;
      }
      on[w] = true;
      path.push_back(w);
      walk(w, k);
      path.pop_back();
      on[w] = false;
    }
  };
  for (length = shortest; length <= query.max_depth && !stop; ++length) {
    walk(from, 0);
    if (query.shortest && !result.paths.empty()) break;
  }
  if (result.paths.size() >= query.max_paths) result.cut = true;
  return result;
}

PathResult paths_from_exports(const CallIndex& index, const Function& to, int max_depth, std::size_t max_paths, const std::vector<const Function*>& excluded) {
  PathResult result;
  const graph::Digraph& g = index.graph();
  const graph::Vertex target = index.vertex_of(to);
  if (target == graph::kNoVertex) return result;
  std::vector<bool> skip(g.size(), false);
  for (const Function* f : excluded) {
    if (const graph::Vertex v = index.vertex_of(*f); v != graph::kNoVertex) skip[v] = true;
  }
  if (skip[target]) return result;
  // Back from `to`: each vertex's next step on a shortest way there.
  std::vector<int> d(g.size(), kFar);
  std::vector<graph::Vertex> next(g.size(), graph::kNoVertex);
  std::deque<graph::Vertex> queue{target};
  d[target] = 0;
  while (!queue.empty()) {
    const graph::Vertex v = queue.front();
    queue.pop_front();
    if (d[v] >= max_depth) continue;
    for (const graph::EdgeId e : g.in(v)) {
      const graph::Vertex u = g.edge(e).from;
      if (skip[u] || d[u] != kFar) continue;
      d[u] = d[v] + 1;
      next[u] = v;
      queue.push_back(u);
    }
  }
  std::vector<graph::Vertex> starts;
  for (graph::Vertex v = 0; v < g.size(); ++v) {
    if (index.exported(v) && d[v] != kFar) starts.push_back(v);
  }
  std::ranges::sort(starts, [&](graph::Vertex a, graph::Vertex b) {
    if (d[a] != d[b]) return d[a] < d[b];
    return index.function(a)->entry < index.function(b)->entry;
  });
  for (const graph::Vertex s : starts) {
    if (result.paths.size() >= max_paths) {
      result.cut = true;
      break;
    }
    std::vector<const Function*> path;
    for (graph::Vertex v = s; v != graph::kNoVertex; v = next[v]) path.push_back(index.function(v));
    result.paths.push_back(std::move(path));
  }
  return result;
}

}  // namespace geryon::analysis::calls
