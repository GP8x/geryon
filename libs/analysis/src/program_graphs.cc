#include "geryon/analysis/program_graphs.hh"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <memory>
#include <unordered_map>

#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using graph::EdgeId;
using graph::Vertex;
using program::Address;
using program::AddressSet;

namespace {

constexpr std::string_view kEntryNexus = "Entry Points";  // BlockGraphTask.ENTRY_NEXUS_NAME
constexpr std::string_view kEntryPoint = "Entry Point";   // Address.EXT_FROM_ADDRESS.toString()
constexpr int kMaxSymbols = 10;

std::string text(Address a) { return program::ghidra_address_string(a); }

/// Java's String.hashCode, over keys that are ASCII.
std::int32_t java_hash(std::string_view s) {
  std::uint32_t h = 0;
  for (const char c : s) h = 31 * h + static_cast<unsigned char>(c);
  return static_cast<std::int32_t>(h);
}

/// The graph as Ghidra's AttributedGraph builds it: one vertex per id, one edge per pair of
/// vertices (another between them counts up its "Weight"), the edges numbered from "1" in the
/// order they're made.
class Builder {
 public:
  Builder(std::string name, std::string type) {
    g_.name = std::move(name);
    g_.type = std::move(type);
  }
  [[nodiscard]] std::optional<Vertex> find(const std::string& id) const {
    const auto it = ids_.find(id);
    return it != ids_.end() ? std::optional(it->second) : std::nullopt;
  }
  /// addVertex(id, name), for an id there's no vertex for yet.
  Vertex add(const std::string& id, std::string name) {
    const Vertex v = g_.add_vertex(id);
    g_.vertices[v].set("Name", std::move(name));
    ids_.emplace(id, v);
    return v;
  }
  /// addEdge(from, to): the new edge and true, or the edge there already, its Weight counted up.
  std::pair<EdgeId, bool> edge(Vertex from, Vertex to) {
    const std::uint64_t key = (std::uint64_t{from} << 32) | to;
    if (const auto it = pairs_.find(key); it != pairs_.end()) {
      graph::AttributedGraph::Item& e = g_.edges[it->second];
      const auto weight = e.get("Weight");
      e.set("Weight", std::to_string(weight ? std::stoi(std::string(*weight)) + 1 : 2));
      return {it->second, false};
    }
    const EdgeId e = g_.add_edge(from, to, std::to_string(g_.edges.size() + 1));
    pairs_.emplace(key, e);
    return {e, true};
  }
  graph::AttributedGraph::Item& vertex(Vertex v) { return g_.vertices[v]; }
  graph::AttributedGraph::Item& edge_item(EdgeId e) { return g_.edges[e]; }
  /// The graph, each item's attributes in the order Ghidra's HashMap has them.
  graph::AttributedGraph finish() {
    for (auto& v : g_.vertices) java_hash_order(v.attributes);
    for (auto& e : g_.edges) java_hash_order(e.attributes);
    return std::move(g_);
  }

 private:
  graph::AttributedGraph g_;
  std::unordered_map<std::string, Vertex> ids_;
  std::unordered_map<std::uint64_t, EdgeId> pairs_;
};

/// Calls CodeUnitRecordIterator's code units over `set`, in order, each its start: a defined
/// unit that starts in it, and each undefined byte of it in memory; nothing for addresses inside
/// a unit that starts before them. `each` says whether to go on.
template <class F>
void each_code_unit(const listing::ListingModel& listing, const AddressSet& set, const AddressSet& memory, F each) {
  for (const AddressSet::Range& r : set.intersection(memory).ranges()) {
    Address p = r.first;
    while (true) {
      Address next_end = p;
      if (const auto unit = listing.defined_unit(p)) {
        if (unit->first == p && !each(p)) return;
        next_end = unit->last;
      } else if (!each(p)) {
        return;
      }
      if (next_end >= r.last || next_end.offset == p.space->max_offset()) break;
      p = Address{p.space, next_end.offset + 1};
    }
  }
}

/// CodeUnit.toString of the code unit at `a`: an instruction's mnemonic and default operands,
/// data's mnemonic and default value.
std::string unit_text(listing::ListingModel& listing, Address a) {
  program::InstructionReader& reader = listing.instruction_reader();
  if (const auto* stored = reader.find(a)) {
    if (auto in = reader.view(*stored)) return (*in)->text();
  }
  const auto& data = listing.defined_data();
  if (const auto it = data.find(a); it != data.end()) {
    auto value = program::value_representation(listing.program(), listing.types(), listing.data_settings(), listing.guids(), it->second);
    if (value) return listing.field_text(a, "Mnemonic") + " " + *value;
  }
  return listing.code_unit_text(a);
}

/// ProgramLocation.getAddress for a location at `a` (getCodeUnitAddress): the start of the
/// instruction, or of the innermost data component, holding it.
Address location_address(const listing::ListingModel& listing, Address a) {
  if (const auto unit = listing.defined_unit(a)) {
    if (unit->instruction) return unit->first;
    return listing.primitive_at(a).value_or(unit->first);
  }
  return a;
}

/// The context with its location as Ghidra's tool has it.
ProgramGraphContext located(const listing::ListingModel& listing, const ProgramGraphContext& context) {
  ProgramGraphContext out = context;
  if (out.location) out.location = location_address(listing, *out.location);
  return out;
}

std::string source_text(const program::SymbolTable& symbols, int source) {
  const std::string name = symbols.source_name(source);
  if (name == "DEFAULT") return "Default";
  if (name == "ANALYSIS") return "Analysis";
  if (name == "IMPORTED") return "Imported";
  if (name == "USER_DEFINED") return "User Defined";
  return name;  // "AI"
}

enum class BlockKind { Block, Code, Call };

// BlockGraphTask: the graph, and what run() tells the display (BlockModelGraphDisplayListener's
// vertex at the location and vertices of the selection), asking the model in Ghidra's order.
class BlockGraph {
 public:
  BlockGraph(listing::ListingModel& listing, BlockModel& model, const ProgramGraphOptions& options, BlockKind kind)
      : listing_(listing), model_(model), options_(options), show_code_(kind == BlockKind::Code), builder_({}, {}) {}

  ProgramGraph build(const ProgramGraphContext& context, std::string type) {
    std::string title = type + ": ";
    scope_ = scope_and_title(context, title);
    builder_ = Builder(std::move(title), std::move(type));
    std::vector<Vertex> entries;
    for (auto it = model_.blocks_overlapping(scope_); it->has_next();) {
      const ModelBlock* b = it->next();
      if (b == nullptr || b->starts.empty()) continue;
      const Vertex v = graph_block(*b);
      if (options_.entry_point_nexus && std::ranges::any_of(b->starts, [&](const Address& s) { return listing_.is_entry_point(s); })) {
        entries.push_back(v);
      }
    }
    if (options_.entry_point_nexus && entries.size() > 1) {
      const std::string nexus(kEntryNexus);
      std::optional<Vertex> n = builder_.find(nexus);
      if (!n) {
        n = builder_.add(nexus, nexus);
        builder_.vertex(*n).set("VertexType", "Entry-Nexus");
      }
      for (const Vertex v : entries) builder_.edge_item(builder_.edge(*n, v).first).set("EdgeType", "Entry");
    }
    ProgramGraph out;
    if (context.location) out.focus = vertex_at(*context.location);
    if (!context.selection.empty()) {
      for (auto it = model_.blocks_overlapping(context.selection); it->has_next();) {
        const ModelBlock* b = it->next();
        if (b == nullptr) continue;
        if (const auto v = builder_.find(vertex_id(*b)); v && std::ranges::find(out.selected, *v) == out.selected.end()) out.selected.push_back(*v);
      }
    }
    if (show_code_) out.label_attribute = "Code";
    out.graph = builder_.finish();
    return out;
  }

 private:
  /// getGraphScopeAndGenerateGraphTitle.
  AddressSet scope_and_title(const ProgramGraphContext& context, std::string& title) {
    if (!context.selection.empty()) {
      title += text(context.selection.first());
      return context.selection;
    }
    const program::Function* f = context.location ? listing_.function_containing(*context.location) : nullptr;
    if (f != nullptr) {
      title += listing_.symbols().name(*f->symbol);
      AddressSet body;
      for (const auto& [first, last] : f->body) body.add(first, last);
      if (is_subroutine_model(model_.name())) return call_scope(*f, std::move(body));
      return body;
    }
    title += "(Entire Program)";
    return listing_.memory();
  }

  /// getScopeForCallGraph: the body, and the subroutines of the entry's that it calls and that
  /// call it.
  AddressSet call_scope(const program::Function& f, AddressSet set) {
    for (const ModelBlock* b : model_.blocks_containing(f.entry)) {
      for (const BlockReference& ref : model_.destinations(*b)) {
        if (const ModelBlock* d = destination_block(ref)) set.add(d->body);
      }
      for (const BlockReference& ref : model_.sources(*b)) {
        if (const ModelBlock* s = source_block(ref)) set.add(s->body);
      }
    }
    return set;
  }

  std::string vertex_id(const ModelBlock& b) const {
    const Address a = b.first_start();
    if (a.space->type == program::SpaceType::External) {
      if (const program::Symbol* s = listing_.primary_symbol(a)) return listing_.symbols().path(*s);
    }
    return text(a);
  }

  /// graphBasicBlock: the block's vertex, and an edge to each destination the scope overlaps.
  Vertex graph_block(const ModelBlock& b) {
    const Vertex from = block_vertex(b);
    for (const BlockReference& ref : b.model->destinations(b)) {
      const ModelBlock* d = destination_block(ref);
      if (d == nullptr) continue;  // a reference to data
      if (!std::ranges::any_of(d->body.ranges(), [&](const AddressSet::Range& r) { return scope_.intersects(r.first, r.last); })) continue;
      const Vertex to = block_vertex(*d);
      // Every flow between the two sets the type: the last one's stays.
      builder_.edge_item(builder_.edge(from, to).first).set("EdgeType", program_graph_edge_type(ref.type));
    }
    return from;
  }

  /// getBasicBlockVertex.
  Vertex block_vertex(const ModelBlock& b) {
    const std::string id = vertex_id(b);
    if (const auto v = builder_.find(id)) return *v;
    const std::string name = model_.block_name(b);
    const Vertex v = builder_.add(id, name);
    const bool entry = name != id && is_entry(b);
    std::string type = "Body";
    if (b.first_start().space->type == program::SpaceType::External) {
      type = "External";
    } else if (entry) {
      type = "Entry";
    } else {
      const std::string flow = model_.flow_type(b);
      const program::FlowTypeInfo info = program::flow_type_info(flow);
      if (info.terminal) {
        type = "Exit";
      } else if (info.computed) {
        type = "Switch";
      } else if (flow == "INDIRECTION") {
        type = "Data";
      } else if (flow == "INVALID") {
        type = "Bad";
      }
    }
    builder_.vertex(v).set("VertexType", type);
    if (show_code_) {
      symbols(v, b);
      code(v, b);
    }
    return v;
  }

  /// isEntryNode: nothing flows to it, or a call does.
  bool is_entry(const ModelBlock& b) {
    const std::vector<BlockReference> sources = b.model->sources(b);
    return sources.empty() || std::ranges::any_of(sources, [](const BlockReference& r) { return program::flow_type_info(r.type).call; });
  }

  /// addSymbolAttribute: the names of the symbols at the block's lowest address, eleven at most.
  void symbols(Vertex v, const ModelBlock& b) {
    const auto& by_address = listing_.symbols_by_address();
    const auto it = by_address.find(b.min());
    if (it == by_address.end() || it->second.empty()) return;
    std::string out;
    int count = 0;
    for (const program::Symbol* s : it->second) {
      if (count != 0) out += '\n';
      if (count++ > kMaxSymbols) {
        out += "...";
        break;
      }
      out += listing_.symbols().name(*s);
    }
    builder_.vertex(v).set("Symbols", std::move(out));
  }

  /// addCodeAttribute. An external block has no code units, so its Code is empty: Ghidra means it
  /// to be its symbols, but goes on to set it anew (unseen, as a Code Flow graph has no externals).
  void code(Vertex v, const ModelBlock& b) {
    if (!memory_) memory_ = listing_.memory();
    std::vector<std::string> lines;
    each_code_unit(listing_, b.body, *memory_, [&](Address a) {
      lines.push_back(unit_text(listing_, a));
      return options_.max_code_lines <= 0 || std::cmp_less(lines.size(), options_.max_code_lines);
    });
    builder_.vertex(v).set("Code", program_graph_code(lines, options_.max_code_lines));
  }

  /// BlockModelGraphDisplayListener.getVertex: the vertex of the first block holding `a`.
  std::optional<Vertex> vertex_at(Address a) {
    const std::vector<const ModelBlock*> blocks = model_.blocks_containing(a);
    if (!blocks.empty()) return builder_.find(vertex_id(*blocks.front()));
    if (a.space->type == program::SpaceType::External) {
      if (const program::Symbol* s = listing_.primary_symbol(a)) return builder_.find(listing_.symbols().path(*s));
    }
    return builder_.find(text(a));
  }

  listing::ListingModel& listing_;
  BlockModel& model_;
  const ProgramGraphOptions& options_;
  bool show_code_;
  Builder builder_;
  AddressSet scope_;
  std::optional<AddressSet> memory_;
};

Result<ProgramGraph> block_graph(listing::ListingModel& listing, const ProgramGraphContext& context, const ProgramGraphOptions& options,
                                 std::string_view model_name, BlockKind kind, std::string type) {
  // The block model service's getNewModelByName(name, program, true): externals included.
  std::unique_ptr<BlockModel> model = make_block_model(listing, model_name, true);
  if (!model) return fail(Errc::InvalidArgument, "no block model " + std::string(model_name));
  return BlockGraph(listing, *model, options, kind).build(located(listing, context), std::move(type));
}

// DataReferenceGraph: from each code unit, its references that aren't flows, recursively.
class DataGraph {
 public:
  DataGraph(listing::ListingModel& listing, DataReferenceDirection direction, int depth, std::string title)
      : listing_(listing), direction_(direction), depth_(depth), builder_(std::move(title), "Data Flow Graph") {}

  /// DataReferenceGraphTask.run's loop: graphFrom each code unit of `addresses`, colored.
  void graph_units(const AddressSet& addresses) {
    const AddressSet memory = listing_.memory();
    std::vector<Address> units;
    each_code_unit(listing_, addresses, memory, [&](Address a) {
      units.push_back(a);
      return true;
    });
    for (const Address a : units) builder_.vertex(graph_from(a)).set("Color", "Orange");
  }

  /// makeName: the code unit's primary symbol with its namespaces, else its address; the
  /// address itself where there's no code unit. An invalid address is the entry points'.
  [[nodiscard]] std::string make_name(Address a) const {
    if (!a.valid()) return std::string(kEntryPoint);
    const auto unit = listing_.containing(a);
    if (!unit) return text(a);
    if (const program::Symbol* s = listing_.primary_symbol(*unit)) return listing_.symbols().path(*s);
    if (listing_.has_dynamic_symbol(*unit)) return listing_.dynamic_name(*unit);
    return text(*unit);
  }

  ProgramGraph finish(std::optional<Address> location) {
    ProgramGraph out;
    if (location) out.focus = builder_.find(make_name(*location));
    out.color_attribute = "Color";
    out.ghidra_fails = std::move(fails_);
    out.graph = builder_.finish();
    return out;
  }

 private:
  /// A reference followed: where it's from and to, its type, source and symbol.
  struct Ref {
    Address from, to;
    int type = 0;
    std::string source;
    std::optional<std::int64_t> symbol;
  };
  struct Frame {
    Address start;
    int depth = 0;
    Vertex vertex = 0;
    std::vector<Ref> to, from;
    std::size_t next_to = 0, next_from = 0;
  };

  /// graphFrom: the code unit's vertex, then what it refers to and what refers to it.
  Vertex graph_from(Address base) {
    const std::string id = make_name(base);
    if (!builder_.find(id)) vertex_for(id, base);
    recurse(base);
    return *builder_.find(id);
  }

  /// A new vertex: its name, the address it was reached at, and setupVertex's type.
  Vertex vertex_for(const std::string& id, Address a) {
    const Vertex v = builder_.add(id, id);
    graph::AttributedGraph::Item& item = builder_.vertex(v);
    item.set("Address", a.valid() ? text(a) : std::string(kEntryPoint));
    // The address is read back from its text, which the entry points' isn't: it gets no type.
    if (!a.valid()) return v;
    const auto unit = listing_.containing(a);
    if (!unit) {
      item.set("VertexType", "Stack");
    } else if (listing_.is_instruction(*unit)) {
      item.set("VertexType", "Instruction");
    } else {
      const auto& data = listing_.defined_data();
      const auto it = data.find(*unit);
      const std::int64_t type = it != data.end() ? listing_.types().typedef_base(it->second.type) : 0;
      item.set("DataType", listing_.types().name(type));
      item.set("VertexType", "Data");
    }
    return v;
  }

  /// The references to the code unit's start (getReferencesTo), or from it (getReferencesFrom:
  /// an instruction's from its address, data's from any of its addresses, in order), in the
  /// reference manager's order.
  std::vector<Ref> references(Address unit, bool to) const {
    std::vector<Ref> out;
    const program::ReferenceTable& refs = listing_.references();
    const program::SymbolTable& symbols = listing_.symbols();
    if (!to) {
      const Address last = listing_.is_instruction(unit) ? unit : listing_.unit_end(unit);
      for (auto it = refs.from().lower_bound(unit); it != refs.from().end() && it->first <= last; ++it) {
        for (const program::Reference& r : it->second) out.push_back({r.from, r.to, r.type, source_text(symbols, r.source), r.symbol_id});
      }
      return out;
    }
    const auto it = refs.to().find(unit);
    if (it == refs.to().end()) return out;
    for (const program::ReferenceTable::Source& s : it->second) {
      Ref ref{s.from, unit, s.type, "Default", std::nullopt};  // an entry point's (addExternalEntryPointRef)
      if (s.from.valid()) {
        if (const auto from = refs.from().find(s.from); from != refs.from().end()) {
          for (const program::Reference& r : from->second) {
            if (r.to == unit && r.op == s.op && r.type == s.type) {
              ref.source = source_text(symbols, r.source);
              ref.symbol = r.symbol_id;
              break;
            }
          }
        }
      }
      out.push_back(std::move(ref));
    }
    return out;
  }

  /// recurseGraph, a stack of frames in place of Java's calls. Each frame's references to its
  /// code unit are followed before those from it, each as far as it goes before the next.
  void recurse(Address base) {
    std::vector<Frame> stack;
    const auto push = [&](Address start, int depth) {
      const auto unit = start.valid() ? listing_.containing(start) : std::nullopt;
      if (!unit) {
        // Ghidra's getCodeUnitContaining(start) is null, and it fails on it.
        if (!fails_) fails_ = "no code unit at " + (start.valid() ? text(start) : std::string(kEntryPoint));
        return;
      }
      Frame f;
      f.start = start;
      f.depth = depth;
      f.vertex = *builder_.find(make_name(start));
      if (direction_ != DataReferenceDirection::From) f.to = references(*unit, true);
      if (direction_ != DataReferenceDirection::To) f.from = references(*unit, false);
      stack.push_back(std::move(f));
    };
    push(base, depth_);
    while (!stack.empty()) {
      Frame& f = stack.back();
      const bool to = f.next_to < f.to.size();
      if (!to && f.next_from >= f.from.size()) {
        stack.pop_back();
        continue;
      }
      const Ref ref = to ? f.to[f.next_to++] : f.from[f.next_from++];
      if (program::is_flow_ref_type(listing_.ref_type_name(ref.type))) continue;
      const int depth = f.depth;
      const std::optional<Address> next = process(to, f.vertex, ref);
      // A depth of 1 (or less) is the last step; 0 has no end.
      if (next && depth > 1) {
        push(*next, depth - 1);
      } else if (next && depth == 0) {
        push(*next, 0);
      }
    }
  }

  /// processReference: the other end's vertex and the edge to or from it; where to go on from,
  /// unless the edge was there already.
  std::optional<Address> process(bool to, Vertex start, const Ref& ref) {
    const Address target = to ? ref.from : ref.to;
    const std::string id = make_name(target);
    const std::optional<Vertex> known = builder_.find(id);
    const Vertex other = known ? *known : vertex_for(id, target);
    const auto [e, added] = to ? builder_.edge(other, start) : builder_.edge(start, other);
    if (!added) return std::nullopt;
    graph::AttributedGraph::Item& item = builder_.edge_item(e);
    item.set("Source", ref.source);
    item.set("EdgeType", program_graph_edge_type(listing_.ref_type_name(ref.type)));
    if (ref.symbol) {
      if (const program::Symbol* s = listing_.symbols().find(*ref.symbol)) {
        item.set("Symbol", listing_.symbols().name(*s));
      } else if (!fails_) {
        fails_ = "no symbol " + std::to_string(*ref.symbol);  // getSymbol is null
      }
    }
    return target;
  }

  listing::ListingModel& listing_;
  DataReferenceDirection direction_;
  int depth_;
  Builder builder_;
  std::optional<std::string> fails_;
};

}  // namespace

std::string program_graph_edge_type(std::string_view ref_type) {
  // WordUtils.capitalizeFully over the name with '_' as ' '. EXTERNAL_REF's name is EXTERNAL.
  std::string out(ref_type == "EXTERNAL_REF" ? std::string_view("EXTERNAL") : ref_type);
  bool start = true;
  for (char& c : out) {
    if (c == '_') c = ' ';
    if (c == ' ') {
      start = true;
      continue;
    }
    c = start ? static_cast<char>(std::toupper(static_cast<unsigned char>(c))) : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    start = false;
  }
  return out;
}

std::string program_graph_code(const std::vector<std::string>& lines, int max_lines) {
  std::vector<std::string> out;
  int widest = 0;  // the longest mnemonic, as the index of the first space
  for (const std::string& line : lines) {
    const auto space = line.find(' ');
    if (space != std::string::npos) widest = std::max(widest, static_cast<int>(space));
    out.push_back(line);
    if (std::cmp_equal(out.size(), max_lines)) {
      out.emplace_back("...");
      break;
    }
  }
  const int field = widest + 1;
  std::string text;
  for (std::size_t i = 0; i < out.size(); ++i) {
    std::string& line = out[i];
    const auto space = line.find(' ');
    // adjustCode pads the first space of a line out to the field, except a space that's the very
    // first character.
    if (field > 1 && space != std::string::npos && (i > 0 || space > 0)) {
      const int pad = field - static_cast<int>(space);
      if (pad > 0) line.insert(space, static_cast<std::size_t>(pad), ' ');
    }
    if (i != 0) text += '\n';
    text += line;
  }
  return text;
}

void java_hash_order(std::vector<std::pair<std::string, std::string>>& attributes) {
  // HashMap's table: 16 buckets, doubled whenever it's more than three quarters full.
  std::size_t buckets = 16;
  while (attributes.size() > buckets * 3 / 4) buckets *= 2;
  const auto bucket = [&](const std::string& key) {
    const auto h = static_cast<std::uint32_t>(java_hash(key));
    return (h ^ (h >> 16)) & (buckets - 1);
  };
  std::ranges::stable_sort(attributes, {}, [&](const auto& kv) { return bucket(kv.first); });
}

Result<ProgramGraph> block_flow_graph(listing::ListingModel& listing, const ProgramGraphContext& context, const ProgramGraphOptions& options,
                                      std::string_view model) {
  return block_graph(listing, context, options, model, BlockKind::Block, "Block Flow Graph");
}

Result<ProgramGraph> code_flow_graph(listing::ListingModel& listing, const ProgramGraphContext& context, const ProgramGraphOptions& options,
                                     std::string_view model) {
  return block_graph(listing, context, options, model, BlockKind::Code, "Code Flow Graph");
}

Result<ProgramGraph> call_graph(listing::ListingModel& listing, const ProgramGraphContext& context, const ProgramGraphOptions& options,
                                std::string_view model) {
  return block_graph(listing, context, options, model, BlockKind::Call, "Call Graph");
}

Result<ProgramGraph> data_reference_graph(listing::ListingModel& listing, const ProgramGraphContext& context, DataReferenceDirection direction,
                                          const ProgramGraphOptions& options) {
  if (!context.location) return fail(Errc::InvalidArgument, "Data References needs a location");
  const Address location = location_address(listing, *context.location);
  // DataReferenceGraphTask's constructor: the location, and the selection if it holds the
  // location, else the code unit that does.
  AddressSet addresses;
  addresses.add(location);
  if (context.selection.contains(location)) {
    addresses.add(context.selection);
  } else {
    const auto unit = listing.containing(location);
    if (!unit) return fail(Errc::InvalidArgument, "no code unit at " + text(location));
    addresses.add(*unit);
  }
  DataGraph g(listing, direction, options.max_reference_depth, "Data references for: " + text(location));
  g.graph_units(addresses);
  return g.finish(location);
}

ProgramGraph data_references_from(listing::ListingModel& listing, const AddressSet& addresses, DataReferenceDirection direction, int depth) {
  DataGraph g(listing, direction, depth, {});
  g.graph_units(addresses);
  return g.finish(std::nullopt);
}

}  // namespace geryon::analysis
