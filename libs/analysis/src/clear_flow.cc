#include <algorithm>
#include <map>
#include <memory>
#include <set>

#include "geryon/analysis/blocks.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/program/context_flow.hh"
#include "geryon/program/data.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr std::string_view kErrorType = "Error";
constexpr std::string_view kBadInstruction = "Bad Instruction";
constexpr int kFallThroughSearchLimit = 12;

/// What's there, as a code unit: an instruction, data, or one undefined byte.
struct Unit {
  Address first, last;
  bool instruction = false, defined = false;
};

std::optional<Unit> unit_at(listing::ListingModel& model, Address a) {
  if (const auto unit = model.defined_unit(a)) {
    if (unit->first != a) return std::nullopt;
    return Unit{unit->first, unit->last, unit->instruction, true};
  }
  if (model.program().block_at(a) == nullptr) return std::nullopt;
  return Unit{a, a, false, false};
}

Result<void> remove_bad_bookmarks(Manager& manager, const AddressSet& set) {
  listing::ListingModel& model = manager.model();
  std::vector<Address> marked;
  for (const AddressSet::Range& r : set.ranges()) {
    for (const listing::ListingModel::Mark& mark : model.marks(r.first, r.last)) {
      if (mark.type == kErrorType && mark.category == kBadInstruction && set.contains(mark.address)) marked.push_back(mark.address);
    }
  }
  if (marked.empty()) return {};
  return manager.step("Remove Bookmark", [&]() -> Result<void> {
    for (const Address& a : marked) {
      auto r = manager.editor().remove_bookmark(a, kErrorType, kBadInstruction);
      if (!r) return std::unexpected(r.error());
    }
    return {};
  });
}

/// ClearFlowAndRepairCmd.
class ClearFlow {
 public:
  ClearFlow(Manager& manager, AddressSet starts, AddressSet protect, bool clear_data, bool clear_labels, bool repair)
      : manager_(manager), model_(manager.model()), starts_(std::move(starts)), protected_(std::move(protect)), clear_data_(clear_data), clear_labels_(clear_labels), repair_(repair) {}

  Result<void> run() {
    std::vector<Unit> units = units_in(starts_);
    // No instructions in the set: take in those it falls within.
    if (units.empty()) {
      AddressSet expanded = starts_;
      for (const AddressSet::Range& r : starts_.ranges()) {
        if (const auto holding = model_.defined_unit(r.first)) expanded.add(holding->first, holding->last);
      }
      starts_ = expanded;
      units = units_in(starts_);
    }
    std::vector<Address> todo;
    for (const Unit& unit : units) {
      if (unit.instruction) {
        if (model_.function_at(unit.first) != nullptr) continue;  // flow finds it, if it should
        if (const auto fall = model_.fall_from(unit.first); fall && starts_.contains(*fall)) continue;
        if (model_.in_delay_slot(unit.first) && flowed_into(unit.first)) continue;
      } else {
        if (!unit.defined) {
          if (starts_.contains(unit.first)) clear_set_.add(unit.first);  // failed disassembly: as good as cleared
          continue;
        }
        if (const program::DefinedData* data = model_.defined_data_containing(unit.first); data != nullptr && program::is_pointer(model_.types(), data->type)) {
          if (auto r = clear_computed_table_refs(unit.first); !r) return r;
        }
      }
      todo.push_back(unit.first);
    }
    const std::optional<Address> do_not_repair = todo.size() == 1 ? std::optional(todo.front()) : std::nullopt;
    AddressSet clear_data_set;
    std::set<Address> pointer_destinations;
    while (!todo.empty()) {
      if (manager_.monitor().canceled()) return {};
      const Address addr = todo.back();
      todo.pop_back();
      if (clear_set_.contains(addr) || protected_.contains(addr)) continue;
      const std::optional<Unit> unit = unit_at(model_, addr);
      if (!unit) continue;
      if (unit->instruction) {
        auto flow = find_instruction_flow(addr, todo);
        if (!flow) return std::unexpected(flow.error());
        clear_set_.add(*flow);
        add_dereferenced_starts(todo, *flow);
      } else {
        if (!unit->defined) continue;
        AddressSet range;
        range.add(unit->first, unit->last);
        clear_set_.add(range);
        clear_data_set.add(range);
        const auto& from = model_.references().from();
        for (auto it = from.lower_bound(unit->first); it != from.end() && it->first <= unit->last; ++it) {
          for (const program::Reference& ref : it->second) pointer_destinations.insert(ref.to);
        }
        add_dereferenced_starts(todo, range);
      }
    }
    if (!clear_data_) {
      clear_set_.remove(clear_data_set);
      // Not clearing data: bad bookmarks from code flowing into it still go.
      if (auto r = clear_bad_bookmarks(manager_, clear_data_set); !r) return r;
    }
    clear_set_.remove(protected_);
    edit::ClearOptions options;
    options.symbols = clear_labels_;
    if (!clear_set_.empty()) {
      auto r = manager_.step("Clear with Options", [&]() -> Result<void> { return manager_.editor().clear(clear_set_, options, model_); });
      if (!r) return r;
    }
    if (clear_data_ && clear_labels_) {
      if (auto r = clear_dereferenced_symbols(pointer_destinations); !r) return r;
    }
    if (repair_) {
      if (auto r = repair_flows_into(do_not_repair); !r) return r;
      if (auto r = repair_functions(); !r) return r;
    }
    return {};
  }

 private:
  [[nodiscard]] std::vector<Unit> units_in(const AddressSet& set) {
    std::vector<Unit> out;
    for (const AddressSet::Range& r : set.ranges()) {
      for (Address a = r.first; a <= r.last;) {
        if (const auto unit = model_.defined_unit(a)) {
          if (unit->first == a) out.push_back({unit->first, unit->last, unit->instruction, true});
          if (unit->last.offset >= r.last.offset) break;
          a.offset = unit->last.offset + 1;
          continue;
        }
        if (model_.program().block_at(a) != nullptr) out.push_back({a, a, false, false});
        if (a == r.last) break;
        ++a.offset;
      }
    }
    return out;
  }

  [[nodiscard]] bool flowed_into(Address a) const {
    const auto& to = model_.references().to();
    const auto sources = to.find(a);
    if (sources == to.end()) return false;
    return std::ranges::any_of(sources->second, [&](const program::ReferenceTable::Source& s) {
      const program::FlowTypeInfo info = program::flow_type_info(model_.ref_type_name(s.type));
      return info.jump || info.call;
    });
  }

  Result<void> clear_computed_table_refs(Address data) {
    const std::optional<Address> destination = model_.pointer_value(data);
    if (!destination) return {};
    const auto& to = model_.references().to();
    const auto sources = to.find(*destination);
    if (sources == to.end()) return {};
    const std::vector<program::ReferenceTable::Source> list = sources->second;
    for (const program::ReferenceTable::Source& s : list) {
      const std::string type = model_.ref_type_name(s.type);
      if (!program::is_flow_ref_type(type)) continue;
      const std::optional<std::string> flow = model_.flow_type_at(s.from);
      if (flow && !program::flow_type_info(*flow).computed && !program::flow_type_info(type).computed) continue;
      auto r = manager_.step("Remove Reference", [&]() -> Result<void> { return manager_.editor().remove_reference(s.from, *destination, s.op); });
      if (!r) return r;
    }
    return {};
  }

  /// addDereferencedInstructionStarts.
  void add_dereferenced_starts(std::vector<Address>& starts, const AddressSet& from_set) {
    const auto& from = model_.references().from();
    const auto& to = model_.references().to();
    for (const AddressSet::Range& r : from_set.ranges()) {
      for (auto it = from.lower_bound(r.first); it != from.end() && it->first <= r.last; ++it) {
        for (const program::Reference& ref : it->second) {
          const Address destination = ref.to;
          if (clear_set_.contains(destination)) continue;
          const bool instruction = model_.is_instruction(destination);
          if (!instruction) {
            if (!clear_data_) continue;
            const program::DefinedData* data = model_.defined_data_containing(destination);
            if (data == nullptr || data->address != destination) continue;
            if (has_external_reference(destination)) continue;
            const bool plain = program::is_undefined_type(model_.types(), data->type) || program::is_pointer(model_.types(), data->type);
            if (!plain) continue;
          }
          const auto sources = to.find(destination);
          const bool clear_it = sources == to.end() || std::ranges::all_of(sources->second, [&](const program::ReferenceTable::Source& s) { return clear_set_.contains(s.from); });
          if (clear_it && (!instruction || !model_.fall_from(destination))) starts.push_back(destination);
        }
      }
    }
  }

  [[nodiscard]] bool has_external_reference(Address a) const {
    const auto& from = model_.references().from();
    const auto refs = from.find(a);
    if (refs == from.end()) return false;
    return std::ranges::any_of(refs->second, [](const program::Reference& r) { return r.op == 0 && r.to.space->type == program::SpaceType::External; });
  }

  /// BlockVertex.
  struct Vertex {
    CodeBlock block;
    std::set<Vertex*> sources, destinations;
  };

  /// adjustBlockForSplitProtectedBlock.
  [[nodiscard]] CodeBlock split_for_protected(Address block_addr, CodeBlock block) const {
    if (protected_.empty()) return block;
    AddressSet range;
    range.add(block.first, block.last);
    const AddressSet intersect = protected_.intersection(range);
    if (intersect.empty() || intersect.first() == block_addr) return block;
    return {{block_addr}, block_addr, Address{block_addr.space, intersect.first().offset - 1}};
  }

  Result<AddressSet> find_instruction_flow(Address first_addr, std::vector<Address>& todo) {
    AddressSet block_set;
    // An offcut instruction to begin with.
    if (const auto before = previous_instruction(first_addr); before && first_addr.offset <= before->offset + static_cast<std::uint64_t>(model_.instruction_length(*before)) - 1) {
      if (auto r = clear_offcut_flow(first_addr, todo); !r) return std::unexpected(r.error());
      return block_set;
    }
    SimpleBlockModel blocks(model_);
    const CodeBlock* first_block = blocks.first_containing(first_addr);
    if (first_block == nullptr) return block_set;
    const CodeBlock start_block = *first_block;
    block_set.add(start_block.first, start_block.last);
    std::map<Address, std::unique_ptr<Vertex>> vertices;
    std::vector<Address> added;
    const auto add_vertex = [&](Address at, const CodeBlock& block) {
      auto vertex = std::make_unique<Vertex>();
      vertex->block = block;
      Vertex* raw = vertex.get();
      vertices[at] = std::move(vertex);
      added.push_back(at);
      return raw;
    };
    Vertex* start_vertex = add_vertex(start_block.first, start_block);
    std::vector<Vertex*> todo_vertices{start_vertex};
    const bool never_snip_start = starts_.contains(first_addr);
    while (!todo_vertices.empty()) {
      if (manager_.monitor().canceled()) return block_set;
      Vertex* from_vertex = todo_vertices.back();
      todo_vertices.pop_back();
      if (protected_.contains(from_vertex->block.first)) continue;
      const CodeBlock from_block = split_for_protected(from_vertex->block.starts.front(), from_vertex->block);
      const std::set<Address> destinations = destination_addresses(from_block);
      for (const BlockFlow& flow : blocks.destinations(from_block)) {
        const Address block_addr = flow.to;
        if (protected_.contains(block_addr) || clear_set_.contains(block_addr)) continue;
        CodeBlock destination = blocks.destination_block(flow);
        if (block_addr == destination.starts.front()) destination = split_for_protected(block_addr, std::move(destination));
        if (never_snip_start && destination.first == start_block.first && destination.last == start_block.last) continue;  // no way back in
        Vertex* to_vertex = nullptr;
        if (const auto found = vertices.find(block_addr); found != vertices.end()) to_vertex = found->second.get();
        if (to_vertex == nullptr) {
          if (!model_.is_instruction(block_addr)) continue;  // not data
          const program::Symbol* symbol = model_.primary_symbol(block_addr);
          if (symbol != nullptr && symbol->type == model_.symbols().function_type && (symbol->source == model_.symbols().imported_source || symbol->source == model_.symbols().user_source)) continue;
          if (!destinations.contains(block_addr)) {
            auto cleared = clear_offcut_flow(destination, todo);
            if (!cleared) return std::unexpected(cleared.error());
            if (*cleared) continue;
          }
          block_set.add(destination.first, destination.last);
          to_vertex = add_vertex(block_addr, destination);
          todo_vertices.push_back(to_vertex);
        }
        from_vertex->destinations.insert(to_vertex);
        to_vertex->sources.insert(from_vertex);
      }
    }
    // Never the first part of a block it's come into the middle of.
    if (first_addr != start_block.first) block_set.remove(start_block.first, Address{first_addr.space, first_addr.offset - 1});
    const auto& to = model_.references().to();
    for (const Address& at : program::java_hashtable_order(added)) {
      Vertex* v = vertices.at(at).get();
      if (v == start_vertex || v->sources.empty()) continue;
      const Address addr = v->block.first;
      const std::optional<Address> fall_from = model_.is_instruction(addr) ? model_.fall_from(addr) : std::nullopt;
      if (fall_from && !block_set.contains(*fall_from)) {
        prune(v, block_set);
        continue;
      }
      const auto sources = to.find(addr);
      // With no references, and a function that starts here, bad flow couldn't have made it.
      if (sources == to.end()) {
        if (model_.function_at(addr) != nullptr) prune(v, block_set);
        continue;
      }
      for (const program::ReferenceTable::Source& s : sources->second) {
        const std::string type = model_.ref_type_name(s.type);
        if ((program::is_flow_ref_type(type) && !block_set.contains(s.from) && !clear_set_.contains(s.from)) || (type == "EXTERNAL_REF" && model_.function_at(addr) != nullptr)) {
          prune(v, block_set);
          break;
        }
      }
    }
    if (repair_) {
      if (auto r = clear_bad_bookmarks(manager_, block_set); !r) return std::unexpected(r.error());
    }
    return block_set;
  }

  [[nodiscard]] std::optional<Address> previous_instruction(Address a) {
    const auto& all = model_.instruction_reader().all();
    auto it = all.lower_bound(a);
    if (it == all.begin()) return std::nullopt;
    --it;
    return it->first;
  }

  /// findDestAddrs: where the block's end goes, for telling offcut flows.
  [[nodiscard]] std::set<Address> destination_addresses(const CodeBlock& block) {
    std::set<Address> out;
    auto at = model_.instruction_over(block.last);
    while (at && model_.in_delay_slot(*at)) {
      const auto fall = model_.fall_from(*at);
      at = fall && model_.is_instruction(*fall) ? fall : std::nullopt;
    }
    if (!at) return out;
    if (const auto fall = model_.fall_through(*at)) out.insert(*fall);
    const auto& from = model_.references().from();
    if (const auto refs = from.find(*at); refs != from.end()) {
      for (const program::Reference& ref : refs->second) {
        if (program::is_flow_ref_type(model_.ref_type_name(ref.type))) out.insert(ref.to);
      }
    }
    return out;
  }

  /// clearOffcutFlow, of a block: true if there was an offcut instruction in it.
  Result<bool> clear_offcut_flow(const CodeBlock& block, std::vector<Address>& todo) {
    std::optional<Address> previous, offcut;
    const auto& all = model_.instruction_reader().all();
    for (auto it = all.lower_bound(block.first); it != all.end() && it->first <= block.last && !offcut; ++it) {
      if (previous && it->first.offset <= previous->offset + static_cast<std::uint64_t>(model_.instruction_length(*previous)) - 1) offcut = it->first;
      previous = it->first;
    }
    if (!offcut) return false;
    if (auto r = clear_offcut_flow(*previous, todo); !r) return std::unexpected(r.error());
    return true;
  }

  Result<void> clear_offcut_flow(Address offcut, std::vector<Address>& todo) {
    std::optional<Address> at = offcut;
    while (at) {
      if (manager_.monitor().canceled()) return {};
      const auto& from = model_.references().from();
      if (const auto refs = from.find(*at); refs != from.end()) {
        for (const program::Reference& ref : refs->second) {
          if (program::is_flow_ref_type(model_.ref_type_name(ref.type))) todo.push_back(ref.to);
        }
      }
      const std::optional<Address> fall = model_.fall_through(*at);
      const Address last{at->space, at->offset + static_cast<std::uint64_t>(model_.instruction_length(*at)) - 1};
      if (repair_) {
        AddressSet range;
        range.add(*at, last);
        if (auto r = remove_bad_bookmarks(manager_, range); !r) return r;
      }
      const Address here = *at;
      auto r = manager_.step("Clear Code", [&]() -> Result<void> { return manager_.editor().clear_code_units(here, here, false, model_); });
      if (!r) return r;
      at = fall && model_.is_instruction(*fall) ? fall : std::nullopt;
      if (at) {
        const auto before = previous_instruction(*at);
        if (before && before->offset + static_cast<std::uint64_t>(model_.instruction_length(*before)) - 1 < at->offset) at = std::nullopt;  // the offcut flow's end
      }
    }
    return {};
  }

  static void prune(Vertex* start, AddressSet& block_set) {
    std::vector<Vertex*> stack{start};
    while (!stack.empty()) {
      Vertex* v = stack.back();
      stack.pop_back();
      block_set.remove(v->block.first, v->block.last);
      for (Vertex* from : v->sources) from->destinations.erase(v);
      v->sources.clear();
      stack.insert(stack.end(), v->destinations.begin(), v->destinations.end());
    }
  }

  Result<void> clear_dereferenced_symbols(const std::set<Address>& destinations) {
    const auto& by_address = model_.symbols_by_address();
    const auto& to = model_.references().to();
    for (const Address& a : destinations) {
      const auto here = by_address.find(a);
      if (here == by_address.end()) continue;
      std::vector<std::int64_t> ids;
      for (const program::Symbol* symbol : here->second) {
        if (symbol->source == model_.symbols().default_source) break;
        if (to.contains(a)) continue;
        ids.push_back(symbol->id);
      }
      if (ids.empty()) continue;
      auto r = manager_.step("Delete Symbol", [&]() -> Result<void> {
        for (const std::int64_t id : ids) {
          if (auto gone = manager_.editor().remove_symbol(id); !gone) return std::unexpected(gone.error());
        }
        return {};
      });
      if (!r) return r;
    }
    return {};
  }

  /// repairFallThroughContextFrom: the instruction parsed again in a flow from it, and the context
  /// that gives its fall-through stored there (what disassembly from there starts with). Where
  /// that can't be (an instruction there already), nothing.
  void repair_fall_through_context(program::ContextFlow& flow, Address instr) {
    program::InstructionReader& reader = model_.instruction_reader();
    const program::Register* reg = reader.context_register();
    const std::optional<Address> fall = model_.fall_through(instr);
    if (reg == nullptr || !fall) return;
    flow.flow_to(instr, true);
    auto parsed = reader.parse(instr, flow.words(), model_.in_delay_slot(instr));
    if (!parsed) return;
    flow.apply_commits(parsed->commits, instr);
    // getFlowContextValue(fallThrough, true), the flow left where it is (flowAbort): the seed
    // carries this instruction's context on to the disassembly.
    const program::ContextValue value = flow.flow_value(*fall, true);
    const program::Register& base = model_.program().registers().base(*reg);
    (void)manager_.step("Set Register Value", [&]() -> Result<void> { return manager_.editor().set_context_value(base, *fall, *fall, value); });
  }

  /// repairFlowContextFrom: the instruction parsed again in a flow from it, what it sets for the
  /// addresses ahead kept in the seed (and its context, which the seed flows to each start).
  void repair_flow_context_from(program::ContextFlow& flow, Address instr) {
    program::InstructionReader& reader = model_.instruction_reader();
    if (reader.context_register() == nullptr || !model_.is_instruction(instr)) return;
    flow.flow_to(instr, true);
    auto parsed = reader.parse(instr, flow.words(), model_.in_delay_slot(instr));
    if (!parsed) return;
    flow.apply_commits(parsed->commits, instr);
  }

  /// repairFallThroughsInto.
  Result<AddressSet> repair_fall_throughs_into(std::optional<Address> ignore) {
    AddressSet points;
    // The seed context, one for every fall-through repaired.
    std::optional<program::ContextFlow> seed;
    for (const AddressSet::Range& range : clear_set_.ranges()) {
      Address addr = range.first;
      int searched = 0;
      while (searched < kFallThroughSearchLimit && addr.offset != 0) {
        --addr.offset;
        const std::optional<Unit> unit = unit_at(model_, addr);
        if (!unit) {
          if (model_.program().block_at(addr) == nullptr) break;
          continue;  // in the middle of a code unit
        }
        if (unit->instruction) {
          if (model_.in_delay_slot(addr)) continue;
          if (const auto fall = model_.fall_through(addr); fall && fall != ignore) {
            points.add(*fall);
            if (model_.instruction_reader().context_register() != nullptr) {
              if (!seed) seed.emplace(model_.program(), model_.instruction_reader().context_register(), model_.register_context());
              repair_fall_through_context(*seed, addr);
            }
          }
          break;
        }
        if (unit->defined) break;
        ++searched;
      }
    }
    // Any bad bookmarks here come back if they're still bad.
    if (auto r = remove_bad_bookmarks(manager_, points); !r) return std::unexpected(r.error());
    DisassembleCommand command(points, std::nullopt, true);
    command.set_seed(seed ? &*seed : nullptr);
    if (auto r = command.apply(manager_); !r) return std::unexpected(r.error());
    return command.disassembled();
  }

  /// repairFlowsInto.
  Result<void> repair_flows_into(std::optional<Address> ignore) {
    auto disassembled = repair_fall_throughs_into(ignore);
    if (!disassembled) return std::unexpected(disassembled.error());
    AddressSet clear_set = clear_set_;
    clear_set.remove(*disassembled);
    AddressSet points, data_refs;
    // The seed context: each flow's source parsed again, as its destination's disassembly starts.
    std::optional<program::ContextFlow> seed;
    const auto& to = model_.references().to();
    for (const AddressSet::Range& r : clear_set.ranges()) {
      for (auto it = to.lower_bound(r.first); it != to.end() && it->first <= r.last; ++it) {
        const Address addr = it->first;
        std::optional<Address> data_ref;
        for (const program::ReferenceTable::Source& s : it->second) {
          const std::string type = model_.ref_type_name(s.type);
          if (program::is_flow_ref_type(type)) {
            if (addr == ignore) continue;
            points.add(addr);
            if (model_.instruction_reader().context_register() != nullptr) {
              if (!seed) seed.emplace(model_.program(), model_.instruction_reader().context_register(), model_.register_context());
              repair_flow_context_from(*seed, s.from);
            }
            break;
          }
          if (!data_ref) {
            if (addr == ignore && !program::is_read_ref_type(type) && !program::is_write_ref_type(type)) continue;
            data_ref = s.from;  // for analysis, perhaps
          }
        }
        if (data_ref && !points.contains(addr)) data_refs.add(*data_ref);
      }
    }
    for (const Address& entry : model_.entry_points()) {
      if (clear_set.contains(entry)) points.add(entry);
    }
    DisassembleCommand command(points, std::nullopt, true);
    command.set_seed(seed ? &*seed : nullptr);
    if (auto r = command.apply(manager_); !r) return r;
    // Disassembly's told analysis of the code; this is for what points into it.
    manager_.code_defined(data_refs);
    return manager_.yield();
  }

  /// repairFunctions.
  Result<void> repair_functions() {
    for (const Subroutine& sub : subroutines_containing(model_, clear_set_)) {
      if (manager_.monitor().canceled()) return {};
      std::vector<Address> starts = sub.starts;
      const auto overlapping = [&]() {
        std::vector<Address> out;
        for (const program::Function* f : edit::Editor::functions_overlapping(sub.body, model_)) out.push_back(f->entry);
        return out;
      };
      for (const Address& entry : overlapping()) {
        if (std::ranges::find(starts, entry) != starts.end()) continue;
        auto r = manager_.step("Remove Function", [&]() -> Result<void> {
          auto gone = manager_.editor().remove_function(entry);
          if (!gone) return std::unexpected(gone.error());
          return {};
        });
        if (!r) return r;
      }
      std::vector<Address> left = program::java_hash_order(starts);
      for (const Address& entry : overlapping()) {
        const auto start = std::ranges::find(left, entry);
        if (start == left.end()) continue;
        left.erase(start);
        const program::Function* f = model_.function_at(entry);
        AddressSet old_body;
        for (const auto& [first, last] : f->body) old_body.add(first, last);
        AddressSet fresh = old_body;
        fresh.remove(clear_set_);
        fresh.add(function_body(manager_, entry, true));  // getFunctionBody(program, entry)
        if (fresh == old_body) continue;
        edit::Editor::Ranges ranges;
        for (const AddressSet::Range& r : fresh.ranges()) ranges.emplace_back(r.first, r.last);
        const std::int64_t id = f->symbol->id;
        auto r = manager_.step("Set Function Body", [&]() -> Result<void> { return manager_.editor().set_function_body(id, ranges); });
        if (!r) manager_.log("Clear Flow", "Function body repair failed at " + program::ghidra_address_string(entry) + ": " + r.error().message);
      }
      for (const Address& entry : left) {
        auto r = create_function(manager_, entry);
        if (!r) manager_.log("Clear Flow", r.error().message);
      }
    }
    return {};
  }

  Manager& manager_;
  listing::ListingModel& model_;
  AddressSet starts_, protected_, clear_set_;
  bool clear_data_, clear_labels_, repair_;
};

}  // namespace

Result<void> clear_flow_and_repair(Manager& manager, AddressSet starts, AddressSet protect, bool clear_data, bool clear_labels, bool repair) {
  return ClearFlow(manager, std::move(starts), std::move(protect), clear_data, clear_labels, repair).run();
}

Result<void> clear_bad_bookmarks(Manager& manager, const AddressSet& set) {
  listing::ListingModel& model = manager.model();
  // Where what falls off the end of a range goes into data.
  std::vector<Address> marked;
  const auto marked_at = [&](Address a) {
    const auto marks = model.marks(a, a);
    return std::ranges::any_of(marks, [&](const listing::ListingModel::Mark& m) { return m.type == kErrorType && m.category == kBadInstruction; });
  };
  for (const AddressSet::Range& range : set.ranges()) {
    const auto last = model.instruction_over(range.last);
    if (!last) continue;
    const auto next = model.fall_through(*last);
    if (!next || model.is_instruction(*next) || model.instruction_over(*next)) continue;
    if (marked_at(*next)) marked.push_back(*next);
  }
  // Offcut flows out of the set: a bookmark at the end of a reference from it is no good one.
  const auto& from = model.references().from();
  const auto& to = model.references().to();
  for (const AddressSet::Range& range : set.ranges()) {
    for (auto it = from.lower_bound(range.first); it != from.end() && it->first <= range.last; ++it) {
      for (const program::Reference& ref : it->second) {
        const Address destination = ref.to;
        if (set.contains(destination) || model.is_instruction(destination)) continue;
        if (model.marks(destination, destination).empty()) continue;
        const auto sources = to.find(destination);
        if (sources != to.end() && sources->second.size() > 1) {
          const auto flows = std::ranges::count_if(sources->second, [&](const program::ReferenceTable::Source& s) { return program::is_flow_ref_type(model.ref_type_name(s.type)); });
          if (flows != 1) continue;
        }
        if (marked_at(destination)) marked.push_back(destination);
      }
    }
  }
  if (!marked.empty()) {
    auto r = manager.step("Remove Bookmark", [&]() -> Result<void> {
      for (const Address& a : marked) {
        auto gone = manager.editor().remove_bookmark(a, kErrorType, kBadInstruction);
        if (!gone) return std::unexpected(gone.error());
      }
      return {};
    });
    if (!r) return r;
  }
  return remove_bad_bookmarks(manager, set);
}

}  // namespace geryon::analysis
