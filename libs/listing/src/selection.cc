#include <algorithm>
#include <vector>

#include "context.hh"
#include "geryon/compat/compat.hh"
#include "geryon/listing/model.hh"

namespace geryon::listing {

using program::Address;
using program::AddressSet;

namespace {

bool is_memory(const Address& a) {
  if (!a.valid()) return false;
  const program::AddressSpace* sp = a.space->is_overlay() ? a.space->overlay_base : a.space;
  return sp->type == program::SpaceType::Ram || sp->type == program::SpaceType::Code || sp->type == program::SpaceType::Other;
}

/// A primitive of a data item: the data itself, or its deepest component at an offset.
struct Primitive {
  Address address;
  std::int64_t type = 0;
  int length = 1;
  [[nodiscard]] Address end() const { return {address.space, address.offset + static_cast<std::uint64_t>(std::max(length, 1)) - 1}; }
};

/// Data.getPrimitiveAt: down through arrays and structures. Unions have no component at an
/// offset, so they are primitives here, as in DataDB.getComponentContaining.
Primitive primitive_at(const Context& c, const CodeUnit& data, std::uint64_t offset) {
  Primitive p{data.address, data.data->type, data.length};
  const Address at{data.address.space, data.address.offset + offset};
  std::vector<int> path;
  for (int depth = 0; depth < 64; ++depth) {
    const program::DataTypeRecord* t = c.types->find(c.types->typedef_base(p.type));
    if (t == nullptr) break;
    if (t->kind == program::TypeKind::Array) {
      // By index: components() would make every element of a big table for each lookup.
      if (t->count <= 0) break;
      const int el = std::max(1, p.length / t->count);
      const auto index = static_cast<int>((at.offset - p.address.offset) / static_cast<std::uint64_t>(el));
      p = {Address{p.address.space, p.address.offset + static_cast<std::uint64_t>(index) * static_cast<std::uint64_t>(el)}, t->target, el};
      path.push_back(index);
      continue;
    }
    if (t->kind == program::TypeKind::Composite && t->is_union) break;
    const std::vector<DataComponent> parts = c.components(p.address, p.type, p.length, path);
    const auto it = std::ranges::find_if(parts, [&](const DataComponent& d) {
      return d.address <= at && at.offset - d.address.offset < static_cast<std::uint64_t>(std::max(d.length, 1));
    });
    if (it == parts.end()) break;
    p = {it->address, it->type, it->length};
    path = it->path;
  }
  return p;
}

/// Ghidra's FollowFlow: the code a set of addresses flows to, or that flows to it, over the
/// flow references, fall-throughs, delay slots and (when followed) pointers. Always followed
/// into functions, as Select by Flow does.
class FollowFlow {
 public:
  FollowFlow(Context& context, const ListingModel::FlowFilter& filter) : c_(context), filter_(filter) {
    const auto id = [&](std::string_view name) {
      return compat::Profile::lookup(c_.program->profile().ref_types, name).value_or(-1);
    };
    computed_call_ = id("COMPUTED_CALL");
    conditional_call_ = id("CONDITIONAL_CALL");
    unconditional_call_ = id("UNCONDITIONAL_CALL");
    computed_jump_ = id("COMPUTED_JUMP");
    conditional_jump_ = id("CONDITIONAL_JUMP");
    unconditional_jump_ = id("UNCONDITIONAL_JUMP");
    indirection_ = id("INDIRECTION");
    fall_through_ = id("FALL_THROUGH");
    follow_all_ = filter.computed_call && filter.conditional_call && filter.unconditional_call && filter.computed_jump &&
                  filter.conditional_jump && filter.unconditional_jump && filter.pointers;
  }

  /// getFallThrough.
  std::optional<Address> falls_to(const CodeUnit& u) { return fall_through(u); }
  /// hasFallthrough, and the flows that aren't (getFlows: its flow references' destinations).
  bool falls(const CodeUnit& u) { return has_fallthrough(u); }
  std::vector<Address> flows(const CodeUnit& u) const {
    std::vector<Address> out;
    if (auto it = c_.refs->from().find(u.address); it != c_.refs->from().end()) {
      for (const program::Reference& r : it->second) {
        if (r.type != fall_through_ && is_flow(r.type) && is_memory(r.to)) out.push_back(r.to);
      }
    }
    return out;
  }
  [[nodiscard]] bool is_flow(int type) const {
    const auto& types = c_.program->profile().ref_types;
    const auto it = std::ranges::find_if(types, [&](const auto& e) { return e.id == type; });
    return it != types.end() && program::is_flow_ref_type(it->name);
  }
  [[nodiscard]] bool is_call(int type) const { return type == computed_call_ || type == conditional_call_ || type == unconditional_call_; }
  [[nodiscard]] const CodeUnit* instruction_starting(Address a) const { return instruction_at(a); }
  [[nodiscard]] const CodeUnit* instruction_holding(Address a) const { return instruction_containing(a); }
  /// getFallFrom: the instruction this one falls from, past delay slots.
  std::optional<Address> fall_from(const CodeUnit& u) {
    const std::uint64_t alignment = static_cast<std::uint64_t>(std::max(1, c_.instructions->alignment()));
    const CodeUnit* instr = &u;
    do {
      if (instr->address.offset < alignment) return std::nullopt;
      instr = instruction_containing(Address{instr->address.space, instr->address.offset - alignment});
    } while (instr != nullptr && in_delay_slot(*instr) && (!has_fallthrough(*instr) || !has_symbol(instr->address)));
    if (instr == nullptr) return std::nullopt;
    if (in_delay_slot(u)) {
      if (!has_fallthrough(*instr) && has_symbol(u.address)) return std::nullopt;
      return instr->address;
    }
    if (fall_through(*instr) == u.address) return instr->address;
    return std::nullopt;
  }

  /// getAddressFlow: the code units starting in `start`, then the data it starts inside of (the
  /// order matters to followCode's next-symbol cache).
  AddressSet run(const AddressSet& start, bool forward) {
    for (const AddressSet::Range& r : start.ranges()) {
      const auto& units = c_.code->all();
      for (auto it = units.lower_bound(r.first); it != units.end() && it->first <= r.last; ++it) {
        const CodeUnit& u = it->second;
        if (u.is_instruction()) {
          forward ? follow_instruction_from(u) : follow_instruction_to(u);
        } else {
          each_address(start, u, u.address, u.end(), forward);
        }
      }
    }
    for (const AddressSet::Range& r : start.ranges()) {
      const CodeUnit* inside = c_.defined_containing(r.first);
      if (inside != nullptr && !inside->is_instruction() && inside->address < r.first) {
        each_address(start, *inside, r.first, std::min(r.last, inside->end()), forward);
      }
    }
    return std::move(set_);
  }

 private:
  void each_address(const AddressSet& start, const CodeUnit& data, Address first, Address last, bool forward) {
    for (std::uint64_t o = first.offset; o <= last.offset; ++o) {
      const Address a{first.space, o};
      if (set_.contains(a) || !start.contains(a)) continue;
      forward ? follow_data_from(data, a) : follow_data_to(data, a);
    }
  }

  // --- Instructions ---------------------------------------------------------------------------

  [[nodiscard]] const CodeUnit* instruction_at(Address a) const {
    const CodeUnit* u = c_.defined_containing(a);
    return u != nullptr && u->address == a && u->is_instruction() ? u : nullptr;
  }
  [[nodiscard]] const CodeUnit* instruction_containing(Address a) const {
    const CodeUnit* u = c_.defined_containing(a);
    return u != nullptr && u->is_instruction() ? u : nullptr;
  }
  /// getNext: the next instruction, past any data.
  [[nodiscard]] const CodeUnit* next_instruction(const CodeUnit& u) const {
    const auto& units = c_.code->all();
    for (auto it = units.upper_bound(u.address); it != units.end(); ++it) {
      if (it->second.is_instruction()) return &it->second;
    }
    return nullptr;
  }
  std::optional<program::InstructionReader::FlowFacts> facts(const CodeUnit& u) {
    auto f = c_.instructions->flow_facts(*u.stored);
    if (!f) return std::nullopt;
    return **f;
  }
  bool in_delay_slot(const CodeUnit& u) {
    const auto f = facts(u);
    return f && f->in_delay_slot;
  }
  [[nodiscard]] bool fallthrough_overridden(const CodeUnit& u) const { return (u.stored->flags & 0x01) != 0; }
  /// The delay slot's instructions: how many, and the bytes past this one they end at.
  std::pair<int, int> delay_slots(const CodeUnit& u, const program::InstructionReader::FlowFacts& f) {
    int depth = 0, offset = f.length, bytes = 0;
    while (bytes < f.delay_slot_bytes) {
      const CodeUnit* d = instruction_at(Address{u.address.space, u.address.offset + static_cast<std::uint64_t>(offset)});
      const auto df = d != nullptr ? facts(*d) : std::nullopt;
      if (!df) break;  // a bad instruction isn't part of the delay slot
      offset += df->length;
      bytes += df->length;
      ++depth;
    }
    return {depth, offset};
  }
  /// getDelaySlotDepth: the slot's bytes parsed, whatever's laid down there.
  int delay_slot_depth(const CodeUnit& u) {
    if (u.stored == nullptr) return 0;
    return c_.instructions->delay_slot_depth(*u.stored);
  }
  /// getFallThrough: a stored fall-through reference when overridden, else what follows the
  /// instruction and its delay slots, if its flow type falls through.
  std::optional<Address> fall_through(const CodeUnit& u) {
    if (fallthrough_overridden(u)) {
      if (auto it = c_.refs->from().find(u.address); it != c_.refs->from().end()) {
        for (const program::Reference& r : it->second) {
          if (r.type == fall_through_ && is_memory(r.to)) return r.to;
        }
      }
      return std::nullopt;
    }
    const auto f = facts(u);
    if (!f) return std::nullopt;
    const std::string flow = program::modified_flow_type(f->flow_type, (u.stored->flags & 0x0e) >> 1);
    if (!program::flow_type_info(flow).fall) return std::nullopt;
    const int offset = f->delay_slot_bytes > 0 ? delay_slots(u, *f).second : f->length;
    if (u.address.space->max_offset() - u.address.offset < static_cast<std::uint64_t>(offset)) return std::nullopt;
    return Address{u.address.space, u.address.offset + static_cast<std::uint64_t>(offset)};
  }
  /// hasFallthrough.
  bool has_fallthrough(const CodeUnit& u) {
    if (fallthrough_overridden(u)) return fall_through(u).has_value();
    const auto f = facts(u);
    return f && program::flow_type_info(program::modified_flow_type(f->flow_type, (u.stored->flags & 0x0e) >> 1)).fall;
  }
  /// SymbolTable.hasSymbol: a stored symbol, or references to it.
  [[nodiscard]] bool has_symbol(Address a) const { return c_.symbols_at.contains(a) || c_.refs->levels().contains(a); }
  /// shouldFollowFlow: every flow but those turned off.
  [[nodiscard]] bool should_follow(int type) const {
    if (follow_all_) return true;
    if (type == computed_call_) return filter_.computed_call;
    if (type == computed_jump_) return filter_.computed_jump;
    if (type == conditional_jump_) return filter_.conditional_jump;
    if (type == unconditional_jump_) return filter_.unconditional_jump;
    if (type == conditional_call_) return filter_.conditional_call;
    if (type == unconditional_call_) return filter_.unconditional_call;
    if (type == indirection_) return filter_.pointers;
    return true;
  }
  [[nodiscard]] bool follow_pointers() const { return follow_all_ || filter_.pointers; }

  // --- Forward -------------------------------------------------------------------------------

  /// followCode from an instruction.
  void follow_instruction_from(const CodeUnit& u) {
    start_next_symbol(u);
    stack_.push_back(&u);
    drain_forward();
  }
  /// followCode from a data item's address.
  void follow_data_from(const CodeUnit& data, Address a) {
    start_next_symbol(data);
    follow_data(data, a);
    drain_forward();
  }
  /// followCode's start: the next symbol from just past the unit's first address.
  void start_next_symbol(const CodeUnit& u) {
    if (filter_.into_functions) return;
    const bool past_end = u.address.offset >= u.address.space->max_offset();  // AddressOutOfBoundsException
    advance_next_symbol(past_end ? std::nullopt : std::optional<Address>(Address{u.address.space, u.address.offset + 1}));
  }
  /// getNextSymbolAddress into the cache: kept while the flow hasn't passed it, looked up again
  /// once it has; none once there's none, for good; unknown again for a flow that doesn't fall
  /// through.
  void advance_next_symbol(std::optional<Address> at) {
    if (!at) {
      next_kind_ = NextSymbol::Unknown;
      return;
    }
    if (next_kind_ == NextSymbol::None) return;
    if (next_kind_ == NextSymbol::Unknown || next_symbol_ < *at) {
      const std::optional<Address> found = next_symbol_from(*at);
      next_kind_ = found ? NextSymbol::At : NextSymbol::None;
      if (found) next_symbol_ = *found;
    }
  }
  /// getSymbolIterator(at, true)'s first symbol, if it's in `at`'s space and memory.
  [[nodiscard]] std::optional<Address> next_symbol_from(Address at) const {
    if (filter_.next_symbol) return filter_.next_symbol(at);
    const auto it = c_.symbols_at.lower_bound(at);
    if (it == c_.symbols_at.end() || it->first.space != at.space || c_.block_at(it->first) == nullptr) return std::nullopt;
    return it->first;
  }
  void drain_forward() {
    // Delay slots join the set at the end, so a branch into one is still followed.
    AddressSet delay;
    while (!stack_.empty()) {
      const CodeUnit* u = stack_.back();
      stack_.pop_back();
      if (set_.contains(u->address)) continue;
      const CodeUnit* in = u;
      const int depth = delay_slot_depth(*u);
      for (int i = 0; i < depth && in != nullptr; ++i) {
        in = next_instruction(*in);
        if (in != nullptr) delay.add(in->address, in->end());
      }
      set_.add(u->address, u->end());
      follow_instruction(*u);
    }
    set_.add(delay);
  }
  [[nodiscard]] bool is_function(Address a) const {
    if (filter_.is_function) return filter_.is_function(a);
    const auto at = c_.symbols_at.find(a);
    return at != c_.symbols_at.end() && std::ranges::any_of(at->second, [&](const program::Symbol* s) { return s->type == c_.symbols->function_type; });
  }
  /// followInstruction.
  void follow_instruction(const CodeUnit& u) {
    if (auto it = c_.refs->from().find(u.address); it != c_.refs->from().end()) {
      for (const program::Reference& r : it->second) {
        if (!c_.kind(r.type).flow() || !should_follow(r.type)) continue;
        if (filter_.same_space && r.to.space != u.address.space) continue;
        if (!filter_.into_functions && is_function(r.to)) continue;
        if (const CodeUnit* next = c_.defined_containing(r.to)) {
          if (next->is_instruction()) {
            stack_.push_back(next);
          } else if (filter_.data) {
            follow_data(*next, r.to);
          }
        } else if (filter_.data && c_.block_at(r.to) != nullptr) {
          set_.add(r.to);  // undefined bytes: a one-byte code unit
        }
      }
    }
    const std::optional<Address> fall = fall_through(u);
    // A fall-through stops at a function only where it's the next symbol the cache holds, so one
    // reached past a symbol the flow has gone beyond (a branch back) runs on into it.
    if (!filter_.into_functions) {
      advance_next_symbol(fall);
      if (fall && next_kind_ == NextSymbol::At && next_symbol_ == *fall && is_function(*fall)) return;
    }
    if (fall && (!filter_.same_space || fall->space == u.address.space)) {
      if (const CodeUnit* next = instruction_at(*fall)) stack_.push_back(next);
    }
  }
  /// followData.
  void follow_data(const CodeUnit& data, Address a) {
    if (set_.contains(a)) return;
    const Primitive p = primitive_at(c_, data, a.offset - data.address.offset);
    if (follow_pointers() && program::is_pointer(*c_.types, p.type)) {
      // Data references to instructions, else the pointer's value.
      bool found = false;
      if (auto it = c_.refs->from().find(a); it != c_.refs->from().end()) {
        for (const program::Reference& r : it->second) {
          if (c_.kind(r.type).data) found = push_instruction(r.to) || found;
        }
      }
      if (!found) {
        const program::DefinedData value{p.address, p.type, p.length};
        if (const auto to = program::pointer_value(*c_.program, *c_.types, *c_.settings, value)) push_instruction(*to);
      }
    }
    set_.add(a, std::max(a, p.end()));
  }
  bool push_instruction(Address a) {
    const CodeUnit* u = instruction_at(a);
    if (u == nullptr) return false;
    stack_.push_back(u);
    return true;
  }

  // --- Backward ------------------------------------------------------------------------------

  /// followCodeBack from an instruction.
  void follow_instruction_to(const CodeUnit& u) {
    stack_.push_back(&u);
    drain_backward();
  }
  /// followCodeBack from a data item's address.
  void follow_data_to(const CodeUnit& data, Address a) {
    follow_data_back(data, a);
    // Keep the address, if no pointer there put it in the flow.
    if (!set_.contains(a)) set_.add(a);
    drain_backward();
  }
  void drain_backward() {
    while (!stack_.empty()) {
      const CodeUnit* u = stack_.back();
      stack_.pop_back();
      if (!u->is_instruction()) {
        follow_data_back(*u, u->address);
        continue;
      }
      if (const CodeUnit* adjusted = adjusted_instruction(*u)) follow_instruction_back(*adjusted);
    }
  }
  /// getAdjustedInstruction: the instruction and its delay slots join the set; from a delay
  /// slot, the flow goes on from the instruction it belongs to.
  const CodeUnit* adjusted_instruction(const CodeUnit& current) {
    if (set_.contains(current.address)) return nullptr;
    const CodeUnit* instr = &current;
    while (in_delay_slot(*instr)) {
      const auto from = fall_from(*instr);
      if (!from) {
        set_.add(instr->address, current.end());
        break;
      }
      const CodeUnit* before = instruction_containing(*from);
      if (before == nullptr) break;
      instr = before;
    }
    const CodeUnit* first = instr;
    Address end = instr->end();
    for (int i = delay_slot_depth(*first); i > 0; --i) {
      instr = next_instruction(*instr);
      if (instr == nullptr) break;
      end = instr->end();
    }
    set_.add(first->address, end);
    return first;
  }
  /// getFlowsAndPointersToInstruction.
  std::vector<Address> flows_to(const CodeUnit& u) {
    std::vector<Address> out;
    auto it = c_.refs_to().find(u.address);
    if (it == c_.refs_to().end()) return out;
    for (const XRef& x : it->second) {
      if (x.ref == nullptr) continue;
      const RefKind k = c_.kind(x.ref->type);
      if (follow_pointers() && k.data) {
        const CodeUnit* data = c_.defined_containing(x.from);
        if (data == nullptr || data->is_instruction()) continue;
        if (program::is_pointer(*c_.types, primitive_at(c_, *data, x.from.offset - data->address.offset).type)) out.push_back(x.from);
      } else if (k.flow() && should_follow(x.ref->type)) {
        out.push_back(x.from);
      }
    }
    return out;
  }
  /// followInstructionBack.
  void follow_instruction_back(const CodeUnit& u) {
    for (const Address& from : flows_to(u)) {
      const CodeUnit* next = c_.defined_containing(from);
      if (next == nullptr) continue;
      if (next->is_instruction()) {
        stack_.push_back(next);
      } else if (program::is_pointer(*c_.types, primitive_at(c_, *next, from.offset - next->address.offset).type)) {
        follow_data_back(*next, from);
      }
    }
    flows_to_preceding_delay_slots(u);
    if (const auto from = fall_from(u)) {
      if (const CodeUnit* next = instruction_at(*from)) stack_.push_back(next);
    }
  }
  /// getFlowsToPreceedingDelaySlots: flows directly into the delay slots before this.
  void flows_to_preceding_delay_slots(const CodeUnit& u) {
    const std::uint64_t alignment = static_cast<std::uint64_t>(std::max(1, c_.instructions->alignment()));
    std::vector<const CodeUnit*> held;
    const CodeUnit* instr = &u;
    bool in_delay = false;
    do {
      if (instr->address.offset < alignment) return;
      instr = instruction_containing(Address{instr->address.space, instr->address.offset - alignment});
      if (instr == nullptr) break;
      in_delay = in_delay_slot(*instr);
      if (!in_delay) break;
      // Held until one of them has a flow into it.
      held.push_back(instr);
      bool found = false;
      for (const Address& from : flows_to(*instr)) {
        const CodeUnit* at = c_.defined_containing(from);
        if (at != nullptr && at->address == from) {
          stack_.push_back(at);
          found = true;
        }
      }
      if (found) {
        for (const CodeUnit* d : held) set_.add(d->address, d->end());
        held.clear();
      }
    } while (in_delay);
  }
  /// followDataBack.
  void follow_data_back(const CodeUnit& data, Address a) {
    if (set_.contains(a)) return;
    const Primitive p = primitive_at(c_, data, a.offset - data.address.offset);
    if (program::is_pointer(*c_.types, p.type)) set_.add(p.address, p.end());
    auto it = c_.refs_to().find(a);
    if (it == c_.refs_to().end()) return;
    for (const XRef& x : it->second) {
      if (x.ref == nullptr || x.ref->type != indirection_) continue;
      if (const CodeUnit* from = instruction_containing(x.from)) stack_.push_back(from);
    }
  }

  Context& c_;
  ListingModel::FlowFilter filter_;
  bool follow_all_ = true;
  int computed_call_ = -1, conditional_call_ = -1, unconditional_call_ = -1;
  int computed_jump_ = -1, conditional_jump_ = -1, unconditional_jump_ = -1;
  int indirection_ = -1, fall_through_ = -1;
  AddressSet set_;
  std::vector<const CodeUnit*> stack_;
  /// FollowFlow's nextSymbolAddr: null, an address, or NO_ADDRESS.
  enum class NextSymbol : std::uint8_t { Unknown, At, None };
  NextSymbol next_kind_ = NextSymbol::Unknown;
  Address next_symbol_;
};

}  // namespace

AddressSet ListingModel::flows_from(const AddressSet& start, const FlowFilter& filter) { return FollowFlow(*ctx_, filter).run(start, true); }

AddressSet ListingModel::flows_to(const AddressSet& start, const FlowFilter& filter) { return FollowFlow(*ctx_, filter).run(start, false); }

Address ListingModel::unit_end(Address a) const {
  const CodeUnit* u = ctx_->defined_containing(a);
  return u != nullptr ? u->end() : a;
}

AddressSet ListingModel::memory() const {
  AddressSet out;
  for (const program::MemoryBlock* b : ctx_->blocks) out.add(b->start, b->end());
  return out;
}

std::optional<Address> ListingModel::fall_through(Address a) const {
  const CodeUnit* u = ctx_->defined_containing(a);
  if (u == nullptr || !u->is_instruction()) return std::nullopt;
  FollowFlow flow(*ctx_, {});
  return flow.falls_to(*u);
}

std::optional<ListingModel::RegisterScope> ListingModel::register_scope(Address at, std::string_view name) {
  Context& c = *ctx_;
  const program::RegisterModel& regs = c.program->registers();
  const program::Register* reg = regs.find(name);
  const CodeUnit* start = c.defined_containing(at);
  if (reg == nullptr || start == nullptr || !start->is_instruction() || start->stored == nullptr) return std::nullopt;
  // getRegisterSet: the register, its parents, and its children's whole families.
  const auto& all = regs.all();
  std::vector<int> family;
  const int self = static_cast<int>(reg - all.data());
  for (int i = all[static_cast<std::size_t>(self)].parent; i >= 0; i = all[static_cast<std::size_t>(i)].parent) family.push_back(i);
  for (std::vector<int> todo{self}; !todo.empty();) {
    const int k = todo.back();
    todo.pop_back();
    family.push_back(k);
    for (std::size_t j = 0; j < all.size(); ++j) {
      if (all[j].parent == k) todo.push_back(static_cast<int>(j));
    }
  }
  const auto in_family = [&](const lang::PcodeVarnode& v) {
    return std::ranges::any_of(family, [&](int i) {
      const program::Register& r = all[static_cast<std::size_t>(i)];
      return r.space != nullptr && r.space->name == v.space && r.offset == v.offset && (r.num_bytes == v.size || r.min_bytes() == v.size);
    });
  };
  const auto same = [](const lang::PcodeVarnode& a, const lang::PcodeVarnode& b) { return a.space == b.space && a.offset == b.offset && a.size == b.size; };
  // isWriteOnly: it writes the register (a result) and doesn't read it, or sets it whole: XORs it
  // with itself, extends into it, loads it.
  const auto write_only = [&](const CodeUnit& u) {
    if (u.stored == nullptr) return false;
    auto ops = c.instructions->pcode(*u.stored);
    if (!ops) return false;
    std::optional<lang::PcodeVarnode> vn;
    for (const lang::PcodeOpData& op : *ops) {
      if (op.output && in_family(*op.output)) {
        vn = *op.output;
        break;
      }
    }
    if (!vn) return false;
    for (auto it = ops->rbegin(); it != ops->rend(); ++it) {
      if (!it->output || !same(*it->output, *vn)) continue;
      if (it->opcode == "INT_XOR") {
        if (it->inputs.size() == 2 && same(it->inputs[0], it->inputs[1])) return true;
      } else if (it->opcode == "INT_ZEXT" || it->opcode == "INT_SEXT" || it->opcode == "LOAD") {
        return true;
      } else if (it->opcode == "COPY" && !it->inputs.empty()) {
        vn = it->inputs[0];
      }
    }
    // getInputObjects: what it reads of the register coming in, not what its own ops wrote first.
    std::vector<lang::PcodeVarnode> written;
    for (const lang::PcodeOpData& op : *ops) {
      for (const lang::PcodeVarnode& in : op.inputs) {
        if (in_family(in) && std::ranges::none_of(written, [&](const lang::PcodeVarnode& w) { return same(w, in); })) return false;
      }
      if (op.output) written.push_back(*op.output);
    }
    return true;
  };
  FollowFlow flow(c, {});
  // The function's body (none before its entry), else a hundred instructions of flow back.
  AddressSet within;
  if (const program::Function* f = c.function_containing(start->address)) {
    for (const auto& [first, last] : f->body) within.add(first, last);
    if (start->address < f->entry) {
      if (auto r = within.range_from(start->address); r && f->entry.offset > 0) {
        AddressSet before;
        before.add(r->first, std::min(r->last, Address{f->entry.space, f->entry.offset - 1}));
        within = std::move(before);
      }
    }
  } else {
    const CodeUnit* back = start;
    for (int count = 0; count < 100 && back != nullptr && !within.contains(back->address); ++count) {
      within.add(back->address, back->end());
      std::optional<Address> from = flow.fall_from(*back);
      if (!from) {
        auto to = c.refs_to().find(back->address);
        if (to == c.refs_to().end() || to->second.empty()) break;
        const XRef& first = to->second.front();
        if (first.ref == nullptr || flow.is_call(first.ref->type) || !first.from.valid()) break;
        from = first.from;
      }
      back = flow.instruction_holding(*from);
    }
  }
  if (within.empty()) return std::nullopt;
  RegisterScope scope;
  scope.reads.add(start->address, start->end());
  // setScopeBeforeInstruction: back along the flows into it to the writes that set it.
  const auto back_flows = [&](const CodeUnit& u, std::vector<Address>& stack) {
    if (auto to = c.refs_to().find(u.address); to != c.refs_to().end()) {
      for (const auto& src : to->second) {
        if (src.ref != nullptr && src.from.valid() && flow.is_flow(src.ref->type) && src.from < u.address) stack.push_back(src.from);
      }
    }
    if (auto from = flow.fall_from(u)) stack.push_back(*from);
  };
  const auto forward_flows = [&](const CodeUnit& u, std::vector<Address>& stack) {
    for (Address a : flow.flows(u)) stack.push_back(a);
    if (auto next = flow.falls_to(u)) stack.push_back(*next);
  };
  if (write_only(*start)) {
    scope.writes.add(start->address, start->end());
  } else {
    std::vector<Address> stack;
    back_flows(*start, stack);
    while (!stack.empty()) {
      const Address a = stack.back();
      stack.pop_back();
      if (!within.contains(a)) continue;
      within.remove(a, a);
      const CodeUnit* u = flow.instruction_starting(a);
      if (u == nullptr) continue;
      scope.reads.add(u->address, u->end());
      if (write_only(*u)) {
        scope.writes.add(u->address, u->end());
        continue;
      }
      back_flows(*u, stack);
    }
  }
  // setScopeAfterInstruction: on along its flows to where it's written again.
  std::vector<Address> stack;
  forward_flows(*start, stack);
  while (!stack.empty()) {
    const Address a = stack.back();
    stack.pop_back();
    if (!within.contains(a)) continue;
    within.remove(a, a);
    const CodeUnit* u = flow.instruction_starting(a);
    if (u == nullptr || write_only(*u)) continue;
    scope.reads.add(u->address, u->end());
    forward_flows(*u, stack);
  }
  return scope;
}

std::optional<Address> ListingModel::fall_from(Address a) const {
  const CodeUnit* u = ctx_->defined_containing(a);
  if (u == nullptr || !u->is_instruction()) return std::nullopt;
  FollowFlow flow(*ctx_, {});
  return flow.fall_from(*u);
}

AddressSet ListingModel::function_bodies(const AddressSet& start) const {
  // getFunctionsOverlapping: a function joins whole, when any of its body is in the set.
  AddressSet out;
  for (const auto& [address, b] : ctx_->functions->bodies()) {
    if (!start.intersects(b.first, b.last)) continue;
    for (const auto& [first, last] : b.function->body) out.add(first, last);
  }
  return out;
}

AddressSet ListingModel::forward_references(const AddressSet& start) const {
  const Context& c = *ctx_;
  AddressSet out;
  for (const AddressSet::Range& r : start.ranges()) {
    for (auto it = c.refs->from().lower_bound(r.first); it != c.refs->from().end() && it->first <= r.last; ++it) {
      // getCodeUnits: the units starting in the set.
      const CodeUnit* u = c.defined_containing(it->first);
      if (u != nullptr && u->address != it->first) continue;
      for (const program::Reference& ref : it->second) {
        if (is_memory(ref.to)) out.add(ref.to);
      }
    }
  }
  return out;
}

AddressSet ListingModel::back_references(const AddressSet& start) const {
  const Context& c = *ctx_;
  AddressSet out;
  for (const AddressSet::Range& r : start.ranges()) {
    for (auto it = c.refs_to().lower_bound(r.first); it != c.refs_to().end() && it->first <= r.last; ++it) {
      for (const XRef& x : it->second) {
        if (is_memory(x.from)) out.add(x.from);
      }
    }
  }
  return out;
}

AddressSet ListingModel::units_of(const AddressSet& start, UnitKind kind) const {
  const Context& c = *ctx_;
  AddressSet defined[2];  // instructions, data
  for (const AddressSet::Range& r : start.ranges()) {
    const auto& units = c.code->all();
    for (auto it = units.lower_bound(r.first); it != units.end() && it->first <= r.last; ++it) {
      defined[it->second.is_instruction() ? 0 : 1].add(it->first, it->second.end());
    }
  }
  if (kind == UnitKind::Instructions) return defined[0];
  if (kind == UnitKind::Data) return defined[1];
  AddressSet undefined = start;
  undefined.remove(defined[0]);
  undefined.remove(defined[1]);
  return undefined;
}

}  // namespace geryon::listing
