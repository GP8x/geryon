#include "geryon/analysis/blocks.hh"

#include <algorithm>
#include <deque>

#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

/// The primitive holding `a` in the data there, as far as what's referenced needs it.
Address primitive_at(const listing::ListingModel& model, const program::DefinedData& data, Address a) {
  const program::DataTypeRecord* type = model.types().find(data.type);
  const bool whole = type == nullptr || (type->kind != program::TypeKind::Composite && type->kind != program::TypeKind::Array);
  return whole ? data.address : a;
}

}  // namespace

const CodeBlock* SimpleBlockModel::remember(CodeBlock block) {
  const CodeBlock* kept = &blocks_.emplace_back(std::move(block));
  found_.add(kept, kept->first, kept->last);
  return kept;
}

const CodeBlock* SimpleBlockModel::made_up(Address a) { return remember({{a}, a, a}); }

bool SimpleBlockModel::has_symbol(Address a) const {
  if (model_.symbols_by_address().contains(a)) return true;
  return a.space->is_memory() && model_.references().to().contains(a);
}

bool SimpleBlockModel::has_end_of_block_flow(Address a) {
  const std::optional<std::string> flow = model_.flow_type_at(a);
  const auto& from = model_.references().from();
  const auto refs = from.find(a);
  if (basic_) {
    const program::FlowTypeInfo info = program::flow_type_info(flow.value_or(""));
    if (info.jump || info.terminal) return true;
    if (refs == from.end()) return false;
    return std::ranges::any_of(refs->second, [&](const program::Reference& r) {
      const program::FlowTypeInfo type = program::flow_type_info(model_.ref_type_name(r.type));
      return type.jump || type.terminal;
    });
  }
  if (flow != "FALL_THROUGH") return true;
  if (refs == from.end()) return false;
  return std::ranges::any_of(refs->second, [&](const program::Reference& r) { return program::is_flow_ref_type(model_.ref_type_name(r.type)); });
}

bool SimpleBlockModel::is_block_start(Address a, std::optional<Address> fall_from) {
  const auto offcut = [&](Address at) {
    if (at.offset == 0) return false;
    const auto holding = model_.instruction_over(Address{at.space, at.offset - 1});
    return holding && holding->offset + static_cast<std::uint64_t>(model_.instruction_length(*holding)) - 1 >= at.offset;
  };
  if (!fall_from) return !offcut(a);
  const auto previous = model_.instruction_over(*fall_from);
  if (!previous) return true;
  // Blocks don't start in a delay slot, but where nothing falls into it.
  if (model_.in_delay_slot(a)) return false;
  if (offcut(*previous)) return true;
  if (has_symbol(a)) return true;
  return !model_.fall_through(*previous) || has_end_of_block_flow(*previous);
}

int SimpleBlockModel::delay_slot_depth(Address a) {
  // getDelaySlotDepth: the slot's bytes parsed, whether or not instructions are laid down there;
  // getNext then takes what follows in the listing, wherever that is.
  const program::InstructionReader::Stored* stored = model_.instruction_reader().find(a);
  if (stored == nullptr) return 0;
  return model_.instruction_reader().delay_slot_depth(*stored);
}

const CodeBlock* SimpleBlockModel::make_block(Address at) {
  const Address begin = at;
  const auto last_of = [&](Address a) { return Address{a.space, a.offset + static_cast<std::uint64_t>(model_.instruction_length(a)) - 1}; };
  Address end = last_of(at);
  std::vector<Address> additional;
  // Past what falls through, until something starts a block.
  while (!has_end_of_block_flow(at)) {
    const auto fall = model_.fall_through(at);
    if (!fall || !model_.is_instruction(*fall) || has_symbol(*fall)) break;
    at = *fall;
    end = last_of(at);
  }
  const Address exit = at;
  // What's in delay slots goes with it.
  if (int slots = delay_slot_depth(at); slots != 0) {
    while (slots > 0) {
      const auto next = model_.next_instruction(at);
      if (!next) break;
      at = *next;
      --slots;
      end = last_of(at);
      if (has_symbol(at)) additional.push_back(at);
    }
  } else {
    // Labeled offcut instructions within the last one.
    const auto& symbols = model_.symbols_by_address();
    for (auto it = symbols.lower_bound(Address{exit.space, exit.offset + 1}); it != symbols.end() && it->first <= end; ++it) {
      if (model_.is_instruction(it->first) && last_of(it->first) > end) {
        additional.push_back(it->first);
        end = last_of(it->first);
      }
    }
  }
  CodeBlock block;
  block.starts.push_back(begin);
  block.starts.insert(block.starts.end(), additional.begin(), additional.end());
  block.first = begin;
  block.last = end;
  return remember(std::move(block));
}

const CodeBlock* SimpleBlockModel::block_at(Address a) {
  // The first block kept here, if it starts here.
  if (const CodeBlock* found = found_.first(a); found != nullptr && found->first == a) return found;
  if (a.space->type == program::SpaceType::External) {
    if (!include_externals_) return nullptr;
    CodeBlock block{{a}, a, a, true};
    return remember(std::move(block));
  }
  if (model_.is_instruction(a)) {
    if (is_block_start(a, model_.fall_from(a))) return make_block(a);
    if (model_.symbols_by_address().contains(a)) return first_containing(a);
    return nullptr;
  }
  if (const program::DefinedData* data = model_.defined_data_containing(a); data != nullptr && data->address == a) {
    return remember({{a}, a, Address{a.space, a.offset + static_cast<std::uint64_t>(data->length) - 1}});
  }
  return nullptr;
}

const CodeBlock* SimpleBlockModel::first_containing(Address a) {
  if (const CodeBlock* found = found_.first(a)) return found;
  if (a.space->type == program::SpaceType::External) return block_at(a);
  if (auto at = model_.instruction_over(a)) {
    Address current = *at;
    std::optional<Address> fall_from = model_.fall_from(current);
    while (!is_block_start(current, fall_from)) {
      // An invalid delay slot or an offcut instruction.
      if (!fall_from) {
        if (current.offset == 0) break;
        fall_from = Address{current.space, current.offset - 1};
      }
      const auto previous = model_.instruction_over(*fall_from);
      if (!previous) break;
      current = *previous;
      fall_from = model_.fall_from(current);
    }
    return make_block(current);
  }
  if (const program::DefinedData* data = model_.defined_data_containing(a)) return block_at(data->address);
  return nullptr;
}

std::string SimpleBlockModel::flow_type(const CodeBlock& block) {
  auto at = model_.instruction_over(block.last);
  if (at) {
    // Back to what's not in a delay slot.
    while (model_.in_delay_slot(*at)) {
      const auto fall = model_.fall_from(*at);
      if (!fall) break;
      const auto holding = model_.instruction_over(*fall);
      if (!holding) break;
      at = holding;
    }
    std::string flow = model_.flow_type_at(*at).value_or("INVALID");
    const program::FlowTypeInfo info = program::flow_type_info(flow);
    if (block.starts.size() > 1) {
      if (flow == "UNCONDITIONAL_CALL") return "CONDITIONAL_CALL";
      if (flow == "UNCONDITIONAL_JUMP") return "CONDITIONAL_JUMP";
      if (info.terminal) return "CONDITIONAL_TERMINATOR";
    } else if (flow == "FALL_THROUGH") {
      // The flow type of the first flow reference.
      const auto& from = model_.references().from();
      if (const auto refs = from.find(*at); refs != from.end()) {
        for (const program::Reference& r : refs->second) {
          std::string type = model_.ref_type_name(r.type);
          if (program::is_flow_ref_type(type)) return type;
        }
      }
    }
    return flow;
  }
  if (model_.defined_data_containing(block.first) != nullptr) return "INDIRECTION";
  return "INVALID";
}

int SimpleBlockModel::follow_indirection(const program::Reference& ref, const std::string& type, std::vector<BlockFlow>& out) {
  const Address addr = ref.to;
  const program::DefinedData* data = model_.defined_data_containing(addr);
  if (data == nullptr) return 0;
  const auto& from = model_.references().from();
  const auto refs = from.find(primitive_at(model_, *data, addr));
  if (refs == from.end()) return 0;
  int count = 0;
  for (const program::Reference& onward : refs->second) {
    const Address to = onward.to;
    // The destination's block is found now: an instruction's, else one made up where the
    // pointer goes (inside an instruction or data, or where nothing is).
    const CodeBlock* block = nullptr;
    if (to.space->is_memory()) {
      const auto unit = model_.defined_unit(to);
      if (unit && !unit->instruction && unit->first == to) continue;  // indirect defined data
      if (unit && unit->instruction && unit->first == to) block = first_containing(to);
    } else if (to.space->type == program::SpaceType::External) {
      if (!include_externals_) continue;
      block = first_containing(to);
    }
    if (block == nullptr) block = made_up(to);
    out.push_back({ref.from, to, type, block});
    ++count;
  }
  return count;
}

std::vector<BlockFlow> SimpleBlockModel::destinations(const CodeBlock& block) {
  std::vector<BlockFlow> out;
  if (block.first.space->type == program::SpaceType::External) return out;
  const auto& from = model_.references().from();
  const auto indirect_type = [&](Address a) { return program::flow_type_info(model_.flow_type_at(a).value_or("")).call ? "COMPUTED_CALL" : "COMPUTED_JUMP"; };
  int count = 0;
  for (auto it = from.lower_bound(block.first); it != from.end() && it->first <= block.last; ++it) {
    for (const program::Reference& ref : it->second) {
      const std::string type = model_.ref_type_name(ref.type);
      if (!program::is_flow_ref_type(type)) continue;
      if (type == "INDIRECTION") {
        int found = 0;
        if (!model_.instruction_over(ref.to)) found = follow_indirection(ref, indirect_type(it->first), out);
        if (found == 0) {
          out.push_back({it->first, ref.to, "INDIRECTION"});
          found = 1;
        }
        count += found;
      } else {
        out.push_back({it->first, ref.to, type});
        ++count;
      }
    }
  }
  // Implied indirection, with nothing else to go on.
  if (count == 0 && program::flow_type_info(flow_type(block)).computed) {
    auto at = model_.instruction_over(block.last);
    while (at && model_.in_delay_slot(*at)) {
      const auto fall = model_.fall_from(*at);
      if (!fall) break;
      at = model_.instruction_over(*fall);
    }
    if (at) {
      if (const auto refs = from.find(*at); refs != from.end()) {
        for (const program::Reference& ref : refs->second) follow_indirection(ref, indirect_type(*at), out);
      }
    }
  }
  // A single fall-through.
  if (const auto holding = model_.instruction_over(block.last)) {
    if (const auto next = model_.next_instruction(*holding)) {
      if (const auto fall = model_.fall_from(*next); fall && *fall <= block.last) out.push_back({*fall, *next, "FALL_THROUGH"});
    }
  }
  return out;
}

void SimpleBlockModel::follow_indirection_in(Address entry, Address from, std::vector<BlockFlow>& out) {
  const program::DefinedData* data = model_.defined_data_containing(from);
  if (data == nullptr) return;
  const auto& to = model_.references().to();
  const auto sources = to.find(primitive_at(model_, *data, from));
  if (sources == to.end()) return;
  for (const program::ReferenceTable::Source& s : sources->second) {
    const std::string type = model_.ref_type_name(s.type);
    if (type != "INDIRECTION" && type != "READ") continue;
    const std::optional<std::string> flow = model_.flow_type_at(s.from);
    if (!flow) continue;
    const program::FlowTypeInfo info = program::flow_type_info(*flow);
    if (type == "READ" && !info.computed) continue;
    out.push_back({s.from, entry, info.call ? "COMPUTED_CALL" : "COMPUTED_JUMP"});
  }
}

std::vector<BlockFlow> SimpleBlockModel::sources(const CodeBlock& block) {
  std::vector<BlockFlow> out;
  const bool instruction = model_.is_instruction(block.first);
  const auto& to = model_.references().to();
  for (const Address& entry : block.starts) {
    const auto refs = to.find(entry);
    if (refs == to.end()) continue;
    for (const program::ReferenceTable::Source& s : refs->second) {
      const std::string type = model_.ref_type_name(s.type);
      if (program::is_flow_ref_type(type)) {
        out.push_back({s.from, entry, type});
      } else if (instruction || block.first.space->type == program::SpaceType::External) {
        follow_indirection_in(entry, s.from, out);
      }
    }
  }
  if (instruction) {
    if (const auto fall = model_.fall_from(block.first)) out.push_back({*fall, block.first, "FALL_THROUGH"});
  }
  return out;
}

const CodeBlock* SimpleBlockModel::destination_of(const BlockFlow& flow) {
  if (flow.block != nullptr) return flow.block;
  if (const CodeBlock* found = first_containing(flow.to)) return found;
  return made_up(flow.to);
}

const CodeBlock* SimpleBlockModel::source_of(const BlockFlow& flow) {
  if (const CodeBlock* found = first_containing(flow.from)) return found;
  return made_up(flow.from);
}

SimpleBlockIterator::SimpleBlockIterator(SimpleBlockModel& blocks, AddressSet set) : blocks_(blocks), set_(std::move(set)), ranges_(set_.ranges()) {
  if (set_.empty()) return;
  next_addr_ = set_.first();
  next_ = blocks_.first_containing(*next_addr_);
  if (next_ != nullptr) {
    next_addr_ = next_->last;
    // Not a block of data, where a code unit of data (defined or not) starts it.
    listing::ListingModel& model = blocks_.listing();
    if (!model.is_instruction(next_->first)) {
      const auto unit = model.defined_unit(next_->first);
      if (unit ? unit->first == next_->first : model.index_of(next_->first).has_value()) next_ = nullptr;
    }
  }
}

const CodeBlock* SimpleBlockIterator::next() {
  if (next_ == nullptr) advance();
  const CodeBlock* out = next_;
  next_ = nullptr;
  return out;
}

void SimpleBlockIterator::advance() {
  if (!next_addr_) return;
  const auto at = blocks_.listing().next_instruction(*next_addr_);
  if (at && set_.contains(*at)) {
    if ((next_ = blocks_.block_at(*at)) != nullptr) {
      next_addr_ = next_->last;
      return;
    }
  }
  while (range_ < ranges_.size()) {
    const auto& range = ranges_[range_++];
    if (*next_addr_ >= range.first) continue;
    if ((next_ = first_in(range.first, range.last)) != nullptr) {
      next_addr_ = next_->last;
      return;
    }
  }
  next_ = nullptr;
}

const CodeBlock* SimpleBlockIterator::first_in(Address first, Address last) {
  listing::ListingModel& model = blocks_.listing();
  std::optional<Address> a = first;
  do {
    if (const CodeBlock* block = blocks_.first_containing(*a)) {
      if (model.is_instruction(block->first)) return block;
      a = block->last;
    }
    a = model.next_instruction(*a);
  } while (a && a->space == first.space && *a >= first && *a <= last);
  return nullptr;
}

namespace {

/// MultEntSubModel.getAddressSetContaining.
std::optional<Subroutine> subroutine_of(listing::ListingModel& model, Address addr) {
  if (addr.space->type == program::SpaceType::External) return std::nullopt;
  Subroutine sub;
  SimpleBlockModel blocks(model);
  std::deque<Address> todo{addr};
  std::deque<CodeBlock> sources;
  const auto add_sources = [&](const CodeBlock& block) {
    bool is_source = true, is_entry = false;
    for (const BlockFlow& flow : blocks.sources(block)) {
      is_source = false;
      const program::FlowTypeInfo info = program::flow_type_info(flow.type);
      if (info.jump || flow.type == "FALL_THROUGH") {
        // CodeBlockReference.getSourceAddress: the block's start.
        todo.push_back(blocks.source_of(flow)->starts.front());
      } else if (info.call) {
        is_entry = true;
      }
    }
    if (is_source || is_entry) sub.starts.push_back(block.first);
  };
  while (!todo.empty() || !sources.empty()) {
    // It's easiest to follow flow forwards; what's come from goes after.
    if (todo.empty()) {
      while (todo.empty() && !sources.empty()) {
        const CodeBlock block = std::move(sources.front());
        sources.pop_front();
        add_sources(block);
      }
      continue;
    }
    const Address a = todo.front();
    todo.pop_front();
    if (sub.body.contains(a)) continue;
    const CodeBlock* found = blocks.first_containing(a);
    if (found == nullptr || !model.is_instruction(found->first)) continue;
    const CodeBlock block = *found;
    sub.body.add(block.first, block.last);
    for (const BlockFlow& flow : blocks.destinations(block)) {
      const Address to = blocks.destination_block(flow).starts.front();
      if (!to.space->is_memory()) continue;
      if (program::flow_type_info(flow.type).jump) {
        todo.push_back(to);
      } else if (flow.type == "FALL_THROUGH") {
        todo.push_front(to);
      }
    }
    sources.push_back(block);
  }
  if (sub.body.empty()) return std::nullopt;
  if (sub.starts.empty()) sub.starts.push_back(sub.body.first());
  std::ranges::sort(sub.starts);  // CodeBlockImpl keeps them in order
  return sub;
}

}  // namespace

std::optional<Address> simple_undefined_entry(listing::ListingModel& model, Address location) {
  if (!model.instruction_over(location)) return std::nullopt;
  SimpleBlockModel blocks(model);
  const CodeBlock* block = blocks.first_containing(location);
  if (block == nullptr) return std::nullopt;
  AddressSet visited;
  visited.add(block->starts.front());
  std::deque<CodeBlock> work{*block};
  while (!work.empty()) {
    const CodeBlock current = std::move(work.front());
    work.pop_front();
    int count = 0;
    for (const BlockFlow& flow : blocks.sources(current)) {
      if (program::flow_type_info(flow.type).call || program::is_indirect_ref_type(flow.type)) continue;
      ++count;
      const CodeBlock* source = blocks.first_containing(flow.from);
      const Address start = source != nullptr ? source->starts.front() : flow.from;
      if (visited.contains(start)) continue;
      visited.add(start);
      if (source != nullptr) work.push_back(*source);
    }
    if (count == 0) return current.starts.front();
  }
  return std::nullopt;
}

std::optional<Address> isolated_undefined_entry(listing::ListingModel& model, Address location) {
  // IsolatedEntrySubModel.getFirstCodeBlockContaining: the MultEntSubModel subroutine, and with
  // one way in, that; else the first way in whose own part of it holds `location`.
  const std::optional<Subroutine> whole = subroutine_of(model, location);
  if (!whole) return std::nullopt;
  if (whole->starts.size() == 1) return whole->starts.front();
  for (const Address& start : whole->starts) {
    // getSubroutine: from this way in, by jumps and falls, up to the other ways in.
    SimpleBlockModel blocks(model);
    AddressSet body;
    std::vector<Address> todo{start};
    while (!todo.empty()) {
      const Address a = todo.back();
      todo.pop_back();
      if (body.contains(a) || (a != start && std::ranges::find(whole->starts, a) != whole->starts.end())) continue;
      if (!model.is_instruction(a)) continue;
      const CodeBlock* found = blocks.first_containing(a);
      if (found == nullptr) continue;
      const CodeBlock block = *found;
      body.add(block.first, block.last);
      for (const BlockFlow& flow : blocks.destinations(block)) {
        if (program::flow_type_info(flow.type).jump || flow.type == "FALL_THROUGH") todo.push_back(blocks.destination_block(flow).starts.front());
      }
    }
    if (body.contains(location)) return start;
  }
  return std::nullopt;
}

std::optional<Address> undefined_function_entry(listing::ListingModel& model, Address location) {
  if (auto entry = simple_undefined_entry(model, location)) return entry;
  return isolated_undefined_entry(model, location);
}

std::vector<Subroutine> subroutines_containing(listing::ListingModel& model, AddressSet set) {
  std::vector<Subroutine> out;
  // MultEntSubIterator: the first instruction left, and what's in its subroutine goes.
  while (!set.empty()) {
    Address addr = set.first();
    if (!model.is_instruction(addr)) {
      std::optional<Address> next = model.next_instruction(addr);
      while (next && !set.contains(*next)) next = model.next_instruction(*next);
      if (!next) break;
      set.remove(addr, *next);
      set.add(*next);
      addr = *next;
    }
    auto sub = subroutine_of(model, addr);
    if (!sub) {
      set.remove(addr, addr);
      continue;
    }
    set.remove(sub->body);
    out.push_back(std::move(*sub));
  }
  return out;
}

}  // namespace geryon::analysis
