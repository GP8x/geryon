#include <algorithm>
#include <cstring>

#include "geryon/analysis/symbolic.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/references.hh"

namespace geryon::analysis {

using program::Address;

namespace {

constexpr int kReadRefLimit = 100;
constexpr int kTombstone = -2;  // a null in a Java map

/// Java's (value << (8 - size) * 8) >> ((8 - size) * 8), its shift count taken modulo 64.
std::uint64_t sign_extend(std::uint64_t value, int size) {
  const int shift = ((8 - size) * 8) & 63;
  return static_cast<std::uint64_t>(static_cast<std::int64_t>(value << shift) >> shift);
}

}  // namespace

const Vn* ValueMap::find(int space, std::uint64_t offset) const {
  if (entries_.empty()) return nullptr;
  const std::size_t mask = entries_.size() - 1;
  std::size_t i = static_cast<std::size_t>((offset ^ (static_cast<std::uint64_t>(space) << 40)) * 0x9E3779B97F4A7C15ULL >> 32) & mask;
  while (true) {
    const Entry& e = entries_[i];
    if (e.space == -1) return nullptr;
    if (e.space == space && e.offset == offset) return e.value.space == kTombstone ? nullptr : &e.value;
    i = (i + 1) & mask;
  }
}

void ValueMap::grow() {
  std::vector<Entry> old = std::move(entries_);
  entries_.assign(old.empty() ? 16 : old.size() * 2, Entry{});
  count_ = 0;
  for (const Entry& e : old) {
    if (e.space != -1) put(e.space, e.offset, e.value);
  }
}

void ValueMap::put(int space, std::uint64_t offset, const Vn& value) {
  if ((count_ + 1) * 4 > entries_.size() * 3) grow();
  const std::size_t mask = entries_.size() - 1;
  std::size_t i = static_cast<std::size_t>((offset ^ (static_cast<std::uint64_t>(space) << 40)) * 0x9E3779B97F4A7C15ULL >> 32) & mask;
  while (true) {
    Entry& e = entries_[i];
    if (e.space == -1) {
      e.space = space;
      e.offset = offset;
      e.value = value;
      ++count_;
      return;
    }
    if (e.space == space && e.offset == offset) {
      e.value = value;
      return;
    }
    i = (i + 1) & mask;
  }
}

void ValueMap::put_all(const ValueMap& other) {
  for (const Entry& e : other.entries_) {
    if (e.space != -1) put(e.space, e.offset, e.value);
  }
}

int VarnodeContext::make_space(Kind kind, const program::AddressSpace* real, int bits) {
  Space s;
  s.kind = kind;
  s.real = real;
  s.mask = bits >= 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << bits) - 1;
  if (real != nullptr) {
    s.word_size = real->word_size;
    s.mask = real->max_offset();
  }
  spaces_.push_back(s);
  return static_cast<int>(spaces_.size()) - 1;
}

VarnodeContext::VarnodeContext(Manager& manager, ContextEvaluator* evaluator)
    : manager_(manager), model_(manager.model()), program_(manager.program()), evaluator_(evaluator) {
  big_endian_ = program_.big_endian();
  pointer_bits_ = program_.pointer_size() * 8;
  (void)make_space(Kind::Constant, nullptr, 64);
  bad_space_ = make_space(Kind::Symbol, nullptr, pointer_bits_);
  bad_offset_space_ = make_space(Kind::Symbol, nullptr, pointer_bits_);
  suspect_space_ = make_space(Kind::Suspect, nullptr, 64);
  bad_ = make(bad_space_, 0, 0);
  memory_vals_.push_back(std::make_shared<ValueMap>());
  reg_vals_.push_back(std::make_shared<ValueMap>());
  temp_unique_vals_ = std::make_shared<ValueMap>();
  keep_temp_uniques_ = model_.sleigh().has_sections();
  const lang::CompilerSpecInfo& spec = program_.compiler_spec();
  if (!spec.stack_pointer.empty()) stack_reg_ = program_.registers().find(spec.stack_pointer);
  if (stack_reg_ != nullptr) {
    stack_names_.insert(stack_reg_->name);
    const auto& all = program_.registers().all();
    for (const program::Register& r : all) {
      for (int p = r.parent; p >= 0; p = all[static_cast<std::size_t>(p)].parent) {
        if (&all[static_cast<std::size_t>(p)] == stack_reg_) stack_names_.insert(r.name);
      }
    }
  }
}

int VarnodeContext::space_of(const program::AddressSpace* space) {
  const auto found = real_spaces_.find(space);
  if (found != real_spaces_.end()) return found->second;
  Kind kind = Kind::Other;
  switch (space->type) {
    case program::SpaceType::Constant: real_spaces_[space] = kConstantSpace; return kConstantSpace;
    case program::SpaceType::Ram: kind = Kind::Memory; break;
    case program::SpaceType::Register: kind = Kind::Register; break;
    case program::SpaceType::Unique: kind = Kind::Unique; break;
    case program::SpaceType::External: kind = Kind::External; break;
    default: break;
  }
  const int id = make_space(kind, space, space->bits);
  if (kind == Kind::External) external_space_ = id;
  real_spaces_[space] = id;
  return id;
}

int VarnodeContext::space_named(const std::string& name) {
  const auto found = named_spaces_.find(name);
  if (found != named_spaces_.end()) return found->second;
  const program::AddressSpace* space = program_.addresses().find(name);
  const int id = space != nullptr ? space_of(space) : bad_space_;
  named_spaces_[name] = id;
  return id;
}

int VarnodeContext::register_space(const program::Register& reg, std::optional<Address> at) {
  const auto key = std::pair(&reg, at);
  const auto found = register_spaces_.find(key);
  if (found != register_spaces_.end()) return found->second;
  // Not smaller than a pointer, so the offset can hold one.
  const int bits = std::clamp(reg.bit_length < pointer_bits_ ? pointer_bits_ : reg.bit_length, 8, 64);
  const int id = make_space(Kind::Symbol, nullptr, bits);
  spaces_[static_cast<std::size_t>(id)].reg = &reg;
  spaces_[static_cast<std::size_t>(id)].plain = !at.has_value();
  register_spaces_[key] = id;
  return id;
}

bool VarnodeContext::is_stack_symbolic(const Vn& v) const {
  const Space& s = space(v.space);
  return s.reg != nullptr && s.plain && stack_names_.contains(s.reg->name);
}

Address VarnodeContext::address_of(const Vn& v) const { return {space(v.space).real, v.offset}; }

std::uint64_t VarnodeContext::word_offset(const Vn& v) const { return v.offset / static_cast<std::uint64_t>(space(v.space).word_size); }

std::uint64_t VarnodeContext::next_offset(const Space& s, std::uint64_t offset, int i) const { return (offset + static_cast<std::uint64_t>(i)) & s.mask; }

const FlowInstruction* VarnodeContext::current_instruction() { return current_instruction_; }

const std::vector<Address>* VarnodeContext::known_flow_to(Address to) const {
  const auto it = flow_to_from_.find(to);
  return it != flow_to_from_.end() ? &it->second : nullptr;
}

void VarnodeContext::flow_to_address(Address from, Address to) {
  current_address_ = to;
  // flowToFromLists, which is filed by the address it came from when first seen.
  const auto it = flow_to_from_.find(to);
  if (it != flow_to_from_.end()) {
    it->second.push_back(from);
  } else {
    flow_to_from_[from].push_back(from);
  }
}

std::vector<Vn> VarnodeContext::vns(const program::VariableStorage& storage) {
  std::vector<Vn> out;
  for (const program::Varnode& v : storage.varnodes) out.push_back(make(space_of(v.address.space), v.address.offset, v.size));
  return out;
}

std::vector<Vn> VarnodeContext::return_varnodes(const program::Function* target) {
  const program::FunctionManager& functions = model_.functions();
  const program::PrototypeModel* fallback = functions.default_convention();
  if (target != nullptr) {
    if (target->custom_storage()) return vns(functions.return_value(*target).storage);
    const program::PrototypeModel* convention = functions.known_convention(*target);
    if (convention != nullptr && convention != fallback) {
      const program::VariableStorage storage = convention->return_location(program_.pointer_size());
      if (storage.kind == program::VariableStorage::Kind::Varnodes) return vns(storage);
    }
  }
  if (!ret_varnodes_) {
    const program::VariableStorage storage = fallback->return_location(program_.pointer_size());
    ret_varnodes_ = storage.kind == program::VariableStorage::Kind::Varnodes ? vns(storage) : std::vector<Vn>{};
  }
  return *ret_varnodes_;
}

std::vector<Vn> VarnodeContext::killed_varnodes(const program::Function* target) {
  const program::FunctionManager& functions = model_.functions();
  const auto list = [&](const program::PrototypeModel& convention) {
    std::vector<Vn> out;
    for (const program::Varnode& v : convention.killed_by_call()) out.push_back(make(space_of(v.address.space), v.address.offset, v.size));
    return out;
  };
  if (target != nullptr) {
    if (const program::PrototypeModel* convention = functions.known_convention(*target)) return list(*convention);
  }
  if (!killed_varnodes_) {
    std::vector<Vn> killed = list(*functions.default_convention());
    const std::vector<Vn> returns = return_varnodes(nullptr);
    std::erase_if(killed, [&](const Vn& v) { return std::ranges::any_of(returns, [&](const Vn& r) { return r.equals(v); }); });
    killed_varnodes_ = std::move(killed);
  }
  return *killed_varnodes_;
}

OptVn VarnodeContext::stack_varnode() {
  if (stack_reg_ == nullptr) return std::nullopt;
  return register_varnode(*stack_reg_);
}

Vn VarnodeContext::register_varnode(const program::Register& reg) { return Vn{space_of(reg.space), reg.offset, reg.min_bytes(), 0}; }

const program::Register* VarnodeContext::register_at(const Vn& varnode) const {
  const Space& s = space(varnode.space);
  if (s.real == nullptr || (s.kind != Kind::Register && s.kind != Kind::Memory)) return nullptr;
  return program_.registers().at(s.real, varnode.offset, varnode.size);
}

std::optional<std::int64_t> VarnodeContext::unknown(const Vn& v) {
  if (evaluator_ == nullptr) return std::nullopt;
  return evaluator_->unknown_value(*this, current_instruction_, v);
}

OptVn VarnodeContext::value(const OptVn& given, bool is_signed, bool use_evaluator) {
  if (!given) return std::nullopt;
  const Vn& varnode = *given;
  if (is_constant(varnode)) return varnode;
  OptVn found = is_unique(varnode) ? memory_value(*temp_unique_vals_, varnode, is_signed) : memory_value(temp_vals_, varnode, is_signed);
  if (found) {
    if (found->space == bad_space_) return std::nullopt;
    return found;
  }
  if (is_register(varnode)) {
    OptVn held = memory_value(reg_vals_, 0, varnode, is_signed);
    if (held) {
      if (is_plain_constant(*held)) {
        const std::uint64_t v = held->offset;
        const int size = held->size;
        // -1 and zero constants pulled from a register are suspect.
        if (v == ~std::uint64_t{0} || v == 0) {
          held = create_varnode(v, suspect_space_, size);
        } else if (is_signed) {
          held = create_varnode(sign_extend(v, size), held->space, size);
        }
      }
      if (held->space != bad_space_) return held;
    }
    return varnode;  // just the register, then: someone else will deal with it
  }
  const bool is_address = is_memory(varnode), symbolic = is_symbol(varnode);
  if (is_address || symbolic) {
    // Never trust a load from 0 or -1, even if it was written: it could be a null or a flag.
    if (is_address && (varnode.offset == 0 || varnode.offset == 0xffffffff || varnode.offset == ~std::uint64_t{0})) return std::nullopt;
    if (OptVn wrote = memory_value(memory_vals_, 0, varnode, is_signed)) {
      if (symbolic && is_constant(*wrote) && (wrote->offset == 0 || wrote->offset == ~std::uint64_t{0})) return std::nullopt;
      return wrote;
    }
    if (symbolic) return std::nullopt;
    Address addr = address_of(varnode);
    if (model_.instruction_over(addr)) hit_dest_ = true;
    // Don't trust any place with an external reference off it.
    const auto& from = model_.references().from();
    if (const auto refs = from.find(addr); refs != from.end() && !refs->second.empty() && refs->second.front().to.space->type == program::SpaceType::External) {
      const Address external = refs->second.front().to;
      return create_varnode(external.offset, space_of(external.space), 0);
    }
    const bool is_read_only = read_only(addr);
    if (!is_read_only && addr.space == current_address_.space) {
      const auto diff = static_cast<std::int64_t>(addr.offset - current_address_.offset);
      if ((diff < 0 || diff > 4096) && evaluator_ != nullptr && use_evaluator && !evaluator_->allow_access(*this, addr)) return std::nullopt;
    }
    const int size = varnode.size;
    if (size == 1 || size == 2 || size == 4 || size == 8) {
      const std::vector<std::uint8_t> bytes = model_.bytes(addr, size);
      if (static_cast<int>(bytes.size()) == size) {
        std::uint64_t v = 0;
        for (int i = 0; i < size; ++i) v |= std::uint64_t{bytes[static_cast<std::size_t>(i)]} << ((big_endian_ ? size - 1 - i : i) * 8);
        if (size == 4) v = sign_extend(v, 4);  // getInt(addr) & 0xffffffff is still an int
        if (v == 0) return std::nullopt;       // not even from read-only memory
        if (is_signed) v = sign_extend(v, size);
        // Constants from memory are suspect, unless it's read-only or the evaluator allows it.
        // Java's spaceId 0, the one createVarnode makes a constant of by createConstantVarnode.
        if (is_read_only || (evaluator_ != nullptr && use_evaluator && evaluator_->allow_access(*this, addr))) return create_constant(v, size);
        return create_varnode(v, suspect_space_, size);
      }
      // MemoryAccessException falls through.
    } else {
      return std::nullopt;
    }
  }
  // An assumed value for what's unknown?
  if (use_evaluator && evaluator_ != nullptr && !is_address) {
    if (!unknown(varnode) && !is_unique(varnode)) return varnode;
  }
  return std::nullopt;
}

OptVn VarnodeContext::assemble(const Vn* split, int size, bool is_signed) {
  std::uint64_t v = 0;
  const Vn& type = split[0];
  const int typesize = type.size;
  const bool is_const = is_plain_constant(type);
  if (!is_const && typesize != 0 && typesize != size) return std::nullopt;
  for (int i = 0; i < size; ++i) {
    const Vn& vb = split[i];
    if (vb.space != type.space) return std::nullopt;
    if (is_const) {
      v |= vb.offset << (((big_endian_ ? size - i - 1 : i) * 8) & 63);
    } else if (type.serial != vb.serial) {
      return std::nullopt;
    }
  }
  if (is_const) {
    if (size != 0 && is_signed) v = sign_extend(v, size);
    return create_constant(v, size);
  }
  if (is_signed && typesize != 0 && typesize < 8) return create_varnode(sign_extend(type.offset, size), type.space, type.size);
  return type;
}

OptVn VarnodeContext::memory_value(const ValueMap& store, const Vn& varnode, bool is_signed) {
  const int size = varnode.size;
  if (size <= 0 || store.empty()) return std::nullopt;
  const Space& s = space(varnode.space);
  Vn small[16];
  std::vector<Vn> large;
  Vn* split = small;
  if (size > 16) {
    large.resize(static_cast<std::size_t>(size));
    split = large.data();
  }
  for (int i = 0; i < size; ++i) {
    const Vn* v = store.find(varnode.space, next_offset(s, varnode.offset, i));
    if (v == nullptr) return std::nullopt;
    split[i] = *v;
  }
  return assemble(split, size, is_signed);
}

OptVn VarnodeContext::memory_value(const Layers& store, std::size_t backup, const Vn& varnode, bool is_signed) {
  const int size = varnode.size;
  if (size <= 0) return std::nullopt;
  const Space& s = space(varnode.space);
  Vn small[16];
  std::vector<Vn> large;
  Vn* split = small;
  if (size > 16) {
    large.resize(static_cast<std::size_t>(size));
    split = large.data();
  }
  for (int i = 0; i < size; ++i) {
    const std::uint64_t at = next_offset(s, varnode.offset, i);
    bool hit = false;
    for (std::size_t layer = store.size() - backup; layer-- > 0;) {
      if (const Vn* v = store[layer]->find(varnode.space, at)) {
        split[i] = *v;
        hit = true;
        break;
      }
    }
    if (!hit) return std::nullopt;
  }
  return assemble(split, size, is_signed);
}

void VarnodeContext::put_memory_value(ValueMap& top, const Vn& out, const Vn& value) {
  const int len = out.size;
  const Space& s = space(out.space);
  if (len == 1 || value.space == kTombstone || !is_plain_constant(value)) {
    for (int i = 0; i < len; ++i) top.put(out.space, next_offset(s, out.offset, i), value);
    return;
  }
  for (int i = 0; i < len; ++i) {
    const std::uint64_t part = i < 8 ? value.offset >> (((big_endian_ ? len - 1 - i : i) * 8) & 63) : value.offset >> (((big_endian_ ? len - 1 - i : i) * 8) & 63);
    top.put(out.space, next_offset(s, out.offset, i), create_constant(part, 1));
  }
}

bool VarnodeContext::read_only(Address addr) {
  const program::MemoryBlock* block = program_.block_at(addr);
  if (block == nullptr || (block->flags & program::MemoryBlock::Write) != 0) return false;
  // If the block says read-only, check the references.
  const auto& to = model_.references().to();
  const auto sources = to.find(addr);
  if (sources == to.end()) return true;
  int count = 0;
  for (const program::ReferenceTable::Source& source : sources->second) {
    if (count++ >= kReadRefLimit) break;
    if (program::is_write_ref_type(model_.ref_type_name(source.type))) return false;
  }
  return true;
}

// createVarnode: given the constant space's own id (not Java's literal 0), the value is kept
// whole, as getTruncatedAddress keeps it in the 64-bit signed constant space: a byte signed from
// a register stays -1, where createConstantVarnode's cache would give 0xff.
Vn VarnodeContext::create_varnode(std::uint64_t value, int space_id, int size) {
  if (space_id == bad_space_) return make(bad_space_, 0, size);
  const Space& s = space(space_id);
  return make(space_id, (value * static_cast<std::uint64_t>(s.word_size)) & s.mask, size);
}

Vn VarnodeContext::create_constant(std::uint64_t value, int size) { return make(kConstantSpace, size == 1 ? value & 0xff : value, size); }

void VarnodeContext::put_value(const std::optional<Vn>& given, OptVn result, bool must_clear) {
  if (!given) return;
  const Vn& out = *given;
  if (!result) {
    put_value(out, bad_, false);
    return;
  }
  const bool symbolic = is_symbol(out);
  if ((is_memory(out) || symbolic) && !is_register(out)) {
    note_set(out, current_address_);
    // Not into a bad address space: values could come out of another bad offset.
    if (symbolic && out.space == bad_offset_space_) return;
    put_memory_value(*memory_vals_.back(), out, *result);
    return;
  }
  // Never store an unknown unique.
  if (is_unique(*result)) result.reset();
  if (is_unique(out)) {
    if (must_clear) result.reset();
    put_memory_value(*temp_unique_vals_, out, result ? *result : Vn{kTombstone, 0, 0, 0});
  } else {
    if (result) {
      if (result->space == bad_space_) {
        // Worth tracking as a space of its own, with stores and loads off it?
        const program::Register* reg = register_at(out);
        if (reg != nullptr && (reg->bit_length > 8 || reg->parent >= 0)) result = create_varnode(0, register_space(*reg, current_address_), out.size);
      }
      note_set(out, current_address_);
    }
    put_memory_value(temp_vals_, out, result ? *result : Vn{kTombstone, 0, 0, 0});
  }
  if (must_clear) clear_vals_.push_back(out);
}

void VarnodeContext::propagate_results(bool clear_context) {
  for (const Vn& node : clear_vals_) {
    if (const program::Register* reg = register_at(node)) clear_register(*reg);
  }
  reg_vals_.back()->put_all(temp_vals_);
  if (clear_context) {
    if (!keep_temp_uniques_) temp_unique_vals_ = std::make_shared<ValueMap>();
    temp_vals_ = ValueMap{};
    clear_vals_.clear();
  }
}

void VarnodeContext::note_set(const Vn& node, Address at) {
  const VnKey key{node.space, node.offset, node.size};
  last_set_[key] = at;
  all_last_set_[key].add(at);
  // A register's last set is its parent's too, but for really large ones.
  if (is_register_kind(node) && node.size <= 8) {
    const program::Register* reg = register_at(node);
    if (reg == nullptr || reg->parent < 0) return;
    const program::Register& parent = program_.registers().all()[static_cast<std::size_t>(reg->parent)];
    if (parent.bit_length <= 64) note_set(register_varnode(parent), at);
  }
}

std::optional<Address> VarnodeContext::last_set(const Vn& varnode) const {
  const auto it = last_set_.find({varnode.space, varnode.offset, varnode.size});
  return it != last_set_.end() ? std::optional(it->second) : std::nullopt;
}

std::optional<Address> VarnodeContext::last_set(const program::Register& reg, std::optional<std::uint64_t> value) {
  const Vn rvar = register_varnode(reg);
  if (auto at = last_set(rvar)) return at;
  const auto all = all_last_set_.find({rvar.space, rvar.offset, rvar.size});
  if (all == all_last_set_.end()) return std::nullopt;
  for (const program::AddressSet::Range& r : all->second.ranges()) {
    for (Address a = r.first;; ++a.offset) {
      if (const auto held = register_value_at(reg, a); held && (!value || *value == *held)) return a;
      if (a == r.last) break;
    }
  }
  return std::nullopt;
}

void VarnodeContext::flow_start(Address to) {
  current_address_ = to;
  if (!record_at_.empty() && record_at_.contains(to)) {
    start_states_[to] = reg_vals_;
    reg_vals_.push_back(std::make_shared<ValueMap>());
  }
}

OptVn VarnodeContext::start_register_varnode_value(const program::Register& reg, Address to, bool is_signed) {
  const auto kept = start_states_.find(to);
  const OptVn v = memory_value(kept != start_states_.end() ? kept->second : reg_vals_, 0, register_varnode(reg), is_signed);
  const int needed = reg.bit_length / 8;
  if (v && (v->size == needed || v->size == 0)) return v;
  return std::nullopt;
}

std::optional<std::uint64_t> VarnodeContext::register_value_at(const program::Register& reg, Address to) {
  const OptVn v = register_varnode_value(reg, to, false);
  if (!v || !is_constant(*v)) return std::nullopt;
  return v->offset;
}

OptVn VarnodeContext::register_varnode_value(const program::Register& reg, Address, bool is_signed) {
  const OptVn v = memory_value(reg_vals_, 0, register_varnode(reg), is_signed);
  const int needed = reg.bit_length / 8;
  if (v && (v->size == needed || v->size == 0)) return v;
  return std::nullopt;
}

Vn VarnodeContext::varnode(int space_id, std::uint64_t offset, int size) {
  const Space& s = space(space_id);
  return make(space_id, (offset * static_cast<std::uint64_t>(s.word_size)) & s.mask, size);
}

std::optional<std::int64_t> VarnodeContext::constant(const OptVn& v, bool use_evaluator) {
  if (!v) return std::nullopt;
  if (!is_constant(*v)) {
    if (!use_evaluator) return std::nullopt;
    return unknown(*v);
  }
  return static_cast<std::int64_t>(v->offset);
}

OptVn VarnodeContext::varnode(const Vn& space_vn, const OptVn& offset, int size) {
  if (!offset) return std::nullopt;
  int space_id = offset->space;
  std::uint64_t base = 0;
  if (is_register(*offset)) {
    const program::Register* reg = register_at(*offset);
    if (reg == nullptr) return std::nullopt;
    space_id = register_space(*reg);
  } else if (is_plain_constant(*offset) || is_suspect(*offset)) {
    base = offset->offset;
    space_id = static_cast<int>(space_vn.offset);
  } else if (is_symbolic(space_id)) {
    if (evaluator_ == nullptr) return std::nullopt;
    const auto assumed = unknown(*offset);
    base = offset->offset;
    if (assumed) {
      space_id = static_cast<int>(space_vn.offset);
      base += static_cast<std::uint64_t>(*assumed);
    }
  } else {
    return std::nullopt;
  }
  return varnode(space_id, base, size);
}

void VarnodeContext::copy(const Vn& out, const Vn& in, bool must_clear) {
  if (out.equals(in)) return;
  OptVn val = value(in, true);
  // Truncating a constant makes a new one of the proper size.
  if (val && in.size > out.size && is_constant(*val)) val = create_varnode(val->offset, val->space, out.size);
  if (is_register_kind(in) && is_register_kind(out) && must_clear) clear_vals_.push_back(out);
  put_value(out, val, must_clear);
}

OptVn VarnodeContext::add(const OptVn& a, const OptVn& b) {
  if (!a || !b) return std::nullopt;
  Vn val1 = *a, val2 = *b;
  if (is_constant(val1) || is_memory(val1)) std::swap(val1, val2);  // the constant the addend
  int space_id = val1.space;
  std::uint64_t base = 0;
  if (is_register(val1) && val1.equals(val2)) {
    // Adding a register and a register will fail.
  } else if (is_register(val1)) {
    const program::Register* reg = register_at(val1);
    if (reg == nullptr) return std::nullopt;
    space_id = register_space(*reg);
    if (const auto assumed = unknown(val1)) {
      base = static_cast<std::uint64_t>(*assumed);
      space_id = val2.space;
    }
  } else if (val1.space == bad_space_) {
    // Offsets from unknown things can go on.
    space_id = bad_offset_space_;
    if (const auto assumed = unknown(val1)) {
      base = static_cast<std::uint64_t>(*assumed);
      space_id = val2.space;
    }
  } else if (is_constant(val1)) {
    base = val1.offset;
    if (!is_suspect(val1)) space_id = val2.space;
  } else if (is_symbolic(space_id)) {
    base = val1.offset;
    if (const auto assumed = unknown(val1)) {
      if (is_register_kind(val2)) {
        const Space& s = space(space_id);
        const program::Register* reg2 = register_at(val2);
        if (s.reg != nullptr && s.reg == reg2) {
          // In effect a multiply by two, with the base register unknown anyway.
          base += static_cast<std::uint64_t>(*assumed) * 2;
          return create_constant(base, val1.size);
        }
      }
      return add(create_constant(static_cast<std::uint64_t>(*assumed), val1.size), val2);
    }
  } else {
    return std::nullopt;
  }
  const auto addend = constant(val2, false);
  if (!addend) return std::nullopt;
  const std::uint64_t result = (base + static_cast<std::uint64_t>(*addend)) & (~std::uint64_t{0} >> (((8 - val1.size) * 8) & 63));
  return create_varnode(result, space_id, val1.size);
}

OptVn VarnodeContext::and_(const OptVn& a, const OptVn& b) {
  if (!a || !b) return std::nullopt;
  Vn val1 = *a, val2 = *b;
  if (val1.equals(val2)) return val1;
  if (is_constant(val1) || is_memory(val1)) std::swap(val1, val2);
  int space_id = val1.space;
  std::uint64_t base = 0;
  if (is_register(val1)) {
    const program::Register* reg = register_at(val1);
    if (reg == nullptr) return std::nullopt;
    space_id = register_space(*reg);
  } else if (is_plain_constant(val1)) {
    base = val1.offset;
    if (!is_suspect(val1)) space_id = val2.space;
  } else if (is_symbolic(space_id)) {
    base = val1.offset;
    if (is_plain_constant(val2)) {
      const auto mask = static_cast<std::int64_t>(val2.offset);
      // It could be an alignment mask on an unknown register.
      if (((mask >> 1) << 1) != mask && ((mask >> 2) << 2) != mask) return std::nullopt;
    }
  } else if (is_external(space_id)) {
    return val1;  // can't mess with an external address
  } else {
    return std::nullopt;
  }
  const auto mask = constant(val2, false);
  if (!mask) return std::nullopt;
  const std::uint64_t result = (base & static_cast<std::uint64_t>(*mask)) & (~std::uint64_t{0} >> (((8 - val1.size) * 8) & 63));
  return create_varnode(result, space_id, val1.size);
}

OptVn VarnodeContext::or_(const OptVn& a, const OptVn& b) {
  if (!a || !b) return std::nullopt;
  Vn val1 = *a, val2 = *b;
  if (val1.equals(val2)) return val1;
  if (is_constant(val1) || is_memory(val1)) std::swap(val1, val2);
  int space_id = val1.space;
  const auto c2 = constant(val2, false);
  if (!c2) return std::nullopt;
  if (*c2 == 0) {
    if (!is_suspect(val2)) return val1;
    space_id = val2.space;
  }
  const auto c1 = constant(val1, true);
  if (!c1) return std::nullopt;
  return create_varnode(static_cast<std::uint64_t>(*c1 | *c2), space_id, val1.size);
}

OptVn VarnodeContext::left(const OptVn& a, const OptVn& b) {
  if (!a || !b) return std::nullopt;
  const auto c1 = constant(a, true);
  if (!c1) return std::nullopt;
  const auto c2 = constant(b, true);
  if (!c2) return std::nullopt;
  std::uint64_t result = static_cast<std::uint64_t>(*c1) << (*c2 & 63);
  result &= ~std::uint64_t{0} >> (((8 - a->size) * 8) & 63);
  return create_varnode(result, a->space, a->size);
}

OptVn VarnodeContext::subtract(const OptVn& a, const OptVn& b) {
  if (!a || !b) return std::nullopt;
  const Vn& val1 = *a;
  const Vn& val2 = *b;
  if (val1.equals(val2)) {
    if (is_bad_address(val1)) return val1;
    return create_varnode(0, kConstantSpace, val1.size > 0 ? val1.size : 1);
  }
  int space_id = val1.space;
  std::uint64_t base = 0;
  if (is_constant(val1)) {
    base = val1.offset;
    if (!is_suspect(val1)) space_id = val2.space;
  } else if (is_register(val1)) {
    const program::Register* reg = register_at(val1);
    if (reg == nullptr) return std::nullopt;
    space_id = register_space(*reg);
  } else if (is_symbolic(space_id)) {
    base = val1.offset;
    if (const auto assumed = unknown(val1)) return add(create_constant(static_cast<std::uint64_t>(*assumed), val1.size), val2);
  } else {
    return std::nullopt;
  }
  const auto c2 = constant(val2, false);
  if (!c2) return std::nullopt;
  const std::uint64_t result = (base - static_cast<std::uint64_t>(*c2)) & (~std::uint64_t{0} >> (((8 - val1.size) * 8) & 63));
  return create_varnode(result, space_id, val1.size);
}

OptVn VarnodeContext::extend_value(const Vn& out, const std::vector<Vn>& in, bool sign_extend_it) {
  OptVn val = value(in[0], sign_extend_it, true);
  if (!val) return std::nullopt;
  if (is_constant(*val) && in[0].size < out.size) {
    if (val->size <= 8) {
      const program::Scalar scalar(8 * val->size, val->offset, sign_extend_it);
      return create_varnode(static_cast<std::uint64_t>(scalar.get()), val->space, out.size);
    }
    return create_varnode(val->offset, val->space, out.size);
  }
  if (is_register_kind(*val) && val->size < out.size) {
    const program::Register* reg = register_at(*val);
    if (reg == nullptr) return std::nullopt;
    return create_varnode(0, register_space(*reg), out.size);
  }
  return val;
}

void VarnodeContext::clear_register(const program::Register& reg) {
  const Vn node = register_varnode(reg);
  put_memory_value(*reg_vals_.back(), node, create_varnode(0, register_space(reg, current_address_), node.size));
}

std::optional<std::uint64_t> VarnodeContext::register_value(const program::Register& reg) {
  const OptVn v = value(register_varnode(reg), false, false);
  if (v && is_constant(*v)) return v->offset;
  return std::nullopt;
}

std::optional<std::int64_t> VarnodeContext::register_value(const program::Register& reg, bool is_signed) {
  const OptVn v = value(register_varnode(reg), is_signed, false);
  if (v && is_constant(*v)) return static_cast<std::int64_t>(v->offset);
  return std::nullopt;
}

void VarnodeContext::set_register(const program::Register& reg, std::uint64_t v) {
  const Vn node = register_varnode(reg);
  put_value(node, create_constant(v, node.size), false);
  propagate_results(false);
}

void VarnodeContext::push_mem_state(bool save_temp_uniques) {
  reg_traces_.push_back(reg_vals_);
  reg_vals_.push_back(std::make_shared<ValueMap>());
  unique_traces_.push_back(save_temp_uniques ? std::make_shared<ValueMap>(*temp_unique_vals_) : std::make_shared<ValueMap>());
  Layers trace = memory_vals_;
  trace.push_back(std::make_shared<ValueMap>());
  mem_traces_.push_back(std::move(trace));
  memory_vals_.push_back(std::make_shared<ValueMap>());
  last_set_saves_.push_back(last_set_);
}

void VarnodeContext::pop_mem_state() {
  reg_vals_ = std::move(reg_traces_.back());
  reg_traces_.pop_back();
  memory_vals_ = std::move(mem_traces_.back());
  mem_traces_.pop_back();
  temp_unique_vals_ = std::move(unique_traces_.back());
  unique_traces_.pop_back();
  last_set_ = std::move(last_set_saves_.back());
  last_set_saves_.pop_back();
  temp_vals_ = ValueMap{};
  clear_vals_.clear();
}

}  // namespace geryon::analysis
