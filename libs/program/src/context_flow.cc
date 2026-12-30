#include "geryon/program/context_flow.hh"

#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <tuple>
#include <vector>

#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/registers.hh"

namespace geryon::program {

namespace {

ContextValue split(const RegisterValue& value) {
  const auto& bytes = value.bytes();
  const auto half = static_cast<std::ptrdiff_t>(bytes.size() / 2);
  return ContextValue{{bytes.begin(), bytes.begin() + half}, {bytes.begin() + half, bytes.end()}};
}

}  // namespace

bool ContextValue::has_any() const {
  return std::ranges::any_of(mask, [](std::uint8_t b) { return b != 0; });
}

ContextValue ContextValue::under(const ContextValue& over) const {
  ContextValue out = *this;
  for (std::size_t i = 0; i < out.mask.size(); ++i) {
    out.value[i] = static_cast<std::uint8_t>((out.value[i] & ~over.mask[i]) | (over.value[i] & over.mask[i]));
    out.mask[i] |= over.mask[i];
  }
  return out;
}

ContextValue context_value(const Register& reg, const Register& base, std::uint64_t value) {
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(reg.num_bytes), 0);
  for (std::size_t i = bytes.size(); i-- > 0; value >>= 8) bytes[i] = static_cast<std::uint8_t>(value);
  return split(RegisterValue::of(reg, base, bytes));
}

std::vector<std::uint32_t> context_words(const std::vector<std::uint8_t>& be) {
  std::vector<std::uint32_t> out((be.size() + 3) / 4, 0);
  for (std::size_t i = 0; i < be.size(); ++i) out[i / 4] |= static_cast<std::uint32_t>(be[i]) << (24 - 8 * (i % 4));
  return out;
}

namespace {

/// What flows of the context register and what doesn't (ContextFlow's two masks). They depend on
/// the language's registers alone, and the disassembler makes a ContextFlow at every step: they're
/// worked out once a language and register.
struct Masks {
  std::vector<std::uint8_t> flow, flowing;
};

Masks work_out_masks(const Program& program, const Register& reg) {
  Masks out;
  const auto size = static_cast<std::size_t>(reg.num_bytes);
  // AbstractProgramContext.initContextBitMasks walks the register from the top, each one's children
  // in Register.compareTo's order (by their lowest bit, then by width): a field marked not to flow
  // takes its bits out of the flowing mask and puts them in the non-flowing one, without looking
  // inside it, and any other puts its bits back in the flowing mask. So a flowing field that lies
  // inside one that doesn't (ARM's cond_full in condit) and sorts after it makes its bits both.
  out.flow.assign(size, 0xff);
  out.flowing.assign(size, 0);
  const std::vector<Register>& all = program.registers().all();
  const auto paint = [&](const Register& r, std::vector<std::uint8_t>& mask, bool on) {
    for (int bit = 0; bit < r.bit_length; ++bit) {
      const int from_lsb = r.lsb_in_base + bit;
      const auto byte = size - 1 - static_cast<std::size_t>(from_lsb / 8);
      if (byte >= size) continue;
      const auto b = static_cast<std::uint8_t>(1U << (from_lsb % 8));
      mask[byte] = static_cast<std::uint8_t>(on ? mask[byte] | b : mask[byte] & ~b);
    }
  };
  const auto visit = [&](const auto& self, int index) -> void {
    const Register& r = all[static_cast<std::size_t>(index)];
    if (!r.follows_flow) {
      paint(r, out.flow, false);
      paint(r, out.flowing, false);
      return;
    }
    paint(r, out.flowing, true);
    std::vector<int> children;
    for (std::size_t i = 0; i < all.size(); ++i) {
      if (all[i].parent == index) children.push_back(static_cast<int>(i));
    }
    std::ranges::stable_sort(children, [&](int a, int b) {
      const Register& x = all[static_cast<std::size_t>(a)];
      const Register& y = all[static_cast<std::size_t>(b)];
      return std::tie(x.lsb_in_base, x.bit_length) < std::tie(y.lsb_in_base, y.bit_length);
    });
    for (const int child : children) self(self, child);
  };
  for (std::size_t i = 0; i < all.size(); ++i) {
    if (&all[i] == &reg || all[i].name == reg.name) {
      visit(visit, static_cast<int>(i));
      break;
    }
  }
  return out;
}

const Masks& masks_for(const Program& program, const Register& reg) {
  // By the language (its description, which lives as long as the languages read, and its id) and
  // the register's name. Never forgotten: a few bytes a language.
  // Never destroyed: a decompiler's worker may still be opening, on its own thread, as the
  // process ends and its statics go.
  using Key = std::tuple<const void*, std::string, std::string>;
  static auto& mutex = *new std::mutex;
  static auto& known = *new std::map<Key, std::unique_ptr<const Masks>>;
  Key key{&program.language(), program.language_id(), reg.name};
  const std::scoped_lock lock(mutex);
  auto& held = known[std::move(key)];
  if (held == nullptr) held = std::make_unique<const Masks>(work_out_masks(program, reg));
  return *held;
}

}  // namespace

ContextFlow::ContextFlow(const Program& program, const Register* reg, const ProgramContext& context) : program_(&program), reg_(reg), context_(&context) {
  if (reg_ == nullptr) return;
  const Masks& masks = masks_for(program, *reg_);
  flow_mask_ = masks.flow;
  flowing_mask_ = masks.flowing;
}

ContextValue ContextFlow::empty() const { return {std::vector<std::uint8_t>(flow_mask_.size(), 0), std::vector<std::uint8_t>(flow_mask_.size(), 0)}; }

ContextValue ContextFlow::default_value(Address a) const {
  ContextValue out = empty();
  if (auto value = program_->default_context(*reg_, a)) {
    const auto& bytes = value->bytes();
    const std::size_t half = bytes.size() / 2;
    out.mask.assign(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(half));
    out.value.assign(bytes.begin() + static_cast<std::ptrdiff_t>(half), bytes.end());
  }
  return out;
}

const ContextValue* ContextFlow::held(Address a) const {
  auto it = held_.upper_bound(a);
  if (it == held_.begin()) return nullptr;
  --it;
  return it->first.space == a.space && a.offset <= it->second.last ? &it->second.value : nullptr;
}

std::optional<ContextValue> ContextFlow::stored_value(Address a) const {
  if (const ContextValue* value = held(a)) return *value;
  if (const auto value = context_->stored(*reg_, a)) return split(*value);
  return std::nullopt;
}

std::optional<ContextValue> ContextFlow::value(Address a) const {
  if (const ContextValue* value = held(a)) return *value;
  if (const auto found = context_->value(*reg_, a)) return split(*found);
  return std::nullopt;
}

void ContextFlow::hold(Address first, Address last, const ContextValue& value) {
  if (reg_ == nullptr) return;
  auto it = held_.upper_bound(first);
  if (it != held_.begin()) {
    Held& before = std::prev(it)->second;
    if (std::prev(it)->first.space == first.space && first.offset <= before.last) {
      if (last.offset < before.last) held_[Address{first.space, last.offset + 1}] = before;
      before.last = first.offset - 1;
    }
  }
  it = held_.lower_bound(first);
  while (it != held_.end() && it->first.space == first.space && it->first.offset <= last.offset) {
    if (last.offset < it->second.last) held_[Address{first.space, last.offset + 1}] = it->second;
    it = held_.erase(it);
  }
  held_[first] = Held{last.offset, value};
}

ContextValue ContextFlow::flow_part(const ContextValue& value) const {
  ContextValue out = value;
  for (std::size_t i = 0; i < out.mask.size(); ++i) {
    out.mask[i] &= flow_mask_[i];
    out.value[i] &= flow_mask_[i];
  }
  return out;
}

ContextValue ContextFlow::non_flow_part(const ContextValue& value) const {
  // getNonFlowValue: clears the flowing mask's bits, which isn't the same as keeping the
  // non-flowing ones (the constructor).
  ContextValue out = value;
  for (std::size_t i = 0; i < out.mask.size(); ++i) {
    out.mask[i] &= static_cast<std::uint8_t>(~flowing_mask_[i]);
    out.value[i] &= static_cast<std::uint8_t>(~flowing_mask_[i]);
  }
  return out;
}

void ContextFlow::flow_to(Address a, bool start) {
  if (reg_ == nullptr) return;
  ContextValue next = start ? empty() : flow_part(current_);
  if (const auto it = future_.find(a); it != future_.end()) {
    next = next.under(it->second);
    future_.erase(it);
  }
  const ContextValue defaults = default_value(a);
  ContextValue existing = disassembly_context(a, defaults);
  if (!start) existing = non_flow_part(existing);
  current_ = defaults.under(existing).under(next);
}

ContextValue ContextFlow::disassembly_context(Address a, const ContextValue& defaults) const {
  ContextValue existing = defaults;
  if (const std::optional<RegisterValue>& options = program_->disassembly_context(); options && options->bytes().size() == 2 * flow_mask_.size()) {
    const auto& bytes = options->bytes();
    const std::size_t half = bytes.size() / 2;
    existing = existing.under(ContextValue{std::vector<std::uint8_t>(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(half)),
                                           std::vector<std::uint8_t>(bytes.begin() + static_cast<std::ptrdiff_t>(half), bytes.end())});
  }
  if (const auto stored = stored_value(a)) existing = existing.under(*stored);
  return existing;
}

ContextValue ContextFlow::flow_value(Address dest, bool fall_through) const {
  if (reg_ == nullptr) return {};
  ContextValue next = current_.mask.empty() ? empty() : flow_part(current_);
  if (const auto it = future_.find(dest); it != future_.end()) next = next.under(it->second);
  const ContextValue defaults = default_value(dest);
  ContextValue existing = disassembly_context(dest, defaults);
  if (fall_through) existing = non_flow_part(existing);
  return defaults.under(existing.under(next));
}

void ContextFlow::copy_to_future(Address to) {
  if (reg_ == nullptr) return;
  set_future(to, flow_part(current_), false);
}

void ContextFlow::set_future(Address to, const ContextValue& value, bool wins) {
  const auto it = future_.find(to);
  if (it == future_.end()) {
    ContextValue start = empty();
    if (const auto stored = stored_value(to)) start = *stored;
    future_[to] = start.under(value);
  } else {
    it->second = wins ? it->second.under(value) : value.under(it->second);
  }
}

void ContextFlow::apply_commits(std::span<const lang::DecodedInstruction::ContextCommit> commits, Address at) {
  if (reg_ == nullptr) return;
  for (const lang::DecodedInstruction::ContextCommit& c : commits) {
    ContextValue change = empty();
    for (std::size_t i = 0; i < 4; ++i) {
      const auto byte = static_cast<std::size_t>(c.word) * 4 + i;
      if (byte >= change.mask.size()) break;
      change.mask[byte] = static_cast<std::uint8_t>(c.mask >> (24 - 8 * i));
      change.value[byte] = static_cast<std::uint8_t>(c.value >> (24 - 8 * i));
    }
    const Address to{at.space, c.address};
    if (to == at) {
      current_ = current_.under(change);
    } else {
      set_future(to, change, true);
    }
  }
}

std::vector<std::uint32_t> ContextFlow::words() const { return reg_ != nullptr ? context_words(current_.value) : std::vector<std::uint32_t>(); }

const ContextValue* ContextFlow::future(Address a) const {
  const auto it = future_.find(a);
  return it != future_.end() ? &it->second : nullptr;
}

void ContextFlow::reset() {
  future_.clear();
  held_.clear();
  current_ = {};
}

bool block_can_end(const Program& program, std::span<const std::byte> instruction) {
  const auto& properties = program.language_properties();
  const auto helper = properties.find("parallelInstructionHelperClass");
  if (helper == properties.end() || !helper->second.ends_with("HexagonParallelInstructionHelper") || instruction.size() < 2) return true;
  // End of packet has PP='11' or EE='00'.
  const int bits = (std::to_integer<int>(instruction[1]) & 0xc0) >> 6;
  return bits == 0 || bits == 3;
}

bool RepeatedBytes::exceeded(std::span<const std::byte> instruction) {
  if (limit_ <= 0) return false;
  const bool repeated = !instruction.empty() && std::ranges::all_of(instruction, [&](std::byte b) { return b == instruction.front(); });
  if (!repeated) {
    count_ = 0;
  } else if (value_ == instruction.front()) {
    if (++count_ > limit_) {
      count_ = 0;
      return true;
    }
  } else {
    value_ = instruction.front();
    count_ = 1;
  }
  return false;
}

}  // namespace geryon::program
