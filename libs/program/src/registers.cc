#include "geryon/program/registers.hh"

#include <algorithm>
#include <array>
#include <charconv>
#include <cctype>
#include <limits>
#include <cstdint>
#include <iterator>
#include <optional>
#include <set>
#include <tuple>

namespace geryon::program {

namespace {

std::size_t mask_length(const Register& base) { return static_cast<std::size_t>((base.bit_length + 7) / 8); }

/// Bit `bit` (0 = least significant) of a big-endian field of `len` bytes at `at`.
bool get_bit(const std::vector<std::uint8_t>& b, std::size_t at, std::size_t len, int bit) {
  const auto i = static_cast<std::size_t>(bit);
  return ((b[at + len - i / 8 - 1] >> (i % 8)) & 1) != 0;
}

void set_bit(std::vector<std::uint8_t>& b, std::size_t at, std::size_t len, int bit) {
  const auto i = static_cast<std::size_t>(bit);
  b[at + len - i / 8 - 1] |= static_cast<std::uint8_t>(1u << (i % 8));
}

std::string lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

std::string upper(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return out;
}

/// new BigInteger(s, radix) as SleighLanguage reads <set val=>: hex after 0x, else decimal;
/// unparsable values are 0. Big-endian bytes.
std::vector<std::uint8_t> parse_big(std::string_view s) {
  int radix = 10;
  if (s.starts_with("0x") || s.starts_with("0X")) {
    s.remove_prefix(2);
    radix = 16;
  }
  std::vector<std::uint8_t> out;  // little-endian while building
  if (s.empty()) return {0};
  for (char c : s) {
    int d = -1;
    if (c >= '0' && c <= '9') d = c - '0';
    else if (radix == 16 && c >= 'a' && c <= 'f') d = c - 'a' + 10;
    else if (radix == 16 && c >= 'A' && c <= 'F') d = c - 'A' + 10;
    if (d < 0) return {0};
    unsigned carry = static_cast<unsigned>(d);
    for (auto& byte : out) {
      const unsigned v = byte * static_cast<unsigned>(radix) + carry;
      byte = static_cast<std::uint8_t>(v & 0xff);
      carry = v >> 8;
    }
    while (carry != 0) {
      out.push_back(static_cast<std::uint8_t>(carry & 0xff));
      carry >>= 8;
    }
  }
  std::ranges::reverse(out);
  return out.empty() ? std::vector<std::uint8_t>{0} : out;
}

}  // namespace

RegisterValue::RegisterValue(const Register& reg, const Register& base, std::span<const std::uint8_t> bytes)
    : reg_(&reg), base_(&base) {
  // RegisterValue.adjustBytes: stored values may predate a change of the base register's
  // size. Context values are left-justified, others right-justified.
  const std::size_t len = mask_length(base);
  const std::size_t old_size = bytes.size(), new_size = 2 * len;
  if (old_size == new_size) {
    bytes_.assign(bytes.begin(), bytes.end());
  } else {
    bytes_.assign(new_size, 0);
    const std::size_t old_field = old_size / 2, new_field = len;
    const std::size_t keep = old_size < new_size ? old_field : new_field;
    std::size_t old_val = old_field, new_val = new_field, old_mask = 0, new_mask = 0;
    if (!base.context) {
      old_val = old_size - keep;
      new_val = new_size - keep;
      old_mask = old_field - keep;
      new_mask = new_field - keep;
    }
    std::size_t fill = new_mask;
    for (std::size_t i = 0; i < keep; ++i) {
      const std::uint8_t m = bytes[old_mask++];
      if (m != 0xff) fill = 0;
      bytes_[new_val++] = bytes[old_val++] & m;
      bytes_[new_mask++] = m;
    }
    for (std::size_t i = 0; i < fill; ++i) bytes_[i] = 0xff;
  }
  apply_mask();
}

RegisterValue RegisterValue::of(const Register& reg, const Register& base, std::span<const std::uint8_t> value) {
  RegisterValue v;
  v.reg_ = &reg;
  v.base_ = &base;
  const std::size_t len = mask_length(base);
  v.bytes_.assign(2 * len, 0);
  for (int i = 0; i < reg.bit_length; ++i) set_bit(v.bytes_, 0, len, reg.lsb_in_base + i);
  // value << startBit, truncated to the base width, then masked.
  const std::size_t vlen = value.size();
  for (std::size_t i = 0; i < 8 * vlen; ++i) {
    const bool bit = ((value[vlen - i / 8 - 1] >> (i % 8)) & 1) != 0;
    const std::size_t to = i + static_cast<std::size_t>(reg.lsb_in_base);
    if (bit && to < 8 * len) set_bit(v.bytes_, len, len, static_cast<int>(to));
  }
  v.apply_mask();
  return v;
}

void RegisterValue::apply_mask() {
  const std::size_t len = mask_length(*base_);
  std::vector<std::uint8_t> mask(len, 0);
  for (int i = 0; i < reg_->bit_length; ++i) set_bit(mask, 0, len, reg_->lsb_in_base + i);
  for (std::size_t i = 0; i < len; ++i) {
    bytes_[i] &= mask[i];
    bytes_[len + i] &= mask[i];
  }
}

bool RegisterValue::has_value() const {
  const std::size_t len = bytes_.size() / 2;
  for (int i = 0; i < reg_->bit_length; ++i) {
    if (!get_bit(bytes_, 0, len, reg_->lsb_in_base + i)) return false;
  }
  return true;
}

bool RegisterValue::has_any_value() const {
  const std::size_t len = bytes_.size() / 2;
  return std::any_of(bytes_.begin(), bytes_.begin() + static_cast<std::ptrdiff_t>(len), [](std::uint8_t b) { return b != 0; });
}

RegisterValue RegisterValue::combine(const RegisterValue& other) const {
  RegisterValue out;
  out.reg_ = reg_ == other.reg_ ? reg_ : base_;
  out.base_ = base_;
  const std::size_t n = bytes_.size() / 2;
  out.bytes_.assign(other.bytes_.size(), 0);
  for (std::size_t i = 0; i < n; ++i) {
    const std::uint8_t m = other.bytes_[i];
    out.bytes_[n + i] = static_cast<std::uint8_t>((other.bytes_[n + i] & m) | (bytes_[n + i] & ~m));
    out.bytes_[i] = bytes_[i] | other.bytes_[i];
  }
  out.apply_mask();
  return out;
}

RegisterValue RegisterValue::as(const Register& reg) const {
  if (&reg == reg_) return *this;
  RegisterValue out = *this;
  out.reg_ = &reg;
  out.apply_mask();
  return out;
}

std::uint64_t RegisterValue::unsigned_value() const {
  return std::strtoull(unsigned_hex().c_str(), nullptr, 16);
}

std::string RegisterValue::unsigned_hex() const {
  const std::size_t len = bytes_.size() / 2;
  std::string out;
  constexpr char kHex[] = "0123456789abcdef";
  // Nibbles from the most significant down, skipping leading zeros.
  const int bits = reg_->bit_length;
  for (int nib = (bits + 3) / 4 - 1; nib >= 0; --nib) {
    int v = 0;
    for (int k = 3; k >= 0; --k) {
      const int bit = 4 * nib + k;
      v = (v << 1) | (bit < bits && get_bit(bytes_, len, len, reg_->lsb_in_base + bit) ? 1 : 0);
    }
    if (v != 0 || !out.empty()) out.push_back(kHex[v]);
  }
  return out.empty() ? "0" : out;
}

Result<RegisterModel> RegisterModel::build(const std::vector<lang::RegisterDef>& defs, const lang::ProcessorSpecInfo& pspec,
                                           const AddressFactory& factory) {
  RegisterModel m;
  std::optional<std::pair<const AddressSpace*, std::uint64_t>> context_address;
  auto put_name = [&](const std::string& name, int index) {
    m.names_[name] = index;
    m.names_[lower(name)] = index;
    m.names_[upper(name)] = index;
  };
  for (const lang::RegisterDef& d : defs) {
    Register r;
    r.name = d.name;
    r.space = factory.find(d.space);
    r.offset = d.offset;
    if (d.at_context_address) {
      if (!context_address) continue;  // no context register yet to attach to
      r.space = context_address->first;
      r.offset = context_address->second;
    }
    if (r.space == nullptr) continue;
    r.num_bytes = d.size;
    r.lsb = d.lsb;
    r.bit_length = d.bit_length;
    r.big_endian = d.big_endian;
    r.context = d.context;
    r.follows_flow = d.follows_flow;
    // Register's constructor drops the bytes no bit of the register touches.
    const int low_byte = r.lsb / 8;
    const int high_byte = (r.lsb + r.bit_length - 1) / 8;
    const int extra_low = low_byte;
    const int extra_high = r.num_bytes - high_byte - 1;
    if (extra_low > 0) {
      r.num_bytes -= extra_low;
      r.lsb -= extra_low * 8;
      if (!r.big_endian) r.offset += static_cast<std::uint64_t>(extra_low);
    }
    if (extra_high > 0) {
      r.num_bytes -= extra_high;
      if (r.big_endian) r.offset += static_cast<std::uint64_t>(extra_high);
    }
    // RegisterBuilder.addRegister: a register with the same bits as an earlier one is an alias.
    auto same = std::ranges::find_if(m.registers_, [&](const Register& o) {
      return o.space == r.space && o.offset == r.offset && o.lsb == r.lsb && o.bit_length == r.bit_length;
    });
    if (same != m.registers_.end()) {
      same->aliases.push_back(r.name);
      put_name(r.name, static_cast<int>(same - m.registers_.begin()));
      continue;
    }
    if (!context_address && r.context) context_address = std::pair(r.space, r.offset);
    m.registers_.push_back(std::move(r));
    put_name(m.registers_.back().name, static_cast<int>(m.registers_.size() - 1));
  }

  // computeRegisters: by increasing bit length, each register adopts the registers it
  // contains that have no parent yet; then bases and bit positions follow from the parents.
  const auto contains = [](const Register& parent, const Register& child) {
    if (parent.space != child.space) return false;
    if (child.offset < parent.offset ||
        child.offset + static_cast<std::uint64_t>(child.min_bytes()) > parent.offset + static_cast<std::uint64_t>(parent.min_bytes())) {
      return false;
    }
    return parent.lsb == 0 && parent.bit_length == parent.min_bytes() * 8;
  };
  std::vector<int> unprocessed(m.registers_.size());
  for (std::size_t i = 0; i < unprocessed.size(); ++i) unprocessed[i] = static_cast<int>(i);
  std::vector<int> adoptable;
  int size = 1;
  while (!unprocessed.empty()) {
    int next = std::numeric_limits<int>::max();
    std::vector<int> rest;
    for (int i : unprocessed) {
      Register& r = m.registers_[static_cast<std::size_t>(i)];
      if (r.bit_length == size) {
        std::vector<int> keep;
        for (int c : adoptable) {
          Register& child = m.registers_[static_cast<std::size_t>(c)];
          if (contains(r, child)) {
            child.parent = i;
            if (child.context) r.context = true;  // if my child is context, then so am I
          } else {
            keep.push_back(c);
          }
        }
        adoptable = std::move(keep);
        adoptable.push_back(i);
      } else {
        next = std::min(next, r.bit_length);
        rest.push_back(i);
      }
    }
    unprocessed = std::move(rest);
    size = next;
  }
  for (std::size_t i = 0; i < m.registers_.size(); ++i) {
    Register& r = m.registers_[i];
    int b = static_cast<int>(i);
    for (int depth = 0; m.registers_[static_cast<std::size_t>(b)].parent >= 0 && depth < 1024; ++depth) {
      b = m.registers_[static_cast<std::size_t>(b)].parent;
    }
    r.base = b;
    if (b == static_cast<int>(i)) continue;
    const Register& base = m.registers_[static_cast<std::size_t>(b)];
    if (r.big_endian) {
      const auto after = static_cast<int>((base.offset + static_cast<std::uint64_t>(base.num_bytes)) -
                                          (r.offset + static_cast<std::uint64_t>(r.num_bytes)));
      r.lsb_in_base = r.lsb + after * 8;
    } else {
      r.lsb_in_base = r.lsb + static_cast<int>(r.offset - base.offset) * 8;
    }
  }

  // <register_data>: renames, then aliases (SleighLanguage.read).
  for (const auto& [from, to] : pspec.renames) {
    if (m.names_.contains(to)) return fail(Errc::Parse, "error renaming register " + from + " to " + to);
    auto it = m.names_.find(from);
    if (it == m.names_.end()) return fail(Errc::Parse, "error renaming unknown register " + from);
    const int index = it->second;
    m.names_.erase(from);
    m.names_.erase(lower(from));
    m.names_.erase(upper(from));
    m.registers_[static_cast<std::size_t>(index)].name = to;
    put_name(to, index);
  }
  // RegisterManager's size map: registers from largest to smallest (stable), each claiming
  // (address, n) for n up to its byte size, so the smallest one wins; then the size-0
  // entries from smallest to largest, so the largest wins.
  std::vector<int> order(m.registers_.size());
  for (std::size_t i = 0; i < order.size(); ++i) order[i] = static_cast<int>(i);
  std::ranges::stable_sort(order, [&](int a, int b) {
    return m.registers_[static_cast<std::size_t>(a)].bit_length > m.registers_[static_cast<std::size_t>(b)].bit_length;
  });
  for (int i : order) {
    const Register& r = m.registers_[static_cast<std::size_t>(i)];
    if (r.context) continue;
    const int n = r.min_bytes();
    for (int k = 1; k <= n; ++k) {
      const std::uint64_t at = r.big_endian ? r.offset + static_cast<std::uint64_t>(n - k) : r.offset;
      m.by_size_[{r.space, at, k}] = i;
    }
  }
  for (auto it = order.rbegin(); it != order.rend(); ++it) {
    const Register& r = m.registers_[static_cast<std::size_t>(*it)];
    m.by_size_[{r.space, r.offset, 0}] = *it;
  }
  for (const auto& [name, alias] : pspec.aliases) {
    auto it = m.names_.find(name);
    if (it == m.names_.end() || m.names_.contains(alias)) continue;
    const int index = it->second;
    m.registers_[static_cast<std::size_t>(index)].aliases.push_back(alias);
    put_name(alias, index);
  }
  for (const std::string& name : pspec.hidden) {
    if (auto it = m.names_.find(name); it != m.names_.end()) m.registers_[static_cast<std::size_t>(it->second)].hidden = true;
  }
  if (auto it = m.names_.find(pspec.program_counter); it != m.names_.end()) m.program_counter_ = it->second;
  return m;
}

const Register* RegisterModel::at(const AddressSpace* space, std::uint64_t offset, int size) const {
  if (space != nullptr && space->is_overlay()) space = space->overlay_base;
  auto it = by_size_.find({space, offset, size < 0 ? 0 : size});
  return it == by_size_.end() ? nullptr : &registers_[static_cast<std::size_t>(it->second)];
}

const Register* RegisterModel::find(std::string_view name) const {
  auto it = names_.find(name);
  return it == names_.end() ? nullptr : &registers_[static_cast<std::size_t>(it->second)];
}

Result<std::vector<ContextDefault>> resolve_context_defaults(const RegisterModel& registers, const AddressFactory& factory,
                                                             const std::vector<lang::ContextSetting>& settings) {
  std::vector<ContextDefault> out;
  for (const lang::ContextSetting& s : settings) {
    const Register* reg = registers.find(s.name);
    if (reg == nullptr || reg->context != s.context) continue;
    const AddressSpace* space = factory.find(s.space);
    if (space == nullptr) continue;
    const Register& base = registers.base(*reg);
    ContextDefault d;
    d.reg = reg;
    d.value = RegisterValue::of(*reg, base, parse_big(s.value));
    d.space = space;
    d.first = s.first.value_or(0);
    d.last = s.last.value_or(space->max_offset());
    out.push_back(std::move(d));
  }
  return out;
}

namespace {

// What decides the order: spaces only have to stay apart, not mean anything.
std::tuple<int, std::uintptr_t> context_group(int base, const AddressSpace* space) {
  return {base, reinterpret_cast<std::uintptr_t>(space)};
}

}  // namespace

bool context_default_below(const ContextDefault& d, int base, const AddressSpace* space, std::uint64_t offset) {
  const auto group = context_group(d.reg->base, d.space), wanted = context_group(base, space);
  return group != wanted ? group < wanted : d.last < offset;
}

std::vector<ContextDefault> flatten_context_defaults(const std::vector<ContextDefault>& defaults) {
  std::vector<ContextDefault> out;
  std::set<std::tuple<int, std::uintptr_t>> done;
  for (const ContextDefault& lead : defaults) {
    if (!done.insert(context_group(lead.reg->base, lead.space)).second) continue;
    std::vector<const ContextDefault*> group;
    std::set<std::uint64_t> starts;
    for (const ContextDefault& d : defaults) {
      if (d.reg->base != lead.reg->base || d.space != lead.space) continue;
      group.push_back(&d);
      starts.insert(d.first);
      if (d.last != std::numeric_limits<std::uint64_t>::max()) starts.insert(d.last + 1);
    }
    for (auto start = starts.begin(); start != starts.end(); ++start) {
      const auto next = std::next(start);
      const std::uint64_t first = *start, last = next == starts.end() ? std::numeric_limits<std::uint64_t>::max() : *next - 1;
      std::optional<RegisterValue> acc;
      for (const ContextDefault* d : group) {
        if (first < d->first || first > d->last) continue;
        acc = acc ? acc->combine(d->value) : d->value;
      }
      if (acc) out.push_back(ContextDefault{lead.reg, *acc, lead.space, first, last});
    }
  }
  std::ranges::stable_sort(out, {}, [](const ContextDefault& d) { return std::tuple_cat(context_group(d.reg->base, d.space), std::tuple(d.first)); });
  return out;
}

std::optional<RegisterValue> processor_options_context(const RegisterModel& registers, const std::vector<std::string>& options) {
  std::optional<RegisterValue> out;
  for (const std::string& option : options) {
    const std::size_t eq = option.find('=');
    if (eq == std::string::npos) continue;
    std::string name = option.substr(0, eq), text = option.substr(eq + 1);
    const auto trim = [](std::string& t) {
      while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.erase(t.begin());
      while (!t.empty() && (t.back() == ' ' || t.back() == '\t')) t.pop_back();
    };
    trim(name);
    trim(text);
    const Register* field = registers.find(name);
    if (field == nullptr || !field->context || registers.is_base(*field)) continue;
    int base = 10;
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
      text = text.substr(2);
      base = 16;
    }
    std::uint64_t value = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (ec != std::errc() || end != text.data() + text.size() || text.empty()) continue;
    std::array<std::uint8_t, 8> be{};
    for (int i = 0; i < 8; ++i) be[static_cast<std::size_t>(7 - i)] = static_cast<std::uint8_t>(value >> (8 * i));
    const RegisterValue one = RegisterValue::of(*field, registers.base(*field), be);
    out = out ? out->combine(one) : one;
  }
  return out;
}

}  // namespace geryon::program
