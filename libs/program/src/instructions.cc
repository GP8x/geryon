#include "geryon/program/instructions.hh"

#include <algorithm>

#include "geryon/db/writer.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"

namespace geryon::program {

namespace {

template <class F>
Result<void> scan(const db::Database& d, std::string_view table, F&& f) {
  const db::TableInfo* t = d.find_table(table);
  if (t == nullptr) return {};
  return d.scan(*t, [&](const db::Record& rec) {
    f(rec);
    return true;
  });
}

/// BigInteger(decimal).toByteArray, unsigned, as `width` big-endian bytes.
std::vector<std::uint8_t> decimal_bytes(std::string_view s, std::size_t width) {
  std::vector<std::uint8_t> out(width, 0);
  for (char c : s) {
    if (c < '0' || c > '9') continue;
    unsigned carry = static_cast<unsigned>(c - '0');
    for (std::size_t i = width; i-- > 0;) {
      const unsigned v = out[i] * 10u + carry;
      out[i] = static_cast<std::uint8_t>(v & 0xff);
      carry = v >> 8;
    }
  }
  return out;
}

std::vector<std::uint32_t> words_of(std::span<const std::uint8_t> be) {
  std::vector<std::uint32_t> w((be.size() + 3) / 4, 0);
  for (std::size_t i = 0; i < be.size(); ++i) w[i / 4] |= std::uint32_t{be[i]} << (8 * (3 - i % 4));
  return w;
}

}  // namespace

Scalar::Scalar(int bit_length, std::uint64_t v, bool sign) : bits(bit_length), is_signed(sign) {
  const int unused = 64 - bits;
  // Java's shifts take the count modulo 64: a zero-bit scalar keeps its value.
  value = unused <= 0 || unused >= 64 ? v : (v << unused) >> unused;
}

std::int64_t Scalar::signed_value() const {
  const int unused = 64 - bits;
  if (unused <= 0 || unused >= 64) return static_cast<std::int64_t>(value);
  return static_cast<std::int64_t>(value << unused) >> unused;
}

std::string Scalar::str() const {
  char buf[40];
  if (is_signed) {
    const std::int64_t v = signed_value();
    const std::uint64_t mag = v < 0 ? std::uint64_t{0} - static_cast<std::uint64_t>(v) : static_cast<std::uint64_t>(v);
    std::snprintf(buf, sizeof buf, "%s0x%llx", v < 0 ? "-" : "", static_cast<unsigned long long>(mag));
  } else {
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(value));
  }
  return buf;
}

OpObject OpObject::of(char c) {
  OpObject o;
  o.ch = c;
  return o;
}

OpObject OpObject::of(const Register* r) {
  OpObject o;
  o.kind = Kind::Register;
  o.reg = r;
  return o;
}

OpObject OpObject::of(Scalar s) {
  OpObject o;
  o.kind = Kind::Scalar;
  o.scalar = s;
  return o;
}

OpObject OpObject::of(Address a) {
  OpObject o;
  o.kind = Kind::Address;
  o.address = a;
  return o;
}

OpObject OpObject::of(std::string t) {
  OpObject o;
  o.kind = Kind::Text;
  o.text = std::move(t);
  return o;
}

std::string Instruction::default_operand(std::size_t i) const {
  std::string out;
  for (const OpObject& o : operands[i]) {
    switch (o.kind) {
      case OpObject::Kind::Char: out += o.ch; break;
      case OpObject::Kind::Register: out += o.reg->name; break;
      case OpObject::Kind::Scalar: out += o.scalar.str(); break;
      case OpObject::Kind::Address: out += "0x" + ghidra_address_string(o.address, std::nullopt, false); break;
      case OpObject::Kind::Text: out += o.text; break;
    }
  }
  return out;
}

std::string Instruction::text() const {
  std::string out = mnemonic;
  if (separators.front() || !operands.empty()) out += ' ';
  if (separators.front()) out += *separators.front();
  for (std::size_t i = 0; i < operands.size(); ++i) {
    out += default_operand(i);
    if (separators[i + 1]) out += *separators[i + 1];
  }
  return out;
}

InstructionReader::~InstructionReader() = default;
InstructionReader::InstructionReader(InstructionReader&&) noexcept = default;
InstructionReader& InstructionReader::operator=(InstructionReader&&) noexcept = default;

Result<InstructionReader> InstructionReader::open(const Program& program) {
  InstructionReader r;
  r.program_ = &program;
  const db::Database& d = program.db();
  if (d.find_table("Instructions") == nullptr) return r;
  auto sleigh = lang::SleighDisassembler::open(program.language());
  if (!sleigh) return std::unexpected(sleigh.error());
  r.sleigh_ = std::move(*sleigh);
  r.user_ops_ = r.sleigh_->user_op_names();

  // PrototypeManager: each distinct prototype once (bytes, the address it was first seen
  // at, whether it sits in a delay slot), and its base context register value in decimal.
  std::map<int, std::string> contexts;
  auto s = scan(d, "ContextTable", [&](const db::Record& rec) {
    if (!rec.values.at(0).null) contexts[static_cast<int>(rec.key.integer)] = rec.values[0].bytes;
  });
  if (!s) return std::unexpected(s.error());
  const RegisterModel& regs = program.registers();
  const Register* context_reg = nullptr;
  for (const Register& reg : regs.all()) {
    if (reg.context && regs.is_base(reg)) {
      context_reg = &reg;
      break;
    }
  }
  r.context_reg_ = context_reg;
  s = scan(d, "Prototypes", [&](const db::Record& rec) {
    const auto id = static_cast<int>(rec.key.integer);
    const auto c = contexts.find(id);
    r.tables_->prototypes[id] = r.read_prototype(rec, c != contexts.end() ? &c->second : nullptr);
  });
  if (!s) return std::unexpected(s.error());
  if (context_reg != nullptr) {
    s = scan(d, "Range Map - Register_" + context_reg->name, [&](const db::Record& rec) {
      if (auto range = r.read_context_range(rec)) r.tables_->context_ranges.emplace(range->first, std::move(*range));
    });
    if (!s) return std::unexpected(s.error());
  }
  s = scan(d, "Instructions", [&](const db::Record& rec) {
    const Address a = program.decode(rec.key.integer);
    if (a.valid()) r.tables_->stored.emplace_hint(r.tables_->stored.end(), a, Stored{a, static_cast<int>(rec.values.at(0).integer), static_cast<int>(rec.values.at(1).integer) & 0xff});
  });
  if (!s) return std::unexpected(s.error());
  return r;
}

InstructionReader::Prototype InstructionReader::read_prototype(const db::Record& record, const std::string* context) const {
  Prototype p;
  const std::string& b = record.values.at(0).bytes;
  p.bytes.resize(b.size());
  std::transform(b.begin(), b.end(), p.bytes.begin(), [](char c) { return static_cast<std::byte>(c); });
  p.address = program_->decode(record.values.at(1).integer);
  p.delay_slot = record.values.at(2).integer != 0;
  if (context_reg_ != nullptr) {
    const std::size_t width = static_cast<std::size_t>(context_reg_->num_bytes);
    std::vector<std::uint8_t> value;
    if (context != nullptr) {
      value = decimal_bytes(*context, width);
    } else if (auto def = program_->default_context(*context_reg_, p.address)) {
      // ProtoProcessorContext: the program context's default at the prototype's address.
      const auto& bytes = def->bytes();
      value.assign(bytes.begin() + static_cast<std::ptrdiff_t>(bytes.size() / 2), bytes.end());
    } else {
      value.assign(width, 0);
    }
    p.context = words_of(value);
  }
  return p;
}

std::optional<InstructionReader::ContextRange> InstructionReader::read_context_range(const db::Record& record) const {
  const Address first = program_->decode(record.key.integer), last = program_->decode(record.values.at(0).integer);
  if (!first.valid() || !last.valid() || record.values.at(1).null) return std::nullopt;
  const std::string& stored = record.values[1].bytes;
  const RegisterModel& regs = program_->registers();
  const std::vector<std::uint8_t> bytes(stored.begin(), stored.end());
  // ProgramRegisterContextDB: the stored bits over the default, where they don't set them all.
  const RegisterValue value(*context_reg_, regs.base(*context_reg_), bytes);
  if (!value.has_any_value()) return std::nullopt;
  RegisterValue v = value;
  if (!value.has_value()) {
    if (auto d = program_->default_context(*context_reg_, first)) v = d->combine(value);
  }
  if (!v.has_any_value()) return std::nullopt;
  const auto& held = v.bytes();
  return ContextRange{first, last, words_of(std::span(held).subspan(held.size() / 2))};
}

const InstructionReader::Stored* InstructionReader::find(Address a) const {
  const auto it = tables_->stored.find(a);
  return it != tables_->stored.end() ? &it->second : nullptr;
}

Result<InstructionReader> InstructionReader::sharing(const InstructionReader& owner) {
  InstructionReader r;
  r.program_ = owner.program_;
  r.context_reg_ = owner.context_reg_;
  r.tables_ = owner.tables_;
  r.owns_tables_ = false;
  if (owner.sleigh_ != nullptr) {
    auto sleigh = lang::SleighDisassembler::open(owner.program_->language());
    if (!sleigh) return std::unexpected(sleigh.error());
    r.sleigh_ = std::move(*sleigh);
    r.user_ops_ = r.sleigh_->user_op_names();
  }
  return r;
}

void InstructionReader::apply(const db::Changes& changes) {
  std::map<int, std::string> contexts;
  for (const db::RecordChange& change : changes.records) {
    if (change.table == "ContextTable" && change.after && !change.after->values.at(0).null) {
      contexts[static_cast<int>(change.key.integer)] = change.after->values[0].bytes;
    }
  }
  const std::string context_table = context_reg_ != nullptr ? "Range Map - Register_" + context_reg_->name : std::string();
  if (changes.everything) {
    read_.clear();
    chosen_contexts_.clear();
  }
  for (const db::RecordChange& change : changes.records) {
    if (change.table == db::kChainedBytes) {
      read_.clear();
      chosen_contexts_.clear();
    }
    if (change.table == "Instructions") {
      // A reader sharing another's tables finds an instruction changed by its prototype or flags.
      if (!owns_tables_) continue;
      const Address a = program_->decode(change.key.integer);
      if (!a.valid()) continue;
      if (change.after) {
        tables_->stored[a] = Stored{a, static_cast<int>(change.after->values.at(0).integer), static_cast<int>(change.after->values.at(1).integer) & 0xff};
      } else {
        tables_->stored.erase(a);
      }
    } else if (change.table == "Prototypes") {
      const auto id = static_cast<int>(change.key.integer);
      flow_facts_.erase(id);
      own_parses_.erase(id);
      if (!owns_tables_) continue;
      if (change.after) {
        const auto c = contexts.find(id);
        tables_->prototypes[id] = read_prototype(*change.after, c != contexts.end() ? &c->second : nullptr);
      } else {
        tables_->prototypes.erase(id);
      }
    } else if (change.table == context_table) {
      read_.clear();
      chosen_contexts_.clear();
      if (!owns_tables_) continue;
      if (change.before) tables_->context_ranges.erase(program_->decode(change.key.integer));
      if (change.after) {
        if (auto range = read_context_range(*change.after)) tables_->context_ranges.insert_or_assign(range->first, std::move(*range));
      }
    }
  }
}

Address InstructionReader::read_from(Address a) const {
  if (moved_ && a.space == moved_->to.space && a.offset >= moved_->to.offset && a.offset - moved_->to.offset < moved_->length) {
    return {moved_->from.space, moved_->from.offset + (a.offset - moved_->to.offset)};
  }
  return a;
}

std::vector<std::uint32_t> InstructionReader::context_at(Address given) const {
  const Address a = read_from(given);
  if (context_reg_ == nullptr) return {};
  auto it = tables_->context_ranges.upper_bound(a);
  if (it != tables_->context_ranges.begin()) {
    const ContextRange& range = std::prev(it)->second;
    if (range.first.space == a.space && a.offset <= range.last.offset) return range.words;
  }
  if (auto def = program_->default_context(*context_reg_, a)) {
    const auto& bytes = def->bytes();
    return words_of(std::span(bytes).subspan(bytes.size() / 2));
  }
  return std::vector<std::uint32_t>((static_cast<std::size_t>(context_reg_->num_bytes) + 3) / 4, 0);
}

namespace {

bool same_constructors(const lang::ConstructorNode& a, const lang::ConstructorNode& b) {
  if (a.table != b.table || a.constructor != b.constructor || a.operands.size() != b.operands.size()) return false;
  for (std::size_t i = 0; i < a.operands.size(); ++i) {
    if (!same_constructors(a.operands[i], b.operands[i])) return false;
  }
  return true;
}

}  // namespace

std::vector<std::uint32_t> InstructionReader::parse_context(const Stored& st, const Prototype& proto, std::span<const std::byte> window) const {
  std::vector<std::uint32_t> stored = context_at(st.address);
  if (context_reg_ == nullptr || stored == proto.context) return stored;
  // PrototypeManager parses a prototype with the context the ContextTable keeps for it, and
  // InstructionDB reads its operands with the program's context at its address. Where the two
  // make other constructors of these bytes (what's stored keeps bits the instruction was parsed
  // without, RegisterValueStore.setValue merging), the prototype's are the instruction's.
  if (const auto it = chosen_contexts_.find(st.address); it != chosen_contexts_.end() && it->second.prototype == st.prototype && it->second.stored == stored) {
    return it->second.chosen;
  }
  auto by_stored = sleigh_->constructor_tree(window, st.address.offset, stored);
  auto by_own = sleigh_->constructor_tree(window, st.address.offset, proto.context);
  std::vector<std::uint32_t> chosen = by_own && (!by_stored || !same_constructors(*by_stored, *by_own)) ? proto.context : stored;
  chosen_contexts_.insert_or_assign(st.address, ChosenContext{st.prototype, std::move(stored), chosen});
  return chosen;
}

int InstructionReader::length(const Stored& st) const {
  const int length_override = (st.flags & 0x70) >> 4;
  return length_override != 0 ? length_override : parsed_length(st);
}

bool InstructionReader::same_prototype(const Stored& s, const InstructionReader& other, const Stored& t) const {
  const auto x = tables_->prototypes.find(s.prototype);
  const auto y = other.tables_->prototypes.find(t.prototype);
  if (x == tables_->prototypes.end() || y == other.tables_->prototypes.end()) return false;
  return x->second.bytes == y->second.bytes && x->second.delay_slot == y->second.delay_slot && x->second.context == y->second.context;
}

int InstructionReader::parsed_length(const Stored& st) const {
  auto it = tables_->prototypes.find(st.prototype);
  return it == tables_->prototypes.end() ? 1 : static_cast<int>(it->second.bytes.size());
}

std::size_t InstructionReader::read_window(Address at, std::span<std::byte> window) const {
  std::size_t done = 0;
  while (done < window.size()) {
    const Address here{at.space, at.offset + done};
    if (here.offset < at.offset) break;  // addNoWrap
    const MemoryBlock* b = program_->block_at(here);
    if (b == nullptr || !(b->initialized() || b->mapped())) break;
    const std::uint64_t off = here.offset - b->start.offset;
    const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(window.size() - done, b->length - off));
    if (!program_->read_block(*b, off, window.subspan(done, n))) return 0;  // MemoryAccessException: nothing read
    done += n;
  }
  if (pending_ != nullptr) pending_->overlay(at, window.first(done));
  return done;
}

std::vector<std::byte> InstructionReader::memory_window(const Stored& st, const Prototype& proto) const {
  // The instruction's own memory: a prototype is shared by instructions whose operand bits
  // differ, and Sleigh may look past the instruction (inst_next2, delay slots).
  std::vector<std::byte> window(512, std::byte{0});  // room for this and the next instructions
  if (read_window(st.address, window) == 0) std::copy(proto.bytes.begin(), proto.bytes.end(), window.begin());
  if (std::equal(proto.bytes.begin(), proto.bytes.end(), window.begin())) return window;
  // What it was parsed as stands, with its operands as they are now: only a block sharing the same
  // file bytes can get under an instruction, and Java keeps the prototype it stored. That can't
  // be told from the bits alone, since a constructor's patterns can be alternatives (x != 31), so
  // bits that differ only say to look.
  auto own = own_parses_.find(st.prototype);
  if (own == own_parses_.end()) {
    OwnParse parsed;
    std::vector<std::byte> bytes(window.size(), std::byte{0});
    std::ranges::copy(proto.bytes, bytes.begin());
    if (auto masks = sleigh_->masks(bytes, proto.address.offset, proto.context)) parsed.pattern = std::move(masks->pattern);
    if (auto dec = sleigh_->decode(bytes, proto.address.offset, proto.context, proto.delay_slot)) {
      parsed.mnemonic = std::move(dec->mnemonic);
      parsed.length = dec->length;
    }
    own = own_parses_.emplace(st.prototype, std::move(parsed)).first;
  }
  const std::vector<std::uint8_t>& pattern = own->second.pattern;
  const std::size_t compared = std::min(pattern.size(), proto.bytes.size());
  bool moved = false;
  for (std::size_t i = 0; i < compared; ++i) moved = moved || ((window[i] ^ proto.bytes[i]) & static_cast<std::byte>(pattern[i])) != std::byte{0};
  if (!moved) return window;
  auto now = sleigh_->decode(window, st.address.offset, context_at(st.address), proto.delay_slot);
  if (now && now->mnemonic == own->second.mnemonic && now->length == own->second.length) return window;
  for (std::size_t i = 0; i < compared; ++i) {
    const auto mask = static_cast<std::byte>(pattern[i]);
    window[i] = (window[i] & ~mask) | (proto.bytes[i] & mask);
  }
  return window;
}

int InstructionReader::fall_offset(const Stored& st) {
  int offset = parsed_length(st);
  auto facts = flow_facts(st);
  if (!facts || (*facts)->delay_slot_bytes <= 0) return offset;
  const int slots = (*facts)->delay_slot_bytes;
  for (int counted = 0; counted < slots;) {
    const Address at{st.address.space, st.address.offset + static_cast<std::uint64_t>(offset)};
    auto slot = parse(at, context_at(at), true);
    if (!slot) return parsed_length(st);
    offset += slot->instruction.length;
    counted += slot->instruction.length;
  }
  return offset;
}

int InstructionReader::delay_slot_depth(const Stored& st) {
  auto facts = flow_facts(st);
  if (!facts || (*facts)->delay_slot_bytes <= 0) return 0;
  const int slot_bytes = (*facts)->delay_slot_bytes;
  if (slot_bytes == 1) return 1;
  const std::vector<std::uint32_t> context = context_at(st.address);
  int depth = 0, bytes = 0, offset = parsed_length(st);
  while (bytes < slot_bytes) {
    auto slot = parse(Address{st.address.space, st.address.offset + static_cast<std::uint64_t>(offset)}, context, true);
    if (!slot) break;  // a bad instruction isn't part of the delay slot
    offset += slot->instruction.length;
    bytes += slot->instruction.length;
    ++depth;
  }
  return depth;
}

Result<std::vector<lang::PcodeOpData>> InstructionReader::pcode(const Stored& st, bool overrides) {
  auto pit = tables_->prototypes.find(st.prototype);
  if (pit == tables_->prototypes.end()) return fail(Errc::Parse, "instruction prototype " + std::to_string(st.prototype) + " is missing");
  const int flow = overrides ? (st.flags & 0x0e) >> 1 : 0;
  if (const auto kept = read_.find(st.address); kept != read_.end() && kept->second.prototype == st.prototype && kept->second.flags == st.flags) {
    const auto& held = flow == 0 ? kept->second.plain : kept->second.with_flow;
    if (held) return *held;
  }
  const std::vector<std::byte> window = memory_window(st, pit->second);
  auto ops = sleigh_->pcode(window, st.address.offset, parse_context(st, pit->second, window), flow);
  if (!ops) return ops;
  // Kept beside the instruction view() read, or (hold_pcode) on its own for the next ask.
  const auto kept = read_.find(st.address);
  const bool viewed = kept != read_.end() && kept->second.prototype == st.prototype && kept->second.flags == st.flags;
  if (viewed || hold_pcode_) {
    Read& read = viewed ? kept->second : held_for(st);
    (flow == 0 ? read.plain : read.with_flow) = *ops;
  }
  return ops;
}

Result<const InstructionReader::FlowFacts*> InstructionReader::flow_facts(const Stored& st) {
  if (auto it = flow_facts_.find(st.prototype); it != flow_facts_.end()) return &it->second;
  auto pit = tables_->prototypes.find(st.prototype);
  if (pit == tables_->prototypes.end()) return fail(Errc::Parse, "instruction prototype " + std::to_string(st.prototype) + " is missing");
  const Prototype& proto = pit->second;
  const std::vector<std::byte> window = memory_window(st, proto);
  auto dec = sleigh_->decode(window, st.address.offset, parse_context(st, proto, window), proto.delay_slot);
  if (!dec) return std::unexpected(dec.error());
  FlowFacts f;
  f.flow_type = std::move(dec->flow_type);
  f.delay_slot_bytes = dec->delay_slot_bytes;
  f.in_delay_slot = proto.delay_slot;
  f.length = dec->length;
  if (dec->cross_builds) {
    // Their flow depends on the instructions they build, so it is the address's own.
    if (auto flags = gather_flows(dec->flow_records, 0, 0)) f.flow_type = lang::flow_type_name(*flags);
    crossbuilt_facts_ = std::move(f);
    return &crossbuilt_facts_;
  }
  return &flow_facts_.emplace(st.prototype, std::move(f)).first->second;
}

Result<lang::InstructionMasks> InstructionReader::masks(const Stored& st) {
  auto pit = tables_->prototypes.find(st.prototype);
  if (pit == tables_->prototypes.end()) return fail(Errc::Parse, "instruction prototype " + std::to_string(st.prototype) + " is missing");
  const std::vector<std::byte> window = memory_window(st, pit->second);
  return sleigh_->masks(window, st.address.offset, parse_context(st, pit->second, window));
}

Result<lang::InstructionMasks> InstructionReader::masks_at(Address a, std::span<const std::uint32_t> context) {
  std::vector<std::byte> window(512, std::byte{0});
  if (read_window(a, window) == 0) return fail(Errc::Io, "no memory at " + std::to_string(a.offset));
  return sleigh_->masks(window, a.offset, context);
}

Result<lang::ConstructorNode> InstructionReader::constructors_at(Address a, std::span<const std::uint32_t> context) {
  std::vector<std::byte> window(512, std::byte{0});
  if (read_window(a, window) == 0) return fail(Errc::Io, "no memory at " + std::to_string(a.offset));
  return sleigh_->constructor_tree(window, a.offset, context);
}

const lang::LanguageDescription& InstructionReader::language_description() const { return sleigh_->language(); }

Result<Instruction> InstructionReader::get(const Stored& st) {
  auto in = view(st);
  if (!in) return std::unexpected(in.error());
  return Instruction(**in);
}

void InstructionReader::hold_pcode(bool hold) {
  // An x86 instruction's p-code is a few kilobytes here: fewer of them.
  hold_pcode_ = hold;
  most_read_ = hold ? kMostWithPcode : std::size_t{1} << 18;
}

InstructionReader::Read& InstructionReader::held_for(const Stored& st) {
  if (const auto it = read_.find(st.address); it != read_.end() && it->second.prototype == st.prototype && it->second.flags == st.flags) return it->second;
  if (read_.size() >= most_read_) read_.clear();
  Read entry;
  entry.prototype = st.prototype;
  entry.flags = st.flags;
  return read_.insert_or_assign(st.address, std::move(entry)).first->second;
}

Result<std::shared_ptr<const Instruction>> InstructionReader::view(const Stored& st) {
  if (const auto it = read_.find(st.address); it != read_.end() && it->second.prototype == st.prototype && it->second.flags == st.flags && it->second.instruction) {
    return it->second.instruction;
  }
  auto pit = tables_->prototypes.find(st.prototype);
  if (pit == tables_->prototypes.end()) return fail(Errc::Parse, "instruction prototype " + std::to_string(st.prototype) + " is missing");
  const Prototype& proto = pit->second;

  const std::vector<std::byte> window = memory_window(st, proto);
  const std::uint64_t byte_address = st.address.offset;  // Address offsets count bytes, as Sleigh's do
  // InstructionDB re-parses with its own bytes and the program's context at its address (as far as
  // that keeps the prototype's constructors).
  auto dec = sleigh_->decode(window, byte_address, parse_context(st, proto, window), proto.delay_slot);
  if (!dec) return std::unexpected(dec.error());
  auto held = std::make_shared<const Instruction>(from_decoded(st.address, st.flags, proto.delay_slot, std::move(*dec)));
  held_for(st).instruction = held;
  return held;
}

void InstructionReader::remember(Instruction instruction, int prototype) {
  // Kept within bounds as what's read is: the disassembler remembers each instruction it lays
  // down, with its p-code (remember_pcode), a kilobyte or two each, and a program's worth of them
  // was gigabytes. As many as are kept with their p-code.
  if (read_.size() >= std::min(most_read_, kMostWithPcode)) read_.clear();
  Read entry;
  entry.prototype = prototype;
  const Address at = instruction.address;
  entry.instruction = std::make_shared<const Instruction>(std::move(instruction));
  read_.insert_or_assign(at, std::move(entry));
}

void InstructionReader::remember_pcode(Address at, std::vector<lang::PcodeOpData> ops) {
  if (const auto kept = read_.find(at); kept != read_.end()) kept->second.plain = std::move(ops);
}

Result<InstructionReader::Parsed> InstructionReader::parse(Address a, std::span<const std::uint32_t> context, bool in_delay_slot) {
  if (sleigh_ == nullptr) return fail(Errc::NotFound, "no language to read instructions by");
  std::vector<std::byte> window(512, std::byte{0});
  // An instruction past the end of memory parses, from zeros, as Java's does; laying it down is
  // what fails (CodeManager's "Not enough bytes available for instruction").
  if (read_window(read_from(a), window) == 0) return fail(Errc::NotFound, "no memory to disassemble");
  auto dec = sleigh_->decode(window, a.offset, context, in_delay_slot);
  if (!dec) return std::unexpected(dec.error());
  if (block_) (*block_)[a] = {std::vector<std::uint32_t>(context.begin(), context.end()), in_delay_slot};
  Parsed out;
  out.commits = std::move(dec->commits);
  if (!gather_targets(dec->flow_records, a.space, out.flows, 0)) out.flows.clear();
  out.bytes.assign(window.begin(), window.begin() + dec->length);
  out.instruction = from_decoded(a, 0, in_delay_slot, std::move(*dec));
  return out;
}

Result<std::vector<lang::PcodeOpData>> InstructionReader::parsed_pcode(Address a, std::span<const std::uint32_t> context) {
  std::vector<std::byte> window(512, std::byte{0});
  if (sleigh_ == nullptr || read_window(read_from(a), window) == 0) return fail(Errc::NotFound, "no memory to disassemble");
  return sleigh_->pcode(window, a.offset, context, 0);
}

Instruction InstructionReader::from_decoded(Address address, int flags, bool in_delay_slot, lang::DecodedInstruction&& decoded) {
  const Program& program = *program_;
  const AddressFactory& factory = program.addresses();
  const RegisterModel& regs = program.registers();
  lang::DecodedInstruction* dec = &decoded;
  const Stored st{address, 0, flags};

  Instruction in;
  in.address = st.address;
  in.flags = st.flags;
  in.proto_length = dec->length;
  in.shape = dec->shape;
  const int length_override = (st.flags & 0x70) >> 4;
  in.length = length_override != 0 ? length_override : dec->length;
  in.mnemonic = std::move(dec->mnemonic);
  in.separators = std::move(dec->separators);
  in.proto_flow = std::move(dec->flow_type);
  in.proto_falls = flow_type_info(in.proto_flow).fall;
  if (dec->cross_builds) {
    // getFlowType(context) with crossbuilds: gatherFlags through the instructions they build.
    if (auto gathered = gather_flows(dec->flow_records, 0, 0)) {
      in.proto_flow = lang::flow_type_name(*gathered);
    } else if (block_) {
      in.proto_flow = "INVALID";
    }
  }
  in.delay_slot_bytes = dec->delay_slot_bytes;
  in.in_delay_slot = in_delay_slot;
  const int default_pointer = (factory.default_space()->bits + 7) / 8;

  // SleighInstructionPrototype.getHandleAddr: a byte offset in a memory space, in the
  // instruction's overlay when it is in one.
  const auto handle_address = [&](const AddressSpace* s, std::uint64_t off) -> Address {
    Address a{s, off & s->max_offset()};
    if (st.address.space->is_overlay() && st.address.space->overlay_base == s) a.space = st.address.space;
    return a;
  };
  const auto scalar_of = [&](const lang::SleighHandle& h) {
    int size = h.size;
    if (size == 0) size = h.offset_size;
    if (size == 0) size = default_pointer;
    return Scalar(size * 8, h.offset, static_cast<std::int64_t>(h.offset) < 0);
  };
  for (const auto& elements : dec->operands) {
    std::vector<OpObject> list;
    for (const lang::OperandElement& e : elements) {
      if (!e.is_handle) {
        list.push_back(OpObject::of(e.ch));
        continue;
      }
      // addHandleObject.
      const lang::SleighHandle& h = e.handle;
      const AddressSpace* s = h.space.empty() ? nullptr : factory.find(h.space);
      if (s == nullptr) continue;
      if (s->type == SpaceType::Register) {
        if (const Register* reg = regs.at(s, h.offset, h.size)) {
          list.push_back(OpObject::of(reg));
        } else {
          list.push_back(OpObject::of("<BAD_register_" + std::to_string(static_cast<std::int64_t>(h.offset)) + ":" + std::to_string(h.size) + ">"));
        }
      } else if (s->type == SpaceType::Constant) {
        list.push_back(OpObject::of(scalar_of(h)));
      } else if (s->type == SpaceType::Ram) {
        if (h.offset_space.empty()) {
          const Address a = handle_address(s, h.offset);
          if (const Register* reg = regs.at(a.space->is_overlay() ? a.space->overlay_base : a.space, a.offset, h.size)) {
            list.push_back(OpObject::of(reg));
          } else {
            list.push_back(OpObject::of(a));
          }
        } else if (const AddressSpace* os = factory.find(h.offset_space); os != nullptr && os->type == SpaceType::Register) {
          if (const Register* reg = regs.at(os, h.offset, h.offset_size)) list.push_back(OpObject::of(reg));
        }
      }
    }
    in.operands.push_back(std::move(list));
  }
  for (const auto& adds : dec->operand_adds) {
    std::vector<std::pair<Instruction::PcodeInput, Instruction::PcodeInput>> list;
    const auto input = [&](const lang::SleighHandle& h) {
      return Instruction::PcodeInput{h.space.empty() ? nullptr : factory.find(h.space), h.offset, h.size};
    };
    for (const auto& [a, b] : adds) list.emplace_back(input(a), input(b));
    in.op_adds.push_back(std::move(list));
  }
  in.op_outputs = dec->operand_outputs;
  for (const auto& sums : dec->operand_sums) {
    std::vector<Instruction::PcodeSum> list;
    const auto input = [&](const lang::SleighHandle& h) {
      return Instruction::PcodeInput{h.space.empty() ? nullptr : factory.find(h.space), h.offset, h.size};
    };
    for (const auto& sum : sums) list.push_back({sum.subtract, {input(sum.in[0]), input(sum.in[1])}, input(sum.out)});
    in.op_sums.push_back(std::move(list));
  }
  for (const lang::SleighHandle& h : dec->operand_handles) {
    const AddressSpace* s = h.space.empty() ? nullptr : factory.find(h.space);
    // SleighInstructionPrototype.getOpType: what's not a plain register, constant or address.
    in.op_dynamic.push_back(!h.offset_space.empty() || s == nullptr || (s->type != SpaceType::Register && s->type != SpaceType::Constant && s->type != SpaceType::Ram));
    in.op_register.push_back(s != nullptr && s->type == SpaceType::Register ? regs.at(s, h.offset, h.size) : nullptr);
    in.op_scalar.push_back(s != nullptr && s->type == SpaceType::Constant ? std::optional(scalar_of(h)) : std::nullopt);
    in.op_address.push_back(s != nullptr && s->type == SpaceType::Ram && h.offset_space.empty() ? std::optional(handle_address(s, h.offset))
                                                                                                  : std::nullopt);
  }
  return in;
}

int InstructionReader::alignment() const { return sleigh_ ? sleigh_->instruction_alignment() : 1; }

std::optional<int> InstructionReader::gather_flows(const std::vector<lang::DecodedInstruction::FlowRecord>& records, int flags,
                                                   int depth) {
  constexpr int kNoFallthru = 0x20, kLabel = 0x100;
  if (depth > 16) return std::nullopt;
  for (const auto& r : records) {
    if ((r.flags & lang::kFlowCrossBuild) == 0) {
      flags &= ~(lang::kFlowCrossBuild | kLabel | kNoFallthru);
      flags |= r.flags;
      continue;
    }
    if (r.cross_section < 0) return std::nullopt;  // Ghidra's flow type would be INVALID
    // The instruction at the crossbuilt address, and the flows of the section it takes.
    auto dec = crossbuilt({program_->addresses().default_space(), r.cross_address});
    if (!dec || r.cross_section >= static_cast<int>(dec->section_flow_records.size())) return std::nullopt;
    auto inner = gather_flows(dec->section_flow_records[static_cast<std::size_t>(r.cross_section)], flags, depth + 1);
    if (!inner) return std::nullopt;
    flags = *inner;
  }
  return flags;
}

// gatherFlows: what the templates name, in order.
bool InstructionReader::gather_targets(const std::vector<lang::DecodedInstruction::FlowRecord>& records, const AddressSpace* space, std::vector<Address>& out, int depth) {
  if (depth > 16) return false;
  for (const auto& r : records) {
    if ((r.flags & lang::kFlowCrossBuild) != 0) {
      if (r.cross_section < 0) return false;
      auto dec = crossbuilt({program_->addresses().default_space(), r.cross_address});
      if (!dec || r.cross_section >= static_cast<int>(dec->section_flow_records.size())) return false;
      if (!gather_targets(dec->section_flow_records[static_cast<std::size_t>(r.cross_section)], space, out, depth + 1)) return false;
    } else if (r.target) {
      // getHandleAddr: in the handle's space, which an overlay instruction's own base space takes
      // the overlay's place of (getOverlayAddress).
      const AddressSpace* to = space;
      if (!r.target_space.empty()) {
        const AddressSpace* named = program_->addresses().find(r.target_space);
        if (named != nullptr && named != (space->is_overlay() ? space->overlay_base : space)) to = named;
      }
      out.push_back(Address{to, *r.target & to->max_offset()});
    }
  }
  return true;
}

std::optional<lang::DecodedInstruction> InstructionReader::crossbuilt(Address at) {
  if (block_) {
    const auto it = block_->find(at);
    if (it == block_->end()) return std::nullopt;
    std::vector<std::byte> window(512, std::byte{0});
    if (read_window(read_from(at), window) == 0) return std::nullopt;
    auto dec = sleigh_->decode(window, at.offset, it->second.context, it->second.in_delay_slot);
    return dec ? std::optional(std::move(*dec)) : std::nullopt;
  }
  const Stored* it = find(at);
  if (it == nullptr) return std::nullopt;
  auto pit = tables_->prototypes.find(it->prototype);
  if (pit == tables_->prototypes.end()) return std::nullopt;
  const std::vector<std::byte> window = memory_window(*it, pit->second);
  auto dec = sleigh_->decode(window, it->address.offset, parse_context(*it, pit->second, window), pit->second.delay_slot);
  return dec ? std::optional(std::move(*dec)) : std::nullopt;
}

void InstructionReader::start_block() { block_.emplace(); }
void InstructionReader::end_block() { block_.reset(); }

bool is_data_ref_type(std::string_view name) {
  return name == "DATA" || name == "DATA_IND" || name == "READ" || name == "WRITE" || name == "READ_WRITE" || name == "READ_IND" || name == "WRITE_IND" ||
         name == "READ_WRITE_IND" || name == "PARAM" || name == "THUNK" || name == "EXTERNAL_REF";
}

bool is_flow_ref_type(std::string_view name) { return !is_data_ref_type(name); }

bool is_indirect_ref_type(std::string_view name) { return name == "INDIRECTION" || name == "READ_IND" || name == "WRITE_IND" || name == "READ_WRITE_IND" || name == "DATA_IND"; }

bool is_read_ref_type(std::string_view name) { return name == "READ" || name == "READ_IND" || name == "READ_WRITE" || name == "READ_WRITE_IND"; }

bool is_write_ref_type(std::string_view name) { return name == "WRITE" || name == "WRITE_IND" || name == "READ_WRITE" || name == "READ_WRITE_IND"; }

FlowTypeInfo flow_type_info(std::string_view n) {
  FlowTypeInfo f;
  if (n == "INVALID" || n == "FLOW" || n == "FALL_THROUGH") f.fall = true;
  if (n == "UNCONDITIONAL_JUMP") f.jump = true;
  if (n == "CONDITIONAL_JUMP") f.fall = f.jump = f.conditional = true;
  if (n == "UNCONDITIONAL_CALL") f.fall = f.call = true;
  if (n == "CONDITIONAL_CALL") f.fall = f.call = f.conditional = true;
  if (n == "TERMINATOR") f.terminal = true;
  if (n == "COMPUTED_JUMP") f.jump = f.computed = true;
  if (n == "CONDITIONAL_TERMINATOR") f.fall = f.terminal = f.conditional = true;
  if (n == "COMPUTED_CALL") f.fall = f.call = f.computed = true;
  if (n == "CALL_TERMINATOR") f.call = f.terminal = true;
  if (n == "COMPUTED_CALL_TERMINATOR") f.call = f.terminal = f.computed = true;
  if (n == "CONDITIONAL_CALL_TERMINATOR") f.call = f.terminal = f.conditional = true;
  if (n == "CONDITIONAL_COMPUTED_CALL") f.fall = f.call = f.computed = f.conditional = true;
  if (n == "CONDITIONAL_COMPUTED_JUMP") f.fall = f.jump = f.computed = f.conditional = true;
  if (n == "JUMP_TERMINATOR") f.jump = f.terminal = true;
  if (n == "CALL_OVERRIDE_UNCONDITIONAL" || n == "CALLOTHER_OVERRIDE_CALL") f.fall = f.call = true;
  if (n == "JUMP_OVERRIDE_UNCONDITIONAL" || n == "CALLOTHER_OVERRIDE_JUMP") f.jump = true;
  return f;
}

std::string_view flow_override_name(int o) {
  static constexpr std::string_view kNames[] = {"NONE", "BRANCH", "CALL", "CALL_RETURN", "RETURN"};
  return o >= 0 && o < 5 ? kNames[o] : "NONE";
}

std::string modified_flow_type(const std::string& flow, int o) {
  const FlowTypeInfo f = flow_type_info(flow);
  if (o == 0 || (!f.jump && !f.terminal && !f.call)) return flow;
  switch (o) {
    case 1:  // BRANCH
      if (f.jump) return flow;
      if (f.conditional) return f.terminal ? "CONDITIONAL_COMPUTED_JUMP" : "CONDITIONAL_JUMP";
      if (f.computed || f.terminal) return "COMPUTED_JUMP";
      return "UNCONDITIONAL_JUMP";
    case 2:  // CALL
      if (f.call) return flow;
      if (f.conditional) {
        if (f.terminal && (f.call || f.jump)) return "CONDITIONAL_CALL_TERMINATOR";
        if (f.terminal) return "CONDITIONAL_COMPUTED_CALL";
        return "CONDITIONAL_CALL";
      }
      if (f.computed) return f.terminal && (f.call || f.jump) ? "COMPUTED_CALL_TERMINATOR" : "COMPUTED_CALL";
      if (f.terminal && (f.call || f.jump)) return "CALL_TERMINATOR";
      if (f.terminal) return "COMPUTED_CALL";
      return "UNCONDITIONAL_CALL";
    case 3:  // CALL_RETURN
      if (f.conditional) {
        if (f.computed) return "CONDITIONAL_COMPUTED_CALL";
        if (f.terminal) return "COMPUTED_CALL_TERMINATOR";
        return flow;
      }
      if (f.computed || f.terminal) return "COMPUTED_CALL_TERMINATOR";
      return "CALL_TERMINATOR";
    case 4:  // RETURN
      return f.conditional ? "CONDITIONAL_TERMINATOR" : "TERMINATOR";
    default: return flow;
  }
}

std::string Instruction::flow_type() const { return modified_flow_type(proto_flow, flow_override()); }

}  // namespace geryon::program
