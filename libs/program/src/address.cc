#include "geryon/program/address.hh"

#include <algorithm>
#include <charconv>
#include <set>

#include "geryon/db/database.hh"

namespace geryon::program {

namespace {

constexpr int kTypeShift = 60;
constexpr int kOffsetBits = 32;
constexpr std::uint64_t kOffsetMask = (std::uint64_t{1} << kOffsetBits) - 1;
constexpr int kIdMask = (1 << 28) - 1;
constexpr std::uint64_t kHashMask = (std::uint64_t{1} << 60) - 1;

enum KeyType : int {
  kOldKey = 0,
  kAbsolute = 1,
  kRelocatable = 2,
  kRegisterKey = 3,
  kStackKey = 4,
  kExternalKey = 5,
  kVariableKey = 6,
  kHashKey = 7,
  kNoAddress = 0xf,
};

std::uint64_t wrap(const AddressSpace& s, std::uint64_t v) { return s.bits >= 64 ? v : v & s.max_offset(); }

}  // namespace

int AddressSpace::space_id() const {
  int logsize = 7;  // AbstractAddressSpace: only these sizes have a size code
  switch (bits) {
    case 8: logsize = 0; break;
    case 16: logsize = 1; break;
    case 32: logsize = 2; break;
    case 64: logsize = 3; break;
    default: break;
  }
  return (unique << 7) | (logsize << 4) | static_cast<int>(type);
}

std::strong_ordering compare_spaces(const AddressSpace& a, const AddressSpace& b) {
  if (&a == &b) return std::strong_ordering::equal;
  if (a.is_overlay() != b.is_overlay()) return a.is_overlay() ? std::strong_ordering::greater : std::strong_ordering::less;
  if (a.is_overlay()) {
    if (auto c = compare_spaces(*a.overlay_base, *b.overlay_base); c != 0) return c;
    if (auto c = static_cast<int>(a.type) <=> static_cast<int>(b.type); c != 0) return c;
    return a.name <=> b.name;
  }
  if (auto c = a.space_id() <=> b.space_id(); c != 0) return c;
  return a.name <=> b.name;
}

std::string Address::str() const {
  if (space == nullptr) return "NO ADDRESS";
  if (space->is_stack()) return space->name + ":" + std::to_string(static_cast<std::int64_t>(offset));
  constexpr char hex[] = "0123456789abcdef";
  char buf[17];
  int n = 0;
  std::uint64_t v = offset;
  do {
    buf[n++] = hex[v & 0xf];
    v >>= 4;
  } while (v != 0);
  std::string out = space->name + ":";
  while (n > 0) out.push_back(buf[--n]);
  return out;
}

namespace {

/// GenericAddress.hashCode.
std::uint32_t java_hash(const Address& a) {
  std::uint32_t space = 0;  // String.hashCode, then GenericAddressSpace's
  for (const char c : a.space->name) space = space * 31 + static_cast<unsigned char>(c);
  space ^= static_cast<std::uint32_t>(a.space->type);
  const auto low = static_cast<std::uint32_t>(a.offset), high = static_cast<std::uint32_t>(a.offset >> 32);
  return (space << 16) ^ high ^ low;
}

}  // namespace

std::vector<Address> java_hashtable_order(const std::vector<Address>& added) {
  std::vector<std::vector<Address>> table(11);  // each bucket with its newest last
  const auto index = [](const Address& a, std::size_t capacity) { return (java_hash(a) & 0x7fffffffU) % capacity; };
  std::size_t count = 0;
  for (const Address& a : added) {
    if (count >= table.size() * 3 / 4) {
      // rehash: from the last bucket down, each from its head, and each goes on the new head.
      std::vector<std::vector<Address>> grown(table.size() * 2 + 1);
      for (auto bucket = table.rbegin(); bucket != table.rend(); ++bucket) {
        for (auto entry = bucket->rbegin(); entry != bucket->rend(); ++entry) grown[index(*entry, grown.size())].push_back(*entry);
      }
      table = std::move(grown);
    }
    table[index(a, table.size())].push_back(a);
    ++count;
  }
  std::vector<Address> out;
  out.reserve(added.size());
  for (auto bucket = table.rbegin(); bucket != table.rend(); ++bucket) out.insert(out.end(), bucket->rbegin(), bucket->rend());
  return out;
}

std::vector<Address> java_hash_order(std::vector<Address> added) {
  std::set<Address> seen;
  std::erase_if(added, [&](const Address& a) { return !seen.insert(a).second; });
  std::vector<std::int32_t> hashes;
  hashes.reserve(added.size());
  for (const Address& a : added) hashes.push_back(static_cast<std::int32_t>(java_hash(a)));
  std::vector<Address> out;
  out.reserve(added.size());
  for (const std::size_t index : java_hash_set_order(hashes)) out.push_back(added[index]);
  return out;
}

std::strong_ordering Address::compare_slowly(const Address& a, const Address& b) {
  if (a.space != b.space) {
    if (a.space == nullptr || b.space == nullptr) return a.space == nullptr ? std::strong_ordering::less : std::strong_ordering::greater;
    if (auto c = compare_spaces(*a.space, *b.space); c != 0) return c;
  }
  if (a.space != nullptr && a.space->is_stack()) {
    return static_cast<std::int64_t>(a.offset) <=> static_cast<std::int64_t>(b.offset);
  }
  return a.offset <=> b.offset;
}

namespace {

/// AbstractAddressSpace.getAddress(String, true) for one space.
std::optional<Address> parse_in(const AddressSpace& space, std::string_view text) {
  std::string_view offset = text;
  if (const std::size_t colon = text.rfind(':'); colon != std::string_view::npos) {
    if (text.substr(0, colon) != space.name) return std::nullopt;
    offset = text.substr(colon + 1);
  }
  if (offset.starts_with("0x") || offset.starts_with("0X")) offset.remove_prefix(2);
  std::uint64_t mod = 0;
  if (space.word_size > 1) {
    if (const std::size_t dot = offset.find('.'); dot != std::string_view::npos && dot > 0) {
      const std::string_view unit = offset.substr(dot + 1);
      const auto [end, err] = std::from_chars(unit.data(), unit.data() + unit.size(), mod, 16);
      if (unit.empty() || err != std::errc{} || end != unit.data() + unit.size() || mod >= space.word_size) return std::nullopt;
      offset = offset.substr(0, dot);
    }
  }
  std::uint64_t v = 0;
  const auto [end, err] = std::from_chars(offset.data(), offset.data() + offset.size(), v, 16);
  if (offset.empty() || err != std::errc{} || end != offset.data() + offset.size()) return std::nullopt;
  const std::uint64_t bytes = v * space.word_size + mod;
  if (space.word_size > 1 && v > space.max_offset() / space.word_size) return std::nullopt;
  if (bytes > space.max_offset()) return std::nullopt;
  return Address{&space, space.normal_offset(bytes)};
}

}  // namespace

std::optional<Address> AddressFactory::parse(std::string_view text) const {
  if (default_ != nullptr && !default_->segmented) {
    if (auto a = parse_in(*default_, text)) return a;
  }
  for (const auto& space : spaces_) {
    if (space.get() == default_ || space->segmented) continue;
    if (auto a = parse_in(*space, text)) return a;
  }
  return std::nullopt;
}

Result<std::unique_ptr<AddressFactory>> AddressFactory::build(const std::vector<lang::SpaceInfo>& sleigh,
                                                              std::string_view default_space,
                                                              std::string_view segmented_space,
                                                              const std::map<std::string, int>& truncated, bool protected_mode) {
  auto f = std::make_unique<AddressFactory>();
  auto add = [&](AddressSpace s) -> const AddressSpace* {
    f->spaces_.push_back(std::make_unique<AddressSpace>(std::move(s)));
    return f->spaces_.back().get();
  };
  for (const auto& s : sleigh) {
    AddressSpace sp;
    sp.name = s.name;
    sp.bits = static_cast<int>(8 * s.addr_size);
    sp.word_size = s.word_size;
    sp.unique = s.index;
    sp.big_endian = s.big_endian;
    switch (s.kind) {
      case lang::SpaceInfo::Kind::Constant: sp.type = SpaceType::Constant; break;
      // SleighLanguage: a processor space with a delay is RAM, one without is a register space.
      case lang::SpaceInfo::Kind::Processor: sp.type = s.delay > 0 ? SpaceType::Ram : SpaceType::Register; break;
      case lang::SpaceInfo::Kind::Internal: sp.type = SpaceType::Unique; break;
      // libsla's spacebase spaces (the decompiler's stack) and join/fspec/iop are not part
      // of a program's factory; Ghidra adds its own stack space below.
      default: continue;
    }
    if (sp.name == "OTHER") continue;  // ProgramAddressFactory maps in its own OTHER
    if (auto t = truncated.find(sp.name); t != truncated.end() && sp.type == SpaceType::Ram && t->second > 0) {
      sp.bits = 8 * t->second;  // SleighLanguage: an .ldefs <truncate_space> shortens RAM spaces
    }
    if (!segmented_space.empty() && sp.name == segmented_space) {
      sp.segmented = true;
      // SegmentedAddressSpace's 21 bits (20-bit offsets plus a wrap bit); ProtectedAddressSpace's 32.
      sp.protected_mode = protected_mode;
      sp.bits = protected_mode ? 32 : 21;
    }
    const AddressSpace* added = add(std::move(sp));
    if (added->type == SpaceType::Register && f->register_ == nullptr) f->register_ = added;
  }
  // DefaultAddressFactory: with more than one memory space among the language's, all of
  // them show their names. (ProgramAddressFactory's OTHER comes later and doesn't count.)
  const auto memory = [](const AddressSpace& s) {
    return s.type == SpaceType::Ram || s.type == SpaceType::Code || s.type == SpaceType::Other || s.type == SpaceType::Deleted;
  };
  const bool many = std::ranges::count_if(f->spaces_, [&](const auto& s) { return memory(*s); }) > 1;
  for (auto& s : f->spaces_) s->show_name = s->type != SpaceType::Ram || (many && memory(*s));
  f->default_ = f->find(default_space);
  if (f->default_ == nullptr) return fail(Errc::Parse, "language has no default space '" + std::string(default_space) + "'");
  add(AddressSpace{.name = "OTHER", .type = SpaceType::Other, .bits = 64, .unique = 1, .show_name = true});
  add(AddressSpace{.name = "EXTERNAL", .type = SpaceType::External, .bits = 32, .show_name = true});
  f->stack_ = add(AddressSpace{.name = "stack", .type = SpaceType::Stack, .bits = f->default_->bits, .show_name = true});
  add(AddressSpace{.name = "HASH", .type = SpaceType::Unknown, .bits = 60, .show_name = true});
  add(AddressSpace{.name = "VARIABLE", .type = SpaceType::Variable, .bits = 32, .show_name = true});
  return f;
}

void AddressFactory::set_stack_bits(int bits) {
  for (auto& s : spaces_) {
    if (s.get() == stack_) s->bits = bits;
  }
}

const AddressSpace* AddressFactory::find(std::string_view name) const {
  for (const auto& s : spaces_) {
    if (s->name == name) return s.get();
  }
  return nullptr;
}

void AddressFactory::match_overlays(const std::vector<std::pair<std::int64_t, std::string>>& overlays) {
  for (const auto& s : spaces_) {
    if (!s->is_overlay()) continue;
    const auto row = std::ranges::find(overlays, s->overlay_id, &std::pair<std::int64_t, std::string>::first);
    s->name = row != overlays.end() ? row->second : std::string();
  }
}

Result<const AddressSpace*> AddressFactory::add_overlay(std::string name, std::string_view base, std::int64_t id) {
  const AddressSpace* b = find(base);
  if (b == nullptr) return fail(Errc::Parse, "overlay " + name + " of unknown space " + std::string(base));
  if (find(name) != nullptr) return fail(Errc::Parse, "duplicate space name " + name);
  AddressSpace o = *b;
  o.name = std::move(name);
  o.overlay_base = b;
  o.overlay_id = id;
  o.show_name = true;
  // ProgramAddressFactory.getNextUniqueID.
  o.unique = 0;
  for (const auto& s : spaces_) o.unique = std::max(o.unique, s->unique);
  ++o.unique;
  spaces_.push_back(std::make_unique<AddressSpace>(std::move(o)));
  return spaces_.back().get();
}

const AddressSpace* AddressFactory::deleted_space(std::string name) {
  spaces_.push_back(std::make_unique<AddressSpace>(AddressSpace{.name = std::move(name), .type = SpaceType::Deleted, .bits = 64, .show_name = true}));
  return spaces_.back().get();
}

Result<AddressMap> AddressMap::load(const db::Database& db, AddressFactory& factory, std::uint64_t image_base) {
  AddressMap m;
  m.factory_ = &factory;
  m.image_base_ = image_base;
  const db::TableInfo* t = db.find_table("ADDRESS MAP");
  if (t == nullptr) return m;  // older programs carry no table (AddressMapDBAdapterNoTable)
  std::optional<Error> problem;
  auto r = db.scan(*t, [&](const db::Record& rec) {
    // V1: space name, segment, deleted. Entries are numbered from 0 by key.
    if (rec.key.integer != static_cast<std::int64_t>(m.bases_.size())) {
      problem = Error{Errc::Parse, "ADDRESS MAP keys are not consecutive"};
      return false;
    }
    const std::string& name = rec.values.at(0).bytes;
    const auto segment = static_cast<std::uint32_t>(rec.values.at(1).integer);
    const bool deleted = rec.values.size() > 2 && rec.values[2].integer != 0;
    const AddressSpace* space = deleted ? nullptr : factory.find(name);
    if (space == nullptr) space = factory.deleted_space(name);
    m.bases_.push_back(Address{space, static_cast<std::uint64_t>(segment) << kOffsetBits});
    return true;
  });
  if (!r) return std::unexpected(r.error());
  if (problem) return std::unexpected(*problem);
  return m;
}

Result<void> AddressMap::reread(const db::Database& db) {
  auto fresh = load(db, *factory_, image_base_);
  if (!fresh) return std::unexpected(fresh.error());
  for (std::size_t i = fresh->bases_.size(); i < bases_.size(); ++i) undone_[i] = bases_[i];
  bases_ = std::move(fresh->bases_);
  return {};
}

std::vector<AddressMap::KeyRange> AddressMap::key_ranges(const AddressSpace* space) const {
  std::vector<KeyRange> out;
  const std::uint64_t image = space == factory_->default_space() ? image_base_ : 0;
  const std::uint64_t top = space->max_offset();
  for (std::size_t i = 0; i < bases_.size(); ++i) {
    if (bases_[i].space != space) continue;
    const std::uint64_t key = (static_cast<std::uint64_t>(kRelocatable) << kTypeShift) | (static_cast<std::uint64_t>(i) << kOffsetBits);
    const std::uint64_t first = (bases_[i].offset + image) & top;
    const std::uint64_t room = top - first;
    if (room >= kOffsetMask) {
      out.push_back({first, static_cast<std::int64_t>(key), static_cast<std::int64_t>(key | kOffsetMask)});
    } else {  // an image base takes it past the top of the space, and round to 0
      out.push_back({first, static_cast<std::int64_t>(key), static_cast<std::int64_t>(key + room)});
      out.push_back({0, static_cast<std::int64_t>(key + room + 1), static_cast<std::int64_t>(key | kOffsetMask)});
    }
  }
  std::ranges::sort(out, {}, &KeyRange::first);
  return out;
}

const Address* AddressMap::base_at(std::size_t index) const {
  if (index < bases_.size()) return &bases_[index];
  const auto gone = undone_.find(index);
  return gone != undone_.end() ? &gone->second : nullptr;
}

Address AddressMap::base_for(Address address) const {
  const std::uint64_t normal = address.space == factory_->default_space() ? (address.offset - image_base_) & address.space->max_offset() : address.offset;
  return Address{address.space, normal & ~kOffsetMask};
}

std::optional<std::int64_t> AddressMap::key_of(Address address) const {
  // AddressMapDB.encodeAbsolute: these spaces need no base.
  const auto absolute = [&](KeyType type) {
    return static_cast<std::int64_t>((static_cast<std::uint64_t>(type) << kTypeShift) | (address.offset & kOffsetMask));
  };
  if (address.space == factory_->register_space()) return absolute(kRegisterKey);
  if (address.space == factory_->stack_space()) return absolute(kStackKey);
  if (address.space == factory_->external_space()) return absolute(kExternalKey);
  if (address.space == factory_->variable_space()) return absolute(kVariableKey);
  const Address base = base_for(address);
  const std::uint64_t normal = address.space == factory_->default_space() ? (address.offset - image_base_) & address.space->max_offset() : address.offset;
  for (std::size_t i = 0; i < bases_.size(); ++i) {
    if (bases_[i].space == base.space && bases_[i].offset == base.offset) {
      return static_cast<std::int64_t>((static_cast<std::uint64_t>(kRelocatable) << kTypeShift) | (static_cast<std::uint64_t>(i) << kOffsetBits) |
                                       (normal & kOffsetMask));
    }
  }
  return std::nullopt;
}

Address AddressMap::decode(std::int64_t key) const {
  const auto value = static_cast<std::uint64_t>(key);
  const int type = static_cast<int>(value >> kTypeShift) & 0xf;
  const std::uint64_t offset = value & kOffsetMask;
  const auto index = static_cast<std::size_t>((value >> kOffsetBits) & kIdMask);
  switch (type) {
    case kAbsolute: {
      const Address* found = base_at(index);
      if (found == nullptr) return {};
      const Address& base = *found;
      const std::uint64_t v = base.offset + offset;
      if (v < base.offset || v > base.space->max_offset()) return {};  // AddressOutOfBounds
      return {base.space, v};
    }
    case kRelocatable: {
      const Address* found = base_at(index);
      if (found == nullptr) return {};
      const Address& base = *found;
      std::uint64_t v = offset;
      if (base.space == factory_->default_space()) v += image_base_;
      return {base.space, wrap(*base.space, base.offset + v)};
    }
    case kVariableKey: return {factory_->variable_space(), offset};
    case kRegisterKey:
      // A nonzero namespace id marks a pre-namespace "local" register address; Ghidra
      // keeps those only for upgrades, so they decode to the plain register address here.
      return {factory_->register_space(), offset};
    case kStackKey:
      return {factory_->stack_space(), static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(offset)))};
    case kExternalKey: return {factory_->external_space(), offset};
    case kHashKey: return {factory_->hash_space(), value & kHashMask};
    default: return {};
  }
}

}  // namespace geryon::program
