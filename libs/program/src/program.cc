#include "geryon/program/program.hh"

#include "geryon/lang/sleigh.hh"

#include <algorithm>
#include <array>
#include <charconv>

namespace geryon::program {

namespace {

constexpr int kMemoryBlocksVersion = 3;

std::optional<std::uint64_t> parse_hex(std::string_view s) {
  if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
  std::uint64_t v = 0;
  auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), v, 16);
  if (err != std::errc{} || end != s.data() + s.size()) return std::nullopt;
  return v;
}

std::optional<int> parse_int(std::string_view s) {
  int v = 0;
  auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), v);
  if (err != std::errc{} || end != s.data() + s.size()) return std::nullopt;
  return v;
}

/// BinaryCodedField.getIntArray: type 4, a null flag byte, then big-endian ints.
Result<std::vector<std::int32_t>> int_array(const db::Value& v) {
  std::vector<std::int32_t> out;
  if (v.null) return out;
  const std::string& b = v.bytes;
  if (b.size() < 2 || b[0] != 4) return fail(Errc::Parse, "not a binary-coded int array");
  if (static_cast<signed char>(b[1]) < 0) return out;
  for (std::size_t i = 2; i + 4 <= b.size(); i += 4) {
    std::uint32_t x = 0;
    for (int k = 0; k < 4; ++k) x = (x << 8) | static_cast<unsigned char>(b[i + static_cast<std::size_t>(k)]);
    out.push_back(static_cast<std::int32_t>(x));
  }
  return out;
}

/// Visits every record of a table, failing on a missing table only if `required`.
Result<void> each(const db::Database& db, std::string_view table, const std::function<Result<void>(const db::Record&)>& f,
                  bool required = false) {
  const db::TableInfo* t = db.find_table(table);
  if (t == nullptr) {
    if (required) return fail(Errc::Parse, "no " + std::string(table) + " table");
    return {};
  }
  std::optional<Error> problem;
  auto r = db.scan(*t, [&](const db::Record& rec) {
    if (auto x = f(rec); !x) {
      problem = x.error();
      return false;
    }
    return true;
  });
  if (!r) return std::unexpected(r.error());
  if (problem) return std::unexpected(*problem);
  return {};
}

std::optional<std::string> text(const db::Value& v) {
  if (v.null) return std::nullopt;
  return v.bytes;
}

}  // namespace

bool MemoryBlock::initialized() const {
  return !subs.empty() && (subs.front().type == SubBlock::Buffer || subs.front().type == SubBlock::FileBytes);
}

AddressSet Program::loaded_and_initialized() const { return initialized_set(true); }

AddressSet Program::all_initialized() const { return initialized_set(false); }

AddressSet Program::initialized_set(bool loaded) const {
  AddressSet out;
  // The blocks that aren't mapped first: the mapped ones need them all.
  for (const MemoryBlock& b : blocks_) {
    if (!b.mapped() && b.initialized() && (!loaded || b.start.space->is_loaded())) out.add(b.start, b.end());
  }
  for (const MemoryBlock& b : blocks_) {
    if (!b.mapped()) continue;
    // getMappedIntersection over the block's only sub-block: its source range, cut to the set,
    // each piece taken back to the block (getMappedRange).
    const SubBlock& s = b.subs.front();
    const Address base = decode(s.long_data);
    if (!base.valid() || s.length == 0) continue;
    const bool bits = s.type == SubBlock::BitMapped;
    // ByteMappingScheme: 0 is 1:1; else bits 7-13 mapped bytes, 0-6 source bytes.
    const std::uint64_t source_count = s.int_data == 0 ? 1 : static_cast<std::uint64_t>(s.int_data & 0x7f);
    const bool one_to_one = source_count <= 1;
    const std::uint64_t mapped_count = one_to_one ? 1 : static_cast<std::uint64_t>((s.int_data >> 7) & 0x7f);
    const std::uint64_t last = s.length - 1;
    const std::uint64_t source_last = bits ? last / 8 : one_to_one ? last : source_count * (last / mapped_count) + last % mapped_count;
    if (base.offset + source_last < base.offset || base.offset + source_last > base.space->max_offset()) continue;
    AddressSet range;
    range.add(base, Address{base.space, base.offset + source_last});
    AddressSet shown;
    // getMappedAddress: where a source offset shows in the block; none past it, or for a source
    // byte the scheme skips (unless stepping back to the one before).
    const auto mapped_offset = [&](std::uint64_t source, bool skip_back) -> std::optional<std::uint64_t> {
      if (one_to_one) return source;
      std::uint64_t at = mapped_count * (source / source_count);
      const std::uint64_t mod = source % source_count;
      if (mod < mapped_count) {
        at += mod;
      } else if (!skip_back) {
        at += mapped_count;
        if (at > b.length - 1) return std::nullopt;
      }
      return at;
    };
    for (const AddressSet::Range& r : out.intersection(range).ranges()) {
      const std::uint64_t first = r.first.offset - base.offset, count = r.last.offset - r.first.offset + 1;
      std::uint64_t start = 0, end = 0;
      if (bits) {
        start = first * 8;
        const std::uint64_t end_offset = start + count * 8 - 1;
        end = end_offset < b.length ? end_offset : b.length - 1;
      } else {
        const auto from = mapped_offset(first, false);
        const auto to = mapped_offset(first + count - 1, true);
        if (!from || !to || *from > *to) continue;  // only bytes the scheme skips
        start = *from;
        end = *to;
      }
      shown.add(Address{b.start.space, b.start.offset + start}, Address{b.start.space, b.start.offset + end});
    }
    out.add(shown);
  }
  return out;
}

bool MemoryBlock::mapped() const {
  return !subs.empty() && (subs.front().type == SubBlock::BitMapped || subs.front().type == SubBlock::ByteMapped);
}

std::string_view MemoryBlock::type_name() const {
  if (subs.empty()) return "DEFAULT";
  if (subs.front().type == SubBlock::BitMapped) return "BIT_MAPPED";
  if (subs.front().type == SubBlock::ByteMapped) return "BYTE_MAPPED";
  return "DEFAULT";
}

Program::~Program() = default;

db::WriteGate write_gate(const db::Database& d, const compat::Profile& profile, const lang::LanguageRegistry& languages) {
  using Verdict = db::WriteGate::Verdict;
  db::WriteGate gate = db::write_gate(d, profile);
  if (gate.verdict == Verdict::ReadOnly || db::database_kind(d) != db::DatabaseKind::Program) return gate;
  std::map<std::string, std::string> info;
  (void)each(d, "Program", [&](const db::Record& rec) -> Result<void> {
    if (!rec.values.empty() && !rec.values[0].null && (rec.key.bytes == "Language ID" || rec.key.bytes == "Language Version")) {
      info[rec.key.bytes] = rec.values[0].bytes;
    }
    return {};
  }, true);
  const lang::LanguageVersionCheck check =
      lang::check_language_version(languages, info["Language ID"], info["Language Version"], "Ghidra " + std::string(profile.ghidra_version));
  using Check = lang::LanguageVersionCheck::Verdict;
  if (check.verdict == Check::Refused) return {Verdict::ReadOnly, check.reason};
  if (check.verdict == Check::Upgrade) {
    // Ghidra's one upgrade does both, its database and its language.
    if (gate.verdict == Verdict::NeedsUpgrade) return {Verdict::NeedsUpgrade, gate.reason + "; and " + check.reason};
    return {Verdict::NeedsUpgrade, check.reason};
  }
  return gate;
}

Result<std::unique_ptr<Program>> Program::open(std::unique_ptr<db::Database> db, std::string name,
                                               const lang::LanguageRegistry& languages, const compat::Profile& profile) {
  std::unique_ptr<Program> p(new Program);
  p->db_ = std::move(db);
  p->opened_db_ = p->db_;
  p->profile_ = &profile;
  p->name_ = std::move(name);
  const db::Database& d = *p->db_;

  std::map<std::string, std::string> info;
  if (auto r = each(d, "Program", [&](const db::Record& rec) -> Result<void> {
        if (!rec.values.empty() && !rec.values[0].null) info[rec.key.bytes] = rec.values[0].bytes;
        return {};
      }, true);
      !r) {
    return std::unexpected(r.error());
  }
  // ProgramDB.initializeProgramInfo: the name stored with it, whatever its file is called now.
  if (const auto stored = info.find("Program Name"); stored != info.end() && !stored->second.empty()) p->name_ = stored->second;
  p->language_id_ = info["Language ID"];
  p->language_version_ = info["Language Version"];
  p->compiler_spec_id_ = info["Compiler Spec ID"];
  p->db_version_ = parse_int(info["DB Version"]).value_or(0);
  p->language_ = languages.find(p->language_id_);
  if (p->language_ == nullptr) {
    // A language Ghidra has renamed: it's translated as Ghidra upgrades the program.
    const lang::LanguageVersionCheck check =
        lang::check_language_version(languages, p->language_id_, p->language_version_, "Ghidra " + std::string(profile.ghidra_version));
    if (!check.becomes.empty()) return fail(Errc::Unsupported, "language " + p->language_id_ + " is not installed: " + check.reason + " (open it once in Ghidra)");
    return fail(Errc::Unsupported, "language " + p->language_id_ + " is not installed");
  }

  auto sleigh = lang::SleighDisassembler::open(*p->language_);
  if (!sleigh) return std::unexpected(sleigh.error());
  auto pspec = lang::read_processor_spec(p->language_->processor_spec);
  if (!pspec) return std::unexpected(pspec.error());
  p->data_space_ = pspec->data_space;
  auto factory = AddressFactory::build((*sleigh)->spaces(), (*sleigh)->default_space(),
                                       pspec->segmented ? std::string_view(pspec->segmented->space) : std::string_view{},
                                       p->language_->truncated_spaces, pspec->segmented && pspec->segmented->type == "protected");
  if (!factory) return std::unexpected(factory.error());
  p->factory_ = std::move(*factory);
  auto registers = RegisterModel::build((*sleigh)->registers(), *pspec, *p->factory_);
  if (!registers) return std::unexpected(registers.error());
  p->registers_ = std::move(*registers);
  p->language_properties_ = pspec->properties;
  {
    // "next" follows the symbol before, as ProcessorSpec reads them.
    Address next;
    for (const lang::ProcessorSpecInfo::VolatileSymbol& s : pspec->default_symbols) {
      Address at = next;
      if (s.address != "next") at = p->addresses().parse(s.address).value_or(Address{});
      if (at.valid()) next = Address{at.space, at.offset + static_cast<std::uint64_t>(s.size)};
      if (at.valid()) p->default_symbols_.push_back({at, s.entry, s.type});
    }
  }
  std::vector<lang::ContextSetting> context = pspec->context;

  // Overlays (V1: name, base space), in key order, before any address is decoded.
  if (auto r = each(d, "Overlay Spaces", [&](const db::Record& rec) -> Result<void> {
        if (rec.values.size() < 2) return fail(Errc::Unsupported, "unsupported Overlay Spaces layout");
        auto o = p->factory_->add_overlay(rec.values[0].bytes, rec.values[1].bytes, rec.key.integer);
        if (!o) return std::unexpected(o.error());
        return {};
      });
      !r) {
    return std::unexpected(r.error());
  }

  const std::uint64_t image = parse_hex(info["Image Offset"]).value_or(0);
  p->image_base_ = Address{p->factory_->default_space(), image};
  auto map = AddressMap::load(d, *p->factory_, image);
  if (!map) return std::unexpected(map.error());
  p->address_map_ = std::move(*map);

  if (auto r = p->reload_options(); !r) {
    return std::unexpected(r.error());
  }
  if (auto r = each(d, "DataTypeManager", [&](const db::Record& rec) -> Result<void> {
        if (!rec.values.empty() && !rec.values[0].null) p->dtm_[rec.key.bytes] = rec.values[0].bytes;
        return {};
      });
      !r) {
    return std::unexpected(r.error());
  }
  p->pspec_context_ = std::move(context);
  if (auto r = p->load_compiler_spec(); !r) return std::unexpected(r.error());

  if (auto r = p->load_memory(); !r) return std::unexpected(r.error());
  return p;
}

Result<void> Program::load_compiler_spec() {
  // Program.getDefaultPointerSize(): the compiler spec's data organization, whose default
  // is the default space's pointer size (whole bytes).
  std::vector<lang::ContextSetting> context = pspec_context_;
  pointer_size_ = 0;
  pointer_shift_ = 0;
  bool found = false;
  for (const auto& cs : language_->compiler_specs) {
    if (cs.id != compiler_spec_id_) continue;
    auto spec = lang::read_compiler_spec(cs.spec_file);
    if (!spec) return std::unexpected(spec.error());
    found = true;
    context.insert(context.end(), spec->context.begin(), spec->context.end());
    stack_grows_negative_ = spec->stack_grows_negative;
    stack_reverse_justify_ = spec->stack_reverse_justify;
    if (auto it = spec->data_organization.find("pointer_size"); it != spec->data_organization.end()) pointer_size_ = it->second;
    if (auto it = spec->data_organization.find("pointer_shift"); it != spec->data_organization.end()) pointer_shift_ = it->second;
    // BasicCompilerSpec.setStackPointer: the stack space is as wide as the stack pointer,
    // at most as wide as the space it points into.
    const Register* sp = registers_.find(spec->stack_pointer);
    const AddressSpace* base = factory_->find(spec->stack_space);
    if (sp != nullptr && base != nullptr) factory_->set_stack_bits(std::min(sp->bit_length, base->bits));
    compiler_spec_ = std::move(*spec);
  }
  if (!found) compiler_spec_ = {};
  if (pointer_size_ == 0) pointer_size_ = (factory_->default_space()->bits + 7) / 8;
  auto defaults = resolve_context_defaults(registers_, *factory_, context);
  if (!defaults) return std::unexpected(defaults.error());
  context_defaults_ = flatten_context_defaults(*defaults);
  return {};
}

Result<void> Program::set_compiler_spec(std::string id) {
  if (std::ranges::none_of(language_->compiler_specs, [&](const auto& cs) { return cs.id == id; })) {
    return fail(Errc::NotFound, "language " + language_id_ + " has no compiler spec " + id);
  }
  const std::string before = std::exchange(compiler_spec_id_, std::move(id));
  if (auto r = load_compiler_spec(); !r) {
    compiler_spec_id_ = before;
    (void)load_compiler_spec();
    return r;
  }
  return {};
}

Result<void> Program::reload_options() {
  options_.clear();
  // Options are stored as "<list>.<name>" with a value and an OptionType ordinal.
  return each(*db_, "Property Table", [&](const db::Record& rec) -> Result<void> {
    const std::string& key = rec.key.bytes;
    const std::size_t dot = key.find('.');
    StoredOption o;
    o.list = dot == std::string::npos ? key : key.substr(0, dot);
    o.name = dot == std::string::npos ? std::string() : key.substr(dot + 1);
    if (!rec.values.empty() && !rec.values[0].null) o.value = rec.values[0].bytes;
    if (rec.values.size() > 1 && !rec.values[1].null) o.type = static_cast<int>(rec.values[1].integer);
    options_.push_back(std::move(o));
    return {};
  });
}

std::optional<std::string> Program::option(std::string_view list, std::string_view name) const {
  for (const auto& o : options_) {
    if (o.list == list && o.name == name) return o.value;
  }
  return std::nullopt;
}

std::vector<lang::XmlNode> Program::compiler_spec_extensions() const {
  std::vector<const StoredOption*> found;
  for (const StoredOption& o : options_) {
    if (o.list != "Specification Extensions") continue;
    const std::string_view n = o.name;
    if (n.starts_with("callfixup") || n.starts_with("callotherfixup") || n.starts_with("prototype") || n.starts_with("resolve")) found.push_back(&o);
  }
  std::ranges::sort(found, {}, &StoredOption::name);
  std::vector<lang::XmlNode> out;
  for (const StoredOption* o : found) {
    if (auto node = lang::parse_xml(o->value)) out.push_back(std::move(*node));
  }
  return out;
}

const AddressSpace* Program::default_data_space() const {
  const AddressSpace* space = data_space_.empty() ? nullptr : factory_->find(data_space_);
  return space != nullptr ? space : factory_->default_space();
}

void Program::adopt(std::shared_ptr<const db::Database> database) { db_ = std::move(database); }

void Program::set_image_base(Address base) {
  image_base_ = base;
  address_map_.set_image_base(base.offset);
}

Result<void> Program::reload_memory() {
  blocks_.clear();
  file_bytes_.clear();
  block_buffers_.clear();
  opened_db_ = db_;
  return load_memory();
}

Result<void> Program::reopen_bytes() {
  const db::Database& d = *db_;
  for (auto& [id, buffer] : block_buffers_) {
    auto c = db::ChainedBuffer::open(d, id);
    if (!c) return std::unexpected(c.error());
    buffer = std::move(*c);
  }
  for (FileBytes& fb : file_bytes_) {
    for (std::size_t i = 0; i < fb.original_ids.size(); ++i) {
      auto c = db::ChainedBuffer::open(d, fb.original_ids[i]);
      if (!c) return std::unexpected(c.error());
      fb.original[i] = std::move(*c);
    }
    for (std::size_t i = 0; i < fb.modified_ids.size(); ++i) {
      auto c = db::ChainedBuffer::open(d, fb.modified_ids[i], i < fb.original.size() ? &fb.original[i] : nullptr);
      if (!c) return std::unexpected(c.error());
      fb.modified[i] = std::move(*c);
    }
  }
  opened_db_ = db_;
  return {};
}

Result<void> Program::load_memory() {
  const db::Database& d = *db_;
  if (const auto* t = d.find_table("Memory Blocks"); t != nullptr && t->schema.version != kMemoryBlocksVersion) {
    // What a Ghidra before 12.0 saved isn't upgraded here.
    return fail(Errc::Unsupported, t->schema.version < kMemoryBlocksVersion
                                       ? "it was saved by a Ghidra older than 12.0 (its memory map is version " + std::to_string(t->schema.version) +
                                             "): open it in Ghidra 12 and save it there first"
                                       : "it was saved by a newer Ghidra (its memory map is version " + std::to_string(t->schema.version) + ")");
  }
  std::map<std::int64_t, std::size_t> by_id;
  if (auto r = each(d, "Memory Blocks", [&](const db::Record& rec) -> Result<void> {
        const auto& v = rec.values;
        MemoryBlock b;
        b.id = rec.key.integer;
        b.name = v.at(0).bytes;
        b.comment = text(v.at(1));
        b.source = text(v.at(2));
        b.flags = static_cast<std::uint8_t>(v.at(3).integer);
        b.start = decode(v.at(4).integer);
        b.length = static_cast<std::uint64_t>(v.at(5).integer);
        b.segment = static_cast<std::uint32_t>(v.at(6).integer);
        if (!b.start.valid()) return fail(Errc::Parse, "memory block " + b.name + " has no valid start address");
        by_id[b.id] = blocks_.size();
        blocks_.push_back(std::move(b));
        return {};
      });
      !r) {
    return std::unexpected(r.error());
  }
  if (auto r = each(d, "Sub Memory Blocks", [&](const db::Record& rec) -> Result<void> {
        const auto& v = rec.values;
        SubBlock s;
        s.id = rec.key.integer;
        s.type = static_cast<int>(v.at(1).integer);
        s.length = static_cast<std::uint64_t>(v.at(2).integer);
        s.offset = static_cast<std::uint64_t>(v.at(3).integer);
        s.int_data = static_cast<std::int32_t>(v.at(4).integer);
        s.long_data = v.at(5).integer;
        auto it = by_id.find(v.at(0).integer);
        if (it == by_id.end()) return fail(Errc::Parse, "sub-block " + std::to_string(s.id) + " has no parent block");
        if (s.type == SubBlock::Buffer && !block_buffers_.contains(s.int_data)) {
          auto c = db::ChainedBuffer::open(d, s.int_data);
          if (!c) return std::unexpected(c.error());
          block_buffers_.emplace(s.int_data, std::move(*c));
        }
        blocks_[it->second].subs.push_back(s);
        return {};
      });
      !r) {
    return std::unexpected(r.error());
  }
  for (auto& b : blocks_) {
    std::ranges::sort(b.subs, {}, &SubBlock::offset);
    if (b.subs.empty()) return fail(Errc::Parse, "memory block " + b.name + " has no sub-blocks");
  }
  std::ranges::sort(blocks_, [](const MemoryBlock& a, const MemoryBlock& b) { return a.start < b.start; });

  if (auto r = each(d, "File Bytes", [&](const db::Record& rec) -> Result<void> {
        const auto& v = rec.values;
        FileBytes fb;
        fb.id = rec.key.integer;
        fb.name = v.at(0).bytes;
        fb.file_offset = v.at(1).integer;
        fb.size = v.at(2).integer;
        auto ids = int_array(v.at(3));
        auto layered = int_array(v.at(4));
        if (!ids) return std::unexpected(ids.error());
        if (!layered) return std::unexpected(layered.error());
        for (std::size_t i = 0; i < ids->size(); ++i) {
          auto c = db::ChainedBuffer::open(d, (*ids)[i]);
          if (!c) return std::unexpected(c.error());
          fb.original.push_back(std::move(*c));
        }
        for (std::size_t i = 0; i < layered->size(); ++i) {
          auto c = db::ChainedBuffer::open(d, (*layered)[i], i < fb.original.size() ? &fb.original[i] : nullptr);
          if (!c) return std::unexpected(c.error());
          fb.modified.push_back(std::move(*c));
        }
        fb.original_ids.assign(ids->begin(), ids->end());
        fb.modified_ids.assign(layered->begin(), layered->end());
        file_bytes_.push_back(std::move(fb));
        return {};
      });
      !r) {
    return std::unexpected(r.error());
  }
  return {};
}

Result<void> Program::read_file_bytes(const FileBytes& fb, std::uint64_t offset, std::span<std::byte> out,
                                      bool modified) const {
  const auto& buffers = modified ? fb.modified : fb.original;
  std::uint64_t base = 0;
  std::size_t done = 0;
  for (const auto& buf : buffers) {
    const std::uint64_t end = base + buf.size();
    const std::uint64_t pos = offset + done;
    if (pos < end && done < out.size()) {
      const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(end - pos, out.size() - done));
      if (auto r = buf.read(pos - base, out.subspan(done, n)); !r) return r;
      done += n;
    }
    base = end;
  }
  if (done != out.size()) return fail(Errc::InvalidArgument, "read past the end of file bytes " + fb.name);
  return {};
}

std::optional<std::uint64_t> Program::readable_count(Address at, std::uint64_t size) const {
  thread_local int depth = 0;
  if (depth > 8 || !at.valid()) return std::nullopt;  // "Cyclic Access", which Java never throws: a stack overflow
  ++depth;
  struct Leave {
    ~Leave() { --depth; }
  } leave;
  const std::uint64_t max = at.space->max_offset();
  std::uint64_t done = 0;
  while (done < size) {
    if (at.offset + done < at.offset || at.offset + done > max) break;  // addNoWrap
    const Address here{at.space, at.offset + done};
    const MemoryBlock* b = block_at(here);
    if (b == nullptr || (!b->initialized() && !b->mapped())) break;
    const std::uint64_t offset = here.offset - b->start.offset;
    const std::uint64_t len = std::min(size - done, b->length - offset);
    if (!b->mapped()) {
      done += len;
      continue;
    }
    // A mapped block's one sub-block: ByteMappingScheme.getBytes, or each bit's byte read.
    const SubBlock& s = b->subs.front();
    const Address base = decode(s.long_data);
    if (!base.valid()) return std::nullopt;
    const std::uint64_t in_sub = offset - s.offset;
    const std::uint64_t n = std::min(len, s.length - in_sub);
    const auto source_at = [&](std::uint64_t from) -> std::optional<Address> {
      if (base.offset + from < base.offset || base.offset + from > base.space->max_offset()) return std::nullopt;  // "No memory at address"
      return Address{base.space, base.offset + from};
    };
    std::uint64_t got = 0;
    if (s.type == SubBlock::BitMapped) {
      for (std::uint64_t i = 0; i < n; ++i) {
        const auto src = source_at((offset + i) / 8);
        if (!src || readable_count(*src, 1) != 1) return std::nullopt;  // memMap.getByte
      }
      got = n;
    } else if (s.int_data == 0 || (s.int_data & 0x7f) <= 1) {
      const auto src = source_at(in_sub);
      if (!src) return std::nullopt;
      const auto r = readable_count(*src, n);
      if (!r) return std::nullopt;
      got = *r;
    } else {
      // A bulk read from the pattern's start, its unmapped bytes skipped.
      const auto source = static_cast<std::uint64_t>(s.int_data & 0x7f);
      const auto mapped = static_cast<std::uint64_t>((s.int_data >> 7) & 0x7f);
      const std::uint64_t partial = in_sub % mapped;
      const auto src = source_at(source * (in_sub / mapped) + partial);
      if (!src) return std::nullopt;
      const auto have = readable_count(*src, source * (n / mapped + 1));
      if (!have) return std::nullopt;
      std::uint64_t i = mapped - partial;
      bool skip = false;
      for (std::uint64_t at_buf = 0; at_buf < *have && got < n; ++at_buf) {
        if (!skip) {
          ++got;
          if (--i == 0) {
            skip = true;
            i = source - mapped;
          }
        } else if (--i == 0) {
          skip = false;
          i = mapped;
        }
      }
    }
    if (got == 0) break;
    done += got;
  }
  if (done == 0 && size > 0) return std::nullopt;
  return done;
}

Result<void> Program::read(Address at, std::span<std::byte> out) const {
  std::size_t done = 0;
  while (done < out.size()) {
    const Address here{at.space, at.offset + done};
    if (here.offset < at.offset) return fail(Errc::InvalidArgument, "the bytes run past the end of the address space");
    const MemoryBlock* block = block_at(here);
    if (block == nullptr || !(block->initialized() || block->mapped())) return fail(Errc::InvalidArgument, "Address " + here.str() + " isn't in initialized memory");
    const std::uint64_t off = here.offset - block->start.offset;
    const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(out.size() - done, block->length - off));
    if (auto r = read_block(*block, off, out.subspan(done, n)); !r) return r;
    done += n;
  }
  return {};
}

Result<void> Program::read_original(Address at, std::span<std::byte> out) const {
  if (auto r = read(at, out); !r) return r;
  for (std::size_t done = 0; done < out.size();) {
    const Address here{at.space, at.offset + done};
    const MemoryBlock* block = block_at(here);
    if (block == nullptr) break;
    const std::uint64_t in_block = here.offset - block->start.offset;
    std::size_t step = static_cast<std::size_t>(std::min<std::uint64_t>(out.size() - done, block->length - in_block));
    for (const SubBlock& s : block->subs) {
      if (in_block < s.offset || in_block >= s.offset + s.length) continue;
      step = static_cast<std::size_t>(std::min<std::uint64_t>(out.size() - done, s.offset + s.length - in_block));
      if (s.type != SubBlock::FileBytes) break;
      const auto fb = std::ranges::find(file_bytes_, static_cast<std::int64_t>(s.int_data), &FileBytes::id);
      if (fb == file_bytes_.end()) break;
      if (auto r = read_file_bytes(*fb, static_cast<std::uint64_t>(s.long_data) + (in_block - s.offset), out.subspan(done, step), false); !r) return r;
      break;
    }
    done += std::max<std::size_t>(step, 1);
  }
  return {};
}

Result<void> Program::read_block(const MemoryBlock& block, std::uint64_t offset, std::span<std::byte> out) const {
  if (offset > block.length || out.size() > block.length - offset) {
    return fail(Errc::InvalidArgument, "read past the end of block " + block.name);
  }
  std::size_t done = 0;
  for (const SubBlock& s : block.subs) {
    const std::uint64_t pos = offset + done;
    if (done == out.size()) break;
    if (pos >= s.offset + s.length || pos < s.offset) continue;
    const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(s.offset + s.length - pos, out.size() - done));
    const auto part = out.subspan(done, n);
    switch (s.type) {
      case SubBlock::Buffer: {
        auto it = block_buffers_.find(s.int_data);
        if (it == block_buffers_.end()) return fail(Errc::Internal, "missing block buffer");
        if (auto r = it->second.read(pos - s.offset, part); !r) return r;
        break;
      }
      case SubBlock::FileBytes: {
        auto fb = std::ranges::find(file_bytes_, static_cast<std::int64_t>(s.int_data), &FileBytes::id);
        if (fb == file_bytes_.end()) return fail(Errc::Parse, "block " + block.name + " names missing file bytes");
        if (auto r = read_file_bytes(*fb, static_cast<std::uint64_t>(s.long_data) + (pos - s.offset), part, true); !r) {
          return r;
        }
        break;
      }
      case SubBlock::ByteMapped:
      case SubBlock::BitMapped: {
        // Byte- and bit-mapped sub-blocks read through to the memory they map (cycles,
        // which Ghidra reports as "Cyclic Access", fail).
        thread_local int depth = 0;
        if (depth > 8) return fail(Errc::Parse, "block " + block.name + ": cyclic memory mapping");
        ++depth;
        struct Leave {
          ~Leave() { --depth; }
        } leave;
        const Address base = decode(s.long_data);
        if (!base.valid()) return fail(Errc::Parse, "block " + block.name + " maps an invalid address");
        // ByteMappingScheme: 0 is 1:1; else bits 7-13 mapped bytes, 0-6 source bytes.
        const std::uint64_t mapped = s.int_data == 0 ? 1 : std::max(1, (s.int_data >> 7) & 0x7f);
        const std::uint64_t source = s.int_data == 0 ? 1 : std::max(1, s.int_data & 0x7f);
        for (std::size_t i = 0; i < n; ++i) {
          const std::uint64_t in_sub = pos - s.offset + i;
          std::uint64_t from = 0;
          if (s.type == SubBlock::BitMapped) {
            from = in_sub / 8;
          } else {
            from = mapped == 1 && source == 1 ? in_sub : source * (in_sub / mapped) + in_sub % mapped;
          }
          const Address a{base.space, base.offset + from};
          const MemoryBlock* src = block_at(a);
          if (src == nullptr) return fail(Errc::Parse, "block " + block.name + " maps unmapped memory");
          std::array<std::byte, 1> b{};
          if (auto r = read_block(*src, a.offset - src->start.offset, b); !r) return r;
          part[i] = s.type == SubBlock::BitMapped ? std::byte{static_cast<unsigned char>((static_cast<unsigned>(b[0]) >> (in_sub % 8)) & 1)}
                                                  : b[0];
        }
        break;
      }
      default:
        return fail(Errc::Unsupported, "block " + block.name + ": reading this kind of sub-block is not supported yet");
    }
    done += n;
  }
  if (done != out.size()) return fail(Errc::Parse, "block " + block.name + " has gaps between its sub-blocks");
  return {};
}

}  // namespace geryon::program
