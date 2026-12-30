// ElfProgramBuilder's symbols, entry points, imports, strings and the read-only regions.

#include <algorithm>
#include <array>
#include <cctype>

#include <lzma.h>

#include "../items.hh"
#include "../java_hash.hh"
#include "elf_builder.hh"

namespace geryon::loaders::elf {

using changeset::Value;

namespace {

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

bool blank(const std::optional<std::string>& s) {
  return !s || std::all_of(s->begin(), s->end(), [](char c) { return c == ' ' || (c >= 0x09 && c <= 0x0d) || (c >= 0x1c && c <= 0x1f); });
}

/// Character.isAlphabetic, near enough for a symbol's first code point.
bool alphabetic(const std::string& s) {
  if (s.empty()) return false;
  const auto b = static_cast<unsigned char>(s[0]);
  return b >= 0x80 || std::isalpha(b) != 0;
}

}  // namespace

/// SymbolUtilities.replaceInvalidChars with ElfSymbolNameUtils' replacements: controls as ^@..^_,
/// DEL as ^?, a space as _, anything else invalid left out.
std::string replace_invalid_chars(const compat::Profile& profile, const std::string& s) {
  const auto invalid = [&](std::int32_t cp) {
    const auto ranges = profile.symbol_name_invalid;
    const auto it = std::ranges::upper_bound(ranges, cp, {}, &compat::CodePointRange::first);
    return it != ranges.begin() && std::prev(it)->last >= cp;
  };
  std::string out;
  for (std::size_t i = 0; i < s.size();) {
    const auto b = static_cast<unsigned char>(s[i]);
    std::size_t n = b < 0x80 ? 1 : b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : 2;
    n = std::min(n, s.size() - i);
    std::int32_t cp = b < 0x80 ? b : b & (0xff >> (n + 1));
    for (std::size_t k = 1; k < n; ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3f);
    if (!invalid(cp)) {
      out.append(s, i, n);
    } else if (cp < 0x20) {
      out += '^';
      out += static_cast<char>('@' + cp);
    } else if (cp == 0x7f) {
      out += "^?";
    } else if (cp == ' ') {
      out += '_';
    }
    i += n;
  }
  return out;
}

// --- what loading writes ---------------------------------------------------------------------

std::optional<std::int64_t> Builder::create_symbol(const Addr& at, const std::string& name, bool primary, bool pin) {
  auto made = apply("create_label", {{"address", Value::text(at.text())}, {"name", Value::text(name)}, {"pinned", Value::boolean(pin)}});
  if (!made || !made->as_int()) return std::nullopt;
  if (!primary) return *made->as_int();
  // checkPrimary.
  for (const ProgramSink::SymbolInfo& s : sink_.symbols_at(at.value())) {
    if (s.id == *made->as_int() && s.primary) return *made->as_int();
  }
  if (name.find('@') != std::string::npos && name.find('@') > 0) return *made->as_int();
  if (name.starts_with("$")) return *made->as_int();
  if (!alphabetic(name)) {
    if (const auto p = sink_.primary_symbol(at.value()); p && p->source != "DEFAULT" && alphabetic(p->name)) return *made->as_int();
  }
  // SetLabelPrimaryCmd: a function there takes the name, and keeps its id.
  apply("set_primary_label", {{"address", Value::text(at.text())}, {"name", Value::text(name)}});
  return *made->as_int();
}

bool Builder::create_one_byte_function(const std::optional<std::string>& name, const Addr& at, bool entry) {
  if (entry) apply("entry_point", {{"address", Value::text(at.text())}});
  const std::optional<std::string> wanted = name && !name->empty() ? name : std::nullopt;
  if (!sink_.function_at(at.value())) {
    Value::Object fields = {{"entry", Value::text(at.text())}, {"last", Value::text(at.text())}};
    if (wanted) fields.emplace_back("name", Value::text(*wanted));
    if (!apply("function_create", std::move(fields))) {
      log("Error while creating function at " + at.shown() + ": " + "invalid function");
      return false;
    }
  } else if (wanted) {
    create_symbol(at, *wanted, true, false);
  }
  return true;
}

bool Builder::create_data(const Addr& at, const std::string& type) {
  // Data of the same type there stays; DataUtilities.createData would refuse it.
  const std::string path = type.starts_with('/') ? type : "/" + type;
  if (const auto unit = sink_.unit_containing(at.value()); unit && !unit->instruction && unit->start == at.value() && unit->data_path == path) return true;
  if (!try_apply("create_data", {{"address", Value::text(at.text())}, {"type", Value::text(type)}, {"clear", Value::text("undefined")}})) {
    // DataType.getName: the path's last part.
    log("ELF data markup conflict while applying " + type.substr(type.rfind('/') + 1) + " at " + at.shown());
    return false;
  }
  return true;
}

void Builder::create_undefined_data(const Addr& at, int length) {
  if (!loaders::option_bool(options_, "Apply Undefined Symbol Data", true)) return;
  if (length > 8 || length == 0) length = 1;
  const std::string type = "undefined" + std::to_string(length);
  if (const auto unit = sink_.unit_containing(at.value()); unit && unit->start == at.value() && unit->length == static_cast<std::uint64_t>(length)) return;
  if (!apply("create_data", {{"address", Value::text(at.text())}, {"type", Value::text(type)}})) log("ELF data markup conflict at " + at.shown());
}

void Builder::set_comment(const Addr& at, const std::string& kind, const std::string& text) {
  apply("comment", {{"address", Value::text(at.text())}, {"kind", Value::text(kind)}, {"text", Value::text(text)}});
}

void Builder::append_comment(const Addr& at, const std::string& kind, const std::string& text) {
  const auto unit = sink_.comment_unit(at.value());
  if (!unit) return;
  const auto where = parse(Addr{unit->space, unit->offset}.text());
  if (!where) return;
  const auto existing = sink_.comment(at.value(), kind);
  if (existing && existing->find(text) != std::string::npos) return;
  set_comment(*where, kind, existing ? *existing + "\n" + text : text);
}

void Builder::add_reference(const Addr& from, const Addr& to, int op, const std::string& type, changeset::Source source) {
  apply("ref_memory", {{"from", Value::text(from.text())}, {"to", Value::text(to.text())}, {"op_index", Value::integer(op)}, {"type", Value::text(type)}},
        source);
}

std::optional<std::int64_t> Builder::got_value() {
  // getGOTValue: DT_PLTGOT, or the _GLOBAL_OFFSET_TABLE_ symbol if there's one of it.
  if (const DynamicTable* d = elf_.dynamic_table()) {
    if (const auto v = d->value(DT_PLTGOT)) return elf_.adjust_for_prelink(*v) + image_base_adjustment();
  }
  const auto got = sink_.global_symbols_named("_GLOBAL_OFFSET_TABLE_");
  if (got.size() > 1) log("Multiple _GLOBAL_OFFSET_TABLE_ symbols found!");
  if (got.size() != 1) return std::nullopt;
  const auto at = parse(got.front().at.space + ":" + hex(got.front().at.offset));
  if (!at) return std::nullopt;
  return static_cast<std::int64_t>(at->word_offset());
}

// --- symbol tables ---------------------------------------------------------------------------

void Builder::process_symbol_tables() {
  detail::JavaHashMap<Addr, int> data_allocation;
  std::vector<const SymbolTable*> tables;
  for (const auto& table : elf_.symbol_tables()) tables.push_back(table.get());
  for (const SymbolTable* table : gnu_debugdata_symbol_tables()) tables.push_back(table);
  for (const SymbolTable* table : tables) {
    // The minimal ELF's tables aren't loaded: their sections are found nowhere, though a table
    // without one is looked for by file offset, as Java does, in this file's loads.
    const std::optional<Addr> at = table->section != nullptr ? find_load_address(table->section, 0) : find_load_address(table->file_offset, table->length);
    if (at) markup_symbol_table(*at, *table);
    process_symbols(*table, data_allocation);
  }
  create_external_block();
  allocate_undefined_symbol_data(data_allocation);
}

std::vector<const SymbolTable*> Builder::gnu_debugdata_symbol_tables() {
  const SectionHeader* section = elf_.section(".gnu_debugdata");
  if (section == nullptr) return {};
  const std::optional<Addr> at = find_load_address(section, 0);
  if (!at) return {};
  // A minimal ELF's worth of xz; a decompression past this is taken as a bomb.
  constexpr std::uint64_t kMaxDecompressed = std::uint64_t{512} << 20;
  try {
    const auto compressed = sink_.read(at->value(), static_cast<std::size_t>(section->sh_size));
    if (!compressed) throw IoError("unreadable");
    // XZCompressorInputStream: the first .xz stream only.
    lzma_stream z = LZMA_STREAM_INIT;
    if (lzma_stream_decoder(&z, UINT64_MAX, 0) != LZMA_OK) throw IoError("xz decoder");
    std::vector<std::byte> out;
    std::array<std::uint8_t, 64 * 1024> chunk{};
    z.next_in = reinterpret_cast<const std::uint8_t*>(compressed->data());
    z.avail_in = compressed->size();
    lzma_ret rc = LZMA_OK;
    while (rc == LZMA_OK) {
      z.next_out = chunk.data();
      z.avail_out = chunk.size();
      rc = lzma_code(&z, LZMA_FINISH);
      const std::size_t made = chunk.size() - z.avail_out;
      const auto* first = reinterpret_cast<const std::byte*>(chunk.data());
      out.insert(out.end(), first, first + made);
      if (out.size() > kMaxDecompressed) rc = LZMA_MEMLIMIT_ERROR;
    }
    lzma_end(&z);
    if (rc != LZMA_STREAM_END) throw IoError("xz data");
    minidebug_bytes_ = std::make_unique<ByteProvider>(ByteProvider::from_bytes(std::move(out), ".gnu_debugdata"));
    // new ElfHeader(provider, null): what it would say goes nowhere.
    minidebug_ = std::make_unique<Header>(*minidebug_bytes_, elf_.profile(), nullptr);
    minidebug_->parse(elf::find_extension(*minidebug_));
    std::vector<const SymbolTable*> tables;
    std::size_t count = 0;
    for (const auto& table : minidebug_->symbol_tables()) {
      tables.push_back(table.get());
      count += table->symbols.size();
    }
    log("Found " + std::to_string(count) + " symbols in .gnu_debugdata");
    return tables;
  } catch (const IoError&) {
    log("Error extracting .gnu_debugdata section embedded symbols.");
  }
  return {};
}

void Builder::process_symbols(const SymbolTable& table, detail::JavaHashMap<Addr, int>& data_allocation) {
  for (const Symbol& s : table.symbols) {
    try {
      bool no_address = false;
      auto address = calculate_symbol_address(s, no_address);
      if (!address && !no_address) continue;
      bool fake_external = false;
      if (no_address) {
        if (s.name == "_GLOBAL_OFFSET_TABLE_") continue;
        if (blank(s.name)) continue;
        if (process_versioned_external(s)) continue;
        if (process_duplicate_external(s)) continue;
        address = allocate_external_symbol(s);
        if (!address) throw IoError("failed to allocate EXTERNAL block entry");
        fake_external = true;
      }
      if (s.is_object() && address->base->is_memory()) {
        if (s.st_size > 0 && s.st_size < 0x7fffffff) data_allocation.put(*address, static_cast<int>(s.st_size), java_hash(*address));
      }
      evaluate_symbol(s, *address, fake_external);
    } catch (const IoError& e) {
      log("Error creating symbol: " + s.formatted_name() + " - " + e.what());
    }
  }
}

std::optional<Addr> Builder::memory_register(const Symbol& s) const {
  if (blank(s.name)) return std::nullopt;
  const auto lookup = [&](const std::string& name) -> std::optional<Addr> {
    const program::Register* reg = language_.registers().find(name);
    if (reg == nullptr || reg->space == nullptr || !reg->space->is_memory()) return std::nullopt;
    const std::uint64_t word = reg->offset / reg->space->word_size;
    if (s.st_value == 0 || static_cast<std::uint64_t>(s.st_value) == word) return Addr{reg->space->name, reg->offset, reg->space};
    return std::nullopt;
  };
  if (auto a = lookup(*s.name)) return a;
  std::string stripped = *s.name;
  while (!stripped.empty() && stripped.front() == '_') stripped.erase(stripped.begin());
  while (!stripped.empty() && stripped.back() == '_') stripped.pop_back();
  return lookup(stripped);
}

std::optional<Addr> Builder::calculate_symbol_address(const Symbol& s, bool& no_address) {
  no_address = false;
  if (s.index == 0 || s.is_file()) return std::nullopt;
  if (s.is_tls()) {
    log("Unsupported Thread-Local Symbol not loaded: " + s.formatted_name());
    return std::nullopt;
  }
  bool extension_no_value = false;
  if (auto a = extension().calculate_symbol_address(*this, s, extension_no_value)) {
    const program::AddressSpace* space = language_.addresses().find(a->space);
    return Addr{a->space, a->offset, space};
  }
  if (extension_no_value) return std::nullopt;
  const std::int16_t index = s.st_shndx;
  const program::AddressSpace* space = &default_space();
  std::string overlay;  // the section's overlay space, where its symbols go
  std::int64_t offset = s.st_value;
  bool in_section = false;
  if (index == SHN_UNDEF) {
    if (auto reg = memory_register(s)) return reg;
    offset = extension().adjusted_memory_offset(offset, default_space());
    offset += image_base_adjustment();
  } else if (static_cast<std::uint16_t>(index) < static_cast<std::uint16_t>(SHN_LORESERVE) || index == SHN_XINDEX) {
    in_section = true;
    int section_index = static_cast<std::uint16_t>(index);
    if (index == SHN_XINDEX) {
      section_index = s.extended_section_index();
      if (section_index == 0) {
        log("Failed to read extended symbol section index: " + s.formatted_name() + " - value=0x" + hex(static_cast<std::uint64_t>(s.st_value)));
        return std::nullopt;
      }
    }
    if (section_index < static_cast<int>(elf_.sections().size())) {
      const SectionHeader& section = elf_.sections()[static_cast<std::size_t>(section_index)];
      const auto base = find_load_address(&section, 0);
      if (!base) {
        log("Unable to place symbol due to non-loaded section: " + s.formatted_name() + " - value=0x" + hex(static_cast<std::uint64_t>(s.st_value)) +
            ", section=" + section.name);
        return std::nullopt;
      }
      space = base->base;
      if (base->overlay()) overlay = base->space;
      if (const auto rel = extension().section_symbol_relative_offset(section, base->value(), s)) {
        auto placed = base->add_no_wrap(*rel * static_cast<std::int64_t>(base->base->word_size));
        if (!placed) {
          log("Unable to place symbol within section (address overflow): " + s.formatted_name() + " - value=0x" + hex(static_cast<std::uint64_t>(s.st_value)) +
              ", section=" + section.name);
          return std::nullopt;
        }
        return placed;
      }
    } else if (elf_.is_relocatable()) {
      log("No Memory for symbol: " + s.formatted_name() + " - 0x" + hex(static_cast<std::uint64_t>(s.st_value)));
      return std::nullopt;
    }
    offset = extension().adjusted_memory_offset(offset, *space);
    if (space == &default_space()) {
      offset = elf_.adjust_for_prelink(offset) + image_base_adjustment();
    } else if (space == &default_data_space()) {
      offset += data_image_base();
    }
  } else if (index == SHN_ABS) {
    space = &default_data_space();
    if (s.is_function()) {
      space = &default_space();
    } else if (auto reg = memory_register(s)) {
      return reg;
    }
  } else if (index == SHN_COMMON) {
    no_address = true;
    return std::nullopt;
  } else {
    log("Unable to place symbol: " + s.formatted_name() + " - value=0x" + hex(static_cast<std::uint64_t>(s.st_value)) + ", section-index=0x" +
        hex(static_cast<std::uint16_t>(index)));
    return std::nullopt;
  }
  // symbolSpace.getTruncatedAddress: in the overlay, if the section is one.
  Addr address = truncated(*space, static_cast<std::uint64_t>(offset));
  if (!overlay.empty()) address.space = overlay;
  if (in_section || s.is_absolute()) return address;
  if (s.is_external() || (!s.is_section() && s.st_value == 0) || s.st_value == 1) {
    no_address = true;
    return std::nullopt;
  }
  return address;
}

std::optional<Addr> Builder::external_block_symbol(const std::string& name) const {
  const auto found = external_names_.find(name);
  if (found == external_names_.end() || found->second.empty() || !external_limits_ || !last_external_) return std::nullopt;
  for (const Addr& a : found->second) {
    if (!(a < external_limits_->first) && !(*last_external_ < a)) return a;
  }
  return std::nullopt;
}

bool Builder::process_versioned_external(const Symbol& s) {
  if (blank(s.name)) return false;
  std::size_t index = s.name->find('@');
  if (index == std::string::npos || !last_external_) return false;
  if (const std::size_t alt = s.name->find("@@"); alt != std::string::npos && alt > 0) index = alt;
  const auto found = external_block_symbol(s.name->substr(0, index));
  if (!found) return false;
  // listing.getComment then setComment: the versions pile up as PRE lines.
  std::string comment = *s.name;
  if (const auto existing = versioned_comments_.find(*found); existing != versioned_comments_.end() && !existing->second.empty()) {
    comment = existing->second + "\n" + *s.name;
  }
  versioned_comments_[*found] = comment;
  set_comment(*found, "PRE", comment);
  set_symbol_address(s, *found);
  return true;
}

bool Builder::process_duplicate_external(const Symbol& s) {
  if (!last_external_ || blank(s.name)) return false;
  if (const auto found = external_block_symbol(*s.name)) {
    set_symbol_address(s, *found);
    return true;
  }
  return false;
}

std::optional<Addr> Builder::allocate_external_symbol(const Symbol& s) {
  const int align = extension().default_alignment(*this);
  std::int64_t size = s.st_size;
  if (s.is_object() && size > 0 && size < 0x7fffffff) {
    size = static_cast<std::int64_t>((static_cast<std::uint64_t>(size) + static_cast<std::uint64_t>(align) - 1) / static_cast<std::uint64_t>(align) *
                                     static_cast<std::uint64_t>(align));
  } else {
    size = align;
  }
  // getNextExternalBlockEntryAddress.
  if (!next_external_ && !next_external_none_) {
    external_limits_ = allocate_linkage_block(extension().linkage_block_alignment(), -1, "EXTERNAL block");
    if (external_limits_) {
      next_external_ = external_limits_->first;
    } else {
      next_external_none_ = true;
    }
  }
  if (next_external_none_ || !next_external_) return std::nullopt;
  const Addr at = *next_external_;
  const auto last = at.add_no_wrap(size - 1);
  if (last && !(external_limits_->last < *last)) {
    last_external_ = *last;
    next_external_ = last->add_no_wrap(1);
    if (!next_external_ || external_limits_->last < *next_external_) {
      next_external_.reset();
      next_external_none_ = true;
    }
  } else {
    next_external_.reset();
    next_external_none_ = true;
    return std::nullopt;
  }
  return at;
}

std::optional<LoadRange> Builder::allocate_linkage_block(int alignment, int size, const std::string& purpose) {
  const program::AddressSpace& space = default_space();
  // A map of the space: free from `alignment` up, taken where blocks and earlier linkage are.
  std::vector<std::pair<std::uint64_t, std::uint64_t>> taken;
  for (const auto& [a, b] : allocated_regions_) taken.emplace_back(a.offset, b.offset);
  for (const BlockInfo& b : sink_.blocks()) {
    const program::AddressSpace* s = language_.addresses().find(b.start.space);
    const program::AddressSpace* physical = s != nullptr ? s : nullptr;
    if (physical == nullptr) continue;  // an overlay: not where physical memory goes
    if (physical != &space) continue;
    taken.emplace_back(b.start.offset, b.start.offset + b.length - 1);
  }
  std::ranges::sort(taken);
  std::vector<std::pair<std::uint64_t, std::uint64_t>> free;
  std::uint64_t at = truncated(space, static_cast<std::uint64_t>(alignment)).offset;
  for (const auto& [a, b] : taken) {
    if (b < at) continue;
    if (a > at) free.emplace_back(at, a - 1);
    if (b == space.max_offset()) {
      at = space.max_offset();
      free.clear();
      break;
    }
    at = std::max(at, b + 1);
  }
  if (at <= space.max_offset() && (taken.empty() || taken.back().second < space.max_offset())) free.emplace_back(at, space.max_offset());
  const std::uint64_t preferred = static_cast<std::uint64_t>(size <= 0 ? extension().preferred_external_block_size() : size);
  std::optional<std::pair<std::uint64_t, std::uint64_t>> max, last_big;
  for (const auto& r : free) {
    const std::uint64_t length = r.second - r.first + 1;
    if (!max || max->second - max->first + 1 < length) max = r;
    const std::uint64_t aligned = (r.first + static_cast<std::uint64_t>(alignment) - 1) / static_cast<std::uint64_t>(alignment) * static_cast<std::uint64_t>(alignment);
    if (length - (aligned - r.first) >= preferred) last_big = r;
  }
  if (!max || (size > 0 && max->second - max->first + 1 < static_cast<std::uint64_t>(size))) {
    log("ELF unable to find unallocated memory required for " + purpose + ": " + elf_.provider().name());
    return std::nullopt;
  }
  auto chosen = *max;
  if (last_big && last_big->first > max->first) chosen = *last_big;
  const std::uint64_t aligned = (chosen.first + static_cast<std::uint64_t>(alignment) - 1) / static_cast<std::uint64_t>(alignment) * static_cast<std::uint64_t>(alignment);
  LoadRange range{{space.name, aligned, &space}, {space.name, chosen.second, &space}};
  if (size > 0) {
    if (chosen.second - aligned + 1 > static_cast<std::uint64_t>(size)) range.last.offset = aligned + static_cast<std::uint64_t>(size) - 1;
    allocated_regions_.emplace_back(range.first, range.last);
  }
  return range;
}

void Builder::create_external_block() {
  if (!last_external_) return;
  const Addr start = external_limits_->first;
  const std::int64_t size = static_cast<std::int64_t>(last_external_->offset - start.offset) + 1;
  auto made = apply("block_uninitialized", {{"name", Value::text("EXTERNAL")},
                                            {"address", Value::text(start.text())},
                                            {"length", Value::integer(size)},
                                            {"flags", Value::integer(detail::kRead | detail::kWrite | detail::kArtificial)},
                                            {"comment", Value::text("NOTE: This block is artificial and allows ELF Relocations to work correctly")},
                                            {"source", Value::text("Elf Loader")}});
  if (!made || made->as_text() == nullptr) log("Error creating external memory block:  - could not be made");
}

void Builder::allocate_undefined_symbol_data(const detail::JavaHashMap<Addr, int>& data_allocation) {
  if (!loaders::option_bool(options_, "Apply Undefined Symbol Data", true)) return;
  // HashMap<Address, Integer>'s order: where objects overlap, the first made stays.
  for (const auto& [at, size] : data_allocation.ordered()) {
    if (!block_at(at)) continue;
    // listing.createData of Undefined.getUndefinedDataType: what conflicts stays as it is.
    const std::string type = size > 8 ? "undefined1[" + std::to_string(size) + "]" : "undefined" + std::to_string(size);
    apply("create_data", {{"address", Value::text(at.text())}, {"type", Value::text(type)}});
  }
}

void Builder::evaluate_symbol(const Symbol& s, Addr address, bool fake_external) {
  std::optional<Addr> at = address;
  if (address.base->is_memory()) {
    const auto evaluated = extension().evaluate_symbol(*this, s, address.value(), fake_external);
    if (!evaluated) {
      at.reset();
    } else {
      at = Addr{evaluated->space, evaluated->offset, address.base};
    }
  }
  if (!at) return;
  set_symbol_address(s, *at);
  if (s.is_section()) return;
  if (blank(s.name)) return;
  std::string name = *s.name;
  if (at->base->name == "const") {
    define_equate(name, static_cast<std::int64_t>(at->offset));
    return;
  }
  bool primary = s.is_function() || s.type() == STT_OBJECT || s.st_size != 0;
  if (name.find('@') != std::string::npos) {
    primary = false;
  } else if (!primary && (s.is_global() || s.is_weak())) {
    primary = !sink_.primary_symbol(at->value()).has_value();
  }
  const std::string valid = replace_invalid_chars(elf_.profile(), name);
  if (valid != name) {
    log("Unsupported symbol name has been escaped: \"" + valid + "\"");
    name = valid;
  }
  create_symbol(*at, name, primary, s.is_absolute());
  if (fake_external) external_names_[name].push_back(*at);
  if ((s.is_global() || s.is_weak()) && !fake_external) apply("entry_point", {{"address", Value::text(at->text())}});
  const bool function_there = sink_.function_at(at->value()).has_value();
  if (s.is_function(true)) {
    if (!function_there && create_one_byte_function(std::nullopt, *at, false) && fake_external && !sink_.function_at(at->value()).value_or(false)) {
      const auto external = apply("external_function", {{"name", Value::text(name)}});
      if (external && external->as_text() != nullptr) {
        apply("function_thunk", {{"entry", Value::text(at->text())}, {"to", *external}});
        // The thunk takes its name from what it thunks, so its own label goes.
        for (const ProgramSink::SymbolInfo& sym : sink_.symbols_at(at->value())) {
          if (sym.function && sym.source != "DEFAULT") apply("delete", {{"address", Value::text(at->text())}, {"name", Value::text(sym.name)}});
        }
      }
    }
  } else if (s.is_function(false) && !function_there) {
    apply("address_set_map", {{"map", Value::text("CodeMap")}, {"address", Value::text(at->text())}});
    apply("address_set_map", {{"map", Value::text("ColdEntries")}, {"address", Value::text(at->text())}});
  }
}

bool Builder::create_external_function_linkage(const std::string& name, const Addr& at, const std::optional<Addr>& indirect) {
  if (const auto thunk = sink_.function_at(at.value())) {
    if (*thunk) return true;  // linkage already made
  } else if (!create_one_byte_function(std::nullopt, at, false)) {
    return false;
  }
  auto external = try_apply("external_function", {{"name", Value::text(name)}});
  if (!external || external->as_text() == nullptr) {
    log("Failed to create external function '" + name + "': " + (external ? std::string("no location") : external.error().message));
    return false;
  }
  if (indirect) {
    const auto block = block_at(*indirect);
    if (!block) {
      log("Indirect linkage memory not found at: " + indirect->shown());
      return false;
    }
    if (!block->initialized) {
      apply("block_initialize", {{"address", Value::text(Addr{block->start.space, block->start.offset, indirect->base}.text())}, {"fill", Value::integer(0)}});
    }
    const int size = elf_.is_64bit() ? 8 : 4;
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    const std::uint64_t word = at.word_offset();
    for (int i = 0; i < size; ++i) bytes[static_cast<std::size_t>(elf_.big_endian() ? size - 1 - i : i)] = static_cast<std::uint8_t>(word >> (8 * i));
    if (auto w = try_apply("write_bytes", {{"address", Value::text(indirect->text())}, {"hex", Value::bytes(std::move(bytes))}}); !w) {
      log("Failed to establish linkage to external function '" + name + "': " + w.error().message);
      return false;
    }
    // A constant pointer.
    if (create_data(*indirect, "pointer")) {
      apply("data_setting", {{"address", Value::text(indirect->text())}, {"name", Value::text("mutability")}, {"value", Value::integer(2)}});
    }
  }
  apply("function_thunk", {{"entry", Value::text(at.text())}, {"to", *external}});
  // removeOldSymbol: the one matching symbol at the linkage goes, so it demangles in the library.
  const auto remove_old = [&](const Addr& where) {
    const auto symbols = sink_.symbols_at(where.value());
    if (symbols.size() != 1 || symbols.front().name != name) return false;
    return apply("delete", {{"address", Value::text(where.text())}, {"name", Value::text(name)}}).has_value();
  };
  if (!indirect || !remove_old(*indirect)) remove_old(at);
  return true;
}

std::int32_t Builder::java_hash(const Addr& a) const {
  // GenericAddressSpace: name.hashCode() ^ type; OverlayAddressSpace: Objects.hash(name, base).
  const auto space_hash = [](const program::AddressSpace& s) { return detail::java_string_hash(s.name) ^ static_cast<std::int32_t>(s.type); };
  std::int32_t space = space_hash(*a.base);
  if (a.overlay()) space = static_cast<std::int32_t>(31U * (31U + static_cast<std::uint32_t>(detail::java_string_hash(a.space))) + static_cast<std::uint32_t>(space));
  const auto offset = static_cast<std::int32_t>(static_cast<std::uint32_t>(a.offset >> 32) ^ static_cast<std::uint32_t>(a.offset));
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(space) << 16) ^ offset;
}

void Builder::mark_as_code(const Addr& at) { apply("address_set_map", {{"map", Value::text("CodeMap")}, {"address", Value::text(at.text())}}); }

// --- entry points, imports -------------------------------------------------------------------

void Builder::process_entry_points() {
  const std::int64_t entry = elf_.entry();
  if (entry != 0 && (elf_.is_executable() || elf_.is_shared_object())) {
    if (const auto at = create_entry_function("entry", entry)) {
      add_header_reference(11, *at);
      if (sink_.function_at(at->value()) && (elf_.e_ident_osabi == 3 || elf_.e_ident_osabi == 0)) {
        apply("function_convention", {{"entry", Value::text(at->text())}, {"name", Value::text("processEntry")}});
      }
    }
  }
  create_dynamic_entry_points(DT_INIT, std::nullopt, "_INIT_");
  create_dynamic_entry_points(DT_FINI, std::nullopt, "_FINI_");
  create_dynamic_entry_points(DT_INIT_ARRAY, DT_INIT_ARRAYSZ, "_INIT_");
  create_dynamic_entry_points(DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, "_PREINIT_");
  create_dynamic_entry_points(DT_FINI_ARRAY, DT_FINI_ARRAYSZ, "_FINI_");
}

void Builder::create_dynamic_entry_points(int tag, std::optional<int> size_tag, const std::string& base_name) {
  const DynamicTable* d = elf_.dynamic_table();
  if (d == nullptr) return;
  const auto value = d->value(tag);
  if (!value) return;
  const std::int64_t offset = elf_.adjust_for_prelink(*value);
  if (!size_tag) {
    const compat::ElfType* t = elf_.dynamic_type(tag);
    create_entry_function("_" + std::string(t != nullptr ? t->name : "?"), offset);
    return;
  }
  const Addr array = default_address(offset);
  const int pointer = elf_.is_32bit() ? 4 : 8;
  std::string type = elf_.is_32bit() ? "dword" : "qword";
  const bool relocated = has_relocation(array);
  if (relocated || (image_base_adjustment() == 0 && elf_.adjust_for_prelink(0) == 0)) type = "pointer";
  const auto size = d->value(*size_tag);
  if (!size) return;
  const std::int64_t count = *size / pointer;
  for (std::int64_t i = 0; i < count; ++i) {
    Addr at;
    try {
      at = array.add(i * pointer);
    } catch (const IoError&) {
      break;
    }
    create_data(at, type);
    const auto unit = sink_.unit_containing(at.value());
    if (!unit || unit->start != at.value()) break;
    const auto bytes = sink_.read(at.value(), static_cast<std::size_t>(pointer));
    if (!bytes) break;
    std::uint64_t v = 0;
    for (int k = 0; k < pointer; ++k) {
      const auto b = static_cast<std::uint64_t>((*bytes)[static_cast<std::size_t>(elf_.big_endian() ? k : pointer - 1 - k)]);
      v = (v << 8) | b;
    }
    Addr target;
    if (type == "pointer") {
      // A pointer's value is its address.
      target = truncated(default_space(), v);
    } else {
      if (v == 0) continue;
      target = default_address(elf_.adjust_for_prelink(static_cast<std::int64_t>(v)));
      add_reference(at, target, 0, "DATA", changeset::Source::Analysis);
    }
    create_entry_function(base_name + std::to_string(i), target);
  }
}

std::optional<Addr> Builder::create_entry_function(const std::string& name, std::int64_t word_offset) {
  const Addr at = truncated(default_space(), static_cast<std::uint64_t>(word_offset + image_base_adjustment()));
  create_entry_function(name, at);
  return at;
}

void Builder::create_entry_function(const std::string& name, Addr at) {
  const auto block = block_at(at);
  if (!block || (block->flags & detail::kExecute) == 0) return;
  if (const auto moved = extension().creating_function(*this, at.value())) at = Addr{moved->space, moved->offset, at.base};
  if (sink_.function_at(at.value())) {
    apply("entry_point", {{"address", Value::text(at.text())}});
    return;
  }
  create_one_byte_function(name, at, true);
}

void Builder::process_imports() {
  if (elf_.dynamic_table() == nullptr) return;
  for (const std::string& library : elf_.dynamic_library_names()) {
    if (!apply("external_library", {{"name", Value::text(library)}})) log("Bad library name: " + library);
  }
}

// --- strings, GNU versions, read-only regions, the interpreter -------------------------------

void Builder::process_string_tables() {
  for (const auto& table : elf_.string_tables()) {
    std::optional<Addr> at = table->section != nullptr ? find_load_address(table->section, 0) : find_load_address(table->file_offset, 1);
    if (!at) continue;
    const auto block = block_at(*at);
    if (!block) continue;
    const std::int64_t room = static_cast<std::int64_t>(block->start.offset + block->length - at->offset);
    const std::int64_t limit = std::min(table->length, room);
    if (limit <= 0) continue;
    // markupStringTable: a UTF-8 string after another, from the second byte.
    auto end = at->add_no_wrap(limit - 1);
    if (!end) continue;
    auto here = at->add_no_wrap(1);
    while (here && *here < *end) {
      const auto unit = sink_.unit_containing(here->value());
      if (!unit || unit->start != here->value() || unit->data_type != "string-utf8") {
        if (!apply("create_data", {{"address", Value::text(here->text())}, {"type", Value::text("string-utf8")}})) break;
      }
      const auto made = sink_.unit_containing(here->value());
      if (!made) break;
      here = here->add_no_wrap(static_cast<std::int64_t>(made->length));
    }
  }
}

void Builder::process_gnu() {
  std::optional<Addr> table;
  if (const DynamicTable* d = elf_.dynamic_table()) {
    if (const auto v = d->value(0x6ffffff0)) table = default_address(*v);  // DT_VERSYM
  }
  if (!table) {
    const auto versym = elf_.sections(SHT_GNU_versym);
    if (versym.empty()) return;
    table = find_load_address(versym.front(), 0);
  }
  if (!table) return;
  const auto block = block_at(*table);
  if (!block) return;
  const SymbolTable* symbols = elf_.dynamic_symbol_table();
  if (symbols == nullptr) return;
  const std::uint64_t room = block->start.offset + block->length - table->offset;
  const auto count = std::min<std::uint64_t>(room / 2, symbols->symbols.size());
  Addr at = *table;
  for (std::uint64_t i = 0; i < count; ++i) {
    apply("create_data", {{"address", Value::text(at.text())}, {"type", Value::text("word")}});
    if (sink_.unit_containing(at.value())) {
      const Symbol& s = symbols->symbols[i];
      std::string comment = s.name.value_or("");
      if (blank(s.name)) comment = hex(static_cast<std::uint64_t>(s.st_value));
      set_comment(at, "EOL", comment);
    }
    const auto next = at.add_no_wrap(2);
    if (!next) break;
    at = *next;
  }
}

void Builder::adjust_read_only_regions() {
  for (const ProgramHeader* relro : elf_.program_headers(PT_GNU_RELRO)) {
    const std::int64_t size = relro->p_memsz;
    if (size <= 0) {
      log("PT_GNU_RELRO has unsupported memory size: " + std::to_string(size));
      continue;
    }
    const Addr start = segment_load_address(*relro);
    if (!start.base->is_loaded()) {
      log("Failed to identify PT_GNU_RELRO memory at address offset " + hex(static_cast<std::uint64_t>(relro->virtual_address())));
      continue;
    }
    const Addr end = start.add(relro->adjusted_memory_size() - 1);
    // setReadOnlyMemory over what's loaded and initialized of the range.
    bool any = false;
    for (const BlockInfo& b : sink_.blocks()) {
      if (b.start.space != start.space || !b.initialized) continue;
      const std::uint64_t bs = b.start.offset, be = b.start.offset + b.length - 1;
      if (be < start.offset || bs > end.offset) continue;
      any = true;
    }
    if (!any) {
      log("Ignored attempt to set non-loaded memory as read-only: " + start.shown() + "-" + end.shown());
      continue;
    }
    std::uint64_t at = start.offset;
    while (at <= end.offset) {
      const auto block = block_at(Addr{start.space, at, start.base});
      if (!block || !block->initialized) {
        // Skip to the next initialized block in range.
        std::optional<std::uint64_t> next;
        for (const BlockInfo& b : sink_.blocks()) {
          if (b.start.space == start.space && b.initialized && b.start.offset > at && b.start.offset <= end.offset) {
            next = next ? std::min(*next, b.start.offset) : b.start.offset;
          }
        }
        if (!next) break;
        at = *next;
        continue;
      }
      std::uint64_t block_end = block->start.offset + block->length - 1;
      if ((block->flags & detail::kWrite) != 0) {
        bool split = false;
        // The block's start is its own (Java compares the block's start with itself): only the end splits.
        if (end.offset < block_end) {
          apply("block_split_at", {{"address", Value::text(Addr{start.space, end.offset + 1, start.base}.text())}});
          block_end = end.offset;
          split = true;
        }
        log("Setting block " + block->name + " to read-only" + std::string(split ? " (block split was required)" : ""));
        apply("block_flags", {{"address", Value::text(Addr{block->start.space, block->start.offset, start.base}.text())},
                              {"flags", Value::integer(block->flags & ~detail::kWrite)}});
      }
      if (block_end == ~std::uint64_t{0}) break;
      at = block_end + 1;
    }
  }
}

void Builder::markup_interpreter() {
  std::optional<Addr> at;
  const auto interps = elf_.program_headers(PT_INTERP);
  if (!interps.empty()) {
    if (interps.front()->p_offset == 0) {
      log("ELF PT_INTERP appears to have been stripped from binary");
      return;
    }
    at = find_load_address(interps.front()->p_offset, 1);
  }
  if (!at) {
    if (const SectionHeader* s = elf_.section(".interp")) at = find_load_address(s, 0);
  }
  if (!at) return;
  create_data(*at, "TerminatedCString");
  set_comment(*at, "EOL", "Initial Elf program interpreter");
}

}  // namespace geryon::loaders::elf
