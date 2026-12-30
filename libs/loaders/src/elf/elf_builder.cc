#include "elf_builder.hh"

#include <zlib.h>

#include <algorithm>
#include <cstring>

#include "../items.hh"
#include "geryon/program/symbols.hh"

namespace geryon::loaders::elf {

using changeset::Value;

namespace {

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

std::string java_trim(const std::string& s) {
  std::size_t a = 0, b = s.size();
  while (a < b && static_cast<unsigned char>(s[a]) <= ' ') ++a;
  while (b > a && static_cast<unsigned char>(s[b - 1]) <= ' ') --b;
  return s.substr(a, b - a);
}

constexpr std::int64_t kMaxBinary = 1LL << 34;  // Memory.MAX_BINARY_SIZE, 16 GB
constexpr std::int64_t kMaxBlock = 1LL << 34;   // Memory.MAX_BLOCK_SIZE
constexpr std::string_view kSource = "Elf Loader";

int flags_of(bool r, bool w, bool x) { return (r ? detail::kRead : 0) | (w ? detail::kWrite : 0) | (x ? detail::kExecute : 0); }

}  // namespace

// --- Addr ------------------------------------------------------------------------------------

std::string Addr::text() const { return space + ":" + hex(offset); }

Addr Addr::add(std::int64_t n) const {
  auto a = add_no_wrap(n);
  if (a) return *a;
  // AbstractAddressSpace.addNoWrap and subtractNoWrap's AddressOverflowException, the address as
  // Address.toString shows it.
  const std::uint64_t max = base->max_offset();
  const std::uint64_t space_size = base->bits >= 64 || max == ~std::uint64_t{0} ? 0 : max + 1;
  if (n < 0) {
    const std::uint64_t d = n == INT64_MIN ? static_cast<std::uint64_t>(n) : static_cast<std::uint64_t>(-n);
    throw IoError("Address Overflow in subtract: " + shown() + " - 0x" + hex(d));
  }
  const auto d = static_cast<std::uint64_t>(n);
  throw IoError("Address Overflow in add: " + shown() + (space_size != 0 && d > space_size ? " + 0x" : " 0x") + hex(d));
}

std::optional<Addr> Addr::add_no_wrap(std::int64_t n) const {
  const std::uint64_t max = base->max_offset();
  if (n >= 0 ? static_cast<std::uint64_t>(n) > max - offset : static_cast<std::uint64_t>(-n) > offset) return std::nullopt;
  return Addr{space, offset + static_cast<std::uint64_t>(n), base};
}

std::string Addr::shown(bool show_space) const {
  // Address.toString: hex padded to 8 digits (fewer for a small space); the space shown when asked
  // or for a non-default one.
  const int digits = std::min(8, (base->bits + 3) / 4);
  char buf[32];
  std::snprintf(buf, sizeof buf, "%0*llx", digits, static_cast<unsigned long long>(offset / base->word_size));
  std::string out = buf;
  if (base->word_size > 1 && offset % base->word_size != 0) out += "." + std::to_string(offset % base->word_size);
  if (show_space || overlay() || base->show_name) out = space + (overlay() ? "::" : ":") + out;
  return out;
}

bool operator<(const Addr& a, const Addr& b) {
  if (a.space != b.space) {
    const int ia = a.base != nullptr ? a.base->space_id() : 0, ib = b.base != nullptr ? b.base->space_id() : 0;
    if (ia != ib || a.overlay() == b.overlay()) return ia != ib ? ia < ib : a.space < b.space;
    return !a.overlay();
  }
  return a.offset < b.offset;
}

// --- Builder basics --------------------------------------------------------------------------

Builder::Builder(Header& elf, ProgramSink& sink, const Language& language, const std::vector<Option>& options, MessageLog& log)
    : elf_(elf), sink_(sink), language_(language), options_(options), log_(log), file_size_(static_cast<std::int64_t>(elf.provider().length())) {}

const program::AddressSpace& Builder::default_data_space() const {
  const std::string& data = language_.processor_spec().data_space;
  if (!data.empty()) {
    if (const program::AddressSpace* s = language_.addresses().find(data)) return *s;
  }
  return default_space();
}

const program::AddressSpace& Builder::other_space() const {
  const program::AddressSpace* s = language_.addresses().find("OTHER");
  if (s == nullptr) throw IoError("the language has no OTHER space");
  return *s;
}

int Builder::pointer_size() const {
  const auto& organization = language_.compiler_spec().data_organization;
  const auto named = organization.find("pointer_size");
  return named != organization.end() ? named->second : default_space().pointer_size();
}

Addr Builder::truncated(const program::AddressSpace& space, std::uint64_t word_offset) const {
  const std::uint64_t max_word = space.max_offset() / space.word_size;
  if (max_word != ~std::uint64_t{0}) word_offset &= max_word;
  return {space.name, word_offset * space.word_size, &space};
}

Addr Builder::default_address(std::int64_t word_offset) const {
  return truncated(default_space(), static_cast<std::uint64_t>(word_offset + image_base_adjustment()));
}

std::int64_t Builder::image_base_adjustment() const { return image_base_word_ - elf_.image_base(); }

std::optional<Addr> Builder::parse(const std::string& text) const {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string::npos) return std::nullopt;
  const std::string space = text.substr(0, colon);
  const std::uint64_t offset = std::strtoull(text.c_str() + colon + 1, nullptr, 16);
  if (const program::AddressSpace* s = language_.addresses().find(space)) return Addr{space, offset, s};
  // An overlay the load made: over the space the block was asked for, which OTHER stands for when
  // it wasn't loaded.
  if (const auto it = overlay_bases_.find(space); it != overlay_bases_.end()) return Addr{space, offset, it->second};
  return std::nullopt;
}

std::optional<Value> Builder::apply(std::string op, Value::Object fields, changeset::Source source) {
  changeset::Item item = detail::item(std::move(op), std::move(fields));
  item.source = source;
  auto r = sink_.apply(std::move(item));
  if (!r) return std::nullopt;
  return std::move(*r);
}

std::optional<BlockInfo> Builder::block_at(const Addr& a) const {
  for (const BlockInfo& b : sink_.blocks()) {
    if (b.contains(a.value())) return b;
  }
  return std::nullopt;
}

std::optional<BlockInfo> Builder::block_named(const std::string& name) const {
  for (const BlockInfo& b : sink_.blocks()) {
    if (b.name == name) return b;
  }
  return std::nullopt;
}

std::optional<Addr> Builder::symbol_address(const Symbol& s) const {
  const auto found = symbol_map_.find(&s);
  if (found == symbol_map_.end()) return std::nullopt;
  return found->second;
}

std::int64_t Builder::data_image_base() const {
  if (!data_image_base_) {
    data_image_base_ = 0;
    const std::string text = loaders::option_string(options_, "Data Image Base", "");
    if (!text.empty()) data_image_base_ = static_cast<std::int64_t>(std::strtoull(text.c_str(), nullptr, 16));
  }
  return *data_image_base_;
}

// --- load ------------------------------------------------------------------------------------

void Builder::load(const LoadRequest& request) {
  add_program_properties();
  set_image_base(request);
  // The whole file, as FileBytes.
  sink_.attach("file", Attachment{elf_.provider().owner(), elf_.provider().bytes()});
  apply("file_bytes", {{"name", Value::text(elf_.provider().name())},
                       {"attachment", Value::text("file")},
                       {"offset", Value::integer(0)},
                       {"size", Value::integer(file_size_)}});
  adjust_file_allocations();
  process_program_headers();
  process_section_headers();
  resolve();
  if (elf_.e_shnum == 0) expand_program_header_blocks();
  if (sink_.blocks().empty()) return;
  request.check_canceled();
  markup_elf_header();
  markup_program_headers();
  markup_section_headers();
  markup_dynamic_table();
  markup_interpreter();
  process_string_tables();
  process_symbol_tables();
  extension().process_elf(*this);
  process_relocations();
  process_entry_points();
  process_imports();
  extension().process_got_plt(*this);
  markup_hash_table();
  markup_gnu_hash_table();
  markup_gnu_xhash_table();
  process_gnu();
  adjust_read_only_regions();
  markup_elf_info_producers();
}

void Builder::add_program_properties() {
  const auto set = [&](const std::string& name, const std::string& type, const std::string& value) {
    apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text(name)}, {"type", Value::text(type)}, {"value", Value::text(value)}});
  };
  set("ELF Original Image Base", "string", "0x" + hex(static_cast<std::uint64_t>(elf_.image_base())));
  set("ELF Prelinked", "boolean", elf_.is_prelinked() ? "true" : "false");
  std::string type = "unknown";
  bool relocatable = false;
  switch (elf_.e_type) {
    case 0:
      type = "unspecified";
      break;
    case kEtRel:
      type = "relocatable";
      relocatable = true;
      break;
    case kEtExec:
      type = "executable";
      break;
    case kEtDyn:
      type = "shared object";
      relocatable = true;
      break;
    case kEtCore:
      type = "core";
      relocatable = true;
      break;
    default:
      break;
  }
  set("ELF File Type", "string", type);
  set("Relocatable", "boolean", relocatable ? "true" : "false");
  const auto pad = [](int v) {
    std::string s = std::to_string(v);
    return std::string(s.size() < 4 ? 4 - s.size() : 0, ' ') + s;
  };
  int file = 0;
  for (const auto& table : elf_.symbol_tables()) {
    for (const std::string& f : table->source_files()) set("ELF Source File [" + pad(file++) + "]", "string", f);
  }
  if (elf_.dynamic_table() != nullptr) {
    int library = 0;
    for (const std::string& name : elf_.dynamic_library_names()) set("Required Library [ " + pad(library++) + "]", "string", name);  // getRequiredLibraryProperty: "%s %s]"
  }
}

void Builder::set_image_base(const LoadRequest& request) {
  // The image base the program was made with (ProgramIdentity) is the option's, or the ELF's own.
  (void)request;
  const std::string text = loaders::option_string(options_, "Image Base", "");
  std::uint64_t word = text.empty() ? static_cast<std::uint64_t>(elf_.image_base()) : std::strtoull(text.c_str(), nullptr, 16);
  image_base_word_ = static_cast<std::int64_t>(truncated(default_space(), word).word_offset());
}

void Builder::adjust_file_allocations() {
  // Paint who owns each byte of the file: -1 nobody, -2 a segment, -3 a section, -4 the headers.
  std::map<std::int64_t, std::pair<std::int64_t, int>> paint;  // start -> (end, value)
  const auto fill = [&](std::int64_t first, std::int64_t last, int value) {
    if (last < first) return;
    // Split what overlaps, then lay the range over it.
    std::map<std::int64_t, std::pair<std::int64_t, int>> next;
    for (const auto& [s, ev] : paint) {
      const auto [e, v] = ev;
      if (e < first || s > last) {
        next[s] = {e, v};
        continue;
      }
      if (s < first) next[s] = {first - 1, v};
      if (e > last) next[last + 1] = {e, v};
    }
    next[first] = {last, value};
    paint = std::move(next);
  };
  fill(0, file_size_ - 1, -1);
  for (const ProgramHeader& p : elf_.program_headers()) {
    if (p.p_type == PT_NULL || p.invalid_offset() || p.p_filesz <= 0) continue;
    fill(p.p_offset, p.p_offset + p.p_filesz - 1, -2);
  }
  for (const SectionHeader& s : elf_.sections()) {
    if (s.sh_type == SHT_NULL || s.sh_type == SHT_NOBITS || s.invalid_offset() || s.sh_size <= 0) continue;
    fill(s.sh_offset, s.sh_offset + s.sh_size - 1, -3);
  }
  fill(0, elf_.is_32bit() ? 52 - 1 : 64 - 1, -4);
  if (const int size = elf_.e_phentsize * elf_.e_phnum; size != 0) fill(elf_.e_phoff, elf_.e_phoff + size - 1, -4);
  if (const int size = elf_.e_shentsize * elf_.e_shnum; size != 0) fill(elf_.e_shoff, elf_.e_shoff + size - 1, -4);
  int index = 0;
  for (const auto& [start, ev] : paint) {
    const auto [end, value] = ev;
    if (value != -1 || start < 0 || start >= file_size_) continue;
    const std::int64_t length = std::min(end, file_size_ - 1) - start + 1;
    const auto bytes = elf_.provider().bytes().subspan(static_cast<std::size_t>(start), static_cast<std::size_t>(length));
    if (std::all_of(bytes.begin(), bytes.end(), [](std::byte b) { return b == std::byte{0}; })) continue;
    add_initialized(nullptr, nullptr, start, length, Addr{"OTHER", 0, &other_space()}, "unallocated_" + std::to_string(index++), false, false,
                    false, std::nullopt, false, false);
  }
}

// --- MemorySectionResolver -------------------------------------------------------------------

std::string Builder::unique_section_name(std::string base) const {
  base = java_trim(base);
  if (base.empty()) base = "NO-NAME";
  std::string name = base;
  for (int index = 1; used_names_.contains(name); ++index) name = base + "-" + std::to_string(index);
  return name;
}

std::string Builder::unique_chunk_name(const Section& s, int index) const {
  while (true) {
    std::string name = s.name;
    if (index >= 0) name += "." + std::to_string(index);
    if (!used_names_.contains(name)) return name;
    index = index <= 0 ? 1 : index + 1;
  }
}

void Builder::add_initialized(const ProgramHeader* segment, const SectionHeader* section, std::int64_t file_offset, std::int64_t length, Addr start,
                              std::string name, bool r, bool w, bool x, std::optional<std::string> comment, bool fragmentation_ok, bool loaded) {
  Section s;
  s.segment = segment;
  s.section = section;
  s.initialized = true;
  s.file_offset = file_offset;
  s.length = length;
  s.first = start;
  const auto last = start.add_no_wrap(length - 1);
  if (!last) throw IoError("address overflow");
  s.last = *last;
  s.name = unique_section_name(std::move(name));
  s.read = r;
  s.write = w;
  s.execute = x;
  s.comment = std::move(comment);
  s.fragmentation_ok = fragmentation_ok;
  if (loaded) {
    sections_.push_back(std::move(s));
  } else {
    sections_.insert(sections_.begin() + static_cast<std::ptrdiff_t>(next_non_loaded_++), std::move(s));
  }
}

void Builder::add_uninitialized(const ProgramHeader* segment, const SectionHeader* section, std::int64_t length, Addr start, std::string name, bool r,
                                bool w, bool x, std::optional<std::string> comment, bool fragmentation_ok) {
  Section s;
  s.segment = segment;
  s.section = section;
  s.file_offset = -1;
  s.length = length;
  s.first = start;
  const auto last = start.add_no_wrap(length - 1);
  if (!last) throw IoError("address overflow");
  s.last = *last;
  s.name = unique_section_name(std::move(name));
  s.read = r;
  s.write = w;
  s.execute = x;
  s.comment = std::move(comment);
  s.fragmentation_ok = fragmentation_ok;
  sections_.push_back(std::move(s));
}

const std::vector<LoadRange>* Builder::resolved(const void* key) const {
  const auto found = section_memory_.find(key);
  return found == section_memory_.end() ? nullptr : &found->second;
}

std::vector<std::pair<Addr, Addr>> Builder::conflicts(const Addr& first, const Addr& last) const {
  std::vector<std::pair<Addr, Addr>> out;
  if (!first.base->is_loaded()) return out;
  const auto add = [&](Addr a, Addr b) {
    if (a.space != first.space || b.offset < first.offset || a.offset > last.offset) return;
    a.offset = std::max(a.offset, first.offset);
    b.offset = std::min(b.offset, last.offset);
    out.emplace_back(a, b);
  };
  for (const BlockInfo& b : sink_.blocks()) {
    if (b.overlay) continue;
    const program::AddressSpace* s = language_.addresses().find(b.start.space);
    if (s == nullptr) continue;
    add(Addr{b.start.space, b.start.offset, s}, Addr{b.start.space, b.start.offset + b.length - 1, s});
  }
  for (const auto& [a, b] : physical_overlays_) add(a, b);
  // As an AddressSet: sorted, touching ranges merged.
  std::ranges::sort(out, [](const auto& x, const auto& y) { return x.first.offset < y.first.offset; });
  std::vector<std::pair<Addr, Addr>> merged;
  for (const auto& r : out) {
    if (!merged.empty() && merged.back().second.offset + 1 >= r.first.offset) {
      merged.back().second.offset = std::max(merged.back().second.offset, r.second.offset);
    } else {
      merged.push_back(r);
    }
  }
  return merged;
}

void Builder::resolve() {
  resolved_ = true;
  for (std::size_t i = sections_.size(); i-- > 0;) resolve_section(sections_[i]);
}

std::vector<Builder::Range> Builder::allocate(const Section& s) {
  std::vector<Range> out;
  if (!s.loaded()) {
    out.push_back({s.first, s.last, Range::Kind::Overlay});
    return out;
  }
  const auto conflict = conflicts(s.first, s.last);
  if (conflict.empty() || !s.fragmentation_ok) {
    out.push_back({s.first, s.last, conflict.empty() ? Range::Kind::Plain : Range::Kind::Overlay});
    return out;
  }
  std::int64_t file_offset = s.file_offset;
  Addr min = s.first;
  try {
    for (const auto& [first, last] : conflict) {
      if (min < first) {
        const Addr before = first.add(-1);
        if (s.initialized) file_offset += static_cast<std::int64_t>(before.offset - min.offset) + 1;
        out.push_back({min, before, Range::Kind::Plain});
        min = first;
      }
      file_offset = reconcile_overlap(s, first, last, file_offset, out);
      const auto next = last.add_no_wrap(1);
      if (!next) return out;
      min = *next;
    }
    if (!(s.last < min)) out.push_back({min, s.last, Range::Kind::Plain});
  } catch (const IoError&) {
  }
  return out;
}

std::int64_t Builder::reconcile_overlap(const Section& s, Addr first, Addr last, std::int64_t file_offset, std::vector<Range>& out) {
  if (!s.initialized) {
    out.push_back({first, last, Range::Kind::Proxy});
    return file_offset;
  }
  const auto loads = file_loads_.find(first.space);
  const std::int64_t size = static_cast<std::int64_t>(last.offset - first.offset) + 1;
  if (loads == file_loads_.end()) {
    out.push_back({first, last, Range::Kind::Overlay});
    return file_offset + size;
  }
  // The file ranges already loaded within this one's, in file order.
  std::vector<FileRange> within;
  for (const FileRange& f : loads->second) {
    if (f.last < file_offset || f.first > file_offset + size - 1) continue;
    FileRange part = f;
    part.first = std::max(part.first, file_offset);
    part.last = std::min(part.last, file_offset + size - 1);
    within.push_back(part);
  }
  std::ranges::sort(within, {}, &FileRange::first);
  std::optional<Addr> gap_start, gap_end;
  std::int64_t position = file_offset;
  std::optional<Addr> expected = first;
  for (const FileRange& f : within) {
    if (!expected) break;
    const std::int64_t range_size = f.last - f.first + 1;
    if (f.first > position) {
      if (!gap_start) gap_start = expected;
      expected = expected->add(f.first - position);
      gap_end = expected->add(-1);
    }
    const Addr loaded = f.start.physical().add(position - f.section_file_offset);
    if (!(*expected == loaded)) {
      if (!gap_start) gap_start = expected;
      gap_end = expected->add(range_size - 1);
    } else {
      if (gap_start) {
        out.push_back({*gap_start, *gap_end, Range::Kind::Overlay});
        gap_start.reset();
        gap_end.reset();
      }
      out.push_back({*expected, expected->add(range_size - 1), Range::Kind::Proxy});
    }
    position = f.last + 1;
    expected = first.add_no_wrap(position - file_offset);
  }
  if (position - file_offset != size) {
    if (!gap_start) gap_start = expected;
    gap_end = last;
  }
  if (gap_start) out.push_back({*gap_start, *gap_end, Range::Kind::Overlay});
  return file_offset + size;
}

void Builder::resolve_section(const Section& s) {
  const std::vector<Range> ranges = allocate(s);
  std::vector<LoadRange> loaded;
  std::int64_t byte_offset = 0;
  try {
    for (const Range& r : ranges) {
      int index = section_index_[s.name] + 1;
      section_index_[s.name] = index;
      if (index == 1 && ranges.size() == 1) index = -1;
      const std::int64_t size = static_cast<std::int64_t>(r.last.offset - r.first.offset) + 1;
      if (r.kind == Range::Kind::Proxy) {
        loaded.push_back({r.first, r.last});
        byte_offset += size;
        continue;
      }
      const std::string name = unique_chunk_name(s, index);
      const Addr start = s.first.add(byte_offset);
      if (s.initialized) {
        std::optional<std::string> comment = s.comment;
        if (r.kind == Range::Kind::Overlay && s.loaded()) {
          if (const auto priority = block_at(start)) comment = comment.value_or("null") + " - displaced by " + priority->name;
        }
        const std::int64_t file_offset = s.file_offset + byte_offset;
        const auto block = create_initialized_block(s.segment, s.section, r.kind == Range::Kind::Overlay, name, start, file_offset, size, comment,
                                                    s.read, s.write, s.execute);
        Addr min = start, max = start.add(size - 1);
        if (block) {
          min = *block;
          max = block->add(size - 1);
          used_names_.insert(name);
          if (block->overlay() && block->base->is_loaded()) physical_overlays_.emplace_back(min.physical(), max.physical());
        }
        if (s.first.base->name != "OTHER") {
          file_loads_[s.first.space].push_back({s.file_offset + byte_offset, s.file_offset + byte_offset + size - 1, s.file_offset + byte_offset, min});
        }
        loaded.push_back({min, max});
      } else {
        if (r.kind != Range::Kind::Overlay) create_uninitialized_block(false, name, start, size, s.comment, s.read, s.write, s.execute);
        loaded.push_back({r.first, r.last});
      }
      byte_offset += size;
    }
  } catch (const IoError& e) {
    // "Error while creating section …" goes to Ghidra's log only.
  }
  const void* key = s.segment != nullptr ? static_cast<const void*>(s.segment) : static_cast<const void*>(s.section);
  if (key != nullptr) section_memory_[key] = std::move(loaded);
}

std::optional<Addr> Builder::create_initialized_block(const ProgramHeader* segment, const SectionHeader* section, bool overlay, const std::string& name,
                                                      Addr start, std::int64_t file_offset, std::int64_t length, std::optional<std::string> comment, bool r,
                                                      bool w, bool x) {
  // checkBlockLimit.
  std::int64_t total = 0;
  for (const BlockInfo& b : sink_.blocks()) total += static_cast<std::int64_t>(b.length);
  if (length < 0 || length > kMaxBinary - total) {
    const std::string msg = "Failed to create memory blocks which exceed the fixed 16 GByte total memory size limit";
    log("ERROR: " + msg);
    throw IoError(msg);
  }
  std::int64_t revised = std::min(length, kMaxBlock);
  if (discardable_filler(segment, section, name, start, file_offset, length)) return std::nullopt;
  if (!start.base->is_loaded()) r = w = x = false;
  const bool compressed = section != nullptr && section->compressed.has_value();
  // Java's string concatenation: a null comment reads "null".
  std::optional<std::string> block_comment = std::move(comment);
  if (compressed) {
    block_comment = block_comment.value_or("null") + " (decompressed, original length: 0x" + hex(static_cast<std::uint64_t>(section->sh_size)) + ")";
  } else if (file_offset + revised - 1 >= file_size_) {
    revised = file_size_ - file_offset;
    log("Truncating block load for " + name + " which exceeds file length");
  }
  if (length != revised) block_comment = block_comment.value_or("null") + " (section truncated)";
  std::optional<Value> made;
  const bool filtered = compressed || extension().filtered_load(*this, segment, section, start.value());
  if (filtered) {
    std::vector<std::byte> bytes;
    if (compressed) {
      // getDecompressedDataStream, fault tolerant: what doesn't inflate reads as zeros.
      bytes.assign(static_cast<std::size_t>(revised), std::byte{0});
      const auto in = elf_.provider().bytes().subspan(static_cast<std::size_t>(section->sh_offset + section->compressed->header_size),
                                                       static_cast<std::size_t>(section->sh_size - section->compressed->header_size));
      z_stream z{};
      if (inflateInit(&z) == Z_OK) {
        z.next_in = reinterpret_cast<Bytef*>(const_cast<std::byte*>(in.data()));
        z.avail_in = static_cast<uInt>(in.size());
        z.next_out = reinterpret_cast<Bytef*>(bytes.data());
        z.avail_out = static_cast<uInt>(bytes.size());
        const int rc = inflate(&z, Z_FINISH);
        if (rc != Z_STREAM_END && rc != Z_OK && rc != Z_BUF_ERROR) log("Error when reading compressed section [" + name + "]: " + (z.msg != nullptr ? z.msg : "inflate failed"));
        inflateEnd(&z);
      }
    } else {
      bytes = filtered_bytes(segment, section, start, revised);
      bytes.resize(static_cast<std::size_t>(revised), std::byte{0});
    }
    const std::string attachment = "block:" + name + ":" + start.text();
    auto owner = std::make_shared<const std::vector<std::byte>>(std::move(bytes));
    sink_.attach(attachment, Attachment{owner, std::span(*owner)});
    Value::Object fields{{"name", Value::text(name)}, {"address", Value::text(start.text())}, {"attachment", Value::text(attachment)}, {"offset", Value::integer(0)}, {"length", Value::integer(revised)}, {"overlay", Value::boolean(overlay)}, {"flags", Value::integer(flags_of(r, w, x))}, {"source", Value::text(std::string(kSource))}};
    if (block_comment) fields.emplace_back("comment", Value::text(*block_comment));
    made = apply("block_from_bytes", std::move(fields));
  } else {
    Value::Object fields{{"name", Value::text(name)}, {"address", Value::text(start.text())}, {"file_bytes", Value::integer(0)}, {"offset", Value::integer(file_offset)}, {"length", Value::integer(revised)}, {"overlay", Value::boolean(overlay)}, {"flags", Value::integer(flags_of(r, w, x))}, {"source", Value::text(std::string(kSource))}};
    if (block_comment) fields.emplace_back("comment", Value::text(*block_comment));
    made = apply("block_from_file", std::move(fields));
  }
  if (!made || made->as_text() == nullptr) {
    log("Unexpected ELF memory block load conflict when creating '" + name + "' at " + start.shown(true) + "-" + start.add(revised - 1).shown(true));
    return std::nullopt;
  }
  const std::string& text = *made->as_text();
  const std::size_t colon = text.rfind(':');
  Addr made_at{text.substr(0, colon), std::strtoull(text.c_str() + colon + 1, nullptr, 16), start.base};
  if (made_at.space != start.base->name) overlay_bases_[made_at.space] = start.base;
  return made_at;
}

std::optional<Addr> Builder::create_uninitialized_block(bool overlay, const std::string& name, Addr start, std::int64_t length, std::optional<std::string> comment,
                                                        bool r, bool w, bool x) {
  std::int64_t total = 0;
  for (const BlockInfo& b : sink_.blocks()) total += static_cast<std::int64_t>(b.length);
  if (length < 0 || length > kMaxBinary - total) {
    const std::string msg = "Failed to create memory blocks which exceed the fixed 16 GByte total memory size limit";
    log("ERROR: " + msg);
    throw IoError(msg);
  }
  const std::int64_t revised = std::min(length, kMaxBlock);
  if (!start.base->is_loaded()) r = w = x = false;
  if (length != revised) comment = comment.value_or("null") + " (section truncated)";
  Value::Object fields{{"name", Value::text(name)}, {"address", Value::text(start.text())}, {"length", Value::integer(revised)}, {"overlay", Value::boolean(overlay)}, {"flags", Value::integer(flags_of(r, w, x))}, {"source", Value::text(std::string(kSource))}};
  if (comment) fields.emplace_back("comment", Value::text(*comment));
  auto made = apply("block_uninitialized", std::move(fields));
  if (!made || made->as_text() == nullptr) return std::nullopt;
  const std::string& text = *made->as_text();
  const std::size_t colon = text.rfind(':');
  Addr made_at{text.substr(0, colon), std::strtoull(text.c_str() + colon + 1, nullptr, 16), start.base};
  if (made_at.space != start.base->name) overlay_bases_[made_at.space] = start.base;
  return made_at;
}

std::vector<std::byte> Builder::filtered_bytes(const ProgramHeader* segment, const SectionHeader* section, const Addr& start, std::int64_t length) {
  // getRawInputStream: a section's sh_size bytes (none for NOBITS), a segment's p_filesz, as far as
  // the file goes.
  std::int64_t offset = 0, size = 0;
  if (section != nullptr) {
    if (section->sh_type != SHT_NOBITS) {
      offset = section->sh_offset;
      size = section->sh_size;
    }
  } else if (segment != nullptr && segment->p_filesz > 0) {
    offset = segment->p_offset;
    size = segment->p_filesz;
  }
  if (offset < 0 || offset > file_size_) offset = size = 0;
  size = std::max<std::int64_t>(0, std::min(size, file_size_ - offset));
  const auto raw = elf_.provider().bytes().subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(size));
  return extension().filter_load(*this, segment, section, start.value(), std::vector<std::byte>(raw.begin(), raw.end()), length);
}

bool Builder::discardable_filler(const ProgramHeader* segment, const SectionHeader* section, const std::string& name, const Addr& start,
                                 std::int64_t file_offset, std::int64_t length) {
  if (elf_.e_shnum == 0 || elf_.e_phnum == 0) return false;
  const std::int64_t max = loaders::option_long(options_, "Max Zero-Segment Discard Size", 0xff);
  if (max <= 0 || length > max || !name.starts_with("segment_")) return false;
  std::vector<std::byte> bytes;
  if (extension().filtered_load(*this, segment, section, start.value())) {
    bytes = filtered_bytes(segment, section, start, length);
  } else {
    if (file_offset < 0 || file_offset + length > file_size_) return false;
    const auto raw = elf_.provider().bytes().subspan(static_cast<std::size_t>(file_offset), static_cast<std::size_t>(length));
    bytes.assign(raw.begin(), raw.end());
  }
  return static_cast<std::int64_t>(bytes.size()) == length && std::all_of(bytes.begin(), bytes.end(), [](std::byte b) { return b == std::byte{0}; });
}

// --- segments and sections -------------------------------------------------------------------

const program::AddressSpace& Builder::segment_space(const ProgramHeader& p) {
  if (p.p_type != PT_LOAD && p.virtual_address() == 0) return other_space();
  return *extension().preferred_segment_space(*this, p);
}

Addr Builder::segment_load_address(const ProgramHeader& p) {
  const program::AddressSpace& space = segment_space(p);
  if (!space.is_loaded()) return truncated(space, static_cast<std::uint64_t>(p.virtual_address()));
  const auto a = extension().preferred_segment_address(*this, p);
  const program::AddressSpace* s = language_.addresses().find(a->space);
  return {a->space, a->offset, s};
}

const program::AddressSpace* Builder::section_space(const SectionHeader& s) {
  if (!s.is_alloc()) {
    // An overlay named for the section, once there is one; OTHER before.
    for (const std::string& space : sink_.spaces()) {
      if (space == s.name) return &other_space();
    }
    return &other_space();
  }
  return extension().preferred_section_space(*this, s);
}

Addr Builder::section_load_address(const SectionHeader& s) {
  const program::AddressSpace& space = *section_space(s);
  if (!space.is_loaded()) return truncated(space, static_cast<std::uint64_t>(s.address()));
  const auto a = extension().preferred_section_address(*this, s);
  const program::AddressSpace* sp = language_.addresses().find(a->space);
  return {a->space, a->offset, sp};
}

namespace {

/// getSectionComment.
std::string section_comment(std::int64_t address, std::int64_t size, int unit, const std::optional<std::string>& description, bool loaded) {
  std::string out;
  if (description) out = *description + " ";
  if (loaded) {
    if (!out.empty()) out += ' ';
    out += "[0x" + hex(static_cast<std::uint64_t>(address)) + " - 0x" + hex(static_cast<std::uint64_t>(address + size / unit - 1)) + "]";
  } else {
    out += "[not-loaded]";
  }
  return out;
}

}  // namespace

void Builder::process_program_headers() {
  if (elf_.is_relocatable() && elf_.e_phnum != 0) {
    log("Ignoring unexpected program headers for relocatable ELF (e_phnum=" + std::to_string(elf_.e_phnum) + ")");
    return;
  }
  const bool other = loaders::option_bool(options_, "Import Non-Loaded Data", true);
  const auto& headers = elf_.program_headers();
  for (std::size_t i = 0; i < headers.size(); ++i) {
    const ProgramHeader& p = headers[i];
    if (p.p_type == PT_NULL) continue;
    const std::int64_t offset = p.p_offset;
    const std::string description = p.description().value_or("null");
    if (p.p_type != PT_LOAD) {
      if (!other) continue;
      if (p.invalid_offset() || offset >= file_size_) {
        log("Skipping segment[" + std::to_string(i) + ", " + description + "] with invalid file offset");
        continue;
      }
      if (elf_.program_load_header_containing_file_offset(offset) != nullptr) continue;
      if (const SectionHeader* s = elf_.section_containing_file_range(offset, p.p_filesz)) {
        log("Skipping segment[" + std::to_string(i) + ", " + description + "] included by section " + s->name);
        continue;
      }
    }
    if (p.invalid_offset() || offset >= file_size_) {
      log("Skipping PT_LOAD segment[" + std::to_string(i) + ", " + description + "] with invalid file offset");
      continue;
    }
    process_program_header(p, static_cast<int>(i));
  }
}

void Builder::process_program_header(const ProgramHeader& p, int index) {
  const Addr address = segment_load_address(p);
  const std::int64_t vaddr = p.virtual_address();
  const std::int64_t load = p.adjusted_load_size();
  std::int64_t full = p.adjusted_memory_size();
  const std::string description = p.description().value_or("null");
  if (full <= 0) {
    if (!address.base->is_loaded() && load > 0) {
      full = load;
    } else {
      log("Skipping zero-length segment [" + std::to_string(index) + "," + description + "] at address " + address.shown(true));
      return;
    }
  }
  if (!address.add_no_wrap(full - 1)) {
    log("Skipping unloadable segment [" + std::to_string(index) + "] at address " + address.shown(true) + " (size=" + std::to_string(full) + ")");
    return;
  }
  try {
    const bool fragmentation = elf_.e_shnum != 0;
    const std::string comment = section_comment(vaddr, full, static_cast<int>(address.base->word_size), p.description(), address.base->is_loaded());
    const std::string name = p.p_type == PT_NOTE ? "_elfNote" : "segment_" + std::to_string(index);
    if (load != 0) add_initialized(&p, nullptr, p.p_offset, load, address, name, p.is_read(), p.is_write(), p.is_execute(), comment, fragmentation, p.p_type == PT_LOAD);
  } catch (const IoError& e) {
    log("Failed to load segment [" + std::to_string(index) + "]: " + e.what());
  }
}

void Builder::process_section_headers() {
  const bool other = loaders::option_bool(options_, "Import Non-Loaded Data", true);
  // RelocatableImageBaseProvider: where the next section of a relocatable file goes, per space.
  std::map<std::string, std::int64_t> next;
  const auto compute_start = [&](const program::AddressSpace& space, std::int64_t base) {
    std::int64_t start = 0;
    for (const SectionHeader& s : elf_.sections()) {
      const std::int64_t addr = s.address();
      if (addr < 0) {
        start = 0;
        break;
      }
      if (s.is_alloc() && addr != 0 && section_space(s) == &space) {
        start = std::max(start, addr + extension().adjusted_size(s) / static_cast<std::int64_t>(space.word_size));
      }
    }
    const std::int64_t test = start << 1;
    if (static_cast<std::uint64_t>(test) != truncated(default_space(), static_cast<std::uint64_t>(test)).word_offset()) start = 0;
    return start + base;
  };
  if (elf_.is_relocatable()) {
    next[default_space().name] = compute_start(default_space(), elf_.image_base());
    if (&default_data_space() != &default_space()) next[default_data_space().name] = compute_start(default_data_space(), data_image_base());
  }
  for (SectionHeader& s : elf_.sections()) {
    const int type = s.sh_type;
    if (type == SHT_NULL || !(other || s.is_alloc())) continue;
    if (type != SHT_NOBITS && (s.invalid_offset() || s.sh_offset >= file_size_)) {
      log("Skipping section [" + s.name + "] with invalid file offset 0x" + hex(static_cast<std::uint64_t>(s.sh_offset)));
      continue;
    }
    if (s.sh_size <= 0 || (type != SHT_NOBITS && s.sh_size >= file_size_)) {
      log("Skipping section [" + s.name + "] with invalid size 0x" + hex(static_cast<std::uint64_t>(s.sh_size)));
      continue;
    }
    // processSectionHeader.
    std::int64_t addr = s.address();
    std::int64_t length = extension().adjusted_size(s);
    std::int64_t load_offset = s.sh_offset;
    std::optional<std::int64_t> next_offset;
    const program::AddressSpace* space_for = section_space(s);
    if (s.is_alloc() && elf_.is_relocatable() && addr == 0) {
      const std::int64_t base = next.contains(space_for->name) ? next[space_for->name] : 0;
      const std::int64_t align = s.address_alignment();
      addr = align <= 1 ? base : static_cast<std::int64_t>((static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(align) - 1) / static_cast<std::uint64_t>(align) * static_cast<std::uint64_t>(align));
      s.set_address(addr);
      next_offset = addr + length / static_cast<std::int64_t>(space_for->word_size);
    }
    std::optional<Addr> address;
    const ProgramHeader* load_header = elf_.program_load_header_containing(addr);
    if (length == 0 && type == SHT_PROGBITS && load_header != nullptr) {
      const Addr segment_start = segment_load_address(*load_header);
      const std::int64_t unit = static_cast<std::int64_t>(segment_start.base->word_size);
      const std::int64_t load_size = load_header->adjusted_load_size();
      const std::int64_t full_size = load_header->adjusted_memory_size() * unit;
      const std::int64_t segment_offset = (addr - load_header->virtual_address()) * unit;
      if (segment_offset >= load_size) {
        load_offset = -1;
        address = segment_start.add(segment_offset);
        length = full_size - segment_offset;
      }
    }
    if (length == 0) {
      log("Skipping empty section [" + s.name + "]");
      continue;
    }
    if (!address) address = section_load_address(s);
    if (!address->add_no_wrap(length - 1)) {
      log("Skipping unloadable section [" + s.name + "] at address " + address->shown(true) + " (size=" + std::to_string(length) + ")");
      continue;
    }
    bool execute = s.is_executable(), write = s.is_writable(), read = true;
    if (load_header != nullptr) {
      execute = load_header->is_execute();
      write = load_header->is_write();
      read = load_header->is_read();
    }
    try {
      const std::string comment = section_comment(addr, length, static_cast<int>(address->base->word_size), s.type_name(), address->base->is_loaded());
      if (load_offset == -1 || type == SHT_NOBITS) {
        if (s.is_alloc() || type == SHT_PROGBITS) add_uninitialized(nullptr, &s, length, *address, s.name, read, write, execute, comment, false);
      } else {
        add_initialized(nullptr, &s, load_offset, length, *address, s.name, read, write, execute, comment, false, s.is_alloc());
      }
    } catch (const IoError& e) {
      log("Failed to load section [" + s.name + "]: " + e.what());
    }
    if (next_offset) next[address->base->name] = *next_offset;
  }
}

void Builder::expand_program_header_blocks() {
  const auto& headers = elf_.program_headers();
  for (std::size_t i = 0; i < headers.size(); ++i) {
    const ProgramHeader& p = headers[i];
    if (p.p_type != PT_LOAD) continue;
    const std::int64_t memory = p.adjusted_memory_size();
    if (memory <= 0) continue;
    const std::int64_t load = p.adjusted_load_size();
    std::optional<BlockInfo> block;
    Addr start;
    if (load == 0) {
      start = segment_load_address(p);
    } else {
      const auto* ranges = resolved(&p);
      if (ranges == nullptr || ranges->empty()) continue;
      const Addr end = ranges->back().last;
      if (end.overlay()) continue;
      block = block_at(end);
      if (!block || block->start.offset + block->length - 1 != end.offset) continue;
      start = end.add(1);
    }
    if (memory <= load) continue;
    try {
      const std::int64_t size = memory - load;
      auto last = start.add_no_wrap(size - 1);
      if (!last) throw IoError("overflow");
      const auto intersect = conflicts(start, *last);
      if (!intersect.empty()) {
        if (intersect.front().first == start) continue;
        last = intersect.front().first.add(-1);
      }
      if (!block) {
        const std::string name = "segment_" + std::to_string(i);
        apply("block_create", {{"name", Value::text(name)}, {"address", Value::text(start.text())}, {"length", Value::integer(size)}, {"fill", Value::integer(0)}});
        apply("block_set", {{"name", Value::text(name)}, {"source", Value::text(std::string(kSource))}, {"comment", Value::text("Zero-initialized segment")}});
      } else {
        const std::string expand = block->name + ".expand";
        const Addr old_end = start.add(-1);
        apply("block_create", {{"name", Value::text(expand)}, {"address", Value::text(start.text())}, {"length", Value::integer(size)}, {"fill", Value::integer(0)}});
        apply("block_join", {{"name", Value::text(block->name)}, {"other", Value::text(expand)}});
        // The joined block keeps the first's comment; Java's concatenation reads a null one "null".
        apply("block_set", {{"name", Value::text(block->name)}, {"comment", Value::text(block->comment.value_or("null") + " (zero-extended)")}});
        apply("fragment_join", {{"address", Value::text(old_end.text())}, {"other", Value::text(start.text())}});
      }
    } catch (const IoError&) {
      log("Failed to " + std::string(block ? "expand" : "create") + " segment [" + std::to_string(i) + "," + p.description().value_or("null") +
          "] at address " + start.shown(true));
    }
  }
}

// --- where things loaded ---------------------------------------------------------------------

std::optional<Addr> Builder::find_load_address(const ProgramHeader* segment, std::int64_t offset) {
  if (segment == nullptr) return std::nullopt;
  const auto* ranges = resolved(segment);
  if (ranges == nullptr) {
    const std::int64_t at = segment->virtual_address() + offset;
    if (segment->p_type != PT_LOAD) {
      if (const ProgramHeader* load = elf_.program_load_header_containing(at)) return find_load_address(load, at - load->virtual_address());
    }
    if (const SectionHeader* s = elf_.section_load_header_containing(at)) return find_load_address(s, at - s->address());
    return std::nullopt;
  }
  std::int64_t left = offset;
  for (const LoadRange& r : *ranges) {
    const std::int64_t length = static_cast<std::int64_t>(r.last.offset - r.first.offset) + 1;
    if (left < length) return r.first.add(left);
    left -= length;
  }
  if (!ranges->empty()) return ranges->front().first.add(offset).physical();
  return std::nullopt;
}

std::optional<Addr> Builder::find_load_address(const SectionHeader* section, std::int64_t offset) {
  if (section == nullptr) return std::nullopt;
  const auto* ranges = resolved(section);
  if (ranges == nullptr) {
    if (section->is_alloc()) return section_load_address(*section);
    return std::nullopt;
  }
  std::int64_t left = offset;
  for (const LoadRange& r : *ranges) {
    const std::int64_t length = static_cast<std::int64_t>(r.last.offset - r.first.offset) + 1;
    if (left < length) return r.first.add(left);
    left -= length;
  }
  if (!ranges->empty()) return ranges->front().first.add(offset).physical();
  return std::nullopt;
}

std::optional<Addr> Builder::find_load_address(std::int64_t file_offset, std::int64_t length) {
  const std::int64_t end = file_offset + length - 1;
  for (const SectionHeader& s : elf_.sections()) {
    if (s.sh_type == SHT_NOBITS || s.invalid_offset()) continue;
    if (file_offset >= s.sh_offset && end <= s.sh_offset + s.sh_size - 1) {
      if (auto a = find_load_address(&s, file_offset - s.sh_offset)) return a;
    }
  }
  std::optional<Addr> found;
  for (const ProgramHeader& p : elf_.program_headers()) {
    if (p.p_type == PT_NULL || p.invalid_offset()) continue;
    if (file_offset >= p.p_offset && end <= p.p_offset + p.p_filesz - 1) {
      found = find_load_address(&p, file_offset - p.p_offset);
      if (found && p.p_type == PT_LOAD) return found;
    }
  }
  return found;
}

}  // namespace geryon::loaders::elf
