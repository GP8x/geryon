#include "geryon/formats/elf/elf_header.hh"

#include <algorithm>
#include <cstring>
#include <regex>

#include "geryon/formats/elf/elf_extension.hh"

namespace geryon::formats::elf {

namespace {

std::string hex(std::int64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// StringUtilities.pad(Integer.toHexString(v), '0', 8).
std::string padded_hex(std::int32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof buf, "%08x", static_cast<unsigned>(v));
  return buf;
}

std::string java_trim(const std::string& s) {
  std::size_t a = 0, b = s.size();
  while (a < b && static_cast<unsigned char>(s[a]) <= ' ') ++a;
  while (b > a && static_cast<unsigned char>(s[b - 1]) <= ' ') --b;
  return s.substr(a, b - a);
}

std::int64_t u32(std::uint32_t v) { return static_cast<std::int64_t>(v); }

}  // namespace

// --- ProgramHeader ---------------------------------------------------------------------------

std::string ProgramHeader::type_name() const {
  if (const compat::ElfType* t = header->program_header_type(p_type)) return std::string(t->name);
  return "PT_0x" + padded_hex(p_type);
}

std::optional<std::string> ProgramHeader::description() const {
  if (const compat::ElfType* t = header->program_header_type(p_type); t != nullptr && !t->description.empty()) return std::string(t->description);
  return std::nullopt;
}

std::string ProgramHeader::comment() const {
  if (auto d = description()) return type_name() + " - " + *d;
  return type_name();
}

bool ProgramHeader::is_read() const { return header->extension().segment_readable(*this); }
bool ProgramHeader::is_write() const { return header->extension().segment_writable(*this); }
bool ProgramHeader::is_execute() const { return header->extension().segment_executable(*this); }
std::int64_t ProgramHeader::adjusted_memory_size() const { return header->extension().adjusted_memory_size(*this); }
std::int64_t ProgramHeader::adjusted_load_size() const { return header->extension().adjusted_load_size(*this); }

bool ProgramHeader::invalid_offset() const { return p_offset < 0 || (header->is_32bit() && p_offset == kElf32InvalidOffset); }

std::int64_t ProgramHeader::offset_of(std::int64_t virtual_address_) const {
  if (p_type != PT_LOAD || p_filesz == 0 || p_memsz == 0) throw IoError("virtualAddress not loaded by this segment");
  if (p_memsz != adjusted_memory_size()) throw IoError("unsupported use of filtered load segment");
  const std::int64_t load = adjusted_load_size();
  if (load == 0) throw IoError("/ by zero");
  const std::int64_t unit = p_filesz / load;
  return unit * (virtual_address_ - virtual_address()) + p_offset;
}

std::int64_t ProgramHeader::virtual_address() const { return header->adjust_for_prelink(p_vaddr); }
std::int64_t ProgramHeader::physical_address() const { return header->adjust_for_prelink(p_paddr); }

// --- SectionHeader ---------------------------------------------------------------------------

std::int64_t SectionHeader::address() const { return header->adjust_for_prelink(sh_addr); }
bool SectionHeader::is_writable() const { return header->extension().section_writable(*this); }
bool SectionHeader::is_executable() const { return header->extension().section_executable(*this); }
bool SectionHeader::is_alloc() const { return header->extension().section_allocated(*this); }
bool SectionHeader::invalid_offset() const { return sh_offset < 0 || (header->is_32bit() && sh_offset == kElf32InvalidOffset); }

std::string SectionHeader::type_name() const {
  if (const compat::ElfType* t = header->section_header_type(sh_type)) return std::string(t->name);
  return "SHT_0x" + padded_hex(sh_type);
}

void SectionHeader::set_address(std::int64_t address_) {
  if (!header->is_relocatable() && sh_addr == 0) throw IoError("Attempting to place non-loaded section into memory :" + name);
  sh_addr = header->unadjust_for_prelink(address_);
}

// --- DynamicTable, StringTable ---------------------------------------------------------------

std::vector<Dynamic> DynamicTable::of(int tag) const {
  std::vector<Dynamic> out;
  for (const Dynamic& d : dynamics) {
    if (d.tag == tag) out.push_back(d);
  }
  return out;
}

std::optional<std::int64_t> DynamicTable::value(int tag) const {
  for (const Dynamic& d : dynamics) {
    if (d.tag == tag) return d.value;
  }
  return std::nullopt;
}

std::optional<std::string> StringTable::read(std::int64_t offset) const {
  if (file_offset < 0) return std::nullopt;
  try {
    if (offset >= length) throw IoError("String read beyond table bounds");
    return java_trim(header->reader().utf8_string(static_cast<std::uint64_t>(file_offset + offset)));
  } catch (const IoError&) {
    header->log("Failed to read Elf String at offset 0x" + hex(offset) + " within String Table at offset 0x" + hex(file_offset));
  }
  return std::nullopt;
}

std::int64_t StringTable::address() const { return header->adjust_for_prelink(address_offset); }

// --- Symbol, SymbolTable ---------------------------------------------------------------------

bool Symbol::is_function(bool entry_points_only) const {
  if (type() != STT_FUNC) return false;
  if (!entry_points_only) return true;
  static const std::regex cold(".+\\.cold((\\.[0-9]+)?)");
  return !std::regex_match(name.value_or(""), cold);
}

bool Symbol::processor_specific_section_index() const {
  const auto u = static_cast<std::uint16_t>(st_shndx);
  return u >= static_cast<std::uint16_t>(SHN_LOPROC) && u <= static_cast<std::uint16_t>(SHN_HIPROC);
}

int Symbol::extended_section_index() const {
  if (table == nullptr || st_shndx != SHN_XINDEX || !table->has_section_index_table) return 0;
  if (index < static_cast<int>(table->section_index_table.size())) return table->section_index_table[static_cast<std::size_t>(index)];
  return 0;
}

std::string Symbol::formatted_name() const {
  if (!name) return "<no name>";
  const bool blank = std::all_of(name->begin(), name->end(), [](char c) { return c == ' ' || (c >= 0x09 && c <= 0x0d) || (c >= 0x1c && c <= 0x1f); });
  return blank ? "<no name>" : *name;
}

const Symbol* SymbolTable::symbol(int i) const {
  if (i < 0 || i >= static_cast<int>(symbols.size())) return nullptr;
  return &symbols[static_cast<std::size_t>(i)];
}

std::optional<std::string> SymbolTable::symbol_name(int i) const {
  const Symbol* s = symbol(i);
  return s != nullptr ? s->name : std::nullopt;
}

std::string SymbolTable::formatted_symbol_name(int i) const {
  const Symbol* s = symbol(i);
  return s != nullptr ? s->formatted_name() : "<no name>";
}

std::vector<std::string> SymbolTable::source_files() const {
  std::vector<std::string> out;
  for (const Symbol& s : symbols) {
    if (s.type() == STT_FILE && s.name) out.push_back(*s.name);
  }
  return out;
}

// --- Relocation ------------------------------------------------------------------------------

int Relocation::symbol_index() const {
  if (mips64) return mips_symbol;
  return static_cast<int>(is_32bit ? (r_info >> 8) : (r_info >> 32));
}

int Relocation::type() const {
  if (mips64) return mips_type;
  return static_cast<int>(is_32bit ? (r_info & 0xFF) : (r_info & 0xFFFFFFFFLL));
}

void Relocation::set_type(std::int64_t t) {
  const std::int64_t mask = is_32bit ? 0xFF : 0xFFFFFFFFLL;
  r_info = (r_info & ~mask) + (t & mask);
}

bool RelocationTable::missing_required_symbol_table() const {
  if (symbols == nullptr) return section == nullptr || section->sh_link != 0;
  return false;
}

// --- Header ----------------------------------------------------------------------------------

Header::Header(const ByteProvider& provider, const compat::Profile& profile, std::function<void(const std::string&)> log)
    : provider_(provider), profile_(profile), log_(log ? std::move(log) : [](const std::string&) {}),
      reader_(BinaryReader::unlimited(provider, true)), extension_(std::make_unique<Extension>()), types_(&profile.elf_default) {
  constexpr std::uint8_t kMagic[] = {0x7f, 'E', 'L', 'F'};
  if (provider.length() < 4 || std::memcmp(provider.bytes().data(), kMagic, 4) != 0) throw IoError("Not a valid ELF executable.");
  // determineHeaderEndianness.
  constexpr std::uint64_t kInitialRead = kEiNident + 18;
  if (provider.length() < kInitialRead) throw IoError("Not enough bytes to be a valid ELF executable.");
  const auto* b = reinterpret_cast<const std::uint8_t*>(provider.bytes().data());
  bool little = true;
  if (static_cast<std::int8_t>(b[kEiData]) == kDataBe) {
    little = false;
  } else if (static_cast<std::int8_t>(b[kEiData]) != kDataLe) {
    log_("Invalid EI_DATA, assuming little-endian headers (EI_DATA=0x" + hex(static_cast<std::int8_t>(b[kEiData]) & 0xffffffffLL) + ")");
  }
  if (!little && b[kEiNident] != 0 && b[kEiNident + 4] == 1) little = true;
  reader_ = BinaryReader::unlimited(provider, little, 4);
  BinaryReader& r = reader_;
  e_ident_class = r.next_s8();
  e_ident_data = r.next_s8();
  e_ident_version = r.next_s8();
  e_ident_osabi = r.next_s8();
  e_ident_abiversion = r.next_s8();
  r.skip(kPadLength);
  e_type = r.next_s16();
  e_machine = r.next_s16();
  e_version = r.next_s32();
  if (is_32bit()) {
    e_entry = u32(r.next_u32());
    e_phoff = u32(r.next_u32());
    e_shoff = u32(r.next_u32());
  } else if (is_64bit()) {
    e_entry = r.next_s64();
    e_phoff = r.next_s64();
    e_shoff = r.next_s64();
  } else {
    throw IoError("Only 32-bit and 64-bit ELF headers are supported (EI_CLASS=0x" + hex(static_cast<std::int64_t>(e_ident_class) & 0xffffffffLL) + ")");
  }
  e_flags = r.next_s32();
  e_ehsize = r.next_s16();
  e_phentsize = r.next_s16();
  int phnum = r.next_u16();
  e_shentsize = r.next_s16();
  int shnum = r.next_u16();
  int shstrndx = r.next_u16();
  // The extended counts live in section 0.
  if (phnum == kPnXnum) {
    const auto s = read_section0();
    phnum = s && s->sh_type == SHT_NULL ? std::max(s->sh_info, 0) : 0;
  }
  e_phnum = phnum;
  if (shnum == 0 || shnum >= 0xff00) {
    const auto s = read_section0();
    shnum = s && s->sh_type == SHT_NULL && s->sh_size >= 0 && s->sh_size <= 0x7fffffff ? static_cast<int>(s->sh_size) : 0;
  }
  e_shnum = shnum;
  if (e_shnum == 0) {
    shstrndx = 0;
  } else if (shstrndx == 0xffff) {
    const auto s = read_section0();
    shstrndx = s && s->sh_type == SHT_NULL ? std::max(s->sh_link, 0) : 0;
  }
  e_shstrndx = shstrndx;
}

Header::~Header() = default;

const Extension& Header::extension() const { return *extension_; }
Extension& Header::extension() { return *extension_; }

std::optional<SectionHeader> Header::read_section0() const {
  if (e_shoff == 0 || !contains_region(e_shoff, e_shentsize)) return std::nullopt;
  return read_section(static_cast<std::uint64_t>(e_shoff));
}

SectionHeader Header::read_section(std::uint64_t at) const {
  BinaryReader r = reader_.clone(at);
  SectionHeader s;
  s.header = this;
  s.reader_index = at;
  s.sh_name = r.next_s32();
  s.sh_type = r.next_s32();
  if (is_64bit()) {
    s.sh_flags = r.next_s64();
    s.sh_addr = r.next_s64();
    s.sh_offset = r.next_s64();
    s.sh_size = r.next_s64();
  } else {
    s.sh_flags = u32(r.next_u32());
    s.sh_addr = u32(r.next_u32());
    s.sh_offset = u32(r.next_u32());
    s.sh_size = u32(r.next_u32());
  }
  s.sh_link = r.next_s32();
  s.sh_info = r.next_s32();
  if (is_64bit()) {
    s.sh_addralign = r.next_s64();
    s.sh_entsize = r.next_s64();
  } else {
    s.sh_addralign = u32(r.next_u32());
    s.sh_entsize = u32(r.next_u32());
  }
  if ((s.sh_flags & SHF_COMPRESSED) != 0) {
    // readCompressedSectionHeader: a non-loaded section within the file, of a known kind.
    // Java's long addition, which wraps.
    const auto end = static_cast<std::int64_t>(static_cast<std::uint64_t>(s.sh_offset) + static_cast<std::uint64_t>(s.sh_size));
    const bool valid = (s.sh_flags & SHF_ALLOC) == 0 && s.sh_offset >= 0 && s.sh_size > 0 && end > 0 && end <= static_cast<std::int64_t>(provider_.length());
    if (valid) {
      BinaryReader c(provider_, little_endian(), static_cast<std::uint64_t>(s.sh_offset));
      try {
        CompressedHeader h;
        if (is_32bit()) {
          h.type = c.next_s32();
          h.size = u32(c.next_u32());
          h.align = u32(c.next_u32());
          h.header_size = 12;
        } else {
          h.type = c.next_s32();
          (void)c.next_u32();
          h.size = c.next_s64();
          h.align = c.next_s64();
          h.header_size = 24;
        }
        if (h.type == 1) s.compressed = h;  // ELFCOMPRESS_ZLIB
      } catch (const IoError&) {
      }
    }
  }
  return s;
}

ProgramHeader Header::read_program_header(std::uint64_t at) const {
  BinaryReader r = reader_.clone(at);
  ProgramHeader p;
  p.header = this;
  p.reader_index = at;
  if (is_64bit()) {
    p.p_type = r.next_s32();
    p.p_flags = r.next_s32();
    p.p_offset = r.next_s64();
    p.p_vaddr = r.next_s64();
    p.p_paddr = r.next_s64();
    p.p_filesz = r.next_s64();
    p.p_memsz = r.next_s64();
    p.p_align = r.next_s64();
  } else {
    p.p_type = r.next_s32();
    p.p_offset = u32(r.next_u32());
    p.p_vaddr = u32(r.next_u32());
    p.p_paddr = u32(r.next_u32());
    p.p_filesz = u32(r.next_u32());
    p.p_memsz = u32(r.next_u32());
    p.p_flags = r.next_s32();
    p.p_align = u32(r.next_u32());
  }
  return p;
}

void Header::parse(std::unique_ptr<Extension> extension) {
  if (parsed_) return;
  // initElfLoadAdapter: the extension's type maps, else Ghidra's own.
  if (extension) {
    extension_ = std::move(extension);
    types_ = &profile_.elf_default;
    for (const compat::ElfTypeTables& t : profile_.elf_extensions) {
      if (t.extension == extension_->name()) types_ = &t;
    }
  }
  parsed_ = true;
  parse_program_headers();
  parse_section_headers();
  parse_dynamic_table();
  parse_string_tables();
  parse_dynamic_library_names();
  parse_symbol_tables();
  parse_relocation_tables();
}

const compat::ElfType* Header::program_header_type(int type) const {
  for (const compat::ElfType& t : types_->program_header) {
    if (t.value == type) return &t;
  }
  return nullptr;
}

const compat::ElfType* Header::section_header_type(int type) const {
  for (const compat::ElfType& t : types_->section_header) {
    if (t.value == type) return &t;
  }
  return nullptr;
}

const compat::ElfType* Header::dynamic_type(int type) const {
  for (const compat::ElfType& t : types_->dynamic) {
    if (t.value == type) return &t;
  }
  return nullptr;
}

std::optional<std::string> Header::type_suffix() const {
  if (types_->data_type_suffix.empty()) return std::nullopt;
  return std::string(types_->data_type_suffix);
}

std::int64_t Header::prelink_image_base() const {
  if (prelink_base_) return *prelink_base_;
  prelink_base_ = -1;
  const auto length = static_cast<std::int64_t>(provider_.length());
  if (length < 8) return -1;
  try {
    const std::int32_t base = reader_.s32(static_cast<std::uint64_t>(length - 8));
    if (java_trim(reader_.fixed_ascii_string(static_cast<std::uint64_t>(length - 4), 4)) == "PRE") prelink_base_ = u32(static_cast<std::uint32_t>(base));
  } catch (const IoError&) {
    log("Elf prelink read failure (see log)");
  }
  return *prelink_base_;
}

std::int64_t Header::adjust_for_prelink(std::int64_t address) const {
  std::int64_t base = prelink_image_base();
  if (base == -1) base = 0;
  return base + address;
}

std::int64_t Header::unadjust_for_prelink(std::int64_t address) const {
  std::int64_t base = prelink_image_base();
  if (base == -1) base = 0;
  return address - base;
}

namespace {

constexpr int kMaxHeadersForImageBase = 20;

std::int64_t min_base(const Header& h, std::int64_t address, std::int64_t current) {
  if (h.is_32bit()) address = static_cast<std::int64_t>(static_cast<std::uint32_t>(address));
  if (static_cast<std::uint64_t>(address) < static_cast<std::uint64_t>(current)) current = address;
  return current;
}

}  // namespace

std::int64_t Header::find_image_base() const {
  std::int64_t base = -1;
  const int n = std::min(e_phnum, kMaxHeadersForImageBase);
  for (int i = 0; i < n; ++i) {
    const std::int64_t at = e_phoff + static_cast<std::int32_t>(i * e_phentsize);
    if (!contains_region(at, e_phentsize)) break;
    try {
      if (reader_.s32(static_cast<std::uint64_t>(at)) == PT_LOAD) base = min_base(*this, read_program_header(static_cast<std::uint64_t>(at)).virtual_address(), base);
    } catch (const IoError&) {
    }
  }
  return base == -1 ? 0 : base;
}

std::int64_t Header::image_base() const {
  if (image_base_) return *image_base_;
  image_base_ = 0;
  if (const std::int64_t base = prelink_image_base(); base != -1) {
    image_base_ = base;
    return base;
  }
  const int n = std::min(static_cast<int>(program_headers_.size()), kMaxHeadersForImageBase);
  std::int64_t base = -1;
  for (int i = 0; i < n; ++i) {
    if (program_headers_[static_cast<std::size_t>(i)].p_type == PT_LOAD) base = min_base(*this, program_headers_[static_cast<std::size_t>(i)].virtual_address(), base);
  }
  image_base_ = base == -1 ? 0 : base;
  return *image_base_;
}

bool Header::is_prelinked() const {
  if (prelink_image_base() != -1) return true;
  return dynamic_table_ && dynamic_table_->contains(DT_GNU_PRELINKED);
}

bool Header::section_loaded(const SectionHeader& s) const {
  if (s.sh_type == SHT_NULL) return false;
  const std::int64_t start = s.address();
  if (start == 0) return false;
  const std::int64_t end = s.sh_size - 1 + start;
  for (const ProgramHeader& p : program_headers_) {
    if (p.p_type != PT_LOAD) continue;
    const std::int64_t ps = p.virtual_address(), pe = p.p_memsz - 1 + ps;
    if (ps <= start && pe >= end) return true;
  }
  return false;
}

void Header::parse_program_headers() {
  bool missing = false;
  program_headers_.clear();
  for (int i = 0; i < e_phnum; ++i) {
    const std::int64_t at = e_phoff + static_cast<std::int32_t>(i * e_phentsize);
    if (!missing && !contains_region(at, e_phentsize)) {
      log(std::to_string(e_phnum - i) + " of " + std::to_string(e_phnum) + " program headers are truncated/missing from file");
      missing = true;
    }
    program_headers_.push_back(read_program_header(static_cast<std::uint64_t>(at)));
  }
  std::int64_t size = 0;
  for (const ProgramHeader& p : program_headers_) size += p.p_filesz;
  if (size == static_cast<std::int64_t>(provider_.length())) {
    std::int64_t offset = 0;
    for (ProgramHeader& p : program_headers_) {
      p.p_offset = offset;
      offset += p.p_filesz;
    }
  }
}

void Header::parse_section_headers() {
  if (parsed_sections_) return;
  parsed_sections_ = true;
  bool missing = false;
  sections_.clear();
  for (int i = 0; i < e_shnum; ++i) {
    const std::int64_t at = e_shoff + static_cast<std::int32_t>(i * e_shentsize);
    if (!missing && !contains_region(at, e_shentsize)) {
      log(std::to_string(e_shnum - i) + " of " + std::to_string(e_shnum) + " section headers are truncated/missing from file");
      missing = true;
    }
    sections_.push_back(read_section(static_cast<std::uint64_t>(at)));
    if (sections_.back().sh_type == SHT_SYMTAB_SHNDX) has_section_index_tables_ = true;
  }
  for (int i = 0; i < e_shnum; ++i) update_name(sections_[static_cast<std::size_t>(i)], i);
}

void Header::update_name(SectionHeader& s, int index) const {
  s.name.clear();
  bool named = false;
  try {
    if (s.sh_name >= 0 && e_shstrndx > 0 && e_shstrndx < static_cast<int>(sections_.size())) {
      const SectionHeader& strings = sections_[static_cast<std::size_t>(e_shstrndx)];
      if (!strings.invalid_offset()) {
        const std::int64_t offset = strings.sh_offset + s.sh_name;
        if (offset < static_cast<std::int64_t>(reader_.length())) {
          s.name = reader_.utf8_string(static_cast<std::uint64_t>(strings.sh_offset + s.sh_name));
          named = !s.name.empty();
        }
      }
    }
  } catch (const IoError&) {
  }
  if (!named) s.name = "SECTION" + std::to_string(index);
}

std::vector<const SectionHeader*> Header::sections(int type) const {
  std::vector<const SectionHeader*> out;
  for (const SectionHeader& s : sections_) {
    if (s.sh_type == type) out.push_back(&s);
  }
  return out;
}

const SectionHeader* Header::section(std::string_view name) const {
  const SectionHeader* found = nullptr;
  for (const SectionHeader& s : sections_) {
    if (s.name != name) continue;
    if (found != nullptr) throw IoError(">1 section with name of " + std::string(name));
    found = &s;
  }
  return found;
}

const SectionHeader* Header::section_at(std::int64_t address) const {
  for (const SectionHeader& s : sections_) {
    if (s.is_alloc() && s.address() == address) return &s;
  }
  return nullptr;
}

const SectionHeader* Header::section_load_header_containing(std::int64_t address) const {
  for (const SectionHeader& s : sections_) {
    if (!s.is_alloc()) continue;
    const std::int64_t start = s.address(), end = start + s.sh_size;
    if (start <= address && address < end) return &s;
  }
  return nullptr;
}

const SectionHeader* Header::section_containing_file_range(std::int64_t offset, std::int64_t length) const {
  const std::int64_t max = offset + length - 1;
  for (const SectionHeader& s : sections_) {
    if (s.sh_type == SHT_NULL || s.invalid_offset() || s.sh_size == 0) continue;
    const std::int64_t start = s.sh_offset, end = start + s.sh_size - 1;
    if (offset >= start && max <= end) return &s;
  }
  return nullptr;
}

int Header::section_index(const SectionHeader& section) const {
  for (std::size_t i = 0; i < sections_.size(); ++i) {
    if (&sections_[i] == &section) return static_cast<int>(i);
  }
  throw IoError("Section not located.");
}

std::vector<const ProgramHeader*> Header::program_headers(int type) const {
  std::vector<const ProgramHeader*> out;
  for (const ProgramHeader& p : program_headers_) {
    if (p.p_type == type) out.push_back(&p);
  }
  return out;
}

const ProgramHeader* Header::program_header_program_header() const {
  const auto all = program_headers(PT_PHDR);
  return all.size() == 1 ? all.front() : nullptr;
}

const ProgramHeader* Header::program_header_at(std::int64_t address) const {
  for (const ProgramHeader& p : program_headers_) {
    if (p.p_type == PT_LOAD && p.virtual_address() == address) return &p;
  }
  return nullptr;
}

const ProgramHeader* Header::program_load_header_containing(std::int64_t address) const {
  for (const ProgramHeader& p : program_headers_) {
    if (p.p_type != PT_LOAD) continue;
    const std::int64_t start = p.virtual_address(), end = p.adjusted_memory_size() - 1 + start;
    if (address >= start && address <= end) return &p;
  }
  return nullptr;
}

const ProgramHeader* Header::program_load_header_containing_file_offset(std::int64_t offset) const {
  for (const ProgramHeader& p : program_headers_) {
    if (p.p_type != PT_LOAD || p.invalid_offset()) continue;
    const std::int64_t start = p.p_offset, end = start + (p.p_filesz - 1);
    if (offset >= start && offset <= end) return &p;
  }
  return nullptr;
}

const StringTable* Header::string_table(const SectionHeader& section) const {
  for (const auto& t : string_tables_) {
    if (t->file_offset == section.sh_offset) return t.get();
  }
  return nullptr;
}

const SymbolTable* Header::symbol_table(const SectionHeader* section) const {
  if (section == nullptr) return nullptr;
  for (const auto& t : symbol_tables_) {
    if (t->file_offset == section->sh_offset) return t.get();
  }
  return nullptr;
}

const RelocationTable* Header::relocation_table_at(std::int64_t file_offset) const {
  for (const auto& t : relocation_tables_) {
    if (t->file_offset == file_offset) return t.get();
  }
  return nullptr;
}

void Header::parse_dynamic_table() {
  const auto dynamic_headers = program_headers(PT_DYNAMIC);
  const auto read_table = [&](std::int64_t offset, std::int64_t address) {
    DynamicTable t;
    t.file_offset = offset;
    t.address_offset = address;
    BinaryReader r = reader_.clone(static_cast<std::uint64_t>(offset));
    while (true) {
      Dynamic d;
      if (is_32bit()) {
        d.tag = r.next_s32();
        d.value = u32(r.next_u32());
      } else {
        d.tag = static_cast<std::int32_t>(r.next_s64());
        d.value = r.next_s64();
      }
      t.dynamics.push_back(d);
      if (d.tag == DT_NULL) break;
    }
    dynamic_table_ = std::move(t);
  };
  if (dynamic_headers.size() == 1) {
    // p_offset may not be where the table starts: p_vaddr finds it in a PT_LOAD.
    const ProgramHeader& d = *dynamic_headers.front();
    const std::int64_t vaddr = d.virtual_address();
    if (vaddr == 0 || d.p_filesz == 0) {
      log("ELF Dynamic table appears to have been stripped from binary");
      return;
    }
    const ProgramHeader* load = program_load_header_containing(vaddr);
    if (load == nullptr) load = &d;
    read_table(load->p_offset + (d.virtual_address() - load->virtual_address()), d.virtual_address());
    return;
  }
  if (dynamic_headers.size() > 1) log("Multiple ELF Dynamic table program headers found");
  const auto dynamic_sections = sections(SHT_DYNAMIC);
  if (dynamic_sections.size() == 1) {
    if (const ProgramHeader* load = program_load_header_containing(dynamic_sections.front()->address())) {
      read_table(load->p_offset + (dynamic_sections.front()->address() - load->virtual_address()), dynamic_sections.front()->address());
    }
  }
}

void Header::parse_string_tables() {
  std::int64_t dynamic_address = -1;
  if (dynamic_table_) {
    if (auto v = dynamic_table_->value(DT_STRTAB)) {
      dynamic_address = adjust_for_prelink(*v);
    } else {
      log("ELF does not contain a dynamic string table (DT_STRTAB)");
    }
  }
  for (const SectionHeader& s : sections_) {
    if (s.sh_type != SHT_STRTAB) continue;
    // Java gives the table an adjusted address, which getAddressOffset adjusts again.
    auto t = std::make_unique<StringTable>(StringTable{this, &s, s.sh_offset, s.address(), s.sh_size});
    if (t->address() == dynamic_address) dynamic_strings_ = t.get();
    string_tables_.push_back(std::move(t));
  }
  if (dynamic_strings_ == nullptr && dynamic_address != -1) {
    // parseDynamicStringTable.
    if (!dynamic_table_->contains(DT_STRSZ)) {
      log("Failed to parse DT_STRTAB, missing dynamic dependency");
      return;
    }
    const std::int64_t size = *dynamic_table_->value(DT_STRSZ);
    if (dynamic_address == 0) {
      log("ELF Dynamic String Table of size " + std::to_string(size) + " appears to have been stripped from binary");
      return;
    }
    const ProgramHeader* load = program_load_header_containing(dynamic_address);
    if (load == nullptr) {
      log("Failed to locate DT_STRTAB in memory at 0x" + hex(dynamic_address));
      return;
    }
    auto t = std::make_unique<StringTable>(StringTable{this, nullptr, load->offset_of(dynamic_address), dynamic_address, size});
    dynamic_strings_ = t.get();
    string_tables_.push_back(std::move(t));
  }
}

void Header::parse_dynamic_library_names() {
  library_names_.clear();
  if (!dynamic_table_) return;
  const auto needed = dynamic_table_->of(DT_NEEDED);
  for (std::size_t i = 0; i < needed.size(); ++i) {
    std::optional<std::string> name;
    if (dynamic_strings_ != nullptr) name = dynamic_strings_->read(needed[i].value);
    library_names_.push_back(name.value_or("UNK_LIB_NAME_" + std::to_string(i)));
  }
}

std::unique_ptr<SymbolTable> Header::read_symbol_table(const SectionHeader* section, std::int64_t file_offset, std::int64_t address,
                                                       std::int64_t length, std::int64_t entry_size, const StringTable* strings,
                                                       std::vector<std::int32_t> indexes, bool has_indexes, bool dynamic) {
  auto t = std::make_unique<SymbolTable>();
  t->section = section;
  t->strings = strings;
  t->section_index_table = std::move(indexes);
  t->has_section_index_table = has_indexes;
  t->file_offset = file_offset;
  t->address_offset = address;
  t->length = length;
  t->entry_size = entry_size;
  t->is_dynamic = dynamic;
  if (entry_size == 0) throw IoError("/ by zero");
  const auto count = static_cast<std::int32_t>(length / entry_size);
  // Java allocates as it goes; what no file could hold is its OutOfMemoryError.
  if (count > 0 && static_cast<std::uint64_t>(count) > provider_.length() + 1) throw IoError("Java heap space: " + std::to_string(count) + " symbols");
  BinaryReader r = reader_.clone(static_cast<std::uint64_t>(file_offset));
  std::int64_t pos = file_offset;
  for (int i = 0; i < count; ++i) {
    r.set_index(static_cast<std::uint64_t>(pos));
    Symbol s;
    s.table = t.get();
    s.index = i;
    if (is_32bit()) {
      s.st_name = r.next_s32();
      s.st_value = u32(r.next_u32());
      s.st_size = u32(r.next_u32());
      s.st_info = r.next_s8();
      s.st_other = r.next_s8();
      s.st_shndx = r.next_s16();
    } else {
      s.st_name = r.next_s32();
      s.st_info = r.next_s8();
      s.st_other = r.next_s8();
      s.st_shndx = r.next_s16();
      s.st_value = r.next_s64();
      s.st_size = r.next_s64();
    }
    if (s.st_name == 0 && s.type() == STT_SECTION) {
      const auto u = static_cast<std::uint16_t>(s.st_shndx);
      if (u < static_cast<std::uint16_t>(SHN_LORESERVE) && u < sections_.size()) s.name = sections_[u].name;
    }
    t->symbols.push_back(std::move(s));
    pos += entry_size;
  }
  // initSymbolName, in the order of the names' offsets (what's logged comes out in that order).
  std::vector<Symbol*> order;
  for (Symbol& s : t->symbols) order.push_back(&s);
  std::ranges::stable_sort(order, {}, &Symbol::st_name);
  for (Symbol* s : order) {
    if (!s->name && strings != nullptr) s->name = strings->read(s->st_name);
  }
  return t;
}

void Header::parse_symbol_tables() {
  std::int64_t dynamic_address = -1;
  if (dynamic_table_) {
    if (auto v = dynamic_table_->value(DT_SYMTAB)) {
      dynamic_address = adjust_for_prelink(*v);
    } else {
      log("ELF does not contain a dynamic symbol table (DT_SYMTAB)");
    }
  }
  for (const SectionHeader& s : sections_) {
    if (s.sh_type != SHT_SYMTAB && s.sh_type != SHT_DYNSYM) continue;
    if (s.invalid_offset()) continue;
    if (s.sh_link < 0 || s.sh_link >= static_cast<int>(sections_.size())) {
      throw IoError("Index " + std::to_string(s.sh_link) + " out of bounds for length " + std::to_string(sections_.size()));
    }
    const StringTable* strings = string_table(sections_[static_cast<std::size_t>(s.sh_link)]);
    const bool dynamic = s.name == ".dynsym";
    // getExtendedSymbolSectionIndexTable.
    std::vector<std::int32_t> indexes;
    bool has_indexes = false;
    if (has_section_index_tables_) {
      for (const SectionHeader& x : sections_) {
        if (x.sh_type != SHT_SYMTAB_SHNDX || x.sh_link <= 0 || x.sh_link >= static_cast<int>(sections_.size())) continue;
        if (&sections_[static_cast<std::size_t>(x.sh_link)] != &s) continue;
        has_indexes = true;
        const auto count = static_cast<std::int32_t>(x.sh_size / 4);
        try {
          BinaryReader r = reader_.clone(static_cast<std::uint64_t>(x.sh_offset));
          for (int i = 0; i < count; ++i) indexes.push_back(r.next_s32());
        } catch (const IoError&) {
          log("Failed to read symbol section index table at 0x" + hex(x.sh_offset) + ": " + x.name);
        }
        indexes.resize(static_cast<std::size_t>(std::max(count, 0)));
        break;
      }
    }
    auto t = read_symbol_table(&s, s.sh_offset, s.address(), s.sh_size, s.sh_entsize, strings, std::move(indexes), has_indexes, dynamic);
    if (t->address_offset == dynamic_address) dynamic_symbols_ = t.get();
    symbol_tables_.push_back(std::move(t));
  }
  if (dynamic_symbols_ == nullptr && dynamic_address != -1) {
    if (auto t = parse_dynamic_symbol_table()) {
      dynamic_symbols_ = t.get();
      symbol_tables_.push_back(std::move(t));
    }
  }
}

std::unique_ptr<SymbolTable> Header::parse_dynamic_symbol_table() {
  std::optional<int> hash_type;
  for (int t : {DT_HASH, DT_GNU_HASH, DT_GNU_XHASH}) {
    if (!hash_type && dynamic_table_->contains(t)) hash_type = t;
  }
  if (!dynamic_table_->contains(DT_SYMTAB) || !dynamic_table_->contains(DT_SYMENT) || !hash_type) {
    if (dynamic_strings_ != nullptr) log("Failed to parse DT_SYMTAB, missing dynamic dependency");
    return nullptr;
  }
  std::int64_t table_address = *dynamic_table_->value(DT_SYMTAB);
  if (table_address == 0) log("ELF Dynamic String Table of size appears to have been stripped from binary");
  if (dynamic_strings_ == nullptr) {
    log("Failed to process DT_SYMTAB, missing dynamic string table");
    return nullptr;
  }
  if (table_address == 0) return nullptr;
  table_address = adjust_for_prelink(table_address);
  const std::int64_t entry_size = *dynamic_table_->value(DT_SYMENT);
  const std::int64_t hash_address = adjust_for_prelink(*dynamic_table_->value(*hash_type));
  const ProgramHeader* table_load = program_load_header_containing(table_address);
  if (table_load == nullptr) {
    log("Failed to locate DT_SYMTAB in memory at 0x" + hex(table_address));
    return nullptr;
  }
  const ProgramHeader* hash_load = program_load_header_containing(hash_address);
  if (hash_load == nullptr) {
    log("Failed to locate DT_HASH, DT_GNU_HASH, or DT_GNU_XHASH in memory at 0x" + hex(hash_address));
    return nullptr;
  }
  const std::int64_t table_offset = table_load->offset_of(table_address);
  const std::int64_t hash_offset = hash_load->offset_of(hash_address);
  int count = 0;
  if (*hash_type == DT_GNU_HASH) {
    count = gnu_hash_symbol_count(hash_offset);
  } else if (*hash_type == DT_GNU_XHASH) {
    count = reader_.s32(static_cast<std::uint64_t>(hash_offset + 8)) + reader_.s32(static_cast<std::uint64_t>(hash_offset));
  } else {
    count = reader_.s32(static_cast<std::uint64_t>(hash_offset + 4));  // nchain
  }
  if (count == 0) return nullptr;
  return read_symbol_table(nullptr, table_offset, table_address, entry_size * count, entry_size, dynamic_strings_, {}, false, true);
}

int Header::gnu_hash_symbol_count(std::int64_t offset) {
  const std::int32_t buckets = reader_.s32(static_cast<std::uint64_t>(offset));
  const std::int32_t base = reader_.s32(static_cast<std::uint64_t>(offset + 4));
  const std::int64_t bloom = u32(reader_.u32(static_cast<std::uint64_t>(offset + 8)));
  const std::int64_t word = is_64bit() ? 8 : 4;
  const std::int64_t buckets_offset = offset + 16 + word * bloom;
  const std::int64_t max = max_offset_for_loaded_region_containing(offset, 12);
  if (max <= 0) {
    log("Failed to idenitify loaded GNU Hash table");
    return 0;
  }
  std::int64_t at = buckets_offset;
  std::int32_t most = 0;
  for (int i = 0; i < buckets; ++i) {
    if (at < offset || at > max) {
      log("Error occured while inspecting GNU Hash table");
      return 0;
    }
    most = std::max(most, reader_.s32(static_cast<std::uint64_t>(at)));
    at += 4;
  }
  const std::int32_t chain = most - base;
  ++most;
  std::int64_t chain_at = at + 4LL * chain;
  while (true) {
    if (chain_at < offset || chain_at > max) {
      log("Error occured while inspecting GNU Hash table");
      return 0;
    }
    if ((reader_.s32(static_cast<std::uint64_t>(chain_at)) & 1) != 0) break;
    ++most;
    chain_at += 4;
  }
  return most;
}

std::int64_t Header::max_offset_for_loaded_region_containing(std::int64_t offset, std::int64_t min_size) const {
  if (e_shnum != 0) {
    if (const SectionHeader* s = section_containing_file_range(offset, min_size)) return s->sh_offset + s->sh_size - 1;
  }
  if (e_phnum != 0) {
    if (const ProgramHeader* p = program_load_header_containing_file_offset(offset)) return p->p_offset + p->p_filesz - 1;
  }
  return -1;
}

Relocation Header::make_relocation(int index, bool addend, std::int64_t offset, std::int64_t info, std::int64_t r_addend) const {
  Relocation r;
  r.is_32bit = is_32bit();
  r.index = index;
  r.has_addend = addend;
  r.mips64 = extension_->mips64_relocations(*this);
  if (r.is_32bit) {
    r.r_offset = static_cast<std::int64_t>(static_cast<std::uint32_t>(offset));
    r.r_info = static_cast<std::int64_t>(static_cast<std::uint32_t>(info));
  } else {
    r.r_offset = offset;
    r.r_info = info;
  }
  if (addend) r.r_addend = r_addend;
  extension_->finish_relocation(*this, r);
  return r;
}

Relocation Header::read_relocation(BinaryReader& br, int index, bool addend) const {
  Relocation r;
  r.is_32bit = is_32bit();
  r.index = index;
  r.has_addend = addend;
  r.mips64 = extension_->mips64_relocations(*this);
  if (r.is_32bit) {
    r.r_offset = u32(br.next_u32());
    r.r_info = u32(br.next_u32());
    if (addend) r.r_addend = br.next_s32();
  } else {
    r.r_offset = br.next_s64();
    r.r_info = br.next_s64();
    if (addend) r.r_addend = br.next_s64();
  }
  extension_->finish_relocation(*this, r);
  return r;
}

std::unique_ptr<RelocationTable> Header::read_relocation_table(const SectionHeader* section, std::int64_t file_offset, std::int64_t address,
                                                               std::int64_t length, std::int64_t entry_size, bool addend,
                                                               const SymbolTable* symbols, const SectionHeader* relocated,
                                                               RelocationTable::Format format) {
  auto t = std::make_unique<RelocationTable>();
  t->format = format;
  t->section = section;
  t->relocated_section = relocated;
  t->symbols = symbols;
  t->file_offset = file_offset;
  t->address_offset = address;
  t->length = length;
  t->addend = addend;
  t->entry_size = format == RelocationTable::Format::Default && entry_size <= 0 ? (is_64bit() ? (addend ? 24 : 16) : (addend ? 12 : 8)) : entry_size;
  BinaryReader r = reader_.clone(static_cast<std::uint64_t>(file_offset));
  if (format == RelocationTable::Format::Relr) {
    const auto next = [&]() -> std::int64_t { return t->entry_size == 8 ? r.next_s64() : u32(r.next_u32()); };
    const auto add = [&](std::int64_t offset) {
      t->relocations.push_back(make_relocation(static_cast<int>(t->relocations.size()), addend, offset, 0, 0));
      return offset + t->entry_size;
    };
    std::int64_t remaining = length;
    std::int64_t offset = add(next());
    remaining -= t->entry_size;
    while (remaining > 0) {
      const std::int64_t value = next();
      if ((value & 1) == 1) {
        std::int64_t at = offset;
        auto bits = static_cast<std::uint64_t>(value);
        while (bits != 0) {
          bits >>= 1;
          if ((bits & 1) != 0) t->relocations.push_back(make_relocation(static_cast<int>(t->relocations.size()), addend, at, 0, 0));
          at += t->entry_size;
        }
        offset = offset + (t->entry_size * 8 - 1) * t->entry_size;
      } else {
        offset = add(value);
      }
      remaining -= t->entry_size;
    }
  } else if (format == RelocationTable::Format::Android) {
    if (r.fixed_ascii_string(r.index(), 4) != "APS2") throw IoError("Unsupported Android relocation table format");
    r.skip(4);
    const auto sleb = [&]() -> std::int64_t {
      std::int64_t result = 0;
      int shift = 0;
      while (true) {
        const std::uint8_t b = r.next_u8();
        if (shift < 64) result |= static_cast<std::int64_t>(static_cast<std::uint64_t>(b & 0x7f) << shift);
        shift += 7;
        if ((b & 0x80) == 0) {
          if (shift < 64 && (b & 0x40) != 0) result |= static_cast<std::int64_t>(~std::uint64_t{0} << shift);
          return result;
        }
        if (shift > 70) throw IoError("Bad sleb128");
      }
    };
    try {
      int index = 0;
      std::int64_t remaining = sleb();
      std::int64_t offset = sleb();
      std::int64_t group_addend = 0;
      while (remaining > 0) {
        const std::int64_t group_size = sleb();
        if (group_size > remaining) {
          log("Group relocation count " + std::to_string(group_size) + " exceeded total count " + std::to_string(remaining));
          break;
        }
        const std::int64_t flags = sleb();
        const bool by_info = (flags & 1) != 0, by_delta = (flags & 2) != 0, by_addend = (flags & 4) != 0, has_addend = (flags & 8) != 0;
        const std::int64_t delta = by_delta ? sleb() : 0;
        const std::int64_t info = by_info ? sleb() : 0;
        if (has_addend && by_addend) {
          if (!addend) {
            log("ELF Android Relocation processing failed.  Unexpected r_addend in android.rel section");
            t->relocations.clear();
            return t;
          }
          group_addend += sleb();
        } else if (!has_addend) {
          group_addend = 0;
        }
        for (std::int64_t i = 0; i < group_size; ++i) {
          offset += by_delta ? delta : sleb();
          const std::int64_t rinfo = by_info ? info : sleb();
          std::int64_t raddend = 0;
          if (addend && has_addend) {
            if (!by_addend) group_addend += sleb();
            raddend = group_addend;
          }
          t->relocations.push_back(make_relocation(index++, addend, offset, rinfo, raddend));
        }
        remaining -= group_size;
      }
    } catch (const IoError&) {
      // "Error reading relocations." goes to Ghidra's log only.
    }
  } else {
    if (t->entry_size == 0) throw IoError("/ by zero");
    const auto count = static_cast<std::int32_t>(length / t->entry_size);
    if (count > 0 && static_cast<std::uint64_t>(count) > provider_.length() + 1) throw IoError("Java heap space: " + std::to_string(count) + " relocations");
    for (int i = 0; i < count; ++i) t->relocations.push_back(read_relocation(r, i, addend));
  }
  return t;
}

void Header::parse_section_relocations(const SectionHeader& s) {
  const int type = s.sh_type;
  if (type != SHT_REL && type != SHT_RELA && type != SHT_RELR && type != SHT_ANDROID_REL && type != SHT_ANDROID_RELA && type != SHT_ANDROID_RELR) return;
  for (const auto& t : relocation_tables_) {
    if (t->file_offset == s.sh_offset) return;  // already read as the dynamic table's
  }
  if (s.invalid_offset()) return;
  const auto linked = [&](int index, std::initializer_list<int> types) -> const SectionHeader* {
    if (index < 0 || index >= static_cast<int>(sections_.size())) {
      throw std::string("invalid linked section index " + std::to_string(index));
    }
    const SectionHeader& l = sections_[static_cast<std::size_t>(index)];
    if (types.size() == 0) return &l;
    for (int t : types) {
      if (t == l.sh_type) return &l;
    }
    throw std::string("unexpected section type for section index " + std::to_string(index));
  };
  try {
    const SectionHeader* relocated = s.sh_info != 0 ? linked(s.sh_info, {}) : nullptr;
    const SectionHeader* symbols = s.sh_link == 0 ? section(".dynsym") : linked(s.sh_link, {SHT_DYNSYM, SHT_SYMTAB});
    const bool addend = type == SHT_RELA || type == SHT_ANDROID_RELA;
    RelocationTable::Format format = RelocationTable::Format::Default;
    if (type == SHT_ANDROID_REL || type == SHT_ANDROID_RELA) format = RelocationTable::Format::Android;
    if (type == SHT_RELR || type == SHT_ANDROID_RELR) format = RelocationTable::Format::Relr;
    relocation_tables_.push_back(read_relocation_table(&s, s.sh_offset, s.address(), s.sh_size, s.sh_entsize, addend, symbol_table(symbols), relocated, format));
  } catch (const std::string& e) {
    log("Failed to process relocation section " + s.name + ": " + e);
  }
}

void Header::parse_dynamic_relocations(int address_tag, std::optional<int> entry_size_tag, int size_tag, bool addend) {
  if (!dynamic_table_) return;
  const auto address_value = dynamic_table_->value(address_tag);
  if (!address_value) return;
  const std::int64_t address = adjust_for_prelink(*address_value);
  if (const SectionHeader* s = section_load_header_containing(address)) {
    parse_section_relocations(*s);
    return;
  }
  const ProgramHeader* load = program_load_header_containing(address);
  if (load == nullptr) {
    const compat::ElfType* t = dynamic_type(address_tag);
    log("Failed to locate " + std::string(t != nullptr ? t->name : "?") + " in memory at 0x" + hex(address));
    return;
  }
  if (load->invalid_offset()) return;
  const std::int64_t offset = load->offset_of(address);
  for (const auto& t : relocation_tables_) {
    if (t->file_offset == offset) return;
  }
  std::int64_t entry_size = -1;
  if (entry_size_tag) {
    const auto v = dynamic_table_->value(*entry_size_tag);
    if (!v) return;
    entry_size = *v;
  }
  const auto size = dynamic_table_->value(size_tag);
  if (!size) return;
  RelocationTable::Format format = RelocationTable::Format::Default;
  if (address_tag == DT_ANDROID_REL || address_tag == DT_ANDROID_RELA) format = RelocationTable::Format::Android;
  if (address_tag == DT_RELR || address_tag == DT_ANDROID_RELR) format = RelocationTable::Format::Relr;
  relocation_tables_.push_back(read_relocation_table(nullptr, offset, address, *size, entry_size, addend, dynamic_symbols_, nullptr, format));
}

void Header::parse_relocation_tables() {
  // The dynamic tables come first, which applies GOT and PLT relocations late.
  parse_dynamic_relocations(DT_REL, DT_RELENT, DT_RELSZ, false);
  parse_dynamic_relocations(DT_RELA, DT_RELAENT, DT_RELASZ, true);
  if (dynamic_table_) {
    if (const auto pltrel = dynamic_table_->value(DT_PLTREL)) parse_dynamic_relocations(DT_JMPREL, std::nullopt, DT_PLTRELSZ, *pltrel == DT_RELA);
  }
  parse_dynamic_relocations(DT_ANDROID_REL, std::nullopt, DT_ANDROID_RELSZ, false);
  parse_dynamic_relocations(DT_ANDROID_RELA, std::nullopt, DT_ANDROID_RELASZ, true);
  parse_dynamic_relocations(DT_RELR, DT_RELRENT, DT_RELRSZ, false);
  parse_dynamic_relocations(DT_ANDROID_RELR, DT_ANDROID_RELRENT, DT_ANDROID_RELRSZ, false);
  // parseJMPRelocTable.
  if (dynamic_table_) {
    if (const auto pltrel = dynamic_table_->value(DT_PLTREL)) {
      const bool addend = *pltrel == DT_RELA;
      parse_dynamic_relocations(DT_JMPREL, addend ? DT_RELAENT : DT_RELENT, DT_PLTRELSZ, addend);
    }
  }
  for (const SectionHeader& s : sections_) parse_section_relocations(s);
}

}  // namespace geryon::formats::elf
