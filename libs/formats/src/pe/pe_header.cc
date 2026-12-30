#include "geryon/formats/pe/pe_header.hh"

#include <algorithm>

namespace geryon::formats::pe {

namespace {

constexpr std::int32_t IMAGE_RICH_SIGNATURE = 0x68636952, IMAGE_DANS_SIGNATURE = 0x536E6144;
constexpr int kMaxTableSearch = 100;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}
/// Integer.toHexString of an int (a short sign-extends to one).
std::string int_hex(std::int32_t v) { return hex(static_cast<std::uint32_t>(v)); }

/// String.trim: what's at either end up to and including a space goes.
std::string java_trim(std::string s) {
  std::size_t a = 0, b = s.size();
  while (a < b && static_cast<unsigned char>(s[a]) <= 0x20) ++a;
  while (b > a && static_cast<unsigned char>(s[b - 1]) <= 0x20) --b;
  return s.substr(a, b - a);
}

/// Integer.parseInt: an optional sign and decimal digits, in range.
std::optional<std::int32_t> parse_int(std::string_view text) {
  std::size_t i = 0;
  bool negative = false;
  if (!text.empty() && (text[0] == '-' || text[0] == '+')) {
    negative = text[0] == '-';
    i = 1;
  }
  if (i == text.size()) return std::nullopt;
  std::int64_t v = 0;
  for (; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') return std::nullopt;
    v = v * 10 + (text[i] - '0');
    if (v > 0x80000000LL) return std::nullopt;
  }
  if (negative) v = -v;
  if (v > 0x7fffffffLL) return std::nullopt;
  return static_cast<std::int32_t>(v);
}

}  // namespace

std::int32_t align_up(std::int32_t value, std::int32_t alignment) {
  if (alignment == 0) return value;
  if (value == INT32_MIN && alignment == -1) return value;  // ceilDiv overflows to itself
  std::int32_t q = value / alignment;
  if (value % alignment != 0 && ((value ^ alignment) >= 0)) ++q;
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(q) * static_cast<std::uint32_t>(alignment));
}

std::string SectionHeader::readable_name() const {
  if (java_trim(name).empty()) return "SECTION." + std::to_string(number);
  std::string out;
  for (const char c : name) out += static_cast<unsigned char>(c) >= 0x20 && static_cast<unsigned char>(c) <= 0x7e ? c : '_';
  return out;
}

std::int32_t SectionHeader::aligned_virtual_address(const OptionalHeader& o) const {
  if (!aligned_va_) aligned_va_ = align_up(virtual_address, o.section_alignment);
  return *aligned_va_;
}

std::int32_t SectionHeader::aligned_virtual_size(const OptionalHeader& o, std::int64_t file_length, const Log& log) const {
  if (aligned_vs_) return *aligned_vs_;
  if (virtual_size != 0) {
    aligned_vs_ = align_up(virtual_size, o.section_alignment);
  } else {
    // The raw size's getter sees this one unset and comes back here, as Java's does.
    aligned_vs_ = aligned_size_of_raw_data(o, file_length, log);
  }
  return *aligned_vs_;
}

std::int32_t SectionHeader::aligned_pointer_to_raw_data(std::int64_t file_length, const Log& log) const {
  if (aligned_ptr_) return *aligned_ptr_;
  // Java rounds down to 0x200 for a file alignment of at least that, but drops the result.
  aligned_ptr_ = pointer_to_raw_data;
  if (*aligned_ptr_ >= file_length) {
    if (log) log("NOTE: Section '" + name + "' begins after end of file!");
    aligned_ptr_ = 0;
  }
  return *aligned_ptr_;
}

std::int32_t SectionHeader::aligned_size_of_raw_data(const OptionalHeader& o, std::int64_t file_length, const Log& log) const {
  if (aligned_raw_) return *aligned_raw_;
  const std::int32_t file_alignment = o.file_alignment;
  if (file_alignment != 0 && size_of_raw_data % file_alignment != 0 && log) {
    log("NOTE: Section '" + name + "' has SizeOfRawData (0x" + int_hex(size_of_raw_data) +
        ") that is not a multiple of the file alignment (0x" + int_hex(file_alignment) + ")");
  }
  aligned_raw_ = file_alignment > 0 ? align_up(size_of_raw_data, file_alignment) : size_of_raw_data;
  if (size_of_raw_data < 0) {
    if (log) {
      log("NOTE: Section '" + name + "' has negative SizeOfRawData (0x" + int_hex(size_of_raw_data) + ")");
      log("Using '" + name + "' VirtualSize (0x" + int_hex(virtual_size) + ") in its place");
    }
    aligned_raw_ = virtual_size;
  }
  const std::int32_t limit = aligned_virtual_size(o, file_length, log);
  aligned_raw_ = std::min(*aligned_raw_, limit);
  const std::int32_t ptr = aligned_pointer_to_raw_data(file_length, log);
  if (static_cast<std::int64_t>(ptr) + *aligned_raw_ > file_length) {
    const auto revised = static_cast<std::int32_t>(file_length - ptr);
    if (log) {
      log("NOTE: Section '" + name + "' exceeds file length...truncating aligned SizeOfRawData from " + std::to_string(*aligned_raw_) + " to " +
          std::to_string(revised));
    }
    aligned_raw_ = revised;
  }
  return *aligned_raw_;
}

std::int64_t NtHeader::rva_to_pointer(std::int64_t rva) const {
  if (memory_layout && !sections.empty()) return rva;
  for (const SectionHeader& s : sections) {
    const auto va = static_cast<std::int64_t>(static_cast<std::uint32_t>(s.virtual_address));
    const auto vs = static_cast<std::int64_t>(static_cast<std::uint32_t>(s.virtual_size));
    const auto raw = static_cast<std::int64_t>(static_cast<std::uint32_t>(s.pointer_to_raw_data));
    const auto raw_size = static_cast<std::int64_t>(static_cast<std::uint32_t>(s.size_of_raw_data));
    if (rva >= va && rva < va + vs) {
      const std::int64_t ptr = rva + raw - va;
      return ptr >= raw + raw_size ? -1 : ptr;
    }
  }
  // Low alignment mode.
  if (optional.file_alignment == optional.section_alignment && optional.section_alignment < 800 && optional.file_alignment > 1) return rva;
  return -1;
}

bool NtHeader::check_pointer(std::int64_t ptr) const {
  for (const SectionHeader& s : sections) {
    // A mapped image's sections are where their RVAs say, as long as their virtual size.
    const auto raw = static_cast<std::int64_t>(static_cast<std::uint32_t>(memory_layout ? s.virtual_address : s.pointer_to_raw_data));
    const auto size = static_cast<std::int64_t>(static_cast<std::uint32_t>(memory_layout ? s.virtual_size : s.size_of_raw_data));
    if (ptr >= raw && ptr <= raw + size) return true;
  }
  return optional.file_alignment == optional.section_alignment && check_rva(ptr);
}

const SectionHeader* NtHeader::section_named(std::string_view n) const {
  const auto found = std::ranges::find_if(sections, [&](const SectionHeader& s) { return s.name == n; });
  return found != sections.end() ? &*found : nullptr;
}

PortableExecutable::PortableExecutable(const ByteProvider& provider, Log log, bool memory_layout)
    : provider_(provider), log_(std::move(log)), memory_layout_(memory_layout) {
  BinaryReader r(provider_, true);
  try {
    parse_dos(r);
  } catch (const IoError&) {
    dos_.mz = false;
  }
  if (!dos_.mz) return;
  parse_rich(r, kSizeofDosHeader);
  if (rich_.size > 0 && dos_.stub_length > 0) {
    // decrementStub: the stub ends where the Rich table starts.
    dos_.stub_length = rich_.offset > kSizeofDosHeader ? rich_.offset - kSizeofDosHeader : 0;
  }
  try {
    parse_nt(r);
  } catch (const IoError&) {
    nt_.reset();
  }
}

void PortableExecutable::parse_dos(BinaryReader& r) {
  dos_.e_magic = r.u16(0);
  dos_.mz = dos_.e_magic == 0x5a4d;
  if (!dos_.mz) return;
  r.set_index(2);
  for (std::uint16_t* f : {&dos_.e_cblp, &dos_.e_cp, &dos_.e_crlc, &dos_.e_cparhdr, &dos_.e_minalloc, &dos_.e_maxalloc, &dos_.e_ss, &dos_.e_sp,
                           &dos_.e_csum, &dos_.e_ip, &dos_.e_cs, &dos_.e_lfarlc, &dos_.e_ovno}) {
    *f = r.next_u16();
  }
  r.skip(2 * 4 + 2 + 2 + 2 * 10);  // e_res, e_oemid, e_oeminfo, e_res2
  dos_.e_lfanew = r.next_s32();
  // The stub: what lies between the header and e_lfanew, if that's under 64K and readable.
  dos_.stub_length = 0;
  if (dos_.e_lfanew < 0x10000 && dos_.e_lfanew > kSizeofDosHeader) {
    const auto n = static_cast<std::int64_t>(dos_.e_lfanew) - kSizeofDosHeader;
    if (static_cast<std::int64_t>(provider_.length()) >= kSizeofDosHeader + n) dos_.stub_length = n;
  }
}

void PortableExecutable::parse_rich(BinaryReader& r, std::int64_t base) {
  const auto read_int = [&](std::int64_t at) -> std::optional<std::int32_t> {
    if (at < 0 || at + 4 > static_cast<std::int64_t>(provider_.length())) return std::nullopt;
    return r.s32(static_cast<std::uint64_t>(at));
  };
  std::int64_t offset = base, start = offset, end = base;
  int signs = 0;
  bool valid = false;
  // Forward to "Rich" (or the PE signature, which is too far), then back to "DanS".
  for (int i = 0; i < kMaxTableSearch; ++i, offset += 4) {
    const auto dw = read_int(offset);
    if (!dw) return;
    if (*dw == IMAGE_RICH_SIGNATURE) {
      end = offset + 8;
      break;
    }
    if (*dw == IMAGE_NT_SIGNATURE) break;
  }
  if (end == start) return;
  offset += 4;
  const auto mask = read_int(offset);
  if (!mask) return;
  for (std::int64_t scan = offset - 8;;) {
    const auto dw = read_int(scan);
    if (!dw) return;
    if ((*dw ^ *mask) == IMAGE_DANS_SIGNATURE) {
      start = scan;
      ++signs;
      valid = true;
      break;
    }
    scan -= 4;
    ++signs;
    if (scan < base) break;
  }
  if (!valid) return;
  for (int i = 0; i < 3; ++i) {
    const auto v = read_int(start + 4 + 4 * i);
    if (!v || (*v ^ *mask) != 0) return;
  }
  rich_.offset = start;
  rich_.size = static_cast<int>(end - start);
  rich_.mask = *mask;
  const int records = signs / 2 - 2;
  for (int i = 0; i < records; ++i) {
    const auto a = read_int(start + 16 + 8 * i), b = read_int(start + 20 + 8 * i);
    if (!a || !b) break;
    rich_.records.push_back({static_cast<std::uint32_t>(*a ^ *mask), static_cast<std::uint32_t>(*b ^ *mask)});
  }
}

namespace {

/// A Java int file offset, as the reader takes it (negative is past any file).
std::uint64_t at_index(std::int32_t index) { return static_cast<std::uint64_t>(static_cast<std::int64_t>(index)); }
/// int addition, which wraps.
std::int32_t plus(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }

/// DebugCOFFSymbolAux: the record at `index` read as its symbol's storage class says, in Java's
/// order, and its toString.
std::optional<std::string> read_aux(const BinaryReader& r, std::int8_t storage_class, std::int32_t index) {
  switch (storage_class) {
    case IMAGE_SYM_CLASS_FILE:
      return java_trim(r.fixed_ascii_string(at_index(index), kSizeofSymbol));
    case IMAGE_SYM_CLASS_EXTERNAL:
    case IMAGE_SYM_CLASS_FUNCTION: {
      // AuxSym: the tag, the two size halves, the size, the line and next pointers, the array
      // dimensions, the TV index.
      const std::int32_t tag = r.s32(at_index(index));
      (void)r.s16(at_index(plus(index, 4)));
      (void)r.s16(at_index(plus(index, 6)));
      (void)r.s32(at_index(plus(index, 4)));
      (void)r.s32(at_index(plus(index, 8)));
      (void)r.s32(at_index(plus(index, 12)));
      (void)r.bytes(at_index(plus(index, 8)), 8);
      const std::int16_t tv = r.s16(at_index(plus(index, 16)));
      return "Tag=" + int_hex(tag) + "  TvIndex=" + int_hex(tv);
    }
    case IMAGE_SYM_CLASS_STATIC: {
      // AuxSection: length, relocations, line numbers, checksum, section number, selection.
      const std::int32_t length = r.s32(at_index(index));
      const std::int16_t relocs = r.s16(at_index(plus(index, 4)));
      const std::int16_t lines = r.s16(at_index(plus(index, 6)));
      const std::int32_t checksum = r.s32(at_index(plus(index, 8)));
      const std::int16_t number = r.s16(at_index(plus(index, 12)));
      (void)r.s8(at_index(plus(index, 14)));
      return "Section=" + int_hex(number) + "  Len=" + int_hex(length) + "  NumOfRelocs=" + std::to_string(relocs) + "  NumOfLineNums=" + std::to_string(lines) +
             "  Checksum=" + int_hex(checksum);
    }
    default:
      return "DebugCOFFSymbolAux";  // Object.toString, its identity hash left off
  }
}

}  // namespace

CoffSymbol read_coff_symbol(const BinaryReader& r, std::int32_t index, std::int64_t strings) {
  CoffSymbol s;
  if (r.s32(at_index(index)) != 0) {
    s.name = java_trim(r.fixed_ascii_string(at_index(index), 8));
    index = plus(index, 8);
  } else {
    index = plus(index, 4);
    const std::int32_t long_name = r.s32(at_index(index));
    index = plus(index, 4);
    if (long_name > 0) s.name = r.ascii_string(static_cast<std::uint64_t>(strings + long_name));
  }
  s.value = r.s32(at_index(index));
  s.section_number = r.s16(at_index(plus(index, 4)));
  s.type = r.s16(at_index(plus(index, 6)));
  s.storage_class = r.s8(at_index(plus(index, 8)));
  s.aux_count = r.s8(at_index(plus(index, 9)));
  s.aux_at = plus(index, 10);
  for (int a = 0; a < s.aux_count; ++a) (void)read_aux(r, s.storage_class, plus(s.aux_at, a * kSizeofSymbol));
  return s;
}

std::optional<std::string> aux_text(const BinaryReader& r, const CoffSymbol& s, int i) {
  if (i < 0 || i >= s.aux_count) return std::nullopt;
  return read_aux(r, s.storage_class, plus(s.aux_at, i * kSizeofSymbol));
}

void PortableExecutable::parse_nt(BinaryReader& r) {
  const std::int64_t at = dos_.e_lfanew;
  if (at < 0 || at + 4 > static_cast<std::int64_t>(provider_.length())) return;
  if (r.s32(static_cast<std::uint64_t>(at)) != IMAGE_NT_SIGNATURE) return;
  NtHeader nt;
  nt.offset = at;
  FileHeader& f = nt.file;
  f.start = at + 4;
  r.set_index(static_cast<std::uint64_t>(f.start));
  f.machine = r.next_s16();
  f.number_of_sections = r.next_u16();
  f.time_date_stamp = r.next_s32();
  f.pointer_to_symbol_table = r.next_s32();
  f.number_of_symbols = r.next_s32();
  f.size_of_optional_header = r.next_s16();
  f.characteristics = r.next_s16();

  OptionalHeader& o = nt.optional;
  r.set_index(static_cast<std::uint64_t>(f.start + kSizeofFileHeader));
  o.magic = r.next_s16();
  o.major_linker_version = r.next_s8();
  o.minor_linker_version = r.next_s8();
  o.size_of_code = r.next_s32();
  o.size_of_initialized_data = r.next_s32();
  o.size_of_uninitialized_data = r.next_s32();
  o.address_of_entry_point = r.next_s32();
  o.base_of_code = r.next_s32();
  if (o.is_64bit()) {
    o.base_of_data = -1;
    o.image_base = r.next_u64();
  } else {
    o.base_of_data = r.next_s32();
    o.image_base = r.next_u32();
  }
  o.section_alignment = r.next_s32();
  o.file_alignment = r.next_s32();
  o.major_os = r.next_s16();
  o.minor_os = r.next_s16();
  o.major_image = r.next_s16();
  o.minor_image = r.next_s16();
  o.major_subsystem = r.next_s16();
  o.minor_subsystem = r.next_s16();
  o.win32_version = r.next_s32();
  o.size_of_image = r.next_s32();
  o.size_of_headers = r.next_s32();
  o.checksum = r.next_s32();
  o.subsystem = r.next_s16();
  o.dll_characteristics = r.next_s16();
  if (o.is_64bit()) {
    o.stack_reserve = r.next_u64();
    o.stack_commit = r.next_u64();
    o.heap_reserve = r.next_u64();
    o.heap_commit = r.next_u64();
  } else {
    o.stack_reserve = r.next_u32();
    o.stack_commit = r.next_u32();
    o.heap_reserve = r.next_u32();
    o.heap_commit = r.next_u32();
  }
  o.loader_flags = r.next_s32();
  o.number_of_rva_and_sizes = r.next_s32();
  if (o.number_of_rva_and_sizes != kDirectoryEntries && (o.number_of_rva_and_sizes > kDirectoryEntries || o.number_of_rva_and_sizes < 0)) {
    o.number_of_rva_and_sizes = kDirectoryEntries;
  }
  o.start_of_data_dirs = static_cast<std::int64_t>(r.index());
  for (int i = 0; i < o.number_of_rva_and_sizes; ++i) {
    // Each directory reads its own entry; one past the file is an IOException for that one only.
    DataDirectoryEntry d;
    const std::uint64_t at_ = static_cast<std::uint64_t>(o.start_of_data_dirs) + 8 * static_cast<std::uint64_t>(i);
    if (at_ + 8 <= provider_.length()) {
      d.virtual_address = r.s32(at_);
      d.size = r.s32(at_ + 4);
    } else {
      d.readable = false;
    }
    o.directories.push_back(d);
  }

  // processSymbols, before the sections (whose "/N" names need the string table).
  bool symbols_ok = true;
  std::int64_t strings = -1;
  const auto file_length = static_cast<std::int64_t>(provider_.length());
  nt.memory_layout = memory_layout_;
  const auto string_table = [&]() -> std::int64_t {
    if (memory_layout_) return -1;  // only a file's offsets find it
    if (f.pointer_to_symbol_table <= 0 || f.number_of_symbols < 0) return -1;
    const std::int64_t end = static_cast<std::int64_t>(f.pointer_to_symbol_table) + static_cast<std::int64_t>(static_cast<std::int32_t>(f.number_of_symbols * kSizeofSymbol));
    if (end > file_length) return -1;
    return end;
  };
  try {
    if (!memory_layout_ && !f.lord_pe() && f.pointer_to_symbol_table != 0 && f.number_of_symbols >= 0 && f.number_of_symbols <= kMaxSaneCount) {
      strings = string_table();
      std::int64_t table = f.pointer_to_symbol_table;
      for (int i = 0; i < f.number_of_symbols; ++i) {
        if (table < 0 || table >= file_length) break;
        CoffSymbol s = read_coff_symbol(r, static_cast<std::int32_t>(table), strings);
        const int aux = s.aux_count;
        table += kSizeofSymbol + kSizeofSymbol * static_cast<std::int64_t>(aux);
        if (aux > 0) i += aux;
        nt.symbols.push_back(std::move(s));
      }
    }
  } catch (const IoError& e) {
    symbols_ok = false;
    if (log_) log_(std::string("Failed to process symbols: ") + e.what());
  }

  // processSections.
  if (o.file_alignment != 0) {
    const std::int64_t names = symbols_ok ? string_table() : -1;
    std::int64_t p = f.pointer_to_sections();
    for (int i = 0; i < f.number_of_sections; ++i, p += kSizeofSectionHeader) {
      SectionHeader s;
      s.number = i;
      const auto at_ = static_cast<std::uint64_t>(p);
      s.name = java_trim(r.fixed_ascii_string(at_, 8));
      if (s.name.starts_with('/') && names != -1) {
        // Integer.parseInt, then readAsciiString: either failing leaves the name as it was.
        if (const auto n = parse_int(std::string_view(s.name).substr(1))) {
          try {
            s.name = r.ascii_string(static_cast<std::uint64_t>(names + *n));
          } catch (const IoError&) {
          }
        }
      }
      s.virtual_size = r.s32(at_ + 8);
      s.virtual_address = r.s32(at_ + 12);
      s.size_of_raw_data = r.s32(at_ + 16);
      s.pointer_to_raw_data = r.s32(at_ + 20);
      s.pointer_to_relocations = r.s32(at_ + 24);
      s.pointer_to_linenumbers = r.s32(at_ + 28);
      s.number_of_relocations = r.s16(at_ + 32);
      s.number_of_linenumbers = r.s16(at_ + 34);
      s.characteristics = r.s32(at_ + 36);
      nt.sections.push_back(std::move(s));
    }
  }
  nt_ = std::move(nt);
}

}  // namespace geryon::formats::pe
