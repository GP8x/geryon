#include "geryon/formats/coff/coff_header.hh"

#include <algorithm>
#include <cstdio>
#include <iterator>

namespace geryon::formats::coff {

namespace {

constexpr int kSymbolSize = 18;  // CoffConstants.SYMBOL_SIZEOF

std::string hex(std::uint32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof buf, "%x", v);
  return buf;
}

/// String.trim.
std::string java_trim(const std::string& s) {
  std::size_t a = 0, b = s.size();
  while (a < b && static_cast<unsigned char>(s[a]) <= 0x20) ++a;
  while (b > a && static_cast<unsigned char>(s[b - 1]) <= 0x20) --b;
  return s.substr(a, b - a);
}

/// A Java int file pointer, as setPointerIndex takes it once widened to a long.
std::uint64_t pointer(std::int32_t p) { return static_cast<std::uint64_t>(static_cast<std::int64_t>(p)); }

std::int32_t wrap_add(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }
std::int32_t wrap_mul(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b)); }

/// The magics CoffMachineType declares.
constexpr std::uint16_t kMachines[] = {0x00c1, 0x00c2, 0x0184, 0x0284, 0x01d3, 0x8664, 0x017a, 0x017b, 0x01c0, 0xaa64, 0x01c4, 0x0ebc,
                                       0x014c, 0x0154, 0x0175, 0x0160, 0x0161, 0x0200, 0x9041, 0x0266, 0x0366, 0x0466, 0x0268, 0x0150,
                                       0x1236, 0x01f0, 0x01f1, 0x0162, 0x0166, 0x0168, 0x5032, 0x5064, 0x5128, 0x01a2, 0x01a3, 0x01a6,
                                       0x01a8, 0x0093, 0x0097, 0x0098, 0x0099, 0x009c, 0x009d, 0x00a0, 0x00a1, 0x01c2, 0x0169};

}  // namespace

bool machine_defined(std::int16_t magic) {
  if (magic == 0) return false;  // IMAGE_FILE_MACHINE_UNKNOWN is there for completeness only
  return std::ranges::find(kMachines, static_cast<std::uint16_t>(magic)) != std::end(kMachines);
}

// --- sections and symbols ----------------------------------------------------------------------

int SectionHeader::type_length() const {
  switch (layout) {
    case Layout::Ti2: return 48;
    case Layout::I960: return 44;
    case Layout::Base:
    case Layout::Ti1: break;
  }
  return 40;
}

std::string SectionHeader::shown() const {
  return name + " PhysAddr:0x" + hex(static_cast<std::uint32_t>(paddr)) + " Size:0x" + hex(static_cast<std::uint32_t>(size)) + " Flags:0x" +
         hex(static_cast<std::uint32_t>(flags)) + " ";
}

int Symbol::derived_type(int which) const {
  int derived = (type & 0xffff) >> 4;
  if (which > 1) derived >>= which * 2;
  return derived & 0x3;
}

// --- the file header ----------------------------------------------------------------------------

FileHeader::FileHeader(const ByteProvider& provider) : reader_(provider, true) {
  // isValid: 22 bytes at least, and a magic CoffMachineType names (never 0, so the all-zero
  // sanity check never matters).
  const auto valid = [&]() { return reader_.length() >= 22 && machine_defined(reader_.s16(0)); };
  if (!valid()) {
    reader_.set_little_endian(false);
    if (!valid()) throw CoffError("Not a valid COFF file");
  }
  magic = reader_.next_s16();
  nscns = reader_.next_s16();
  timdat = reader_.next_s32();
  symptr = reader_.next_s32();
  nsyms = reader_.next_s32();
  opthdr = reader_.next_s16();
  flags = reader_.next_s16();
  if (ti()) target_id = reader_.next_s16();
}

std::string FileHeader::read_name(BinaryReader& r, bool trim) const {
  if (r.s32(r.index()) == 0) {
    (void)r.next_s32();
    const std::int32_t index = r.next_s32();
    const std::int32_t table = wrap_add(symptr, wrap_mul(nsyms, kSymbolSize));
    return reader_.ascii_string(pointer(wrap_add(table, index)));
  }
  std::string name = r.fixed_ascii_string(r.index(), 8);
  r.skip(8);
  return trim ? java_trim(name) : name;
}

SectionHeader FileHeader::read_section(BinaryReader& r) const {
  SectionHeader s;
  switch (magic) {
    case kTiCoff1: s.layout = SectionHeader::Layout::Ti1; break;
    case kTiCoff2: s.layout = SectionHeader::Layout::Ti2; break;
    case kI960Ro:
    case kI960Rw: s.layout = SectionHeader::Layout::I960; break;
    default: break;
  }
  s.name = read_name(r, true);
  s.paddr = r.next_s32();
  s.vaddr = r.next_s32();
  s.size = r.next_s32();
  s.scnptr = r.next_s32();
  s.relptr = r.next_s32();
  s.lnnoptr = r.next_s32();
  switch (s.layout) {
    case SectionHeader::Layout::Base:
      s.nreloc = r.next_u16();
      s.nlnno = r.next_u16();
      s.flags = r.next_s32();
      break;
    case SectionHeader::Layout::Ti1:
      s.nreloc = r.next_u16();
      s.nlnno = r.next_u16();
      s.flags = r.next_u16();
      s.reserved = r.next_u8();
      s.page = r.next_u8();
      break;
    case SectionHeader::Layout::Ti2:
      s.nreloc = r.next_s32();
      s.nlnno = r.next_s32();
      s.flags = r.next_s32();
      s.reserved = r.next_s16();
      s.page = r.next_s16();
      break;
    case SectionHeader::Layout::I960:
      s.nreloc = r.next_u16();
      s.nlnno = r.next_u16();
      s.flags = r.next_s32();
      (void)r.next_u32();  // s_align, unused
      break;
  }
  return s;
}

Symbol FileHeader::read_symbol(BinaryReader& r) const {
  Symbol s;
  s.name = read_name(r, false);
  s.value = r.next_s32();
  s.scnum = r.next_s16();
  s.type = r.next_s16();
  s.sclass = r.next_s8();
  s.numaux = r.next_s8();
  // CoffSymbolAuxFactory: every kind reads one 18-byte entry; a C_STAT section symbol's is a
  // CoffSymbolAuxSection.
  for (int i = 0; i < s.numaux; ++i) {
    (void)r.next_bytes(kSymbolSize);
    ++s.aux_count;
    if (s.derived_type(1) == DT_NON && s.basic_type() == T_NULL && s.sclass == C_STAT) s.section_aux = true;
  }
  return s;
}

void FileHeader::parse_section_headers() {
  BinaryReader r = reader_.clone(pointer(size() + opthdr));
  for (int i = 0; i < nscns; ++i) sections.push_back(read_section(r));
}

void FileHeader::parse() {
  if (opthdr != 0) {
    // AoutHeaderFactory: AoutHeaderMIPS for R3000 reads its 28 bytes more.
    BinaryReader r = reader_.clone(static_cast<std::uint64_t>(size()));
    AoutHeader a;
    a.magic = r.next_s16();
    a.vstamp = r.next_s16();
    a.tsize = r.next_s32();
    a.dsize = r.next_s32();
    a.bsize = r.next_s32();
    a.entry = r.next_s32();
    a.text_start = r.next_s32();
    a.data_start = r.next_s32();
    if (magic == kR3000) (void)r.next_bytes(28);
    aout = a;
  }
  BinaryReader r = reader_.clone(pointer(size() + opthdr));
  for (int i = 0; i < nscns; ++i) {
    SectionHeader s = read_section(r);
    // CoffSectionHeader.parse: the relocations, then the line numbers (read, and unused).
    BinaryReader at = reader_.clone(pointer(s.relptr));
    for (std::int32_t n = 0; n < s.nreloc; ++n) {
      Relocation rel;
      rel.vaddr = at.next_s32();
      rel.symndx = at.next_s32();
      if (magic == kTiCoff2) rel.exa = at.next_s16();
      rel.type = at.next_s16();
      s.relocations.push_back(rel);
    }
    if (s.nlnno > 0) {
      const std::uint64_t start = pointer(s.lnnoptr), length = reader_.length();
      if (start > length || static_cast<std::uint64_t>(s.nlnno) * 6 > length - start) throw IoError("Attempted to read line numbers past the end at 0x" + hex(static_cast<std::uint32_t>(s.lnnoptr)));
    }
    sections.push_back(std::move(s));
  }
  BinaryReader sr = reader_.clone(pointer(symptr));
  std::int64_t index = 0;
  for (std::int32_t i = 0; i < nsyms; ++i) {
    Symbol s = read_symbol(sr);
    s.index = index;
    starts_.emplace(index, symbols.size());
    index += 1 + s.aux_count;
    i += s.numaux;
    symbols.push_back(std::move(s));
  }
}

std::optional<std::size_t> FileHeader::symbol_at(std::int64_t index) const {
  const auto it = starts_.find(index);
  if (it == starts_.end()) return std::nullopt;
  return it->second;
}

}  // namespace geryon::formats::coff
