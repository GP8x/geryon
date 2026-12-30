#include "pe/pe_debug.hh"

#include <algorithm>
#include <map>
#include <utility>

namespace geryon::loaders::pe {

/// BinaryReader.readNextUnicodeString(n): n UTF-16 units, trailing nulls dropped, as UTF-8.
std::string utf16_text(const BinaryReader& r, std::uint64_t at, std::optional<int> units, int* read) {
  std::u16string s;
  for (int i = 0; !units || i < *units; ++i) {
    const std::uint16_t c = r.u16(at + 2 * static_cast<std::uint64_t>(i));
    if (!units && c == 0) {
      if (read != nullptr) *read = i + 1;
      break;
    }
    s += static_cast<char16_t>(c);
  }
  if (units) {
    while (!s.empty() && s.back() == 0) s.pop_back();
    if (read != nullptr) *read = *units;
  }
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    std::uint32_t c = s[i];
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] < 0xe000) {
      c = 0x10000 + ((c - 0xd800) << 10) + (s[i + 1] - 0xdc00);
      ++i;
    } else if (c >= 0xd800 && c < 0xe000) {
      c = 0xfffd;
    }
    if (c < 0x80) {
      out += static_cast<char>(c);
    } else if (c < 0x800) {
      out += static_cast<char>(0xc0 | (c >> 6));
      out += static_cast<char>(0x80 | (c & 0x3f));
    } else if (c < 0x10000) {
      out += static_cast<char>(0xe0 | (c >> 12));
      out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (c & 0x3f));
    } else {
      out += static_cast<char>(0xf0 | (c >> 18));
      out += static_cast<char>(0x80 | ((c >> 12) & 0x3f));
      out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (c & 0x3f));
    }
  }
  return out;
}

/// BinaryReader.readAsciiString: the bytes to the terminator (EOF before one is an IoError).
std::string ascii_bytes(const BinaryReader& r, std::uint64_t at) {
  std::string s;
  for (;; ++at) {
    const std::uint8_t c = r.u8(at);
    if (c == 0) break;
    s += static_cast<char>(c);
  }
  return s;
}

namespace debug {

namespace {

/// A Java int offset as the reader takes it, and int arithmetic, which wraps.
std::uint64_t at32(std::int32_t index) { return static_cast<std::uint64_t>(static_cast<std::int64_t>(index)); }
std::int32_t add32(std::int32_t a, std::int64_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }

/// DebugMisc's constructor.
DebugMisc read_misc(const BinaryReader& r, const DebugDirectory& dd, std::int64_t file_length) {
  DebugMisc m;
  m.dir = dd;
  const std::uint64_t index = static_cast<std::uint32_t>(dd.pointer_to_raw_data);
  if (!(index > 0 && index < static_cast<std::uint64_t>(file_length))) return m;  // "Invalid file index"
  m.data_type = r.s32(index);
  m.length = r.s32(index + 4);
  m.unicode = r.s8(index + 8) == 1;
  (void)r.bytes(index + 9, 3);
  const std::uint64_t data = index + 12;
  // The NUL-terminated string's bytes, each one a char.
  const auto ascii = [&]() {
    m.actual = r.ascii_string(data);
    std::uint64_t end = data;
    while (r.u8(end) != 0) ++end;
    m.units = static_cast<std::int64_t>(end - data);
  };
  if (m.length > 0) {
    if (m.unicode) {
      // readNextUnicodeString(length): 2·length bytes (an int), its trailing NULs dropped.
      const auto n = static_cast<std::int32_t>(static_cast<std::uint32_t>(m.length) * 2U);
      if (n < 0) throw IoError("Invalid number of elements specified: " + std::to_string(n));
      (void)r.u8(data + static_cast<std::uint64_t>(n) - 1);
      std::int64_t units = m.length;
      while (units > 0 && r.u16(data + 2 * static_cast<std::uint64_t>(units - 1)) == 0) --units;
      m.units = units;
      m.actual = utf16_text(r, data, m.length);
    } else {
      ascii();
    }
  } else if (m.length == 0 && !m.unicode) {
    ascii();
    // "Zero length structure": its length from the string's, at most a directory's.
    m.length = std::min<std::int32_t>(28, static_cast<std::int32_t>((m.units + 16) / 4 * 4));
  }  // else "Bad structure length": no data
  return m;
}

/// DebugFixup's constructor: its 12-byte elements to the record's end, which only the last can
/// run past; none is kept, as processDebugFixup does nothing.
void read_fixup(const BinaryReader& r, const DebugDirectory& dd, std::int64_t file_length) {
  const std::int32_t ptr = dd.pointer_to_raw_data;
  if (!(ptr > 0 && ptr < file_length)) return;  // "Invalid pointer"
  const std::int64_t count = (static_cast<std::int64_t>(dd.size_of_data) + 11) / 12;
  if (dd.size_of_data <= 0 || count <= 0) return;
  const std::int32_t last = add32(ptr, (count - 1) * 12);
  (void)r.s32(at32(last));
  (void)r.s32(at32(add32(last, 4)));
  (void)r.s32(at32(add32(last, 8)));
}

/// DebugCOFFSymbolsHeader's constructor, and its DebugCOFFSymbolTable.
CoffDebug read_coff_debug(const BinaryReader& r, const DebugDirectory& dd, std::int64_t file_length) {
  CoffDebug c;
  std::int32_t ptr = dd.pointer_to_raw_data;
  if (!(ptr > 0 && ptr < file_length)) return c;  // "Invalid pointer"
  const std::int32_t symbols = r.s32(at32(ptr)), first = r.s32(at32(add32(ptr, 4))), lines = r.s32(at32(add32(ptr, 8)));
  for (int k = 3; k < 8; ++k) (void)r.s32(at32(add32(ptr, 4 * k)));
  ptr = add32(ptr, 32);
  // The line numbers follow the header (LvaToFirstLinenumber isn't used).
  if (lines > 0 && lines < pe::kMaxSaneCount) {
    for (std::int32_t i = 0; i < lines; ++i, ptr = add32(ptr, 6)) c.lines.push_back({r.s32(at32(ptr)), r.u16(at32(add32(ptr, 4)))});
  }
  c.has_table = true;
  const std::int32_t table = add32(first, dd.pointer_to_raw_data);
  const std::int64_t strings = add32(table, static_cast<std::int64_t>(symbols) * 18);
  // Every record, the auxiliary ones too, as a symbol.
  if (symbols < pe::kMaxSaneCount) {
    for (std::int32_t i = 0; i < symbols; ++i) c.symbols.push_back(pe::read_coff_symbol(r, add32(table, static_cast<std::int64_t>(i) * 18), strings));
  }
  return c;
}

/// DebugCodeViewSymbolTable's constructor: its directory's subsections, the ones processing
/// doesn't use read for what they throw; each subsection read once however often it's listed.
OmfTable read_omf(const BinaryReader& r, std::int32_t base) {
  const auto s16 = [&](std::int32_t at) { return r.s16(at32(at)); };
  const auto u16 = [&](std::int32_t at) { return r.u16(at32(at)); };
  const auto s32 = [&](std::int32_t at) { return r.s32(at32(at)); };
  const auto u8 = [&](std::int32_t at) { return r.u8(at32(at)); };
  const auto fixed = [&](std::int32_t at, int n) { return r.fixed_ascii_string(at32(at), static_cast<std::uint64_t>(n)); };
  const auto array = [&](std::int32_t at, std::int64_t n) {
    if (n < 0) throw IoError("Invalid number of elements specified: " + std::to_string(n));
    (void)r.bytes(at32(at), static_cast<std::uint64_t>(n));
  };
  OmfTable t;
  std::map<std::tuple<int, std::int32_t, std::int32_t>, std::shared_ptr<const void>> seen;
  const std::int32_t header = add32(base, s32(add32(base, 4)));
  (void)s16(header);
  (void)s16(add32(header, 2));
  const std::int32_t entries = s32(add32(header, 4));
  (void)s32(add32(header, 8));
  (void)s32(add32(header, 12));
  std::int32_t entry = add32(header, 16);
  for (std::int32_t i = 0; i < entries; ++i, entry = add32(entry, 12)) {
    const std::int16_t kind = s16(entry);
    (void)s16(add32(entry, 2));
    const std::int32_t at = add32(s32(add32(entry, 4)), base);
    const std::int32_t cb = s32(add32(entry, 8));
    const auto key = std::tuple<int, std::int32_t, std::int32_t>{kind, at, cb};
    if (const auto it = seen.find(key); it != seen.end()) {
      if (kind == 0x127) t.modules.push_back(std::static_pointer_cast<const OmfModule>(it->second));
      if (kind == 0x12a || kind == 0x129 || kind == 0x134) t.globals.push_back(std::static_pointer_cast<const std::vector<OmfSymbol>>(it->second));
      continue;
    }
    std::shared_ptr<const void> made = std::make_shared<int>(0);
    switch (kind) {
      case 0x120: {  // sstModule (OMFModule)
        const std::int16_t segs = s16(add32(at, 4));
        (void)s16(at), (void)s16(add32(at, 2)), (void)s16(add32(at, 6));
        if (segs < 0) throw DebugRuntimeError("NegativeArraySizeException");
        for (int k = 0; k < segs; ++k) {
          for (int f = 0; f < 4; ++f) (void)s16(add32(at, 8 + 12 * k + 2 * f));
        }
        (void)r.ascii_string(at32(add32(at, 8 + 12 * static_cast<std::int64_t>(segs) + 1)));
        break;
      }
      case 0x12d: {  // sstSegMap (OMFSegMap)
        const std::int16_t segs = s16(at);
        (void)s16(add32(at, 2));
        if (segs < 0) throw DebugRuntimeError("NegativeArraySizeException");
        for (int k = 0; k < segs; ++k) {
          const std::int32_t d = add32(at, 4 + 20 * static_cast<std::int64_t>(k));
          for (int f = 0; f < 6; ++f) (void)s16(add32(d, 2 * f));
          (void)s32(add32(d, 12)), (void)s32(add32(d, 16));
        }
        break;
      }
      case 0x133: {  // sstFileIndex (OMFFileIndex)
        const std::int16_t modules = s16(at), refs = s16(add32(at, 2));
        std::int32_t index = add32(at, 4);
        for (int k = 0; k < modules; ++k, index = add32(index, 2)) (void)s16(index);
        for (int k = 0; k < modules; ++k, index = add32(index, 2)) (void)s16(index);
        std::vector<std::int32_t> names(static_cast<std::uint16_t>(refs), 0);
        for (int k = 0; k < refs; ++k, index = add32(index, 4)) names[static_cast<std::size_t>(k)] = s32(index);
        for (const std::int32_t name : names) {
          const std::int32_t n = add32(index, name);
          (void)fixed(add32(n, 1), u8(n));
        }
        break;
      }
      case 0x125: {  // sstAlignSym (OMFAlignSym)
        array(add32(at, 2), s16(at));
        break;
      }
      case 0x128: {  // sstLibraries (OMFLibrary)
        std::int64_t left = cb;
        std::int32_t p = at;
        while (left > 0) {
          const int n = u8(p);
          (void)fixed(add32(p, 1), n);
          p = add32(p, 1 + n);
          left -= 1 + n;
        }
        break;
      }
      case 0x127: {  // sstSrcModule (OMFSrcModule)
        auto module = std::make_shared<OmfModule>();
        const int files = u16(at), segs = u16(add32(at, 2));
        std::vector<std::int32_t> file_at;
        for (int k = 0; k < files; ++k) file_at.push_back(s32(add32(at, 4 + 4 * k)));
        const std::int32_t pairs = add32(at, 4 + 4 * static_cast<std::int64_t>(files));
        for (int k = 0; k < segs; ++k) (void)s32(add32(pairs, 8 * k)), (void)s32(add32(pairs, 8 * k + 4));
        for (int k = 0; k < segs; ++k) module->segs.push_back(s16(add32(pairs, 8 * static_cast<std::int64_t>(segs) + 2 * k)));
        for (const std::int32_t f_off : file_at) {
          // OMFSrcModuleFile: its line blocks are where the module says, from the module.
          const std::int32_t f = add32(at, f_off);
          OmfFile file;
          const std::int16_t fsegs = s16(f);
          (void)s16(add32(f, 2));
          std::int32_t idx = add32(f, 4);
          const auto count = static_cast<std::uint16_t>(fsegs);
          std::vector<std::int32_t> lines_at(count, 0);
          for (int k = 0; k < fsegs; ++k, idx = add32(idx, 4)) lines_at[static_cast<std::size_t>(k)] = s32(idx);
          for (int k = 0; k < count; ++k, idx = add32(idx, 8)) {
            file.starts.push_back(s32(idx));
            file.ends.push_back(s32(add32(idx, 4)));
          }
          file.name = fixed(add32(idx, 1), u8(idx));
          for (const std::int32_t l_off : lines_at) {
            const std::int32_t l = add32(at, l_off);
            OmfLine line;
            line.seg = s16(l);
            const int pairs_n = u16(add32(l, 2));
            for (int k = 0; k < pairs_n; ++k) line.offsets.push_back(s32(add32(l, 4 + 4 * k)));
            for (int k = 0; k < pairs_n; ++k) line.lines.push_back(static_cast<std::uint16_t>(s16(add32(l, 4 + 4 * static_cast<std::int64_t>(pairs_n) + 2 * k))));
            file.lines.push_back(std::move(line));
          }
          module->files.push_back(std::move(file));
        }
        t.modules.push_back(module);
        made = module;
        break;
      }
      case 0x12a:
      case 0x129:
      case 0x134: {  // sstGlobalPub, sstGlobalSym, sstStaticSym (OMFGlobal)
        auto symbols = std::make_shared<std::vector<OmfSymbol>>();
        (void)s16(at), (void)s16(add32(at, 2));
        std::int64_t left = s32(add32(at, 4));
        (void)s32(add32(at, 8)), (void)s32(add32(at, 12));
        std::int32_t p = add32(at, 16);
        while (left > 0) {
          // DebugSymbolSelector.selectSymbol: its length and type, then what the type reads.
          const std::int32_t R = p;
          const std::int16_t length = s16(R), type = s16(add32(R, 2));
          p = add32(p, 4);
          left -= 4;
          if (length == 0 || type < 0) continue;
          std::optional<std::string> name;
          std::int16_t section = 0;
          std::int32_t offset = 0;
          std::int16_t record = length;
          const auto u_len = static_cast<std::uint16_t>(length);
          switch (static_cast<std::uint16_t>(type)) {
            case 0x0201: case 0x0202: case 0x0203:  // DataSym32
              offset = s32(add32(R, 4)), section = s16(add32(R, 8)), (void)s16(add32(R, 10)), (void)u8(add32(R, 12));
              name = r.ascii_string(at32(add32(R, 13)));
              break;
            case 0x1009:  // DataSym32_new
              (void)s32(add32(R, 4)), offset = s32(add32(R, 8)), section = s16(add32(R, 12));
              name = fixed(add32(R, 15), u8(add32(R, 14)));
              break;
            case 0x0400: case 0x0403: {  // S_PROCREF, S_LPROCREF
              const std::int32_t checksum = s32(add32(R, 4));
              offset = s32(add32(R, 8)), (void)s32(add32(R, 12));
              if (checksum == 0) {
                const int n = u8(add32(R, 16));
                auto raw = r.bytes(at32(add32(R, 17)), static_cast<std::uint64_t>(n));
                name = fixed(add32(R, 17), n);
                while (!raw.empty() && raw.back() == std::byte{0}) raw.pop_back();
                const int pad = static_cast<int>(static_cast<std::uint32_t>(-add32(R, 17 + n)) & 3U);
                record = static_cast<std::int16_t>(length + 1 + static_cast<int>(raw.size()) + pad);  // getLength
              }
              break;
            }
            case 0x0401:  // S_DATAREF
              (void)s32(add32(R, 4)), offset = s32(add32(R, 8)), section = s16(add32(R, 12));
              break;
            case 0x0402:  // S_ALIGN
              array(add32(R, 4), length);
              break;
            case 0x1003:  // S_UDT32, read as S_UDT32_NEW
              (void)s32(add32(R, 4));
              name = fixed(add32(R, 9), u8(add32(R, 8)));
              break;
            case 0x1007: {  // S_LDATA32_NEW
              (void)s32(add32(R, 4)), offset = s32(add32(R, 8)), section = s16(add32(R, 12));
              const int n = u8(add32(R, 14));
              name = fixed(add32(R, 15), n);
              array(add32(R, 15 + n), static_cast<std::int64_t>(u_len) - 13 - n);
              break;
            }
            case 0x100a: case 0x100b:  // S_LPROC32_NEW, S_GPROC32_NEW: the type index slot taken as the offset
              for (int k = 0; k < 6; ++k) (void)s32(add32(R, 4 + 4 * k));
              offset = s32(add32(R, 28)), (void)s32(add32(R, 32)), section = s16(add32(R, 36)), (void)s16(add32(R, 38));
              name = r.ascii_string(at32(add32(R, 40)));
              break;
            case 0x1006:  // S_BPREL32_NEW
              offset = s32(add32(R, 4)), (void)s16(add32(R, 8)), (void)s16(add32(R, 10));
              name = fixed(add32(R, 13), u8(add32(R, 12)));
              break;
            case 0x0006:  // S_END
              name = "END";
              break;
            case 0x0207: case 0x0001:  // S_BLOCK32, S_COMPILE
              break;
            case 0x0009: {  // S_OBJNAME
              (void)s32(add32(R, 4));
              const int n = u8(add32(R, 8));
              name = fixed(add32(R, 9), n);
              array(add32(R, 10 + n), 16 + n);
              break;
            }
            case 0x1002:  // S_CONSTANT32
              (void)s32(add32(R, 4)), (void)s16(add32(R, 8));
              name = fixed(add32(R, 11), u8(add32(R, 10)));
              break;
            case 0x1008:  // S_GDATA32_NEW
              (void)s32(add32(R, 4)), offset = s32(add32(R, 8)), section = s16(add32(R, 12));
              name = fixed(add32(R, 15), u8(add32(R, 14)));
              break;
            case 0x0209:  // S_LABEL32
              offset = s32(add32(R, 4)), section = s16(add32(R, 8)), (void)u8(add32(R, 10));
              name = fixed(add32(R, 12), u8(add32(R, 11)));
              break;
            default:  // UnknownSymbol
              array(add32(R, 4), u_len);
          }
          const auto rec = static_cast<std::uint16_t>(record);
          left -= rec;
          p = add32(p, static_cast<std::int64_t>(rec) - 2);
          if (name) symbols->push_back({std::move(*name), section, offset});
        }
        t.globals.push_back(symbols);
        made = symbols;
        break;
      }
      default:  // sstGlobalTypes and the rest: not read
        continue;
    }
    seen.emplace(key, made);
  }
  return t;
}

}  // namespace

DebugParse parse_directories(const BinaryReader& r, std::int64_t file_length, std::int64_t ptr, std::int32_t size) {
  const std::int64_t length = file_length;
  const auto valid = [&](std::int64_t p) { return p > 0 && p < length; };  // checkPointer
  DebugParse out;
  for (std::int32_t i = 0; i < size / 28; ++i) {
    const auto at_ = static_cast<std::uint64_t>(ptr);  // a negative one: "Invalid index"
    DebugDirectory dd{r.s32(at_ + 12), r.s32(at_ + 16), r.s32(at_ + 20), r.s32(at_ + 24)};
    if (dd.type < 0 || dd.type > 20 || dd.size_of_data < 0) {
      dd.size_of_data = 0;  // "Invalid DebugDirectory"
    } else if (dd.size_of_data > 0) {
      if (!valid(static_cast<std::int32_t>(static_cast<std::uint32_t>(dd.pointer_to_raw_data) + static_cast<std::uint32_t>(dd.size_of_data) - 1U))) {
        dd.size_of_data = 0;
      } else {
        (void)r.u8(static_cast<std::uint32_t>(dd.pointer_to_raw_data));  // readByteArray of the blob
      }
    }
    if (dd.size_of_data == 0) break;
    ptr += 28;
    if (dd.type == 4) out.misc = read_misc(r, dd, length);
    if (dd.type == 6) read_fixup(r, dd, length);
    if (dd.type == 1) out.coff = read_coff_debug(r, dd, length);
    if (dd.type == 2) out.pdb.reset(), out.omf.reset();  // DebugCodeView: the last one's is what's kept
    if (dd.type == 2 && valid(dd.pointer_to_raw_data)) {
      const auto p = static_cast<std::uint32_t>(dd.pointer_to_raw_data);
      const std::uint32_t magic = (std::uint32_t{r.u8(p)} << 24) | (std::uint32_t{r.u8(p + 1)} << 16) | (std::uint32_t{r.u8(p + 2)} << 8) | r.u8(p + 3);
      if (magic == 0x52534453 || magic == 0x4e423130) {  // "RSDS", "NB10"
        PdbInfo info;
        info.dot_net = magic == 0x52534453;
        for (int b = 0; b < 4; ++b) info.magic += static_cast<char>(r.u8(p + static_cast<std::uint32_t>(b)));
        std::uint32_t next = p + 4;
        if (info.dot_net) {
          for (int b = 0; b < 16; ++b) info.guid[b] = r.u8(next + static_cast<std::uint32_t>(b));
          next += 16;
        } else {
          info.offset = r.s32(next);
          info.signature = r.s32(next + 4);
          next += 8;
        }
        info.age = r.s32(next);
        info.path = ascii_bytes(r, next + 4);
        out.pdb = std::move(info);
      }
      // DebugCodeViewSymbolTable.isMatch: "NB09", "NB11" or "N11@" (N13's last byte, read signed,
      // never matches).
      if (magic == 0x4e423039 || magic == 0x4e423131 || magic == 0x4e313140) out.omf = read_omf(r, dd.pointer_to_raw_data);
    }
    out.directories.push_back(dd);
  }
  return out;
}

}  // namespace debug
}  // namespace geryon::loaders::pe
