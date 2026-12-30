#include "geryon/formats/pe/pe_directories.hh"

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <tuple>
#include <utility>

namespace geryon::formats::pe {

namespace {

constexpr std::array<std::string_view, kDirectorySteps> kNames = {
    "IMAGE_DIRECTORY_ENTRY_EXPORT",       "IMAGE_DIRECTORY_ENTRY_IMPORT",      "IMAGE_DIRECTORY_ENTRY_RESOURCE",
    "IMAGE_DIRECTORY_ENTRY_EXCEPTION",    "IMAGE_DIRECTORY_ENTRY_SECURITY",    "IMAGE_DIRECTORY_ENTRY_BASERELOC",
    "IMAGE_DIRECTORY_ENTRY_DEBUG",        "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE", "IMAGE_DIRECTORY_ENTRY_GLOBALPTR",
    "IMAGE_DIRECTORY_ENTRY_TLS",          "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG", "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT",
    "IMAGE_DIRECTORY_ENTRY_IAT",          "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT", "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"};

/// What Java throws that isn't an IOException (NegativeArraySizeException): the step's catch of
/// RuntimeException drops the directory, as an IOException's does.
struct RuntimeFailure {};

/// A Java long index as the reader takes it: a negative one is past any file.
std::uint64_t at(std::int64_t index) { return static_cast<std::uint64_t>(index); }
/// int arithmetic, which wraps.
std::int32_t add32(std::int32_t a, std::int64_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }
std::int32_t mul32(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b)); }

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// readAsciiString's bytes, undecoded: their count is the Java string's length (US-ASCII gives a
/// char a byte). EOF before the terminator is an IoError, as BinaryReader's is.
std::string raw_ascii(const BinaryReader& r, std::int64_t index) {
  const std::string decoded = r.ascii_string(at(index));  // throws as Java's does
  std::string out;
  for (std::uint64_t p = at(index);; ++p) {
    const std::uint8_t c = r.u8(p);
    if (c == 0) break;
    out += static_cast<char>(c);
  }
  (void)decoded;
  return out;
}

/// String.length of what US-ASCII decoding gave: a char per byte read (U+FFFD for one past 0x7f).
std::int64_t java_length(const std::string& utf8) {
  return std::ranges::count_if(utf8, [](char c) { return (static_cast<unsigned char>(c) & 0xc0) != 0x80; });
}

/// String.trim.
std::string java_trim(const std::string& s) {
  std::size_t a = 0, b = s.size();
  while (a < b && static_cast<unsigned char>(s[a]) <= 0x20) ++a;
  while (b > a && static_cast<unsigned char>(s[b - 1]) <= 0x20) --b;
  return s.substr(a, b - a);
}

/// The PortableExecutable's shared BinaryReader: readNext* reads at its index and moves past
/// what it read only when the read succeeds.
struct Shared {
  const BinaryReader& r;
  std::int64_t index = 0;
  std::int32_t next_s32() {
    const std::int32_t v = r.s32(at(index));
    index += 4;
    return v;
  }
  std::int16_t next_s16() {
    const std::int16_t v = r.s16(at(index));
    index += 2;
    return v;
  }
  std::int8_t next_s8() {
    const std::int8_t v = r.s8(at(index));
    index += 1;
    return v;
  }
  std::uint64_t next_pointer(bool wide) {
    const std::uint64_t v = wide ? r.u64(at(index)) : r.u32(at(index));
    index += wide ? 8 : 4;
    return v;
  }
  void next_bytes(std::int64_t n) {
    if (n < 0) throw IoError("Invalid number of elements specified: " + std::to_string(n));
    (void)r.bytes(at(index), static_cast<std::uint64_t>(n));
    index += n;
  }
};

/// ImageDynamicRelocationTable's constructor (and the classes it reads) from a clone of the
/// reader at `file_offset`, the table at `rva`: the items its markup makes, in order. Each loop
/// follows the reader as Java's does (a header that reads past its declared size moves the next
/// one); an IoError for what runs out loses it all, as it loses the load config.
class DvrtParser {
 public:
  DvrtParser(const BinaryReader& r, std::int64_t file_offset, std::int64_t rva, bool wide) : r_(r), pos_(file_offset), origin_(file_offset), rva_(rva), wide_(wide) {}

  std::vector<DvrtItem> table() {
    emit(DvrtKind::Table, pos_);
    const std::int32_t version = next_s32();
    const std::int32_t size = next_s32();
    if (version != 1) return std::move(items_);  // "TODO: support version 2"
    const std::int64_t start = pos_;
    while (pos_ < start + size) relocation();
    return std::move(items_);
  }

 private:
  void emit(DvrtKind kind, std::int64_t where, std::int32_t n = 0) { items_.push_back({rva_ + (where - origin_), n, kind}); }

  std::int32_t next_s32() {
    const std::int32_t v = r_.s32(at(pos_));
    pos_ += 4;
    return v;
  }
  std::int64_t next_s64() {
    const std::int64_t v = r_.s64(at(pos_));
    pos_ += 8;
    return v;
  }
  std::uint16_t next_u16() {
    const std::uint16_t v = r_.u16(at(pos_));
    pos_ += 2;
    return v;
  }
  /// readNextByteArray: the whole run there or its IOException.
  void next_bytes(std::int32_t n) {
    if (n < 0) throw IoError("Invalid number of elements specified: " + std::to_string(n));
    (void)r_.provider().read(at(pos_), static_cast<std::uint64_t>(n));
    pos_ += n;
  }
  /// Before `count` records of `width` bytes from here: where one can't all be read, straight to
  /// it (what its read throws discards everything before it). How many were skipped.
  std::int64_t skip_doomed(std::int64_t count, int width) {
    const auto length = static_cast<std::int64_t>(r_.length());
    if (count <= 0 || pos_ < 0 || pos_ > length) return 0;
    const std::int64_t fit = (length - pos_) / width;
    if (count <= fit) return 0;
    pos_ += fit * width;
    return fit;
  }
  [[nodiscard]] std::int64_t records_to(std::int64_t end, int width) const { return pos_ >= end ? 0 : (end - pos_ + width - 1) / width; }

  /// ImageDynamicRelocation: its symbol (a DvrtType by value, UNKNOWN for another), its headers,
  /// then the plate its markup puts after them.
  void relocation() {
    const std::int64_t where = pos_;
    const std::int64_t symbol = wide_ ? next_s64() : next_s32();
    int type = kUnknownDvrt;
    for (std::size_t i = 0; i < kDvrtTypes.size(); ++i) {
      if (kDvrtTypes[i].second == symbol) {
        type = static_cast<int>(i);
        break;
      }
    }
    emit(type == kUnknownDvrt ? DvrtKind::UnknownRelocation : DvrtKind::Relocation, where);
    const std::int32_t size = next_s32();
    const std::int64_t start = pos_;
    while (pos_ < start + size) {
      switch (kDvrtTypes[static_cast<std::size_t>(type)].second) {
        case 3: block(DvrtKind::ImportBlock, DvrtKind::ImportEntry, 4); break;
        case 4: block(DvrtKind::IndirBlock, DvrtKind::IndirEntry, 2); break;
        case 5: block(DvrtKind::SwitchBlock, DvrtKind::SwitchEntry, 2); break;
        case 6: arm64x(); break;
        case 7: function_override(size); break;
        default:  // ImageUnsupportedRelocationHeader: the relocation's bytes
          emit(DvrtKind::Bytes, pos_, size);
          next_bytes(size);
          break;
      }
    }
    emit(DvrtKind::Plate, where, type);
  }

  /// ImageImportControlTransfer, ImageIndirControlTransfer, ImageSwitchtableBranch: VirtualAddress,
  /// SizeOfBlock, and entries of one width to the block's end (its header counted).
  void block(DvrtKind header, DvrtKind entry, int width) {
    const std::int64_t origin = pos_;
    emit(header, origin);
    (void)next_s32();
    const std::int32_t size = next_s32();
    (void)skip_doomed(records_to(origin + size, width), width);
    while (pos_ < origin + size) {
      emit(entry, pos_);
      if (width == 4) {
        (void)next_s32();
      } else {
        (void)next_u16();
      }
    }
  }

  /// ImageArm64X: its entries, each a bit-field and the value its type and meta size.
  void arm64x() {
    const std::int64_t origin = pos_;
    emit(DvrtKind::Arm64xBlock, origin);
    (void)next_s32();
    const std::int32_t size = next_s32();
    while (pos_ < origin + size) {
      const std::int64_t where = pos_;
      emit(DvrtKind::Arm64xEntry, where);
      const std::uint16_t bits = next_u16();
      if (bits == 0) continue;
      const int type = (bits >> 12) & 3, meta = (bits >> 14) & 3;
      const int n = type == 0 ? 0 : type == 1 ? 1 << meta : 2;  // zero fill, assign value, add delta
      next_bytes(n);
      if (n == 1 || n == 2 || n == 4 || n == 8) emit(DvrtKind::Value, where + 2, n);
    }
  }

  /// ImageFunctionOverrideHeader: its overrides to FuncOverrideSize, then BDD infos for what the
  /// relocation's declared size leaves, from wherever the overrides ended.
  void function_override(std::int32_t relocation_size) {
    emit(DvrtKind::OverrideHeader, pos_);
    const std::int32_t overrides = next_s32();
    std::int64_t start = pos_;
    while (pos_ < start + overrides) override_entry();
    const std::int32_t bdd = add32(add32(relocation_size, -4), -static_cast<std::int64_t>(overrides));
    start = pos_;
    while (pos_ < start + bdd) bdd_info();
  }

  /// ImageFunctionOverrideDynamicRelocation: its RVAs, then base relocations to BaseRelocSize,
  /// each marked up where the one before it declared it ends.
  void override_entry() {
    const std::int64_t where = pos_;
    emit(DvrtKind::OverrideEntry, where);
    (void)next_s32();
    (void)next_s32();
    const std::int32_t rva_size = next_s32();
    const std::int32_t reloc_size = next_s32();
    const std::int32_t rvas = rva_size / 4;
    if (rvas < 0) throw IoError("Invalid number of elements specified: " + std::to_string(rvas));
    std::int64_t a = where + 16;
    for (std::int64_t i = skip_doomed(rvas, 4); i < rvas; ++i) {
      emit(DvrtKind::Dword, a + 4 * i);
      (void)next_s32();
    }
    a += 4 * static_cast<std::int64_t>(rvas);
    const std::int64_t start = pos_;
    while (pos_ < start + reloc_size) {
      // BaseRelocation(reader): no checks, (SizeOfBlock - 8) / 2 type offsets.
      emit(DvrtKind::BaseRelocation, a);
      (void)next_s32();
      const std::int32_t block = next_s32();
      const std::int32_t words = add32(block, -8) / 2;
      for (std::int64_t k = skip_doomed(words, 2); k < words; ++k) {
        emit(DvrtKind::Word, a + 8 + 2 * k);
        (void)next_u16();
      }
      a += block;
    }
  }

  /// ImageBddInfo: Version, BDDSize, and its nodes.
  void bdd_info() {
    emit(DvrtKind::BddInfo, pos_);
    (void)next_s32();
    const std::int32_t size = next_s32();
    const std::int64_t start = pos_;
    (void)skip_doomed(records_to(start + size, 8), 8);
    while (pos_ < start + size) {
      emit(DvrtKind::BddNode, pos_);
      (void)next_u16();
      (void)next_u16();
      (void)next_s32();
    }
  }

  static constexpr int kUnknownDvrt = 8;
  const BinaryReader& r_;
  std::int64_t pos_, origin_, rva_;
  bool wide_;
  std::vector<DvrtItem> items_;
};

std::vector<DvrtItem> read_dvrt(const BinaryReader& r, std::int64_t file_offset, std::int64_t rva, bool wide) {
  return DvrtParser(r, file_offset, rva, wide).table();
}

class Reader {
 public:
  Reader(const PortableExecutable& pe, DataDirectories& out)
      : nt_(*pe.nt()), r_(pe.provider(), true), shared_{r_, 0}, out_(out), length_(static_cast<std::int64_t>(pe.provider().length())) {}

  /// OptionalHeader.processDataDirectories.
  void run() {
    const OptionalHeader& o = nt_.optional;
    shared_.index = o.start_of_data_dirs;
    const int steps = std::min(o.number_of_rva_and_sizes, kDirectorySteps);
    out_.directories.assign(static_cast<std::size_t>(std::max(0, o.number_of_rva_and_sizes)), std::nullopt);
    for (int step = 0; step < steps; ++step) {
      try {
        std::optional<LoadConfig> config;
        // processLoadConfig is an argument of the exception directory's constructor: what it
        // throws ends the step before the shared reader reads the entry.
        if (static_cast<Dir>(step) == Dir::Exception) config = process_load_config();
        out_.directories[static_cast<std::size_t>(step)] = make(static_cast<Dir>(step), config);
      } catch (const IoError&) {
        // The IOException, logged to a MessageLog nothing keeps: the directory stays null.
        if (static_cast<Dir>(step) == Dir::Export) out_.exports.reset();
      } catch (const RuntimeFailure&) {
        if (static_cast<Dir>(step) == Dir::Export) out_.exports.reset();
      }
    }
  }

 private:
  /// The directory's constructor: processDataDirectory and its parse.
  DataDirectory make(Dir kind, const std::optional<LoadConfig>& config) {
    DataDirectory d;
    d.kind = kind;
    d.virtual_address = shared_.next_s32();
    d.size = shared_.next_s32();
    if (kind == Dir::ComDescriptor) {
      // parse reads the COR20 header but parses it only with the CLI headers, which this
      // PortableExecutable leaves alone: it never comes back true, and nothing's after it.
      return d;
    }
    if (d.virtual_address == 0 || !java_check_rva(nt_, d.virtual_address)) return finish(kind, d);
    // ImportDataDirectory.validateSize: the Windows loader doesn't check its size.
    if (d.size < 0 && kind != Dir::Import) return finish(kind, d);
    d.parsed = parse(kind, d, config);
    return finish(kind, d);
  }

  /// What the constructors do after processDataDirectory.
  DataDirectory finish(Dir kind, const DataDirectory& d) {
    if (kind == Dir::Export && !out_.exports) out_.exports = ExportDirectory{};
    return d;
  }

  bool parse(Dir kind, const DataDirectory& d, const std::optional<LoadConfig>& config) {
    switch (kind) {
      case Dir::Export: return parse_exports(d);
      case Dir::Import: return parse_imports(d);
      case Dir::Resource: return parse_resources(d);
      case Dir::Exception: return parse_exceptions(d, config);
      case Dir::Security: return parse_security(d);
      case Dir::BaseReloc: return parse_relocations(d);
      case Dir::Debug: return parse_debug(d);
      case Dir::Architecture: return parse_architecture(d);
      case Dir::GlobalPtr: return pointer(d) >= 0;
      case Dir::Tls: return parse_tls(d);
      case Dir::LoadConfig: {
        auto c = parse_load_config(shared_, d.virtual_address);
        if (c) out_.load_config = c;
        return c.has_value();
      }
      case Dir::BoundImport: return parse_bound_imports(d);
      case Dir::Iat: return parse_iat(d);
      case Dir::DelayImport: return parse_delay_imports(d);
      case Dir::ComDescriptor: return false;
    }
    return false;
  }

  /// DataDirectory.getPointer.
  [[nodiscard]] std::int32_t pointer(const DataDirectory& d) const {
    if (d.virtual_address == 0) return -1;
    return rva_to_pointer32(nt_, d.virtual_address);
  }
  [[nodiscard]] std::int32_t rva(std::int32_t v) const { return rva_to_pointer32(nt_, v); }
  [[nodiscard]] bool wide() const { return nt_.optional.is_64bit(); }

  // --- export ------------------------------------------------------------------------------------

  /// ExportDataDirectory.parse (its reader put back in a finally: no shared reader moves).
  bool parse_exports(const DataDirectory& d) {
    const std::int32_t ptr = pointer(d);
    if (ptr < 0) return false;
    ExportDirectory e;
    const std::int64_t p = ptr;
    (void)r_.s32(at(p));       // Characteristics
    (void)r_.s32(at(p + 4));   // TimeDateStamp
    (void)r_.s16(at(p + 8));   // MajorVersion
    (void)r_.s16(at(p + 10));  // MinorVersion
    e.name = r_.s32(at(p + 12));
    const std::int32_t name_ptr = rva(e.name);
    e.base = r_.s32(at(p + 16));
    e.number_of_functions = r_.s32(at(p + 20));
    e.number_of_names = r_.s32(at(p + 24));
    e.address_of_functions = r_.s32(at(p + 28));
    e.address_of_names = r_.s32(at(p + 32));
    e.address_of_name_ordinals = r_.s32(at(p + 36));
    out_.exports = e;  // the fields stay whatever comes of the rest
    const std::int32_t start = d.virtual_address, end = add32(start, d.size);
    if (name_ptr > 0) (void)r_.ascii_string(at(name_ptr));
    std::int32_t functions = rva(e.address_of_functions);
    if ((e.number_of_functions > 0 && functions < 0) || e.number_of_functions > kMaxSaneCount) e.number_of_functions = 0;
    const std::int32_t names = rva(e.address_of_names);
    if (e.number_of_names > 0 && names < 0) e.number_of_names = 0;
    const std::int32_t ordinals = rva(e.address_of_name_ordinals);
    if ((e.number_of_names > 0 && ordinals < 0) || e.number_of_names > kMaxSaneCount) e.number_of_names = 0;
    out_.exports = e;
    // Each function looks through the name ordinals in order for its own, the first one it finds
    // naming it: read once, the first unreadable one being where every later look fails.
    std::map<std::int32_t, std::int32_t> first_name;  // ordinal -> j
    std::int32_t unreadable = e.number_of_names;
    for (std::int32_t j = 0; j < e.number_of_names; ++j) {
      std::int32_t v = 0;
      try {
        v = r_.u16(at(add32(ordinals, std::int64_t{j} * 2)));
      } catch (const IoError&) {
        unreadable = j;
        break;
      }
      first_name.emplace(v, j);
    }
    std::vector<ExportInfo> found;
    for (std::int32_t i = 0; i < e.number_of_functions; ++i) {
      const std::int32_t entry = r_.s32(at(functions));
      functions = add32(functions, 4);
      if (entry == 0) continue;  // a gap in the ordinals
      ExportInfo x;
      x.address = static_cast<std::uint64_t>(static_cast<std::uint32_t>(entry)) + nt_.optional.image_base;
      if (!wide()) x.address &= 0xffffffffULL;
      const auto named = first_name.find(i);
      if (named != first_name.end()) {
        const std::int32_t name_rva = r_.s32(at(add32(names, std::int64_t{named->second} * 4)));
        const std::int32_t at_name = rva(name_rva);
        if (at_name < 0) return false;  // "Invalid RVA"
        x.name = r_.ascii_string(at(at_name));
      } else if (unreadable < e.number_of_names) {
        (void)r_.u16(at(add32(ordinals, std::int64_t{unreadable} * 2)));  // throws, as the look does
      }
      x.ordinal = add32(i, e.base);
      x.comment = "0x" + hex(static_cast<std::uint32_t>(entry)) + "  " + std::to_string(x.ordinal) + "  " + x.name;
      if (entry >= start && entry < end) {
        const std::int32_t at_forwarder = rva(entry);
        if (at_forwarder < 0) return false;
        x.comment += "  (forwarder -> " + r_.ascii_string(at(at_forwarder)) + ")";
        x.forwarded = true;
      }
      found.push_back(std::move(x));
    }
    e.exports = std::move(found);
    out_.exports = std::move(e);
    return true;
  }

  // --- import ------------------------------------------------------------------------------------

  /// ImportDescriptor(reader, index): five ints from an int index.
  ImportDescriptor descriptor_at(std::int32_t index) const {
    ImportDescriptor id;
    id.original_first_thunk = r_.s32(at(index));
    id.time_date_stamp = r_.s32(at(add32(index, 4)));
    id.forwarder_chain = r_.s32(at(add32(index, 8)));
    id.name = r_.s32(at(add32(index, 12)));
    id.first_thunk = r_.s32(at(add32(index, 16)));
    return id;
  }
  static bool null_entry(const ImportDescriptor& id) {
    return id.original_first_thunk == 0 && id.time_date_stamp == 0 && id.forwarder_chain == 0 && id.name == 0 && id.first_thunk == 0;
  }
  /// ThunkData(reader, index, is64bit).
  ThunkData thunk_at(std::int64_t index) const {
    ThunkData t;
    t.wide = wide();
    t.value = t.wide ? r_.u64(at(index)) : r_.u32(at(index));
    return t;
  }

  /// ImportDataDirectory.parse.
  bool parse_imports(const DataDirectory& d) {
    std::int32_t ptr = pointer(d);
    if (ptr < 0) return false;
    std::vector<ImportDescriptor> descriptors;
    std::size_t imports = 0;
    ImportDescriptor id = descriptor_at(ptr);
    while (!null_entry(id)) {
      ptr = add32(ptr, 20);
      if (descriptors.size() > static_cast<std::size_t>(kMaxSaneCount)) return false;  // "Too many import descriptors"
      descriptors.push_back(id);
      ImportDescriptor& desc = descriptors.back();
      if (desc.name == 0 && desc.time_date_stamp == 0) break;
      const std::int32_t name_ptr = rva(desc.name);
      if (name_ptr < 0) {
        id = descriptor_at(ptr);
        continue;
      }
      desc.dll = r_.ascii_string(at(name_ptr));
      if (desc.original_first_thunk == 0 && desc.first_thunk == 0) return false;
      std::int32_t intptr = -1;
      if (desc.original_first_thunk != 0) intptr = rva(desc.original_first_thunk);
      if (intptr < 0) intptr = rva(desc.first_thunk);
      if (intptr < 0) return false;  // "Invalid RVA"
      std::int32_t iatptr = rva(desc.first_thunk);
      while (true) {
        if (!java_check_pointer(nt_, intptr) || !java_check_pointer(nt_, iatptr)) break;  // "Invalid file index"
        ThunkData name_thunk = thunk_at(intptr);
        intptr = add32(intptr, name_thunk.size());
        const ThunkData address_thunk = thunk_at(iatptr);
        iatptr = add32(iatptr, address_thunk.size());
        if (name_thunk.value == 0) break;
        desc.name_thunks.push_back(name_thunk);
        desc.address_thunks.push_back(address_thunk);
        ThunkData& added = desc.name_thunks.back();
        if (!added.ordinal()) {
          // The IMAGE_IMPORT_BY_NAME, read in pieces: (int) getAddressOfData's RVA.
          const std::int32_t data = rva(static_cast<std::int32_t>(added.value));
          if (data < 0) break;  // "Invalid RVA"
          ImportByName ibn;
          ibn.hint = r_.s16(at(data));
          ibn.name = r_.ascii_string(at(add32(data, 2)));
          added.by_name = std::move(ibn);
        }
        if (imports > static_cast<std::size_t>(kMaxSaneCount)) return false;  // "Too many imports"
        ++imports;
      }
      try {
        id = descriptor_at(ptr);
      } catch (const IoError&) {
        break;  // minimized PEs may end the descriptors at the file's end
      }
    }
    out_.imports = std::move(descriptors);
    return true;
  }

  // --- exception ---------------------------------------------------------------------------------

  /// PEx64UnwindInfo.readUnwindInfo's flags, its chain followed to the end for what it throws (a
  /// cycle among them), iteratively.
  int unwind_flags(std::uint32_t first) const {
    std::set<std::int64_t> visited;
    int top = 0;
    std::int64_t offset = first;
    for (bool outermost = true;; outermost = false) {
      if (!visited.insert(offset).second) throw IoError("Cyclic unwind info chain");
      const std::int64_t p = nt_.rva_to_pointer(offset);
      if (p < 0) return top;
      const int flags = (r_.u8(at(p)) >> 3) & 0x1f;
      (void)r_.u8(at(p + 1));
      const int codes = r_.u8(at(p + 2));
      (void)r_.u8(at(p + 3));
      std::int64_t next = p + 4;
      for (int i = 0; i < codes; ++i, next += 2) (void)r_.u16(at(next));
      if (outermost) top = flags;
      if ((flags & 1) != 0 || (flags & 2) != 0) {
        (void)r_.s32(at(next));
        return top;
      }
      if ((flags & 4) == 0) return top;
      (void)r_.u32(at(next));
      (void)r_.u32(at(next + 4));
      offset = r_.u32(at(next + 8));
    }
  }

  /// ExceptionDataDirectory.parse: its IOException is its own false (the shared reader put back).
  bool parse_exceptions(const DataDirectory& d, const std::optional<LoadConfig>& config) {
    const std::int32_t ptr = pointer(d);
    if (ptr < 0) return false;
    const auto machine = static_cast<std::uint16_t>(nt_.file.machine);
    const bool x86 = machine == IMAGE_FILE_MACHINE_I386 || machine == IMAGE_FILE_MACHINE_AMD64;
    const bool arm = machine == IMAGE_FILE_MACHINE_ARM || machine == IMAGE_FILE_MACHINE_ARM64 || machine == IMAGE_FILE_MACHINE_ARMNT;
    const bool chpe = config && config->chpe_metadata_pointer != 0;
    ExceptionDirectory e;
    try {
      std::int64_t p = ptr;
      if (x86 && !chpe) {
        e.entries = ExceptionDirectory::Entries::X86;
        for (std::int32_t i = 0; i < d.size / 12; ++i, p += 12) {
          RuntimeFunction f{r_.u32(at(p)), r_.u32(at(p + 4)), r_.u32(at(p + 8)), false};
          if (f.unwind != 0) f.chained = (unwind_flags(f.unwind) & 4) != 0;
          e.x86.push_back(f);
        }
      } else if (arm || chpe) {
        e.entries = ExceptionDirectory::Entries::Arm;
        for (std::int32_t i = 0; i < d.size / 8; ++i, p += 8) e.arm.push_back({r_.u32(at(p)) & ~1U, r_.s32(at(p + 4))});
      }  // else "Exception Data unsupported architecture": no entries
    } catch (const IoError&) {
      return false;  // "Failed to parse ExceptionDataDirectory"
    }
    out_.exceptions = std::move(e);
    return true;
  }

  // --- resources --------------------------------------------------------------------------------

  /// ResourceDataDirectory.parse: the tree from the resource base.
  bool parse_resources(const DataDirectory& d) {
    const std::int32_t ptr = pointer(d);
    if (ptr < 0) return false;
    out_.resources = read_resource_tree(r_, nt_, ptr);
    return true;
  }

  // --- security ----------------------------------------------------------------------------------

  /// SecurityDataDirectory.parse: the entry's address a file offset.
  bool parse_security(const DataDirectory& d) {
    if (!r_.valid_index(at(d.virtual_address))) return false;  // "Certificate address is not valid."
    std::int32_t offset = d.virtual_address, left = d.size;
    if (static_cast<std::int64_t>(add32(offset, left)) > length_) return false;  // exceeds EOF
    std::vector<SecurityCertificate> certificates;
    while (left > 0 && left < kMaxSaneCount) {
      // SecurityCertificate.read(reader, offset, left): a clone of the reader at the offset.
      if (left < 8) return false;
      SecurityCertificate c;
      const std::int64_t p = offset;
      c.length = r_.s32(at(p));
      c.revision = r_.s16(at(p + 4));
      c.type = r_.s16(at(p + 6));
      if (c.length < 8 || left < c.length) return false;
      c.data_length = c.length - 8;
      (void)r_.bytes(at(p + 8), static_cast<std::uint64_t>(c.data_length));
      certificates.push_back(c);
      // getNumberOfBytesConsumed: dwLength up to a multiple of 8.
      const auto used = static_cast<std::int32_t>((static_cast<std::int64_t>(c.length) + 7) / 8 * 8);
      offset = add32(offset, used);
      left = add32(left, -static_cast<std::int64_t>(used));
    }
    out_.certificates = std::move(certificates);
    return true;
  }

  // --- base relocations --------------------------------------------------------------------------

  bool parse_relocations(const DataDirectory& d) {
    std::int32_t p = pointer(d);
    if (p < 0) return false;
    const std::int32_t stop = add32(p, d.size);
    std::vector<BaseRelocation> blocks;
    while (p < stop) {
      // BaseRelocation(reader, index): its entries unless its RVA or size is insane.
      BaseRelocation b;
      b.virtual_address = r_.s32(at(p));
      b.size_of_block = r_.s32(at(add32(p, 4)));
      if (b.virtual_address >= 0 && b.size_of_block >= 0 && b.size_of_block <= kMaxSaneCount) {
        const std::int32_t count = (b.size_of_block - 8) / 2;
        std::int32_t index = add32(p, 8);
        for (std::int32_t i = 0; i < count; ++i, index = add32(index, 2)) b.type_offsets.push_back(r_.u16(at(index)));
      }
      if (b.virtual_address == 0 || b.size_of_block < 8) break;
      p = add32(p, b.size_of_block);
      blocks.push_back(std::move(b));
    }
    out_.relocations = std::move(blocks);
    return true;
  }

  // --- debug -------------------------------------------------------------------------------------

  /// DebugDirectoryParser's OffsetValidator.checkPointer: within the file.
  [[nodiscard]] bool in_file(std::int64_t p) const { return p > 0 && p < length_; }

  /// DebugDirectory(reader, index, validator), on the shared reader: what it can't read leaves
  /// the reader where it got.
  DebugDirectory debug_directory(std::int64_t index) {
    const std::int64_t old = shared_.index;
    shared_.index = index;
    DebugDirectory dd;
    dd.characteristics = shared_.next_s32();
    dd.time_date_stamp = shared_.next_s32();
    dd.major_version = shared_.next_s16();
    dd.minor_version = shared_.next_s16();
    dd.type = shared_.next_s32();
    dd.size_of_data = shared_.next_s32();
    dd.address_of_raw_data = shared_.next_s32();
    dd.pointer_to_raw_data = shared_.next_s32();
    if (dd.type < 0 || dd.type > 20 || dd.size_of_data < 0) {
      dd.size_of_data = 0;  // "Invalid DebugDirectory"
      shared_.index = old;
      return dd;
    }
    if (dd.size_of_data > 0) {
      if (!in_file(add32(add32(dd.pointer_to_raw_data, dd.size_of_data), -1))) {
        dd.size_of_data = 0;
        shared_.index = old;
        return dd;
      }
      (void)r_.bytes(at(dd.pointer_to_raw_data), static_cast<std::uint64_t>(dd.size_of_data));  // the blob
    }
    shared_.index = old;
    return dd;
  }

  /// DebugMisc's constructor, on the shared reader.
  DebugMisc debug_misc(const DebugDirectory& dd) {
    DebugMisc m;
    m.dir = dd;
    const std::int64_t old = shared_.index;
    const std::int64_t index = static_cast<std::uint32_t>(dd.pointer_to_raw_data);
    if (!in_file(index)) return m;  // "Invalid file index"
    shared_.index = index;
    m.data_type = shared_.next_s32();
    m.length = shared_.next_s32();
    m.unicode = shared_.next_s8() == 1;
    shared_.next_bytes(3);
    const auto ascii = [&]() {
      const std::string s = raw_ascii(r_, shared_.index);
      shared_.index += static_cast<std::int64_t>(s.size()) + 1;
      return static_cast<std::int64_t>(s.size());
    };
    if (m.length > 0) {
      if (m.unicode) {
        // readNextUnicodeString(length): 2·length bytes, an int.
        const std::int32_t n = mul32(m.length, 2);
        shared_.next_bytes(n);
      } else {
        (void)ascii();
      }
    } else if (m.length == 0 && !m.unicode) {
      const std::int64_t chars = ascii();
      // "Zero length structure": ceil((chars + 13) / 4.0) * 4, at most a directory's 28.
      m.length = static_cast<std::int32_t>(std::min<std::int64_t>(28, (chars + 16) / 4 * 4));
    }  // else "Bad structure length"
    shared_.index = old;
    return m;
  }

  /// DebugFixup's constructor: its 12-byte elements, of which only the last can run out.
  void debug_fixup(const DebugDirectory& dd) const {
    const std::int32_t ptr = dd.pointer_to_raw_data;
    if (!in_file(ptr)) return;
    const std::int64_t count = (static_cast<std::int64_t>(dd.size_of_data) + 11) / 12;
    if (dd.size_of_data <= 0 || count <= 0) return;
    const std::int32_t last = add32(ptr, (count - 1) * 12);
    (void)r_.s32(at(last));
    (void)r_.s32(at(add32(last, 4)));
    (void)r_.s32(at(add32(last, 8)));
  }

  /// DebugCOFFSymbolsHeader's constructor and its symbol table, for what they throw.
  void debug_coff(const DebugDirectory& dd) const {
    std::int32_t ptr = dd.pointer_to_raw_data;
    if (!in_file(ptr)) return;
    const std::int32_t symbols = r_.s32(at(ptr)), first = r_.s32(at(add32(ptr, 4))), lines = r_.s32(at(add32(ptr, 8)));
    for (int k = 3; k < 8; ++k) (void)r_.s32(at(add32(ptr, 4 * k)));
    ptr = add32(ptr, 32);
    if (lines > 0 && lines < kMaxSaneCount) {
      for (std::int32_t i = 0; i < lines; ++i, ptr = add32(ptr, 6)) {
        (void)r_.s32(at(ptr));
        (void)r_.u16(at(add32(ptr, 4)));
      }
    }
    const std::int32_t table = add32(first, dd.pointer_to_raw_data);
    const std::int64_t strings = add32(table, static_cast<std::int64_t>(symbols) * 18);
    if (symbols < kMaxSaneCount) {
      for (std::int32_t i = 0; i < symbols; ++i) (void)read_coff_symbol(r_, add32(table, static_cast<std::int64_t>(i) * 18), strings);
    }
  }

  /// DebugCodeViewSymbolTable's constructor (NB09, NB11): its directory's subsections read for
  /// what they throw, each once however often it's listed.
  void debug_omf(std::int32_t base) const {
    const auto s16 = [&](std::int32_t a) { return r_.s16(at(a)); };
    const auto u16 = [&](std::int32_t a) { return r_.u16(at(a)); };
    const auto s32 = [&](std::int32_t a) { return r_.s32(at(a)); };
    const auto u8 = [&](std::int32_t a) { return r_.u8(at(a)); };
    const auto fixed = [&](std::int32_t a, int n) { (void)r_.fixed_ascii_string(at(a), static_cast<std::uint64_t>(n)); };
    const auto array = [&](std::int32_t a, std::int64_t n) {
      if (n < 0) throw IoError("Invalid number of elements specified: " + std::to_string(n));
      (void)r_.bytes(at(a), static_cast<std::uint64_t>(n));
    };
    std::set<std::tuple<int, std::int32_t, std::int32_t>> seen;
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
      const std::int32_t a = add32(s32(add32(entry, 4)), base);
      const std::int32_t cb = s32(add32(entry, 8));
      if (!seen.emplace(kind, a, cb).second) continue;
      switch (kind) {
        case 0x120: {  // sstModule
          (void)s16(a), (void)s16(add32(a, 2));
          const std::int16_t segs = s16(add32(a, 4));
          (void)s16(add32(a, 6));
          if (segs < 0) throw RuntimeFailure{};  // NegativeArraySizeException
          for (int k = 0; k < segs; ++k) {
            for (int f = 0; f < 4; ++f) (void)s16(add32(a, 8 + 12 * k + 2 * f));
          }
          (void)r_.ascii_string(at(add32(a, 8 + 12 * static_cast<std::int64_t>(segs) + 1)));
          break;
        }
        case 0x12d: {  // sstSegMap
          const std::int16_t segs = s16(a);
          (void)s16(add32(a, 2));
          if (segs < 0) throw RuntimeFailure{};
          for (int k = 0; k < segs; ++k) {
            const std::int32_t e = add32(a, 4 + 20 * static_cast<std::int64_t>(k));
            for (int f = 0; f < 6; ++f) (void)s16(add32(e, 2 * f));
            (void)s32(add32(e, 12)), (void)s32(add32(e, 16));
          }
          break;
        }
        case 0x133: {  // sstFileIndex
          const std::int16_t modules = s16(a), refs = s16(add32(a, 2));
          std::int32_t index = add32(a, 4);
          for (int k = 0; k < modules; ++k, index = add32(index, 2)) (void)s16(index);
          for (int k = 0; k < modules; ++k, index = add32(index, 2)) (void)s16(index);
          std::vector<std::int32_t> names(static_cast<std::uint16_t>(refs), 0);
          for (int k = 0; k < refs; ++k, index = add32(index, 4)) names[static_cast<std::size_t>(k)] = s32(index);
          for (const std::int32_t name : names) {
            const std::int32_t n = add32(index, name);
            fixed(add32(n, 1), u8(n));
          }
          break;
        }
        case 0x125:  // sstAlignSym
          array(add32(a, 2), s16(a));
          break;
        case 0x128: {  // sstLibraries
          std::int64_t left = cb;
          std::int32_t p = a;
          while (left > 0) {
            const int n = u8(p);
            fixed(add32(p, 1), n);
            p = add32(p, 1 + n);
            left -= 1 + n;
          }
          break;
        }
        case 0x127: {  // sstSrcModule
          const int files = u16(a), segs = u16(add32(a, 2));
          std::vector<std::int32_t> file_at;
          for (int k = 0; k < files; ++k) file_at.push_back(s32(add32(a, 4 + 4 * k)));
          const std::int32_t pairs = add32(a, 4 + 4 * static_cast<std::int64_t>(files));
          for (int k = 0; k < segs; ++k) (void)s32(add32(pairs, 8 * k)), (void)s32(add32(pairs, 8 * k + 4));
          for (int k = 0; k < segs; ++k) (void)s16(add32(pairs, 8 * static_cast<std::int64_t>(segs) + 2 * k));
          for (const std::int32_t f_off : file_at) {
            const std::int32_t f = add32(a, f_off);
            const std::int16_t fsegs = s16(f);
            (void)s16(add32(f, 2));
            std::int32_t idx = add32(f, 4);
            const auto count = static_cast<std::uint16_t>(fsegs);
            std::vector<std::int32_t> lines_at(count, 0);
            for (int k = 0; k < fsegs; ++k, idx = add32(idx, 4)) lines_at[static_cast<std::size_t>(k)] = s32(idx);
            for (int k = 0; k < count; ++k, idx = add32(idx, 8)) (void)s32(idx), (void)s32(add32(idx, 4));
            fixed(add32(idx, 1), u8(idx));
            for (const std::int32_t l_off : lines_at) {
              const std::int32_t l = add32(a, l_off);
              (void)s16(l);
              const int n = u16(add32(l, 2));
              for (int k = 0; k < n; ++k) (void)s32(add32(l, 4 + 4 * k));
              for (int k = 0; k < n; ++k) (void)s16(add32(l, 4 + 4 * static_cast<std::int64_t>(n) + 2 * k));
            }
          }
          break;
        }
        case 0x12a:
        case 0x129:
        case 0x134:  // sstGlobalPub, sstGlobalSym, sstStaticSym
          debug_omf_global(a);
          break;
        default:  // sstGlobalTypes and the rest aren't read
          break;
      }
    }
  }

  /// OMFGlobal: its symbols, each read as DebugSymbolSelector.selectSymbol reads its type.
  void debug_omf_global(std::int32_t a) const {
    const auto s16 = [&](std::int32_t x) { return r_.s16(at(x)); };
    const auto s32 = [&](std::int32_t x) { return r_.s32(at(x)); };
    const auto u8 = [&](std::int32_t x) { return r_.u8(at(x)); };
    const auto fixed = [&](std::int32_t x, int n) { (void)r_.fixed_ascii_string(at(x), static_cast<std::uint64_t>(n)); };
    const auto array = [&](std::int32_t x, std::int64_t n) {
      if (n < 0) throw IoError("Invalid number of elements specified: " + std::to_string(n));
      (void)r_.bytes(at(x), static_cast<std::uint64_t>(n));
    };
    (void)s16(a), (void)s16(add32(a, 2));
    std::int64_t left = s32(add32(a, 4));
    (void)s32(add32(a, 8)), (void)s32(add32(a, 12));
    std::int32_t p = add32(a, 16);
    while (left > 0) {
      const std::int32_t R = p;
      const std::int16_t length = s16(R), type = s16(add32(R, 2));
      p = add32(p, 4);
      left -= 4;
      if (length == 0 || type < 0) continue;
      std::int16_t record = length;
      const auto u_len = static_cast<std::uint16_t>(length);
      switch (static_cast<std::uint16_t>(type)) {
        case 0x0201: case 0x0202: case 0x0203:  // DataSym32
          (void)s32(add32(R, 4)), (void)s16(add32(R, 8)), (void)s16(add32(R, 10)), (void)u8(add32(R, 12));
          (void)r_.ascii_string(at(add32(R, 13)));
          break;
        case 0x1009:  // DataSym32_new
          (void)s32(add32(R, 4)), (void)s32(add32(R, 8)), (void)s16(add32(R, 12));
          fixed(add32(R, 15), u8(add32(R, 14)));
          break;
        case 0x0400: case 0x0403: {  // S_PROCREF, S_LPROCREF
          const std::int32_t checksum = s32(add32(R, 4));
          (void)s32(add32(R, 8)), (void)s32(add32(R, 12));
          if (checksum == 0) {
            const int n = u8(add32(R, 16));
            auto raw = r_.bytes(at(add32(R, 17)), static_cast<std::uint64_t>(n));
            fixed(add32(R, 17), n);
            while (!raw.empty() && raw.back() == std::byte{0}) raw.pop_back();
            const int pad = static_cast<int>((0U - static_cast<std::uint32_t>(add32(R, 17 + n))) & 3U);
            record = static_cast<std::int16_t>(length + 1 + static_cast<int>(raw.size()) + pad);
          }
          break;
        }
        case 0x0401:  // S_DATAREF
          (void)s32(add32(R, 4)), (void)s32(add32(R, 8)), (void)s16(add32(R, 12));
          break;
        case 0x0402:  // S_ALIGN
          array(add32(R, 4), length);
          break;
        case 0x1003:  // S_UDT32, read as S_UDT32_NEW
          (void)s32(add32(R, 4));
          fixed(add32(R, 9), u8(add32(R, 8)));
          break;
        case 0x1007: {  // S_LDATA32_NEW
          (void)s32(add32(R, 4)), (void)s32(add32(R, 8)), (void)s16(add32(R, 12));
          const int n = u8(add32(R, 14));
          fixed(add32(R, 15), n);
          array(add32(R, 15 + n), static_cast<std::int64_t>(u_len) - 13 - n);
          break;
        }
        case 0x100a: case 0x100b:  // S_LPROC32_NEW, S_GPROC32_NEW
          for (int k = 0; k < 6; ++k) (void)s32(add32(R, 4 + 4 * k));
          (void)s32(add32(R, 28)), (void)s32(add32(R, 32)), (void)s16(add32(R, 36)), (void)s16(add32(R, 38));
          (void)r_.ascii_string(at(add32(R, 40)));
          break;
        case 0x1006:  // S_BPREL32_NEW
          (void)s32(add32(R, 4)), (void)s16(add32(R, 8)), (void)s16(add32(R, 10));
          fixed(add32(R, 13), u8(add32(R, 12)));
          break;
        case 0x0006: case 0x0207: case 0x0001:  // S_END, S_BLOCK32, S_COMPILE
          break;
        case 0x0009: {  // S_OBJNAME
          (void)s32(add32(R, 4));
          const int n = u8(add32(R, 8));
          fixed(add32(R, 9), n);
          array(add32(R, 10 + n), 16 + n);
          break;
        }
        case 0x1002:  // S_CONSTANT32
          (void)s32(add32(R, 4)), (void)s16(add32(R, 8));
          fixed(add32(R, 11), u8(add32(R, 10)));
          break;
        case 0x1008:  // S_GDATA32_NEW
          (void)s32(add32(R, 4)), (void)s32(add32(R, 8)), (void)s16(add32(R, 12));
          fixed(add32(R, 15), u8(add32(R, 14)));
          break;
        case 0x0209:  // S_LABEL32
          (void)s32(add32(R, 4)), (void)s16(add32(R, 8)), (void)u8(add32(R, 10));
          fixed(add32(R, 12), u8(add32(R, 11)));
          break;
        default:  // UnknownSymbol
          array(add32(R, 4), u_len);
      }
      const auto rec = static_cast<std::uint16_t>(record);
      left -= rec;
      p = add32(p, static_cast<std::int64_t>(rec) - 2);
    }
  }

  /// DebugDataDirectory.parse: DebugDirectoryParser over the shared reader.
  bool parse_debug(const DataDirectory& d) {
    const std::int32_t ptr = pointer(d);
    if (ptr < 0) return false;
    DebugInfo info;
    std::int64_t p = ptr;
    for (std::int32_t i = 0; i < d.size / 28; ++i) {
      const DebugDirectory dd = debug_directory(p);
      if (dd.size_of_data == 0) break;
      p += 28;
      switch (dd.type) {
        case 6: debug_fixup(dd); break;
        case 4: info.misc = debug_misc(dd); break;
        case 1: debug_coff(dd); break;
        case 2: {
          // DebugCodeView: the last one's kept.
          DebugCodeView cv;
          cv.dir = dd;
          if (in_file(dd.pointer_to_raw_data)) {
            const auto q = static_cast<std::uint64_t>(static_cast<std::uint32_t>(dd.pointer_to_raw_data));
            // isMatch: the first four bytes as a big-endian int.
            const std::vector<std::byte> b = r_.bytes(q, 4);
            const std::uint32_t magic = (std::to_integer<std::uint32_t>(b[0]) << 24) | (std::to_integer<std::uint32_t>(b[1]) << 16) |
                                        (std::to_integer<std::uint32_t>(b[2]) << 8) | std::to_integer<std::uint32_t>(b[3]);
            if (magic == 0x52534453 || magic == 0x4e423130) {  // "RSDS" (PdbInfoDotNet), "NB10" (PdbInfoCodeView)
              PdbInfo pdb;
              pdb.dot_net = magic == 0x52534453;
              std::uint64_t next = q + 4;
              if (pdb.dot_net) {
                (void)r_.s32(next), (void)r_.s16(next + 4), (void)r_.s16(next + 6), (void)r_.bytes(next + 8, 8);  // GUID
                next += 16;
              } else {
                (void)r_.s32(next), (void)r_.s32(next + 4);  // offset, sig
                next += 8;
              }
              (void)r_.s32(next);  // age
              pdb.path_length = static_cast<std::int64_t>(raw_ascii(r_, static_cast<std::int64_t>(next + 4)).size());
              cv.pdb = pdb;
            }
            // DebugCodeViewSymbolTable.isMatch: "NB09", "NB11" or "N11@" (N13's last byte, read
            // signed, never matches).
            if (magic == 0x4e423039 || magic == 0x4e423131 || magic == 0x4e313140) debug_omf(dd.pointer_to_raw_data);
          }
          info.code_view = cv;
          break;
        }
        default: break;
      }
      info.directories.push_back(dd);
    }
    out_.debug = std::move(info);
    return true;
  }

  // --- architecture, TLS -------------------------------------------------------------------------

  bool parse_architecture(const DataDirectory& d) {
    const std::int32_t ptr = pointer(d);
    if (ptr < 0) return false;
    if (d.size > 1000) return false;  // "Requesting ASCII string of size"
    out_.architecture = java_trim(r_.fixed_ascii_string(at(ptr), static_cast<std::uint64_t>(d.size)));
    return true;
  }

  bool parse_tls(const DataDirectory& d) {
    const std::int32_t ptr = pointer(d);
    if (ptr < 0) return false;
    TlsDirectory t;
    t.wide = wide();
    std::int64_t p = ptr;
    const auto field = [&]() {
      const std::uint64_t v = t.wide ? r_.u64(at(p)) : r_.u32(at(p));
      p += t.wide ? 8 : 4;
      return v;
    };
    t.start_of_raw_data = field();
    t.end_of_raw_data = field();
    t.address_of_index = field();
    t.address_of_callbacks = field();
    t.size_of_zero_fill = r_.s32(at(p));
    t.characteristics = r_.s32(at(p + 4));
    out_.tls = t;
    return true;
  }

  // --- load config -------------------------------------------------------------------------------

  /// OptionalHeader.processLoadConfig: the load config's own entry read by a clone of the shared
  /// reader, the directory made, and parsed again (whatever the entry's checks said): the parse
  /// throws or doesn't the same either time, so once.
  std::optional<LoadConfig> process_load_config() {
    if (static_cast<int>(Dir::LoadConfig) >= nt_.optional.number_of_rva_and_sizes) return std::nullopt;
    Shared clone{r_, nt_.optional.start_of_data_dirs + 10 * 8};
    const std::int32_t va = clone.next_s32();
    (void)clone.next_s32();
    return parse_load_config(clone, va);
  }

  /// LoadConfigDataDirectory.parse: LoadConfigDirectory's fields on `reader` from the entry's
  /// pointer, the reader put back only once they're all read, the CHPE metadata (by a clone at its
  /// file offset) and the dynamic value relocation table (by a clone at its section's).
  std::optional<LoadConfig> parse_load_config(Shared& reader, std::int32_t va) {
    if (va == 0) return std::nullopt;
    const std::int32_t ptr = rva(va);
    if (ptr < 0) return std::nullopt;
    const bool w = wide();
    const std::int64_t old = reader.index;
    const std::int64_t start = ptr;
    reader.index = start;
    // readPointer: readNextLong on a PE32+, readNextUnsignedInt on a PE32.
    const auto pointer = [&]() { return static_cast<std::int64_t>(reader.next_pointer(w)); };
    LoadConfig c;
    c.size = reader.next_s32();
    (void)reader.next_s32();
    (void)reader.next_s16(), (void)reader.next_s16();
    for (int i = 0; i < 3; ++i) (void)reader.next_s32();
    for (int i = 0; i < 5; ++i) (void)pointer();
    if (w) {
      (void)pointer();
      (void)reader.next_s32();
    } else {
      (void)reader.next_s32();
      (void)pointer();
    }
    (void)reader.next_s16(), (void)reader.next_s16();
    (void)pointer();
    const auto more = [&]() { return reader.index - start < c.size; };
    if (more()) {
      (void)pointer();  // SecurityCookie
      c.se_handler_table = pointer();
      c.se_handler_count = pointer();
    }
    if (more()) {
      c.cfg_check = pointer();
      c.cfg_dispatch = pointer();
      c.cfg_table = pointer();
      c.cfg_count = pointer();
      c.guard_flags = reader.next_s32();
    }
    if (more()) {  // CodeIntegrity
      (void)reader.next_s16(), (void)reader.next_s16(), (void)reader.next_s32(), (void)reader.next_s32();
    }
    if (more()) {
      c.iat_table = pointer();
      c.iat_count = pointer();
      (void)pointer(), (void)pointer();  // the long jump targets
    }
    if (more()) {
      (void)pointer();  // DynamicValueRelocTable
      c.chpe_metadata_pointer = static_cast<std::uint64_t>(pointer());
    }
    if (more()) {
      c.rfg_failure = pointer();
      c.rfg_failure_pointer = pointer();
      c.dvrt_offset = reader.next_s32();
      c.dvrt_section = reader.next_s16();
      (void)reader.next_s16();
    }
    if (more()) {
      c.rfg_verify_sp = pointer();
      (void)reader.next_s32();
    }
    if (more()) (void)reader.next_s32();
    for (int i = 0; i < 10; ++i) {
      if (more()) (void)pointer();  // EnclaveConfigurationPointer to UmaFunctionPointers
    }
    if (c.chpe_metadata_pointer != 0) c.chpe = read_chpe(c.chpe_metadata_pointer);
    // The DVRT, where its section and offset say (getSectionHeader's null is Msg.error's only).
    if (c.dvrt_offset != 0 && c.dvrt_section != 0) {
      const int index = c.dvrt_section - 1;
      if (index >= 0 && index < static_cast<int>(nt_.sections.size())) {
        const SectionHeader& section = nt_.sections[static_cast<std::size_t>(index)];
        // int sums, widened.
        const std::int64_t file_offset = add32(section.pointer_to_raw_data, c.dvrt_offset);
        const std::int64_t table = add32(section.aligned_virtual_address(nt_.optional), c.dvrt_offset);
        c.dvrt = read_dvrt(r_, file_offset, table, w);
      }
    }
    reader.index = old;
    return c;
  }

  /// ImageChpeMetadataX86 on an x86 or x64 machine, ImageArm64ecMetadata on ARM's: the metadata
  /// at the pointer's file offset (vaToPointer: the image base taken off in 64 bits; -1 read
  /// from, as Java's clone is), then the lists it points at, each from its own RVA's int pointer.
  [[nodiscard]] std::optional<ChpeMetadata> read_chpe(std::uint64_t pointer) const {
    const auto machine = static_cast<std::uint16_t>(nt_.file.machine);
    const bool x86 = machine == IMAGE_FILE_MACHINE_I386 || machine == IMAGE_FILE_MACHINE_AMD64;
    const bool arm = machine == IMAGE_FILE_MACHINE_ARM || machine == IMAGE_FILE_MACHINE_ARM64 || machine == IMAGE_FILE_MACHINE_ARMNT;
    if (!x86 && !arm) return std::nullopt;
    ChpeMetadata m;
    m.arm64ec = arm;
    m.va = pointer;
    std::int64_t p = nt_.rva_to_pointer(static_cast<std::int64_t>(pointer - nt_.optional.image_base));
    const auto next = [&]() {
      const std::int32_t v = r_.s32(at(p));
      p += 4;
      return v;
    };
    // `count` entries of `size` bytes from `first`, each entry's RVA counted from it.
    const auto list = [&](std::int32_t first, std::int32_t count, int size, int ints, const std::function<void(std::int64_t, std::int32_t)>& entry) {
      std::int64_t q = rva_to_pointer32(nt_, first);
      for (std::int32_t i = 0; i < count; ++i, q += size) {
        const std::int32_t value = r_.s32(at(q));
        for (int k = 1; k < ints; ++k) (void)r_.s32(at(q + 4 * k));
        entry(static_cast<std::int64_t>(first) + static_cast<std::int64_t>(size) * i, value);
      }
    };
    // ImageChpeRangeEntry: its type the value's low two bits (ChpeRangeType.type: 3 is UNKNOWN).
    const auto range = [&](std::int64_t entry_rva, std::int32_t value) { m.code_map.emplace_back(entry_rva, value & 3); };
    m.version = next();
    if (arm) {
      std::array<std::int32_t, 20> f{};
      f[0] = m.version;
      for (std::size_t i = 1; i < f.size(); ++i) f[i] = next();
      if (m.version >= 2) {
        for (int i = 0; i < 9; ++i) (void)next();
      }
      list(f[1], f[2], 8, 2, range);
      list(f[3], f[12], 12, 3, [&](std::int64_t entry_rva, std::int32_t) { m.entry_points.push_back(entry_rva); });
      list(f[4], f[13], 8, 2, [&](std::int64_t entry_rva, std::int32_t) { m.redirections.push_back(entry_rva); });
    } else {
      const std::int32_t first = next(), count = next();
      for (int i = 0; i < 7; ++i) (void)next();
      if (m.version >= 2) (void)next();
      if (m.version >= 3) (void)next();
      if (m.version >= 4) {
        for (int i = 0; i < 4; ++i) (void)next();
      }
      list(first, count, 8, 2, range);
    }
    return m;
  }

  // --- bound imports -----------------------------------------------------------------------------

  /// BoundImportDataDirectory.parse: the entry's address a file offset, each name read from it.
  bool parse_bound_imports(const DataDirectory& d) {
    const std::int32_t base = d.virtual_address;
    std::int32_t ptr = base;
    if (base <= 0) return false;
    std::vector<BoundImportDescriptor> descriptors;
    while (true) {
      if (ptr < 0) break;  // "Invalid file index"
      BoundImportDescriptor b;
      b.time_date_stamp = r_.s32(at(ptr));
      b.offset_module_name = r_.s16(at(add32(ptr, 4)));
      b.forwarder_count = r_.s16(at(add32(ptr, 6)));
      if (b.offset_module_name >= 0) {
        b.module_name = r_.ascii_string(at(add32(base, b.offset_module_name)));
        std::int32_t f = add32(ptr, 8);
        for (int i = 0; i < b.forwarder_count; ++i, f = add32(f, 8)) {
          BoundImportForwarderRef ref;
          ref.time_date_stamp = r_.s32(at(f));
          ref.offset_module_name = r_.s16(at(add32(f, 4)));
          ref.reserved = r_.s16(at(add32(f, 6)));
          if (ref.offset_module_name >= 0) ref.module_name = r_.ascii_string(at(add32(base, ref.offset_module_name)));
          b.forwarders.push_back(std::move(ref));
        }
      }
      if (b.time_date_stamp == 0 || b.forwarder_count < 0) break;
      ptr = add32(ptr, 8 + 8 * static_cast<std::int64_t>(b.forwarder_count));
      descriptors.push_back(std::move(b));
    }
    // buildNameHash: each name's offset made where the names would be written after the
    // descriptors, a name met again given its first offset.
    std::map<std::string, std::int16_t> offsets;
    std::int32_t pos = static_cast<std::int32_t>((descriptors.size() + 1) * 8);
    for (const BoundImportDescriptor& b : descriptors) pos = add32(pos, 8 * static_cast<std::int64_t>(b.forwarder_count));
    const auto rename = [&](const std::optional<std::string>& name, std::int16_t& offset) {
      if (!name) return;  // nameHash.get(null) finds nothing, and null isn't put
      if (const auto it = offsets.find(*name); it != offsets.end()) {
        offset = it->second;
      } else if (!name->empty()) {
        offsets.emplace(*name, static_cast<std::int16_t>(pos));
        offset = static_cast<std::int16_t>(pos);
        pos = add32(pos, java_length(*name) + 1);
      }
    };
    for (BoundImportDescriptor& b : descriptors) {
      rename(b.module_name, b.offset_module_name);
      for (BoundImportForwarderRef& f : b.forwarders) rename(f.module_name, f.offset_module_name);
    }
    out_.bound_imports = std::move(descriptors);
    return true;
  }

  // --- IAT ---------------------------------------------------------------------------------------

  bool parse_iat(const DataDirectory& d) {
    std::int32_t ptr = pointer(d);
    if (ptr < 0) return false;
    if (d.size > kMaxSaneCount * 8) return false;  // "Large ImportAddressTable not parsed"
    std::vector<std::vector<ThunkData>> sets;
    std::vector<ThunkData> current;
    for (std::int32_t left = d.size; left > 0;) {
      const ThunkData t = thunk_at(ptr);
      if (t.value == 0) {
        sets.push_back(std::move(current));
        current.clear();
      } else {
        current.push_back(t);
      }
      ptr = add32(ptr, t.size());
      left -= t.size();
    }
    out_.iat = std::move(sets);
    return true;
  }

  // --- delay imports -----------------------------------------------------------------------------

  /// DelayImportDescriptor.readThunks: none for a list it couldn't follow.
  std::optional<std::vector<ThunkData>> delay_thunks(const DelayImportDescriptor& di, std::uint32_t ptr, bool names) const {
    std::vector<ThunkData> out;
    if (ptr == 0) return out;
    std::int64_t p = di.using_rva() ? nt_.rva_to_pointer(ptr) : nt_.rva_to_pointer(static_cast<std::int64_t>(ptr - nt_.optional.image_base));
    while (true) {
      if (!java_check_pointer(nt_, p)) return std::nullopt;  // "Invalid thunkPtr"
      ThunkData t = thunk_at(static_cast<std::int32_t>(p));
      out.push_back(t);
      if (t.value == 0) break;
      p += t.size();
      if (!names || t.ordinal()) continue;
      const std::int64_t ibn = di.using_rva() ? nt_.rva_to_pointer(static_cast<std::int64_t>(t.value))
                                              : nt_.rva_to_pointer(static_cast<std::int64_t>(t.value - nt_.optional.image_base));
      if (ibn < 0) return out;  // "Invalid import pointer"
      ImportByName by;
      by.hint = r_.s16(at(static_cast<std::int32_t>(ibn)));
      by.name = r_.ascii_string(at(add32(static_cast<std::int32_t>(ibn), 2)));
      out.back().by_name = std::move(by);
    }
    return out;
  }

  /// DelayImportDescriptor's constructor: false where it isn't valid.
  bool delay_descriptor(std::int32_t index, DelayImportDescriptor& di) const {
    if (!java_check_pointer(nt_, index)) return false;  // "Invalid file index"
    di.attributes = r_.s32(at(index));
    di.name = r_.u32(at(add32(index, 4)));
    di.module_handle = r_.u32(at(add32(index, 8)));
    di.iat = r_.u32(at(add32(index, 12)));
    di.int_table = r_.u32(at(add32(index, 16)));
    di.bound_iat = r_.u32(at(add32(index, 20)));
    di.unload_iat = r_.u32(at(add32(index, 24)));
    di.time_stamp = r_.s32(at(add32(index, 28)));
    if (di.name != 0) {
      // readName: (int) of the pointer read from.
      const std::int64_t p = di.using_rva() ? nt_.rva_to_pointer(di.name) : nt_.rva_to_pointer(static_cast<std::int64_t>(di.name - nt_.optional.image_base));
      if (java_check_pointer(nt_, p)) (void)r_.ascii_string(at(static_cast<std::int32_t>(p)));
    }
    auto iat = delay_thunks(di, di.iat, false);
    if (!iat) return false;
    di.iat_thunks = std::move(*iat);
    auto names = delay_thunks(di, di.int_table, true);
    if (!names) return false;
    di.int_thunks = std::move(*names);
    auto bound = delay_thunks(di, di.bound_iat, false);
    if (!bound) return false;
    di.bound_iat_thunks = std::move(*bound);
    auto unload = delay_thunks(di, di.unload_iat, false);
    if (!unload) return false;
    di.unload_iat_thunks = std::move(*unload);
    return true;
  }

  bool parse_delay_imports(const DataDirectory& d) {
    std::int32_t ptr = pointer(d);
    if (ptr < 0) return false;
    std::vector<DelayImportDescriptor> list;
    while (true) {
      DelayImportDescriptor di;
      if (!delay_descriptor(ptr, di) || di.name == 0) break;
      list.push_back(std::move(di));
      ptr = add32(ptr, 32);
    }
    out_.delay_imports = std::move(list);
    return true;
  }

  const NtHeader& nt_;
  BinaryReader r_;
  Shared shared_;
  DataDirectories& out_;
  std::int64_t length_;
};

}  // namespace

std::string_view directory_name(Dir d) { return kNames[static_cast<std::size_t>(d)]; }

std::string SecurityCertificate::type_text() const {
  switch (type) {
    case 1: return "X.509";
    case 2: return "PKCS Signed";
    case 3: return "Reserved";
    default: return "Unknown Certificate Type";
  }
}

bool java_check_rva(const NtHeader& nt, std::int64_t rva) {
  return 0 <= rva && rva < static_cast<std::int64_t>(static_cast<std::uint32_t>(nt.optional.size_of_image));
}

bool java_check_pointer(const NtHeader& nt, std::int64_t ptr) {
  for (const SectionHeader& s : nt.sections) {
    const auto raw = static_cast<std::int64_t>(static_cast<std::uint32_t>(s.pointer_to_raw_data));
    const auto size = static_cast<std::int64_t>(static_cast<std::uint32_t>(s.size_of_raw_data));
    if (ptr >= raw && ptr <= raw + size) return true;  // <= lets data after the last section by
  }
  return nt.optional.file_alignment == nt.optional.section_alignment && java_check_rva(nt, ptr);
}

std::int32_t rva_to_pointer32(const NtHeader& nt, std::int32_t rva) {
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(nt.rva_to_pointer(static_cast<std::uint32_t>(rva)))));
}

DataDirectories read_data_directories(const PortableExecutable& pe) {
  DataDirectories out;
  if (!pe.nt()) return out;
  Reader(pe, out).run();
  return out;
}

}  // namespace geryon::formats::pe
