// Program records that are plain tables keyed by address: relocations, source files and
// source maps, comments.

#include <algorithm>
#include <ctime>
#include <format>
#include <functional>
#include <iterator>
#include <map>

#include "geryon/base/hash.hh"
#include "geryon/base/java_char.hh"
#include "geryon/base/java_uri.hh"
#include "geryon/program/program.hh"

namespace geryon::program {

namespace {

/// BinaryCodedField.getLongArray: type 5, a null flag byte, then big-endian longs.
std::optional<std::vector<std::int64_t>> long_array(const db::Value& v) {
  if (v.null) return std::nullopt;
  const std::string& b = v.bytes;
  if (b.size() < 2 || b[0] != 5 || static_cast<signed char>(b[1]) < 0) return std::nullopt;
  std::vector<std::int64_t> out;
  for (std::size_t i = 2; i + 8 <= b.size(); i += 8) {
    std::uint64_t x = 0;
    for (int k = 0; k < 8; ++k) x = (x << 8) | static_cast<unsigned char>(b[i + static_cast<std::size_t>(k)]);
    out.push_back(static_cast<std::int64_t>(x));
  }
  return out;
}

template <class F>
Result<void> scan(const db::Database& d, std::string_view table, F&& f) {
  const db::TableInfo* t = d.find_table(table);
  if (t == nullptr) return {};
  return d.scan(*t, [&](const db::Record& rec) {
    f(rec);
    return true;
  });
}

constexpr int kRelocationStatusMask = 0x7;
constexpr int kRelocationLengthShift = 3;
constexpr int kRelocationLengthMask = 0xf;

}  // namespace

std::string_view relocation_status_name(int status) {
  static constexpr std::string_view kNames[] = {"UNKNOWN", "SKIPPED", "UNSUPPORTED", "FAILURE", "PARTIAL", "APPLIED", "APPLIED_OTHER"};
  return status >= 0 && status < 7 ? kNames[status] : "UNKNOWN";
}

std::string_view relocation_type_name(const Program& program, int type) {
  const std::string format = program.option("Program Information", "Executable Format").value_or("");
  if (format.starts_with("Portable Executable")) {
    switch (type) {
      case 0: return "IMAGE_REL_BASED_ABSOLUTE";
      case 1: return "IMAGE_REL_BASED_HIGH";
      case 2: return "IMAGE_REL_BASED_LOW";
      case 3: return "IMAGE_REL_BASED_HIGHLOW";
      case 4: return "IMAGE_REL_BASED_HIGHADJ";
      case 10: return "IMAGE_REL_BASED_DIR64";
      default: return {};
    }
  }
  const std::string& id = program.language_id();
  const std::string_view processor = std::string_view(id).substr(0, id.find(':'));
  const bool wide = id.find(":64:") != std::string::npos;
  if (format.find("Common Object File Format") != std::string::npos) {  // "MS …" too
    // The PE format's object relocations, by machine.
    static constexpr std::string_view kAmd64[] = {"ABSOLUTE", "ADDR64",  "ADDR32",  "ADDR32NB", "REL32",   "REL32_1", "REL32_2", "REL32_3", "REL32_4",
                                                  "REL32_5",  "SECTION", "SECREL",  "SECREL7",  "TOKEN",   "SREL32",  "PAIR",    "SSPAN32"};
    static constexpr std::string_view kArm64[] = {"ABSOLUTE",       "ADDR32",         "ADDR32NB",       "BRANCH26",      "PAGEBASE_REL21", "REL21",
                                                  "PAGEOFFSET_12A", "PAGEOFFSET_12L", "SECREL",         "SECREL_LOW12A", "SECREL_HIGH12A", "SECREL_LOW12L",
                                                  "TOKEN",          "SECTION",        "ADDR64",         "BRANCH19",      "BRANCH14",       "REL32"};
    static const auto kNames = [] {
      std::map<std::pair<bool, int>, std::string> out;
      for (int i = 0; i < static_cast<int>(std::size(kAmd64)); ++i) out[{false, i}] = "IMAGE_REL_AMD64_" + std::string(kAmd64[i]);
      for (int i = 0; i < static_cast<int>(std::size(kArm64)); ++i) out[{true, i}] = "IMAGE_REL_ARM64_" + std::string(kArm64[i]);
      return out;
    }();
    if (processor == "x86" && !wide) {
      switch (type) {
        case 0x0: return "IMAGE_REL_I386_ABSOLUTE";
        case 0x1: return "IMAGE_REL_I386_DIR16";
        case 0x2: return "IMAGE_REL_I386_REL16";
        case 0x6: return "IMAGE_REL_I386_DIR32";
        case 0x7: return "IMAGE_REL_I386_DIR32NB";
        case 0x9: return "IMAGE_REL_I386_SEG12";
        case 0xa: return "IMAGE_REL_I386_SECTION";
        case 0xb: return "IMAGE_REL_I386_SECREL";
        case 0xc: return "IMAGE_REL_I386_TOKEN";
        case 0xd: return "IMAGE_REL_I386_SECREL7";
        case 0x14: return "IMAGE_REL_I386_REL32";
        default: return {};
      }
    }
    if (processor != "x86" && processor != "AARCH64") return {};
    const auto it = kNames.find({processor == "AARCH64", type});
    return it != kNames.end() ? std::string_view(it->second) : std::string_view();
  }
  // Mach-O keeps its bindings' types with its relocations', by numbers that mean both: no names.
  if (!format.starts_with("Executable and Linking Format")) return {};
  // The relocation handler of the program's processor, whose types the profile names.
  struct Handler {
    std::string_view processor, handler, handler64;
  };
  static constexpr Handler kHandlers[] = {
      {"x86", "X86_32_ElfRelocationHandler", "X86_64_ElfRelocationHandler"},
      {"ARM", "ARM_ElfRelocationHandler", {}},
      {"AARCH64", "AARCH64_ElfRelocationHandler", {}},
      {"MIPS", "MIPS_ElfRelocationHandler", {}},
      {"PowerPC", "PowerPC_ElfRelocationHandler", "PowerPC64_ElfRelocationHandler"},
      {"RISCV", "RISCV_ElfRelocationHandler", {}},
      {"sparc", "SPARC_ElfRelocationHandler", "SPARC64_ElfRelocationHandler"},
      {"SuperH", "SH_ElfRelocationHandler", {}},
      {"SuperH4", "SH_ElfRelocationHandler", {}},
      {"Loongarch", "Loongarch_ElfRelocationHandler", {}},
      {"tricore", "Tricore_ElfRelocationHandler", {}},
      {"Xtensa", "Xtensa_ElfRelocationHandler", {}},
      {"Hexagon", "Hexagon_ElfRelocationHandler", {}},
      {"avr8", "AVR8_ElfRelocationHandler", {}},
      {"avr32", "AVR32_ElfRelocationHandler", {}},
      {"eBPF", "eBPF_ElfRelocationHandler", {}},
      {"NDS32", "NDS32_ElfRelocationHandler", {}},
      {"TI_MSP430", "MSP430_ElfRelocationHandler", {}},
      {"TI_MSP430X", "MSP430X_ElfRelocationHandler", {}},
      {"dsPIC30F", "PIC30_ElfRelocationHandler", {}},
      {"dsPIC33F", "PIC30_ElfRelocationHandler", {}},
      {"dsPIC33E", "PIC30_ElfRelocationHandler", {}},
      {"dsPIC33C", "PIC30_ElfRelocationHandler", {}},
      {"PIC-24E", "PIC30_ElfRelocationHandler", {}},
      {"PIC-24F", "PIC30_ElfRelocationHandler", {}},
      {"PIC-24H", "PIC30_ElfRelocationHandler", {}},
  };
  const auto* its = std::ranges::find(kHandlers, processor, &Handler::processor);
  if (its == std::end(kHandlers)) return {};
  const std::string_view handler = wide && !its->handler64.empty() ? its->handler64 : its->handler;
  for (const compat::ElfRelocationNames& names : program.profile().elf_relocations) {
    if (names.handler != handler) continue;
    const auto it = std::ranges::find(names.types, type, &compat::ElfRelocationName::value);
    return it != names.types.end() ? it->name : std::string_view();
  }
  return {};
}

std::string_view source_id_type_name(int type) {
  static constexpr std::string_view kNames[] = {"NONE", "UNKNOWN", "TIMESTAMP_64", "MD5", "SHA1", "SHA256", "SHA512"};
  return type >= 0 && type < 7 ? kNames[type] : "UNKNOWN";
}

int source_id_length(int type) {
  static constexpr int kLengths[] = {0, 0, 8, 16, 20, 32, 64};
  return type >= 0 && type < 7 ? kLengths[type] : 0;
}

std::string_view comment_kind_name(int kind) {
  static constexpr std::string_view kNames[] = {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"};
  return kind >= 0 && kind < 5 ? kNames[kind] : "EOL";
}

namespace {

/// The civil date of a day count from 1970-01-01, proleptic Gregorian (as LocalDate).
void civil(std::int64_t days, std::int64_t& year, int& month, int& day) {
  days += 719468;
  const std::int64_t era = (days >= 0 ? days : days - 146096) / 146097;
  const std::int64_t doe = days - era * 146097;
  const std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  const std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const std::int64_t mp = (5 * doy + 2) / 153;
  day = static_cast<int>(doy - (153 * mp + 2) / 5 + 1);
  month = static_cast<int>(mp < 10 ? mp + 3 : mp - 9);
  year = yoe + era * 400 + (month <= 2 ? 1 : 0);
}

/// LocalDateTime.ofEpochSecond(secs, 0, UTC).toString(), seconds always shown (as
/// InstantPrinterParser adds them): a year below 1000 padded to four digits, above 9999 signed.
std::string local_date_time(std::int64_t secs) {
  const std::int64_t days = secs >= 0 ? secs / 86400 : (secs - 86399) / 86400;
  const std::int64_t in_day = secs - days * 86400;
  std::int64_t year = 0;
  int month = 0, day = 0;
  civil(days, year, month, day);
  std::string out;
  if (year > -1000 && year < 1000) {
    out = std::format("{}{:04}", year < 0 ? "-" : "", year < 0 ? -year : year);
  } else {
    out = (year > 9999 ? "+" : "") + std::to_string(year);
  }
  return out + std::format("-{:02}-{:02}T{:02}:{:02}:{:02}", month, day, in_day / 3600, in_day / 60 % 60, in_day % 60);
}

}  // namespace

std::string iso_instant(std::int64_t ms) {
  // DateTimeFormatter.ISO_INSTANT's InstantPrinterParser: years beyond 0000-9999 in blocks of
  // ten thousand, put in front of the date in that block.
  std::int64_t secs = ms / 1000;
  int millis = static_cast<int>(ms % 1000);
  if (millis < 0) {
    --secs;
    millis += 1000;
  }
  constexpr std::int64_t k10000Years = 146097LL * 25 * 86400;
  constexpr std::int64_t k0000To1970 = (146097LL * 5 - (30LL * 365 + 7)) * 86400;
  std::string out;
  if (secs >= -k0000To1970) {
    const std::int64_t zero = secs - k10000Years + k0000To1970;
    const std::int64_t hi = (zero >= 0 ? zero / k10000Years : (zero - k10000Years + 1) / k10000Years) + 1;
    const std::int64_t lo = zero - (hi - 1) * k10000Years;
    if (hi > 0) out = "+" + std::to_string(hi);
    out += local_date_time(lo - k0000To1970);
  } else {
    const std::int64_t zero = secs + k0000To1970;
    const std::int64_t hi = zero / k10000Years, lo = zero % k10000Years;
    std::string date = local_date_time(lo - k0000To1970);
    if (hi < 0) {
      if (date.starts_with("-10000-")) {
        date.replace(0, 2, std::to_string(hi - 1));
      } else if (lo == 0) {
        date.insert(0, std::to_string(hi));
      } else {
        date.insert(1, std::to_string(-hi));
      }
    }
    out = date;
  }
  if (millis != 0) out += std::format(".{:03}", millis);
  return out + "Z";
}

std::string SourceFile::id_string() const {
  if (id_type == 0) return {};
  if (id_type == 2 && identifier.size() == 8) {
    std::uint64_t ms = 0;
    for (char c : identifier) ms = (ms << 8) | static_cast<unsigned char>(c);
    return iso_instant(static_cast<std::int64_t>(ms));
  }
  return to_hex(std::as_bytes(std::span(identifier.data(), identifier.size())));
}

Result<SourceFile> SourceFile::make(std::string_view path, int id_type, std::string identifier) {
  if (id_type < 0 || id_type > 6) return fail(Errc::InvalidArgument, "no source file id type " + std::to_string(id_type));
  if (java_char::is_blank(path)) return fail(Errc::InvalidArgument, "pathToValidate cannot be null or blank");
  auto normalized = java_uri::normalized_file_path(path);
  if (!normalized) return fail(Errc::InvalidArgument, "path not valid: " + normalized.error().message);
  if (normalized->ends_with('/')) return fail(Errc::InvalidArgument, "SourceFile URI must represent a file (not a directory)");
  if (normalized->starts_with("/../")) return fail(Errc::InvalidArgument, "path must be absolute after normalization");
  // validateAndCopyIdentifier.
  if (id_type == 0) identifier.clear();
  constexpr std::size_t kMaxIdentifier = 64;  // SourceFileIdType.MAX_LENGTH
  if (identifier.size() > kMaxIdentifier) return fail(Errc::InvalidArgument, "identifier array too long; max is 64");
  const int length = source_id_length(id_type);
  if (length != 0 && static_cast<std::size_t>(length) != identifier.size()) {
    return fail(Errc::InvalidArgument, "identifier array has wrong length for " + std::string(source_id_type_name(id_type)));
  }
  SourceFile f;
  f.path = std::move(*normalized);
  f.id_type = id_type;
  f.identifier = std::move(identifier);
  return f;
}

std::string SourceFile::str() const {
  if (id_type == 0) return path;
  return path + " [" + std::string(source_id_type_name(id_type)) + "=" + id_string() + "]";
}

std::string_view SourceFile::filename() const {
  const std::size_t slash = path.rfind('/');
  return slash == std::string::npos ? std::string_view(path) : std::string_view(path).substr(slash + 1);
}

const MemoryBlock* Program::block_at(Address a) const {
  if (!a.valid()) return nullptr;
  auto it = std::ranges::upper_bound(blocks_, a, {}, &MemoryBlock::start);
  if (it == blocks_.begin()) return nullptr;
  const MemoryBlock& b = *std::prev(it);
  if (b.start.space != a.space || a.offset < b.start.offset || a.offset - b.start.offset >= b.length) return nullptr;
  return &b;
}

std::uint8_t Program::original_byte(Address a) const {
  const MemoryBlock* b = block_at(a);
  if (b == nullptr) return 0;
  const std::uint64_t off = a.offset - b->start.offset;
  for (const SubBlock& s : b->subs) {
    if (off < s.offset || off >= s.offset + s.length) continue;
    if (s.type != SubBlock::FileBytes) return 0;
    auto fb = std::ranges::find(file_bytes_, static_cast<std::int64_t>(s.int_data), &FileBytes::id);
    if (fb == file_bytes_.end()) return 0;
    std::byte v{0};
    if (!read_file_bytes(*fb, static_cast<std::uint64_t>(s.long_data) + (off - s.offset), std::span(&v, 1), false)) return 0;
    return static_cast<std::uint8_t>(v);
  }
  return 0;
}

std::optional<Program::ByteSource> Program::byte_source(Address a) const {
  for (int depth = 0; depth < 8; ++depth) {
    const MemoryBlock* b = block_at(a);
    if (b == nullptr) return std::nullopt;
    const std::uint64_t off = a.offset - b->start.offset;
    const auto s = std::ranges::find_if(b->subs, [&](const SubBlock& x) { return off >= x.offset && off < x.offset + x.length; });
    if (s == b->subs.end()) return std::nullopt;
    if (s->type == SubBlock::FileBytes) {
      const auto fb = std::ranges::find(file_bytes_, static_cast<std::int64_t>(s->int_data), &FileBytes::id);
      if (fb == file_bytes_.end()) return std::nullopt;
      return ByteSource{fb->name, static_cast<std::uint64_t>(fb->file_offset) + static_cast<std::uint64_t>(s->long_data) + (off - s->offset), fb->id};
    }
    if (s->type != SubBlock::ByteMapped && s->type != SubBlock::BitMapped) return std::nullopt;
    // Through the mapping (ByteMappingScheme; a bit-mapped block's byte is its eighth's).
    const Address base = decode(s->long_data);
    if (!base.valid()) return std::nullopt;
    const std::uint64_t in_sub = off - s->offset;
    std::uint64_t from = in_sub / 8;
    if (s->type == SubBlock::ByteMapped) {
      const std::uint64_t mapped = s->int_data == 0 ? 1 : std::max(1, (s->int_data >> 7) & 0x7f);
      const std::uint64_t source = s->int_data == 0 ? 1 : std::max(1, s->int_data & 0x7f);
      from = mapped == 1 && source == 1 ? in_sub : source * (in_sub / mapped) + in_sub % mapped;
    }
    a = Address{base.space, base.offset + from};
  }
  return std::nullopt;  // a mapping that maps itself
}

std::vector<Address> Program::addresses_at_file_offset(std::uint64_t offset, const std::optional<std::string>& file) const {
  std::vector<Address> out;
  for (const FileBytes& fb : file_bytes_) {
    if (file && fb.name != *file) continue;
    if (offset < static_cast<std::uint64_t>(fb.file_offset)) continue;
    const std::uint64_t in_bytes = offset - static_cast<std::uint64_t>(fb.file_offset);
    for (const MemoryBlock& b : blocks_) {
      for (const SubBlock& s : b.subs) {
        if (s.type != SubBlock::FileBytes || static_cast<std::int64_t>(s.int_data) != fb.id) continue;
        const auto start = static_cast<std::uint64_t>(s.long_data);
        if (in_bytes < start || in_bytes - start >= s.length) continue;
        out.push_back(Address{b.start.space, b.start.offset + s.offset + (in_bytes - start)});
      }
    }
  }
  std::ranges::sort(out);
  return out;
}

Result<std::vector<Relocation>> Program::relocations() const {
  std::vector<Relocation> out;
  auto r = scan(*db_, "Relocations", [&](const db::Record& rec) {
    const auto& v = rec.values;  // V6: address, flags, type, values, bytes, symbol name
    Relocation x;
    x.key = rec.key.integer;
    x.address = decode(v.at(0).integer);
    const int flags = static_cast<int>(v.at(1).integer) & 0xff;
    x.status = flags & kRelocationStatusMask;
    const int length = (flags >> kRelocationLengthShift) & kRelocationLengthMask;
    x.type = static_cast<int>(v.at(2).integer);
    x.values = long_array(v.at(3));
    if (!v.at(4).null) {
      const auto& b = v.at(4).bytes;
      x.bytes = std::vector<std::byte>(reinterpret_cast<const std::byte*>(b.data()), reinterpret_cast<const std::byte*>(b.data()) + b.size());
    } else if (x.status == 0 || x.status == 5 || x.status == 6) {  // Status.hasBytes()
      // RelocationManager.getOriginalBytes: one byte at a time; outside memory, zeros.
      const int count = length > 0 ? length : (pointer_size_ > 4 ? 8 : 4);
      std::vector<std::byte> bytes(static_cast<std::size_t>(count), std::byte{0});
      for (int i = 0; i < count; ++i) {
        const Address a{x.address.space, x.address.offset + static_cast<std::uint64_t>(i)};
        if (block_at(a) == nullptr) break;
        bytes[static_cast<std::size_t>(i)] = static_cast<std::byte>(original_byte(a));
      }
      x.bytes = std::move(bytes);
    }
    if (!v.at(5).null) x.symbol = v.at(5).bytes;
    out.push_back(std::move(x));
  });
  if (!r) return std::unexpected(r.error());
  std::ranges::stable_sort(out, [](const Relocation& a, const Relocation& b) { return a.address < b.address; });
  return out;
}

Result<std::vector<SourceFile>> Program::source_files() const {
  std::vector<SourceFile> out;
  auto r = scan(*db_, "SourceFiles", [&](const db::Record& rec) {
    SourceFile f;
    f.id = rec.key.integer;
    f.path = rec.values.at(0).bytes;
    f.id_type = static_cast<int>(rec.values.at(1).integer);
    f.identifier = rec.values.at(2).bytes;
    out.push_back(std::move(f));
  });
  if (!r) return std::unexpected(r.error());
  return out;
}

SourceMapEntry Program::source_map_entry(const db::Record& rec) const {
  SourceMapEntry e;
  e.key = rec.key.integer;
  const auto file_and_line = static_cast<std::uint64_t>(rec.values.at(0).integer);
  e.file_id = static_cast<std::int64_t>(file_and_line >> 32);
  e.line = static_cast<int>(static_cast<std::uint32_t>(file_and_line));
  e.base = decode(rec.values.at(1).integer);
  e.length = static_cast<std::uint64_t>(rec.values.at(2).integer);
  return e;
}

Result<std::vector<SourceMapEntry>> Program::source_map() const {
  std::vector<SourceMapEntry> out;
  auto r = scan(*db_, "SourceMap", [&](const db::Record& rec) { out.push_back(source_map_entry(rec)); });
  if (!r) return std::unexpected(r.error());
  // The base-address index, then primary keys.
  std::ranges::stable_sort(out, [](const SourceMapEntry& a, const SourceMapEntry& b) { return a.base < b.base; });
  return out;
}

Result<std::vector<Comment>> Program::comments(bool memory_only) const {
  std::vector<Comment> out;
  auto r = scan(*db_, "Comments", [&](const db::Record& rec) {
    const Address a = decode(rec.key.integer);
    if (memory_only && block_at(a) == nullptr) return;  // getCommentAddressIterator(memory): memory only
    for (int kind = 0; kind < 5 && static_cast<std::size_t>(kind) < rec.values.size(); ++kind) {
      if (!rec.values[static_cast<std::size_t>(kind)].null) out.push_back({a, kind, rec.values[static_cast<std::size_t>(kind)].bytes});
    }
  });
  if (!r) return std::unexpected(r.error());
  std::ranges::stable_sort(out, [](const Comment& a, const Comment& b) { return a.address < b.address; });
  return out;
}

namespace {

/// Java strings are UTF-16, and history diffs count UTF-16 units.
std::u16string to_utf16(std::string_view s) {
  std::u16string out;
  for (std::size_t i = 0; i < s.size();) {
    const auto b = [&](std::size_t k) { return static_cast<char32_t>(static_cast<unsigned char>(s[i + k])); };
    char32_t cp = b(0);
    std::size_t n = 1;
    if (cp >= 0xf0 && i + 3 < s.size()) {
      cp = ((cp & 0x07) << 18) | ((b(1) & 0x3f) << 12) | ((b(2) & 0x3f) << 6) | (b(3) & 0x3f);
      n = 4;
    } else if (cp >= 0xe0 && i + 2 < s.size()) {
      cp = ((cp & 0x0f) << 12) | ((b(1) & 0x3f) << 6) | (b(2) & 0x3f);
      n = 3;
    } else if (cp >= 0xc0 && i + 1 < s.size()) {
      cp = ((cp & 0x1f) << 6) | (b(1) & 0x3f);
      n = 2;
    }
    if (cp >= 0x10000) {
      cp -= 0x10000;
      out += static_cast<char16_t>(0xd800 + (cp >> 10));
      out += static_cast<char16_t>(0xdc00 + (cp & 0x3ff));
    } else {
      out += static_cast<char16_t>(cp);
    }
    i += n;
  }
  return out;
}

std::string to_utf8(std::u16string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    char32_t cp = s[i];
    if (cp >= 0xd800 && cp < 0xdc00 && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] < 0xe000) {
      cp = 0x10000 + ((cp - 0xd800) << 10) + (s[++i] - 0xdc00);
    }
    if (cp < 0x80) {
      out += static_cast<char>(cp);
    } else if (cp < 0x800) {
      out += static_cast<char>(0xc0 | (cp >> 6));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      out += static_cast<char>(0xe0 | (cp >> 12));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    } else {
      out += static_cast<char>(0xf0 | (cp >> 18));
      out += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    }
  }
  return out;
}

}  // namespace

Result<std::vector<LabelHistoryEntry>> Program::label_history() const {
  // LabelHistoryAdapterV0: address, action, labels, user, date.
  std::vector<LabelHistoryEntry> out;
  auto r = scan(*db_, "Label History", [&](const db::Record& rec) {
    const auto& v = rec.values;
    LabelHistoryEntry h;
    h.address = decode(v.at(0).integer);
    h.action = static_cast<int>(v.at(1).integer);
    if (!v.at(2).null) h.label = v[2].bytes;
    if (!v.at(3).null) h.user = v[3].bytes;
    h.date = v.at(4).integer;
    out.push_back(std::move(h));
  });
  if (!r) return std::unexpected(r.error());
  return out;
}

Result<std::vector<CommentHistoryEntry>> Program::comment_history() const {
  // CommentHistoryAdapterV0: address, type, pos1, pos2, diff text, user, date. An address's
  // records come in key order, which is date order.
  struct Rec {
    int pos1 = 0, pos2 = 0;
    std::optional<std::string> text;
    std::string user;
    std::int64_t date = 0;
  };
  std::map<std::pair<std::int64_t, int>, std::vector<Rec>> groups;
  auto r = scan(*db_, "Comment History", [&](const db::Record& rec) {
    const auto& v = rec.values;
    Rec h;
    h.pos1 = static_cast<int>(v.at(2).integer);
    h.pos2 = static_cast<int>(v.at(3).integer);
    if (!v.at(4).null) h.text = v[4].bytes;
    if (!v.at(5).null) h.user = v[5].bytes;
    h.date = v.at(6).integer;
    groups[{v.at(0).integer, static_cast<int>(v.at(1).integer)}].push_back(std::move(h));
  });
  if (!r) return std::unexpected(r.error());
  if (groups.empty()) return std::vector<CommentHistoryEntry>{};
  std::map<std::int64_t, std::vector<std::optional<std::string>>> current;  // Comments rows by address key
  r = scan(*db_, "Comments", [&](const db::Record& rec) {
    auto& row = current[rec.key.integer];
    for (const auto& v : rec.values) row.push_back(v.null ? std::nullopt : std::optional(v.bytes));
  });
  if (!r) return std::unexpected(r.error());
  std::vector<std::pair<std::string, std::vector<CommentHistoryEntry>>> out;
  for (auto& [key, records] : groups) {
    const Address a = decode(key.first);
    if (!a.valid()) continue;
    // CodeManager.getCommentHistory: from the current comment back, one version per date,
    // each step undoing that date's diffs (StringDiffUtils.applyDiffs).
    // Its getComment: the address's row's comment of the kind, which may be null, or "" where the
    // address has no row at all.
    std::u16string comment;
    bool absent = false;
    if (auto it = current.find(key.first); it != current.end()) {
      const auto k = static_cast<std::size_t>(key.second);
      if (k < it->second.size() && it->second[k]) {
        comment = to_utf16(*it->second[k]);
      } else {
        absent = true;
      }
    }
    std::vector<CommentHistoryEntry> versions;
    while (!records.empty()) {
      const std::int64_t date = records.back().date;
      std::size_t first = records.size();
      while (first > 0 && records[first - 1].date == date) --first;
      versions.push_back({a, key.second, static_cast<int>(versions.size()), records.back().user, date, to_utf8(comment), versions.empty() && absent});
      if (records[first].pos1 < 0) {
        comment = records[first].text ? to_utf16(*records[first].text) : std::u16string();
      } else {
        std::u16string buf;
        std::size_t pos = 0;
        for (std::size_t i = first; i < records.size(); ++i) {
          const Rec& d = records[i];
          const auto start = static_cast<std::size_t>(d.pos1);
          if (start > pos) {
            buf += comment.substr(pos, start - pos);
            pos = start;
          }
          if (d.text) {
            buf += to_utf16(*d.text);
          } else {
            pos = static_cast<std::size_t>(d.pos2);
          }
        }
        if (pos < comment.size()) buf += comment.substr(pos);
        comment = std::move(buf);
      }
      records.resize(first);
    }
    out.emplace_back(a.str() + "/" + std::to_string(key.second), std::move(versions));
  }
  std::ranges::stable_sort(out, {}, &decltype(out)::value_type::first);
  std::vector<CommentHistoryEntry> flat;
  for (auto& [k, v] : out) flat.insert(flat.end(), std::make_move_iterator(v.begin()), std::make_move_iterator(v.end()));
  return flat;
}

Result<std::vector<Bookmark>> Program::bookmarks() const {
  std::map<std::int64_t, std::string> types;
  if (auto r = scan(*db_, "Bookmark Types", [&](const db::Record& rec) { types[rec.key.integer] = rec.values.at(0).bytes; }); !r) {
    return std::unexpected(r.error());
  }
  std::vector<Bookmark> out;
  for (const auto& [id, type] : types) {
    // BookmarkDBAdapterV3: one table per type, "Bookmarks<type id>": address, category, comment.
    auto r = scan(*db_, "Bookmarks" + std::to_string(id), [&](const db::Record& rec) {
      out.push_back({decode(rec.values.at(0).integer), type, rec.values.at(1).bytes, rec.values.at(2).bytes});
    });
    if (!r) return std::unexpected(r.error());
  }
  return out;
}

Result<std::vector<Equate>> Program::equates() const {
  std::vector<Equate> out;
  std::map<std::int64_t, std::size_t> by_id;
  if (auto r = scan(*db_, "Equates", [&](const db::Record& rec) {
        by_id[rec.key.integer] = out.size();
        out.push_back({rec.key.integer, rec.values.at(0).bytes, rec.values.at(1).integer, {}});
      });
      !r) {
    return std::unexpected(r.error());
  }
  // V1: equate id, address, operand index, varnode hash.
  if (auto r = scan(*db_, "Equate References", [&](const db::Record& rec) {
        auto it = by_id.find(rec.values.at(0).integer);
        if (it == by_id.end()) return;
        out[it->second].refs.push_back({rec.key.integer, decode(rec.values.at(1).integer), static_cast<int>(rec.values.at(2).integer), static_cast<std::uint64_t>(rec.values.at(3).integer)});
      });
      !r) {
    return std::unexpected(r.error());
  }
  return out;
}

Result<std::vector<FunctionTag>> Program::function_tags() const {
  std::vector<FunctionTag> out;
  auto r = scan(*db_, "Function Tags", [&](const db::Record& rec) {
    out.push_back({rec.key.integer, rec.values.at(0).bytes, rec.values.at(1).bytes});
  });
  if (!r) return std::unexpected(r.error());
  return out;
}

std::string_view property_kind_name(PropertyValue::Kind kind) {
  static constexpr std::string_view kNames[] = {"int", "long", "string", "void", "object"};
  return kind >= 0 && kind < 5 ? kNames[kind] : "object";
}

Result<std::vector<PropertyMapInfo>> Program::property_maps() const {
  std::vector<PropertyMapInfo> out;
  auto r = scan(*db_, "Properties", [&](const db::Record& rec) {
    PropertyMapInfo m;
    m.name = rec.key.bytes;
    m.kind = static_cast<PropertyValue::Kind>(rec.values.at(0).integer);
    if (m.kind < PropertyValue::Int || m.kind > PropertyValue::Object) m.kind = PropertyValue::Object;
    if (m.kind == PropertyValue::Object && rec.values.size() > 1 && !rec.values[1].null) m.class_name = rec.values[1].bytes;
    out.push_back(std::move(m));
  });
  if (!r) return std::unexpected(r.error());
  for (PropertyMapInfo& m : out) {
    if (const db::TableInfo* t = db_->find_table("Property Map - " + m.name)) m.count = static_cast<std::size_t>(t->record_count);
  }
  std::ranges::sort(out, {}, &PropertyMapInfo::name);
  return out;
}

Result<std::vector<PropertyValue>> Program::property_values() const {
  // DBPropertyMapManager: "Properties" maps each name to its type; the values live in
  // "Property Map - <name>", keyed by address, with one value column (none for void maps).
  // An object map's values are Saveables, columns their class decides (ObjectStorageAdapterDB):
  // they're listed by address with the class's name. A type Ghidra doesn't know is kept as an
  // UnsupportedMapDB, its addresses listed with no value, never a failure to open.
  struct Map {
    std::string name;
    PropertyValue::Kind kind;
    std::string class_name;
  };
  std::vector<Map> maps;
  auto r = scan(*db_, "Properties", [&](const db::Record& rec) {
    auto kind = static_cast<PropertyValue::Kind>(rec.values.at(0).integer);
    std::string class_name;
    if (kind == PropertyValue::Object && rec.values.size() > 1 && !rec.values[1].null) class_name = rec.values[1].bytes;
    if (kind < PropertyValue::Int || kind > PropertyValue::Object) kind = PropertyValue::Object;
    maps.push_back({rec.key.bytes, kind, std::move(class_name)});
  });
  if (!r) return std::unexpected(r.error());
  std::ranges::sort(maps, {}, &Map::name);
  std::vector<PropertyValue> out;
  for (const auto& [name, kind, class_name] : maps) {
    std::vector<PropertyValue> values;
    r = scan(*db_, "Property Map - " + name, [&](const db::Record& rec) {
      PropertyValue v;
      v.map = name;
      v.kind = kind;
      v.address = decode(rec.key.integer);
      if (!v.address.valid()) return;
      if (kind == PropertyValue::Object) {
        v.class_name = class_name;
      } else if (kind == PropertyValue::String) {
        v.text = rec.values.at(0).bytes;
      } else if (kind != PropertyValue::Void) {
        v.number = rec.values.at(0).integer;
      }
      values.push_back(std::move(v));
    });
    if (!r) return std::unexpected(r.error());
    std::ranges::stable_sort(values, {}, &PropertyValue::address);
    std::ranges::move(values, std::back_inserter(out));
  }
  return out;
}

Result<std::vector<ColorRange>> Program::color_ranges() const {
  // IntRangeMapDB: "Range Map - IntMap - <name>", keyed by the range's start.
  std::vector<ColorRange> out;
  const db::TableInfo* table = db_->find_table("Range Map - IntMap - LISTING_COLOR");
  if (table == nullptr) return out;
  auto r = db_->scan(*table, [&](const db::Record& rec) {
    const Address first = decode(rec.key.integer), last = decode(rec.values.at(0).integer);
    if (first.valid() && last.valid()) out.push_back({first, last, static_cast<std::int32_t>(rec.values.at(1).integer)});
    return true;
  });
  if (!r) return std::unexpected(r.error());
  std::ranges::stable_sort(out, {}, &ColorRange::first);
  return out;
}

Result<AddressSet> Program::address_set_map(std::string_view name) const {
  AddressSet out;
  auto r = scan(*db_, "Range Map - AddressSet - " + std::string(name), [&](const db::Record& rec) {
    const Address first = decode(rec.key.integer), last = decode(rec.values.at(0).integer);
    if (first.valid() && last.valid()) out.add(first, last);
  });
  if (!r) return std::unexpected(r.error());
  return out;
}

Result<std::vector<RegisterContext>> Program::register_context() const {
  // ProgramRegisterContextDB: one AddressRangeMapDB per base register, "Range Map -
  // Register_<name>" (key = range start; the range end and the value: mask, then value).
  struct Stored {
    Address first, last;
    std::vector<std::uint8_t> bytes;
  };
  constexpr std::string_view kPrefix = "Range Map - Register_";
  std::map<int, std::vector<Stored>> stored;  // by base register index
  for (const auto& table : db_->tables()) {
    if (table.is_index() || !table.name.starts_with(kPrefix)) continue;
    const Register* reg = registers_.find(std::string_view(table.name).substr(kPrefix.size()));
    if (reg == nullptr || !registers_.is_base(*reg)) continue;
    std::vector<Stored> ranges;
    auto r = db_->scan(table, [&](const db::Record& rec) {
      Stored s{decode(rec.key.integer), decode(rec.values.at(0).integer), {}};
      if (s.first.valid() && s.last.valid() && !rec.values.at(1).null) {
        s.bytes.assign(rec.values[1].bytes.begin(), rec.values[1].bytes.end());
        ranges.push_back(std::move(s));
      }
      return true;
    });
    if (!r) return std::unexpected(r.error());
    std::ranges::stable_sort(ranges, {}, &Stored::first);
    stored[reg->base] = std::move(ranges);
  }
  const auto default_at = [&](const Register& reg, Address a) { return default_context(reg, a); };
  std::vector<RegisterContext> out;
  for (const Register& reg : registers_.all()) {
    auto it = stored.find(reg.base);
    if (it == stored.end()) continue;
    RegisterContext rc{reg.name, {}};
    for (const Stored& s : it->second) {
      const RegisterValue value(reg, registers_.base(reg), s.bytes);
      if (!value.has_any_value()) continue;
      RegisterValue v = value;
      if (!value.has_value()) {
        if (auto d = default_at(reg, s.first)) v = d->combine(value);
      }
      if (!v.has_any_value()) continue;
      rc.ranges.push_back({s.first, s.last, v.unsigned_hex()});
    }
    if (!rc.ranges.empty()) out.push_back(std::move(rc));
  }
  std::ranges::stable_sort(out, {}, &RegisterContext::name);
  return out;
}

bool Program::has_context_default(const Register& reg) const {
  return std::ranges::any_of(context_defaults_, [&](const ContextDefault& d) { return d.reg->base == reg.base; });
}

std::optional<RegisterValue> Program::default_context(const Register& reg, Address a) const {
  // Every setting over the address, later ones winning, flattened when the program loaded;
  // overlays take their base space's.
  if (a.space->is_overlay()) a.space = a.space->overlay_base;
  const auto found = std::ranges::partition_point(
      context_defaults_, [&](const ContextDefault& d) { return context_default_below(d, reg.base, a.space, a.offset); });
  if (found == context_defaults_.end() || found->reg->base != reg.base || found->space != a.space || a.offset < found->first) return std::nullopt;
  return RegisterValue(reg, registers_.base(reg), found->value.bytes());
}

Result<std::vector<ProgramTree>> Program::program_trees() const {
  struct Row {
    std::int64_t id, modification;
    std::string name;
  };
  std::vector<Row> ids;
  if (auto r = scan(*db_, "Trees", [&](const db::Record& rec) { ids.push_back({rec.key.integer, rec.values.at(1).integer, rec.values.at(0).bytes}); }); !r) {
    return std::unexpected(r.error());
  }
  std::vector<ProgramTree> out;
  for (const auto& [id, modification, name] : ids) {
    const std::string n = std::to_string(id);
    ProgramTree t;
    t.id = id;
    t.name = name;
    t.modification = modification;
    struct Child {
      std::int64_t child;
      std::int32_t order;
    };
    std::map<std::int64_t, std::vector<Child>> children;
    auto r = scan(*db_, "Module Table" + n, [&](const db::Record& rec) {
      t.modules[rec.key.integer] = rec.values.at(0).bytes;
      if (!rec.values.at(1).null) t.comments[rec.key.integer] = rec.values.at(1).bytes;
      t.child_counts[rec.key.integer] = static_cast<int>(rec.values.at(2).integer);
    });
    if (r) {
      r = scan(*db_, "Fragment Table" + n, [&](const db::Record& rec) {
        t.fragments[rec.key.integer] = rec.values.at(0).bytes;
        if (!rec.values.at(1).null) t.comments[-rec.key.integer] = rec.values.at(1).bytes;
      });
    }
    if (r) {
      r = scan(*db_, "Parent/Child Relationships" + n, [&](const db::Record& rec) {
        children[rec.values.at(0).integer].push_back({rec.values.at(1).integer, static_cast<std::int32_t>(rec.values.at(2).integer)});
      });
    }
    if (r) {
      // AddressRangeMapDB: key = range start, then the range end and the fragment id.
      r = scan(*db_, "Range Map - Fragment Addresses" + n, [&](const db::Record& rec) {
        t.ranges[rec.values.at(1).integer].emplace_back(decode(rec.key.integer), decode(rec.values.at(0).integer));
      });
    }
    if (!r) return std::unexpected(r.error());
    for (auto& [parent, list] : children) {
      std::ranges::stable_sort(list, {}, &Child::order);
      for (const Child& c : list) t.children[parent].push_back(c.child);
    }
    for (auto& [_, rs] : t.ranges) {
      std::ranges::sort(rs);
      std::vector<std::pair<Address, Address>> merged;
      for (const auto& x : rs) {
        if (!merged.empty() && merged.back().second.space == x.first.space &&
            (x.first.offset <= merged.back().second.offset || x.first.offset == merged.back().second.offset + 1)) {
          if (merged.back().second < x.second) merged.back().second = x.second;
        } else {
          merged.push_back(x);
        }
      }
      rs = std::move(merged);
    }
    out.push_back(std::move(t));
  }
  return out;
}

Result<std::vector<TreeFragment>> Program::tree_fragments() const {
  auto trees = program_trees();
  if (!trees) return std::unexpected(trees.error());
  std::ranges::stable_sort(*trees, {}, &ProgramTree::name);
  std::vector<TreeFragment> out;
  for (ProgramTree& t : *trees) {
    std::function<void(std::int64_t, const std::string&, int)> walk = [&](std::int64_t module, const std::string& path, int depth) {
      if (depth > 256) return;
      for (const std::int64_t child : t.children[module]) {
        if (child < 0) {
          out.push_back({t.name, path + t.fragments[-child], t.ranges[-child]});
        } else {
          walk(child, path + t.modules[child] + "/", depth + 1);
        }
      }
    };
    walk(0, "/", 0);
  }
  return out;
}

}  // namespace geryon::program
