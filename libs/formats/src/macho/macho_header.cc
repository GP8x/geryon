#include "geryon/formats/macho/macho_header.hh"

#include <array>
#include <cstdio>
#include <utility>

#include "geryon/formats/coff/archive.hh"

namespace geryon::formats::macho {

namespace {

constexpr std::uint32_t kMagic = 0xfeedfaceU, kCigam = 0xcefaedfeU, kMagic64 = 0xfeedfacfU, kCigam64 = 0xcffaedfeU;
constexpr std::int32_t kMaxLoadCommands = 32'768;  // MachHeader.MAX_LOAD_COMMANDS

/// A BinaryReader with a position, as Java's readNext* use.
class Cursor {
 public:
  Cursor(const ByteProvider& provider, bool little, std::uint64_t at) : r_(provider, little), at_(at) {}
  [[nodiscard]] std::uint64_t at() const { return at_; }
  void seek(std::uint64_t at) { at_ = at; }
  std::uint8_t u8() { return r_.u8(at_++); }
  std::int8_t s8() { return static_cast<std::int8_t>(u8()); }
  std::int16_t s16() {
    const auto v = r_.s16(at_);
    at_ += 2;
    return v;
  }
  std::int32_t s32() {
    const auto v = r_.s32(at_);
    at_ += 4;
    return v;
  }
  std::uint32_t u32() { return static_cast<std::uint32_t>(s32()); }
  std::uint64_t u64() {
    const auto v = r_.u64(at_);
    at_ += 8;
    return v;
  }
  /// readNextAsciiString(n): n bytes, trailing nulls dropped.
  std::string fixed(int n) {
    const std::vector<std::byte> b = r_.bytes(at_, static_cast<std::uint64_t>(n));  // one read, as readByteArray's
    at_ += static_cast<std::uint64_t>(n);
    std::string s(reinterpret_cast<const char*>(b.data()), b.size());
    while (!s.empty() && s.back() == '\0') s.pop_back();
    return s;
  }
  /// readAsciiString(index): to the terminator, the bytes as they are. Nothing there, or no
  /// terminator before the end, is readUntilNullTerm's EOFException.
  [[nodiscard]] std::string terminated(std::uint64_t at) const {
    std::string s;
    for (std::uint64_t pos = at;; ++pos) {
      if (!r_.valid_index(pos)) {
        char from[24], to[24];
        std::snprintf(from, sizeof from, "%llx", static_cast<unsigned long long>(at));
        std::snprintf(to, sizeof to, "%llx", static_cast<unsigned long long>(pos));
        throw JavaIoError("java.io.EOFException", s.empty() ? "Attempted to read string at 0x" + std::string(from)
                                                     : "Unterminated string at 0x" + std::string(from) + "..0x" + std::string(to));
      }
      const std::uint8_t c = r_.u8(pos);
      if (c == 0) break;
      s += static_cast<char>(c);
    }
    return s;
  }
  /// LEB128.read at the position: what doesn't fit a long is an IoError.
  std::int64_t leb(bool is_signed) {
    std::uint64_t value = 0;
    int shift = 0;
    std::uint8_t b = 0;
    for (;;) {
      b = u8();
      if (shift == 70 || (!is_signed && shift == 63 && b > 1)) throw IoError("Unsupported LEB128 value, too large to fit in 64bit java long variable");
      if (shift < 64) value |= static_cast<std::uint64_t>(b & 0x7f) << shift;
      shift += 7;
      if ((b & 0x80) == 0) break;
    }
    if (is_signed && shift < 64 && (b & 0x40) != 0) value |= ~std::uint64_t{0} << shift;
    return static_cast<std::int64_t>(value);
  }
  /// readNextUnsignedVarIntExact(LEB128::unsigned).
  std::int32_t uleb_int() {
    const std::int64_t v = leb(false);
    if (v < 0 || v > INT32_MAX) throw IoError("Value out of range for positive java 32 bit unsigned int");
    return static_cast<std::int32_t>(v);
  }

  /// LEB128Info.unsigned at the position.
  Leb128 uleb(std::int64_t base) {
    Leb128 l;
    l.offset = static_cast<std::int64_t>(at_) - base;
    int shift = 0;
    for (;;) {
      const std::uint8_t b = u8();
      ++l.length;
      if (shift < 64) l.value |= static_cast<std::uint64_t>(b & 0x7f) << shift;
      shift += 7;
      if ((b & 0x80) == 0) break;
    }
    return l;
  }

 private:
  BinaryReader r_;
  std::uint64_t at_ = 0;
};

/// RebaseTable: its opcodes' places, and its errors (a count past the limit; an opcode Java has
/// no enum for, whose switch throws).
OpcodeTable rebase_table(const ByteProvider& provider, bool little, std::uint64_t base, std::uint64_t size) {
  constexpr std::int32_t kCountLimit = 100'000;
  OpcodeTable t;
  Cursor c(provider, little, base);
  const auto here = [&]() { return static_cast<std::int64_t>(c.at() - base); };
  while (c.at() < base + size) {
    t.opcodes.push_back(here());
    const std::uint8_t b = c.u8();
    switch (b & 0xf0) {
      case 0x00: return t;  // DONE
      case 0x10:            // SET_TYPE_IMM
      case 0x40:            // ADD_ADDR_IMM_SCALED
      case 0x50:            // DO_REBASE_IMM_TIMES
        break;
      case 0x20:  // SET_SEGMENT_AND_OFFSET_ULEB
      case 0x30:  // ADD_ADDR_ULEB
      case 0x70:  // DO_REBASE_ADD_ADDR_ULEB
        t.ulebs.push_back(here());
        (void)c.uleb_int();
        break;
      case 0x60: {  // DO_REBASE_ULEB_TIMES
        t.ulebs.push_back(here());
        if (c.uleb_int() > kCountLimit) throw IoError("REBASE_OPCODE count exceeds limit");
        break;
      }
      case 0x80: {  // DO_REBASE_ULEB_TIMES_SKIPPING_ULEB
        t.ulebs.push_back(here());
        if (c.uleb_int() > kCountLimit) throw IoError("REBASE_OPCODE count exceeds limit");
        t.ulebs.push_back(here());
        (void)c.uleb_int();
        break;
      }
      default: throw IoError("unknown rebase opcode");
    }
  }
  return t;
}

/// BindingTable: each binding as the opcodes leave it when they bind, with the places of the
/// opcodes, LEB128s and strings.
BindingTable binding_table(const ByteProvider& provider, bool little, std::uint64_t base, std::uint64_t size, bool lazy, int pointer_size) {
  constexpr std::int64_t kCountLimit = 100'000;
  BindingTable t;
  Cursor c(provider, little, base);
  const auto here = [&]() { return static_cast<std::int64_t>(c.at() - base); };
  const auto ptr = static_cast<std::uint64_t>(pointer_size);
  Binding b;
  while (c.at() < base + size) {
    t.opcodes.push_back(here());
    const std::uint8_t byte = c.u8();
    const int immediate = byte & 0x0f;
    switch (byte & 0xf0) {
      case 0x00:  // DONE: the end, but lazy tables keep on
        if (lazy) break;
        return t;
      case 0x10: b.library_ordinal = immediate; break;  // SET_DYLIB_ORDINAL_IMM
      case 0x20:                                        // SET_DYLIB_ORDINAL_ULEB
        t.ulebs.push_back(here());
        b.library_ordinal = c.uleb_int();
        break;
      case 0x30:  // SET_DYLIB_SPECIAL_IMM: the special ordinals are negative
        b.library_ordinal = immediate == 0 ? 0 : static_cast<std::int8_t>(0xf0 | immediate);
        break;
      case 0x40: {  // SET_SYMBOL_TRAILING_FLAGS_IMM
        t.strings.push_back(here());
        std::string name = c.terminated(c.at());
        c.seek(c.at() + name.size() + 1);
        b.symbol = std::move(name);
        b.weak = (immediate & 0x1) != 0;
        break;
      }
      case 0x50: b.type = immediate; break;  // SET_TYPE_IMM
      case 0x60:                             // SET_ADDEND_SLEB
        t.slebs.push_back(here());
        b.addend = c.leb(true);
        break;
      case 0x70:  // SET_SEGMENT_AND_OFFSET_ULEB
        t.ulebs.push_back(here());
        b.segment_offset = static_cast<std::uint64_t>(c.leb(false));
        b.segment_index = immediate;
        break;
      case 0x80:  // ADD_ADDR_ULEB
        t.ulebs.push_back(here());
        b.segment_offset += static_cast<std::uint64_t>(c.leb(false));
        break;
      case 0x90:  // DO_BIND
        t.bindings.push_back(b);
        if (!t.threaded) b.segment_offset += ptr;
        break;
      case 0xa0:  // DO_BIND_ADD_ADDR_ULEB
        t.bindings.push_back(b);
        t.ulebs.push_back(here());
        b.segment_offset += static_cast<std::uint64_t>(c.leb(false)) + ptr;
        break;
      case 0xb0:  // DO_BIND_ADD_ADDR_IMM_SCALED
        t.bindings.push_back(b);
        b.segment_offset += static_cast<std::uint64_t>(immediate) * ptr + ptr;
        break;
      case 0xc0: {  // DO_BIND_ULEB_TIMES_SKIPPING_ULEB
        t.ulebs.push_back(here());
        const std::int64_t count = c.leb(false);
        if (count < 0 || count > kCountLimit) throw IoError("BIND_OPCODE count exceeds limit");
        t.ulebs.push_back(here());
        const auto skip = static_cast<std::uint64_t>(c.leb(false));
        for (std::int64_t i = 0; i < count; ++i) {
          t.bindings.push_back(b);
          b.segment_offset += skip + ptr;
        }
        break;
      }
      case 0xd0:  // THREADED
        if (immediate == 0x00) {  // SET_BIND_ORDINAL_TABLE_SIZE_ULEB
          t.ulebs.push_back(here());
          const std::int64_t n = c.leb(false);
          if (n < INT32_MIN || n > INT32_MAX) throw IoError("Value out of range for java 32 bit signed int");
          if (n < 0) throw IoError("Illegal Capacity");
          t.threaded.emplace();
        } else if (immediate == 0x01) {  // APPLY
          if (!t.threaded) throw IoError("threaded bind with no table");
          t.threaded->push_back(b);
        } else {
          Binding unknown = b;
          unknown.unknown_opcode = byte;
          t.bindings.push_back(std::move(unknown));
          return t;
        }
        break;
      default: throw IoError("unknown bind opcode");
    }
  }
  return t;
}

/// ExportTrie: breadth-first from the root, each node once, its terminal's export and its
/// children's names, with where each ULEB128 and string is.
ExportTrie export_trie(const ByteProvider& provider, bool little, std::uint64_t base) {
  ExportTrie t;
  struct Node {
    std::string name;
    std::int64_t offset = 0;
  };
  Cursor c(provider, little, base);
  const auto here = [&]() { return static_cast<std::int64_t>(c.at() - base); };
  const auto exact = [&]() {  // readNextUnsignedVarIntExact
    const Leb128 l = c.uleb(0);
    if (l.value > 0x7fffffffULL) throw IoError("LEB128 value out of range for int");
    return static_cast<std::int64_t>(l.value);
  };
  const auto parse = [&](const std::string& name, std::int64_t offset) {
    std::vector<Node> children;
    c.seek(base + static_cast<std::uint64_t>(offset));
    t.ulebs.push_back(here());
    const std::int64_t terminal = exact();
    const std::uint64_t children_at = c.at() + static_cast<std::uint64_t>(terminal);
    if (terminal != 0) {
      ExportEntry e;
      e.name = name;
      t.ulebs.push_back(here());
      e.flags = c.uleb(0).value;
      if ((e.flags & 0x08) != 0) {
        t.ulebs.push_back(here());
        e.other = c.uleb(0).value;  // the dylib's ordinal
        t.strings.push_back(here());
        e.import_name = c.terminated(c.at());
        c.seek(c.at() + e.import_name->size() + 1);
      } else {
        t.ulebs.push_back(here());
        e.address = c.uleb(0).value;
        if ((e.flags & 0x10) != 0) {
          t.ulebs.push_back(here());
          e.other = c.uleb(0).value;
        }
      }
      t.exports.push_back(std::move(e));
    }
    c.seek(children_at);
    t.ulebs.push_back(here());
    const std::int64_t count = exact();
    for (std::int64_t i = 0; i < count; ++i) {
      t.strings.push_back(here());
      Node child;
      child.name = c.terminated(c.at());
      c.seek(c.at() + child.name.size() + 1);
      t.ulebs.push_back(here());
      child.offset = exact();
      children.push_back(std::move(child));
    }
    return children;
  };
  std::vector<std::int64_t> visited{0};
  std::vector<Node> remaining = parse("", 0);
  for (std::size_t i = 0; i < remaining.size(); ++i) {
    const Node parent = remaining[i];
    if (std::ranges::find(visited, parent.offset) != visited.end()) continue;
    visited.push_back(parent.offset);
    for (Node& child : parse(parent.name, parent.offset)) remaining.push_back({parent.name + child.name, child.offset});
  }
  return t;
}

/// DyldChainedFixupHeader's constructor, from `base` (the command's dataoff).
ChainedFixups chained_fixups(const ByteProvider& provider, bool little, std::uint64_t base) {
  ChainedFixups f;
  Cursor c(provider, little, base);
  f.version = c.u32();
  f.starts_offset = c.u32();
  f.imports_offset = c.u32();
  f.symbols_offset = c.u32();
  f.imports_count = c.u32();
  f.imports_format = c.s32();
  f.symbols_format = c.s32();
  // DyldChainedStartsInImage.
  const std::uint64_t starts = base + f.starts_offset;
  c.seek(starts);
  f.seg_count = c.s32();
  if (f.seg_count < 0 || c.at() + static_cast<std::uint64_t>(f.seg_count) * 4 - 1 >= provider.length()) {
    throw IoError("dyld_chained_starts_in_image.seg_count is too large: " + std::to_string(f.seg_count));
  }
  for (std::int32_t i = 0; i < f.seg_count; ++i) f.seg_info_offset.push_back(c.s32());
  for (const std::int32_t offset : f.seg_info_offset) {
    if (offset == 0) continue;
    c.seek(starts + static_cast<std::uint32_t>(offset));
    ChainedStartsInSegment s;
    s.size = c.s32();
    s.page_size = static_cast<std::uint16_t>(c.s16());
    s.pointer_format = static_cast<std::uint16_t>(c.s16());
    s.segment_offset = c.u64();
    s.max_valid_pointer = c.s32();
    s.page_count = c.s16();
    for (int i = 0; i < s.page_count; ++i) s.page_starts.push_back(static_cast<std::uint16_t>(c.s16()));
    f.starts.push_back(std::move(s));
  }
  // DyldChainedImports, then their names.
  c.seek(base + f.imports_offset);
  for (std::uint32_t i = 0; i < f.imports_count; ++i) {
    ChainedImport im;
    switch (f.imports_format) {
      case 1:
      case 2: {
        const std::int32_t v = c.s32();
        const int ordinal = v & 0xff;
        im.lib_ordinal = ordinal > 0xf0 ? static_cast<std::int8_t>(ordinal) : ordinal;
        im.weak = ((v >> 8) & 1) == 1;
        im.name_offset = static_cast<std::uint32_t>((v >> 9) & 0x7fffff);
        if (f.imports_format == 2) im.addend = c.s32();
        break;
      }
      case 3: {
        const std::uint64_t v = c.u64();
        const int ordinal = static_cast<int>(v & 0xffff);
        im.lib_ordinal = ordinal > 0xfff0 ? static_cast<std::int16_t>(ordinal) : ordinal;
        im.weak = ((v >> 16) & 1) == 1;
        im.name_offset = (v >> 32) & 0xffffffffULL;
        im.addend = static_cast<std::int64_t>(c.u64());
        break;
      }
      default: throw IoError("Bad Chained import format: " + std::to_string(f.imports_format));
    }
    f.imports.push_back(std::move(im));
  }
  for (ChainedImport& im : f.imports) im.name = c.terminated(base + f.symbols_offset + im.name_offset);
  return f;
}

/// CodeSignatureBlobParser.parse, big-endian from `at`.
CodeSignatureBlob signature_blob(const ByteProvider& provider, std::uint64_t at, int depth = 0) {
  if (depth > 16) throw IoError("code signature blobs nested too deep");
  Cursor c(provider, false, at);
  CodeSignatureBlob b;
  b.magic = c.u32();
  b.length = c.u32();
  if (b.magic == 0xfade0cc0U) {  // CSMAGIC_EMBEDDED_SIGNATURE
    b.kind = CodeSignatureBlob::Kind::Super;
    const std::int32_t count = c.s32();
    for (std::int32_t i = 0; i < count; ++i) {
      const std::int32_t type = c.s32();
      b.index.emplace_back(type, c.u32());
    }
    for (const auto& [type, offset] : b.index) b.blobs.push_back(signature_blob(provider, at + offset, depth + 1));
  } else if (b.magic == 0xfade0c02U) {  // CSMAGIC_CODEDIRECTORY
    b.kind = CodeSignatureBlob::Kind::CodeDirectory;
    b.version = c.s32();
    (void)c.s32();  // flags
    b.hash_offset = c.s32();
    b.ident_offset = c.s32();
    (void)c.s32();  // nSpecialSlots
    b.n_code_slots = c.s32();
    (void)c.s32();  // codeLimit
    b.hash_size = c.u8();
    for (int i = 0; i < 3; ++i) (void)c.u8();
    (void)c.s32();  // spare2
    if (b.version >= 0x20100) (void)c.s32();
    if (b.version >= 0x20200) b.team_offset = c.s32();
    if (b.version >= 0x20300) {
      (void)c.s32();
      (void)c.u64();
    }
    if (b.version >= 0x20400) {
      for (int i = 0; i < 3; ++i) (void)c.u64();
    }
    if (b.version >= 0x20500) {
      (void)c.s32();
      (void)c.s32();
    }
    if (b.version >= 0x20600) {
      (void)c.u8();
      (void)c.u8();
      (void)c.s16();
      (void)c.s32();
      (void)c.s32();
    }
  }
  return b;
}

/// LoadCommand.checkCount, for the command class `type`.
std::uint32_t count(std::uint32_t n, std::string_view type) {
  if (n > 0x7fffffffU) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%x", n);
    throw IoError("Count value 0x" + std::string(buf) + " in " + std::string(type) + " is greater than Integer.MAX_VALUE");
  }
  return n;
}

/// SegmentCommand.getVMaddress: a kernel cache's chained-fixup address made canonical.
std::uint64_t canonical_vmaddr(std::uint64_t vmaddr) {
  return (vmaddr & 0xfff000000000ULL) == 0xfff000000000ULL ? vmaddr | 0xffff000000000000ULL : vmaddr;
}

RelocationInfo relocation(Cursor& c, bool little) {
  const std::int32_t i1 = c.s32(), i2 = c.s32();
  RelocationInfo r;
  if (!little && (i1 & 0x00000001) != 0) {
    r.scattered = 1;
    r.pcrel = (i1 >> 1) & 0x1;
    r.length = (i1 >> 2) & 0x3;
    r.type = (i1 >> 4) & 0xf;
    r.address = (i1 >> 8) & 0xffffff;
    r.external = 1;
    r.value = i2;
  } else if ((static_cast<std::uint32_t>(i1) & 0x80000000U) != 0) {
    r.scattered = 1;
    r.external = 1;
    r.address = i1 & 0xffffff;
    r.type = (i1 >> 24) & 0xf;
    r.length = (i1 >> 28) & 0x3;
    r.pcrel = (i1 >> 30) & 0x1;
    r.value = i2;
  } else {
    r.address = i1;
    r.value = i2 & 0xffffff;
    r.pcrel = (i2 >> 24) & 0x1;
    r.length = (i2 >> 25) & 0x3;
    r.external = (i2 >> 27) & 0x1;
    r.type = (i2 >> 28) & 0xf;
  }
  return r;
}

/// Memory.isValidMemoryBlockName, and not blank.
bool valid_name(const std::string& s) {
  if (s.empty()) return false;
  bool blank = true;
  for (const char c : s) {
    const auto u = static_cast<unsigned char>(c);
    if (u < 0x20 || u >= 0x7f) return false;
    blank = blank && (c == ' ' || c == '\t');
  }
  return !blank;
}

}  // namespace

std::vector<std::int64_t> RelocationInfo::values() const {
  const auto u = [](std::int32_t v) { return static_cast<std::int64_t>(static_cast<std::uint32_t>(v)); };
  return {0, u(address), u(value), u(pcrel), u(length), u(external), u(type)};
}

bool Section::write() const {
  if (sectname.starts_with("__got")) return true;
  return segname != "__TEXT" && segname != "__TEXT_EXEC" && segname != "__PRELINK_TEXT" && sectname != "__const";
}

bool Section::execute() const {
  if (sectname == "__text" || segname == "__TEXT_EXEC") return true;
  return (attributes() & S_ATTR_PURE_INSTRUCTIONS) != 0 || (attributes() & S_ATTR_SOME_INSTRUCTIONS) != 0;
}

std::string load_command_name(std::uint32_t type) {
  // In LoadCommandTypes' declaration order, as getDeclaredFields gives them.
  static constexpr std::pair<std::uint32_t, const char*> kNames[] = {
      {LC_REQ_DYLD, "LC_REQ_DYLD"}, {LC_SEGMENT, "LC_SEGMENT"}, {LC_SYMTAB, "LC_SYMTAB"}, {LC_SYMSEG, "LC_SYMSEG"}, {LC_THREAD, "LC_THREAD"},
      {LC_UNIXTHREAD, "LC_UNIXTHREAD"}, {LC_LOADFVMLIB, "LC_LOADFVMLIB"}, {LC_IDFVMLIB, "LC_IDFVMLIB"}, {LC_IDENT, "LC_IDENT"},
      {LC_FVMFILE, "LC_FVMFILE"}, {LC_PREPAGE, "LC_PREPAGE"}, {LC_DYSYMTAB, "LC_DYSYMTAB"}, {LC_LOAD_DYLIB, "LC_LOAD_DYLIB"},
      {LC_ID_DYLIB, "LC_ID_DYLIB"}, {LC_LOAD_DYLINKER, "LC_LOAD_DYLINKER"}, {LC_ID_DYLINKER, "LC_ID_DYLINKER"},
      {LC_PREBOUND_DYLIB, "LC_PREBOUND_DYLIB"}, {LC_ROUTINES, "LC_ROUTINES"}, {LC_SUB_FRAMEWORK, "LC_SUB_FRAMEWORK"},
      {LC_SUB_UMBRELLA, "LC_SUB_UMBRELLA"}, {LC_SUB_CLIENT, "LC_SUB_CLIENT"}, {LC_SUB_LIBRARY, "LC_SUB_LIBRARY"},
      {LC_TWOLEVEL_HINTS, "LC_TWOLEVEL_HINTS"}, {LC_PREBIND_CKSUM, "LC_PREBIND_CKSUM"}, {LC_LOAD_WEAK_DYLIB, "LC_LOAD_WEAK_DYLIB"},
      {LC_SEGMENT_64, "LC_SEGMENT_64"}, {LC_ROUTINES_64, "LC_ROUTINES_64"}, {LC_UUID, "LC_UUID"}, {LC_RPATH, "LC_RPATH"},
      {LC_CODE_SIGNATURE, "LC_CODE_SIGNATURE"}, {LC_SEGMENT_SPLIT_INFO, "LC_SEGMENT_SPLIT_INFO"}, {LC_REEXPORT_DYLIB, "LC_REEXPORT_DYLIB"},
      {LC_LAZY_LOAD_DYLIB, "LC_LAZY_LOAD_DYLIB"}, {LC_ENCRYPTION_INFO, "LC_ENCRYPTION_INFO"}, {LC_DYLD_INFO, "LC_DYLD_INFO"},
      {LC_DYLD_INFO_ONLY, "LC_DYLD_INFO_ONLY"}, {LC_LOAD_UPWARD_DYLIB, "LC_LOAD_UPWARD_DYLIB"}, {LC_VERSION_MIN_MACOSX, "LC_VERSION_MIN_MACOSX"},
      {LC_VERSION_MIN_IPHONEOS, "LC_VERSION_MIN_IPHONEOS"}, {LC_FUNCTION_STARTS, "LC_FUNCTION_STARTS"},
      {LC_DYLD_ENVIRONMENT, "LC_DYLD_ENVIRONMENT"}, {LC_MAIN, "LC_MAIN"}, {LC_DATA_IN_CODE, "LC_DATA_IN_CODE"},
      {LC_SOURCE_VERSION, "LC_SOURCE_VERSION"}, {LC_DYLIB_CODE_SIGN_DRS, "LC_DYLIB_CODE_SIGN_DRS"},
      {LC_ENCRYPTION_INFO_64, "LC_ENCRYPTION_INFO_64"}, {LC_LINKER_OPTIONS, "LC_LINKER_OPTIONS"}, {LC_OPTIMIZATION_HINT, "LC_OPTIMIZATION_HINT"},
      {LC_VERSION_MIN_TVOS, "LC_VERSION_MIN_TVOS"}, {LC_VERSION_MIN_WATCHOS, "LC_VERSION_MIN_WATCHOS"}, {LC_NOTE, "LC_NOTE"},
      {LC_BUILD_VERSION, "LC_BUILD_VERSION"}, {LC_DYLD_EXPORTS_TRIE, "LC_DYLD_EXPORTS_TRIE"}, {LC_DYLD_CHAINED_FIXUPS, "LC_DYLD_CHAINED_FIXUPS"},
      {LC_FILESET_ENTRY, "LC_FILESET_ENTRY"}};
  for (const auto& [value, name] : kNames) {
    if (value == type) return name;
  }
  char buf[32];
  std::snprintf(buf, sizeof buf, "LC_UNKNOWN_%X", type);
  return buf;
}

std::string LoadCommand::command_name() const {
  switch (kind) {
    case Kind::Segment: return "segment_command";
    case Kind::Symtab: return "symtab_command";
    case Kind::Dysymtab: return "dysymtab_command";
    case Kind::Dylib: return "dylib_command";
    case Kind::Dylinker: return "dylinker_command";
    case Kind::Uuid: return "uuid_command";
    case Kind::BuildVersion: return "build_version_command";
    case Kind::VersionMin: return "version_min_command";
    case Kind::SourceVersion: return "source_version_command";
    case Kind::EntryPoint: return "entry_point_command";
    case Kind::LinkEditData:
    case Kind::FunctionStarts:
    case Kind::DataInCode:
    case Kind::ExportsTrie:
    case Kind::CodeSignature: return "linkedit_data_command";
    case Kind::ChainedFixups: return "dyld_chained_fixups_command";
    case Kind::DyldInfo: return "dyld_info_command";
    case Kind::Rpath: return "rpath_command";
    case Kind::SubFramework: return "sub_framework_command";
    case Kind::SubUmbrella: return "sub_umbrella_command";
    case Kind::SubClient: return "sub_client_command";
    case Kind::SubLibrary: return "sub_library_command";
    case Kind::Encryption: return "encryption_info_command";
    case Kind::Routines: return "routines_command";
    case Kind::Thread: return "thread_command";
    case Kind::LinkerOption: return "linker_option_command";
    case Kind::FileSetEntry: return "fileset_entry_command";
    case Kind::Symseg: return "symseg_command";
    case Kind::Ident: return "ident_command";
    case Kind::Fvmlib: return "fvmlib_command";
    case Kind::Fvmfile: return "fvmfile_command";
    case Kind::PreboundDylib: return "prebound_dylib_command";
    case Kind::TwoLevelHints: return "twolevel_hints_command";
    case Kind::PrebindChecksum: return "prebind_cksum_command";
    case Kind::Unsupported: return "unsupported_command";
    case Kind::Corrupt: return "corrupt_command";
  }
  return "unsupported_command";
}

std::uint64_t LoadCommand::linker_data_offset() const {
  switch (kind) {
    case Kind::Symtab: return symoff;
    case Kind::Dysymtab: return indirectsymoff;
    case Kind::LinkEditData:
    case Kind::FunctionStarts:
    case Kind::DataInCode:
    case Kind::ExportsTrie:
    case Kind::CodeSignature:
    case Kind::ChainedFixups: return dataoff;
    default: return 0;
  }
}

std::uint64_t LoadCommand::linker_data_size() const {
  switch (kind) {
    case Kind::Symtab: {
      // NList.getSize: the entries, then a string table of their strings.
      if (symbols.empty()) return 0;
      std::uint64_t strings = 1;
      for (const NList& n : symbols) strings += n.string.size() + 1;
      return symbols.size() * static_cast<std::uint64_t>(symbols.front().size()) + strings;
    }
    case Kind::Dysymtab: return static_cast<std::uint64_t>(nindirectsyms) * 4;
    case Kind::LinkEditData:
    case Kind::FunctionStarts:
    case Kind::DataInCode:
    case Kind::ExportsTrie:
    case Kind::CodeSignature:
    case Kind::ChainedFixups: return datasize;
    default: return 0;
  }
}

MachHeader::MachHeader(const ByteProvider& provider, std::int64_t start, Log log, const InCache* in_cache)
    : provider_(provider), start_(start), log_(std::move(log)), in_cache_(in_cache) {
  const BinaryReader big(provider, false);
  const auto m = static_cast<std::uint32_t>(big.s32(static_cast<std::uint64_t>(start)));
  if (m != kMagic && m != kCigam && m != kMagic64 && m != kCigam64) throw IoError("Invalid Mach-O binary.");
  magic = static_cast<std::int32_t>(m);
  little_ = m == kCigam || m == kCigam64;
  Cursor c(provider, little_, static_cast<std::uint64_t>(start) + 4);
  cputype = c.s32();
  cpusubtype = c.s32();
  filetype = c.s32();
  ncmds = c.s32();
  sizeofcmds = c.s32();
  flags = c.s32();
  if (!is32bit()) reserved = c.s32();
  parse();
}

void MachHeader::parse() {
  if (ncmds > kMaxLoadCommands || ncmds < 0) throw IoError("Invalid number of load commands (" + std::to_string(ncmds) + ")");  // validateNumLoadCommands
  const std::uint64_t first = static_cast<std::uint64_t>(start_) + static_cast<std::uint64_t>(size());
  // Segments first, then the rest, each from its own place.
  std::vector<std::uint64_t> segment_at, other_at;
  {
    Cursor c(provider_, little_, first);
    for (int i = 0; i < ncmds; ++i) {
      const std::uint64_t here = c.at();
      const std::uint32_t type = c.u32();
      const std::uint32_t size = c.u32();
      (type == LC_SEGMENT || type == LC_SEGMENT_64 ? segment_at : other_at).push_back(here);
      c.seek(here + size);
    }
  }
  std::vector<std::uint64_t> order = segment_at;
  order.insert(order.end(), other_at.begin(), other_at.end());
  // In a dyld cache offsets are the cache file's (start index 0), and the linker data comes from
  // the file mapping __LINKEDIT, little-endian; where none does, those commands are corrupt.
  const auto data_start = in_cache_ != nullptr ? std::uint64_t{0} : static_cast<std::uint64_t>(start_);
  struct Linker {
    const ByteProvider& provider;
    bool little;
  };
  const auto link = [&]() -> Linker {
    if (in_cache_ == nullptr) return {provider_, little_};
    const auto linkedit = std::ranges::find_if(commands_, [](const LoadCommand& lc) { return lc.kind == LoadCommand::Kind::Segment && lc.segname == "__LINKEDIT"; });
    const ByteProvider* in = linkedit == commands_.end() ? nullptr : in_cache_->linkedit_provider(canonical_vmaddr(linkedit->vmaddr));
    if (in == nullptr) throw JavaIoError("ghidra.app.util.bin.format.macho.MachException", "__LINKEDIT segment not found in DYLD cache");
    return {*in, true};
  };
  for (const std::uint64_t at : order) {
    LoadCommand lc;
    lc.start = static_cast<std::int64_t>(at);
    lc.is32bit = is32bit();
    Cursor c(provider_, little_, at);
    try {
      lc.cmd = c.u32();
      lc.cmdsize = c.u32();
      const auto lc_string = [&]() {
        CommandString s;
        s.offset = c.s32();
        s.string = c.terminated(at + static_cast<std::uint32_t>(s.offset));
        return s;
      };
      // getLinkerLoadCommandReader, before the command reads anything: in a dyld cache with no
      // __LINKEDIT mapped, every command whose data is there is corrupt.
      const auto linker = [&] { (void)link(); };
      const auto linkedit = [&](LoadCommand::Kind kind) {
        linker();
        lc.kind = kind;
        lc.dataoff = c.u32();
        lc.datasize = c.u32();
      };
      switch (lc.cmd) {
        case LC_SEGMENT:
        case LC_SEGMENT_64: {
          lc.kind = LoadCommand::Kind::Segment;
          lc.segname = c.fixed(16);
          if (is32bit()) {
            lc.vmaddr = c.u32();
            lc.vmsize = c.u32();
            lc.fileoff = c.u32();
            lc.filesize = c.u32();
          } else {
            lc.vmaddr = c.u64();
            lc.vmsize = c.u64();
            lc.fileoff = c.u64();
            lc.filesize = c.u64();
          }
          lc.maxprot = c.s32();
          lc.initprot = c.s32();
          const std::uint32_t nsects = count(c.u32(), "SegmentCommand");
          lc.seg_flags = c.s32();
          for (std::uint32_t i = 0; i < nsects; ++i) {
            Section s;
            s.start = static_cast<std::int64_t>(c.at());
            s.is32bit = is32bit();
            s.sectname = c.fixed(16);
            s.segname = c.fixed(16);
            if (is32bit()) {
              s.addr = c.u32();
              s.size = c.u32();
            } else {
              s.addr = c.u64();
              s.size = c.u64();
            }
            s.offset = c.s32();
            s.align = c.s32();
            s.reloff = c.s32();
            s.nrelocs = c.s32();
            s.flags = c.s32();
            s.reserved1 = c.s32();
            s.reserved2 = c.s32();
            if (!is32bit()) s.reserved3 = c.s32();
            const std::uint64_t back = c.at();
            c.seek(static_cast<std::uint32_t>(s.reloff));
            for (int r = 0; r < s.nrelocs; ++r) s.relocations.push_back(relocation(c, little_));
            c.seek(back);
            lc.sections.push_back(std::move(s));
          }
          break;
        }
        case LC_SYMTAB: {
          linker();
          lc.kind = LoadCommand::Kind::Symtab;
          lc.symoff = c.u32();
          lc.nsyms = count(c.u32(), "SymbolTableCommand");
          lc.stroff = c.u32();
          lc.strsize = c.u32();
          Cursor d(link().provider, link().little, data_start + lc.symoff);
          for (std::uint32_t i = 0; i < lc.nsyms; ++i) {
            NList n;
            n.is32bit = is32bit();
            n.strx = d.s32();
            n.type = d.s8();
            n.sect = d.s8();
            n.desc = d.s16();
            n.value = is32bit() ? d.u32() : d.u64();
            lc.symbols.push_back(std::move(n));
          }
          // initString, in string table order (a string past the file is "").
          for (NList& n : lc.symbols) {
            if (n.strx == 0) continue;
            try {
              n.string = d.terminated(static_cast<std::uint64_t>(lc.stroff) + static_cast<std::uint64_t>(static_cast<std::int64_t>(n.strx)));
            } catch (const IoError&) {
              n.string.clear();
            }
          }
          break;
        }
        case LC_DYSYMTAB: {
          linker();
          lc.kind = LoadCommand::Kind::Dysymtab;
          lc.ilocalsym = c.u32();
          lc.nlocalsym = count(c.u32(), "DynamicSymbolTableCommand");
          lc.iextdefsym = c.u32();
          lc.nextdefsym = count(c.u32(), "DynamicSymbolTableCommand");
          lc.iundefsym = c.u32();
          lc.nundefsym = count(c.u32(), "DynamicSymbolTableCommand");
          lc.tocoff = c.u32();
          lc.ntoc = count(c.u32(), "DynamicSymbolTableCommand");
          lc.modtaboff = c.u32();
          lc.nmodtab = count(c.u32(), "DynamicSymbolTableCommand");
          lc.extrefsymoff = c.u32();
          lc.nextrefsyms = count(c.u32(), "DynamicSymbolTableCommand");
          lc.indirectsymoff = c.u32();
          lc.nindirectsyms = count(c.u32(), "DynamicSymbolTableCommand");
          lc.extreloff = c.u32();
          lc.nextrel = count(c.u32(), "DynamicSymbolTableCommand");
          lc.locreloff = c.u32();
          lc.nlocrel = count(c.u32(), "DynamicSymbolTableCommand");
          if (lc.ntoc != 0 || lc.nmodtab != 0 || lc.nextrefsyms != 0) {
            if (log_) log_("[Mach-O] the dylib table of contents, modules and references aren't read yet");
          }
          // Read as the constructor reads them, only so a table past the file's end makes the
          // command corrupt (TableOfContents, DynamicLibraryModule with its name, and
          // DynamicLibraryReference): each entry in turn, the first that isn't all there failing.
          if (lc.tocoff > 0) {
            Cursor d(link().provider, link().little, data_start + lc.tocoff);
            for (std::uint32_t i = 0; i < lc.ntoc; ++i) {
              (void)d.s32();
              (void)d.s32();
            }
          }
          if (lc.modtaboff > 0) {
            Cursor d(link().provider, link().little, data_start + lc.modtaboff);
            const auto symtab = std::ranges::find_if(commands_, [](const LoadCommand& o) { return o.kind == LoadCommand::Kind::Symtab; });
            for (std::uint32_t i = 0; i < lc.nmodtab; ++i) {
              const std::int32_t module_name = d.s32();
              for (int k = 0; k < 11; ++k) (void)d.s32();
              if (is32bit()) {
                (void)d.u32();
                (void)d.s32();
              } else {
                (void)d.s32();
                (void)d.u64();
              }
              if (symtab == commands_.end()) {
                throw JavaIoError("java.lang.NullPointerException",
                                   "Cannot invoke \"ghidra.app.util.bin.format.macho.commands.SymbolTableCommand.getStringTableOffset()\" because \"stc\" is null");
              }
              (void)d.terminated(static_cast<std::uint64_t>(symtab->stroff) + static_cast<std::uint64_t>(static_cast<std::int64_t>(module_name)));
            }
          }
          if (lc.extrefsymoff > 0) {
            Cursor d(link().provider, link().little, data_start + lc.extrefsymoff);
            for (std::uint32_t i = 0; i < lc.nextrefsyms; ++i) (void)d.s32();
          }
          if (lc.indirectsymoff > 0) {
            Cursor d(link().provider, link().little, data_start + lc.indirectsymoff);
            for (std::uint32_t i = 0; i < lc.nindirectsyms; ++i) lc.indirect_symbols.push_back(d.s32());
          }
          if (lc.extreloff > 0) {
            Cursor d(link().provider, link().little, data_start + lc.extreloff);
            for (std::uint32_t i = 0; i < lc.nextrel; ++i) lc.external_relocations.push_back(relocation(d, little_));
          }
          if (lc.locreloff > 0) {
            Cursor d(link().provider, link().little, data_start + lc.locreloff);
            for (std::uint32_t i = 0; i < lc.nlocrel; ++i) lc.local_relocations.push_back(relocation(d, little_));
          }
          break;
        }
        case LC_LOAD_DYLIB:
        case LC_ID_DYLIB:
        case LC_LOAD_UPWARD_DYLIB:
        case LC_LOAD_WEAK_DYLIB:
        case LC_REEXPORT_DYLIB:
        case LC_LAZY_LOAD_DYLIB:
          lc.kind = LoadCommand::Kind::Dylib;
          lc.name = lc_string();
          lc.timestamp = c.s32();
          lc.current_version = c.s32();
          lc.compatibility_version = c.s32();
          break;
        case LC_LOAD_DYLINKER:
        case LC_ID_DYLINKER:
        case LC_DYLD_ENVIRONMENT:
          lc.kind = LoadCommand::Kind::Dylinker;
          lc.name = lc_string();
          break;
        case LC_RPATH:
          lc.kind = LoadCommand::Kind::Rpath;
          lc.name = lc_string();
          break;
        case LC_SUB_FRAMEWORK:
          lc.kind = LoadCommand::Kind::SubFramework;
          lc.name = lc_string();
          break;
        case LC_SUB_UMBRELLA:
          lc.kind = LoadCommand::Kind::SubUmbrella;
          lc.name = lc_string();
          break;
        case LC_SUB_CLIENT:
          lc.kind = LoadCommand::Kind::SubClient;
          lc.name = lc_string();
          break;
        case LC_SUB_LIBRARY:
          lc.kind = LoadCommand::Kind::SubLibrary;
          lc.name = lc_string();
          break;
        case LC_UUID:
          lc.kind = LoadCommand::Kind::Uuid;
          for (int i = 0; i < 16; ++i) (void)c.u8();
          break;
        case LC_BUILD_VERSION:
          lc.kind = LoadCommand::Kind::BuildVersion;
          lc.platform = c.u32();
          lc.minos = c.u32();
          lc.sdk = c.u32();
          lc.ntools = count(c.u32(), "BuildVersionCommand");
          for (std::uint32_t i = 0; i < lc.ntools; ++i) {
            (void)c.s32();
            (void)c.s32();
          }
          break;
        case LC_VERSION_MIN_MACOSX:
        case LC_VERSION_MIN_IPHONEOS:
        case LC_VERSION_MIN_TVOS:
        case LC_VERSION_MIN_WATCHOS:
          lc.kind = LoadCommand::Kind::VersionMin;
          lc.version = c.u32();
          lc.sdk = c.u32();
          break;
        case LC_SOURCE_VERSION:
          lc.kind = LoadCommand::Kind::SourceVersion;
          lc.source_version = c.u64();
          break;
        case LC_MAIN:
          lc.kind = LoadCommand::Kind::EntryPoint;
          lc.entryoff = c.u64();
          lc.stacksize = c.u64();
          break;
        case LC_SEGMENT_SPLIT_INFO:
        case LC_OPTIMIZATION_HINT:
        case LC_DYLIB_CODE_SIGN_DRS: linkedit(LoadCommand::Kind::LinkEditData); break;
        case LC_CODE_SIGNATURE:
          linkedit(LoadCommand::Kind::CodeSignature);
          lc.signature = signature_blob(link().provider, lc.dataoff);
          break;
        case LC_DYLD_EXPORTS_TRIE:
          linkedit(LoadCommand::Kind::ExportsTrie);
          if (lc.dataoff > 0 && lc.datasize > 0) lc.trie = export_trie(link().provider, link().little, lc.dataoff);
          break;
        case LC_DYLD_CHAINED_FIXUPS:
          linkedit(LoadCommand::Kind::ChainedFixups);
          lc.chained = chained_fixups(link().provider, link().little, lc.dataoff);
          break;
        case LC_DATA_IN_CODE: {
          linkedit(LoadCommand::Kind::DataInCode);
          // DataInCodeEntry reads each 8 bytes in turn from dataoff: all are there, or the first
          // entry that isn't fails as its reads do.
          const std::uint64_t n = lc.datasize / 8;
          const std::uint64_t length = link().provider.length();
          if (n > 0 && static_cast<std::uint64_t>(lc.dataoff) + 8 * n > length) {
            Cursor d(link().provider, link().little, lc.dataoff + (length > lc.dataoff ? (length - lc.dataoff) / 8 * 8 : 0));
            (void)d.u32();
            (void)d.s16();
            (void)d.s16();
          }
          lc.data_in_code = static_cast<std::int64_t>(n);
          break;
        }
        case LC_FUNCTION_STARTS: {
          linkedit(LoadCommand::Kind::FunctionStarts);
          Cursor d(link().provider, link().little, lc.dataoff);
          for (std::int64_t i = 0;;) {
            const Leb128 l = d.uleb(static_cast<std::int64_t>(lc.dataoff));
            if (i + l.length > static_cast<std::int64_t>(lc.datasize) || l.value == 0) break;
            i += l.length;
            lc.function_starts.push_back(l);
          }
          break;
        }
        case LC_DYLD_INFO:
        case LC_DYLD_INFO_ONLY:
          linker();
          lc.kind = LoadCommand::Kind::DyldInfo;
          lc.rebase_off = c.u32();
          lc.rebase_size = c.u32();
          lc.bind_off = c.u32();
          lc.bind_size = c.u32();
          lc.weak_bind_off = c.u32();
          lc.weak_bind_size = c.u32();
          lc.lazy_bind_off = c.u32();
          lc.lazy_bind_size = c.u32();
          lc.export_off = c.u32();
          lc.export_size = c.u32();
          if (lc.rebase_off > 0 && lc.rebase_size > 0) lc.rebases = rebase_table(link().provider, link().little, lc.rebase_off, lc.rebase_size);
          if (lc.bind_off > 0 && lc.bind_size > 0) lc.binds = binding_table(link().provider, link().little, lc.bind_off, lc.bind_size, false, is32bit() ? 4 : 8);
          if (lc.weak_bind_off > 0 && lc.weak_bind_size > 0) {
            lc.weak_binds = binding_table(link().provider, link().little, lc.weak_bind_off, lc.weak_bind_size, false, is32bit() ? 4 : 8);
          }
          if (lc.lazy_bind_off > 0 && lc.lazy_bind_size > 0) {
            lc.lazy_binds = binding_table(link().provider, link().little, lc.lazy_bind_off, lc.lazy_bind_size, true, is32bit() ? 4 : 8);
          }
          if (lc.export_off > 0 && lc.export_size > 0) lc.trie = export_trie(link().provider, link().little, lc.export_off);
          break;
        case LC_SYMSEG:
        case LC_LOADFVMLIB:
        case LC_IDFVMLIB:
        case LC_IDENT: throw JavaIoError("ghidra.app.util.bin.format.macho.ObsoleteException", "Obsolete");  // ObsoleteCommand's constructor: super("Obsolete")
        case LC_FVMFILE: lc.kind = LoadCommand::Kind::Fvmfile; break;  // reads nothing past cmdsize
        case LC_THREAD:
        case LC_UNIXTHREAD: {
          lc.kind = LoadCommand::Kind::Thread;
          lc.flavor = c.s32();
          lc.thread_count = c.u32();
          using State = LoadCommand::ThreadState;
          const auto words = [&](int n, bool wide) {  // n registers, the last one read kept
            std::uint64_t v = 0;
            for (int i = 0; i < n; ++i) v = wide ? c.u64() : c.u32();
            return v;
          };
          if (cputype == CPU_TYPE_X86) {
            if (lc.flavor == 1) {  // x86_THREAD_STATE32: eip is the 11th of 16
              lc.thread_state = State::X86_32;
              lc.instruction_pointer = words(11, false);
              (void)words(5, false);
            }
          } else if (cputype == CPU_TYPE_X86_64) {
            if (lc.flavor == 4) {  // x86_THREAD_STATE64: rip is the 17th of 21
              lc.thread_state = State::X86_64;
              lc.instruction_pointer = words(17, true);
              (void)words(4, true);
            }
          } else if (cputype == CPU_TYPE_POWERPC || cputype == CPU_TYPE_POWERPC64) {
            if (lc.flavor == (cputype == CPU_TYPE_POWERPC ? 1 : 5)) {  // PPC_THREAD_STATE(64): srr0 first
              lc.thread_state = State::Ppc;
              lc.instruction_pointer = words(1, !is32bit());
              (void)words(33, !is32bit());
              (void)c.u32();  // cr
              (void)words(5, !is32bit());
            }
          } else if (cputype == CPU_TYPE_ARM) {
            if (lc.flavor == 1) {  // ARM_THREAD_STATE: pc is the 16th of 17
              lc.thread_state = State::Arm;
              lc.instruction_pointer = words(16, false);
              (void)words(1, false);
            }
          } else if (cputype == CPU_TYPE_ARM64 || cputype == CPU_TYPE_ARM64_32) {
            if (lc.flavor == 6) {  // ARM64_THREAD_STATE: pc is the 33rd of 33, then cpsr and pad
              lc.thread_state = State::Arm64;
              lc.instruction_pointer = words(33, true);
              (void)words(2, false);
            }
          }
          break;
        }
        case LC_PREBOUND_DYLIB:
          lc.kind = LoadCommand::Kind::PreboundDylib;
          lc.name = lc_string();
          lc.nmodules = count(c.u32(), "PreboundDynamicLibraryCommand");
          lc.linked_modules = lc_string();
          break;
        case LC_ROUTINES:
        case LC_ROUTINES_64:
          lc.kind = LoadCommand::Kind::Routines;
          lc.init_address = is32bit() ? c.u32() : c.u64();
          lc.init_module = is32bit() ? c.u32() : c.u64();
          for (int i = 0; i < 6; ++i) (void)(is32bit() ? c.u32() : c.u64());
          break;
        case LC_TWOLEVEL_HINTS: {
          lc.kind = LoadCommand::Kind::TwoLevelHints;
          lc.hints_offset = c.u32();
          lc.nhints = count(c.u32(), "TwoLevelHintsCommand");
          Cursor hints(provider_, little_, lc.hints_offset);
          for (std::uint32_t i = 0; i < lc.nhints; ++i) (void)hints.u32();
          break;
        }
        case LC_PREBIND_CKSUM:
          lc.kind = LoadCommand::Kind::PrebindChecksum;
          lc.cksum = c.u32();
          break;
        case LC_LINKER_OPTIONS: {
          lc.kind = LoadCommand::Kind::LinkerOption;
          lc.option_count = count(c.u32(), "LinkerOptionCommand");
          Cursor strings(provider_, little_, c.at());
          for (std::uint32_t i = 0; i < lc.option_count; ++i) {
            std::string s = strings.terminated(strings.at());
            strings.seek(strings.at() + s.size() + 1);
            lc.linker_options.push_back(std::move(s));
          }
          break;
        }
        case LC_FILESET_ENTRY:
          lc.kind = LoadCommand::Kind::FileSetEntry;
          lc.entry_vmaddr = c.u64();
          lc.entry_fileoff = c.u64();
          lc.name = lc_string();
          (void)c.u32();  // reserved
          break;
        case LC_ENCRYPTION_INFO:
        case LC_ENCRYPTION_INFO_64:
          lc.kind = LoadCommand::Kind::Encryption;
          lc.cryptoff = c.u32();
          lc.cryptsize = c.u32();
          lc.cryptid = c.u32();
          break;
        default: lc.kind = LoadCommand::Kind::Unsupported; break;  // LC_PREPAGE, LC_NOTE and unknown ones
      }
    } catch (const IoError& e) {
      // CorruptLoadCommand: its type and size, from where it starts.
      LoadCommand corrupt;
      corrupt.kind = LoadCommand::Kind::Corrupt;
      corrupt.start = lc.start;
      corrupt.is32bit = lc.is32bit;
      Cursor again(provider_, little_, at);
      corrupt.cmd = again.u32();
      corrupt.cmdsize = again.u32();
      // "SimpleName: message", as processCorruptLoadCommands logs getProblem().
      corrupt.problem = java_simple_name(e) + ": " + e.what();
      lc = std::move(corrupt);
    }
    commands_.push_back(std::move(lc));
  }
  // sanitizeSegmentSectionNames.
  int index = 0;
  for (LoadCommand& lc : commands_) {
    if (lc.kind != LoadCommand::Kind::Segment) continue;
    for (char& ch : lc.segname) {
      if (ch == '\0') ch = '_';
    }
    if (!valid_name(lc.segname)) lc.segname = "__INVALID." + std::to_string(index);
    int j = 0;
    for (Section& s : lc.sections) {
      for (std::string* n : {&s.segname, &s.sectname}) {
        for (char& ch : *n) {
          if (ch == '\0') ch = '_';
        }
      }
      if (!valid_name(s.segname)) s.segname = "__INVALID." + std::to_string(index);
      if (!valid_name(s.sectname)) s.sectname = "__invalid." + std::to_string(j);
      ++j;
    }
    ++index;
  }
}

std::vector<const LoadCommand*> MachHeader::segments() const {
  std::vector<const LoadCommand*> out;
  for (const LoadCommand& lc : commands_) {
    if (lc.kind == LoadCommand::Kind::Segment) out.push_back(&lc);
  }
  return out;
}

std::vector<const Section*> MachHeader::sections() const {
  std::vector<const Section*> out;
  for (const LoadCommand* s : segments()) {
    for (const Section& sec : s->sections) out.push_back(&sec);
  }
  return out;
}

const LoadCommand* MachHeader::segment(std::string_view name) const {
  for (const LoadCommand* s : segments()) {
    if (s->segname == name) return s;
  }
  return nullptr;
}

const LoadCommand* MachHeader::first(LoadCommand::Kind kind) const {
  for (const LoadCommand& lc : commands_) {
    if (lc.kind == kind) return &lc;
  }
  return nullptr;
}

std::vector<SegmentSpan> parse_segments(const ByteProvider& provider, std::int64_t start) {
  const BinaryReader big(provider, false);
  const auto m = static_cast<std::uint32_t>(big.s32(static_cast<std::uint64_t>(start)));
  if (m != kMagic && m != kCigam && m != kMagic64 && m != kCigam64) throw IoError("Invalid Mach-O binary.");
  const bool little = m == kCigam || m == kCigam64;
  const BinaryReader peek(provider, little);
  Cursor c(provider, little, static_cast<std::uint64_t>(start) + 4);
  const std::int32_t cputype = c.s32();
  (void)c.s32();  // cpusubtype
  (void)c.s32();  // filetype
  const std::int32_t ncmds = c.s32();
  (void)c.s32();  // sizeofcmds
  (void)c.s32();  // flags
  const bool is32 = (cputype & CPU_ARCH_ABI64) == 0;
  if (!is32) (void)c.s32();  // reserved
  if (ncmds > kMaxLoadCommands || ncmds < 0) throw IoError("Invalid number of load commands (" + std::to_string(ncmds) + ")");
  std::vector<SegmentSpan> out;
  for (std::int32_t i = 0; i < ncmds; ++i) {
    const std::uint32_t type = peek.u32(c.at());
    if (type != LC_SEGMENT && type != LC_SEGMENT_64) {
      (void)c.s32();
      const std::uint32_t size = c.u32();
      c.seek(c.at() + size - 8);
      continue;
    }
    // SegmentCommand(reader, header.is32bit()): the header's width, whichever command it is.
    (void)c.u32();
    (void)c.u32();
    (void)c.fixed(16);
    SegmentSpan seg;
    seg.vmaddr = is32 ? c.u32() : c.u64();
    seg.vmsize = is32 ? c.u32() : c.u64();
    (void)(is32 ? c.u32() : c.u64());  // fileoff
    (void)(is32 ? c.u32() : c.u64());  // filesize
    (void)c.s32();                      // maxprot
    (void)c.s32();                      // initprot
    const std::uint32_t nsects = count(c.u32(), "SegmentCommand");
    (void)c.s32();  // flags
    for (std::uint32_t k = 0; k < nsects; ++k) {
      (void)c.fixed(16);
      (void)c.fixed(16);
      (void)(is32 ? c.u32() : c.u64());  // addr
      (void)(is32 ? c.u32() : c.u64());  // size
      (void)c.s32();                      // offset
      (void)c.s32();                      // align
      const std::int32_t reloff = c.s32(), nrelocs = c.s32();
      for (int r = 0; r < (is32 ? 3 : 4); ++r) (void)c.s32();  // flags, reserved1 to 3
      // Its relocations, read at reloff (setPointerIndex(int): unsigned): all there, or the first
      // that isn't fails as its reads do.
      if (nrelocs > 0) {
        const std::uint64_t at = static_cast<std::uint32_t>(reloff), length = provider.length();
        if (at + 8 * static_cast<std::uint64_t>(nrelocs) > length) {
          Cursor d(provider, little, at + (length > at ? (length - at) / 8 * 8 : 0));
          (void)d.s32();
          (void)d.s32();
        }
      }
    }
    out.push_back(seg);
  }
  return out;
}

bool is_magic(std::uint32_t magic) { return magic == kMagic || magic == kCigam || magic == kMagic64 || magic == kCigam64; }

bool is_universal(const ByteProvider& provider) {
  const std::uint32_t magic = BinaryReader(provider, false).u32(0);
  return magic == 0xcafebabeU || magic == 0xbebafecaU;  // FAT_MAGIC, FAT_CIGAM
}

namespace {

/// MachHeader's constructor, which reads the header's fields but parses nothing: false for a
/// magic that isn't a Mach-O's (MachException).
bool mach_header(const ByteProvider& provider) {
  const std::uint32_t magic = BinaryReader(provider, false).u32(0);
  if (!is_magic(magic)) return false;
  const BinaryReader fields(provider, magic == kCigam || magic == kCigam64);
  const bool is64 = (fields.s32(4) & CPU_ARCH_ABI64) != 0;
  (void)provider.read(0, is64 ? 32 : 28);
  return true;
}

}  // namespace

std::vector<ByteProvider> universal_providers(const ByteProvider& provider) {
  // FatHeader: always big-endian; each FatArch is cputype, cpusubtype, offset, size, align.
  const BinaryReader big(provider, false);
  const std::uint32_t magic = big.u32(0);
  if (magic != 0xcafebabeU && magic != 0xbebafecaU) return {};
  const std::int32_t count = big.s32(4);
  if (count > 0x1000 || count < 0) return {};
  std::vector<std::pair<std::int32_t, std::int32_t>> archs;
  for (std::int32_t i = 0; i < count; ++i) {
    const std::uint64_t at = 8 + static_cast<std::uint64_t>(i) * 20;
    (void)big.s32(at + 16);
    archs.emplace_back(big.s32(at + 8), big.s32(at + 12));
  }
  std::vector<ByteProvider> out;
  for (const auto& [offset, size] : archs) {
    // The wrapper takes them as longs from ints; the starts and sizes, unsigned.
    const auto start = static_cast<std::uint64_t>(static_cast<std::int64_t>(offset));
    const ByteProvider wrapper = provider.slice(start, static_cast<std::uint64_t>(static_cast<std::int64_t>(size)), provider.name());
    std::optional<coff::ArchiveHeader> archive;
    try {
      archive = coff::read_archive(wrapper);
    } catch (const coff::ArchiveError&) {
      return {};
    }
    if (archive) {
      for (const coff::ArchiveMember& m : archive->members) {
        const ByteProvider member = provider.slice(start + m.payload_offset, m.size, provider.name());
        if (mach_header(member)) out.push_back(member);  // else perhaps a __.SYMDEF member
      }
    } else {
      if (!mach_header(wrapper)) return {};
      out.push_back(provider.slice(static_cast<std::uint32_t>(offset), static_cast<std::uint32_t>(size), provider.name()));
    }
  }
  return out;
}

std::string magic_string(std::int32_t cputype, std::int32_t cpusubtype) {
  if (cputype == CPU_TYPE_ARM) return std::to_string(cputype) + "." + std::to_string(cpusubtype);
  return std::to_string(cputype);
}

}  // namespace geryon::formats::macho
