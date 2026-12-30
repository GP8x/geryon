// ElfInfoProducers: StandardElfInfoProducer's notes, debug links and .comment strings, and the
// PT_NOTE segments' notes.

#include <algorithm>
#include <array>
#include <cctype>
#include <memory>
#include <span>

#include "../golang.hh"
#include "../types.hh"
#include "elf_builder.hh"
#include "geryon/program/data.hh"

namespace geryon::loaders::elf {

using changeset::Value;
using detail::StructType;

namespace {

constexpr std::size_t kMaxSaneNameLength = 1024, kMaxSaneDescriptionLength = 1024 * 1024;

std::string hex_bytes(const std::vector<std::byte>& bytes, const std::string& separator = {}) {
  // NumericUtilities.convertBytesToString: lower-case pairs.
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    if (i != 0) out += separator;
    const auto b = static_cast<unsigned>(bytes[i]);
    out += kDigits[b >> 4];
    out += kDigits[b & 0xf];
  }
  return out;
}

std::string format_hex(std::uint64_t v, int width) {
  char buf[32];
  std::snprintf(buf, sizeof buf, "%0*llx", width, static_cast<unsigned long long>(v));
  return buf;
}

/// String.replaceAll("\\.", "_").
std::string dots_to_underscores(std::string s) {
  for (char& c : s) {
    if (c == '.') c = '_';
  }
  return s;
}

/// ElfNote.read.
struct Note {
  int name_length = 0;  ///< with its alignment
  std::string name;
  std::int32_t vendor_type = 0;
  std::vector<std::byte> description;

  static Note read(BinaryReader& r) {
    Note n;
    const std::uint32_t name_length = r.next_u32(), description_length = r.next_u32();
    if (name_length > 0x7fffffff || description_length > 0x7fffffff) throw IoError("unsigned int too large");  // readNextUnsignedIntExact
    n.vendor_type = r.next_s32();
    if (name_length > kMaxSaneNameLength || description_length > kMaxSaneDescriptionLength) {
      throw IoError("Invalid Note lengths: " + std::to_string(name_length) + ", " + std::to_string(description_length));
    }
    n.name = r.fixed_ascii_string(r.index(), name_length);
    r.skip(name_length);
    n.name_length = static_cast<int>(name_length + r.align(4));
    n.description = r.next_bytes(description_length);
    return n;
  }
  [[nodiscard]] bool gnu() const { return name == "GNU"; }
};

/// createNoteStructure.
StructType note_structure(const std::string& name, int name_length, int description_length) {
  StructType t("/ELF/" + name);
  t.add("dword", "namesz", "Length of name field").add("dword", "descsz", "Length of description field").add("dword", "type", "Vendor specific type");
  if (name_length > 0) t.add("string", "name", "Vendor name", name_length);
  if (description_length > 0) t.add("byte[" + std::to_string(description_length) + "]", "description", "Blob value");
  return t;
}

}  // namespace

/// The bytes of the block called `name`, as a reader of the file's byte order sees them; none if
/// there's no such block or it holds no bytes (MemoryByteProvider's IOException).
std::unique_ptr<ByteProvider> Builder::block_bytes(const std::string& name, Addr& start) {
  const auto block = block_named(name);
  if (!block) return nullptr;
  const auto at = parse(block->start.space + ":" + format_hex(block->start.offset, 1));
  if (!at) return nullptr;
  auto bytes = sink_.read(block->start, static_cast<std::size_t>(block->length));
  if (!bytes) return nullptr;
  start = *at;
  return std::make_unique<ByteProvider>(ByteProvider::from_bytes(std::move(*bytes), name));
}

void Builder::set_program_info(const std::string& name, const std::string& value) {
  apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text(name)}, {"type", Value::text("string")}, {"value", Value::text(value)}});
}

void Builder::markup_elf_info_producers() {
  // GolangElfInfoProducer comes first, by its priority: its Go build info and build id notes.
  markup_go_info();
  // StandardElfInfoProducer: its readers in Map.of's order, which Java leaves to chance; each
  // marks up a section of its own, so the order changes nothing.
  markup_note_section(".note.ABI-tag");
  markup_note_section(".note.gnu.build-id");
  markup_note_section(".note.gnu.property");
  markup_debug_link();
  markup_debug_alt_link();
  markup_elf_comment();
  markup_build_attributes();
  markup_pt_notes();
}

void Builder::markup_note_section(const std::string& section) {
  Addr at;
  const auto bytes = block_bytes(section, at);
  if (!bytes) return;
  BinaryReader r(*bytes, !elf_.big_endian());
  const bool little = !elf_.big_endian();
  try {
    const Note note = Note::read(r);
    ByteProvider description = ByteProvider::from_bytes(note.description, "description");
    BinaryReader d(description, little);
    if (section == ".note.ABI-tag") {
      // NoteAbiTag.
      if (!note.gnu() || note.description.size() < 0x10) throw IoError("Invalid .note.ABI-tag values");
      const std::int32_t abi = d.next_s32();
      const std::int32_t major = d.next_s32(), minor = d.next_s32(), patch = d.next_s32();
      const std::string kind = abi == 0 ? "Linux" : "Unknown(" + std::to_string(abi) + ")";
      set_program_info(dots_to_underscores("ELF Note[required kernel ABI]"), kind + " " + std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(patch));
      StructType t = note_structure("NoteAbiTag", note.name_length, 0);
      t.add("dword", "abiType", "0 == Linux").add("dword[3]", "requiredKernelVersion", "Major.minor.patch");
      if (const auto type = define(t.fields())) apply_note_data(at, *type, "Elf Note");
    } else if (section == ".note.gnu.build-id") {
      // NoteGnuBuildId.
      if (!note.gnu() || note.description.empty()) throw IoError("Invalid .note.gnu.build-id values");
      set_program_info(dots_to_underscores("ELF Note[GNU BuildId]"), hex_bytes(note.description));
      StructType t = note_structure("GnuBuildId", note.name_length, 0);
      t.add("byte[" + std::to_string(note.description.size()) + "]", "hash");
      if (const auto type = define(t.fields())) apply_note_data(at, *type, "Elf Note");
    } else {
      // NoteGnuProperty: its elements, each read as the program's pointer size aligns them.
      struct Element {
        std::int32_t type;
        std::string name, value;
        std::uint32_t length;
      };
      std::vector<Element> elements;
      const int pointer = elf_.is_64bit() ? 8 : 4;
      while (d.index() < d.length()) {
        Element e{};
        e.type = d.next_s32();
        e.length = d.next_u32();
        if (e.length > 0x7fffffff) throw IoError("unsigned int too large");
        const std::uint64_t start = d.index();
        e.value = "???";
        const auto type = static_cast<std::uint32_t>(e.type);
        if (e.type == 1) {
          e.name = "stack_size";
          const std::uint64_t v = d.next_value(pointer);
          e.value = std::to_string(v) + " (0x" + format_hex(v, 8) + ")";
        } else if (e.type == 2) {
          e.name = "no_copy_on_protected";
          e.value = "set";
        } else {
          const std::string kind = type >= 0xc0000000U && type <= 0xdfffffffU ? "processor" : type >= 0xe0000000U ? "app" : "unknown";
          e.name = kind + " opt 0x" + format_hex(type, 8);
          if (e.length > 0) e.value = hex_bytes(d.next_bytes(e.length), " ");
        }
        d.set_index(start + e.length);
        d.align(static_cast<std::uint64_t>(pointer));
        elements.push_back(std::move(e));
      }
      for (const Element& e : elements) set_program_info(dots_to_underscores("ELF GNU Program Prop[" + e.name + "]"), e.value);
      const auto type = define(note_structure("NoteGnuProperty_" + std::to_string(note.name_length), note.name_length, 0).fields());
      if (!type) return;
      if (!try_apply("create_data", {{"address", Value::text(at.text())}, {"type", Value::text(*type)}, {"clear", Value::text("undefined")}})) {
        log("Failed to markup NoteGnuProperty at " + at.shown());
        return;
      }
      Addr next = at.add(12 + note.name_length);
      for (const Element& e : elements) {
        StructType t("/ELF/NoteGnuPropertyElement_" + std::to_string(e.length));
        t.add("dword", "prType").add("dword", "prDatasz").add("byte[" + std::to_string(e.length) + "]", "data");
        const auto element = define(t.fields());
        if (!element) return;
        if (!try_apply("create_data", {{"address", Value::text(next.text())}, {"type", Value::text(*element)}, {"clear", Value::text("undefined")}})) {
          log("Failed to markup NoteGnuProperty at " + next.shown());
          return;
        }
        set_comment(next, "EOL", e.name + "=" + e.value);
        next = next.add(8 + static_cast<std::int64_t>(e.length == 0 ? 1 : e.length));
      }
    }
  } catch (const IoError&) {
    // readItemFromSection: what can't be read is only warned of.
  }
}

void Builder::apply_note_data(const Addr& at, const std::string& type, const std::string& what) {
  if (!try_apply("create_data", {{"address", Value::text(at.text())}, {"type", Value::text(type)}, {"clear", Value::text("undefined")}})) {
    log("Failed to markup " + what + " at " + at.shown());
  }
}

void Builder::markup_debug_link() {
  Addr at;
  const auto bytes = block_bytes(".gnu_debuglink", at);
  if (!bytes) return;
  BinaryReader r(*bytes, !elf_.big_endian());
  try {
    const std::string name = r.next_ascii_string();
    r.align(4);
    const auto length = static_cast<int>(r.index());
    (void)r.next_s32();  // the CRC
    set_program_info("GNU DebugLink", name);
    if (length <= 0) return;
    StructType t("/ELF/GnuDebugLink_" + std::to_string(length));
    t.add("string", "filename", {}, length).add("dword", "crc");
    if (const auto type = define(t.fields())) apply_note_data(at, *type, "GnuDebugLink");
  } catch (const IoError&) {
  }
}

void Builder::markup_debug_alt_link() {
  Addr at;
  const auto bytes = block_bytes(".gnu_debugaltlink", at);
  if (!bytes) return;
  BinaryReader r(*bytes, !elf_.big_endian());
  try {
    const std::string name = r.next_ascii_string();
    const auto length = static_cast<int>(r.index());
    const std::uint64_t hash_size = r.length() - r.index();
    if (hash_size > 1024) return;
    const std::vector<std::byte> hash = r.next_bytes(hash_size);
    set_program_info("GNU DebugAltLink Filename", name);
    set_program_info("GNU DebugAltLink Hash", hex_bytes(hash));
    if (length <= 0) return;
    StructType t("/ELF/GnuDebugAltLink_" + std::to_string(length));
    t.add("string", "filename", {}, length).add("byte[" + std::to_string(hash.size()) + "]", "hash");
    if (const auto type = define(t.fields())) apply_note_data(at, *type, "GnuDebugAltLink");
  } catch (const IoError&) {
  }
}

void Builder::markup_elf_comment() {
  Addr at;
  const auto bytes = block_bytes(".comment", at);
  if (!bytes) return;
  BinaryReader r(*bytes, !elf_.big_endian());
  std::vector<std::pair<std::string, int>> strings;
  try {
    while (r.index() < r.length()) {
      const std::uint64_t start = r.index();
      std::string s = r.next_utf8_string();
      strings.emplace_back(std::move(s), static_cast<int>(r.index() - start));
    }
  } catch (const IoError&) {
    return;  // read returns null
  }
  for (std::size_t i = 0; i < strings.size(); ++i) {
    const auto& [text, length] = strings[i];
    set_program_info("Elf Comment[" + std::to_string(i) + "]", text);
    if (!apply("create_label", {{"address", Value::text(at.text())}, {"name", Value::text("ElfComment[" + std::to_string(i) + "]")}})) return;
    if (!try_apply("create_data",
                   {{"address", Value::text(at.text())}, {"type", Value::text("string-utf8")}, {"length", Value::integer(length)}, {"clear", Value::text("undefined")}})) {
      log("Failed to markup ElfComment at " + at.shown());
      return;
    }
    // addWrap, so the section's end doesn't fail.
    at = Addr{at.space, (at.offset + static_cast<std::uint64_t>(length)) & at.base->max_offset(), at.base};
  }
}

void Builder::markup_pt_notes() {
  for (const ProgramHeader* p : elf_.program_headers(PT_NOTE)) {
    const auto at = find_load_address(p, 0);
    if (!at) {
      log("Failed to identify PT_NOTE load address");
      continue;
    }
    try {
      const std::int64_t size = p->adjusted_load_size();
      if (!block_at(*at) || size <= 0) {
        log("Failed to markup non-loaded PT_NOTE at " + at->shown());
        continue;
      }
      auto bytes = sink_.read(at->value(), static_cast<std::size_t>(size));
      if (!bytes) throw IoError("Unable to read bytes at " + at->shown());
      ByteProvider provider = ByteProvider::from_bytes(std::move(*bytes), "PT_NOTE");
      BinaryReader r(provider, !elf_.big_endian());
      Addr note_at = *at;
      while (r.index() < r.length()) {
        const std::uint64_t start = r.index();
        const Note note = Note::read(r);
        r.align(4);  // a payload that isn't
        const auto length = static_cast<std::int64_t>(r.index() - start);
        // DataUtilities.isUndefinedData: nothing there yet, or only undefined data; where there's
        // no data at all (an instruction, inside data) Java's NullPointerException ends it.
        const auto unit = sink_.unit_containing(note_at.value());
        if (unit && (unit->instruction || !(unit->start == note_at.value()))) throw IoError("no data at " + note_at.shown());
        const bool undefined = !unit || (unit->data_type && unit->data_type->starts_with("undefined"));
        if (undefined) {
          // ElfNote's toStructure names it ElfNote_<name length>_<description length>.
          const std::string name = "ElfNote_" + std::to_string(note.name_length) + "_" + std::to_string(note.description.size());
          const auto type = define(note_structure(name, note.name_length, static_cast<int>(note.description.size())).fields());
          if (type && try_apply("create_data", {{"address", Value::text(note_at.text())}, {"type", Value::text(*type)}, {"clear", Value::text("undefined")}})) {
            set_comment(note_at, "EOL", "ELF Note \"" + note.name + "\", " + format_hex(static_cast<std::uint32_t>(note.vendor_type), 1) + "h");
          } else {
            log("Failed to markup ELF Note at " + note_at.shown() + ": data conflict");
          }
        }
        note_at = note_at.add(length);
      }
    } catch (const IoError&) {
      // Some formats aren't understood, and fail as badly.
      log("Failed to parse and markup ELF Note starting at " + at->shown());
    }
  }
}

void Builder::markup_go_info() {
  // GolangElfInfoProducer: its readers in Map.of's order; each marks up a section of its own.
  markup_go_build_info();
  markup_go_build_id();
}

namespace {

/// What Java throws that isn't an IOException (an index out of bounds, a null): it ends the
/// load, where an IOException ends only the item it was reading.
struct RuntimeFailure {
  std::string message;
};

/// LEB128.read(is, false): an unsigned LEB128 as Java's long holds it, and how many bytes it took.
std::pair<std::int64_t, int> read_uleb128(BinaryReader& r) {
  std::uint64_t value = 0;
  int shift = 0, length = 0;
  while (true) {
    const std::uint8_t b = r.next_u8();
    ++length;
    if (shift == 70 || (shift == 63 && b > 1)) throw IoError("Unsupported LEB128 value, too large to fit in 64bit java long variable");
    value |= static_cast<std::uint64_t>(b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) == 0) break;
  }
  return {static_cast<std::int64_t>(value), length};
}

/// new String(bytes, UTF_8).
std::string utf8(const std::vector<std::byte>& bytes) {
  const auto* data = reinterpret_cast<const std::uint8_t*>(bytes.data());
  return program::java_string(std::span(data, bytes.size()), "UTF-8").value_or(std::string());
}

/// SymbolUtilities.replaceInvalidChars(s, true): each invalid code point an underscore.
std::string underscored(const compat::Profile& profile, const std::string& s) {
  const auto ranges = profile.symbol_name_invalid;
  const auto invalid = [&](std::int32_t cp) {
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
    if (invalid(cp)) {
      out += '_';
    } else {
      out.append(s, i, n);
    }
    i += n;
  }
  return out;
}

}  // namespace

void Builder::markup_go_build_info() {
  Addr at;
  const auto bytes = block_bytes(".go.buildinfo", at);
  if (!bytes) return;
  const bool little = !elf_.big_endian();
  const program::AddressSpace& space = default_space();
  golang::Memory memory;
  memory.read = [&](std::uint64_t offset, std::uint64_t n) { return golang::read_memory(sink_, space.name, space.max_offset(), offset, n); };
  memory.unsigned_type = [&](int size) { return golang::unsigned_type(language_.compiler_spec().data_organization, size); };

  golang::BuildInfo info;
  try {
    BinaryReader r(*bytes, little);
    info = golang::read_build_info(r, little, memory);
  } catch (const IoError&) {
    return;  // readItemFromSection only warns
  } catch (const golang::Failure& e) {
    throw IoError(e.message);
  }

  // markupProgram: decorateProgramInfo, then the structure over default data only.
  for (const auto& [key, value] : golang::program_info(info)) set_program_info(key, value);
  const auto type = define(golang::build_info_type(info).fields());
  if (!type) return;
  (void)try_apply("create_data", {{"address", Value::text(at.text())}, {"type", Value::text(*type)}, {"clear", Value::text("default")}});
}

void Builder::markup_go_build_id() {
  // NoteGoBuildId: an ElfNote named "Go" holding the build id.
  Addr at;
  const auto bytes = block_bytes(".note.go.buildid", at);
  if (!bytes) return;
  BinaryReader r(*bytes, !elf_.big_endian());
  Note note;
  try {
    note = Note::read(r);
    if (note.name != "Go") throw IoError("Invalid note name: " + note.name);
  } catch (const IoError&) {
    return;
  }
  set_program_info("Golang BuildId", utf8(note.description));
  StructType t("/golang/NoteGoBuildId_" + std::to_string(note.description.size()));
  t.add("dword", "namesz", "Length of name field").add("dword", "descsz", "Length of description field").add("dword", "type", "Vendor specific type");
  if (note.name_length > 0) t.add("string", "name", "Vendor name", note.name_length);
  t.add("string-utf8", "BuildId", {}, static_cast<int>(note.description.size()));
  const auto type = define(t.fields());
  if (!type) return;
  (void)try_apply("create_data", {{"address", Value::text(at.text())}, {"type", Value::text(*type)}, {"clear", Value::text("undefined")}});
}

namespace {

/// GnuBuildAttribute: one of annobin's notes. Its name is "GA", the value's type ('$' a string,
/// '*' a number, '!' false, '+' true), the attribute's id (a byte, or a string from 32 on), then
/// the value; its description, if two pointers, the range it covers.
struct BuildAttribute {
  std::uint64_t offset = 0;  ///< from the section's start
  int name_length = 0;       ///< with its alignment
  std::vector<std::byte> name;
  std::int32_t vendor_type = 0;
  std::vector<std::byte> description;

  static constexpr std::uint64_t kIdOffset = 3;

  [[nodiscard]] std::optional<int> id() const {
    if (name.size() < kIdOffset + 1) return std::nullopt;
    return static_cast<int>(static_cast<std::uint8_t>(name[kIdOffset]));
  }
  [[nodiscard]] bool string_id() const { return id() && *id() >= 32 && *id() < 127; }
  [[nodiscard]] std::string id_string() const {
    // AttributeId.of.
    static constexpr std::array<const char*, 9> kIds = {"RESERVED", "VERSION", "STACK_PROT", "RELRO", "STACKSIZE", "TOOL", "ABI", "POSITION_INDEPENDENCE", "SHORT_ENUM"};
    const auto i = id();
    if (!i) return "unknown";
    if (string_id()) {
      try {
        const ByteProvider p = ByteProvider::from_bytes(name, "name");
        return "\"" + BinaryReader(p, true).utf8_string(kIdOffset) + "\"";
      } catch (const IoError&) {
        return "unknown";
      }
    }
    if (*i >= 9 && *i <= 31) return "RESERVED1";
    if (*i >= 127) return "RESERVED2";
    return kIds[static_cast<std::size_t>(*i)];
  }
  [[nodiscard]] std::optional<std::string> value(bool little) const {
    if (name.size() <= 2) return std::nullopt;
    const char kind = static_cast<char>(name[2]);
    if (kind != '$' && kind != '*' && kind != '!' && kind != '+') return std::nullopt;
    try {
      const ByteProvider p = ByteProvider::from_bytes(name, "name");
      BinaryReader r(p, little);
      // getValueOffset: past a string id's NUL, else past the id's byte.
      r.set_index(kIdOffset + 1);
      if (string_id()) {
        r.set_index(kIdOffset);
        try {
          (void)r.next_utf8_string();
        } catch (const IoError&) {
        }
      }
      switch (kind) {
        case '$':
          return r.next_utf8_string();
        case '*':
          return std::to_string(read_uleb128(r).first);
        case '!':
          return "false";
        default:
          return "true";
      }
    } catch (const IoError&) {
      return std::nullopt;
    }
  }
  /// AttributeType: OPEN and FUNC, with their descriptions.
  [[nodiscard]] std::optional<std::pair<std::string, std::string>> type() const {
    if (vendor_type == 0x100) return std::pair<std::string, std::string>{"OPEN", "open range"};
    if (vendor_type == 0x101) return std::pair<std::string, std::string>{"FUNC", "func symbol range"};
    return std::nullopt;
  }
  [[nodiscard]] std::string label(bool little) const {
    return "gnu.build.attribute_" + (type() ? type()->first : std::string("unknown")) + "_" + id_string() + "=" + value(little).value_or("unknown");
  }
  [[nodiscard]] std::string shown(bool little) const { return id_string() + "=" + value(little).value_or("unknown"); }
};

}  // namespace

void Builder::markup_build_attributes() {
  Addr at;
  const auto bytes = block_bytes(".gnu.build.attributes", at);
  if (!bytes) return;
  const bool little = !elf_.big_endian();
  // GnuBuildAttributes.read: the notes up to the end, or to one that can't be read.
  std::vector<BuildAttribute> attributes;
  BinaryReader r(*bytes, little);
  while (r.index() < r.length()) {
    BuildAttribute a;
    a.offset = r.index();
    try {
      const std::uint32_t name_length = r.next_u32(), description_length = r.next_u32();
      if (name_length > 0x7fffffff || description_length > 0x7fffffff) throw IoError("unsigned int too large");
      a.vendor_type = r.next_s32();
      if (name_length > kMaxSaneNameLength || description_length > kMaxSaneDescriptionLength) throw IoError("Invalid Note lengths");
      a.name = r.next_bytes(name_length);
      a.name_length = static_cast<int>(name_length + r.align(4));
      a.description = r.next_bytes(description_length);
    } catch (const IoError&) {
      break;
    }
    attributes.push_back(std::move(a));
  }

  const int pointer = pointer_size();
  const program::AddressSpace& space = default_space();
  using Span = std::pair<Addr, Addr>;
  // getRange: the description's two pointers from the image base's space, the end one before
  // the second; where an offset doesn't fit the space, AddressOutOfBoundsException.
  const auto range_of = [&](const BuildAttribute& a) -> std::optional<Span> {
    if (a.description.size() != static_cast<std::size_t>(pointer) * 2) return std::nullopt;
    const ByteProvider p = ByteProvider::from_bytes(a.description, "description");
    BinaryReader d(p, little);
    const auto address = [&](std::uint64_t offset) {
      const std::uint64_t max = space.max_offset();
      const auto signed_offset = static_cast<std::int64_t>(offset);
      if (space.bits >= 64 || max == ~std::uint64_t{0} || offset <= max) return Addr{space.name, offset, &space};
      if (signed_offset < 0 && static_cast<std::uint64_t>(-(signed_offset + 1)) <= max) return Addr{space.name, offset + max + 1, &space};
      throw RuntimeFailure{"AddressOutOfBoundsException: Offset must be between 0x0 and 0x" + format_hex(max, 1) + ", got 0x" + format_hex(offset, 1) + " instead!"};
    };
    const std::uint64_t start = d.next_value(pointer), end = d.next_value(pointer);
    return Span{address(start), address(end - 1)};
  };
  const auto shown = [](const Span& range) { return range.first.shown() + "-" + range.second.shown(); };

  try {
    // markupRange: the comments at a group's range's ends.
    const auto markup_range = [&](const std::vector<const BuildAttribute*>& group) {
      if (group.empty()) return;
      const BuildAttribute& first = *group.front();
      const auto range = range_of(first);
      if (!range) return;
      std::string all;
      for (const BuildAttribute* a : group) all += (all.empty() ? "" : ", ") + a->shown(little);
      if (!first.type()) throw RuntimeFailure{"NullPointerException in GnuBuildAttributes.markupRange"};
      const std::string kind = first.type()->second;
      append_comment(range->first, "EOL", "start gnu build attribs(" + kind + ") " + shown(*range) + "\n" + all);
      append_comment(range->second, "EOL", "end gnu build attribs(" + kind + ") " + shown(*range) + "\n" + all);
    };

    // markupProgram: each attribute marked up, and sequential ones grouped until one gives a
    // different range or is of the other type.
    std::vector<const BuildAttribute*> group;
    std::optional<std::string> previous_type;
    std::optional<Span> previous_range;
    for (const BuildAttribute& a : attributes) {
      const Addr item = at.add(static_cast<std::int64_t>(a.offset));
      const auto range = range_of(a);
      // GnuBuildAttribute.markupProgram: the comment, the label, the note's structure, and its
      // pointers' references.
      append_comment(item, "EOL", a.shown(little) + (range ? ", range=" + shown(*range) : std::string()));
      [&]() {
        const std::string label = underscored(elf_.profile(), a.label(little));
        if (!try_apply("create_label", {{"address", Value::text(item.text())}, {"name", Value::text(label)}})) return;
        StructType t("/ELF/GnuBuildAttribute_" + std::to_string(a.name.size()) + "_" + std::to_string(a.description.size()));
        t.add("dword", "namesz", "Length of name field").add("dword", "descsz", "Length of description field").add("dword", "type", "Vendor specific type");
        t.add("char[" + std::to_string(a.name_length) + "]", "name");
        if (a.description.size() == static_cast<std::size_t>(pointer) * 2) {
          t.add("pointer", "start").add("pointer", "end");
        } else if (!a.description.empty()) {
          t.add("byte[" + std::to_string(a.description.size()) + "]", "unknown");
        }
        const auto type = define(t.fields());
        if (!type || !try_apply("create_data", {{"address", Value::text(item.text())}, {"type", Value::text(*type)}, {"clear", Value::text("undefined")}})) return;
        if (range) {
          const Addr start_field = item.add(12 + a.name_length);
          add_reference(start_field, range->first, 0, "DATA", changeset::Source::Imported);
          add_reference(start_field.add(pointer), range->second, 0, "DATA", changeset::Source::Imported);
        }
      }();
      const auto type = a.type() ? std::optional(a.type()->first) : std::nullopt;
      if ((range && previous_range && !(previous_range->first == range->first && previous_range->second == range->second)) || type != previous_type) {
        markup_range(group);
        group.clear();
        previous_range = range;
      }
      previous_type = type;
      group.push_back(&a);
    }
    markup_range(group);
  } catch (const RuntimeFailure& e) {
    throw IoError(e.message);
  }
}

}  // namespace geryon::loaders::elf
