// ElfBinaryAnalysisCommand (ghidra.app.cmd.formats): a Raw Binary import of an ELF file, its
// header, program and section headers, interpreter, dynamic table, symbol, string and relocation
// tables laid down as ElfHeader's StructConverter types, with their labels, comments, fragments
// and the dynamic table's references. Addresses are file offsets in the default space.

#include <algorithm>
#include <array>
#include <cstdio>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/compat/compat.hh"
#include "geryon/formats/elf/elf_extension.hh"
#include "geryon/formats/elf/elf_header.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "header_annotations.hh"

namespace geryon::analysis::headers {

namespace {

namespace elf = formats::elf;

constexpr std::string_view kOverflow = "ghidra.program.model.address.AddressOverflowException";
constexpr std::string_view kCodeUnitInsertion = "ghidra.program.model.util.CodeUnitInsertionException";
constexpr std::string_view kNullPointer = "java.lang.NullPointerException";

/// StringUtilities.pad(Integer.toHexString(v), '0', 8).
std::string padded_hex(std::int32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof buf, "%08x", static_cast<unsigned>(v));
  return buf;
}

/// String.trim.
std::string java_trim(const std::string& s) {
  std::size_t a = 0, b = s.size();
  while (a < b && static_cast<unsigned char>(s[a]) <= ' ') ++a;
  while (b > a && static_cast<unsigned char>(s[b - 1]) <= ' ') --b;
  return s.substr(a, b - a);
}

/// StringUtils.isBlank.
bool blank(const std::optional<std::string>& s) {
  if (!s) return true;
  for (const char c : *s) {
    if (!(c == ' ' || (c >= '\t' && c <= '\r') || (c >= '\x1c' && c <= '\x1f'))) return false;
  }
  return true;
}

/// Address.addNoWrap: AddressOverflowException past the space's ends.
Address add_no_wrap(Address a, std::int64_t displacement) {
  try {
    return Flat::add(a, displacement);
  } catch (const JavaException&) {
    throw JavaException(std::string(kOverflow), "Address Overflow in add: " + program::ghidra_address_string(a) + " + " + std::to_string(displacement));
  }
}

const char* const kOffsetComment = "location to apply the relocation action";
const char* const kInfoComment = "the symbol table index and the type of relocation";
const char* const kAddendComment = "a constant addend used to compute the relocatable field value";

class ElfCommand final : public Command {
 public:
  [[nodiscard]] std::string_view name() const override { return "ELF Header Annotation"; }

  /// canApply: a Raw Binary whose default space's first four bytes are ELF's magic; a read that
  /// throws is no.
  [[nodiscard]] bool can_apply(const program::Program& p) const override {
    if (executable_format(p) != kBinaryName) return false;
    const program::AddressSpace* space = p.addresses().default_space();
    // Memory.getBytes(0, magic): the bytes there are from the first, as many as are.
    static constexpr std::uint8_t kMagic[] = {0x7f, 'E', 'L', 'F'};
    std::uint8_t got[4] = {};
    const program::MemoryBlock* first = p.block_at(Address{space, 0});
    if (first == nullptr) return false;  // MemoryAccessException
    for (std::uint64_t i = 0; i < 4; ++i) {
      const program::MemoryBlock* b = p.block_at(Address{space, i});
      if (b == nullptr || !b->initialized()) break;
      std::array<std::byte, 1> one{};
      if (!p.read_block(*b, i - b->start.offset, one)) break;
      got[i] = static_cast<std::uint8_t>(one[0]);
    }
    return std::equal(std::begin(kMagic), std::end(kMagic), std::begin(got));
  }

  bool callback(Flat& api) override {
    const formats::ByteProvider provider = api.provider();
    std::optional<elf::Header> header;
    try {
      header.emplace(provider, api.program().profile(), [this](const std::string& m) { messages().append(m); });
    } catch (const formats::IoError&) {
      // new ElfHeader's ElfException.
      messages().append("Not a binary ELF program: ELF header not found.");
      return false;
    }
    elf::Header& h = *header;
    try {
      h.parse(elf::find_extension(h));
    } catch (const formats::IoError& e) {
      throw io_exception(e);
    }
    process_elf_header(api, h);
    process_program_headers(api, h);
    process_section_headers(api, h);
    process_interpreter(api, h);
    process_dynamic(api, h, provider);
    process_symbol_tables(api, h);
    process_strings(api, h);
    process_relocation_tables(api, h);
    return true;
  }

 private:
  /// addr(offset): the default space's address (wordsize 1 assumed, Java's FIXME).
  static Address addr(Flat& api, std::int64_t offset) { return api.to_addr(offset); }

  // --- the types (ElfHeader and its parts' toDataType) ---------------------------------------------

  static TypePtr header_type(const elf::Header& h) {
    const TypePtr word = h.is_32bit() ? dt::dword() : dt::qword();
    auto t = Type::structure({"ELF"}, h.is_32bit() ? "Elf32_Ehdr" : "Elf64_Ehdr");
    t->add(dt::byte(), "e_ident_magic_num").add(dt::string(), "e_ident_magic_str", {}, 3);  // "ELF"
    t->add(dt::byte(), "e_ident_class").add(dt::byte(), "e_ident_data").add(dt::byte(), "e_ident_version").add(dt::byte(), "e_ident_osabi");
    t->add(dt::byte(), "e_ident_abiversion").add(Type::array(dt::byte(), elf::kPadLength), "e_ident_pad");
    t->add(dt::word(), "e_type").add(dt::word(), "e_machine").add(dt::dword(), "e_version");
    t->add(word, "e_entry").add(word, "e_phoff").add(word, "e_shoff");
    t->add(dt::dword(), "e_flags").add(dt::word(), "e_ehsize").add(dt::word(), "e_phentsize").add(dt::word(), "e_phnum").add(dt::word(), "e_shentsize");
    t->add(dt::word(), "e_shnum").add(dt::word(), "e_shstrndx");
    return t;
  }

  /// getTypeDataType and getTagDataType: an enum of the header's type map (with its suffix), its
  /// values as the map gives them.
  static TypePtr type_enum(const elf::Header& h, std::string base, std::span<const compat::ElfType> types, int size) {
    if (const auto suffix = h.type_suffix()) base += *suffix;
    auto e = Type::enumeration({"ELF"}, base, size);
    for (const compat::ElfType& t : types) e->value(std::string(t.name), t.value);
    return e;
  }

  static TypePtr program_header_type(const elf::Header& h) {
    const TypePtr type = type_enum(h, "Elf_ProgramHeaderType", h.types().program_header, 4);
    auto t = Type::structure({"ELF"}, h.is_32bit() ? "Elf32_Phdr" : "Elf64_Phdr");
    if (h.is_32bit()) {
      t->add(type, "p_type");
      for (const char* field : {"p_offset", "p_vaddr", "p_paddr", "p_filesz", "p_memsz", "p_flags", "p_align"}) t->add(dt::dword(), field);
    } else {
      t->add(type, "p_type").add(dt::dword(), "p_flags");
      for (const char* field : {"p_offset", "p_vaddr", "p_paddr", "p_filesz", "p_memsz", "p_align"}) t->add(dt::qword(), field);
    }
    return t;
  }

  static TypePtr section_header_type(const elf::Header& h) {
    const TypePtr type = type_enum(h, "Elf_SectionHeaderType", h.types().section_header, 4);
    const TypePtr word = h.is_32bit() ? dt::dword() : dt::qword();
    auto t = Type::structure({"ELF"}, h.is_32bit() ? "Elf32_Shdr" : "Elf64_Shdr");
    t->add(dt::dword(), "sh_name").add(type, "sh_type");
    t->add(word, "sh_flags").add(word, "sh_addr").add(word, "sh_offset").add(word, "sh_size");
    t->add(dt::dword(), "sh_link").add(dt::dword(), "sh_info");
    t->add(word, "sh_addralign").add(word, "sh_entsize");
    return t;
  }

  // --- the header and its tables -----------------------------------------------------------------

  static void process_elf_header(Flat& api, const elf::Header& h) {
    const TypePtr t = header_type(h);
    const Address start = addr(api, 0);
    api.create_data(start, t);
    api.create_fragment(std::nullopt, t->name, start, t->length());
  }

  static void process_program_headers(Flat& api, const elf::Header& h) {
    const int count = h.e_phnum;
    // e_phentsize (a short) times the count, as an int.
    const auto size = static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::int32_t>(h.e_phentsize)) * static_cast<std::uint32_t>(count));
    if (size == 0) return;
    const auto& headers = h.program_headers();
    if (headers.empty()) {
      throw JavaException("java.lang.ArrayIndexOutOfBoundsException", "Index 0 out of bounds for length 0");
    }
    // The first header's structure, cloned into the program's manager, as an array of the count
    // (the array's element length, given as the table's size, is the structure's own).
    const TypePtr element = program_header_type(h);
    const TypePtr array = Type::array(element, count);
    const Data data = api.create_data(addr(api, h.e_phoff), array);
    api.create_fragment(std::nullopt, element->name, data.address, data.length);
    const int stride = element->length();
    for (std::size_t i = 0; i < headers.size(); ++i) {
      if (api.canceled()) break;
      // array.getComponent(i): none past the count, whose comment then is a NullPointerException.
      if (static_cast<int>(i) >= count) throw JavaException(std::string(kNullPointer), std::nullopt);
      api.set_comment_at(Flat::add(data.address, static_cast<std::int64_t>(i) * stride), edit::CommentKind::Eol, headers[i].comment());
      const Address at = addr(api, headers[i].p_offset);
      api.create_label(at, headers[i].type_name(), true, api.editor().analysis_source());
    }
  }

  static void process_section_headers(Flat& api, const elf::Header& h) {
    const auto& sections = h.sections();
    for (std::size_t i = 0; i < sections.size(); ++i) {
      if (api.canceled()) break;
      const elf::SectionHeader& s = sections[i];
      const std::string& name = s.name;
      const TypePtr t = section_header_type(h);
      // e_shoff plus i times e_shentsize, as Java's long and int arithmetic gives it.
      const std::int64_t offset = h.e_shoff + static_cast<std::int32_t>(static_cast<std::uint32_t>(i) * static_cast<std::uint32_t>(static_cast<std::int32_t>(h.e_shentsize)));
      const Address start = addr(api, offset);
      api.create_data(start, t);
      api.create_fragment(std::nullopt, t->name, start, t->length());
      // listing.getCodeUnitAt(addr(offset)): the structure just made.
      plate_or_null(api, addr(api, offset), "#" + std::to_string(i) + ") " + name + " at 0x" + long_hex(s.address()), edit::CommentKind::Plate);
      if (s.sh_type == elf::SHT_NOBITS || s.sh_size == 0 || s.invalid_offset()) continue;
      const Address data = addr(api, s.sh_offset);
      api.create_fragment(std::nullopt, name + "_DATA", data, s.sh_size);
      try {
        api.create_label(data, name, true, api.editor().analysis_source());
      } catch (const JavaException&) {
        // ignore
      }
      plate_or_null(api, data, name + " Size: 0x" + long_hex(s.sh_size), edit::CommentKind::Pre);
    }
  }

  /// listing.getCodeUnitAt(at).setComment(kind, text): no code unit starts there (inside another,
  /// or outside memory) is Java's NullPointerException.
  static void plate_or_null(Flat& api, Address at, const std::string& text, edit::CommentKind kind) {
    if (!api.model().memory().contains(at)) throw JavaException(std::string(kNullPointer), std::nullopt);
    if (const auto unit = api.model().defined_unit(at); unit && unit->first != at) throw JavaException(std::string(kNullPointer), std::nullopt);
    api.set_comment_at(at, kind, text);
  }

  void process_interpreter(Flat& api, const elf::Header& h) {
    for (const elf::ProgramHeader* p : h.program_headers(elf::PT_INTERP)) {
      if (api.canceled()) break;
      const std::int64_t offset = p->p_offset;
      if (offset == 0) return;  // Msg.warn: "Dynamic table appears to have been stripped from binary"
      try {
        api.create_ascii_string(addr(api, offset));
      } catch (const JavaException& e) {
        if (e.java_class() == kOverflow || e.java_class() == kCodeUnitInsertion) {
          messages().append("Failed to markup PT_INTERP string: " + e.message_text());
        } else {
          messages().append_exception(e);
        }
      }
    }
  }

  // --- the dynamic table -------------------------------------------------------------------------

  void process_dynamic(Flat& api, const elf::Header& h, const formats::ByteProvider& provider) {
    const elf::DynamicTable* table = h.dynamic_table();
    if (table == nullptr) return;
    try {
      const Address at = addr(api, table->file_offset);
      api.create_label(at, "_DYNAMIC", false, api.editor().analysis_source());
      // ElfDynamicTable.toDataType: an array of Elf32_Dyn or Elf64_Dyn (and the suffix), d_tag an
      // enum of the dynamic types.
      const int word = h.is_32bit() ? 4 : 8;
      std::string name = h.is_32bit() ? "Elf32_Dyn" : "Elf64_Dyn";
      if (const auto suffix = h.type_suffix()) name += *suffix;
      auto dyn = Type::structure({"ELF"}, name);
      dyn->add(type_enum(h, h.is_32bit() ? "Elf32_DynTag" : "Elf64_DynTag", h.types().dynamic, word), "d_tag");
      dyn->add(h.is_32bit() ? dt::dword() : dt::qword(), "d_val");
      const Data data = api.create_data(at, Type::array(dyn, static_cast<int>(table->dynamics.size())));
      // The strings are read through a reader of the program's byte order.
      const bool little = !api.program().big_endian();
      for (std::size_t i = 0; i < table->dynamics.size(); ++i) {
        if (api.canceled()) break;
        const elf::Dynamic& d = table->dynamics[i];
        const Address entry = Flat::add(data.address, static_cast<std::int64_t>(i) * 2 * word);
        const compat::ElfType* type = h.dynamic_type(d.tag);
        const std::string comment = type != nullptr ? std::string(type->name) + " - " + std::string(type->description) : "DT_0x" + padded_hex(d.tag);
        api.set_comment_at(entry, edit::CommentKind::Eol, comment);
        const Address value = Flat::add(entry, word);
        if (type != nullptr) {
          if (type->value_type == "ADDRESS") {
            add_dynamic_reference(api, h, d, value);
          } else if (type->value_type == "STRING") {
            add_dynamic_string_comment(api, h, d, value, provider, little);
          }
        } else {
          // A tag the map doesn't know: referenced as an address too.
          add_dynamic_reference(api, h, d, value);
        }
      }
    } catch (const JavaException& e) {
      messages().append("Could not markup dynamic section: " + e.text());
    }
  }

  void add_dynamic_string_comment(Flat& api, const elf::Header& h, const elf::Dynamic& d, Address value, const formats::ByteProvider& provider, bool little) {
    const elf::StringTable* strings = h.dynamic_string_table();
    if (strings == nullptr) return;
    const std::optional<std::string> text = read_string(h, *strings, d.value, provider, little);
    if (text && !text->empty()) api.set_comment_at(value, edit::CommentKind::Eol, *text);
  }

  /// ElfStringTable.readString(reader, offset) with the reader given: the UTF-8 string trimmed;
  /// none (and an error logged) where it can't be read.
  static std::optional<std::string> read_string(const elf::Header& h, const elf::StringTable& t, std::int64_t offset, const formats::ByteProvider& provider,
                                                bool little) {
    if (t.file_offset < 0) return std::nullopt;
    try {
      if (offset >= t.length) throw formats::IoError("String read beyond table bounds");
      const formats::BinaryReader reader(provider, little);
      return java_trim(reader.utf8_string(static_cast<std::uint64_t>(t.file_offset + offset)));
    } catch (const formats::IoError&) {
      h.log("Failed to read Elf String at offset 0x" + long_hex(offset) + " within String Table at offset 0x" + long_hex(t.file_offset));
    }
    return std::nullopt;
  }

  static void add_dynamic_reference(Flat& api, const elf::Header& h, const elf::Dynamic& d, Address from) {
    const std::int64_t value = d.value;
    const elf::ProgramHeader* load = h.program_load_header_containing(value);
    if (load == nullptr) return;  // unable to find loaded
    std::int64_t offset = 0;
    try {
      offset = load->offset_of(value);
    } catch (const formats::IoError& e) {
      // ElfProgramHeader.getOffset's UnsupportedOperationException (or a division by zero).
      const std::string message = e.what();
      if (message == "/ by zero") throw JavaException("java.lang.ArithmeticException", message);
      throw JavaException("java.lang.UnsupportedOperationException", message);
    }
    const Address to = addr(api, offset);
    api.add_memory_reference(from, to, "DATA", api.editor().analysis_source(), 0);
    try {
      // getTagAsString: the type's name, or DT_0x and the tag.
      const compat::ElfType* type = h.dynamic_type(d.tag);
      api.create_label(to, "_" + (type != nullptr ? std::string(type->name) : "DT_0x" + padded_hex(d.tag)), true, api.editor().analysis_source());
    } catch (const JavaException&) {
      // ignore
    }
  }

  // --- symbol, string and relocation tables ------------------------------------------------------

  void process_symbol_tables(Flat& api, const elf::Header& h) {
    for (const auto& table : h.symbol_tables()) {
      if (api.canceled()) break;
      const Address at = addr(api, table->file_offset);
      const auto entry_size = static_cast<std::int32_t>(table->entry_size);  // getEntrySize: (int)
      try {
        // ElfSymbolTable.toDataType.
        auto sym = Type::structure({"ELF"}, h.is_32bit() ? "Elf32_Sym" : "Elf64_Sym");
        if (h.is_32bit()) {
          sym->add(dt::dword(), "st_name").add(dt::dword(), "st_value").add(dt::dword(), "st_size").add(dt::byte(), "st_info").add(dt::byte(), "st_other");
          sym->add(dt::word(), "st_shndx");
        } else {
          sym->add(dt::dword(), "st_name").add(dt::byte(), "st_info").add(dt::byte(), "st_other").add(dt::word(), "st_shndx").add(dt::qword(), "st_value");
          sym->add(dt::qword(), "st_size");
        }
        const int remaining = entry_size - sym->length();
        if (remaining > 0) sym->add(Type::array(dt::byte(), remaining), "st_unknown");
        if (table->entry_size == 0) throw JavaException("java.lang.ArithmeticException", "/ by zero");
        const auto count = static_cast<std::int32_t>(table->length / table->entry_size);
        if (count < 0) throw JavaException("java.lang.IllegalArgumentException", "Array dimension must be positive: " + std::to_string(count));
        api.create_data(at, Type::array(sym, count));
      } catch (const JavaException& e) {
        messages().append("Could not markup symbol table: " + e.text());
        return;  // and no other table
      }
      for (std::size_t j = 0; j < table->symbols.size(); ++j) {
        if (api.canceled()) return;
        const elf::Symbol& s = table->symbols[j];
        if (blank(s.name)) continue;
        try {
          const auto displacement = static_cast<std::int32_t>(static_cast<std::uint32_t>(j) * static_cast<std::uint32_t>(entry_size));
          const Address current = Flat::add(at, displacement);
          api.set_comment_at(current, edit::CommentKind::Eol, *s.name + " at 0x" + long_hex(s.st_value));
        } catch (const JavaException& e) {
          messages().append("Could not markup symbol table: " + e.text());
        }
      }
    }
  }

  void process_strings(Flat& api, const elf::Header& h) {
    for (const elf::SectionHeader* section : h.sections(elf::SHT_STRTAB)) {
      if (api.canceled()) break;
      try {
        Address at = addr(api, section->sh_offset);
        Address max = add_no_wrap(at, section->sh_size - 1);
        const program::MemoryBlock* block = api.program().block_at(at);
        if (block == nullptr) {
          messages().append("Unable to markup string table at " + program::ghidra_address_string(at) + " - block not found");
          continue;
        }
        if (max > block->end()) {
          messages().append("Truncated string table markup at " + program::ghidra_address_string(at) + " - block too short");
          max = block->end();
        }
        at = add_no_wrap(at, 1);
        while (at < max) {
          const Data d = api.create_ascii_string(at);
          at = add_no_wrap(at, d.length);
        }
      } catch (const JavaException& e) {
        if (e.java_class() == kOverflow || e.java_class() == kCodeUnitInsertion) {
          messages().append("Failed to markup string table: " + e.message_text());
        } else {
          messages().append_exception(e);
        }
      }
    }
  }

  void process_relocation_tables(Flat& api, const elf::Header& h) {
    for (const auto& table : h.relocation_tables()) {
      if (api.canceled()) break;
      const std::string section = table->section != nullptr ? table->section->name : "<section-not-found>";
      const Address at = addr(api, table->file_offset);
      try {
        const TypePtr type = relocation_table_type(api, h, *table, at);
        api.create_data(at, type);
      } catch (const JavaException& e) {
        messages().append("Could not markup relocation table for " + section + " - " + e.text());
      }
    }
  }

  /// ElfRelocationTable.toDataType: the RELR and Android forms are types of their own; else an
  /// array of the relocation class's entry (MIPS64's splits r_info).
  static TypePtr relocation_table_type(Flat& api, const elf::Header& h, const elf::RelocationTable& table, Address at) {
    if (table.format == elf::RelocationTable::Format::Relr) return relr_type(api, table, at);
    if (table.format == elf::RelocationTable::Format::Android) return Type::builtin("AndroidElfRelocationTable");
    std::shared_ptr<Type> rel;
    if (h.extension().mips64_relocations(h)) {
      // MIPS_Elf64Relocation.toDataType.
      rel = Type::structure({"ELF"}, std::string("Elf64_MIPS_Rel") + (table.addend ? "a" : ""));
      rel->add(dt::qword(), "r_offset", kOffsetComment).add(dt::dword(), "r_sym").add(dt::byte(), "r_ssym").add(dt::byte(), "r_rtype3");
      rel->add(dt::byte(), "r_rtype2").add(dt::byte(), "r_rtype1");
      if (table.addend) rel->add(dt::qword(), "r_addend", kAddendComment);
    } else {
      const TypePtr word = h.is_32bit() ? dt::dword() : dt::qword();
      rel = Type::structure({"ELF"}, std::string(h.is_32bit() ? "Elf32_Rel" : "Elf64_Rel") + (table.addend ? "a" : ""));
      rel->add(word, "r_offset", kOffsetComment).add(word, "r_info", kInfoComment);
      if (table.addend) rel->add(word, "r_addend", kAddendComment);
    }
    if (table.entry_size == 0) throw JavaException("java.lang.ArithmeticException", "/ by zero");
    const auto count = static_cast<std::int32_t>(table.length / table.entry_size);
    if (count < 0) throw JavaException("java.lang.IllegalArgumentException", "Array dimension must be positive: " + std::to_string(count));
    return Type::array(rel, count);
  }

  /// ElfRelrRelocationTableDataType: a FactoryStructureDataType, its structure made from the
  /// memory where it's created (the program's byte order): a base, then each run of bitmaps after
  /// it. A read that fails ends it as it stands, with no run after it.
  static TypePtr relr_type(Flat& api, const elf::RelocationTable& table, Address at) {
    const int entry = static_cast<int>(table.entry_size);
    const TypePtr word = entry == 8 ? dt::qword() : dt::dword();
    auto t = Type::structure({"ELF"}, "Elf_RelrRelocationTable_" + long_hex(table.address_offset));
    int index = 0, masks = 0;
    t->add(word, "r_relr_base_" + std::to_string(++index));
    std::int64_t offset = entry;
    auto remaining = static_cast<std::int32_t>(table.length) - entry;
    const bool big = api.program().big_endian();
    while (remaining > 0) {
      std::optional<std::uint64_t> value;
      if (const auto a = next_address(at, offset)) {
        const std::vector<std::uint8_t> b = api.model().bytes(*a, entry);
        if (static_cast<int>(b.size()) == entry) {
          std::uint64_t v = 0;
          for (int i = 0; i < entry; ++i) v |= std::uint64_t{b[static_cast<std::size_t>(big ? entry - 1 - i : i)]} << (8 * i);
          value = v;
        }
      }
      if (!value) return t;  // MemoryAccessException: ignored
      if ((*value & 1) == 1) {
        ++masks;
      } else {
        if (masks != 0) {
          t->add(Type::array(word, masks), "r_relr_bits_" + std::to_string(index));
          masks = 0;
        }
        t->add(word, "r_relr_base_" + std::to_string(++index));
      }
      offset += entry;
      remaining -= entry;
    }
    if (masks != 0) t->add(Type::array(word, masks), "r_relr_bits_" + std::to_string(index));
    return t;
  }

  static std::optional<Address> next_address(Address a, std::int64_t offset) {
    try {
      return Flat::add(a, offset);
    } catch (const JavaException&) {
      return std::nullopt;
    }
  }
};

}  // namespace

std::unique_ptr<Command> make_elf_command() { return std::make_unique<ElfCommand>(); }

}  // namespace geryon::analysis::headers
