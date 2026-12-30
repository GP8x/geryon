// ElfProgramBuilder's markup: the ELF header, the program and section header tables, the dynamic
// table, symbol and relocation tables and the hash tables, as data with their comments and
// references.

#include <algorithm>
#include <cctype>

#include "../items.hh"
#include "../types.hh"
#include "elf_builder.hh"

namespace geryon::loaders::elf {

using changeset::Value;
using detail::EnumType;
using detail::StructType;

namespace {

constexpr std::string_view kHeaderBlock = "_elfHeader";
constexpr std::string_view kProgramHeadersBlock = "_elfProgramHeaders";
constexpr std::string_view kSectionHeadersBlock = "_elfSectionHeaders";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// "DT_0x" + StringUtilities.pad(Integer.toHexString(tag), '0', 8).
std::string padded_hex(std::uint32_t v) {
  std::string s = hex(v);
  if (s.size() < 8) s.insert(0, 8 - s.size(), '0');
  return s;
}

bool blank(const std::optional<std::string>& s) {
  return !s || std::ranges::all_of(*s, [](char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; });
}

}  // namespace

// --- helpers ---------------------------------------------------------------------------------

Result<Value> Builder::try_apply(std::string op, Value::Object fields, changeset::Source source) {
  changeset::Item item = detail::item(std::move(op), std::move(fields));
  item.source = source;
  return sink_.apply(std::move(item));
}

std::optional<std::string> Builder::define(const Value::Object& fields) {
  auto made = try_apply("type_define", fields);
  if (!made || made->as_text() == nullptr) {
    log("Failed to define data type: " + (made ? std::string("no path") : made.error().message));
    return std::nullopt;
  }
  return *made->as_text();
}

bool Builder::in_memory(const Addr& at, std::int64_t length) const {
  // Memory.contains(start, end): blocks one after another, with no gap.
  std::uint64_t next = at.offset;
  const std::uint64_t last = at.offset + static_cast<std::uint64_t>(length) - 1;
  const auto blocks = sink_.blocks();
  while (true) {
    const auto in = std::ranges::find_if(blocks, [&](const BlockInfo& b) { return b.contains(AddressValue{at.space, next}); });
    if (in == blocks.end()) return false;
    const std::uint64_t end = in->start.offset + in->length - 1;
    if (end >= last) return true;
    next = end + 1;
  }
}

Result<void> Builder::listing_create_data(const Addr& at, const std::string& type, std::optional<int> length) {
  Value::Object fields{{"address", Value::text(at.text())}, {"type", Value::text(type)}};
  if (length) fields.emplace_back("length", Value::integer(*length));
  auto made = try_apply("create_data", std::move(fields));
  if (!made) return std::unexpected(made.error());
  return {};
}

std::optional<std::uint64_t> Builder::read_unsigned(const Addr& at, int size) const { return read_unsigned(at, size, elf_.big_endian()); }

std::optional<std::uint64_t> Builder::read_unsigned(const Addr& at, int size, bool big) const {
  const auto bytes = sink_.read(at.value(), static_cast<std::size_t>(size));
  if (!bytes) return std::nullopt;
  std::uint64_t v = 0;
  for (int i = 0; i < size; ++i) {
    const auto b = static_cast<std::uint64_t>((*bytes)[static_cast<std::size_t>(big ? i : size - 1 - i)]);
    v = (v << 8) | b;
  }
  return v;
}

// --- the types -------------------------------------------------------------------------------

std::optional<std::string> Builder::header_type() {
  // ElfHeader.toDataType.
  const std::string word = elf_.is_32bit() ? "dword" : "qword";
  StructType t(elf_.is_32bit() ? "/ELF/Elf32_Ehdr" : "/ELF/Elf64_Ehdr");
  t.add("byte", "e_ident_magic_num").add("string", "e_ident_magic_str", {}, 3);
  t.add("byte", "e_ident_class").add("byte", "e_ident_data").add("byte", "e_ident_version").add("byte", "e_ident_osabi").add("byte", "e_ident_abiversion");
  t.add("byte[" + std::to_string(kPadLength) + "]", "e_ident_pad");
  t.add("word", "e_type").add("word", "e_machine").add("dword", "e_version");
  t.add(word, "e_entry").add(word, "e_phoff").add(word, "e_shoff");
  t.add("dword", "e_flags").add("word", "e_ehsize").add("word", "e_phentsize").add("word", "e_phnum").add("word", "e_shentsize").add("word", "e_shnum");
  t.add("word", "e_shstrndx");
  return define(t.fields());
}

int Builder::header_length() const { return elf_.is_32bit() ? 52 : 64; }

std::optional<std::string> Builder::type_enum(std::string base, std::span<const compat::ElfType> types, int size) {
  // getTypeDataType: an enum of the header's type map, its values as the map holds them.
  if (const auto suffix = elf_.type_suffix()) base += *suffix;
  EnumType e("/ELF/" + base, size);
  for (const compat::ElfType& t : types) e.add(std::string(t.name), t.value);
  return define(e.fields());
}

std::optional<std::string> Builder::program_header_type() {
  // ElfProgramHeader.toDataType.
  const auto type = type_enum("Elf_ProgramHeaderType", elf_.types().program_header, 4);
  if (!type) return std::nullopt;
  StructType t(elf_.is_32bit() ? "/ELF/Elf32_Phdr" : "/ELF/Elf64_Phdr");
  if (elf_.is_32bit()) {
    t.add(*type, "p_type").add("dword", "p_offset").add("dword", "p_vaddr").add("dword", "p_paddr").add("dword", "p_filesz").add("dword", "p_memsz");
    t.add("dword", "p_flags").add("dword", "p_align");
  } else {
    t.add(*type, "p_type").add("dword", "p_flags").add("qword", "p_offset").add("qword", "p_vaddr").add("qword", "p_paddr").add("qword", "p_filesz");
    t.add("qword", "p_memsz").add("qword", "p_align");
  }
  return define(t.fields());
}

std::optional<std::string> Builder::section_header_type() {
  // ElfSectionHeader.toDataType.
  const auto type = type_enum("Elf_SectionHeaderType", elf_.types().section_header, 4);
  if (!type) return std::nullopt;
  const std::string word = elf_.is_32bit() ? "dword" : "qword";
  StructType t(elf_.is_32bit() ? "/ELF/Elf32_Shdr" : "/ELF/Elf64_Shdr");
  t.add("dword", "sh_name").add(*type, "sh_type");
  t.add(word, "sh_flags").add(word, "sh_addr").add(word, "sh_offset").add(word, "sh_size");
  t.add("dword", "sh_link").add("dword", "sh_info");
  t.add(word, "sh_addralign").add(word, "sh_entsize");
  return define(t.fields());
}

// --- header and header tables ----------------------------------------------------------------

std::optional<Addr> Builder::header_address() {
  if (auto at = find_load_address(std::int64_t{0}, header_length())) return at;
  if (const auto block = block_named(std::string(kHeaderBlock))) return parse(block->start.space + ":" + hex(block->start.offset));
  return std::nullopt;
}

void Builder::markup_elf_header() {
  const auto type = header_type();
  if (!type) return;
  auto at = find_load_address(std::int64_t{0}, header_length());
  try {
    if (!at) {
      if (!loaders::option_bool(options_, "Import Non-Loaded Data", true)) return;
      at = create_initialized_block(nullptr, nullptr, true, std::string(kHeaderBlock), Addr{"OTHER", 0, &other_space()}, 0, elf_.e_ehsize,
                                    "Elf File Header", false, false, false);
      if (!at) throw IoError("Failed to create the Elf header block");
    }
    create_data(*at, *type);
  } catch (const IoError& e) {
    log("Failed to markup Elf header: " + std::string(e.what()));
  }
}

void Builder::add_header_reference(int ordinal, const Addr& to) {
  // addElfHeaderReferenceMarkup: from the header's e_entry, e_phoff or e_shoff.
  const auto at = header_address();
  if (!at) return;
  const auto unit = sink_.unit_containing(at->value());
  const std::string wanted = elf_.is_32bit() ? "/ELF/Elf32_Ehdr" : "/ELF/Elf64_Ehdr";
  if (!unit || unit->instruction || !(unit->start == at->value()) || unit->data_path != wanted) return;
  const int word = elf_.is_32bit() ? 4 : 8;
  const int offset = 24 + (ordinal - 11) * word;  // e_entry, then e_phoff, e_shoff
  add_reference(at->add(offset), to, 0, "DATA", changeset::Source::Imported);
}

void Builder::markup_program_headers() {
  const auto& headers = elf_.program_headers();
  const std::int64_t size = static_cast<std::int64_t>(elf_.e_phentsize) * static_cast<std::int64_t>(headers.size());
  if (size == 0) return;
  const int entry = elf_.is_32bit() ? 32 : 56;
  auto at = find_load_address(elf_.e_phoff, size);
  try {
    if (!at) {
      if (!loaders::option_bool(options_, "Import Non-Loaded Data", true)) return;
      at = create_initialized_block(nullptr, nullptr, true, std::string(kProgramHeadersBlock), Addr{"OTHER", 0, &other_space()}, elf_.e_phoff,
                                    entry * static_cast<std::int64_t>(headers.size()), "Elf Program Headers", false, false, false);
      if (!at) throw IoError("Failed to create the Elf program headers block");
    }
    add_header_reference(12, *at);
    // Java clones the structure first and resolves the array here, whether its data goes in or not.
    const auto type = program_header_type();
    if (!type) return;
    const std::string array = *type + "[" + std::to_string(headers.size()) + "]";
    apply("type_resolve", {{"type", Value::text(array)}});
    if (!create_data(*at, array)) return;
    const int vaddr = elf_.is_32bit() ? 8 : 16;  // p_vaddr: the third field of Elf32_Phdr, the fourth of Elf64_Phdr
    for (std::size_t i = 0; i < headers.size(); ++i) {
      const Addr component = at->add(static_cast<std::int64_t>(i) * entry);
      set_comment(component, "EOL", headers[i].comment());
      if (headers[i].p_type == PT_NULL || headers[i].p_offset == 0) continue;
      if (const auto segment = find_load_address(&headers[i], 0)) add_reference(component.add(vaddr), *segment, 0, "DATA", changeset::Source::Imported);
    }
  } catch (const IoError& e) {
    log("Failed to markup Elf program/segment headers: " + std::string(e.what()));
  }
}

void Builder::markup_section_headers() {
  auto& sections = elf_.sections();
  const std::int64_t size = static_cast<std::int64_t>(elf_.e_shentsize) * static_cast<std::int64_t>(sections.size());
  if (size == 0) return;
  const int entry = elf_.is_32bit() ? 40 : 64;
  auto at = find_load_address(elf_.e_shoff, size);
  try {
    if (!at) {
      if (!loaders::option_bool(options_, "Import Non-Loaded Data", true)) return;
      at = create_initialized_block(nullptr, nullptr, true, std::string(kSectionHeadersBlock), Addr{"OTHER", 0, &other_space()}, elf_.e_shoff,
                                    entry * static_cast<std::int64_t>(sections.size()), "Elf Section Headers", false, false, false);
      if (!at) throw IoError("Failed to create the Elf section headers block");
    }
    add_header_reference(13, *at);
    const auto type = section_header_type();
    if (!type) return;
    const std::string array = *type + "[" + std::to_string(sections.size()) + "]";
    apply("type_resolve", {{"type", Value::text(array)}});
    if (!create_data(*at, array)) return;
    const int addr = elf_.is_32bit() ? 12 : 16;  // sh_addr
    for (std::size_t i = 0; i < sections.size(); ++i) {
      const Addr component = at->add(static_cast<std::int64_t>(i) * entry);
      set_comment(component, "EOL", sections[i].name + " - " + sections[i].type_name());
      if (const auto section = find_load_address(&sections[i], 0)) add_reference(component.add(addr), *section, 0, "DATA", changeset::Source::Imported);
      if (sections[i].sh_type == SHT_SYMTAB_SHNDX) {
        // markupSymbolSectionHeaderIndex.
        if (const auto table = find_load_address(&sections[i], 0)) create_data(*table, "dword[" + std::to_string(sections[i].sh_size / 4) + "]");
      }
    }
  } catch (const IoError& e) {
    log("Failed to markup Elf section headers: " + std::string(e.what()));
  }
}

// --- dynamic table ---------------------------------------------------------------------------

void Builder::markup_dynamic_table() {
  const DynamicTable* table = elf_.dynamic_table();
  if (table == nullptr) return;
  const auto at = find_load_address(table->file_offset, 1);
  if (!at) {
    log("Failed to locate dynamic table at file offset 0x" + hex(static_cast<std::uint64_t>(table->file_offset)));
    return;
  }
  try {
    create_symbol(*at, "_DYNAMIC", false, false);
    // ElfDynamicTable.toDataType: an array of Elf32_Dyn or Elf64_Dyn, d_tag an enum of the
    // dynamic types.
    const int word = elf_.is_32bit() ? 4 : 8;
    std::string name = elf_.is_32bit() ? "Elf32_Dyn" : "Elf64_Dyn";
    if (const auto suffix = elf_.type_suffix()) name += *suffix;
    // CodeManager.createCodeUnit checks the range before it resolves the type: a table that runs
    // out of memory leaves no type behind.
    const auto length = static_cast<std::int64_t>(table->dynamics.size()) * 2 * word;
    if (length > 0 && !in_memory(*at, length)) {
      log("ELF data markup conflict while applying " + name + "[" + std::to_string(table->dynamics.size()) + "] at " + at->shown());
      return;
    }
    const auto tag = type_enum(elf_.is_32bit() ? "Elf32_DynTag" : "Elf64_DynTag", elf_.types().dynamic, word);
    if (!tag) return;
    StructType dyn("/ELF/" + name);
    dyn.add(*tag, "d_tag").add(elf_.is_32bit() ? "dword" : "qword", "d_val");
    const auto type = define(dyn.fields());
    if (!type) return;
    if (!create_data(*at, *type + "[" + std::to_string(table->dynamics.size()) + "]")) return;
    for (std::size_t i = 0; i < table->dynamics.size(); ++i) {
      const Dynamic& d = table->dynamics[i];
      const Addr entry = at->add(static_cast<std::int64_t>(i) * 2 * word);
      const compat::ElfType* t = elf_.dynamic_type(d.tag);
      set_comment(entry, "EOL", t != nullptr ? std::string(t->name) + " - " + std::string(t->description) : "DT_0x" + padded_hex(static_cast<std::uint32_t>(d.tag)));
      if (t == nullptr) continue;
      const Addr value = entry.add(word);
      if (t->value_type == "ADDRESS") {
        add_dynamic_reference(value, false, "_" + std::string(t->name));
      } else if (t->value_type == "STRING") {
        if (const StringTable* strings = elf_.dynamic_string_table()) {
          const auto text = strings->read(d.value);
          if (text && !text->empty()) set_comment(value, "EOL", *text);
        }
      }
    }
  } catch (const IoError& e) {
    log("Failed to process dynamic section: " + std::string(e.what()));
  }
}

std::optional<Addr> Builder::add_dynamic_reference(const Addr& value_at, bool defined_memory_only, const std::string& label) {
  // addDynamicMemoryReference: the scalar of a dynamic entry's value.
  const int word = elf_.is_32bit() ? 4 : 8;
  const auto value = read_unsigned(value_at, word);
  if (!value || *value == 0) return std::nullopt;
  const Addr to = default_address(elf_.adjust_for_prelink(static_cast<std::int64_t>(*value)));
  if (!defined_memory_only || block_at(to)) {
    apply("ref_memory", {{"from", Value::text(value_at.text())}, {"to", Value::text(to.text())}, {"op_index", Value::integer(0)}, {"type", Value::text("DATA")}},
          changeset::Source::Analysis);
    if (!label.empty()) {
      const auto primary = sink_.primary_symbol(to.value());
      if (!primary || primary->source == "DEFAULT") create_symbol(to, "_" + label, false, false);
    }
  }
  return to;
}

// --- symbol and relocation tables ------------------------------------------------------------

void Builder::markup_symbol_table(const Addr& at, const SymbolTable& table) {
  // ElfSymbolTable.toDataType.
  StructType sym(elf_.is_32bit() ? "/ELF/Elf32_Sym" : "/ELF/Elf64_Sym");
  int size = 0;
  if (elf_.is_32bit()) {
    sym.add("dword", "st_name").add("dword", "st_value").add("dword", "st_size").add("byte", "st_info").add("byte", "st_other").add("word", "st_shndx");
    size = 16;
  } else {
    sym.add("dword", "st_name").add("byte", "st_info").add("byte", "st_other").add("word", "st_shndx").add("qword", "st_value").add("qword", "st_size");
    size = 24;
  }
  const std::int64_t remaining = table.entry_size - size;
  if (remaining > 0) sym.add("byte[" + std::to_string(remaining) + "]", "st_unknown");
  const auto type = define(sym.fields());
  if (!type) return;
  const std::int64_t entry = std::max<std::int64_t>(table.entry_size, size);
  if (auto made = listing_create_data(at, *type + "[" + std::to_string(table.length / table.entry_size) + "]"); !made) {
    log("Failed to properly markup symbol table at " + at.shown() + ": " + made.error().message);
    return;
  }
  for (std::size_t i = 0; i < table.symbols.size(); ++i) {
    if (blank(table.symbols[i].name)) continue;
    set_comment(at.add(static_cast<std::int64_t>(i) * entry), "EOL", *table.symbols[i].name);
  }
}

void Builder::markup_relocation_table(const Addr& at, const RelocationTable& table) {
  // ElfRelocationTable.toDataType; the RELR and Android forms are types of their own.
  if (table.format == RelocationTable::Format::Relr) {
    markup_relr_table(at, table);
    return;
  }
  if (table.format == RelocationTable::Format::Android) {
    // AndroidElfRelocationTableDataType: its length, and its offsets' references, are the data's.
    if (auto made = listing_create_data(at, "AndroidElfRelocationTable"); !made) log("Failed to properly markup relocation table: " + made.error().message);
    return;
  }
  const std::string word = elf_.is_32bit() ? "dword" : "qword";
  StructType rel(std::string(elf_.is_32bit() ? "/ELF/Elf32_Rel" : "/ELF/Elf64_Rel") + (table.addend ? "a" : ""));
  rel.add(word, "r_offset", "location to apply the relocation action");
  rel.add(word, "r_info", "the symbol table index and the type of relocation");
  if (table.addend) rel.add(word, "r_addend", "a constant addend used to compute the relocatable field value");
  const auto type = extension().relocation_type(*this, table, rel);
  if (!type) return;
  if (auto made = listing_create_data(at, *type + "[" + std::to_string(table.length / table.entry_size) + "]"); !made) {
    log("Failed to properly markup relocation table: " + made.error().message);
  }
}

void Builder::markup_relr_table(const Addr& at, const RelocationTable& table) {
  // ElfRelrRelocationTableDataType: a structure of the table's own entries, a base then the
  // bitmaps after it, made from what memory holds (FactoryStructureDataType).
  const int entry = static_cast<int>(table.entry_size);
  const std::string word = entry == 8 ? "qword" : "dword";
  StructType t("/ELF/Elf_RelrRelocationTable_" + hex(static_cast<std::uint64_t>(table.address_offset)));
  int index = 0, masks = 0;
  t.add(word, "r_relr_base_" + std::to_string(++index));
  auto remaining = static_cast<std::int32_t>(table.length) - entry;
  for (Addr next = at.add(entry); remaining > 0; remaining -= entry) {
    const auto v = read_unsigned(next, entry);
    if (!v) break;  // MemoryAccessException: what's made so far
    if ((*v & 1) == 1) {
      ++masks;
    } else {
      if (masks != 0) {
        t.add(word + "[" + std::to_string(masks) + "]", "r_relr_bits_" + std::to_string(index));
        masks = 0;
      }
      t.add(word, "r_relr_base_" + std::to_string(++index));
    }
    const auto after = next.add_no_wrap(entry);
    if (!after) break;
    next = *after;
  }
  if (masks != 0) t.add(word + "[" + std::to_string(masks) + "]", "r_relr_bits_" + std::to_string(index));
  const auto type = define(t.fields());
  if (!type) return;
  if (auto made = listing_create_data(at, *type); !made) log("Failed to properly markup relocation table: " + made.error().message);
}

// --- hash tables -----------------------------------------------------------------------------

namespace {

/// The rows of a hash table, read and marked up in turn; any failure ends it, as Java's
/// exception does.
class HashTable {
 public:
  HashTable(Builder& b, Addr at) : b_(b), at_(std::move(at)) {}

  /// listing.createData(addr, dt), its comment set: the value of a single dword.
  std::uint64_t word(const std::string& comment) {
    data("dword", 4, comment);
    const auto v = b_.read_unsigned(last_, 4);
    if (!v) throw IoError("Unable to read value at " + last_.shown());
    return *v;
  }
  /// ArrayDataType(dt, (int) count, size): Java's int of the count; none is one byte long.
  void array(const std::string& element, int element_size, std::uint64_t count, const std::string& comment) {
    const auto n = static_cast<std::int32_t>(count);
    if (n < 0) throw IoError("Number of array elements may not be negative [" + std::to_string(n) + "]");
    data(element + "[" + std::to_string(n) + "]", n == 0 ? 1 : static_cast<std::int64_t>(element_size) * n, comment);
  }
  void comment_here(const std::string& comment) { b_.set_comment(at_, "EOL", comment); }

 private:
  void data(const std::string& type, std::int64_t length, const std::string& comment) {
    if (auto r = b_.listing_create_data(at_, type); !r) throw IoError(r.error().message);
    if (!comment.empty()) b_.set_comment(at_, "EOL", comment);
    last_ = at_;
    at_ = at_.add(length);
  }

  Builder& b_;
  Addr at_, last_;
};

}  // namespace

void Builder::markup_hash_table() {
  const DynamicTable* table = elf_.dynamic_table();
  if (table == nullptr || !table->contains(DT_HASH)) return;
  const std::int64_t value = *table->value(DT_HASH);
  if (value == 0) return;  // stripped
  const Addr at = default_address(elf_.adjust_for_prelink(value));
  try {
    HashTable h(*this, at);
    const std::uint64_t buckets = h.word("Hash Table - nbucket");
    const std::uint64_t chains = h.word("Hash Table - nchain");
    h.array("dword", 4, buckets, "Hash Table - buckets");
    h.array("dword", 4, chains, "Hash Table - chains");
  } catch (const IoError& e) {
    log("Failed to properly markup Hash table at " + at.shown() + ": " + std::string(e.what()));
  }
}

void Builder::markup_gnu_hash_table() {
  const DynamicTable* table = elf_.dynamic_table();
  if (table == nullptr || !table->contains(DT_GNU_HASH)) return;
  const std::int64_t value = *table->value(DT_GNU_HASH);
  if (value == 0) return;  // stripped
  const Addr at = default_address(elf_.adjust_for_prelink(value));
  try {
    HashTable h(*this, at);
    const std::uint64_t buckets = h.word("GNU Hash Table - nbucket");
    const std::uint64_t base = h.word("GNU Hash Table - symbase");
    const std::uint64_t bloom = h.word("GNU Hash Table - bloom_size");
    h.word("GNU Hash Table - bloom_shift");
    h.array(elf_.is_64bit() ? "qword" : "dword", elf_.is_64bit() ? 8 : 4, bloom, "GNU Hash Table - bloom");
    h.array("dword", 4, buckets, "GNU Hash Table - buckets");
    h.comment_here("GNU Hash Table - chain");
    const SymbolTable* symbols = elf_.dynamic_symbol_table();
    if (symbols == nullptr) {
      log("Failed to markup GNU Hash Table chain data - missing dynamic symbol table");
      return;
    }
    const std::int32_t chain = static_cast<std::int32_t>(symbols->symbols.size()) - static_cast<std::int32_t>(base);
    h.array("dword", 4, static_cast<std::uint32_t>(chain), "");
  } catch (const IoError& e) {
    log("Failed to properly markup GNU Hash table at " + at.shown() + ": " + std::string(e.what()));
  }
}

void Builder::markup_gnu_xhash_table() {
  const DynamicTable* table = elf_.dynamic_table();
  if (table == nullptr || !table->contains(DT_GNU_XHASH)) return;
  const std::int64_t value = *table->value(DT_GNU_XHASH);
  if (value == 0) return;  // stripped
  const Addr at = default_address(elf_.adjust_for_prelink(value));
  try {
    HashTable h(*this, at);
    const std::uint64_t symbols = h.word("GNU XHash Table - ngnusyms");
    const std::uint64_t buckets = h.word("GNU XHash Table - nbuckets");
    h.word("GNU XHash Table - symndx");
    const std::uint64_t mask = h.word("GNU XHash Table - maskwords");
    h.word("GNU XHash Table - shift2");
    h.array(elf_.is_64bit() ? "qword" : "dword", elf_.is_64bit() ? 8 : 4, mask, "GNU XHash Table - bitmask");
    h.array("dword", 4, buckets, "GNU XHash Table - buckets");
    h.array("dword", 4, symbols, "GNU XHash Table - chains");
    h.array("dword", 4, symbols, "GNU XHash Table - xlat");
  } catch (const IoError& e) {
    log("Failed to properly markup GNU Hash table at " + at.shown() + ": " + std::string(e.what()));
  }
}

}  // namespace geryon::loaders::elf
