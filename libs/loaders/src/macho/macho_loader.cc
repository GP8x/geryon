// MachoLoader and MachoProgramBuilder: the load specs the .opinion files give a Mach-O,
// its options, and the program built from its header and load commands.

#include <algorithm>
#include <initializer_list>
#include <map>
#include <set>
#include <tuple>

#include "../items.hh"
#include "../java_hash.hh"
#include "../registry.hh"
#include "../types.hh"
#include "geryon/compat/compat.hh"
#include "geryon/formats/macho/macho_header.hh"
#include "geryon/loaders/loader.hh"
#include "dyld_cache.hh"

namespace geryon::loaders {

namespace macho = formats::macho;

namespace {

using changeset::Value;
using detail::EnumType;
using detail::kExecute;
using detail::kRead;
using detail::kWrite;
using detail::StructType;
using macho::LoadCommand;
using macho::MachHeader;
using macho::Section;
using Kind = LoadCommand::Kind;

constexpr std::string_view kMachoName = "Mac OS X Mach-O";
constexpr std::string_view kReexportOption = "Perform Reexports";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

int flags_of(bool r, bool w, bool x) { return (r ? kRead : 0) | (w ? kWrite : 0) | (x ? kExecute : 0); }

/// MachHeaderFileTypes.getFileTypeName and getFileTypeDescription.
std::string file_type_name(std::int32_t type) {
  static constexpr const char* kNames[] = {"OBJECT", "EXECUTE", "FVMLIB", "CORE", "PRELOAD", "DYLIB", "DYLINKER", "BUNDLE", "DYLIB_STUB", "DSYM", "KEXT_BUNDLE", "FILESET"};
  if (type >= 1 && type <= 12) return kNames[type - 1];
  return "Unrecognized file type: 0x" + hex(static_cast<std::uint32_t>(type));
}
std::string file_type_description(std::int32_t type) {
  static constexpr const char* kDescriptions[] = {"Relocatable Object File",
                                                  "Demand Paged Executable File",
                                                  "Fixed VM Shared Library File",
                                                  "Core File",
                                                  "Preloaded Executable File",
                                                  "Dynamically Bound Shared Library",
                                                  "Dynamic Link Editor",
                                                  "Dynamically Bound Bundle File",
                                                  "Shared Library Stub for Static Linking Only",
                                                  "Companion file with only debug sections",
                                                  "x86 64 Kernel Extension",
                                                  "Kernel Cache Fileset"};
  if (type >= 1 && type <= 12) return kDescriptions[type - 1];
  return "Unrecognized file type: 0x" + hex(static_cast<std::uint32_t>(type));
}

/// MachHeaderFlags.getFlags: the set flags' names, in declaration order.
std::vector<std::string> header_flags(std::int32_t flags) {
  static constexpr std::pair<std::uint32_t, const char*> kFlags[] = {
      {0x1, "NOUNDEFS"},          {0x2, "INCRLINK"},          {0x4, "DYLDLINK"},          {0x8, "BINDATLOAD"},
      {0x10, "PREBOUND"},         {0x20, "SPLIT_SEGS"},       {0x40, "LAZY_INIT"},        {0x80, "TWOLEVEL"},
      {0x100, "FORCE_FLAT"},      {0x200, "NOMULTIDEFS"},     {0x400, "NOFIXPREBINDING"}, {0x800, "PREBINDABLE"},
      {0x1000, "ALLMODSBOUND"},   {0x2000, "SUBSECTIONS_VIA_SYMBOLS"}, {0x4000, "CANONICAL"}, {0x8000, "WEAK_DEFINES"},
      {0x10000, "BINDS_TO_WEAK"}, {0x20000, "ALLOW_STACK_EXECUTION"}, {0x40000, "ROOT_SAFE"}, {0x80000, "SETUID_SAFE"},
      {0x100000, "NO_REEXPORTED_DYLIBS"}, {0x200000, "PIE"}, {0x400000, "DEAD_STRIPPABLE_DYLIB"}, {0x800000, "HAS_TLV_DESCRIPTORS"},
      {0x1000000, "NO_HEAP_EXECUTION"}, {0x2000000, "APP_EXTENSION_SAFE"}, {0x04000000, "NLIST_OUTOFSYNC_WITH_DYLDINFO"},
      {0x08000000, "SIM_SUPPORT"}, {0x80000000U, "DYLIB_IN_CACHE"}};
  std::vector<std::string> out;
  for (const auto& [bit, name] : kFlags) {
    if ((static_cast<std::uint32_t>(flags) & bit) != 0) out.emplace_back(name);
  }
  return out;
}

/// Builds the program from a MachHeader, as MachoProgramBuilder.build does.
class Builder {
 public:
  Builder(const MachHeader& header, const ByteProvider& provider, ProgramSink& sink, const Language& language, MessageLog& log, std::string source,
          std::string program_name)
      : h_(header), provider_(provider), sink_(sink), language_(language), log_(log), space_(language.default_space().name), source_(std::move(source)),
        program_name_(std::move(program_name)) {}

  void load() {
    sink_.attach("file", Attachment{provider_.owner(), provider_.bytes()});
    apply("file_bytes", {{"name", Value::text(provider_.name())},
                         {"attachment", Value::text("file")},
                         {"offset", Value::integer(0)},
                         {"size", Value::integer(static_cast<std::int64_t>(provider_.length()))}});
    process_memory_blocks();
    // Load commands.
    process_entry_point();
    const bool exports = process_exports();
    process_symbol_tables(!exports);
    process_stubs();
    process_undefined_symbols();
    process_absolute_symbols();
    process_libraries();
    const auto chained = process_chained_fixups();
    process_dyld_info();
    process_relocations();
    // processEncryption, processUnsupportedLoadCommands, processCorruptLoadCommands: the log.
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind == Kind::Encryption && lc.cryptid != 0) log("ENCRYPTION DETECTED: (file offset 0x" + hex(lc.cryptoff) + ", size 0x" + hex(lc.cryptsize) + ")");
    }
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind == Kind::Unsupported) log("Skipping unsupported load command: " + macho::load_command_name(lc.cmd));
    }
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind == Kind::Corrupt) log("Skipping corrupt load command: " + macho::load_command_name(lc.cmd) + " (" + lc.problem + ")");
    }
    // Markup structures.
    if (const auto header = setup_header_address()) markup_headers(*header);
    markup_sections();
    markup_load_command_data();
    // markupChainedFixups: a pointer at each fixed-up address where nothing's there yet.
    for (const std::uint64_t address : chained) (void)try_apply("create_data", {{"address", Value::text(at(address))}, {"type", Value::text("pointer")}});
    markup_program_vars();
    // Program info.
    set_relocatable_property();
    set_program_description();
    fixup_program_tree();  // last, for every block made
  }

 private:
  [[nodiscard]] std::string at(std::uint64_t offset) const { return space_ + ":" + hex(offset); }
  std::optional<Value> apply(std::string op, Value::Object fields) {
    auto made = sink_.apply(detail::item(std::move(op), std::move(fields)));
    if (!made) return std::nullopt;
    return *made;
  }
  Result<Value> try_apply(std::string op, Value::Object fields) { return sink_.apply(detail::item(std::move(op), std::move(fields))); }
  std::optional<std::string> define(const Value::Object& fields) {
    auto made = try_apply("type_define", fields);
    if (!made || made->as_text() == nullptr) {
      log_.append("Failed to define data type: " + (made ? std::string("no path") : made.error().message));
      return std::nullopt;
    }
    return *made->as_text();
  }
  void log(const std::string& m) { log_.append(m); }
  void comment(const std::string& address, const char* kind, const std::string& text) {
    apply("comment", {{"address", Value::text(address)}, {"kind", Value::text(kind)}, {"text", Value::text(text)}});
  }
  /// DataUtilities.createData with CHECK_FOR_SPACE, a dynamic type's length given.
  bool create_data(const std::string& address, const std::string& type, std::optional<std::int64_t> length = std::nullopt) {
    Value::Object fields{{"address", Value::text(address)}, {"type", Value::text(type)}, {"clear", Value::text("space")}};
    if (length) fields.emplace_back("length", Value::integer(*length));
    auto made = try_apply("create_data", std::move(fields));
    if (!made) log("Error laying down header structures " + made.error().message);
    return made.has_value();
  }

  // --- memory -------------------------------------------------------------------------------------

  /// getMachoBaseAddress: the lowest segment with file bytes.
  [[nodiscard]] std::uint64_t base_address() const {
    std::optional<std::uint64_t> lowest;
    for (const LoadCommand* s : h_.segments()) {
      if (s->filesize > 0) lowest = std::min(lowest.value_or(s->vmaddr), s->vmaddr);
    }
    return lowest.value_or(0);
  }

  /// processMemoryBlocks: the segments' blocks, then the sections', which split them.
  void process_memory_blocks() {
    if (h_.filetype == macho::MH_DYLIB_STUB) return;
    // A segment with file bytes but no size in memory is an overlay; its sections go where its
    // block went (segmentOverlayMap).
    std::set<const Section*> overlay_sections;
    for (const LoadCommand* s : h_.segments()) {
      if (s->segname == "__PAGEZERO") continue;
      const std::string failed = "Failed to create block: " + s->segname + " 0x" + hex(s->vmaddr) + " 0x" + hex(s->vmsize);
      if (s->vmsize > 0) {
        if (s->filesize > 0 &&
            !create_block(s->segname, s->vmaddr, s->fileoff, s->filesize, s->segname, s->seg_read(), s->seg_write(), s->seg_execute(), false, false)) {
          log(failed);
        }
        if (s->vmsize > s->filesize &&
            !create_block(s->segname, s->vmaddr + s->filesize, 0, s->vmsize - s->filesize, s->segname, s->seg_read(), s->seg_write(), s->seg_execute(), true, false)) {
          log(failed);
        }
      } else if (s->vmaddr != 0 && s->vmsize == 0 && s->filesize > 0) {
        const auto space = create_block(s->segname, s->vmaddr, s->fileoff, s->filesize, s->segname, true, false, false, false, true);
        if (!space) {
          log("Failed to create overlay block: " + s->segname + " 0x" + hex(s->vmaddr) + " 0x" + hex(s->vmsize));
        } else {
          overlay_spaces_[s->segname] = *space;
          for (const Section& section : s->sections) overlay_sections.insert(&section);
        }
      }
    }
    for (const Section* s : h_.sections()) {
      std::string space = space_;
      if (overlay_sections.contains(s)) {
        const auto it = overlay_spaces_.find(s->segname);
        if (it == overlay_spaces_.end()) throw IoError("NullPointerException: no overlay space for " + s->segname);
        space = it->second;
      }
      if (s->size > 0 && (s->offset > 0 || s->type() == macho::S_ZEROFILL)) {
        if (!create_block(s->sectname, s->addr, static_cast<std::uint32_t>(s->offset), s->size, s->segname, s->read(), s->write(), s->execute(),
                          s->type() == macho::S_ZEROFILL, false, space)) {
          log("Failed to create block: " + s->segname + "." + s->sectname + " 0x" + hex(s->addr) + " 0x" + hex(s->size));
        }
      }
    }
  }

  /// createMemoryBlock: a new block where there's none (an overlay if asked), else the blocks there
  /// split around the range and given its name, permissions, source and comment. Gives the space
  /// the range ended up in.
  std::optional<std::string> create_block(const std::string& name, std::uint64_t start, std::uint64_t offset, std::uint64_t length, const std::string& comment,
                                          bool r, bool w, bool x, bool zero_fill, bool overlay, const std::string& space = {}) {
    const std::string& in = space.empty() ? space_ : space;
    const auto at = [&](std::uint64_t o) { return in + ":" + hex(o); };
    const std::uint64_t end = start + length - 1;
    const auto intersecting = [&]() {
      std::vector<BlockInfo> out;
      for (const BlockInfo& b : sink_.blocks()) {
        if (b.start.space != in || b.length == 0) continue;
        if (b.start.offset <= end && start <= b.start.offset + b.length - 1) out.push_back(b);
      }
      std::ranges::sort(out, {}, [](const BlockInfo& b) { return b.start.offset; });
      return out;
    };
    const auto blocks = intersecting();
    const int flags = flags_of(r, w, x);
    if (blocks.empty()) {
      Value::Object fields{{"name", Value::text(name)},       {"address", Value::text(at(start))}, {"length", Value::integer(static_cast<std::int64_t>(length))},
                           {"overlay", Value::boolean(overlay)}, {"flags", Value::integer(flags)},   {"comment", Value::text(comment)},
                           {"source", Value::text(source_)}};
      if (!zero_fill) {
        fields.emplace_back("file_bytes", Value::integer(0));
        fields.emplace_back("offset", Value::integer(static_cast<std::int64_t>(offset)));
      }
      if (!try_apply(zero_fill ? "block_uninitialized" : "block_from_file", std::move(fields))) return std::nullopt;
      if (!overlay) return in;
      for (const BlockInfo& b : sink_.blocks()) {
        if (b.overlay && b.name == name && b.start.offset == start) return b.start.space;  // the overlay space made for it
      }
      return std::nullopt;
    }
    const bool split = start > blocks.front().start.offset;
    if (split) {
      if (auto r = try_apply("block_split_at", {{"address", Value::text(at(start))}}); !r) log("Failed to split block at " + at(start) + ": " + r.error().message);
    }
    // The ending block is the list's last, a live object: the one block there was ends where the
    // split left it, so the range never ends before it and isn't split off at its end.
    const BlockInfo& last = blocks.back();
    const std::uint64_t last_end = split && blocks.size() == 1 ? start - 1 : last.start.offset + last.length - 1;
    if (end < last_end) {
      if (auto r = try_apply("block_split_at", {{"address", Value::text(at(start + length))}}); !r) log("Failed to split block at " + at(start + length) + ": " + r.error().message);
      Value::Object fields{{"address", Value::text(at(start + length))}, {"name", Value::text(last.name)}, {"source", Value::text(source_)}};
      fields.emplace_back("comment", Value::text(last.comment.value_or("")));
      apply("block_set_at", std::move(fields));
    }
    for (const BlockInfo& b : intersecting()) {
      apply("block_set_at", {{"address", Value::text(at(b.start.offset))},
                             {"name", Value::text(name)},
                             {"flags", Value::integer((b.flags & ~0x7) | flags)},
                             {"source", Value::text(source_)},
                             {"comment", Value::text(comment)}});
    }
    return in;
  }

  // --- symbols ------------------------------------------------------------------------------------

  /// SymbolUtilities.replaceInvalidChars(name, true): each invalid code point an underscore, the
  /// name first decoded as readAsciiString decodes it (a byte past 0x7f is U+FFFD).
  [[nodiscard]] static std::string symbol_name(const std::string& raw) {
    const auto ranges = compat::newest_profile().symbol_name_invalid;
    const auto invalid = [&](std::int32_t cp) {
      const auto it = std::ranges::upper_bound(ranges, cp, {}, &compat::CodePointRange::first);
      return it != ranges.begin() && std::prev(it)->last >= cp;
    };
    std::string out;
    for (const char ch : raw) {
      const auto b = static_cast<unsigned char>(ch);
      if (b >= 0x80) {
        out += invalid(0xfffd) ? std::string("_") : std::string("\xEF\xBF\xBD");
      } else {
        out += invalid(b) ? '_' : ch;
      }
    }
    return out;
  }
  /// readAsciiString's text: a byte past 0x7f is U+FFFD.
  [[nodiscard]] static std::string ascii(const std::string& raw) {
    std::string out;
    for (const char ch : raw) out += static_cast<unsigned char>(ch) < 0x80 ? std::string(1, ch) : std::string("\xEF\xBF\xBD");
    return out;
  }
  bool label(std::uint64_t address, const std::string& name) {
    auto made = try_apply("create_label", {{"address", Value::text(at(address))}, {"name", Value::text(name)}});
    if (!made) log("Unable to create symbol: " + made.error().message);
    return made.has_value();
  }
  void entry_point(std::uint64_t address) { apply("entry_point", {{"address", Value::text(at(address))}}); }
  /// createOneByteFunction: the function there, else a one-byte one (none where that fails).
  bool one_byte_function(const std::optional<std::string>& name, std::uint64_t address) {
    if (sink_.function_at({space_, address})) return true;
    Value::Object fields{{"entry", Value::text(at(address))}, {"last", Value::text(at(address))}};
    if (name) fields.emplace_back("name", Value::text(*name));
    return try_apply("function_create", std::move(fields)).has_value();
  }
  /// ExternalManager.addExtLocation(Library.UNKNOWN, name, null, IMPORTED): its EXTERNAL address.
  std::optional<std::string> external_location(const std::string& name) {
    auto made = try_apply("external_location", {{"library", Value::text("<EXTERNAL>")}, {"label", Value::text(name)}});
    if (!made || made->as_text() == nullptr) return std::nullopt;
    unknown_externals_[name] = *made->as_text();  // what getUniqueExternalLocation(UNKNOWN, name) finds
    return *made->as_text();
  }

  /// processEntryPoint: LC_MAIN's offset into __TEXT before a thread's instruction pointer; the
  /// first is "entry", a one-byte function and an entry point.
  void process_entry_point() {
    std::vector<std::uint64_t> entries;
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind != Kind::EntryPoint || lc.entryoff == 0) continue;
      if (const LoadCommand* text = h_.segment("__TEXT")) entries.push_back(text->vmaddr + lc.entryoff);
    }
    // Then the threads' instruction pointers: LC_UNIXTHREAD's before LC_THREAD's.
    for (const std::uint32_t cmd : {macho::LC_UNIXTHREAD, macho::LC_THREAD}) {
      for (const LoadCommand& lc : h_.commands()) {
        if (lc.kind == Kind::Thread && lc.cmd == cmd && lc.thread_state != LoadCommand::ThreadState::None) entries.push_back(lc.instruction_pointer);
      }
    }
    for (std::size_t i = 0; i < entries.size(); ++i) {
      if (i > 0) {
        log("Ignoring entry point at " + address_text(entries[i]) + " in " + source_);
        continue;
      }
      (void)label(entries[i], "entry");
      entry_point(entries[i]);
      (void)one_byte_function("entry", entries[i]);
    }
  }

  /// processExports: the exports tries' symbols, not re-exports, labeled at __TEXT plus their
  /// address and made entry points.
  bool process_exports() {
    std::vector<const macho::ExportEntry*> exports;
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind != Kind::DyldInfo) continue;  // the old way first
      for (const macho::ExportEntry& e : lc.trie.exports) {
        if (!e.reexport()) exports.push_back(&e);
      }
    }
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind != Kind::ExportsTrie) continue;
      for (const macho::ExportEntry& e : lc.trie.exports) {
        if (!e.reexport()) exports.push_back(&e);
      }
    }
    if (exports.empty()) return false;
    const LoadCommand* text = h_.segment("__TEXT");
    if (text == nullptr) {
      log("Cannot process exports, __TEXT segment not found!");
      return false;
    }
    for (const macho::ExportEntry* e : exports) {
      const std::uint64_t address = text->vmaddr + e->address;
      entry_point(address);
      (void)label(address, symbol_name(e->name));
    }
    return true;
  }

  /// processSymbolTables: each defined symbol labeled; with no exports, externals are entry points.
  void process_symbol_tables(bool exports) {
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind != Kind::Symtab) continue;
      for (const macho::NList& s : lc.symbols) {
        if (s.prebound_undefined() || s.lazy_bind() || s.debugging() || s.absolute() || s.undefined() || s.indirect()) continue;
        const std::uint64_t address = s.value;
        if (exports && s.external()) entry_point(address);
        if (s.string.empty()) continue;
        const std::string name = symbol_name(s.string);
        if (s.thumb()) mark_as_thumb(address);
        // getGlobalSymbol: one of that name there already (the loader's labels are all global).
        const auto there = sink_.symbols_at({space_, address});
        if (std::ranges::any_of(there, [&](const ProgramSink::SymbolInfo& i) { return i.name == name; })) continue;
        if (s.external() && !exports) continue;
        const auto primary = sink_.primary_symbol({space_, address});
        if (!label(address, name)) continue;
        if (primary && primary->name == "<redacted>") apply("set_primary", {{"address", Value::text(at(address))}, {"name", Value::text(name)}});
        if (s.external()) entry_point(address);
      }
    }
  }

  /// markAsThumb: on ARM, TMode at the (even) address and a one-byte function there.
  void mark_as_thumb(std::uint64_t address) {
    if (language_.description().processor != "ARM") return;
    address &= ~std::uint64_t{1};
    apply("register_value", {{"address", Value::text(at(address))}, {"end", Value::text(at(address))}, {"register", Value::text("TMode")}, {"value", Value::integer(1)}});
    (void)one_byte_function(std::nullopt, address);
  }

  /// fixupThumbPointers: a pointer one past Thumb code in an executable block refers to the code
  /// instead, which is marked as Thumb.
  void fixup_thumb_pointer(std::uint64_t address) {
    const int size = default_pointer_size();
    const auto bytes = sink_.read({space_, address}, static_cast<std::size_t>(size));
    if (!bytes) return;
    std::uint64_t value = 0;
    for (int i = 0; i < size; ++i) {
      const auto b = static_cast<std::uint8_t>((*bytes)[static_cast<std::size_t>(language_.big_endian() ? i : size - 1 - i)]);
      value = (value << 8) | b;
    }
    if (value % 2 == 0) return;
    const auto block = block_holding(value);
    if (!block || (block->flags & kExecute) == 0) return;
    // The data's references to the odd address: removed, and made again one less (with the
    // DEFAULT source the data's own references have).
    for (const ProgramSink::ReferenceInfo& ref : sink_.references_from({space_, address})) {
      if (ref.to.space != space_ || ref.to.offset != value) continue;
      apply("ref_remove", {{"from", Value::text(at(address))}, {"to", Value::text(at(value))}, {"op_index", Value::integer(ref.op)}});
      apply("ref_memory", {{"from", Value::text(at(address))},
                           {"to", Value::text(at(value - 1))},
                           {"op_index", Value::integer(ref.op)},
                           {"type", Value::text(ref.type)},
                           {"source", Value::text("default")}});
      mark_as_thumb(value - 1);
    }
  }

  /// getSymbolAt: none for a local or absolute indirect index, or one past the table.
  [[nodiscard]] static const macho::NList* symbol_at(const LoadCommand* symtab, std::int32_t index) {
    if (symtab == nullptr || (static_cast<std::uint32_t>(index) & 0xc0000000U) != 0) return nullptr;
    if (static_cast<std::size_t>(index) >= symtab->symbols.size()) return nullptr;
    return &symtab->symbols[static_cast<std::size_t>(index)];
  }

  /// processStubs: each symbol stub a one-byte function thunking to its symbol's external.
  void process_stubs() {
    const LoadCommand* symtab = h_.first(Kind::Symtab);
    const LoadCommand* dysymtab = h_.first(Kind::Dysymtab);
    if (dysymtab == nullptr || dysymtab->indirect_symbols.empty()) return;
    for (const Section* s : h_.sections()) {
      if (s->size == 0 || s->type() != macho::S_SYMBOL_STUBS) continue;
      const std::int32_t first = s->reserved1, size = s->reserved2;
      if (size <= 0) continue;
      const auto stubs = static_cast<std::int32_t>(s->size / static_cast<std::uint64_t>(size));
      std::uint64_t address = s->addr;
      for (std::int32_t i = first; i < first + stubs; ++i, address += static_cast<std::uint64_t>(size)) {
        if (i < 0 || static_cast<std::size_t>(i) >= dysymtab->indirect_symbols.size()) throw IoError("Index out of bounds");
        const macho::NList* symbol = symbol_at(symtab, dysymtab->indirect_symbols[static_cast<std::size_t>(i)]);
        std::optional<std::string> name;
        if (symbol != nullptr && symbol->string.find_first_not_of(" \t\n\r") != std::string::npos) name = symbol_name(symbol->string);
        if (!one_byte_function(name, address) || !name) continue;
        if (const auto location = external_location(*name)) {
          apply("external_location_function", {{"address", Value::text(*location)}});
          apply("function_thunk", {{"entry", Value::text(at(address))}, {"to", Value::text(*location)}});
        }
      }
    }
  }

  /// MemoryBlockUtils.getNextAvailableAddress: 0x1000 past the highest block, rounded.
  [[nodiscard]] std::uint64_t next_available() const {
    std::optional<std::uint64_t> highest;
    for (const BlockInfo& b : sink_.blocks()) {
      if (b.overlay || b.length == 0 || b.start.space != space_) continue;
      highest = std::max(highest.value_or(0), b.start.offset + b.length - 1);
    }
    return highest ? *highest + 0x1000 - (*highest % 0x1000) : 0x1000;
  }

  /// processUndefinedSymbols: the undefined symbols with no label yet, each 0x100 apart in the
  /// EXTERNAL block, labeled there and as external locations.
  void process_undefined_symbols() {
    std::vector<const macho::NList*> undefined;
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind != Kind::Symtab) continue;
      for (const macho::NList& s : lc.symbols) {
        if (s.debugging() || !s.undefined()) continue;
        if (sink_.global_symbols_named(ascii(s.string)).empty()) undefined.push_back(&s);
      }
    }
    if (undefined.empty()) return;
    std::uint64_t address = next_available();
    if (!try_apply("block_uninitialized", {{"name", Value::text("EXTERNAL")},
                                           {"address", Value::text(at(address))},
                                           {"length", Value::integer(static_cast<std::int64_t>(undefined.size()) * 0x100)},
                                           {"flags", Value::integer(kRead | kWrite | detail::kArtificial)},
                                           {"comment", Value::text("NOTE: This block is artificial and is used to make relocations work correctly")}})) {
      log("Unable to create undefined memory block");
      return;
    }
    for (const macho::NList* s : undefined) {
      const std::string name = symbol_name(s->string);
      if (!name.empty() && label(address, name)) (void)external_location(name);
      address += 0x100;
    }
  }

  /// processAbsoluteSymbols: an ABSOLUTE block holding a label for each.
  void process_absolute_symbols() {
    std::vector<const macho::NList*> absolute;
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind != Kind::Symtab) continue;
      for (const macho::NList& s : lc.symbols) {
        if (!s.debugging() && s.absolute()) absolute.push_back(&s);
      }
    }
    if (absolute.empty()) return;
    const int size = h_.is32bit() ? 4 : 8;
    std::uint64_t start = next_available();
    if (!try_apply("block_uninitialized", {{"name", Value::text("ABSOLUTE")},
                                           {"address", Value::text(at(start))},
                                           {"length", Value::integer(static_cast<std::int64_t>(absolute.size()) * size)},
                                           {"flags", Value::integer(kRead)}})) {
      log("Unable to create absolute memory block");
      return;
    }
    for (const macho::NList* s : absolute) {
      const std::string name = symbol_name(s->string);
      if (!name.empty()) (void)label(start, name);
      start += static_cast<std::uint64_t>(size);
    }
  }

  /// processLibraries: each library the program loads, not itself, named and a required library
  /// property; and the UNKNOWN library made if nothing made it yet.
  void process_libraries() {
    int index = 0;
    for (const LoadCommand& lc : h_.commands()) {
      std::optional<std::string> path;
      if (lc.kind == Kind::Dylib && lc.cmd != macho::LC_ID_DYLIB) path = ascii(lc.name.string);
      if (lc.kind == Kind::SubLibrary || lc.kind == Kind::PreboundDylib) path = ascii(lc.name.string);
      if (!path) continue;
      const std::size_t slash = path->rfind('/');
      const std::string name = slash == std::string::npos ? *path : path->substr(slash + 1);
      if (name == program_name_) continue;
      library_paths_.push_back(*path);
      (void)try_apply("external_library", {{"name", Value::text(symbol_name(*path))}});  // a duplicate name doesn't matter
      std::string number = std::to_string(index++);
      number.insert(0, number.size() < 4 ? 4 - number.size() : 0, ' ');
      option("Required Library [ " + number + "]", "string", *path);
    }
    (void)try_apply("external_library", {{"name", Value::text("<EXTERNAL>")}});
  }

  // --- chained fixups ------------------------------------------------------------------------------

  /// DyldChainedPtr: a pointer format's stride, size and fields.
  struct ChainFormat {
    int type = -1;
    [[nodiscard]] std::int64_t stride() const {
      switch (type) {
        case 2: case 6: case 7: case 8: case 10: case 3: case 4: case 5: return 4;
        case 1: case 9: case 12: case 13: return 8;
        default: return 1;
      }
    }
    [[nodiscard]] int size() const { return type == 3 || type == 4 || type == 5 ? 4 : 8; }
    [[nodiscard]] bool relative() const { return type == 6 || type == 7 || type == 9 || type == 12 || type == 8 || type == 11 || type == 13; }
    [[nodiscard]] bool bound(std::uint64_t v) const {
      switch (type) {
        case 1: case 7: case 9: case 12: return ((v >> 62) & 1) != 0;
        case 2: case 6: return ((v >> 63) & 1) != 0;
        case 3: return ((v >> 31) & 1) != 0;
        default: return false;
      }
    }
    [[nodiscard]] bool authenticated(std::uint64_t v) const {
      switch (type) {
        case 2: case 6: case 3: case 4: case 5: return false;
        default: return ((v >> 63) & 1) != 0;
      }
    }
    [[nodiscard]] std::int64_t target(std::uint64_t v) const {
      if (bound(v)) return -1;
      if (authenticated(v)) {
        if (type == 1 || type == 9 || type == 12 || type == 7) return static_cast<std::int64_t>(v & 0x000000FFFFFFFFULL);
        if (type == 11 || type == 8) return static_cast<std::int64_t>(v & 0x3FFFFFFFULL);
        if (type == 13) return static_cast<std::int64_t>(v & 0x3FFFFFFFFULL);
      }
      switch (type) {
        case 1: case 9: case 12: case 7: {
          std::uint64_t top = (v >> 43) & 0xff;
          if (top == 0x80) top = 0;
          return static_cast<std::int64_t>((top << 56) | (v & 0x000007FFFFFFFFFFULL));
        }
        case 2: case 6: {
          std::uint64_t top = (v >> 36) & 0xff;
          if (top == 0x80) top = 0;
          return static_cast<std::int64_t>((top << 56) | (v & 0x00000FFFFFFFFFULL));
        }
        case 3: case 5: return static_cast<std::int64_t>(v & 0x3FFFFF);
        case 4: case 11: case 8: return static_cast<std::int64_t>(v & 0x3FFFFFFF);
        case 13: return static_cast<std::int64_t>(v & 0x3FFFFFFFFULL);
        default: return 0;
      }
    }
    [[nodiscard]] std::int64_t addend(std::uint64_t v) const {
      if (!bound(v)) return 0;
      switch (type) {
        case 1: case 9: case 12: {
          std::int64_t a = static_cast<std::int64_t>((v >> 32) & 0x7FFFF);
          return (a & 0x40000) != 0 ? (a | static_cast<std::int64_t>(0xFFFFFFFFFFFC0000ULL)) : a;
        }
        case 2: case 6: return static_cast<std::int64_t>((v >> 24) & 0xFF);
        case 3: return static_cast<std::int64_t>((v >> 20) & 0x3F);
        default: return 0;
      }
    }
    [[nodiscard]] std::int64_t ordinal(std::uint64_t v) const {
      if (!bound(v)) return -1;
      switch (type) {
        case 1: case 7: case 9: return static_cast<std::int64_t>(v & 0xFFFF);
        case 12: case 2: case 6: return static_cast<std::int64_t>(v & 0xFFFFFF);
        case 3: return static_cast<std::int64_t>(v & 0xFFFFF);
        default: return -1;
      }
    }
    [[nodiscard]] std::int64_t next(std::uint64_t v) const {
      switch (type) {
        case 1: case 9: case 12: case 7: return static_cast<std::int64_t>((v >> 51) & 0x7FF);
        case 2: case 6: case 11: case 8: return static_cast<std::int64_t>((v >> 51) & 0xFFF);
        case 3: return static_cast<std::int64_t>((v >> 26) & 0x1F);
        case 10: return 0;
        case 4: return static_cast<std::int64_t>((v >> 30) & 0x3);
        case 5: return static_cast<std::int64_t>((v >> 26) & 0x3F);
        case 13: return static_cast<std::int64_t>((v >> 52) & 0x7FF);
        default: return 1;
      }
    }
  };

  /// DyldFixup, as a key in Java's HashSet of them, with the record's hash code.
  using Fixup = std::tuple<std::int64_t, std::optional<std::int64_t>, int, std::optional<std::string>, std::optional<int>>;
  [[nodiscard]] static std::int32_t fixup_hash(const Fixup& f) {
    const auto long_hash = [](std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint64_t>(v) ^ (static_cast<std::uint64_t>(v) >> 32)); };
    std::uint32_t h = 0;
    h = 31 * h + static_cast<std::uint32_t>(long_hash(std::get<0>(f)));
    h = 31 * h + static_cast<std::uint32_t>(std::get<1>(f) ? long_hash(*std::get<1>(f)) : 0);
    h = 31 * h + static_cast<std::uint32_t>(std::get<2>(f));
    h = 31 * h + static_cast<std::uint32_t>(std::get<3>(f) ? detail::java_string_hash(*std::get<3>(f)) : 0);
    h = 31 * h + static_cast<std::uint32_t>(std::get<4>(f) ? *std::get<4>(f) : 0);
    return static_cast<std::int32_t>(h);
  }
  using FixupSet = detail::JavaHashMap<Fixup, bool>;
  static void add_all(FixupSet& into, const FixupSet& from) {
    for (const auto& [f, unused] : from.ordered()) into.add(f, true, fixup_hash(f));
  }

  /// DyldChainedFixups.getChainedFixups: a page's chain, each pointer's fixup. The chain reads from
  /// memory at the image base, or (for threaded binds) from the file.
  FixupSet chain(const std::vector<macho::ChainedImport>* imports, ChainFormat format, std::int64_t page, std::int64_t next_off, std::uint64_t image_base,
                 bool from_file = false) {
    FixupSet out;
    std::set<std::int64_t> visited;
    const auto read = [&](std::int64_t location, int size) {
      std::uint64_t value = 0;
      if (from_file) {
        const BinaryReader r(provider_, !language_.big_endian());
        return size == 4 ? std::uint64_t{r.u32(static_cast<std::uint64_t>(location))} : r.u64(static_cast<std::uint64_t>(location));
      }
      const auto b = sink_.read({space_, image_base + static_cast<std::uint64_t>(location)}, size);
      if (!b) throw IoError("chain read");
      for (std::size_t i = static_cast<std::size_t>(size); i-- > 0;) value = (value << 8) | static_cast<std::uint8_t>((*b)[i]);
      return value;
    };
    for (std::int64_t next = -1; next != 0;) {
      const std::int64_t location = page + next_off;
      if (!visited.insert(location).second) break;
      std::uint64_t value = 0;
      if (format.size() == 4 || format.type == -1) {
        if (format.type != -1) value = read(location, 4);
      } else {
        value = read(location, 8);
      }
      std::optional<std::int64_t> fixed = static_cast<std::int64_t>(value);
      std::optional<std::string> symbol;
      std::optional<int> library;
      const bool authenticated = format.authenticated(value);
      if (format.bound(value)) {
        if (imports == nullptr) {
          log("Error: dyld_chained_import array required to process bound chain fixup at " + std::to_string(location));
          return {};
        }
        const std::int64_t ordinal = format.ordinal(value);
        if (ordinal < 0 || ordinal >= static_cast<std::int64_t>(imports->size())) throw IoError("NullPointerException: no chained import");
        const macho::ChainedImport& im = (*imports)[static_cast<std::size_t>(ordinal)];
        symbol = symbol_name(im.name);
        library = im.lib_ordinal;
        const auto globals = sink_.global_symbols_named(*symbol);
        if (!globals.empty()) {
          fixed = static_cast<std::int64_t>(globals.front().at.offset) + (authenticated ? 0 : format.addend(value));
        } else {
          fixed.reset();
        }
      } else if (authenticated) {
        fixed = static_cast<std::int64_t>(image_base) + format.target(value);
      } else {
        fixed = format.target(value);
        if (format.relative()) *fixed += static_cast<std::int64_t>(image_base);
      }
      const Fixup f{location, fixed, format.size(), symbol, library};
      out.add(f, true, fixup_hash(f));
      next = format.next(value);
      next_off += next * format.stride();
    }
    return out;
  }

  /// processChainedFixups: each command's chains, then the pointers fixed up. Gives where.
  std::vector<std::uint64_t> process_chained_fixups() {
    const std::uint64_t image_base = base_address();
    FixupSet fixups;
    bool any = false;
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind != Kind::ChainedFixups) continue;
      any = true;
      FixupSet mine;
      // DyldChainedFixupsCommand's countMap, a type's pages' fixups summed. Its HashMap's order
      // is the JVM's for more than one type; here it's the types'.
      std::map<int, std::size_t> counts;
      for (const macho::ChainedStartsInSegment& s : lc.chained.starts) {
        const ChainFormat format{s.pointer_format >= 1 && s.pointer_format <= 13 ? static_cast<int>(s.pointer_format) : -1};
        try {
          for (int index = 0; index < s.page_count; ++index) {
            const std::int64_t page = static_cast<std::int64_t>(s.segment_offset) + static_cast<std::int64_t>(s.page_size) * index;
            const int entry = s.page_starts[static_cast<std::size_t>(index)];
            if (entry == 0xFFFF) continue;  // DYLD_CHAINED_PTR_START_NONE
            FixupSet page_fixups = chain(&lc.chained.imports, format, page, entry, image_base);
            counts[format.type] += page_fixups.size();
            add_all(mine, page_fixups);
          }
        } catch (const IoError&) {
          log("Failed to get segment chain fixups at 0x" + hex(s.segment_offset));
        }
      }
      static constexpr const char* kChainTypes[] = {"ARM64E", "64", "32", "32_CACHE", "32_FIRMWARE", "64_OFFSET", "ARM64E_KERNEL", "64_KERNEL_CACHE",
                                                    "ARM64E_USERLAND", "ARM64E_FIRMWARE", "X86_64_KERNEL_CACHE", "ARM64E_USERLAND24", "ARM64E_SHARED_CACHE"};
      for (const auto& [type, count] : counts) {
        const std::string name = type >= 1 && type <= 13 ? kChainTypes[type - 1] : "TYPE_UNKNOWN";
        log("Discovered " + std::to_string(count) + " DYLD_CHAINED_PTR_" + name + " chained pointers.");
      }
      add_all(fixups, mine);
    }
    if (!any) {
      // The sections with fixup info: __chain_starts' chains (from the file, with no imports),
      // else __thread_starts' arm64e rebase chains.
      const auto section = [&](const char* name) -> const Section* {
        for (const Section* s : h_.sections()) {
          if (s->segname == "__TEXT" && s->sectname == name) return s;
        }
        return nullptr;
      };
      const Section* chain_starts = section("__chain_starts");
      const Section* thread_starts = section("__thread_starts");
      const BinaryReader file(provider_, !language_.big_endian());
      if (chain_starts != nullptr && chain_starts->addr != 0 && chain_starts->size != 0) {
        const auto starts = chained_starts_offsets(*chain_starts);
        const ChainFormat format{starts.first >= 1 && starts.first <= 13 ? starts.first : -1};
        for (const std::int32_t offset : starts.second) add_all(fixups, chain(nullptr, format, offset, 0, image_base, true));
      } else if (thread_starts != nullptr && thread_starts->addr != 0 && thread_starts->size != 0) {
        const auto word = [&](std::uint64_t address) {
          const auto b = sink_.read({space_, address}, 4);
          if (!b) throw IoError("MemoryAccessException at " + at(address));
          std::uint32_t v = 0;
          for (int i = 0; i < 4; ++i) v = (v << 8) | static_cast<std::uint8_t>((*b)[static_cast<std::size_t>(language_.big_endian() ? i : 3 - i)]);
          return v;
        };
        const std::uint64_t first = thread_starts->addr, last = thread_starts->addr + thread_starts->size - 1;
        const std::uint64_t next_size = (word(first) & 1) * 4 + 4;
        for (std::uint64_t head = first + 4; head < last; head += 4) {
          const std::uint32_t start = word(head);
          if (start == 0xFFFFFFFFU || start == 0) break;
          // processPointerChain: each pointer rebased (from the image base when authenticated).
          std::set<std::uint64_t> visited;
          for (std::uint64_t at_ = start; visited.insert(at_).second;) {
            const std::uint64_t v = file.u64(at_);
            std::uint64_t pointer = 0;
            if ((v >> 63) != 0) {
              pointer = image_base + (v & 0xffffffffULL);
            } else {
              pointer = ((v << 13) & 0xff00000000000000ULL) | (v & 0x7ffffffffffULL);
              if ((v & 0x40000000000ULL) != 0) pointer |= 0x00fffc0000000000ULL;
            }
            const Fixup f{static_cast<std::int64_t>(at_), static_cast<std::int64_t>(pointer), 8, std::nullopt, std::nullopt};
            fixups.add(f, true, fixup_hash(f));
            const std::uint64_t step = ((v >> 51) & 0x7ff) * next_size;
            if (step == 0) break;
            at_ += step;
          }
        }
      }
    }
    return fixup_chained_pointers(fixups.ordered(), image_base);
  }

  /// DyldChainedStartsOffsets, read from the section's file offset: the pointer format and each
  /// chain's start.
  [[nodiscard]] std::pair<int, std::vector<std::int32_t>> chained_starts_offsets(const Section& s) const {
    const BinaryReader file(provider_, !language_.big_endian());
    const auto at_ = static_cast<std::uint64_t>(static_cast<std::uint32_t>(s.offset));
    const std::int32_t format = file.s32(at_), count = file.s32(at_ + 4);
    if (count < 0) throw IoError("NegativeArraySizeException: " + std::to_string(count));
    std::vector<std::int32_t> starts;
    for (std::int32_t i = 0; i < count; ++i) starts.push_back(file.s32(at_ + 8 + 4 * static_cast<std::uint64_t>(i)));
    return {format, starts};
  }

  /// Program.getDefaultPointerSize: the compiler spec's, else the default space's.
  [[nodiscard]] int default_pointer_size() const {
    const auto& organization = language_.compiler_spec().data_organization;
    if (const auto it = organization.find("pointer_size"); it != organization.end()) return it->second;
    return (language_.default_space().bits + 7) / 8;
  }

  /// processDyldInfo: each command's binds, lazy binds and weak binds (processRebases applies
  /// nothing; the classic processors are the prelink builder's).
  void process_dyld_info() {
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind != Kind::DyldInfo) continue;
      process_bindings(lc.binds);
      process_bindings(lc.lazy_binds);
      process_bindings(lc.weak_binds);
    }
  }

  /// processBindings: each binding's pointer set to its symbol's address (the addend left out),
  /// its external moved into its library, and a relocation of the binding's type. Threaded binds
  /// are arm64e chains from the file, over imports made of the bindings.
  void process_bindings(const macho::BindingTable& table) {
    const std::uint64_t image_base = base_address();
    const std::vector<const LoadCommand*> segments = h_.segments();
    const auto segment = [&](int index) {
      if (index < 0 || static_cast<std::size_t>(index) >= segments.size()) throw IoError("IndexOutOfBoundsException: segment " + std::to_string(index));
      return segments[static_cast<std::size_t>(index)];
    };
    if (table.threaded) {
      std::vector<macho::ChainedImport> imports;
      for (const macho::Binding& b : table.bindings) {
        macho::ChainedImport im;
        im.lib_ordinal = b.library_ordinal;
        im.weak = b.weak;
        im.name = b.symbol.value_or("");
        imports.push_back(std::move(im));
      }
      for (const macho::Binding& t : *table.threaded) {
        const FixupSet fixups = chain(&imports, ChainFormat{1}, static_cast<std::int64_t>(segment(t.segment_index)->fileoff), static_cast<std::int64_t>(t.segment_offset),
                                      image_base, true);  // DYLD_CHAINED_PTR_ARM64E
        (void)fixup_chained_pointers(fixups.ordered(), image_base);
      }
      return;
    }
    const int size = default_pointer_size() == 8 ? 8 : 4;
    for (const macho::Binding& b : table.bindings) {
      if (b.unknown_opcode) {
        log("Unknown bind opcode: 0x" + hex(static_cast<std::uint64_t>(*b.unknown_opcode)));
        continue;
      }
      if (!b.symbol) continue;
      const auto symbols = sink_.global_symbols_named(*b.symbol);
      if (symbols.empty()) continue;
      const std::uint64_t value = size == 8 ? symbols.front().at.offset : static_cast<std::uint32_t>(symbols.front().at.offset);
      Value::Bytes bytes;
      for (int i = 0; i < size; ++i) {
        const int shift = 8 * (language_.big_endian() ? size - 1 - i : i);
        bytes.push_back(static_cast<std::uint8_t>(value >> shift));
      }
      const std::uint64_t address = segment(b.segment_index)->vmaddr + b.segment_offset;
      fixup_external_library(b.library_ordinal, *b.symbol);
      bool success = true;
      if (!try_apply("write_bytes", {{"address", Value::text(at(address))}, {"hex", Value::bytes(std::move(bytes))}})) {
        relocation_error(address, "Relocation failure at address " + at(address) + ": error accessing memory.");
        success = false;
      }
      apply("relocation", {{"address", Value::text(at(address))},
                           {"status", Value::text(success ? "applied" : "failure")},
                           {"type", Value::integer(b.type)},
                           {"length", Value::integer(size)},
                           {"symbol", Value::text(*b.symbol)}});
    }
  }

  /// MemoryBlockUtils.addExternalBlock: the EXTERNAL block grown by `length`, or made. Gives where
  /// the new room starts.
  std::optional<std::uint64_t> external_block(std::int64_t length) {
    for (const BlockInfo& b : sink_.blocks()) {
      if (b.name != "EXTERNAL" || b.start.space != space_) continue;
      const std::uint64_t start = b.start.offset + b.length;
      if (!try_apply("block_uninitialized", {{"name", Value::text("EXTERNAL")}, {"address", Value::text(at(start))}, {"length", Value::integer(length)}, {"flags", Value::integer(b.flags)}}) ||
          !try_apply("block_join_at", {{"address", Value::text(at(b.start.offset))}, {"other", Value::text(at(start))}})) {
        return std::nullopt;
      }
      return start;
    }
    const std::uint64_t start = next_available();
    if (!try_apply("block_uninitialized", {{"name", Value::text("EXTERNAL")},
                                           {"address", Value::text(at(start))},
                                           {"length", Value::integer(length)},
                                           {"flags", Value::integer(kRead | kWrite | detail::kArtificial)},
                                           {"comment", Value::text("NOTE: This block is artificial and is used to make relocations work correctly")}})) {
      return std::nullopt;
    }
    return start;
  }

  /// fixupExternalLibrary: an UNKNOWN external of that name moved into its library.
  void fixup_external_library(int ordinal, const std::string& symbol) {
    if (ordinal == 0 || ordinal == -1 || ordinal == -2 || ordinal == -3) return;  // BIND_SPECIAL_DYLIB_*
    const int index = ordinal - 1;
    if (index < 0 || static_cast<std::size_t>(index) >= library_paths_.size()) {
      log("WARNING: Problem fixing up symbol '" + symbol + "' - Library ordinal '" + std::to_string(ordinal) + "' outside of expected range");
      return;
    }
    const std::string library = symbol_name(library_paths_[static_cast<std::size_t>(index)]);
    // getUniqueExternalLocation(Library.UNKNOWN, symbol): the externals this builder made there.
    const auto it = unknown_externals_.find(symbol);
    if (it == unknown_externals_.end()) return;
    if (auto moved = try_apply("move", {{"address", Value::text(it->second)}, {"name", Value::text(symbol)}, {"namespace", Value::text(library)}}); !moved) {
      log("WARNING: Problem fixing up symbol '" + symbol + "' - " + moved.error().message);
      return;
    }
    unknown_externals_.erase(it);
  }

  /// DyldChainedFixups.fixupChainedPointers: each fixup written, an unresolved import given room in
  /// EXTERNAL with a thunk there, and every one recorded as a relocation of type 0x8888.
  std::vector<std::uint64_t> fixup_chained_pointers(const std::vector<std::pair<Fixup, bool>>& fixups, std::uint64_t image_base) {
    std::vector<std::uint64_t> fixed;
    if (fixups.empty()) return fixed;
    std::int64_t external_size = 0;
    for (const auto& [f, unused] : fixups) {
      if (!std::get<1>(f) && std::get<3>(f) && std::get<4>(f)) external_size += std::get<2>(f);
    }
    std::optional<std::uint64_t> external;
    if (external_size > 0) {
      external = external_block(external_size);
      if (!external) log("Failed to create space in EXTERNAL block for chained fixups");
    }
    for (const auto& [f, unused] : fixups) {
      const auto& [offset, value_, size, symbol, library] = f;
      const std::uint64_t address = image_base + static_cast<std::uint64_t>(offset);
      std::optional<std::int64_t> value = value_;
      const char* status = "unsupported";
      std::vector<std::int64_t> values;
      bool failed = false;
      if (!value && symbol && library && external) {
        const std::uint64_t here = *external;
        *external += static_cast<std::uint64_t>(size);
        if (!label(here, *symbol)) {
          failed = true;
        } else {
          value = static_cast<std::int64_t>(here);
          if (one_byte_function(*symbol, here)) {
            if (const auto location = external_location(*symbol)) {
              apply("external_location_function", {{"address", Value::text(*location)}});
              apply("function_thunk", {{"entry", Value::text(at(here))}, {"to", Value::text(*location)}});
            }
          }
        }
      }
      if (!failed && value) {
        if (size == 8 || size == 4) {
          Value::Bytes bytes;
          for (int i = 0; i < size; ++i) bytes.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(*value) >> (8 * i)));
          if (!try_apply("write_bytes", {{"address", Value::text(at(address))}, {"hex", Value::bytes(std::move(bytes))}})) {
            failed = true;
          } else {
            fixed.push_back(address);
            status = "applied";
          }
        }
        values = {*value};
      }
      if (!failed && symbol && library) {
        values = {*library};
        fixup_external_library(*library, *symbol);
      }
      if (failed) status = "failure";
      Value::List list;
      for (const std::int64_t v : values) list.push_back(Value::integer(v));
      Value::Object fields{{"address", Value::text(at(address))}, {"status", Value::text(status)}, {"type", Value::integer(0x8888)}, {"values", Value::list(std::move(list))}, {"length", Value::integer(size)}};
      if (symbol) fields.emplace_back("symbol", Value::text(*symbol));
      apply("relocation", std::move(fields));
    }
    log("Fixed up " + std::to_string(fixed.size()) + " chained pointers.");
    return fixed;
  }

  /// DyldChainedFixupsCommand.markup: the header, its starts in the image and in each segment, and
  /// each import with its name and a reference to it.
  void markup_chained_fixups(const LoadCommand& lc) {
    const auto address = file_offset_address(lc, lc.dataoff, lc.datasize);
    if (!address) return;
    plate(lc, address, "");
    const macho::ChainedFixups& cf = lc.chained;
    StructType header("/MachO/dyld_chained_fixups_header");
    header.add("dword", "fixups_version", "0").add("dword", "starts_offset", "offset of dyld_chained_starts_in_image in chain_data");
    header.add("dword", "imports_offset", "offset of imports table in chain_data").add("dword", "symbols_offset", "offset of symbol strings in chain_data");
    header.add("dword", "imports_count", "number of imported symbol names").add("dword", "imports_format", "DYLD_CHAINED_IMPORT*");
    header.add("dword", "symbols_format", "0 => uncompressed, 1 => zlib compressed");
    const auto header_type = define(header.fields());
    if (!header_type) return;
    markup_data(*address, *header_type);
    try {
      if (cf.starts_offset != 0) {
        const std::uint64_t starts = *address + cf.starts_offset;
        StructType image("/MachO/dyld_chained_starts_in_image");
        image.add("dword", "seg_count").add("dword[" + std::to_string(cf.seg_count) + "]", "seg_info_offset",
                                            "each entry is offset into this struct for that segment followed by pool of dyld_chain_starts_in_segment data");
        const auto image_type = define(image.fields());
        if (!image_type) throw IoError("dyld_chained_starts_in_image");
        markup_data(starts, *image_type);
        try {
          std::size_t taken = 0;
          for (const std::int32_t offset : cf.seg_info_offset) {
            if (offset == 0) continue;
            const macho::ChainedStartsInSegment& s = cf.starts[taken++];
            StructType seg("/MachO/dyld_chained_starts_in_segment");
            seg.add("dword", "size", "size of this (amount kernel needs to copy)").add("word", "page_size", "0x1000 or 0x4000");
            seg.add("word", "pointer_format", "DYLD_CHAINED_PTR_*").add("ImageBaseOffset64", "segment_offset", "offset in memory to start of segment");
            seg.add("dword", "max_valid_pointer", "for 32-bit OS, any value beyond this is not a pointer").add("word", "page_count", "how many pages are in array");
            seg.add("word[" + std::to_string(s.page_count) + "]", "page_starts",
                    "each entry is offset in each page of first element in chain or DYLD_CHAINED_PTR_START_NONE if no fixups on page");
            const auto seg_type = define(seg.fields());
            if (!seg_type) throw IoError("dyld_chained_starts_in_segment");
            markup_data(starts + static_cast<std::uint32_t>(offset), *seg_type);
          }
        } catch (const IoError&) {
          log("Failed to markup dyld_chained_starts_in_image");
        }
      }
      if (cf.imports_offset != 0 && cf.symbols_offset != 0 && cf.imports_count > 0) {  // the type comes with the first import
        StructType im("/MachO/dyld_chained_import");
        im.packed();
        if (cf.imports_format == 3) {
          im.add_bitfield("qword", 16, "lib_ordinal").add_bitfield("qword", 1, "weak_import").add_bitfield("qword", 15, "reserved").add_bitfield("qword", 32, "name_offset");
          im.add("qword", "addend");
        } else {
          im.add_bitfield("dword", 8, "lib_ordinal").add_bitfield("dword", 1, "weak_import").add_bitfield("dword", 23, "name_offset");
          if (cf.imports_format == 2) im.add("dword", "addend");
        }
        const auto type = define(im.fields());
        if (!type) throw IoError("dyld_chained_import");
        const std::uint64_t length = cf.imports_format == 3 ? 16 : cf.imports_format == 2 ? 8 : 4;
        for (std::uint32_t i = 0; i < cf.imports_count && i < cf.imports.size(); ++i) {
          const std::uint64_t item = *address + cf.imports_offset + i * length;
          markup_data(item, *type);
          const std::uint64_t name = *address + cf.symbols_offset + cf.imports[i].name_offset;
          markup_data(name, "string");
          apply("ref_memory", {{"from", Value::text(at(item))}, {"to", Value::text(at(name))}, {"op_index", Value::integer(0)}, {"type", Value::text("DATA")}});
        }
      }
    } catch (const IoError&) {
      log("Failed to markup dyld_chained_fixups_header");
    }
  }

  // --- the code signature ---------------------------------------------------------------------------

  /// A blob's toDataType.
  std::optional<std::string> blob_type(const macho::CodeSignatureBlob& b) {
    if (b.kind == macho::CodeSignatureBlob::Kind::Super) {
      StructType t("/MachO/CS_SuperBlob");
      t.add("dword", "magic", "magic number").add("dword", "length", "total length of SuperBlob").add("dword", "count", "number of index entries following");
      if (!b.index.empty()) {
        StructType index("/MachO/CS_BlobIndex");
        index.add("dword", "type", "type of entry").add("dword", "offset", "offset of entry");
        const auto index_type = define(index.fields());
        if (!index_type) return std::nullopt;
        t.add(*index_type + "[" + std::to_string(b.index.size()) + "]", "index", "(count) entries");
      }
      return define(t.fields());
    }
    if (b.kind == macho::CodeSignatureBlob::Kind::CodeDirectory) {
      StructType t("/MachO/CS_CodeDirectory");
      t.add("dword", "magic", "magic number (CSMAGIC_CODEDIRECTORY)").add("dword", "length", "total length of CodeDirectory blob");
      t.add("dword", "version", "compatibility version").add("dword", "flags", "setup and mode flags");
      t.add("dword", "hashOffset", "offset of hash slot element at index zero").add("dword", "identOffset", "offset of identifier string");
      t.add("dword", "nSpecialSlots", "number of special hash slots").add("dword", "nCodeSlots", "number of ordinary (code) hash slots");
      t.add("dword", "codeLimit", "limit to main image signature range").add("byte", "hashSize", "size of each hash in bytes");
      t.add("byte", "hashType", "type of hash (cdHashType* constants)").add("byte", "platform", "platform identifier; zero if not platform binary");
      t.add("byte", "pageSize", "log2(page size in bytes); 0 => infinite").add("dword", "spare2", "unused (must be zero)");
      if (b.version >= 0x20100) t.add("dword", "scatterOffset", "offset of optional scatter vector");
      if (b.version >= 0x20200) t.add("dword", "teamOffset", "offset of optional team identifier");
      if (b.version >= 0x20300) t.add("dword", "spare3", "unused (must be zero)").add("qword", "codeLimit64", "limit to main image signature range, 64 bits");
      if (b.version >= 0x20400) {
        t.add("qword", "execSegBase", "offset of executable segment").add("qword", "execSegLimit", "limit of executable segment");
        t.add("qword", "execSegFlags", "executable segment flags");
      }
      if (b.version >= 0x20500) t.add("dword", "runtime", "").add("dword", "preEncryptOffset", "");
      if (b.version >= 0x20600) {
        t.add("byte", "linkageHashType", "").add("byte", "linkageHashApplicationType", "").add("word", "linkageApplicationSubType", "");
        t.add("dword", "linkageOffset", "").add("dword", "linkageSize", "");
      }
      return define(t.fields());
    }
    StructType t("/MachO/CS_GenericBlob");
    t.add("dword", "magic", "magic number").add("dword", "length", "total length of blob");
    return define(t.fields());
  }

  /// A blob's markup: a SuperBlob's blobs, a CodeDirectory's identifiers and hashes, a generic
  /// blob's bytes.
  void blob_markup(const macho::CodeSignatureBlob& b, std::uint64_t address) {
    try {
      if (b.kind == macho::CodeSignatureBlob::Kind::Super) {
        for (std::size_t i = 0; i < b.index.size() && i < b.blobs.size(); ++i) {
          const std::uint64_t at_ = address + b.index[i].second;
          const auto type = blob_type(b.blobs[i]);
          if (!type) throw IoError("blob type");
          markup_data(at_, *type);
          endian(at_);
          blob_markup(b.blobs[i], at_);
        }
      } else if (b.kind == macho::CodeSignatureBlob::Kind::CodeDirectory) {
        if (b.ident_offset != 0) {
          markup_data(address + static_cast<std::uint32_t>(b.ident_offset), "string");
          comment(at(address + static_cast<std::uint32_t>(b.ident_offset)), "PRE", "CS_CodeDirectory identifer");
        }
        if (b.team_offset != 0) {
          markup_data(address + static_cast<std::uint32_t>(b.team_offset), "string");
          comment(at(address + static_cast<std::uint32_t>(b.team_offset)), "PRE", "CS_CodeDirectory team identifier");
        }
        if (b.hash_offset != 0 && b.hash_size != 0) {
          const std::uint64_t hashes = address + static_cast<std::uint32_t>(b.hash_offset);
          markup_data(hashes, "byte[" + std::to_string(b.n_code_slots) + "][" + std::to_string(b.hash_size) + "]");  // C order
          comment(at(hashes), "PRE", "CS_CodeDirectory hashes");
        }
      } else if (b.length != 8) {
        markup_data(address + 8, "byte[" + std::to_string(b.length - 8) + "]");
        comment(at(address + 8), "PRE", "CS_GenericBlob hash");
      }
    } catch (const IoError&) {
      log(b.kind == macho::CodeSignatureBlob::Kind::Super ? "Failed to markup CS_SuperBlob" : "Failed to markup a code signature blob");
    }
  }

  /// StructConverter.setEndian(data, true), on the data just made there.
  void endian(std::uint64_t address) {
    apply("data_endian", {{"address", Value::text(at(address))}, {"big", Value::boolean(true)}});
  }

  /// CodeSignatureCommand.markup.
  void markup_code_signature(const LoadCommand& lc) {
    const auto address = file_offset_address(lc, lc.dataoff, lc.datasize);
    if (!address) return;
    plate(lc, address, "");
    const auto type = blob_type(lc.signature);
    if (!type) return;
    markup_data(*address, *type);
    endian(*address);
    blob_markup(lc.signature, *address);
  }

  // --- relocations ------------------------------------------------------------------------------

  /// MachoRelocation's view of an entry's target: a symbol, a section, or a scattered pointer.
  struct Target {
    std::optional<std::uint64_t> address;
    std::string description;
  };
  [[nodiscard]] Target target_of(const macho::RelocationInfo& r) const {
    Target t;
    if (r.scattered != 0) {
      t.address = static_cast<std::uint32_t>(r.value);
      t.description = address_text(*t.address);
    } else if (r.external != 0) {
      // findTargetSymbol: the symbol of that name at the nlist's value, else the one label or
      // function anywhere so named.
      if (const macho::NList* n = symbol_at(h_.first(Kind::Symtab), r.value)) {
        const std::string name = symbol_name(n->string);
        for (const ProgramSink::SymbolInfo& s : sink_.symbols_at({space_, n->value})) {
          if (s.name == name) {
            t.address = n->value;
            t.description = s.name;
            return t;
          }
        }
        const auto named = sink_.global_symbols_named(ascii(n->string));
        if (named.size() == 1) {
          t.address = named.front().at.offset;
          t.description = named.front().symbol.name;
          return t;
        }
      }
      t.description = "0x" + hex(static_cast<std::uint32_t>(r.value));
    } else {
      const auto sections = h_.sections();
      const int index = r.value - 1;
      if (index >= 0 && static_cast<std::size_t>(index) < sections.size()) {
        t.address = sections[static_cast<std::size_t>(index)]->addr;
        t.description = sections[static_cast<std::size_t>(index)]->sectname;
      } else {
        t.description = "0x" + hex(static_cast<std::uint32_t>(r.value));
      }
    }
    return t;
  }
  /// Address.toString for the default space: its offset padded to 8 hex digits.
  [[nodiscard]] std::string address_text(std::uint64_t offset) const {
    std::string text = hex(offset);
    const std::size_t digits = static_cast<std::size_t>(std::min(8, language_.default_space().bits / 4));
    if (text.size() < digits) text.insert(0, digits - text.size(), '0');
    return text;
  }

  struct RelocationError {
    std::string message;
  };

  /// MachoRelocationHandler.read: the entry's length's value there, sign-extended.
  [[nodiscard]] std::int64_t read_value(std::uint64_t address, int length) const {
    const int n = length == 3 ? 8 : length == 2 ? 4 : length == 1 ? 2 : 1;
    const auto b = sink_.read({space_, address}, static_cast<std::size_t>(n));
    if (!b) throw RelocationError{"Relocation failure at address " + address_text(address) + ": error accessing memory."};
    std::uint64_t v = 0;
    for (int i = 0; i < n; ++i) {
      const std::uint64_t byte = static_cast<std::uint8_t>((*b)[static_cast<std::size_t>(h_.little_endian() ? n - 1 - i : i)]);
      v = (v << 8) | byte;
    }
    if (n < 8 && (v >> (8 * n - 1)) != 0) v |= ~std::uint64_t{0} << (8 * n);
    return static_cast<std::int64_t>(v);
  }
  /// MachoRelocationHandler.write: the value at the entry's length. Gives the bytes written.
  int write_value(std::uint64_t address, int length, std::int64_t value) {
    const int n = length == 3 ? 8 : length == 2 ? 4 : length == 1 ? 2 : 1;
    Value::Bytes bytes;
    for (int i = 0; i < n; ++i) {
      const int shift = 8 * (h_.little_endian() ? i : n - 1 - i);
      bytes.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(value) >> shift));
    }
    if (auto w = try_apply("write_bytes", {{"address", Value::text(at(address))}, {"hex", Value::bytes(std::move(bytes))}}); !w) {
      throw RelocationError{"Relocation failure at address " + address_text(address) + ": error accessing memory."};
    }
    return n;
  }
  /// Address.add: AddressOutOfBoundsException past the space.
  [[nodiscard]] std::uint64_t add(std::uint64_t address, std::int64_t displacement) const {
    const std::uint64_t result = address + static_cast<std::uint64_t>(displacement);
    const std::uint64_t max = language_.default_space().max_offset();
    if ((displacement > 0 && result < address) || (displacement < 0 && result > address) || result > max) {
      throw RelocationError{"Relocation failure at address: Address Overflow"};
    }
    return result;
  }

  enum class Status { Skipped, Applied, Unsupported, Failure };
  struct Result_ {
    Status status = Status::Failure;
    int length = 0;
  };

  /// The processor's MachoRelocationHandler (MachoRelocationHandlerFactory.getHandler).
  enum class Handler { None, X86_32, X86_64, Arm, Aarch64, PowerPc };
  [[nodiscard]] Handler handler() const {
    switch (h_.cputype) {
      case macho::CPU_TYPE_X86: return Handler::X86_32;
      case macho::CPU_TYPE_X86_64: return Handler::X86_64;
      case macho::CPU_TYPE_ARM: return Handler::Arm;
      case macho::CPU_TYPE_ARM64: return Handler::Aarch64;
      case macho::CPU_TYPE_POWERPC: return Handler::PowerPc;
      default: return Handler::None;
    }
  }
  /// isPairedRelocation: the entry takes the next one with it.
  [[nodiscard]] static bool paired(Handler handler, int type) {
    switch (handler) {
      case Handler::X86_32: return type == 2 || type == 4;                             // SECTDIFF, LOCAL_SECTDIFF
      case Handler::X86_64: return type == 5;                                          // SUBTRACTOR
      case Handler::Arm: return type == 2 || type == 3 || type == 8 || type == 9;      // SECTDIFF, LOCAL_SECTDIFF, HALF, HALF_SECTDIFF
      case Handler::Aarch64: return type == 1 || type == 10;                           // SUBTRACTOR, ADDEND
      case Handler::PowerPc: return (type >= 4 && type <= 8) || (type >= 10 && type <= 15);  // the HI/LO/HA, SECTDIFF and JBSR kinds
      case Handler::None: return false;
    }
    return false;
  }

  /// X86_32_MachoRelocationHandler.relocate: GENERIC_RELOC_VANILLA only, without the addend.
  Result_ relocate_x86_32(std::uint64_t at_, const macho::RelocationInfo& r, const Target& target) {
    if (!target.address) throw RelocationError{"Relocation target not found"};
    const std::uint64_t to = *target.address;
    if (r.type != 0) return {Status::Unsupported, 0};
    if (r.pcrel != 0) return {Status::Applied, write_value(at_, r.length, static_cast<std::int64_t>(to - at_) - 4)};
    return {Status::Applied, write_value(at_, r.length, static_cast<std::int64_t>(to))};
  }

  /// ARM_MachoRelocationHandler.relocate: absolute ARM_RELOC_VANILLA, and Thumb's BL and BLX.
  Result_ relocate_arm(std::uint64_t at_, const macho::RelocationInfo& r, const Target& target) {
    if (!target.address) throw RelocationError{"Relocation target not found"};
    const auto to = static_cast<std::int64_t>(*target.address);
    const std::int64_t orig = read_value(at_, r.length);
    switch (r.type) {
      case 0:  // ARM_RELOC_VANILLA
        if (r.pcrel != 0) return {Status::Unsupported, 0};
        return {Status::Applied, write_value(at_, r.length, to)};
      case 6: {  // ARM_THUMB_RELOC_BR22
        // Java's int masks, sign-extended to long.
        const std::int64_t blx_mask = static_cast<std::int32_t>(0xc000f800U), bl_mask = static_cast<std::int32_t>(0xd000f800U);
        const bool blx = (orig & bl_mask) == blx_mask;
        std::int64_t s = (orig >> 10) & 0x1;
        std::int64_t j1 = (orig >> 29) & 0x1;
        std::int64_t j2 = (orig >> 27) & 0x1;
        std::int64_t i1 = ~(j1 ^ s) & 0x1;
        std::int64_t i2 = ~(j2 ^ s) & 0x1;
        std::int64_t imm10 = orig & 0x3ff;
        std::int64_t imm11 = (orig >> 16) & 0x7ff;
        std::int64_t addend = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
        addend |= s == 1 ? static_cast<std::int64_t>(static_cast<std::int32_t>(0xfe000000U)) : 0;
        addend &= blx ? ~std::int64_t{0x3} : ~std::int64_t{0};
        const std::int64_t value = to + addend;
        s = (value >> 24) & 0x1;
        i1 = (value >> 23) & 0x1;
        i2 = (value >> 22) & 0x1;
        j1 = ~(i1 ^ s) & 0x1;
        j2 = ~(i2 ^ s) & 0x1;
        imm10 = (value >> 12) & 0x3ff;
        imm11 = (value >> 1) & 0x7ff;
        std::int64_t instr = orig & (blx ? blx_mask : bl_mask);
        instr |= (j1 << 29) | (j2 << 27) | (imm11 << 16) | (s << 10) | imm10;
        return {Status::Applied, write_value(at_, r.length, instr)};
      }
      default: return {Status::Unsupported, 0};
    }
  }

  /// X86_64_MachoRelocationHandler.relocate.
  Result_ relocate_x86_64(std::uint64_t at_, const macho::RelocationInfo& r, const Target& target, const std::optional<Target>& extra) {
    const auto require = [](const std::optional<std::uint64_t>& a, const char* what) {
      if (!a) throw RelocationError{std::string(what)};
      return *a;
    };
    const std::uint64_t to = require(target.address, "Relocation target not found");
    const std::int64_t addend = read_value(at_, r.length);
    switch (r.type) {
      case 0: return {Status::Applied, write_value(at_, r.length, static_cast<std::int64_t>(add(to, addend)))};
      case 1:
      case 2:
      case 3:
      case 4:
      case 6:
      case 7:
      case 8: return {Status::Applied, write_value(at_, r.length, static_cast<std::int64_t>(add(to, addend) - at_) - 4)};
      case 5: {
        const std::uint64_t other = require(extra ? extra->address : std::nullopt, "Extra relocation target not found");
        return {Status::Applied, write_value(at_, r.length, addend > 0 ? static_cast<std::int64_t>(add(other, addend) - to) : static_cast<std::int64_t>(add(to, addend) - other))};
      }
      default: return {Status::Unsupported, 0};
    }
  }

  /// AARCH64_MachoRelocationHandler.relocate.
  Result_ relocate_aarch64(std::uint64_t at_, const macho::RelocationInfo& first, const std::optional<macho::RelocationInfo>& second, const Target& target,
                           const std::optional<Target>& extra) {
    const auto require = [](const std::optional<std::uint64_t>& a, const char* what) {
      if (!a) throw RelocationError{std::string(what)};
      return *a;
    };
    macho::RelocationInfo r = first;
    std::uint64_t to = 0;
    std::int64_t from_reloc = 0;
    if (first.type == 10) {  // ARM64_RELOC_ADDEND: the addend, then the relocation it's for
      to = require(extra ? extra->address : std::nullopt, "Extra relocation target not found");
      from_reloc = first.value;
      r = *second;
    } else {
      to = require(target.address, "Relocation target not found");
    }
    const std::int64_t orig = read_value(at_, first.length);
    const auto page = [](std::int64_t a) { return a & ~static_cast<std::int64_t>(0xfff); };
    const auto out = [&](std::int64_t value) { return Result_{Status::Applied, write_value(at_, first.length, value)}; };
    switch (r.type) {
      case 0:
      case 7: return out(static_cast<std::int64_t>(to) + orig);
      case 1: {
        const std::uint64_t other = require(extra ? extra->address : std::nullopt, "Extra relocation target not found");
        return out(orig > 0 ? static_cast<std::int64_t>(add(other, orig) - to) : static_cast<std::int64_t>(add(to, orig) - other));
      }
      case 2: {
        const std::int64_t addend = orig & 0x3ffffff;
        const std::int64_t value = (static_cast<std::int64_t>(to - at_) >> 2) + addend;
        return out(orig | (value & 0x3ffffff));
      }
      case 3:
      case 5: {
        const std::int64_t immlo = (orig >> 29) & 0x3, immhi = (orig >> 5) & 0x7ffff;
        std::int64_t addend = ((immhi << 2) | immlo) << 12;
        addend += from_reloc;
        const std::int64_t value = ((page(static_cast<std::int64_t>(to) + addend) - page(static_cast<std::int64_t>(at_))) >> 12) & 0x1fffff;
        return out((orig & 0x9f00001fLL) | ((value << 3) & 0x7ffffe0) | ((value & 0x3) << 29));
      }
      case 4:
      case 6: {
        std::int64_t addend = from_reloc + ((orig >> 10) & 0xfff);
        if ((orig & 0x08000000) > 0) {
          const std::int64_t size = (orig >> 30) & 0x3;
          return out(orig | ((((static_cast<std::int64_t>(to) + addend) & 0xfff) >> size) << 10));
        }
        return out(orig | (((static_cast<std::int64_t>(to) + addend) & 0xfff) << 10));
      }
      case 11: return out(static_cast<std::int64_t>(to) + (orig & 0xffffffffLL));
      default: return {Status::Unsupported, 0};
    }
  }

  /// processSectionRelocations, processExternalRelocations, processLocalRelocations.
  void process_relocations() {
    std::vector<std::pair<macho::RelocationInfo, std::uint64_t>> entries;
    for (const Section* s : h_.sections()) {
      // getMemoryBlock: the block where the section starts.
      const BlockInfo* block = nullptr;
      const auto blocks = sink_.blocks();
      for (const BlockInfo& b : blocks) {
        if (b.start.space == space_ && b.contains({space_, s->addr})) block = &b;
      }
      if (block == nullptr || s->size == 0) {
        if (s->nrelocs > 0) log("Unable to process relocations for " + s->sectname + ". No memory block was created.");
        continue;
      }
      for (const macho::RelocationInfo& r : s->relocations) entries.emplace_back(r, block->start.offset + static_cast<std::uint32_t>(r.address));
    }
    perform_relocations(entries);
    for (const bool external : {true, false}) {
      entries.clear();
      for (const LoadCommand& lc : h_.commands()) {
        if (lc.kind != Kind::Dysymtab) continue;
        for (const macho::RelocationInfo& r : external ? lc.external_relocations : lc.local_relocations) {
          entries.emplace_back(r, static_cast<std::uint32_t>(r.address));
        }
      }
      perform_relocations(entries);
    }
  }

  /// performRelocations: each entry (and its pair) through the processor's handler, recorded with
  /// the handler's status, an error bookmark where it fails.
  void perform_relocations(const std::vector<std::pair<macho::RelocationInfo, std::uint64_t>>& entries) {
    if (entries.empty()) return;
    const Handler kind = handler();
    if (kind == Handler::None) log("No relocation handler for machine type 0x" + hex(static_cast<std::uint32_t>(h_.cputype)));
    for (std::size_t i = 0; i < entries.size(); ++i) {
      const auto& [r, address] = entries[i];
      Status status = Status::Failure;
      int length = 0;
      std::optional<std::string> description;
      if (kind != Handler::None) {
        std::optional<macho::RelocationInfo> second;
        if (paired(kind, r.type)) {
          if (i + 1 >= entries.size()) throw IoError("NoSuchElementException");
          second = entries[++i].first;
        }
        const Target target = target_of(r);
        std::optional<Target> extra;
        if (second) extra = target_of(*second);
        description = target.description + (extra ? " / " + extra->description : std::string());
        const bool needs = (r.external != 0 && r.scattered == 0) || (second && second->external != 0 && second->scattered == 0);
        try {
          Result_ result{Status::Skipped, 0};
          if (needs) {
            switch (kind) {
              case Handler::X86_32: result = relocate_x86_32(address, r, target); break;
              case Handler::X86_64: result = relocate_x86_64(address, r, target, extra); break;
              case Handler::Arm: result = relocate_arm(address, r, target); break;
              case Handler::Aarch64: result = relocate_aarch64(address, r, second, target, extra); break;
              case Handler::PowerPc:
              case Handler::None: result = {Status::Unsupported, 0}; break;
            }
          }
          status = result.status;
          length = result.length;
          if (status == Status::Unsupported) {
            relocation_error(address, "Relocation type 0x" + hex(static_cast<std::uint32_t>(r.type)) + " at address " + address_text(address) + " is not supported");
          }
        } catch (const RelocationError& e) {
          status = Status::Failure;
          length = 0;
          relocation_error(address, e.message.starts_with("Relocation failure") ? e.message
                                                                                    : "Relocation failure at address " + address_text(address) + ": " + e.message);
        }
      }
      static constexpr const char* kStatus[] = {"skipped", "applied", "unsupported", "failure"};
      Value::List values;
      for (const std::int64_t v : {static_cast<std::int64_t>(r.value), static_cast<std::int64_t>(r.length), static_cast<std::int64_t>(r.pcrel),
                                   static_cast<std::int64_t>(r.external), static_cast<std::int64_t>(r.scattered)}) {
        values.push_back(Value::integer(v));
      }
      Value::Object fields{{"address", Value::text(at(address))},
                           {"status", Value::text(kStatus[static_cast<int>(status)])},
                           {"type", Value::integer(r.type)},
                           {"values", Value::list(std::move(values))},
                           {"length", Value::integer(length)}};
      if (description) fields.emplace_back("symbol", Value::text(*description));
      apply("relocation", std::move(fields));
    }
  }

  /// handleRelocationError: an error bookmark and the log.
  void relocation_error(std::uint64_t address, const std::string& message) {
    apply("bookmark", {{"address", Value::text(at(address))}, {"type", Value::text("Error")}, {"category", Value::text("Relocations")}, {"comment", Value::text(message)}});
    log(message);
  }

  // --- the header ---------------------------------------------------------------------------------

  /// setupHeaderAddr: the segment the header is in, else an overlay of OTHER holding it.
  std::optional<std::string> setup_header_address() {
    std::uint64_t lowest = UINT64_MAX;
    for (const LoadCommand* s : h_.segments()) {
      if (s->fileoff == 0 && s->filesize == 0) continue;  // the empty segments of .dSYM files
      if (s->fileoff == 0) return at(s->vmaddr);
      lowest = std::min(lowest, s->fileoff);
    }
    if (!try_apply("block_from_file", {{"name", Value::text("HEADER")},
                                       {"address", Value::text("OTHER:0")},
                                       {"file_bytes", Value::integer(0)},
                                       {"offset", Value::integer(0)},
                                       {"length", Value::integer(static_cast<std::int64_t>(lowest))},
                                       {"overlay", Value::boolean(true)},
                                       {"flags", Value::integer(0)},
                                       {"comment", Value::text("Header")},
                                       {"source", Value::text(source_)}})) {
      return std::nullopt;
    }
    for (const BlockInfo& b : sink_.blocks()) {
      if (b.name == "HEADER" && b.overlay) return b.start.space + ":0";
    }
    return std::nullopt;
  }

  /// ThreadState.toDataType for the state a thread command read.
  std::optional<std::string> thread_state_type(LoadCommand::ThreadState state) {
    using State = LoadCommand::ThreadState;
    const auto registers = [&](const char* path, const std::vector<std::string>& names, const char* type) {
      StructType s(path);
      for (const std::string& n : names) s.add(type, n);
      return s;
    };
    const auto numbered = [](const char* prefix, int last) {
      std::vector<std::string> out;
      for (int i = 0; i <= last; ++i) out.push_back(prefix + std::to_string(i));
      return out;
    };
    switch (state) {
      case State::X86_32:
        return define(registers("/MachO/x86_THREAD_STATE32", {"eax", "ebx", "ecx", "edx", "edi", "esi", "ebp", "esp", "ss", "eflags", "eip", "cs", "ds", "es", "fs", "gs"}, "dword").fields());
      case State::X86_64:  // "cx" as Ghidra spells it
        return define(registers("/MachO/x86_THREAD_STATE64",
                                {"rax", "rbx", "cx", "rdx", "rdi", "rsi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "rflags", "cs", "fs", "gs"},
                                "qword")
                          .fields());
      case State::Ppc: {
        std::vector<std::string> names{"srr0", "srr1"};
        for (std::string& n : numbered("r", 31)) names.push_back(std::move(n));
        for (const char* n : {"cr", "xer", "lr", "ctr", "mq", "vrsave"}) names.emplace_back(n);
        return define(registers("/MachO/PPC_THREAD_STATE", names, "dword").fields());  // dwords even for 64-bit
      }
      case State::Arm: {
        std::vector<std::string> names = numbered("r", 12);
        for (const char* n : {"sp", "lr", "pc", "cpsr"}) names.emplace_back(n);
        return define(registers("/MachO/ARM_THREAD_STATE", names, "dword").fields());
      }
      case State::Arm64: {
        StructType s = registers("/MachO/ARM64_THREAD_STATE", numbered("x", 28), "qword");
        for (const char* n : {"fp", "lr", "sp", "pc"}) s.add("qword", n);
        s.add("dword", "cpsr").add("dword", "pad");
        return define(s.fields());
      }
      case State::None: break;
    }
    return std::nullopt;
  }

  /// A load command's toDataType.
  [[nodiscard]] Value::Object command_type(const LoadCommand& lc) {
    const bool wide = !lc.is32bit;
    StructType t("/MachO/" + lc.command_name());
    t.add("dword", "cmd").add("dword", "cmdsize");
    const auto lc_str = [&]() {
      StructType s("/MachO/lc_str");
      s.add("dword", "offset");
      return define(s.fields()).value_or("dword");
    };
    switch (lc.kind) {
      case Kind::Segment:
        t.add("string", "segname", "", 16);
        for (const char* n : {"vmaddr", "vmsize", "fileoff", "filesize"}) t.add(wide ? "qword" : "dword", n);
        t.add("dword", "maxprot").add("dword", "initprot").add("dword", "nsects").add("dword", "flags");
        break;
      case Kind::Symtab: t.add("dword", "symoff").add("dword", "nsyms").add("dword", "stroff").add("dword", "strsize"); break;
      case Kind::Dysymtab:
        for (const char* n : {"ilocalsym", "nlocalsym", "iextdefsym", "nextdefsym", "iundefsym", "nundefsym", "tocoff", "ntoc", "modtaboff", "nmodtab",
                              "extrefsymoff", "nextrefsyms", "indirectsymoff", "nindirectsyms", "extreloff", "nextrel", "locreloff", "nlocrel"}) {
          t.add("dword", n);
        }
        break;
      case Kind::Dylib: {
        StructType d("/MachO/dylib");
        d.add(lc_str(), "name").add("dword", "timestamp").add("dword", "current_version").add("dword", "compatibility_version");
        t.add(define(d.fields()).value_or("dword"), "dylib");
        break;
      }
      case Kind::Dylinker: t.add(lc_str(), "name"); break;
      case Kind::Rpath: t.add(lc_str(), "path"); break;
      case Kind::SubFramework: t.add(lc_str(), "umbrella"); break;
      case Kind::SubUmbrella: t.add(lc_str(), "sub_umbrella"); break;
      case Kind::SubClient: t.add(lc_str(), "client"); break;
      case Kind::SubLibrary: t.add(lc_str(), "sub_library"); break;
      case Kind::Uuid: t.add("byte[16]", "uuid"); break;
      case Kind::BuildVersion: {
        t.add("dword", "platform").add("dword", "minos").add("dword", "sdk").add("dword", "ntools");
        if (lc.ntools > 0) {
          StructType tool("/MachO/build_tool_version");
          tool.add("dword", "tool").add("dword", "version");
          if (const auto type = define(tool.fields())) t.add(*type + "[" + std::to_string(lc.ntools) + "]", "build_tool_version[]");
        }
        break;
      }
      case Kind::VersionMin: t.add("dword", "version").add("dword", "sdk"); break;
      case Kind::SourceVersion: t.add("qword", "version"); break;
      case Kind::EntryPoint: t.add("qword", "entryoff").add("qword", "stacksize"); break;
      case Kind::LinkEditData:
      case Kind::FunctionStarts:
      case Kind::DataInCode:
      case Kind::ExportsTrie:
      case Kind::CodeSignature:
      case Kind::ChainedFixups: t.add("dword", "dataoff").add("dword", "datasize"); break;
      case Kind::DyldInfo:
        t.add("dword", "rebase_off", "file offset to rebase info").add("dword", "rebase_size", "size of rebase info");
        t.add("dword", "bind_off", "file offset to binding info").add("dword", "bind_size", "size of binding info");
        t.add("dword", "weak_bind_off", "file offset to weak binding info").add("dword", "weak_bind_size", "size of weak binding info");
        t.add("dword", "lazy_bind_off", "file offset to lazy binding info").add("dword", "lazy_bind_size", "size of lazy binding info");
        t.add("dword", "export_off", "file offset to lazy binding info").add("dword", "export_size", "size of lazy binding info");
        break;
      case Kind::Encryption:
        t.add("dword", "cryptoff").add("dword", "cryptsize").add("dword", "cryptid");
        if (wide) t.add("dword", "pad");
        break;
      case Kind::Thread: {
        StructType header("/thread_state_hdr");  // ThreadStateHeader sets no category
        header.add("dword", "flavor").add("dword", "count");
        t.add(define(header.fields()).value_or("dword"), "threadStateHeader");
        if (const auto state = thread_state_type(lc.thread_state)) t.add(*state, "threadState");
        break;
      }
      case Kind::Routines:
        for (const char* n : {"init_address", "init_module", "reserved1", "reserved2", "reserved3", "reserved4", "reserved5", "reserved6"}) t.add(wide ? "qword" : "dword", n);
        break;
      case Kind::PreboundDylib: t.add(lc_str(), "name").add("dword", "nmodules").add(lc_str(), "linked_modules"); break;
      case Kind::TwoLevelHints: t.add("dword", "offset").add("dword", "nhints"); break;
      case Kind::PrebindChecksum: t.add("dword", "cksum"); break;
      case Kind::LinkerOption: {
        StructType options("/linker_option_command");  // LinkerOptionCommand sets no category
        options.add("dword", "cmd").add("dword", "cmdsize").add("dword", "count");
        return options.fields();
      }
      case Kind::FileSetEntry: t.add("qword", "vmaddr").add("qword", "fileoff").add(lc_str(), "entry_id").add("dword", "reserved"); break;
      default: break;  // UnsupportedLoadCommand and CorruptLoadCommand: cmd and cmdsize
    }
    return t.fields();
  }

  /// markupHeaders: mach_header labeled, then each load command with its name before it, a
  /// segment's sections after it, and a named command's string.
  void markup_headers(const std::string& header) {
    const auto colon = header.find(':');
    const std::string space = header.substr(0, colon);
    const std::uint64_t base = std::strtoull(header.substr(colon + 1).c_str(), nullptr, 16);
    const auto addr = [&](std::uint64_t offset) { return space + ":" + hex(base + offset); };
    StructType mh("/MachO/mach_header");
    for (const char* n : {"magic", "cputype", "cpusubtype", "filetype", "ncmds", "sizeofcmds", "flags"}) mh.add("dword", n);
    if (!h_.is32bit()) mh.add("dword", "reserved");
    const auto mh_type = define(mh.fields());
    if (!mh_type || !create_data(header, *mh_type)) return;
    (void)try_apply("create_label", {{"address", Value::text(header)}, {"name", Value::text("MACH_HEADER")}});
    for (const LoadCommand& lc : h_.commands()) {
      const std::uint64_t offset = static_cast<std::uint64_t>(lc.start - h_.start());
      // FixedVirtualMemoryFileCommand reads no name, so its toDataType throws past the markup.
      if (lc.kind == Kind::Fvmfile) throw IoError("NullPointerException: fvmfile_command has no name");
      const auto type = define(command_type(lc));
      if (!type || !create_data(addr(offset), *type)) return;
      comment(addr(offset), "PRE", macho::load_command_name(lc.cmd));
      if (lc.kind == Kind::Segment) {
        comment(addr(offset), "EOL", lc.segname);
        std::uint64_t section = offset + (lc.is32bit ? 56 : 72);
        StructType st("/MachO/section");
        st.add("string", "sectname", "", 16).add("string", "segname", "", 16);
        st.add(lc.is32bit ? "dword" : "qword", "addr").add(lc.is32bit ? "dword" : "qword", "size");
        for (const char* n : {"offset", "align", "reloff", "nrelocs", "flags", "reserved1", "reserved2"}) st.add("dword", n);
        if (!lc.is32bit) st.add("dword", "reserved3");
        const auto section_type = define(st.fields());
        for (const Section& s : lc.sections) {
          if (!section_type || !create_data(addr(section), *section_type)) return;
          comment(addr(section), "EOL", s.segname + "." + s.sectname);
          section += lc.is32bit ? 68 : 80;
        }
      } else if (lc.kind == Kind::Dylib || lc.kind == Kind::Dylinker || lc.kind == Kind::Rpath || lc.kind == Kind::SubFramework ||
                 lc.kind == Kind::SubClient || lc.kind == Kind::SubLibrary || lc.kind == Kind::SubUmbrella) {
        const auto string_at = offset + static_cast<std::uint32_t>(lc.name.offset);
        const std::int64_t length = static_cast<std::int64_t>(lc.cmdsize) - lc.name.offset;
        if (!create_data(addr(string_at), "string", length)) return;
        if (lc.kind == Kind::SubUmbrella && !create_data(addr(string_at), "string", length)) return;
      } else if (lc.kind == Kind::FileSetEntry) {
        if (!create_data(addr(offset + static_cast<std::uint32_t>(lc.name.offset)), "string", static_cast<std::int64_t>(lc.cmdsize) - lc.name.offset)) return;
      } else if (lc.kind == Kind::LinkerOption) {
        // Each option a string; the last one runs to the next multiple of 4.
        std::uint64_t at_ = offset + 12;
        for (std::size_t i = 0; i < lc.linker_options.size(); ++i) {
          std::uint64_t length = lc.linker_options[i].size() + 1;
          if (i + 1 == lc.linker_options.size()) length = ((base + at_ + length + 3) & ~std::uint64_t{3}) - (base + at_);
          if (!create_data(addr(at_), "string", static_cast<std::int64_t>(length))) return;
          at_ += length;
        }
      }
    }
  }

  // --- sections and load command data ---------------------------------------------------------

  /// markupSections: literal sections laid out as their type, end to end over the section's block.
  void markup_sections() {
    if (h_.filetype == macho::MH_DYLIB_STUB) return;
    for (const LoadCommand* seg : h_.segments()) {
      if (seg->apple_protected()) {
        log("Warning:  contains encrypted segment: " + seg->segname);
        continue;
      }
      for (const Section& s : seg->sections) {
        if (s.size == 0) continue;
        const auto block = block_holding(s.addr);
        if (!block) continue;
        if (s.sectname == "__chain_starts") {
          // DyldChainedStartsOffsets.toDataType at the block's start.
          const auto starts = chained_starts_offsets(s);
          StructType t("/MachO/dyld_chained_starts_offset");
          t.add("dword", "pointer_format", "DYLD_CHAINED_PTR_*").add("dword", "starts_count", "number of starts in array");
          t.add("ImageBaseOffset32[" + std::to_string(starts.second.size()) + "]", "chain_starts", "array chain start offsets");
          if (const auto type = define(t.fields())) markup_data(block->start.offset, *type);
        } else if (s.type() == macho::S_CSTRING_LITERALS) {
          markup_block(*block, "TerminatedCString");
        } else if (s.type() == macho::S_4BYTE_LITERALS) {
          markup_block(*block, "float");
        } else if (s.type() == macho::S_8BYTE_LITERALS) {
          markup_block(*block, "double");
        } else if (s.type() == macho::S_LITERAL_POINTERS || s.type() == macho::S_NON_LAZY_SYMBOL_POINTERS || s.type() == macho::S_LAZY_SYMBOL_POINTERS) {
          markup_block(*block, "pointer");
        }
        if (s.type() == macho::S_LAZY_SYMBOL_POINTERS) process_lazy_pointers(*block);
      }
    }
  }

  /// markupProgramVars: on all but PowerPC, the __program_vars namespace, and each __program_vars
  /// section's structure with labels and data where its pointers point.
  void markup_program_vars() {
    if (language_.description().processor == "PowerPC") return;
    const int size = default_pointer_size();
    const std::string integer = size == 8 ? "qword" : "dword";
    // PointerDataType.getPointer(type, size): pointers of an explicit size, "void *64" and the like.
    const std::string star = " *" + std::to_string(size * 8);
    const std::string char1 = "char" + star, char2 = char1 + star, char3 = char2 + star;
    (void)try_apply("create_namespace", {{"name", Value::text("__program_vars")}});  // createNamespace: made, or the one there
    for (const Section* s : h_.sections()) {
      if (s->sectname != "__program_vars") continue;
      try {
        const auto block = block_holding(s->addr);
        if (!block) throw IoError("NullPointerException: no block for __program_vars");
        StructType vars("/__program_vars");
        vars.add("void" + star, "mh", "pointer to __mh_execute_header").add(integer + star, "NXArgcPtr", "pointer to argc");
        vars.add(char3, "NXArgvPtr", "pointer to argv").add(char3, "environPtr", "pointer to environment");
        vars.add(char2, "__prognamePtr", "pointer to program name");
        const auto type = define(vars.fields());
        if (!type) throw IoError("__program_vars type");
        const std::uint64_t start = block->start.offset;
        if (!try_apply("create_data", {{"address", Value::text(at(start))}, {"type", Value::text(*type)}})) throw IoError("Conflicting data exists");
        // Data.getAddress(0) of each pointer: where its value points.
        const auto points_to = [&](int index) {
          const auto bytes = sink_.read({space_, start + static_cast<std::uint64_t>(index * size)}, static_cast<std::size_t>(size));
          if (!bytes) throw IoError("NullPointerException: no address");
          std::uint64_t value = 0;
          for (int i = 0; i < size; ++i) value = (value << 8) | static_cast<std::uint8_t>((*bytes)[static_cast<std::size_t>(language_.big_endian() ? i : size - 1 - i)]);
          return value;
        };
        const auto label_in = [&](std::uint64_t address, const char* name) {
          if (!try_apply("create_label", {{"address", Value::text(at(address))}, {"name", Value::text(name)}, {"namespace", Value::text("__program_vars")}})) {
            throw IoError(std::string("Unable to create ") + name);
          }
        };
        const auto data = [&](std::uint64_t address, const std::string& t) {
          if (!try_apply("create_data", {{"address", Value::text(at(address))}, {"type", Value::text(t)}})) throw IoError("Conflicting data exists");
        };
        // getSymbol in the namespace first: create_label gives back the one already there.
        label_in(points_to(0), "__mh_execute_header");
        const std::uint64_t argc = points_to(1), argv = points_to(2), environ = points_to(3), progname = points_to(4);
        label_in(argc, "NXArgc");
        data(argc, integer);
        label_in(argv, "NXArgv");
        data(argv, char2);
        label_in(environ, "environ");
        data(environ, char2);
        label_in(progname, "__progname");
        data(progname, char1);
      } catch (const IoError& e) {
        log(e.what());
        return;
      }
    }
  }

  /// processLazyPointerSection: where each lazy pointer refers to labeled with the pointer's
  /// name, in a namespace named for the block it's in (what fails is passed over quietly).
  void process_lazy_pointers(const BlockInfo& block) {
    for (std::uint64_t address = block.start.offset; address <= block.start.offset + block.length - 1;) {
      const auto unit = sink_.unit_containing({space_, address});
      const std::uint64_t next = address + (unit && unit->start.offset == address && unit->length > 0 ? unit->length : 1);
      for (const ProgramSink::ReferenceInfo& ref : sink_.references_from({space_, address})) {
        const auto from = sink_.primary_symbol({space_, address});
        if (!from || ref.to.space != space_) continue;
        const auto target = block_holding(ref.to.offset);
        if (!target) continue;
        (void)try_apply("create_namespace", {{"name", Value::text(target->name)}});  // createNamespace: made, or the one there
        (void)try_apply("create_label", {{"address", Value::text(at(ref.to.offset))}, {"name", Value::text(from->name)}, {"namespace", Value::text(target->name)}});
      }
      if (next <= address) break;
      address = next;
    }
  }

  /// markupBlock: Listing.createData end to end over the block, stopping at the first that fails.
  void markup_block(const BlockInfo& block, const std::string& type) {
    for (std::uint64_t address = block.start.offset; address <= block.start.offset + block.length - 1;) {
      if (auto made = try_apply("create_data", {{"address", Value::text(at(address))}, {"type", Value::text(type)}}); !made) {
        log(type == "TerminatedCString" ? "Skipping markup for large string at: " + at(address) : "Skipping markup at: " + at(address));
        return;
      }
      if (type == "pointer") fixup_thumb_pointer(address);
      const auto unit = sink_.unit_containing({space_, address});
      if (!unit || unit->length == 0) return;
      address += unit->length;
    }
  }

  /// LoadCommand.fileOffsetToAddress: through __LINKEDIT for a command's linker data, else the
  /// segment holding the offset.
  [[nodiscard]] std::optional<std::uint64_t> file_offset_address(const LoadCommand& lc, std::uint64_t offset, std::uint64_t size) const {
    if (offset == 0 || size == 0) return std::nullopt;
    const LoadCommand* segment = lc.linker_data_offset() != 0 ? h_.segment("__LINKEDIT") : nullptr;
    if (segment == nullptr) {
      for (const LoadCommand* s : h_.segments()) {
        if (offset >= s->fileoff && offset < s->fileoff + s->filesize) {
          segment = s;
          break;
        }
      }
    }
    if (segment == nullptr) return std::nullopt;
    return segment->vmaddr + (offset - segment->fileoff);
  }
  /// markupPlateComment: the command's name, what it is and where it's from.
  void plate(const LoadCommand& lc, std::optional<std::uint64_t> address, const std::string& what) {
    if (!address) return;
    std::string text = macho::load_command_name(lc.cmd);
    if (!what.empty()) text += " (" + what + ")";
    if (!source_.empty()) text += " - " + source_;
    comment(at(*address), "PLATE", text);
  }
  /// An IMPORTED DATA reference from the operand, made primary.
  void primary_reference(std::uint64_t from, std::uint64_t to) {
    apply("ref_memory", {{"from", Value::text(at(from))}, {"to", Value::text(at(to))}, {"op_index", Value::integer(0)}, {"type", Value::text("DATA")}});
    apply("ref_primary", {{"from", Value::text(at(from))}, {"to", Value::text(at(to))}, {"op_index", Value::integer(0)}, {"primary", Value::boolean(true)}});
  }

  /// markupLoadCommandData: each command's markup of its linker data.
  void markup_load_command_data() {
    for (const LoadCommand& lc : h_.commands()) {
      try {
        switch (lc.kind) {
          case Kind::Symtab: markup_symbol_table(lc); break;
          case Kind::Dysymtab: markup_indirect_symbols(lc); break;
          case Kind::LinkEditData: plate(lc, file_offset_address(lc, lc.dataoff, lc.datasize), ""); break;
          case Kind::FunctionStarts: markup_function_starts(lc); break;
          case Kind::DataInCode: markup_data_in_code(lc); break;
          case Kind::ExportsTrie: markup_exports_trie(lc); break;
          case Kind::ChainedFixups: markup_chained_fixups(lc); break;
          case Kind::CodeSignature: markup_code_signature(lc); break;
          case Kind::DyldInfo: markup_dyld_info(lc); break;
          default: break;
        }
      } catch (const IoError& e) {
        log("Failed to markup: " + macho::load_command_name(lc.cmd) + ": " + e.what());
      }
    }
  }

  /// A create_data that stops the command's markup where it fails (Java's catch around the loop).
  void markup_data(std::uint64_t address, const std::string& type) {
    if (auto made = try_apply("create_data", {{"address", Value::text(at(address))}, {"type", Value::text(type)}, {"clear", Value::text("space")}}); !made) {
      throw IoError(made.error().message);
    }
  }

  void markup_symbol_table(const LoadCommand& lc) {
    const auto symbols = file_offset_address(lc, lc.symoff, lc.nsyms);
    if (!symbols) return;
    const auto strings = file_offset_address(lc, lc.stroff, lc.strsize);
    plate(lc, symbols, "symbols");
    plate(lc, strings, "strings");
    StructType nlist("/MachO/nlist");
    nlist.add("dword", "n_strx").add("byte", "n_type").add("byte", "n_sect").add("word", "n_desc").add(h_.is32bit() ? "dword" : "qword", "n_value");
    const auto type = define(nlist.fields());
    if (!type) return;
    const int size = h_.is32bit() ? 12 : 16;
    for (std::uint32_t i = 0; i < lc.nsyms && i < lc.symbols.size(); ++i) {
      const std::uint64_t address = *symbols + static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(size);
      markup_data(address, *type);
      const macho::NList& n = lc.symbols[i];
      if (strings && n.strx != 0) {
        const std::uint64_t string = *strings + static_cast<std::uint32_t>(n.strx);
        markup_data(string, "string");
        primary_reference(address, string);
      }
    }
  }

  void markup_indirect_symbols(const LoadCommand& lc) {
    const auto table = file_offset_address(lc, lc.indirectsymoff, lc.nindirectsyms);
    if (!table) return;
    plate(lc, table, "indirect");
    const LoadCommand* symtab = h_.first(Kind::Symtab);
    std::optional<std::uint64_t> symbols, strings;
    if (symtab != nullptr) {
      // On this command, as Java calls it: its own linker data picks __LINKEDIT.
      symbols = file_offset_address(lc, symtab->symoff, symtab->nsyms);
      strings = file_offset_address(lc, symtab->stroff, symtab->strsize);
    }
    for (std::uint32_t i = 0; i < lc.nindirectsyms && i < lc.indirect_symbols.size(); ++i) {
      const std::int32_t index = lc.indirect_symbols[i];
      const std::uint64_t address = *table + 4 * static_cast<std::uint64_t>(i);
      markup_data(address, "dword");
      if (!symbols) continue;
      const macho::NList* n = symbol_at(symtab, index);
      if (n == nullptr) continue;
      primary_reference(address, *symbols + static_cast<std::uint64_t>(index) * static_cast<std::uint64_t>(n->size()));
      if (strings && n->strx != 0) {
        apply("ref_memory", {{"from", Value::text(at(address))}, {"to", Value::text(at(*strings + static_cast<std::uint32_t>(n->strx)))}, {"op_index", Value::integer(0)}, {"type", Value::text("DATA")}});
      }
    }
  }

  void markup_function_starts(const LoadCommand& lc) {
    auto address = file_offset_address(lc, lc.dataoff, lc.datasize);
    if (!address) return;
    plate(lc, address, "");
    const LoadCommand* text = h_.segment("__TEXT");
    if (text == nullptr) return;
    std::uint64_t function = 0;
    for (const macho::Leb128& leb : lc.function_starts) {
      const std::uint64_t data = *address;
      markup_data(data, "uleb128");
      *address += static_cast<std::uint64_t>(leb.length);
      function += leb.value;
      primary_reference(data, text->vmaddr + function);
    }
  }

  void markup_data_in_code(const LoadCommand& lc) {
    auto address = file_offset_address(lc, lc.dataoff, lc.datasize);
    if (!address) return;
    plate(lc, address, "");
    StructType entry("/MachO/data_in_code_entry");
    entry.add("dword", "offset", "from mach_header to start of data range").add("word", "length", "number of bytes in data range");
    entry.add("word", "kind", "DICE_KIND_DATA=1, DICE_KIND_JUMP_TABLE8=2, DICE_KIND_JUMP_TABLE16=3, DICE_KIND_JUMP_TABLE32=4, DICE_KIND_ABS_JUMP_TABLE32=5");
    const auto type = define(entry.fields());
    if (!type) return;
    for (std::int64_t i = 0; i < lc.data_in_code; ++i, *address += 8) markup_data(*address, *type);
  }

  /// DyldInfoCommand.markup: the rebase, bind, weak bind and lazy bind tables' opcodes, LEB128s and
  /// strings, then the exports trie's; each table's failure is its own.
  void markup_dyld_info(const LoadCommand& lc) {
    EnumType rebase("/MachO/rebase_opcode", 1);
    for (const auto& [name, value] : std::initializer_list<std::pair<const char*, int>>{
             {"REBASE_OPCODE_DONE", 0x00}, {"REBASE_OPCODE_SET_TYPE_IMM", 0x10}, {"REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB", 0x20},
             {"REBASE_OPCODE_ADD_ADDR_ULEB", 0x30}, {"REBASE_OPCODE_ADD_ADDR_IMM_SCALED", 0x40}, {"REBASE_OPCODE_DO_REBASE_IMM_TIMES", 0x50},
             {"REBASE_OPCODE_DO_REBASE_ULEB_TIMES", 0x60}, {"REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB", 0x70},
             {"REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB", 0x80}}) {
      rebase.add(name, value);
    }
    EnumType bind("/MachO/bind_opcode", 1);
    for (const auto& [name, value] : std::initializer_list<std::pair<const char*, int>>{
             {"BIND_OPCODE_DONE", 0x00}, {"BIND_OPCODE_SET_DYLIB_ORDINAL_IMM", 0x10}, {"BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB", 0x20},
             {"BIND_OPCODE_SET_DYLIB_SPECIAL_IMM", 0x30}, {"BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM", 0x40}, {"BIND_OPCODE_SET_TYPE_IMM", 0x50},
             {"BIND_OPCODE_SET_ADDEND_SLEB", 0x60}, {"BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB", 0x70}, {"BIND_OPCODE_ADD_ADDR_ULEB", 0x80},
             {"BIND_OPCODE_DO_BIND", 0x90}, {"BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB", 0xA0}, {"BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED", 0xB0},
             {"BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB", 0xC0}, {"BIND_OPCODE_THREADED", 0xD0}}) {
      bind.add(name, value);
    }
    markup_opcode_table(lc, lc.rebase_off, lc.rebase_size, lc.rebases, rebase, "rebase");
    markup_opcode_table(lc, lc.bind_off, lc.bind_size, lc.binds, bind, "bind");
    markup_opcode_table(lc, lc.weak_bind_off, lc.weak_bind_size, lc.weak_binds, bind, "weak bind");
    markup_opcode_table(lc, lc.lazy_bind_off, lc.lazy_bind_size, lc.lazy_binds, bind, "lazy bind");
    const auto exports = file_offset_address(lc, lc.export_off, lc.export_size);
    if (!exports) return;
    plate(lc, exports, "export");
    try {
      for (const std::int64_t offset : lc.trie.ulebs) markup_data(*exports + static_cast<std::uint64_t>(offset), "uleb128");
      for (const std::int64_t offset : lc.trie.strings) markup_data(*exports + static_cast<std::uint64_t>(offset), "string");
    } catch (const IoError&) {
      log("DyldInfoCommand> Failed to markup: " + contextual_name(lc, "export"));
    }
  }

  /// LoadCommand.getContextualName: the command's name, what part of it, and the source.
  [[nodiscard]] std::string contextual_name(const LoadCommand& lc, const std::string& what) const {
    std::string text = macho::load_command_name(lc.cmd);
    if (!what.empty()) text += " (" + what + ")";
    if (!source_.empty()) text += " - " + source_;
    return text;
  }

  /// DyldInfoCommand.markupOpcodeTable, with its plate comment: the opcodes as their enum (made
  /// when the first one is), then the ULEB128s, SLEB128s and strings.
  void markup_opcode_table(const LoadCommand& lc, std::uint32_t offset, std::uint32_t size, const macho::OpcodeTable& table, const EnumType& opcode,
                           const std::string& what) {
    const auto address = file_offset_address(lc, offset, size);
    plate(lc, address, what);
    if (!address) return;
    try {
      std::optional<std::string> type;
      for (const std::int64_t o : table.opcodes) {
        if (!type) type = define(opcode.fields());
        if (!type) throw IoError("opcode type");
        markup_data(*address + static_cast<std::uint64_t>(o), *type);
      }
      for (const std::int64_t o : table.ulebs) markup_data(*address + static_cast<std::uint64_t>(o), "uleb128");
      for (const std::int64_t o : table.slebs) markup_data(*address + static_cast<std::uint64_t>(o), "sleb128");
      for (const std::int64_t o : table.strings) markup_data(*address + static_cast<std::uint64_t>(o), "string");
    } catch (const IoError&) {
      log("DyldInfoCommand> Failed to markup: " + contextual_name(lc, what));
    }
  }

  void markup_exports_trie(const LoadCommand& lc) {
    const auto address = file_offset_address(lc, lc.dataoff, lc.datasize);
    if (!address) return;
    plate(lc, address, "");
    for (const std::int64_t offset : lc.trie.ulebs) markup_data(*address + static_cast<std::uint64_t>(offset), "uleb128");
    for (const std::int64_t offset : lc.trie.strings) markup_data(*address + static_cast<std::uint64_t>(offset), "string");
  }

  // --- the program tree -----------------------------------------------------------------------------

  /// The block holding an address, if any (Memory.getBlock).
  [[nodiscard]] std::optional<BlockInfo> block_holding(std::uint64_t address, const std::string& space = {}) const {
    const std::string& in = space.empty() ? space_ : space;
    for (const BlockInfo& b : sink_.blocks()) {
      if (b.start.space == in && b.contains({in, address})) return b;
    }
    return std::nullopt;
  }

  /// fixupProgramTree: each segment a module holding a fragment per section, and what of the
  /// segment no section covers as "<segment> <no section>" (gone once empty).
  void fixup_program_tree() {
    for (const LoadCommand* s : h_.segments()) {
      const auto overlay = overlay_spaces_.find(s->segname);
      const std::string space = overlay != overlay_spaces_.end() ? overlay->second : space_;
      if (!block_holding(s->vmaddr, space)) continue;
      const std::string name = s->segname, rest = name + " <no section>";
      if (!try_apply("group_rename", {{"name", Value::text(name)}, {"new_name", Value::text(rest)}})) {
        if (s->vmsize != 0 || s->filesize != 0) log("Could not find/fixup segment in Program Tree: " + name);
        continue;
      }
      if (auto made = try_apply("module_create", {{"name", Value::text(name)}}); !made) throw IoError(made.error().message);
      if (!try_apply("group_reparent", {{"name", Value::text(rest)}, {"to", Value::text(name)}})) continue;
      for (const Section& sec : s->sections) {
        if (sec.size == 0) continue;
        const std::uint64_t sec_start = sec.addr;
        std::uint64_t sec_end = sec_start + sec.size - 1;
        const auto holding = block_holding(sec_start, space);
        if (!holding) {
          log("Warning: Section " + sec.segname + "." + sec.sectname + " is not contained within its segment");
          continue;
        }
        if (!block_holding(sec_end, space)) sec_end = holding->start.offset + holding->length - 1;
        const std::string fragment = sec.segname + " " + sec.sectname;
        if (auto made = try_apply("fragment_create", {{"name", Value::text(fragment)}, {"module", Value::text(name)}}); !made) throw IoError(made.error().message);
        apply("fragment_move_into",
              {{"name", Value::text(fragment)}, {"address", Value::text(space + ":" + hex(sec_start))}, {"end", Value::text(space + ":" + hex(sec_end))}});
      }
      // isEmpty, then removeChild: a fragment that still holds addresses stays.
      (void)try_apply("group_remove", {{"name", Value::text(rest)}, {"parent", Value::text(name)}});
    }
  }

  // --- program information -------------------------------------------------------------------------

  void option(const std::string& name, const char* type, const std::string& value) {
    apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text(name)}, {"type", Value::text(type)}, {"value", Value::text(value)}});
  }
  void set_relocatable_property() { option("Relocatable", "boolean", h_.filetype == macho::MH_EXECUTE ? "false" : "true"); }
  void set_program_description() {
    option("Mach-O File Type", "string", file_type_name(h_.filetype));
    option("Mach-O File Type Description", "string", file_type_description(h_.filetype));
    const auto flags = header_flags(h_.flags);
    for (std::size_t i = 0; i < flags.size(); ++i) option("Mach-O Flag " + std::to_string(i), "string", flags[i]);
    int umbrella = 0, framework = 0;
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind == Kind::SubUmbrella) option("Mach-O Sub-umbrella " + std::to_string(umbrella++), "string", lc.name.string);
    }
    for (const LoadCommand& lc : h_.commands()) {
      if (lc.kind == Kind::SubFramework) option("Mach-O Sub-framework " + std::to_string(framework++), "string", lc.name.string);
    }
  }

  const MachHeader& h_;
  const ByteProvider& provider_;
  ProgramSink& sink_;
  const Language& language_;
  MessageLog& log_;
  std::string space_;
  std::string source_;
  std::string program_name_;
  std::vector<std::string> library_paths_;
  std::map<std::string, std::string> unknown_externals_;  ///< UNKNOWN library externals by name: EXTERNAL address
  std::map<std::string, std::string> overlay_spaces_;     ///< segmentOverlayMap: an overlay segment's name, the space it went to
};

class MachoLoader final : public Loader {
 public:
  std::string_view name() const override { return kMachoName; }
  Tier tier() const override { return Tier::GenericTarget; }
  int tier_priority() const override { return 50; }
  bool supports_libraries() const override { return true; }
  /// The whole names, a framework's "Versions/.+/" (greedy, to the last slash) taken out.
  int compare_library_names(std::string_view a, std::string_view b) const override {
    const auto unversioned = [](std::string_view s) {
      std::string out(s);
      const std::size_t at = out.find("Versions/");
      if (at == std::string::npos) return out;
      const std::size_t last = out.rfind('/');
      if (last != std::string::npos && last > at + 9) out.erase(at, last + 1 - at);  // ".+" needs a character before the slash
      return out;
    };
    return java_compare(unversioned(a), unversioned(b));
  }
  bool versioned_frameworks() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    if (provider.length() < 4) return {};
    // A universal binary's Mach-Os each give their preferred specs only, so the import dialog
    // makes the user pick a processor.
    const bool only_preferred = macho::is_universal(provider);
    return find_specs(only_preferred ? macho::universal_providers(provider) : std::vector{provider}, only_preferred, environment);
  }

  /// isValidSearchPath: a dyld shared cache only if it's for the program's processor and size.
  bool valid_search_path(const ByteProvider& file, const LoadSpec&, const Language& language) const override {
    if (!dyld::is_dyld_cache(file)) return true;
    try {
      const dyld::Header header(file);
      const dyld::Architecture* a = header.architecture;
      std::string processor = language.description().processor;
      std::ranges::transform(processor, processor.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      const bool is64 = language.default_space().pointer_size() == 8;
      if (processor == "x86") return a->is_x86() && is64 == a->is64;
      if (processor == "aarch64") return a->is_arm() && a->is64;
      if (processor == "arm") return a->is_arm() && !a->is64;
      if (processor == "powerpc") return a->is_powerpc();
      return false;
    } catch (const IoError&) {
      return true;  // a problem: assume it's valid
    }
  }

  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language, const ExistingProgram* into) const override {
    std::vector<Option> options = Loader::default_options(provider, spec, language, into);
    for (Option& o : library_options()) options.push_back(std::move(o));
    if (into == nullptr) options.push_back(Option::boolean(std::string(kReexportOption), true, "-loader-reexport"));
    return options;
  }

  bool performs_reexports(const std::vector<Option>& options) const override { return option_bool(options, kReexportOption, true); }
  /// shouldSearchAllPaths: with re-exports, when the program being imported re-exports something.
  bool search_all_paths(const std::vector<Option>& options, const ByteProvider& primary, const LoadSpec& spec, const Environment& environment) const override {
    return performs_reexports(options) && !reexported_libraries(primary, spec, environment).empty();
  }
  /// getReexportPaths, from the file's header (the slice the spec loads, of a universal binary).
  std::vector<std::string> reexported_libraries(const ByteProvider& provider, const LoadSpec& spec, const Environment& environment) const override {
    std::optional<ByteProvider> slice;
    if (macho::is_universal(provider)) {
      slice = match_universal(provider, spec, environment);
      if (!slice) return {};
    }
    std::vector<std::string> out;
    try {
      const MachHeader h(slice ? *slice : provider);
      for (const LoadCommand& lc : h.commands()) {
        if (lc.cmd == macho::LC_REEXPORT_DYLIB) out.push_back(lc.name.string);
      }
    } catch (const IoError&) {
    }
    return out;
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    std::optional<ByteProvider> slice;
    if (macho::is_universal(request.provider)) {
      slice = match_universal(request.provider, request.spec, request.environment);
      if (!slice) return fail(Errc::Unsupported, "Failed to match the load spec to a Universal Binary Mach-O");
    }
    const ByteProvider& provider = slice ? *slice : request.provider;
    const MachHeader h(provider, 0, [&](const std::string& m) { request.log.append(m); });
    // MachoPrelinkUtils: a __PRELINK segment or a file set entry takes MachoPrelinkProgramBuilder.
    const bool fileset = h.first(Kind::FileSetEntry) != nullptr;
    const bool prelink = std::ranges::any_of(h.segments(), [](const LoadCommand* s) { return s->segname.starts_with("__PRELINK"); });
    if (fileset || prelink) request.log.append("[Mach-O] the prelink and file set builder isn't ported yet; built as a plain Mach-O");
    ProgramIdentity identity;
    identity.name = request.program_name;
    identity.language = request.spec.language;
    identity.compiler_spec = request.spec.compiler_spec;
    identity.format = std::string(kMachoName);
    // setProgramImageBase: the lowest segment with file bytes.
    std::optional<std::uint64_t> lowest;
    for (const LoadCommand* s : h.segments()) {
      if (s->filesize > 0) lowest = std::min(lowest.value_or(s->vmaddr), s->vmaddr);
    }
    identity.image_base = lowest.value_or(0);
    auto sink = programs.create(identity);
    if (!sink) return std::unexpected(sink.error());
    Builder builder(h, provider, **sink, request.language, request.log, provider.name(), request.program_name);
    builder.load();
    if (auto r = (*sink)->apply(detail::item("language_blocks", {})); !r) return std::unexpected(r.error());
    return {};
  }

 private:
  /// findSupportedLoadSpecs over each provider: its opinions' specs (only the preferred ones, for
  /// a universal binary's), or one that needs a language when none fit a thin file.
  std::vector<LoadSpec> find_specs(const std::vector<ByteProvider>& providers, bool only_preferred, const Environment& environment) const {
    std::vector<LoadSpec> specs;
    for (const ByteProvider& p : providers) {
      if (!macho::is_magic(BinaryReader(p, true).u32(0))) continue;
      try {
        const MachHeader h(p);
        // detectCompilerName: Go's sections give "golang".
        std::optional<std::string> compiler;
        for (const Section* s : h.sections()) {
          if (s->sectname.find("gopclntab") != std::string::npos || s->sectname.find("__go_buildinfo") != std::string::npos ||
              s->sectname.find(".go.buildinfo") != std::string::npos) {
            compiler = "golang";
          }
        }
        for (const lang::OpinionResult& r : environment.opinions.query(name(), macho::magic_string(h.cputype, h.cpusubtype), compiler.value_or(""))) {
          if (environment.languages.find(r.language) == nullptr) continue;
          if (!only_preferred || r.preferred) specs.push_back(LoadSpec{std::string(name()), 0, r.language, r.compiler_spec, r.preferred, true});
        }
        if (specs.empty() && !only_preferred) specs.push_back(LoadSpec{std::string(name()), 0, "", "", true, true});
      } catch (const IoError&) {
        // not a Mach-O
      }
    }
    return specs;
  }

  /// matchUniversalBinaryProvider: the first Mach-O in the universal binary with a spec for the
  /// chosen language and compiler spec.
  std::optional<ByteProvider> match_universal(const ByteProvider& provider, const LoadSpec& spec, const Environment& environment) const {
    for (const ByteProvider& p : macho::universal_providers(provider)) {
      for (const LoadSpec& s : find_specs({p}, false, environment)) {
        if (s.language == spec.language && s.compiler_spec == spec.compiler_spec) return p;
      }
    }
    return std::nullopt;
  }
};

}  // namespace

const Loader& detail::macho_loader() {
  static const MachoLoader loader;
  return loader;
}

}  // namespace geryon::loaders
