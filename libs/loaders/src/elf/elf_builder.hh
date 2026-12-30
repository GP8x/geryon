// ElfProgramBuilder (and the MemorySectionResolver it extends): turns a parsed ELF into the
// program, through the sink's ChangeSet items.

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "../java_hash.hh"
#include "elf_extension.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::loaders::elf {

/// An address the builder works with: a space by name (an overlay the load made, or one of the
/// language's) and a byte offset, with the language's space it lies over.
struct Addr {
  std::string space;
  std::uint64_t offset = 0;
  const program::AddressSpace* base = nullptr;  ///< the physical space; OTHER for non-loaded overlays

  [[nodiscard]] bool valid() const { return base != nullptr; }
  [[nodiscard]] bool overlay() const { return base != nullptr && space != base->name; }
  [[nodiscard]] AddressValue value() const { return {space, offset}; }
  [[nodiscard]] Addr physical() const { return {base->name, offset, base}; }
  [[nodiscard]] std::string text() const;
  /// Address.add: IoError past the space's end.
  [[nodiscard]] Addr add(std::int64_t n) const;
  [[nodiscard]] std::optional<Addr> add_no_wrap(std::int64_t n) const;
  /// getAddressableWordOffset.
  [[nodiscard]] std::uint64_t word_offset() const { return offset / base->word_size; }
  /// Address.toString(): Ghidra's own form.
  [[nodiscard]] std::string shown(bool show_space = false) const;
  friend bool operator==(const Addr& a, const Addr& b) { return a.space == b.space && a.offset == b.offset; }
  friend bool operator<(const Addr& a, const Addr& b);
};

/// What a segment or section resolved to (MemorySectionResolver's sectionMemoryMap).
struct LoadRange {
  Addr first, last;
};

class RelocationContext;

/// SymbolUtilities.replaceInvalidChars with ElfSymbolNameUtils' replacements.
[[nodiscard]] std::string replace_invalid_chars(const compat::Profile& profile, const std::string& s);

class Builder {
 public:
  Builder(Header& elf, ProgramSink& sink, const Language& language, const std::vector<Option>& options, MessageLog& log);

  void load(const LoadRequest& request);

  // ElfLoadHelper.
  [[nodiscard]] Header& elf() { return elf_; }
  /// The header's ElfLoadAdapter, which the loader always parses with one of its own.
  [[nodiscard]] const Extension& extension() const { return static_cast<const Extension&>(elf_.extension()); }
  [[nodiscard]] ProgramSink& sink() { return sink_; }
  [[nodiscard]] const Language& language() const { return language_; }
  [[nodiscard]] const std::vector<Option>& options() const { return options_; }
  void log(const std::string& message) { log_.append(message); }
  [[nodiscard]] const program::AddressSpace& default_space() const { return language_.default_space(); }
  [[nodiscard]] const program::AddressSpace& default_data_space() const;
  [[nodiscard]] const program::AddressSpace& other_space() const;
  /// Program.getDefaultPointerSize: the data organization's, else the default space's (two bytes
  /// on AVR8 and MSP430, whatever the ELF class).
  [[nodiscard]] int pointer_size() const;
  /// The address of a space's word offset, cut to the space (AddressSpace.getTruncatedAddress(o, true)).
  [[nodiscard]] Addr truncated(const program::AddressSpace& space, std::uint64_t word_offset) const;
  [[nodiscard]] Addr default_address(std::int64_t word_offset) const;
  [[nodiscard]] std::int64_t image_base_adjustment() const;
  [[nodiscard]] std::optional<std::int64_t> got_value();
  [[nodiscard]] std::optional<Addr> find_load_address(const ProgramHeader* segment, std::int64_t offset);
  [[nodiscard]] std::optional<Addr> find_load_address(const SectionHeader* section, std::int64_t offset);
  [[nodiscard]] std::optional<Addr> find_load_address(std::int64_t file_offset, std::int64_t length);
  void set_symbol_address(const Symbol& s, const Addr& a) { symbol_map_[&s] = a; }
  [[nodiscard]] std::optional<Addr> symbol_address(const Symbol& s) const;
  /// createSymbol, with checkPrimary: the label's id.
  std::optional<std::int64_t> create_symbol(const Addr& at, const std::string& name, bool primary, bool pin);
  /// createOneByteFunction: whether there's a function there afterwards.
  bool create_one_byte_function(const std::optional<std::string>& name, const Addr& at, bool entry);
  /// createData: DataUtilities.createData clearing undefined data; false, logged, if it failed.
  bool create_data(const Addr& at, const std::string& type);
  /// listing.createData, which nothing may be in the way of.
  Result<void> listing_create_data(const Addr& at, const std::string& type, std::optional<int> length = std::nullopt);
  /// Memory.contains: `length` bytes from `at` all in memory.
  [[nodiscard]] bool in_memory(const Addr& at, std::int64_t length) const;
  /// The unsigned value of `size` bytes there, in the file's byte order.
  [[nodiscard]] std::optional<std::uint64_t> read_unsigned(const Addr& at, int size) const;
  [[nodiscard]] std::optional<std::uint64_t> read_unsigned(const Addr& at, int size, bool big) const;
  /// markAsCode: the address in the CodeMap address set.
  void mark_as_code(const Addr& at);
  /// Resolves a type_define item's type: the path it has in the program.
  std::optional<std::string> define(const changeset::Value::Object& fields);
  void create_undefined_data(const Addr& at, int length);
  void set_comment(const Addr& at, const std::string& kind, const std::string& text);
  /// GnuBuildAttribute.appendComment: the text on a line of its own after what the code unit
  /// holding the address has, unless that has it already; nothing outside memory.
  void append_comment(const Addr& at, const std::string& kind, const std::string& text);
  void add_reference(const Addr& from, const Addr& to, int op, const std::string& type, changeset::Source source);
  [[nodiscard]] std::optional<BlockInfo> block_at(const Addr& a) const;
  [[nodiscard]] std::optional<BlockInfo> block_named(const std::string& name) const;
  /// Applies an item; nothing if it failed, which is logged as Ghidra would have caught it.
  std::optional<changeset::Value> apply(std::string op, changeset::Value::Object fields, changeset::Source source = changeset::Source::Imported);
  Result<changeset::Value> try_apply(std::string op, changeset::Value::Object fields, changeset::Source source = changeset::Source::Imported);
  [[nodiscard]] std::optional<Addr> parse(const std::string& text) const;

 private:
  // MemorySectionResolver.
  struct Section {
    const ProgramHeader* segment = nullptr;
    const SectionHeader* section = nullptr;
    bool initialized = false;
    std::int64_t file_offset = 0, length = 0;
    Addr first, last;
    std::string name;
    bool read = false, write = false, execute = false;
    std::optional<std::string> comment;  ///< Java's null where none
    bool fragmentation_ok = false;
    [[nodiscard]] bool loaded() const { return first.base->name != "OTHER"; }
  };
  void add_initialized(const ProgramHeader* segment, const SectionHeader* section, std::int64_t file_offset, std::int64_t length, Addr start,
                       std::string name, bool r, bool w, bool x, std::optional<std::string> comment, bool fragmentation_ok, bool loaded);
  void add_uninitialized(const ProgramHeader* segment, const SectionHeader* section, std::int64_t length, Addr start, std::string name, bool r,
                         bool w, bool x, std::optional<std::string> comment, bool fragmentation_ok);
  [[nodiscard]] std::string unique_section_name(std::string base) const;
  [[nodiscard]] std::string unique_chunk_name(const Section& s, int index) const;
  void resolve();
  struct Range {
    Addr first, last;
    enum class Kind { Plain, Proxy, Overlay } kind = Kind::Plain;
  };
  void resolve_section(const Section& s);
  [[nodiscard]] std::vector<Range> allocate(const Section& s);
  std::int64_t reconcile_overlap(const Section& s, Addr first, Addr last, std::int64_t file_offset, std::vector<Range>& out);
  [[nodiscard]] std::vector<std::pair<Addr, Addr>> conflicts(const Addr& first, const Addr& last) const;
  std::optional<Addr> create_initialized_block(const ProgramHeader* segment, const SectionHeader* section, bool overlay, const std::string& name,
                                               Addr start, std::int64_t file_offset, std::int64_t length, std::optional<std::string> comment,
                                               bool r, bool w, bool x);
  std::optional<Addr> create_uninitialized_block(bool overlay, const std::string& name, Addr start, std::int64_t length,
                                                 std::optional<std::string> comment, bool r, bool w, bool x);
  [[nodiscard]] const std::vector<LoadRange>* resolved(const void* key) const;

  // ElfProgramBuilder.
  void add_program_properties();
  void set_image_base(const LoadRequest& request);
  void adjust_file_allocations();
  void process_program_headers();
  void process_program_header(const ProgramHeader& p, int index);
  void process_section_headers();
  void process_section_header(SectionHeader& s);
  void expand_program_header_blocks();
  void process_string_tables();
  void process_symbol_tables();
  /// getGnuDebugDataSymbolTables: the xz-compressed minimal ELF's, kept for the load.
  std::vector<const SymbolTable*> gnu_debugdata_symbol_tables();
  void process_symbols(const SymbolTable& table, detail::JavaHashMap<Addr, int>& data_allocation);
  [[nodiscard]] std::optional<Addr> calculate_symbol_address(const Symbol& s, bool& no_address);
  [[nodiscard]] std::optional<Addr> memory_register(const Symbol& s) const;
  void evaluate_symbol(const Symbol& s, Addr address, bool fake_external);
  bool process_versioned_external(const Symbol& s);
  bool process_duplicate_external(const Symbol& s);
  [[nodiscard]] std::optional<Addr> external_block_symbol(const std::string& name) const;
  std::optional<Addr> allocate_external_symbol(const Symbol& s);
  void create_external_block();
  void allocate_undefined_symbol_data(const detail::JavaHashMap<Addr, int>& data_allocation);
  /// Address.hashCode.
  [[nodiscard]] std::int32_t java_hash(const Addr& a) const;
  void process_entry_points();
  void create_dynamic_entry_points(int tag, std::optional<int> size_tag, const std::string& base_name);
  std::optional<Addr> create_entry_function(const std::string& name, std::int64_t word_offset);
  void create_entry_function(const std::string& name, Addr at);
  void process_imports();
  void process_gnu();
  void adjust_read_only_regions();
  void markup_interpreter();
  // Markup (elf_markup.cc).
  [[nodiscard]] std::optional<std::string> header_type();
  [[nodiscard]] int header_length() const;
  [[nodiscard]] std::optional<std::string> type_enum(std::string base, std::span<const compat::ElfType> types, int size);
  [[nodiscard]] std::optional<std::string> program_header_type();
  [[nodiscard]] std::optional<std::string> section_header_type();
  [[nodiscard]] std::optional<Addr> header_address();
  void add_header_reference(int ordinal, const Addr& to);
  void markup_elf_header();
  void markup_program_headers();
  void markup_section_headers();
  void markup_dynamic_table();
  std::optional<Addr> add_dynamic_reference(const Addr& value_at, bool defined_memory_only, const std::string& label);
  void markup_symbol_table(const Addr& at, const SymbolTable& table);
  void markup_relocation_table(const Addr& at, const RelocationTable& table);
  void markup_relr_table(const Addr& at, const RelocationTable& table);
  void process_relocations();
  void process_relocation_entries(const RelocationTable& table, RelocationContext& context, const std::string& space_name,
                                  const program::AddressSpace* space, std::int64_t base_word_offset, bool perform);
  void markup_hash_table();
  void markup_gnu_hash_table();
  void markup_gnu_xhash_table();
  // ElfInfoProducers (elf_info.cc).
  void markup_elf_info_producers();
  std::unique_ptr<ByteProvider> block_bytes(const std::string& name, Addr& start);
  void set_program_info(const std::string& name, const std::string& value);
  void markup_note_section(const std::string& section);
  void apply_note_data(const Addr& at, const std::string& type, const std::string& what);
  void markup_debug_link();
  void markup_debug_alt_link();
  void markup_elf_comment();
  void markup_pt_notes();
  void markup_go_info();
  void markup_go_build_info();
  void markup_go_build_id();
  void markup_build_attributes();
  [[nodiscard]] Addr segment_load_address(const ProgramHeader& p);
  [[nodiscard]] const program::AddressSpace& segment_space(const ProgramHeader& p);
  [[nodiscard]] Addr section_load_address(const SectionHeader& s);
  [[nodiscard]] const program::AddressSpace* section_space(const SectionHeader& s);
  [[nodiscard]] std::int64_t data_image_base() const;
  /// What an extension's filter loads for a block of `length` there.
  [[nodiscard]] std::vector<std::byte> filtered_bytes(const ProgramHeader* segment, const SectionHeader* section, const Addr& start, std::int64_t length);
  [[nodiscard]] bool discardable_filler(const ProgramHeader* segment, const SectionHeader* section, const std::string& name, const Addr& start,
                                        std::int64_t file_offset, std::int64_t length);

 public:
  /// allocateLinkageBlock: a free range for what the load makes up (the EXTERNAL block, GOT).
  std::optional<LoadRange> allocate_linkage_block(int alignment, int size, const std::string& purpose);

  // What relocation handlers ask of the load (ElfLoadHelper).
  /// RelocationTable.add.
  void record_relocation(const Addr& at, std::string_view status, int type, const std::optional<std::vector<std::int64_t>>& values, int length,
                         const std::optional<std::string>& symbol);
  [[nodiscard]] bool has_relocation(const Addr& at) const { return relocation_records_.contains(at.text()); }
  /// The type of the first relocation recorded there, if any.
  [[nodiscard]] std::optional<int> relocation_type(const Addr& at) const {
    const auto it = relocation_records_.find(at.text());
    if (it == relocation_records_.end() || it->second.empty()) return std::nullopt;
    return it->second.front().type;
  }
  /// EquateTable.createEquate, remembered for getEquate.
  void define_equate(const std::string& name, std::int64_t value);
  [[nodiscard]] std::optional<std::int64_t> equate(const std::string& name) const {
    const auto it = equates_.find(name);
    return it == equates_.end() ? std::nullopt : std::optional(it->second);
  }
  /// addArtificialRelocTableEntry.
  bool add_artificial_relocation(const Addr& at, int length);
  /// getOriginalValue: the bytes a relocation there replaced, or else memory's; IoError if they
  /// can't be read.
  [[nodiscard]] std::int64_t original_value(const Addr& at, bool sign_extend);
  /// Program.getImageBase().getOffset().
  [[nodiscard]] std::uint64_t image_base_offset() const { return static_cast<std::uint64_t>(image_base_word_) * default_space().word_size; }
  /// Memory.isExternalBlockAddress.
  [[nodiscard]] bool is_external_block_address(const Addr& a) const;
  /// MemoryBlockUtils.createInitializedBlock of these bytes, set artificial.
  std::optional<Addr> create_artificial_block(const std::string& name, const Addr& at, std::vector<std::byte> bytes, const std::string& comment, bool r,
                                              bool w, bool x);
  /// MemoryBlockUtils.createInitializedBlock of these bytes, with the block flags and source given.
  std::optional<Addr> create_block_of(const std::string& name, const Addr& at, std::vector<std::byte> bytes, const std::string& comment,
                                      const std::string& source, int flags);
  /// applyComponentOffsetPointer's PointerTypedef, applied at `at`.
  void create_offset_pointer(const Addr& at, std::int64_t offset);
  /// createExternalFunctionLinkage: the function at `at` a thunk of the UNKNOWN library's `name`,
  /// through a pointer at `indirect` if given.
  bool create_external_function_linkage(const std::string& name, const Addr& at, const std::optional<Addr>& indirect);
  /// ElfDefaultGotPltMarkup.process, and its processLinkageTable for extensions.
  void process_default_got_plt();
  void process_linkage_table(const std::string& name, const Addr& first, const Addr& last);

 private:
  Header& elf_;
  ProgramSink& sink_;
  const Language& language_;
  const std::vector<Option>& options_;
  MessageLog& log_;
  std::int64_t file_size_ = 0;
  std::int64_t image_base_word_ = 0;  ///< the program's image base, as a word offset
  std::vector<Section> sections_;
  std::size_t next_non_loaded_ = 0;
  std::set<std::string> used_names_;
  std::map<std::string, int> section_index_;
  std::map<const void*, std::vector<LoadRange>> section_memory_;
  bool resolved_ = false;
  // fileLoadMaps: per space, file offset ranges and where they were put.
  struct FileRange {
    std::int64_t first = 0, last = 0;
    std::int64_t section_file_offset = 0;
    Addr start;
  };
  std::map<std::string, std::vector<FileRange>> file_loads_;
  std::vector<std::pair<Addr, Addr>> physical_overlays_;
  std::map<const Symbol*, Addr> symbol_map_;
  std::unique_ptr<ByteProvider> minidebug_bytes_;
  std::unique_ptr<Header> minidebug_;  ///< .gnu_debugdata's ELF, whose symbols the load uses
  std::vector<std::pair<Addr, Addr>> allocated_regions_;
  std::optional<LoadRange> external_limits_;
  std::optional<Addr> last_external_, next_external_;
  bool next_external_none_ = false;
  std::map<std::string, std::vector<Addr>> external_names_;  ///< labels made in the EXTERNAL block, by name
  std::map<Addr, std::string> versioned_comments_;  ///< the PRE comments versioned externals pile up
  struct RecordedRelocation {
    std::string status;
    int length = 0;
    int type = 0;
  };
  std::map<std::string, std::int64_t> equates_;  ///< the equates the load made
  std::map<std::string, std::vector<RecordedRelocation>> relocation_records_;  ///< by address, as recorded
  mutable std::optional<std::int64_t> data_image_base_;
  std::map<std::string, const program::AddressSpace*> overlay_bases_;  ///< the overlays the load made, over their spaces
};

}  // namespace geryon::loaders::elf
