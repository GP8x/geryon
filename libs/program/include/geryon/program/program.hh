#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/db/layout.hh"
#include "geryon/lang/language.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/registers.hh"

namespace geryon::lang {
struct XmlNode;
}

namespace geryon::program {

/// One stored option ("Property Table"): the list ("Program Information", "Analyzers" …),
/// the name within it, Ghidra's OptionType ordinal and the value as stored text.
struct StoredOption {
  std::string list;
  std::string name;
  int type = -1;
  std::string value;
};

/// A sub-block of a memory block (SubMemoryBlock): where a part of the block's bytes come from.
struct SubBlock {
  enum Type : int { BitMapped = 0, ByteMapped = 1, Buffer = 2, Uninitialized = 3, FileBytes = 4 };
  std::int64_t id = 0;
  int type = Uninitialized;
  std::uint64_t offset = 0;  ///< within the block
  std::uint64_t length = 0;
  std::int32_t int_data = 0;   ///< buffer id, file-bytes id, or byte-mapping scheme
  std::int64_t long_data = 0;  ///< file-bytes offset, or the mapped address key
};

struct MemoryBlock {
  enum Flags : std::uint8_t { Execute = 0x1, Write = 0x2, Read = 0x4, Volatile = 0x8, Artificial = 0x10 };
  std::int64_t id = 0;
  std::string name;
  std::optional<std::string> comment;
  std::optional<std::string> source;
  std::uint8_t flags = 0;
  Address start;
  std::uint64_t length = 0;
  std::uint32_t segment = 0;   ///< segmented (x86 real mode) spaces: the block's segment
  std::vector<SubBlock> subs;  ///< by offset

  [[nodiscard]] Address end() const { return {start.space, start.offset + length - 1}; }
  [[nodiscard]] bool initialized() const;
  [[nodiscard]] bool mapped() const;
  /// MemoryBlockType: "DEFAULT", "BIT_MAPPED" or "BYTE_MAPPED".
  [[nodiscard]] std::string_view type_name() const;
};

/// Bytes imported from a file ("File Bytes"): the original content and the layered,
/// modified one (relocations and patches), each in up to 1 GB chained buffers.
struct FileBytes {
  std::int64_t id = 0;
  std::string name;
  std::int64_t file_offset = 0;
  std::int64_t size = 0;
  std::vector<db::ChainedBuffer> original;
  std::vector<db::ChainedBuffer> modified;
  std::vector<int> original_ids, modified_ids;  ///< their buffers' ids, for writing
};

/// A relocation (RelocationManager): `bytes` are the stored original bytes or, for statuses
/// that carry bytes, the original file bytes at the address, as Ghidra fills them in.
struct Relocation {
  std::int64_t key = 0;
  Address address;
  int status = 0;  ///< Relocation.Status: UNKNOWN, SKIPPED, UNSUPPORTED, FAILURE, PARTIAL, APPLIED, APPLIED_OTHER
  int type = 0;
  std::optional<std::vector<std::int64_t>> values;
  std::optional<std::vector<std::byte>> bytes;
  std::optional<std::string> symbol;
};
[[nodiscard]] std::string_view relocation_status_name(int status);
class Program;
/// A relocation's type as its format names it for the program's processor ("R_X86_64_RELATIVE",
/// "IMAGE_REL_BASED_DIR64"); empty where there's no name for it.
[[nodiscard]] std::string_view relocation_type_name(const Program& program, int type);

struct SourceFile {
  std::int64_t id = 0;
  std::string path;
  int id_type = 0;  ///< SourceFileIdType: NONE, UNKNOWN, TIMESTAMP_64, MD5, SHA1, SHA256, SHA512
  std::string identifier;
  /// SourceFile.getIdAsString: empty, an ISO-8601 instant for TIMESTAMP_64, else hex.
  [[nodiscard]] std::string id_string() const;
  /// new SourceFile(path, type, identifier): the path as a file URI normalizes it (java_uri), the
  /// identifier dropped for NONE. Refused, in SourceFile's words, where SourceFile refuses it.
  [[nodiscard]] static Result<SourceFile> make(std::string_view path, int id_type, std::string identifier);
  /// SourceFile.equals: the same path, type and identifier, whatever its record.
  [[nodiscard]] bool same(const SourceFile& other) const { return path == other.path && id_type == other.id_type && identifier == other.identifier; }
  /// SourceFile.toString: the path, then " [TYPE=id]" unless the type is NONE.
  [[nodiscard]] std::string str() const;
  /// getFilename: what follows the path's last '/'.
  [[nodiscard]] std::string_view filename() const;
};
[[nodiscard]] std::string_view source_id_type_name(int type);
/// Instant.ofEpochMilli(ms).toString(): ISO-8601 in UTC, a fraction only where there is one.
[[nodiscard]] std::string iso_instant(std::int64_t ms);
/// SourceFileIdType.getByteLength: what its identifier must be, 0 for any length.
[[nodiscard]] int source_id_length(int type);

struct SourceMapEntry {
  std::int64_t key = 0;
  std::int64_t file_id = 0;
  int line = 0;
  Address base;
  std::uint64_t length = 0;
  friend bool operator==(const SourceMapEntry&, const SourceMapEntry&) = default;
};

struct Comment {
  Address address;
  int kind = 0;  ///< CommentType: EOL, PRE, POST, PLATE, REPEATABLE
  std::string text;
};
[[nodiscard]] std::string_view comment_kind_name(int kind);

/// One version of a comment (Listing.getCommentHistory): who set it, when, and its text then.
struct CommentHistoryEntry {
  Address address;
  int kind = 0;   ///< CommentType ordinal
  int index = 0;  ///< newest first
  std::string user;
  std::int64_t date = 0;  ///< milliseconds since the epoch
  std::string text;
  bool absent = false;  ///< the newest, where the address has a comments row without this kind: CommentHistory's null
};

/// One entry of the label history (SymbolTable.getLabelHistory).
struct LabelHistoryEntry {
  Address address;
  int action = 0;  ///< LabelHistory's ADD, REMOVE, RENAME
  std::string label;
  std::string user;
  std::int64_t date = 0;  ///< milliseconds since the epoch
};

struct Bookmark {
  Address address;
  std::string type;
  std::string category;
  std::string comment;
};

/// Where an equate is used: an operand, or a varnode the decompiler picked out.
struct EquateRef {
  std::int64_t key = 0;
  Address address;
  int operand = 0;
  std::uint64_t hash = 0;  ///< DynamicHash; 0: every copy of the constant
};

struct Equate {
  std::int64_t id = 0;
  std::string name;
  std::int64_t value = 0;
  std::vector<EquateRef> refs;
};

struct FunctionTag {
  std::int64_t id = 0;
  std::string name;
  std::string comment;
};

/// One address of a user property map (PropertyMapManager): CallFixup and the like.
struct PropertyValue {
  enum Kind : int { Int = 0, Long = 1, String = 2, Void = 3, Object = 4 };
  std::string map;
  Kind kind = Void;
  Address address;
  std::int64_t number = 0;  ///< Int and Long maps
  std::string text;         ///< String maps
  /// Object maps: the Saveable's class name (ObjectPropertyMapDB); empty for a map of a type
  /// Ghidra doesn't know, which it keeps as an UnsupportedMapDB. Their values aren't read.
  std::string class_name;
};
[[nodiscard]] std::string_view property_kind_name(PropertyValue::Kind kind);
/// A registered property map (the Properties table), with or without values.
struct PropertyMapInfo {
  std::string name;
  PropertyValue::Kind kind = PropertyValue::Void;
  std::string class_name;  ///< an object map's Saveable
  std::size_t count = 0;   ///< values stored
};

/// Part of the listing given a background color (ColorizingService), in Java's Color.getRGB.
struct ColorRange {
  Address first, last;
  std::int32_t rgba = 0;
};

/// A register's stored context values (ProgramContext.getRegisterValueAddressRanges), each
/// merged with the language's and compiler's defaults where the stored bits don't cover it.
struct RegisterContext {
  struct Range {
    Address first, last;
    std::string value;  ///< unsigned hex
  };
  std::string name;
  std::vector<Range> ranges;
};

/// A program tree (TreeManager's ModuleManager) as stored: its modules and fragments by id, each
/// module's children in their order (a fragment as its id negated; 0 is the root module), each
/// fragment's address ranges, merged.
struct ProgramTree {
  std::int64_t id = 0;
  std::string name;
  std::int64_t modification = 0;  ///< the Trees row's Modification Number
  std::map<std::int64_t, std::string> modules, fragments;
  std::map<std::int64_t, std::string> comments;  ///< a module's by its id, a fragment's by its id negated; none where it's null
  std::map<std::int64_t, int> child_counts;      ///< each module's stored ChildCount
  std::map<std::int64_t, std::vector<std::int64_t>> children;
  std::map<std::int64_t, std::vector<std::pair<Address, Address>>> ranges;
};

/// A fragment of a program tree ("/module/…/fragment") and the address ranges it holds.
struct TreeFragment {
  std::string tree;
  std::string path;
  std::vector<std::pair<Address, Address>> ranges;  ///< merged like an AddressSet
};

/// A Ghidra program database, read-only (ProgramDB). Opening reads the program's identity,
/// address spaces, address map, options and memory map; the rest is read on demand.
class Program {
 public:
  ~Program();
  /// `name` is the program's project file name (the DomainFile name), its name unless the DB
  /// holds one: ProgramDB takes the "Program Name" stored with it, which can differ (a library
  /// named for its file, saved under the name it was asked for). `languages` finds the program's
  /// language in the Ghidra install.
  [[nodiscard]] static Result<std::unique_ptr<Program>> open(std::unique_ptr<db::Database> db, std::string name,
                                                             const lang::LanguageRegistry& languages,
                                                             const compat::Profile& profile);
  /// The Ghidra release's IDs (source types, symbol types, reference types …).
  [[nodiscard]] const compat::Profile& profile() const { return *profile_; }

  [[nodiscard]] const db::Database& db() const { return *db_; }
  /// The commit it reads from, for another view of the program to start at.
  [[nodiscard]] std::shared_ptr<const db::Database> database() const { return db_; }
  /// Reads from now on come from `database`, a later commit of the same database. Memory stays
  /// as it was read at open. Whoever calls this keeps other threads out meanwhile.
  void adopt(std::shared_ptr<const db::Database> database);
  /// Reads the memory map and what's behind it again, from the database adopted.
  [[nodiscard]] Result<void> reload_memory();
  /// After a commit that only wrote bytes: the chained buffers opened again on the adopted
  /// database, the blocks as they are.
  [[nodiscard]] Result<void> reopen_bytes();
  [[nodiscard]] const std::string& name() const { return name_; }
  [[nodiscard]] const std::string& language_id() const { return language_id_; }
  [[nodiscard]] const std::string& language_version() const { return language_version_; }
  [[nodiscard]] const std::string& compiler_spec_id() const { return compiler_spec_id_; }
  [[nodiscard]] const lang::LanguageDescription& language() const { return *language_; }
  [[nodiscard]] int db_version() const { return db_version_; }
  [[nodiscard]] Address image_base() const { return image_base_; }
  [[nodiscard]] bool big_endian() const { return language_->endian == "big"; }
  /// The data organization's pointer size ("DataTypeManager" table), else the default space's.
  [[nodiscard]] int pointer_size() const { return pointer_size_; }
  /// How far stored pointers are shifted, in bits (DataOrganization.getPointerShift).
  [[nodiscard]] int pointer_shift() const { return pointer_shift_; }
  /// The compiler spec's stack: CompilerSpec.stackGrowsNegative.
  /// CompilerSpec.isStackRightJustified.
  [[nodiscard]] bool stack_right_justified() const { return big_endian() != stack_reverse_justify_; }
  [[nodiscard]] bool stack_grows_negative() const { return stack_grows_negative_; }
  /// The program's compiler spec, as read (its calling conventions among the rest).
  [[nodiscard]] const lang::CompilerSpecInfo& compiler_spec() const { return compiler_spec_; }

  [[nodiscard]] const AddressFactory& addresses() const { return *factory_; }
  /// For what makes an overlay.
  [[nodiscard]] AddressFactory& addresses() { return *factory_; }
  /// Program.setImageBase, as far as decoding addresses goes.
  void set_image_base(Address base);
  /// For an editor: the compiler spec ProgramDB.setLanguage switches to within the language, and
  /// what comes of it (its stack, pointer size, context defaults, calling conventions).
  [[nodiscard]] Result<void> set_compiler_spec(std::string id);
  /// For an editor: the name ProgramDB.setName stores (Program Name).
  void set_name(std::string name) { name_ = std::move(name); }
  [[nodiscard]] const AddressMap& address_map() const { return address_map_; }
  /// For an editor, which adds bases as new addresses need them (AddressMapDB.getKey).
  [[nodiscard]] AddressMap& address_map() { return address_map_; }
  [[nodiscard]] Address decode(std::int64_t key) const { return address_map_.decode(key); }

  [[nodiscard]] const std::vector<StoredOption>& options() const { return options_; }
  /// Reads the options again, from the snapshot it's on.
  [[nodiscard]] Result<void> reload_options();
  [[nodiscard]] std::optional<std::string> option(std::string_view list, std::string_view name) const;
  /// SpecExtension.getCompilerSpecExtensions, parsed: what the user added to the compiler spec,
  /// by option name. One that doesn't parse is left out, as Ghidra leaves it.
  [[nodiscard]] std::vector<lang::XmlNode> compiler_spec_extensions() const;
  /// "DataTypeManager" table entries (dataOrg.*, DB Version …).
  [[nodiscard]] const std::map<std::string, std::string>& data_type_manager() const { return dtm_; }

  /// Memory blocks in address order, and the imported file bytes.
  [[nodiscard]] const std::vector<MemoryBlock>& blocks() const { return blocks_; }
  [[nodiscard]] const std::vector<FileBytes>& file_bytes() const { return file_bytes_; }
  /// Reads `out.size()` bytes of an initialized block from `offset` (MemoryBlock.getBytes).
  [[nodiscard]] Result<void> read_block(const MemoryBlock& block, std::uint64_t offset, std::span<std::byte> out) const;
  /// Memory.getBytes, all of them: `out.size()` bytes from `at` on, across blocks, refused where
  /// any isn't in initialized (or mapped) memory.
  [[nodiscard]] Result<void> read(Address at, std::span<std::byte> out) const;
  /// MemoryMapDB.getBytes(at, buffer of `size`): how many bytes it reads, block after block until
  /// one is missing or uninitialized; none where it throws, which a mapped block does when what
  /// it maps can't be read (MemoryBufferImpl's reads of 1024 bytes fail near its end).
  [[nodiscard]] std::optional<std::uint64_t> readable_count(Address at, std::uint64_t size) const;
  /// The same as the imported file had them: each byte a block shows from file bytes read from
  /// their original layer, the rest as they are now.
  [[nodiscard]] Result<void> read_original(Address at, std::span<std::byte> out) const;
  /// Memory.getLoadedAndInitializedAddressSet (MemoryMapDB's initializedAndLoaded view): the
  /// initialized blocks of loaded spaces, then, block by block, what each mapped block shows of
  /// what's in the set so far.
  [[nodiscard]] AddressSet loaded_and_initialized() const;
  /// Memory.getAllInitializedAddressSet: the same over every space, loaded or not (OTHER's
  /// blocks: file headers, debug sections, comments).
  [[nodiscard]] AddressSet all_initialized() const;
  /// The block containing an address, or null.
  [[nodiscard]] const MemoryBlock* block_at(Address a) const;
  /// AddressSourceInfo.getOriginalValue: the original file byte behind an address, else 0.
  [[nodiscard]] std::uint8_t original_byte(Address a) const;
  /// AddressSourceInfo's file and file offset of the byte at an address (getFileName,
  /// getFileOffset): through a byte- or bit-mapped block to what it maps; none where no imported
  /// file's byte is behind it.
  struct ByteSource {
    std::string file;
    std::uint64_t offset = 0;
    std::int64_t file_bytes = 0;  ///< the FileBytes' id
  };
  [[nodiscard]] std::optional<ByteSource> byte_source(Address a) const;
  /// Memory.locateAddressesForFileOffset: the addresses showing a file's byte at `offset`, of the
  /// file named (or every imported file), in address order.
  [[nodiscard]] std::vector<Address> addresses_at_file_offset(std::uint64_t offset, const std::optional<std::string>& file = std::nullopt) const;

  /// Relocations in address order; source files by id; source-map entries in address order;
  /// comments inside memory in address order (each address's kinds in CommentType order).
  [[nodiscard]] Result<std::vector<Relocation>> relocations() const;
  [[nodiscard]] Result<std::vector<SourceFile>> source_files() const;
  [[nodiscard]] Result<std::vector<SourceMapEntry>> source_map() const;
  /// One record of the SourceMap table as source_map() reads it.
  [[nodiscard]] SourceMapEntry source_map_entry(const db::Record& record) const;
  /// `memory_only` off: every record, where memory is or not (getCommentAddressIterator over
  /// an address set that isn't the program's memory: Program Diff's).
  [[nodiscard]] Result<std::vector<Comment>> comments(bool memory_only = true) const;
  /// Every address and comment type the history holds, as the oracle orders them (by the
  /// address's canonical text, then type).
  [[nodiscard]] Result<std::vector<CommentHistoryEntry>> comment_history() const;
  /// The whole label history in the table's order, as SymbolManager.getLabelHistory() gives it.
  [[nodiscard]] Result<std::vector<LabelHistoryEntry>> label_history() const;
  [[nodiscard]] Result<std::vector<Bookmark>> bookmarks() const;
  [[nodiscard]] Result<std::vector<Equate>> equates() const;
  [[nodiscard]] Result<std::vector<FunctionTag>> function_tags() const;
  /// User property maps by name, each in address order. Object maps hold Java objects that
  /// only their classes can decode, so they are refused.
  [[nodiscard]] Result<std::vector<PropertyValue>> property_values() const;
  /// Every registered property map by name, empty ones too.
  [[nodiscard]] Result<std::vector<PropertyMapInfo>> property_maps() const;
  [[nodiscard]] Result<std::vector<ColorRange>> color_ranges() const;
  /// The language's registers, renamed and aliased by the .pspec.
  [[nodiscard]] const RegisterModel& registers() const { return registers_; }
  /// The .pspec's <properties> (Language.getProperty).
  [[nodiscard]] const std::map<std::string, std::string>& language_properties() const { return language_properties_; }
  /// Language.getDefaultDataSpace.
  [[nodiscard]] const AddressSpace* default_data_space() const;
  /// Language.getDefaultSymbols.
  struct DefaultSymbol {
    Address address;
    bool entry = false;
    std::string type;  ///< "code_ptr" and the like; may be empty
  };
  [[nodiscard]] const std::vector<DefaultSymbol>& default_symbols() const { return default_symbols_; }
  /// An AddressSetPropertyMap, by its name. Empty if there's no such map.
  [[nodiscard]] Result<AddressSet> address_set_map(std::string_view name) const;
  /// Registers with stored values (getRegistersWithValues), by name, and their ranges in
  /// address order.
  [[nodiscard]] Result<std::vector<RegisterContext>> register_context() const;
  /// ProgramContext.getDefaultValue: the spec defaults over an address, for `reg`'s bits.
  [[nodiscard]] std::optional<RegisterValue> default_context(const Register& reg, Address a) const;
  /// ProgramContext.setDefaultDisassemblyContext (Processor Options): the base context
  /// register's value a flow starts from under what's stored, over the specs' defaults. None by
  /// default; Ghidra keeps it in memory only, and so does a Program: its document sets it.
  void set_disassembly_context(std::optional<RegisterValue> value) { disassembly_context_ = std::move(value); }
  [[nodiscard]] const std::optional<RegisterValue>& disassembly_context() const { return disassembly_context_; }
  /// Whether the language or compiler spec gives the register's base register any default.
  [[nodiscard]] bool has_context_default(const Register& reg) const;
  /// Every program tree, trees by name, each walked depth first in child order.
  /// The program trees, in the Trees table's order (getTreeNames).
  [[nodiscard]] Result<std::vector<ProgramTree>> program_trees() const;
  [[nodiscard]] Result<std::vector<TreeFragment>> tree_fragments() const;

  /// Reads a file-bytes range, modified or original.
  [[nodiscard]] Result<void> read_file_bytes(const FileBytes& fb, std::uint64_t offset, std::span<std::byte> out,
                                             bool modified) const;

 private:
  [[nodiscard]] AddressSet initialized_set(bool loaded) const;
  Program() = default;
  [[nodiscard]] Result<void> load_memory();

  std::shared_ptr<const db::Database> db_;
  std::shared_ptr<const db::Database> opened_db_;  // the memory's chained buffers read from it
  const compat::Profile* profile_ = nullptr;
  std::string name_;
  std::string language_id_, language_version_, compiler_spec_id_;
  const lang::LanguageDescription* language_ = nullptr;
  int db_version_ = 0;
  int pointer_size_ = 0;
  int pointer_shift_ = 0;
  bool stack_grows_negative_ = true;
  bool stack_reverse_justify_ = false;
  lang::CompilerSpecInfo compiler_spec_;
  std::vector<lang::ContextSetting> pspec_context_;  ///< the processor's context settings, the compiler spec's go after
  [[nodiscard]] Result<void> load_compiler_spec();
  std::string data_space_;
  std::unique_ptr<AddressFactory> factory_;
  RegisterModel registers_;
  std::vector<ContextDefault> context_defaults_;
  std::optional<RegisterValue> disassembly_context_;
  std::map<std::string, std::string> language_properties_;
  std::vector<DefaultSymbol> default_symbols_;
  AddressMap address_map_;
  Address image_base_;
  std::vector<StoredOption> options_;
  std::map<std::string, std::string> dtm_;
  std::vector<MemoryBlock> blocks_;
  std::vector<FileBytes> file_bytes_;
  std::map<std::int64_t, db::ChainedBuffer> block_buffers_;
};

/// Whether Geryon may write a database it's about to open: db::write_gate, and for a program, the
/// version of its language as well (lang::check_language_version, from its "Language ID" and
/// "Language Version"). One Ghidra would upgrade needs the upgrade first (NeedsUpgrade); one it
/// refuses, saved with a newer version or one it can't translate, is read-only.
[[nodiscard]] db::WriteGate write_gate(const db::Database& db, const compat::Profile& profile, const lang::LanguageRegistry& languages);

}  // namespace geryon::program
