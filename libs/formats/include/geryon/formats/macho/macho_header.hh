#pragma once

// The Mach-O header model: MachHeader, its load commands, segments, sections, symbols and
// relocation entries, as Ghidra's ghidra.app.util.bin.format.macho reads them. The Mach-O
// loader builds programs from it, and Mach-O Function Starts reads a program's file bytes with it.

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::macho {

using Log = std::function<void(const std::string&)>;

// LoadCommandTypes.
constexpr std::uint32_t LC_REQ_DYLD = 0x80000000U;
constexpr std::uint32_t LC_SEGMENT = 0x1, LC_SYMTAB = 0x2, LC_SYMSEG = 0x3, LC_THREAD = 0x4, LC_UNIXTHREAD = 0x5, LC_LOADFVMLIB = 0x6,
                        LC_IDFVMLIB = 0x7, LC_IDENT = 0x8, LC_FVMFILE = 0x9, LC_PREPAGE = 0xa, LC_DYSYMTAB = 0xb, LC_LOAD_DYLIB = 0xc,
                        LC_ID_DYLIB = 0xd, LC_LOAD_DYLINKER = 0xe, LC_ID_DYLINKER = 0xf, LC_PREBOUND_DYLIB = 0x10, LC_ROUTINES = 0x11,
                        LC_SUB_FRAMEWORK = 0x12, LC_SUB_UMBRELLA = 0x13, LC_SUB_CLIENT = 0x14, LC_SUB_LIBRARY = 0x15, LC_TWOLEVEL_HINTS = 0x16,
                        LC_PREBIND_CKSUM = 0x17, LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD, LC_SEGMENT_64 = 0x19, LC_ROUTINES_64 = 0x1a,
                        LC_UUID = 0x1b, LC_RPATH = 0x1c | LC_REQ_DYLD, LC_CODE_SIGNATURE = 0x1d, LC_SEGMENT_SPLIT_INFO = 0x1e,
                        LC_REEXPORT_DYLIB = 0x1f | LC_REQ_DYLD, LC_LAZY_LOAD_DYLIB = 0x20, LC_ENCRYPTION_INFO = 0x21, LC_DYLD_INFO = 0x22,
                        LC_DYLD_INFO_ONLY = 0x22 | LC_REQ_DYLD, LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD, LC_VERSION_MIN_MACOSX = 0x24,
                        LC_VERSION_MIN_IPHONEOS = 0x25, LC_FUNCTION_STARTS = 0x26, LC_DYLD_ENVIRONMENT = 0x27, LC_MAIN = 0x28 | LC_REQ_DYLD,
                        LC_DATA_IN_CODE = 0x29, LC_SOURCE_VERSION = 0x2a, LC_DYLIB_CODE_SIGN_DRS = 0x2b, LC_ENCRYPTION_INFO_64 = 0x2c,
                        LC_LINKER_OPTIONS = 0x2d, LC_OPTIMIZATION_HINT = 0x2e, LC_VERSION_MIN_TVOS = 0x2f, LC_VERSION_MIN_WATCHOS = 0x30,
                        LC_NOTE = 0x31, LC_BUILD_VERSION = 0x32, LC_DYLD_EXPORTS_TRIE = 0x33 | LC_REQ_DYLD,
                        LC_DYLD_CHAINED_FIXUPS = 0x34 | LC_REQ_DYLD, LC_FILESET_ENTRY = 0x35 | LC_REQ_DYLD;

/// LoadCommandTypes.getLoadCommandName: the LC_ constant's name, or LC_UNKNOWN_<hex>.
[[nodiscard]] std::string load_command_name(std::uint32_t type);

// MachHeaderFileTypes.
constexpr std::int32_t MH_OBJECT = 0x1, MH_EXECUTE = 0x2, MH_FVMLIB = 0x3, MH_CORE = 0x4, MH_PRELOAD = 0x5, MH_DYLIB = 0x6, MH_DYLINKER = 0x7,
                       MH_BUNDLE = 0x8, MH_DYLIB_STUB = 0x9, MH_DSYM = 0xa, MH_KEXT_BUNDLE = 0xb, MH_FILESET = 0xc;

// SectionTypes, SectionAttributes.
constexpr std::int32_t SECTION_TYPE_MASK = 0xff, SECTION_ATTRIBUTES_MASK = static_cast<std::int32_t>(0xffffff00U);
constexpr std::int32_t S_REGULAR = 0x0, S_ZEROFILL = 0x1, S_CSTRING_LITERALS = 0x2, S_4BYTE_LITERALS = 0x3, S_8BYTE_LITERALS = 0x4,
                       S_LITERAL_POINTERS = 0x5, S_NON_LAZY_SYMBOL_POINTERS = 0x6, S_LAZY_SYMBOL_POINTERS = 0x7, S_SYMBOL_STUBS = 0x8,
                       S_GB_ZEROFILL = 0xc, S_THREAD_LOCAL_ZEROFILL = 0x12;
constexpr std::int32_t S_ATTR_PURE_INSTRUCTIONS = static_cast<std::int32_t>(0x80000000U), S_ATTR_SOME_INSTRUCTIONS = 0x400;

// CpuTypes.
constexpr std::int32_t CPU_ARCH_ABI64 = 0x01000000, CPU_ARCH_ABI64_32 = 0x02000000;
constexpr std::int32_t CPU_TYPE_X86 = 7, CPU_TYPE_ARM = 12, CPU_TYPE_POWERPC = 18, CPU_TYPE_X86_64 = CPU_TYPE_X86 | CPU_ARCH_ABI64,
                       CPU_TYPE_ARM64 = CPU_TYPE_ARM | CPU_ARCH_ABI64, CPU_TYPE_ARM64_32 = CPU_TYPE_ARM | CPU_ARCH_ABI64_32,
                       CPU_TYPE_POWERPC64 = CPU_TYPE_POWERPC | CPU_ARCH_ABI64;

/// RelocationInfo: an entry of a section's or the dynamic symbol table's relocations.
struct RelocationInfo {
  std::int32_t address = 0, value = 0;
  int pcrel = 0, length = 0, external = 0, type = 0, scattered = 0;
  /// toValues: 0 (not scattered), then each field unsigned.
  [[nodiscard]] std::vector<std::int64_t> values() const;
};

struct Section {
  std::string sectname, segname;
  std::uint64_t addr = 0, size = 0;
  std::int32_t offset = 0, align = 0, reloff = 0, nrelocs = 0, flags = 0, reserved1 = 0, reserved2 = 0, reserved3 = 0;
  bool is32bit = false;
  std::int64_t start = 0;  ///< where the section header is in the file
  std::vector<RelocationInfo> relocations;
  [[nodiscard]] int type() const { return flags & SECTION_TYPE_MASK; }
  [[nodiscard]] int attributes() const { return flags & SECTION_ATTRIBUTES_MASK; }
  [[nodiscard]] bool read() const { return true; }
  [[nodiscard]] bool write() const;
  [[nodiscard]] bool execute() const;
};

/// NList: a symbol table entry, its string read from the string table.
struct NList {
  std::int32_t strx = 0;
  std::int8_t type = 0, sect = 0;
  std::int16_t desc = 0;
  std::uint64_t value = 0;
  bool is32bit = false;
  std::string string;
  [[nodiscard]] int size() const { return is32bit ? 12 : 16; }
  [[nodiscard]] bool undefined() const { return sect == 0 && (type & 0x0e) == 0x0; }
  [[nodiscard]] bool absolute() const { return sect == 0 && (type & 0x0e) == 0x2; }
  [[nodiscard]] bool prebound_undefined() const { return sect == 0 && (type & 0x0e) == 0xc; }
  [[nodiscard]] bool indirect() const { return sect == 0 && (type & 0x0e) == 0xa; }
  [[nodiscard]] bool debugging() const { return (type & 0xe0) != 0; }
  [[nodiscard]] bool private_external() const { return (type & 0x10) != 0; }
  [[nodiscard]] bool external() const { return (type & 0x01) != 0; }
  [[nodiscard]] bool lazy_bind() const { return (desc & 0x7) != 0; }
  [[nodiscard]] bool thumb() const { return (desc & 0x8) != 0; }
  [[nodiscard]] int library_ordinal() const { return (desc >> 8) & 0xff; }
};

/// LEB128Info: where an unsigned LEB128 is (from the data's start), its length and value.
struct Leb128 {
  std::int64_t offset = 0;
  int length = 0;
  std::uint64_t value = 0;
};

/// ExportTrie.ExportEntry, and where the trie's ULEB128s and strings are (from its start).
struct ExportEntry {
  std::string name;
  std::uint64_t address = 0, flags = 0, other = 0;
  std::optional<std::string> import_name;
  [[nodiscard]] bool reexport() const { return (flags & 0x08) != 0; }
};
struct ExportTrie {
  std::vector<ExportEntry> exports;
  std::vector<std::int64_t> ulebs, strings;
};

/// OpcodeTable: where a dyld info table's opcodes, ULEB128s, SLEB128s and strings are, from its
/// start.
struct OpcodeTable {
  std::vector<std::int64_t> opcodes, ulebs, slebs, strings;
};

/// BindingTable.Binding.
struct Binding {
  std::optional<std::string> symbol;
  int type = 0;
  int library_ordinal = 0;
  std::uint64_t segment_offset = 0;
  int segment_index = -1;
  std::int64_t addend = 0;
  bool weak = false;
  std::optional<int> unknown_opcode;
};

/// BindingTable: a bind, weak bind or lazy bind table's bindings, and its threaded ones when it
/// has BIND_OPCODE_THREADED's table.
struct BindingTable : OpcodeTable {
  std::vector<Binding> bindings;
  std::optional<std::vector<Binding>> threaded;
};

/// DyldChainedFixupHeader and what it points to: the starts in each segment, the imports and
/// their names.
struct ChainedStartsInSegment {
  std::int32_t size = 0;
  std::uint16_t page_size = 0, pointer_format = 0;
  std::uint64_t segment_offset = 0;
  std::int32_t max_valid_pointer = 0;
  std::int16_t page_count = 0;
  std::vector<std::uint16_t> page_starts;
};
struct ChainedImport {
  int lib_ordinal = 0;
  bool weak = false;
  std::uint64_t name_offset = 0;
  std::int64_t addend = 0;
  std::string name;
};
struct ChainedFixups {
  std::uint32_t version = 0, starts_offset = 0, imports_offset = 0, symbols_offset = 0, imports_count = 0;
  std::int32_t imports_format = 0, symbols_format = 0;
  std::int32_t seg_count = 0;
  std::vector<std::int32_t> seg_info_offset;
  std::vector<ChainedStartsInSegment> starts;  ///< one per non-zero seg_info_offset
  std::vector<ChainedImport> imports;
};

/// CodeSignatureGenericBlob and its kinds (a SuperBlob's index and blobs; a CodeDirectory's fields
/// that its structure and markup use), read big-endian.
struct CodeSignatureBlob {
  enum class Kind : std::uint8_t { Generic, Super, CodeDirectory };
  Kind kind = Kind::Generic;
  std::uint32_t magic = 0;
  std::uint64_t length = 0;
  std::vector<std::pair<std::int32_t, std::uint32_t>> index;  ///< type and offset
  std::vector<CodeSignatureBlob> blobs;
  std::int32_t version = 0, hash_offset = 0, ident_offset = 0, n_code_slots = 0, team_offset = 0;
  int hash_size = 0;
};

/// LoadCommandString: an lc_str, its offset in the command and the string there.
struct CommandString {
  std::int32_t offset = 0;
  std::string string;
};

struct LoadCommand {
  enum class Kind : std::uint8_t {
    Segment, Symtab, Dysymtab, Dylib, Dylinker, Uuid, BuildVersion, VersionMin, SourceVersion, EntryPoint, LinkEditData, FunctionStarts,
    DataInCode, ExportsTrie, ChainedFixups, CodeSignature, DyldInfo, Rpath, SubFramework, SubUmbrella, SubClient, SubLibrary, Encryption,
    Routines, Thread, LinkerOption, FileSetEntry, Symseg, Ident, Fvmlib, Fvmfile, PreboundDylib, TwoLevelHints, PrebindChecksum, Unsupported,
    Corrupt
  };
  Kind kind = Kind::Unsupported;
  std::uint32_t cmd = 0, cmdsize = 0;
  std::int64_t start = 0;  ///< getStartIndex
  bool is32bit = false;

  // SegmentCommand.
  std::string segname;
  std::uint64_t vmaddr = 0, vmsize = 0, fileoff = 0, filesize = 0;
  std::int32_t maxprot = 0, initprot = 0, seg_flags = 0;
  std::vector<Section> sections;
  [[nodiscard]] bool seg_read() const { return (initprot & 1) != 0; }
  [[nodiscard]] bool seg_write() const { return (initprot & 2) != 0; }
  [[nodiscard]] bool seg_execute() const { return (initprot & 4) != 0; }
  [[nodiscard]] bool apple_protected() const { return (seg_flags & 0x8) != 0; }

  // SymbolTableCommand.
  std::uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
  std::vector<NList> symbols;

  // DynamicSymbolTableCommand.
  std::uint32_t ilocalsym = 0, nlocalsym = 0, iextdefsym = 0, nextdefsym = 0, iundefsym = 0, nundefsym = 0, tocoff = 0, ntoc = 0, modtaboff = 0,
                nmodtab = 0, extrefsymoff = 0, nextrefsyms = 0, indirectsymoff = 0, nindirectsyms = 0, extreloff = 0, nextrel = 0, locreloff = 0,
                nlocrel = 0;
  std::vector<std::int32_t> indirect_symbols;
  std::vector<RelocationInfo> external_relocations, local_relocations;

  // The lc_str of a dylib, dylinker, rpath, sub-* or fileset entry command.
  CommandString name;
  std::int32_t timestamp = 0, current_version = 0, compatibility_version = 0;  ///< DynamicLibrary

  // LinkEditDataCommand and its kinds.
  std::uint32_t dataoff = 0, datasize = 0;
  std::vector<Leb128> function_starts;  ///< FunctionStartsCommand
  std::int64_t data_in_code = 0;        ///< DataInCodeCommand: how many entries
  ExportTrie trie;                      ///< DyldExportsTrieCommand's, or DyldInfoCommand's exports
  ChainedFixups chained;                ///< DyldChainedFixupsCommand
  CodeSignatureBlob signature;          ///< CodeSignatureCommand

  // UuidCommand, BuildVersionCommand, VersionMinCommand, SourceVersionCommand, EntryPointCommand.
  std::uint32_t platform = 0, minos = 0, sdk = 0, ntools = 0, version = 0;
  std::uint64_t source_version = 0, entryoff = 0, stacksize = 0;

  // DyldInfoCommand: its tables (the rebases only as opcodes, since nothing applies them) and its
  // exports in `trie`.
  std::uint32_t rebase_off = 0, rebase_size = 0, bind_off = 0, bind_size = 0, weak_bind_off = 0, weak_bind_size = 0, lazy_bind_off = 0,
                lazy_bind_size = 0, export_off = 0, export_size = 0;
  OpcodeTable rebases;
  BindingTable binds, weak_binds, lazy_binds;

  // EncryptedInformationCommand.
  std::uint32_t cryptoff = 0, cryptsize = 0, cryptid = 0;

  // CorruptLoadCommand: why it couldn't be read.
  std::string problem;

  // LinkerOptionCommand.
  std::uint32_t option_count = 0;
  std::vector<std::string> linker_options;

  // ThreadCommand: its header, and the state its processor and flavor read, if one did.
  enum class ThreadState : std::uint8_t { None, X86_32, X86_64, Ppc, Arm, Arm64 };
  std::int32_t flavor = 0;
  std::uint32_t thread_count = 0;
  ThreadState thread_state = ThreadState::None;
  std::uint64_t instruction_pointer = 0;  ///< getInitialInstructionPointer, with a state

  // RoutinesCommand (as wide as the header), PreboundDynamicLibraryCommand, TwoLevelHintsCommand,
  // PrebindChecksumCommand and FileSetEntryCommand (whose entry id is `name`).
  std::uint64_t init_address = 0, init_module = 0;
  std::uint32_t nmodules = 0, hints_offset = 0, nhints = 0, cksum = 0;
  CommandString linked_modules;
  std::uint64_t entry_vmaddr = 0, entry_fileoff = 0;

  /// LoadCommand.getCommandName.
  [[nodiscard]] std::string command_name() const;
  /// getLinkerDataOffset and getLinkerDataSize.
  [[nodiscard]] std::uint64_t linker_data_offset() const;
  [[nodiscard]] std::uint64_t linker_data_size() const;
};

/// A Mach-O in a dyld shared cache (MachHeader(provider, offset, false).parse(splitDyldCache)):
/// its linker data is in whichever cache file maps its __LINKEDIT, at offsets in that file.
struct InCache {
  /// The file whose mapping holds a vmaddr, if one does (getLinkerLoadCommandReader).
  std::function<const ByteProvider*(std::uint64_t vmaddr)> linkedit_provider;
};

/// MachHeader, parsed: segments first, then the other commands, each from where it is.
class MachHeader {
 public:
  /// The header at `start` in the provider; IoError if it isn't a Mach-O. In a dyld cache, the
  /// commands' file offsets are the cache file's and their linker data the cache's.
  MachHeader(const ByteProvider& provider, std::int64_t start = 0, Log log = nullptr, const InCache* in_cache = nullptr);

  std::int32_t magic = 0, cputype = 0, cpusubtype = 0, filetype = 0, ncmds = 0, sizeofcmds = 0, flags = 0, reserved = 0;
  [[nodiscard]] bool is32bit() const { return (cputype & CPU_ARCH_ABI64) == 0; }
  [[nodiscard]] bool little_endian() const { return little_; }
  [[nodiscard]] std::int64_t start() const { return start_; }
  [[nodiscard]] const std::vector<LoadCommand>& commands() const { return commands_; }
  /// getAllSegments, getAllSections: in load command order.
  [[nodiscard]] std::vector<const LoadCommand*> segments() const;
  [[nodiscard]] std::vector<const Section*> sections() const;
  [[nodiscard]] const LoadCommand* segment(std::string_view name) const;
  [[nodiscard]] const LoadCommand* first(LoadCommand::Kind kind) const;

  /// The header's own structure's size: 28 bytes, or 32 with a 64-bit header's reserved word.
  [[nodiscard]] int size() const { return is32bit() ? 28 : 32; }

 private:
  void parse();

  const ByteProvider& provider_;
  std::int64_t start_ = 0;
  bool little_ = true;
  Log log_;
  const InCache* in_cache_ = nullptr;
  std::vector<LoadCommand> commands_;
};

/// A segment's address and size, as a dyld cache's mount takes them (the address as stored).
struct SegmentSpan {
  std::uint64_t vmaddr = 0, vmsize = 0;
};

/// new MachHeader(provider, start, false).parseSegments(), as DyldCacheFileSystem.mount reads
/// each image: the header ("Invalid Mach-O binary." if it isn't one, and the command count
/// checked), then from the first command each segment read where it is, its sections and their
/// relocations with it (the next command read where they end, not where cmdsize says), and every
/// other command skipped by its size. Nothing is corrupt here: what can't be read is an IoError.
[[nodiscard]] std::vector<SegmentSpan> parse_segments(const ByteProvider& provider, std::int64_t start);

/// CpuTypes.getMagicString: ARM's type and subtype, else the type.
[[nodiscard]] std::string magic_string(std::int32_t cputype, std::int32_t cpusubtype);

/// MachConstants.isMagic: a Mach-O's magic, in either byte order.
[[nodiscard]] bool is_magic(std::uint32_t magic);

/// MachoLoader.isUniveralBinary: FatHeader's magic, read big-endian.
[[nodiscard]] bool is_universal(const ByteProvider& provider);

/// MachoLoader.getUniveralBinaryProviders: a provider for each Mach-O a universal binary holds,
/// a COFF archive's members among them; none when it isn't a good one (UbiException or
/// MachException). What can't be read is an IoError.
[[nodiscard]] std::vector<ByteProvider> universal_providers(const ByteProvider& provider);

}  // namespace geryon::formats::macho
