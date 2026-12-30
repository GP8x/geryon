// The Portable Executable's data directories as OptionalHeader.processDataDirectories reads them
// for a PortableExecutable in FILE layout that leaves its CLI headers alone (the header annotation
// command's): each directory's entry read in turn by the one shared reader, whether its
// parse went through, and what the parse found that the directories' markup uses.
//
// The PE loader parses the directories with its own code (libs/loaders), not with these readers.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/formats/pe/pe_header.hh"
#include "geryon/formats/pe/pe_resources.hh"

namespace geryon::formats::pe {

/// OptionalHeader.IMAGE_DIRECTORY_ENTRY_*, in the order processDataDirectories makes them.
enum class Dir : std::uint8_t {
  Export,
  Import,
  Resource,
  Exception,
  Security,
  BaseReloc,
  Debug,
  Architecture,
  GlobalPtr,
  Tls,
  LoadConfig,
  BoundImport,
  Iat,
  DelayImport,
  ComDescriptor
};
constexpr int kDirectorySteps = 15;

/// DataDirectory.getDirectoryName ("IMAGE_DIRECTORY_ENTRY_EXPORT").
[[nodiscard]] std::string_view directory_name(Dir d);

/// A DataDirectory: the entry processDataDirectory read, and hasParsedCorrectly.
struct DataDirectory {
  Dir kind = Dir::Export;
  std::int32_t virtual_address = 0, size = 0;
  bool parsed = false;
};

// --- export --------------------------------------------------------------------------------------

/// ExportInfo: an exported function's VA, ordinal, name and the comment the loader gives it.
struct ExportInfo {
  std::uint64_t address = 0;
  std::int32_t ordinal = 0;
  std::string name, comment;
  bool forwarded = false;
};

/// ExportDataDirectory's fields (the counts as parse left them) and exports.
struct ExportDirectory {
  std::int32_t name = 0, base = 0, number_of_functions = 0, number_of_names = 0;
  std::int32_t address_of_functions = 0, address_of_names = 0, address_of_name_ordinals = 0;
  std::vector<ExportInfo> exports;  ///< none unless parse got to its end
};

// --- import --------------------------------------------------------------------------------------

struct ImportByName {
  std::int16_t hint = 0;
  std::string name;
};

/// ThunkData: an IMAGE_THUNK_DATA32 or 64's value, and its IMAGE_IMPORT_BY_NAME if one was read.
struct ThunkData {
  std::uint64_t value = 0;
  bool wide = false;
  std::optional<ImportByName> by_name;
  [[nodiscard]] bool ordinal() const { return (value & (wide ? 0x8000000000000000ULL : 0x80000000ULL)) != 0; }
  [[nodiscard]] int size() const { return wide ? 8 : 4; }
  /// getStructName.
  [[nodiscard]] std::string struct_name() const { return wide ? "IMAGE_THUNK_DATA64" : "IMAGE_THUNK_DATA32"; }
};

/// ImportDescriptor, with the name table's thunks and the address table's beside them.
struct ImportDescriptor {
  std::int32_t original_first_thunk = 0, time_date_stamp = 0, forwarder_chain = 0, name = 0, first_thunk = 0;
  std::optional<std::string> dll;  ///< US-ASCII decoded, where the name's RVA had a pointer
  std::vector<ThunkData> name_thunks, address_thunks;
};

// --- exception -----------------------------------------------------------------------------------

/// ImageRuntimeFunctionEntry_X86, and of its PEx64UnwindInfo (read where `unwind` isn't 0) whether
/// it chains to another.
struct RuntimeFunction {
  std::uint32_t begin = 0, end = 0, unwind = 0;
  bool chained = false;
};

/// ImageRuntimeFunctionEntry_ARM: the begin address (its Thumb bit off) and its data.
struct ArmRuntimeFunction {
  std::uint32_t begin = 0;
  std::int32_t data = 0;
  [[nodiscard]] bool exception_info() const { return (data & 3) == 0; }
};

/// ExceptionDataDirectory's function entries: x86's (I386 and AMD64 that isn't CHPE), ARM's (an
/// ARM machine or a CHPE image), or none for another machine.
struct ExceptionDirectory {
  enum class Entries : std::uint8_t { None, X86, Arm };
  Entries entries = Entries::None;
  std::vector<RuntimeFunction> x86;
  std::vector<ArmRuntimeFunction> arm;
};

// --- security ------------------------------------------------------------------------------------

/// SecurityCertificate (WIN_CERTIFICATE).
struct SecurityCertificate {
  std::int32_t length = 0;
  std::int16_t revision = 0, type = 0;
  std::int32_t data_length = 0;  ///< bCertificate's
  /// getTypeAsString.
  [[nodiscard]] std::string type_text() const;
};

// --- base relocations ----------------------------------------------------------------------------

struct BaseRelocation {
  std::int32_t virtual_address = 0, size_of_block = 0;
  std::vector<std::uint16_t> type_offsets;  ///< none where the block's RVA or size is insane
};

// --- debug ---------------------------------------------------------------------------------------

/// DebugDirectory (IMAGE_DEBUG_DIRECTORY).
struct DebugDirectory {
  std::int32_t characteristics = 0, time_date_stamp = 0;
  std::int16_t major_version = 0, minor_version = 0;
  std::int32_t type = 0, size_of_data = 0, address_of_raw_data = 0, pointer_to_raw_data = 0;
};

/// DebugMisc: what its toDataType takes (a length of 0 is worked out from the string, as Java's).
struct DebugMisc {
  DebugDirectory dir;
  std::int32_t data_type = 0, length = 0;
  bool unicode = false;
};

/// PdbInfoCodeView ("NB10") or PdbInfoDotNet ("RSDS"): their toDataType's lengths.
struct PdbInfo {
  bool dot_net = false;
  int magic_length = 4;
  std::int64_t path_length = 0;  ///< pdbPath.length(): its bytes, each a char
};

/// DebugCodeView: its directory and its PDB information, if its magic matched.
struct DebugCodeView {
  DebugDirectory dir;
  std::optional<PdbInfo> pdb;
};

/// DebugDirectoryParser: the directories up to the first with no data, the last Misc and
/// CodeView ones.
struct DebugInfo {
  std::vector<DebugDirectory> directories;
  std::optional<DebugMisc> misc;
  std::optional<DebugCodeView> code_view;
};

// --- TLS -----------------------------------------------------------------------------------------

/// TLSDirectory: the VAs as the file holds them.
struct TlsDirectory {
  bool wide = false;
  std::uint64_t start_of_raw_data = 0, end_of_raw_data = 0, address_of_index = 0, address_of_callbacks = 0;
  std::int32_t size_of_zero_fill = 0, characteristics = 0;
};

// --- load config ---------------------------------------------------------------------------------

/// ImageChpeMetadataX86 (on an x86 or x64 machine) or ImageArm64ecMetadata (on ARM's): where the
/// load config's pointer says, its version, its code map's range entries (each entry's RVA and
/// its ChpeRangeType's ordinal: ARM64, ARM64EC, X86_64, UNKNOWN), and ARM64EC's code range entry
/// points' and redirections' RVAs.
struct ChpeMetadata {
  bool arm64ec = false;
  std::uint64_t va = 0;
  std::int32_t version = 0;
  std::vector<std::pair<std::int64_t, int>> code_map;
  std::vector<std::int64_t> entry_points, redirections;
};

/// What ImageDynamicRelocationTable's markup makes where an item is.
enum class DvrtKind : std::uint8_t {
  Table,              ///< IMAGE_DYNAMIC_RELOCATION_TABLE
  Relocation,         ///< IMAGE_DYNAMIC_RELOCATION, its Symbol a DvrtType
  UnknownRelocation,  ///< IMAGE_DYNAMIC_RELOCATION_UNKNOWN, its Symbol a qword (dword on PE32)
  Bytes,              ///< byte[n]: an unsupported header's data
  ImportBlock,        ///< IMAGE_IMPORT_CONTROL_TRANSFER
  ImportEntry,        ///< IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION
  IndirBlock,         ///< IMAGE_INDIR_CONTROL_TRANSFER
  IndirEntry,         ///< IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION
  SwitchBlock,        ///< IMAGE_SWITCHTABLE_BRANCH
  SwitchEntry,        ///< IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION
  Arm64xBlock,        ///< IMAGE_ARM64X
  Arm64xEntry,        ///< IMAGE_ARM64X_DYNAMIC_RELOCATION
  Value,              ///< an ARM64X entry's value: byte, word, dword or qword (n bytes)
  OverrideHeader,     ///< IMAGE_FUNCTION_OVERRIDE_HEADER
  OverrideEntry,      ///< IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION
  Dword,              ///< a function override's RVA
  BaseRelocation,     ///< IMAGE_BASE_RELOCATION
  Word,               ///< a base relocation's type and offset
  BddInfo,            ///< IMAGE_BDD_INFO
  BddNode,            ///< IMAGE_BDD_DYNAMIC_RELOCATION
  Plate,              ///< a relocation's plate comment: its DvrtType's name (n, an index into kDvrtTypes)
};

struct DvrtItem {
  std::int64_t rva = 0;
  std::int32_t n = 0;  ///< Bytes and Value: the length; Plate: the DvrtType
  DvrtKind kind = DvrtKind::Table;
};

/// DvrtType's constants, in declaration order.
inline constexpr std::array<std::pair<std::string_view, std::int64_t>, 9> kDvrtTypes = {{
    {"IMAGE_DYNAMIC_RELOCATION_GUARD_RF_PROLOGUE", 1},
    {"IMAGE_DYNAMIC_RELOCATION_GUARD_RF_EPILOGUE", 2},
    {"IMAGE_DYNAMIC_RELOCATION_IMPORT_CONTROL_TRANSFER", 3},
    {"IMAGE_DYNAMIC_RELOCATION_INDIR_CONTROL_TRANSFER", 4},
    {"IMAGE_DYNAMIC_RELOCATION_SWITCHABLE_BRANCH", 5},
    {"IMAGE_DYNAMIC_RELOCATION_ARM64X", 6},
    {"IMAGE_DYNAMIC_RELOCATION_FUNCTION_OVERRIDE", 7},
    {"IMAGE_DYNAMIC_RELOCATION_ARM64_KERNEL_IMPORT_CALL_TRANSFER", 8},
    {"IMAGE_DYNAMIC_RELOCATION_UNKNOWN", 0x100},
}};

/// LoadConfigDirectory: what its toDataType and the markup of the load config, its SE handlers,
/// Control Flow Guard's tables and functions, the CHPE metadata and the dynamic value relocation
/// table take. The pointers are VAs as read (a PE32's unsigned), the counts Java's longs.
struct LoadConfig {
  std::int32_t size = 0;
  std::int64_t se_handler_table = 0, se_handler_count = 0;
  std::int64_t cfg_check = 0, cfg_dispatch = 0, cfg_table = 0, cfg_count = 0;
  std::int32_t guard_flags = 0;
  std::int64_t iat_table = 0, iat_count = 0;
  std::uint64_t chpe_metadata_pointer = 0;
  std::int64_t rfg_failure = 0, rfg_failure_pointer = 0, rfg_verify_sp = 0;
  std::int32_t dvrt_offset = 0;
  std::int16_t dvrt_section = 0;
  std::optional<ChpeMetadata> chpe;
  std::optional<std::vector<DvrtItem>> dvrt;  ///< ImageDynamicRelocationTable's items, in its markup's order
};

// --- bound imports -------------------------------------------------------------------------------

struct BoundImportForwarderRef {
  std::int32_t time_date_stamp = 0;
  std::int16_t offset_module_name = 0, reserved = 0;
  std::optional<std::string> module_name;  ///< none for a negative offset
};

/// BoundImportDescriptor, its module name offsets as buildNameHash rewrites them.
struct BoundImportDescriptor {
  std::int32_t time_date_stamp = 0;
  std::int16_t offset_module_name = 0, forwarder_count = 0;
  std::optional<std::string> module_name;
  std::vector<BoundImportForwarderRef> forwarders;
};

// --- delay imports -------------------------------------------------------------------------------

/// DelayImportDescriptor: its fields, its thunk lists (each ending with its null thunk) and the
/// IMAGE_IMPORT_BY_NAMEs its name table's thunks point at.
struct DelayImportDescriptor {
  std::int32_t attributes = 0, time_stamp = 0;
  std::uint32_t name = 0, module_handle = 0, iat = 0, int_table = 0, bound_iat = 0, unload_iat = 0;
  std::vector<ThunkData> iat_thunks, int_thunks, bound_iat_thunks, unload_iat_thunks;
  [[nodiscard]] bool using_rva() const { return (attributes & 1) == 1; }
};

// --- all of them ---------------------------------------------------------------------------------

/// What processDataDirectories leaves: a directory per step the table has (none where its
/// constructor threw, as Java's array holds null), and each parsed directory's records.
struct DataDirectories {
  std::vector<std::optional<DataDirectory>> directories;
  std::optional<ExportDirectory> exports;  ///< whenever the export directory was made
  std::vector<ImportDescriptor> imports;
  std::optional<ResourceDirectory> resources;  ///< the tree from the resource base
  std::optional<ExceptionDirectory> exceptions;
  std::vector<SecurityCertificate> certificates;
  std::vector<BaseRelocation> relocations;
  std::optional<DebugInfo> debug;
  std::string architecture;  ///< the copyright, trimmed
  std::optional<TlsDirectory> tls;
  std::optional<LoadConfig> load_config;
  std::vector<BoundImportDescriptor> bound_imports;
  std::vector<std::vector<ThunkData>> iat;  ///< ImportAddressTableDataDirectory's thunk sets
  std::vector<DelayImportDescriptor> delay_imports;

  [[nodiscard]] const DataDirectory* at(Dir d) const {
    const auto i = static_cast<std::size_t>(d);
    return i < directories.size() && directories[i] ? &*directories[i] : nullptr;
  }
};

/// processDataDirectories over the PE's own provider, the shared reader from the table's start:
/// an entry that can't be read loses its directory and leaves the reader for the next step; what
/// a parse leaves the reader at when it throws, and processLoadConfig's failure before the
/// exception directory reads its entry, shift the later steps' entries as Java's shared reader
/// does. Nothing throws out of it.
[[nodiscard]] DataDirectories read_data_directories(const PortableExecutable& pe);

/// NTHeader.checkRVA and checkPointer (FILE layout), with the image's size unsigned as Java's
/// getSizeOfImage gives it.
[[nodiscard]] bool java_check_rva(const NtHeader& nt, std::int64_t rva);
[[nodiscard]] bool java_check_pointer(const NtHeader& nt, std::int64_t ptr);
/// NTHeader.rvaToPointer(int): the long one's answer for the RVA taken unsigned, cast to an int.
[[nodiscard]] std::int32_t rva_to_pointer32(const NtHeader& nt, std::int32_t rva);

}  // namespace geryon::formats::pe
