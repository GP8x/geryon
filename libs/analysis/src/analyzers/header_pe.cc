// PortableExecutableBinaryAnalysisCommand (ghidra.app.cmd.formats): a Raw Binary PE's DOS and NT
// headers, its section headers (each section's bytes labeled and given a fragment), its data
// directories (each one's DataDirectory.markup with isBinary true, from libs/formats' readers) and
// its COFF symbols and string table, laid down as the command does in Ghidra's binary layout (file
// offsets).

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "header_annotations.hh"
#include "geryon/compat/compat.hh"
#include "geryon/formats/pe/pe_directories.hh"
#include "geryon/formats/pe/pe_header.hh"
#include "geryon/formats/pe/pe_resources.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/resource_types.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::headers {

namespace {

namespace pe = formats::pe;

/// DOSHeader.toDataType (OldDOSHeader's fields, then the rest), its stub as e_program.
TypePtr dos_header_type(const pe::DosHeader& d) {
  auto t = Type::structure({"DOS"}, "IMAGE_DOS_HEADER");
  t->add(Type::array(dt::ascii(), 2), "e_magic", "Magic number");
  const char* const words[][2] = {{"e_cblp", "Bytes of last page"},
                                  {"e_cp", "Pages in file"},
                                  {"e_crlc", "Relocations"},
                                  {"e_cparhdr", "Size of header in paragraphs"},
                                  {"e_minalloc", "Minimum extra paragraphs needed"},
                                  {"e_maxalloc", "Maximum extra paragraphs needed"},
                                  {"e_ss", "Initial (relative) SS value"},
                                  {"e_sp", "Initial SP value"},
                                  {"e_csum", "Checksum"},
                                  {"e_ip", "Initial IP value"},
                                  {"e_cs", "Initial (relative) CS value"},
                                  {"e_lfarlc", "File address of relocation table"},
                                  {"e_ovno", "Overlay number"}};
  for (const auto& [name, comment] : words) t->add(dt::word(), name, comment);
  t->add(Type::array(dt::word(), 4), "e_res[4]", "Reserved words");
  t->add(dt::word(), "e_oemid", "OEM identifier (for e_oeminfo)");
  t->add(dt::word(), "e_oeminfo", "OEM information; e_oemid specific");
  t->add(Type::array(dt::word(), 10), "e_res2[10]", "Reserved words");
  t->add(dt::dword(), "e_lfanew", "File address of new exe header");
  if (d.stub_length > 0) t->add(Type::array(dt::byte(), static_cast<int>(d.stub_length)), "e_program", "Actual DOS program");
  return t;
}

/// NTHeader.toDataType: the signature, FileHeader's and OptionalHeader's.
TypePtr nt_header_type(const pe::NtHeader& nt) {
  auto file = Type::structure({"PE"}, "IMAGE_FILE_HEADER");
  file->add(dt::word(), "Machine", nt.file.machine_name()).add(dt::word(), "NumberOfSections").add(dt::dword(), "TimeDateStamp");
  file->add(dt::dword(), "PointerToSymbolTable").add(dt::dword(), "NumberOfSymbols").add(dt::word(), "SizeOfOptionalHeader").add(dt::word(), "Characteristics");

  const pe::OptionalHeader& o = nt.optional;
  const TypePtr ibo32 = Type::builtin("ImageBaseOffset32");
  auto directory = Type::structure({"PE"}, "IMAGE_DATA_DIRECTORY");
  directory->add(ibo32, "VirtualAddress").add(dt::dword(), "Size");
  auto optional = Type::structure({"PE"}, std::string("IMAGE_OPTIONAL_HEADER") + (o.is_64bit() ? "64" : "32"));
  optional->add(dt::word(), "Magic").add(dt::byte(), "MajorLinkerVersion").add(dt::byte(), "MinorLinkerVersion").add(dt::dword(), "SizeOfCode");
  optional->add(dt::dword(), "SizeOfInitializedData").add(dt::dword(), "SizeOfUninitializedData").add(ibo32, "AddressOfEntryPoint").add(ibo32, "BaseOfCode");
  if (o.is_64bit()) {
    optional->add(Type::builtin("pointer64"), "ImageBase");
  } else {
    optional->add(ibo32, "BaseOfData").add(Type::builtin("pointer32"), "ImageBase");
  }
  optional->add(dt::dword(), "SectionAlignment").add(dt::dword(), "FileAlignment");
  for (const char* name : {"MajorOperatingSystemVersion", "MinorOperatingSystemVersion", "MajorImageVersion", "MinorImageVersion", "MajorSubsystemVersion",
                           "MinorSubsystemVersion"}) {
    optional->add(dt::word(), name);
  }
  optional->add(dt::dword(), "Win32VersionValue").add(dt::dword(), "SizeOfImage").add(dt::dword(), "SizeOfHeaders").add(dt::dword(), "CheckSum");
  optional->add(dt::word(), "Subsystem").add(dt::word(), "DllCharacteristics");
  for (const char* name : {"SizeOfStackReserve", "SizeOfStackCommit", "SizeOfHeapReserve", "SizeOfHeapCommit"}) {
    optional->add(o.is_64bit() ? dt::qword() : dt::dword(), name);
  }
  optional->add(dt::dword(), "LoaderFlags").add(dt::dword(), "NumberOfRvaAndSizes");
  optional->add(Type::array(directory, o.number_of_rva_and_sizes), "DataDirectory");

  auto t = Type::structure({"PE"}, nt.name());
  t->add(Type::array(dt::ascii(), 4), "Signature").add(file, "FileHeader").add(optional, "OptionalHeader");
  return t;
}

/// SectionHeader.toDataType: its Misc union and SectionFlags enum in /PE.
TypePtr section_header_type() {
  auto misc = Type::union_type({"PE"}, "Misc");
  misc->add(dt::dword(), "PhysicalAddress").add(dt::dword(), "VirtualSize");
  auto flags = Type::enumeration({"PE"}, "SectionFlags", 4);
  const std::pair<const char*, std::uint32_t> masks[] = {
      {"IMAGE_SCN_TYPE_NO_PAD", 0x00000008},      {"IMAGE_SCN_RESERVED_0001", 0x00000010},  {"IMAGE_SCN_CNT_CODE", 0x00000020},
      {"IMAGE_SCN_CNT_INITIALIZED_DATA", 0x00000040}, {"IMAGE_SCN_CNT_UNINITIALIZED_DATA", 0x00000080}, {"IMAGE_SCN_LNK_OTHER", 0x00000100},
      {"IMAGE_SCN_LNK_INFO", 0x00000200},         {"IMAGE_SCN_RESERVED_0040", 0x00000400},  {"IMAGE_SCN_LNK_REMOVE", 0x00000800},
      {"IMAGE_SCN_LNK_COMDAT", 0x00001000},       {"IMAGE_SCN_GPREL", 0x00008000},          {"IMAGE_SCN_MEM_PURGEABLE", 0x00020000},
      {"IMAGE_SCN_MEM_16BIT", 0x00020000},        {"IMAGE_SCN_MEM_LOCKED", 0x00040000},     {"IMAGE_SCN_MEM_PRELOAD", 0x00080000},
      {"IMAGE_SCN_ALIGN_1BYTES", 0x00100000},     {"IMAGE_SCN_ALIGN_2BYTES", 0x00200000},   {"IMAGE_SCN_ALIGN_4BYTES", 0x00300000},
      {"IMAGE_SCN_ALIGN_8BYTES", 0x00400000},     {"IMAGE_SCN_ALIGN_16BYTES", 0x00500000},  {"IMAGE_SCN_ALIGN_32BYTES", 0x00600000},
      {"IMAGE_SCN_ALIGN_64BYTES", 0x00700000},    {"IMAGE_SCN_ALIGN_128BYTES", 0x00800000}, {"IMAGE_SCN_ALIGN_256BYTES", 0x00900000},
      {"IMAGE_SCN_ALIGN_512BYTES", 0x00A00000},   {"IMAGE_SCN_ALIGN_1024BYTES", 0x00B00000}, {"IMAGE_SCN_ALIGN_2048BYTES", 0x00C00000},
      {"IMAGE_SCN_ALIGN_4096BYTES", 0x00D00000},  {"IMAGE_SCN_ALIGN_8192BYTES", 0x00E00000}, {"IMAGE_SCN_LNK_NRELOC_OVFL", 0x01000000},
      {"IMAGE_SCN_MEM_DISCARDABLE", 0x02000000},  {"IMAGE_SCN_MEM_NOT_CACHED", 0x04000000}, {"IMAGE_SCN_MEM_NOT_PAGED", 0x08000000},
      {"IMAGE_SCN_MEM_SHARED", 0x10000000},       {"IMAGE_SCN_MEM_EXECUTE", 0x20000000},    {"IMAGE_SCN_MEM_READ", 0x40000000},
      {"IMAGE_SCN_MEM_WRITE", 0x80000000}};
  for (const auto& [name, mask] : masks) flags->value(name, mask);
  auto t = Type::structure({"PE"}, "IMAGE_SECTION_HEADER");
  t->add(Type::array(dt::ascii(), 8), "Name").add(misc, "Misc").add(Type::builtin("ImageBaseOffset32"), "VirtualAddress");
  for (const char* name : {"SizeOfRawData", "PointerToRawData", "PointerToRelocations", "PointerToLinenumbers"}) t->add(dt::dword(), name);
  t->add(dt::word(), "NumberOfRelocations").add(dt::word(), "NumberOfLinenumbers").add(flags, "Characteristics");
  return t;
}

/// SectionHeader.toString.
std::string section_text(const pe::SectionHeader& s) {
  std::string out = "Section Header:\n";
  out += "\tname:                 " + s.name + "\n";
  out += "\tphysicalAddress:      " + int_hex(s.virtual_size) + "\n";  // the union's other half
  out += "\tvirtualSize:          " + int_hex(s.virtual_size) + "\n";
  out += "\tvirtualAddress:       " + int_hex(s.virtual_address) + "\n";
  out += "\tsizeOfRawData:        " + int_hex(s.size_of_raw_data) + "\n";
  out += "\tpointerToRawData:     " + int_hex(s.pointer_to_raw_data) + "\n";
  out += "\tpointerToRelocations: " + int_hex(s.pointer_to_relocations) + "\n";
  out += "\tpointerToLinenumbers: " + int_hex(s.pointer_to_linenumbers) + "\n";
  out += "\tnumberOfRelocations:  " + int_hex(s.number_of_relocations) + "\n";
  out += "\tnumberOfLinenumbers:  " + int_hex(s.number_of_linenumbers) + "\n";
  out += "\tcharacteristics:      " + int_hex(s.characteristics) + "\n";
  return out;
}

/// DebugCOFFSymbol.getStorageClassAsString.
std::string storage_class_text(std::int8_t storage_class) {
  switch (storage_class) {
    case -1: return "END_OF_FUNCTION";
    case 0: return "NULL";
    case 1: return "AUTOMATIC";
    case 2: return "EXTERNAL";
    case 3: return "STATIC";
    case 4: return "REGISTER";
    case 5: return "EXTERNAL_DEF";
    case 6: return "LABEL";
    case 7: return "UNDEFINED_LABEL";
    case 8: return "MEMBER_OF_STRUCT";
    case 9: return "ARGUMENT";
    case 10: return "STRUCT_TAG";
    case 11: return "MEMBER_OF_UNION";
    case 12: return "UNION_TAG";
    case 13: return "TYPE_DEFINITION";
    case 14: return "UNDEFINED_STATIC";
    case 15: return "ENUM_TAG";
    case 16: return "MEMBER_OF_ENUM";
    case 17: return "REGISTER_PARAM";
    case 18: return "BIT_FIELD";
    case 68: return "FAR_EXTERNAL";
    case 100: return "BLOCK";
    case 101: return "FUNCTION";
    case 102: return "END_OF_STRUCT";
    case 103: return "FILE";
    case 104: return "SECTION";
    case 105: return "WEAK_EXTERNAL";
    default: break;
  }
  return "STORAGE_CLASS_" + int_hex(storage_class & 0xff);
}

// --- the data directories' binary-layout markup (DataDirectory.markup with isBinary true) --------

constexpr std::string_view kMemoryAccess = "ghidra.program.model.mem.MemoryAccessException";
constexpr std::string_view kIllegalArgumentEx = "java.lang.IllegalArgumentException";
constexpr std::string_view kNullPointer = "java.lang.NullPointerException";
constexpr std::string_view kIndexOutOfBounds = "java.lang.ArrayIndexOutOfBoundsException";
constexpr std::string_view kCodeUnitInsertionEx = "ghidra.program.model.util.CodeUnitInsertionException";

/// What every directory's markup works with.
struct Markup {
  Flat& api;
  MessageLog& log;
  const pe::DataDirectories& dirs;
  const pe::DataDirectory& dir;
  const pe::NtHeader& nt;

  [[nodiscard]] bool wide() const { return nt.optional.is_64bit(); }
  [[nodiscard]] bool in_memory(Address a) { return api.model().memory().contains(a); }

  /// DataDirectory.va(long, true): the file offset an RVA's at, or the RVA itself where none is
  /// and the directory's own RVA isn't 0 (-1 otherwise).
  [[nodiscard]] std::int64_t va(std::int64_t rva) const {
    const std::int64_t ptr = nt.rva_to_pointer(rva);
    if (ptr < 0 && dir.virtual_address > 0) return rva;
    return ptr;
  }
  /// space.getAddress(va(rva)).
  [[nodiscard]] Address at_va(std::int64_t rva) const { return api.to_addr(va(rva)); }

  /// DataDirectory.createDirectoryBookmark.
  void bookmark(Address a) { api.set_bookmark(a, "Info", "PE Header", pe::directory_name(dir.kind)); }
  /// DataDirectory.setPlateComment, setEolComment: Listing.setComment at the address itself.
  void plate(Address a, std::string text) { api.set_comment_at(a, edit::CommentKind::Plate, std::move(text)); }
  void eol(Address a, std::string text) { api.set_comment_at(a, edit::CommentKind::Eol, std::move(text)); }

  /// PeUtils.createData: data of an equivalent type there stays (as does a pointer where a
  /// pointer of the same length is asked for); else Listing.createData, a refusal logged.
  std::optional<Data> create(Address a, const TypePtr& t) {
    if (const auto here = api.data_at(a); here && is_pointer_type(*t)) {
      const auto& data = api.model().defined_data();
      if (const auto it = data.find(a); it != data.end() && program::is_pointer(api.model().types(), it->second.type) &&
                                         here->length == t->length(api.program().pointer_size())) {
        return here;
      }
    }
    try {
      return api.create_data(a, t);
    } catch (const JavaException& e) {
      if (e.is(kCodeUnitInsertionEx)) {
        log.append("[" + api.program().name() + "]: failed to create " + t->type_name() + " at " + program::ghidra_address_string(a) + ": " + e.message_text());
      } else {
        log.append(e.message_text());
      }
    }
    return std::nullopt;
  }
  /// createTerminatedString.
  void terminated_string(Address a) { (void)create(a, Type::builtin("TerminatedCString")); }

  [[nodiscard]] static bool is_pointer_type(const Type& t) {
    return t.kind == Type::Kind::Builtin && (t.name == "pointer" || t.name == "pointer32" || t.name == "pointer64");
  }

  /// Data.getValue as an Address, of data at `a` that holds one (a pointer, an image base offset);
  /// none for anything else (Listing.getDataAt's undefined data has a Scalar).
  [[nodiscard]] std::optional<Address> address_value(Address a) {
    const auto& data = api.model().defined_data();
    const auto it = data.find(a);
    if (it == data.end()) return std::nullopt;
    const program::DataTypeManager& types = api.model().types();
    if (!program::is_pointer(types, it->second.type) && !program::is_image_base_offset(types, it->second.type)) return std::nullopt;
    return program::pointer_value(api.program(), types, api.model().data_settings(), it->second);
  }
  /// Whether the data at `a` is an ImageBaseOffset32 (getDataType() instanceof IBO32DataType).
  [[nodiscard]] bool ibo32_at(Address a) { return api.model().data_type_at(a) == std::optional<std::string>("ImageBaseOffset32"); }

  /// Data.addOperandReference(0, to, DATA, IMPORTED), then each of operand 0's references made
  /// not primary (an equal one already there is kept, its source with it).
  void imported_reference(Address from, Address to) {
    api.add_memory_reference(from, to, "DATA", api.editor().imported_source(), 0);
    api.must([&]() -> Result<void> { return api.editor().set_reference_primary(from, to, 0, false); }, kIllegalArgumentEx);
  }

  /// AbstractProgramLoader.markAsFunction(program, null, a): a function of the one address unless
  /// one's there; defined data there is createFunction's IllegalArgumentException, which isn't
  /// caught; its InvalidInputException and OverlappingFunctionException are.
  void mark_as_function(Address a) {
    if (api.model().function_at(a) != nullptr) return;
    if (const auto unit = api.model().defined_unit(a); unit && !unit->instruction && unit->first == a) {
      throw JavaException(std::string(kIllegalArgumentEx), "Function entryPoint may not be created on defined data");
    }
    (void)api.change([&]() -> Result<void> {
      auto made = api.editor().create_function(a, {{a, a}}, "", 0, api.editor().imported_source());
      if (!made) return std::unexpected(made.error());
      return {};
    });
  }
};

/// PeUtils.getMarkupAddress(program, true, nt, offset): the RVA's file offset; the RVA itself where
/// none is (Msg.error's "Invalid RVA").
Address markup_address(Flat& api, const pe::NtHeader& nt, std::int32_t offset) {
  const std::int32_t ptr = pe::rva_to_pointer32(nt, offset);
  if (ptr < 0 && offset > 0) return api.to_addr(offset);
  return api.to_addr(ptr);
}

TypePtr ibo32() { return Type::builtin("ImageBaseOffset32"); }

/// ExportDataDirectory.markup. In a Raw Binary the image base is 0, so the image base offsets'
/// references, and the names' strings laid down where they point, are at their RVAs, not where
/// the bytes are: Java's, kept.
void markup_exports(Markup& m) {
  const Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  const pe::ExportDirectory& e = *m.dirs.exports;
  auto t = Type::structure({"PE"}, "IMAGE_DIRECTORY_ENTRY_EXPORT");
  t->add(dt::dword(), "Characteristics").add(dt::dword(), "TimeDateStamp").add(dt::word(), "MajorVersion").add(dt::word(), "MinorVersion");
  t->add(ibo32(), "Name").add(dt::dword(), "Base").add(dt::dword(), "NumberOfFunctions").add(dt::dword(), "NumberOfNames");
  t->add(ibo32(), "AddressOfFunctions").add(ibo32(), "AddressOfNames").add(ibo32(), "AddressOfNameOrdinals");
  (void)m.create(addr, t);
  if (e.name > 0) {
    const Address name = m.at_va(e.name);
    m.terminated_string(name);
    m.plate(name, "Export Library Name");
  }
  std::int64_t functions = m.va(e.address_of_functions), names = m.va(e.address_of_names), ordinals = m.va(e.address_of_name_ordinals);
  for (std::int32_t i = 0; i < e.number_of_functions; ++i, functions += 4) {
    if (m.api.canceled()) break;
    const Address a = m.api.to_addr(functions);
    if (i == 0) m.plate(a, "Export Function Pointers");
    (void)m.create(a, ibo32());
    const auto to = m.address_value(a);
    if (!to) break;  // "Invalid or missing function"
    m.imported_reference(a, *to);
  }
  for (std::int32_t i = 0; i < e.number_of_names; ++i, ordinals += 2) {
    if (m.api.canceled()) break;
    const Address a = m.api.to_addr(ordinals);
    if (i == 0) m.plate(a, "Export Ordinal Values");
    (void)m.create(a, dt::word());
  }
  for (std::int32_t i = 0; i < e.number_of_names; ++i, names += 4) {
    if (m.api.canceled()) break;
    const Address a = m.api.to_addr(names);
    if (i == 0) m.plate(a, "Export Name Pointers");
    (void)m.create(a, ibo32());
    if (!m.ibo32_at(a)) break;  // "Invalid or missing data"
    const auto to = m.address_value(a);
    if (!to) throw JavaException(std::string(kNullPointer), std::nullopt);
    m.imported_reference(a, *to);
    m.terminated_string(*to);
  }
}

/// ImportDataDirectory.markup: the descriptors as five dwords each, each library's name, its
/// thunks (the name table's with their IMAGE_IMPORT_BY_NAME, the address table's where nonzero)
/// as dwords or qwords. A library whose name starts with the program's ("import of local
/// exports") has its name table's slots overwritten with its exports' addresses, as Java does.
void markup_imports(Markup& m) {
  Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  const TypePtr slot = m.wide() ? dt::qword() : dt::dword();
  const std::string& program_name = m.api.program().name();
  const pe::DataDirectory* exports = nullptr;  // exportDirectory: set by the first local library
  bool local_seen = false;
  for (const pe::ImportDescriptor& d : m.dirs.imports) {
    if (m.api.canceled()) break;
    m.plate(addr, "IMAGE_IMPORT_DESCRIPTOR");
    for (int j = 0; j < 5; ++j) {
      (void)m.create(addr, dt::dword());
      addr = Flat::add(addr, 4);
    }
    if (d.name == 0 && d.time_date_stamp == 0) continue;
    const bool local = d.dll && d.dll->starts_with(program_name);
    if (local) {
      exports = m.dirs.at(pe::Dir::Export);
      local_seen = true;
    }
    const Address name = m.at_va(d.name);
    m.plate(name, "IMAGE_IMPORT_DESCRIPTOR - DLL NAME");
    m.terminated_string(name);
    std::int32_t intptr = d.original_first_thunk != 0 ? d.original_first_thunk : d.first_thunk;
    std::int32_t iatptr = d.first_thunk;
    for (std::size_t j = 0; j < d.name_thunks.size(); ++j) {
      if (m.api.canceled()) break;
      const pe::ThunkData& thunk = d.name_thunks[j];
      try {
        // markupINT: a pointer only where the tables are one and it isn't binary, so never here.
        const Address name_slot = m.at_va(intptr);
        m.eol(name_slot, thunk.struct_name());
        (void)m.create(name_slot, slot);
        // markupIAT.
        const Address address_slot = m.at_va(iatptr);
        if (m.api.get_int(address_slot) != 0) (void)m.create(address_slot, slot);
      } catch (const JavaException& e) {
        if (!e.is(kMemoryAccess)) throw;
        break;  // "Invalid memory access for iaptr"
      }
      if (local) {
        // The import-of-export hack: getExports()[j]'s address written over the name slot.
        if (!local_seen || exports == nullptr || !m.dirs.exports) throw JavaException(std::string(kNullPointer), std::nullopt);
        const std::vector<pe::ExportInfo>& list = m.dirs.exports->exports;
        if (j >= list.size()) {
          throw JavaException(std::string(kIndexOutOfBounds), "Index " + std::to_string(j) + " out of bounds for length " + std::to_string(list.size()));
        }
        const std::uint64_t value = list[j].address;
        const std::int64_t where = m.va(intptr);
        std::vector<std::byte> bytes(m.wide() ? 8 : 4);
        for (std::size_t b = 0; b < bytes.size(); ++b) bytes[b] = static_cast<std::byte>((value >> (8 * b)) & 0xff);  // little-endian, as conv's
        // getImageBase().getAddress(Long.toHexString(...)): what isn't an address is warned of.
        if (where >= 0 && static_cast<std::uint64_t>(where) <= m.api.program().image_base().space->max_offset()) {
          const Address target{m.api.program().image_base().space, static_cast<std::uint64_t>(where)};
          if (auto e = m.api.change([&]() -> Result<void> { return m.api.editor().write_bytes(target, bytes, m.api.model()); })) {
            throw JavaException(std::string(kMemoryAccess), e->message);
          }
        }
      }
      intptr = static_cast<std::int32_t>(static_cast<std::uint32_t>(intptr) + static_cast<std::uint32_t>(thunk.size()));
      iatptr = static_cast<std::int32_t>(static_cast<std::uint32_t>(iatptr) + static_cast<std::uint32_t>(thunk.size()));
      if (!thunk.ordinal() && thunk.by_name) {
        const Address ibn = m.at_va(static_cast<std::int64_t>(thunk.value));
        m.plate(ibn, "IMAGE_IMPORT_BY_NAME");
        (void)m.create(ibn, dt::word());
        m.terminated_string(Flat::add(ibn, 2));
      }
    }
  }
}

/// ExceptionDataDirectory.markup: each entry's structure, and an x86 entry's function and unwind
/// information where its image base offsets say: in a Raw Binary, at the RVAs (Java's).
void markup_exceptions(Markup& m) {
  Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  const pe::ExceptionDirectory& e = *m.dirs.exceptions;
  const Address image_base = m.api.program().image_base();
  if (e.entries == pe::ExceptionDirectory::Entries::X86) {
    auto t = Type::structure({"PE"}, "_IMAGE_RUNTIME_FUNCTION_ENTRY");
    t->add(ibo32(), "BeginAddress").add(dt::dword(), "EndAddress", "Apply ImageBaseOffset32 to see reference").add(ibo32(), "UnwindInfoAddressOrData");
    for (const pe::RuntimeFunction& f : e.x86) {
      (void)m.create(addr, t);
      if (f.begin != 0 && (f.unwind == 0 || !f.chained)) m.mark_as_function(Flat::add(image_base, f.begin));
      if (f.unwind != 0) (void)m.create(Flat::add(image_base, f.unwind), Type::builtin("PEx64_UnwindInfo"));
      addr = Flat::add(addr, 12);
    }
  } else if (e.entries == pe::ExceptionDirectory::Entries::Arm) {
    // Packed, the packed unwind data's bit-fields over a dword; their markup does nothing more.
    auto info = Type::structure({"PE"}, "_IMAGE_RUNTIME_FUNCTION_ENTRY");
    info->packing = 0;
    info->add(ibo32(), "BeginAddress").add(ibo32(), "ExceptionInfo");
    auto packed = Type::structure({"PE"}, "_IMAGE_RUNTIME_FUNCTION_ENTRY_2");
    packed->packing = 0;
    packed->add(ibo32(), "BeginAddress");
    for (const auto& [bits, name] : std::initializer_list<std::pair<int, const char*>>{
             {2, "Flag"}, {11, "FunctionLength"}, {2, "Ret"}, {1, "H"}, {3, "Reg"}, {1, "R"}, {1, "L"}, {1, "C"}, {10, "StackAdjust"}}) {
      packed->add_bits(dt::dword(), bits, name);
    }
    for (const pe::ArmRuntimeFunction& f : e.arm) {
      (void)m.create(addr, f.exception_info() ? TypePtr(info) : TypePtr(packed));
      addr = Flat::add(addr, 8);
    }
  }
}

/// SecurityDataDirectory.markup: its address a file offset, used as it is (no memory check), the
/// code unit there cleared and each certificate laid down by Listing.createData, which throws.
void markup_security(Markup& m) {
  Address addr = m.api.to_addr(m.dir.virtual_address);
  m.bookmark(addr);
  m.api.clear_listing(addr, addr);
  for (const pe::SecurityCertificate& c : m.dirs.certificates) {
    auto t = Type::structure({"PE"}, "WIN_CERTIFICATE_" + std::to_string(c.length));
    t->add(dt::dword(), "dwLength").add(dt::word(), "wRevision").add(dt::word(), "wCertificateType", c.type_text());
    if (c.data_length > 0) t->add(Type::array(dt::byte(), c.data_length), "bCertificate");
    const Data d = m.api.create_data(addr, t);
    addr = Flat::add(addr, d.length);
  }
}

/// BaseRelocationDataDirectory.markup: each block's header, then its entries as words.
void markup_relocations(Markup& m) {
  Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  auto t = Type::structure({"PE"}, "IMAGE_BASE_RELOCATION");
  t->add(dt::dword(), "VirtualAddress").add(dt::dword(), "SizeOfBlock");
  for (const pe::BaseRelocation& b : m.dirs.relocations) {
    if (m.api.canceled()) return;
    (void)m.create(addr, t);
    Address entry = Flat::add(addr, t->length());
    for (std::size_t i = 0; i < b.type_offsets.size(); ++i) {
      if (m.api.canceled()) return;
      (void)m.create(entry, dt::word());
      entry = Flat::add(entry, 2);
    }
    addr = Flat::add(addr, b.size_of_block);
  }
}

/// DebugDataDirectory.markup: each directory, its data given the "Debug Data" fragment, then the
/// last Misc and CodeView directories' data.
void markup_debug(Markup& m) {
  Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  const pe::DebugInfo& info = *m.dirs.debug;
  // getDataAddress(dd, true, ...): the pointer to its raw data, if that passes checkPointer.
  const auto data_address = [&](const pe::DebugDirectory& dd) -> std::optional<Address> {
    const std::int64_t ptr = dd.pointer_to_raw_data;
    if (ptr != 0 && !pe::java_check_pointer(m.nt, ptr)) return std::nullopt;  // "Invalid pointer"
    if (ptr == 0) return std::nullopt;
    return m.api.to_addr(ptr);
  };
  auto t = Type::structure({"PE"}, "IMAGE_DEBUG_DIRECTORY");
  t->add(dt::dword(), "Characteristics").add(dt::dword(), "TimeDateStamp").add(dt::word(), "MajorVersion").add(dt::word(), "MinorVersion");
  t->add(dt::dword(), "Type").add(dt::dword(), "SizeOfData").add(dt::dword(), "AddressOfRawData").add(dt::dword(), "PointerToRawData");
  for (const pe::DebugDirectory& dd : info.directories) {
    (void)m.create(addr, t);
    addr = Flat::add(addr, 28);
    if (const auto data = data_address(dd)) {
      // DataDirectory.createFragment(program, name, start, end): end not included, and what it
      // throws its own false; the end's add is outside it.
      const Address end = Flat::add(*data, dd.size_of_data);
      bool made = true;
      try {
        m.api.create_fragment(std::nullopt, "Debug Data", *data, Flat::subtract(end, *data));
      } catch (const JavaException&) {
        made = false;
      }
      if (!made) m.log.append("Unable to create fragment: Debug Data");
    }
  }
  // markupDebigMisc.
  if (info.misc) {
    if (const auto data = data_address(info.misc->dir)) {
      m.plate(*data, "Misc Debug Info");
      const char* text = info.misc->unicode ? "unicode" : "string";
      const int length = info.misc->length - 12;
      // Structure.add of a dynamic type with no length throws, out of the markup.
      if (length <= 0) throw JavaException(std::string(kIllegalArgumentEx), std::string("Positive length must be specified for ") + text + " component");
      auto misc = Type::structure({}, "IMAGE_DEBUG_MISC");
      misc->add(dt::dword(), "DataType", "type of misc data, see defines").add(dt::dword(), "Length", "total length of record, rounded to four byte multiple");
      misc->add(dt::byte(), "Unicode", "TRUE if data is unicode string").add(Type::array(dt::byte(), 3), "Reserved[3]");
      misc->add(Type::builtin(text), "Data[]", "Actual data", length);
      (void)m.create(*data, misc);
    }
  }
  // markupDebugCodeView.
  if (info.code_view && info.code_view->pdb) {
    if (const auto data = data_address(info.code_view->dir)) {
      const pe::PdbInfo& pdb = *info.code_view->pdb;
      m.plate(*data, pdb.dot_net ? ".NET PDB Info" : "CodeView PDB Info");
      auto p = Type::structure({"PDB"}, pdb.dot_net ? "DotNetPdbInfo" : "PdbInfo");
      p->add(dt::string(), "signature", {}, pdb.magic_length);
      if (pdb.dot_net) {
        p->add(Type::builtin("GUID"), "guid");
      } else {
        p->add(dt::dword(), "offset").add(dt::dword(), "sig");
      }
      p->add(dt::dword(), "age");
      if (pdb.path_length > 0) p->add(dt::string(), "pdbpath", {}, static_cast<int>(pdb.path_length));
      (void)m.create(*data, p);
    }
  }
}

/// ArchitectureDataDirectory.markup: its structure, a string of its size.
void markup_architecture(Markup& m) {
  const Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  auto t = Type::structure({"PE"}, "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE");
  if (m.dir.size > 0) t->add(dt::string(), "Copyright", {}, m.dir.size);
  (void)m.create(addr, t);
}

/// GlobalPointerDataDirectory.markup and ImportAddressTableDataDirectory.markup: the bookmark.
void markup_bookmark_only(Markup& m) {
  const Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (m.in_memory(addr)) m.bookmark(addr);
}

/// TLSDataDirectory.markup: the directory (TLSDirectory names its structure IMAGE_THUNK_DATA32 or
/// 64), the callbacks' pointers (up to 20) and the index labeled where their VAs say, which in a
/// Raw Binary is past what's loaded: Java's, kept (the label goes there all the same).
void markup_tls(Markup& m) {
  const Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  const pe::TlsDirectory& tls = *m.dirs.tls;
  const TypePtr field = tls.wide ? dt::qword() : dt::dword();
  auto t = Type::structure({"PE"}, tls.wide ? "IMAGE_THUNK_DATA64" : "IMAGE_THUNK_DATA32");
  for (const char* name : {"StartAddressOfRawData", "EndAddressOfRawData", "AddressOfIndex", "AddressOfCallBacks"}) t->add(field, name);
  t->add(dt::dword(), "SizeOfZeroFill").add(dt::dword(), "Characteristics");
  (void)m.create(addr, t);
  const program::Program& p = m.api.program();
  if (tls.address_of_callbacks != 0) {
    const int size = p.pointer_size();  // PointerDataType.dataType.clone(dtm)
    try {
      for (int i = 0; i < 20; ++i) {  // "cap # of TLS callbacks as a precaution"
        const Address slot = m.api.to_addr(static_cast<std::int64_t>(tls.address_of_callbacks + static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(size)));
        // PointerDataType.getAddressValue over memory: none where the bytes aren't there.
        const std::vector<std::uint8_t> bytes = m.api.model().bytes(slot, size);
        if (static_cast<int>(bytes.size()) != size) break;
        std::uint64_t value = 0;
        for (int b = 0; b < size; ++b) value |= std::uint64_t{bytes[static_cast<std::size_t>(p.big_endian() ? size - 1 - b : b)]} << (8 * b);
        const std::optional<Address> target = program::pointer_address(p, slot, value, size);
        if (!target || target->offset == 0) break;
        (void)m.create(slot, Type::builtin("pointer"));
        (void)m.api.create_label(*target, "tls_callback_" + std::to_string(i), false, m.api.editor().imported_source());
        m.api.must([&]() -> Result<void> { return m.api.editor().add_entry_point(*target); }, kIllegalArgumentEx);
      }
    } catch (const JavaException& e) {
      if (!e.is("ghidra.util.exception.InvalidInputException")) throw;
      m.log.append("TLS> Failed to markup TLS callback functions: " + e.message_text());
    }
  }
  if (tls.address_of_index != 0) {
    const Address index = m.api.to_addr(static_cast<std::int64_t>(tls.address_of_index));
    try {
      (void)m.api.create_label(index, "_tls_index", false, m.api.editor().imported_source());
    } catch (const JavaException& e) {
      if (!e.is("ghidra.util.exception.InvalidInputException")) throw;
      m.log.append("TLS> Failed to markup TLS index: " + e.message_text());
    }
  }
}

/// BoundImportDataDirectory.markup: each descriptor (its forwarders' structures unnamed in it),
/// its module's name from the directory's offset as buildNameHash rewrote it, then an empty
/// terminating descriptor.
void markup_bound_imports(Markup& m) {
  Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  auto forwarder = Type::structure({"PE"}, "IMAGE_BOUND_FORWARDER_REF");
  forwarder->add(dt::dword(), "TimeDateStamp").add(dt::word(), "OffsetModuleName").add(dt::word(), "Reserved");
  const auto descriptor_type = [&](std::size_t forwarders) {
    auto t = Type::structure({"PE"}, "IMAGE_BOUND_IMPORT_DESCRIPTOR_" + std::to_string(forwarders));
    t->add(dt::dword(), "TimeDateStamp").add(dt::word(), "OffsetModuleName").add(dt::word(), "NumberOfModuleForwarderRefs");
    for (std::size_t i = 0; i < forwarders; ++i) t->add(forwarder, "");
    return t;
  };
  for (const pe::BoundImportDescriptor& b : m.dirs.bound_imports) {
    if (m.api.canceled()) return;
    const auto t = descriptor_type(b.forwarders.size());
    (void)m.create(addr, t);
    addr = Flat::add(addr, t->length());
    const std::int32_t name = static_cast<std::int32_t>(static_cast<std::uint32_t>(b.offset_module_name) + static_cast<std::uint32_t>(m.dir.virtual_address));
    m.terminated_string(m.at_va(name));
  }
  (void)m.create(addr, descriptor_type(0));
}

/// DelayImportDataDirectory.markup: each descriptor labeled with its address, then (if it's the
/// descriptor's data there) its DLL's name, its tables labeled and their thunks laid down, and its
/// names' IMAGE_IMPORT_BY_NAME. Data there that isn't it leaves the next descriptor at the same
/// place, as Java's continue does. Its IMAGE_IMPORT_BY_NAMEs come from a HashMap keyed by
/// identity, so in no order of Java's: the name table's.
void markup_delay_imports(Markup& m) {
  Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  const bool wide = m.wide();
  const std::uint64_t image_base = m.nt.optional.image_base;
  auto t = Type::structure({"PE"}, "ImgDelayDescr");
  t->add(dt::dword(), "grAttrs");
  for (const char* name : {"szName", "phmod", "pIAT", "pINT", "pBoundIAT", "pUnloadIAT"}) t->add(ibo32(), name);
  t->add(dt::dword(), "dwTimeStamp");
  // SymbolUtilities.getAddressAppendedName; createSymbol drops what createLabel throws.
  const auto label = [&](Address a, const std::string& name) {
    std::string text = long_hex(static_cast<std::int64_t>(a.offset));
    const auto digits = static_cast<std::size_t>(std::min(8, a.space->bits / 4));
    if (text.size() < digits) text.insert(0, digits - text.size(), '0');
    try {
      (void)m.api.create_label(a, name + "@" + text, false, m.api.editor().imported_source());
    } catch (const JavaException&) {
    }
  };
  for (const pe::DelayImportDescriptor& d : m.dirs.delay_imports) {
    if (m.api.canceled()) return;
    const auto made = m.create(addr, t);
    label(addr, "ImgDelayDescr");
    if (!made) continue;  // getDataAt isn't the descriptor's: "Unexpected data"
    // addr(space, true, descriptor, a): a VA made an RVA first.
    const auto at = [&](std::uint64_t a) { return m.at_va(static_cast<std::int64_t>(d.using_rva() ? a : a - image_base)); };
    m.terminated_string(at(d.name));
    const Address handle = at(d.module_handle);
    label(handle, "ImgDelayDescr_Module_Handle");
    const auto thunks = [&](std::uint64_t table, const std::vector<pe::ThunkData>& list, bool iat) {
      std::int64_t p = m.va(static_cast<std::int64_t>(table));
      if (!d.using_rva()) p = static_cast<std::int64_t>(static_cast<std::uint64_t>(p) - image_base);
      for (const pe::ThunkData& th : list) {
        if (m.api.canceled()) return;
        const TypePtr type = th.ordinal() || th.value == 0 ? (wide ? dt::qword() : dt::dword())
                             : iat                         ? Type::builtin(wide ? "pointer64" : "pointer32")
                                                           : Type::builtin(wide ? "ImageBaseOffset64" : "ImageBaseOffset32");
        const Address a = m.api.to_addr(p);
        (void)m.create(a, type);
        m.eol(a, th.struct_name());
        p += th.size();
      }
    };
    label(at(d.iat), "ImgDelayDescr_IAT");
    thunks(d.iat, d.iat_thunks, true);
    label(at(d.int_table), "ImgDelayDescr_INT");
    thunks(d.int_table, d.int_thunks, false);
    if (d.bound_iat != 0) {
      label(at(d.bound_iat), "ImgDelayDescr_Bound_IAT");
      thunks(d.bound_iat, d.bound_iat_thunks, false);
    }
    if (d.unload_iat != 0) {
      label(at(d.unload_iat), "ImgDelayDescr_Unload_IAT");
      thunks(d.unload_iat, d.unload_iat_thunks, false);
    }
    for (const pe::ThunkData& th : d.int_thunks) {
      if (!th.by_name) continue;
      std::int64_t p = m.va(static_cast<std::int64_t>(th.value));
      if (!d.using_rva()) p = static_cast<std::int64_t>(static_cast<std::uint64_t>(p) - image_base);
      // ImportByName.toDataType: named for its name's length and NUL.
      const int length = static_cast<int>(std::ranges::count_if(th.by_name->name, [](char c) { return (static_cast<unsigned char>(c) & 0xc0) != 0x80; })) + 1;
      auto ibn = Type::structure({"PE"}, "IMAGE_IMPORT_BY_NAME_" + std::to_string(length));
      ibn->add(dt::word(), "Hint").add(dt::string(), "Name", {}, length);
      (void)m.create(m.api.to_addr(p), ibn);
    }
    addr = Flat::add(addr, 32);
  }
}

/// A MemBuffer over memory from `a` (DumbMemBufferImpl): none where a byte isn't there.
program::ByteAt memory_at(Flat& api, Address a) {
  return [&api, a](std::uint64_t offset) -> std::optional<std::uint8_t> {
    const std::vector<std::uint8_t> b = api.model().bytes(Address{a.space, a.offset + offset}, 1);
    if (b.size() != 1) return std::nullopt;
    return b[0];
  };
}

/// A unicode component's getDefaultValueRepresentation, its 'u' dropped (fixupStringRepForDisplay).
std::string unicode_text(Flat& api, Address a, int length) {
  const std::vector<std::uint8_t> bytes = api.model().bytes(a, length);
  const auto r = program::render_string_bytes(bytes, "UTF-16", "FIXED_LEN", api.program().big_endian());
  std::string s = r ? r->representation : std::string();
  if (s.starts_with("u\"") || s.starts_with("U\"")) s.erase(0, 1);
  return s;
}

/// What Java throws out of the resources' loop (an IOException, a RuntimeException), ending it.
struct ResourceFailure {
  std::string message;
};

/// setExtraCommentForMenuResource: each item's string, indented by its depth.
std::string menu_comment(Flat& api, Address a) {
  const bool big = api.program().big_endian();
  const auto components = program::menu_components(memory_at(api, a), big);
  if (!components) return "null";
  const program::ByteAt bytes = memory_at(api, a);
  const auto s16 = [&](int offset) {
    const auto x = bytes(static_cast<std::uint64_t>(offset)), y = bytes(static_cast<std::uint64_t>(offset) + 1);
    if (!x || !y) throw ResourceFailure{"MemoryAccessException"};
    return static_cast<std::int16_t>(big ? (*x << 8) | *y : *x | (*y << 8));
  };
  std::string comment;
  std::int16_t option = 0;
  std::vector<std::int16_t> parents{0};
  for (std::size_t i = 0; i < components->size(); ++i) {
    const program::DynamicComponent& c = (*components)[i];
    if (c.type_name == "word") {
      option = s16(c.offset);
      if ((option & 0x10) == 0) ++i;  // the mtID
    }
    if (c.type_name != "unicode") continue;
    const std::size_t depth = parents.size() - 1;
    comment += depth == 0 ? std::string("\n") : std::string(2 * depth, ' ');
    std::string text = unicode_text(api, Flat::add(a, c.offset), c.length);
    std::erase(text, '"');
    comment += text.empty() ? std::string("-------------------\n") : text + "\n";
    if ((option & 0x10) != 0) {
      parents.push_back(option);
    } else if ((option & 0x80) != 0) {
      std::int16_t parent = 0;
      do {
        if (parents.empty()) throw ResourceFailure{"EmptyStackException"};
        parent = parents.back();
        parents.pop_back();
      } while ((parent & 0x80) != 0);
    }
  }
  return comment;
}

/// setExtraCommentForDialogResource: a DLGTEMPLATE's menu, class, title and font, then its items.
std::string dialog_comment(Flat& api, Address a) {
  const bool big = api.program().big_endian();
  const auto components = program::dialog_components(memory_at(api, a), a.offset, big);
  if (!components || components->empty() || (*components)[0].type_name != "DLGTEMPLATE") return "";
  const program::ByteAt bytes = memory_at(api, a);
  const auto u8 = [&](int offset) {
    const auto b = bytes(static_cast<std::uint64_t>(offset));
    if (!b) throw ResourceFailure{"MemoryAccessException"};
    return *b;
  };
  const auto s16 = [&](int offset) { return static_cast<std::int16_t>(big ? (u8(offset) << 8) | u8(offset + 1) : u8(offset) | (u8(offset + 1) << 8)); };
  // getComponentContaining: none past the last, which Java trips on.
  const auto containing = [&](int offset) -> const program::DynamicComponent& {
    for (const program::DynamicComponent& c : *components) {
      if (offset >= c.offset && offset < c.offset + c.length) return c;
    }
    throw ResourceFailure{"NullPointerException"};
  };
  static constexpr const char* kAfterTemplate[] = {"Menu", "Class", "Title", "Font Size", "Font Name"};
  static constexpr const char* kTemplateType0[] = {"None", "Predefined", "None"};
  static constexpr const char* kAfterItem[] = {"Class", "Title", "Data"};
  static const std::map<int, std::string> kItemTypes = {{0x80, "Button"}, {0x81, "Edit"}, {0x82, "Static"}, {0x83, "List Box"}, {0x84, "Scoll Bar"}, {0x85, "Combo Box"}};
  int offset = 0;
  const program::DynamicComponent* c = &containing(0);
  const int after = (static_cast<std::int8_t>(u8(0)) & 0x40) > 0 ? 5 : 3;
  const int items = s16(8);
  std::string comment = "\nNumber of Items in Dialog: " + std::to_string(items);
  for (int i = 0; i < after; ++i) {
    offset += c->length;
    c = &containing(offset);
    comment += std::string("\n") + kAfterTemplate[i] + ": ";
    if (c->type_name == "short") {
      char buf[16];
      std::snprintf(buf, sizeof buf, "%Xh", static_cast<unsigned>(static_cast<std::uint16_t>(s16(offset))));
      comment += buf;
    }
    if (c->type_name == "short[1]" && s16(offset) == 0 && i < 3) comment += kTemplateType0[i];
    if (c->type_name == "short[2]" && (s16(offset) & 0xffff) == 0xffff) comment += "External Ordinal Number " + std::to_string(s16(offset + 2));
    if (c->type_name == "unicode") comment += unicode_text(api, Flat::add(a, offset), c->length);
  }
  comment += "\n";
  for (int item = 0; item < items;) {
    offset += c->length;
    c = &containing(offset);
    if (c->type_name != "DLGITEMTEMPLATE") continue;
    ++item;
    comment += "\nItem " + std::to_string(item) + ": ";
    for (const char* name : kAfterItem) {
      offset += c->length;
      c = &containing(offset);
      comment += std::string("\n   ") + name + ": ";
      if (c->type_name.starts_with("short[")) {
        const std::int16_t v = s16(offset);
        if (v == 0) {
          comment += "None";
        } else if ((v & 0xffff) == 0xffff) {
          const auto it = kItemTypes.find(s16(offset + 2));
          comment += it != kItemTypes.end() ? it->second : std::string("null");
        } else {
          comment += "Size " + std::to_string(v) + " (see internals of structure)";
        }
      }
      if (c->type_name == "unicode") comment += unicode_text(api, Flat::add(a, offset), c->length);
    }
  }
  return comment;
}

/// ResourceDataDirectory.markupChild: a VS_VERSION_CHILD's structure (named by its data type),
/// its name, and its value or children.
void markup_version_child(Markup& m, const pe::VersionChild& c, Address parent) {
  const Address a = Flat::add(parent, c.relative);
  if (!c.name || !c.data_type) return;  // toDataType's null
  auto t = Type::structure({"PE"}, *c.data_type);
  t->add(dt::word(), "wLength").add(dt::word(), "wValueLength").add(dt::word(), "wType");
  (void)m.create(a, t);
  (void)m.create(Flat::add(a, 6), Type::builtin("TerminatedUnicode"));
  if (c.value && *c.data_type == "StringInfo") {
    (void)m.create(Flat::add(a, c.value_offset()), Type::builtin("TerminatedUnicode"));
  } else if (c.value && *c.data_type == "Var") {
    (void)m.create(Flat::add(a, c.value_offset()), dt::dword());
  } else if (c.children) {
    for (const pe::VersionChild& child : *c.children) {
      if (m.api.canceled()) return;
      markup_version_child(m, child, a);
    }
  }
}

/// ResourceDataDirectory.processVersionInfo: VS_VERSION_INFO read where the resource's RVA points
/// (by the directory's reader), laid down, its children marked up, and its strings set as the
/// program's "PE Property[...]" options by their sorted keys.
void version_info(Markup& m, Address a, const pe::ResourceInfo& info, const formats::ByteProvider& provider) {
  const std::int32_t ptr = pe::rva_to_pointer32(m.nt, info.address);
  if (ptr < 0) return;  // "Invalid RVA"
  pe::VersionInfo v;
  try {
    v = pe::read_version_info(formats::BinaryReader(provider, true), ptr);
  } catch (const formats::IoError& e) {
    throw ResourceFailure{e.what()};
  }
  auto t = Type::structure({"PE"}, "VS_VERSION_INFO");
  t->add(dt::word(), "StructLength").add(dt::word(), "ValueLength").add(dt::word(), "StructType");
  t->add(Type::builtin("unicode"), "Info", {}, (v.info_length + 1) * 2);
  if (v.alignment > 0) t->add(Type::array(dt::byte(), v.alignment), "Padding");
  t->add(dt::dword(), "Signature").add(Type::array(dt::word(), 2), "StructVersion").add(Type::array(dt::word(), 4), "FileVersion");
  t->add(Type::array(dt::word(), 4), "ProductVersion").add(Type::array(dt::dword(), 2), "FileFlagsMask");
  for (const char* name : {"FileFlags", "FileOS", "FileType", "FileSubtype", "FileTimestamp"}) t->add(dt::dword(), name);
  (void)m.create(a, t);
  for (const pe::VersionChild& c : v.children) {
    if (m.api.canceled()) return;
    markup_version_child(m, c, a);
  }
  const auto string_type = compat::Profile::lookup(m.api.program().profile().option_types, "STRING_TYPE");
  for (const auto& [key, value] : v.values) {
    if (m.api.canceled()) return;
    std::string name;  // getPeResourceProperty: "." can't be in an option's name
    for (const char ch : key) name += ch == '.' ? std::string("_dot_") : std::string(1, ch);
    if (!string_type) break;
    (void)m.api.change([&]() -> Result<void> { return m.api.editor().set_option("Program Information", "PE Property[" + name + "]", *string_type, value); });
  }
}

/// ResourceDataDirectory.markupDirectory: a directory, its entries, their data entries and name
/// strings, and their subdirectories, each where the resource base and its offset say.
void markup_resource_directory(Markup& m, const pe::ResourceDirectory& dir, Address a, Address base) {
  auto directory = Type::structure({"PE"}, "IMAGE_RESOURCE_DIRECTORY");
  directory->add(dt::dword(), "Characteristics").add(dt::dword(), "TimeDateStamp").add(dt::word(), "MajorVersion").add(dt::word(), "MinorVersion");
  directory->add(dt::word(), "NumberOfNamedEntries").add(dt::word(), "NumberOfIdEntries");
  (void)m.create(a, directory);
  a = Flat::add(a, 16);
  // ResourceDirectoryEntry.toDataType: unions of a packed structure of bit-fields and the words;
  // the directory's structure and union are left in the root category, as Java leaves them.
  auto name_struct = Type::structure({"PE"}, "IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct");
  name_struct->packing = 0;
  name_struct->add_bits(dt::dword(), 31, "NameOffset").add_bits(dt::dword(), 1, "NameIsString");
  auto name_union = Type::union_type({"PE"}, "IMAGE_RESOURCE_DIRECTORY_ENTRY_NameUnion");
  name_union->add(name_struct, "IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct").add(dt::dword(), "Name").add(dt::word(), "Id");
  auto offset_struct = Type::structure({}, "IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct");
  offset_struct->packing = 0;
  offset_struct->add_bits(dt::dword(), 31, "OffsetToDirectory").add_bits(dt::dword(), 1, "DataIsDirectory");
  auto offset_union = Type::union_type({}, "IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryUnion");
  offset_union->add(dt::dword(), "OffsetToData").add(offset_struct, "IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct");
  auto entry = Type::structure({"PE"}, "IMAGE_RESOURCE_DIRECTORY_ENTRY");
  entry->add(name_union, "NameUnion").add(offset_union, "DirectoryUnion");
  for (const pe::ResourceDirectoryEntry& e : dir.entries) {
    if (m.api.canceled()) return;
    (void)m.create(a, entry);
    a = Flat::add(a, 8);
    if (e.sub) markup_resource_directory(m, *e.sub, Flat::add(base, e.offset_to_directory()), base);
    if (e.data) {
      auto d = Type::structure({"PE"}, "IMAGE_RESOURCE_DATA_ENTRY");
      d->add(dt::dword(), "OffsetToData").add(dt::dword(), "Size").add(dt::dword(), "CodePage").add(dt::dword(), "Reserved");
      (void)m.create(Flat::add(base, e.offset_to_data), d);
    }
    if (e.string && e.string->first > 0) {
      const int bytes = e.string->first * 2;
      auto s = Type::structure({"PE"}, "IMAGE_RESOURCE_DIR_STRING_U_" + std::to_string(bytes));
      s->add(dt::word(), "Length").add(Type::builtin("unicode"), "NameString", {}, bytes);
      (void)m.create(Flat::add(base, e.name_offset()), s);
    }
  }
}

/// ResourceDataDirectory.markup: each resource (getResources' order) labeled at its file offset,
/// laid down by its type and given a plate comment; anything thrown on the way ends that loop
/// (Msg.error's "Invalid resource data", nothing of the program's); then the tree from the base.
void markup_resources(Markup& m, const formats::ByteProvider& provider) {
  if (!m.dirs.resources) return;
  const Address base = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(base)) return;
  m.bookmark(base);
  const program::Program& p = m.api.program();
  const bool big = p.big_endian();
  for (const pe::ResourceInfo& info : pe::resources_of(*m.dirs.resources)) {
    if (m.api.canceled()) return;
    try {
      Address a = m.at_va(info.address);
      try {
        (void)m.api.create_label(a, info.name, false, m.api.editor().imported_source());
      } catch (const JavaException& e) {
        if (!e.is("ghidra.util.exception.InvalidInputException")) throw;  // Msg.error's
      }
      const std::string note = "Size of resource: 0x" + int_hex(info.size) + " bytes";
      std::string extra;
      // Memory.getInt there: none where it can't be read (its MemoryAccessException caught).
      const auto magic = [&]() -> std::optional<std::uint32_t> {
        try {
          return static_cast<std::uint32_t>(m.api.get_int(a));
        } catch (const JavaException&) {
          return std::nullopt;
        }
      };
      // PeUtils.createData of none: createData's NullPointerException, logged.
      const auto typed = [&](const std::optional<std::string>& type) -> bool {
        if (!type) {
          m.log.append("Cannot invoke \"ghidra.program.model.data.DataType.getLength()\" because \"dataType\" is null");
          return false;
        }
        return m.create(a, Type::builtin(*type)).has_value();
      };
      const auto image = [&]() -> std::optional<std::string> {
        const auto v = magic();
        if (v == 0x474e5089U) return "PNG-Image";
        if (v == 0x47494638U) return "GIF-Image";
        return std::nullopt;
      };
      const auto bytes = [&]() {
        // ArrayDataType refuses a negative count, an IllegalArgumentException that ends the loop.
        if (info.size < 0) throw ResourceFailure{"Number of array elements may not be negative [" + std::to_string(info.size) + "]"};
        (void)m.create(a, Type::array(dt::byte(), info.size));
      };
      switch (info.type) {
        case 0: {  // RT_NOTDEFINED: images, sounds and event tables by their names' prefix
          if (info.name.starts_with("Rsrc_IMAGE") || info.name.starts_with("Rsrc_PNG")) {
            (void)typed(image());
          } else if (info.name.starts_with("Rsrc_WAV")) {
            (void)typed(magic() == 0x46464952U ? std::optional<std::string>("WAVE-Sound") : std::nullopt);
          } else if (info.name.starts_with("Rsrc_MIDI")) {
            (void)typed(magic() == 0x6468544dU ? std::optional<std::string>("MIDI-Score") : std::nullopt);
          } else if (info.name.starts_with("Rsrc_WEVT") || info.name.starts_with("Rsrc_MUI")) {
            // What laying it out throws is logged bare, as PeUtils logs it.
            const bool wevt = info.name.starts_with("Rsrc_WEVT");
            if (magic() == (wevt ? 0x4d495243U : 0xfecdfecdU)) {
              const std::uint64_t max = a.space->max_offset();
              const auto layout = wevt ? program::wevt_components(memory_at(m.api, a), a.offset, max, big) : program::mui_components(memory_at(m.api, a), a.offset, max, big);
              if (layout.thrown) {
                m.log.append(*layout.thrown);
              } else {
                (void)typed(std::string(wevt ? "WEVTResource" : "MUIResource"));
              }
            } else {
              (void)typed(std::nullopt);
            }
          } else {
            bytes();
          }
          break;
        }
        case 6:  // RT_STRING: sixteen counted strings, each commented with its id
          for (int s = 0; s < 0x10; ++s) {
            m.eol(a, "Rsrc String ID " + std::to_string((info.id - 1) * 0x10 + s));
            (void)m.create(a, Type::builtin("PascalUnicode"));
            // getDataAt: the string, or an undefined byte; nothing at an instruction or past memory.
            const auto unit = m.api.model().defined_unit(a);
            if (unit && !unit->instruction && unit->first == a) {
              a = Flat::add(unit->last, 1);
            } else if (!(unit && unit->instruction) && m.in_memory(a)) {
              a = Flat::add(a, 1);
            }
          }
          break;
        case 16: version_info(m, a, info, provider); break;
        case 24: (void)m.create(a, Type::builtin("TerminatedCString")); break;
        case 2: (void)typed("BitmapResource"); break;
        case 3: (void)typed(image().value_or("IconResource")); break;
        case 4:
          if (typed("MenuResource")) extra = "\n" + menu_comment(m.api, a);
          break;
        case 5:
          if (typed("DialogResource")) extra = "\n" + dialog_comment(m.api, a);
          break;
        case 14: (void)typed("GroupIconResource"); break;
        case 23:
          // PeUtils.createData(program, addr, html, size, log): its length the resource's.
          try {
            (void)m.api.create_data_length(a, Type::builtin("HTML-Resource"), info.size);
          } catch (const JavaException& e) {
            m.log.append(e.message_text());
          }
          break;
        default: bytes(); break;
      }
      m.plate(a, info.name + " " + note + extra);
    } catch (const ResourceFailure&) {
      break;  // "Invalid resource data"
    } catch (const JavaException&) {
      break;
    }
  }
  markup_resource_directory(m, *m.dirs.resources, base, base);
}

// --- the load config ------------------------------------------------------------------------------

/// LoadConfigDirectory.toDataType: a version's fields while the size says there are more.
TypePtr load_config_type(const pe::LoadConfig& c, bool wide) {
  auto t = Type::structure({"PE"}, wide ? "IMAGE_LOAD_CONFIG_DIRECTORY64" : "IMAGE_LOAD_CONFIG_DIRECTORY32");
  const TypePtr counter = wide ? dt::qword() : dt::dword();
  const TypePtr ptr = Type::builtin(wide ? "pointer64" : "pointer32");
  const auto more = [&]() { return t->length(wide ? 8 : 4) < c.size; };
  t->add(dt::dword(), "Size").add(dt::dword(), "TimeDateStamp").add(dt::word(), "MajorVersion").add(dt::word(), "MinorVersion");
  t->add(dt::dword(), "GlobalFlagsClear").add(dt::dword(), "GlobalFlagsSet").add(dt::dword(), "CriticalSectionDefaultTimeout");
  t->add(counter, "DeCommitFreeBlockThreshold").add(counter, "DeCommitTotalFreeThreshold").add(ptr, "LockPrefixTable");
  t->add(counter, "MaximumAllocationSize").add(counter, "VirtualMemoryThreshold");
  if (wide) {
    t->add(counter, "ProcessAffinityMask").add(dt::dword(), "ProcessHeapFlags");
  } else {
    t->add(dt::dword(), "ProcessHeapFlags").add(counter, "ProcessAffinityMask");
  }
  t->add(dt::word(), "CsdVersion").add(dt::word(), "DependentLoadFlags").add(ptr, "EditList");
  if (more()) t->add(ptr, "SecurityCookie").add(ptr, "SEHandlerTable").add(counter, "SEHandlerCount");
  if (more()) {
    t->add(ptr, "GuardCFCCheckFunctionPointer").add(ptr, "GuardCFDispatchFunctionPointer").add(ptr, "GuardCFFunctionTable");
    t->add(counter, "GuardCFFunctionCount");
    auto flags = Type::enumeration({"PE"}, "IMAGE_GUARD_FLAGS", 4);
    const std::pair<const char*, std::int64_t> values[] = {
        {"IMAGE_GUARD_CF_INSTRUMENTED", 0x100},
        {"IMAGE_GUARD_CFW_INSTRUMENTED", 0x200},
        {"IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT", 0x400},
        {"IMAGE_GUARD_SECURITY_COOKIE_UNUSED", 0x800},
        {"IMAGE_GUARD_PROTECT_DELAYLOAD_IAT", 0x1000},
        {"IMAGE_GUARD_DELAYLOAD_IAT_IN_ITS_OWN_SECTION", 0x2000},
        {"IMAGE_GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT", 0x4000},
        {"IMAGE_GUARD_CF_ENABLE_EXPORT_SUPPRESSION", 0x8000},
        {"IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT", 0x10000},
        {"IMAGE_GUARD_RF_INSTRUMENTED", 0x20000},
        {"IMAGE_GUARD_RF_ENABLE", 0x40000},
        {"IMAGE_GUARD_RF_STRICT", 0x80000},
        {"IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK_1", 0x10000000},
        {"IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK_2", 0x20000000},
        {"IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK_4", 0x40000000},
        {"IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK_8", 0x80000000LL}};
    for (const auto& [name, value] : values) flags->value(name, value);
    t->add(flags, "GuardFlags");
  }
  if (more()) {
    auto integrity = Type::structure({"PE"}, "IMAGE_LOAD_CONFIG_CODE_INTEGRITY");
    integrity->add(dt::word(), "Flags").add(dt::word(), "Catalog").add(dt::dword(), "CatalogOffset").add(dt::dword(), "Reserved");
    t->add(integrity, "CodeIntegrity");
  }
  if (more()) {
    t->add(ptr, "GuardAddressTakenIatEntryTable").add(counter, "GuardAddressTakenIatEntryCount");
    t->add(ptr, "GuardLongJumpTargetTable").add(counter, "GuardLongJumpTargetCount");
  }
  if (more()) t->add(ptr, "DynamicValueRelocTable").add(ptr, "CHPEMetadataPointer");
  if (more()) {
    t->add(ptr, "GuardRFFailureRoutine").add(ptr, "GuardRFFailureRoutineFunctionPointer");
    t->add(dt::dword(), "DynamicValueRelocTableOffset").add(dt::word(), "DynamicValueRelocTableSection").add(dt::word(), "Reserved2");
  }
  if (more()) t->add(ptr, "GuardRFVerifyStackPointerFunctionPointer").add(dt::dword(), "HotPatchTableOffset");
  if (more()) t->add(dt::dword(), "Reserved3").add(ptr, "EnclaveConfigurationPointer");
  for (const char* name : {"VolatileMetadataPointer", "GuardEHContinuationTable"}) {
    if (more()) t->add(ptr, name);
  }
  if (more()) t->add(counter, "GuardEHContinuationCount");
  for (const char* name : {"GuardXFGCheckFunctionPointer", "GuardXFGDispatchFunctionPointer", "GuardXFGTableDispatchFunctionPointer",
                           "CastGuardOsDeterminedFailureMode", "GuardMemcpyFunctionPointer", "UmaFunctionPointers"}) {
    if (more()) t->add(ptr, name);
  }
  return t;
}

/// LoadConfigDataDirectory.markupSeHandler: the table where the VA less the image base puts it,
/// by va() (a 64-bit PE's absent table is the image base below 0, which the space takes as it
/// is: Java's, kept), its plate, and its entries as image base offsets.
void markup_se_handlers(Markup& m, const pe::LoadConfig& c) {
  const std::int64_t count = c.se_handler_count;
  const std::int64_t table = static_cast<std::int64_t>(static_cast<std::uint64_t>(c.se_handler_table) - m.nt.optional.image_base);
  if (count > pe::kMaxSaneCount) return;  // "a heuristic but..."
  Address a = m.api.to_addr(m.va(table));
  m.plate(a, "SEHandlerTable (0x" + long_hex(count) + " entries)");
  const TypePtr t = Type::builtin(m.wide() ? "ImageBaseOffset64" : "ImageBaseOffset32");
  for (int i = 0; i < static_cast<int>(count); ++i) {
    if (m.api.canceled()) return;
    (void)m.create(a, t);
    a = Flat::add(a, t->length());
  }
}

/// ControlFlowGuard.markupCfgFunction: the pointer at its VA, the function it holds labeled and
/// made a function where there's no data.
void cfg_function(Markup& m, const char* label, const char* description, std::int64_t pointer) {
  if (pointer == 0) return;
  const Address at = m.api.to_addr(pointer);
  (void)m.create(at, Type::builtin("pointer"));
  std::int64_t value = 0;
  try {
    if (m.wide()) {
      const std::int64_t low = static_cast<std::uint32_t>(m.api.get_int(at)), high = static_cast<std::uint32_t>(m.api.get_int(Flat::add(at, 4)));
      value = static_cast<std::int64_t>(m.api.program().big_endian() ? (static_cast<std::uint64_t>(low) << 32) | static_cast<std::uint64_t>(high)
                                                                     : (static_cast<std::uint64_t>(high) << 32) | static_cast<std::uint64_t>(low));
    } else {
      value = m.api.get_int(at);  // getInt, sign-extended
    }
  } catch (const JavaException& e) {
    if (!e.is(kMemoryAccess)) throw;
    m.log.append(std::string("Failed to read ") + description + " function pointer address at " + program::ghidra_address_string(at));
    return;
  }
  const Address function = m.api.to_addr(value);  // what this throws isn't caught
  try {
    (void)m.api.create_label(function, label, false, m.api.editor().imported_source());
  } catch (const JavaException& e) {
    if (!e.is("ghidra.util.exception.InvalidInputException") && !e.is("ghidra.program.model.address.AddressOutOfBoundsException")) throw;
    m.log.append(std::string("Unable to apply label '") + label + "' to " + description + " function at " + program::ghidra_address_string(function) + ": " +
                 e.message_text());
  }
  if (!m.api.data_at(function)) {
    m.mark_as_function(function);
  } else {
    m.log.append(std::string("Unable to mark ") + description + " as function at " + program::ghidra_address_string(function) + ". Data is already defined there.");
  }
}

/// ControlFlowGuard.markupCfgFunctionTable: the table labeled at its VA, laid down as an array of
/// GuardCfgTableEntry by CreateArrayCmd (refused over instructions, else what's there cleared),
/// and each entry's target made a function where there's no data.
void cfg_function_table(Markup& m, const pe::LoadConfig& c) {
  if (c.cfg_table == 0 || c.cfg_count <= 0) return;
  const Address table = m.api.to_addr(c.cfg_table);
  try {
    (void)m.api.create_label(table, "GuardCFFunctionTable", false, m.api.editor().imported_source());
  } catch (const JavaException& e) {
    if (!e.is("ghidra.util.exception.InvalidInputException")) throw;
    m.log.append("Unable to label ControlFlowGuard function table: " + e.message_text());
  }
  const int pad = static_cast<int>((static_cast<std::uint32_t>(c.guard_flags) & 0xf0000000U) >> 28);
  auto entry = Type::structure({"CFG"}, "GuardCfgTableEntry");
  entry->add(ibo32(), "Offset", "");
  if (pad > 0) entry->add(Type::array(dt::byte(), pad), "Pad", "");
  const auto count = static_cast<std::int32_t>(c.cfg_count);
  bool made = false;
  if (count >= 0) {  // ArrayDataType refuses a negative count (the command's false)
    const TypePtr array = Type::array(entry, count);
    const std::int64_t length = static_cast<std::int64_t>(count) * entry->length();
    try {
      const Address end = Flat::add(table, length - 1);
      bool instructions = false;
      for (const auto& unit : m.api.model().defined_units(table, end)) instructions = instructions || unit.instruction;
      if (!instructions) {
        m.api.clear_listing(table, end);
        (void)m.api.create_data(table, array);
        made = true;
      }
    } catch (const JavaException&) {
    }
  }
  // getDataAt: an array of at least one entry, whose entries' targets follow.
  const auto data = m.api.data_at(table);
  if (!m.in_memory(table) || (!data && m.api.model().defined_unit(table))) {
    m.log.append("Couldn't find Control Flow Guard tables.");
    return;
  }
  if (!made || count < 1 || !data) {
    m.log.append("Control Flow Guard table seems to be empty.");
    return;
  }
  const int size = entry->length();
  for (std::int32_t i = 0; i < count; ++i) {
    const Address slot = Flat::add(table, static_cast<std::int64_t>(i) * size);
    const std::vector<std::uint8_t> b = m.api.model().bytes(slot, 4);
    if (b.size() != 4) continue;
    std::uint32_t offset = 0;
    for (int k = 0; k < 4; ++k) offset |= std::uint32_t{b[static_cast<std::size_t>(m.api.program().big_endian() ? 3 - k : k)]} << (8 * k);
    const auto target = program::pointer_address(m.api.program(), slot, offset, 4, true);
    if (!target) continue;
    if (!m.api.data_at(*target)) {
      m.mark_as_function(*target);
    } else {
      m.log.append("Unable to mark Control Flow Guard function at " + program::ghidra_address_string(*target) + ". Data is already defined there.");
    }
  }
}

/// ControlFlowGuard.markupCfgAddressTakenIatEntryTable: the table labeled at its VA, its entries
/// image base offsets until one can't be made.
void cfg_iat_table(Markup& m, const pe::LoadConfig& c) {
  if (c.iat_table == 0 || c.iat_count <= 0) return;
  try {
    const Address table = m.api.to_addr(c.iat_table);
    (void)m.api.create_label(table, "GuardCFAddressTakenIatTable", false, m.api.editor().imported_source());
    for (std::int64_t i = 0; i < c.iat_count; ++i) {
      if (!m.create(Flat::add(table, i * 4), ibo32())) break;
    }
  } catch (const JavaException& e) {
    if (!e.is("ghidra.program.model.address.AddressOutOfBoundsException") && !e.is("ghidra.util.exception.InvalidInputException")) throw;
    m.log.append("Unable to label ControlFlowGuard IAT table: " + e.message_text());
  }
}

/// ImageChpeMetadataX86.markup and ImageArm64ecMetadata.markup: the metadata at its VA, its code
/// map's range entries (each with its type in a plate comment, made or not), and ARM64EC's code
/// range entry points and redirections, all from the image base.
void markup_chpe(Markup& m, const pe::ChpeMetadata& c) {
  const TypePtr ibo = ibo32();
  auto t = Type::structure({"PE"}, c.arm64ec ? "IMAGE_ARM64EC_METADATA" : "IMAGE_CHPE_METADATA_X86");
  if (c.arm64ec) {
    t->add(dt::dword(), "Version").add(ibo, "CodeMap").add(dt::dword(), "CodeMapCount").add(ibo, "CodeRangesToEntryPoint").add(ibo, "RedirectionMetdata");
    for (const char* name : {"__os_arm64x_dispatch_call_no_redirect", "__os_arm64x_dispatch_ret", "__os_arm64x_dispatch_call", "__os_arm64x_dispatch_icall",
                             "__os_arm64x_dispatch_icall_cfg", "AlternateEntryPoint", "AuxiliaryIAT"}) {
      t->add(ibo, name);
    }
    t->add(dt::dword(), "CodeRangesToEntryPointsCount").add(dt::dword(), "RedirectionMetadataCount");
    t->add(ibo, "GetX64InformationFunctionPointer").add(ibo, "SetX64InformationFunctionPointer").add(ibo, "ExtraRFETable");
    t->add(dt::dword(), "ExtraRFETableSize").add(ibo, "__os_arm64x_dispatch_fptr").add(ibo, "AuxiliaryIATCopy");
    if (c.version >= 2) {
      for (int i = 0; i < 9; ++i) t->add(ibo, "__os_arm64x_helper" + std::to_string(i));
    }
  } else {
    t->add(dt::dword(), "Version").add(ibo, "CHPECodeAddressRangeOffset").add(dt::dword(), "CHPECodeAddressRangeCount");
    for (const char* name : {"WowA64ExceptionHandlerFunctionPointer", "WowA64DispatchCallFunctionPointer", "WowA64DispatchIndirectCallFunctionPointer",
                             "WowA64DispatchIndirectCallCfgFunctionPointer", "WowA64DispatchRetFunctionPointer", "WowA64DispatchRetLeafFunctionPointer",
                             "WowA64DispatchJumpFunctionPointer"}) {
      t->add(ibo, name);
    }
    if (c.version >= 2) t->add(ibo, "CompilerIATPointer");
    if (c.version >= 3) t->add(ibo, "WowA64RdtscFunctionPointer");
    if (c.version >= 4) {
      for (int i = 1; i <= 4; ++i) t->add(ibo, "Unknown" + std::to_string(i));
    }
  }
  (void)m.create(m.api.to_addr(static_cast<std::int64_t>(c.va)), t);
  const Address image_base = m.api.program().image_base();
  static constexpr const char* kRangeTypes[] = {"ARM64", "ARM64EC", "X86_64", "UNKNOWN"};
  // StartOffset: PointerTypedefBuilder's image-base-relative pointer32, masked to ~3.
  auto range = Type::structure({"PE"}, "IMAGE_CHPE_RANGE_ENTRY");
  range->add(Type::image_base_pointer(Type::builtin("pointer32"), static_cast<std::int64_t>(~3ULL)), "StartOffset").add(dt::dword(), "Length");
  for (const auto& [rva, type] : c.code_map) {
    if (m.api.canceled()) return;
    const Address a = Flat::add(image_base, rva);
    (void)m.create(a, range);
    m.plate(a, kRangeTypes[type]);
  }
  auto points = Type::structure({"PE"}, "IMAGE_ARM64EC_CODE_RANGE_ENTRY_POINT");
  points->add(ibo, "StartRva").add(ibo, "EndRva").add(ibo, "EntryPoint");
  for (const std::int64_t rva : c.entry_points) (void)m.create(Flat::add(image_base, rva), points);
  auto redirections = Type::structure({"PE"}, "IMAGE_ARM64EC_REDIRECTION_ENTRY");
  redirections->add(ibo, "Source").add(ibo, "Destination");
  for (const std::int64_t rva : c.redirections) (void)m.create(Flat::add(image_base, rva), redirections);
}

/// ImageDynamicRelocationTable.markup: each item the reader made, from the image base.
void markup_dvrt(Markup& m, const std::vector<pe::DvrtItem>& items) {
  using K = pe::DvrtKind;
  const bool wide = m.wide();
  const auto two = [](const char* name, const char* a, const char* b) {
    auto t = Type::structure({"PE"}, name);
    t->add(dt::dword(), a).add(dt::dword(), b);
    return t;
  };
  const auto bits = [](const char* name, const TypePtr& base, std::initializer_list<std::pair<int, const char*>> fields) {
    auto t = Type::structure({"PE"}, name);
    t->packing = 0;
    for (const auto& [n, field] : fields) t->add_bits(base, n, field);
    return t;
  };
  const auto type_of = [&](K kind) -> TypePtr {
    switch (kind) {
      case K::Table: return two("IMAGE_DYNAMIC_RELOCATION_TABLE", "Version", "Size");
      case K::Relocation: {
        // DvrtType, sized as a fresh JVM sizes it.
        auto e = Type::enumeration({"PE"}, "DvrtType", wide ? 8 : 4);
        for (const auto& [name, value] : pe::kDvrtTypes) e->value(std::string(name), value);
        auto t = Type::structure({"PE"}, "IMAGE_DYNAMIC_RELOCATION");
        t->add(e, "Symbol").add(dt::dword(), "BaseRelocSize");
        return t;
      }
      case K::UnknownRelocation: {
        auto t = Type::structure({"PE"}, "IMAGE_DYNAMIC_RELOCATION_UNKNOWN");
        t->add(wide ? dt::qword() : dt::dword(), "Symbol").add(dt::dword(), "BaseRelocSize");
        return t;
      }
      case K::ImportBlock: return two("IMAGE_IMPORT_CONTROL_TRANSFER", "VirtualAddress", "SizeOfBlock");
      case K::IndirBlock: return two("IMAGE_INDIR_CONTROL_TRANSFER", "VirtualAddress", "SizeOfBlock");
      case K::SwitchBlock: return two("IMAGE_SWITCHTABLE_BRANCH", "VirtualAddress", "SizeOfBlock");
      case K::Arm64xBlock: return two("IMAGE_ARM64X", "VirtualAddress", "SizeOfBlock");
      case K::BaseRelocation: return two("IMAGE_BASE_RELOCATION", "VirtualAddress", "SizeOfBlock");
      case K::ImportEntry:
        return bits("IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION", dt::dword(), {{12, "PageRelativeOffset"}, {1, "IndirectCall"}, {19, "IATIndex"}});
      case K::IndirEntry:
        return bits("IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION", dt::word(),
                    {{12, "PageRelativeOffset"}, {1, "IndirectCall"}, {1, "RexWPrefix"}, {1, "CfgCheck"}, {1, "Reserved"}});
      case K::SwitchEntry: return bits("IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION", dt::word(), {{12, "PageRelativeOffset"}, {4, "RegisterNumber"}});
      case K::Arm64xEntry: return bits("IMAGE_ARM64X_DYNAMIC_RELOCATION", dt::word(), {{12, "PageRelativeOffset"}, {2, "Type"}, {2, "Meta"}});
      case K::OverrideHeader: {
        auto t = Type::structure({"PE"}, "IMAGE_FUNCTION_OVERRIDE_HEADER");
        t->add(dt::dword(), "FuncOverrideSize");
        return t;
      }
      case K::OverrideEntry: {
        auto t = Type::structure({"PE"}, "IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION");
        t->add(dt::dword(), "OriginalRva", "RVA of original function").add(dt::dword(), "BDDOffset", "Offset into the BDD region");
        t->add(dt::dword(), "RvaSize", "Size in bytes taken by RVAs. Must be multiple of sizeof(DWORD).");
        t->add(dt::dword(), "BaseRelocSize", "Size in bytes taken by BaseRelocs");
        return t;
      }
      case K::BddInfo: {
        auto t = Type::structure({"PE"}, "IMAGE_BDD_INFO");
        t->add(dt::dword(), "Version", "decides the semantics of serialzed BDD").add(dt::dword(), "BDDSize");
        return t;
      }
      case K::BddNode: {
        auto t = Type::structure({"PE"}, "IMAGE_BDD_DYNAMIC_RELOCATION");
        t->add(dt::word(), "Left", "Index of FALSE edge in BDD array").add(dt::word(), "Right", "Index of TRUE edge in BDD array");
        t->add(dt::dword(), "Value", "Either FeatureNumber or Index into RVAs array");
        return t;
      }
      default: return nullptr;
    }
  };
  const Address image_base = m.api.program().image_base();
  for (const pe::DvrtItem& item : items) {
    if (m.api.canceled()) return;
    const Address a = Flat::add(image_base, item.rva);
    switch (item.kind) {
      case K::Plate: m.plate(a, std::string(pe::kDvrtTypes[static_cast<std::size_t>(item.n)].first)); break;
      case K::Bytes: (void)m.create(a, Type::array(dt::byte(), item.n)); break;
      case K::Value: (void)m.create(a, item.n == 1 ? dt::byte() : item.n == 2 ? dt::word() : item.n == 4 ? dt::dword() : dt::qword()); break;
      case K::Dword: (void)m.create(a, dt::dword()); break;
      case K::Word: (void)m.create(a, dt::word()); break;
      default:
        if (const TypePtr t = type_of(item.kind)) (void)m.create(a, t);
        break;
    }
  }
}

/// LoadConfigDataDirectory.markup: the directory, its SE handlers, Control Flow Guard's tables and
/// functions (at their VAs: in a Raw Binary past what's loaded, the labels made there all the
/// same), the CHPE metadata and the dynamic value relocation table.
void markup_load_config(Markup& m) {
  if (!m.dirs.load_config) return;
  const Address addr = markup_address(m.api, m.nt, m.dir.virtual_address);
  if (!m.in_memory(addr)) return;
  m.bookmark(addr);
  const pe::LoadConfig& c = *m.dirs.load_config;
  (void)m.create(addr, load_config_type(c, m.wide()));
  markup_se_handlers(m, c);
  cfg_function(m, "_guard_check_icall", "ControlFlowGuard check", c.cfg_check);
  cfg_function(m, "_guard_dispatch_icall", "ControlFlowGuard dispatch", c.cfg_dispatch);
  cfg_function_table(m, c);
  cfg_iat_table(m, c);
  cfg_function(m, "_guard_ss_verify_failure", "ReturnFlowGuard failure", c.rfg_failure);
  cfg_function(m, "_guard_ss_verify_failure_default", "ReturnFlowGuard default failure", c.rfg_failure_pointer);
  cfg_function(m, "_guard_ss_verify_sp_default", "ReturnFlowGuard verify stack pointer", c.rfg_verify_sp);
  if (c.chpe) markup_chpe(m, *c.chpe);
  if (c.dvrt) markup_dvrt(m, *c.dvrt);
}

/// DataDirectory.markup(program, true, ...), by the directory's class.
void markup_directory(Flat& api, MessageLog& log, const pe::DataDirectories& dirs, const pe::DataDirectory& d, const pe::NtHeader& nt,
                      const formats::ByteProvider& provider) {
  Markup m{api, log, dirs, d, nt};
  switch (d.kind) {
    case pe::Dir::Export: markup_exports(m); break;
    case pe::Dir::Import: markup_imports(m); break;
    case pe::Dir::Exception: markup_exceptions(m); break;
    case pe::Dir::Security: markup_security(m); break;
    case pe::Dir::BaseReloc: markup_relocations(m); break;
    case pe::Dir::Debug: markup_debug(m); break;
    case pe::Dir::Architecture: markup_architecture(m); break;
    case pe::Dir::GlobalPtr:
    case pe::Dir::Iat: markup_bookmark_only(m); break;
    case pe::Dir::Tls: markup_tls(m); break;
    case pe::Dir::BoundImport: markup_bound_imports(m); break;
    case pe::Dir::DelayImport: markup_delay_imports(m); break;
    case pe::Dir::ComDescriptor: break;  // never parses here: the CLI headers are left alone
    case pe::Dir::Resource: markup_resources(m, provider); break;
    case pe::Dir::LoadConfig: markup_load_config(m); break;
  }
}

class PeCommand final : public Command {
 public:
  [[nodiscard]] std::string_view name() const override { return "PE Header Annotation"; }

  /// canApply: a Raw Binary whose DOS header, read in the language's byte order, has the MZ
  /// signature, with "PE" (a short) at e_lfanew.
  [[nodiscard]] bool can_apply(const program::Program& p) const override {
    if (executable_format(p) != kBinaryName) return false;
    try {
      const formats::ByteProvider provider = default_space_provider(p);
      formats::BinaryReader r(provider, !p.big_endian());
      // new DOSHeader(reader): OldDOSHeader's 28 bytes, then for a DOS signature the rest to
      // e_lfanew (the stub's read can't fail it).
      const std::uint16_t magic = r.u16(0);
      for (std::uint64_t at = 2; at < 28; at += 2) (void)r.u16(at);
      if (magic != 0x5a4d) return false;
      const std::int32_t lfanew = r.s32(60);
      if (lfanew < 0) return false;
      return r.u16(static_cast<std::uint64_t>(lfanew)) == 0x4550;
    } catch (const formats::IoError&) {
      return false;
    }
  }

  bool callback(Flat& api) override {
    const formats::ByteProvider provider = api.provider();
    // new PortableExecutable(provider, SectionLayout.FILE).
    const pe::PortableExecutable executable(provider);
    if (!executable.dos().mz) {
      messages().append("Not a binary PE program: DOS header not found.");
      return false;
    }
    if (!executable.nt()) {
      messages().append("Not a binary PE program: NT header not found.");
      return false;
    }
    const pe::NtHeader& nt = *executable.nt();
    process_dos_header(api, executable.dos());
    process_nt_header(api, executable.dos(), nt);
    process_sections(api, nt);
    process_data_directories(api, executable, nt);
    process_symbols(api, executable, nt);
    return true;
  }

 private:
  static void process_dos_header(Flat& api, const pe::DosHeader& dos) {
    const TypePtr t = dos_header_type(dos);
    const Address at = api.to_addr(0);
    api.create_data(at, t);
    api.create_fragment(std::nullopt, t->name, at, t->length());
  }

  /// The listing cleared from the header's start to one past its end first ("sometimes overlaps
  /// DOS header to packing"), clearListing's end being inclusive.
  static void process_nt_header(Flat& api, const pe::DosHeader& dos, const pe::NtHeader& nt) {
    const TypePtr t = nt_header_type(nt);
    const Address start = api.to_addr_int(dos.e_lfanew);
    const Address end = Flat::add(start, t->length());
    api.clear_listing(start, end);
    api.create_data(start, t);
    api.create_fragment(std::nullopt, t->name, start, t->length());
  }

  static void process_sections(Flat& api, const pe::NtHeader& nt) {
    std::int32_t index = static_cast<std::int32_t>(nt.file.pointer_to_sections());
    const TypePtr t = section_header_type();
    for (const pe::SectionHeader& s : nt.sections) {
      const Address at = api.to_addr_int(index);
      api.create_data(at, t);
      api.create_fragment(std::nullopt, t->name, at, t->length());
      api.set_comment(at, edit::CommentKind::Plate, section_text(s));
      index = static_cast<std::int32_t>(static_cast<std::uint32_t>(index) + pe::kSizeofSectionHeader);
      if (s.pointer_to_raw_data == 0 || s.size_of_raw_data == 0) continue;
      const Address data = api.to_addr_int(s.pointer_to_raw_data);
      // SymbolTable.createLabel: not made primary.
      (void)api.create_label(data, s.name, false, api.editor().imported_source());
      api.create_fragment(std::nullopt, s.name + "_DATA", data, s.size_of_raw_data);
    }
  }

  /// processDataDirectories: each directory of the PortableExecutable's that parsed marked up as
  /// its markup does with isBinary true, then given a fragment over its entry's range from where
  /// getMarkupAddress puts it; the directories' MessageLog copied into the command's at the end
  /// (lost where a markup throws, as Java's is).
  void process_data_directories(Flat& api, const pe::PortableExecutable& executable, const pe::NtHeader& nt) {
    MessageLog log;
    const pe::DataDirectories dirs = pe::read_data_directories(executable);
    for (const std::optional<pe::DataDirectory>& d : dirs.directories) {
      if (!d || d->size == 0 || !d->parsed) continue;
      markup_directory(api, log, dirs, *d, nt, executable.provider());
      const Address start = markup_address(api, nt, d->virtual_address);
      api.create_fragment(std::nullopt, std::string(pe::directory_name(d->kind)), start, d->size);
    }
    messages().append(log.text());
  }

  static void process_symbols(Flat& api, const pe::PortableExecutable& executable, const pe::NtHeader& nt) {
    if (nt.file.pointer_to_symbol_table == 0) return;
    Address address = api.to_addr_int(nt.file.pointer_to_symbol_table);
    for (const pe::CoffSymbol& s : nt.symbols) {
      const std::string name = s.name.value_or("null");
      api.set_comment(address, edit::CommentKind::Plate,
                      "Name: " + name + "\nStorage Class: " + storage_class_text(s.storage_class) + "\nType: " + int_hex(s.type & 0xffff));
      // DebugCOFFSymbol.toDataType: named for its aux count, each aux record an 18-byte
      // DebugCOFFSymbolAux with no components.
      auto t = Type::structure({}, "DebugCOFFSymbol_" + std::to_string(s.aux_count));
      t->add(dt::string(), "name", {}, 8).add(dt::dword(), "value").add(dt::word(), "sectionNumber").add(dt::word(), "type");
      t->add(dt::byte(), "storageClass").add(dt::byte(), "numberOfAuxSymbols");
      for (int i = 0; i < s.aux_count; ++i) {
        auto aux = Type::structure({}, "DebugCOFFSymbolAux");
        aux->initial = 18;
        t->add(aux, "");
      }
      const Data d = api.create_data(address, t);
      api.create_fragment(std::nullopt, "COFF_Symbols", d.address, d.length);
      address = Flat::add(address, d.length);
    }
    process_string_table(api, address);
    (void)executable;
  }

  static void process_string_table(Flat& api, Address address) {
    const Data dword = api.create_dword(address);
    api.create_fragment(std::nullopt, "StringTable", dword.address, dword.length);
    int used = dword.length;
    const std::int32_t total = api.get_int(address);
    Address at = Flat::add(address, 4);
    while (used < total) {
      if (api.canceled()) break;
      const Data s = api.create_ascii_string(at);
      api.set_comment(at, edit::CommentKind::Eol, "");
      api.create_fragment(std::nullopt, "StringTable", s.address, s.length);
      used += s.length;
      at = Flat::add(at, s.length);
    }
  }
};

}  // namespace

std::unique_ptr<Command> make_pe_command() { return std::make_unique<PeCommand>(); }

}  // namespace geryon::analysis::headers
