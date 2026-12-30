// PeLoader: the load specs the .opinion files give a Portable Executable, its options, and the
// load: the headers' blocks and markup, then the sections.

#include <algorithm>
#include <array>
#include <cctype>
#include <functional>
#include <map>
#include <memory>
#include <tuple>
#include <set>

#include "../golang.hh"
#include "../items.hh"
#include "../registry.hh"
#include "../types.hh"
#include "geryon/loaders/loader.hh"
#include "pe/cli.hh"
#include "pe/cli_sig.hh"
#include "pe/demangle.hh"
#include "pe/pe_debug.hh"
#include "pe/dvrt.hh"
#include "geryon/program/data.hh"
#include "geryon/program/resource_types.hh"
#include "pe/compiler_opinion.hh"
#include "pe/dump_shim.hh"

namespace geryon::loaders {

namespace {

using changeset::Value;
using namespace pe::debug;
using pe::ascii_bytes;
using pe::utf16_text;
using detail::EnumType;
using detail::StructType;

constexpr std::string_view kPeName = "Portable Executable (PE)";
constexpr std::string_view kParseCliOption = "Parse CLI headers (if present)";
constexpr std::string_view kShowLineNumbersOption = "Show Debug Line Number Comments";
constexpr std::string_view kHeaders = "Headers";
constexpr int kExecute = 0x1, kWrite = 0x2, kRead = 0x4;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

int flags_of(bool r, bool w, bool x) { return (r ? kRead : 0) | (w ? kWrite : 0) | (x ? kExecute : 0); }

class DbgLoader;

/// A ProgramFragment.move over a range that isn't one (AddressRangeImpl's
/// IllegalArgumentException): the module's load stops there.
struct ShimAbort {};

/// Builds the program from a PortableExecutable, as PeLoader.load does.
class Builder {
  friend class DbgLoader;  // its process_separate_debug

 public:
  Builder(const pe::PortableExecutable& pe, ProgramSink& sink, const Language& language, const std::vector<Option>& options, MessageLog& log,
          std::string program_name, LoadSession* session, pe::SymbolDemangler demangler)
      : pe_(pe), nt_(*pe.nt()), sink_(sink), language_(language), options_(options), log_(log), space_(language.default_space().name),
        file_length_(static_cast<std::int64_t>(pe.provider().length())), program_name_(std::move(program_name)), session_(session),
        demangler_(std::move(demangler)) {
    table_.resize(nt_.optional.directories.size());
    read_table(0, static_cast<std::uint64_t>(nt_.optional.start_of_data_dirs));
    // The loader's comment maps start with what the import's last load left in them.
    if (session_ != nullptr) {
      for (std::size_t k = 0; k < 4; ++k) later_[k] = std::move(session_->pe_comments[k]);
    }
  }
  ~Builder() {
    // What the COFF symbols put in the maps after processComments waits for the next load.
    if (session_ != nullptr) {
      for (std::size_t k = 0; k < 4; ++k) session_->pe_comments[k] = std::move(later_[k]);
    }
  }
  Builder(const Builder&) = delete;
  Builder& operator=(const Builder&) = delete;

  /// DumpPeShim: a dump's module marked up where its image is mapped, as DumpPeShim.load loads one
  /// into the dump's program at its least address (setEffectiveImageBase): the dump's file bytes,
  /// not its own; its headers and sections fragments of the module named after it, not blocks;
  /// its imports' pointers left as they are (addExternalReference does nothing).
  void set_dump_shim(std::string module, std::int64_t dump_length, std::uint64_t base) {
    shim_ = Shim{std::move(module), dump_length};
    image_base_override_ = base;
  }
  /// The shim's module's children: its padding and the fragments made.
  [[nodiscard]] int shim_children() const { return shim_ ? 1 + shim_->fragments : 0; }

  void load() {
    if (shim_) {
      process_fragments();
    } else {
      sink_.attach("file", Attachment{pe_.provider().owner(), pe_.provider().bytes()});
      apply("file_bytes", {{"name", Value::text(pe_.provider().name())},
                           {"attachment", Value::text("file")},
                           {"offset", Value::integer(0)},
                           {"size", Value::integer(file_length_)}});
      process_memory_blocks();
    }
    parse_exports();
    parse_imports();
    parse_resources();
    parse_exceptions();
    parse_base_relocations();
    parse_debug();
    parse_architecture();
    parse_global_pointer();
    parse_tls();
    parse_load_config();
    parse_bound_imports();
    parse_iat();
    parse_delay_imports();
    parse_com_descriptor();
    entry_errors_before(15);
    layout_headers();
    markup_exports();
    markup_imports();
    markup_resources();
    markup_exceptions();
    markup_base_relocations();
    markup_debug();
    markup_architecture();
    markup_global_pointer();
    markup_tls();
    markup_load_config();
    markup_bound_imports();
    markup_iat();
    markup_delay_imports();
    markup_com_descriptor();
    process_exports();
    process_imports();
    process_delay_imports();
    process_relocations();
    process_debug();
    process_properties();
    process_comments();
    process_symbols();
    process_entry_points();
    // program.setCompiler(CompilerOpinion.getOpinion(...)).
    apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text("Compiler")}, {"type", Value::text("string")},
                         {"value", Value::text(pe::compiler_opinion(pe_).label)}});
  }

 private:
  [[nodiscard]] std::string at(std::uint64_t offset) const { return space_ + ":" + hex(offset); }
  [[nodiscard]] std::uint64_t image_base() const { return image_base_override_ ? *image_base_override_ : nt_.optional.image_base; }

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
  [[nodiscard]] pe::Log logger() {
    return [this](const std::string& m) { log_.append(m); };
  }

  // --- memory blocks ---------------------------------------------------------------------------

  /// getHeaderSize.
  [[nodiscard]] std::int64_t header_size() const {
    const pe::FileHeader& f = nt_.file;
    const int optional = std::max<int>(f.size_of_optional_header, nt_.optional.is_64bit() ? pe::kSizeofOptional64 : pe::kSizeofOptional32);
    std::int32_t size = pe_.dos().e_lfanew + 4 + pe::kSizeofFileHeader + optional + pe::kSizeofSectionHeader * f.number_of_sections;
    size = pe::align_up(std::max(size, nt_.optional.size_of_headers), nt_.optional.file_alignment);
    return size;
  }

  void file_block(const std::string& name, std::uint64_t address, std::int64_t offset, std::int64_t length, int flags) {
    apply("block_from_file", {{"name", Value::text(name)},
                              {"address", Value::text(at(address))},
                              {"file_bytes", Value::integer(0)},
                              {"offset", Value::integer(offset)},
                              {"length", Value::integer(length)},
                              {"flags", Value::integer(flags)},
                              {"comment", Value::text("")},
                              {"source", Value::text("")}});
  }

  void process_memory_blocks() {
    const pe::OptionalHeader& o = nt_.optional;
    // The headers.
    const std::int64_t headers = std::min(header_size(), file_length_);
    file_block(std::string(kHeaders), image_base(), 0, headers, kRead);
    if (nt_.sections.empty()) log("No sections found");
    const pe::Log l = logger();
    for (const pe::SectionHeader& s : nt_.sections) {
      std::uint64_t address = image_base() + static_cast<std::uint64_t>(static_cast<std::uint32_t>(s.aligned_virtual_address(o)));
      const std::string name = s.readable_name();
      const std::int32_t raw_size = s.aligned_size_of_raw_data(o, file_length_, l);
      const std::int32_t raw_ptr = s.aligned_pointer_to_raw_data(file_length_, l);
      std::int32_t virtual_size = s.aligned_virtual_size(o, file_length_, l);
      const int flags = flags_of(s.is_read(), s.is_write(), s.is_execute());
      bool made = false;
      std::uint64_t first = address;
      if (s.virtual_size == 0) log("NOTE: Section '" + name + "' has size zero");
      if (s.pointer_to_raw_data != 0 && raw_size != 0) {
        file_block(name, address, raw_ptr, raw_size, flags);
        section_address_[s.number] = address;
        made = true;
        virtual_size -= raw_size;
        address += static_cast<std::uint64_t>(static_cast<std::uint32_t>(raw_size));
      }
      if (virtual_size <= 0) continue;
      if (made) {
        // The padding, in a block of the same name joined to it (whose range its fragment takes).
        auto padding = try_apply("block_create", {{"name", Value::text(name)},
                                                  {"address", Value::text(at(address))},
                                                  {"length", Value::integer(virtual_size)},
                                                  {"fill", Value::integer(0)}});
        if (!padding) {
          log("Failed to create '" + name + "' memory block: " + padding.error().message);
          continue;
        }
        if (auto joined = try_apply("block_join_at", {{"address", Value::text(at(first))}, {"other", Value::text(at(address))}}); !joined) {
          log(joined.error().message);
        }
      } else {
        apply("block_uninitialized", {{"name", Value::text(name)},
                                      {"address", Value::text(at(address))},
                                      {"length", Value::integer(virtual_size)},
                                      {"flags", Value::integer(flags)},
                                      {"comment", Value::text("")},
                                      {"source", Value::text("")}});
        section_address_.emplace(s.number, address);
      }
    }
  }

  /// DumpPeShim.processMemoryBlocks: the headers and each section a fragment of the module, where
  /// the header's image base puts them.
  void process_fragments() {
    const pe::OptionalHeader& o = nt_.optional;
    const std::uint64_t base = o.image_base;  // optionalHeader.getImageBase(), not the program's
    adjust_block(base, std::min(header_size(), shim_->dump_length), std::string(kHeaders));
    if (nt_.sections.empty()) log("No sections found");
    const pe::Log l = logger();
    for (const pe::SectionHeader& s : nt_.sections) {
      std::uint64_t address = base + static_cast<std::uint64_t>(static_cast<std::uint32_t>(s.aligned_virtual_address(o)));
      const std::string name = s.readable_name();
      const std::int32_t raw_size = s.aligned_size_of_raw_data(o, file_length_, l);
      std::int32_t virtual_size = s.aligned_virtual_size(o, file_length_, l);
      if (s.virtual_size == 0) log("Section '" + name + "' has size zero");
      if (s.pointer_to_raw_data != 0 && raw_size != 0) {
        section_address_[s.number] = address;
        adjust_block(address, virtual_size, name);
        virtual_size -= raw_size;
        address += static_cast<std::uint64_t>(static_cast<std::uint32_t>(raw_size));
      }
      if (virtual_size > 0) {
        adjust_block(address, virtual_size, name);
        section_address_.emplace(s.number, address);
      }
    }
  }

  /// DumpPeShim.adjustBlock: a fragment "<module>_<name>" in the module, if memory holds the
  /// range's start, the range moved into it. A name the tree has already (DuplicateNameException)
  /// makes nothing; a range memory doesn't hold all of (NotFoundException) leaves it empty.
  void adjust_block(std::uint64_t address, std::int64_t size, const std::string& name) {
    const AddressValue start{space_, address};
    const std::vector<BlockInfo> blocks = sink_.blocks();
    if (std::ranges::none_of(blocks, [&](const BlockInfo& b) { return b.contains(start); })) return;
    const std::string fragment = shim_->module + "_" + name;
    if (!try_apply("fragment_create", {{"name", Value::text(fragment)}, {"module", Value::text(shim_->module)}})) return;
    ++shim_->fragments;
    if (size <= 0) throw ShimAbort{};
    (void)try_apply("fragment_move_into", {{"name", Value::text(fragment)}, {"address", Value::text(at(address))}, {"end", Value::text(at(address + static_cast<std::uint64_t>(size) - 1))}});
  }

  // --- the headers' types and data -------------------------------------------------------------

  /// DataUtilities.createData with CHECK_FOR_SPACE, as layoutHeaders lays the headers down.
  void create_header_data(std::uint64_t address, const std::optional<std::string>& type, const std::string& what) {
    if (!type) return;
    auto made = try_apply("create_data", {{"address", Value::text(at(address))}, {"type", Value::text(*type)}, {"clear", Value::text("space")}});
    if (!made) log("Error laying down " + what + " header: " + made.error().message);
  }

  std::optional<std::string> dos_header_type() {
    const pe::DosHeader& d = pe_.dos();
    StructType t("/DOS/IMAGE_DOS_HEADER");
    t.add("char[2]", "e_magic", "Magic number");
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
    for (const auto& [name, comment] : words) t.add("word", name, comment);
    t.add("word[4]", "e_res[4]", "Reserved words");
    t.add("word", "e_oemid", "OEM identifier (for e_oeminfo)");
    t.add("word", "e_oeminfo", "OEM information; e_oemid specific");
    t.add("word[10]", "e_res2[10]", "Reserved words");
    t.add("dword", "e_lfanew", "File address of new exe header");
    if (d.stub_length > 0) t.add("byte[" + std::to_string(d.stub_length) + "]", "e_program", "Actual DOS program");
    return define(t.fields());
  }

  std::optional<std::string> file_header_type() {
    StructType t("/PE/IMAGE_FILE_HEADER");
    t.add("word", "Machine", nt_.file.machine_name())
        .add("word", "NumberOfSections")
        .add("dword", "TimeDateStamp")
        .add("dword", "PointerToSymbolTable")
        .add("dword", "NumberOfSymbols")
        .add("word", "SizeOfOptionalHeader")
        .add("word", "Characteristics");
    return define(t.fields());
  }

  std::optional<std::string> optional_header_type() {
    const pe::OptionalHeader& o = nt_.optional;
    StructType dd("/PE/IMAGE_DATA_DIRECTORY");
    dd.add("ImageBaseOffset32", "VirtualAddress").add("dword", "Size");
    const auto directory = define(dd.fields());
    if (!directory) return std::nullopt;
    StructType t(std::string("/PE/IMAGE_OPTIONAL_HEADER") + (o.is_64bit() ? "64" : "32"));
    t.add("word", "Magic")
        .add("byte", "MajorLinkerVersion")
        .add("byte", "MinorLinkerVersion")
        .add("dword", "SizeOfCode")
        .add("dword", "SizeOfInitializedData")
        .add("dword", "SizeOfUninitializedData")
        .add("ImageBaseOffset32", "AddressOfEntryPoint")
        .add("ImageBaseOffset32", "BaseOfCode");
    if (o.is_64bit()) {
      t.add("pointer64", "ImageBase");
    } else {
      t.add("ImageBaseOffset32", "BaseOfData").add("pointer32", "ImageBase");
    }
    t.add("dword", "SectionAlignment").add("dword", "FileAlignment");
    for (const char* name : {"MajorOperatingSystemVersion", "MinorOperatingSystemVersion", "MajorImageVersion", "MinorImageVersion", "MajorSubsystemVersion",
                             "MinorSubsystemVersion"}) {
      t.add("word", name);
    }
    t.add("dword", "Win32VersionValue").add("dword", "SizeOfImage").add("dword", "SizeOfHeaders").add("dword", "CheckSum");
    t.add("word", "Subsystem").add("word", "DllCharacteristics");
    for (const char* name : {"SizeOfStackReserve", "SizeOfStackCommit", "SizeOfHeapReserve", "SizeOfHeapCommit"}) t.add(o.is_64bit() ? "qword" : "dword", name);
    t.add("dword", "LoaderFlags").add("dword", "NumberOfRvaAndSizes");
    t.add(*directory + "[" + std::to_string(o.number_of_rva_and_sizes) + "]", "DataDirectory");
    return define(t.fields());
  }

  std::optional<std::string> nt_header_type() {
    const auto file = file_header_type();
    const auto optional = optional_header_type();
    if (!file || !optional) return std::nullopt;
    StructType t("/PE/" + nt_.name());
    t.add("char[4]", "Signature").add(*file, "FileHeader").add(*optional, "OptionalHeader");
    return define(t.fields());
  }

  std::optional<std::string> section_header_type() {
    StructType misc("/PE/Misc");
    misc.as_union().add("dword", "PhysicalAddress").add("dword", "VirtualSize");
    const auto union_type = define(misc.fields());
    EnumType flags("/PE/SectionFlags", 4);
    const std::pair<const char*, std::uint32_t> masks[] = {
        {"IMAGE_SCN_TYPE_NO_PAD", 0x00000008},    {"IMAGE_SCN_RESERVED_0001", 0x00000010}, {"IMAGE_SCN_CNT_CODE", 0x00000020},
        {"IMAGE_SCN_CNT_INITIALIZED_DATA", 0x00000040}, {"IMAGE_SCN_CNT_UNINITIALIZED_DATA", 0x00000080}, {"IMAGE_SCN_LNK_OTHER", 0x00000100},
        {"IMAGE_SCN_LNK_INFO", 0x00000200},       {"IMAGE_SCN_RESERVED_0040", 0x00000400}, {"IMAGE_SCN_LNK_REMOVE", 0x00000800},
        {"IMAGE_SCN_LNK_COMDAT", 0x00001000},     {"IMAGE_SCN_GPREL", 0x00008000},         {"IMAGE_SCN_MEM_PURGEABLE", 0x00020000},
        {"IMAGE_SCN_MEM_16BIT", 0x00020000},      {"IMAGE_SCN_MEM_LOCKED", 0x00040000},    {"IMAGE_SCN_MEM_PRELOAD", 0x00080000},
        {"IMAGE_SCN_ALIGN_1BYTES", 0x00100000},   {"IMAGE_SCN_ALIGN_2BYTES", 0x00200000},  {"IMAGE_SCN_ALIGN_4BYTES", 0x00300000},
        {"IMAGE_SCN_ALIGN_8BYTES", 0x00400000},   {"IMAGE_SCN_ALIGN_16BYTES", 0x00500000}, {"IMAGE_SCN_ALIGN_32BYTES", 0x00600000},
        {"IMAGE_SCN_ALIGN_64BYTES", 0x00700000},  {"IMAGE_SCN_ALIGN_128BYTES", 0x00800000}, {"IMAGE_SCN_ALIGN_256BYTES", 0x00900000},
        {"IMAGE_SCN_ALIGN_512BYTES", 0x00A00000}, {"IMAGE_SCN_ALIGN_1024BYTES", 0x00B00000}, {"IMAGE_SCN_ALIGN_2048BYTES", 0x00C00000},
        {"IMAGE_SCN_ALIGN_4096BYTES", 0x00D00000}, {"IMAGE_SCN_ALIGN_8192BYTES", 0x00E00000}, {"IMAGE_SCN_LNK_NRELOC_OVFL", 0x01000000},
        {"IMAGE_SCN_MEM_DISCARDABLE", 0x02000000}, {"IMAGE_SCN_MEM_NOT_CACHED", 0x04000000}, {"IMAGE_SCN_MEM_NOT_PAGED", 0x08000000},
        {"IMAGE_SCN_MEM_SHARED", 0x10000000},     {"IMAGE_SCN_MEM_EXECUTE", 0x20000000},   {"IMAGE_SCN_MEM_READ", 0x40000000},
        {"IMAGE_SCN_MEM_WRITE", 0x80000000}};
    for (const auto& [name, mask] : masks) flags.add(name, mask);
    const auto enum_type = define(flags.fields());
    if (!union_type || !enum_type) return std::nullopt;
    StructType t("/PE/IMAGE_SECTION_HEADER");
    t.add("char[8]", "Name")
        .add(*union_type, "Misc")
        .add("ImageBaseOffset32", "VirtualAddress")
        .add("dword", "SizeOfRawData")
        .add("dword", "PointerToRawData")
        .add("dword", "PointerToRelocations")
        .add("dword", "PointerToLinenumbers")
        .add("word", "NumberOfRelocations")
        .add("word", "NumberOfLinenumbers")
        .add(*enum_type, "Characteristics");
    return define(t.fields());
  }

  /// layoutHeaders.
  void layout_headers() {
    create_header_data(image_base(), dos_header_type(), "DOS");
    if (pe_.rich().size > 0) create_header_data(image_base() + static_cast<std::uint64_t>(pe_.rich().offset), "IMAGE_RICH_HEADER", "Rich");
    create_header_data(image_base() + static_cast<std::uint64_t>(pe_.dos().e_lfanew), nt_header_type(), "NT");
    std::uint64_t start = image_base() + static_cast<std::uint64_t>(nt_.file.pointer_to_sections());
    for (const pe::SectionHeader& s : nt_.sections) {
      create_header_data(start, section_header_type(), "Section");
      later(start, Later::Eol, s.readable_name());
      start += pe::kSizeofSectionHeader;
    }
  }

  // --- the loader's comments (AbstractPeDebugLoader.setComment and processComments) -----------

  enum class Later { Plate, Pre, Post, Eol };
  /// Collected, a line per call, until processComments sets them.
  /// AbstractPeDebugLoader.demangle: a symbol's demangled signatures as its address's plate.
  void demangle(std::uint64_t address, const std::string& name) {
    const std::string text = demangler_.plate(name, sink_.function_at({space_, address}).has_value());
    if (!text.empty()) later(address, Later::Plate, text);
  }
  void later(std::uint64_t address, Later kind, const std::string& text) {
    std::string& buffer = later_[static_cast<int>(kind)][{space_, address}];
    if (!buffer.empty()) buffer += '\n';
    buffer += text;
  }
  /// processComments: each kind's in address order, an earlier load's too (even where this
  /// program has no memory).
  void process_comments() {
    static constexpr const char* kKinds[] = {"PLATE", "PRE", "POST", "EOL"};
    for (int k = 0; k < 4; ++k) {
      for (const auto& [where, text] : later_[k]) {
        if (where.first == space_) {
          comment(where.second, kKinds[k], text);
        } else {
          apply("comment", {{"address", Value::text(where.first + ":" + hex(where.second))}, {"kind", Value::text(kKinds[k])}, {"text", Value::text(text)}});
        }
      }
      later_[k].clear();
    }
  }

  // --- PeUtils --------------------------------------------------------------------------------

  /// PeUtils.createData: equivalent data (or a pointer of the same length) stays; else
  /// listing.createData, which clears nothing.
  bool pe_create_data(std::uint64_t address, const std::string& type) {
    const std::string path = type.starts_with('/') ? type : "/" + type;
    if (const auto unit = sink_.unit_containing({space_, address}); unit && !unit->instruction && unit->start.offset == address && unit->data_path) {
      if (*unit->data_path == path) return true;
      const auto pointer = [](const std::string& p) { return p.starts_with("/pointer") || p.ends_with(" *") || p.ends_with("*"); };
      const auto length = [this](const std::string& p) { return p.ends_with("32") ? 4 : p.ends_with("64") ? 8 : (nt_.optional.is_64bit() ? 8 : 4); };
      if (pointer(*unit->data_path) && pointer(path) && length(*unit->data_path) == length(path)) return true;
    }
    auto made = try_apply("create_data", {{"address", Value::text(at(address))}, {"type", Value::text(type)}});
    if (!made) {
      // CodeUnitInsertionException's own message, without the applier's op.
      std::string message = made.error().message;
      if (message.starts_with("create_data: ")) message.erase(0, std::string_view("create_data: ").size());
      log("[" + program_name_ + "]: failed to create " + type.substr(type.rfind('/') + 1) + " at " + padded_hex(address) + ": " + message);
      return false;
    }
    return true;
  }
  /// pe_create_data with a type still to define (create_data's `define`): kept only if the data has
  /// room, as createData resolves Java's only then. Its path once made.
  std::optional<std::string> pe_create_defined(std::uint64_t address, const Value::Object& definition) {
    const Value* path_value = find_member(definition, "path");
    const std::string path = path_value != nullptr && path_value->as_text() != nullptr ? *path_value->as_text() : std::string();
    if (const auto unit = sink_.unit_containing({space_, address}); unit && !unit->instruction && unit->start.offset == address && unit->data_path) {
      if (*unit->data_path == path) return path;
    }
    auto made = try_apply("create_data", {{"address", Value::text(at(address))}, {"define", Value::object(definition)}});
    if (!made) {
      std::string message = made.error().message;
      if (message.starts_with("create_data: ")) message.erase(0, std::string_view("create_data: ").size());
      log("[" + program_name_ + "]: failed to create " + path.substr(path.rfind('/') + 1) + " at " + padded_hex(address) + ": " + message);
      return std::nullopt;
    }
    if (made->as_text() == nullptr) return std::nullopt;
    return *made->as_text();
  }
  void comment(std::uint64_t address, const char* kind, const std::string& text) {
    apply("comment", {{"address", Value::text(at(address))}, {"kind", Value::text(kind)}, {"text", Value::text(text)}});
  }
  void directory_bookmark(std::uint64_t address, const std::string& name) {
    apply("bookmark", {{"address", Value::text(at(address))}, {"type", Value::text("Info")}, {"category", Value::text("PE Header")}, {"comment", Value::text(name)}});
  }
  /// DataDirectory.va, not binary: the RVA from the image base, wrapping to 32 bits on PE32.
  [[nodiscard]] std::uint64_t va(std::int64_t rva) const {
    const std::uint64_t v = static_cast<std::uint64_t>(rva) + image_base();
    return nt_.optional.is_64bit() ? v : v & 0xffffffffULL;
  }
  [[nodiscard]] bool in_memory(std::uint64_t address) const {
    return std::ranges::any_of(sink_.blocks(), [&](const BlockInfo& b) { return b.contains({space_, address}); });
  }
  /// The directory entry, if the file has it, its RVA isn't 0, it's in the image, and (for those
  /// that check) its size isn't negative: processDataDirectory's conditions to parse.
  [[nodiscard]] const pe::DataDirectoryEntry* directory(int index, bool validate_size = true) const {
    if (index >= static_cast<int>(table_.size()) || !table_[static_cast<std::size_t>(index)].entry.readable) return nullptr;
    const pe::DataDirectoryEntry& d = table_[static_cast<std::size_t>(index)].entry;
    if (d.virtual_address == 0 || !nt_.check_rva(d.virtual_address)) return nullptr;
    if (d.size < 0 && validate_size) return nullptr;
    return &d;
  }

  // --- the directory table as processDataDirectories reads it --------------------------

  /// The (VA, size) a step's constructor read with the shared reader, or what its read threw.
  struct TableEntry {
    pe::DataDirectoryEntry entry;
    std::uint64_t at = 0;  ///< where the reader was for it
    std::optional<std::string> error;
  };

  /// The steps from `first` on, each reading its entry where the one before left the reader, from
  /// `at`: readNextInt for the VA, then the size, the reader moving only past what was read.
  void read_table(std::size_t first, std::uint64_t at) {
    BinaryReader r(pe_.provider(), true);
    for (std::size_t i = first; i < table_.size(); ++i) {
      TableEntry e;
      e.at = at;
      try {
        e.entry.virtual_address = r.s32(at);
        at += 4;
        e.entry.size = r.s32(at);
        at += 4;
      } catch (const IoError& x) {
        e.entry.readable = false;
        e.error = x.what();
      }
      table_[i] = std::move(e);
    }
  }

  /// The IOExceptions of the steps before `step` whose entries couldn't be read, each logged once,
  /// as processDataDirectories logs them (its TLS step's catch names GlobalPointerDataDirectory).
  void entry_errors_before(std::size_t step) {
    static constexpr const char* kSteps[] = {"ExportDataDirectory", "ImportDataDirectory", "ResourceDataDirectory", "ExceptionDataDirectory",
                                             "SecurityDataDirectory", "BaseRelocationDataDirectory", "DebugDataDirectory",
                                             "ArchitectureDataDirectory", "GlobalPointerDataDirectory", "GlobalPointerDataDirectory",
                                             "LoadConfigDataDirectory", "BoundImportDataDirectory", "ImportAddressTableDataDirectory",
                                             "DelayImportDataDirectory", "COMDescriptorDataDirectory"};
    for (; entries_logged_ < step && entries_logged_ < table_.size() && entries_logged_ < std::size(kSteps); ++entries_logged_) {
      if (const auto& error = table_[entries_logged_].error) log(std::string(kSteps[entries_logged_]) + "> " + *error);
    }
  }

  // --- exports (ExportDataDirectory) ------------------------------------------------------------

  struct Export {
    std::uint64_t address = 0;
    std::int32_t ordinal = 0;
    std::string name, comment;
    bool forwarded = false;
    std::string forwarder;  ///< LIBRARY.symbol
  };

  /// US-ASCII decoding: a byte past 0x7f is U+FFFD.
  static std::string ascii_text(const std::string& bytes) {
    std::string s;
    for (const char c : bytes) s += static_cast<unsigned char>(c) < 0x80 ? std::string(1, c) : std::string("\xEF\xBF\xBD");
    return s;
  }

  /// ExportDataDirectory.parse: an export per function with an entry point, named by the name
  /// table if a name's ordinal is its index, forwarded if it points into the directory.
  void parse_exports() {
    entry_errors_before(1);
    const pe::DataDirectoryEntry* d = directory(0);
    if (d == nullptr) return;
    const auto ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr < 0) return;
    BinaryReader r(pe_.provider(), true);
    try {
      const auto p = static_cast<std::uint32_t>(ptr);
      ExportHeader h;
      h.name = r.s32(p + 12);
      h.base = r.s32(p + 16);
      h.functions = r.s32(p + 20);
      h.names = r.s32(p + 24);
      h.address_of_functions = r.s32(p + 28);
      h.address_of_names = r.s32(p + 32);
      h.address_of_ordinals = r.s32(p + 36);
      const std::int32_t start = d->virtual_address, end = start + d->size;
      if (const auto name_ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(h.name)); name_ptr > 0) (void)ascii_bytes(r, static_cast<std::uint32_t>(name_ptr));
      auto functions_ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(h.address_of_functions));
      if ((h.functions > 0 && functions_ptr < 0) || h.functions > pe::kMaxSaneCount) h.functions = 0;
      const auto names_ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(h.address_of_names));
      if (h.names > 0 && names_ptr < 0) h.names = 0;
      const auto ordinals_ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(h.address_of_ordinals));
      if ((h.names > 0 && ordinals_ptr < 0) || h.names > pe::kMaxSaneCount) h.names = 0;
      export_header_ = h;
      std::vector<Export> found;
      for (std::int32_t i = 0; i < h.functions; ++i, functions_ptr += 4) {
        const std::int32_t rva = r.s32(static_cast<std::uint32_t>(functions_ptr));
        if (rva == 0) continue;
        Export e;
        e.address = static_cast<std::uint64_t>(static_cast<std::uint32_t>(rva)) + image_base();
        if (!nt_.optional.is_64bit()) e.address &= 0xffffffffULL;
        for (std::int32_t j = 0; j < h.names; ++j) {
          if (r.u16(static_cast<std::uint32_t>(ordinals_ptr + j * 2)) != i) continue;
          const std::int32_t name_rva = r.s32(static_cast<std::uint32_t>(names_ptr + j * 4));
          const auto name_ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(name_rva));
          if (name_ptr < 0) return;  // "Invalid RVA": the parse fails
          e.name = ascii_text(ascii_bytes(r, static_cast<std::uint32_t>(name_ptr)));
          break;
        }
        e.ordinal = i + h.base;
        e.comment = "0x" + hex(static_cast<std::uint32_t>(rva)) + "  " + std::to_string(e.ordinal) + "  " + e.name;
        if (rva >= start && rva < end) {
          const auto at_ = static_cast<std::int32_t>(nt_.rva_to_pointer(rva));
          if (at_ < 0) return;
          e.forwarder = ascii_text(ascii_bytes(r, static_cast<std::uint32_t>(at_)));
          e.comment += "  (forwarder -> " + e.forwarder + ")";
          e.forwarded = true;
        }
        found.push_back(std::move(e));
      }
      exports_ = std::move(found);
      exports_parsed_ = true;
    } catch (const IoError& e) {
      log(std::string("ExportDataDirectory> ") + e.what());
      export_header_.reset();
    }
  }

  /// MemoryBlockUtils.addExternalBlock, when there's no EXTERNAL block yet: an artificial one at
  /// the next 0x1000 past the highest block. Gives where it starts.
  std::optional<std::uint64_t> external_block(std::int64_t length) {
    std::optional<std::uint64_t> highest;
    for (const BlockInfo& b : sink_.blocks()) {
      if (b.overlay || b.length == 0) continue;
      highest = std::max(highest.value_or(0), b.start.offset + b.length - 1);
    }
    const std::uint64_t start = highest ? *highest + 0x1000 - (*highest % 0x1000) : 0x1000;
    if (!try_apply("block_uninitialized", {{"name", Value::text("EXTERNAL")},
                                           {"address", Value::text(at(start))},
                                           {"length", Value::integer(length)},
                                           {"flags", Value::integer(kRead | kWrite | detail::kArtificial)},
                                           {"comment", Value::text("NOTE: This block is artificial and is used to make relocations work correctly")}})) {
      return std::nullopt;
    }
    return start;
  }

  /// IBO32 data at `address` (PeUtils.createData), and its value, if it's that and has one.
  std::optional<std::uint64_t> image_base_offset_at(std::uint64_t address) {
    pe_create_data(address, "ImageBaseOffset32");
    const auto unit = sink_.unit_containing({space_, address});
    if (!unit || unit->instruction || unit->start.offset != address || !unit->data_path || *unit->data_path != "/ImageBaseOffset32") return std::nullopt;
    const auto bytes = sink_.read({space_, address}, 4);
    if (!bytes) return std::nullopt;
    std::uint32_t offset = 0;
    for (std::size_t b = 4; b-- > 0;) offset = (offset << 8) | static_cast<std::uint8_t>((*bytes)[b]);
    // getValue: an offset of 0 is no address ("NaP"), so a table's loop stops at an empty slot.
    if (offset == 0) return std::nullopt;
    return image_base() + offset;
  }
  /// Data.addOperandReference, IMPORTED, and none of the operand's references primary.
  void imported_reference(std::uint64_t from, std::uint64_t to) {
    apply("ref_memory", {{"from", Value::text(at(from))}, {"to", Value::text(at(to))}, {"op_index", Value::integer(0)}, {"type", Value::text("DATA")}});
    apply("ref_primary", {{"from", Value::text(at(from))}, {"to", Value::text(at(to))}, {"op_index", Value::integer(0)}, {"primary", Value::boolean(false)}});
  }

  /// ExportDataDirectory.markup: the directory, the library's name, and the three tables.
  void markup_exports() {
    if (!exports_parsed_ || !export_header_) return;
    const ExportHeader& h = *export_header_;
    const std::uint64_t address = va(nt_.optional.directories[0].virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_EXPORT");
    StructType t("/PE/IMAGE_DIRECTORY_ENTRY_EXPORT");
    t.add("dword", "Characteristics").add("dword", "TimeDateStamp").add("word", "MajorVersion").add("word", "MinorVersion");
    t.add("ImageBaseOffset32", "Name").add("dword", "Base").add("dword", "NumberOfFunctions").add("dword", "NumberOfNames");
    t.add("ImageBaseOffset32", "AddressOfFunctions").add("ImageBaseOffset32", "AddressOfNames").add("ImageBaseOffset32", "AddressOfNameOrdinals");
    if (const auto type = define(t.fields())) pe_create_data(address, *type);
    if (h.name > 0) {
      const std::uint64_t name = va(h.name);
      pe_create_data(name, "TerminatedCString");
      comment(name, "PLATE", "Export Library Name");
    }
    std::uint64_t functions = va(h.address_of_functions), names = va(h.address_of_names), ordinals = va(h.address_of_ordinals);
    for (std::int32_t i = 0; i < h.functions; ++i, functions += 4) {
      if (i == 0) comment(functions, "PLATE", "Export Function Pointers");
      const auto to = image_base_offset_at(functions);
      if (!to) break;  // "Invalid or missing function"
      imported_reference(functions, *to);
    }
    for (std::int32_t i = 0; i < h.names; ++i, ordinals += 2) {
      if (i == 0) comment(ordinals, "PLATE", "Export Ordinal Values");
      pe_create_data(ordinals, "word");
    }
    for (std::int32_t i = 0; i < h.names; ++i, names += 4) {
      if (i == 0) comment(names, "PLATE", "Export Name Pointers");
      const auto to = image_base_offset_at(names);
      if (!to) break;  // "Invalid or missing data"
      imported_reference(names, *to);
      pe_create_data(*to, "TerminatedCString");
    }
  }

  /// processExports: each export's PRE comment, entry point and labels (its name, Ordinal_N); a
  /// forwarder's string, and a thunk in the EXTERNAL block to the library's function.
  void process_exports() {
    if (nt_.optional.directories.empty()) return;
    const int pointer = nt_.optional.is_64bit() ? 8 : 4;
    std::optional<std::uint64_t> external;
    if (const auto forwarded = std::ranges::count_if(exports_, [](const Export& e) { return e.forwarded; }); forwarded > 0) {
      external = external_block(static_cast<std::int64_t>(forwarded) * pointer);
    }
    for (const Export& e : exports_) {
      later(e.address, Later::Pre, e.comment);
      if (e.forwarded) {
        if (!pe_create_data(e.address, "TerminatedCString") || !external) continue;
        std::size_t dot = e.forwarder.find('.');
        if (dot == std::string::npos) dot = 0;
        const std::string library = to_upper(e.forwarder.substr(0, dot) + ".dll"), symbol = e.forwarder.substr(dot + 1);
        const std::string thunk = at(*external);
        *external += static_cast<std::uint64_t>(pointer);
        apply("entry_point", {{"address", Value::text(thunk)}});
        if (!try_apply("function_create", {{"entry", Value::text(thunk)}, {"last", Value::text(thunk)}, {"name", Value::text(e.name)}})) continue;
        const auto location = try_apply("external_location", {{"library", Value::text(library)}, {"label", Value::text(symbol)}});
        if (!location || location->as_text() == nullptr) continue;
        apply("external_location_function", {{"address", Value::text(*location->as_text())}});
        apply("function_thunk", {{"entry", Value::text(thunk)}, {"to", Value::text(*location->as_text())}});
        (void)try_apply("create_label", {{"address", Value::text(thunk)}, {"name", Value::text("Ordinal_" + std::to_string(e.ordinal))}});
        apply("ref_memory", {{"from", Value::text(at(e.address))}, {"to", Value::text(thunk)}, {"op_index", Value::integer(0)}, {"type", Value::text("DATA")}});
        later(*external - static_cast<std::uint64_t>(pointer), Later::Plate, e.comment);
        continue;
      }
      apply("entry_point", {{"address", Value::text(at(e.address))}});
      if (try_apply("create_label", {{"address", Value::text(at(e.address))}, {"name", Value::text(e.name)}})) {
        (void)try_apply("create_label", {{"address", Value::text(at(e.address))}, {"name", Value::text("Ordinal_" + std::to_string(e.ordinal))}});
      }
    }
  }

  // --- resources (ResourceDataDirectory, ResourceDirectory and its entries) ---------------------

  struct ResourceDirectory;
  struct ResourceEntry {
    bool name_entry = false, first_level = false;
    std::int32_t name = 0, offset_to_data = 0;
    std::optional<std::pair<int, std::string>> string;  ///< IMAGE_RESOURCE_DIR_STRING_U: its length (a short) and text
    std::unique_ptr<ResourceDirectory> sub;
    std::optional<std::pair<std::int32_t, std::int32_t>> data;  ///< IMAGE_RESOURCE_DATA_ENTRY's offset and size
    [[nodiscard]] int id() const { return name & 0xffff; }
    [[nodiscard]] std::int32_t name_offset() const { return name & 0x7fffffff; }
    [[nodiscard]] std::int32_t offset_to_directory() const { return offset_to_data & 0x7fffffff; }
    /// toString: its string, a predefined type's name, or the id in hex.
    [[nodiscard]] std::string text() const {
      static constexpr const char* kPredefined[] = {"0", "Cursor", "Bitmap", "Icon", "Menu", "Dialog", "StringTable", "FontDir", "Font",
                                                    "Accelerator", "RC_Data", "MessageTable", "GroupCursor", "13", "GroupIcon", "15", "Version",
                                                    "DialogInclude", "18", "PlugAndPlay", "VXD", "ANI_Cursor", "ANI_Icon", "HTML", "Manifest"};
      if (name_entry && string) return string->second;
      if (!name_entry && first_level && id() <= 24) return kPredefined[id()];
      return hex(static_cast<std::uint32_t>(id()));
    }
  };
  struct ResourceDirectory {
    std::vector<ResourceEntry> entries;
  };
  struct ResourceInfo {
    std::int32_t address = 0, size = 0, type = 0, id = 0;
    std::string name;
  };


  /// ResourceDataDirectory.parse: the tree from the root, each directory read once.
  void parse_resources() {
    entry_errors_before(3);
    const pe::DataDirectoryEntry* d = directory(2);
    if (d == nullptr) return;
    const auto ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr < 0) return;
    BinaryReader r(pe_.provider(), true);
    std::set<std::int32_t> seen;  // directoryMap
    try {
      auto root = std::make_unique<ResourceDirectory>();
      read_resource_directory(r, ptr, ptr, true, seen, *root);
      resource_root_ = std::move(root);
    } catch (const IoError& e) {
      log(std::string("ResourceDataDirectory> ") + e.what());
    }
  }

  void read_resource_directory(const BinaryReader& r, std::int32_t index, std::int32_t base, bool first_level, std::set<std::int32_t>& seen, ResourceDirectory& dir) {
    if (!nt_.check_pointer(index)) return;  // "Invalid file index"
    if (!seen.insert(index).second) return;  // "Duplicate ResourceDirectory"
    const auto p = static_cast<std::uint32_t>(index);
    (void)r.s32(p);
    (void)r.s32(p + 4);
    (void)r.s16(p + 8);
    (void)r.s16(p + 10);
    std::int16_t named = r.s16(p + 12), ids = r.s16(p + 14);
    index += 16;
    const std::int64_t rva = static_cast<std::int64_t>(index) + static_cast<std::int64_t>(named + ids) * 8;
    if (!nt_.check_rva(rva) || rva < 0 || rva > static_cast<std::int64_t>(r.length())) named = ids = 0;  // "Too many resource entries"
    const auto entries = [&](int count, bool name_entry) -> bool {
      for (int i = 0; i < count; ++i) {
        if (!nt_.check_pointer(index)) return false;
        ResourceEntry e;
        if (!read_resource_entry(r, index, base, name_entry, first_level, seen, e)) return false;
        dir.entries.push_back(std::move(e));
        index += 8;
      }
      return true;
    };
    if (entries(named, true)) (void)entries(ids, false);
  }

  /// ResourceDirectoryEntry's constructor: whether it's valid.
  bool read_resource_entry(const BinaryReader& r, std::int32_t index, std::int32_t base, bool name_entry, bool first_level, std::set<std::int32_t>& seen, ResourceEntry& e) {
    e.name_entry = name_entry;
    e.first_level = first_level;
    const auto p = static_cast<std::uint32_t>(index);
    e.name = r.s32(p);
    e.offset_to_data = r.s32(p + 4);
    const auto reachable = [&](std::int32_t at_) { return nt_.check_rva(at_) || (0 < at_ && at_ < static_cast<std::int64_t>(r.length())); };
    if (e.name < 0) {  // the name is a string
      const std::int32_t at_ = e.name_offset() + base;
      if (!reachable(at_)) return false;
      const std::uint16_t length = r.u16(static_cast<std::uint32_t>(at_));
      e.string = std::pair{static_cast<int>(static_cast<std::int16_t>(length)), utf16_text(r, static_cast<std::uint32_t>(at_) + 2, length)};
    }
    if (e.offset_to_data < 0) {  // the data is a directory
      const std::int32_t at_ = e.offset_to_directory() + base;
      if (!reachable(at_)) return false;
      e.sub = std::make_unique<ResourceDirectory>();
      read_resource_directory(r, at_, base, false, seen, *e.sub);
    } else {
      const std::int32_t at_ = e.offset_to_data + base;
      if (!reachable(at_)) return false;
      const auto q = static_cast<std::uint32_t>(at_);
      e.data = std::pair{r.s32(q), r.s32(q + 4)};
      (void)r.s32(q + 8);
      (void)r.s32(q + 12);
    }
    return true;
  }

  /// ResourceDirectoryEntry.getResources: its data's, then its directory's, named on the way up.
  static std::vector<ResourceInfo> resources_of(const ResourceEntry& e, int level) {
    std::vector<ResourceInfo> out;
    if (e.data) out.push_back({e.data->first, e.data->second, 0, 0, e.text()});
    if (e.sub) {
      for (const ResourceEntry& child : e.sub->entries) {
        for (ResourceInfo& info : resources_of(child, level + 1)) {
          info.name = e.text() + "_" + info.name;
          if (!e.name_entry) {
            if (level == 0) info.type = e.id();
            if (level == 1) info.id = e.id();
          }
          out.push_back(std::move(info));
        }
      }
    }
    return out;
  }

  /// ResourceDataDirectory.markup: each resource labeled, laid out by its type and commented,
  /// then the directories, their entries, data entries and strings.
  void markup_resources() {
    if (!resource_root_) return;
    const std::uint64_t base = va(nt_.optional.directories[2].virtual_address);
    if (!in_memory(base)) return;
    directory_bookmark(base, "IMAGE_DIRECTORY_ENTRY_RESOURCE");
    std::vector<ResourceInfo> resources;
    for (const ResourceEntry& e : resource_root_->entries) {
      for (ResourceInfo& info : resources_of(e, 0)) {
        info.name = "Rsrc_" + info.name;
        resources.push_back(std::move(info));
      }
    }
    std::ranges::stable_sort(resources, {}, &ResourceInfo::type);
    for (const ResourceInfo& info : resources) {
      std::uint64_t address = va(info.address);
      if (!try_apply("create_label", {{"address", Value::text(at(address))}, {"name", Value::text(info.name)}})) log("Invalid Input Exception: " + info.name);
      const std::string note = "Size of resource: 0x" + hex(static_cast<std::uint32_t>(info.size)) + " bytes";
      const auto bytes = [&]() {
        if (info.size <= 0) throw IoError("Array dimension must be positive");  // ends the resources, as Java's catch does
        pe_create_data(address, "byte[" + std::to_string(info.size) + "]");
      };
      std::string extra;
      // Memory.getInt there: none where it can't be read.
      const auto magic = [&]() -> std::optional<std::uint32_t> {
        const auto b = sink_.read({space_, address}, 4);
        if (!b) return std::nullopt;
        std::uint32_t v = 0;
        for (std::size_t i = 4; i-- > 0;) v = (v << 8) | static_cast<std::uint8_t>((*b)[i]);
        return v;
      };
      const auto image = [&]() -> std::optional<std::string> {
        const auto m = magic();
        if (m == 0x474e5089U) return "PNG-Image";
        if (m == 0x47494638U) return "GIF-Image";
        return std::nullopt;
      };
      // PeUtils.createData with what there is: for none, createData's NullPointerException is logged.
      const auto typed = [&](const std::optional<std::string>& type) {
        if (!type) {
          log("Cannot invoke \"ghidra.program.model.data.DataType.getLength()\" because \"dataType\" is null");
          return false;
        }
        return pe_create_data(address, *type);
      };
      try {
        switch (info.type) {
          case 0: {  // RT_NOTDEFINED: images, sounds and event tables by their names' prefix
            if (info.name.starts_with("Rsrc_IMAGE") || info.name.starts_with("Rsrc_PNG")) {
              (void)typed(image());
            } else if (info.name.starts_with("Rsrc_WAV")) {
              (void)typed(magic() == 0x46464952U ? std::optional<std::string>("WAVE-Sound") : std::nullopt);
            } else if (info.name.starts_with("Rsrc_MIDI")) {
              (void)typed(magic() == 0x6468544dU ? std::optional<std::string>("MIDI-Score") : std::nullopt);
            } else if (info.name.starts_with("Rsrc_WEVT") || info.name.starts_with("Rsrc_MUI")) {
              // Laid out first, so what getAllComponents throws is logged bare, as PeUtils logs it.
              const bool wevt = info.name.starts_with("Rsrc_WEVT");
              if (magic() == (wevt ? 0x4d495243U : 0xfecdfecdU)) {
                const std::uint64_t max = nt_.optional.is_64bit() ? ~std::uint64_t{0} : 0xffffffffULL;
                const auto layout = wevt ? program::wevt_components(memory_at(address), address, max, false) : program::mui_components(memory_at(address), address, max, false);
                if (layout.thrown) {
                  log(*layout.thrown);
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
              comment(address, "EOL", "Rsrc String ID " + std::to_string((info.id - 1) * 0x10 + s));
              pe_create_data(address, "PascalUnicode");
              // getDataAt: the string, or an undefined byte where it couldn't go; nothing at an instruction.
              const auto unit = sink_.unit_containing({space_, address});
              if (unit && !unit->instruction && unit->start.offset == address && unit->data_path) {
                address = unit->start.offset + unit->length;
              } else if (!(unit && unit->instruction) && in_memory(address)) {
                address += 1;
              }
            }
            break;
          case 16: version_info(address, info); break;
          case 24: pe_create_data(address, "TerminatedCString"); break;
          case 2: (void)typed("BitmapResource"); break;
          case 3: (void)typed(image().value_or("IconResource")); break;
          case 4:
            if (typed("MenuResource")) extra = "\n" + menu_comment(address);
            break;
          case 5:
            if (typed("DialogResource")) extra = "\n" + dialog_comment(address);
            break;
          case 14: (void)typed("GroupIconResource"); break;
          case 23:
            // createData(addr, html, size): its length is the resource's.
            if (!try_apply("create_data", {{"address", Value::text(at(address))}, {"type", Value::text("HTML-Resource")}, {"length", Value::integer(info.size)}})) {
              log("[" + program_name_ + "]: failed to create HTML-Resource at " + hex(address));
            }
            break;
          default: bytes(); break;
        }
      } catch (const IoError& e) {
        log(std::string("Invalid resource data: ") + e.what());
        break;
      }
      comment(address, "PLATE", info.name + " " + note + extra);
    }
    markup_resource_directory(*resource_root_, base, base);
  }

  /// A MemBuffer over memory from `address`.
  [[nodiscard]] program::ByteAt memory_at(std::uint64_t address) const {
    return [this, address](std::uint64_t offset) -> std::optional<std::uint8_t> {
      const auto b = sink_.read({space_, address + offset}, 1);
      if (!b) return std::nullopt;
      return static_cast<std::uint8_t>((*b)[0]);
    };
  }
  /// A unicode component's getDefaultValueRepresentation, its 'u' dropped (fixupStringRepForDisplay).
  [[nodiscard]] std::string unicode_text(std::uint64_t address, int length) const {
    const auto b = sink_.read({space_, address}, static_cast<std::size_t>(length));
    std::vector<std::uint8_t> bytes;
    if (b) {
      for (const std::byte x : *b) bytes.push_back(static_cast<std::uint8_t>(x));
    }
    const auto r = program::render_string_bytes(bytes, "UTF-16", "FIXED_LEN", false);
    std::string s = r ? r->representation : std::string();
    if (s.starts_with("u\"") || s.starts_with("U\"")) s.erase(0, 1);
    return s;
  }

  /// setExtraCommentForMenuResource: each item's string, indented by its depth.
  std::string menu_comment(std::uint64_t address) {
    const auto components = program::menu_components(memory_at(address), false);
    if (!components) return "null";
    const program::ByteAt bytes = memory_at(address);
    const auto s16 = [&](int offset) {
      const auto a = bytes(static_cast<std::uint64_t>(offset)), b = bytes(static_cast<std::uint64_t>(offset) + 1);
      if (!a || !b) throw IoError("menu");
      return static_cast<std::int16_t>(*a | (*b << 8));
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
      std::string text = unicode_text(address + static_cast<std::uint64_t>(c.offset), c.length);
      std::erase(text, '"');
      comment += text.empty() ? std::string("-------------------\n") : text + "\n";
      if ((option & 0x10) != 0) {
        parents.push_back(option);
      } else if ((option & 0x80) != 0) {
        std::int16_t parent = 0;
        do {
          if (parents.empty()) throw IoError("EmptyStackException");
          parent = parents.back();
          parents.pop_back();
        } while ((parent & 0x80) != 0);
      }
    }
    return comment;
  }

  /// setExtraCommentForDialogResource: a DLGTEMPLATE's menu, class, title and font, then its items.
  std::string dialog_comment(std::uint64_t address) {
    const auto components = program::dialog_components(memory_at(address), address, false);
    if (!components || components->empty() || (*components)[0].type_name != "DLGTEMPLATE") return "";
    const program::ByteAt bytes = memory_at(address);
    const auto u8 = [&](int offset) {
      const auto b = bytes(static_cast<std::uint64_t>(offset));
      if (!b) throw IoError("dialog");
      return *b;
    };
    const auto s16 = [&](int offset) { return static_cast<std::int16_t>(u8(offset) | (u8(offset + 1) << 8)); };
    // getComponentContaining: none past the last, which Java trips on.
    const auto containing = [&](int offset) -> const program::DynamicComponent& {
      for (const program::DynamicComponent& c : *components) {
        if (offset >= c.offset && offset < c.offset + c.length) return c;
      }
      throw IoError("NullPointerException");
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
      if (c->type_name == "unicode") comment += unicode_text(address + static_cast<std::uint64_t>(offset), c->length);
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
        if (c->type_name == "unicode") comment += unicode_text(address + static_cast<std::uint64_t>(offset), c->length);
      }
    }
    return comment;
  }

  void markup_resource_directory(const ResourceDirectory& dir, std::uint64_t address, std::uint64_t base) {
    StructType t("/PE/IMAGE_RESOURCE_DIRECTORY");
    t.add("dword", "Characteristics").add("dword", "TimeDateStamp").add("word", "MajorVersion").add("word", "MinorVersion");
    t.add("word", "NumberOfNamedEntries").add("word", "NumberOfIdEntries");
    if (const auto type = define(t.fields())) pe_create_data(address, *type);
    address += 16;
    for (const ResourceEntry& e : dir.entries) {
      if (const auto type = resource_entry_type()) pe_create_data(address, *type);
      address += 8;
      if (e.sub) markup_resource_directory(*e.sub, base + static_cast<std::uint64_t>(e.offset_to_directory()), base);
      if (e.data) {
        StructType d("/PE/IMAGE_RESOURCE_DATA_ENTRY");
        d.add("dword", "OffsetToData").add("dword", "Size").add("dword", "CodePage").add("dword", "Reserved");
        if (const auto type = define(d.fields())) pe_create_data(base + static_cast<std::uint64_t>(static_cast<std::int64_t>(e.offset_to_data)), *type);
      }
      if (e.string && e.string->first > 0) {
        const int bytes = e.string->first * 2;
        StructType s("/PE/IMAGE_RESOURCE_DIR_STRING_U_" + std::to_string(bytes));
        s.add("word", "Length").add("unicode", "NameString", "", bytes);
        if (const auto type = define(s.fields())) pe_create_data(base + static_cast<std::uint64_t>(e.name_offset()), *type);
      }
    }
  }

  /// ResourceDirectoryEntry.toDataType: unions of a packed structure of bit-fields and the words.
  std::optional<std::string> resource_entry_type() {
    StructType name_struct("/PE/IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct");
    name_struct.packed().add_bitfield("dword", 31, "NameOffset").add_bitfield("dword", 1, "NameIsString");
    const auto name_type = define(name_struct.fields());
    if (!name_type) return std::nullopt;
    StructType name_union("/PE/IMAGE_RESOURCE_DIRECTORY_ENTRY_NameUnion");
    name_union.as_union().add(*name_type, "IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct").add("dword", "Name").add("word", "Id");
    const auto name_union_type = define(name_union.fields());
    // The directory's structure and union are left in the root category, as Java leaves them.
    StructType offset_struct("/IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct");
    offset_struct.packed().add_bitfield("dword", 31, "OffsetToDirectory").add_bitfield("dword", 1, "DataIsDirectory");
    const auto offset_type = define(offset_struct.fields());
    if (!name_union_type || !offset_type) return std::nullopt;
    StructType offset_union("/IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryUnion");
    offset_union.as_union().add("dword", "OffsetToData").add(*offset_type, "IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct");
    const auto offset_union_type = define(offset_union.fields());
    if (!offset_union_type) return std::nullopt;
    StructType entry("/PE/IMAGE_RESOURCE_DIRECTORY_ENTRY");
    entry.add(*name_union_type, "NameUnion").add(*offset_union_type, "DirectoryUnion");
    return define(entry.fields());
  }

  // --- version info (VS_VERSION_INFO, VS_VERSION_CHILD) ------------------------------------------

  struct VersionChild {
    std::int64_t relative = 0;  ///< from its parent
    std::optional<std::string> name, data_type;
    int name_units = 0, value_alignment = 0;
    std::optional<std::string> value;
    bool has_children = false;
    std::vector<VersionChild> children;
  };

  /// VS_VERSION_CHILD's constructor, reading on from `at`.
  static VersionChild read_version_child(const BinaryReader& r, std::uint64_t& at_, std::int64_t relative, const std::optional<std::string>& parent,
                                         std::map<std::string, std::string>& values) {
    VersionChild c;
    c.relative = relative;
    const std::uint64_t start = at_;
    const std::int16_t size = r.s16(at_);
    at_ += 2;
    if (size == 0) return c;
    const std::int16_t value_size = r.s16(at_);
    at_ += 4;
    int units = 0;
    c.name = utf16_text(r, at_, std::nullopt, &units);
    c.name_units = units - 1;
    at_ += 2 * static_cast<std::uint64_t>(units);
    c.value_alignment = static_cast<int>((4 - at_ % 4) % 4);
    at_ += static_cast<std::uint64_t>(c.value_alignment);
    if (!parent) {
      c.data_type = c.name;
      c.has_children = true;
    } else if (*parent == "StringFileInfo") {
      c.data_type = "StringTable";
      c.has_children = true;
    } else if (*parent == "VarFileInfo") {
      c.data_type = "Var";
      if (value_size > 0) {
        c.value = hex(r.u32(at_));
        at_ += 4;
      }
    } else if (*parent == "StringTable") {
      c.data_type = "StringInfo";
      if (value_size > 0) {
        int read = 0;
        c.value = utf16_text(r, at_, std::nullopt, &read);
        at_ += 2 * static_cast<std::uint64_t>(read);
      }
    }
    if (c.has_children) {
      while (static_cast<std::int64_t>(at_) < static_cast<std::int64_t>(start) + size) {
        c.children.push_back(read_version_child(r, at_, static_cast<std::int64_t>(at_ - start), c.data_type, values));
      }
    } else if (value_size > 0 && c.value) {
      values[*c.name] = *c.value;
    }
    return c;
  }

  /// processVersionInfo: VS_VERSION_INFO, its children laid out, and their strings as properties.
  void version_info(std::uint64_t address, const ResourceInfo& info) {
    const auto ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(info.address));
    if (ptr < 0) {
      log("Invalid RVA " + hex(static_cast<std::uint32_t>(info.address)));
      return;
    }
    BinaryReader r(pe_.provider(), true);
    const auto start = static_cast<std::uint64_t>(static_cast<std::uint32_t>(ptr));
    std::uint64_t at_ = start;
    const std::int16_t length = r.s16(at_);
    at_ += 6;
    int units = 0;
    (void)utf16_text(r, at_, std::nullopt, &units);
    at_ += 2 * static_cast<std::uint64_t>(units);
    const int padding = static_cast<int>((4 - at_ % 4) % 4);
    at_ += static_cast<std::uint64_t>(padding);
    at_ += 4 + 4 + 8 + 8 + 8;  // Signature to FileFlagsMask
    for (int i = 0; i < 5; ++i) (void)r.s32(at_ + 4 * static_cast<std::uint64_t>(i));
    at_ += 20;
    std::vector<VersionChild> children;
    std::map<std::string, std::string> values;
    while (static_cast<std::int64_t>(at_) < static_cast<std::int64_t>(start) + length) {
      children.push_back(read_version_child(r, at_, static_cast<std::int64_t>(at_ - start), std::nullopt, values));
    }
    StructType t("/PE/VS_VERSION_INFO");
    t.add("word", "StructLength").add("word", "ValueLength").add("word", "StructType").add("unicode", "Info", "", units * 2);
    if (padding > 0) t.add("byte[" + std::to_string(padding) + "]", "Padding");
    t.add("dword", "Signature").add("word[2]", "StructVersion").add("word[4]", "FileVersion").add("word[4]", "ProductVersion");
    t.add("dword[2]", "FileFlagsMask").add("dword", "FileFlags").add("dword", "FileOS").add("dword", "FileType").add("dword", "FileSubtype").add("dword", "FileTimestamp");
    if (const auto type = define(t.fields())) pe_create_data(address, *type);
    for (const VersionChild& c : children) markup_version_child(c, address);
    // The strings as program properties, by their sorted keys ("." can't be in an option's name).
    for (const auto& [key, value] : values) {
      std::string name;
      for (const char ch : key) name += ch == '.' ? std::string("_dot_") : std::string(1, ch);
      apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text("PE Property[" + name + "]")}, {"type", Value::text("string")},
                           {"value", Value::text(value)}});
    }
  }

  void markup_version_child(const VersionChild& c, std::uint64_t parent) {
    const std::uint64_t address = parent + static_cast<std::uint64_t>(c.relative);
    if (!c.name || !c.data_type) return;
    StructType t("/PE/" + *c.data_type);
    t.add("word", "wLength").add("word", "wValueLength").add("word", "wType");
    if (const auto type = define(t.fields())) pe_create_data(address, *type);
    pe_create_data(address + 6, "TerminatedUnicode");
    const std::uint64_t value = address + static_cast<std::uint64_t>((c.name_units + 1) * 2 + c.value_alignment + 6);
    if (c.value && *c.data_type == "StringInfo") {
      pe_create_data(value, "TerminatedUnicode");
    } else if (c.value && *c.data_type == "Var") {
      pe_create_data(value, "dword");
    } else if (c.has_children) {
      for (const VersionChild& child : c.children) markup_version_child(child, address);
    }
  }

  // --- imports ---------------------------------------------------------------------------------

  struct Thunk {
    std::uint64_t value = 0;
    bool ordinal = false;
    std::optional<std::pair<std::int16_t, std::string>> by_name;  ///< ImportByName's hint and name
  };
  struct Descriptor {
    std::int32_t original_first_thunk = 0, time_date_stamp = 0, forwarder_chain = 0, name = 0, first_thunk = 0;
    std::optional<std::string> dll;
    std::vector<Thunk> names;  ///< the import name table's thunks
  };
  struct Import {
    std::int32_t address = 0;
    std::string comment, dll, name;
  };

  /// ImportDataDirectory.parse.
  void parse_imports() {
    entry_errors_before(2);
    const pe::DataDirectoryEntry* d = directory(1, false);
    if (d == nullptr) return;
    const auto ptr0 = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr0 < 0) return;
    BinaryReader r(pe_.provider(), true);
    const bool wide = nt_.optional.is_64bit();
    const int size = wide ? 8 : 4;
    const auto descriptor_at = [&](std::int64_t p) -> std::optional<Descriptor> {
      if (p < 0 || p + 20 > file_length_) return std::nullopt;
      const auto u = static_cast<std::uint64_t>(p);
      return Descriptor{r.s32(u), r.s32(u + 4), r.s32(u + 8), r.s32(u + 12), r.s32(u + 16), std::nullopt, {}};
    };
    const auto rva = [&](std::int64_t v) { return static_cast<std::int32_t>(nt_.rva_to_pointer(static_cast<std::int64_t>(static_cast<std::uint32_t>(v)))); };
    std::int64_t ptr = ptr0;
    std::vector<Descriptor> descriptors;
    std::vector<Import> imports;
    try {
      auto id = descriptor_at(ptr);
      if (!id) return;
      while (!(id->original_first_thunk == 0 && id->time_date_stamp == 0 && id->forwarder_chain == 0 && id->name == 0 && id->first_thunk == 0)) {
        ptr += 20;
        if (descriptors.size() > 0x10000) return;  // "Too many import descriptors"
        descriptors.push_back(*id);
        Descriptor& desc = descriptors.back();
        if (desc.name == 0 && desc.time_date_stamp == 0) break;
        const std::int32_t name_ptr = rva(desc.name);
        if (name_ptr < 0) {
          id = descriptor_at(ptr);
          if (!id) break;
          continue;
        }
        desc.dll = r.ascii_string(static_cast<std::uint64_t>(name_ptr));
        if (desc.original_first_thunk == 0 && desc.first_thunk == 0) return;  // not parsed
        std::int32_t intptr = -1;
        if (desc.original_first_thunk != 0) intptr = rva(desc.original_first_thunk);
        if (intptr < 0) intptr = rva(desc.first_thunk);
        if (intptr < 0) return;  // "Invalid RVA": not parsed
        std::int32_t iatptr = rva(desc.first_thunk);
        std::int32_t next = 0;
        while (true) {
          if (!nt_.check_pointer(intptr) || !nt_.check_pointer(iatptr)) break;  // "Invalid file index"
          const auto thunk_at = [&](std::int32_t p) {
            if (p < 0 || p + size > file_length_) throw IoError("thunk past the end of the file");
            Thunk t;
            t.value = wide ? r.u64(static_cast<std::uint64_t>(p)) : r.u32(static_cast<std::uint64_t>(p));
            t.ordinal = (t.value & (wide ? 0x8000000000000000ULL : 0x80000000ULL)) != 0;
            return t;
          };
          Thunk name_thunk = thunk_at(intptr);
          intptr += size;
          const Thunk address_thunk = thunk_at(iatptr);
          iatptr += size;
          if (name_thunk.value == 0) break;
          const std::int32_t address = desc.first_thunk + next;
          next += size;
          std::optional<std::string> bound_name;
          std::int64_t ordinal = -1;
          if (name_thunk.ordinal) {
            ordinal = static_cast<std::int64_t>(name_thunk.value & 0xffff);
            bound_name = "Ordinal_" + std::to_string(ordinal);
          } else {
            const std::int32_t data = rva(static_cast<std::int32_t>(name_thunk.value));
            if (data < 0) break;  // "Invalid RVA"
            const auto hint = r.s16(static_cast<std::uint64_t>(data));
            const std::string ibn = r.ascii_string(static_cast<std::uint64_t>(data) + 2);
            name_thunk.by_name = std::pair{hint, ibn};
            bound_name = ibn;
            ordinal = hint;
          }
          desc.names.push_back(name_thunk);
          std::string text;
          if (ordinal != -1) text += std::to_string(ordinal) + "  ";
          if (bound_name) text += *bound_name + "  ";
          text += desc.time_date_stamp != 0 ? "[Bound to: 0x" + hex(address_thunk.value) + "]" : "<<not bound>>";
          if (imports.size() > 0x10000) return;  // "Too many imports"
          imports.push_back({address, text, *desc.dll, bound_name.value_or("")});
        }
        id = descriptor_at(ptr);
        if (!id) break;  // minimized PEs end the descriptors at the end of the file
      }
    } catch (const IoError& e) {
      log(std::string("ImportDataDirectory> ") + e.what());
      return;
    }
    import_descriptors_ = std::move(descriptors);
    imports_ = std::move(imports);
    imports_parsed_ = true;
  }

  /// ImportDataDirectory.markup.
  void markup_imports() {
    if (!imports_parsed_) return;
    const pe::DataDirectoryEntry& d = nt_.optional.directories[1];
    std::uint64_t address = va(d.virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_IMPORT");
    const bool wide = nt_.optional.is_64bit();
    const int size = wide ? 8 : 4;
    for (const Descriptor& desc : import_descriptors_) {
      comment(address, "PLATE", "IMAGE_IMPORT_DESCRIPTOR");
      for (int j = 0; j < 5; ++j, address += 4) pe_create_data(address, "dword");
      if (desc.name == 0 && desc.time_date_stamp == 0) continue;
      const std::uint64_t name_address = va(desc.name);
      comment(name_address, "PLATE", "IMAGE_IMPORT_DESCRIPTOR - DLL NAME");
      pe_create_data(name_address, "TerminatedCString");
      std::int32_t intptr = desc.original_first_thunk != 0 ? desc.original_first_thunk : desc.first_thunk;
      std::int32_t iatptr = desc.first_thunk;
      for (const Thunk& t : desc.names) {
        // markupINT, then markupIAT.
        const std::uint64_t name_slot = va(intptr);
        comment(name_slot, "EOL", wide ? "IMAGE_THUNK_DATA64" : "IMAGE_THUNK_DATA32");
        pe_create_data(name_slot, intptr == iatptr ? "pointer" : (wide ? "qword" : "dword"));
        const std::uint64_t address_slot = va(iatptr);
        const auto value = sink_.read({space_, address_slot}, 4);
        if (!value) break;  // MemoryAccessException: the rest of this descriptor goes unmarked
        if (std::any_of(value->begin(), value->end(), [](std::byte b) { return b != std::byte{0}; })) pe_create_data(address_slot, "pointer");
        intptr += size;
        iatptr += size;
        if (!t.ordinal && t.by_name) {
          const std::uint64_t ibn = va(static_cast<std::int32_t>(t.value));
          comment(ibn, "PLATE", "IMAGE_IMPORT_BY_NAME");
          pe_create_data(ibn, "word");
          pe_create_data(ibn + 2, "TerminatedCString");
        }
      }
    }
  }

  // --- exceptions (ImageRuntimeFunctionEntries_X86) ----------------------------------------------

  struct RuntimeFunction {
    std::uint32_t begin = 0, end = 0, unwind = 0;
    bool has_unwind = false, chained = false;
  };
  /// ImageRuntimeFunctionEntry_ARM: the begin address (its Thumb bit off) and the packed unwind
  /// data, or the exception information's RVA when its low bits are 0.
  struct ArmRuntimeFunction {
    std::uint32_t begin = 0;
    std::int32_t data = 0;
    [[nodiscard]] bool exception_info() const { return (data & 3) == 0; }
  };

  /// ExceptionDataDirectory.parse: x86 and x64 entries, ARM's for ARM and CHPE images (by the load
  /// config Java parses again for it), and none for another machine, whose directory is still
  /// marked.
  void parse_exceptions() {
    entry_errors_before(3);
    if (table_.size() <= 3) return;
    // processLoadConfig, an argument evaluated before the directory's constructor: what it can't
    // read ends this step before the directory reads its entry, so each later step reads the
    // entry before its own.
    std::optional<LoadConfig> config;
    try {
      config = process_load_config();
    } catch (const IoError& e) {
      log(std::string("ExceptionDataDirectory> ") + e.what());
      entries_logged_ = std::max<std::size_t>(entries_logged_, 4);
      read_table(4, table_[3].at);
      return;
    }
    entry_errors_before(4);
    const pe::DataDirectoryEntry* d = directory(3);
    if (d == nullptr) return;
    const auto ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr < 0) return;
    const bool chpe = config && config->chpe != 0;
    const auto machine = static_cast<std::uint16_t>(nt_.file.machine);
    const bool x86 = machine == pe::IMAGE_FILE_MACHINE_I386 || machine == pe::IMAGE_FILE_MACHINE_AMD64;
    const bool arm = machine == pe::IMAGE_FILE_MACHINE_ARM || machine == pe::IMAGE_FILE_MACHINE_ARM64 || machine == pe::IMAGE_FILE_MACHINE_ARMNT;
    BinaryReader r(pe_.provider(), true);
    if (!(x86 && !chpe)) {
      if (arm || chpe) {
        std::vector<ArmRuntimeFunction> entries;
        try {
          for (std::int32_t i = 0; i < d->size / 8; ++i) {
            const auto at = static_cast<std::uint64_t>(ptr) + 8 * static_cast<std::uint64_t>(i);
            entries.push_back({r.u32(at) & ~1U, r.s32(at + 4)});
          }
        } catch (const IoError&) {
          return;  // "Failed to parse ExceptionDataDirectory"
        }
        arm_functions_ = std::move(entries);
      }  // else "Exception Data unsupported architecture": no entries, the directory still marked
      exceptions_parsed_ = true;
      return;
    }
    std::vector<RuntimeFunction> entries;
    // readUnwindInfo: its flags, following a chain to its end (a cycle fails the whole parse).
    std::function<std::optional<int>(std::uint32_t, std::set<std::uint32_t>&)> flags_of = [&](std::uint32_t rva, std::set<std::uint32_t>& seen) -> std::optional<int> {
      if (!seen.insert(rva).second) throw IoError("Cyclic unwind info chain");
      const std::int64_t at = nt_.rva_to_pointer(rva);
      if (at < 0) return 0;
      const auto u = static_cast<std::uint64_t>(at);
      const int flags = (r.u8(u) >> 3) & 0x1f;
      const int codes = r.u8(u + 2);
      const std::uint64_t after = u + 4 + 2 * static_cast<std::uint64_t>(codes);
      if ((flags & 1) != 0 || (flags & 2) != 0) {
        (void)r.s32(after);
      } else if ((flags & 4) != 0) {
        (void)r.u32(after);
        (void)r.u32(after + 4);
        (void)flags_of(r.u32(after + 8), seen);
      }
      return flags;
    };
    try {
      for (std::int32_t i = 0; i < d->size / 12; ++i) {
        const auto at = static_cast<std::uint64_t>(ptr) + 12 * static_cast<std::uint64_t>(i);
        RuntimeFunction f{r.u32(at), r.u32(at + 4), r.u32(at + 8), false, false};
        if (f.unwind != 0) {
          std::set<std::uint32_t> seen;
          const auto flags = flags_of(f.unwind, seen);
          f.has_unwind = true;
          f.chained = flags && (*flags & 4) != 0;
        }
        entries.push_back(f);
      }
    } catch (const IoError&) {
      return;  // "Failed to parse ExceptionDataDirectory"
    }
    runtime_functions_ = std::move(entries);
    exceptions_parsed_ = true;
  }

  /// ExceptionDataDirectory.markup, then each entry's.
  void markup_exceptions() {
    if (!exceptions_parsed_) return;
    std::uint64_t address = va(nt_.optional.directories[3].virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_EXCEPTION");
    // ImageRuntimeFunctionEntries_ARM.markup: an entry's structure, by the kind it is.
    std::optional<std::string> info_type, packed_type;
    for (const ArmRuntimeFunction& f : arm_functions_) {
      std::optional<std::string>& type = f.exception_info() ? info_type : packed_type;
      if (!type) {
        StructType t(f.exception_info() ? "/PE/_IMAGE_RUNTIME_FUNCTION_ENTRY" : "/PE/_IMAGE_RUNTIME_FUNCTION_ENTRY_2");
        t.packed();
        t.add("ImageBaseOffset32", "BeginAddress");
        if (f.exception_info()) {
          t.add("ImageBaseOffset32", "ExceptionInfo");
        } else {
          t.add_bitfield("dword", 2, "Flag").add_bitfield("dword", 11, "FunctionLength").add_bitfield("dword", 2, "Ret").add_bitfield("dword", 1, "H");
          t.add_bitfield("dword", 3, "Reg").add_bitfield("dword", 1, "R").add_bitfield("dword", 1, "L").add_bitfield("dword", 1, "C");
          t.add_bitfield("dword", 10, "StackAdjust");
        }
        type = define(t.fields());
        if (!type) return;
      }
      pe_create_data(address, *type);
      address += 8;
    }
    std::optional<std::string> type;
    for (const RuntimeFunction& f : runtime_functions_) {
      if (!type) {
        StructType t("/PE/_IMAGE_RUNTIME_FUNCTION_ENTRY");
        t.add("ImageBaseOffset32", "BeginAddress").add("dword", "EndAddress", "Apply ImageBaseOffset32 to see reference").add("ImageBaseOffset32", "UnwindInfoAddressOrData");
        type = define(t.fields());
        if (!type) return;
      }
      pe_create_data(address, *type);
      if (f.begin != 0 && (!f.has_unwind || !f.chained)) mark_as_function(image_base() + f.begin);
      if (f.has_unwind) pe_create_data(image_base() + f.unwind, "PEx64_UnwindInfo");
      address += 12;
    }
  }

  // --- base relocations (BaseRelocationDataDirectory) -------------------------------------------

  struct BaseRelocation {
    std::int32_t virtual_address = 0, size_of_block = 0;
    std::vector<std::uint16_t> type_offsets;
  };

  /// BaseRelocationDataDirectory.parse: blocks until the directory's end, one whose RVA is 0 or
  /// whose size is under a header's, each block's entries unless its RVA or size is insane.
  void parse_base_relocations() {
    entry_errors_before(6);
    const pe::DataDirectoryEntry* d = directory(5);
    if (d == nullptr) return;
    std::int32_t ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr < 0) return;  // Java leaves the list null here, which processRelocations trips on
    const std::int32_t stop = ptr + d->size;
    BinaryReader r(pe_.provider(), true);
    std::vector<BaseRelocation> blocks;
    try {
      while (ptr < stop) {
        BaseRelocation b{r.s32(static_cast<std::uint32_t>(ptr)), r.s32(static_cast<std::uint32_t>(ptr) + 4), {}};
        if (b.virtual_address >= 0 && b.size_of_block >= 0 && b.size_of_block <= pe::kMaxSaneCount) {
          const std::int32_t count = (b.size_of_block - 8) / 2;
          for (std::int32_t i = 0; i < count; ++i) b.type_offsets.push_back(r.u16(static_cast<std::uint32_t>(ptr) + 8 + 2 * static_cast<std::uint32_t>(i)));
        }
        if (b.virtual_address == 0 || b.size_of_block < 8) break;
        ptr += b.size_of_block;
        blocks.push_back(std::move(b));
      }
    } catch (const IoError& e) {
      log(std::string("BaseRelocationDataDirectory> ") + e.what());
      return;
    }
    base_relocations_ = std::move(blocks);
    base_relocations_parsed_ = true;
  }

  /// BaseRelocationDataDirectory.markup: each block's header, then its entries as words.
  void markup_base_relocations() {
    if (!base_relocations_parsed_) return;
    std::uint64_t address = va(nt_.optional.directories[5].virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_BASERELOC");
    std::optional<std::string> type;
    for (const BaseRelocation& b : base_relocations_) {
      if (!type) {
        StructType t("/PE/IMAGE_BASE_RELOCATION");
        t.add("dword", "VirtualAddress").add("dword", "SizeOfBlock");
        type = define(t.fields());
        if (!type) return;
      }
      pe_create_data(address, *type);
      for (std::size_t i = 0; i < b.type_offsets.size(); ++i) pe_create_data(address + 8 + 2 * i, "word");
      address += static_cast<std::uint64_t>(static_cast<std::int64_t>(b.size_of_block));
    }
  }

  /// processRelocations: every entry recorded as skipped (the image is always at its preferred base).
  void process_relocations() {
    for (const BaseRelocation& b : base_relocations_) {
      for (const std::uint16_t t : b.type_offsets) {
        const std::uint64_t address = image_base() + static_cast<std::uint64_t>(static_cast<std::int64_t>(b.virtual_address)) + (t & 0x0fffU);
        if (apply("relocation", {{"address", Value::text(at(address))}, {"status", Value::text("skipped")}, {"type", Value::integer((t >> 12) & 0xf)},
                                 {"length", Value::integer(0)}})) {
          ++relocations_;
        }
      }
    }
  }

  // --- debug (DebugDataDirectory, DebugDirectoryParser) ------------------------------------------

  // The debug directories' structures and their parse are in pe_debug.


  /// DebugDirectoryParser: the directories up to the first with no data, and of each type the
  /// last one's: Misc, Fixup (read for what it throws), CodeView's PDB info and its NB09/NB11
  /// symbol table, and COFF's symbols. What can't be read loses the whole directory.
  void parse_debug() {
    entry_errors_before(7);
    const pe::DataDirectoryEntry* d = directory(6);
    if (d == nullptr) return;
    std::int32_t ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr < 0) return;
    BinaryReader r(pe_.provider(), true);
    pe::debug::DebugParse parsed;
    try {
      parsed = pe::debug::parse_directories(r, static_cast<std::int64_t>(pe_.provider().length()), ptr, d->size);
    } catch (const DebugRuntimeError&) {
      return;  // a RuntimeException: the directory goes, unlogged
    } catch (const IoError& e) {
      log(std::string("DebugDataDirectory> ") + e.what());
      return;
    }
    use_debug(std::move(parsed));
  }
  /// DbgLoader.load's processDebug, this PE the .dbg's parent: every section at the program's
  /// image base and its VA (an int, sign-extended), the .dbg's directories processed as the PE's
  /// are. The comment maps go with the builder (DbgLoader never calls processComments) unless
  /// `comments` (the import.dbg_comments setting).
  Result<void> process_separate_debug(pe::debug::DebugParse parsed, const ByteProvider& dbg, std::uint64_t program_base, bool comments) {
    image_base_override_ = program_base;
    aux_provider_ = &dbg;
    section_address_.clear();
    const std::uint64_t most = language_.default_space().max_offset();
    for (std::size_t i = 0; i < nt_.sections.size(); ++i) {
      const std::int64_t va = static_cast<std::int32_t>(nt_.sections[i].virtual_address);
      // imageBase.add: past the space, Java's AddressOutOfBoundsException.
      const std::uint64_t a = program_base + static_cast<std::uint64_t>(va);
      if (va < 0 ? static_cast<std::uint64_t>(-va) > program_base : a > most || a < program_base) {
        return fail(Errc::InvalidArgument, va < 0 ? "Address Overflow in subtract: " + padded_hex(program_base) + " - 0x" + hex(static_cast<std::uint64_t>(-va))
                                                  : "Address Overflow in add: " + padded_hex(program_base) + " 0x" + hex(static_cast<std::uint64_t>(va)));
      }
      section_address_[static_cast<int>(i)] = a;
    }
    use_debug(std::move(parsed));
    try {
      process_debug();
    } catch (const IoError& e) {
      return fail(Errc::Parse, e.what());
    }
    if (comments) process_comments();
    return {};
  }
  /// What a debug parse found, for processing.
  void use_debug(pe::debug::DebugParse parsed) {
    debug_directories_ = std::move(parsed.directories);
    pdb_ = std::move(parsed.pdb);
    misc_ = std::move(parsed.misc);
    coff_debug_ = std::move(parsed.coff);
    omf_ = std::move(parsed.omf);
    debug_parsed_ = true;
  }

  /// getDataAddress, not binary: the raw data's RVA from the image base, if it has one (in a
  /// 32-bit space, a sum below 0 wraps).
  [[nodiscard]] std::optional<std::uint64_t> debug_data_address(const DebugDirectory& dd) const {
    if (dd.address_of_raw_data == 0) return std::nullopt;
    const std::uint64_t a = static_cast<std::uint64_t>(static_cast<std::int64_t>(dd.address_of_raw_data)) + image_base();
    return nt_.optional.is_64bit() ? a : a & 0xffffffffULL;
  }

  /// DebugDataDirectory.markup: each directory and its data's fragment, then the PDB info.
  void markup_debug() {
    if (!debug_parsed_) return;
    std::uint64_t address = va(nt_.optional.directories[6].virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_DEBUG");
    std::optional<std::string> type;
    for (const DebugDirectory& dd : debug_directories_) {
      if (!type) {
        StructType t("/PE/IMAGE_DEBUG_DIRECTORY");
        t.add("dword", "Characteristics").add("dword", "TimeDateStamp").add("word", "MajorVersion").add("word", "MinorVersion");
        t.add("dword", "Type").add("dword", "SizeOfData").add("dword", "AddressOfRawData").add("dword", "PointerToRawData");
        type = define(t.fields());
        if (!type) return;
      }
      pe_create_data(address, *type);
      address += 28;
      if (const auto data = debug_data_address(dd)) {
        const std::uint64_t end = *data + static_cast<std::uint64_t>(dd.size_of_data) - 1;
        if (!try_apply("fragment_move", {{"name", Value::text("Debug Data")}, {"address", Value::text(at(*data))}, {"end", Value::text(at(end))}})) {
          log("Unable to create fragment: Debug Data");
        }
      }
    }
    // markupDebigMisc: the plate whether or not the structure goes down.
    if (misc_) {
      if (const auto data = debug_data_address(misc_->dir)) {
        comment(*data, "PLATE", "Misc Debug Info");
        StructType t("/IMAGE_DEBUG_MISC");
        t.add("dword", "DataType", "type of misc data, see defines").add("dword", "Length", "total length of record, rounded to four byte multiple");
        t.add("byte", "Unicode", "TRUE if data is unicode string").add("byte[3]", "Reserved[3]");
        t.add(misc_->unicode ? "unicode" : "string", "Data[]", "Actual data", misc_->length - 12);
        if (const auto made = define(t.fields())) pe_create_data(*data, *made);
      }
    }
    // markupDebugCodeView: the last CodeView directory's.
    const DebugDirectory* code_view = nullptr;
    for (const DebugDirectory& dd : debug_directories_) {
      if (dd.type == 2) code_view = &dd;
    }
    if (code_view == nullptr || !pdb_) return;
    const auto data = debug_data_address(*code_view);
    if (!data) return;
    comment(*data, "PLATE", pdb_->dot_net ? ".NET PDB Info" : "CodeView PDB Info");
    StructType t(pdb_->dot_net ? "/PDB/DotNetPdbInfo" : "/PDB/PdbInfo");
    t.add("string", "signature", "", static_cast<int>(pdb_->magic.size()));
    if (pdb_->dot_net) {
      t.add("GUID", "guid");
    } else {
      t.add("dword", "offset").add("dword", "sig");
    }
    t.add("dword", "age");
    if (!pdb_->path.empty()) t.add("string", "pdbpath", "", static_cast<int>(pdb_->path.size()));
    if (const auto made = define(t.fields())) pe_create_data(*data, *made);
  }

  /// AbstractPeDebugLoader.processDebug: Misc, Fixup (nothing), CodeView, COFF.
  void process_debug() {
    if (!debug_parsed_) return;
    const auto set = [&](const char* name, const std::string& value) {
      apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text(name)}, {"type", Value::text("string")}, {"value", Value::text(value)}});
    };
    const auto padded = [](std::uint64_t v, int digits) {
      std::string s = hex(v);
      return std::string(static_cast<std::size_t>(std::max<int>(0, digits - static_cast<int>(s.size()))), '0') + s;
    };
    // processDebugMisc: its string, plate and a dword where the markup left room (rarely), and
    // the properties.
    if (misc_ && misc_->actual) {
      if (misc_->dir.address_of_raw_data > 0 && misc_->units > 0) {
        std::uint64_t a = image_base() + static_cast<std::uint32_t>(misc_->dir.address_of_raw_data);
        if (try_apply("create_data", {{"address", Value::text(at(a))}, {"type", Value::text("string")}, {"length", Value::integer(misc_->units)}})) {
          comment(a, "PLATE", "Debug Misc");
          a += static_cast<std::uint64_t>(misc_->units);
          (void)try_apply("create_data", {{"address", Value::text(at(a))}, {"type", Value::text("dword")}});
        }
      }
      set("Debug Misc", *misc_->actual);
      set("Debug Misc Datatype", "0x" + padded(static_cast<std::uint32_t>(misc_->data_type), 8));
    }
    if (pdb_) process_pdb(set, padded);
    if (omf_) process_omf(*omf_);
    if (coff_debug_ && coff_debug_->has_table) process_coff_debug(*coff_debug_);
  }

  /// Address.add of an offset to a section's address: past a 32-bit space, Java's
  /// AddressOutOfBoundsException, which ends the import.
  [[nodiscard]] std::uint64_t add_offset(std::uint64_t base, std::int32_t offset) const {
    const std::uint64_t a = base + static_cast<std::uint32_t>(offset);
    if (!nt_.optional.is_64bit() && a > 0xffffffffULL) {
      throw IoError("Address Overflow in add: " + padded_hex(base) + " 0x" + hex(static_cast<std::uint32_t>(offset)));
    }
    return a;
  }
  /// Address.toString in the default space: at least 8 digits.
  [[nodiscard]] static std::string padded_hex(std::uint64_t a) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%08llx", static_cast<unsigned long long>(a));
    return buf;
  }
  /// sectionToAddress.get(getSectionHeader(number - 1)).
  [[nodiscard]] std::optional<std::uint64_t> section_base(int number) const {
    const int index = number - 1;
    if (index < 0 || index >= static_cast<int>(nt_.sections.size())) return std::nullopt;
    const auto found = section_address_.find(index);
    return found == section_address_.end() ? std::nullopt : std::optional(found->second);
  }
  [[nodiscard]] bool show_line_numbers() const { return option_bool(options_, kShowLineNumbersOption, false); }

  /// processDebugCodeView's symbol table: each source file's start and end comments (and with the
  /// option, its line numbers), then each global symbol's label.
  void process_omf(const OmfTable& t) {
    for (const auto& module : t.modules) {
      for (const OmfFile& file : module->files) {
        for (std::size_t k = 0; k < file.starts.size(); ++k) {
          if (file.starts[k] == 0 || file.ends[k] == 0 || k >= module->segs.size()) continue;
          const auto base = section_base(module->segs[k]);
          if (!base) continue;
          later(add_offset(*base, file.starts[k]), Later::Pre, "START-> " + file.name + ": ?");
          later(add_offset(*base, file.ends[k]), Later::Pre, "END-> " + file.name + ": ?");
        }
        if (!show_line_numbers()) continue;
        for (const OmfLine& line : file.lines) {
          const auto base = section_base(line.seg);
          if (!base) continue;
          for (std::size_t j = 0; j < line.offsets.size(); ++j) {
            if (line.offsets[j] <= 0) continue;
            const std::uint64_t a = add_offset(*base, line.offsets[j]);
            later(a, Later::Pre, padded_hex(a) + " -> Line #" + std::to_string(line.lines[j]));
          }
        }
      }
    }
    for (const auto& symbols : t.globals) {
      for (const OmfSymbol& sym : *symbols) {
        if (sym.section == 0 && sym.offset == 0) continue;
        const auto base = section_base(sym.section);
        if (!base) continue;  // "Failed to apply … debug Code View symbols contained within unknown sections" (Msg only)
        const std::uint64_t a = add_offset(*base, sym.offset);
        (void)try_apply("create_label", {{"address", Value::text(at(a))}, {"name", Value::text(sym.name)}});
        demangle(a, sym.name);
      }
    }
  }

  /// processDebugCOFF: every record's label and comments (no error goes to the log), then with
  /// the option, the line numbers.
  void process_coff_debug(const CoffDebug& c) {
    for (const pe::CoffSymbol& sym : c.symbols) (void)coff_symbol(sym);
    if (!show_line_numbers()) return;
    for (const CoffDebugLine& l : c.lines) {
      if (l.line == 0) continue;
      const std::uint64_t a = add_offset(image_base(), l.virtual_address);
      later(a, Later::Pre, padded_hex(a) + " -> Line #" + std::to_string(l.line));
    }
  }

  /// processDebugCodeView: the PDB info as program properties (serializeToOptions).
  template <typename Set, typename Padded>
  void process_pdb(const Set& set, const Padded& padded) {
    set("PDB Version", ascii_text(pdb_->magic));
    if (pdb_->dot_net) {
      const auto le = [&](int from, int bytes) {
        std::uint64_t v = 0;
        for (int b = bytes; b-- > 0;) v = (v << 8) | pdb_->guid[from + b];
        return v;
      };
      std::string guid = padded(le(0, 4), 8) + "-" + padded(le(4, 2), 4) + "-" + padded(le(6, 2), 4) + "-";
      for (int b = 8; b < 16; ++b) {
        if (b == 10) guid += "-";
        guid += padded(pdb_->guid[b], 2);
      }
      set("PDB GUID", guid);
    } else {
      set("PDB Signature", padded(static_cast<std::uint32_t>(pdb_->signature), 8));
    }
    set("PDB Age", hex(static_cast<std::uint32_t>(pdb_->age)));
    // FilenameUtils.getName: after the last separator of either kind.
    const std::size_t slash = pdb_->path.find_last_of("/\\");
    set("PDB File", ascii_text(slash == std::string::npos ? pdb_->path : pdb_->path.substr(slash + 1)));
  }

  // --- load config (LoadConfigDataDirectory, LoadConfigDirectory, ControlFlowGuard) ------------

  /// ImageChpeMetadataX86 or ImageArm64ecMetadata, and the lists it points at.
  struct Chpe {
    bool arm64ec = false;
    std::uint64_t va = 0;  ///< CHPEMetadataPointer, as read
    std::int32_t version = 0;
    std::vector<std::pair<std::int64_t, int>> code_map;      ///< each range entry's RVA and ChpeRangeType (value & 3)
    std::vector<std::int64_t> entry_points, redirections;  ///< their entries' RVAs
  };

  struct LoadConfig {
    std::int32_t size = 0, guard_flags = 0, dvrt_offset = 0;
    std::int16_t dvrt_section = 0;
    std::uint64_t se_handler_table = 0, se_handler_count = 0, cfg_check = 0, cfg_dispatch = 0, cfg_table = 0, cfg_count = 0, iat_table = 0,
                  iat_count = 0, chpe = 0, rfg_failure = 0, rfg_failure_pointer = 0, rfg_verify_sp = 0;
    std::optional<Chpe> chpe_metadata;
    std::optional<std::vector<pe::dvrt::Item>> dvrt;
  };

  /// OptionalHeader.processLoadConfig: load config's own entry, read from the table with a reader
  /// of its own, and the load config there parsed (whatever the entry's checks say).
  std::optional<LoadConfig> process_load_config() {
    if (table_.size() <= 10) return std::nullopt;
    BinaryReader r(pe_.provider(), true);
    const std::uint64_t at = static_cast<std::uint64_t>(nt_.optional.start_of_data_dirs) + 10 * 8;
    const std::int32_t rva = r.s32(at);
    (void)r.s32(at + 4);
    return read_load_config(rva);
  }

  /// LoadConfigDataDirectory.parse of the load config at `rva`: none where it isn't in the file;
  /// IoError for what runs out, `stopped` then where the reader its fields moved is (the CHPE
  /// metadata and DVRT are read by clones of it).
  std::optional<LoadConfig> read_load_config(std::int32_t rva, std::uint64_t* stopped = nullptr) {
    if (rva == 0) return std::nullopt;
    const auto ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(rva));
    if (ptr < 0) return std::nullopt;
    const bool wide = nt_.optional.is_64bit();
    BinaryReader r(pe_.provider(), true);
    const auto start = static_cast<std::uint64_t>(static_cast<std::uint32_t>(ptr));
    std::uint64_t at_ = start;
    const auto u32 = [&]() { const std::uint32_t v = r.u32(at_); at_ += 4; return v; };
    const auto u16 = [&]() { const std::uint16_t v = r.u16(at_); at_ += 2; return v; };
    const auto pointer = [&]() -> std::uint64_t { const std::uint64_t v = wide ? r.u64(at_) : r.u32(at_); at_ += wide ? 8 : 4; return v; };
    // LoadConfigDirectory's constructor: the fields each newer version adds, while the size says
    // there are more, each read in turn.
    LoadConfig c;
    try {
      c.size = static_cast<std::int32_t>(u32());
      (void)u32();  // TimeDateStamp
      (void)u16();
      (void)u16();
      for (int i = 0; i < 3; ++i) (void)u32();  // GlobalFlagsClear, GlobalFlagsSet, CriticalSectionDefaultTimeout
      for (int i = 0; i < 5; ++i) (void)pointer();
      if (wide) {
        (void)pointer();
        (void)u32();
      } else {
        (void)u32();
        (void)pointer();
      }
      (void)u16();
      (void)u16();
      (void)pointer();
      const auto more = [&]() { return static_cast<std::int64_t>(at_ - start) < c.size; };
      if (more()) {
        (void)pointer();
        c.se_handler_table = pointer();
        c.se_handler_count = pointer();
      }
      if (more()) {
        c.cfg_check = pointer();
        c.cfg_dispatch = pointer();
        c.cfg_table = pointer();
        c.cfg_count = pointer();
        c.guard_flags = static_cast<std::int32_t>(u32());
      }
      if (more()) {  // CodeIntegrity
        (void)u16();
        (void)u16();
        (void)u32();
        (void)u32();
      }
      if (more()) {
        c.iat_table = pointer();
        c.iat_count = pointer();
        (void)pointer();
        (void)pointer();
      }
      if (more()) {
        (void)pointer();
        c.chpe = pointer();
      }
      if (more()) {
        c.rfg_failure = pointer();
        c.rfg_failure_pointer = pointer();
        c.dvrt_offset = static_cast<std::int32_t>(u32());
        c.dvrt_section = static_cast<std::int16_t>(u16());
        (void)u16();
      }
      if (more()) {
        c.rfg_verify_sp = pointer();
        (void)u32();
      }
      if (more()) (void)u32();
      for (int i = 0; i < 10; ++i) {
        if (more()) (void)pointer();  // EnclaveConfigurationPointer to UmaFunctionPointers
      }
      c.chpe_metadata = read_chpe(c.chpe);
      // The DVRT, where its section and offset say (getSectionHeader's null is Msg.error only).
      if (c.dvrt_offset != 0 && c.dvrt_section != 0) {
        const int index = c.dvrt_section - 1;
        if (index >= 0 && index < static_cast<int>(nt_.sections.size())) {
          const pe::SectionHeader& section = nt_.sections[static_cast<std::size_t>(index)];
          const auto sum = [](std::int32_t a, std::int32_t b) {
            return static_cast<std::int64_t>(static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)));
          };
          c.dvrt = pe::dvrt::read(pe_.provider(), sum(static_cast<std::int32_t>(section.pointer_to_raw_data), c.dvrt_offset),
                                  sum(static_cast<std::int32_t>(section.aligned_virtual_address(nt_.optional)), c.dvrt_offset), wide);
        }
      }
    } catch (const IoError&) {
      if (stopped != nullptr) *stopped = at_;
      throw;
    }
    return c;
  }

  /// LoadConfigDirectory's CHPE parse: IMAGE_CHPE_METADATA_X86 on an x86 or x64 machine, and
  /// IMAGE_ARM64EC_METADATA on ARM's (FileHeader.isX86 and isArm), with the lists they point at,
  /// each read to its count or the file's end.
  [[nodiscard]] std::optional<Chpe> read_chpe(std::uint64_t pointer) const {
    if (pointer == 0) return std::nullopt;
    const auto machine = static_cast<std::uint16_t>(nt_.file.machine);
    const bool x86 = machine == pe::IMAGE_FILE_MACHINE_I386 || machine == pe::IMAGE_FILE_MACHINE_AMD64;
    const bool arm = machine == pe::IMAGE_FILE_MACHINE_ARM || machine == pe::IMAGE_FILE_MACHINE_ARM64 || machine == pe::IMAGE_FILE_MACHINE_ARMNT;
    if (!x86 && !arm) return std::nullopt;
    BinaryReader r(pe_.provider(), true);
    // vaToPointer: the image base taken off in 64 bits; -1 read from, as Java's clone is.
    auto at = static_cast<std::uint64_t>(nt_.rva_to_pointer(static_cast<std::int64_t>(pointer - image_base())));
    const auto next = [&]() {
      const std::int32_t v = r.s32(at);
      at += 4;
      return v;
    };
    // `count` entries of `size` bytes from `rva` (by the int rvaToPointer), each entry's RVA
    // counted from it.
    const auto list = [&](std::int32_t rva, std::int32_t count, int size, const std::function<void(std::int64_t, std::uint64_t)>& entry) {
      auto p = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(nt_.rva_to_pointer(static_cast<std::uint32_t>(rva)))));
      for (std::int32_t i = 0; i < count; ++i, p += static_cast<std::uint64_t>(size)) entry(static_cast<std::int64_t>(rva) + std::int64_t{size} * i, p);
    };
    Chpe c;
    c.arm64ec = arm;
    c.va = pointer;
    const auto range_entry = [&](std::int64_t rva, std::uint64_t p) {
      const std::int32_t value = r.s32(p);
      (void)r.u32(p + 4);
      c.code_map.emplace_back(rva, value & 3);
    };
    c.version = next();
    if (x86) {
      const std::int32_t range = next(), count = next();
      for (int i = 0; i < 7; ++i) (void)next();  // the WowA64 function pointers
      if (c.version >= 2) (void)next();
      if (c.version >= 3) (void)next();
      if (c.version >= 4) {
        for (int i = 0; i < 4; ++i) (void)next();
      }
      list(range, count, 8, range_entry);
      return c;
    }
    std::array<std::int32_t, 20> f{};
    f[0] = c.version;
    for (std::size_t i = 1; i < f.size(); ++i) f[i] = next();
    if (c.version >= 2) {
      for (int i = 0; i < 9; ++i) (void)next();  // __os_arm64x_helper0 to 8
    }
    list(f[1], f[2], 8, range_entry);
    list(f[3], f[12], 12, [&](std::int64_t rva, std::uint64_t p) {
      for (int i = 0; i < 3; ++i) (void)r.s32(p + 4 * static_cast<std::uint64_t>(i));
      c.entry_points.push_back(rva);
    });
    list(f[4], f[13], 8, [&](std::int64_t rva, std::uint64_t p) {
      (void)r.s32(p);
      (void)r.s32(p + 4);
      c.redirections.push_back(rva);
    });
    return c;
  }

  void parse_load_config() {
    entry_errors_before(11);
    const pe::DataDirectoryEntry* d = directory(10);
    if (d == nullptr) return;
    std::optional<LoadConfig> c;
    std::uint64_t stopped = 0;
    try {
      c = read_load_config(d->virtual_address, &stopped);
    } catch (const IoError& e) {
      log(std::string("LoadConfigDataDirectory> ") + e.what());
      read_table(11, stopped);  // the shared reader left where the fields' reads got to
      return;
    }
    if (!c) return;
    load_config_ = c;
  }

  /// LoadConfigDirectory.toDataType: a version's fields while the size says there are more.
  [[nodiscard]] Value::Object load_config_type(const LoadConfig& c) {
    const bool wide = nt_.optional.is_64bit();
    const char* counter = wide ? "qword" : "dword";
    const char* ptr = wide ? "pointer64" : "pointer32";
    const int word = wide ? 8 : 4;
    StructType t(wide ? "/PE/IMAGE_LOAD_CONFIG_DIRECTORY64" : "/PE/IMAGE_LOAD_CONFIG_DIRECTORY32");
    int length = 0;
    const auto add = [&](const std::string& type, const char* name, int size) {
      t.add(type, name);
      length += size;
    };
    add("dword", "Size", 4);
    add("dword", "TimeDateStamp", 4);
    add("word", "MajorVersion", 2);
    add("word", "MinorVersion", 2);
    add("dword", "GlobalFlagsClear", 4);
    add("dword", "GlobalFlagsSet", 4);
    add("dword", "CriticalSectionDefaultTimeout", 4);
    add(counter, "DeCommitFreeBlockThreshold", word);
    add(counter, "DeCommitTotalFreeThreshold", word);
    add(ptr, "LockPrefixTable", word);
    add(counter, "MaximumAllocationSize", word);
    add(counter, "VirtualMemoryThreshold", word);
    if (wide) {
      add(counter, "ProcessAffinityMask", word);
      add("dword", "ProcessHeapFlags", 4);
    } else {
      add("dword", "ProcessHeapFlags", 4);
      add(counter, "ProcessAffinityMask", word);
    }
    add("word", "CsdVersion", 2);
    add("word", "DependentLoadFlags", 2);
    add(ptr, "EditList", word);
    const auto more = [&]() { return length < c.size; };
    if (more()) {
      add(ptr, "SecurityCookie", word);
      add(ptr, "SEHandlerTable", word);
      add(counter, "SEHandlerCount", word);
    }
    if (more()) {
      add(ptr, "GuardCFCCheckFunctionPointer", word);
      add(ptr, "GuardCFDispatchFunctionPointer", word);
      add(ptr, "GuardCFFunctionTable", word);
      add(counter, "GuardCFFunctionCount", word);
      EnumType flags("/PE/IMAGE_GUARD_FLAGS", 4);
      flags.add("IMAGE_GUARD_CF_INSTRUMENTED", 0x100).add("IMAGE_GUARD_CFW_INSTRUMENTED", 0x200).add("IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT", 0x400);
      flags.add("IMAGE_GUARD_SECURITY_COOKIE_UNUSED", 0x800).add("IMAGE_GUARD_PROTECT_DELAYLOAD_IAT", 0x1000);
      flags.add("IMAGE_GUARD_DELAYLOAD_IAT_IN_ITS_OWN_SECTION", 0x2000).add("IMAGE_GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT", 0x4000);
      flags.add("IMAGE_GUARD_CF_ENABLE_EXPORT_SUPPRESSION", 0x8000).add("IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT", 0x10000);
      flags.add("IMAGE_GUARD_RF_INSTRUMENTED", 0x20000).add("IMAGE_GUARD_RF_ENABLE", 0x40000).add("IMAGE_GUARD_RF_STRICT", 0x80000);
      flags.add("IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK_1", 0x10000000).add("IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK_2", 0x20000000);
      flags.add("IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK_4", 0x40000000).add("IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK_8", 0x80000000LL);
      add(define(flags.fields()).value_or("dword"), "GuardFlags", 4);
    }
    if (more()) {
      StructType integrity("/PE/IMAGE_LOAD_CONFIG_CODE_INTEGRITY");
      integrity.add("word", "Flags").add("word", "Catalog").add("dword", "CatalogOffset").add("dword", "Reserved");
      add(define(integrity.fields()).value_or("undefined1[12]"), "CodeIntegrity", 12);
    }
    if (more()) {
      add(ptr, "GuardAddressTakenIatEntryTable", word);
      add(counter, "GuardAddressTakenIatEntryCount", word);
      add(ptr, "GuardLongJumpTargetTable", word);
      add(counter, "GuardLongJumpTargetCount", word);
    }
    if (more()) {
      add(ptr, "DynamicValueRelocTable", word);
      add(ptr, "CHPEMetadataPointer", word);
    }
    if (more()) {
      add(ptr, "GuardRFFailureRoutine", word);
      add(ptr, "GuardRFFailureRoutineFunctionPointer", word);
      add("dword", "DynamicValueRelocTableOffset", 4);
      add("word", "DynamicValueRelocTableSection", 2);
      add("word", "Reserved2", 2);
    }
    if (more()) {
      add(ptr, "GuardRFVerifyStackPointerFunctionPointer", word);
      add("dword", "HotPatchTableOffset", 4);
    }
    if (more()) {
      add("dword", "Reserved3", 4);
      add(ptr, "EnclaveConfigurationPointer", word);
    }
    for (const char* name : {"VolatileMetadataPointer", "GuardEHContinuationTable"}) {
      if (more()) add(ptr, name, word);
    }
    if (more()) add(counter, "GuardEHContinuationCount", word);
    for (const char* name : {"GuardXFGCheckFunctionPointer", "GuardXFGDispatchFunctionPointer", "GuardXFGTableDispatchFunctionPointer",
                             "CastGuardOsDeterminedFailureMode", "GuardMemcpyFunctionPointer", "UmaFunctionPointers"}) {
      if (more()) add(ptr, name, word);
    }
    return t.fields();
  }

  /// LoadConfigDataDirectory.markup: the directory, its SE handlers, and Control Flow Guard's.
  void markup_load_config() {
    if (!load_config_) return;
    const LoadConfig& c = *load_config_;
    const std::uint64_t address = va(nt_.optional.directories[10].virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG");
    if (const auto type = define(load_config_type(c))) pe_create_data(address, *type);
    // markupSeHandler: at the table's VA, wrapped as an RVA and back.
    if (c.se_handler_count <= static_cast<std::uint64_t>(pe::kMaxSaneCount)) {
      std::uint64_t table = va(static_cast<std::int64_t>(c.se_handler_table - image_base()));
      comment(table, "PLATE", "SEHandlerTable (0x" + hex(c.se_handler_count) + " entries)");
      const bool wide = nt_.optional.is_64bit();
      for (int i = 0; i < static_cast<int>(c.se_handler_count); ++i, table += wide ? 8 : 4) pe_create_data(table, wide ? "ImageBaseOffset64" : "ImageBaseOffset32");
    }
    // ControlFlowGuard.markup.
    cfg_function("_guard_check_icall", c.cfg_check);
    cfg_function("_guard_dispatch_icall", c.cfg_dispatch);
    cfg_function_table(c);
    if (c.iat_table != 0 && c.iat_count > 0) {
      if (try_apply("create_label", {{"address", Value::text(at(c.iat_table))}, {"name", Value::text("GuardCFAddressTakenIatTable")}})) {
        for (std::uint64_t i = 0; i < c.iat_count; ++i) {
          if (!pe_create_data(c.iat_table + i * 4, "ImageBaseOffset32")) break;
        }
      }
    }
    cfg_function("_guard_ss_verify_failure", c.rfg_failure);
    cfg_function("_guard_ss_verify_failure_default", c.rfg_failure_pointer);
    cfg_function("_guard_ss_verify_sp_default", c.rfg_verify_sp);
    if (c.chpe_metadata) markup_chpe(*c.chpe_metadata);
    if (c.dvrt) markup_dvrt(*c.dvrt);
  }

  /// ImageChpeMetadataX86.markup and ImageArm64ecMetadata.markup: the metadata where the pointer
  /// says, its code map's range entries (each with its type in a plate comment, made or not), and
  /// ARM64EC's code range entry points and redirections.
  void markup_chpe(const Chpe& m) {
    const char* ibo = "ImageBaseOffset32";
    if (m.arm64ec) {
      StructType t("/PE/IMAGE_ARM64EC_METADATA");
      t.add("dword", "Version").add(ibo, "CodeMap").add("dword", "CodeMapCount").add(ibo, "CodeRangesToEntryPoint").add(ibo, "RedirectionMetdata");
      for (const char* name : {"__os_arm64x_dispatch_call_no_redirect", "__os_arm64x_dispatch_ret", "__os_arm64x_dispatch_call", "__os_arm64x_dispatch_icall",
                               "__os_arm64x_dispatch_icall_cfg", "AlternateEntryPoint", "AuxiliaryIAT"}) {
        t.add(ibo, name);
      }
      t.add("dword", "CodeRangesToEntryPointsCount").add("dword", "RedirectionMetadataCount");
      t.add(ibo, "GetX64InformationFunctionPointer").add(ibo, "SetX64InformationFunctionPointer").add(ibo, "ExtraRFETable");
      t.add("dword", "ExtraRFETableSize").add(ibo, "__os_arm64x_dispatch_fptr").add(ibo, "AuxiliaryIATCopy");
      if (m.version >= 2) {
        for (int i = 0; i < 9; ++i) t.add(ibo, "__os_arm64x_helper" + std::to_string(i));
      }
      (void)pe_create_defined(m.va, t.fields());
    } else {
      StructType t("/PE/IMAGE_CHPE_METADATA_X86");
      t.add("dword", "Version").add(ibo, "CHPECodeAddressRangeOffset").add("dword", "CHPECodeAddressRangeCount");
      for (const char* name : {"WowA64ExceptionHandlerFunctionPointer", "WowA64DispatchCallFunctionPointer", "WowA64DispatchIndirectCallFunctionPointer",
                               "WowA64DispatchIndirectCallCfgFunctionPointer", "WowA64DispatchRetFunctionPointer", "WowA64DispatchRetLeafFunctionPointer",
                               "WowA64DispatchJumpFunctionPointer"}) {
        t.add(ibo, name);
      }
      if (m.version >= 2) t.add(ibo, "CompilerIATPointer");
      if (m.version >= 3) t.add(ibo, "WowA64RdtscFunctionPointer");
      if (m.version >= 4) {
        for (int i = 1; i <= 4; ++i) t.add(ibo, "Unknown" + std::to_string(i));
      }
      (void)pe_create_defined(m.va, t.fields());
    }
    static constexpr const char* kRangeTypes[] = {"ARM64", "ARM64EC", "X86_64", "UNKNOWN"};
    // Each list's type, made with its first entry that's made.
    const auto entries = [&](const std::vector<std::int64_t>& rvas, const StructType& t, const std::function<void(std::uint64_t)>& after = {}) {
      std::optional<std::string> path;
      for (const std::int64_t rva : rvas) {
        const std::uint64_t address = image_base() + static_cast<std::uint64_t>(rva);
        if (path) {
          pe_create_data(address, *path);
        } else {
          path = pe_create_defined(address, t.fields());
        }
        if (after) after(address);
      }
    };
    if (!m.code_map.empty()) {
      // StartOffset: PointerTypedefBuilder's image-base-relative pointer32, masked to ~3.
      const auto offset = define({{"kind", Value::text("typedef")},
                                  {"path", Value::text("/pointer32 __((image-base-relative,mask(0xfffffffffffffffc)))")},
                                  {"type", Value::text("pointer32")},
                                  {"auto_named", Value::boolean(true)},
                                  {"pointer_type", Value::integer(1)},
                                  {"offset_mask", Value::integer(-4)}});
      if (!offset) return;
      StructType t("/PE/IMAGE_CHPE_RANGE_ENTRY");
      t.add(*offset, "StartOffset").add("dword", "Length");
      std::vector<std::int64_t> rvas;
      for (const auto& entry : m.code_map) rvas.push_back(entry.first);
      std::size_t i = 0;
      entries(rvas, t, [&](std::uint64_t address) { comment(address, "PLATE", kRangeTypes[m.code_map[i++].second]); });
    }
    StructType points("/PE/IMAGE_ARM64EC_CODE_RANGE_ENTRY_POINT");
    points.add(ibo, "StartRva").add(ibo, "EndRva").add(ibo, "EntryPoint");
    entries(m.entry_points, points);
    StructType redirections("/PE/IMAGE_ARM64EC_REDIRECTION_ENTRY");
    redirections.add(ibo, "Source").add(ibo, "Destination");
    entries(m.redirections, redirections);
  }

  /// ImageDynamicRelocationTable.markup: each item dvrt::read made, where it says, each type
  /// defined when its first item needs it.
  void markup_dvrt(const std::vector<pe::dvrt::Item>& items) {
    using pe::dvrt::Kind;
    const bool wide = nt_.optional.is_64bit();
    std::map<Kind, std::string> made;
    const auto two = [](const char* path, const char* a, const char* b) {
      StructType t(path);
      t.add("dword", a).add("dword", b);
      return t;
    };
    const auto bits = [](const char* path, const char* base, std::initializer_list<std::pair<int, const char*>> fields) {
      StructType t(path);
      t.packed();
      for (const auto& [n, name] : fields) t.add_bitfield(base, n, name);
      return t;
    };
    // Each kind's definition, made with its first item that's made.
    const auto definition_of = [&](Kind kind) -> std::optional<StructType> {
      std::optional<StructType> t;
      switch (kind) {
        case Kind::Table: t = two("/PE/IMAGE_DYNAMIC_RELOCATION_TABLE", "Version", "Size"); break;
        case Kind::Relocation: {
          // DvrtType as a fresh JVM sizes it.
          EnumType e("/PE/DvrtType", wide ? 8 : 4);
          for (const auto& [name, value] : pe::dvrt::kTypes) e.add(std::string(name), value);
          const auto symbol = define(e.fields());
          if (!symbol) break;
          t.emplace("/PE/IMAGE_DYNAMIC_RELOCATION");
          t->add(*symbol, "Symbol").add("dword", "BaseRelocSize");
          break;
        }
        case Kind::UnknownRelocation:
          t.emplace("/PE/IMAGE_DYNAMIC_RELOCATION_UNKNOWN");
          t->add(wide ? "qword" : "dword", "Symbol").add("dword", "BaseRelocSize");
          break;
        case Kind::ImportBlock: t = two("/PE/IMAGE_IMPORT_CONTROL_TRANSFER", "VirtualAddress", "SizeOfBlock"); break;
        case Kind::IndirBlock: t = two("/PE/IMAGE_INDIR_CONTROL_TRANSFER", "VirtualAddress", "SizeOfBlock"); break;
        case Kind::SwitchBlock: t = two("/PE/IMAGE_SWITCHTABLE_BRANCH", "VirtualAddress", "SizeOfBlock"); break;
        case Kind::Arm64xBlock: t = two("/PE/IMAGE_ARM64X", "VirtualAddress", "SizeOfBlock"); break;
        case Kind::BaseRelocation: t = two("/PE/IMAGE_BASE_RELOCATION", "VirtualAddress", "SizeOfBlock"); break;
        case Kind::ImportEntry:
          t = bits("/PE/IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION", "dword", {{12, "PageRelativeOffset"}, {1, "IndirectCall"}, {19, "IATIndex"}});
          break;
        case Kind::IndirEntry:
          t = bits("/PE/IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION", "word",
                   {{12, "PageRelativeOffset"}, {1, "IndirectCall"}, {1, "RexWPrefix"}, {1, "CfgCheck"}, {1, "Reserved"}});
          break;
        case Kind::SwitchEntry: t = bits("/PE/IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION", "word", {{12, "PageRelativeOffset"}, {4, "RegisterNumber"}}); break;
        case Kind::Arm64xEntry: t = bits("/PE/IMAGE_ARM64X_DYNAMIC_RELOCATION", "word", {{12, "PageRelativeOffset"}, {2, "Type"}, {2, "Meta"}}); break;
        case Kind::OverrideHeader:
          t.emplace("/PE/IMAGE_FUNCTION_OVERRIDE_HEADER");
          t->add("dword", "FuncOverrideSize");
          break;
        case Kind::OverrideEntry:
          t.emplace("/PE/IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION");
          t->add("dword", "OriginalRva", "RVA of original function")
              .add("dword", "BDDOffset", "Offset into the BDD region")
              .add("dword", "RvaSize", "Size in bytes taken by RVAs. Must be multiple of sizeof(DWORD).")
              .add("dword", "BaseRelocSize", "Size in bytes taken by BaseRelocs");
          break;
        case Kind::BddInfo:
          t.emplace("/PE/IMAGE_BDD_INFO");
          t->add("dword", "Version", "decides the semantics of serialzed BDD").add("dword", "BDDSize");
          break;
        case Kind::BddNode:
          t.emplace("/PE/IMAGE_BDD_DYNAMIC_RELOCATION");
          t->add("word", "Left", "Index of FALSE edge in BDD array")
              .add("word", "Right", "Index of TRUE edge in BDD array")
              .add("dword", "Value", "Either FeatureNumber or Index into RVAs array");
          break;
        default: break;
      }
      return t;
    };
    for (const pe::dvrt::Item& item : items) {
      // Address.add from the image base, not va()'s wrap.
      const std::uint64_t address = image_base() + static_cast<std::uint64_t>(item.rva);
      switch (item.kind) {
        case Kind::Plate: comment(address, "PLATE", std::string(pe::dvrt::kTypes[static_cast<std::size_t>(item.n)].first)); break;
        case Kind::Bytes: pe_create_data(address, "byte[" + std::to_string(item.n) + "]"); break;
        case Kind::Value: pe_create_data(address, item.n == 1 ? "byte" : item.n == 2 ? "word" : item.n == 4 ? "dword" : "qword"); break;
        case Kind::Dword: pe_create_data(address, "dword"); break;
        case Kind::Word: pe_create_data(address, "word"); break;
        default:
          if (const auto it = made.find(item.kind); it != made.end()) {
            pe_create_data(address, it->second);
          } else if (const auto t = definition_of(item.kind)) {
            if (const auto path = pe_create_defined(address, t->fields())) made.emplace(item.kind, *path);
          }
          break;
      }
    }
  }

  /// ControlFlowGuard.markupCfgFunction: the pointer, and the function it points at, labeled.
  void cfg_function(const char* label, std::uint64_t pointer_at) {
    if (pointer_at == 0) return;
    pe_create_data(pointer_at, "pointer");
    const bool wide = nt_.optional.is_64bit();
    const auto bytes = sink_.read({space_, pointer_at}, wide ? 8 : 4);
    if (!bytes) return;  // "Failed to read ... function pointer address"
    std::uint64_t target = 0;
    for (std::size_t b = bytes->size(); b-- > 0;) target = (target << 8) | static_cast<std::uint8_t>((*bytes)[b]);
    if (!wide) target = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(target)));  // mem.getInt, sign-extended
    (void)try_apply("create_label", {{"address", Value::text(at(target))}, {"name", Value::text(label)}});
    if (!defined_data_at(target)) mark_as_function(target);
  }

  /// ControlFlowGuard.markupCfgFunctionTable: the table as an array of entries, each of whose
  /// targets becomes a function where there's no data.
  void cfg_function_table(const LoadConfig& c) {
    if (c.cfg_table == 0 || static_cast<std::int64_t>(c.cfg_count) <= 0) return;
    (void)try_apply("create_label", {{"address", Value::text(at(c.cfg_table))}, {"name", Value::text("GuardCFFunctionTable")}});
    const int pad = static_cast<int>((static_cast<std::uint32_t>(c.guard_flags) & 0xf0000000U) >> 28);
    StructType t("/CFG/GuardCfgTableEntry");
    t.add("ImageBaseOffset32", "Offset");
    if (pad > 0) t.add("byte[" + std::to_string(pad) + "]", "Pad");
    const auto type = define(t.fields());
    if (!type) return;
    // CreateArrayCmd: refused over instructions; other code units cleared.
    const auto count = static_cast<int>(c.cfg_count);
    const auto made = try_apply("create_data", {{"address", Value::text(at(c.cfg_table))}, {"type", Value::text(*type + "[" + std::to_string(count) + "]")}, {"clear", Value::text("all")}});
    if (!made) {
      log("Couldn't find Control Flow Guard tables.");
      return;
    }
    const int entry = 4 + pad;
    for (int i = 0; i < count; ++i) {
      const auto bytes = sink_.read({space_, c.cfg_table + static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(entry)}, 4);
      if (!bytes) continue;
      std::uint32_t offset = 0;
      for (std::size_t b = 4; b-- > 0;) offset = (offset << 8) | static_cast<std::uint8_t>((*bytes)[b]);
      const std::uint64_t target = image_base() + offset;
      if (!defined_data_at(target)) mark_as_function(target);
    }
  }

  /// Listing.getDefinedDataAt.
  [[nodiscard]] bool defined_data_at(std::uint64_t address) const {
    const auto unit = sink_.unit_containing({space_, address});
    return unit && !unit->instruction && unit->start.offset == address && unit->data_path && *unit->data_path != "/undefined";
  }

  // --- IAT (ImportAddressTableDataDirectory) ---------------------------------------------------

  /// ImportAddressTableDataDirectory.parse: the thunks must all be in the file, and not too many.
  void parse_iat() {
    entry_errors_before(13);
    const pe::DataDirectoryEntry* d = directory(12);
    if (d == nullptr) return;
    std::int64_t ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr < 0 || d->size > pe::kMaxSaneCount * 8) return;
    const int thunk = nt_.optional.is_64bit() ? 8 : 4;
    BinaryReader r(pe_.provider(), true);
    try {
      for (std::int32_t left = d->size; left > 0; left -= thunk, ptr += thunk) (void)r.value(static_cast<std::uint64_t>(ptr), thunk);
    } catch (const IoError& e) {
      log(std::string("ImportAddressTableDataDirectory> ") + e.what());
      return;
    }
    iat_parsed_ = true;
  }

  // --- the CLI header (COMDescriptorDataDirectory, ImageCor20Header, pe::cli) -------------------

  /// COMDescriptorDataDirectory.parse: the COR20 header, and with "Parse CLI headers" its
  /// metadata, which is what has it marked up.
  void parse_com_descriptor() {
    entry_errors_before(15);
    const pe::DataDirectoryEntry* d = directory(14);
    if (d == nullptr) return;
    const std::int64_t ptr = nt_.rva_to_pointer(d->virtual_address);
    if (ptr < 0) return;
    bool parse_cli = true;
    for (const Option& o : options_) {
      if (o.name == kParseCliOption) parse_cli = o.as_bool();
    }
    try {
      pe::cli::Cor20 header = pe::cli::read_cor20(pe_.provider(), nt_, static_cast<std::uint64_t>(ptr), parse_cli);
      if (header.parsed) cor20_ = std::move(header);
    } catch (const IoError& e) {
      log(std::string("COMDescriptorDataDirectory> ") + e.what());
    }
  }

  /// An item the analysis made (SourceType.ANALYSIS): the CLI markup's labels and functions.
  Result<Value> try_apply_analysis(std::string op, Value::Object fields) {
    changeset::Item item = detail::item(std::move(op), std::move(fields));
    item.source = changeset::Source::Analysis;
    return sink_.apply(std::move(item));
  }

  /// COMDescriptorDataDirectory.markup: the COR20 header, its metadata root and streams, their
  /// tables' bookmarks, and the CLI entry point.
  void markup_com_descriptor() {
    if (!cor20_) return;
    const auto define_ = [this](const Value::Object& f) { return define(f); };
    const std::uint64_t address = va(nt_.optional.directories[14].virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR");
    if (const auto type = pe::cli::cor20_type(define_)) pe_create_data(address, *type);
    const pe::cli::Metadata& m = *cor20_->root;
    // CliMetadataDirectory.markup, then CliMetadataRoot.markup.
    const std::uint64_t root = va(cor20_->metadata.rva);
    if (!in_memory(root)) return;
    directory_bookmark(root, "CLI_METADATA_DIRECTORY");
    if (const auto type = pe::cli::root_type(m, define_)) pe_create_data(root, *type);
    (void)try_apply_analysis("create_label", {{"address", Value::text(at(image_base() + static_cast<std::uint64_t>(m.rva)))}, {"name", Value::text("CLI_METADATA_HEADER")}});
    std::vector<const pe::cli::StreamHeader*> order;
    for (const pe::cli::StreamHeader& h : m.headers) {
      if (h.name != "#~") order.push_back(&h);
    }
    if (const pe::cli::StreamHeader* tables = m.header("#~")) order.push_back(tables);
    for (const pe::cli::StreamHeader* h : order) {
      if (h->name != "#~" && h->name != "#Strings" && h->name != "#US" && h->name != "#GUID" && h->name != "#Blob") continue;  // no stream for it
      const std::int64_t rva = static_cast<std::int64_t>(m.rva) + h->offset;
      const std::uint64_t at_ = va(rva);
      apply("bookmark", {{"address", Value::text(at(at_))}, {"type", Value::text("Info")}, {"category", Value::text("CLI Stream")}, {"comment", Value::text(h->name)}});
      if (!try_apply_analysis("create_label", {{"address", Value::text(at(at_))}, {"name", Value::text("CLI_Stream_" + h->name)}})) continue;
      if (!in_memory(at_)) continue;
      if (const auto type = pe::cli::stream_type(m, *h, define_)) pe_create_data(at_, *type);
      if (h->name != "#~") continue;
      for (const pe::cli::TableData& t : m.tables) {
        const auto offset = pe::cli::table_offset(m, t.id);
        if (!offset) continue;  // getComponent gives null: Msg.error's "Failed to markup", not the log's
        apply("bookmark", {{"address", Value::text(at(va(rva + *offset)))}, {"type", Value::text("Info")}, {"category", Value::text("CLI Table")},
                           {"comment", Value::text(pe::cli::table_name(t.id))}});
        // The table's markup; what fails ends that table's, as Java's Msg.error does.
        try {
          markup_cli_table(m, t);
        } catch (const IoError&) {
        } catch (const pe::cli::InvalidInput&) {
        }
      }
    }
    // ImageCor20Header.markup's entry point: native code at its RVA, else the MethodDef the token names.
    const std::int32_t token = cor20_->entry_point_token;
    if (token <= 0) return;
    if ((cor20_->flags & 0x10) == 0x10) {  // COMIMAGE_FLAGS_NATIVE_ENTRYPOINT
      apply("entry_point", {{"address", Value::text(at(image_base() + static_cast<std::uint32_t>(token)))}});
      return;
    }
    if (m.header("#~") == nullptr) return;
    // CliStreamMetadata.getTable: the table at its index among the present ones, those Ghidra
    // doesn't read counted too; null when that's another. What throws goes to the log as
    // appendException writes it, its stack frames aside.
    const auto exception = [&](const std::string& java_class, const std::string& message) { log(message + "\n" + java_class + ": " + message + "\n"); };
    const int id = (token & static_cast<std::int32_t>(0xff000000)) >> 24;
    const std::uint64_t below = id <= 0 ? 0 : m.valid & ((std::uint64_t{1} << id) - 1);
    const auto index = static_cast<std::size_t>(std::popcount(below));
    const pe::cli::TableData* table = id >= 0 && index < m.tables.size() && m.tables[index].id == id ? &m.tables[index] : nullptr;
    if (table == nullptr) {
      exception("java.lang.NullPointerException",
                "Cannot invoke \"ghidra.app.util.bin.format.pe.cli.tables.CliAbstractTable.getRow(int)\" because the return value of "
                "\"ghidra.app.util.bin.format.pe.cli.streams.CliStreamMetadata.getTable(int)\" is null");
      return;
    }
    const std::int64_t row = token & 0x00ffffff;
    if (row < 1 || row > static_cast<std::int64_t>(table->values.size())) {
      exception("java.lang.IndexOutOfBoundsException", "Index " + std::to_string(row - 1) + " out of bounds for length " + std::to_string(table->values.size()));
      return;
    }
    if (table->id != pe::cli::MethodDef) {
      // The JVM's message names the row classes and their class loader's instance; this says what it can.
      exception("java.lang.ClassCastException", std::string("class ") + pe::cli::table_name(table->id) + " row cannot be cast to a MethodDef row");
      return;
    }
    const std::int64_t method_rva = table->values[static_cast<std::size_t>(row - 1)][0];
    apply("entry_point", {{"address", Value::text(at(image_base() + static_cast<std::uint64_t>(method_rva)))}});
  }

  /// SymbolUtilities.replaceInvalidChars(name, true) of a #Strings name (new String(bytes, UTF_8)).
  [[nodiscard]] static std::string symbol_name(const std::string& raw) {
    const auto* data = reinterpret_cast<const std::uint8_t*>(raw.data());
    const std::string text = program::java_string(std::span(data, raw.size()), "UTF-8").value_or(raw);
    const auto ranges = compat::newest_profile().symbol_name_invalid;
    const auto invalid = [&](std::int32_t cp) {
      const auto it = std::ranges::upper_bound(ranges, cp, {}, &compat::CodePointRange::first);
      return it != ranges.begin() && std::prev(it)->last >= cp;
    };
    std::string out;
    for (std::size_t i = 0; i < text.size();) {
      const auto b = static_cast<unsigned char>(text[i]);
      const std::size_t n = b < 0x80 ? 1 : b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : 2;
      std::int32_t cp = b < 0x80 ? b : b & (0xff >> (n + 1));
      for (std::size_t k = 1; k < n && i + k < text.size(); ++k) cp = (cp << 6) | (static_cast<unsigned char>(text[i + k]) & 0x3f);
      out += invalid(cp) ? std::string("_") : text.substr(i, n);
      i += n;
    }
    return out;
  }

  /// CliAbstractStream.getStreamMarkupAddress for the #Blob stream, and its blob there.
  [[nodiscard]] std::uint64_t blob_address(const pe::cli::Metadata& m, std::int64_t index) const {
    const pe::cli::StreamHeader* h = m.header("#Blob");
    if (h == nullptr) throw IoError("NullPointerException: no #Blob stream");
    return va(static_cast<std::int64_t>(m.rva) + h->offset + index);
  }
  static const pe::cli::Blob& blob_of(const pe::cli::Metadata& m, std::int64_t index) {
    const pe::cli::Blob* b = m.blob_at(index);
    if (b == nullptr) throw IoError("NullPointerException: no blob at that index");
    return *b;
  }

  /// CliStreamBlob.updateBlob: the generic blob in the #Blob structure replaced by the read one,
  /// where a component starts at its index (getComponentAt) and the new one is as long; only then
  /// are toDataType's types made. So it's measured first, from what each of its definitions would
  /// hold, none of them made. What's refused is Msg.error's.
  void update_blob(const pe::cli::Sig& sig, std::uint64_t address, const pe::cli::Metadata& m) {
    if (!std::ranges::binary_search(m.blob_components, sig.blob.index)) return;  // "Existing blob … was not found"
    if (const auto length = blob_type_length(sig); length && *length != sig.blob.size()) return;  // "different sizes"
    const auto type = pe::cli::blob_type(sig, [this](const Value::Object& f) { return define(f); });
    if (!type) return;
    (void)try_apply("struct_component_replace",
                    {{"address", Value::text(at(address))}, {"type", Value::text(*type)}, {"name", Value::text(sig.name())}, {"comment", Value::text(sig.contents_comment())}});
  }

  /// The length of a blob's toDataType: each structure its members' lengths added (an empty one
  /// a byte), each enum its size. None where a member's type isn't one it made or knows.
  static std::optional<int> blob_type_length(const pe::cli::Sig& sig) {
    std::map<std::string, int> lengths;
    bool known = true;
    const auto field = [](const Value::Object& o, std::string_view key) -> const Value* {
      const auto it = std::ranges::find(o, key, &Value::Object::value_type::first);
      return it == o.end() ? nullptr : &it->second;
    };
    const auto type_length = [&](const std::string& type) -> int {
      static const std::map<std::string, int, std::less<>> kBuiltins = {{"byte", 1}, {"char", 1}, {"word", 2}, {"dword", 4}, {"qword", 8}};
      if (const auto it = lengths.find(type); it != lengths.end()) return it->second;
      if (const auto it = kBuiltins.find(type); it != kBuiltins.end()) return it->second;
      if (const std::size_t open = type.find('['); open != std::string::npos && type.back() == ']') {
        const auto element = kBuiltins.find(std::string_view(type).substr(0, open));
        if (element != kBuiltins.end()) return element->second * std::atoi(type.c_str() + open + 1);
      }
      known = false;
      return 0;
    };
    const auto measure = [&](const Value::Object& f) -> std::optional<std::string> {
      const std::string path = "\x01" + std::to_string(lengths.size());  // no type's
      int length = 0;
      const Value* kind = field(f, "kind");
      if (kind != nullptr && kind->as_text() != nullptr && *kind->as_text() == "enum") {
        length = static_cast<int>(field(f, "length")->as_int().value_or(1));
      } else if (const Value* members = field(f, "members"); members != nullptr && members->as_list() != nullptr) {
        for (const Value& m : *members->as_list()) {
          const Value::Object& member = *m.as_object();
          const Value* explicit_length = field(member, "length");
          length += explicit_length != nullptr ? static_cast<int>(explicit_length->as_int().value_or(0)) : type_length(*field(member, "type")->as_text());
        }
      }
      lengths[path] = std::max(length, 1);
      return path;
    };
    try {
      const auto outer = pe::cli::blob_type(sig, measure);
      if (!outer || !known) return std::nullopt;
      return lengths[*outer];
    } catch (const IoError&) {
      return std::nullopt;  // what it throws, the real definition throws again
    }
  }

  /// A row of a table, as getRow (1-based) has it: Java's IndexOutOfBoundsException otherwise.
  static const std::vector<std::int64_t>& row_of(const pe::cli::TableData* t, std::int64_t row) {
    if (t == nullptr) throw IoError("NullPointerException: no such table");
    if (row < 1 || row > static_cast<std::int64_t>(t->values.size())) throw IoError("IndexOutOfBoundsException: row " + std::to_string(row));
    return t->values[static_cast<std::size_t>(row - 1)];
  }

  /// CliAbstractTable.markup for the tables that have their own.
  void markup_cli_table(const pe::cli::Metadata& m, const pe::cli::TableData& t) {
    using pe::cli::Sig;
    const ByteProvider& file = pe_.provider();
    const auto sig_at = [&](std::int64_t index, Sig::Kind kind) { update_blob(pe::cli::read_sig(file, blob_of(m, index), kind), blob_address(m, index), m); };
    switch (t.id) {
      case pe::cli::Field:
        for (const auto& row : t.values) sig_at(row[2], Sig::Kind::Field);
        break;
      case pe::cli::MemberRef:
        for (const auto& row : t.values) {
          const pe::cli::Blob& b = blob_of(m, row[2]);
          sig_at(row[2], pe::cli::first_byte(file, b) == 0x06 ? Sig::Kind::Field : Sig::Kind::MethodRef);
        }
        break;
      case pe::cli::StandAloneSig:
        for (const auto& row : t.values) {
          const int first = pe::cli::first_byte(file, blob_of(m, row[0]));
          sig_at(row[0], first == 0x07 ? Sig::Kind::LocalVar : first == 0x06 ? Sig::Kind::Field : Sig::Kind::StandAloneMethod);
        }
        break;
      case pe::cli::TypeSpec:
        for (const auto& row : t.values) sig_at(row[0], Sig::Kind::TypeSpec);
        break;
      case pe::cli::MethodSpec:
        for (const auto& row : t.values) sig_at(row[1], Sig::Kind::MethodSpec);
        break;
      case pe::cli::Property:
        for (const auto& row : t.values) sig_at(row[2], Sig::Kind::Property);
        break;
      case pe::cli::FieldMarshal:
        for (const auto& row : t.values) sig_at(row[1], Sig::Kind::MarshalSpec);
        break;
      case pe::cli::Assembly:
        for (const auto& row : t.values) {
          if (row[6] > 0) sig_at(row[6], Sig::Kind::Assembly);
        }
        break;
      case pe::cli::AssemblyRef:
        for (const auto& row : t.values) {
          if (row[8] != 0) sig_at(row[8], Sig::Kind::AssemblyRef);
        }
        break;
      case pe::cli::Constant:
        for (const auto& row : t.values) {
          update_blob(pe::cli::read_constant(file, blob_of(m, row[3]), static_cast<int>(row[0])), blob_address(m, row[3]), m);
        }
        break;
      case pe::cli::CustomAttribute:
        for (const auto& row : t.values) {
          const pe::cli::Blob& b = blob_of(m, row[2]);
          // The constructor's parameters: CliIndexCustomAttributeType's MethodDef or MemberRef.
          const std::int64_t type = row[1];
          const auto tag = type & 0x7;
          pe::cli::Sig sig;
          if (tag >= 4) {
            sig.kind = Sig::Kind::CustomAttrib;  // InvalidInputException: a warning, and no arguments read
            sig.blob = b;
          } else {
            if (tag < 2) throw IoError("NullPointerException: CustomAttributeType's table");
            const int table = tag == 2 ? pe::cli::MethodDef : pe::cli::MemberRef;
            const auto& target = row_of(m.table(table), type >> 3);
            const pe::cli::Sig ctor = pe::cli::read_sig(file, blob_of(m, target[table == pe::cli::MethodDef ? 4 : 2]),
                                                        table == pe::cli::MethodDef ? Sig::Kind::MethodDef : Sig::Kind::MethodRef);
            sig = pe::cli::read_custom_attrib(file, b, ctor.method.params);
          }
          update_blob(sig, blob_address(m, row[2]), m);
        }
        break;
      case pe::cli::MethodDef: markup_cli_methods(m, t); break;
      default: break;
    }
  }

  /// CliTableMethodDef.markup: each method's body header (and extra sections), its signature, and
  /// its function with the signature's return and parameters.
  void markup_cli_methods(const pe::cli::Metadata& m, const pe::cli::TableData& t) {
    const ByteProvider& file = pe_.provider();
    const auto define_ = [this](const Value::Object& f) { return define(f); };
    const auto read_memory = [&](std::uint64_t address, std::size_t n) {
      const auto b = sink_.read({space_, address}, n);
      if (!b) throw IoError("MemoryAccessException at " + at(address));
      std::uint64_t v = 0;
      for (std::size_t i = n; i-- > 0;) v = (v << 8) | static_cast<std::uint8_t>((*b)[i]);
      return v;
    };
    for (const auto& row : t.values) {
      const std::int64_t rva = row[0];
      const std::int64_t impl = row[1], flags = row[2];
      if (rva == 0) continue;
      const std::uint64_t address = va(rva);
      std::uint64_t start = address, end = address;
      const bool native = (impl & 0x1) == 0x1;
      if ((flags & 0x2000) == 0x2000 && native) {
        end = start + 5;  // the PInvoke jump
      } else {
        // CliMethodDef, read from memory.
        pe::cli::MethodHeader h;
        const auto first = static_cast<std::uint8_t>(read_memory(address, 1));
        if ((first & 0x3) == 0x3) {
          h.fat = true;
          const int both = (first << 8) + static_cast<int>(read_memory(address + 1, 1));
          h.header_size = (both >> 12) * 4;
          h.flags = both & 0x0fff;
          h.max_stack = static_cast<std::int16_t>(read_memory(address + 2, 2));
          h.method_size = static_cast<std::int32_t>(read_memory(address + 4, 4));
        } else if ((first & 0x2) == 0x2) {
          h.tiny = true;
          h.header_size = 1;
          h.max_stack = 8;
          h.method_size = (first & ~0x3 & 0xff) >> 2;
        }
        // toDataType: neither fat nor tiny is the tiny header, with no method after it. Its type
        // is made with the data, as createData resolves it only then.
        std::optional<Value::Object> header;
        (void)pe::cli::method_header_type(h, [&](const Value::Object& f) {
          header = f;
          return std::optional<std::string>(std::string());
        });
        if (header) (void)pe_create_defined(address, *header);
        start = address + static_cast<std::uint64_t>(h.length());
        end = start;
        if (h.method_size > 0) end = start + static_cast<std::uint64_t>(h.method_size) - 1;
        if (h.more_sections()) {
          const std::int64_t offset = ((h.length() + h.method_size + 3) / 4) * 4;
          std::vector<pe::cli::ExtraSection> sections;
          std::uint64_t at_ = address + static_cast<std::uint64_t>(offset);
          for (bool more = true; more;) {
            pe::cli::ExtraSection s;
            const auto kind = static_cast<std::uint8_t>(read_memory(at_++, 1));
            s.fat = (kind & 0x40) == 0x40;
            s.more = (kind & 0x80) == 0x80;
            if (s.fat) {
              const auto low = static_cast<std::uint8_t>(read_memory(at_++, 1));
              const auto high = static_cast<std::int16_t>(read_memory(at_, 2));
              at_ += 2;
              s.data_size = (high << 8) + low;
              s.filter = (read_memory(at_, 4) & 0x1) == 0x1;
              at_ += 4;
            } else {
              s.data_size = static_cast<std::int8_t>(read_memory(at_++, 1));
              s.filter = (read_memory(at_, 2) & 0x1) == 0x1;
              at_ += 2;
            }
            sections.push_back(s);
            more = s.more;
          }
          if (const auto type = pe::cli::extra_sections_type(sections, define_)) pe_create_data(address + static_cast<std::uint64_t>(offset), *type);
        }
      }
      // The name and the signature, which replaces its generic blob.
      std::optional<std::string> name;
      if (row[3] > 0) {
        const auto text = m.string_at(row[3]);
        if (text) name = symbol_name(*text);
      }
      const pe::cli::Sig sig = pe::cli::read_sig(file, blob_of(m, row[4]), pe::cli::Sig::Kind::MethodDef);
      update_blob(sig, blob_address(m, row[4]), m);
      if (!sig.method.ret) throw IoError("NullPointerException: no return type");
      std::string return_type = pe::cli::execution_type(*sig.method.ret);
      std::size_t count = sig.method.params.size();
      const pe::cli::TableData* params = m.table(pe::cli::Param);
      std::map<int, std::pair<std::string, std::string>> by_sequence;  // name, type
      std::optional<std::pair<std::string, std::string>> implied;      // a static method's implied ValueType pointer
      const bool is_static = (flags & 0x10) == 0x10;
      if (is_static && count > 0 && sig.method.params[0] && sig.method.params[0]->type->kind == pe::cli::SigType::Kind::Ptr) {
        const pe::cli::SigTypePtr& pointee = sig.method.params[0]->type->types.at(0);
        if (pointee->kind == pe::cli::SigType::Kind::ValueType) {
          const auto tag = pointee->encoded & 0x3;
          if (tag >= 3) throw IoError("NullPointerException: ValueType's table");
          const int table = tag == 0 ? pe::cli::TypeDef : tag == 1 ? pe::cli::TypeRef : pe::cli::TypeSpec;
          const auto& owner = row_of(m.table(table), pointee->encoded >> 2);
          const std::int64_t name_index = table == pe::cli::TypeDef || table == pe::cli::TypeRef ? owner[1] : 0;
          if (name_index > 0) {
            const auto text = m.string_at(name_index);
            implied = std::pair{symbol_name(text.value_or("")), pe::cli::execution_type(*sig.method.params[0])};
            --count;
          }
        }
      }
      int max_sequence = 0;
      for (std::size_t i = 0; i < count; ++i) {
        const auto& param = row_of(params, row[5] + static_cast<std::int64_t>(i));
        const int sequence = static_cast<std::int16_t>(param[1]);
        max_sequence = std::max(max_sequence, sequence);
        const std::string param_name = symbol_name(m.string_at(param[2]).value_or(""));
        if (!sig.method.params[i]) throw IoError("NullPointerException: no parameter type");
        const std::string type = pe::cli::execution_type(*sig.method.params[i]);
        if (sequence == 0) {
          return_type = type;
        } else {
          by_sequence[sequence] = {param_name, type};
        }
      }
      std::vector<std::optional<std::pair<std::string, std::string>>> parameters(static_cast<std::size_t>(std::max(max_sequence, 0)));
      for (const auto& [sequence, p] : by_sequence) {
        if (sequence >= 1 && sequence <= max_sequence) parameters[static_cast<std::size_t>(sequence - 1)] = p;
      }
      if (is_static && implied) {
        for (std::size_t i = 0; i < parameters.size(); ++i) {
          if (!parameters[i]) parameters[i] = std::pair{implied->first + std::to_string(i), implied->second};
        }
      }
      // The function: made (ANALYSIS) unless one's there, then its return and parameters.
      if (!sink_.function_at({space_, start})) {
        Value::Object fields{{"entry", Value::text(at(start))}, {"last", Value::text(at(end))}};
        if (name) fields.emplace_back("name", Value::text(*name));
        if (!try_apply_analysis("function_create", std::move(fields))) continue;  // an overlap or something there
      }
      (void)try_apply_analysis("function_return", {{"entry", Value::text(at(start))}, {"type", Value::text(return_type)}});
      if (std::ranges::all_of(parameters, [](const auto& p) { return p.has_value(); })) {
        Value::List list;
        for (const auto& p : parameters) {
          list.push_back(Value::object({{"name", Value::text(p->first)}, {"type", Value::text(p->second)}, {"source", Value::text("user")}}));
        }
        (void)try_apply_analysis("function_update", {{"entry", Value::text(at(start))}, {"params", Value::list(std::move(list))}});
      }
      // markToPreventIncorrectProcessorDisassembly: no __clrcall anywhere, so managed code is bytes.
      if (!native && !sink_.unit_containing({space_, start})) {
        const std::int64_t length = static_cast<std::int64_t>(end - start) + 1;
        if (try_apply("create_data", {{"address", Value::text(at(start))}, {"type", Value::text("byte[" + std::to_string(length) + "]")}})) {
          comment(start, "PRE", ".NET CLR Managed Code");
        }
      }
    }
  }

  // --- bound imports (BoundImportDataDirectory, BoundImportDescriptor) ---------------------------

  struct BoundImport {
    std::int16_t offset_module_name = 0;
    int forwarders = 0;  ///< the forwarder refs read (none past a bad name offset)
  };

  /// BoundImportDataDirectory.parse: from the RVA as a file offset (bound imports live in the
  /// headers), descriptors until one has no time stamp or a negative forwarder count.
  void parse_bound_imports() {
    entry_errors_before(12);
    const pe::DataDirectoryEntry* d = directory(11);
    if (d == nullptr || d->virtual_address <= 0) return;
    const std::int32_t rva = d->virtual_address;
    BinaryReader r(pe_.provider(), true);
    std::vector<BoundImport> found;
    try {
      for (std::int64_t ptr = rva; ptr >= 0;) {
        const auto at_ = static_cast<std::uint64_t>(ptr);
        const std::int32_t stamp = r.s32(at_);
        BoundImport b;
        b.offset_module_name = r.s16(at_ + 4);
        const std::int16_t count = r.s16(at_ + 6);
        if (b.offset_module_name >= 0) {
          (void)ascii_bytes(r, static_cast<std::uint64_t>(rva + b.offset_module_name));
          for (int i = 0; i < count; ++i) {
            const std::uint64_t ref = at_ + 8 + 8 * static_cast<std::uint64_t>(i);
            (void)r.s32(ref);
            const std::int16_t name = r.s16(ref + 4);
            (void)r.s16(ref + 6);
            if (name >= 0) (void)ascii_bytes(r, static_cast<std::uint64_t>(rva + name));
            ++b.forwarders;
          }
        }
        if (stamp == 0 || count < 0) break;
        found.push_back(b);
        ptr += 8 + 8 * static_cast<std::int64_t>(count);
      }
    } catch (const IoError& e) {
      log(std::string("BoundImportDataDirectory> ") + e.what());
      return;
    }
    bound_imports_ = std::move(found);
  }

  /// BoundImportDataDirectory.markup: each descriptor (with its forwarder refs) and its module's
  /// name, then the terminator.
  void markup_bound_imports() {
    if (!bound_imports_) return;
    const std::int32_t rva = nt_.optional.directories[11].virtual_address;
    std::uint64_t address = va(rva);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT");
    const auto descriptor = [&](int forwarders) {
      StructType t("/PE/IMAGE_BOUND_IMPORT_DESCRIPTOR_" + std::to_string(forwarders));
      t.add("dword", "TimeDateStamp").add("word", "OffsetModuleName").add("word", "NumberOfModuleForwarderRefs");
      if (forwarders > 0) {
        StructType ref("/PE/IMAGE_BOUND_FORWARDER_REF");
        ref.add("dword", "TimeDateStamp").add("word", "OffsetModuleName").add("word", "Reserved");
        const auto ref_type = define(ref.fields());
        for (int i = 0; i < forwarders && ref_type; ++i) t.add(*ref_type, "");
      }
      return define(t.fields());
    };
    for (const BoundImport& b : *bound_imports_) {
      if (const auto type = descriptor(b.forwarders)) pe_create_data(address, *type);
      address += 8 + 8 * static_cast<std::uint64_t>(b.forwarders);
      pe_create_data(va(static_cast<std::int64_t>(b.offset_module_name) + rva), "TerminatedCString");
    }
    if (const auto terminator = descriptor(0)) pe_create_data(address, *terminator);
  }

  /// ImportAddressTableDataDirectory.markup: only its bookmark.
  void markup_iat() {
    if (!iat_parsed_) return;
    const std::uint64_t address = va(nt_.optional.directories[12].virtual_address);
    if (in_memory(address)) directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_IAT");
  }

  // --- delay imports (DelayImportDataDirectory, DelayImportDescriptor) ---------------------------

  struct DelayThunk {
    std::uint64_t value = 0;
    std::optional<std::pair<std::uint64_t, std::string>> by_name;  ///< where its ImportByName is, and its name
  };
  struct DelayImport {
    std::int32_t attributes = 0;
    std::uint64_t name = 0, module_handle = 0, iat = 0, int_ = 0, bound_iat = 0, unload_iat = 0;
    std::optional<std::string> dll;
    std::vector<DelayThunk> iat_thunks, int_thunks, bound_thunks, unload_thunks;
    std::vector<std::pair<std::int32_t, std::string>> imports;  ///< offset in the IAT, function name
    [[nodiscard]] bool rva() const { return (attributes & 1) == 1; }
  };

  /// DelayImportDataDirectory.parse: descriptors until one isn't valid or has no name.
  void parse_delay_imports() {
    entry_errors_before(14);
    const pe::DataDirectoryEntry* d = directory(13);
    if (d == nullptr) return;
    std::int32_t ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr < 0) return;
    BinaryReader r(pe_.provider(), true);
    const bool wide = nt_.optional.is_64bit();
    const int size = wide ? 8 : 4;
    std::vector<DelayImport> found;
    try {
      for (;;) {
        DelayImport di;
        if (!read_delay_import(r, ptr, wide, size, di) || di.name == 0) break;
        found.push_back(std::move(di));
        ptr += 32;
      }
    } catch (const IoError& e) {
      log(std::string("DelayImportDataDirectory> ") + e.what());
      return;
    }
    delay_imports_ = std::move(found);
    delay_imports_parsed_ = true;
  }

  /// DelayImportDescriptor's constructor: whether it's valid.
  bool read_delay_import(const BinaryReader& r, std::int32_t at_, bool wide, int size, DelayImport& di) {
    if (!nt_.check_pointer(at_)) return false;
    const auto p = static_cast<std::uint32_t>(at_);
    di.attributes = r.s32(p);
    di.name = r.u32(p + 4);
    di.module_handle = r.u32(p + 8);
    di.iat = r.u32(p + 12);
    di.int_ = r.u32(p + 16);
    di.bound_iat = r.u32(p + 20);
    di.unload_iat = r.u32(p + 24);
    (void)r.s32(p + 28);
    const auto pointer_of = [&](std::uint64_t a) { return di.rva() ? nt_.rva_to_pointer(static_cast<std::int64_t>(a)) : nt_.rva_to_pointer(static_cast<std::int64_t>(a - image_base())); };
    if (di.name != 0) {
      if (const std::int64_t name = pointer_of(di.name); nt_.check_pointer(name)) di.dll = ascii_text(ascii_bytes(r, static_cast<std::uint64_t>(name)));
    }
    // readThunks: to the terminating zero thunk; for the names, each one's import.
    const auto thunks = [&](std::uint64_t table, bool names, std::vector<DelayThunk>& out) -> bool {
      if (table == 0) return true;
      std::int64_t thunk = pointer_of(table);
      std::int32_t offset = 0;
      for (;;) {
        if (!nt_.check_pointer(thunk)) return false;  // "Invalid thunkPtr"
        DelayThunk t{wide ? r.u64(static_cast<std::uint64_t>(thunk)) : r.u32(static_cast<std::uint64_t>(thunk)), std::nullopt};
        out.push_back(t);
        if (t.value == 0) break;
        thunk += size;
        if (!names) continue;
        std::string function;
        if ((wide && (t.value & 0x8000000000000000ULL) != 0) || (!wide && (t.value & 0x80000000ULL) != 0)) {
          function = "Ordinal_" + std::to_string(t.value & 0xffff);
        } else {
          const std::int64_t ibn = pointer_of(t.value);
          if (ibn < 0) return true;  // "Invalid import pointer": the list so far
          (void)r.s16(static_cast<std::uint64_t>(ibn));
          function = ascii_text(ascii_bytes(r, static_cast<std::uint64_t>(ibn) + 2));
          out.back().by_name = std::pair{t.value, function};
        }
        // ImportInfo: the DLL upper-cased (none throws, and the whole directory is dropped).
        if (!di.dll) throw IoError("a delay import with no DLL name");
        di.imports.emplace_back(offset, function);
        offset += size;
      }
      return true;
    };
    return thunks(di.iat, false, di.iat_thunks) && thunks(di.int_, true, di.int_thunks) && thunks(di.bound_iat, false, di.bound_thunks) &&
           thunks(di.unload_iat, false, di.unload_thunks);
  }

  /// SymbolUtilities.getAddressAppendedName: name@address, the address as Address.toString(false).
  [[nodiscard]] std::string appended(const char* name, std::uint64_t address) const {
    std::string text = hex(address);
    const std::size_t digits = static_cast<std::size_t>(std::min(8, language_.default_space().bits / 4));
    if (text.size() < digits) text.insert(0, digits - text.size(), '0');
    return std::string(name) + "@" + text;
  }

  /// DelayImportDataDirectory.markup: each descriptor, its DLL's name, its tables labeled and
  /// their thunks laid out, and its names' IMAGE_IMPORT_BY_NAME.
  void markup_delay_imports() {
    if (!delay_imports_parsed_) return;
    std::uint64_t address = va(nt_.optional.directories[13].virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT");
    const bool wide = nt_.optional.is_64bit();
    StructType t("/PE/ImgDelayDescr");
    t.add("dword", "grAttrs");
    for (const char* name : {"szName", "phmod", "pIAT", "pINT", "pBoundIAT", "pUnloadIAT"}) t.add("ImageBaseOffset32", name);
    t.add("dword", "dwTimeStamp");
    const auto type = define(t.fields());
    const auto label = [&](std::uint64_t at_, const std::string& name) { (void)try_apply("create_label", {{"address", Value::text(at(at_))}, {"name", Value::text(name)}}); };
    for (const DelayImport& di : delay_imports_) {
      if (type) pe_create_data(address, *type);
      label(address, appended("ImgDelayDescr", address));
      // Data that isn't the descriptor leaves the next one at the same place, as in Java.
      const auto unit = sink_.unit_containing({space_, address});
      if (!type || !unit || unit->instruction || unit->start.offset != address || !unit->data_path || *unit->data_path != *type) continue;
      const auto addr_of = [&](std::uint64_t a) { return di.rva() ? a + image_base() : a; };
      pe_create_data(addr_of(di.name), "TerminatedCString");
      label(addr_of(di.module_handle), appended("ImgDelayDescr_Module_Handle", addr_of(di.module_handle)));
      const auto thunks = [&](std::uint64_t table, const std::vector<DelayThunk>& list, bool iat) {
        std::uint64_t at_ = va(static_cast<std::int64_t>(table));
        if (!di.rva()) at_ -= image_base();
        for (const DelayThunk& th : list) {
          const bool ordinal = wide ? (th.value & 0x8000000000000000ULL) != 0 : (th.value & 0x80000000ULL) != 0;
          const char* dt = ordinal || th.value == 0 ? (wide ? "qword" : "dword") : iat ? (wide ? "pointer64" : "pointer32") : (wide ? "ImageBaseOffset64" : "ImageBaseOffset32");
          pe_create_data(at_, dt);
          comment(at_, "EOL", wide ? "IMAGE_THUNK_DATA64" : "IMAGE_THUNK_DATA32");
          at_ += wide ? 8 : 4;
        }
      };
      label(addr_of(di.iat), appended("ImgDelayDescr_IAT", addr_of(di.iat)));
      thunks(di.iat, di.iat_thunks, true);
      label(addr_of(di.int_), appended("ImgDelayDescr_INT", addr_of(di.int_)));
      thunks(di.int_, di.int_thunks, false);
      if (di.bound_iat != 0) {
        label(addr_of(di.bound_iat), appended("ImgDelayDescr_Bound_IAT", addr_of(di.bound_iat)));
        thunks(di.bound_iat, di.bound_thunks, false);
      }
      if (di.unload_iat != 0) {
        label(addr_of(di.unload_iat), appended("ImgDelayDescr_Unload_IAT", addr_of(di.unload_iat)));
        thunks(di.unload_iat, di.unload_thunks, false);
      }
      // markupImportByName (a HashMap keyed by identity: no order of Java's to follow).
      for (const DelayThunk& th : di.int_thunks) {
        if (!th.by_name) continue;
        std::uint64_t at_ = va(static_cast<std::int64_t>(th.by_name->first));
        if (!di.rva()) at_ -= image_base();
        const int length = static_cast<int>(utf16_length(th.by_name->second)) + 1;
        StructType ibn("/PE/IMAGE_IMPORT_BY_NAME_" + std::to_string(length));
        ibn.add("word", "Hint").add("string", "Name", "", length);
        if (const auto made = define(ibn.fields())) pe_create_data(at_, *made);
      }
      address += 32;
    }
  }

  /// String.length: UTF-16 units, as the text decodes.
  static std::size_t utf16_length(const std::string& utf8) {
    std::size_t n = 0;
    for (std::size_t i = 0; i < utf8.size(); ++i) {
      const auto c = static_cast<unsigned char>(utf8[i]);
      if ((c & 0xc0) != 0x80) n += c >= 0xf0 ? 2 : 1;
    }
    return n;
  }

  /// processDelayImports: each import's IAT slot references the library's function, and the
  /// pointer's target becomes a DelayLoad_ proxy function where there's none.
  void process_delay_imports() {
    for (const DelayImport& di : delay_imports_) {
      const std::uint64_t base = di.rva() ? di.iat + image_base() : di.iat;
      for (const auto& [offset, name] : di.imports) {
        if (offset < 0) break;
        const std::uint64_t slot = base + static_cast<std::uint64_t>(offset);
        const auto unit = sink_.unit_containing({space_, slot});
        if (!unit || unit->instruction || unit->start.offset != slot || !unit->data_path) continue;
        const std::string& path = *unit->data_path;
        if (!(path.starts_with("/pointer") || path.ends_with("*"))) continue;
        const auto bytes = sink_.read({space_, slot}, nt_.optional.is_64bit() ? 8 : 4);
        if (!bytes) continue;
        std::uint64_t proxy = 0;
        for (std::size_t b = bytes->size(); b-- > 0;) proxy = (proxy << 8) | static_cast<std::uint8_t>((*bytes)[b]);
        if (!try_apply("ref_external", {{"from", Value::text(at(slot))},
                                        {"library", Value::text(to_upper(di.dll.value_or("")))},
                                        {"label", Value::text(name)},
                                        {"op_index", Value::integer(0)},
                                        {"type", Value::text("DATA")}})) {
          log("Failed to create Delay Load external function at: " + hex(slot));
        }
        if (!try_apply("function_create", {{"entry", Value::text(at(proxy))}, {"last", Value::text(at(proxy))}, {"name", Value::text("DelayLoad_" + name)}})) {
          log("Failed to create Delay Load proxy function at: " + hex(proxy));
        }
      }
    }
  }

  // --- architecture and global pointer (ArchitectureDataDirectory, GlobalPointerDataDirectory) --

  /// ArchitectureDataDirectory.parse: its bytes as a copyright string, not past 1000 of them.
  void parse_architecture() {
    entry_errors_before(8);
    const pe::DataDirectoryEntry* d = directory(7);
    if (d == nullptr) return;
    const auto ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr < 0 || d->size > 1000) return;  // the size is only Msg.info's
    try {
      (void)BinaryReader(pe_.provider(), true).fixed_ascii_string(static_cast<std::uint32_t>(ptr), static_cast<std::uint32_t>(d->size));
      architecture_ = *d;
    } catch (const IoError& e) {
      log(std::string("ArchitectureDataDirectory> ") + e.what());
    }
  }

  /// GlobalPointerDataDirectory.parse: a pointer into the file is all it needs.
  void parse_global_pointer() {
    entry_errors_before(9);
    const pe::DataDirectoryEntry* d = directory(8);
    if (d != nullptr && static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address)) >= 0) global_pointer_ = *d;
  }

  /// ArchitectureDataDirectory.markup: the bookmark and its structure, a string of its size.
  void markup_architecture() {
    if (!architecture_) return;
    const std::int32_t size = architecture_->size;
    const std::uint64_t address = va(architecture_->virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE");
    StructType t("/PE/IMAGE_DIRECTORY_ENTRY_ARCHITECTURE");
    if (size > 0) t.add("string", "Copyright", "", size);
    if (const auto type = define(t.fields())) pe_create_data(address, *type);
  }

  /// GlobalPointerDataDirectory.markup: the bookmark alone.
  void markup_global_pointer() {
    if (!global_pointer_) return;
    const std::uint64_t address = va(global_pointer_->virtual_address);
    if (in_memory(address)) directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_GLOBALPTR");
  }

  // --- TLS (TLSDataDirectory) -------------------------------------------------------------------

  /// TLSDataDirectory.parse: TLSDirectory's fields in order; what runs out is logged as its step's
  /// catch names it.
  void parse_tls() {
    entry_errors_before(10);
    const pe::DataDirectoryEntry* d = directory(9);
    if (d == nullptr) return;
    const std::int64_t ptr = static_cast<std::int32_t>(nt_.rva_to_pointer(d->virtual_address));
    if (ptr < 0) return;
    const bool wide = nt_.optional.is_64bit();
    BinaryReader r(pe_.provider(), true);
    auto at_ = static_cast<std::uint64_t>(ptr);
    const auto field = [&]() {
      const std::uint64_t v = wide ? r.u64(at_) : r.u32(at_);
      at_ += wide ? 8 : 4;
      return v;
    };
    try {
      Tls t;
      (void)field();
      (void)field();
      t.index = field();
      t.callbacks = field();
      (void)r.s32(at_);  // SizeOfZeroFill
      (void)r.s32(at_ + 4);  // Characteristics
      tls_ = t;
    } catch (const IoError& e) {
      log(std::string("GlobalPointerDataDirectory> ") + e.what());
    }
  }

  /// TLSDataDirectory.markup: the directory (whose structure Java names IMAGE_THUNK_DATA32/64), its
  /// callbacks' pointers (up to 20) labeled and made entry points, and the index.
  void markup_tls() {
    if (!tls_) return;
    const std::uint64_t index = tls_->index, callbacks = tls_->callbacks;
    const bool wide = nt_.optional.is_64bit();
    const std::uint64_t address = va(nt_.optional.directories[9].virtual_address);
    if (!in_memory(address)) return;
    directory_bookmark(address, "IMAGE_DIRECTORY_ENTRY_TLS");
    StructType t(std::string("/PE/IMAGE_THUNK_DATA") + (wide ? "64" : "32"));
    for (const char* name : {"StartAddressOfRawData", "EndAddressOfRawData", "AddressOfIndex", "AddressOfCallBacks"}) t.add(wide ? "qword" : "dword", name);
    t.add("dword", "SizeOfZeroFill").add("dword", "Characteristics");
    if (const auto type = define(t.fields())) pe_create_data(address, *type);
    if (callbacks != 0) {
      const int pointer = nt_.optional.is_64bit() ? 8 : 4;  // the default pointer's length
      for (int i = 0; i < 20; ++i) {
        const std::uint64_t slot = callbacks + static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(pointer);
        const auto bytes = sink_.read({space_, slot}, static_cast<std::size_t>(pointer));
        if (!bytes) break;
        std::uint64_t target = 0;
        for (std::size_t b = bytes->size(); b-- > 0;) target = (target << 8) | static_cast<std::uint8_t>((*bytes)[b]);
        if (target == 0) break;
        pe_create_data(slot, "pointer");
        if (!try_apply("create_label", {{"address", Value::text(at(target))}, {"name", Value::text("tls_callback_" + std::to_string(i))}})) {
          log("[TLS] Failed to markup TLS callback functions");
          break;
        }
        apply("entry_point", {{"address", Value::text(at(target))}});
      }
    }
    if (index != 0 && !try_apply("create_label", {{"address", Value::text(at(index))}, {"name", Value::text("_tls_index")}})) {
      log("[TLS] Failed to markup TLS index");
    }
  }

  // --- properties and the entry point ------------------------------------------------------------

  /// processProperties: then Go's, for a program in the golang compiler spec (isGolangProgram,
  /// by the spec's name).
  void process_properties() {
    set_program_info("SectionAlignment", "int", std::to_string(nt_.optional.section_alignment));
    set_program_info("Relocatable", "boolean", relocations_ > 0 ? "true" : "false");
    const auto& specs = language_.description().compiler_specs;
    const auto spec = std::ranges::find(specs, language_.compiler_spec_id(), &lang::CompilerSpecRef::id);
    if (spec != specs.end() && spec->name == "golang") process_golang_properties();
  }

  void set_program_info(const std::string& name, const char* type, const std::string& value) {
    apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text(name)}, {"type", Value::text(type)}, {"value", Value::text(value)}});
  }

  /// processGolangProperties: the GoBuildId at .text's start, then the GoBuildInfo in a
  /// .go.buildinfo section, or else in the first 512 bytes of .data, each marked up as its
  /// markupProgram does. Their sections are GoRttiMapper.getGoSection's: "." or "__" before the
  /// name, the first block Memory.getBlock finds.
  void process_golang_properties() {
    const std::vector<BlockInfo> blocks = sink_.blocks();
    const auto go_section = [&](std::string_view name) -> const BlockInfo* {
      for (const char* prefix : {".", "__"}) {
        const std::string full = prefix + std::string(name);
        const auto it = std::ranges::find(blocks, full, &BlockInfo::name);
        if (it != blocks.end()) return &*it;
      }
      return nullptr;
    };
    const program::AddressSpace& space = language_.default_space();
    // MemoryByteProvider.createMemoryBlockByteProvider: the block's bytes, none when it's not
    // initialized.
    const auto block_bytes = [&](const BlockInfo& b) -> std::optional<ByteProvider> {
      if (!b.initialized) return std::nullopt;
      auto got = sink_.read(b.start, static_cast<std::size_t>(b.length));
      if (!got) return std::nullopt;
      return ByteProvider::from_bytes(std::move(*got), b.name);
    };
    const auto create = [&](std::uint64_t address, const detail::StructType& t) {
      // DataUtilities.createData(..., CLEAR_ALL_DEFAULT_CONFLICT_DATA); what it can't is Msg.error's.
      if (const auto type = define(t.fields())) {
        (void)try_apply("create_data", {{"address", Value::text(at(address))}, {"type", Value::text(*type)}, {"clear", Value::text("default")}});
      }
    };
    if (const BlockInfo* text = go_section("text")) {
      if (const auto bytes = block_bytes(*text); bytes && bytes->length() >= golang::kBuildIdLength) {
        if (const auto id = golang::read_build_id(bytes->bytes().first(golang::kBuildIdLength))) {
          set_program_info(golang::kBuildIdKey, "string", *id);
          create(text->start.offset, golang::build_id_type());
        }
      }
    }
    golang::Memory memory;
    memory.read = [&](std::uint64_t offset, std::uint64_t n) { return golang::read_memory(sink_, space.name, space.max_offset(), offset, n); };
    memory.unsigned_type = [&](int size) { return golang::unsigned_type(language_.compiler_spec().data_organization, size); };
    // readItemFromSection: a read that throws an IOException finds nothing.
    const auto read_at = [&](const BlockInfo& b, std::uint64_t offset) -> std::optional<golang::BuildInfo> {
      const auto bytes = block_bytes(b);
      if (!bytes) return std::nullopt;
      try {
        BinaryReader r(*bytes, true, offset);
        return golang::read_build_info(r, true, memory);
      } catch (const IoError&) {
        return std::nullopt;
      } catch (const golang::Failure& e) {
        throw IoError(e.message);
      }
    };
    std::optional<golang::BuildInfo> info;
    std::uint64_t info_at = 0;
    const BlockInfo* section = go_section("go.buildinfo");
    if (section == nullptr) section = go_section("go_buildinfo");
    if (section != nullptr && (info = read_at(*section, 0))) info_at = section->start.offset;
    if (!info) {
      if (const BlockInfo* data = go_section("data")) {
        const auto bytes = block_bytes(*data);
        const std::int64_t offset = bytes ? golang::find_build_info(bytes->bytes(), 512) : -1;
        if (offset != -1 && (info = read_at(*data, static_cast<std::uint64_t>(offset)))) info_at = data->start.offset + static_cast<std::uint64_t>(offset);
      }
    }
    if (!info) return;
    for (const auto& [key, value] : golang::program_info(*info)) set_program_info(key, "string", value);
    create(info_at, golang::build_info_type(*info));
  }

  /// processEntryPoints: "entry" at the image base plus the entry's RVA (wrapping), marked as
  /// code and an entry point. (The CLI header's IL entry point isn't ported yet.)
  void process_entry_points() {
    const std::int64_t entry = nt_.optional.address_of_entry_point;
    if (nt_.rva_to_pointer(static_cast<std::int32_t>(entry)) < 0 && (entry != 0 || (nt_.file.characteristics & pe::IMAGE_FILE_DLL) == 0)) {
      log("NOTE: Virtual entry point at 0x" + hex(static_cast<std::uint64_t>(entry)));
    }
    std::uint64_t address = static_cast<std::uint64_t>(entry) + image_base();
    if (!nt_.optional.is_64bit()) address &= 0xffffffffULL;
    (void)try_apply("create_label", {{"address", Value::text(at(address))}, {"name", Value::text("entry")}});
    apply("address_set_map", {{"map", Value::text("CodeMap")}, {"address", Value::text(at(address))}});
    apply("entry_point", {{"address", Value::text(at(address))}});
  }

  /// AbstractProgramLoader.markAsFunction(program, null, address): a one-byte function, unless one's there.
  void mark_as_function(std::uint64_t address) {
    if (sink_.function_at({space_, address}).value_or(false)) return;
    (void)try_apply("function_create", {{"entry", Value::text(at(address))}, {"last", Value::text(at(address))}});
  }

  /// PeLoader.processImports.
  void process_imports() {
    if (nt_.optional.directories.size() <= 1) return;
    for (const Import& i : imports_) {
      std::uint64_t address = static_cast<std::uint32_t>(i.address) + image_base();
      if (!nt_.optional.is_64bit()) address &= 0xffffffffULL;
      later(address, Later::Pre, i.comment);
      if (shim_) continue;  // DumpPeShim.addExternalReference: nothing
      const auto unit = sink_.unit_containing({space_, address});
      if (!unit || unit->instruction || unit->start.offset != address || !unit->data_path) continue;
      const std::string& path = *unit->data_path;
      if (!(path.starts_with("/pointer") || path.ends_with("*"))) continue;
      // addExternalReference: what the pointer points at, its own reference gone.
      const auto bytes = sink_.read({space_, address}, nt_.optional.is_64bit() ? 8 : 4);
      if (!bytes) continue;
      std::uint64_t value = 0;
      for (std::size_t b = bytes->size(); b-- > 0;) value = (value << 8) | static_cast<std::uint8_t>((*bytes)[b]);
      auto made = try_apply("ref_external", {{"from", Value::text(at(address))},
                                             {"library", Value::text(to_upper(i.dll))},
                                             {"label", Value::text(i.name)},
                                             {"address", Value::text(at(value))},
                                             {"op_index", Value::integer(0)},
                                             {"type", Value::text("DATA")}});
      if (!made) log("External location not created: " + made.error().message);
    }
  }

  static std::string to_upper(std::string s) {
    for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
  }

  // --- COFF symbols ----------------------------------------------------------------------------

  /// processSymbols, with processDebugCoffSymbol for each.
  void process_symbols() {
    int errors = 0;
    for (const pe::CoffSymbol& s : nt_.symbols) {
      if (!coff_symbol(s)) ++errors;
    }
    if (errors != 0) log("Failed to apply " + std::to_string(errors) + " symbols contained within unknown sections.");
  }

  bool coff_symbol(const pe::CoffSymbol& s) {
    if (s.section_number == 0 || !s.name || s.name->empty() || s.value == 0) return true;
    if (s.section_number == pe::IMAGE_SYM_ABSOLUTE || s.section_number == pe::IMAGE_SYM_DEBUG) return true;
    const int index = s.section_number - 1;
    if (index < 0 || index >= static_cast<int>(nt_.sections.size())) return false;
    const pe::SectionHeader& section = nt_.sections[static_cast<std::size_t>(index)];
    std::uint64_t base = 0;
    if (nt_.optional.subsystem == pe::IMAGE_SUBSYSTEM_NATIVE) {
      // Drivers' symbols count from the image base rather than their section.
      base = image_base();
    } else {
      const auto found = section_address_.find(index);
      if (found == section_address_.end()) return false;
      base = found->second;
    }
    const std::uint64_t address = base + static_cast<std::uint32_t>(s.value);
    const std::string& name = *s.name;
    if (try_apply("create_label", {{"address", Value::text(at(address))}, {"name", Value::text(name)}})) {
      // Section symbols (.text, .text$name) are never made primary: they'd name functions.
      if (name != section.name && !name.starts_with(section.name + "$")) {
        apply("set_primary", {{"address", Value::text(at(address))}, {"name", Value::text(name)}});
      }
    }
    // The demangled name's PLATE comment and the auxiliary records' PRE ones go to the loader's
    // comment maps: from processDebugCOFF before processComments sets them, from processSymbols
    // after it, so the import's next load sets those.
    demangle(address, name);
    const BinaryReader r(aux_provider_ != nullptr ? *aux_provider_ : pe_.provider(), true);
    for (int i = 0; i < s.aux_count; ++i) {
      if (const auto aux = pe::aux_text(r, s, i)) later(address, Later::Pre, *aux);
    }
    return true;
  }

  const pe::PortableExecutable& pe_;
  const pe::NtHeader& nt_;
  ProgramSink& sink_;
  const Language& language_;
  const std::vector<Option>& options_;
  MessageLog& log_;
  std::string space_;
  std::int64_t file_length_;
  std::map<int, std::uint64_t> section_address_;  ///< sectionToAddress, by section number
  std::string program_name_;
  LoadSession* session_ = nullptr;
  pe::SymbolDemangler demangler_;
  /// DbgLoader's: the program's image base, and the .dbg the COFF records were read from; a
  /// dump's module's, where it's mapped.
  std::optional<std::uint64_t> image_base_override_;
  struct Shim {
    std::string module;            ///< the module the shim made for the fragment, named as it was
    std::int64_t dump_length = 0;  ///< the dump's file bytes' size
    int fragments = 0;             ///< the fragments made in the module
  };
  std::optional<Shim> shim_;
  const ByteProvider* aux_provider_ = nullptr;
  std::array<std::map<std::pair<std::string, std::uint64_t>, std::string>, 4> later_;  ///< plateCommentMap, preCommentMap, postCommentMap, eolCommentMap
  struct ExportHeader {
    std::int32_t name = 0, base = 0, functions = 0, names = 0, address_of_functions = 0, address_of_names = 0, address_of_ordinals = 0;
  };
  std::optional<ExportHeader> export_header_;
  std::vector<Export> exports_;
  bool exports_parsed_ = false;
  bool imports_parsed_ = false, exceptions_parsed_ = false, base_relocations_parsed_ = false, iat_parsed_ = false, debug_parsed_ = false;
  std::optional<pe::DataDirectoryEntry> architecture_, global_pointer_;  ///< as their steps read them
  std::optional<std::vector<BoundImport>> bound_imports_;
  std::optional<pe::cli::Cor20> cor20_;
  std::vector<DebugDirectory> debug_directories_;
  std::optional<DebugMisc> misc_;
  std::optional<CoffDebug> coff_debug_;
  std::optional<OmfTable> omf_;
  std::optional<LoadConfig> load_config_;
  std::vector<TableEntry> table_;
  std::size_t entries_logged_ = 0;
  struct Tls {
    std::uint64_t index = 0, callbacks = 0;
  };
  std::optional<Tls> tls_;
  std::vector<ArmRuntimeFunction> arm_functions_;
  std::unique_ptr<ResourceDirectory> resource_root_;
  std::vector<DelayImport> delay_imports_;
  bool delay_imports_parsed_ = false;
  std::optional<PdbInfo> pdb_;
  std::vector<RuntimeFunction> runtime_functions_;
  std::vector<BaseRelocation> base_relocations_;
  int relocations_ = 0;
  std::vector<Descriptor> import_descriptors_;
  std::vector<Import> imports_;
};

class PeLoader final : public Loader {
 public:
  std::string_view name() const override { return kPeName; }
  Tier tier() const override { return Tier::GenericTarget; }
  int tier_priority() const override { return 50; }
  bool supports_libraries() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    if (provider.length() < 4) return specs;
    try {
      const pe::PortableExecutable pe(provider);
      if (!pe.nt()) return specs;
      const std::uint64_t base = pe.nt()->optional.image_base;
      const pe::Compiler compiler = pe::compiler_opinion(pe);
      for (const lang::OpinionResult& r : environment.opinions.query(name(), pe.nt()->file.machine_name(), compiler.family)) {
        if (environment.languages.find(r.language) == nullptr) continue;
        specs.push_back(LoadSpec{std::string(name()), base, r.language, r.compiler_spec, r.preferred, true});
      }
      if (specs.empty()) specs.push_back(LoadSpec{std::string(name()), base, "", "", false, true});
    } catch (const IoError&) {
      specs.clear();
    }
    return specs;
  }

  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language,
                                      const ExistingProgram* into) const override {
    std::vector<Option> options = Loader::default_options(provider, spec, language, into);
    for (Option& o : library_options()) options.push_back(std::move(o));
    // AbstractOrdinalSupportLoader's, then PeLoader's own.
    options.push_back(Option::boolean(std::string(kOrdinalLookupOption), true, argument("ordinalLookup")));
    options.back().state_key = "LOADER_OPTIONS";
    // AbstractPeDebugLoader's.
    options.push_back(Option::boolean(std::string(kShowLineNumbersOption), false, argument("showDebugLineNumbers")));
    if (into == nullptr) options.push_back(Option::boolean(std::string(kParseCliOption), true, argument("parseCliHeaders")));
    return options;
  }

  /// shouldSearchAllPaths: ordinal lookup searches for the libraries even when they don't load.
  bool search_all_paths(const std::vector<Option>& options, const ByteProvider&, const LoadSpec&, const Environment&) const override {
    return ordinal_lookup(options);
  }
  bool ordinal_lookup(const std::vector<Option>& options) const override { return option_bool(options, kOrdinalLookupOption, true); }
  bool supports_ordinals() const override { return true; }

  int compare_library_names(std::string_view a, std::string_view b) const override { return java_compare_ignore_case(file_name_of(a), file_name_of(b)); }
  /// Its comment maps outlive a load: the next one sets what the last left.
  bool uses_session() const override { return true; }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    const pe::PortableExecutable pe(request.provider, [&](const std::string& m) { request.log.append(m); });
    ProgramIdentity identity;
    identity.name = request.program_name;
    identity.language = request.spec.language;
    identity.compiler_spec = request.spec.compiler_spec;
    identity.format = std::string(kPeName);
    if (pe.nt()) identity.image_base = pe.nt()->optional.image_base;
    auto sink = programs.create(identity);
    if (!sink) return std::unexpected(sink.error());
    if (pe.nt()) {
      Builder builder(pe, **sink, request.language, request.options, request.log, request.program_name, request.session,
                      pe::SymbolDemangler(request.environment.install, request.spec.compiler_spec, request.language.default_space().bits));
      builder.load();
    }
    if (auto r = (*sink)->apply(detail::item("language_blocks", {})); !r) return std::unexpected(r.error());
    return {};
  }
};

/// SeparateDebugHeader: a .dbg's IMAGE_SEPARATE_DEBUG_HEADER, its section headers and exported
/// names read for what they throw, then its debug directories. No parse where Java has no parser
/// (the signature isn't "DI", too many sections).
struct SeparateDebugHeader {
  std::uint16_t signature = 0, machine = 0;
  std::int32_t image_base = 0;
  std::optional<pe::debug::DebugParse> parse;

  explicit SeparateDebugHeader(const ByteProvider& provider) {
    const BinaryReader r(provider, true);
    signature = r.u16(0);
    if (signature != 0x4944) return;
    machine = r.u16(4);
    image_base = r.s32(16);
    const std::int32_t sections = r.s32(24), exported = r.s32(28), directories = r.s32(32);
    (void)r.s32(40), (void)r.s32(44);  // Reserved[2]
    if (sections > pe::kMaxSaneCount) return;  // Msg "Number of sections N"
    if (sections < 0) throw pe::debug::DebugRuntimeError("NegativeArraySizeException: " + std::to_string(sections));
    std::int64_t ptr = 48;
    for (std::int32_t i = 0; i < sections; ++i, ptr += 40) (void)r.bytes(static_cast<std::uint64_t>(ptr), 40);
    // The exported names, to an empty one: past the file's end, an IOException.
    for (std::uint64_t at = static_cast<std::uint64_t>(ptr);;) {
      const std::string name = pe::ascii_bytes(r, at);
      if (name.empty()) break;
      at += name.size() + 1;
    }
    ptr += exported;
    parse = pe::debug::parse_directories(r, static_cast<std::int64_t>(provider.length()), ptr, directories);
  }
};

constexpr std::string_view kDbgName = "Debug Symbols (DBG)";

/// DbgLoader: a .dbg's debug directories added to the PE program it's the debug file of,
/// read with that program's file from its Executable Location. A new program is never a PE.
class DbgLoader final : public Loader {
 public:
  std::string_view name() const override { return kDbgName; }
  Tier tier() const override { return Tier::GenericTarget; }
  int tier_priority() const override { return 50; }
  bool supports_libraries() const override { return true; }
  bool supports_load_into() const override { return true; }
  bool adds_only() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    if (provider.length() < 46) return specs;  // MIN_BYTE_LENGTH
    try {
      const SeparateDebugHeader debug(provider);
      if (debug.signature != 0x4944) return specs;
      const std::uint64_t base = static_cast<std::uint32_t>(debug.image_base);
      // The query's list, in its order (MachineName.getName: the machine in decimal).
      for (const lang::OpinionResult& r : environment.opinions.query(name(), std::to_string(debug.machine), "")) {
        if (environment.languages.find(r.language) == nullptr) continue;
        specs.push_back(LoadSpec{std::string(name()), base, r.language, r.compiler_spec, r.preferred, true});
      }
      if (specs.empty()) specs.push_back(LoadSpec{std::string(name()), base, "", "", false, true});
    } catch (const IoError&) {
      specs.clear();
    }
    return specs;
  }
  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language,
                                      const ExistingProgram* into) const override {
    // AbstractPeDebugLoader's: the library options, ordinal lookup, the line numbers.
    std::vector<Option> options = Loader::default_options(provider, spec, language, into);
    for (Option& o : library_options()) options.push_back(std::move(o));
    options.push_back(Option::boolean(std::string(kOrdinalLookupOption), true, argument("ordinalLookup")));
    options.back().state_key = "LOADER_OPTIONS";
    options.push_back(Option::boolean(std::string(kShowLineNumbersOption), false, argument("showDebugLineNumbers")));
    return options;
  }
  bool ordinal_lookup(const std::vector<Option>& options) const override { return option_bool(options, kOrdinalLookupOption, true); }
  bool supports_ordinals() const override { return true; }

  Result<void> load(const LoadRequest&, ProgramFactory&) const override {
    return fail(Errc::Unsupported, "Loading of DBG file may only be 'added' to existing " + std::string(kPeName) + " Program");
  }

  Result<void> load_into(const LoadRequest& request, ProgramSink& sink) const override {
    const ExistingProgram& program = *request.into;
    if (program.executable_format != kPeName) {
      return fail(Errc::Unsupported, "Loading of DBG file may only be 'added' to existing " + std::string(kPeName) + " Program");
    }
    try {
      SeparateDebugHeader debug(request.provider);
      if (!request.open_related) return fail(Errc::NotFound, program.executable_location + " (No such file or directory)");
      auto parent = request.open_related(program.executable_location);
      if (!parent) return std::unexpected(parent.error());
      // new PortableExecutable(provider2, SectionLayout.FILE): its directories' messages go to a
      // log nothing reads.
      const pe::PortableExecutable pe(*parent, [](const std::string&) {});
      if (!pe.nt()) return fail(Errc::Internal, "java.lang.NullPointerException");  // getNTHeader() is null
      if (!debug.parse) return {};  // no parser: processDebug does nothing
      MessageLog unread;
      Builder builder(pe, sink, request.language, request.options, unread, program.name, nullptr,
                      pe::SymbolDemangler(request.environment.install, request.spec.compiler_spec, request.language.default_space().bits));
      return builder.process_separate_debug(std::move(*debug.parse), request.provider, program.image_base,
                                            request.setting("import.dbg_comments", "false") == "true");
    } catch (const IoError& e) {
      return fail(Errc::Parse, e.what());
    }
  }
};

}  // namespace

bool pe::mark_up_dump_module(const ByteProvider& image, std::uint64_t base, const std::string& module, std::int64_t dump_length, ProgramSink& sink,
                             const Language& language, const std::filesystem::path& install, const std::string& compiler_spec,
                             const std::string& program_name) {
  MessageLog discarded;  // the shim's own MessageLog, which nothing reads
  const pe::PortableExecutable pe(image, [&](const std::string& m) { discarded.append(m); }, true);
  if (!pe.nt()) return false;  // findSupportedLoadSpecs finds none: "Not a valid PE image"
  // generateModule: the fragment renamed "<name>_pad", in a module of its name under the root.
  const std::string pad = module + "_pad";
  if (!sink.apply(detail::item("group_rename", {{"name", Value::text(module)}, {"new_name", Value::text(pad)}}))) return true;
  if (!sink.apply(detail::item("module_create", {{"name", Value::text(module)}}))) return true;
  if (!sink.apply(detail::item("group_reparent", {{"name", Value::text(pad)}, {"to", Value::text(module)}}))) return true;
  if (base == 0) return true;  // "Zero-based fragment - skipping"
  const std::vector<Option> none;
  Builder builder(pe, sink, language, none, discarded, program_name, nullptr, pe::SymbolDemangler(install, compiler_spec, language.default_space().bits));
  builder.set_dump_shim(module, dump_length, base);
  // setEffectiveImageBase for the load, and back in its finally.
  const std::string space = language.default_space().name;
  (void)sink.apply(detail::item("image_base_effective", {{"address", Value::text(space + ":" + hex(base))}}));
  bool loaded = false;
  try {
    builder.load();
    loaded = true;
  } catch (const ShimAbort&) {
  } catch (const IoError&) {
    // queryModules ignores what the load throws
  } catch (const std::exception&) {
  }
  (void)sink.apply(detail::item("image_base_effective", {}));
  if (!loaded) return true;
  // shiftModule: the padding last in the module.
  (void)sink.apply(detail::item("group_move", {{"name", Value::text(pad)}, {"index", Value::integer(builder.shim_children() - 1)}, {"parent", Value::text(module)}}));
  return true;
}

const Loader& detail::pe_loader() {
  static const PeLoader loader;
  return loader;
}

const Loader& detail::dbg_loader() {
  static const DbgLoader loader;
  return loader;
}

}  // namespace geryon::loaders
