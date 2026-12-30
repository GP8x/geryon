// MachoBinaryAnalysisCommand (ghidra.app.cmd.formats): a Raw Binary import of a Mach-O laid down
// as Java lays it down: the mach_header with its plate, its fragment, and each load command's
// markupRawBinary (the "legacy code to support Raw Binary markup" of the load command classes in
// ghidra.app.util.bin.format.macho.commands), with an UnsupportedLoadCommand's warning bookmark.

#include <algorithm>
#include <array>
#include <tuple>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "header_annotations.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/formats/macho/macho_header.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::headers {

namespace {

namespace macho = formats::macho;
using macho::LoadCommand;

constexpr std::string_view kCodeUnitInsertion = "ghidra.program.model.util.CodeUnitInsertionException";
constexpr std::string_view kIllegalArgument = "java.lang.IllegalArgumentException";
constexpr std::string_view kNullPointer = "java.lang.NullPointerException";

const std::vector<std::string> kMachO{"MachO"};  // MachConstants.DATA_TYPE_CATEGORY

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// A /MachO structure (new StructureDataType(name, 0), then setCategoryPath("/MachO")).
std::shared_ptr<Type> structure(std::string name) { return Type::structure(kMachO, std::move(name)); }

/// LoadCommandString.toDataType: lc_str, its offset.
TypePtr lc_str() {
  auto t = structure("lc_str");
  t->add(dt::dword(), "offset");
  return t;
}

/// A command's structure, cmd and cmdsize first.
std::shared_ptr<Type> command_struct(const std::string& name, bool category = true) {
  auto t = category ? structure(name) : Type::structure({}, name);
  t->add(dt::dword(), "cmd").add(dt::dword(), "cmdsize");
  return t;
}

/// MachHeaderFileTypes, in declaration order (getFileTypeName's reflection).
constexpr std::pair<std::int32_t, const char*> kFileTypes[] = {
    {0x1, "OBJECT"},  {0x2, "EXECUTE"}, {0x3, "FVMLIB"},    {0x4, "CORE"},     {0x5, "PRELOAD"},     {0x6, "DYLIB"},
    {0x7, "DYLINKER"}, {0x8, "BUNDLE"}, {0x9, "DYLIB_STUB"}, {0xa, "DSYM"},    {0xb, "KEXT_BUNDLE"}, {0xc, "FILESET"}};

std::string file_type_name(std::int32_t type) {
  for (const auto& [v, name] : kFileTypes) {
    if (v == type) return name;
  }
  return "Unrecognized file type: 0x" + int_hex(type);
}

std::string file_type_description(std::int32_t type) {
  switch (type) {
    case 0x1: return "Relocatable Object File";
    case 0x2: return "Demand Paged Executable File";
    case 0x3: return "Fixed VM Shared Library File";
    case 0x4: return "Core File";
    case 0x5: return "Preloaded Executable File";
    case 0x6: return "Dynamically Bound Shared Library";
    case 0x7: return "Dynamic Link Editor";
    case 0x8: return "Dynamically Bound Bundle File";
    case 0x9: return "Shared Library Stub for Static Linking Only";
    case 0xa: return "Companion file with only debug sections";
    case 0xb: return "x86 64 Kernel Extension";
    case 0xc: return "Kernel Cache Fileset";
    default: break;
  }
  return "Unrecognized file type: 0x" + int_hex(type);
}

/// MachHeaderFlags.getFlags: each flag's name, in declaration order.
std::vector<std::string> header_flags(std::int32_t flags) {
  static constexpr std::pair<std::uint32_t, const char*> kFlags[] = {
      {0x1, "NOUNDEFS"},         {0x2, "INCRLINK"},          {0x4, "DYLDLINK"},
      {0x8, "BINDATLOAD"},       {0x10, "PREBOUND"},          {0x20, "SPLIT_SEGS"},
      {0x40, "LAZY_INIT"},       {0x80, "TWOLEVEL"},          {0x100, "FORCE_FLAT"},
      {0x200, "NOMULTIDEFS"},    {0x400, "NOFIXPREBINDING"},  {0x800, "PREBINDABLE"},
      {0x1000, "ALLMODSBOUND"},  {0x2000, "SUBSECTIONS_VIA_SYMBOLS"}, {0x4000, "CANONICAL"},
      {0x8000, "WEAK_DEFINES"},  {0x10000, "BINDS_TO_WEAK"},  {0x20000, "ALLOW_STACK_EXECUTION"},
      {0x40000, "ROOT_SAFE"},    {0x80000, "SETUID_SAFE"},    {0x100000, "NO_REEXPORTED_DYLIBS"},
      {0x200000, "PIE"},         {0x400000, "DEAD_STRIPPABLE_DYLIB"}, {0x800000, "HAS_TLV_DESCRIPTORS"},
      {0x1000000, "NO_HEAP_EXECUTION"}, {0x2000000, "APP_EXTENSION_SAFE"}, {0x04000000, "NLIST_OUTOFSYNC_WITH_DYLDINFO"},
      {0x08000000, "SIM_SUPPORT"}, {0x80000000U, "DYLIB_IN_CACHE"}};
  std::vector<std::string> out;
  for (const auto& [v, name] : kFlags) {
    if ((static_cast<std::uint32_t>(flags) & v) != 0) out.emplace_back(name);
  }
  return out;
}

/// SectionTypes.getTypeName.
std::string section_type_name(int type) {
  static constexpr const char* kTypes[] = {"REGULAR",
                                           "ZEROFILL",
                                           "CSTRING_LITERALS",
                                           "4BYTE_LITERALS",
                                           "8BYTE_LITERALS",
                                           "LITERAL_POINTERS",
                                           "NON_LAZY_SYMBOL_POINTERS",
                                           "LAZY_SYMBOL_POINTERS",
                                           "SYMBOL_STUBS",
                                           "MOD_INIT_FUNC_POINTERS",
                                           "MOD_TERM_FUNC_POINTERS",
                                           "COALESCED",
                                           "GB_ZEROFILL",
                                           "INTERPOSING",
                                           "16BYTE_LITERALS",
                                           "DTRACE_DOF",
                                           "LAZY_DYLIB_SYMBOL_POINTERS",
                                           "THREAD_LOCAL_REGULAR",
                                           "THREAD_LOCAL_ZEROFILL",
                                           "THREAD_LOCAL_VARIABLES",
                                           "THREAD_LOCAL_VARIABLE_POINTERS",
                                           "THREAD_LOCAL_INIT_FUNCTION_POINTERS"};
  if (type >= 0 && type < static_cast<int>(std::size(kTypes))) return kTypes[type];
  return "Unrecognized_Section_Type_0x" + int_hex(type);
}

/// Section.toString. SectionAttributes.getAttributeNames looks for its S_ATTR_ constants among
/// Section's own fields, which have none, so no attribute is ever named (Java's quirk, kept).
std::string section_text(const macho::Section& s) {
  std::string out;
  out += "      Name: " + s.sectname + '\n';
  out += "   Address: 0x" + hex(s.addr) + '\n';
  out += "    Length: 0x" + hex(s.size) + '\n';
  out += "      Type: 0x" + int_hex(s.type()) + " (" + section_type_name(s.type()) + ")" + '\n';
  out += "    Offset: 0x" + long_hex(s.offset) + '\n';  // the int widened to a long
  out += "Attributes: " + int_hex(s.attributes()) + '\n';
  return out;
}

/// RelocationInfo.toString.
std::string relocation_text(const macho::RelocationInfo& r) {
  static const char* const kLengths[] = {" (1 byte)", " (2 bytes)", " (4 bytes)", " (8 bytes)"};
  std::string out;
  out += "Address:      " + long_hex(r.address) + '\n';  // Long.toHexString of the int, sign and all
  out += "Value:        " + int_hex(r.value) + '\n';
  out += std::string("Scattered:    ") + (r.scattered == 1 ? "true" : "false") + '\n';
  out += std::string("PC Relocated: ") + (r.pcrel == 1 ? "true" : "false") + '\n';
  out += "Length:       " + int_hex(r.length) + (r.length >= 0 && r.length <= 3 ? kLengths[r.length] : "") + '\n';
  out += std::string("External:     ") + (r.external == 1 ? "true" : "false") + '\n';
  out += "Type:         " + int_hex(r.type) + '\n';
  return out;
}

/// The load command classes' toDataType.
TypePtr command_type(const macho::MachHeader& header, const LoadCommand& c) {
  const std::string name = c.command_name();
  const bool is32 = header.is32bit();
  switch (c.kind) {
    case LoadCommand::Kind::Segment: {
      auto t = command_struct(name);
      t->add(dt::string(), "segname", {}, 16);
      for (const char* field : {"vmaddr", "vmsize", "fileoff", "filesize"}) t->add(c.is32bit ? dt::dword() : dt::qword(), field);
      for (const char* field : {"maxprot", "initprot", "nsects", "flags"}) t->add(dt::dword(), field);
      return t;
    }
    case LoadCommand::Kind::Symtab: {
      auto t = command_struct(name);
      for (const char* field : {"symoff", "nsyms", "stroff", "strsize"}) t->add(dt::dword(), field);
      return t;
    }
    case LoadCommand::Kind::Dysymtab: {
      auto t = command_struct(name);
      for (const char* field : {"ilocalsym", "nlocalsym", "iextdefsym", "nextdefsym", "iundefsym", "nundefsym", "tocoff", "ntoc", "modtaboff", "nmodtab",
                                "extrefsymoff", "nextrefsyms", "indirectsymoff", "nindirectsyms", "extreloff", "nextrel", "locreloff", "nlocrel"}) {
        t->add(dt::dword(), field);
      }
      return t;
    }
    case LoadCommand::Kind::Dylib: {
      auto dylib = structure("dylib");
      dylib->add(lc_str(), "name").add(dt::dword(), "timestamp").add(dt::dword(), "current_version").add(dt::dword(), "compatibility_version");
      auto t = command_struct(name);
      t->add(dylib, "dylib");
      return t;
    }
    case LoadCommand::Kind::Dylinker: {
      auto t = command_struct(name);
      t->add(lc_str(), "name");
      return t;
    }
    case LoadCommand::Kind::Uuid: {
      auto t = command_struct(name);
      t->add(Type::array(dt::byte(), 16), "uuid");
      return t;
    }
    case LoadCommand::Kind::BuildVersion: {
      auto tool = structure("build_tool_version");
      tool->add(dt::dword(), "tool").add(dt::dword(), "version");
      auto t = command_struct(name);
      for (const char* field : {"platform", "minos", "sdk", "ntools"}) t->add(dt::dword(), field);
      if (c.ntools > 0) t->add(Type::array(tool, static_cast<int>(c.ntools)), "build_tool_version[]");
      return t;
    }
    case LoadCommand::Kind::VersionMin: {
      auto t = command_struct(name);
      t->add(dt::dword(), "version").add(dt::dword(), "sdk");
      return t;
    }
    case LoadCommand::Kind::SourceVersion: {
      auto t = command_struct(name);
      t->add(dt::qword(), "version");
      return t;
    }
    case LoadCommand::Kind::EntryPoint: {
      auto t = command_struct(name);
      t->add(dt::qword(), "entryoff").add(dt::qword(), "stacksize");
      return t;
    }
    case LoadCommand::Kind::LinkEditData:
    case LoadCommand::Kind::FunctionStarts:
    case LoadCommand::Kind::DataInCode:
    case LoadCommand::Kind::ExportsTrie:
    case LoadCommand::Kind::CodeSignature:
    case LoadCommand::Kind::ChainedFixups: {
      auto t = command_struct(name);
      t->add(dt::dword(), "dataoff").add(dt::dword(), "datasize");
      return t;
    }
    case LoadCommand::Kind::DyldInfo: {
      auto t = command_struct(name);
      t->add(dt::dword(), "rebase_off", "file offset to rebase info").add(dt::dword(), "rebase_size", "size of rebase info");
      t->add(dt::dword(), "bind_off", "file offset to binding info").add(dt::dword(), "bind_size", "size of binding info");
      t->add(dt::dword(), "weak_bind_off", "file offset to weak binding info").add(dt::dword(), "weak_bind_size", "size of weak binding info");
      t->add(dt::dword(), "lazy_bind_off", "file offset to lazy binding info").add(dt::dword(), "lazy_bind_size", "size of lazy binding info");
      // Java's comments for the exports repeat the lazy binding's.
      t->add(dt::dword(), "export_off", "file offset to lazy binding info").add(dt::dword(), "export_size", "size of lazy binding info");
      return t;
    }
    case LoadCommand::Kind::Rpath: {
      auto t = command_struct(name);
      t->add(lc_str(), "path");
      return t;
    }
    case LoadCommand::Kind::SubFramework: {
      auto t = command_struct(name);
      t->add(lc_str(), "umbrella");
      return t;
    }
    case LoadCommand::Kind::SubUmbrella: {
      auto t = command_struct(name);
      t->add(lc_str(), "sub_umbrella");
      return t;
    }
    case LoadCommand::Kind::SubClient: {
      auto t = command_struct(name);
      t->add(lc_str(), "client");
      return t;
    }
    case LoadCommand::Kind::SubLibrary: {
      auto t = command_struct(name);
      t->add(lc_str(), "sub_library");
      return t;
    }
    case LoadCommand::Kind::Encryption: {
      auto t = command_struct(name);
      for (const char* field : {"cryptoff", "cryptsize", "cryptid"}) t->add(dt::dword(), field);
      if (!is32) t->add(dt::dword(), "pad");
      return t;
    }
    case LoadCommand::Kind::Routines: {
      auto t = command_struct(name);
      for (const char* field : {"init_address", "init_module", "reserved1", "reserved2", "reserved3", "reserved4", "reserved5", "reserved6"}) {
        t->add(is32 ? dt::dword() : dt::qword(), field);
      }
      return t;
    }
    case LoadCommand::Kind::Thread: {
      // ThreadStateHeader's structure has no category of its own.
      auto state_header = Type::structure({}, "thread_state_hdr");
      state_header->add(dt::dword(), "flavor").add(dt::dword(), "count");
      auto t = command_struct(name);
      t->add(state_header, "threadStateHeader");
      using State = LoadCommand::ThreadState;
      std::shared_ptr<Type> state;
      switch (c.thread_state) {
        case State::X86_32:
          state = structure("x86_THREAD_STATE32");
          for (const char* r : {"eax", "ebx", "ecx", "edx", "edi", "esi", "ebp", "esp", "ss", "eflags", "eip", "cs", "ds", "es", "fs", "gs"}) state->add(dt::dword(), r);
          break;
        case State::X86_64:
          state = structure("x86_THREAD_STATE64");
          // Java names rcx "cx".
          for (const char* r : {"rax", "rbx", "cx", "rdx", "rdi", "rsi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "rflags", "cs", "fs", "gs"}) {
            state->add(dt::qword(), r);
          }
          break;
        case State::Ppc:
          // DWORDs, 64-bit or not.
          state = structure("PPC_THREAD_STATE");
          state->add(dt::dword(), "srr0").add(dt::dword(), "srr1");
          for (int i = 0; i < 32; ++i) state->add(dt::dword(), "r" + std::to_string(i));
          for (const char* r : {"cr", "xer", "lr", "ctr", "mq", "vrsave"}) state->add(dt::dword(), r);
          break;
        case State::Arm:
          state = structure("ARM_THREAD_STATE");
          for (int i = 0; i <= 12; ++i) state->add(dt::dword(), "r" + std::to_string(i));
          for (const char* r : {"sp", "lr", "pc", "cpsr"}) state->add(dt::dword(), r);
          break;
        case State::Arm64:
          state = structure("ARM64_THREAD_STATE");
          for (int i = 0; i <= 28; ++i) state->add(dt::qword(), "x" + std::to_string(i));
          for (const char* r : {"fp", "lr", "sp", "pc"}) state->add(dt::qword(), r);
          state->add(dt::dword(), "cpsr").add(dt::dword(), "pad");
          break;
        case State::None: break;
      }
      if (state) t->add(state, "threadState");
      return t;
    }
    case LoadCommand::Kind::LinkerOption: {
      // No category: Java never sets one.
      auto t = command_struct(name, false);
      t->add(dt::dword(), "count");
      return t;
    }
    case LoadCommand::Kind::FileSetEntry: {
      auto t = command_struct(name);
      t->add(dt::qword(), "vmaddr").add(dt::qword(), "fileoff").add(lc_str(), "entry_id").add(dt::dword(), "reserved");
      return t;
    }
    case LoadCommand::Kind::PreboundDylib: {
      auto t = command_struct(name);
      t->add(lc_str(), "name").add(dt::dword(), "nmodules").add(lc_str(), "linked_modules");
      return t;
    }
    case LoadCommand::Kind::TwoLevelHints: {
      auto t = command_struct(name);
      t->add(dt::dword(), "offset").add(dt::dword(), "nhints");
      return t;
    }
    case LoadCommand::Kind::PrebindChecksum: {
      auto t = command_struct(name);
      t->add(dt::dword(), "cksum");
      return t;
    }
    case LoadCommand::Kind::Fvmfile:
      // FixedVirtualMemoryFileCommand reads no name, so its toDataType's name.toDataType() is a
      // NullPointerException.
      throw JavaException(std::string(kNullPointer), "Cannot invoke \"ghidra.app.util.bin.format.macho.commands.LoadCommandString.toDataType()\" because \"this.name\" is null");
    case LoadCommand::Kind::Symseg:
    case LoadCommand::Kind::Ident:
    case LoadCommand::Kind::Fvmlib:  // obsolete commands come out of the factory corrupt
    case LoadCommand::Kind::Unsupported:
    case LoadCommand::Kind::Corrupt: return command_struct(name);
  }
  return command_struct(name);
}

/// Memory.locateAddressesForFileOffset: where each file bytes' offset lands, block by block.
std::vector<Address> locate_file_offset(const program::Program& p, std::int64_t file_offset) {
  std::vector<Address> out;
  for (const program::FileBytes& fb : p.file_bytes()) {
    const std::int64_t offset = file_offset - fb.file_offset;
    for (const program::MemoryBlock& b : p.blocks()) {
      for (const program::SubBlock& s : b.subs) {
        if (s.type != program::SubBlock::FileBytes || s.int_data != fb.id) continue;
        if (offset < s.long_data || offset >= s.long_data + static_cast<std::int64_t>(s.length)) continue;
        out.push_back(Address{b.start.space, b.start.offset + s.offset + static_cast<std::uint64_t>(offset - s.long_data)});
      }
    }
  }
  return out;
}

class MachoCommand final : public Command {
 public:
  [[nodiscard]] std::string_view name() const override { return "Mach-O Header Annotation"; }

  /// canApply: a Raw Binary whose int at the default space's 0, in the program's byte order, is a
  /// Mach-O magic.
  [[nodiscard]] bool can_apply(const program::Program& p) const override {
    if (executable_format(p) != kBinaryName) return false;
    const program::AddressSpace* space = p.addresses().default_space();
    std::uint32_t v = 0;
    for (std::uint64_t i = 0; i < 4; ++i) {
      const program::MemoryBlock* b = p.block_at(Address{space, i});
      if (b == nullptr || !b->initialized()) return false;
      std::array<std::byte, 1> one{};
      if (!p.read_block(*b, i - b->start.offset, one)) return false;
      v |= std::uint32_t{static_cast<std::uint8_t>(one[0])} << (8 * (p.big_endian() ? 3 - i : i));
    }
    return macho::is_magic(v);
  }

  bool callback(Flat& api) override {
    const formats::ByteProvider provider = api.provider();
    std::optional<macho::MachHeader> parsed;
    try {
      parsed.emplace(provider, 0);
    } catch (const formats::IoError& e) {
      // MachException (the magic, the command count) is "not a Mach-O"; an IOException goes on up.
      const std::string what = e.what();
      if (what == "Invalid Mach-O binary." || what.starts_with("Invalid number of load commands")) {
        messages().append("Not a binary Mach-O program: Mach header not found.");
        return false;
      }
      throw io_exception(e);
    }
    const macho::MachHeader& header = *parsed;
    provider_ = &provider;
    header_ = &header;
    const Address mach = api.to_addr(0);
    auto header_type = structure("mach_header");
    for (const char* field : {"magic", "cputype", "cpusubtype", "filetype", "ncmds", "sizeofcmds", "flags"}) header_type->add(dt::dword(), field);
    if (!header.is32bit()) header_type->add(dt::dword(), "reserved");
    api.create_data(mach, header_type);
    set_header_comment(api, header, mach);
    const int command_start = header_type->length();
    Address command_address = Flat::add(mach, command_start);
    api.create_fragment(std::nullopt, header_type->name, mach, command_start);  // getDisplayName
    for (const LoadCommand& c : header.commands()) {
      markup(api, header, c, mach);
      command_address = Flat::add(command_address, static_cast<std::int32_t>(c.cmdsize));
      if (c.kind == LoadCommand::Kind::Unsupported) api.set_bookmark(Flat::add(mach, c.start), "Warning", "Load commands", c.command_name());
    }
    return true;
  }

 private:
  const formats::ByteProvider* provider_ = nullptr;
  const macho::MachHeader* header_ = nullptr;

  static void set_header_comment(Flat& api, const macho::MachHeader& header, Address at) {
    std::string text = "File type: " + file_type_name(header.filetype) + "\n\t" + file_type_description(header.filetype) + "\n\nFlags:";
    for (const std::string& flag : header_flags(header.flags)) text += "\t" + flag + "\n";
    api.set_comment(at, edit::CommentKind::Plate, text);
  }

  /// baseAddress.getNewAddress(offset): the default space's address, AddressOutOfBoundsException
  /// outside it.
  static Address at(Flat& api, std::int64_t offset) { return api.to_addr(offset); }

  /// LoadCommand.createFragment: the command's own bytes, in the fragment named for its type.
  static void command_fragment(Flat& api, const LoadCommand& c) {
    api.create_fragment(std::nullopt, macho::load_command_name(c.cmd), at(api, c.start), static_cast<std::int32_t>(c.cmdsize));
  }

  /// LoadCommand.markupRawBinary: the command's fragment, its structure and plate; what fails
  /// logged with its message.
  void markup_default(Flat& api, const macho::MachHeader& header, const LoadCommand& c) {
    try {
      command_fragment(api, c);
      const Address a = at(api, c.start);
      api.create_data(a, command_type(header, c));
      api.set_comment(a, edit::CommentKind::Plate, macho::load_command_name(c.cmd));
    } catch (const JavaException& e) {
      messages().append("Unable to create " + c.command_name() + " - " + e.message_text());
    }
  }

  void markup(Flat& api, const macho::MachHeader& header, const LoadCommand& c, Address base) {
    using K = LoadCommand::Kind;
    switch (c.kind) {
      case K::Segment: return markup_segment(api, header, c, base);
      case K::Symtab: return markup_symtab(api, header, c);
      case K::Dysymtab: return markup_dysymtab(api, header, c);
      case K::DyldInfo: return markup_dyld_info(api, header, c);
      case K::LinkEditData:
      case K::FunctionStarts:
      case K::DataInCode:
      case K::ExportsTrie:
      case K::CodeSignature: return markup_linkedit(api, header, c);
      case K::ChainedFixups: return markup_chained(api, header, c);
      case K::Dylib:
      case K::Dylinker:
      case K::Rpath:
        // These three log no message.
        return markup_string(api, header, c, false);
      case K::SubFramework:
      case K::SubUmbrella:
      case K::SubClient:
      case K::SubLibrary:
      case K::PreboundDylib: return markup_string(api, header, c, true);
      case K::Fvmfile: return markup_fvmfile(api, header, c);
      case K::TwoLevelHints: return markup_hints(api, header, c);
      default: return markup_default(api, header, c);
    }
  }

  /// DynamicLibraryCommand, DynamicLinkerCommand, RunPathCommand, the Sub*Commands and
  /// PreboundDynamicLibraryCommand: the default markup, then the lc_str as a string to the
  /// command's end (createAsciiString(addr, length)).
  void markup_string(Flat& api, const macho::MachHeader& header, const LoadCommand& c, bool with_message) {
    try {
      markup_default(api, header, c);
      const Address a = at(api, c.start);
      const std::int32_t length = static_cast<std::int32_t>(c.cmdsize) - c.name.offset;
      create_ascii_string(api, Flat::add(a, c.name.offset), length);
    } catch (const JavaException& e) {
      messages().append("Unable to create " + c.command_name() + (with_message ? " - " + e.message_text() : std::string()));
    }
  }

  /// FixedVirtualMemoryFileCommand: its name was never read, so both the default markup's
  /// structure and the string's offset are NullPointerExceptions.
  void markup_fvmfile(Flat& api, const macho::MachHeader& header, const LoadCommand& c) {
    markup_default(api, header, c);
    messages().append("Unable to create " + c.command_name());
  }

  /// FlatProgramAPI.createAsciiString(address, length): a StringDataType of that length, where
  /// data already there is a conflict if it's a string or isn't that long.
  /// A length of 0 or less is a TerminatedStringDataType instead.
  static void create_ascii_string(Flat& api, Address a, std::int32_t length) {
    const bool terminated = length <= 0;
    if (const auto d = api.data_at(a)) {
      const auto type = api.model().data_type_path_at(a);
      if ((type && *type == (terminated ? "/TerminatedCString" : "/string")) || (!terminated && length != d->length)) {
        throw JavaException(std::string(kCodeUnitInsertion), "Data conflict at address " + program::ghidra_address_string(a));
      }
      return;
    }
    if (terminated) {
      api.create_ascii_string(a);
    } else {
      api.create_data_length(a, dt::string(), length);
    }
  }

  void markup_segment(Flat& api, const macho::MachHeader& header, const LoadCommand& c, Address base) {
    try {
      markup_default(api, header, c);
      const Address a = at(api, c.start);
      Address section_address = Flat::add(a, command_type(header, c)->length());
      for (const macho::Section& s : c.sections) {
        if (api.canceled()) return;
        auto st = structure("section");
        st->add(dt::string(), "sectname", {}, 16).add(dt::string(), "segname", {}, 16);
        st->add(s.is32bit ? dt::dword() : dt::qword(), "addr").add(s.is32bit ? dt::dword() : dt::qword(), "size");
        for (const char* field : {"offset", "align", "reloff", "nrelocs", "flags", "reserved1", "reserved2"}) st->add(dt::dword(), field);
        if (!s.is32bit) st->add(dt::dword(), "reserved3");
        api.create_data(section_address, st);
        api.set_comment(section_address, edit::CommentKind::Plate, section_text(s));
        section_address = Flat::add(section_address, st->length());
        if (s.type() == macho::S_ZEROFILL) continue;
        if (header.filetype == macho::MH_DYLIB_STUB) continue;
        const Address bytes = Flat::add(base, s.offset);
        if (static_cast<std::int64_t>(s.size) > 0) {
          api.create_label(bytes, s.sectname, true, api.editor().imported_source());
          api.create_fragment(std::nullopt, "SECTION_BYTES", bytes, static_cast<std::int64_t>(s.size));
        }
        if (s.reloff > 0) {
          const Address relocations = Flat::add(base, s.reloff);
          std::int64_t offset = 0;
          for (const macho::RelocationInfo& r : s.relocations) {
            if (api.canceled()) return;
            const Address ra = Flat::add(relocations, offset);
            create_relocation(api, ra, r.scattered == 1);
            api.set_comment(ra, edit::CommentKind::Plate, relocation_text(r));
            offset += 8;
          }
          api.create_fragment(std::nullopt, s.sectname + "_Relocations", relocations, offset);
        }
      }
    } catch (const JavaException& e) {
      messages().append("Unable to create " + c.command_name() + " - " + e.message_text());
    }
  }

  /// RelocationInfo.toDataType, its bit-fields where insertBitFieldAt puts them, made as
  /// createData makes it.
  static void create_relocation(Flat& api, Address a, bool scattered) {
    const auto build = [&](edit::TypeMaker& maker) -> Result<edit::DataTypePtr> {
      const edit::DataTypePtr dword = maker.builtin("DWordDataType");
      edit::DataTypePtr s = maker.structure({"MachO"}, scattered ? "scattered_relocation_info" : "relocation_info", 0);
      const std::optional<std::string> none = std::string();  // Java's "" comments
      if (scattered) {
        for (const auto& [bit, size, field] : std::initializer_list<std::tuple<int, int, const char*>>{
                 {0, 24, "r_address"}, {24, 4, "r_type"}, {28, 2, "r_length"}, {30, 1, "r_pcrel"}, {31, 1, "r_scattered"}}) {
          if (auto r = maker.insert_bitfield_at(*s, 0, 4, bit, dword, size, std::string(field), none); !r) return std::unexpected(r.error());
        }
        if (auto r = maker.add(*s, dword, 4, std::string("r_value"), std::nullopt); !r) return std::unexpected(r.error());
      } else {
        if (auto r = maker.add(*s, dword, 4, std::string("r_address"), std::nullopt); !r) return std::unexpected(r.error());
        for (const auto& [bit, size, field] : std::initializer_list<std::tuple<int, int, const char*>>{
                 {0, 24, "r_symbolnum"}, {24, 1, "r_pcrel"}, {25, 2, "r_length"}, {27, 1, "r_extern"}, {28, 4, "r_type"}}) {
          if (auto r = maker.insert_bitfield_at(*s, 4, 4, bit, dword, size, std::string(field), none); !r) return std::unexpected(r.error());
        }
      }
      return s;
    };
    listing::ListingModel& m = api.model();
    if (const auto unit = m.defined_unit(a); unit && !unit->instruction && unit->first == a) {
      // Data already there stays if resolving this type gives its type back.
      const std::optional<std::int64_t> existing = m.data_type_id_at(a);
      bool same = false;
      (void)api.change([&]() -> Result<void> {
        edit::TypeMaker maker(api.editor());
        auto t = build(maker);
        if (!t) return std::unexpected(t.error());
        auto resolved = maker.resolve(*t, edit::ConflictHandler::Default);
        const std::optional<std::int64_t> id = resolved ? (*resolved)->program_id : std::nullopt;
        maker.release();
        if (!resolved) return std::unexpected(resolved.error());
        same = existing && id && *id == *existing;
        if (!same) return fail(Errc::InvalidArgument, "not the same type");
        return {};
      });
      if (!same) throw JavaException(std::string(kCodeUnitInsertion), "Data conflict at address " + program::ghidra_address_string(a));
      return;
    }
    if (auto e = api.change([&]() -> Result<void> {
          edit::TypeMaker maker(api.editor());
          auto t = build(maker);
          if (!t) return std::unexpected(t.error());
          auto resolved = maker.resolve(*t, edit::ConflictHandler::Default);
          const std::optional<std::int64_t> id = resolved ? (*resolved)->program_id : std::nullopt;
          maker.release();
          if (!resolved) return std::unexpected(resolved.error());
          return api.editor().create_data(a, edit::TypeSpec::stored(*id), m);
        })) {
      throw JavaException(std::string(kCodeUnitInsertion), e->message);
    }
  }

  void markup_symtab(Flat& api, const macho::MachHeader& header, const LoadCommand& c) {
    try {
      markup_default(api, header, c);
      if (c.strsize > 0) api.create_fragment(std::nullopt, "string_table", at(api, c.stroff), c.strsize);
      auto nlist = structure("nlist");
      nlist->add(dt::dword(), "n_strx").add(dt::byte(), "n_type").add(dt::byte(), "n_sect").add(dt::word(), "n_desc");
      nlist->add(header.is32bit() ? dt::dword() : dt::qword(), "n_value");
      const Address start = at(api, c.symoff);
      std::int64_t offset = 0;
      int index = 0;
      for (const macho::NList& n : c.symbols) {
        if (api.canceled()) return;
        const Address symbol = Flat::add(start, offset);
        api.create_data(symbol, nlist);
        const Address string = at(api, static_cast<std::int64_t>(c.stroff) + n.strx);
        api.create_ascii_string(string);
        // (String) stringData.getValue(): null concatenates as "null".
        const std::string text = api.string_value(string).value_or("null");
        // createMemoryReference (USER_DEFINED, operand 0), then not primary.
        api.add_memory_reference(symbol, string, "DATA", api.editor().user_source(), 0);
        api.must([&]() -> Result<void> { return api.editor().set_reference_primary(symbol, string, 0, false); }, kIllegalArgument);
        api.set_comment(symbol, edit::CommentKind::Plate,
                        text + "\nIndex:           0x" + int_hex(index) + "\nValue:           0x" + hex(n.value) + "\nDescription:     0x" +
                            long_hex(n.desc & 0xffff) + "\nLibrary Ordinal: 0x" + long_hex(n.library_ordinal() & 0xff));
        offset += nlist->length();
        ++index;
      }
      if (c.nsyms > 0) api.create_fragment(std::nullopt, "symbols", start, offset);
    } catch (const JavaException& e) {
      messages().append("Unable to create " + c.command_name() + " - " + e.message_text());
    }
  }

  void markup_dyld_info(Flat& api, const macho::MachHeader& header, const LoadCommand& c) {
    try {
      markup_default(api, header, c);
      const std::string name = c.command_name();
      const std::pair<const char*, std::pair<std::uint32_t, std::uint32_t>> tables[] = {{"_REBASE", {c.rebase_off, c.rebase_size}},
                                                                                         {"_BIND", {c.bind_off, c.bind_size}},
                                                                                         {"_WEAK_BIND", {c.weak_bind_off, c.weak_bind_size}},
                                                                                         {"_LAZY_BIND", {c.lazy_bind_off, c.lazy_bind_size}},
                                                                                         {"_EXPORT", {c.export_off, c.export_size}}};
      for (const auto& [suffix, table] : tables) {
        if (table.second > 0) api.create_fragment(std::nullopt, name + suffix, at(api, table.first), table.second);
      }
    } catch (const JavaException&) {
      messages().append("Unable to create " + c.command_name());
    }
  }

  void markup_linkedit(Flat& api, const macho::MachHeader& header, const LoadCommand& c) {
    try {
      markup_default(api, header, c);
      if (c.datasize > 0) api.create_fragment(std::nullopt, macho::load_command_name(c.cmd), at(api, c.dataoff), c.datasize);
    } catch (const JavaException&) {
      messages().append("Unable to create " + c.command_name());
    }
  }

  void markup_chained(Flat& api, const macho::MachHeader& header, const LoadCommand& c) {
    try {
      markup_linkedit(api, header, c);
      const std::vector<Address> found = locate_file_offset(api.program(), static_cast<std::int64_t>(c.linker_data_offset()));
      if (found.empty()) throw JavaException("java.lang.Exception", "Chain Header does not exist in program");
      const Address chain = found.front();
      auto header_type = structure("dyld_chained_fixups_header");
      header_type->add(dt::dword(), "fixups_version", "0");
      header_type->add(dt::dword(), "starts_offset", "offset of dyld_chained_starts_in_image in chain_data");
      header_type->add(dt::dword(), "imports_offset", "offset of imports table in chain_data");
      header_type->add(dt::dword(), "symbols_offset", "offset of symbol strings in chain_data");
      header_type->add(dt::dword(), "imports_count", "number of imported symbol names");
      header_type->add(dt::dword(), "imports_format", "DYLD_CHAINED_IMPORT*");
      header_type->add(dt::dword(), "symbols_format", "0 => uncompressed, 1 => zlib compressed");
      api.create_data(chain, header_type);
      const Address segs = Flat::add(chain, c.chained.starts_offset);
      // Java's quirk: the starts are only the segments with an offset, but each is laid down at
      // segInfoOffset[i] by its own index among them.
      for (std::size_t i = 0; i < c.chained.starts.size(); ++i) {
        const macho::ChainedStartsInSegment& s = c.chained.starts[i];
        auto st = structure("dyld_chained_starts_in_segment");
        st->add(dt::dword(), "size", "size of this (amount kernel needs to copy)");
        st->add(dt::word(), "page_size", "0x1000 or 0x4000");
        st->add(dt::word(), "pointer_format", "DYLD_CHAINED_PTR_*");
        st->add(Type::builtin("ImageBaseOffset64"), "segment_offset", "offset in memory to start of segment");
        st->add(dt::dword(), "max_valid_pointer", "for 32-bit OS, any value beyond this is not a pointer");
        st->add(dt::word(), "page_count", "how many pages are in array");
        st->add(Type::array(dt::word(), s.page_count), "page_starts",
                "each entry is offset in each page of first element in chain or DYLD_CHAINED_PTR_START_NONE if no fixups on page");
        if (i >= c.chained.seg_info_offset.size()) throw JavaException("java.lang.ArrayIndexOutOfBoundsException", std::nullopt);
        api.create_data(Flat::add(segs, c.chained.seg_info_offset[i]), st);
      }
    } catch (const JavaException& e) {
      messages().append("Unable to create " + c.command_name());
      messages().append_exception(e);
    }
  }

  void markup_hints(Flat& api, const macho::MachHeader& header, const LoadCommand& c) {
    try {
      // No plate here: createData without createPlateComment.
      command_fragment(api, c);
      api.create_data(at(api, c.start), command_type(header, c));
      const Address start = Flat::add(api.to_addr(0), c.hints_offset);
      Address hint = start;
      formats::BinaryReader r(*provider_, header.little_endian());
      r.set_index(c.hints_offset);
      auto hint_type = structure("twolevel_hint");
      hint_type->add(dt::dword(), "isub_image_itoc");
      for (std::uint32_t i = 0; i < c.nhints; ++i) {
        if (api.canceled()) return;
        const std::int32_t value = r.next_s32();
        api.create_data(hint, hint_type);
        api.set_comment(hint, edit::CommentKind::Plate, "Sub-image Index: 0x" + int_hex(value & 0xff) + "\n      TOC Index: 0x" + int_hex(value >> 8));
        hint = Flat::add(hint, hint_type->length());
      }
      // fragment.move(hintStartAddress, hintAddress.subtract(1)).
      const Address end = Flat::add(hint, -1);
      if (end < start) {
        throw JavaException(std::string(kIllegalArgument), "Start address must be less than or equal to end address:  Start " +
                                                               program::ghidra_address_string(start) + "   end = " + program::ghidra_address_string(end));
      }
      const std::string fragment = macho::load_command_name(c.cmd);
      if (auto e = api.change([&]() -> Result<void> { return api.editor().move_into_fragment(fragment, start, end); })) {
        throw JavaException(e->code == Errc::NotFound ? "ghidra.util.exception.NotFoundException" : std::string(kIllegalArgument), e->message);
      }
    } catch (const JavaException& e) {
      messages().append("Unable to create " + c.command_name() + " - " + e.message_text());
    } catch (const formats::IoError& e) {
      messages().append("Unable to create " + c.command_name() + " - " + io_exception(e).message_text());
    }
  }

  // --- DynamicSymbolTableCommand -----------------------------------------------------------------

  struct Module {
    std::int32_t name_index = 0, irefsym = 0, nrefsym = 0;
    std::string name;
  };

  const LoadCommand* symtab(const macho::MachHeader& header) const { return header.first(LoadCommand::Kind::Symtab); }

  /// SymbolTableCommand.getSymbolAt: none for an INDIRECT_SYMBOL_LOCAL or _ABS index, or past the
  /// table.
  static const macho::NList* symbol_at(const LoadCommand* table, std::int32_t index) {
    if (table == nullptr) throw JavaException(std::string(kNullPointer), std::nullopt);
    if ((static_cast<std::uint32_t>(index) & 0xC0000000U) != 0) return nullptr;
    if (index >= static_cast<std::int32_t>(table->symbols.size())) return nullptr;
    return &table->symbols[static_cast<std::size_t>(index)];
  }

  std::vector<Module> modules(const macho::MachHeader& header, const LoadCommand& c) const {
    std::vector<Module> out;
    if (c.modtaboff == 0) return out;
    formats::BinaryReader r(*provider_, header.little_endian());
    r.set_index(c.modtaboff);
    const LoadCommand* table = symtab(header);
    for (std::uint32_t i = 0; i < c.nmodtab; ++i) {
      Module m;
      m.name_index = r.next_s32();
      (void)r.next_s32();  // iextdefsym
      (void)r.next_s32();  // nextdefsym
      m.irefsym = r.next_s32();
      m.nrefsym = r.next_s32();
      for (int k = 0; k < 6; ++k) (void)r.next_s32();
      if (header.is32bit()) {
        (void)r.next_u32();
        (void)r.next_s32();
      } else {
        (void)r.next_s32();
        (void)r.next_u64();
      }
      if (table != nullptr) m.name = r.ascii_string(static_cast<std::uint64_t>(static_cast<std::int64_t>(table->stroff) + m.name_index));
      out.push_back(std::move(m));
    }
    return out;
  }

  void markup_dysymtab(Flat& api, const macho::MachHeader& header, const LoadCommand& c) {
    try {
      markup_default(api, header, c);
      const std::vector<Module> mods = modules(header, c);
      markup_toc(api, header, c, mods);
      markup_modules(api, header, c, mods);
      markup_references(api, header, c, mods);
      markup_indirect(api, header, c);
      markup_relocations(api, c.extreloff, c.nextrel, c.external_relocations, "EXTERNAL_RELOCATIONS");
      markup_relocations(api, c.locreloff, c.nlocrel, c.local_relocations, "LOCAL_RELOCATIONS");
    } catch (const JavaException& e) {
      messages().append("Unable to create " + c.command_name());
      messages().append_exception(e);
    } catch (const formats::IoError& e) {
      messages().append("Unable to create " + c.command_name());
      messages().append_exception(io_exception(e));
    }
  }

  void markup_toc(Flat& api, const macho::MachHeader& header, const LoadCommand& c, const std::vector<Module>& mods) {
    if (c.ntoc == 0) return;
    const Address start = at(api, c.tocoff);
    formats::BinaryReader r(*provider_, header.little_endian());
    r.set_index(c.tocoff);
    auto toc_type = structure("dylib_table_of_contents");
    toc_type->add(dt::dword(), "symbol_index").add(dt::dword(), "module_index");
    std::int64_t offset = 0;
    for (std::uint32_t i = 0; i < c.ntoc && c.tocoff > 0; ++i) {
      if (api.canceled()) return;
      const std::int32_t symbol_index = r.next_s32(), module_index = r.next_s32();
      const Address a = Flat::add(start, offset);
      if (module_index < 0 || module_index >= static_cast<std::int32_t>(mods.size())) {
        throw JavaException("java.lang.IndexOutOfBoundsException",
                            "Index " + std::to_string(module_index) + " out of bounds for length " + std::to_string(mods.size()));
      }
      const macho::NList* symbol = symbol_at(symtab(header), symbol_index);
      if (symbol == nullptr) throw JavaException(std::string(kNullPointer), std::nullopt);
      api.set_comment(a, edit::CommentKind::Plate, "Module: " + mods[static_cast<std::size_t>(module_index)].name + "\nSymbol: " + symbol->string);
      api.create_data(a, toc_type);
      offset += toc_type->length();
    }
    api.create_fragment(std::nullopt, "TOC", start, offset);
  }

  void markup_modules(Flat& api, const macho::MachHeader& header, const LoadCommand& c, const std::vector<Module>& mods) {
    if (c.nmodtab == 0) return;
    const LoadCommand* table = symtab(header);
    if (table == nullptr) throw JavaException(std::string(kNullPointer), std::nullopt);
    auto module_type = structure("dylib_module");
    module_type->add(dt::dword(), "module_name", "the module name (index into string table)");
    module_type->add(dt::dword(), "iextdefsym", "index into externally defined symbols");
    module_type->add(dt::dword(), "nextdefsym", "number of externally defined symbols");
    module_type->add(dt::dword(), "irefsym", "index into reference symbol table");
    module_type->add(dt::dword(), "nrefsym", "number of reference symbol table entries");
    module_type->add(dt::dword(), "ilocalsym", "index into symbols for local symbols");
    module_type->add(dt::dword(), "nlocalsym", "number of local symbols");
    module_type->add(dt::dword(), "iextrel", "index into external relocation entries");
    module_type->add(dt::dword(), "nextrel", "number of external relocation entries");
    module_type->add(dt::dword(), "iinit_iterm",
                     "low 16 bits are the index into the init section, high 16 bits are the index into the term section");
    module_type->add(dt::dword(), "ninit_nterm",
                     "low 16 bits are the number of init section entries, high 16 bits are the number of term section entries");
    if (header.is32bit()) {
      // Java's comments, swapped as written.
      module_type->add(dt::dword(), "objc_module_info_addr", "module size").add(dt::dword(), "objc_module_info_size", "module start address");
    } else {
      module_type->add(dt::dword(), "objc_module_info_size", "module size").add(dt::qword(), "objc_module_info_addr", "module start address");
    }
    const Address start = at(api, c.modtaboff);
    std::int64_t offset = 0;
    int id = 0;
    for (const Module& m : mods) {
      if (api.canceled()) return;
      const Address a = Flat::add(start, offset);
      api.create_data(a, module_type);
      const Address string = at(api, static_cast<std::int64_t>(table->stroff) + m.name_index);
      api.add_memory_reference(a, string, "DATA", api.editor().user_source(), 0);
      api.create_ascii_string(string);
      api.set_comment(a, edit::CommentKind::Plate, "0x" + int_hex(id++) + " - " + m.name);
      offset += module_type->length();
    }
    api.create_fragment(std::nullopt, "MODULES", start, offset);
  }

  void markup_references(Flat& api, const macho::MachHeader& header, const LoadCommand& c, const std::vector<Module>& mods) {
    if (c.nextrefsyms == 0) return;
    auto ref_type = structure("dylib_reference");
    ref_type->add(dt::dword(), "isym_flags");
    const Address start = at(api, c.extrefsymoff);
    // The plates all go at the start: Java never moves dyrefAddr on (its quirk, kept).
    const Address plate = start;
    formats::BinaryReader r(*provider_, header.little_endian());
    r.set_index(c.extrefsymoff);
    std::int32_t offset = 0;
    int id = 0;
    for (std::uint32_t i = 0; i < c.nextrefsyms && c.extrefsymoff > 0; ++i) {
      if (api.canceled()) return;
      const std::int32_t value = r.next_s32();
      const std::int32_t isym = header.little_endian() ? value & 0x00ffffff : static_cast<std::int32_t>(static_cast<std::uint32_t>(value & 0xffffff00) >> 8);
      api.create_data(Flat::add(start, offset), ref_type);
      const macho::NList* symbol = symbol_at(symtab(header), isym);
      const Module* module = nullptr;
      for (const Module& m : mods) {
        if (id >= m.irefsym && id < m.irefsym + m.nrefsym) {
          module = &m;
          break;
        }
      }
      if (module == nullptr) throw JavaException("java.lang.RuntimeException", std::nullopt);  // findModuleContaining
      if (symbol == nullptr) throw JavaException(std::string(kNullPointer), std::nullopt);
      api.set_comment(plate, edit::CommentKind::Plate, "0x" + int_hex(id) + " -- " + module->name + "::" + symbol->string);
      offset += ref_type->length();
      ++id;
    }
    api.create_fragment(std::nullopt, "REFERENCED_SYMBOLS", start, offset);
  }

  void markup_indirect(Flat& api, const macho::MachHeader& header, const LoadCommand& c) {
    if (c.nindirectsyms == 0) return;
    const Address start = at(api, c.indirectsymoff);
    api.create_fragment(std::nullopt, "INDIRECT_SYMBOLS", start, static_cast<std::int64_t>(c.nindirectsyms) * 4);
    for (std::size_t i = 0; i < c.indirect_symbols.size(); ++i) {
      if (api.canceled()) return;
      const Address a = Flat::add(start, static_cast<std::int32_t>(i * 4));
      if (const macho::NList* symbol = symbol_at(symtab(header), c.indirect_symbols[i])) api.set_comment(a, edit::CommentKind::Eol, symbol->string);
    }
    // createDwords(start, count).
    for (std::int32_t i = 0; i < static_cast<std::int32_t>(c.nindirectsyms); ++i) api.create_dword(Flat::add(start, static_cast<std::int32_t>(i * 4)));
  }

  void markup_relocations(Flat& api, std::uint32_t at_offset, std::uint32_t count, const std::vector<macho::RelocationInfo>& relocations, const char* fragment) {
    if (count == 0) return;
    const Address start = at(api, at_offset);
    std::int64_t offset = 0;
    for (const macho::RelocationInfo& r : relocations) {
      if (api.canceled()) return;
      const Address a = Flat::add(start, offset);
      create_relocation(api, a, r.scattered == 1);
      api.set_comment(a, edit::CommentKind::Plate, relocation_text(r));
      offset += 8;
    }
    api.create_fragment(std::nullopt, fragment, start, offset);
  }
};

}  // namespace

std::unique_ptr<Command> make_macho_command() { return std::make_unique<MachoCommand>(); }

}  // namespace geryon::analysis::headers
