// DumpFileLoader for Windows minidumps (MDMP): the dump's header and streams typed where they lie
// (the header mapped at 0), a block for each memory range named after the module holding it, the
// thread stacks, each thread's context typed from the Windows archive and set as register values
// at its PC, and the compiler of the main module. Ghidra's other dump formats (userdump, kernel
// page dumps, apport) aren't supported: only "MDMP" files are taken.

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <map>
#include <set>

#include "../items.hh"
#include "../pe/compiler_opinion.hh"
#include "../pe/dump_shim.hh"
#include "../registry.hh"
#include "../types.hh"
#include "geryon/formats/minidump/minidump.hh"
#include "geryon/formats/pe/pe_header.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::loaders {

namespace {

using changeset::Value;
namespace md = formats::minidump;

constexpr std::string_view kName = "Dump File Loader";
constexpr std::string_view kCreateBlocks = "Create Memory Blocks", kJoinBlocks = "Join Blocks", kEmbedded = "Embedded Executables";
/// The most of a module's image read to mark it up (memory caps: a fragment spanning more is no image).
constexpr std::uint64_t kMaxImage = std::uint64_t{1} << 30;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// Integer.toHexString.
std::string java_hex(std::int32_t v) { return hex(static_cast<std::uint32_t>(v)); }

/// What Java throws out of buildStructures: the constructor logs it (Msg.error) and the rest of
/// the dump's structures are never built.
struct Abort {
  std::string message;
};

/// A DumpAddressObject: a stretch of the file mapped at a base.
struct Range {
  std::string provider_id;
  std::int64_t rva = 0, base = 0, length = 0;
  bool read = true, write = true, exec = true;
  std::optional<std::string> comment;
};

/// A DumpData: a type laid down at a file offset (the header is mapped at 0), or a label.
struct Data {
  std::int64_t offset = 0;
  std::optional<detail::StructType> structure;  ///< with `nested`, the types its members name
  std::vector<detail::StructType> nested;
  std::string type;     ///< a built-in's name, or the archive type's path
  bool archive = false;  ///< `type` is the Windows archive's
  std::string label;    ///< for a DumpData with no type
};

/// DataTypeArchiveUtility.findArchiveFile: an archive of the install by its name.
std::optional<std::filesystem::path> archive_file(const std::filesystem::path& install, const std::string& name) {
  if (install.empty()) return std::nullopt;
  std::error_code ec;
  std::vector<std::filesystem::path> found;
  for (auto it = std::filesystem::recursive_directory_iterator(install / "Ghidra", std::filesystem::directory_options::skip_permission_denied, ec);
       !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
    if (it->is_regular_file(ec) && it->path().filename() == name + ".gdt" && it->path().parent_path().string().find("/data/") != std::string::npos) {
      found.push_back(it->path());
    }
  }
  std::ranges::sort(found);
  if (found.empty()) return std::nullopt;
  return found.front();
}

/// The stream structures, member for member as Ghidra's toDataType builds them.
struct Types {
  static detail::StructType header() {
    detail::StructType t("/MDMP/MINIDUMP_HEADER");
    t.add("string", "Signature", "", 4).add("string", "Version", "", 4).add("dword", "NumberOfStreams").add("pointer32", "StreamDirectoryRVA");
    t.add("dword", "CheckSum").add("/MINIDUMP_HEADER_u", "MINIDUMP_HEADER_u").add("qword", "Flags");
    return t;
  }
  static detail::StructType header_union() {
    detail::StructType u("/MINIDUMP_HEADER_u");
    u.as_union().add("dword", "Reserved").add("dword", "TimeDateStamp");
    return u;
  }
  static detail::StructType directory() {
    detail::StructType t("/MDMP/MINIDUMP_DIRECTORY");
    t.add("dword", "StreamType").add("dword", "DataSize").add("pointer32", "RVA");
    return t;
  }
  /// ARM64_NT_CONTEXT, as Windows lays out an ARM64 thread's context: Ghidra's Windows archives
  /// have only x86's CONTEXT, which doesn't fit these bytes.
  static detail::StructType arm64_neon128() {
    detail::StructType t("/winnt.h/ARM64_NT_NEON128");
    t.add("qword", "Low").add("qword", "High");
    return t;
  }
  static detail::StructType arm64_context() {
    detail::StructType t("/winnt.h/ARM64_NT_CONTEXT");
    t.add("dword", "ContextFlags").add("dword", "Cpsr");
    for (int i = 0; i < 29; ++i) t.add("qword", "X" + std::to_string(i));
    t.add("qword", "Fp").add("qword", "Lr").add("qword", "Sp").add("qword", "Pc").add("/winnt.h/ARM64_NT_NEON128[32]", "V");
    t.add("dword", "Fpcr").add("dword", "Fpsr").add("dword[8]", "Bcr").add("qword[8]", "Bvr").add("dword[2]", "Wcr").add("qword[2]", "Wvr");
    return t;
  }
  static detail::StructType rva_pair(const std::string& name) {
    detail::StructType t("/" + name);
    t.add("dword", "DataSize").add("pointer32", "RVA");
    return t;
  }
};

class Builder {
 public:
  Builder(const md::Minidump& dump, const ByteProvider& provider, ProgramSink& sink, const Language& language, const LoadRequest& request)
      : dump_(dump), provider_(provider), sink_(sink), language_(language), request_(request), space_(language.default_space()),
        bits_(language.default_space().bits >= 64 ? 64 : 32) {
    create_blocks_ = option_bool(request.options, kCreateBlocks, true);
    join_blocks_ = option_bool(request.options, kJoinBlocks, false);
    archive_ = archive_file(request.environment.install, bits_ == 64 ? "windows_vs12_64" : "windows_vs12_32");
    arm64_ = language.description().processor == "AARCH64";
  }

  void load() {
    sink_.attach("file", Attachment{provider_.owner(), provider_.bytes()});
    // Minidump's constructor: the header's structure, then the rest only if every stream read.
    if (dump_.header) data_.push_back(Data{.offset = 0, .structure = Types::header(), .nested = {Types::header_union()}});
    if (dump_.header && !dump_.failed) {
      try {
        build();
      } catch (const Abort&) {
        // Msg.error: what was built before stays.
      } catch (const IoError&) {
      }
    }
    group_ranges();
    load_ranges();
    apply_structures();
    recover_compiler();
    mark_up_modules();
  }

 private:
  // --- addresses ---------------------------------------------------------------------------------

  /// AddressSpace.getAddress (minAddr.getNewAddress): an offset the space holds, a 32-bit space's
  /// sign-extended one recovered; anything else Java's AddressOutOfBoundsException.
  [[nodiscard]] std::uint64_t address(std::int64_t base) const {
    if (bits_ >= 64) return static_cast<std::uint64_t>(base);
    if (base >= 0 && static_cast<std::uint64_t>(base) <= space_.max_offset()) return static_cast<std::uint64_t>(base);
    if (base < 0 && base >= -static_cast<std::int64_t>(space_.max_offset()) - 1) return static_cast<std::uint64_t>(base) + space_.max_offset() + 1;
    throw Abort{"Address out of bounds: " + hex(static_cast<std::uint64_t>(base))};
  }
  /// imageBase.addWrap(offset): the image base is 0.
  [[nodiscard]] std::uint64_t wrapped(std::int64_t offset) const { return static_cast<std::uint64_t>(offset) & space_.max_offset(); }
  [[nodiscard]] std::string at(std::uint64_t a) const { return space_.name + ":" + hex(a); }

  void interior(std::string id, std::int64_t rva, std::int64_t base, std::int64_t length) {
    put(interior_, address(base), Range{std::move(id), rva, base, length});
  }
  void exterior(std::string id, std::int64_t base, std::int64_t length) { put(exterior_, address(base), Range{std::move(id), 0, base, length}); }
  /// HashMap.put: a key already there keeps its place and takes the new value.
  static void put(std::vector<std::pair<std::uint64_t, Range>>& map, std::uint64_t key, Range value) {
    for (auto& [k, v] : map) {
      if (k == key) {
        v = std::move(value);
        return;
      }
    }
    map.emplace_back(key, std::move(value));
  }
  /// The keys of such a map in a HashMap's iteration order.
  [[nodiscard]] std::vector<std::uint64_t> hash_order(const std::vector<std::pair<std::uint64_t, Range>>& map) const {
    std::vector<program::Address> added;
    for (const auto& [k, v] : map) added.push_back(program::Address{&space_, k});
    std::vector<std::uint64_t> out;
    for (const program::Address& a : program::java_hash_order(std::move(added))) out.push_back(a.offset);
    return out;
  }
  [[nodiscard]] Range* range_at(std::vector<std::pair<std::uint64_t, Range>>& map, std::uint64_t key) {
    for (auto& [k, v] : map) {
      if (k == key) return &v;
    }
    return nullptr;
  }

  // --- data ----------------------------------------------------------------------------------------

  void typed(std::int64_t offset, detail::StructType t, std::vector<detail::StructType> nested = {}) {
    data_.push_back(Data{.offset = offset, .structure = std::move(t), .nested = std::move(nested)});
  }
  void builtin(std::int64_t offset, std::string type) { data_.push_back(Data{.offset = offset, .type = std::move(type)}); }
  void label(std::int64_t offset, std::string name) { data_.push_back(Data{.offset = offset, .label = std::move(name)}); }

  /// reader.readInt: Java's IOException past the file.
  [[nodiscard]] std::int32_t read_int(std::int64_t at) const {
    if (at < 0 || static_cast<std::uint64_t>(at) + 4 > provider_.length()) throw Abort{"Unable to read past EOF"};
    return BinaryReader(provider_, true).s32(static_cast<std::uint64_t>(at));
  }

  /// A DWORD with a string's length, then the TerminatedUnicode string after it.
  std::int32_t counted_string(std::int64_t offset) {
    builtin(offset, "dword");
    const std::int32_t length = read_int(offset);
    builtin(offset + 4, "TerminatedUnicode");
    return length;
  }

  /// An array of `count` of a structure, which Java's toDataType builds from element 0.
  static std::string array_of(const detail::StructType& element, const std::string& path, std::int64_t count) {
    (void)element;
    if (count <= 0) throw Abort{"java.lang.ArrayIndexOutOfBoundsException: Index 0 out of bounds for length " + std::to_string(count)};
    return path + "[" + std::to_string(count) + "]";
  }

  /// toDataType of the stream of a type, and the types its members need first.
  std::pair<detail::StructType, std::vector<detail::StructType>> stream_type(int kind) {
    const md::Stream& s = *dump_.stream(kind);
    using T = detail::StructType;
    std::vector<T> nested;
    switch (kind) {
      case md::THREAD_LIST_STREAM: {
        const auto& v = std::get<md::ThreadListStream>(s);
        T stack("/Stack");
        stack.add("qword", "StartOfMemoryRange").add("dword", "DataSize").add("pointer32", "RVA");
        T thread("/MDMP/MINIDUMP_THREAD");
        thread.add("dword", "ThreadId").add("dword", "SuspendCount").add("dword", "PriorityClass").add("dword", "Priority").add("qword", "Teb");
        thread.add("/Stack", "Stack").add("/Context", "Context");
        const std::string array = array_of(thread, "/MDMP/MINIDUMP_THREAD", v.count);
        T list("/MDMP/MINIDUMP_THREAD_LIST");
        list.add("dword", "NumberOfThreads").add(array, "Threads");
        nested = {stack, Types::rva_pair("Context"), thread};
        return {list, nested};
      }
      case md::THREAD_EX_LIST_STREAM: {
        const auto& v = std::get<md::ThreadExListStream>(s);
        T stack("/Stack");
        stack.add("dword", "StartOfMemoryRange").add("dword", "DataSize").add("pointer32", "RVA");
        T backing("/BackingStore");
        backing.add("dword", "StartOfMemoryRange").add("dword", "DataSize").add("pointer32", "RVA");
        T thread("/MDMP/MINIDUMP_THREAD_EX");
        thread.add("dword", "ThreadId").add("dword", "SuspendCount").add("dword", "PriorityClass").add("dword", "Priority").add("qword", "Teb");
        thread.add("/Stack", "Stack").add("/Context", "Context").add("/BackingStore", "BackingStore");
        const std::string array = array_of(thread, "/MDMP/MINIDUMP_THREAD_EX", v.count);
        T list("/MDMP/MINIDUMP_THREAD_EX_LIST");
        list.add("dword", "NumberOfThreads").add(array, "Threads");
        nested = {stack, Types::rva_pair("Context"), backing, thread};
        return {list, nested};
      }
      case md::MODULE_LIST_STREAM: {
        const auto& v = std::get<md::ModuleListStream>(s);
        T version("/VersionInfo");
        for (const char* f : {"Signature", "StrucVersion", "FileVersionMS", "FileVersionLS", "ProductVersionMS", "ProductVersionLS", "FileFlagsMask",
                              "FileFlags", "FileOS", "FileType", "FileSubtype", "FileDateMS", "FileDateLS"}) {
          version.add("dword", f);
        }
        T module("/MDMP/MINIDUMP_MODULE");
        module.add("qword", "BaseOfImage").add("dword", "SizeOfImage").add("dword", "CheckSum").add("dword", "TimeDateStamp").add("pointer32", "ModuleNameRVA");
        module.add("/VersionInfo", "VersionInfo").add("/CvRecord", "CvRecord").add("/MiscRecord", "MiscRecord").add("qword", "Reserved0").add("qword", "Reserved1");
        const std::string array = array_of(module, "/MDMP/MINIDUMP_MODULE", v.count);
        T list("/MDMP/MINIDUMP_MODULE_LIST");
        list.add("dword", "NumberOfModules").add(array, "Modules");
        nested = {version, Types::rva_pair("CvRecord"), Types::rva_pair("MiscRecord"), module};
        return {list, nested};
      }
      case md::MEMORY_LIST_STREAM: {
        const auto& v = std::get<md::MemoryListStream>(s);
        T range("/MDMP/MINIDUMP_MEMORY_RANGE");
        range.add("qword", "StartOfMemoryRange").add("dword", "DataSize").add("pointer32", "RVA");
        const std::string array = array_of(range, "/MDMP/MINIDUMP_MEMORY_RANGE", v.count);
        T list("/MDMP/MINIDUMP_MEMORY_RANGE_LIST");
        list.add("dword", "NumberOfMemoryRanges").add(array, "MemoryRanges");
        return {list, {range}};
      }
      case md::MEMORY64_LIST_STREAM: {
        const auto& v = std::get<md::Memory64ListStream>(s);
        T range("/MDMP/MINIDUMP_MEMORY_RANGE_64");
        range.add("qword", "StartOfMemoryRange").add("qword", "DataSize");
        const std::string array = array_of(range, "/MDMP/MINIDUMP_MEMORY_RANGE_64", v.count);
        T list("/MDMP/MINIDUMP_MEMORY_RANGE_64_LIST");
        list.add("qword", "NumberOfMemoryRanges").add("pointer", "BaseRva", "", 8).add(array, "MemoryRanges");
        return {list, {range}};
      }
      case md::EXCEPTION_STREAM: {
        T record("/ExceptionRecord");
        record.add("dword", "__alignment").add("dword", "ExceptionCode").add("dword", "ExceptionFlags").add("qword", "ExceptionRecord");
        record.add("qword", "ExceptionAddress").add("dword", "NumberParameters").add("dword", "__unusedAlignment").add("qword[15]", "ExceptionInformation");
        T e("/MDMP/MINIDUMP_EXCEPTION");
        e.add("dword", "ThreadId").add("/ExceptionRecord", "ExceptionRecord").add("/ThreadContext", "ThreadContext");
        return {e, {record, Types::rva_pair("ThreadContext")}};
      }
      case md::SYSTEM_INFO_STREAM: {
        T s0("/MINIDUMP_SYSTEM_INFO_s0");
        s0.add("byte", "NumberOfProcessors").add("byte", "ProductType");
        T u0("/MINIDUMP_SYSTEM_INFO_u0");
        u0.as_union().add("word", "Reserved0").add("/MINIDUMP_SYSTEM_INFO_s0", "MINIDUMP_SYSTEM_INFO_s0");
        T s1("/MINIDUMP_SYSTEM_INFO_s1");
        s1.add("word", "SuiteMask").add("word", "Reserved1");
        T u1("/MINIDUMP_SYSTEM_INFO_u1");
        u1.as_union().add("dword", "Reserved1").add("/MINIDUMP_SYSTEM_INFO_s1", "MINIDUMP_SYSTEM_INFO_s1");
        T x86("/X86CpuInfo");
        x86.add("dword[3]", "VendorId").add("dword", "VersionInformation").add("dword", "FeatureInformation").add("dword", "AMDExtendedCpuFeatures");
        T other("/OtherCpuInfo");
        other.add("qword[2]", "ProcessorFeatures");
        T cpu("/CPU_INFORMATION");
        cpu.as_union().add("/X86CpuInfo", "X86CpuInfo").add("/OtherCpuInfo", "OtherCpuInfo");
        T t("/MDMP/MINIDUMP_SYSTEM_INFO");
        t.add("word", "ProcessorArchitecture").add("word", "ProcessorLevel").add("word", "ProcessorRevision").add("/MINIDUMP_SYSTEM_INFO_u0", "MINIDUMP_SYSTEM_INFO_u0");
        t.add("dword", "MajorVersion").add("dword", "MinorVersion").add("dword", "BuildNumber").add("dword", "PlatformId").add("pointer32", "CSDVersionRVA");
        t.add("/MINIDUMP_SYSTEM_INFO_u1", "MINIDUMP_SYSTEM_INFO_u1").add("/CPU_INFORMATION", "CPU_INFORMATION");
        return {t, {s0, u0, s1, u1, x86, other, cpu}};
      }
      case md::COMMENT_STREAM_A: {
        // add(ASCII, length), as StructureDataType.add lays a fixed type out with a length.
        T t("/MINIDUMP_COMMENT_A");
        t.add("char", "Comment", "", std::get<md::CommentStream>(s).length);
        return {t, {}};
      }
      case md::COMMENT_STREAM_W: {
        T t("/MINIDUMP_COMMENT_W");
        t.add("unicode", "Comment", "", std::get<md::CommentStream>(s).length);
        return {t, {}};
      }
      case md::HANDLE_LIST_STREAM:
      case md::HANDLE_OPERATION_LIST_STREAM: {
        const bool operations = kind == md::HANDLE_OPERATION_LIST_STREAM;
        const std::vector<md::Handle>& handles = operations ? std::get<md::HandleOperationListStream>(s).handles : std::get<md::HandleDataStream>(s).handles;
        const std::int32_t count = operations ? std::get<md::HandleOperationListStream>(s).count : std::get<md::HandleDataStream>(s).count;
        T handle("/MDMP/MINIDUMP_HANDLE");
        handle.add("qword", "Handle").add("pointer32", "TypeNameRVA").add("pointer32", "ObjectNameRVA").add("dword", "Attributes").add("dword", "GrantedAccess");
        handle.add("dword", "HandleCount").add("dword", "PointerCount");
        if (!handles.empty() && handles.front().expanded) handle.add("pointer32", "ObjectInfoRva").add("dword", "Reserved0");
        const std::string array = array_of(handle, "/MDMP/MINIDUMP_HANDLE", count);
        T t(operations ? "/MDMP/MINIDUMP_HANDLE_OPERATIONS" : "/MDMP/MINIDUMP_HANDLE_DATA");
        t.add("dword", "SizeOfHeader").add("dword", "SizeOfDescriptor").add("dword", "NumberOfHandles");
        if (!operations) t.add("dword", "Reserved");
        t.add(array, "Handles");
        return {t, {handle}};
      }
      case md::FUNCTION_TABLE_STREAM: {
        T table("/MDMP/MINIDUMP_FUNCTION_TABLE");
        table.add("qword", "MinimumAddress").add("qword", "MaximumAddress").add("qword", "BaseAddress").add("dword", "EntryCount").add("dword", "SizeOfAlignPad");
        const std::string array = array_of(table, "/MDMP/MINIDUMP_FUNCTION_TABLE", std::get<md::FunctionTableStream>(s).count);
        T t("/MDMP/MINIDUMP_FUNCTION_TABLES");
        for (const char* f : {"SizeOfHeader", "SizeOfDescriptor", "SizeOfNativeDescriptor", "SizeOfFunctionEntry", "NumberOfDescriptors", "SizeOfAlignPad"}) {
          t.add("dword", f);
        }
        t.add(array, "Descriptors");
        return {t, {table}};
      }
      case md::UNLOADED_MODULE_LIST_STREAM: {
        T module("/MDMP/MINIDUMP_UNLOADED_MODULE");
        module.add("qword", "BaseOfImage").add("dword", "SizeOfImage").add("dword", "CheckSum").add("dword", "TimeDateStamp").add("pointer32", "ModuleNameRVA");
        const std::string array = array_of(module, "/MDMP/MINIDUMP_UNLOADED_MODULE", std::get<md::UnloadedModuleListStream>(s).count);
        T t("/MDMP/MINIDUMP_UNLOADED_MODULE_LIST");
        t.add("dword", "SizeOfHeader").add("dword", "SizeOfDescriptor").add("dword", "NumberOfHandles").add(array, "Handles");
        return {t, {module}};
      }
      case md::MISC_INFO_STREAM: {
        const auto& v = std::get<md::MiscInfoStream>(s);
        T t("/MDMP/MINIDUMP_MISC_INFO");
        for (const char* f : {"SizeOfInfo", "Flags1", "ProcessId", "ProcessCreateTime", "ProcessUserTime", "ProcessKernelTime"}) t.add("dword", f);
        if (v.format2) {
          for (const char* f : {"ProcessorMaxMhz", "ProcessorCurrentMhz", "ProcessorMhzLimit", "ProcessorMaxIdleState", "ProcessorCurrentIdleState"}) t.add("dword", f);
        }
        if (v.format3) {
          for (const char* f : {"ProcessIntegrityLevel", "ProcessExecuteFlags", "ProtectedProcess", "TimeZoneId"}) t.add("dword", f);
          T time("/SYSTEM_TIME");
          for (const char* f : {"Year", "Month", "DayOfWeek", "Day", "Hour", "Minute", "Second", "Milliseconds"}) time.add("word", f);
          T zone("/TIME_ZONE_INFORMATION");
          zone.add("dword", "Bias").add("unicode", "StandardName", "", 64).add("/SYSTEM_TIME", "StandardDate").add("dword", "StandardBias");
          zone.add("unicode", "DaylightName", "", 64).add("/SYSTEM_TIME", "DaylightDate").add("dword", "DaylightBias");
          t.add("/TIME_ZONE_INFORMATION", "TimeZone");
          nested = {time, zone};
        }
        if (v.format4) t.add("unicode", "BuildString", "", 256).add("unicode", "DbgBldStr", "", 40);
        return {t, nested};
      }
      case md::MEMORY_INFO_LIST_STREAM: {
        T info("/MDMP/MINIDUMP_MEMORY_INFO");
        info.add("qword", "BaseAddress").add("qword", "AllocationBase").add("dword", "AllocationProtect").add("dword", "__alignment1").add("qword", "RegionSize");
        info.add("dword", "State").add("dword", "Protect").add("dword", "Type").add("dword", "__alignment2");
        const std::string array = array_of(info, "/MDMP/MINIDUMP_MEMORY_INFO", std::get<md::MemoryInfoListStream>(s).count);
        T t("/MDMP/MINIDUMP_MEMORY_INFO_LIST");
        t.add("dword", "SizeOfHeader").add("dword", "SizeOfEntry").add("qword", "NumberOfMemoryRanges").add(array, "MemoryRanges");
        return {t, {info}};
      }
      case md::THREAD_INFO_LIST_STREAM: {
        T info("/MDMP/MINIDUMP_THREAD_INFO");
        for (const char* f : {"ThreadId", "DumpFlags", "DumpError", "ExitStatus"}) info.add("dword", f);
        for (const char* f : {"CreateTime", "ExitTime", "KernelTime", "UserTime", "StartAddress", "Affinity"}) info.add("qword", f);
        const std::string array = array_of(info, "/MDMP/MINIDUMP_THREAD_INFO", std::get<md::ThreadInfoListStream>(s).count);
        T t("/MDMP/MINIDUMP_THREAD_INFO_LIST");
        t.add("dword", "SizeOfHeader").add("dword", "SizeOfEntry").add("dword", "NumberOfThreads").add(array, "Threads");
        return {t, {info}};
      }
      case md::TOKEN_LIST_STREAM: {
        T token("/MINIDUMP_TOKEN");
        token.add("dword", "Size").add("dword", "Id").add("qword", "Handle");
        const std::string array = array_of(token, "/MINIDUMP_TOKEN", std::get<md::TokenListStream>(s).count);
        T t("/MDMP/MINIDUMP_TOKEN_LIST");
        t.add("dword", "TokenListSize").add("dword", "TokenListEntries").add("dword", "ListHeaderSize").add("dword", "ElementHeaderSize").add(array, "Tokens");
        return {t, {token}};
      }
      case md::SYSTEM_MEMORY_INFO_STREAM: {
        T basic("/MINIDUMP_SYSTEM_BASIC_INFORMATION");
        for (const char* f : {"TimerResolution", "PageSize", "NumberOfPhysicalPages", "LowestPhysicalPageNumber", "HighestPhysicalPageNumber", "AllocationGranularity"}) {
          basic.add("dword", f);
        }
        basic.add("qword", "MinimumUserModeAddress").add("qword", "MaximumUserModeAddress").add("qword", "ActiveProcessorsAffinityMask").add("dword", "NumberOfProcessors");
        T cache("/MINIDUMP_SYSTEM_FILECACHE_INFORMATION");
        cache.add("qword", "CurrentSize").add("qword", "PeakSize").add("dword", "PageFaultCount").add("qword", "MinimumWorkingSet").add("qword", "MaximumWorkingSet");
        cache.add("qword", "CurrentSizeIncludingTransitionInPages").add("qword", "PeakSizeIncludingTransitionInPages").add("dword", "TransitionRePurposeCount").add("dword", "Flags");
        T basic_perf("/MINIDUMP_SYSTEM_BASIC_PERFORMANCE_INFORMATION");
        for (const char* f : {"AvailablePages", "CommittedPages", "CommitLimit", "PeakCommitment"}) basic_perf.add("qword", f);
        T perf("/MINIDUMP_SYSTEM_PERFORMANCE_INFORMATION");
        for (const char* f : {"IdleProcessTime", "IoReadTransferCount", "IoWriteTransferCount", "IoOtherTransferCount"}) perf.add("qword", f);
        for (const char* f :
             {"IoReadOperationCount", "IoWriteOperationCount", "IoOtherOperationCount", "AvailablePages", "CommittedPages", "CommitLimit", "PeakCommitment",
              "PageFaultCount", "CopyOnWriteCount", "TransitionCount", "CacheTransitionCount", "DemandZeroCount", "PageReadCount", "PageReadIoCount",
              "CacheReadCount", "CacheIoCount", "DirtyPagesWriteCount", "DirtyWriteIoCount", "MappedPagesWriteCount", "MappedWriteIoCount", "PagedPoolPages",
              "NonPagedPoolPages", "PagedPoolAllocs", "PagedPoolFrees", "NonPagedPoolAllocs", "NonPagedPoolFrees", "FreeSystemPtes", "ResidentSystemCodePage",
              "TotalSystemDriverPages", "TotalSystemCodePages", "NonPagedPoolLookasideHits", "PagedPoolLookasideHits", "AvailablePagedPoolPages",
              "ResidentSystemCachePage", "ResidentPagedPoolPage", "ResidentSystemDriverPage", "CcFastReadNoWait", "CcFastReadWait", "CcFastReadResourceMiss",
              "CcFastReadNotPossible", "CcFastMdlReadNoWait", "CcFastMdlReadWait", "CcFastMdlReadResourceMiss", "CcFastMdlReadNotPossible", "CcMapDataNoWait",
              "CcMapDataWait", "CcMapDataNoWaitMiss", "CcMapDataWaitMiss", "CcPinMappedDataCount", "CcPinReadNoWait", "CcPinReadWait", "CcPinReadNoWaitMiss",
              "CcPinReadWaitMiss", "CcCopyReadNoWait", "CcCopyReadWait", "CcCopyReadNoWaitMiss", "CcCopyReadWaitMiss", "CcMdlReadNoWait", "CcMdlReadWait",
              "CcMdlReadNoWaitMiss", "CcMdlReadWaitMiss", "CcReadAheadIos", "CcLazyWriteIos", "CcLazyWritePages", "CcDataFlushes", "CcDataPages",
              "ContextSwitches", "FirstLevelTbFills", "SecondLevelTbFills", "SystemCalls"}) {
          perf.add("dword", f);
        }
        for (const char* f : {"CcTotalDirtyPages", "CcDirtyPageThreshold", "ResidentAvailablePages", "SharedCommittedPages"}) perf.add("qword", f);
        T t("/MINIDUMP_SYSTEM_MEMORY_INFO");
        t.add("word", "Revision").add("word", "Flags").add("/MINIDUMP_SYSTEM_BASIC_INFORMATION", "MINIDUMP_SYSTEM_BASIC_INFORMATION");
        t.add("/MINIDUMP_SYSTEM_FILECACHE_INFORMATION", "MINIDUMP_SYSTEM_FILECACHE_INFORMATION");
        t.add("/MINIDUMP_SYSTEM_BASIC_PERFORMANCE_INFORMATION", "MINIDUMP_SYSTEM_BASIC_PERFORMANCE_INFORMATION");
        t.add("/MINIDUMP_SYSTEM_PERFORMANCE_INFORMATION", "MINIDUMP_SYSTEM_PERFORMANCE_INFORMATION");
        return {t, {basic, cache, basic_perf, perf}};
      }
      case md::PROCESS_VM_COUNTERS_STREAM: {
        const bool expanded = std::get<md::ProcessVmCountersStream>(s).expanded;
        T t("/MDMP/MINIDUMP_PROCESS_VM_COUNTERS");
        t.add("word", "Revision");
        if (expanded) t.add("word", "Flags");
        t.add("dword", "PageFaultCount");
        for (const char* f : {"PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                              "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage"}) {
          t.add("qword", f);
        }
        if (expanded) t.add("qword", "PeakVirtualSize").add("qword", "VirtualSize");
        t.add("qword", "PrivateUsage");
        if (expanded) {
          for (const char* f : {"PrivateWorkingSetSize", "SharedCommitUsage", "JobSharedCommitUsage", "JobPrivateCommitUsage", "JobPeakPrivateCommitUsage",
                                "JobPrivateCommitLimit", "JobTotalCommitLimit"}) {
            t.add("qword", f);
          }
        }
        return {t, {}};
      }
      default: throw Abort{"no structure for stream " + std::to_string(kind)};
    }
  }

  /// ExceptionStream.getDefaultContext: a DWORD for each of the context's first 179, some named.
  [[nodiscard]] static detail::StructType exception_context(const md::ExceptionStream& e) {
    static const char* const kFirst[] = {"ContextFlags", "DR0", "DR1", "DR2", "DR3", "DR6", "DR7"};
    static const char* const kLater[] = {"GS", "FS", "ES", "DS", "EDI", "ESI", "EBX", "EDX", "ECX", "EAX", "EBP", "EIP", "CS", "eflags", "ESP", "SS"};
    detail::StructType t("/ExceptionContext_" + java_hex(e.thread_id));
    for (const char* name : kFirst) t.add("dword", name);
    for (int i = 7; i < 35; ++i) t.add("dword", "");
    for (const char* name : kLater) t.add("dword", name);
    for (int i = 51; i < 179 && i < e.context_data_size / 4; ++i) t.add("dword", "");
    return t;
  }

  /// An ARM64 thread's context: ARM64_NT_CONTEXT typed there, and its registers set at its PC as
  /// setProgramContext sets x86's (a deliberate difference: Ghidra has no ARM64 dumps).
  void arm64_thread_context(std::int64_t rva) {
    typed(rva, Types::arm64_context(), {Types::arm64_neon128()});
    constexpr std::int64_t kX0 = 0x8, kSp = 0x100, kPc = 0x108, kFpcr = 0x310, kFpsr = 0x314;
    if (rva < 0 || static_cast<std::uint64_t>(rva) + kFpsr + 4 > provider_.length()) return;
    const BinaryReader r(provider_, true);
    const auto u64 = [&](std::int64_t o) { return r.u64(static_cast<std::uint64_t>(rva + o)); };
    const auto u32 = [&](std::int64_t o) { return static_cast<std::uint64_t>(r.u32(static_cast<std::uint64_t>(rva + o))); };
    std::vector<std::pair<std::string, std::uint64_t>> values;
    for (int i = 0; i < 31; ++i) values.emplace_back("x" + std::to_string(i), u64(kX0 + 8 * i));
    values.emplace_back("sp", u64(kSp));
    values.emplace_back("pc", u64(kPc));
    values.emplace_back("nzcv", u32(4) & 0xf0000000);
    values.emplace_back("fpcr", u32(kFpcr));
    values.emplace_back("fpsr", u32(kFpsr));
    const std::string where = at(u64(kPc) & space_.max_offset());
    for (const auto& [name, value] : values) {
      if (language_.registers().find(name) == nullptr) continue;
      (void)sink_.apply(detail::item("register_value", {{"address", Value::text(where)}, {"end", Value::text(where)}, {"register", Value::text(name)},
                                                         {"value", Value::integer(static_cast<std::int64_t>(value))}}));
    }
  }

  /// A thread's context: the archive's CONTEXT typed there, and its registers set at its PC.
  void thread_context(std::int64_t rva, std::int32_t thread_id) {
    if (arm64_) {
      arm64_thread_context(rva);
      return;
    }
    if (!archive_) return;  // the archive won't open: getTypeFromArchive gives none
    data_.push_back(Data{.offset = rva, .type = "/winnt.h/CONTEXT", .archive = true});
    (void)thread_id;
    auto r = sink_.apply(detail::item("register_values_from_type", {{"archive", Value::text(archive_->string())},
                                                                    {"type", Value::text("/winnt.h/CONTEXT")},
                                                                    {"attachment", Value::text("file")},
                                                                    {"offset", Value::integer(rva)},
                                                                    {"pointer_bits", Value::integer(bits_)}}));
    if (!r && r.error().message.find("NullPointerException") != std::string::npos) throw Abort{r.error().message};
  }

  /// Minidump.buildStructures.
  void build() {
    const md::Header& header = *dump_.header;
    std::int64_t offset = 32;  // the header's length
    std::int64_t header_max = offset;
    label(offset, "DIRECTORIES");
    for (std::size_t i = 0; i < dump_.directories.size(); ++i) {
      offset = static_cast<std::int32_t>(static_cast<std::uint32_t>(header.stream_directory_rva) + static_cast<std::uint32_t>(i) * 12U);
      typed(offset, Types::directory());
      if (offset + static_cast<std::int64_t>(i) * 12 > header_max) header_max = offset + static_cast<std::int64_t>(i) * 12;
    }
    for (const md::Directory& d : dump_.directories) {
      offset = d.rva;
      if (offset <= 0 || dump_.stream(d.stream_type) == nullptr) continue;
      auto [t, nested] = stream_type(d.stream_type);
      if (!d.readable_name()) throw Abort{"java.lang.ArrayIndexOutOfBoundsException"};
      const std::int64_t length = structure_length(t, nested);
      typed(offset, std::move(t), std::move(nested));
      if (offset + length > header_max) header_max = offset + length;
    }
    if (const auto* s = dump_.stream(md::MEMORY_LIST_STREAM)) {
      for (const md::MemoryRange& r : std::get<md::MemoryListStream>(*s).ranges) {
        if (r.start < header_max) header_max = r.start;
      }
    }
    if (const auto* s = dump_.stream(md::MEMORY64_LIST_STREAM)) {
      for (const md::MemoryRange64& r : std::get<md::Memory64ListStream>(*s).ranges) {
        if (r.start < header_max) header_max = r.start;
      }
    }
    interior("DumpHeader", 0, 0, header_max);
    if (const auto* s = dump_.stream(md::MODULE_LIST_STREAM)) {
      for (const md::Module& m : std::get<md::ModuleListStream>(*s).modules) {
        offset = m.module_name_rva;
        const std::int32_t length = counted_string(offset);
        const std::string name = md::Reader(provider_, bits_).unicode_at(offset + 4, length / 2);
        exterior(name, m.base_of_image, m.size_of_image);
        offset = m.cv_record_rva;
        detail::StructType cv("/MDMP/MINIDUMP_CV_RECORD");
        cv.add("dword", "PdbFormat").add("byte[16]", "PdbSigGUID").add("dword", "PdbAge");
        typed(offset, cv);
        builtin(offset + 24, "string");
      }
    }
    if (const auto* s = dump_.stream(md::UNLOADED_MODULE_LIST_STREAM)) {
      for (const md::UnloadedModule& m : std::get<md::UnloadedModuleListStream>(*s).entries) {
        offset = m.module_name_rva;
        const std::int32_t length = counted_string(offset);
        const std::string name = md::Reader(provider_, bits_).unicode_at(offset + 4, length / 2);
        exterior(name, m.base_of_image, m.size_of_image);
      }
    }
    if (create_blocks_) {
      if (const auto* s = dump_.stream(md::MEMORY_LIST_STREAM)) {
        for (const md::MemoryRange& r : std::get<md::MemoryListStream>(*s).ranges) interior("Memory", r.rva, r.start, r.data_size);
      }
      if (const auto* s = dump_.stream(md::MEMORY64_LIST_STREAM)) {
        const auto& list = std::get<md::Memory64ListStream>(*s);
        std::int64_t rva = static_cast<std::int32_t>(list.base_rva);
        for (const md::MemoryRange64& r : list.ranges) {
          interior("Memory", rva, r.start, r.data_size);
          rva += r.data_size;
        }
      }
    }
    if (const auto* s = dump_.stream(md::MEMORY_INFO_LIST_STREAM)) {
      for (const md::MemoryInfo& info : std::get<md::MemoryInfoListStream>(*s).entries) {
        if (Range* r = range_at(interior_, address(info.base_address))) {
          r->read = (info.protect & 0x66) > 0;
          r->write = (info.protect & 0xcc) > 0;
          r->exec = (info.protect & 0xf0) > 0;
          r->comment = info.comment();
        }
      }
    }
    const auto threads = [&](const auto& list) {
      for (const auto& t : list) {
        const std::string tid = java_hex(t.thread_id);
        if (t.context_rva != 0) thread_context(t.context_rva, t.thread_id);
        if (create_blocks_ && t.stack_rva != 0) interior("ThreadStack_" + tid, t.stack_rva, t.stack_start, t.stack_data_size);
      }
    };
    if (const auto* s = dump_.stream(md::THREAD_LIST_STREAM)) threads(std::get<md::ThreadListStream>(*s).threads);
    if (const auto* s = dump_.stream(md::THREAD_EX_LIST_STREAM)) threads(std::get<md::ThreadExListStream>(*s).threads);
    if (const auto* s = dump_.stream(md::HANDLE_LIST_STREAM)) {
      for (const md::Handle& h : std::get<md::HandleDataStream>(*s).handles) {
        if (h.type_name_rva > 0) (void)counted_string(h.type_name_rva);
        if (h.object_name_rva > 0) (void)counted_string(h.object_name_rva);
      }
    }
    if (const auto* s = dump_.stream(md::SYSTEM_INFO_STREAM)) (void)counted_string(std::get<md::SystemInfoStream>(*s).csd_version_rva);
    if (const auto* s = dump_.stream(md::EXCEPTION_STREAM)) {
      const auto& e = std::get<md::ExceptionStream>(*s);
      if (arm64_) {
        typed(e.context_rva, Types::arm64_context(), {Types::arm64_neon128()});
      } else {
        typed(e.context_rva, exception_context(e));
      }
    }
  }

  /// A structure's length as Ghidra lays it out unpacked: its members' lengths summed (a nested
  /// type's or an array's as defined), or the length it was made with if longer.
  [[nodiscard]] std::int64_t structure_length(const detail::StructType& t, const std::vector<detail::StructType>& nested) const {
    return t.unpacked_length([&](const std::string& type) -> std::int64_t {
      for (const detail::StructType& n : nested) {
        if (n.path() == type) return structure_length(n, nested);
      }
      return builtin_length(type, nested);
    });
  }
  [[nodiscard]] std::int64_t builtin_length(const std::string& type, const std::vector<detail::StructType>& nested) const {
    if (const std::size_t open = type.rfind('['); open != std::string::npos) {
      const std::int64_t count = std::stoll(type.substr(open + 1));
      const std::string element = type.substr(0, open);
      for (const detail::StructType& n : nested) {
        if (n.path() == element) return count * structure_length(n, nested);
      }
      return count * builtin_length(element, nested);
    }
    if (type == "byte" || type == "char") return 1;
    if (type == "word") return 2;
    if (type == "dword" || type == "pointer32") return 4;
    if (type == "qword") return 8;
    return 0;
  }

  // --- DumpFileLoader ------------------------------------------------------------------------------

  /// groupRanges: each module's range named for it, a later one over an earlier where they meet.
  void group_ranges() {
    for (const std::uint64_t key : hash_order(exterior_)) {
      const Range& r = *range_at(exterior_, key);
      if (r.base == 0) continue;
      if (r.length <= 0 || key + static_cast<std::uint64_t>(r.length) - 1 < key) continue;  // AddressOverflowException: Msg.warn
      named_.push_back({key, key + static_cast<std::uint64_t>(r.length) - 1, r.provider_id});
    }
  }

  /// rangeMap.getObject: the last range set over an address.
  [[nodiscard]] std::optional<std::string> range_name(std::uint64_t a) const {
    std::optional<std::string> name;
    for (const auto& [first, last, id] : named_) {
      if (first <= a && a <= last) name = id;
    }
    return name;
  }

  /// loadRanges: a block of the file for each range, in the map's order; then joined if asked.
  void load_ranges() {
    std::vector<std::uint64_t> order = hash_order(interior_);
    if (order.empty()) return;
    (void)sink_.apply(detail::item("file_bytes", {{"name", Value::text(provider_.name())},
                                                  {"attachment", Value::text("file")},
                                                  {"offset", Value::integer(0)},
                                                  {"size", Value::integer(static_cast<std::int64_t>(provider_.length()))}}));
    for (const std::uint64_t key : order) {
      const Range& r = *range_at(interior_, key);
      const std::string name = range_name(key).value_or(r.provider_id);
      Value::Object fields{{"name", Value::text(name)},
                           {"address", Value::text(at(key))},
                           {"file_bytes", Value::integer(0)},
                           {"offset", Value::integer(r.rva)},
                           {"length", Value::integer(r.length)},
                           {"flags", Value::integer((r.read ? detail::kRead : 0) | (r.write ? detail::kWrite : 0) | (r.exec ? detail::kExecute : 0))}};
      if (r.comment) fields.emplace_back("comment", Value::text(*r.comment));
      if (r.length <= 0 || r.rva < 0) continue;  // what createInitializedBlock refuses: Msg.warn
      if (auto made = sink_.apply(detail::item("block_from_file", std::move(fields))); made && made->as_text()) blocks_.push_back({key, r});
    }
    if (join_blocks_) join();
  }

  void join() {
    std::set<std::uint64_t> deleted;
    for (const std::uint64_t key : hash_order(interior_)) {
      if (deleted.contains(key)) continue;
      while (true) {
        const std::vector<BlockInfo> blocks = sink_.blocks();
        const auto m = std::ranges::find_if(blocks, [&](const BlockInfo& b) { return b.contains({space_.name, key}); });
        if (m == blocks.end()) break;
        const std::uint64_t next = m->start.offset + m->length;
        const auto n = std::ranges::find_if(blocks, [&](const BlockInfo& b) { return b.start.space == space_.name && b.start.offset == next; });
        if (n == blocks.end()) break;
        if (!sink_.apply(detail::item("block_join_at", {{"address", Value::text(at(m->start.offset))}, {"other", Value::text(at(next))}}))) break;
        deleted.insert(next);
      }
    }
  }

  /// applyStructures: each type laid down where the file has it (CHECK_FOR_SPACE), each name a
  /// label; what fails is Msg.error's.
  void apply_structures() {
    for (const Data& d : data_) {
      const std::string where = at(wrapped(d.offset));
      if (d.structure) {
        Value::List with;
        for (const detail::StructType& n : d.nested) with.push_back(Value::object(n.fields()));
        Value::Object fields{{"address", Value::text(where)}, {"define", Value::object(d.structure->fields())}, {"clear", Value::text("space")}};
        if (!with.empty()) fields.emplace_back("with", Value::list(std::move(with)));
        // Msg.error on a CodeUnitInsertionException: nothing in the import's log.
        (void)sink_.apply(detail::item("create_data", std::move(fields)));
      } else if (d.archive) {
        (void)sink_.apply(detail::item("create_data",
                                       {{"address", Value::text(where)}, {"type", Value::text(d.type)}, {"from", Value::text(archive_->string())}, {"clear", Value::text("space")}}));
      } else if (!d.type.empty()) {
        (void)sink_.apply(detail::item("create_data", {{"address", Value::text(where)}, {"type", Value::text(d.type)}, {"clear", Value::text("space")}}));
      } else {
        (void)sink_.apply(detail::item("create_label", {{"address", Value::text(where)}, {"name", Value::text(d.label)}}));
      }
    }
  }

  /// recoverCompilerFromModules: the main module's image, as memory holds it, read as a mapped PE.
  void recover_compiler() {
    const auto* s = dump_.stream(md::MODULE_LIST_STREAM);
    if (s == nullptr || std::get<md::ModuleListStream>(*s).modules.empty()) return;
    const md::Module& main = std::get<md::ModuleListStream>(*s).modules.front();
    std::uint64_t base = 0;
    try {
      base = address(main.base_of_image);
    } catch (const Abort&) {
      return;
    }
    // MemoryByteProvider over [base, base + size): what memory holds from the base on, to a gap.
    std::vector<std::byte> image;
    std::uint64_t a = base;
    const std::uint64_t end = base + static_cast<std::uint64_t>(main.size_of_image);
    while (a < end) {
      const auto b = std::ranges::find_if(blocks_, [&](const auto& x) { return x.first <= a && a - x.first < static_cast<std::uint64_t>(x.second.length); });
      if (b == blocks_.end()) break;
      const std::uint64_t in = a - b->first;
      const std::uint64_t n = std::min<std::uint64_t>(static_cast<std::uint64_t>(b->second.length) - in, end - a);
      const auto from = provider_.bytes().subspan(static_cast<std::size_t>(b->second.rva + static_cast<std::int64_t>(in)), static_cast<std::size_t>(n));
      image.insert(image.end(), from.begin(), from.end());
      a += n;
    }
    if (image.empty()) return;  // the main module's image wasn't captured
    try {
      const ByteProvider bytes = ByteProvider::from_bytes(std::move(image), provider_.name());
      const formats::pe::PortableExecutable pe(bytes, nullptr, true);
      if (!pe.nt()) return;
      const pe::Compiler compiler = pe::compiler_opinion(pe);
      if (compiler.family == "unknown") return;
      (void)sink_.apply(detail::item("option_set", {{"list", Value::text("Program Information")},
                                                    {"name", Value::text("Compiler")},
                                                    {"type", Value::text("string")},
                                                    {"value", Value::text(compiler.label)}}));
    } catch (const IoError&) {
    }
  }

  /// ModuleToPeHelper.queryModules, with the modules the option chose in place of its dialog's: each
  /// of the root's fragments so named that isn't empty, in the tree's order, marked up as the PE
  /// it is (DumpPeShim). Its bytes are memory's from the fragment's least address to its
  /// greatest; a byte memory doesn't hold reads as 0, where Ghidra's load stops at it.
  void mark_up_modules() {
    const std::vector<std::string> chosen = option_choices(request_.options, kEmbedded);
    if (chosen.empty()) return;
    const std::vector<BlockInfo> blocks = sink_.blocks();
    for (const ProgramSink::GroupInfo& g : sink_.root_groups()) {
      if (!g.fragment || !g.min || !g.max || std::ranges::find(chosen, g.name) == chosen.end()) continue;
      const std::uint64_t first = g.min->offset, length = g.max->offset - first + 1;
      if (length == 0 || length > kMaxImage) continue;
      std::vector<std::byte> image(static_cast<std::size_t>(length));
      for (const BlockInfo& b : blocks) {
        if (!b.initialized || b.start.space != g.min->space) continue;
        const std::uint64_t from = std::max(first, b.start.offset), to = std::min(g.max->offset, b.start.offset + b.length - 1);
        if (b.length == 0 || from > to) continue;
        if (const auto bytes = sink_.read({b.start.space, from}, static_cast<std::size_t>(to - from + 1))) {
          std::ranges::copy(*bytes, image.begin() + static_cast<std::ptrdiff_t>(from - first));
        }
      }
      const ByteProvider bytes = ByteProvider::from_bytes(std::move(image), g.name);
      (void)pe::mark_up_dump_module(bytes, first, g.name, static_cast<std::int64_t>(provider_.length()), sink_, language_, request_.environment.install,
                                    request_.spec.compiler_spec, request_.program_name);
    }
  }

  const md::Minidump& dump_;
  const ByteProvider& provider_;
  ProgramSink& sink_;
  const Language& language_;
  const LoadRequest& request_;
  const program::AddressSpace& space_;
  int bits_;
  bool create_blocks_ = true, join_blocks_ = false, arm64_ = false;
  std::optional<std::filesystem::path> archive_;
  std::vector<Data> data_;
  std::vector<std::pair<std::uint64_t, Range>> interior_, exterior_;
  std::vector<std::tuple<std::uint64_t, std::uint64_t, std::string>> named_;
  std::vector<std::pair<std::uint64_t, Range>> blocks_;
};

class MinidumpLoader final : public Loader {
 public:
  std::string_view name() const override { return kName; }
  Tier tier() const override { return Tier::GenericTarget; }
  int tier_priority() const override { return 50; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    if (provider.length() < 4 || BinaryReader(provider, true).s32(0) != md::SIGNATURE) return specs;
    const auto machine = md::machine_type(provider);
    if (!machine) return specs;
    for (const lang::OpinionResult& r : environment.opinions.query(name(), *machine, "")) {
      if (environment.languages.find(r.language) == nullptr) continue;
      specs.push_back(LoadSpec{std::string(kName), 0, r.language, r.compiler_spec, r.preferred, true});
    }
    // ARM64 (12, and breakpad's 0x8003): Ghidra's opinion names "ARM size 64", which no language
    // is, so the dump gets no language at all; it's AArch64.
    if (specs.empty() && (*machine == "12" || *machine == "-32765")) {
      if (const lang::LanguageDescription* d = environment.languages.find("AARCH64:LE:64:v8A")) {
        const bool windows = std::ranges::any_of(d->compiler_specs, [](const lang::CompilerSpecRef& c) { return c.id == "windows"; });
        specs.push_back(LoadSpec{std::string(kName), 0, d->id, windows ? "windows" : "default", true, true});
      }
    }
    if (specs.empty()) specs.push_back(LoadSpec{std::string(kName), 0, "", "", true, true});
    return specs;
  }

  /// DumpFile.getDefaultOptions. Its Analyze Embedded Executables (interactive), a dialog in the
  /// middle of a GUI import and off headless, is Geryon's list of the dump's modules to mark up,
  /// none by default.
  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec&, const Language* language, const ExistingProgram*) const override {
    std::vector<Option> options;
    options.push_back(Option::boolean(std::string(kCreateBlocks), true, argument("createMemoryBlocks")));
    options.push_back(Option::boolean(std::string(kJoinBlocks), false, argument("joinBlocks")));
    std::vector<std::string> modules;
    if (provider.length() >= 4 && BinaryReader(provider, true).s32(0) == md::SIGNATURE) {
      const md::Minidump dump = md::read(provider, language != nullptr && language->default_space().bits < 64 ? 32 : 64);
      if (const auto* s = dump.stream(md::MODULE_LIST_STREAM)) {
        for (const md::Module& m : std::get<md::ModuleListStream>(*s).modules) {
          if (!m.module_name.empty() && std::ranges::find(modules, m.module_name) == modules.end()) modules.push_back(m.module_name);
        }
      }
    }
    options.push_back(Option::choice_list(std::string(kEmbedded), std::move(modules), argument("embeddedExecutables"),
                                          "The dump's modules to mark up as the PE files they are: headers, sections, imports, exports "
                                          "(Ghidra's Analyze Embedded Executables)"));
    return options;
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    ProgramIdentity identity;
    identity.name = request.program_name;
    identity.language = request.spec.language;
    identity.compiler_spec = request.spec.compiler_spec;
    identity.format = "Portable Executable (PE)";  // setExecutableFormat, so the PE analyzers run
    auto sink = programs.create(identity);
    if (!sink) return std::unexpected(sink.error());
    if (BinaryReader(request.provider, true).s32(0) == md::SIGNATURE) {
      const md::Minidump dump = md::read(request.provider, request.language.default_space().bits >= 64 ? 64 : 32);
      Builder builder(dump, request.provider, **sink, request.language, request);
      builder.load();
    }
    // AbstractProgramWrapperLoader: the processor's own blocks after the load.
    if (auto r = (*sink)->apply(detail::item("language_blocks", {})); !r) return std::unexpected(r.error());
    return {};
  }
};

}  // namespace

const Loader& detail::minidump_loader() {
  static const MinidumpLoader loader;
  return loader;
}

}  // namespace geryon::loaders
