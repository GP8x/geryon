// A Windows minidump (MDMP) as Ghidra's format.dump.mdmp classes read it: the header, the
// stream directory, and each stream it knows. Fields keep Java's types, and a stream reads what
// Java's reads, so a file Java can't parse fails here at the same place.

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::minidump {

constexpr std::int32_t SIGNATURE = 0x504D444D;  // "MDMP"

// Directory's stream types.
constexpr int THREAD_LIST_STREAM = 3, MODULE_LIST_STREAM = 4, MEMORY_LIST_STREAM = 5, EXCEPTION_STREAM = 6, SYSTEM_INFO_STREAM = 7,
              THREAD_EX_LIST_STREAM = 8, MEMORY64_LIST_STREAM = 9, COMMENT_STREAM_A = 10, COMMENT_STREAM_W = 11, HANDLE_LIST_STREAM = 12,
              FUNCTION_TABLE_STREAM = 13, UNLOADED_MODULE_LIST_STREAM = 14, MISC_INFO_STREAM = 15, MEMORY_INFO_LIST_STREAM = 16,
              THREAD_INFO_LIST_STREAM = 17, HANDLE_OPERATION_LIST_STREAM = 18, TOKEN_LIST_STREAM = 19, SYSTEM_MEMORY_INFO_STREAM = 21,
              PROCESS_VM_COUNTERS_STREAM = 22;

/// DumpFileReader over a provider: little-endian, its pointers as wide as the language's.
class Reader {
 public:
  Reader(const ByteProvider& provider, int pointer_bits) : r_(provider, true), pointer_bits_(pointer_bits) {}
  [[nodiscard]] std::uint64_t index() const { return r_.index(); }
  void set_index(std::int64_t i) { r_.set_index(static_cast<std::uint64_t>(i)); }
  std::int8_t s8() { return r_.next_s8(); }
  std::int16_t s16() { return r_.next_s16(); }
  std::int32_t s32() { return r_.next_s32(); }
  std::int64_t u32() { return r_.next_u32(); }  ///< readNextUnsignedInt
  std::int64_t s64() { return r_.next_s64(); }
  [[nodiscard]] std::int32_t s32_at(std::int64_t at) const { return r_.s32(static_cast<std::uint64_t>(at)); }
  /// readPointer: an int (sign-extended) or a long.
  [[nodiscard]] std::int64_t pointer_at(std::int64_t at) const {
    return pointer_bits_ == 32 ? r_.s32(static_cast<std::uint64_t>(at)) : r_.s64(static_cast<std::uint64_t>(at));
  }
  /// readNextUnicodeString: UTF-16LE up to a NUL, as UTF-8; past the end is an IoError.
  std::string next_unicode();
  /// readUnicodeString(index, length): `length` UTF-16 units, as UTF-8, less trailing NULs.
  [[nodiscard]] std::string unicode_at(std::int64_t at, int length) const;
  /// readNextAsciiString: bytes up to a NUL.
  std::string next_ascii();
  [[nodiscard]] std::uint64_t length() const { return r_.length(); }
  [[nodiscard]] const BinaryReader& binary() const { return r_; }

 private:
  BinaryReader r_;
  int pointer_bits_;
};

struct Header {
  std::int32_t signature = 0, version = 0, number_of_streams = 0, stream_directory_rva = 0, check_sum = 0, time_date_stamp = 0;
  std::int64_t flags = 0;
};

struct Directory {
  std::int32_t stream_type = 0, data_size = 0;
  std::int64_t rva = 0;  ///< the int sign-extended, as setRVA(long) takes it
  /// getReadableName: the type's name; Java's ArrayIndexOutOfBoundsException past the table.
  [[nodiscard]] std::optional<std::string> readable_name() const;
};

struct MemoryRange {
  std::int64_t start = 0, data_size = 0;
  std::int32_t rva = 0;
};
struct MemoryListStream {
  std::int32_t count = 0;
  std::vector<MemoryRange> ranges;
};
struct MemoryRange64 {
  std::int64_t start = 0, data_size = 0;
};
struct Memory64ListStream {
  std::int32_t count = 0;  ///< (int) of the long
  std::int64_t base_rva = 0;
  std::vector<MemoryRange64> ranges;
};

struct CvRecord {
  std::int32_t pdb_format = 0, pdb_age = 0;
  int name_length = 0;
};

struct Module {
  std::int64_t base_of_image = 0, size_of_image = 0;
  std::int32_t check_sum = 0, time_date_stamp = 0, module_name_rva = 0;
  std::int32_t cv_record_data_size = 0, cv_record_rva = 0, misc_record_data_size = 0, misc_record_rva = 0;
  std::int32_t module_name_length = 0;
  std::string module_name;
  CvRecord cv_record;
};
struct ModuleListStream {
  std::int32_t count = 0;
  std::vector<Module> modules;
};

struct UnloadedModule {
  std::int64_t base_of_image = 0, size_of_image = 0;
  std::int32_t check_sum = 0, time_date_stamp = 0, module_name_rva = 0;
};
struct UnloadedModuleListStream {
  std::int32_t size_of_header = 0, size_of_entry = 0, count = 0;
  std::vector<UnloadedModule> entries;
};

struct Thread {
  std::int32_t thread_id = 0, suspend_count = 0, priority_class = 0, priority = 0;
  std::int64_t teb = 0, stack_start = 0, stack_data_size = 0;
  std::int32_t stack_rva = 0, context_data_size = 0, context_rva = 0;
};
struct ThreadListStream {
  std::int32_t count = 0;
  std::vector<Thread> threads;
};
struct ThreadEx : Thread {
  std::int64_t backing_store_start = 0;
  std::int32_t backing_store_data_size = 0, backing_store_rva = 0;
};
struct ThreadExListStream {
  std::int32_t count = 0;
  std::vector<ThreadEx> threads;
};

struct ExceptionStream {
  std::int32_t thread_id = 0, exception_code = 0, exception_flags = 0, number_of_parameters = 0, context_data_size = 0, context_rva = 0;
  std::int64_t exception_record = 0, exception_address = 0;
};

struct SystemInfoStream {
  std::int16_t processor_architecture = 0, processor_level = 0, processor_revision = 0, suite_mask = 0;
  std::int8_t number_of_processors = 0, product_type = 0;
  std::int32_t major_version = 0, minor_version = 0, build_number = 0, platform_id = 0, csd_version_rva = 0;
  std::int32_t csd_name_length = 0;
  std::string csd_name;
};

struct CommentStream {
  int length = 0;  ///< what the read took, its terminator included
};

struct Handle {
  std::int64_t handle = 0;
  std::int32_t type_name_rva = 0, object_name_rva = 0;
  bool expanded = false;
};
struct HandleDataStream {
  std::int32_t size_of_header = 0, size_of_descriptor = 0, count = 0;
  std::vector<Handle> handles;
};
struct HandleOperationListStream {
  std::int32_t size_of_header = 0, size_of_descriptor = 0, count = 0;
  std::vector<Handle> handles;
};

struct FunctionTableStream {
  std::int32_t count = 0;
};

struct MiscInfoStream {
  std::int32_t size_of_info = 0, process_id = 0;
  bool format2 = false, format3 = false, format4 = false;
};

struct MemoryInfo {
  std::int64_t base_address = 0, allocation_base = 0, region_size = 0;
  std::int32_t allocation_protect = 0, state = 0, protect = 0, type = 0;
  /// getComment: the state's and type's names, each with a space after it.
  [[nodiscard]] std::string comment() const;
};
struct MemoryInfoListStream {
  std::int32_t count = 0;  ///< (int) of the long
  std::vector<MemoryInfo> entries;
};

struct ThreadInfoListStream {
  std::int32_t count = 0;
};

struct TokenListStream {
  std::int32_t count = 0;
};

struct SystemMemoryInfoStream {};

struct ProcessVmCountersStream {
  bool expanded = false;
};

using Stream = std::variant<ThreadListStream, ModuleListStream, MemoryListStream, ExceptionStream, SystemInfoStream, ThreadExListStream,
                            Memory64ListStream, CommentStream, HandleDataStream, FunctionTableStream, UnloadedModuleListStream, MiscInfoStream,
                            MemoryInfoListStream, ThreadInfoListStream, HandleOperationListStream, TokenListStream, SystemMemoryInfoStream,
                            ProcessVmCountersStream>;

/// Minidump's constructor: the header, the directories, and each stream of a type it reads, in
/// the directories' order. A read that fails (Java's IOException, which the constructor logs
/// and stops at) leaves `failed` with its message and the streams read so far.
struct Minidump {
  std::optional<Header> header;
  std::vector<Directory> directories;
  std::map<int, Stream> streams;  ///< by type; a later directory of a type replaces the earlier
  std::optional<std::string> failed;

  [[nodiscard]] const Stream* stream(int type) const {
    const auto it = streams.find(type);
    return it == streams.end() ? nullptr : &it->second;
  }
};

/// Reads a minidump. `pointer_bits` is the language's default space's size (32 or 64).
[[nodiscard]] Minidump read(const ByteProvider& provider, int pointer_bits);

/// Minidump.getMachineType: the first system info stream's ProcessorArchitecture, "0" without
/// one; none where the header, the directories or that stream can't be read.
[[nodiscard]] std::optional<std::string> machine_type(const ByteProvider& provider);

}  // namespace geryon::formats::minidump
