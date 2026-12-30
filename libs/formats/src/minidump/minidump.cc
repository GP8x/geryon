#include "geryon/formats/minidump/minidump.hh"

#include <array>

namespace geryon::formats::minidump {

namespace {

/// A code point as UTF-8.
void put_utf8(std::string& out, std::uint32_t cp) {
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
  } else {
    out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
  }
}

/// UTF-16LE units as Java decodes them: an unpaired surrogate becomes U+FFFD.
std::string utf16_to_utf8(const std::vector<std::uint16_t>& units) {
  std::string out;
  for (std::size_t i = 0; i < units.size(); ++i) {
    const std::uint32_t u = units[i];
    if (u >= 0xd800 && u <= 0xdbff && i + 1 < units.size() && units[i + 1] >= 0xdc00 && units[i + 1] <= 0xdfff) {
      put_utf8(out, 0x10000 + ((u - 0xd800) << 10) + (units[i + 1] - 0xdc00U));
      ++i;
    } else if (u >= 0xd800 && u <= 0xdfff) {
      put_utf8(out, 0xfffd);
    } else {
      put_utf8(out, u);
    }
  }
  return out;
}

ThreadListStream thread_list(Reader& r, std::int64_t at);
Thread thread(Reader& r) {
  Thread t;
  t.thread_id = r.s32();
  t.suspend_count = r.s32();
  t.priority_class = r.s32();
  t.priority = r.s32();
  t.teb = r.s64();
  t.stack_start = r.s64();
  t.stack_data_size = r.u32();
  t.stack_rva = r.s32();
  t.context_data_size = r.s32();
  t.context_rva = r.s32();
  return t;
}

/// new X[count]: Java's NegativeArraySizeException, a RuntimeException the constructor catches.
void check_count(std::int32_t count) {
  if (count < 0) throw IoError("java.lang.NegativeArraySizeException: " + std::to_string(count));
}

ThreadListStream thread_list(Reader& r, std::int64_t at) {
  r.set_index(at);
  ThreadListStream s;
  s.count = r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) s.threads.push_back(thread(r));
  return s;
}

ThreadExListStream thread_ex_list(Reader& r, std::int64_t at) {
  r.set_index(at);
  ThreadExListStream s;
  s.count = r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) {
    ThreadEx t;
    static_cast<Thread&>(t) = thread(r);
    t.backing_store_start = r.s64();
    t.backing_store_data_size = r.s32();
    t.backing_store_rva = r.s32();
    s.threads.push_back(t);
  }
  return s;
}

CvRecord cv_record(Reader& r, std::int64_t at) {
  r.set_index(at);
  CvRecord c;
  c.pdb_format = r.s32();
  for (int i = 0; i < 16; ++i) (void)r.s8();
  c.pdb_age = r.s32();
  // getNameLength: the bytes to a NUL counted, then the name read.
  const auto pos = static_cast<std::int64_t>(r.index());
  int n = 0;
  while (r.s8() != 0) ++n;
  r.set_index(pos);
  c.name_length = n;
  for (int i = 0; i < n; ++i) (void)r.s8();
  return c;
}

ModuleListStream module_list(Reader& r, std::int64_t at) {
  r.set_index(at);
  ModuleListStream s;
  s.count = r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) {
    Module m;
    m.base_of_image = r.s64();
    m.size_of_image = r.u32();
    m.check_sum = r.s32();
    m.time_date_stamp = r.s32();
    m.module_name_rva = r.s32();
    for (int k = 0; k < 13; ++k) (void)r.s32();  // VS_FIXEDFILEINFO
    m.cv_record_data_size = r.s32();
    m.cv_record_rva = r.s32();
    m.misc_record_data_size = r.s32();
    m.misc_record_rva = r.s32();
    (void)r.s64();
    (void)r.s64();
    // getRVAs: the name and the CodeView record, then back.
    const auto pos = static_cast<std::int64_t>(r.index());
    r.set_index(m.module_name_rva);
    m.module_name_length = r.s32();
    m.module_name = r.next_unicode();
    m.cv_record = cv_record(r, m.cv_record_rva);
    r.set_index(pos);
    s.modules.push_back(std::move(m));
  }
  return s;
}

MemoryListStream memory_list(Reader& r, std::int64_t at) {
  r.set_index(at);
  MemoryListStream s;
  s.count = r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) {
    MemoryRange m;
    m.start = r.s64();
    m.data_size = r.u32();
    m.rva = r.s32();
    s.ranges.push_back(m);
  }
  return s;
}

ExceptionStream exception(Reader& r, std::int64_t at) {
  r.set_index(at);
  ExceptionStream s;
  s.thread_id = r.s32();
  (void)r.s32();
  s.exception_code = r.s32();
  s.exception_flags = r.s32();
  s.exception_record = r.s64();
  s.exception_address = r.s64();
  s.number_of_parameters = r.s32();
  (void)r.s32();
  for (int i = 0; i < 15; ++i) (void)r.s64();
  s.context_data_size = r.s32();
  s.context_rva = r.s32();
  return s;
}

SystemInfoStream system_info(Reader& r, std::int64_t at) {
  r.set_index(at);
  SystemInfoStream s;
  s.processor_architecture = r.s16();
  s.processor_level = r.s16();
  s.processor_revision = r.s16();
  s.number_of_processors = r.s8();
  s.product_type = r.s8();
  s.major_version = r.s32();
  s.minor_version = r.s32();
  s.build_number = r.s32();
  s.platform_id = r.s32();
  s.csd_version_rva = r.s32();
  s.suite_mask = r.s16();
  (void)r.s16();
  for (int i = 0; i < 6; ++i) (void)r.s32();  // VendorId[3], VersionInformation, FeatureInformation, AMDExtendedCpuFeatures
  // getRVAs: the service pack's name.
  const auto pos = static_cast<std::int64_t>(r.index());
  r.set_index(s.csd_version_rva);
  s.csd_name_length = r.s32();
  s.csd_name = r.next_unicode();
  r.set_index(pos);
  return s;
}

Memory64ListStream memory64_list(Reader& r, std::int64_t at) {
  r.set_index(at);
  Memory64ListStream s;
  s.count = static_cast<std::int32_t>(r.s64());
  s.base_rva = r.s64();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) {
    MemoryRange64 m;
    m.start = r.s64();
    m.data_size = r.s64();
    s.ranges.push_back(m);
  }
  return s;
}

Handle handle(Reader& r, std::int32_t entry_size) {
  const auto start = static_cast<std::int64_t>(r.index());
  Handle h;
  h.handle = r.s64();
  h.type_name_rva = r.s32();
  h.object_name_rva = r.s32();
  for (int i = 0; i < 4; ++i) (void)r.s32();  // Attributes, GrantedAccess, HandleCount, PointerCount
  h.expanded = entry_size > static_cast<std::int64_t>(r.index()) - start;
  if (h.expanded) {
    (void)r.s32();
    (void)r.s32();
  }
  return h;
}

HandleDataStream handle_data(Reader& r, std::int64_t at) {
  r.set_index(at);
  HandleDataStream s;
  s.size_of_header = r.s32();
  s.size_of_descriptor = r.s32();
  s.count = r.s32();
  (void)r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) s.handles.push_back(handle(r, s.size_of_descriptor));
  return s;
}

HandleOperationListStream handle_operations(Reader& r, std::int64_t at) {
  r.set_index(at);
  HandleOperationListStream s;
  s.size_of_header = r.s32();
  s.size_of_descriptor = r.s32();
  s.count = r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) s.handles.push_back(handle(r, s.size_of_descriptor));
  return s;
}

FunctionTableStream function_tables(Reader& r, std::int64_t at) {
  r.set_index(at);
  FunctionTableStream s;
  for (int i = 0; i < 4; ++i) (void)r.s32();
  s.count = r.s32();
  (void)r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) {
    for (int k = 0; k < 3; ++k) (void)r.s64();
    (void)r.s32();
    (void)r.s32();
  }
  return s;
}

UnloadedModuleListStream unloaded_modules(Reader& r, std::int64_t at) {
  r.set_index(at);
  UnloadedModuleListStream s;
  s.size_of_header = r.s32();
  s.size_of_entry = r.s32();
  s.count = r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) {
    UnloadedModule m;
    m.base_of_image = r.s64();
    m.size_of_image = r.u32();
    m.check_sum = r.s32();
    m.time_date_stamp = r.s32();
    m.module_name_rva = r.s32();
    s.entries.push_back(m);
  }
  return s;
}

MiscInfoStream misc_info(Reader& r, std::int64_t at) {
  r.set_index(at);
  MiscInfoStream s;
  s.size_of_info = r.s32();
  (void)r.s32();
  s.process_id = r.s32();
  for (int i = 0; i < 3; ++i) (void)r.s32();
  const auto read = [&]() { return static_cast<std::int64_t>(r.index()) - at; };
  s.format2 = s.size_of_info > read();
  if (s.format2) {
    for (int i = 0; i < 5; ++i) (void)r.s32();
  }
  s.format3 = s.size_of_info > read();
  if (s.format3) {
    for (int i = 0; i < 6; ++i) (void)r.s32();
    (void)r.next_unicode();  // StandardName, read as a terminated string
    (void)r.s64();
    (void)r.s64();
    (void)r.s32();
    (void)r.next_unicode();  // DaylightName
    (void)r.s64();
    (void)r.s64();
    (void)r.s32();
    (void)r.s32();
  }
  s.format4 = s.size_of_info > read();
  if (s.format4) {
    (void)r.s32();
    (void)r.s32();
  }
  return s;
}

MemoryInfoListStream memory_info_list(Reader& r, std::int64_t at) {
  r.set_index(at);
  MemoryInfoListStream s;
  (void)r.s32();
  (void)r.s32();
  s.count = static_cast<std::int32_t>(r.s64());
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) {
    MemoryInfo m;
    m.base_address = r.s64();
    m.allocation_base = r.s64();
    m.allocation_protect = r.s32();
    (void)r.s32();
    m.region_size = r.s64();
    m.state = r.s32();
    m.protect = r.s32();
    m.type = r.s32();
    (void)r.s32();
    s.entries.push_back(m);
  }
  return s;
}

ThreadInfoListStream thread_info_list(Reader& r, std::int64_t at) {
  r.set_index(at);
  ThreadInfoListStream s;
  (void)r.s32();
  (void)r.s32();
  s.count = r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) {
    for (int k = 0; k < 4; ++k) (void)r.s32();
    for (int k = 0; k < 6; ++k) (void)r.s64();
  }
  return s;
}

TokenListStream token_list(Reader& r, std::int64_t at) {
  r.set_index(at);
  TokenListStream s;
  (void)r.s32();
  s.count = r.s32();
  (void)r.s32();
  (void)r.s32();
  check_count(s.count);
  for (std::int32_t i = 0; i < s.count; ++i) {
    for (int k = 0; k < 3; ++k) (void)r.s32();  // Size, Id, and an int of the Handle Java types as a QWORD
  }
  return s;
}

SystemMemoryInfoStream system_memory_info(Reader& r, std::int64_t at) {
  r.set_index(at);
  (void)r.s16();
  (void)r.s16();
  for (int i = 0; i < 6; ++i) (void)r.s32();
  for (int i = 0; i < 3; ++i) (void)r.s64();
  (void)r.s32();
  // The file cache's.
  (void)r.s64();
  (void)r.s64();
  (void)r.s32();
  for (int i = 0; i < 4; ++i) (void)r.s64();
  (void)r.s32();
  (void)r.s32();
  for (int i = 0; i < 8; ++i) (void)r.s64();  // basic performance, then the first of performance
  for (int i = 0; i < 70; ++i) (void)r.s32();
  for (int i = 0; i < 4; ++i) (void)r.s64();
  return {};
}

ProcessVmCountersStream vm_counters(Reader& r, std::int64_t at) {
  r.set_index(at);
  ProcessVmCountersStream s;
  const std::int16_t revision = r.s16();
  s.expanded = revision > 1;
  if (s.expanded) (void)r.s16();
  (void)r.s32();
  for (int i = 0; i < 8; ++i) (void)r.s64();
  if (s.expanded) {
    (void)r.s64();
    (void)r.s64();
  }
  (void)r.s64();
  if (s.expanded) {
    for (int i = 0; i < 7; ++i) (void)r.s64();
  }
  return s;
}

Header header(Reader& r) {
  r.set_index(0);
  Header h;
  h.signature = r.s32();
  h.version = r.s32();
  h.number_of_streams = r.s32();
  h.stream_directory_rva = r.s32();
  h.check_sum = r.s32();
  h.time_date_stamp = r.s32();
  h.flags = r.s64();
  // validateNumberOfStreams.
  const std::uint64_t needed = static_cast<std::uint64_t>(static_cast<std::uint32_t>(h.stream_directory_rva)) +
                               static_cast<std::uint64_t>(static_cast<std::uint32_t>(h.number_of_streams)) * 12;
  if (needed > r.length()) throw IoError("Invalid MDMP header: Number of streams exceeds file bounds.");
  return h;
}

std::vector<Directory> directories(Reader& r, const Header& h) {
  // Read where the header ends, as Java's are, not at StreamDirectoryRVA.
  check_count(h.number_of_streams);
  std::vector<Directory> dirs;
  for (std::int32_t i = 0; i < h.number_of_streams; ++i) {
    Directory d;
    d.stream_type = r.s32();
    d.data_size = r.s32();
    d.rva = r.s32();
    dirs.push_back(d);
  }
  return dirs;
}

}  // namespace

std::string Reader::next_unicode() {
  std::vector<std::uint16_t> units;
  while (true) {
    const auto u = static_cast<std::uint16_t>(r_.next_s16());
    if (u == 0) break;
    units.push_back(u);
  }
  return utf16_to_utf8(units);
}

std::string Reader::unicode_at(std::int64_t at, int length) const {
  std::vector<std::uint16_t> units;
  for (int i = 0; i < length; ++i) units.push_back(r_.u16(static_cast<std::uint64_t>(at) + 2 * static_cast<std::uint64_t>(i)));
  while (!units.empty() && units.back() == 0) units.pop_back();
  return utf16_to_utf8(units);
}

std::string Reader::next_ascii() {
  std::string out;
  while (true) {
    const auto b = static_cast<std::uint8_t>(r_.next_s8());
    if (b == 0) break;
    if (b < 0x80) {
      out.push_back(static_cast<char>(b));
    } else {
      out += "\xEF\xBF\xBD";
    }
  }
  return out;
}

std::optional<std::string> Directory::readable_name() const {
  static constexpr std::array<const char*, 25> kNames = {
      "UnusedStream",          "ReservedStream0",        "ReservedStream1",       "ThreadListStream",          "ModuleListStream",
      "MemoryListStream",      "ExceptionStream",        "SystemInfoStream ",     "ThreadExListStream",        "Memory64ListStream",
      "CommentStreamA",        "CommentStreamW",         "HandleDataStream",      "FunctionTableStream",       "UnloadedModuleListStream",
      "MiscInfoStream",        "MemoryInfoListStream",   "ThreadInfoListStream",  "HandleOperationListStream", "TokenStream",
      "JavaScriptDataStream",  "SystemMemoryInfoStream", "ProcessVmCountersStream", "IptTraceStream",            "ThreadNamesStream"};
  if (stream_type < 0 || static_cast<std::size_t>(stream_type) >= kNames.size()) return std::nullopt;
  return std::string(kNames[static_cast<std::size_t>(stream_type)]);
}

std::string MemoryInfo::comment() const {
  std::string c;
  if ((state & 0x1000) > 0) c += "COMMIT ";
  if ((state & 0x10000) > 0) c += "FREE ";
  if ((state & 0x2000) > 0) c += "RESERVE ";
  if ((type & 0x1000000) > 0) c += "IMAGE ";
  if ((type & 0x40000) > 0) c += "MAPPED ";
  if ((type & 0x20000) > 0) c += "PRIVATE ";
  return c;
}

Minidump read(const ByteProvider& provider, int pointer_bits) {
  Reader r(provider, pointer_bits);
  Minidump m;
  try {
    m.header = header(r);
    m.directories = directories(r, *m.header);
    for (const Directory& d : m.directories) {
      const std::int64_t at = d.rva;
      std::optional<Stream> s;
      switch (d.stream_type) {
        case THREAD_LIST_STREAM: s = thread_list(r, at); break;
        case MODULE_LIST_STREAM: s = module_list(r, at); break;
        case MEMORY_LIST_STREAM: s = memory_list(r, at); break;
        case EXCEPTION_STREAM: s = exception(r, at); break;
        case SYSTEM_INFO_STREAM: s = system_info(r, at); break;
        case THREAD_EX_LIST_STREAM: s = thread_ex_list(r, at); break;
        case MEMORY64_LIST_STREAM: s = memory64_list(r, at); break;
        case COMMENT_STREAM_A: {
          r.set_index(at);
          (void)r.next_ascii();
          s = CommentStream{static_cast<int>(static_cast<std::int64_t>(r.index()) - at)};
          break;
        }
        case COMMENT_STREAM_W: {
          r.set_index(at);
          (void)r.next_unicode();
          s = CommentStream{static_cast<int>(static_cast<std::int64_t>(r.index()) - at)};
          break;
        }
        case HANDLE_LIST_STREAM: s = handle_data(r, at); break;
        case FUNCTION_TABLE_STREAM: s = function_tables(r, at); break;
        case UNLOADED_MODULE_LIST_STREAM: s = unloaded_modules(r, at); break;
        case MISC_INFO_STREAM: s = misc_info(r, at); break;
        case MEMORY_INFO_LIST_STREAM: s = memory_info_list(r, at); break;
        case THREAD_INFO_LIST_STREAM: s = thread_info_list(r, at); break;
        case HANDLE_OPERATION_LIST_STREAM: s = handle_operations(r, at); break;
        case TOKEN_LIST_STREAM: s = token_list(r, at); break;
        case SYSTEM_MEMORY_INFO_STREAM: s = system_memory_info(r, at); break;
        case PROCESS_VM_COUNTERS_STREAM: s = vm_counters(r, at); break;
        default: break;  // 20, 23, 24 and the rest: not read
      }
      if (s) m.streams[d.stream_type] = std::move(*s);
    }
  } catch (const IoError& e) {
    m.failed = e.what();
  }
  return m;
}

std::optional<std::string> machine_type(const ByteProvider& provider) {
  try {
    Reader r(provider, 64);
    const Header h = header(r);
    for (const Directory& d : directories(r, h)) {
      if (d.stream_type == SYSTEM_INFO_STREAM) return std::to_string(system_info(r, d.rva).processor_architecture);
    }
    return "0";
  } catch (const IoError&) {
    return std::nullopt;
  }
}

}  // namespace geryon::formats::minidump
