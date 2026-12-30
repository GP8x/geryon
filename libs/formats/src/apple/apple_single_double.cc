#include "geryon/formats/apple/apple_single_double.hh"

#include <cstdio>

namespace geryon::formats::apple {

namespace {

constexpr int kFillerLength = 16;

std::uint64_t index_of(std::int64_t v) { return static_cast<std::uint64_t>(v); }

/// readNextAsciiString(length): that many bytes, less the NULs they end with.
std::string next_fixed_ascii(BinaryReader& r, int length) {
  const std::uint64_t at = r.index();
  std::string s = r.fixed_ascii_string(at, static_cast<std::uint64_t>(length));
  r.skip(static_cast<std::uint64_t>(length));
  return s;
}

/// CFragUsage.get and CFragLocatorKind.get: values()[byte], as their arrays bound it.
int enum_ordinal(BinaryReader& r, int count) {
  const int value = r.next_u8();
  if (value >= count) {
    throw IndexError("java.lang.ArrayIndexOutOfBoundsException", "Index " + std::to_string(value) + " out of bounds for length " + std::to_string(count));
  }
  return value;
}

CFragMember read_member(BinaryReader& r) {
  CFragMember m;
  m.architecture = next_fixed_ascii(r, 4);
  m.reserved_a = r.next_s16();
  m.reserved_b = r.next_s8();
  m.update_level = r.next_s8();
  m.current_version = r.next_s32();
  m.old_def_version = r.next_s32();
  m.app_stack_size = r.next_s32();  // CFragUsage1Union
  m.app_subdir_id = r.next_s16();   // CFragUsage2Union
  m.usage = enum_ordinal(r, 5);
  m.where = enum_ordinal(r, 6);
  m.offset = r.next_s32();
  m.length = r.next_s32();
  m.space_id = r.next_s32();        // CFragWhere1Union
  m.where_reserved = r.next_s16();  // CFragWhere2Union
  m.extension_count = r.next_s16();
  m.member_size = r.next_s16();
  const int name_length = r.next_u8();
  m.name = next_fixed_ascii(r, name_length);
  if (m.reserved_a != 0 || m.reserved_b != 0) throw IoError("Reserved fields contain invalid value(s).");
  return m;
}

CFragResource read_cfrag(BinaryReader& r) {
  CFragResource c;
  // Read A, B, the version, D, E, F, then C, as Java reads them.
  std::int32_t reserved[6];
  reserved[0] = r.next_s32();
  reserved[1] = r.next_s32();
  c.version = r.next_s32();
  reserved[2] = r.next_s32();
  reserved[3] = r.next_s32();
  reserved[4] = r.next_s32();
  reserved[5] = r.next_s32();
  c.member_count = r.next_s32();
  for (const std::int32_t v : reserved) {
    if (v != 0) throw IoError("Reserved fields contain invalid value(s).");
  }
  for (std::int32_t i = 0; i < c.member_count; ++i) {
    const auto old = static_cast<std::int64_t>(r.index());
    CFragMember m = read_member(r);
    r.set_index(index_of(old + m.member_size));
    c.members.push_back(std::move(m));
  }
  return c;
}

ReferenceListEntry read_reference(BinaryReader& r, const ResourceMap& map) {
  ReferenceListEntry e;
  e.id = r.next_s16();
  e.name_offset = r.next_s16();
  e.attributes = r.next_s8();
  const int v1 = r.next_u8(), v2 = r.next_u8(), v3 = r.next_u8();
  e.data_offset = r.little_endian() ? (v3 << 16) | (v2 << 8) | v1 : (v1 << 16) | (v2 << 8) | v3;
  e.handle = r.next_s32();
  // getStringAt.
  if (e.name_offset != -1) {
    if (const auto it = map.names.find(e.name_offset); it != map.names.end()) e.name = it->second;
  }
  return e;
}

ResourceType read_type(BinaryReader& r, const ResourceHeader& header, const EntryDescriptor& entry, const ResourceMap& map) {
  ResourceType t;
  t.type = r.s32(r.index());
  const std::vector<std::byte> bytes = r.next_bytes(4);
  for (std::size_t i = 0; i < 4; ++i) t.type_bytes[i] = static_cast<std::uint8_t>(bytes[i]);
  t.number_of_resources = r.next_s16();
  t.offset_to_reference_list = r.next_s16();
  // parseReferenceList.
  {
    const std::uint64_t old = r.index();
    r.set_index(index_of(map.start + map.type_list_offset + t.offset_to_reference_list));
    for (int i = 0; i < t.number_of_resources + 1; ++i) t.references.push_back(read_reference(r, map));
    r.set_index(old);
  }
  // ResourceTypeFactory.getResourceObject.
  if (t.type == kTypeCfrg) {
    const std::uint64_t old = r.index();
    if (t.references.empty()) throw IndexError("java.lang.IndexOutOfBoundsException", "Index 0 out of bounds for length 0");
    const auto at = static_cast<std::int32_t>(static_cast<std::uint32_t>(header.data_offset) + static_cast<std::uint32_t>(entry.offset) +
                                              static_cast<std::uint32_t>(t.references.front().data_offset) + 4U);
    r.set_index(index_of(at));
    t.cfrag = read_cfrag(r);
    r.set_index(old);
  }
  return t;
}

ResourceHeader read_resource_header(BinaryReader& r, const EntryDescriptor& entry) {
  ResourceHeader h;
  const auto begin = static_cast<std::int64_t>(r.index());
  h.data_offset = r.next_s32();
  h.map_offset = r.next_s32();
  h.data_length = r.next_s32();
  h.map_length = r.next_s32();
  const std::uint64_t old = r.index();
  r.set_index(index_of(begin + h.map_offset));
  // new ResourceMap(reader, this).
  ResourceMap& map = h.map;
  map.start = static_cast<std::int64_t>(r.index());
  for (int i = 0; i < 4; ++i) (void)r.next_s32();  // its copy of the header, read shallow
  map.handle_to_next = r.next_s32();
  map.file_reference = r.next_s16();
  map.attributes = r.next_s16();
  map.type_list_offset = r.next_s16();
  map.name_list_offset = r.next_s16();
  map.number_of_types = r.next_s16();
  const std::uint64_t map_old = r.index();
  // parseResourceNameList: Pascal strings from the list's start to the file's end.
  const std::int64_t names = map.start + map.name_list_offset;
  r.set_index(index_of(names));
  while (r.valid_index(r.index())) {
    const auto offset = static_cast<std::int64_t>(r.index());
    const int length = r.next_u8();
    std::string name = next_fixed_ascii(r, length);
    map.names[static_cast<std::int16_t>(offset - names)] = std::move(name);
  }
  // parseResourceTypeList.
  r.set_index(index_of(map.start + map.type_list_offset + 2));
  for (int i = 0; i < map.number_of_types + 1; ++i) map.types.push_back(read_type(r, h, entry, map));
  r.set_index(map_old);
  r.set_index(old);
  return h;
}

}  // namespace

bool ResourceType::is_ascii() const {
  for (const std::uint8_t b : type_bytes) {
    const auto c = static_cast<std::int8_t>(b);
    if (c < ' ' || c > 126) return false;
  }
  return true;
}

std::string ResourceType::type_string() const {
  if (is_ascii()) return std::string(type_bytes.begin(), type_bytes.end());
  char buf[16];
  std::snprintf(buf, sizeof buf, "0x%x", static_cast<unsigned>(type));
  return buf;
}

AppleSingleDouble read_apple_single_double(const ByteProvider& provider) {
  BinaryReader r(provider, false);
  AppleSingleDouble a;
  a.magic = r.next_s32();
  if (a.magic != kSingleMagic && a.magic != kDoubleMagic) throw MacError("Invalid Apple Single/Double file");
  a.version = r.next_s32();
  (void)r.next_bytes(kFillerLength);
  a.number_of_entries = r.next_s16();
  for (int i = 0; i < a.number_of_entries; ++i) {
    EntryDescriptor d;
    d.id = r.next_s32();
    d.offset = r.next_s32();
    d.length = r.next_s32();
    // EntryFactory.getEntry: a resource fork's header, read where the entry is.
    if (d.id == kEntryResourceFork) {
      const std::uint64_t old = r.index();
      r.set_index(index_of(d.offset));
      d.resource = read_resource_header(r, d);
      r.set_index(old);
    }
    a.entries.push_back(std::move(d));
  }
  return a;
}

std::string entry_name(std::int32_t id) {
  static const char* const kNames[] = {"DATA_FORK",        "RESOURCE_FORK",   "REAL_NAME",  "COMMENT",       "ICON_BW",
                                       "ICON_COLOR",       "FILE_DATE_INFO",  "FINDER_INFO", "MAC_FILE_INFO", "PRODOS_FILE_INFO",
                                       "MSDOS_FILE_INFO",  "SHORT_NAME",      "AFP_FILE_INFO", "DIRECTORY_ID"};
  if (id >= 1 && id <= 14) return kNames[id - 1];
  char buf[48];
  std::snprintf(buf, sizeof buf, "Unrecognized entry id: 0x%x", static_cast<unsigned>(id));
  return buf;
}

}  // namespace geryon::formats::apple
