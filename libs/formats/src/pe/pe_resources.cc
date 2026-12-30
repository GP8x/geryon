#include "geryon/formats/pe/pe_resources.hh"

#include <algorithm>
#include <cstdio>
#include <set>

#include "geryon/formats/pe/pe_directories.hh"

namespace geryon::formats::pe {

namespace {

/// int arithmetic, which wraps.
std::int32_t add32(std::int32_t a, std::int64_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }
std::uint64_t at(std::int64_t index) { return static_cast<std::uint64_t>(index); }

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// UTF-16 units as UTF-8, a lone surrogate U+FFFD.
std::string utf8_of(const std::u16string& s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    std::uint32_t c = s[i];
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] < 0xe000) {
      c = 0x10000 + ((c - 0xd800) << 10) + (s[i + 1] - 0xdc00U);
      ++i;
    } else if (c >= 0xd800 && c < 0xe000) {
      c = 0xfffd;
    }
    if (c < 0x80) {
      out += static_cast<char>(c);
    } else if (c < 0x800) {
      out += static_cast<char>(0xc0 | (c >> 6));
      out += static_cast<char>(0x80 | (c & 0x3f));
    } else if (c < 0x10000) {
      out += static_cast<char>(0xe0 | (c >> 12));
      out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (c & 0x3f));
    } else {
      out += static_cast<char>(0xf0 | (c >> 18));
      out += static_cast<char>(0x80 | ((c >> 12) & 0x3f));
      out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (c & 0x3f));
    }
  }
  return out;
}

constexpr int kMaxDepth = 1000;  // nested directories followed before giving up, as a stack overflow would

/// ResourceDirectory's constructor (and its entries'), into `dir`.
class TreeReader {
 public:
  TreeReader(const BinaryReader& r, const NtHeader& nt, std::int32_t base) : r_(r), nt_(nt), base_(base), length_(static_cast<std::int64_t>(r.length())) {}

  void directory(std::int32_t index, bool first_level, ResourceDirectory& dir, int depth) {
    if (depth > kMaxDepth) throw IoError("resource directories nested too deeply");
    if (!java_check_pointer(nt_, index)) return;  // "Invalid file index"
    if (!seen_.insert(index).second) return;      // "Duplicate ResourceDirectory ... ignored."
    (void)r_.s32(at(index));
    (void)r_.s32(at(add32(index, 4)));
    (void)r_.s16(at(add32(index, 8)));
    (void)r_.s16(at(add32(index, 10)));
    std::int16_t named = r_.s16(at(add32(index, 12)));
    std::int16_t ids = r_.s16(at(add32(index, 14)));
    index = add32(index, 16);
    // An int sum, widened.
    const std::int64_t rva = add32(index, static_cast<std::int64_t>(named + ids) * 8);
    if (!java_check_rva(nt_, rva) || rva < 0 || rva > length_) named = ids = 0;  // "Too many resource entries"
    for (const auto& [count, name_entry] : {std::pair{named, true}, std::pair{ids, false}}) {
      for (int i = 0; i < count; ++i) {
        if (!java_check_pointer(nt_, index)) return;  // "Invalid file index"
        ResourceDirectoryEntry e;
        if (!entry(index, name_entry, first_level, e, depth)) return;
        dir.entries.push_back(std::move(e));
        index = add32(index, 8);
      }
    }
  }

 private:
  /// ResourceDirectoryEntry's constructor: whether it's valid.
  bool entry(std::int32_t index, bool name_entry, bool first_level, ResourceDirectoryEntry& e, int depth) {
    e.name_entry = name_entry;
    e.first_level = first_level;
    e.name = r_.s32(at(index));
    e.offset_to_data = r_.s32(at(add32(index, 4)));
    const auto reachable = [&](std::int32_t p) { return java_check_rva(nt_, p) || (0 < p && p < length_); };
    if (e.name < 0) {  // the name is a string: ResourceDirectoryStringU, a clone of the reader there
      const std::int32_t p = add32(e.name_offset(), base_);
      if (!reachable(p)) return false;  // "Invalid nameOffset"
      const std::int16_t length = r_.s16(at(p));
      e.string = std::pair{length, utf16_fixed(r_, at(p) + 2, static_cast<std::uint16_t>(length))};
    }
    if (e.offset_to_data < 0) {  // the data is a directory
      const std::int32_t p = add32(e.offset_to_directory(), base_);
      if (!reachable(p)) return false;  // "Invalid offsetToDirectory"
      e.sub = std::make_shared<ResourceDirectory>();
      directory(p, false, *e.sub, depth + 1);
    } else {
      const std::int32_t p = add32(e.offset_to_data, base_);
      if (!reachable(p)) return false;  // "Invalid offsetToData"
      ResourceDataEntry d;
      d.offset_to_data = r_.s32(at(p));
      d.size = r_.s32(at(add32(p, 4)));
      d.code_page = r_.s32(at(add32(p, 8)));
      d.reserved = r_.s32(at(add32(p, 12)));
      e.data = d;
    }
    return true;
  }

  const BinaryReader& r_;
  const NtHeader& nt_;
  std::int32_t base_;
  std::int64_t length_;
  std::set<std::int32_t> seen_;  // ResourceDataDirectory.directoryMap
};

/// ResourceDirectoryEntry.getResources(level): its data's, then its directory's, each named
/// with this one's text before it, and given this one's id as type (level 0) or id (level 1).
void resources_of(const ResourceDirectoryEntry& e, int level, std::vector<ResourceInfo>& out) {
  if (e.data) out.push_back({e.data->offset_to_data, e.data->size, 0, 0, e.text()});
  if (!e.sub) return;
  for (const ResourceDirectoryEntry& child : e.sub->entries) {
    std::vector<ResourceInfo> found;
    resources_of(child, level + 1, found);
    for (ResourceInfo& info : found) {
      info.name = e.text() + "_" + info.name;
      if (!e.name_entry) {
        if (level == 0) info.type = e.id();
        if (level == 1) info.id = e.id();
      }
      out.push_back(std::move(info));
    }
  }
}

/// The shared reader as VS_VERSION_INFO and its children read it.
struct Cursor {
  const BinaryReader& r;
  std::int64_t index = 0;
  std::int16_t s16() {
    const std::int16_t v = r.s16(at(index));
    index += 2;
    return v;
  }
  std::int32_t s32() {
    const std::int32_t v = r.s32(at(index));
    index += 4;
    return v;
  }
  /// readNextUnicodeString: its text and UTF-16 length.
  std::pair<std::string, int> unicode() {
    auto [text, units] = utf16_terminated(r, at(index));
    index += 2 * static_cast<std::int64_t>(units);
    return {std::move(text), units - 1};
  }
  /// BinaryReader.align(4).
  int align4() {
    const auto pad = static_cast<int>((4 - (static_cast<std::uint64_t>(index) % 4)) % 4);
    index += pad;
    return pad;
  }
};

/// VS_VERSION_CHILD's constructor.
VersionChild version_child(Cursor& c, std::int64_t relative, const std::optional<std::string>& parent, std::map<std::string, std::string>& values) {
  VersionChild v;
  v.relative = relative;
  const std::int64_t start = c.index;
  v.size = c.s16();
  if (v.size == 0) return v;
  const std::int16_t value_size = c.s16();
  (void)c.s16();  // childValueType
  auto [name, length] = c.unicode();
  v.name = name;
  v.name_length = length;
  v.value_alignment = c.align4();
  bool has_children = false;
  if (!parent) {
    v.data_type = name;
    has_children = true;
  } else if (*parent == "StringFileInfo") {
    v.data_type = "StringTable";
    has_children = true;
  } else if (*parent == "VarFileInfo") {
    v.data_type = "Var";
    if (value_size > 0) v.value = hex(static_cast<std::uint32_t>(c.s32()));
  } else if (*parent == "StringTable") {
    v.data_type = "StringInfo";
    if (value_size > 0) v.value = c.unicode().first;
  }
  if (has_children) {
    while (c.index < start + v.size) {
      if (!v.children) v.children.emplace();
      v.children->push_back(version_child(c, c.index - start, v.data_type, values));
    }
  } else if (value_size > 0 && v.value) {
    values[name] = *v.value;
  }
  return v;
}

}  // namespace

std::string ResourceDirectoryEntry::text() const {
  static constexpr const char* kPredefined[] = {"0",         "Cursor", "Bitmap", "Icon",        "Menu",        "Dialog",    "StringTable",
                                                "FontDir",   "Font",   "Accelerator", "RC_Data", "MessageTable", "GroupCursor", "13",
                                                "GroupIcon", "15",     "Version", "DialogInclude", "18",        "PlugAndPlay", "VXD",
                                                "ANI_Cursor", "ANI_Icon", "HTML", "Manifest"};
  if (name_entry && string) return string->second;
  if (!name_entry && first_level && id() <= 24) return kPredefined[id()];
  return hex(static_cast<std::uint32_t>(id()));
}

ResourceDirectory read_resource_tree(const BinaryReader& r, const NtHeader& nt, std::int32_t ptr) {
  ResourceDirectory root;
  TreeReader(r, nt, ptr).directory(ptr, true, root, 0);
  return root;
}

std::vector<ResourceInfo> resources_of(const ResourceDirectory& root) {
  std::vector<ResourceInfo> out;
  for (const ResourceDirectoryEntry& e : root.entries) {
    std::vector<ResourceInfo> found;
    resources_of(e, 0, found);
    for (ResourceInfo& info : found) {
      info.name = "Rsrc_" + info.name;
      out.push_back(std::move(info));
    }
  }
  std::ranges::stable_sort(out, {}, &ResourceInfo::type);
  return out;
}

VersionInfo read_version_info(const BinaryReader& r, std::int64_t ptr) {
  VersionInfo v;
  Cursor c{r, ptr};
  const std::int16_t length = c.s16();
  (void)c.s16();  // valueLength
  (void)c.s16();  // structType
  v.info_length = c.unicode().second;
  v.alignment = c.align4();
  (void)c.s32();  // signature
  for (int i = 0; i < 2 + 4 + 4; ++i) (void)c.s16();  // struct, file and product versions
  for (int i = 0; i < 2 + 5; ++i) (void)c.s32();      // FileFlagsMask to FileTimestamp
  while (c.index < ptr + length) v.children.push_back(version_child(c, c.index - ptr, std::nullopt, v.values));
  return v;
}

std::pair<std::string, int> utf16_terminated(const BinaryReader& r, std::uint64_t pos) {
  std::u16string s;
  for (int i = 0;; ++i) {
    const std::uint16_t c = r.u16(pos + 2 * static_cast<std::uint64_t>(i));
    if (c == 0) return {utf8_of(s), i + 1};
    s += static_cast<char16_t>(c);
  }
}

std::string utf16_fixed(const BinaryReader& r, std::uint64_t pos, int units) {
  std::u16string s;
  if (units > 0) (void)r.u8(pos + 2 * static_cast<std::uint64_t>(units) - 1);  // the whole run, or its IOException
  for (int i = 0; i < units; ++i) s += static_cast<char16_t>(r.u16(pos + 2 * static_cast<std::uint64_t>(i)));
  while (!s.empty() && s.back() == 0) s.pop_back();
  return utf8_of(s);
}

}  // namespace geryon::formats::pe
