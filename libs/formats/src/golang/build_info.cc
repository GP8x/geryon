#include "geryon/formats/golang/build_info.hh"

#include <algorithm>
#include <array>
#include <climits>
#include <cstdio>
#include <string_view>

#include "geryon/program/data.hh"


namespace geryon::formats::golang {

namespace {

/// LEB128.read(is, false): an unsigned LEB128 as Java's long holds it, and how many bytes it took.
std::pair<std::int64_t, int> read_uleb128(BinaryReader& r) {
  std::uint64_t value = 0;
  int shift = 0, length = 0;
  while (true) {
    const std::uint8_t b = r.next_u8();
    ++length;
    if (shift == 70 || (shift == 63 && b > 1)) throw IoError("Unsupported LEB128 value, too large to fit in 64bit java long variable");
    value |= static_cast<std::uint64_t>(b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) == 0) break;
  }
  return {static_cast<std::int64_t>(value), length};
}

/// String.split for a one-character regex: with no limit, trailing empty strings dropped (all of
/// them, if that's every part); with one, at most that many parts.
std::vector<std::string> java_split(const std::string& s, char c, int limit = 0) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (limit <= 0 || static_cast<int>(out.size()) < limit - 1) {
    const std::size_t at = s.find(c, start);
    if (at == std::string::npos) break;
    out.push_back(s.substr(start, at - start));
    start = at + 1;
  }
  if (out.empty()) return {s};
  out.push_back(s.substr(start));
  if (limit == 0) {
    while (!out.empty() && out.back().empty()) out.pop_back();
  }
  return out;
}

/// String.isBlank, for the ASCII whitespace Character.isWhitespace knows.
bool blank(const std::string& s) {
  return std::ranges::all_of(s, [](char c) { return c == ' ' || (c >= '\t' && c <= '\r') || (c >= '\x1c' && c <= '\x1f'); });
}

/// new String(bytes, UTF_8).
std::string utf8(const std::vector<std::byte>& bytes) {
  const auto* data = reinterpret_cast<const std::uint8_t*>(bytes.data());
  return program::java_string(std::span(data, bytes.size()), "UTF-8").value_or(std::string());
}

/// GoBuildInfo.parseBuildInfo.
void parse_build_info(BuildInfo& info, std::string version, const std::string& module) {
  const std::vector<std::string> lines = java_split(module, '\n');
  for (std::size_t n = 0; n < lines.size(); ++n) {
    const std::string& line = lines[n];
    std::optional<std::string> replace_info;
    if (n + 1 < lines.size() && lines[n + 1].starts_with("=>\t")) replace_info = lines[++n].substr(3);
    if (blank(line)) continue;
    // Lines start with "path", "mod", "dep", "=>" (replacing the line before) and "build".
    const std::vector<std::string> parts = java_split(line, '\t', 2);
    const auto second = [&]() -> const std::string& {
      if (parts.size() < 2) throw Failure{"ArrayIndexOutOfBoundsException: Index 1 out of bounds for length 1"};
      return parts[1];
    };
    if (parts[0] == "path") {
      info.path = second();
    } else if (parts[0] == "mod") {
      std::shared_ptr<const Module> replace = replace_info ? std::make_shared<const Module>(Module::parse(*replace_info, nullptr)) : nullptr;
      info.module = Module::parse(second(), std::move(replace));
    } else if (parts[0] == "dep") {
      info.dependencies.push_back(Module::parse(second(), nullptr));
    } else if (parts[0] == "build") {
      // GoBuildSettings.fromString.
      const std::vector<std::string> setting = java_split(second(), '=', 2);
      if (setting.size() != 2) throw IoError("bad build setting");
      info.build_settings.emplace_back(setting[0], setting[1]);
    }
  }
  if (version.starts_with("go")) version = version.substr(2);
  info.version = std::move(version);
}

constexpr std::array<std::uint8_t, 16> kInfoStart = {0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6};
constexpr std::array<std::uint8_t, 16> kInfoEnd = {0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2};
constexpr std::string_view kBuildInfoMagic = "\xff Go buildinf:";
constexpr std::string_view kBuildIdMagic = "\xff Go build ID: \"";
constexpr std::string_view kBuildIdTrailing = "\"\n \xff";

/// extractModuleString: the text between the sentinels, their fields added to the structure.
std::string extract_module_string(const std::vector<std::byte>& bytes, Layout* type) {
  const std::size_t sentinel = kInfoStart.size();
  if (bytes.size() < sentinel * 2) return {};
  const auto matches = [&](const auto& want, std::size_t from) {
    for (std::size_t i = 0; i < sentinel; ++i) {
      if (static_cast<std::uint8_t>(bytes[from + i]) != want[i]) return false;
    }
    return true;
  };
  if (!matches(kInfoStart, 0) || !matches(kInfoEnd, bytes.size() - sentinel)) throw IoError("bad sentinel");
  const std::size_t length = bytes.size() - sentinel * 2;
  if (type != nullptr) {
    type->add("byte[16]", "sentinelstart").add("char[" + std::to_string(length) + "]", "moduleinfo").add("byte[16]", "sentinelend");
  }
  return utf8({bytes.begin() + static_cast<std::ptrdiff_t>(sentinel), bytes.end() - static_cast<std::ptrdiff_t>(sentinel)});
}

bool same(std::span<const std::byte> bytes, std::string_view text) {
  return bytes.size() == text.size() && std::ranges::equal(bytes, text, [](std::byte b, char c) { return b == static_cast<std::byte>(c); });
}

}  // namespace

std::optional<std::string> BuildInfo::setting(std::string_view key) const {
  for (const auto& [k, v] : build_settings) {
    if (k == key) return v;
  }
  return std::nullopt;
}

Module Module::parse(const std::string& s, std::shared_ptr<const Module> replace) {
  const std::vector<std::string> parts = java_split(s, '\t');
  if (parts.size() != 2 && parts.size() != 3) throw IoError("bad module info");
  return {parts[0], parts[1], parts.size() == 3 ? std::optional(parts[2]) : std::nullopt, std::move(replace)};
}

std::string Module::formatted() const {
  return replace == nullptr ? path + " " + version + " " + sum.value_or("") : path + " " + version + " => " + replace->formatted();
}

BuildInfo read_build_info(BinaryReader& r, bool little_endian, const Memory& memory) {
  // readNextUnsignedValue: a size past 8 is DataConverter's IndexOutOfBoundsException.
  const auto value_of = [&](const std::vector<std::byte>& b, int size) {
    if (size > 8) throw Failure{"IndexOutOfBoundsException: Index " + std::to_string(size) + " out of bounds for length 9"};
    std::uint64_t v = 0;
    for (int i = 0; i < size; ++i) v = (v << 8) | static_cast<std::uint64_t>(b[static_cast<std::size_t>(little_endian ? size - 1 - i : i)]);
    return v;
  };
  BuildInfo info;
  const std::uint64_t start = r.index();
  if (!same(r.next_bytes(kBuildInfoMagic.size()), kBuildInfoMagic)) throw IoError("Missing GoBuildInfo magic");
  const int pointer = r.next_u8();
  const int flags = r.next_u8();
  const bool big = (flags & 1) != 0, inline_strings = (flags & 2) != 0;
  info.pointer_size = pointer;
  info.big_endian = big;
  if (!little_endian && !big) throw IoError("Mixed endian-ness");
  std::string version, module;
  if (inline_strings) {
    // Go 1.18 on: the strings follow, each after its length.
    r.set_index(start + 32);
    const auto [version_length, version_size] = read_uleb128(r);
    if (version_length < INT32_MIN || version_length > INT32_MAX) throw IoError("Value out of range for java 32 bit signed int");
    if (version_length < 0) throw IoError("Invalid number of elements");
    version = utf8(r.next_bytes(static_cast<std::uint64_t>(version_length)));
    const auto [module_length, module_size] = read_uleb128(r);
    if (module_length < INT32_MIN || module_length > INT32_MAX) throw IoError("Value out of range for java 32 bit signed int");
    if (module_length < 0) throw IoError("Invalid number of elements");
    const std::vector<std::byte> module_bytes = r.next_bytes(static_cast<std::uint64_t>(module_length));
    Layout t{"/golang/GoBuildInfo_inline_" + std::to_string(version_size) + "_" + std::to_string(version_length) + "_" +
                         std::to_string(module_size) + "_" + std::to_string(module_length), {}};
    t.add("char[14]", "magic", "\\xff Go buildinf:").add("byte", "ptrSize").add("byte", "flags");
    t.add("byte[16]", "padding").add("uleb128", "versionlen", {}, version_size).add("char[" + std::to_string(version_length) + "]", "version");
    t.add("uleb128", "modulelen", {}, module_size);
    module = extract_module_string(module_bytes, &t);
    info.layout = std::move(t);
  } else {
    // Before: two pointers to Go strings ({ data, length }) anywhere in memory.
    r.set_index(start + 16);
    const std::uint64_t version_at = value_of(r.next_bytes(static_cast<std::uint64_t>(pointer)), pointer);
    const std::uint64_t module_at = value_of(r.next_bytes(static_cast<std::uint64_t>(pointer)), pointer);
    const auto go_string = [&](std::uint64_t where) {
      // readRawGoString.
      const std::uint64_t data = value_of(memory.read(where, static_cast<std::uint64_t>(pointer)), pointer);
      const std::uint64_t length = value_of(memory.read(where + static_cast<std::uint64_t>(pointer), static_cast<std::uint64_t>(pointer)), pointer);
      if (data == 0 || length == 0) return std::vector<std::byte>{};
      const auto n = static_cast<std::int32_t>(static_cast<std::uint32_t>(length));  // (int) dataLen
      if (n < 0) throw IoError("Invalid number of elements specified: " + std::to_string(n));
      return memory.read(data, static_cast<std::uint64_t>(n));
    };
    version = utf8(go_string(version_at));
    module = extract_module_string(go_string(module_at), nullptr);
    Layout t{"/golang/GoBuildInfo", {}};
    t.add("char[14]", "magic", "\\xff Go buildinf:").add("byte", "ptrSize").add("byte", "flags");
    t.add(memory.unsigned_type(pointer), "versionofs").add(memory.unsigned_type(pointer), "moduleofs");
    info.layout = std::move(t);
  }
  parse_build_info(info, std::move(version), module);
  return info;
}

std::vector<std::pair<std::string, std::string>> program_info(const BuildInfo& info) {
  std::vector<std::pair<std::string, std::string>> out;
  out.emplace_back("Golang go version", info.version);
  if (info.path) out.emplace_back("Golang app path", *info.path);
  if (info.module) {
    out.emplace_back("Golang main package path", info.module->path);
    out.emplace_back("Golang main package version", info.module->version);
    if (info.module->sum) out.emplace_back("Golang main package sum", *info.module->sum);
    if (info.module->replace) out.emplace_back("Golang main package replace", info.module->replace->formatted());
  }
  for (std::size_t i = 0; i < info.dependencies.size(); ++i) {
    char key[48];
    std::snprintf(key, sizeof key, "Golang dep[%4zu]", i);
    out.emplace_back(key, info.dependencies[i].formatted());
  }
  for (const auto& [key, value] : info.build_settings) {
    std::string name = key;
    std::ranges::replace(name, '.', '_');  // replaceAll("\\.", "_")
    out.emplace_back("Golang build[" + name + "]", value);
  }
  return out;
}

std::int64_t find_build_info(std::span<const std::byte> bytes, std::int64_t most) {
  for (std::int64_t pos = 0; pos < most && pos < static_cast<std::int64_t>(bytes.size()); ++pos) {
    if (bytes[static_cast<std::size_t>(pos)] != static_cast<std::byte>(kBuildInfoMagic[0])) continue;
    // readBytes past the end throws, and the search gives up.
    if (static_cast<std::size_t>(pos) + kBuildInfoMagic.size() > bytes.size()) return -1;
    if (same(bytes.subspan(static_cast<std::size_t>(pos), kBuildInfoMagic.size()), kBuildInfoMagic)) return pos;
  }
  return -1;
}

std::optional<std::string> read_build_id(std::span<const std::byte> bytes) {
  constexpr std::size_t kIdLength = 83;
  if (bytes.size() < kBuildIdLength) return std::nullopt;
  if (!same(bytes.first(kBuildIdMagic.size()), kBuildIdMagic)) return std::nullopt;
  if (!same(bytes.subspan(kBuildIdMagic.size() + kIdLength, kBuildIdTrailing.size()), kBuildIdTrailing)) return std::nullopt;
  // readNextAsciiString(83): trailing NULs trimmed, the rest US-ASCII.
  std::span<const std::byte> id = bytes.subspan(kBuildIdMagic.size(), kIdLength);
  while (!id.empty() && id.back() == std::byte{0}) id = id.first(id.size() - 1);
  return program::java_string(std::span(reinterpret_cast<const std::uint8_t*>(id.data()), id.size()), "US-ASCII").value_or(std::string());
}

Layout build_id_layout() {
  Layout t{"/golang/GoBuildId", {}};
  t.add("string", "magic", {}, static_cast<int>(kBuildIdMagic.size()));
  t.add("string", "buildId", {}, 83);
  t.add("string", "trailing_magic", {}, static_cast<int>(kBuildIdTrailing.size()));
  return t;
}

}  // namespace geryon::formats::golang
