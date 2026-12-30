#pragma once

// Go's build id and build info (ghidra.app.util.bin.format.golang): GoBuildInfo, GoModuleInfo,
// GoBuildSettings and GoBuildId, as the ELF and PE loaders mark them up and the Go analyzers read
// them. Moved from libs/loaders; the structure each is laid down as is described here, and
// made by the loaders.

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::golang {

/// What Java throws while reading that isn't an IOException (an index out of bounds): it ends the
/// load, where an IOException ends only the read.
struct Failure {
  std::string message;
};

/// GoModuleInfo.
struct Module {
  std::string path, version;
  std::optional<std::string> sum;
  std::shared_ptr<const Module> replace;

  /// GoModuleInfo.fromString: its tab-separated path, version and sum.
  static Module parse(const std::string& s, std::shared_ptr<const Module> replace);
  /// getFormattedString.
  [[nodiscard]] std::string formatted() const;
};

/// A structure as StructureDataType.add builds it: each field's type by name ("char[14]",
/// "uleb128"), its name and comment, and a dynamic type's length.
struct Layout {
  struct Field {
    std::string type, name, comment;
    int length = 0;
  };
  std::string path;  ///< from the root, as "/golang/GoBuildInfo"
  std::vector<Field> fields;

  Layout& add(std::string type, std::string name, std::string comment = {}, int length = 0) {
    fields.push_back({std::move(type), std::move(name), std::move(comment), length});
    return *this;
  }
};

/// GoBuildInfo, as read: what it tells, and its structure.
struct BuildInfo {
  int pointer_size = 0;
  bool big_endian = false;  ///< the flags' endian bit
  std::string version;      ///< "go" taken off
  std::optional<std::string> path;
  std::optional<Module> module;
  std::vector<Module> dependencies;
  std::vector<std::pair<std::string, std::string>> build_settings;
  std::optional<Layout> layout;  ///< none for one made from the fallback version

  /// getBuildSetting(key)'s value: the first of that key.
  [[nodiscard]] std::optional<std::string> setting(std::string_view key) const;
};

/// What reading the older build info needs of the program: its memory at an address (an IoError
/// where it isn't initialized), and AbstractIntegerDataType.getUnsignedDataType's type of a size.
struct Memory {
  std::function<std::vector<std::byte>(std::uint64_t at, std::uint64_t length)> read;
  std::function<std::string(int size)> unsigned_type;
};

/// GoBuildInfo.read, the reader at its start: the inline strings of Go 1.18 on, or the pointers
/// to Go strings before. An IoError is Java's IOException; a Failure what else it throws.
[[nodiscard]] BuildInfo read_build_info(BinaryReader& r, bool little_endian, const Memory& memory);

/// decorateProgramInfo: the Program Information it sets, in order (a null app path sets none).
[[nodiscard]] std::vector<std::pair<std::string, std::string>> program_info(const BuildInfo& info);

/// GoBuildInfo.findGoBuildInfoOffset: where the magic starts within the first `most` bytes, or -1,
/// as also when a read past the end throws.
[[nodiscard]] std::int64_t find_build_info(std::span<const std::byte> bytes, std::int64_t most);

/// GoBuildId.read: the build id from its magic, 83 characters and trailing magic; none where they
/// don't match or run out.
[[nodiscard]] std::optional<std::string> read_build_id(std::span<const std::byte> bytes);
/// The bytes GoBuildId.read(InputStream) asks for in one read.
inline constexpr std::size_t kBuildIdLength = 16 + 83 + 4;
/// GoBuildId.toStructure.
[[nodiscard]] Layout build_id_layout();

/// Program Information's key for the build id (NoteGoBuildId.PROGRAM_INFO_KEY).
inline constexpr const char* kBuildIdKey = "Golang BuildId";
/// GoBuildInfo.FALLBACK_GOVER_OPTION: the Program Information option the Go analyzer's "Fallback
/// Go Version" is copied to.
inline constexpr const char* kFallbackVersionOption = "Go version fallback";

}  // namespace geryon::formats::golang
